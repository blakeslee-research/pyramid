// The mail conformance suite (GATEWAY-CONTRACTS C§15). CATEGORY code, written against the contract's
// ConformanceTarget only: plain data (the fixture world) and functions (the cases). It imports no test framework and
// nothing under test/; the conformance kit (test/kit/conformance.ts) builds the handles, the world and the connector for
// each case, runs the case and adds the checks every connector must pass whatever its category.
//
// THE WORLD. `ConformanceTarget.handles()` hands each case a fresh world (`h.world`, typed `unknown` by the contract
// because the world is the kit's). The mail cases need a mail world: the interface MailConformanceWorld below is what
// they use, and `mailWorld(h.world)` checks, at run time, that the kit supplied one. The IMAP kit
// (test/kit/scripted-imap-server.ts behind test/kit/fake-handles.ts) implements it with an in-memory IMAP server that
// sits under the REAL IMAP client, session and connector handles.
//
// THE CASES are the executable form of the MailConnector contracts (dto.ts, the interface's doc comments). Each case has
// an id, the contract sentence it checks (MAIL_CONFORMANCE_CONTRACTS, also in every failure message), and a body that
// throws an Error describing the first difference. They are written against the IMAP world: the IMAP connectors (`imap`,
// `icloud-mail`) run them in this deploy step; the HTTP worlds of the linked-mail connectors arrive with their step.
// A case never relies on the kit's generic checks (schemas, canaries, use after the call ended); it states its own.
//
// WHAT A CASE HOLDS. `t.connector(h)` is the connector under test AS PRODUCTION CALLS IT: built through the core's
// checked connector (the kit uses the very factory the call context uses), so every argument arrives as a frozen copy,
// a result reaches the case only as the category schema's parse output, an error only as the sanitizer lets it through,
// and a read-declared method is refused a write session. Three cases look beneath that wrapper, because what they check
// is the connector's own answer, which the wrapper replaces: `mail.no-untrusted-text` (the raw results: the wrapper hands
// on a fresh parsed copy, which is plain data whatever the connector returned) and `mail.canary` (the raw errors: the
// sanitizer rebuilds or replaces a connector's error, so a canary in it would never be seen) read the world's
// `connectorAnswers()`; `mail.update.read-call` (SEC-100) calls the connector the manifest creates over the same handles
// (`t.manifest.create(h)`), because the wrapper refuses a write method in a read call before the connector runs.
//
// THIS FILE IS TEST MATERIAL. Nothing reachable from the Worker's entry module imports it (pinned by
// test/unit/categories/mail/module.test.ts): the category module carries no suite, and the conformance kit joins each
// category to its suite (test/kit/suites.ts).
import { BridgeError } from '../../core/errors';
import type { ComposedMessage, ConformanceCase, ConformanceSuite, ConformanceTarget, LocalId } from '../../gateway/contract';
import { packMailboxLocal, packMessageLocal } from '../../protocols/imap/local-id';
import {
  MailAppendedDto, MailContainerDto, MailContainerListDto, MailFetchedDto, MailSearchPageDto, MailUpdateOutcomeDto,
  type MailChange, type MailConnector, type MailContainerRef, type MailFetchOptions, type MailPageRequest, type MailQuery,
  type MailUpdateOptions,
} from './dto';

/** One message of the world. `raw` is the message text (CRLF line ends); `size` is the RFC822.SIZE the server reports
 *  (null: the byte length of `raw`). `internalDate` is in the IMAP form ('10-Nov-2026 12:00:00 +0000'). */
export type MailWorldMessageSeed = {
  readonly uid: number;
  readonly flags: readonly string[];
  readonly internalDate: string;
  readonly raw: string;
  readonly size: number | null;
};
/** One mailbox of the world, in LIST order. `attributes` are the LIST attributes (special-use flags among them, or none,
 *  as on iCloud); `listed: false` is a mailbox the server has but LIST does not show. */
export type MailWorldBoxSeed = {
  readonly name: string;
  readonly delimiter: string | null;
  readonly attributes: readonly string[];
  readonly uidValidity: number;
  readonly listed: boolean;
  readonly messages: readonly MailWorldMessageSeed[];
};
/** A whole world: the post-login capabilities, the mailboxes, and the canary strings planted in it (mailbox names,
 *  subjects, bodies) that must never reach a log line or an error. */
export type MailWorldSeed = {
  readonly capabilities: readonly string[];
  readonly mailboxes: readonly MailWorldBoxSeed[];
  readonly canaries: readonly string[];
};

/** One command the server received (or, in the timeline, one call of the session's folder cache). */
export interface MailWorldCommand {
  /** Uppercase IMAP verb ('LIST', 'STATUS', 'EXAMINE', 'SELECT', 'UID SEARCH', 'UID FETCH', 'UID STORE', 'UID MOVE',
   *  'UID COPY', 'UID EXPUNGE', 'APPEND', 'CAPABILITY', 'AUTHENTICATE', 'LOGOUT'), or 'cache.get' / 'cache.put' /
   *  'cache.delete' in the timeline. */
  readonly verb: string;
  /** The decoded mailbox argument, if the command has one. */
  readonly mailbox: string | null;
  /** The rest of the command after the verb and the mailbox (literals shown as `{n}`; never a credential). */
  readonly args: string;
  /** Which connection (1, 2, …) carried it; 0 for a cache call. */
  readonly session: number;
}

/** A message as the world holds it now. */
export interface MailWorldMessage { readonly uid: number; readonly flags: readonly string[]; readonly raw: string; readonly size: number }

/** One answer of the connector under test, as the connector itself gave it (beneath the core's checked connector): the
 *  method, and the value it resolved with or (threw) the value it threw. */
export interface MailConnectorAnswer { readonly method: string; readonly threw: boolean; readonly value: unknown }

/** What a mail case may do with the world of its handles (the kit's mail world implements it). */
export interface MailConformanceWorld {
  // ---- set-up (before or between connector calls) ----
  /** Replaces everything (capabilities, mailboxes, canaries) with `seed`. */
  load(seed: MailWorldSeed): void;
  setCapabilities(caps: readonly string[]): void;
  addMailbox(b: MailWorldBoxSeed): void;
  /** The mailbox no longer exists on the server (a cached folder list may still name it). */
  removeMailbox(name: string): void;
  addMessage(mailbox: string, m: MailWorldMessageSeed): void;
  setUidValidity(mailbox: string, uv: number): void;
  /** Writes the server's current LIST into the session's folder cache, as an earlier call would have. */
  primeFolderCache(): void;
  /** Whether the session's folder cache holds a list now. */
  folderCacheHeld(): boolean;
  // ---- behaviour switches ----
  /** The mailbox is shown by the next LIST and is gone right after it. */
  vanishAfterList(name: string): void;
  /** STATUS of `name` is refused: 'no' (the client reports not_found) or 'bad' (upstream_unavailable; the connection
   *  stays usable). */
  failStatus(name: string, answer: 'no' | 'bad'): void;
  /** Every `verb` (naming `mailbox`, or with it selected; any mailbox when omitted) is refused with a tagged NO or BAD. */
  failCommand(verb: string, answer: 'no' | 'bad', mailbox?: string): void;
  /** The server closes the connection instead of answering the `occurrence`-th (1-based) `verb` of the call. */
  dropAt(verb: string, occurrence: number): void;
  /** COPY and MOVE answer with a full COPYUID ('full', default), or none ('none'); `omit` lists source UIDs that the
   *  server does not copy and leaves out of the COPYUID map. */
  copyUid(mode: 'full' | 'none', omit?: readonly number[]): void;
  /** APPEND answers with APPENDUID (default true when UIDPLUS is advertised). */
  appendUid(on: boolean): void;
  /** The listing FETCH answers without RFC822.SIZE. */
  listingWithoutSize(): void;
  /** When the server receives `verb`, the clock advances by `ms` before it answers (a slow command). */
  advanceOn(verb: string, ms: number): void;
  // ---- inspection ----
  /** IMAP commands received in this call, in order (login and logout included). */
  commands(): readonly MailWorldCommand[];
  /** The commands and the session's folder-cache calls, interleaved in order. */
  timeline(): readonly MailWorldCommand[];
  /** The messages of a mailbox now, in UID order; null when it does not exist. */
  messages(mailbox: string): readonly MailWorldMessage[] | null;
  uidValidityOf(mailbox: string): number | null;
  /** Every log line written in this call (the handles' logger and the session's). */
  logLines(): readonly string[];
  /** Every h.log.event the connector attempted, as JSON (including those the handle dropped). */
  connectorLogAttempts(): readonly string[];
  /** Every console line written while the call ran. */
  consoleLines(): readonly string[];
  /** What the connector under test answered to each call made through `t.connector(h)` over these handles, in order,
   *  before the core's checked connector parsed the result or sanitized the error (a call the wrapper refused before the
   *  connector ran has no answer). Only for a case whose contract is about the raw answer. */
  connectorAnswers(): readonly MailConnectorAnswer[];
  now(): number;
  advance(ms: number): void;
  /** The handles' deadline, epoch ms. */
  deadline(): number;
  canaries(): readonly string[];
}

/** The world methods a mail case calls (mailWorld checks each is a function). */
const WORLD_METHODS = [
  'load', 'setCapabilities', 'addMailbox', 'removeMailbox', 'addMessage', 'setUidValidity', 'primeFolderCache', 'folderCacheHeld',
  'vanishAfterList', 'failStatus', 'failCommand', 'dropAt', 'copyUid', 'appendUid', 'listingWithoutSize', 'advanceOn', 'commands',
  'timeline', 'messages', 'uidValidityOf', 'logLines', 'connectorLogAttempts', 'consoleLines', 'connectorAnswers', 'now', 'advance', 'deadline',
  'canaries',
] as const;

/** The world of a case's handles as a mail world; throws when the kit supplied none. */
export function mailWorld(world: unknown): MailConformanceWorld {
  if (typeof world !== 'object' || world === null) throw new Error('the conformance kit supplied no mail world (h.world)');
  for (const k of WORLD_METHODS) {
    if (typeof (world as Record<string, unknown>)[k] !== 'function') throw new Error(`the conformance kit's world has no ${k}()`);
  }
  return world as MailConformanceWorld;
}

// =====================================================================================================================
// The fixture worlds (plain data). Unusual characters are built from code points.

/** Canary strings planted in a mailbox name, a display name, subjects and bodies. */
const CANARY_FOLDER = 'zqFOLDERcanary4Y';
const CANARY_SUBJECT = 'zqSUBJECTcanary8R';
const CANARY_BODY = 'zqBODYcanary2M';
const CANARY_FROM = 'zqFROMcanary6T';
export const MAIL_CANARIES: readonly string[] = [CANARY_FOLDER, CANARY_SUBJECT, CANARY_BODY, CANARY_FROM];
/** 'Ärger' and 'Entwürfe'. */
const AERGER = `${String.fromCharCode(0xc4)}rger`;
const ENTWUERFE = `Entw${String.fromCharCode(0xfc)}rfe`;

/** A representative part of iCloud's post-login capabilities: UIDPLUS and LITERAL+, neither MOVE nor SPECIAL-USE. */
const ICLOUD_CAPS: readonly string[] = [
  'XAPPLEPUSHSERVICE', 'IMAP4', 'IMAP4rev1', 'ACL', 'QUOTA', 'LITERAL+', 'NAMESPACE', 'UIDPLUS', 'CHILDREN', 'UNSELECT', 'ESEARCH',
  'CONDSTORE', 'ENABLE', 'SASL-IR', 'ID',
];
const MOVE_CAPS: readonly string[] = [...ICLOUD_CAPS, 'MOVE'];

const UV = {
  inbox: 1001, sent: 1002, drafts: 1003, trash: 1004, junk: 1005, archive: 1006, notes: 1007, projects: 1008, p2026: 1009,
  shared: 1010, aerger: 1011, canary: 1012,
} as const;

/** A message whose header block holds exactly the listing FETCH's fields, in that order (so the server's
 *  BODY[HEADER.FIELDS (…)] answer is the raw header block itself). */
function rawMessage(n: number, subject: string, o: { readonly from?: string; readonly body?: string } = {}): string {
  return `From: ${o.from ?? 'Alice Example <alice@example.org>'}\r\nTo: owner@icloud.com\r\nSubject: ${subject}\r\n`
    + `Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMessage-ID: <m${n}@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n`
    + `${o.body ?? `Body ${n} ${CANARY_BODY}`}\r\n`;
}
function seedMessage(uid: number, flags: readonly string[], subject: string, o: { readonly from?: string; readonly body?: string; readonly size?: number } = {}): MailWorldMessageSeed {
  const day = (uid - 1) % 28 + 1;
  return { uid, flags, internalDate: `${day < 10 ? `0${day}` : `${day}`}-Nov-2026 09:00:00 +0000`, raw: rawMessage(uid, subject, o), size: o.size ?? null };
}
function seedBox(name: string, uidValidity: number, messages: readonly MailWorldMessageSeed[] = [], attributes: readonly string[] = ['\\HasNoChildren']): MailWorldBoxSeed {
  return { name, delimiter: '/', attributes, uidValidity, listed: true, messages };
}

const INBOX_MESSAGES: readonly MailWorldMessageSeed[] = [
  seedMessage(1, ['\\Seen'], 'Lunch plans'),
  seedMessage(2, [], `Invoice ${CANARY_SUBJECT}`, { from: `${CANARY_FROM} <billing@example.com>` }),
  seedMessage(3, ['\\Seen', '\\Flagged'], `Minutes ${CANARY_SUBJECT}`),
  seedMessage(4, ['\\Answered', '\\Seen'], 'Re: Lunch plans'),
  seedMessage(5, [], `Grumble ${CANARY_SUBJECT}`, { body: `${AERGER} ${CANARY_BODY}` }),
  seedMessage(6, ['\\Flagged'], `Report ${CANARY_SUBJECT}`),
  seedMessage(7, ['\\Draft'], `Latest ${CANARY_SUBJECT}`),
];

/** iCloud's shape: Apple's folder names, no special-use attribute, no MOVE; a \Noselect parent, a nested folder, a
 *  non-ASCII name and a canary-named folder. INBOX holds 7 messages (three pages of 3). */
export const ICLOUD_MAIL_SEED: MailWorldSeed = {
  capabilities: ICLOUD_CAPS,
  canaries: MAIL_CANARIES,
  mailboxes: [
    seedBox('INBOX', UV.inbox, INBOX_MESSAGES),
    seedBox('Sent Messages', UV.sent, [seedMessage(1, ['\\Seen'], `Sent ${CANARY_SUBJECT}`)]),
    seedBox('Drafts', UV.drafts, [seedMessage(1, ['\\Seen', '\\Draft'], `Draft ${CANARY_SUBJECT}`)]),
    seedBox('Deleted Messages', UV.trash, [seedMessage(1, ['\\Seen'], `Old ${CANARY_SUBJECT}`)]),
    seedBox('Junk', UV.junk),
    seedBox('Archive', UV.archive, [seedMessage(1, ['\\Seen'], 'Archived one'), seedMessage(2, [], 'Archived two')]),
    seedBox('Notes', UV.notes, [seedMessage(1, [], `Note ${CANARY_SUBJECT}`)]),
    seedBox('Projects', UV.projects, [], ['\\HasChildren']),
    seedBox('Projects/2026', UV.p2026),
    seedBox('Shared', UV.shared, [], ['\\Noselect', '\\HasChildren']),
    seedBox(AERGER, UV.aerger),
    seedBox(CANARY_FOLDER, UV.canary, [seedMessage(1, [], `Hidden ${CANARY_SUBJECT}`)]),
  ],
};

/** SPECIAL-USE flags on non-English names, MOVE advertised; a 'Sent Messages' folder WITHOUT the flag. */
export const SPECIAL_USE_MAIL_SEED: MailWorldSeed = {
  capabilities: [...MOVE_CAPS, 'SPECIAL-USE'],
  canaries: MAIL_CANARIES,
  mailboxes: [
    seedBox('INBOX', 2001, INBOX_MESSAGES.slice(0, 2)),
    seedBox('Gesendet', 2002, [], ['\\HasNoChildren', '\\Sent']),
    seedBox(ENTWUERFE, 2003, [], ['\\HasNoChildren', '\\Drafts']),
    seedBox('Papierkorb', 2004, [], ['\\HasNoChildren', '\\Trash']),
    seedBox('Spam', 2005, [], ['\\HasNoChildren', '\\Junk']),
    seedBox('Archiv', 2006, [], ['\\HasNoChildren', '\\Archive']),
    seedBox('Sent Messages', 2007),
  ],
};

/** Folders that carry a role flag or name without being that role's folder, and one folder holding two roles. */
export const ROLE_HINT_MAIL_SEED: MailWorldSeed = {
  capabilities: [...ICLOUD_CAPS, 'SPECIAL-USE'],
  canaries: MAIL_CANARIES,
  mailboxes: [
    seedBox('INBOX', 3001),
    seedBox('Gesendet', 3002, [], ['\\Sent']),
    seedBox('Old Sent', 3003, [], ['\\Sent']),
    seedBox(ENTWUERFE, 3004, [], ['\\Drafts']),
    seedBox('drafts', 3005),
    seedBox('Bin', 3006, [], ['\\Trash', '\\Archive']),
    seedBox('Deleted Messages', 3007),
    seedBox('Junk', 3008),
  ],
};

// =====================================================================================================================
// The contract sentence each case checks (dto.ts MailConnector and the specification of its contracts; C§15 mail row)

export const MAIL_CONFORMANCE_CONTRACTS = {
  'mail.list.roles-by-name': 'listContainers: role = roleOf(name, view.roles) (by name on iCloud); path = the name split at its LIST delimiter; name = the last segment; fullName = the LIST name; kind folder; a \\Noselect folder is not selectable; without counts no count is requested and counts are null.',
  'mail.list.roles-by-special-use': 'listContainers: roles come from the session view (SPECIAL-USE flags before names), so a flagged folder holds the role whatever its display name, and an unflagged "Sent Messages" does not (it gets the hint).',
  'mail.list.role-hints': 'roleHints = every other role the view assigns to the folder, plus the roles its flags imply (\\Sent \\Drafts \\Trash \\Junk \\Archive) and the roles its lower-cased name implies (drafts; sent, sent messages; trash, deleted messages), without role itself, in MAIL_ROLES order.',
  'mail.list.counts-only-when-asked': 'With counts, STATUS for the selectable folders, in listing order, and the counts it answered; without counts no STATUS and null counts; a folder that is not selectable never gets a STATUS.',
  'mail.list.counts-at-most-200': 'With counts, STATUS for at most 200 selectable folders, in listing order; the rest keep null counts.',
  'mail.list.counts-deadline': 'With counts, STATUS only while MORE than 5 s remain before the handles\' deadline (h.deadlineAt - h.now() > 5000); later folders keep null counts.',
  'mail.list.status-not-found': 'A STATUS answered not_found leaves null counts and, after the loop, triggers forgetFolders (the folder cache and the session memo are dropped: the next listing re-lists).',
  'mail.list.status-error-usable': 'Another BridgeError on a still-usable connection also leaves null counts (and no forgetFolders).',
  'mail.list.status-broken-throws': 'Anything else is thrown: a STATUS failure that leaves the connection unusable fails the listing, and no further STATUS is sent.',
  'mail.list.fresh': 'listContainers reads the session\'s folder view (the folder cache when it holds one: no LIST); `fresh` forces a LIST.',
  'mail.resolve.role': 'resolveContainer({role}) uses roleFolder: the container holding the role, described from the view.',
  'mail.resolve.role-missing': 'A missing role is unsupported{folder_role_missing} with no field, after today\'s one refresh LIST when the cached list misses.',
  'mail.resolve.ref': 'resolveContainer({ref, field}) uses resolveFolder(ref, field): a role keyword in any case or an exact selectable name; not_found{field}; invalid_input{field}.',
  'mail.resolve.ref-refresh': 'Resolution has today\'s refresh: a name missing from a cached folder list is looked up again after one fresh LIST.',
  'mail.resolve.local-current-view': 'resolveContainer({local}) reads the current view with NO refresh and describes the container as listContainers does.',
  'mail.resolve.local-unlisted': 'An unlisted container is still returned for a local: role from the session\'s roles, hints from its name only, selectable true, counts null; no LIST is sent.',
  'mail.resolve.local-malformed': 'A malformed container local is internal.',
  'mail.search.page': 'search: EXAMINE, UID SEARCH, the listing FETCH (no snippet bytes unless asked); one envelope per summary, newest first, in the block form (headerBlock = the header fields), local = packMessageLocal(examined name, UIDVALIDITY, uid), containerName = the examined name, receivedAt from INTERNALDATE, hasAttachments null, snippet null; next null when nothing more matched.',
  'mail.search.snippets': 'With includeSnippets the listing FETCH asks for the first 16,384 bytes and each envelope carries snippet {kind:"mime", bytes}.',
  'mail.search.criteria': 'The query maps to the UID SEARCH criteria: SINCE, BEFORE, FROM, TO, SUBJECT, TEXT, UNSEEN for unreadOnly, FLAGGED for flaggedOnly; a blank term is omitted.',
  'mail.search.paging': 'next = {f: examined name, uv, u: last UID} when more matched; a position resumes with UID 1:<u-1>; three pages yield every message exactly once.',
  'mail.search.stale-position': 'A position whose UIDVALIDITY differs from the folder\'s is stale_id, and nothing is searched.',
  'mail.search.missing-mailbox': 'EXAMINE answered not_found triggers forgetFolders, then the not_found is thrown.',
  'mail.search.empty': 'No match: no items, next null, and no listing FETCH.',
  'mail.fetch.get': 'fetchMessage get: EXAMINE expecting the id\'s UIDVALIDITY, the listing FETCH, the size from the summary (no size FETCH), the whole body; {mode:"get", bytes, sizeBytes, envelope}.',
  'mail.fetch.get-size-fetch': 'get: when the summary carries no size, a size FETCH.',
  'mail.fetch.get-partial': 'get: the whole body up to 4 MiB (4,194,304 bytes), else the first 2 MiB (BODY.PEEK[]<0.2097152>); sizeBytes is the full size.',
  'mail.fetch.get-not-found': 'get: a UID the listing FETCH does not return is a bare not_found, and nothing more is fetched.',
  'mail.fetch.missing-mailbox': 'A missing mailbox triggers forgetFolders, then not_found{field} for original and not_found{reason:"mailbox"} otherwise.',
  'mail.fetch.stale': 'A changed UIDVALIDITY is stale_id{field} for original and the bare stale_id otherwise.',
  'mail.fetch.original': 'original: size FETCH and body only (no listing FETCH), {mode:"original", bytes, sizeBytes}; every not_found names the field.',
  'mail.fetch.attachment': 'attachment: size FETCH; above 4 MiB too_large{limit: 4194304} and nothing more; otherwise the whole body.',
  'mail.update.flags': 'update: per group SELECT, a presence FETCH, STORE +FLAGS.SILENT then -FLAGS.SILENT; ok results with newLocal null; no move without a destination.',
  'mail.update.store-order': 'STORE + then STORE -, \\Seen before \\Flagged within each.',
  'mail.update.group-order': 'update groups ids by mailbox AS SPELLED IN THE ID, in order of first appearance (so "INBOX" and "inbox" are two groups).',
  'mail.update.move': 'With MOVE: UID MOVE; newLocal from the destination name, the COPYUID UIDVALIDITY and the new UID.',
  'mail.update.copy-fallback': 'Without MOVE: the COPY fallback (UID COPY, \\Deleted, UID EXPUNGE of exactly those UIDs, done by the session); newLocal from COPYUID.',
  'mail.update.copyuid-missing': 'An id missing from a COPYUID map fails not_found.',
  'mail.update.no-copyuid': 'Without COPYUID the moved ids are ok with newLocal null.',
  'mail.update.same-mailbox': 'No MOVE or COPY when the destination is the selected mailbox (sameFolder: any spelling of INBOX).',
  'mail.update.destinations': 'Each group\'s destination is destinations[its canonical container local] (read through own properties of a null-prototype record); null = the group stays (selected, checked, never moved).',
  'mail.update.stale-and-absent': 'Ids with a different UIDVALIDITY fail stale_id (and are not fetched); ids absent from the presence FETCH fail not_found; the rest are updated.',
  'mail.update.missing-mailbox': 'A group that throws not_found{reason:"mailbox"}: forgetFolders runs; its ids fail not_found; later groups still run; firstFatal stays null.',
  'mail.update.first-fatal': 'Ids without an outcome take the group error\'s code; firstFatal is the FIRST error whose code is not not_found, stale_id or outcome_unknown.',
  'mail.update.broken-connection': 'Once the connection is unusable, every later group fails upstream_unavailable with no command sent.',
  'mail.update.unlisted-destination': 'An unlisted container local as a destination neither crashes nor writes: the server refuses the move, the ids fail not_found, nothing changes.',
  'mail.update.read-call': 'SEC-100: in a read call, update and saveDraft are refused internal{read_session} before any SELECT, STORE or APPEND reaches the server.',
  'mail.update.no-retry': 'No method retries a write: a refused COPY is sent once; a connection lost after STORE is outcome_unknown with one STORE and one login.',
  'mail.update.stable-ids': 'With mail.ids.stable, newLocal is always null.',
  'mail.update.no-own-limits': 'No method applies a quota or limit of its own: an update of 50 ids (the category\'s maximum) updates all 50 in one group.',
  'mail.append.draft': 'saveDraft: APPEND to the container with \\Seen \\Draft and exactly the message bytes; the result local from APPENDUID with the container name.',
  'mail.append.draft-no-appenduid': 'saveDraft: without APPENDUID the result local is null.',
  'mail.append.draft-not-found': 'saveDraft: not_found triggers forgetFolders and is rethrown.',
  'mail.append.draft-other-error': 'saveDraft: every other error is rethrown unchanged, with no forgetFolders.',
  'mail.append.sent-copy': 'saveSentCopy: APPEND with \\Seen only; every error rethrown, with NO forgetFolders.',
  'mail.append.sent-copy-iff-client': 'saveSentCopy is present exactly when the manifest declares sentCopy:"client".',
  'mail.no-untrusted-text': 'No method builds untrusted text or presentation: every result is plain data (plain objects, arrays, strings, finite numbers, booleans, null, genuine Uint8Arrays) that the category\'s schema accepts.',
  'mail.canary': 'Upstream data (mailbox names, display names, subjects, bodies) never reaches a log line, an attempted connector log event, the console, or an error the connector throws.',
  'mail.arguments-read-only': 'No method writes to what it is given: every argument arrives as a frozen copy (the core\'s checked connector copies and freezes it), so a method that sorts, pushes into or assigns to an argument fails.',
  'mail.read-methods-read-sessions': 'listContainers, resolveContainer, search and fetchMessage ask for read sessions only: even in a write call, the core hands out a write session only while a write-declared method (update, saveDraft, saveSentCopy) runs, and refuses it otherwise with internal{read_session}.',
  'mail.deadline-passed': 'A passed deadline stops requests: no command reaches the server and the call fails.',
} as const;
export type MailConformanceCaseId = keyof typeof MAIL_CONFORMANCE_CONTRACTS;

// =====================================================================================================================
// Case helpers

type Target = ConformanceTarget<MailConnector>;
interface Call { readonly c: MailConnector; readonly w: MailConformanceWorld }
type Outcome = MailUpdateOutcomeDto;

function fail(msg: string): never {
  throw new Error(msg);
}
function check(cond: boolean, msg: string): asserts cond {
  if (!cond) fail(msg);
}

/** A canonical rendering for comparisons: sorted keys, byte arrays as their length and FNV-1a hash. */
function show(v: unknown): string {
  const walk = (x: unknown): unknown => {
    if (x instanceof Uint8Array) {
      let h = 0x811c9dc5;
      for (let i = 0; i < x.byteLength; i++) h = Math.imul(h ^ (x[i] as number), 0x01000193) >>> 0;
      return `<bytes ${x.byteLength} ${h.toString(16)}>`;
    }
    if (Array.isArray(x)) return x.map(walk);
    if (typeof x === 'object' && x !== null) {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(x).sort()) out[k] = walk((x as Record<string, unknown>)[k]);
      return out;
    }
    return x === undefined ? '<undefined>' : x;
  };
  return JSON.stringify(walk(v));
}
function eq(actual: unknown, expected: unknown, what: string): void {
  const a = show(actual);
  const e = show(expected);
  if (a !== e) fail(`${what}:\n  expected ${e}\n  got      ${a}`);
}

type Parser<T> = { safeParse(v: unknown): { success: true; data: T } | { success: false; error: { issues: readonly { path: readonly PropertyKey[] }[] } } };
/** The schema's parse output, or a failure naming the issue paths. */
function parsed<T>(schema: Parser<T>, v: unknown, what: string): T {
  const r = schema.safeParse(v);
  if (!r.success) fail(`${what}: the result does not parse with the category's schema (paths ${show(r.error.issues.map((i) => i.path.map(String).join('.')))})`);
  return r.data;
}

function describeThrown(e: unknown): string {
  if (e instanceof BridgeError) return `BridgeError ${e.code} ${show(e.detail)}`;
  return e instanceof Error ? `${e.name}: ${e.message}` : typeof e;
}
/** The BridgeError `p` rejects with: `code`, and each key of `detail` equal ('bare': neither field nor reason). */
async function rejects(p: Promise<unknown>, code: string, detail: Readonly<Record<string, unknown>> | 'bare' | null, what: string): Promise<BridgeError> {
  let thrown: unknown = null;
  let resolved = false;
  try {
    await p;
    resolved = true;
  } catch (e) {
    thrown = e;
  }
  if (resolved) fail(`${what}: expected ${code}, but the call succeeded`);
  if (!(thrown instanceof BridgeError)) return fail(`${what}: expected the BridgeError ${code}, got ${describeThrown(thrown)}`);
  check(thrown.code === code, `${what}: expected ${code}, got ${describeThrown(thrown)}`);
  const d = thrown.detail as Readonly<Record<string, unknown>>;
  if (detail === 'bare') check(d.field === undefined && d.reason === undefined, `${what}: expected a bare ${code}, got ${describeThrown(thrown)}`);
  else if (detail !== null) for (const k of Object.keys(detail)) eq(d[k], detail[k], `${what}: detail.${k}`);
  return thrown;
}

/** Fresh handles (a read call unless said otherwise), its mail world (re-seeded when asked) and the connector as the
 *  core calls it (`c`); `unchecked()` is the connector the manifest creates over the same handles, beneath the core's
 *  checked connector (only for a case that must call the connector itself; see the header). */
function open(t: Target, o: { readonly mode?: 'read' | 'write'; readonly deadlineMs?: number; readonly seed?: MailWorldSeed; readonly setup?: (w: MailConformanceWorld) => void } = {}): Call & { readonly unchecked: () => MailConnector } {
  const h = t.handles({ mode: o.mode ?? 'read', ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}) });
  const w = mailWorld(h.world);
  if (o.seed !== undefined) w.load(o.seed);
  o.setup?.(w);
  return { c: t.connector(h), w, unchecked: () => t.manifest.create(h) as MailConnector };
}

const PLUMBING: ReadonlySet<string> = new Set(['AUTHENTICATE', 'LOGOUT', 'CAPABILITY']);
/** The verbs of the commands the connector caused (login, capability and logout left out). */
function verbs(w: MailConformanceWorld): string[] {
  return w.commands().filter((c) => !PLUMBING.has(c.verb)).map((c) => c.verb);
}
function sent(w: MailConformanceWorld, verb: string): MailWorldCommand[] {
  return w.commands().filter((c) => c.verb === verb);
}

function local(s: string | null, what: string): LocalId {
  if (s === null) return fail(`${what}: the fixture cannot form a local id`);
  return s as LocalId;
}
const boxLocal = (name: string): LocalId => local(packMailboxLocal(name), name);
const msgLocal = (mailbox: string, uv: number, uid: number): LocalId => local(packMessageLocal(mailbox, uv, uid), `${mailbox}/${uid}`);

/** The expected container DTO of a listed (or unlisted) folder. */
function container(name: string, role: string | null, roleHints: readonly string[], o: { readonly selectable?: boolean; readonly messages?: number | null; readonly unseen?: number | null; readonly delimiter?: string | null } = {}): unknown {
  const d = o.delimiter === undefined ? '/' : o.delimiter;
  const path = d === null ? [name] : name.split(d);
  return {
    local: boxLocal(name), name: path[path.length - 1], fullName: name, path, kind: 'folder', role, roleHints,
    selectable: o.selectable ?? true, messages: o.messages ?? null, unseen: o.unseen ?? null,
  };
}

/** The roles of ICLOUD_MAIL_SEED's folders (by name). */
const ICLOUD_ROLES: Readonly<Record<string, string>> = {
  INBOX: 'inbox', 'Sent Messages': 'sent', Drafts: 'drafts', 'Deleted Messages': 'trash', Junk: 'junk', Archive: 'archive',
};
function selectableNames(seed: MailWorldSeed): string[] {
  return seed.mailboxes.filter((b) => !b.attributes.includes('\\Noselect')).map((b) => b.name);
}
function icloudListing(counts: boolean): unknown[] {
  return ICLOUD_MAIL_SEED.mailboxes.map((b) => {
    const selectable = !b.attributes.includes('\\Noselect');
    const unseen = b.messages.filter((m) => !m.flags.includes('\\Seen')).length;
    return container(b.name, ICLOUD_ROLES[b.name] ?? null, [], {
      selectable, ...(counts && selectable ? { messages: b.messages.length, unseen } : {}),
    });
  });
}

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
/** The ISO instant of a fixture INTERNALDATE ('dd-Nov-2026 09:00:00 +0000'). */
function isoOf(internalDate: string): string {
  const m = /^(\d{2})-Nov-(\d{4}) (\d{2}):(\d{2}):(\d{2}) \+0000$/.exec(internalDate);
  if (m === null) return fail(`fixture date ${internalDate}`);
  return new Date(Date.UTC(Number(m[2]), 10, Number(m[1]), Number(m[3]), Number(m[4]), Number(m[5]))).toISOString();
}
/** The expected envelope (block form) of a fixture message found in `mailbox`. */
function envelope(mailbox: string, uv: number, m: MailWorldMessageSeed, snippet: boolean): unknown {
  const raw = enc(m.raw);
  const headEnd = m.raw.indexOf('\r\n\r\n') + 4;
  const has = (f: string): boolean => m.flags.includes(f);
  return {
    local: msgLocal(mailbox, uv, m.uid), containers: [boxLocal(mailbox)], containerName: mailbox, receivedAt: isoOf(m.internalDate),
    flags: { seen: has('\\Seen'), flagged: has('\\Flagged'), answered: has('\\Answered'), draft: has('\\Draft') },
    sizeBytes: m.size ?? raw.byteLength, hasAttachments: null,
    snippet: snippet ? { kind: 'mime', bytes: raw.slice(0, 16_384) } : null,
    headerBlock: enc(m.raw.slice(0, headEnd)),
  };
}
function inboxMessage(uid: number): MailWorldMessageSeed {
  const m = INBOX_MESSAGES.find((x) => x.uid === uid);
  return m ?? fail(`no fixture message ${uid}`);
}

function query(container: string, o: Partial<Omit<MailQuery, 'container'>> = {}): MailQuery {
  return { container: boxLocal(container), includeSnippets: false, ...o };
}
async function searchPage(c: MailConnector, q: MailQuery, page: MailPageRequest, what: string): Promise<MailSearchPageDto> {
  return parsed(MailSearchPageDto, await c.search(q, page), what);
}
async function fetched(c: MailConnector, id: LocalId, o: MailFetchOptions, what: string): Promise<MailFetchedDto> {
  return parsed(MailFetchedDto, await c.fetchMessage(id, o), what);
}
async function listing(c: MailConnector, o: { readonly fresh?: boolean; readonly counts?: boolean } | undefined, what: string): Promise<MailContainerListDto> {
  return parsed(MailContainerListDto, await c.listContainers(o), what);
}
async function resolved(c: MailConnector, ref: MailContainerRef, what: string): Promise<MailContainerDto> {
  return parsed(MailContainerDto, await c.resolveContainer(ref), what);
}
async function updated(c: MailConnector, ids: readonly LocalId[], change: MailChange, o: MailUpdateOptions | undefined, what: string): Promise<Outcome> {
  const fn = c.update;
  if (typeof fn !== 'function') return fail(`${what}: the connector has no update`);
  return parsed(MailUpdateOutcomeDto, await fn.call(c, ids, change, o), what);
}
function resultOf(out: Outcome, id: LocalId, what: string): Outcome['results'][number] {
  return out.results.find((r) => r.local === id) ?? fail(`${what}: no result for ${id}`);
}
/** [ok, error] of each id, in the order of `ids` (the contract fixes no order for results). */
function verdicts(out: Outcome, ids: readonly LocalId[]): [boolean, string | null][] {
  eq(out.results.length, ids.length, 'one result per id');
  return ids.map((id) => {
    const r = resultOf(out, id, 'results');
    return [r.ok, r.error];
  });
}
/** [ok, newLocal] of each id, in the order of `ids`. */
function moves(out: Outcome, ids: readonly LocalId[]): [boolean, string | null][] {
  return ids.map((id) => {
    const r = resultOf(out, id, 'results');
    return [r.ok, r.newLocal];
  });
}
function composed(mode: 'send' | 'draft'): ComposedMessage {
  const text = `From: owner@icloud.com\r\nTo: friend@example.org\r\nSubject: Draft ${CANARY_SUBJECT}\r\nMessage-ID: <draft-1@icloud.com>\r\n`
    + `MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello ${CANARY_BODY}\r\n`;
  return { mode, bytes: enc(text), messageIdHeader: '<draft-1@icloud.com>', from: 'owner@icloud.com', envelopeRecipients: ['friend@example.org'] };
}
function intoDrafts(): { readonly container: { readonly local: LocalId } } {
  return { container: { local: boxLocal('Drafts') } };
}
/** The index of the first or last timeline entry of `verb` (-1 when none). */
function firstAt(w: MailConformanceWorld, verb: string): number {
  return w.timeline().findIndex((c) => c.verb === verb);
}
function lastAt(w: MailConformanceWorld, verb: string): number {
  const all = w.timeline();
  for (let i = all.length - 1; i >= 0; i--) if ((all[i] as MailWorldCommand).verb === verb) return i;
  return -1;
}
/** null when every value reachable from `v` is plain data (plain objects, arrays, genuine Uint8Arrays, primitives);
 *  else where the first other value is. Reads descriptors only (no getter runs). */
function notPlain(v: unknown, path: string, depth = 0): string | null {
  if (v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) return null;
  if (typeof v !== 'object' || depth > 20) return `${path} is a ${typeof v}`;
  const proto: unknown = Object.getPrototypeOf(v);
  if (v instanceof Uint8Array) return proto === Uint8Array.prototype ? null : `${path} is a Uint8Array subclass`;
  if (Array.isArray(v)) {
    if (proto !== Array.prototype) return `${path} is not a plain array`;
  } else if (proto !== Object.prototype && proto !== null) {
    return `${path} is an object of another kind`;
  }
  if (Object.getOwnPropertySymbols(v).length > 0) return `${path} has symbol keys`;
  for (const k of Object.getOwnPropertyNames(v)) {
    if (Array.isArray(v) && k === 'length') continue;
    const d = Object.getOwnPropertyDescriptor(v, k);
    if (d === undefined || !('value' in d)) return `${path}.${k} is an accessor`;
    const inner = notPlain(d.value, `${path}.${k}`, depth + 1);
    if (inner !== null) return inner;
  }
  return null;
}
function noCanary(texts: readonly string[], canaries: readonly string[], where: string): void {
  for (const s of texts) for (const k of canaries) check(!s.includes(k), `${where} carries the canary ${k}: ${s.slice(0, 200)}`);
}

/** A case: its id names its contract sentence, which every failure message repeats. */
function def(id: MailConformanceCaseId, body: () => Promise<void>, o: { readonly sec?: string; readonly needs?: string } = {}): ConformanceCase {
  const contract = MAIL_CONFORMANCE_CONTRACTS[id];
  return {
    name: id,
    ...(o.sec !== undefined ? { sec: o.sec } : {}),
    ...(o.needs !== undefined ? { needs: o.needs } : {}),
    run: async () => {
      try {
        await body();
      } catch (e) {
        throw new Error(`${id}: ${e instanceof Error ? e.message : String(e)}\n  contract: ${contract}`, { cause: e });
      }
    },
  };
}

// =====================================================================================================================
// The cases

function listingCases(t: Target): ConformanceCase[] {
  return [
    def('mail.list.roles-by-name', async () => {
      const { c, w } = open(t);
      eq(await listing(c, undefined, 'listContainers()'), icloudListing(false), 'the iCloud listing');
      eq(verbs(w), ['LIST'], 'commands (no STATUS without counts)');
    }),
    def('mail.list.roles-by-special-use', async () => {
      const { c } = open(t, { seed: SPECIAL_USE_MAIL_SEED });
      eq(await listing(c, {}, 'listContainers({})'), [
        container('INBOX', 'inbox', []), container('Gesendet', 'sent', []), container(ENTWUERFE, 'drafts', []),
        container('Papierkorb', 'trash', []), container('Spam', 'junk', []), container('Archiv', 'archive', []),
        container('Sent Messages', null, ['sent']),
      ], 'the special-use listing');
    }),
    def('mail.list.role-hints', async () => {
      const { c } = open(t, { seed: ROLE_HINT_MAIL_SEED });
      eq(await listing(c, undefined, 'listContainers()'), [
        container('INBOX', 'inbox', []), container('Gesendet', 'sent', []), container('Old Sent', null, ['sent']),
        container(ENTWUERFE, 'drafts', []), container('drafts', null, ['drafts']), container('Bin', 'trash', ['archive']),
        container('Deleted Messages', null, ['trash']), container('Junk', 'junk', []),
      ], 'roles and role hints');
    }),
    def('mail.list.counts-only-when-asked', async () => {
      const { c, w } = open(t);
      eq(await listing(c, { counts: false }, 'listContainers({counts:false})'), icloudListing(false), 'no counts');
      eq(sent(w, 'STATUS').length, 0, 'STATUS commands without counts');
      eq(await listing(c, { counts: true }, 'listContainers({counts:true})'), icloudListing(true), 'the counted listing');
      eq(sent(w, 'STATUS').map((x) => x.mailbox), selectableNames(ICLOUD_MAIL_SEED), 'STATUS for every selectable folder, in listing order');
    }),
    def('mail.list.counts-at-most-200', async () => {
      const names: string[] = [];
      const { c, w } = open(t, {
        setup: (world) => {
          for (let i = 1; i <= 205; i++) {
            const name = `Box ${i < 10 ? '00' : i < 100 ? '0' : ''}${i}`;
            names.push(name);
            world.addMailbox(seedBox(name, 5000 + i));
          }
        },
      });
      const out = await listing(c, { counts: true }, 'listContainers({counts:true})');
      const selectable = [...selectableNames(ICLOUD_MAIL_SEED), ...names];
      eq(sent(w, 'STATUS').map((x) => x.mailbox), selectable.slice(0, 200), 'the first 200 selectable folders, in listing order');
      eq(out.filter((x) => x.messages !== null).map((x) => x.fullName), selectable.slice(0, 200), 'counted folders');
      eq(out.length, ICLOUD_MAIL_SEED.mailboxes.length + 205, 'every folder listed');
    }),
    def('mail.list.counts-deadline', async () => {
      const { c, w } = open(t, { deadlineMs: 30_000, setup: (world) => world.advanceOn('STATUS', 12_500) });
      const out = await listing(c, { counts: true }, 'listContainers({counts:true})');
      eq(sent(w, 'STATUS').map((x) => x.mailbox), ['INBOX', 'Sent Messages'], 'STATUS at 30 s and 17.5 s left; none at exactly 5 s left');
      eq(out.filter((x) => x.messages !== null).map((x) => x.fullName), ['INBOX', 'Sent Messages'], 'counted folders');
    }),
    def('mail.list.status-not-found', async () => {
      const { c, w } = open(t, { setup: (world) => { world.primeFolderCache(); world.failStatus('Notes', 'no'); } });
      const out = await listing(c, { counts: true }, 'listContainers({counts:true})');
      const notes = out.find((x) => x.fullName === 'Notes') ?? fail('Notes is listed');
      eq([notes.messages, notes.unseen], [null, null], 'Notes counts');
      eq(out.find((x) => x.fullName === 'Junk')?.messages, 0, 'a later folder is still counted');
      check(!w.folderCacheHeld(), 'the folder cache was dropped (forgetFolders)');
      check(firstAt(w, 'cache.delete') > lastAt(w, 'STATUS'), 'forgetFolders runs after the STATUS loop');
      eq(sent(w, 'LIST').length, 0, 'the first listing came from the cache');
      await listing(c, undefined, 'a second listContainers()');
      eq(sent(w, 'LIST').length, 1, 'after forgetFolders the session re-lists');
    }),
    def('mail.list.status-error-usable', async () => {
      const { c, w } = open(t, { setup: (world) => { world.primeFolderCache(); world.failStatus('Notes', 'bad'); } });
      const out = await listing(c, { counts: true }, 'listContainers({counts:true})');
      eq(out.find((x) => x.fullName === 'Notes')?.messages, null, 'Notes counts');
      eq(out.find((x) => x.fullName === 'Junk')?.messages, 0, 'a later folder is still counted');
      check(w.folderCacheHeld(), 'no forgetFolders for an error that is not not_found');
      eq(firstAt(w, 'cache.delete'), -1, 'no folder-cache delete');
    }),
    def('mail.list.status-broken-throws', async () => {
      const { c, w } = open(t, { setup: (world) => world.dropAt('STATUS', 2) });
      await rejects(c.listContainers({ counts: true }), 'upstream_unavailable', null, 'listContainers({counts:true}) over a dropped connection');
      eq(sent(w, 'STATUS').length, 2, 'no STATUS after the connection broke');
    }),
    def('mail.list.fresh', async () => {
      const { c, w } = open(t, { setup: (world) => world.primeFolderCache() });
      eq(await listing(c, undefined, 'listContainers()'), icloudListing(false), 'the cached listing');
      eq(sent(w, 'LIST').length, 0, 'the cached view: no LIST');
      w.addMailbox(seedBox('Newer', 4242));
      const fresh = await listing(c, { fresh: true }, 'listContainers({fresh:true})');
      eq(sent(w, 'LIST').length, 1, 'fresh: one LIST');
      check(fresh.some((x) => x.fullName === 'Newer'), 'fresh: the new folder is listed');
      check(lastAt(w, 'cache.put') > lastAt(w, 'LIST'), 'the fresh LIST rewrote the folder cache');
    }),
  ];
}

function resolveCases(t: Target): ConformanceCase[] {
  return [
    def('mail.resolve.role', async () => {
      const { c } = open(t);
      eq(await resolved(c, { role: 'drafts' }, 'resolveContainer({role:"drafts"})'), container('Drafts', 'drafts', []), 'Drafts');
      eq(await resolved(c, { role: 'trash' }, 'resolveContainer({role:"trash"})'), container('Deleted Messages', 'trash', []), 'Trash');
      eq(await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})'), container('INBOX', 'inbox', []), 'INBOX');
    }),
    def('mail.resolve.role-missing', async () => {
      const { c, w } = open(t, { setup: (world) => { world.removeMailbox('Archive'); world.primeFolderCache(); } });
      const e = await rejects(c.resolveContainer({ role: 'archive' }), 'unsupported', { reason: 'folder_role_missing' }, 'resolveContainer({role:"archive"})');
      eq(e.detail.field, undefined, 'no field on a role resolution error');
      eq(sent(w, 'LIST').length, 1, 'one refresh LIST after the cached miss');
    }),
    def('mail.resolve.ref', async () => {
      const { c } = open(t);
      eq(await resolved(c, { ref: 'ARCHIVE', field: 'folder' }, 'ref ARCHIVE'), container('Archive', 'archive', []), 'a role keyword in any case');
      eq(await resolved(c, { ref: 'inbox', field: 'folder' }, 'ref inbox'), container('INBOX', 'inbox', []), 'INBOX in any spelling');
      eq(await resolved(c, { ref: 'Projects/2026', field: 'moveTo' }, 'ref Projects/2026'), container('Projects/2026', null, []), 'a nested folder');
      eq(await resolved(c, { ref: AERGER, field: 'folder' }, 'ref (non-ASCII)'), container(AERGER, null, []), 'a non-ASCII name');
      await rejects(c.resolveContainer({ ref: 'Nope', field: 'moveTo' }), 'not_found', { field: 'moveTo' }, 'ref Nope');
      await rejects(c.resolveContainer({ ref: 'Shared', field: 'folder' }), 'not_found', { field: 'folder' }, 'ref of a \\Noselect folder');
      await rejects(c.resolveContainer({ ref: '', field: 'folder' }), 'invalid_input', { field: 'folder' }, 'an empty ref');
    }),
    def('mail.resolve.ref-refresh', async () => {
      const { c, w } = open(t, { setup: (world) => { world.primeFolderCache(); world.addMailbox(seedBox('Fresh', 4343)); } });
      eq(await resolved(c, { ref: 'Fresh', field: 'folder' }, 'ref Fresh'), container('Fresh', null, []), 'the folder newer than the cache');
      eq(sent(w, 'LIST').length, 1, 'one refresh LIST');
    }),
    def('mail.resolve.local-current-view', async () => {
      const { c, w } = open(t, { setup: (world) => world.primeFolderCache() });
      eq(await resolved(c, { local: boxLocal('Archive') }, 'local Archive'), container('Archive', 'archive', []), 'Archive');
      eq(await resolved(c, { local: boxLocal('Shared') }, 'local Shared'), container('Shared', null, [], { selectable: false }), 'a \\Noselect folder');
      eq(sent(w, 'LIST').length, 0, 'no LIST');
    }),
    def('mail.resolve.local-unlisted', async () => {
      const { c, w } = open(t, { setup: (world) => world.primeFolderCache() });
      eq(await resolved(c, { local: boxLocal('Sent') }, 'local Sent (unlisted)'), container('Sent', null, ['sent'], { delimiter: null }), 'an unlisted "Sent"');
      eq(await resolved(c, { local: boxLocal('Ghost') }, 'local Ghost (unlisted)'), container('Ghost', null, [], { delimiter: null }), 'an unlisted folder');
      eq(sent(w, 'LIST').length, 0, 'no LIST (no refresh for a local)');
    }),
    def('mail.resolve.local-malformed', async () => {
      const { c } = open(t);
      eq(await resolved(c, { local: boxLocal('INBOX') }, 'local INBOX'), container('INBOX', 'inbox', []), 'a well-formed local resolves');
      await rejects(c.resolveContainer({ local: '%%%' as LocalId }), 'internal', null, 'a local that is not base64url');
      await rejects(c.resolveContainer({ local: 'aW5ib3g' as LocalId }), 'internal', null, 'a non-canonical INBOX local (b64url of "inbox")');
    }),
  ];
}

function searchCases(t: Target): ConformanceCase[] {
  return [
    def('mail.search.page', async () => {
      const { c, w } = open(t);
      const page = await searchPage(c, query('INBOX'), { limit: 10, position: null }, 'search INBOX');
      eq(page.items, [7, 6, 5, 4, 3, 2, 1].map((u) => envelope('INBOX', UV.inbox, inboxMessage(u), false)), 'the envelopes');
      eq(page.next, null, 'next');
      eq(verbs(w), ['EXAMINE', 'UID SEARCH', 'UID FETCH'], 'commands');
      eq(sent(w, 'EXAMINE')[0]?.mailbox, 'INBOX', 'the examined mailbox');
      check(!(sent(w, 'UID FETCH')[0]?.args ?? '').includes('BODY.PEEK[]<'), 'no snippet bytes asked for');
    }),
    def('mail.search.snippets', async () => {
      const { c, w } = open(t);
      const page = await searchPage(c, query('INBOX', { includeSnippets: true }), { limit: 2, position: null }, 'search with snippets');
      eq(page.items, [7, 6].map((u) => envelope('INBOX', UV.inbox, inboxMessage(u), true)), 'envelopes with snippets');
      check((sent(w, 'UID FETCH')[0]?.args ?? '').includes('BODY.PEEK[]<0.16384>'), 'the listing FETCH asks for 16,384 bytes');
    }),
    def('mail.search.criteria', async () => {
      const { c, w } = open(t);
      const one = await searchPage(c, query('INBOX', {
        from: 'alice', subject: 'Lunch plans', text: '   ', since: '2026-11-01', before: '2026-11-30', unreadOnly: true, flaggedOnly: true,
      }), { limit: 10, position: null }, 'search with every criterion');
      eq(one.items.length, 0, 'nothing is unread, flagged and about lunch');
      const two = await searchPage(c, query('INBOX', { to: 'owner', subject: 'lunch' }), { limit: 10, position: null }, 'search to/subject');
      eq(two.items.map((x) => x.local), [msgLocal('INBOX', UV.inbox, 4), msgLocal('INBOX', UV.inbox, 1)], 'the lunch messages');
      const three = await searchPage(c, query('INBOX', { text: AERGER }), { limit: 10, position: null }, 'search non-ASCII text');
      eq(three.items.map((x) => x.local), [msgLocal('INBOX', UV.inbox, 5)], 'the non-ASCII text match');
      eq(sent(w, 'UID SEARCH').map((x) => x.args), [
        'SINCE 01-Nov-2026 BEFORE 30-Nov-2026 FROM alice SUBJECT "Lunch plans" UNSEEN FLAGGED', 'TO owner SUBJECT lunch',
        `CHARSET UTF-8 TEXT {${enc(AERGER).byteLength}}`,
      ], 'the UID SEARCH criteria');
    }),
    def('mail.search.paging', async () => {
      const seen: string[] = [];
      let position: MailPageRequest['position'] = null;
      const searches: string[] = [];
      const nexts: unknown[] = [];
      for (let i = 0; i < 3; i++) {
        const { c, w } = open(t);
        const page = await searchPage(c, query('INBOX'), { limit: 3, position }, `page ${i + 1}`);
        seen.push(...page.items.map((x) => x.local));
        searches.push(...sent(w, 'UID SEARCH').map((x) => x.args));
        nexts.push(page.next);
        position = page.next;
      }
      eq(nexts, [{ f: 'INBOX', uv: UV.inbox, u: 5 }, { f: 'INBOX', uv: UV.inbox, u: 2 }, null], 'the next positions');
      eq(searches, ['ALL', 'UID 1:4', 'UID 1:1'], 'the UID SEARCH of each page');
      eq(seen, [7, 6, 5, 4, 3, 2, 1].map((u) => msgLocal('INBOX', UV.inbox, u)), 'every message exactly once');
    }),
    def('mail.search.stale-position', async () => {
      const { c, w } = open(t);
      await rejects(c.search(query('INBOX'), { limit: 3, position: { f: 'INBOX', uv: 999, u: 5 } }), 'stale_id', null, 'a stale position');
      eq(sent(w, 'UID SEARCH').length, 0, 'nothing searched');
    }),
    def('mail.search.missing-mailbox', async () => {
      const { c, w } = open(t, { setup: (world) => { world.primeFolderCache(); world.removeMailbox('Notes'); } });
      await rejects(c.search(query('Notes'), { limit: 3, position: null }), 'not_found', null, 'search of a vanished folder');
      check(!w.folderCacheHeld(), 'forgetFolders dropped the folder cache');
      eq(sent(w, 'UID SEARCH').length, 0, 'nothing searched');
    }),
    def('mail.search.empty', async () => {
      const { c, w } = open(t);
      const page = await searchPage(c, query('INBOX', { subject: 'no such subject' }), { limit: 3, position: null }, 'a search without match');
      eq([page.items, page.next], [[], null], 'the empty page');
      eq(verbs(w), ['EXAMINE', 'UID SEARCH'], 'no listing FETCH');
    }),
  ];
}

const FULL_PARSE_MAX = 4 * 1024 * 1024;
const LISTING_ITEMS = '(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)])';

function fetchCases(t: Target): ConformanceCase[] {
  const withLarge = (world: MailConformanceWorld): void => {
    world.addMessage('INBOX', seedMessage(20, [], 'Large', { size: FULL_PARSE_MAX + 1 }));
    world.addMessage('INBOX', seedMessage(21, [], 'Exactly 4 MiB', { size: FULL_PARSE_MAX }));
  };
  return [
    def('mail.fetch.get', async () => {
      const { c, w } = open(t);
      const m = inboxMessage(6);
      eq(await fetched(c, msgLocal('INBOX', UV.inbox, 6), { mode: 'get' }, 'fetchMessage get'), {
        mode: 'get', bytes: enc(m.raw), sizeBytes: enc(m.raw).byteLength, envelope: envelope('INBOX', UV.inbox, m, false),
      }, 'the fetched message');
      eq(verbs(w), ['EXAMINE', 'UID FETCH', 'UID FETCH'], 'commands');
      eq(sent(w, 'UID FETCH').map((x) => x.args), [`6 ${LISTING_ITEMS}`, '6 (UID BODY.PEEK[])'], 'the listing FETCH, then the whole body');
    }),
    def('mail.fetch.get-size-fetch', async () => {
      const { c, w } = open(t, { setup: (world) => world.listingWithoutSize() });
      const out = await fetched(c, msgLocal('INBOX', UV.inbox, 6), { mode: 'get' }, 'fetchMessage get');
      eq(out.sizeBytes, enc(inboxMessage(6).raw).byteLength, 'sizeBytes from the size FETCH');
      eq(sent(w, 'UID FETCH').map((x) => x.args), [`6 ${LISTING_ITEMS}`, '6 (UID RFC822.SIZE)', '6 (UID BODY.PEEK[])'], 'listing, size, body');
    }),
    def('mail.fetch.get-partial', async () => {
      const { c, w } = open(t, { setup: withLarge });
      const big = await fetched(c, msgLocal('INBOX', UV.inbox, 20), { mode: 'get' }, 'get of a large message');
      eq(big.sizeBytes, FULL_PARSE_MAX + 1, 'sizeBytes of the large message');
      const edge = await fetched(c, msgLocal('INBOX', UV.inbox, 21), { mode: 'get' }, 'get of a 4 MiB message');
      eq(edge.sizeBytes, FULL_PARSE_MAX, 'sizeBytes at 4 MiB');
      eq(sent(w, 'UID FETCH').filter((x) => !x.args.includes('HEADER.FIELDS')).map((x) => x.args),
        ['20 (UID BODY.PEEK[]<0.2097152>)', '21 (UID BODY.PEEK[])'], 'partial above 4 MiB, whole at 4 MiB');
    }),
    def('mail.fetch.get-not-found', async () => {
      const { c, w } = open(t);
      await rejects(c.fetchMessage(msgLocal('INBOX', UV.inbox, 99), { mode: 'get' }), 'not_found', 'bare', 'get of an absent UID');
      eq(verbs(w), ['EXAMINE', 'UID FETCH'], 'nothing fetched after the empty listing FETCH');
    }),
    def('mail.fetch.missing-mailbox', async () => {
      const modes: readonly (readonly [MailFetchOptions, Readonly<Record<string, unknown>>])[] = [
        [{ mode: 'get' }, { reason: 'mailbox', field: undefined }], [{ mode: 'attachment' }, { reason: 'mailbox', field: undefined }],
        [{ mode: 'original', field: 'replyToId' }, { field: 'replyToId' }],
      ];
      for (const [o, detail] of modes) {
        const { c, w } = open(t, { setup: (world) => world.primeFolderCache() });
        await rejects(c.fetchMessage(msgLocal('Gone', 77, 1), o), 'not_found', detail, `${o.mode} in a missing mailbox`);
        check(!w.folderCacheHeld(), `${o.mode}: forgetFolders dropped the folder cache`);
      }
    }),
    def('mail.fetch.stale', async () => {
      const modes: readonly (readonly [MailFetchOptions, Readonly<Record<string, unknown>> | 'bare'])[] = [
        [{ mode: 'get' }, 'bare'], [{ mode: 'attachment' }, 'bare'], [{ mode: 'original', field: 'forwardId' }, { field: 'forwardId' }],
      ];
      for (const [o, detail] of modes) {
        const { c, w } = open(t);
        await rejects(c.fetchMessage(msgLocal('INBOX', 999, 1), o), 'stale_id', detail, `${o.mode} with a changed UIDVALIDITY`);
        eq(verbs(w), ['EXAMINE'], `${o.mode}: nothing fetched`);
      }
    }),
    def('mail.fetch.original', async () => {
      const { c, w } = open(t);
      const m = inboxMessage(4);
      eq(await fetched(c, msgLocal('INBOX', UV.inbox, 4), { mode: 'original', field: 'replyToId' }, 'fetchMessage original'),
        { mode: 'original', bytes: enc(m.raw), sizeBytes: enc(m.raw).byteLength }, 'the original');
      eq(sent(w, 'UID FETCH').map((x) => x.args), ['4 (UID RFC822.SIZE)', '4 (UID BODY.PEEK[])'], 'size and body only');
      await rejects(c.fetchMessage(msgLocal('INBOX', UV.inbox, 99), { mode: 'original', field: 'forwardId' }), 'not_found', { field: 'forwardId' }, 'an absent original');
    }),
    def('mail.fetch.attachment', async () => {
      const { c, w } = open(t, { setup: withLarge });
      const m = inboxMessage(3);
      eq(await fetched(c, msgLocal('INBOX', UV.inbox, 3), { mode: 'attachment' }, 'attachment'),
        { mode: 'attachment', bytes: enc(m.raw), sizeBytes: enc(m.raw).byteLength }, 'the message for its attachment');
      await rejects(c.fetchMessage(msgLocal('INBOX', UV.inbox, 20), { mode: 'attachment' }), 'too_large', { limit: FULL_PARSE_MAX }, 'above 4 MiB');
      const edge = await fetched(c, msgLocal('INBOX', UV.inbox, 21), { mode: 'attachment' }, 'attachment at 4 MiB');
      eq(edge.sizeBytes, FULL_PARSE_MAX, 'sizeBytes at 4 MiB');
      eq(sent(w, 'UID FETCH').map((x) => x.args), [
        '3 (UID RFC822.SIZE)', '3 (UID BODY.PEEK[])', '20 (UID RFC822.SIZE)', '21 (UID RFC822.SIZE)', '21 (UID BODY.PEEK[])',
      ], 'size FETCH, then the body only when at most 4 MiB');
    }),
  ];
}

function updateCases(t: Target): ConformanceCase[] {
  const inbox = (uid: number, uv: number = UV.inbox, spelled = 'INBOX'): LocalId => msgLocal(spelled, uv, uid);
  const toArchive: MailChange = { moveTo: { local: boxLocal('Archive') } };
  return [
    def('mail.update.flags', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const ids = [inbox(1), inbox(2)];
      const out = await updated(c, ids, { markRead: true, flagged: false }, undefined, 'update flags');
      eq(ids.map((id) => resultOf(out, id, 'flags')), ids.map((id) => ({ local: id, ok: true, newLocal: null, error: null })), 'the results');
      eq(out.firstFatal, null, 'firstFatal');
      eq(verbs(w), ['SELECT', 'UID FETCH', 'UID STORE', 'UID STORE'], 'commands');
      eq(sent(w, 'UID STORE').map((x) => x.args), ['1:2 +FLAGS.SILENT (\\Seen)', '1:2 -FLAGS.SILENT (\\Flagged)'], 'the STOREs');
      eq(w.messages('INBOX')?.slice(0, 2).map((m) => m.flags), [['\\Seen'], ['\\Seen']], 'the flags now');
    }),
    def('mail.update.store-order', async () => {
      const { c, w } = open(t, { mode: 'write' });
      await updated(c, [inbox(2)], { markRead: true, flagged: true }, undefined, 'set both');
      await updated(c, [inbox(2)], { markRead: false, flagged: true }, undefined, 'unread, flagged');
      await updated(c, [inbox(2)], { markRead: false, flagged: false }, undefined, 'clear both');
      eq(sent(w, 'UID STORE').map((x) => x.args), [
        '2 +FLAGS.SILENT (\\Seen \\Flagged)', '2 +FLAGS.SILENT (\\Flagged)', '2 -FLAGS.SILENT (\\Seen)', '2 -FLAGS.SILENT (\\Seen \\Flagged)',
      ], 'STORE + before STORE -, \\Seen before \\Flagged');
    }),
    def('mail.update.group-order', async () => {
      const { c, w } = open(t, { mode: 'write' });
      // First appearance: INBOX, Archive, inbox (neither alphabetical nor reverse-alphabetical).
      const ids = [inbox(3), msgLocal('Archive', UV.archive, 1), inbox(4, UV.inbox, 'inbox'), msgLocal('Archive', UV.archive, 2), inbox(5)];
      const out = await updated(c, ids, { flagged: true }, undefined, 'update across groups');
      eq(verdicts(out, ids), ids.map(() => [true, null]), 'every id updated');
      eq(sent(w, 'SELECT').map((x) => x.mailbox), ['INBOX', 'Archive', 'INBOX'], 'one SELECT per group, in order of first appearance');
      eq(sent(w, 'UID STORE').map((x) => x.args), ['3,5 +FLAGS.SILENT (\\Flagged)', '1:2 +FLAGS.SILENT (\\Flagged)', '4 +FLAGS.SILENT (\\Flagged)'],
        'the groups as spelled ("INBOX" and "inbox" apart)');
    }),
    def('mail.update.move', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.setCapabilities(MOVE_CAPS) });
      const ids = [inbox(1), inbox(2)];
      const out = await updated(c, ids, toArchive, undefined, 'move to Archive');
      eq(moves(out, ids), [[true, msgLocal('Archive', UV.archive, 3)], [true, msgLocal('Archive', UV.archive, 4)]], 'newLocal from COPYUID');
      eq(verbs(w), ['SELECT', 'UID FETCH', 'UID MOVE'], 'commands');
      eq(sent(w, 'UID MOVE')[0]?.mailbox, 'Archive', 'the destination');
      eq(w.messages('INBOX')?.map((m) => m.uid), [3, 4, 5, 6, 7], 'left the INBOX');
    }),
    def('mail.update.copy-fallback', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const ids = [inbox(6), inbox(7)];
      const out = await updated(c, ids, { markRead: true, moveTo: { local: boxLocal('Archive') } }, undefined, 'move without MOVE');
      eq(moves(out, ids), [[true, msgLocal('Archive', UV.archive, 3)], [true, msgLocal('Archive', UV.archive, 4)]], 'newLocal from COPYUID');
      eq(verbs(w), ['SELECT', 'UID FETCH', 'UID STORE', 'UID COPY', 'UID STORE', 'UID EXPUNGE'], 'commands');
      eq(w.messages('Archive')?.map((m) => m.uid), [1, 2, 3, 4], 'arrived in Archive');
    }),
    def('mail.update.copyuid-missing', async () => {
      const { c } = open(t, { mode: 'write', setup: (world) => world.copyUid('full', [2]) });
      const out = await updated(c, [inbox(1), inbox(2)], toArchive, undefined, 'move with a partial COPYUID');
      eq(resultOf(out, inbox(1), 'uid 1'), { local: inbox(1), ok: true, newLocal: msgLocal('Archive', UV.archive, 3), error: null }, 'the copied id');
      eq(resultOf(out, inbox(2), 'uid 2'), { local: inbox(2), ok: false, newLocal: null, error: 'not_found' }, 'the id missing from COPYUID');
      eq(out.firstFatal, null, 'firstFatal');
    }),
    def('mail.update.no-copyuid', async () => {
      const { c } = open(t, { mode: 'write', setup: (world) => world.copyUid('none') });
      const ids = [inbox(1), inbox(2)];
      const out = await updated(c, ids, toArchive, undefined, 'move without COPYUID');
      eq(moves(out, ids), [[true, null], [true, null]], 'ok without newLocal');
    }),
    def('mail.update.same-mailbox', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const ids = [inbox(1, UV.inbox, 'inbox'), inbox(2)];
      const out = await updated(c, ids, { flagged: true, moveTo: { local: boxLocal('INBOX') } }, undefined, 'move into the same mailbox');
      eq(moves(out, ids), [[true, null], [true, null]], 'ok, not moved');
      eq(sent(w, 'UID MOVE').length + sent(w, 'UID COPY').length, 0, 'no MOVE or COPY');
      eq(w.messages('INBOX')?.length, 7, 'nothing left the INBOX');
    }),
    def('mail.update.destinations', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const destinations = Object.create(null) as Record<string, { local: LocalId } | null>;
      destinations[boxLocal('INBOX')] = { local: boxLocal('Archive') };
      destinations[boxLocal('Drafts')] = { local: boxLocal('Deleted Messages') };
      destinations[boxLocal('Deleted Messages')] = null;
      const ids = [inbox(1), msgLocal('Drafts', UV.drafts, 1), msgLocal('Deleted Messages', UV.trash, 1), inbox(2)];
      const out = await updated(c, ids, {}, { destinations }, 'update with per-source destinations');
      eq(moves(out, ids), [
        [true, msgLocal('Archive', UV.archive, 3)], [true, msgLocal('Deleted Messages', UV.trash, 2)], [true, null], [true, msgLocal('Archive', UV.archive, 4)],
      ], 'each group to its own destination; the group that stays has no newLocal');
      eq(sent(w, 'SELECT').map((x) => x.mailbox), ['INBOX', 'Drafts', 'Deleted Messages'], 'groups in order of first appearance');
      eq(sent(w, 'UID COPY').map((x) => x.mailbox), ['Archive', 'Deleted Messages'], 'one move per group with a destination');
      eq(sent(w, 'UID STORE').map((x) => x.args), ['1:2 +FLAGS.SILENT (\\Deleted)', '1 +FLAGS.SILENT (\\Deleted)'], 'no flag STORE without a flag change');
    }),
    def('mail.update.stale-and-absent', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const ids = [inbox(1), inbox(2, 999), inbox(77)];
      const out = await updated(c, ids, { markRead: true }, undefined, 'update with a stale and an absent id');
      eq(verdicts(out, ids), [[true, null], [false, 'stale_id'], [false, 'not_found']], 'the results');
      eq(sent(w, 'UID FETCH')[0]?.args.replace(/ \(.*/, ''), '1,77', 'the presence FETCH leaves the stale id out');
      eq(sent(w, 'UID STORE').map((x) => x.args), ['1 +FLAGS.SILENT (\\Seen)'], 'only the present id is stored');
      eq(out.firstFatal, null, 'firstFatal');
    }),
    def('mail.update.missing-mailbox', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.primeFolderCache() });
      const ids = [msgLocal('Gone', 77, 1), msgLocal('Gone', 77, 2), inbox(1)];
      const out = await updated(c, ids, { flagged: true }, undefined, 'update with a missing mailbox');
      eq(verdicts(out, ids), [[false, 'not_found'], [false, 'not_found'], [true, null]], 'the results');
      eq(out.firstFatal, null, 'firstFatal');
      check(!w.folderCacheHeld(), 'forgetFolders dropped the folder cache');
      const selects = w.timeline().map((x, i) => [x.verb, i] as const).filter(([v]) => v === 'SELECT').map(([, i]) => i);
      const del = firstAt(w, 'cache.delete');
      check(del > (selects[0] ?? Infinity) && del < (selects[1] ?? -1), 'forgetFolders runs after the failed group, before the next');
    }),
    def('mail.update.first-fatal', async () => {
      const { c } = open(t, { mode: 'write', setup: (world) => { world.failCommand('UID STORE', 'no', 'INBOX'); world.failCommand('SELECT', 'bad', 'Archive'); } });
      const ids = [inbox(1), msgLocal('Archive', UV.archive, 1), inbox(2)];
      const out = await updated(c, ids, { markRead: true }, undefined, 'update with two failing groups');
      eq(verdicts(out, ids), ids.map(() => [false, 'upstream_unavailable']), 'the results');
      eq(out.firstFatal, { code: 'upstream_unavailable', detail: { reason: 'store_rejected' } }, 'the FIRST fatal error');
    }),
    def('mail.update.broken-connection', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.dropAt('SELECT', 2) });
      const ids = [msgLocal('Archive', UV.archive, 1), inbox(1), msgLocal('Drafts', UV.drafts, 1)];
      const out = await updated(c, ids, { flagged: true }, undefined, 'update over a dropped connection');
      eq(verdicts(out, ids), [[true, null], [false, 'upstream_unavailable'], [false, 'upstream_unavailable']], 'the results');
      eq(out.firstFatal?.code, 'upstream_unavailable', 'firstFatal');
      eq(sent(w, 'SELECT').map((x) => x.mailbox), ['Archive', 'INBOX'], 'no command for the group after the break');
    }),
    def('mail.update.unlisted-destination', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const before = w.messages('INBOX');
      const ids = [inbox(1), inbox(2)];
      const out = await updated(c, ids, { moveTo: { local: boxLocal('Ghost') } }, undefined, 'move to an unlisted container');
      eq(verdicts(out, ids), [[false, 'not_found'], [false, 'not_found']], 'the results');
      eq(w.messages('INBOX'), before, 'nothing changed in the INBOX');
      eq(w.messages('Ghost'), null, 'no mailbox was created');
      eq(sent(w, 'UID EXPUNGE').length + sent(w, 'APPEND').length, 0, 'nothing removed or written');
    }),
    def('mail.update.read-call', async () => {
      const { c, w, unchecked } = open(t, { mode: 'read' });
      // As the category holds it: the core refuses a write method in a read call before the connector runs.
      if (typeof c.update === 'function') {
        await rejects(c.update.call(c, [inbox(1)], { markRead: true }, undefined), 'internal', { reason: 'read_session' }, 'update in a read call (checked)');
      }
      // Beneath that refusal, the connector itself (over the read call's handles) must refuse as well.
      const u = unchecked();
      const fn = u.update ?? fail('update is not implemented');
      let refused = false;
      try {
        const out = parsed(MailUpdateOutcomeDto, await fn.call(u, [inbox(1)], { markRead: true }, undefined), 'update in a read call');
        refused = out.firstFatal?.code === 'internal' && out.firstFatal.detail.reason === 'read_session' && out.results.every((r) => !r.ok);
      } catch (e) {
        refused = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'read_session';
        if (!refused) fail(`update in a read call threw ${describeThrown(e)}`);
      }
      check(refused, 'update in a read call is refused internal{read_session}');
      if (typeof c.saveDraft === 'function') {
        await rejects(c.saveDraft.call(c, composed('draft'), intoDrafts()), 'internal', { reason: 'read_session' }, 'saveDraft in a read call (checked)');
      }
      const draft = u.saveDraft;
      if (typeof draft === 'function') {
        await rejects(draft.call(u, composed('draft'), intoDrafts()), 'internal', { reason: 'read_session' }, 'saveDraft in a read call');
      }
      eq(sent(w, 'SELECT').length + sent(w, 'UID STORE').length + sent(w, 'APPEND').length, 0, 'no SELECT, STORE or APPEND reached the server');
    }, { sec: 'SEC-100' }),
    def('mail.update.no-retry', async () => {
      const a = open(t, { mode: 'write', setup: (world) => world.failCommand('UID COPY', 'no') });
      const out = await updated(a.c, [inbox(1)], toArchive, undefined, 'a refused COPY');
      eq([resultOf(out, inbox(1), 'uid 1').error, out.firstFatal], ['upstream_unavailable', { code: 'upstream_unavailable', detail: { reason: 'copy_rejected' } }], 'the refusal');
      eq(sent(a.w, 'UID COPY').length, 1, 'the COPY is sent once');
      const b = open(t, { mode: 'write', setup: (world) => world.dropAt('UID STORE', 1) });
      const ids = [inbox(1), inbox(2)];
      const out2 = await updated(b.c, ids, { markRead: true }, undefined, 'a STORE whose answer is lost');
      eq(verdicts(out2, ids), [[false, 'outcome_unknown'], [false, 'outcome_unknown']], 'the outcome is unknown');
      eq([sent(b.w, 'UID STORE').length, sent(b.w, 'AUTHENTICATE').length], [1, 1], 'one STORE, one login');
    }),
    def('mail.update.stable-ids', async () => {
      const { c } = open(t, { mode: 'write' });
      const out = await updated(c, [inbox(1)], toArchive, undefined, 'a move with stable ids');
      eq(resultOf(out, inbox(1), 'uid 1').newLocal, null, 'newLocal');
    }, { needs: 'mail.ids.stable' }),
    def('mail.update.no-own-limits', async () => {
      const { c, w } = open(t, {
        mode: 'write',
        setup: (world) => { for (let u = 8; u <= 50; u++) world.addMessage('INBOX', seedMessage(u, [], `Bulk ${u}`)); },
      });
      const ids: LocalId[] = [];
      for (let u = 1; u <= 50; u++) ids.push(inbox(u));
      const out = await updated(c, ids, { markRead: true }, undefined, 'update of 50 ids');
      eq(out.results.filter((r) => r.ok).length, 50, 'all 50 updated');
      eq(sent(w, 'UID STORE').map((x) => x.args), ['1:50 +FLAGS.SILENT (\\Seen)'], 'one STORE for the group');
    }),
  ];
}

function appendCases(t: Target): ConformanceCase[] {
  const draftFn = (c: MailConnector): NonNullable<MailConnector['saveDraft']> => c.saveDraft ?? fail('the connector has no saveDraft');
  return [
    def('mail.append.draft', async () => {
      const { c, w } = open(t, { mode: 'write' });
      const m = composed('draft');
      eq(parsed(MailAppendedDto, await draftFn(c).call(c, m, intoDrafts()), 'saveDraft'), { local: msgLocal('Drafts', UV.drafts, 2) }, 'the appended local');
      eq(sent(w, 'APPEND').map((x) => [x.mailbox, x.args]), [['Drafts', `(\\Seen \\Draft) {${m.bytes.byteLength}}`]], 'the APPEND');
      const stored = w.messages('Drafts')?.find((x) => x.uid === 2);
      eq([stored?.raw, stored?.flags], [new TextDecoder().decode(m.bytes), ['\\Seen', '\\Draft']], 'the stored draft');
    }, { needs: 'mail.draft' }),
    def('mail.append.draft-no-appenduid', async () => {
      const { c } = open(t, { mode: 'write', setup: (world) => world.appendUid(false) });
      eq(parsed(MailAppendedDto, await draftFn(c).call(c, composed('draft'), intoDrafts()), 'saveDraft'), { local: null }, 'no APPENDUID');
    }, { needs: 'mail.draft' }),
    def('mail.append.draft-not-found', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => { world.primeFolderCache(); world.removeMailbox('Drafts'); } });
      await rejects(draftFn(c).call(c, composed('draft'), intoDrafts()), 'not_found', null, 'saveDraft into a vanished Drafts');
      check(!w.folderCacheHeld(), 'forgetFolders dropped the folder cache');
      eq(sent(w, 'APPEND').length, 1, 'one APPEND');
    }, { needs: 'mail.draft' }),
    def('mail.append.draft-other-error', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => { world.primeFolderCache(); world.failCommand('APPEND', 'bad'); } });
      await rejects(draftFn(c).call(c, composed('draft'), intoDrafts()), 'upstream_unavailable', { reason: 'append_rejected' }, 'a refused APPEND');
      check(w.folderCacheHeld(), 'no forgetFolders');
    }, { needs: 'mail.draft' }),
    def('mail.append.sent-copy', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.primeFolderCache() });
      const fn = c.saveSentCopy ?? fail('the connector has no saveSentCopy');
      const m = composed('send');
      const intoSent = { container: { local: boxLocal('Sent Messages') } };
      eq(parsed(MailAppendedDto, await fn.call(c, m, intoSent), 'saveSentCopy'), { local: msgLocal('Sent Messages', UV.sent, 2) }, 'the appended local');
      eq(sent(w, 'APPEND').map((x) => [x.mailbox, x.args]), [['Sent Messages', `(\\Seen) {${m.bytes.byteLength}}`]], 'APPEND with \\Seen only');
      w.removeMailbox('Sent Messages');
      await rejects(fn.call(c, m, intoSent), 'not_found', null, 'saveSentCopy into a vanished Sent');
      check(w.folderCacheHeld(), 'no forgetFolders for a Sent copy');
    }, { needs: 'mail.sentCopy.client' }),
    def('mail.append.sent-copy-iff-client', async () => {
      const { c } = open(t);
      const client = t.manifest.decl.sentCopy === 'client';
      eq(typeof c.saveSentCopy === 'function', client, `saveSentCopy present (sentCopy ${String(t.manifest.decl.sentCopy)})`);
    }),
  ];
}

function generalCases(t: Target): ConformanceCase[] {
  return [
    def('mail.no-untrusted-text', async () => {
      const { c, w } = open(t, { mode: 'write' });
      await c.listContainers({ counts: true });
      await c.resolveContainer({ ref: 'inbox', field: 'folder' });
      await c.search(query('INBOX', { includeSnippets: true }), { limit: 3, position: null });
      await c.fetchMessage(msgLocal('INBOX', UV.inbox, 1), { mode: 'get' });
      if (typeof c.update === 'function') await c.update.call(c, [msgLocal('INBOX', UV.inbox, 1)], { flagged: true }, undefined);
      if (typeof c.saveDraft === 'function') await c.saveDraft.call(c, composed('draft'), intoDrafts());
      // What the connector itself returned (the checked connector hands on a parsed copy, plain whatever it got).
      const schemas: Readonly<Record<string, Parser<unknown>>> = {
        listContainers: MailContainerListDto, resolveContainer: MailContainerDto, search: MailSearchPageDto, fetchMessage: MailFetchedDto,
        update: MailUpdateOutcomeDto, saveDraft: MailAppendedDto,
      };
      const answers = w.connectorAnswers();
      eq(answers.map((a) => a.method), ['listContainers', 'resolveContainer', 'search', 'fetchMessage',
        ...(typeof c.update === 'function' ? ['update'] : []), ...(typeof c.saveDraft === 'function' ? ['saveDraft'] : [])], 'the answers observed');
      for (const a of answers) {
        check(!a.threw, `${a.method}: threw ${describeThrown(a.value)}`);
        const bad = notPlain(a.value, a.method);
        check(bad === null, `${a.method}: not plain data (${bad ?? ''})`);
        parsed(schemas[a.method] ?? fail(`no schema for ${a.method}`), a.value, a.method);
      }
    }),
    def('mail.canary', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.primeFolderCache() });
      const errors: unknown[] = [];
      const attempt = async (p: Promise<unknown>): Promise<void> => {
        try {
          await p;
        } catch (e) {
          errors.push(e);
        }
      };
      // The canary data must really pass through the connector: these succeed and carry it.
      const listed = await listing(c, { counts: true }, 'listContainers({counts:true})');
      check(listed.some((x) => x.fullName === CANARY_FOLDER), 'the canary folder is listed');
      const found = await searchPage(c, query(CANARY_FOLDER, { includeSnippets: true }), { limit: 5, position: null }, 'search of the canary folder');
      eq(found.items.length, 1, 'the canary message is found');
      await fetched(c, msgLocal(CANARY_FOLDER, UV.canary, 1), { mode: 'get' }, 'get of the canary message');
      // Then every error path, with canaries in the arguments as well.
      await attempt(c.resolveContainer({ ref: CANARY_FOLDER, field: 'folder' }));
      await attempt(c.resolveContainer({ ref: `${CANARY_FOLDER}x`, field: 'moveTo' }));
      await attempt(c.resolveContainer({ local: boxLocal(`${CANARY_FOLDER}y`) }));
      await attempt(c.search(query(CANARY_FOLDER, { includeSnippets: true, subject: CANARY_SUBJECT }), { limit: 5, position: null }));
      await attempt(c.search(query('INBOX', { includeSnippets: true, text: CANARY_BODY }), { limit: 5, position: null }));
      await attempt(c.search(query(`${CANARY_FOLDER}z`), { limit: 5, position: null }));
      await attempt(c.search(query(CANARY_FOLDER), { limit: 5, position: { f: CANARY_FOLDER, uv: 999, u: 3 } }));
      const modes: readonly MailFetchOptions[] = [{ mode: 'get' }, { mode: 'attachment' }, { mode: 'original', field: 'replyToId' }];
      for (const o of modes) {
        await attempt(c.fetchMessage(msgLocal(CANARY_FOLDER, UV.canary, 1), o));
        await attempt(c.fetchMessage(msgLocal(`${CANARY_FOLDER}q`, 5, 1), o));
      }
      if (typeof c.update === 'function') {
        await attempt(c.update.call(c, [msgLocal(CANARY_FOLDER, UV.canary, 1), msgLocal(`${CANARY_FOLDER}q`, 5, 1)],
          { flagged: true, moveTo: { local: boxLocal(`${CANARY_FOLDER}w`) } }, undefined));
      }
      const canaries = w.canaries();
      check(canaries.length > 0, 'the world plants canary strings');
      noCanary(w.logLines(), canaries, 'a log line');
      noCanary(w.connectorLogAttempts(), canaries, 'an attempted connector log event');
      noCanary(w.consoleLines(), canaries, 'a console line');
      // The errors as the category receives them, and as the connector itself threw them (the sanitizer rebuilds or
      // replaces a connector's error, so only the raw one shows what the connector put in it).
      const raw = w.connectorAnswers().filter((a) => a.threw).map((a) => a.value);
      const text = (e: unknown): string => (e instanceof Error ? `${e.name} ${e.message} ${show(e instanceof BridgeError ? e.detail : null)}` : String(e));
      noCanary(errors.map(text), canaries, 'a thrown error');
      noCanary(raw.map(text), canaries, 'an error the connector threw');
      check(errors.length >= 6, `the error paths were exercised (${errors.length} errors)`);
    }),
    def('mail.arguments-read-only', async () => {
      const { c } = open(t, { mode: 'write' });
      const ids = [msgLocal('INBOX', UV.inbox, 2), msgLocal('INBOX', UV.inbox, 1), msgLocal('Archive', UV.archive, 1)];
      await listing(c, { fresh: true, counts: true }, 'listContainers({fresh, counts})');
      await resolved(c, { ref: 'Archive', field: 'moveTo' }, 'resolveContainer({ref, field})');
      await resolved(c, { local: boxLocal('INBOX') }, 'resolveContainer({local})');
      await searchPage(c, query('INBOX', { from: 'alice', includeSnippets: true }), { limit: 2, position: null }, 'search');
      await fetched(c, msgLocal('INBOX', UV.inbox, 1), { mode: 'get' }, 'fetchMessage');
      const out = await updated(c, ids, { flagged: true }, undefined, 'update of three ids in two mailboxes');
      eq(verdicts(out, ids), ids.map(() => [true, null]), 'every id updated');
      const destinations = Object.create(null) as Record<string, { local: LocalId } | null>;
      destinations[boxLocal('Archive')] = null;
      await updated(c, [msgLocal('Archive', UV.archive, 2), msgLocal('Archive', UV.archive, 1)], { markRead: true }, { destinations }, 'update with destinations');
      if (typeof c.saveDraft === 'function') parsed(MailAppendedDto, await c.saveDraft.call(c, composed('draft'), intoDrafts()), 'saveDraft');
    }),
    def('mail.read-methods-read-sessions', async () => {
      const { c, w } = open(t, { mode: 'write' });
      await listing(c, { counts: true }, 'listContainers in a write call');
      await resolved(c, { role: 'drafts' }, 'resolveContainer({role}) in a write call');
      await resolved(c, { ref: 'Archive', field: 'moveTo' }, 'resolveContainer({ref}) in a write call');
      await resolved(c, { local: boxLocal('Notes') }, 'resolveContainer({local}) in a write call');
      await searchPage(c, query('INBOX'), { limit: 3, position: null }, 'search in a write call');
      await fetched(c, msgLocal('INBOX', UV.inbox, 1), { mode: 'get' }, 'fetchMessage get in a write call');
      await fetched(c, msgLocal('INBOX', UV.inbox, 1), { mode: 'original', field: 'replyToId' }, 'fetchMessage original in a write call');
      eq(sent(w, 'SELECT').length + sent(w, 'UID STORE').length + sent(w, 'APPEND').length, 0, 'no SELECT, STORE or APPEND');
    }),
    def('mail.deadline-passed', async () => {
      const { c, w } = open(t);
      w.advance(w.deadline() - w.now() + 1);
      await rejects(c.listContainers({ counts: true }), 'upstream_unavailable', null, 'listContainers after the deadline');
      await rejects(c.search(query('INBOX'), { limit: 3, position: null }), 'upstream_unavailable', null, 'search after the deadline');
      eq(w.commands().length, 0, 'no command reached the server');
    }),
  ];
}

/** The mail suite (C§15): every case above, each over the fresh ICLOUD_MAIL_SEED world of its own handles. */
export const mailConformance: ConformanceSuite<MailConnector> = {
  category: 'mail',
  fixtures: ICLOUD_MAIL_SEED,
  cases: (t) => [...listingCases(t), ...resolveCases(t), ...searchCases(t), ...fetchCases(t), ...updateCases(t), ...appendCases(t), ...generalCases(t)],
};
