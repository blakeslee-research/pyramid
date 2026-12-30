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
//
// WORLDS (amendment A-M17). Every case names the world it needs (`ConformanceCase.world`): the 61 cases written against
// the IMAP world above are tagged 'imap' and are otherwise exactly as they were; the cases tagged 'http' are written
// against MailHttpWorld (scripted Graph and Gmail APIs behind the bearer transport, test/kit/fake-http.ts); the untagged
// cases (ids `mail.core.*`) state contracts every mail connector meets whatever its protocol, and are written against
// MailCoreWorld only, finding their containers and messages through the connector itself, so they run in both worlds.
// The runner picks the world from the declaration and does not register a case tagged for another world.
//
// THE MAIL FILTER'S CASES (the last group, in every world). `describe` is optional: its cases carry `optionalMethod`, and
// a runner skips them, saying so, for a connector without it. The `missing-answers` cases hold every connector to
// MAIL_MISSING_ANSWERS, the answers a filter gives for what it hides.
//
// THE HTTP WORLD'S WRITES (S2). The two REST connectors write: flags, moves, trash and archive (`update`), drafts (`saveDraft`),
// a Gmail reply's thread (`threadRef`) and the original of a reply or forward (`fetchMessage` mode original). Their cases
// (ids `mail.http.update-*`, `save-draft*`, `thread-ref`, `original`, `write-*`) run in WRITE-mode handles over the scripted
// providers' STATEFUL mailboxes (test/kit/fake-http.ts): a case asserts the exact write requests (route, method, body kind,
// body) AND the state the provider holds afterwards. A draft route accepts only bytes the case registered as composed
// (`MailHttpWorld.composeDraft`, what ctx.compose records) and a Gmail thread id only after the connector's own threadRef
// returned it, as in the core's call state. Sends are not here: a send is the core's recipe, never a connector method.
import { BridgeError } from '../../core/errors';
import type { ComposedMessage, ConformanceCase, ConformanceSuite, ConformanceTarget, LocalId } from '../../gateway/contract';
import { linkedStatusError } from '../../gateway/kit';
import { packMailboxLocal, packMessageLocal } from '../../protocols/imap/local-id';
import {
  MAIL_ERROR_FIELDS, MailAppendedDto, MailContainerDto, MailContainerListDto, MailDescribeDto, MailFetchedDto, MailSearchPageDto,
  MailUpdateOutcomeDto,
  type MailChange, type MailConnector, type MailContainerRef, type MailDescribeOptions, type MailEnvelopeDto, type MailFetchOptions,
  type MailPageRequest, type MailQuery, type MailUpdateOptions,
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
// The neutral seed and the world every mail connector's handles serve (A-M17)

/** The mail roles a neutral seed gives containers. */
export type MailCoreRole = 'inbox' | 'sent' | 'drafts' | 'trash' | 'junk' | 'archive';
/** One container of a neutral world, in listing order. Graph: a folder (`parent`: its parent folder's id). Gmail: a label
 *  (`parent` null: labels are flat, a '/' in the name is part of it); `system` marks a system label. */
export type MailCoreContainerSeed = {
  readonly id: string;
  readonly name: string;
  readonly parent: string | null;
  readonly role: MailCoreRole | null;
  readonly system: boolean;
};
/** One attachment a provider lists for a message (Graph's attachment list of the large path). */
export type MailCoreAttachmentSeed = { readonly name: string; readonly contentType: string; readonly size: number; readonly inline: boolean };
/** One message of a neutral world: the provider's id, its container's id, the MIME text (CRLF line ends), its flags, the
 *  received time (ISO), the size the provider reports (null: the byte length of `raw`), the provider's preview text and
 *  the attachments it lists. */
export type MailCoreMessageSeed = {
  readonly id: string;
  readonly container: string;
  readonly raw: string;
  readonly seen: boolean;
  readonly flagged: boolean;
  readonly draft: boolean;
  readonly receivedAt: string;
  readonly size: number | null;
  readonly snippet: string;
  readonly attachments: readonly MailCoreAttachmentSeed[];
};
/** A neutral world: containers, messages and the canary strings planted in them. */
export type MailWorldSeedCore = {
  readonly containers: readonly MailCoreContainerSeed[];
  readonly messages: readonly MailCoreMessageSeed[];
  readonly canaries: readonly string[];
};

/** What a world-agnostic case may use: the world of any mail connector's handles, whatever the protocol. */
export interface MailCoreWorld {
  canaries(): readonly string[];
  logLines(): readonly string[];
  connectorLogAttempts(): readonly string[];
  consoleLines(): readonly string[];
  connectorAnswers(): readonly MailConnectorAnswer[];
  now(): number;
  advance(ms: number): void;
  deadline(): number;
  /** Requests (HTTP) or commands (IMAP, login and logout included) the upstream received in this call. */
  upstreamRequests(): number;
  /** Of those, the ones that write (IMAP: SELECT, STORE, COPY, MOVE, EXPUNGE, APPEND; HTTP: any method but GET). */
  writeRequests(): number;
  /** Of those, the ones that read a message's body (IMAP: a UID FETCH of BODY.PEEK[]; Graph: /$value, the full JSON form
   *  or the attachment list; Gmail: format=raw or format=full). */
  bodyRequests(): number;
  /** How many messages the inbox holds. */
  inboxCount(): number;
  /** Adds to the inbox a message the provider reports above 4 MiB; returns its message local. */
  plantLargeMessage(): LocalId;
}
const CORE_WORLD_METHODS = [
  'canaries', 'logLines', 'connectorLogAttempts', 'consoleLines', 'connectorAnswers', 'now', 'advance', 'deadline', 'upstreamRequests',
  'writeRequests', 'bodyRequests', 'inboxCount', 'plantLargeMessage',
] as const;

/** The world of a case's handles as a core world; throws when the kit supplied none. */
export function mailCoreWorld(world: unknown): MailCoreWorld {
  if (typeof world !== 'object' || world === null) throw new Error('the conformance kit supplied no mail world (h.world)');
  for (const k of CORE_WORLD_METHODS) {
    if (typeof (world as Record<string, unknown>)[k] !== 'function') throw new Error(`the conformance kit's world has no ${k}()`);
  }
  return world as MailCoreWorld;
}

/** One request the scripted provider received (after the real checker and handle let it through). */
export interface MailHttpRequestRecord {
  /** The declared route the request's path belongs to (the server's own classification), or null for none. */
  readonly route: string | null;
  /** The target exactly as the transport received it (path and query). */
  readonly path: string;
  readonly maxBytes: number;
  readonly timeoutMs: number;
  /** S2, a WRITE request only (a GET's record has exactly the four fields above): the method, the body as UTF-8 text ('' for
   *  an empty-bodied route) and the body kind the handle declared (`json`, `mime-base64`, `empty`). */
  readonly method?: 'POST' | 'PATCH';
  readonly body?: string;
  readonly bodyType?: string;
}
/** A message as the scripted provider holds it now: its container (Graph: the folder id; Gmail: the first label id), the label
 *  ids (Gmail; Graph: just the folder), and its read, flagged and draft state. */
export interface MailHttpMessageState {
  readonly id: string;
  readonly container: string;
  readonly labels: readonly string[];
  readonly seen: boolean;
  readonly flagged: boolean;
  readonly draft: boolean;
}
/** The forms of a next link (Graph folder listings) or page token (Gmail) the scripted provider can hand out. */
export type MailNextLinkForm = 'canonical' | 'other-host' | 'other-path' | 'absolute' | 'http' | 'unparsable' | 'no-token';

/** What an HTTP-world case may use: the core world plus the scripted provider's recorder and switches. */
export interface MailHttpWorld extends MailCoreWorld {
  provider(): 'graph' | 'gmail';
  /** Every request the provider received, in order. */
  requests(): readonly MailHttpRequestRecord[];
  /** The `occurrence`-th (1-based) request of `route`, or every one, answers `status` (with that Retry-After value). */
  statusAt(route: string, occurrence: number | 'every', status: number, retryAfter?: string): void;
  /** ... answers 200 with a body that is not JSON. */
  malformedAt(route: string, occurrence: number | 'every'): void;
  /** ... is refused by the egress as larger than the route's limit (too_large{<provider>_response}). */
  oversizedAt(route: string, occurrence: number | 'every'): void;
  /** ... answers after the clock advanced by `ms` (past its timeout: the egress's upstream_unavailable{timeout}). */
  slowAt(route: string, occurrence: number, ms: number): void;
  /** ... answers a redirect to `location` (the egress refuses it: upstream_unavailable{redirect_rejected}). */
  redirectAt(route: string, occurrence: number, location: string): void;
  /** Every answer of `route` ('*': every route) carries this response header. */
  headerAt(route: string, name: string, value: string): void;
  /** At most `n` entries per page on `route` (Graph folder listings, message lists; Gmail message lists). */
  pageSize(route: string, n: number): void;
  /** The form of the next links (Graph folder listings) or page tokens (Gmail message lists) handed out. */
  nextLink(form: MailNextLinkForm): void;
  /** Gmail's raw form: unpadded base64url (default), padded, or not base64url at all. No effect on Graph. */
  rawEncoding(form: 'unpadded' | 'padded' | 'malformed'): void;
  /** Every value the transport threw (as the vault and egress throw them), in order. */
  raisedBelow(): readonly unknown[];
  /** The names of the response headers the handle handed the connector, lowercase, in order. */
  responseHeadersSeen(): readonly string[];
  /** The most requests the provider was answering at once. */
  maxInFlight(): number;
  /** The access token the transport attaches (planted in response headers by `headerAt`; also a canary). */
  token(): string;
  // ---- S2, the writes ----
  /**
   * What ctx.compose records for a DRAFT-mode message: registers `raw` (CRLF MIME text) in the call's state, so the draft
   * inspectors accept exactly those bytes (and no other), and returns the composed message a case hands to saveDraft. The
   * call state exists in a write call only. A case that wants a draft the core did NOT compose builds the message itself.
   */
  composeDraft(raw: string): ComposedMessage;
  /** A Graph move answers under a NEW message id (as Graph does without immutable ids) instead of the same one. */
  moveIssuesNewIds(): void;
  /** The container holding `role` is gone from the world (Graph: a mailbox without the Archive folder). */
  dropRole(role: MailCoreRole): void;
  /** A message as the provider holds it now; null when it has none under that id. */
  messageState(id: string): MailHttpMessageState | null;
  /** Every draft the provider created from a draft-create request: its message id, its MIME text and its thread (Gmail). */
  createdDrafts(): readonly { readonly id: string; readonly raw: string; readonly threadId: string | null }[];
}
const HTTP_WORLD_METHODS = [
  ...CORE_WORLD_METHODS, 'provider', 'requests', 'statusAt', 'malformedAt', 'oversizedAt', 'slowAt', 'redirectAt', 'headerAt', 'pageSize',
  'nextLink', 'rawEncoding', 'raisedBelow', 'responseHeadersSeen', 'maxInFlight', 'token',
  'composeDraft', 'moveIssuesNewIds', 'dropRole', 'messageState', 'createdDrafts',
] as const;

/** The world of a case's handles as an HTTP world; throws when the kit supplied none. */
export function mailHttpWorld(world: unknown): MailHttpWorld {
  if (typeof world !== 'object' || world === null) throw new Error('the conformance kit supplied no mail world (h.world)');
  for (const k of HTTP_WORLD_METHODS) {
    if (typeof (world as Record<string, unknown>)[k] !== 'function') throw new Error(`the conformance kit's world is not an HTTP world (no ${k}())`);
  }
  return world as MailHttpWorld;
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

// ---- The neutral fixture worlds of the HTTP connectors (Graph folders, Gmail labels) ----

/** A canary planted in every scripted error body, and one in a response header (the HTTP worlds' canaries). */
export const HTTP_ERROR_BODY_CANARY = 'zqERRORBODYcanary3K';
export const HTTP_HEADER_CANARY = 'zqHEADERcanary5P';

/** A linked message's MIME text (the header fields the Gmail metadata read asks for, in that order, then a body). */
function linkedRaw(n: number, subject: string, o: { readonly from?: string; readonly body?: string } = {}): string {
  return `From: ${o.from ?? 'Alice Example <alice@example.org>'}\r\nTo: owner@work.example\r\nSubject: ${subject}\r\n`
    + `Date: Tue, 0${n % 10} Nov 2026 09:00:00 +0000\r\nMessage-ID: <h${n}@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n`
    + `${o.body ?? `Body ${n} ${CANARY_BODY}`}\r\n`;
}
function linkedMessage(id: string, container: string, n: number, flags: { readonly seen?: boolean; readonly flagged?: boolean; readonly draft?: boolean },
  subject: string, o: { readonly from?: string; readonly body?: string } = {}): MailCoreMessageSeed {
  return {
    id, container, raw: linkedRaw(n, subject, o), seen: flags.seen === true, flagged: flags.flagged === true, draft: flags.draft === true,
    receivedAt: `2026-11-0${n % 10}T09:00:00Z`, size: null, snippet: `Preview ${n}`, attachments: [],
  };
}
/** The seven inbox messages of both HTTP worlds (the IMAP world's INBOX, message for message). */
function inboxMessages(id: (n: number) => string, inbox: string): MailCoreMessageSeed[] {
  return [
    linkedMessage(id(1), inbox, 1, { seen: true }, 'Lunch plans'),
    linkedMessage(id(2), inbox, 2, {}, `Invoice ${CANARY_SUBJECT}`, { from: `${CANARY_FROM} <billing@example.com>` }),
    linkedMessage(id(3), inbox, 3, { seen: true, flagged: true }, `Minutes ${CANARY_SUBJECT}`),
    linkedMessage(id(4), inbox, 4, { seen: true }, 'Re: Lunch plans'),
    linkedMessage(id(5), inbox, 5, {}, `Grumble ${CANARY_SUBJECT}`, { body: `${AERGER} ${CANARY_BODY}` }),
    linkedMessage(id(6), inbox, 6, { flagged: true }, `Report ${CANARY_SUBJECT}`),
    linkedMessage(id(7), inbox, 7, { draft: true }, `Latest ${CANARY_SUBJECT}`),
  ];
}
const coreContainer = (id: string, name: string, role: MailCoreRole | null, o: { readonly parent?: string; readonly system?: boolean } = {}): MailCoreContainerSeed =>
  ({ id, name, parent: o.parent ?? null, role, system: o.system === true });

/** Microsoft 365: the six role folders, a top-level folder with a nested non-ASCII child, a child of the Inbox and a
 *  canary-named folder; seven inbox messages (three pages of three). The folder moved into by the write cases has a
 *  digit in its id, as every real Graph id does: a destination of letters only is taken for a well-known name (S2,
 *  moveDestinationOf and the graph-move inspector). */
export const GRAPH_MAIL_SEED: MailWorldSeedCore = {
  canaries: [...MAIL_CANARIES, HTTP_ERROR_BODY_CANARY, HTTP_HEADER_CANARY],
  containers: [
    coreContainer('AQMkInboxFolderId', 'Inbox', 'inbox'), coreContainer('AQMkSentItems', 'Sent Items', 'sent'), coreContainer('AQMkDrafts', 'Drafts', 'drafts'),
    coreContainer('AQMkDeletedItems', 'Deleted Items', 'trash'), coreContainer('AQMkJunkEmail', 'Junk Email', 'junk'), coreContainer('AQMkArchive', 'Archive', 'archive'),
    coreContainer('AQMkProjects01', 'Projects', null), coreContainer('AQMkCanaryFolder', CANARY_FOLDER, null),
    coreContainer('AQMkClients', 'Clients', null, { parent: 'AQMkInboxFolderId' }), coreContainer('AQMkAerger', AERGER, null, { parent: 'AQMkProjects01' }),
  ],
  messages: [
    ...inboxMessages((n) => `AAMkMsg000${n}`, 'AQMkInboxFolderId'),
    linkedMessage('AAMkSent0001', 'AQMkSentItems', 8, { seen: true }, `Sent ${CANARY_SUBJECT}`),
    linkedMessage('AAMkHidden01', 'AQMkCanaryFolder', 9, {}, `Hidden ${CANARY_SUBJECT}`),
  ],
};

/** Gmail: the listed system labels, one unlisted system label, a user label with a '/' in its name, a non-ASCII and a
 *  canary-named label; seven inbox messages. */
export const GMAIL_MAIL_SEED: MailWorldSeedCore = {
  canaries: [...MAIL_CANARIES, HTTP_ERROR_BODY_CANARY, HTTP_HEADER_CANARY],
  containers: [
    coreContainer('INBOX', 'INBOX', 'inbox', { system: true }), coreContainer('SENT', 'SENT', 'sent', { system: true }), coreContainer('DRAFT', 'DRAFT', 'drafts', { system: true }),
    coreContainer('TRASH', 'TRASH', 'trash', { system: true }), coreContainer('SPAM', 'SPAM', 'junk', { system: true }), coreContainer('STARRED', 'STARRED', null, { system: true }),
    coreContainer('CATEGORY_UPDATES', 'CATEGORY_UPDATES', null, { system: true }), coreContainer('Label_7', 'Clients/Acme', null),
    coreContainer('Label_9', CANARY_FOLDER, null), coreContainer('Label_11', AERGER, null),
  ],
  messages: [
    ...inboxMessages((n) => `18c2f0a1b2c3d40${n}`, 'INBOX'),
    linkedMessage('18c2f0a1b2c3d408', 'SENT', 8, { seen: true }, `Sent ${CANARY_SUBJECT}`),
    linkedMessage('18c2f0a1b2c3d409', 'Label_9', 9, {}, `Hidden ${CANARY_SUBJECT}`),
  ],
};

/** The HTTP worlds' default fixtures, per provider (the suite's `fixtures` is the IMAP world's). */
export const MAIL_HTTP_FIXTURES: Readonly<Record<'graph' | 'gmail', MailWorldSeedCore>> = { graph: GRAPH_MAIL_SEED, gmail: GMAIL_MAIL_SEED };

/** The size a provider reports for a seeded message. */
export function coreMessageSize(m: MailCoreMessageSeed): number {
  return m.size ?? new TextEncoder().encode(m.raw).byteLength;
}
/** The label ids Gmail gives a seeded message: its container, UNREAD, STARRED, DRAFT as its flags say. */
export function gmailLabelIdsOf(m: MailCoreMessageSeed): string[] {
  return [m.container, ...(m.seen ? [] : ['UNREAD']), ...(m.flagged ? ['STARRED'] : []), ...(m.draft && m.container !== 'DRAFT' ? ['DRAFT'] : [])];
}
/** The header fields of a MIME text, in order (unfolded lines only: the fixtures fold none). */
export function coreHeaderFields(raw: string): { readonly name: string; readonly value: string }[] {
  const end = raw.indexOf('\r\n\r\n');
  const out: { name: string; value: string }[] = [];
  for (const line of raw.slice(0, end < 0 ? raw.length : end).split('\r\n')) {
    const i = line.indexOf(':');
    if (i > 0) out.push({ name: line.slice(0, i), value: line.slice(i + 1).trim() });
  }
  return out;
}
/** The body of a MIME text (everything after the header block). */
export function coreBody(raw: string): string {
  const end = raw.indexOf('\r\n\r\n');
  return end < 0 ? '' : raw.slice(end + 4);
}

// =====================================================================================================================
// What each connector answers for something that is not there. The owner's mail filter must answer a message or folder
// it hides exactly as a missing one, so these are the answers it has to give; the `missing-answers` cases below hold each
// connector to them.

/** One answer: the error code, its reason, and the input field it names ('input': the field of the call, a folder
 *  argument's or a reply's or forward's; a field name: that field; absent: none). */
export interface MailMissingAnswer {
  readonly code: 'not_found' | 'stale_id' | 'unsupported';
  readonly reason?: string;
  readonly field?: 'input' | 'replyToId';
}
/** One connector's answers. `null`: the connector has no such method, or (folderByLocal, IMAP) answers no error at all. */
export interface MailMissingAnswers {
  /** fetchMessage of a message that is not there, per mode. */
  readonly get: MailMissingAnswer;
  readonly attachment: MailMissingAnswer;
  readonly original: MailMissingAnswer;
  /** update's result code of a message that is not there (the call succeeds, one result per id). */
  readonly update: 'not_found';
  /** threadRef of a message that is not there. */
  readonly thread: MailMissingAnswer | null;
  /** IMAP ids only: the id's mailbox is gone, or its UIDVALIDITY changed. */
  readonly mailboxGone: MailMissingAnswer | null;
  readonly mailboxGoneOriginal: MailMissingAnswer | null;
  readonly stale: MailMissingAnswer | null;
  readonly staleOriginal: MailMissingAnswer | null;
  readonly updateStale: 'stale_id' | null;
  /** resolveContainer of a folder that is not there, per form of reference. */
  readonly folderByName: MailMissingAnswer;
  readonly folderByRole: MailMissingAnswer;
  readonly folderByLocal: MailMissingAnswer | null;
}

const NOT_FOUND: MailMissingAnswer = Object.freeze({ code: 'not_found' });
const NOT_FOUND_INPUT: MailMissingAnswer = Object.freeze({ code: 'not_found', field: 'input' });
const NO_ROLE_FOLDER: MailMissingAnswer = Object.freeze({ code: 'unsupported', reason: 'folder_role_missing' });
const IMAP_MISSING: MailMissingAnswers = Object.freeze({
  get: NOT_FOUND, attachment: NOT_FOUND, original: NOT_FOUND_INPUT, update: 'not_found', thread: null,
  mailboxGone: Object.freeze({ code: 'not_found', reason: 'mailbox' } as const), mailboxGoneOriginal: NOT_FOUND_INPUT,
  stale: Object.freeze({ code: 'stale_id' } as const), staleOriginal: Object.freeze({ code: 'stale_id', field: 'input' } as const),
  updateStale: 'stale_id', folderByName: NOT_FOUND_INPUT, folderByRole: NO_ROLE_FOLDER, folderByLocal: null,
});
const REST_MISSING = {
  get: NOT_FOUND, attachment: NOT_FOUND, original: NOT_FOUND_INPUT, update: 'not_found', mailboxGone: null, mailboxGoneOriginal: null,
  stale: null, staleOriginal: null, updateStale: null, folderByName: NOT_FOUND_INPUT, folderByRole: NO_ROLE_FOLDER,
  folderByLocal: NOT_FOUND,
} as const;

/** By connector id. Gmail resolves every role keyword without a request, so none of its role folders is ever missing:
 *  its folderByRole is the connector's answer for a role it has no label for, which is what a hidden one answers. A
 *  first move to a missing Archive folder is Graph's other special case (mail.http.update-archive-missing). */
export const MAIL_MISSING_ANSWERS: Readonly<Record<'icloud-mail' | 'imap' | 'graph-mail' | 'gmail-mail', MailMissingAnswers>> = Object.freeze({
  'icloud-mail': IMAP_MISSING,
  imap: IMAP_MISSING,
  'graph-mail': Object.freeze({ ...REST_MISSING, thread: null }),
  'gmail-mail': Object.freeze({ ...REST_MISSING, thread: Object.freeze({ code: 'not_found', field: 'replyToId' } as const) }),
});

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
  // ---- Every world (untagged): contracts every mail connector meets whatever its protocol ----
  'mail.core.plain-results': 'Whatever the protocol: listContainers, resolveContainer, search and fetchMessage return plain data (plain objects, arrays, strings, finite numbers, booleans, null, genuine Uint8Arrays) that the category\'s schema accepts, with no untrusted text or presentation, and the category receives only the schema\'s fresh parse output, never the connector\'s own object.',
  'mail.core.canary': 'Whatever the protocol: upstream data (container names, display names, subjects, bodies, error bodies, response headers, credentials) never reaches a log line, an attempted connector log event, the console, or an error the connector throws.',
  'mail.core.arguments-read-only': 'Whatever the protocol: no read method writes to what it is given (every argument arrives as a frozen copy, so a method that assigns to, sorts or pushes into an argument fails).',
  'mail.core.read-methods-no-writes': 'Whatever the protocol: listContainers, resolveContainer, search and fetchMessage send no write request, even in a call that may write.',
  'mail.core.deadline-passed': 'Whatever the protocol: once the handles\' deadline has passed no request reaches the upstream, and every method that needs one fails upstream_unavailable (listContainers; resolveContainer({role}), or else the search of the container it answered).',
  'mail.core.roles': 'Whatever the protocol: the listing holds exactly one container for each of the roles inbox, sent, drafts, trash and junk, and resolveContainer({role}) answers a container holding that role.',
  'mail.core.unknown-ref': 'Whatever the protocol: resolveContainer({ref, field}) of a name no container has is not_found{field}.',
  'mail.core.role-keyword': 'Whatever the protocol: resolveContainer({ref}) of the role keyword "inbox", in any case, answers the inbox (role inbox), with the same local for every spelling.',
  'mail.core.paging': 'Whatever the protocol: search resumes from `next`: three pages of at most three over the seven inbox messages yield every message exactly once, and the last page\'s next is null.',
  'mail.core.fetch-get': 'Whatever the protocol: fetchMessage(id, {mode:"get"}) of a small message answers its whole MIME text (IMAP: mode get; linked: mode linked in the raw form), header block and body.',
  'mail.core.attachment-too-large': 'Whatever the protocol: fetchMessage(id, {mode:"attachment"}) of a message above 4 MiB (4,194,304 bytes) is too_large{limit: 4194304}, and no message body is requested.',
  'mail.core.error-fields': 'Whatever the protocol: a connector naming a field its method may not name loses it (the core turns that error into the bare internal error), so the declaration\'s errorFields lists, for every method the connector implements (describe aside: it answers a missing message as an item and names no input field, so it needs no entry), the fields of MAIL_ERROR_FIELDS its errors may name; resolveContainer lists moveTo, and resolveContainer({ref, field:"moveTo"}) of a name no container has arrives as not_found{field:"moveTo"}.',
  // ---- The HTTP world (world 'http'): the linked connectors over the scripted Graph and Gmail APIs ----
  'mail.http.list': 'listContainers over the provider\'s container model: Graph, the folder tree breadth-first with "/"-joined paths, roles from the six well-known folders, counts from the listing, locals "id:<folder id>", the root listing and the six well-known reads issued first and in that order; Gmail, the labels without unlisted system labels, roles from the system label ids, counts from one label read per label in listing order, and "All Mail" (local "*", kind virtual) last.',
  'mail.http.resolve': 'resolveContainer: Graph, a role keyword reads its well-known folder (local "wk:<name>", counts null), a path is looked up exactly then case-insensitively in the folder tree, and a missing well-known folder (404, no status event) or path is not_found{field}; Gmail, a role keyword and "All Mail" resolve with no request, a label by name or id from the label list, and "archive" or an unknown name is not_found{field}.',
  'mail.http.search': 'search: one listing request on the declared route, then (Gmail) one metadata read per hit in hit order, never more requests in flight than the declaration\'s request ceiling (limits.concurrency); items newest first in the provider\'s form (Graph: decoded addresses and subject; Gmail: the header block), local = the provider\'s message id, containers = the searched container\'s local first (Graph: nothing else; Gmail: then every other label of the message), containerName = its full name; next null when nothing more matched.',
  'mail.http.paging-links': 'Every request stays on a declared route even when upstream data suggests another: a server-supplied next link is never followed as given; Graph rebuilds the next folder page on its own base from the link\'s $skiptoken, and a link it cannot take a token from (another host, http, unparsable, no token) ends that level with one `page` event and no further request; Gmail drops a page token outside the token pattern (next null).',
  'mail.http.get-raw': 'fetchMessage get of a message up to 4 MiB answers {mode:"linked", form:"raw", bytes: the MIME text, providerSize: the provider\'s size, summary: {containerName, receivedAt, flags}} (Graph: metadata, parent folder, /$value; Gmail: format=minimal, format=raw).',
  'mail.http.get-rebuilt': 'fetchMessage get of a message the provider reports above 4 MiB requests no raw form and answers {mode:"linked", form:"rebuilt"} from the structured JSON: headers within the rebuild keep-set, the body, the attachment list, providerSize the provider\'s size.',
  'mail.http.attachment': 'fetchMessage attachment answers {mode:"attachment", bytes: the MIME text, sizeBytes} (Graph: the provider\'s size, else the byte length; Gmail: the byte length).',
  'mail.http.no-token': 'No credential is ever visible to the connector: no authorization, www-authenticate, proxy-authenticate or set-cookie header reaches it, and the token planted in such headers is in no result, log line or error.',
  'mail.http.header-canary': 'Response headers never reach a log line, an attempted connector log event or an error: a canary in a response header stays out of all of them.',
  'mail.http.redirect': 'A redirect is not followed: the 3xx the egress refuses reaches the category as that very upstream_unavailable{redirect_rejected}, with no status event and no request to the redirect\'s target.',
  'mail.http.status-mapping': 'A non-2xx answer at a site that maps statuses is exactly linkedStatusError(provider, status, Retry-After) (401, 403, 404, 429 with and without Retry-After, 400, 500, 503), after exactly one `status` event naming the route and the status.',
  'mail.http.status-absent-sites': 'At the absent sites a 404 means nothing and writes no `status` event (Graph well-known folders; Gmail label counts and per-hit metadata); at the swallow sites the `status` event is written, then the error is swallowed (Graph parent folder 404: containerName null; Gmail format=raw 413: the rebuilt form).',
  'mail.http.malformed': 'Malformed provider JSON raises the provider\'s own malformed reason (Graph graph_malformed, Gmail gmail_malformed, also for a Gmail raw form that is not base64url), never the other provider\'s nor the kit\'s generic one, and no `status` event; a malformed well-known folder answer is no error; padded base64url is accepted.',
  'mail.http.oversized': 'An answer over the route\'s limit (refused by the egress) reaches the category as that very too_large{<provider>_response}; on the raw route it sends the message down the large path (the rebuilt form) instead.',
  'mail.http.slow-deadline': 'A slow answer counts against the deadline: an answer past its timeout is that very upstream_unavailable{timeout}, and after an answer that used up the call\'s time no further request is sent (upstream_unavailable{deadline}).',
  'mail.http.nothing-after-failure': 'A failed request rejects the method with the mapped error after its `status` event, and nothing is requested once the call has ended (no continuation sends a request after the failure settled).',
  'mail.http.update-flags': 'update of the read and flag state: Graph sends one PATCH per id, in order, of exactly {"isRead"?, "flag": {"flagStatus": "flagged"|"notFlagged"}} (route message-flags, body kind json) and nothing else; Gmail one modify per id with UNREAD and STARRED added or removed (route message-modify); each result is ok, newLocal null on Graph and the id itself on Gmail (ids never change), and the provider\'s state is what was asked for.',
  'mail.http.update-move': 'update with moveTo: Graph POSTs {"destinationId": the folder id} to the message\'s move route and newLocal is the id of the 201 answer (the same id under immutable ids, the new one otherwise, which the world then holds under that id only); Gmail adds the destination label and removes INBOX in one modify and newLocal is the id.',
  'mail.http.update-trash': 'update into the trash role: Graph moves to deleteditems; Gmail POSTs the trash route with an EMPTY body (route message-trash, body kind empty, no modify), and the message ends with TRASH and without INBOX. Nothing is ever deleted permanently.',
  'mail.http.update-archive': 'update into the archive role: Graph moves to the `archive` well-known folder; Gmail has no archive label (the archive container is virtual, resolved with no request) and removes INBOX in one modify.',
  'mail.http.update-archive-missing': 'A Graph mailbox with no Archive folder: resolveContainer({role:"archive"}) is unsupported{folder_role_missing} with no status event, and a move to `archive` the provider answers 404 for is that very unsupported{folder_role_missing}; Gmail has no such folder to miss, and the keyword "archive" as a ref is not_found{field}.',
  'mail.http.update-protected': 'Drafts and Sent are never a destination: update with a container holding the drafts or sent role is refused before any request (internal on Graph, unsupported{move_unavailable} on Gmail).',
  'mail.http.write-read-call': 'In a read call, update and saveDraft are refused (the core: internal{read_session}; beneath it the connector\'s own write is refused by the handle as production refuses it for a writable binding, internal{route_refused}) and no write request reaches the provider.',
  'mail.http.write-status-mapping': 'A non-2xx answer to a flag or label change is exactly linkedStatusError(provider, status, Retry-After) after exactly one `status` event naming the write route and the status, except 409 and 412, which are conflict, and 404, which fails that id as not_found; the first fatal error is thrown when no id succeeded.',
  'mail.http.update-partial': 'update stops at the first fatal failure: ids before it are ok, the failing id and every later one carry its code, no request is sent for a later id, and firstFatal names it.',
  'mail.http.save-draft': 'saveDraft sends the composed DRAFT-mode message and nothing else: Graph POSTs its bytes as standard base64 with padding (route draft-create, body kind mime-base64) and the result local is the created message id; Gmail POSTs {"message":{"raw": unpadded base64url}} and the local is the created draft\'s message id; the provider holds exactly the composed bytes as a draft.',
  'mail.http.save-draft-refused': 'saveDraft sends only what the call composed: a send-mode message, bytes the call never composed and bytes that differ in one byte from the composed ones are refused before any request (internal), and so is a Gmail thread id the connector\'s threadRef did not return in this call.',
  'mail.http.thread-ref': 'Gmail: threadRef(id) reads the message in its minimal form and answers its threadId (not_found{field:"replyToId"} after a `status` event when it is gone); a draft saved with that thread reference carries exactly that threadId; Graph has no threadRef (the MIME In-Reply-To and References headers carry the thread).',
  'mail.http.original': 'fetchMessage original answers {mode:"original", bytes: the whole MIME text, sizeBytes: its byte length} from the raw form alone (Graph: GET …/$value; Gmail: format=raw), for replyToId and forwardId alike; a message that is gone is not_found{field} naming the input it came from (after one `status` event), and one the egress refuses as too large is too_large{limit: 4194304}.',
  'mail.http.write-outcome-unknown': 'A failure that may follow a request the provider processed: a 5xx or a timeout on a non-idempotent POST (draft create; Graph move) is outcome_unknown after exactly ONE request (never retried; a Graph id after it fails upstream_unavailable without a request), while the idempotent writes (Graph PATCH, Gmail modify and trash) fail upstream_unavailable.',
  'mail.core.describe': 'Optional. describe answers one found item per id, in the order asked, each with the envelope a search lists for the same message, field for field (with and without snippets), from a container that names the folder searched; no id gives no item; it reads no body beyond the snippet\'s source and writes nothing.',
  'mail.describe.missing': 'Optional. IMAP describe: per mailbox and UIDVALIDITY of the ids, in order of first appearance, EXAMINE and the listing FETCH, read commands only; an absent UID is not_found, a changed UIDVALIDITY stale_id, a missing mailbox not_found{reason:"mailbox"} after forgetFolders, each as an item in the order asked, and the other ids are still found.',
  'mail.http.describe': 'Optional. HTTP describe: one GET per id on the declared route (Graph message-meta with the list\'s fields and parentFolderId; Gmail the metadata read of message), never more in flight than the declaration allows; a message that is gone is a not_found item with no status event; Graph\'s container is the parent folder, named when the call listed it, Gmail\'s containers are every label id; any other failure is thrown, never an item; a malformed id is internal before any request.',
  'mail.fetch.missing-answers': 'IMAP: what is not there is answered as MAIL_MISSING_ANSWERS says, for a message (absent, its mailbox gone, its UIDVALIDITY changed) in every mode and in update, and for a folder by name, role and local.',
  'mail.http.missing-answers': 'HTTP: what is not there is answered as MAIL_MISSING_ANSWERS says, for a message in every mode, in update and (Gmail) threadRef, and for a folder by name, role and local.',
} as const;
export type MailConformanceCaseId = keyof typeof MAIL_CONFORMANCE_CONTRACTS;

/** A suite case. `optionalMethod` marks one about a method a connector need not have: a runner skips it, saying so, for
 *  a connector without the method. */
export type MailConformanceCase = ConformanceCase & { readonly optionalMethod?: 'describe' };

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
/**
 * D6a: the declaration's per-method error fields (ConnectorManifestDecl.errorFields), checked for the methods the connector
 * implements (`methods`: the keys of the checked connector): the declaration has them; each implemented method has an
 * entry, an array of fields of `vocabulary`. Fails with the first problem; answers the entries by method.
 */
function declaredErrorFields(decl: unknown, methods: readonly string[], vocabulary: readonly string[]): Map<string, readonly string[]> {
  const spec: unknown = typeof decl === 'object' && decl !== null ? (decl as { readonly errorFields?: unknown }).errorFields : undefined;
  if (typeof spec !== 'object' || spec === null || Array.isArray(spec)) return fail('the declaration has no errorFields (the fields each method\'s errors may name)');
  const out = new Map<string, readonly string[]>();
  for (const m of methods) {
    const list: unknown = Object.prototype.hasOwnProperty.call(spec, m) ? (spec as Readonly<Record<string, unknown>>)[m] : undefined;
    if (!Array.isArray(list)) return fail(`${m} has no errorFields entry (the fields its errors may name; [] for none)`);
    for (const f of list as readonly unknown[]) {
      check(typeof f === 'string' && vocabulary.includes(f), `${m}: errorFields names ${show(f)}, which is not a field of the category's vocabulary`);
    }
    out.set(m, list as readonly string[]);
  }
  return out;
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
// The IMAP-world cases never see the linked forms (A-M9): a `linked` result fails the case.
async function fetched(c: MailConnector, id: LocalId, o: MailFetchOptions, what: string): Promise<Exclude<MailFetchedDto, { mode: 'linked' }>> {
  const f = parsed(MailFetchedDto, await c.fetchMessage(id, o), what);
  if (f.mode === 'linked') fail(`${what}: expected an IMAP fetch result, got the linked form`);
  return f;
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
function def(id: MailConformanceCaseId, body: () => Promise<void>, o: { readonly sec?: string; readonly needs?: string; readonly world?: 'imap' | 'http'; readonly optionalMethod?: 'describe' } = {}): MailConformanceCase {
  const contract = MAIL_CONFORMANCE_CONTRACTS[id];
  return {
    name: id,
    ...(o.optionalMethod !== undefined ? { optionalMethod: o.optionalMethod } : {}),
    ...(o.sec !== undefined ? { sec: o.sec } : {}),
    ...(o.needs !== undefined ? { needs: o.needs } : {}),
    ...(o.world !== undefined ? { world: o.world } : {}),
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

// =====================================================================================================================
// Every world (untagged) and the HTTP world (world 'http')

interface CoreCall { readonly c: MailConnector; readonly w: MailCoreWorld }
interface HttpCall { readonly c: MailConnector; readonly w: MailHttpWorld }

/** Fresh handles (a read call unless said otherwise) of any world, as a core world, and the connector as the core calls it. */
function openCore(t: Target, o: { readonly mode?: 'read' | 'write'; readonly deadlineMs?: number } = {}): CoreCall {
  const h = t.handles({ mode: o.mode ?? 'read', ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}) });
  return { c: t.connector(h), w: mailCoreWorld(h.world) };
}
/** Fresh handles of the HTTP world (switches set by `setup`), and the connector as the core calls it. */
function openHttp(t: Target, o: { readonly mode?: 'read' | 'write'; readonly deadlineMs?: number; readonly setup?: (w: MailHttpWorld) => void } = {}): HttpCall & { readonly unchecked: () => MailConnector } {
  const h = t.handles({ mode: o.mode ?? 'read', ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}) });
  const w = mailHttpWorld(h.world);
  o.setup?.(w);
  return { c: t.connector(h), w, unchecked: () => t.manifest.create(h) as MailConnector };
}
/** fetchMessage's result in any form the schema accepts. */
async function fetchedAny(c: MailConnector, id: LocalId, o: MailFetchOptions, what: string): Promise<MailFetchedDto> {
  return parsed(MailFetchedDto, await c.fetchMessage(id, o), what);
}
const MAIL_CORE_ROLES: readonly MailCoreRole[] = ['inbox', 'sent', 'drafts', 'trash', 'junk'];

/** An attempted connector log event, as the kit records it ({code, fields} with string field values). */
interface Attempt { readonly code: string; readonly fields: Readonly<Record<string, string>> }
function attemptsOf(w: MailCoreWorld): Attempt[] {
  const out: Attempt[] = [];
  for (const s of w.connectorLogAttempts()) {
    try {
      const v = JSON.parse(s) as { code?: unknown; fields?: unknown };
      if (typeof v.code === 'string' && typeof v.fields === 'object' && v.fields !== null) out.push({ code: v.code, fields: v.fields as Record<string, string> });
    } catch {
      // not an event record
    }
  }
  return out;
}
/** [route, status] of every attempted `status` event (A-M14). */
function statusEvents(w: MailCoreWorld): [string | null, string | null][] {
  return attemptsOf(w).filter((a) => a.code === 'status').map((a) => [a.fields.route ?? null, a.fields.status ?? null]);
}
function pageEvents(w: MailCoreWorld): string[] {
  return attemptsOf(w).filter((a) => a.code === 'page').map((a) => a.fields.reason ?? '');
}
const routesOf = (w: MailHttpWorld): (string | null)[] => w.requests().map((r) => r.route);
const pathsOf = (w: MailHttpWorld): string[] => w.requests().map((r) => r.path);
const linkedProvider = (w: MailHttpWorld): 'm365' | 'gmail' => (w.provider() === 'graph' ? 'm365' : 'gmail');
const seedOf = (w: MailHttpWorld): MailWorldSeedCore => MAIL_HTTP_FIXTURES[w.provider()];
const isoOfCore = (s: string): string => new Date(s).toISOString();

/** A display address 'Name <addr>' or 'addr' as {name, address} (the scripted Graph API's emailAddress, name defaulting
 *  to the address as Graph does). */
export function coreAddress(v: string): { readonly name: string; readonly address: string } {
  const m = /^(.*?)\s*<([^>]*)>$/.exec(v.trim());
  return m === null ? { name: v.trim(), address: v.trim() } : { name: (m[1] ?? '').trim(), address: m[2] ?? '' };
}
function headerOf(m: MailCoreMessageSeed, name: string): string | null {
  return coreHeaderFields(m.raw).find((h) => h.name.toLowerCase() === name.toLowerCase())?.value ?? null;
}
/** The seed's messages of a container, newest first (the order both scripted providers list them in). */
function newestFirst(seed: MailWorldSeedCore, containerId: string): MailCoreMessageSeed[] {
  return seed.messages.filter((m) => m.container === containerId).sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));
}
const roleContainer = (seed: MailWorldSeedCore, role: MailCoreRole): MailCoreContainerSeed =>
  seed.containers.find((x) => x.role === role) ?? fail(`the fixture has no ${role} container`);

/** Graph's role folders (GRAPH_ROLE_FOLDERS) and the well-known read's select. */
const GRAPH_WELL_KNOWN: Readonly<Record<MailCoreRole, string>> = { inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive' };
const GRAPH_FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';

/** The Graph listing of `seed` (breadth-first; only the first `rootLimit` top-level folders when given). */
function graphListing(seed: MailWorldSeedCore, rootLimit?: number): unknown[] {
  const counts = (id: string): { messages: number; unseen: number } => {
    const ms = seed.messages.filter((m) => m.container === id);
    return { messages: ms.length, unseen: ms.filter((m) => !m.seen).length };
  };
  const out: unknown[] = [];
  let frontier = seed.containers.filter((x) => x.parent === null).slice(0, rootLimit).map((x) => ({ x, path: [x.name] }));
  while (frontier.length > 0) {
    const next: { x: MailCoreContainerSeed; path: string[] }[] = [];
    for (const f of frontier) {
      out.push({
        local: `id:${f.x.id}`, name: f.x.name, fullName: f.path.join('/'), path: f.path, kind: 'folder', role: f.x.role, roleHints: [], selectable: true,
        ...counts(f.x.id),
      });
    }
    for (const f of frontier) for (const ch of seed.containers.filter((y) => y.parent === f.x.id)) next.push({ x: ch, path: [...f.path, ch.name] });
    frontier = next;
  }
  return out;
}
/** Gmail's role of a label id (INBOX, SENT, DRAFT, TRASH, SPAM). */
const GMAIL_ROLE: Readonly<Record<string, MailCoreRole>> = { INBOX: 'inbox', SENT: 'sent', DRAFT: 'drafts', TRASH: 'trash', SPAM: 'junk' };
/** The system labels Gmail's listing keeps. */
const GMAIL_LISTED_SYSTEM: readonly string[] = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT'];
const GMAIL_ALL_MAIL = {
  local: '*', name: 'All Mail', fullName: 'All Mail', path: ['All Mail'], kind: 'virtual', role: null, roleHints: [], selectable: true, messages: null, unseen: null,
};
function gmailLabel(x: MailCoreContainerSeed, counts: { messages: number; unseen: number } | null): unknown {
  return {
    local: x.id, name: x.name, fullName: x.name, path: [x.name], kind: 'label', role: GMAIL_ROLE[x.id] ?? null, roleHints: [], selectable: true,
    messages: counts?.messages ?? null, unseen: counts?.unseen ?? null,
  };
}
/** The Gmail listing of `seed`. */
function gmailListing(seed: MailWorldSeedCore): unknown[] {
  const kept = seed.containers.filter((x) => !x.system || GMAIL_LISTED_SYSTEM.includes(x.id));
  return [...kept.map((x) => {
    const ms = seed.messages.filter((m) => gmailLabelIdsOf(m).includes(x.id));
    return gmailLabel(x, { messages: ms.length, unseen: ms.filter((m) => gmailLabelIdsOf(m).includes('UNREAD')).length });
  }), GMAIL_ALL_MAIL];
}
const flagsOfCore = (m: MailCoreMessageSeed): unknown => ({ seen: m.seen, flagged: m.flagged, answered: false, draft: m.draft });
/** The names synthesizeAndParse keeps when it rebuilds a message (lowercase), the two List-Unsubscribe names included
 *  (they carry the unsubscribe field of a rebuilt message). A restatement of SYNTH_HEADERS in
 *  src/protocols/mailrest/common.ts, tied to it and its other copies by test/unit/protocols/mailrest-common.test.ts. */
export const REBUILD_KEEP: readonly string[] = [
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
];

function coreCases(t: Target): ConformanceCase[] {
  return [
    def('mail.core.plain-results', async () => {
      const { c, w } = openCore(t);
      const got: unknown[] = [];
      const call = async <T>(p: Promise<T>): Promise<T> => {
        const v = await p;
        got.push(v);
        return v;
      };
      parsed(MailContainerListDto, await call(c.listContainers({ counts: true })), 'listContainers({counts:true})');
      const inbox = parsed(MailContainerDto, await call(c.resolveContainer({ role: 'inbox' })), 'resolveContainer({role:"inbox"})');
      parsed(MailContainerDto, await call(c.resolveContainer({ ref: 'inbox', field: 'folder' })), 'resolveContainer({ref:"inbox"})');
      const page = parsed(MailSearchPageDto, await call(c.search({ container: inbox.local, includeSnippets: true }, { limit: 3, position: null })), 'search of the inbox');
      const first = page.items[0] ?? fail('the inbox search found nothing');
      parsed(MailFetchedDto, await call(c.fetchMessage(first.local, { mode: 'get' })), 'fetchMessage get');
      const schemas: readonly Parser<unknown>[] = [MailContainerListDto, MailContainerDto, MailContainerDto, MailSearchPageDto, MailFetchedDto];
      const answers = w.connectorAnswers();
      eq(answers.map((a) => a.method), ['listContainers', 'resolveContainer', 'resolveContainer', 'search', 'fetchMessage'], 'the answers observed');
      answers.forEach((a, i) => {
        check(!a.threw, `${a.method}: threw ${describeThrown(a.value)}`);
        const bad = notPlain(a.value, a.method);
        check(bad === null, `${a.method}: not plain data (${bad ?? ''})`);
        parsed(schemas[i] ?? fail('no schema'), a.value, a.method);
        check(got[i] !== a.value, `${a.method}: the category received the connector's own object, not the schema's parse output`);
      });
    }),
    def('mail.core.canary', async () => {
      const { c, w } = openCore(t);
      const errors: unknown[] = [];
      const attempt = async (p: Promise<unknown>): Promise<void> => {
        try {
          await p;
        } catch (e) {
          errors.push(e);
        }
      };
      const canaries = w.canaries();
      check(canaries.length > 0, 'the world plants canary strings');
      // The canary data must really pass through the connector: these succeed and carry it.
      const listed = await listing(c, { counts: true }, 'listContainers({counts:true})');
      const named = listed.find((x) => canaries.some((k) => x.fullName.includes(k))) ?? fail('a canary-named container is listed');
      const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
      const page = await searchPage(c, { container: inbox.local, includeSnippets: true }, { limit: 10, position: null }, 'search of the inbox');
      check(page.items.length > 0, 'the inbox search found messages');
      for (const item of page.items.slice(0, 3)) await fetchedAny(c, item.local, { mode: 'get' }, 'fetchMessage get');
      await searchPage(c, { container: named.local, includeSnippets: true }, { limit: 5, position: null }, 'search of the canary-named container');
      // Then error paths, with canaries in the arguments as well.
      await attempt(c.resolveContainer({ ref: `${CANARY_FOLDER}x`, field: 'folder' }));
      await attempt(c.search({ container: inbox.local, includeSnippets: true, subject: CANARY_SUBJECT, text: CANARY_BODY }, { limit: 5, position: null }));
      await attempt(c.fetchMessage((page.items[0] ?? fail('no item')).local, { mode: 'attachment' }));
      noCanary(w.logLines(), canaries, 'a log line');
      noCanary(w.connectorLogAttempts(), canaries, 'an attempted connector log event');
      noCanary(w.consoleLines(), canaries, 'a console line');
      const raw = w.connectorAnswers().filter((a) => a.threw).map((a) => a.value);
      const text = (e: unknown): string => (e instanceof Error ? `${e.name} ${e.message} ${show(e instanceof BridgeError ? e.detail : null)}` : String(e));
      noCanary(errors.map(text), canaries, 'a thrown error');
      noCanary(raw.map(text), canaries, 'an error the connector threw');
      check(errors.length >= 1, `the error paths were exercised (${errors.length} errors)`);
    }),
    def('mail.core.arguments-read-only', async () => {
      const { c } = openCore(t);
      await listing(c, { fresh: true, counts: true }, 'listContainers({fresh, counts})');
      const inbox = await resolved(c, { ref: 'inbox', field: 'folder' }, 'resolveContainer({ref, field})');
      await resolved(c, { role: 'inbox' }, 'resolveContainer({role})');
      const page = await searchPage(c, { container: inbox.local, from: 'alice', includeSnippets: true }, { limit: 2, position: null }, 'search');
      const first = page.items[0] ?? fail('the search found nothing');
      await fetchedAny(c, first.local, { mode: 'get' }, 'fetchMessage get');
      await fetchedAny(c, first.local, { mode: 'attachment' }, 'fetchMessage attachment');
    }),
    def('mail.core.read-methods-no-writes', async () => {
      const { c, w } = openCore(t, { mode: 'write' });
      await listing(c, { counts: true }, 'listContainers in a write call');
      await resolved(c, { role: 'drafts' }, 'resolveContainer({role}) in a write call');
      const inbox = await resolved(c, { ref: 'inbox', field: 'folder' }, 'resolveContainer({ref}) in a write call');
      const page = await searchPage(c, { container: inbox.local, includeSnippets: false }, { limit: 3, position: null }, 'search in a write call');
      await fetchedAny(c, (page.items[0] ?? fail('the search found nothing')).local, { mode: 'get' }, 'fetchMessage get in a write call');
      eq(w.writeRequests(), 0, 'write requests');
    }),
    def('mail.core.deadline-passed', async () => {
      const { c, w } = openCore(t);
      w.advance(w.deadline() - w.now() + 1);
      await rejects(c.listContainers({ counts: true }), 'upstream_unavailable', null, 'listContainers after the deadline');
      // A role the connector resolves without a request (Gmail) may succeed; the search of it then needs one.
      let inbox: MailContainerDto | null = null;
      try {
        inbox = parsed(MailContainerDto, await c.resolveContainer({ role: 'inbox' }), 'resolveContainer({role:"inbox"}) after the deadline');
      } catch (e) {
        check(e instanceof BridgeError && e.code === 'upstream_unavailable', `resolveContainer({role:"inbox"}) after the deadline: expected upstream_unavailable or a container, got ${describeThrown(e)}`);
      }
      if (inbox !== null) {
        await rejects(c.search({ container: inbox.local, includeSnippets: false }, { limit: 3, position: null }), 'upstream_unavailable', null, 'search after the deadline');
      }
      eq(w.upstreamRequests(), 0, 'requests that reached the upstream');
    }),
    def('mail.core.roles', async () => {
      const { c } = openCore(t);
      const listed = await listing(c, undefined, 'listContainers()');
      for (const r of MAIL_CORE_ROLES) {
        eq(listed.filter((x) => x.role === r).length, 1, `listed containers holding ${r}`);
        eq((await resolved(c, { role: r }, `resolveContainer({role:"${r}"})`)).role, r, `the role of resolveContainer({role:"${r}"})`);
      }
    }),
    def('mail.core.unknown-ref', async () => {
      const { c } = openCore(t);
      await rejects(c.resolveContainer({ ref: 'No Such Folder 9', field: 'folder' }), 'not_found', { field: 'folder' }, 'ref of an unknown name');
    }),
    def('mail.core.error-fields', async () => {
      const { c } = openCore(t);
      // describe answers a missing message as an item and names no input field: no entry is asked for it (one the
      // declaration has is still checked).
      const declared = (t.manifest.decl as { readonly errorFields?: object }).errorFields;
      const methods = Object.keys(c).filter((m) => m !== 'describe' || (declared !== undefined && Object.prototype.hasOwnProperty.call(declared, m)));
      const lists = declaredErrorFields(t.manifest.decl, methods, MAIL_ERROR_FIELDS);
      check((lists.get('resolveContainer') ?? []).includes('moveTo'),
        'resolveContainer names the field moveTo, which its errorFields entry does not list: the core would drop that error to the bare internal error');
      await rejects(c.resolveContainer({ ref: 'No Such Folder 9', field: 'moveTo' }), 'not_found', { field: 'moveTo' }, 'ref of an unknown name (moveTo)');
    }),
    def('mail.core.role-keyword', async () => {
      const { c } = openCore(t);
      const spelled: MailContainerDto[] = [];
      for (const ref of ['inbox', 'INBOX', 'Inbox']) spelled.push(await resolved(c, { ref, field: 'folder' }, `ref ${ref}`));
      eq(spelled.map((x) => x.role), ['inbox', 'inbox', 'inbox'], 'the roles');
      eq(spelled.map((x) => x.local), spelled.map(() => (spelled[0] as MailContainerDto).local), 'one local for every spelling');
    }),
    def('mail.core.paging', async () => {
      const seen: string[] = [];
      let position: MailPageRequest['position'] = null;
      let pages = 0;
      let expected = 0;
      do {
        const { c, w } = openCore(t);
        expected = w.inboxCount();
        const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
        const page = await searchPage(c, { container: inbox.local, includeSnippets: false }, { limit: 3, position }, `page ${pages + 1}`);
        check(page.items.length <= 3, `page ${pages + 1} holds at most 3 items`);
        seen.push(...page.items.map((x) => x.local));
        position = page.next;
        pages++;
      } while (position !== null && pages < 5);
      eq(position, null, 'the last page\'s next');
      eq(pages, Math.ceil(expected / 3), 'pages');
      eq(new Set(seen).size, seen.length, 'no message twice');
      eq(seen.length, expected, 'every inbox message');
    }),
    def('mail.core.fetch-get', async () => {
      const { c } = openCore(t);
      const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
      const page = await searchPage(c, { container: inbox.local, includeSnippets: false }, { limit: 1, position: null }, 'search of the inbox');
      const f = await fetchedAny(c, (page.items[0] ?? fail('the search found nothing')).local, { mode: 'get' }, 'fetchMessage get');
      const bytes = f.mode === 'get' || (f.mode === 'linked' && f.form === 'raw')
        ? f.bytes : fail(`expected the whole message, got mode ${f.mode}${f.mode === 'linked' ? ` (${f.form})` : ''}`);
      const text = new TextDecoder().decode(bytes);
      const end = text.indexOf('\r\n\r\n');
      check(end > 0 && /(^|\r\n)Subject: /.test(text.slice(0, end)), 'the bytes start with the header block');
      check(text.slice(end + 4).trim().length > 0, 'the bytes hold the body');
    }),
    def('mail.core.attachment-too-large', async () => {
      const { c, w } = openCore(t);
      const id = w.plantLargeMessage();
      const before = w.bodyRequests();
      await rejects(c.fetchMessage(id, { mode: 'attachment' }), 'too_large', { limit: FULL_PARSE_MAX }, 'attachment of a message above 4 MiB');
      eq(w.bodyRequests(), before, 'body requests');
    }),
  ];
}

function httpCases(t: Target): ConformanceCase[] {
  const H = { world: 'http' } as const;
  /** The route that maps statuses first in each provider's listing, and the metadata read of a get. */
  const listRoute = (w: MailHttpWorld): string => (w.provider() === 'graph' ? 'folders' : 'labels');
  const metaRoute = (w: MailHttpWorld): string => (w.provider() === 'graph' ? 'message-meta' : 'message');
  const inboxMessage = (w: MailHttpWorld, n: number): MailCoreMessageSeed => {
    const seed = seedOf(w);
    const list = newestFirst(seed, roleContainer(seed, 'inbox').id);
    return list[list.length - n] ?? fail(`no inbox message ${n}`);
  };
  const enc8 = (s: string): Uint8Array => new TextEncoder().encode(s);
  const linked = <F extends 'raw' | 'rebuilt'>(f: MailFetchedDto, form: F, what: string): Extract<MailFetchedDto, { mode: 'linked'; form: F }> => {
    if (f.mode !== 'linked' || f.form !== form) return fail(`${what}: expected the linked ${form} form, got mode ${f.mode}${f.mode === 'linked' ? ` (${f.form})` : ''}`);
    return f as Extract<MailFetchedDto, { mode: 'linked'; form: F }>;
  };
  return [
    def('mail.http.list', async () => {
      const { c, w } = openHttp(t);
      const seed = seedOf(w);
      if (w.provider() === 'graph') {
        eq(await listing(c, { counts: true }, 'listContainers({counts:true})'), graphListing(seed), 'the folder tree');
        eq(pathsOf(w).slice(0, 7), [
          `/v1.0/me/mailFolders?${GRAPH_FOLDER_SELECT}&$top=100`,
          ...(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const).map((r) => `/v1.0/me/mailFolders/${GRAPH_WELL_KNOWN[r]}?$select=id,displayName`),
        ], 'the root listing, then the six well-known reads');
        eq(pathsOf(w).slice(7), seed.containers.filter((x) => x.parent === null && seed.containers.some((y) => y.parent === x.id))
          .map((x) => `/v1.0/me/mailFolders/${encodeURIComponent(x.id)}/childFolders?${GRAPH_FOLDER_SELECT}&$top=100`), 'then the child listings');
      } else {
        eq(await listing(c, { counts: true }, 'listContainers({counts:true})'), gmailListing(seed), 'the labels');
        const kept = seed.containers.filter((x) => !x.system || GMAIL_LISTED_SYSTEM.includes(x.id));
        eq(pathsOf(w), ['/gmail/v1/users/me/labels', ...kept.map((x) => `/gmail/v1/users/me/labels/${encodeURIComponent(x.id)}`)], 'the label list, then one read per label');
      }
    }, H),
    def('mail.http.resolve', async () => {
      const { c, w } = openHttp(t);
      const seed = seedOf(w);
      if (w.provider() === 'graph') {
        const wk = (r: MailCoreRole): unknown => {
          const x = roleContainer(seed, r);
          return { local: `wk:${GRAPH_WELL_KNOWN[r]}`, name: x.name, fullName: x.name, path: [x.name], kind: 'folder', role: r, roleHints: [], selectable: true, messages: null, unseen: null };
        };
        eq(await resolved(c, { ref: 'INBOX', field: 'folder' }, 'ref INBOX'), wk('inbox'), 'a role keyword');
        eq(pathsOf(w), ['/v1.0/me/mailFolders/inbox?$select=id,displayName'], 'one well-known read');
        eq(await resolved(c, { role: 'drafts' }, 'role drafts'), wk('drafts'), 'a role');
        const clients = graphListing(seed).find((x) => (x as { fullName: string }).fullName === 'Inbox/Clients') ?? fail('no Inbox/Clients');
        eq(await resolved(c, { ref: 'Inbox/Clients', field: 'folder' }, 'ref Inbox/Clients'), clients, 'a path');
        eq(await resolved(c, { ref: 'inbox/CLIENTS', field: 'folder' }, 'ref inbox/CLIENTS'), clients, 'a path in another case');
        await rejects(c.resolveContainer({ ref: 'Nope', field: 'folder' }), 'not_found', { field: 'folder' }, 'an unknown path');
        const b = openHttp(t, { setup: (x) => x.statusAt('well-known', 'every', 404) });
        await rejects(b.c.resolveContainer({ ref: 'archive', field: 'folder' }), 'not_found', { field: 'folder' }, 'a missing well-known folder');
        eq(statusEvents(b.w), [], 'status events at the absent site');
      } else {
        const sys = (id: string): unknown => gmailLabel(seed.containers.find((x) => x.id === id) ?? fail(`no label ${id}`), null);
        eq(await resolved(c, { ref: 'inbox', field: 'folder' }, 'ref inbox'), sys('INBOX'), 'a role keyword');
        eq(await resolved(c, { ref: 'All Mail', field: 'folder' }, 'ref All Mail'), GMAIL_ALL_MAIL, 'All Mail');
        eq(await resolved(c, { role: 'sent' }, 'role sent'), sys('SENT'), 'a role');
        eq(w.requests().length, 0, 'requests for role keywords, roles and All Mail');
        // One resolution per call, as each tool call makes (the label list may be remembered for the rest of a call).
        for (const ref of ['Clients/Acme', 'Label_7']) {
          const one = openHttp(t);
          eq(await resolved(one.c, { ref, field: 'folder' }, `ref ${ref}`), sys('Label_7'), `a label by ${ref === 'Label_7' ? 'id' : 'name'}`);
          eq(routesOf(one.w), ['labels'], `ref ${ref}: one label list`);
        }
        await rejects(c.resolveContainer({ ref: 'nope', field: 'folder' }), 'not_found', { field: 'folder' }, 'an unknown label');
        await rejects(c.resolveContainer({ ref: 'archive', field: 'folder' }), 'not_found', { field: 'folder' }, 'archive');
      }
    }, H),
    def('mail.http.search', async () => {
      const { c, w } = openHttp(t);
      const seed = seedOf(w);
      const inboxSeed = roleContainer(seed, 'inbox');
      const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
      const before = w.requests().length;
      const page = await searchPage(c, { container: inbox.local, includeSnippets: false }, { limit: 10, position: null }, 'search of the inbox');
      const expected = newestFirst(seed, inboxSeed.id);
      eq(page.next, null, 'next');
      // Gmail lists every label of a message, the searched one first; a Graph message is in the one folder searched.
      const containersOf = (m: MailCoreMessageSeed): string[] =>
        (w.provider() === 'gmail' ? [inbox.local, ...gmailLabelIdsOf(m).filter((l) => l !== inbox.local)] : [inbox.local]);
      const common = (m: MailCoreMessageSeed): Record<string, unknown> => ({
        local: m.id, containers: containersOf(m), containerName: inbox.fullName, receivedAt: isoOfCore(m.receivedAt), flags: flagsOfCore(m),
        sizeBytes: coreMessageSize(m), snippet: null,
      });
      const requests = w.requests().slice(before);
      if (w.provider() === 'graph') {
        eq(page.items.map((x) => {
          const d = x as Extract<typeof x, { headersDecoded: true }>;
          return { local: d.local, containers: d.containers, containerName: d.containerName, receivedAt: d.receivedAt, flags: d.flags, sizeBytes: d.sizeBytes,
            snippet: d.snippet, subject: d.subject, from: d.addresses?.from, hasAttachments: d.hasAttachments };
        }), expected.map((m) => ({ ...common(m), subject: headerOf(m, 'Subject'), from: [coreAddress(headerOf(m, 'From') ?? '')], hasAttachments: false })),
        'the items (decoded form)');
        eq(requests.map((r) => r.route), ['messages-list'], 'one listing request');
        check((requests[0]?.path ?? '').startsWith('/v1.0/me/mailFolders/inbox/messages?') && (requests[0]?.path ?? '').includes('&$top=10'), `the listing target: ${requests[0]?.path ?? ''}`);
      } else {
        eq(page.items.map((x) => {
          const d = x as Extract<typeof x, { headerBlock: unknown }>;
          const block = d.headerBlock === null || d.headerBlock === undefined ? '' : new TextDecoder().decode(d.headerBlock);
          return { local: d.local, containers: d.containers, containerName: d.containerName, receivedAt: d.receivedAt, flags: d.flags, sizeBytes: d.sizeBytes,
            snippet: d.snippet, hasAttachments: d.hasAttachments, subjectLine: block.split('\r\n').find((l) => l.startsWith('Subject: ')) ?? null };
        }), expected.map((m) => ({ ...common(m), hasAttachments: null, subjectLine: `Subject: ${headerOf(m, 'Subject') ?? ''}` })), 'the items (header block form)');
        eq(requests.map((r) => r.route), ['messages-list', ...expected.map(() => 'message')], 'the id list, then one metadata read per hit');
        eq(requests[0]?.path, `/gmail/v1/users/me/messages?maxResults=10&labelIds=${inboxSeed.id}`, 'the id list target');
        eq(requests.slice(1).map((r) => r.path.slice(0, r.path.indexOf('?'))), expected.map((m) => `/gmail/v1/users/me/messages/${m.id}`), 'the metadata reads, in hit order');
        check(requests.slice(1).every((r) => r.path.includes('?format=metadata&metadataHeaders=From')), 'metadata reads ask for format=metadata');
      }
      const ceiling = t.manifest.decl.limits.concurrency;
      check(w.maxInFlight() <= ceiling, `at most the declaration's request ceiling (${ceiling}) in flight (saw ${w.maxInFlight()})`);
    }, H),
    def('mail.http.paging-links', async () => {
      const probe = openHttp(t);
      const seed = seedOf(probe.w);
      if (probe.w.provider() === 'graph') {
        const second = `/v1.0/me/mailFolders?${GRAPH_FOLDER_SELECT}&$top=100&$skiptoken=off4`;
        for (const form of ['canonical', 'other-path', 'absolute'] as const) {
          const { c, w } = openHttp(t, { setup: (x) => { x.pageSize('folders', 4); x.nextLink(form); } });
          eq(await listing(c, undefined, `listContainers() (${form} link)`), graphListing(seed), `${form}: the whole tree`);
          eq(pathsOf(w).filter((_, i) => routesOf(w)[i] === 'folders'), [`/v1.0/me/mailFolders?${GRAPH_FOLDER_SELECT}&$top=100`, second], `${form}: the second page rebuilt on the folder listing's own base`);
          eq(pageEvents(w), [], `${form}: page events`);
        }
        for (const form of ['other-host', 'http', 'unparsable', 'no-token'] as const) {
          const { c, w } = openHttp(t, { setup: (x) => { x.pageSize('folders', 4); x.nextLink(form); } });
          eq(await listing(c, undefined, `listContainers() (${form} link)`), graphListing(seed, 4), `${form}: the level ends after its first page`);
          eq(routesOf(w).filter((r) => r === 'folders').length, 1, `${form}: folder listing requests`);
          eq(pageEvents(w), ['truncated'], `${form}: one page event`);
          check(pathsOf(w).every((p) => p.startsWith('/v1.0/me/')), `${form}: every request on the declared base`);
        }
      } else {
        const inboxId = roleContainer(seed, 'inbox').id;
        const first = openHttp(t);
        const inbox = await resolved(first.c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
        const page = await searchPage(first.c, { container: inbox.local, includeSnippets: false }, { limit: 3, position: null }, 'the first page');
        eq(page.next, { f: inboxId, t: 'pg3' }, 'the next position: the page token as handed out');
        const again = openHttp(t);
        await resolved(again.c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
        await searchPage(again.c, { container: inbox.local, includeSnippets: false }, { limit: 3, position: page.next }, 'the second page');
        eq(again.w.requests()[0]?.path, `/gmail/v1/users/me/messages?maxResults=3&labelIds=${inboxId}&pageToken=pg3`, 'the second page\'s id list');
        for (const form of ['other-host', 'other-path', 'absolute', 'http', 'unparsable'] as const) {
          const { c, w } = openHttp(t, { setup: (x) => x.nextLink(form) });
          const ib = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
          eq((await searchPage(c, { container: ib.local, includeSnippets: false }, { limit: 3, position: null }, `search (${form} token)`)).next, null, `${form}: next`);
          check(pathsOf(w).every((p) => p.startsWith('/gmail/v1/users/me/')), `${form}: every request on the declared base`);
        }
      }
    }, H),
    def('mail.http.get-raw', async () => {
      const { c, w } = openHttp(t);
      const m = inboxMessage(w, 6);
      const f = linked(await fetchedAny(c, m.id as LocalId, { mode: 'get' }, 'fetchMessage get'), 'raw', 'fetchMessage get');
      const graph = w.provider() === 'graph';
      eq(f, {
        mode: 'linked', form: 'raw', bytes: enc8(m.raw), providerSize: coreMessageSize(m),
        summary: { containerName: graph ? 'Inbox' : 'INBOX', receivedAt: isoOfCore(m.receivedAt), flags: flagsOfCore(m) },
      }, 'the raw form');
      eq(routesOf(w), graph ? ['message-meta', 'folder-get', 'message-raw'] : ['message', 'message-raw'], 'requests');
      if (!graph) eq(pathsOf(w), [`/gmail/v1/users/me/messages/${m.id}?format=minimal`, `/gmail/v1/users/me/messages/${m.id}?format=raw`], 'the minimal and raw reads');
    }, H),
    def('mail.http.get-rebuilt', async () => {
      const { c, w } = openHttp(t);
      const id = w.plantLargeMessage();
      const f = linked(await fetchedAny(c, id, { mode: 'get' }, 'fetchMessage get of a large message'), 'rebuilt', 'fetchMessage get of a large message');
      eq(f.providerSize, FULL_PARSE_MAX + 1, 'providerSize');
      check(f.rebuilt.headers.length > 0, 'headers are kept');
      for (const h of f.rebuilt.headers) check(REBUILD_KEEP.includes(h.name.toLowerCase()), `the header ${h.name} is outside the rebuild keep-set`);
      check(f.rebuilt.headers.some((h) => h.name.toLowerCase() === 'subject'), 'the subject is kept');
      eq(f.rebuilt.transportHeaders, true, 'transportHeaders');
      check(f.rebuilt.body !== null && f.rebuilt.body.content.length > 0, 'the body');
      const graph = w.provider() === 'graph';
      eq(f.rebuilt.attachments.length, graph ? 1 : 0, 'the attachments listed');
      eq(routesOf(w), graph ? ['message-meta', 'folder-get', 'message-meta', 'attachments'] : ['message', 'message-raw'], 'requests');
      check(pathsOf(w).every((p) => !p.endsWith('/$value') && !p.includes('format=raw')), 'no raw form requested');
    }, H),
    def('mail.http.attachment', async () => {
      const { c, w } = openHttp(t);
      const m = inboxMessage(w, 3);
      eq(await fetchedAny(c, m.id as LocalId, { mode: 'attachment' }, 'fetchMessage attachment'),
        { mode: 'attachment', bytes: enc8(m.raw), sizeBytes: coreMessageSize(m) }, 'the message for its attachment');
      eq(routesOf(w), w.provider() === 'graph' ? ['message-meta', 'folder-get', 'message-raw'] : ['message', 'message-raw'], 'requests');
    }, H),
    def('mail.http.original', async () => {
      const { c, w } = openHttp(t);
      const m = inboxMessage(w, 3);
      const graph = w.provider() === 'graph';
      for (const field of ['replyToId', 'forwardId'] as const) {
        const before = w.requests().length;
        eq(await fetchedAny(c, m.id as LocalId, { mode: 'original', field }, `fetchMessage original (${field})`),
          { mode: 'original', bytes: enc8(m.raw), sizeBytes: enc8(m.raw).byteLength }, `the original for ${field}`);
        const rs = w.requests().slice(before);
        eq(rs.map((r) => r.route), ['message-raw'], `${field}: the raw form alone`);
        eq(rs.map((r) => r.path), [graph ? `/v1.0/me/messages/${encodeURIComponent(m.id)}/$value` : `/gmail/v1/users/me/messages/${m.id}?format=raw`], `${field}: the request`);
      }
      const gone = openHttp(t, { setup: (x) => x.statusAt('message-raw', 1, 404) });
      await rejects(gone.c.fetchMessage(m.id as LocalId, { mode: 'original', field: 'forwardId' }), 'not_found', { field: 'forwardId' }, 'a message that is gone');
      eq(statusEvents(gone.w), [['message-raw', '404']], 'status events');
      const big = openHttp(t, { setup: (x) => x.oversizedAt('message-raw', 1) });
      await rejects(big.c.fetchMessage(m.id as LocalId, { mode: 'original', field: 'replyToId' }), 'too_large', { limit: FULL_PARSE_MAX }, 'an original the egress refuses as too large');
    }, H),
    def('mail.http.no-token', async () => {
      const { c, w } = openHttp(t, {
        setup: (x) => {
          x.headerAt('*', 'set-cookie', `session=${x.token()}`);
          x.headerAt('*', 'www-authenticate', `Bearer error="invalid_token", token="${x.token()}"`);
          x.headerAt('*', 'proxy-authenticate', `Bearer token="${x.token()}"`);
        },
      });
      const results: unknown[] = [];
      results.push(await listing(c, { counts: true }, 'listContainers({counts:true})'));
      const inbox = await resolved(c, { ref: 'inbox', field: 'folder' }, 'resolveContainer({ref:"inbox"})');
      const page = await searchPage(c, { container: inbox.local, includeSnippets: true }, { limit: 3, position: null }, 'search');
      results.push(inbox, page, await fetchedAny(c, (page.items[0] ?? fail('no item')).local, { mode: 'get' }, 'fetchMessage get'));
      const seen = w.responseHeadersSeen();
      check(seen.length > 0, 'response headers reached the connector');
      for (const h of ['authorization', 'www-authenticate', 'proxy-authenticate', 'set-cookie', 'set-cookie2']) check(!seen.includes(h), `the ${h} header reached the connector`);
      noCanary([show(results)], [w.token()], 'a result');
      noCanary([...w.logLines(), ...w.connectorLogAttempts(), ...w.consoleLines()], [w.token()], 'a log line');
    }, H),
    def('mail.http.header-canary', async () => {
      const { c, w } = openHttp(t, {
        setup: (x) => {
          x.headerAt('*', 'x-ms-diagnostics', HTTP_HEADER_CANARY);
          x.statusAt('message-raw', 2, 503);
        },
      });
      const errors: unknown[] = [];
      await listing(c, { counts: true }, 'listContainers({counts:true})');
      const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
      const page = await searchPage(c, { container: inbox.local, includeSnippets: true }, { limit: 3, position: null }, 'search');
      const first = page.items[0] ?? fail('no item');
      await fetchedAny(c, first.local, { mode: 'get' }, 'fetchMessage get');
      try {
        await c.fetchMessage(first.local, { mode: 'get' });
      } catch (e) {
        errors.push(e);
      }
      eq(errors.length, 1, 'the second get fails (503)');
      check(w.responseHeadersSeen().includes('x-ms-diagnostics'), 'the header reached the connector');
      noCanary(w.logLines(), [HTTP_HEADER_CANARY], 'a log line');
      noCanary(w.connectorLogAttempts(), [HTTP_HEADER_CANARY], 'an attempted connector log event');
      noCanary(w.consoleLines(), [HTTP_HEADER_CANARY], 'a console line');
      const text = (e: unknown): string => (e instanceof Error ? `${e.name} ${e.message} ${show(e instanceof BridgeError ? e.detail : null)}` : String(e));
      noCanary([...errors, ...w.connectorAnswers().filter((a) => a.threw).map((a) => a.value)].map(text), [HTTP_HEADER_CANARY], 'an error');
    }, H),
    def('mail.http.redirect', async () => {
      const { c, w } = openHttp(t, { setup: (x) => x.redirectAt(listRoute(x), 1, 'https://evil.example/steal') });
      const e = await rejects(c.listContainers({ counts: true }), 'upstream_unavailable', { reason: 'redirect_rejected' }, 'listContainers answered by a redirect');
      check(e === w.raisedBelow()[0], 'the category received the very error the egress raised (by identity)');
      eq(routesOf(w).filter((r) => r === listRoute(w)).length, 1, 'requests of the redirected route');
      check(pathsOf(w).every((p) => !p.includes('steal')), 'nothing requested from the redirect\'s target');
      eq(statusEvents(w), [], 'status events');
    }, H),
    def('mail.http.status-mapping', async () => {
      const cases: readonly (readonly [number, string | undefined])[] = [[401, undefined], [403, undefined], [404, undefined], [429, '120'], [429, undefined], [400, undefined], [500, undefined], [503, undefined]];
      for (const [status, retryAfter] of cases) {
        const { c, w } = openHttp(t, { setup: (x) => x.statusAt(listRoute(x), 1, status, retryAfter) });
        const expected = linkedStatusError(linkedProvider(w), status, retryAfter ?? null);
        const what = `listContainers answered ${status}${retryAfter !== undefined ? ` (Retry-After ${retryAfter})` : ''}`;
        const e = await rejects(c.listContainers({ counts: true }), expected.code, null, what);
        eq(e.detail, expected.detail, `${what}: the detail`);
        eq(statusEvents(w), [[listRoute(w), String(status)]], `${what}: status events`);
      }
    }, H),
    def('mail.http.status-absent-sites', async () => {
      const probe = openHttp(t);
      if (probe.w.provider() === 'graph') {
        const a = openHttp(t, { setup: (x) => x.statusAt('well-known', 1, 404) });
        const listed = await listing(a.c, undefined, 'listContainers() with the inbox well-known read answered 404');
        eq(listed.find((x) => x.fullName === 'Inbox')?.role, null, 'the inbox holds no role');
        eq(listed.find((x) => x.fullName === 'Sent Items')?.role, 'sent', 'the other roles stay');
        eq(statusEvents(a.w), [], 'status events at the absent site');
        const b = openHttp(t, { setup: (x) => x.statusAt('folder-get', 1, 404) });
        const f = linked(await fetchedAny(b.c, inboxMessage(b.w, 1).id as LocalId, { mode: 'get' }, 'get with its parent folder answered 404'), 'raw', 'get');
        eq(f.summary.containerName, null, 'containerName');
        eq(statusEvents(b.w), [['folder-get', '404']], 'status events at the swallow site');
      } else {
        const a = openHttp(t, { setup: (x) => x.statusAt('label', 1, 404) });
        const listed = await listing(a.c, { counts: true }, 'listContainers({counts:true}) with the first label read answered 404');
        eq([listed[0]?.local, listed[0]?.messages, listed[0]?.unseen], ['INBOX', null, null], 'the first label keeps null counts');
        eq(statusEvents(a.w), [], 'status events at the absent site (label counts)');
        const b = openHttp(t, { setup: (x) => x.statusAt('message', 1, 404) });
        const inbox = await resolved(b.c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
        const page = await searchPage(b.c, { container: inbox.local, includeSnippets: false }, { limit: 10, position: null }, 'search with the first hit answered 404');
        eq(page.items.map((x) => x.local), newestFirst(seedOf(b.w), 'INBOX').slice(1).map((m) => m.id), 'the absent hit is skipped');
        eq(statusEvents(b.w), [], 'status events at the absent site (per-hit metadata)');
        const d = openHttp(t, { setup: (x) => x.statusAt('message-raw', 1, 413) });
        linked(await fetchedAny(d.c, inboxMessage(d.w, 1).id as LocalId, { mode: 'get' }, 'get with format=raw answered 413'), 'rebuilt', 'get');
        eq(statusEvents(d.w), [['message-raw', '413']], 'status events at the swallow site');
      }
    }, H),
    def('mail.http.malformed', async () => {
      const probe = openHttp(t);
      const graph = probe.w.provider() === 'graph';
      const reason = graph ? 'graph_malformed' : 'gmail_malformed';
      const a = openHttp(t, { setup: (x) => x.malformedAt(listRoute(x), 1) });
      await rejects(a.c.listContainers({ counts: true }), 'upstream_unavailable', { reason }, 'a malformed listing answer');
      eq(statusEvents(a.w), [], 'status events');
      const b = openHttp(t, { setup: (x) => x.malformedAt(metaRoute(x), 1) });
      await rejects(b.c.fetchMessage(inboxMessage(b.w, 1).id as LocalId, { mode: 'get' }), 'upstream_unavailable', { reason }, 'a malformed metadata answer');
      if (graph) {
        const d = openHttp(t, { setup: (x) => x.malformedAt('well-known', 1) });
        eq((await listing(d.c, undefined, 'listContainers() with a malformed well-known answer')).find((x) => x.fullName === 'Inbox')?.role, null, 'the inbox holds no role');
      } else {
        const d = openHttp(t, { setup: (x) => x.rawEncoding('malformed') });
        await rejects(d.c.fetchMessage(inboxMessage(d.w, 1).id as LocalId, { mode: 'get' }), 'upstream_unavailable', { reason }, 'a raw form that is not base64url');
        const p = openHttp(t, { setup: (x) => x.rawEncoding('padded') });
        const m = inboxMessage(p.w, 1);
        eq(linked(await fetchedAny(p.c, m.id as LocalId, { mode: 'get' }, 'get of a padded raw form'), 'raw', 'get').bytes, enc8(m.raw), 'the padded raw form decodes');
      }
    }, H),
    def('mail.http.oversized', async () => {
      const a = openHttp(t, { setup: (x) => x.oversizedAt(listRoute(x), 1) });
      const reason = a.w.provider() === 'graph' ? 'graph_response' : 'gmail_response';
      const e = await rejects(a.c.listContainers({ counts: true }), 'too_large', { reason }, 'an oversized listing answer');
      check(e === a.w.raisedBelow()[0], 'the category received the very error the egress raised (by identity)');
      const b = openHttp(t, { setup: (x) => x.oversizedAt('message-raw', 1) });
      linked(await fetchedAny(b.c, inboxMessage(b.w, 1).id as LocalId, { mode: 'get' }, 'get with an oversized raw answer'), 'rebuilt', 'get');
      eq(statusEvents(b.w), [], 'status events');
    }, H),
    def('mail.http.slow-deadline', async () => {
      const a = openHttp(t, { setup: (x) => x.slowAt(metaRoute(x), 1, 20_001) });
      const e = await rejects(a.c.fetchMessage(inboxMessage(a.w, 1).id as LocalId, { mode: 'get' }), 'upstream_unavailable', { reason: 'timeout' }, 'a metadata read past its timeout');
      check(e === a.w.raisedBelow()[0], 'the category received the very error the egress raised (by identity)');
      eq(a.w.requests().length, 1, 'requests');
      const b = openHttp(t, { deadlineMs: 10_000, setup: (x) => x.slowAt(metaRoute(x), 1, 10_000) });
      await rejects(b.c.fetchMessage(inboxMessage(b.w, 1).id as LocalId, { mode: 'get' }), 'upstream_unavailable', { reason: 'deadline' }, 'a get whose metadata read used up the call');
      eq(b.w.requests().length, 1, 'requests after the deadline');
    }, H),
    def('mail.http.nothing-after-failure', async () => {
      const probe = openHttp(t);
      if (probe.w.provider() === 'graph') {
        const { c, w } = openHttp(t, { setup: (x) => x.statusAt('folders', 1, 503) });
        await rejects(c.listContainers({ counts: true }), 'upstream_unavailable', { reason: 'm365_status' }, 'a listing whose root listing failed');
        eq(routesOf(w).filter((r) => r === 'folders' || r === 'folder-children'), ['folders'], 'folder listing requests (no retry, no child listing)');
        eq(statusEvents(w), [['folders', '503']], 'status events');
      } else {
        const { c, w } = openHttp(t, { setup: (x) => x.statusAt('message', 2, 503) });
        const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
        await rejects(c.search({ container: inbox.local, includeSnippets: false }, { limit: 10, position: null }), 'upstream_unavailable', { reason: 'gmail_status' }, 'a search whose second metadata read failed');
        eq(statusEvents(w), [['message', '503']], 'status events');
        eq(routesOf(w).filter((r) => r === 'messages-list').length, 1, 'id list requests (no retry)');
      }
      // The case returns at once: the runner ends the call, then checks that nothing reached the provider afterwards.
    }, H),
  ];
}

// ---------------------------------------------------------------------------------------------------------------------
// The HTTP world's writes (S2): the two REST connectors' update, saveDraft, threadRef and original, over the scripted
// providers' stateful mailboxes (test/kit/fake-http.ts) behind write-mode handles. The category's own checks (protected
// folders, capability, quotas, the gate) are not repeated here: these cases state what a CONNECTOR does with a write.

const DRAFT_ID_NOTE = 'the created draft';
/** A composed DRAFT-mode message (CRLF MIME). The canaries ride in it, so a leak into a log or an error is caught. */
function draftRaw(n: number): string {
  return `From: owner@work.example\r\nTo: friend@example.org\r\nSubject: Plan ${n} ${CANARY_SUBJECT}\r\nDate: Wed, 11 Nov 2026 12:00:00 +0000\r\n`
    + `Message-ID: <draft-${n}@work.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDraft body ${CANARY_BODY}\r\n`;
}
const stdB64 = (s: string): string => btoa(s);
const urlB64 = (s: string): string => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
/** The write requests the provider received, as {route, method, path, bodyType, body}. */
const writesOf = (w: MailHttpWorld): { route: string | null; method: string | undefined; path: string; bodyType: string | undefined; body: string | undefined }[] =>
  w.requests().filter((r) => r.method !== undefined).map((r) => ({ route: r.route, method: r.method, path: r.path, bodyType: r.bodyType, body: r.body }));

function httpWriteCases(t: Target): ConformanceCase[] {
  const H = { world: 'http' } as const;
  const msg = (w: MailHttpWorld, n: number): MailCoreMessageSeed => {
    const seed = seedOf(w);
    const list = newestFirst(seed, roleContainer(seed, 'inbox').id);
    return list[list.length - n] ?? fail(`no inbox message ${n}`);
  };
  const idOf = (w: MailHttpWorld, n: number): LocalId => msg(w, n).id as LocalId;
  const graphPath = (id: string, tail = ''): string => `/v1.0/me/messages/${encodeURIComponent(id)}${tail}`;
  const gmailPath = (id: string, tail: string): string => `/gmail/v1/users/me/messages/${id}/${tail}`;
  const flagRoute = (w: MailHttpWorld): string => (w.provider() === 'graph' ? 'message-flags' : 'message-modify');
  const state = (w: MailHttpWorld, id: string): NonNullable<ReturnType<MailHttpWorld['messageState']>> => w.messageState(id) ?? fail(`the provider holds no message ${id}`);
  const refused = async (p: Promise<unknown>, codes: readonly string[], what: string): Promise<void> => {
    let thrown: unknown = null;
    let ok = false;
    try {
      await p;
      ok = true;
    } catch (e) {
      thrown = e;
    }
    check(!ok, `${what}: expected a refusal, but the call succeeded`);
    check(thrown instanceof BridgeError && codes.includes(thrown.code), `${what}: expected ${codes.join(' or ')}, got ${describeThrown(thrown)}`);
  };
  const update = (c: MailConnector): NonNullable<MailConnector['update']> => (c.update ?? fail('the connector has no update')).bind(c);
  const save = (c: MailConnector): NonNullable<MailConnector['saveDraft']> => (c.saveDraft ?? fail('the connector has no saveDraft')).bind(c);

  const cases: ConformanceCase[] = [
    def('mail.http.update-flags', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const graph = w.provider() === 'graph';
      const ids = [idOf(w, 2), idOf(w, 5)];
      const out = await updated(c, ids, { markRead: true, flagged: true }, undefined, 'mark read and flag');
      eq(verdicts(out, ids), ids.map(() => [true, null]), 'the verdicts');
      eq(moves(out, ids), ids.map((id) => [true, graph ? null : id]), 'newLocal (null on Graph, the id on Gmail)');
      eq(out.firstFatal, null, 'firstFatal');
      eq(writesOf(w), ids.map((id) => (graph
        ? { route: 'message-flags', method: 'PATCH', path: graphPath(id), bodyType: 'json', body: '{"isRead":true,"flag":{"flagStatus":"flagged"}}' }
        : { route: 'message-modify', method: 'POST', path: gmailPath(id, 'modify'), bodyType: 'json', body: '{"addLabelIds":["STARRED"],"removeLabelIds":["UNREAD"]}' })), 'the write requests');
      for (const id of ids) {
        const s = state(w, id);
        eq([s.seen, s.flagged], [true, true], `${id}: read and flagged now`);
      }
      const back = await updated(c, ids, { markRead: false, flagged: false }, undefined, 'mark unread and unflag');
      eq(verdicts(back, ids), ids.map(() => [true, null]), 'the verdicts (back)');
      eq(writesOf(w).slice(2).map((x) => x.body), ids.map(() => (graph ? '{"isRead":false,"flag":{"flagStatus":"notFlagged"}}' : '{"addLabelIds":["UNREAD"],"removeLabelIds":["STARRED"]}')), 'the bodies (back)');
      for (const id of ids) eq([state(w, id).seen, state(w, id).flagged], [false, false], `${id}: unread and unflagged now`);
      check(w.requests().every((r) => r.method === undefined || r.route === flagRoute(w)), 'no write request on another route');
    }, H),
    def('mail.http.update-move', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const graph = w.provider() === 'graph';
      const dest = await resolved(c, { ref: graph ? 'Projects' : 'Clients/Acme', field: 'moveTo' }, 'the destination');
      const id = idOf(w, 1);
      const out = await updated(c, [id], { moveTo: { local: dest.local } }, undefined, 'move to the destination');
      eq(moves(out, [id]), [[true, id]], 'newLocal: the id of the answer (the same id: immutable ids)');
      eq(writesOf(w), [graph
        ? { route: 'message-move', method: 'POST', path: graphPath(id.toString(), '/move'), bodyType: 'json', body: '{"destinationId":"AQMkProjects01"}' }
        : { route: 'message-modify', method: 'POST', path: gmailPath(id, 'modify'), bodyType: 'json', body: '{"addLabelIds":["Label_7"],"removeLabelIds":["INBOX"]}' }], 'the write request');
      if (graph) eq(state(w, id).container, 'AQMkProjects01', 'the folder now');
      else eq([...state(w, id).labels], ['Label_7'], 'the labels now');
      eq(out.firstFatal, null, 'firstFatal');
      if (graph) {
        // Without immutable ids Graph answers 201 with a NEW id: that is newLocal, and the old id is gone.
        const n = openHttp(t, { mode: 'write', setup: (x) => x.moveIssuesNewIds() });
        const d = await resolved(n.c, { ref: 'Projects', field: 'moveTo' }, 'the destination');
        const old = idOf(n.w, 1);
        const r = resultOf(await updated(n.c, [old], { moveTo: { local: d.local } }, undefined, 'move with a new id'), old, 'the result');
        check(r.ok && r.newLocal !== null && r.newLocal !== old, `newLocal must be the new id the answer carried, got ${show(r)}`);
        eq(n.w.messageState(old), null, 'the old id is gone');
        eq(state(n.w, r.newLocal ?? '').container, 'AQMkProjects01', 'the message under its new id');
      }
    }, H),
    def('mail.http.update-trash', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const graph = w.provider() === 'graph';
      const trash = await resolved(c, { role: 'trash' }, 'the trash role');
      const id = idOf(w, 1);
      const out = await updated(c, [id], { moveTo: { local: trash.local } }, undefined, 'move to Trash');
      eq(verdicts(out, [id]), [[true, null]], 'the verdict');
      eq(writesOf(w), [graph
        ? { route: 'message-move', method: 'POST', path: graphPath(id, '/move'), bodyType: 'json', body: '{"destinationId":"deleteditems"}' }
        : { route: 'message-trash', method: 'POST', path: gmailPath(id, 'trash'), bodyType: 'empty', body: '' }], 'the write request (Gmail: the trash route, an empty body, no modify)');
      if (graph) eq(state(w, id).container, 'AQMkDeletedItems', 'the folder now');
      else check(state(w, id).labels.includes('TRASH') && !state(w, id).labels.includes('INBOX'), `the labels now: ${show(state(w, id).labels)}`);
    }, H),
    def('mail.http.update-archive', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const graph = w.provider() === 'graph';
      const archive = await resolved(c, { role: 'archive' }, 'the archive role');
      eq(archive.role, 'archive', 'the role');
      if (!graph) {
        eq(w.requests().length, 0, 'Gmail resolves the virtual archive container with no request');
        eq([archive.kind, archive.selectable], ['virtual', false], 'a virtual container nothing can be searched in');
      }
      const id = idOf(w, 1);
      const out = await updated(c, [id], { moveTo: { local: archive.local } }, undefined, 'move to the archive');
      eq(verdicts(out, [id]), [[true, null]], 'the verdict');
      eq(writesOf(w), [graph
        ? { route: 'message-move', method: 'POST', path: graphPath(id, '/move'), bodyType: 'json', body: '{"destinationId":"archive"}' }
        : { route: 'message-modify', method: 'POST', path: gmailPath(id, 'modify'), bodyType: 'json', body: '{"removeLabelIds":["INBOX"]}' }], 'the write request');
      if (graph) eq(state(w, id).container, 'AQMkArchive', 'the folder now');
      else check(!state(w, id).labels.includes('INBOX'), `INBOX is gone: ${show(state(w, id).labels)}`);
    }, H),
    def('mail.http.update-archive-missing', async () => {
      const probe = openHttp(t, { mode: 'write' });
      if (probe.w.provider() === 'gmail') {
        await rejects(probe.c.resolveContainer({ ref: 'archive', field: 'moveTo' }), 'not_found', { field: 'moveTo' }, 'the keyword "archive" as a ref');
        eq(probe.w.requests().length, 0, 'requests');
        return;
      }
      const a = openHttp(t, { mode: 'write', setup: (x) => x.dropRole('archive') });
      await rejects(a.c.resolveContainer({ role: 'archive' }), 'unsupported', { reason: 'folder_role_missing' }, 'resolveContainer of a missing Archive folder');
      eq(statusEvents(a.w), [], 'status events at the absent site');
      // The folder vanishes between the resolution and the move: the provider answers 404 for the move to `archive`.
      const b = openHttp(t, { mode: 'write', setup: (x) => x.statusAt('message-move', 1, 404) });
      const archive = await resolved(b.c, { role: 'archive' }, 'the archive role');
      await rejects(update(b.c)([idOf(b.w, 1)], { moveTo: { local: archive.local } }, undefined), 'unsupported', { reason: 'folder_role_missing' }, 'a move to an Archive folder that is gone');
      eq(statusEvents(b.w), [['message-move', '404']], 'status events');
      eq(writesOf(b.w).length, 1, 'one move request (never retried)');
    }, H),
    def('mail.http.update-protected', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      for (const role of ['drafts', 'sent'] as const) {
        const target = await resolved(c, { role }, `the ${role} role`);
        await refused(update(c)([idOf(w, 1)], { moveTo: { local: target.local } }, undefined), ['internal', 'unsupported'], `a move into ${role}`);
      }
      eq(w.writeRequests(), 0, 'write requests');
    }, H),
    def('mail.http.write-read-call', async () => {
      const { c, w, unchecked } = openHttp(t, { mode: 'read' });
      const id = idOf(w, 1);
      await rejects(update(c)([id], { markRead: true }, undefined), 'internal', { reason: 'read_session' }, 'update in a read call (checked)');
      await rejects(save(c)(w.composeDraft(draftRaw(1)), { container: { local: id } }), 'internal', { reason: 'read_session' }, 'saveDraft in a read call (checked)');
      // Beneath the core's refusal the handle itself refuses the connector's own write, before any request, as production's
      // handles refuse it in a read call of a writable binding (S2, review finding C-2; it was disabled{read_only} while the
      // kit modelled every read call as a binding that may not write): internal{route_refused}.
      const u = unchecked();
      await rejects((u.update ?? fail('update is not implemented')).call(u, [id], { markRead: true }, undefined), 'internal', { reason: 'route_refused' }, 'update in a read call (the connector over the handles)');
      await rejects((u.saveDraft ?? fail('saveDraft is not implemented')).call(u, w.composeDraft(draftRaw(1)), { container: { local: id } }), 'internal', { reason: 'route_refused' }, 'saveDraft in a read call (the connector over the handles)');
      eq([w.writeRequests(), w.upstreamRequests()], [0, 0], 'write requests and requests');
    }, H),
    def('mail.http.write-status-mapping', async () => {
      const cases: readonly (readonly [number, string | undefined])[] = [[400, undefined], [401, undefined], [403, undefined], [404, undefined], [409, undefined], [412, undefined], [429, '120'], [429, undefined], [500, undefined], [503, undefined]];
      for (const [status, retryAfter] of cases) {
        const probe = openHttp(t, { mode: 'write' });
        const route = flagRoute(probe.w);
        const { c, w } = openHttp(t, { mode: 'write', setup: (x) => x.statusAt(route, 1, status, retryAfter) });
        const id = idOf(w, 2);
        const what = `update answered ${status}${retryAfter !== undefined ? ` (Retry-After ${retryAfter})` : ''}`;
        if (status === 404) {
          const out = await updated(c, [id], { markRead: true }, undefined, what);
          eq(verdicts(out, [id]), [[false, 'not_found']], `${what}: the verdict`);
          eq(out.firstFatal, null, `${what}: firstFatal`);
        } else {
          const expected = status === 409 || status === 412 ? new BridgeError('conflict') : linkedStatusError(linkedProvider(w), status, retryAfter ?? null);
          const e = await rejects(update(c)([id], { markRead: true }, undefined), expected.code, null, what);
          eq(e.detail, expected.detail, `${what}: the detail`);
        }
        eq(statusEvents(w), [[route, String(status)]], `${what}: status events`);
        eq(writesOf(w).length, 1, `${what}: write requests (never retried)`);
      }
    }, H),
    def('mail.http.update-partial', async () => {
      const probe = openHttp(t, { mode: 'write' });
      const route = flagRoute(probe.w);
      const { c, w } = openHttp(t, { mode: 'write', setup: (x) => x.statusAt(route, 2, 503) });
      const ids = [idOf(w, 1), idOf(w, 2), idOf(w, 3)];
      const out = await updated(c, ids, { markRead: false }, undefined, 'update whose second id fails');
      eq(verdicts(out, ids), [[true, null], [false, 'upstream_unavailable'], [false, 'upstream_unavailable']], 'the verdicts');
      eq(out.firstFatal, { code: 'upstream_unavailable', detail: {} }, 'firstFatal');
      eq(writesOf(w).length, 2, 'write requests (none for the id after the failure)');
    }, H),
    def('mail.http.save-draft', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const graph = w.provider() === 'graph';
      const drafts = await resolved(c, { role: 'drafts' }, 'the drafts role');
      const raw = draftRaw(1);
      const m = w.composeDraft(raw);
      const out = parsed(MailAppendedDto, await save(c)(m, { container: { local: drafts.local } }), 'saveDraft');
      const made = w.createdDrafts();
      eq(made.map((d) => d.raw), [raw], 'the provider holds exactly the composed bytes as a draft');
      eq(out.local, made[0]?.id ?? null, `the result local is the id of ${DRAFT_ID_NOTE}`);
      eq(writesOf(w), [graph
        ? { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', bodyType: 'mime-base64', body: stdB64(raw) }
        : { route: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', bodyType: 'json', body: `{"message":{"raw":"${urlB64(raw)}"}}` }], 'the write request');
      const s = state(w, made[0]?.id ?? '');
      check(s.draft, 'the created message is a draft');
      if (graph) eq(s.container, 'AQMkDrafts', 'saved in Drafts');
      else eq([...s.labels], ['DRAFT'], 'the labels');
    }, H),
    def('mail.http.save-draft-refused', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      const drafts = await resolved(c, { role: 'drafts' }, 'the drafts role');
      const into = { container: { local: drafts.local } };
      const composedMsg = w.composeDraft(draftRaw(1));
      await refused(save(c)({ ...composedMsg, mode: 'send' }, into), ['internal'], 'a send-mode message');
      const stranger = draftRaw(2);
      await refused(save(c)({ ...composedMsg, bytes: enc(stranger) }, into), ['internal'], 'bytes the call never composed');
      await refused(save(c)({ ...composedMsg, bytes: enc(`${draftRaw(1)} `) }, into), ['internal'], 'the composed bytes with one byte added');
      if (w.provider() === 'gmail') {
        await refused(save(c)(composedMsg, { ...into, threadRef: '18c2f0a1b2c3d4ff' }), ['internal'], 'a thread id threadRef never returned in this call');
      }
      eq(w.writeRequests(), 0, 'write requests');
      eq(w.createdDrafts(), [], 'drafts created');
    }, H),
    def('mail.http.thread-ref', async () => {
      const { c, w } = openHttp(t, { mode: 'write' });
      if (w.provider() === 'graph') {
        check(typeof (c as { threadRef?: unknown }).threadRef !== 'function', 'the Graph connector has no threadRef');
        return;
      }
      const m = msg(w, 1);
      const threadRef = c.threadRef ?? fail('the Gmail connector has no threadRef');
      const thread = await threadRef.call(c, m.id as LocalId);
      eq(thread, m.id, 'the threadId of the message (its own thread in the fixture)');
      eq(pathsOf(w), [`/gmail/v1/users/me/messages/${m.id}?format=minimal`], 'the minimal read');
      const drafts = await resolved(c, { role: 'drafts' }, 'the drafts role');
      const raw = draftRaw(3);
      await save(c)(w.composeDraft(raw), { container: { local: drafts.local }, threadRef: thread });
      eq(writesOf(w).map((x) => x.body), [`{"message":{"raw":"${urlB64(raw)}","threadId":"${m.id}"}}`], 'the draft carries exactly that thread');
      eq(w.createdDrafts().map((d) => d.threadId), [m.id], 'the provider\'s draft is in the thread');
      const gone = openHttp(t, { mode: 'write', setup: (x) => x.statusAt('message', 1, 404) });
      await rejects((gone.c.threadRef ?? fail('no threadRef')).call(gone.c, m.id as LocalId), 'not_found', { field: 'replyToId' }, 'the original is gone');
      eq(statusEvents(gone.w), [['message-thread', '404']], 'status events');
    }, H),
    def('mail.http.write-outcome-unknown', async () => {
      const probe = openHttp(t, { mode: 'write' });
      const graph = probe.w.provider() === 'graph';
      // A non-idempotent POST: draft create. A 5xx and a timeout are both an unknown outcome, after one request.
      for (const [label, setup] of [['a 503', (x: MailHttpWorld) => x.statusAt('draft-create', 1, 503)], ['a timeout', (x: MailHttpWorld) => x.slowAt('draft-create', 1, 20_001)]] as const) {
        const { c, w } = openHttp(t, { mode: 'write', setup });
        const drafts = await resolved(c, { role: 'drafts' }, 'the drafts role');
        await rejects(save(c)(w.composeDraft(draftRaw(1)), { container: { local: drafts.local } }), 'outcome_unknown', null, `saveDraft after ${label}`);
        eq(writesOf(w).length, 1, `${label}: draft create requests (never retried)`);
      }
      if (graph) {
        // A move is a POST too: the id after an unknown outcome is not tried.
        const { c, w } = openHttp(t, { mode: 'write', setup: (x) => x.statusAt('message-move', 1, 503) });
        const dest = await resolved(c, { ref: 'Projects', field: 'moveTo' }, 'the destination');
        const ids = [idOf(w, 1), idOf(w, 2)];
        const out = await updated(c, ids, { moveTo: { local: dest.local } }, undefined, 'a move answered 503');
        eq(verdicts(out, ids), [[false, 'outcome_unknown'], [false, 'upstream_unavailable']], 'the verdicts');
        eq(out.firstFatal, null, 'firstFatal (an unknown outcome is not fatal)');
        eq(writesOf(w).length, 1, 'move requests');
        // A PATCH is idempotent: a timeout is upstream_unavailable.
        const p = openHttp(t, { mode: 'write', setup: (x) => x.slowAt('message-flags', 1, 20_001) });
        await rejects(update(p.c)([idOf(p.w, 1)], { markRead: true }, undefined), 'upstream_unavailable', { reason: 'timeout' }, 'a PATCH past its timeout');
      } else {
        // Gmail modify and trash are idempotent: a 5xx or a timeout is upstream_unavailable.
        const trashed = openHttp(t, { mode: 'write', setup: (x) => x.statusAt('message-trash', 1, 503) });
        const trash = await resolved(trashed.c, { role: 'trash' }, 'the trash role');
        await rejects(update(trashed.c)([idOf(trashed.w, 1)], { moveTo: { local: trash.local } }, undefined), 'upstream_unavailable', { reason: 'gmail_status' }, 'a trash answered 503');
        const slow = openHttp(t, { mode: 'write', setup: (x) => x.slowAt('message-modify', 1, 20_001) });
        await rejects(update(slow.c)([idOf(slow.w, 1)], { markRead: true }, undefined), 'upstream_unavailable', { reason: 'timeout' }, 'a modify past its timeout');
      }
    }, H),
  ];
  // The capability a connector must declare for the case to apply (so a read-only connector can list the case as not applicable,
  // with a reason, instead of failing it). `update` itself has no capability in the vocabulary (flag changes need none), so the
  // flag-only cases carry none: a connector that has no `update` at all skips them in its own suite.
  const needs: Readonly<Record<string, string>> = {
    'mail.http.update-move': 'mail.update.move', 'mail.http.update-trash': 'mail.update.move', 'mail.http.update-archive': 'mail.update.move',
    'mail.http.update-archive-missing': 'mail.update.move', 'mail.http.update-protected': 'mail.update.move',
    'mail.http.save-draft': 'mail.draft', 'mail.http.save-draft-refused': 'mail.draft', 'mail.http.thread-ref': 'mail.draft',
    'mail.http.write-read-call': 'mail.draft', 'mail.http.write-outcome-unknown': 'mail.draft',
  };
  return cases.map((c) => (Object.prototype.hasOwnProperty.call(needs, c.name) ? { ...c, needs: needs[c.name] as string } : c));
}

// =====================================================================================================================
// The reads and answers the owner's mail filter rests on: describe (optional), and what is not there

/** The connector's describe, parsed (a runner skips these cases for a connector without one). */
async function described(c: MailConnector, ids: readonly LocalId[], o: MailDescribeOptions, what: string): Promise<MailDescribeDto> {
  const fn = c.describe;
  if (typeof fn !== 'function') return fail(`${what}: the connector has no describe`);
  return parsed(MailDescribeDto, await fn.call(c, ids, o), what);
}
/** Per item: [id, 'found'] or [id, error, reason]. */
function itemsOf(d: MailDescribeDto): unknown[] {
  return d.items.map((x) => (x.found ? [x.local, 'found'] : [x.local, x.error, x.reason ?? null]));
}
function envelopesOf(d: MailDescribeDto): MailEnvelopeDto[] {
  const out: MailEnvelopeDto[] = [];
  for (const x of d.items) if (x.found) out.push(x.envelope);
  return out;
}
/** An envelope without where it is listed from: the fields a search and describe give alike, whatever was searched. */
function judged(e: MailEnvelopeDto): unknown {
  const { containers: _containers, containerName: _containerName, ...rest } = e;
  return rest;
}
/** `p` rejects with the answer `a` (`field`: the input field of the call). */
async function answersMissing(p: Promise<unknown>, a: MailMissingAnswer, field: string | null, what: string): Promise<void> {
  const e = await rejects(p, a.code, null, what);
  const d = e.detail as Readonly<Record<string, unknown>>;
  eq([d.field ?? null, d.reason ?? null], [a.field === 'input' ? field : (a.field ?? null), a.reason ?? null], `${what}: field and reason`);
}
const present = <T>(v: T | null, what: string): T => v ?? fail(`MAIL_MISSING_ANSWERS has no ${what}`);

function filterCases(t: Target): MailConformanceCase[] {
  return [
    def('mail.core.describe', async () => {
      const { c, w } = openCore(t);
      const listed = await listing(c, undefined, 'listContainers()');
      const canaries = w.canaries();
      const named = listed.find((x) => canaries.some((k) => x.fullName.includes(k))) ?? fail('a canary-named container is listed');
      const folder = await resolved(c, { ref: named.fullName, field: 'folder' }, 'the canary-named container by name');
      const inbox = await resolved(c, { role: 'inbox' }, 'resolveContainer({role:"inbox"})');
      const inboxes = listed.filter((x) => x.role === 'inbox').map((x) => x.local);
      for (const snippets of [false, true]) {
        for (const searched of [folder, inbox]) {
          const what = `${searched === inbox ? 'the inbox' : 'a named folder'}${snippets ? ', with snippets' : ''}`;
          const page = await searchPage(c, { container: searched.local, includeSnippets: snippets }, { limit: 10, position: null }, `search of ${what}`);
          check(page.items.length > 0, `search of ${what} found nothing`);
          const asked = page.items.map((x) => x.local).reverse();
          const bodies = w.bodyRequests();
          const d = await described(c, asked, { snippets, mode: 'get' }, `describe of ${what}`);
          eq(itemsOf(d), asked.map((id) => [id, 'found']), `${what}: one found item per id, in the order asked`);
          // A snippet's source is the first bytes of the message; without snippets no body is read at all.
          if (!snippets) eq(w.bodyRequests(), bodies, `${what}: body requests`);
          for (const e of envelopesOf(d)) {
            const shown = page.items.find((x) => x.local === e.local) ?? fail(`${what}: the search did not list ${e.local}`);
            eq(judged(e), judged(shown), `${what}: the envelope, field for field, as the search listed it`);
            if (searched === inbox) check(e.containers.some((x) => inboxes.includes(x)), `${what}: no container is the listed inbox (${show(e.containers)})`);
            else eq([...e.containers].sort(), [...shown.containers].sort(), `${what}: the containers`);
          }
        }
      }
      eq(w.writeRequests(), 0, 'write requests');
      eq((await described(c, [], { snippets: false, mode: 'update' }, 'describe of no id')).items, [], 'no id, no item');
    }, { optionalMethod: 'describe' }),
    def('mail.describe.missing', async () => {
      const { c, w } = open(t, { mode: 'write', setup: (world) => world.primeFolderCache() });
      const here = msgLocal('INBOX', UV.inbox, 2);
      const deleted = msgLocal('INBOX', UV.inbox, 99);
      const stale = msgLocal('INBOX', UV.inbox + 1, 1);
      const gone = msgLocal('Ghost', 5, 1);
      const elsewhere = msgLocal('Archive', UV.archive, 1);
      const also = msgLocal('INBOX', UV.inbox, 1);
      const d = await described(c, [here, deleted, stale, gone, elsewhere, also], { snippets: false, mode: 'update' }, 'describe of six ids');
      eq(itemsOf(d), [
        [here, 'found'], [deleted, 'not_found', null], [stale, 'stale_id', null], [gone, 'not_found', 'mailbox'], [elsewhere, 'found'], [also, 'found'],
      ], 'one item per id, in the order asked');
      const archived = ICLOUD_MAIL_SEED.mailboxes.find((b) => b.name === 'Archive')?.messages.find((m) => m.uid === 1) ?? fail('no Archive message');
      eq(envelopesOf(d), [
        envelope('INBOX', UV.inbox, inboxMessage(2), false), envelope('Archive', UV.archive, archived, false), envelope('INBOX', UV.inbox, inboxMessage(1), false),
      ], 'the envelopes, as a search gives them');
      eq(verbs(w), ['EXAMINE', 'UID FETCH', 'EXAMINE', 'EXAMINE', 'EXAMINE', 'UID FETCH'], 'commands');
      eq(sent(w, 'EXAMINE').map((x) => x.mailbox), ['INBOX', 'INBOX', 'Ghost', 'Archive'], 'the mailboxes examined, in order of first appearance');
      check(!w.folderCacheHeld(), 'the folder cache was dropped for the missing mailbox (forgetFolders)');
      const withSnippet = await described(c, [here], { snippets: true, mode: 'get' }, 'describe with snippets');
      eq(envelopesOf(withSnippet), [envelope('INBOX', UV.inbox, inboxMessage(2), true)], 'the envelope with its snippet source');
    }, { world: 'imap', optionalMethod: 'describe' }),
    def('mail.http.describe', async () => {
      const { c, w } = openHttp(t);
      const graph = w.provider() === 'graph';
      const seed = seedOf(w);
      const inboxSeed = roleContainer(seed, 'inbox');
      const oldestFirst = newestFirst(seed, inboxSeed.id).reverse();
      const flagged = oldestFirst[2] ?? fail('no third inbox message');
      const first = oldestFirst[0] ?? fail('no inbox message');
      const absent = (graph ? 'AAMkMsg9999' : '18c2f0a1b2c3d4fe') as LocalId;
      const ids = [flagged.id as LocalId, absent, first.id as LocalId];
      const route = graph ? 'message-meta' : 'message';
      const listed = await listing(c, undefined, 'listContainers()');
      const inbox = listed.find((x) => x.role === 'inbox') ?? fail('no listed inbox');
      const before = w.requests().length;
      const d = await described(c, ids, { snippets: false, mode: 'update' }, 'describe');
      eq(itemsOf(d), [[flagged.id, 'found'], [absent, 'not_found', null], [first.id, 'found']], 'one item per id, in the order asked');
      const reads = w.requests().slice(before);
      eq(reads.map((r) => [r.route, r.method ?? 'GET']), ids.map(() => [route, 'GET']), 'one read per id');
      for (const id of ids) {
        const path = reads.find((r) => r.path.includes(`/messages/${encodeURIComponent(id)}?`))?.path ?? fail(`no read of ${id}`);
        if (graph) check(path.includes('?$select=id,receivedDateTime,from,') && path.includes(',parentFolderId&$expand='), `the read's target: ${path}`);
        else check(path.includes('?format=metadata&metadataHeaders=From'), `the read's target: ${path}`);
      }
      eq(statusEvents(w), [], 'status events for a message that is gone');
      eq(envelopesOf(d).map((e) => [e.local, e.containers, e.containerName]), [flagged, first].map((m) => (graph
        ? [m.id, [`id:${inboxSeed.id}`], inbox.fullName]
        : [m.id, gmailLabelIdsOf(m), 'INBOX'])), 'the containers and their name');
      const ceiling = t.manifest.decl.limits.concurrency;
      check(w.maxInFlight() <= ceiling, `at most the declaration's request ceiling (${ceiling}) in flight (saw ${w.maxInFlight()})`);
      // Graph makes no request for a folder's name: without a listing in the call there is none.
      if (graph) {
        const alone = openHttp(t);
        const one = await described(alone.c, [first.id as LocalId], { snippets: false, mode: 'get' }, 'describe alone');
        eq(envelopesOf(one).map((e) => e.containerName), [''], 'no name without a listing');
        eq(routesOf(alone.w), ['message-meta'], 'one request');
      }
      const busy = openHttp(t, { setup: (x) => x.statusAt(route, 1, 429, '30') });
      const expected = linkedStatusError(linkedProvider(busy.w), 429, '30');
      const e = await rejects(described(busy.c, [first.id as LocalId], { snippets: false, mode: 'get' }, 'describe answered 429'), expected.code, null, 'describe answered 429');
      eq(e.detail, expected.detail, 'the detail of a 429');
      const broken = openHttp(t, { setup: (x) => x.malformedAt(route, 1) });
      await rejects(described(broken.c, [first.id as LocalId], { snippets: false, mode: 'get' }, 'a malformed answer'), 'upstream_unavailable',
        { reason: graph ? 'graph_malformed' : 'gmail_malformed' }, 'a malformed answer');
      const bad = openHttp(t);
      await rejects(described(bad.c, [first.id as LocalId, 'has space' as LocalId], { snippets: false, mode: 'get' }, 'a malformed id'), 'internal', null, 'a malformed id');
      eq(bad.w.requests().length, 0, 'requests before every id was checked');
    }, { world: 'http', optionalMethod: 'describe' }),
    def('mail.fetch.missing-answers', async () => {
      const table = MAIL_MISSING_ANSWERS.imap;
      const setup = (world: MailConformanceWorld): void => { world.removeMailbox('Archive'); world.primeFolderCache(); };
      const { c } = open(t, { setup });
      const absent = msgLocal('INBOX', UV.inbox, 99);
      const gone = msgLocal('Archive', UV.archive, 1);
      const stale = msgLocal('INBOX', UV.inbox + 1, 1);
      for (const mode of ['get', 'attachment'] as const) {
        await answersMissing(c.fetchMessage(absent, { mode }), table[mode], null, `${mode} of an absent message`);
        await answersMissing(c.fetchMessage(gone, { mode }), present(table.mailboxGone, 'mailboxGone'), null, `${mode} in a missing mailbox`);
        await answersMissing(c.fetchMessage(stale, { mode }), present(table.stale, 'stale'), null, `${mode} with a stale id`);
      }
      for (const field of ['replyToId', 'forwardId'] as const) {
        const o = { mode: 'original', field } as const;
        await answersMissing(c.fetchMessage(absent, o), table.original, field, `original (${field}) of an absent message`);
        await answersMissing(c.fetchMessage(gone, o), present(table.mailboxGoneOriginal, 'mailboxGoneOriginal'), field, `original (${field}) in a missing mailbox`);
        await answersMissing(c.fetchMessage(stale, o), present(table.staleOriginal, 'staleOriginal'), field, `original (${field}) with a stale id`);
      }
      check(table.thread === null && c.threadRef === undefined, 'no threadRef');
      for (const field of ['folder', 'moveTo'] as const) {
        await answersMissing(c.resolveContainer({ ref: 'Nope', field }), table.folderByName, field, `a missing folder by name (${field})`);
      }
      await answersMissing(c.resolveContainer({ role: 'archive' }), table.folderByRole, null, 'a missing folder by role');
      check(table.folderByLocal === null, 'IMAP answers no error for a folder by local');
      await resolved(c, { local: boxLocal('Ghost') }, 'an unlisted folder by local');
      const writer = open(t, { mode: 'write', setup });
      const ids = [absent, stale, gone];
      const out = await updated(writer.c, ids, { flagged: true }, undefined, 'update of ids that are not there');
      eq(verdicts(out, ids), [[false, table.update], [false, table.updateStale], [false, table.update]], 'the verdicts of update');
      eq(out.firstFatal, null, 'firstFatal');
    }, { world: 'imap' }),
    def('mail.http.missing-answers', async () => {
      const { c, w } = openHttp(t);
      const graph = w.provider() === 'graph';
      const table = MAIL_MISSING_ANSWERS[graph ? 'graph-mail' : 'gmail-mail'];
      const absent = (graph ? 'AAMkMsg9999' : '18c2f0a1b2c3d4fe') as LocalId;
      for (const mode of ['get', 'attachment'] as const) await answersMissing(c.fetchMessage(absent, { mode }), table[mode], null, `${mode} of an absent message`);
      for (const field of ['folder', 'moveTo'] as const) {
        await answersMissing(c.resolveContainer({ ref: 'No Such Folder 9', field }), table.folderByName, field, `a missing folder by name (${field})`);
      }
      await answersMissing(c.resolveContainer({ local: (graph ? 'id:AQMkNoSuchFolder1' : 'Label_999') as LocalId }),
        present(table.folderByLocal, 'folderByLocal'), null, 'a missing folder by local');
      if (graph) {
        const without = openHttp(t, { setup: (x) => x.dropRole('archive') });
        await answersMissing(without.c.resolveContainer({ role: 'archive' }), table.folderByRole, null, 'a missing folder by role');
      }
      const writer = openHttp(t, { mode: 'write' });
      for (const field of ['replyToId', 'forwardId'] as const) {
        await answersMissing(writer.c.fetchMessage(absent, { mode: 'original', field }), table.original, field, `original (${field}) of an absent message`);
      }
      const thread = writer.c.threadRef;
      if (table.thread === null) check(thread === undefined, 'no threadRef');
      else await answersMissing((thread ?? fail('the connector has no threadRef')).call(writer.c, absent), table.thread, null, 'threadRef of an absent message');
      const out = await updated(writer.c, [absent], { markRead: true }, undefined, 'update of an absent message');
      eq(verdicts(out, [absent]), [[false, table.update]], 'the verdict of update');
      eq(out.firstFatal, null, 'firstFatal');
    }, { world: 'http' }),
  ];
}

/** The 61 cases written for the IMAP world (each tagged 'imap'; otherwise exactly as written above). */
function imapCases(t: Target): ConformanceCase[] {
  return [...listingCases(t), ...resolveCases(t), ...searchCases(t), ...fetchCases(t), ...updateCases(t), ...appendCases(t), ...generalCases(t)]
    .map((c) => ({ ...c, world: 'imap' as const }));
}

/** The mail suite (C§15): the IMAP world's cases (over the fresh ICLOUD_MAIL_SEED world of their own handles), then the
 *  cases of every world, then the HTTP world's (over GRAPH_MAIL_SEED or GMAIL_MAIL_SEED, by the declaration's provider). */
export const mailConformance: ConformanceSuite<MailConnector> = {
  category: 'mail',
  fixtures: ICLOUD_MAIL_SEED,
  cases: (t) => [...imapCases(t), ...coreCases(t), ...httpCases(t), ...httpWriteCases(t), ...filterCases(t)],
};
