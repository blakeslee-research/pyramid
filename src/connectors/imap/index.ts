// The generic IMAP mail connector (GATEWAY-CONTRACTS C§3, C§6.2; the mail connector interface of
// src/categories/mail/dto.ts). The `icloud-mail` preset (src/connectors/icloud-mail/index.ts) runs this same code over its
// own declaration: the two differ only in their declarations (fixed iCloud hosts against hosts from settings).
//
// WHAT IT IS. The IMAP protocol work of the old mail service (src/mail/service.ts at commit 20dd784, before it became a
// facade; line numbers below are that commit's, and that version is kept as the test oracle
// test/oracle/mail-service-head.ts), MOVED here statement by statement: the folder listing and its STATUS loop
// (:744-765), folder resolution (:547-548, :796, :889, :402, :414, :622), examineRef and examineFolder (:342-363), the
// search (:798-813), the reads of mail_get (:823-830), mail_get_attachment (:863-869) and of a reply's or forward's
// original (:366-374), the update groups (updateGroup :472-510 and the group loops :565-582 and :707-724), the draft
// APPEND (:390-398, :404-405) and the Sent copy APPEND (:420). The commands, their arguments, their order and every
// error mapping around them are the old service's; the call's one IMAP session (opened by the core, which runs circuit,
// login quota, lease, TLS, login, LOGOUT and lease release) is reached only through `h.imap(kind, work)`, whose facade
// copies every argument and answers frozen data.
//
// PROVIDER ACCOUNTS (S5a). The generic connector (not the iCloud preset) also reads folder names by the wider table of
// src/protocols/imap/folders.ts, for the role hints that protect Drafts and Sent as destinations; the session resolves the
// roles with the same table. VIEWS: a mailbox flagged \All, \Flagged or \Important lists messages kept in other mailboxes; it is
// marked `searchFolder`, which the owner's mail filter reads (a message listed from a view does not say which folder holds it).
//
// WHAT IT IS NOT. No policy, quota, gate, protection rule or capability check (the category does those, in the old
// service's order); no presentation and no untrusted text (results are raw strings and bytes: the header block, the snippet's
// first bytes, the message bytes); no id beyond this connector's own local ids (src/protocols/imap/local-id.ts); no
// retry of anything (a lost write is the session's outcome_unknown, passed on). No module-level state: everything lives
// in one create(h) call, i.e. one connector instance for one tool call.
//
// Results are plain data the category re-validates (connector output schemas, SEC-79). Every value written below goes
// into an object, array, map or set this file created; nothing a handle returned is changed (connector rules C10-C11).
import { asLocal, BridgeError, defineConnector, KIT_LIMITS, type ErrorCode } from '../../gateway/kit';
import type {
  ComposedMessage, ConnectorHandles, ConnectorImpl, ImapAppendFlag, ImapAppended, ImapFolder, ImapFolderRole, ImapFolderView, ImapHandle,
  ImapSelected, ImapStoreFlag, ImapSummary, LocalId, MailCapability,
} from '../../gateway/contract';
import type {
  MailAppendedDto, MailAppendOptions, MailChange, MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef,
  MailDescribeDto, MailDescribeItemDto, MailDescribeOptions,
  MailEnvelopeDto, MailErrorDto, MailFetchedDto, MailFetchOptions, MailListOptions, MailPageRequest, MailQuery, MailRole,
  MailSearchPageDto, MailUpdateOptions, MailUpdateOutcomeDto, MailUpdateResultDto,
} from '../../categories/mail/dto';
import { internalDateToIso, toMailFlags } from '../../protocols/imap/client';
import { isInbox, isSelectable, isViewFlagged, roleOf, sameFolder, wideNameRole } from '../../protocols/imap/folders';
import {
  packImapPosition, packMailboxLocal, packMessageLocal, unpackImapPosition, unpackMailboxLocal, unpackMessageLocal,
} from '../../protocols/imap/local-id';
import { isFullParse } from '../../protocols/mime/parse';
import { imap as imapDecl } from './manifest';

/** STATUS (fresh counts) for at most this many folders of one listing (the old service's STATUS_MAX). */
const STATUS_MAX = 200;
/** STATUS calls stop when this much time or less is left before the deadline (the old service's STATUS_RESERVE_MS). */
const STATUS_RESERVE_MS = 5_000;

const internal = (): BridgeError => new BridgeError('internal');

// ---------------------------------------------------------------------------------------------------------------------
// Local ids (the forms of src/protocols/imap/local-id.ts, branded with the kit's asLocal)

/** The container local of a mailbox name; a name that has none (cannot come from LIST) fails closed. */
function containerLocal(name: string): LocalId {
  const local = packMailboxLocal(name);
  if (local === null) throw internal();
  return asLocal(local);
}

/** The message local of `uid`; where encodeMessageId throws (internal), this throws internal too. */
function messageLocal(mailbox: string, uidValidity: number, uid: number): LocalId {
  const local = packMessageLocal(mailbox, uidValidity, uid);
  if (local === null) throw internal();
  return asLocal(local);
}

/** The old service's messageIdOrNull: null when the server handed back something that cannot form an id. */
function messageLocalOrNull(mailbox: string, uidValidity: number | null, uid: number | undefined): LocalId | null {
  if (uidValidity === null || uid === undefined) return null;
  const local = packMessageLocal(mailbox, uidValidity, uid);
  return local === null ? null : asLocal(local);
}

/** The mailbox name a container local the category resolved stands for; anything else is a category bug: internal. */
function mailboxOf(local: unknown): string {
  const name = typeof local === 'string' ? unpackMailboxLocal(local) : null;
  if (name === null) throw internal();
  return name;
}

// ---------------------------------------------------------------------------------------------------------------------
// Containers: role and role hints (the rule the mail category's protected-folder, Trash and Drafts tests read)

function holds(holder: string | null, name: string): boolean {
  return holder !== null && sameFolder(holder, name);
}

/** The key sameFolder compares on: every spelling of INBOX is one folder, every other name is itself. */
function canonicalFolder(name: string): string {
  return isInbox(name) ? 'INBOX' : name;
}

/** One folder as the view lists it: its first entry in listing order, and the lower-cased flags of all its entries. */
interface FolderGroup { readonly first: ImapFolder; readonly flags: ReadonlySet<string> }
interface FolderIndex { readonly get: (canonical: string) => FolderGroup | undefined }

/**
 * One pass over the entries: per canonical name (the key sameFolder compares on), the first entry listed and the union of
 * the lower-cased flags of every entry. Two maps this call creates; nothing the view holds is written.
 */
function indexFolders(view: ImapFolderView): FolderIndex {
  const firsts = new Map<string, ImapFolder>();
  const flagSets = new Map<string, Set<string>>();
  for (const e of view.entries) {
    const key = canonicalFolder(e.name);
    if (!firsts.has(key)) firsts.set(key, e);
    let flags = flagSets.get(key);
    if (flags === undefined) {
      flags = new Set<string>();
      flagSets.set(key, flags);
    }
    for (const f of e.flags) flags.add(f.toLowerCase());
  }
  return {
    get: (canonical) => {
      const first = firsts.get(canonical);
      const flags = flagSets.get(canonical);
      return first === undefined || flags === undefined ? undefined : { first, flags };
    },
  };
}

/**
 * The container `name` described from `view` (and `index`, indexFolders(view)), listed or not. role = roleOf over the session's resolved roles. roleHints =
 * every other role the view assigns to the same folder, the roles the flags of its entries imply and the roles its
 * lower-cased name implies (the old service's refuseProtectedDestination, isTrashDestination, isDraftsIn and isTrashIn tests), in
 * MAIL_ROLES order, without role. `wide` (the generic connector): the wider name table implies roles too. `searchFolder` marks a
 * view (isViewFlagged), whichever server lists it. A container that is not listed keeps the name it was resolved by, one path segment and
 * selectable true.
 */
function describe(name: string, view: ImapFolderView, index: FolderIndex, wide: boolean,
  counts: { readonly messages: number | null; readonly unseen: number | null } | null): MailContainerDto {
  const group = index.get(canonicalFolder(name));
  const entry = group === undefined ? undefined : group.first;
  const fullName = entry === undefined ? name : entry.name;
  const role = roleOf(fullName, view.roles);
  const flags = group === undefined ? new Set<string>() : group.flags;
  const lower = fullName.toLowerCase();
  const roles = view.roles;
  // Listed folders only: what an unlisted name answers is restated by the mail filter (missing.ts missingContainer), under which
  // a hidden folder and a missing one must look the same.
  const named = wide && entry !== undefined ? wideNameRole(entry) : null;
  const inbox = holds(roles.inbox, fullName);
  const sent = holds(roles.sent, fullName) || flags.has('\\sent') || lower === 'sent' || lower === 'sent messages' || named === 'sent';
  const drafts = holds(roles.drafts, fullName) || flags.has('\\drafts') || lower === 'drafts' || named === 'drafts';
  const trash = holds(roles.trash, fullName) || flags.has('\\trash') || lower === 'trash' || lower === 'deleted messages' || named === 'trash';
  const junk = holds(roles.junk, fullName) || flags.has('\\junk') || named === 'junk';
  const archive = holds(roles.archive, fullName) || flags.has('\\archive') || named === 'archive';
  const hints: MailRole[] = [];
  if (inbox && role !== 'inbox') hints.push('inbox');
  if (sent && role !== 'sent') hints.push('sent');
  if (drafts && role !== 'drafts') hints.push('drafts');
  if (trash && role !== 'trash') hints.push('trash');
  if (junk && role !== 'junk') hints.push('junk');
  if (archive && role !== 'archive') hints.push('archive');
  const path = entry !== undefined && entry.delimiter !== null ? fullName.split(entry.delimiter) : [fullName];
  return {
    local: containerLocal(fullName),
    name: path.at(-1) ?? fullName,
    fullName,
    path,
    kind: 'folder',
    role,
    roleHints: hints,
    selectable: entry === undefined ? true : isSelectable(entry),
    messages: counts === null ? null : counts.messages,
    unseen: counts === null ? null : counts.unseen,
    ...(isViewFlagged(flags) ? { searchFolder: true as const } : {}),
  };
}

/** One container described from a view read for it alone (no counts): the entries are indexed once. */
function describeIn(name: string, view: ImapFolderView, wide: boolean): MailContainerDto {
  return describe(name, view, indexFolders(view), wide, null);
}

/** What resolveContainer was asked for, read from the variant's own fields (exactly one variant, else internal). */
type Wanted =
  | { readonly kind: 'role'; readonly role: ImapFolderRole }
  | { readonly kind: 'ref'; readonly text: string; readonly field: 'folder' | 'moveTo' }
  | { readonly kind: 'local'; readonly name: string };

function wanted(ref: MailContainerRef): Wanted {
  const { role, ref: text, field, local } = ref as { readonly role?: unknown; readonly ref?: unknown; readonly field?: unknown; readonly local?: unknown };
  if (typeof role === 'string' && text === undefined && local === undefined) return { kind: 'role', role: role as ImapFolderRole };
  if (typeof text === 'string' && (field === 'folder' || field === 'moveTo') && role === undefined && local === undefined) {
    return { kind: 'ref', text, field };
  }
  if (local !== undefined && role === undefined && text === undefined) return { kind: 'local', name: mailboxOf(local) };
  throw internal();
}

// ---------------------------------------------------------------------------------------------------------------------
// Envelopes (raw material only: the category's presenter runs the old service's envelopeOf functions on it)

/** One message in the block form: the header block and the snippet's first bytes as the listing FETCH returned them. */
function envelope(sel: ImapSelected, uid: number, m: ImapSummary, withSnippet: boolean): MailEnvelopeDto {
  return {
    local: messageLocal(sel.name, sel.uidValidity, uid),
    containers: [containerLocal(sel.name)],
    containerName: sel.name,
    receivedAt: internalDateToIso(m.internalDate),
    flags: toMailFlags(m.flags),
    sizeBytes: m.size,
    hasAttachments: null,
    snippet: withSnippet && m.snippet !== null ? { kind: 'mime', bytes: m.snippet } : null,
    headerBlock: m.header,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Errors as data (update's firstFatal: only the detail keys the closed error shape allows for the code, whatever the error
// carried: a `field` belongs to not_found and stale_id, which are never fatal; a hint is a linked provider's, never an IMAP
// connector's; `limit` is too_large's and `retryAfterSec` rate_limited's)

/** /^[a-z][a-z0-9_]{0,40}$/ without a shared RegExp object. */
function isReason(s: unknown): s is string {
  if (typeof s !== 'string' || s.length < 1 || s.length > 41) return false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    const letter = c >= 97 && c <= 122;
    if (i === 0 ? !letter : !(letter || (c >= 48 && c <= 57) || c === 95)) return false;
  }
  return true;
}

const isCount = (n: unknown, lo: number, hi: number): n is number => typeof n === 'number' && Number.isInteger(n) && n >= lo && n <= hi;

function fatalOf(e: BridgeError): MailErrorDto {
  const d = e.detail;
  return {
    code: e.code as MailErrorDto['code'],
    detail: {
      ...(isReason(d.reason) ? { reason: d.reason } : {}),
      ...(e.code === 'too_large' && isCount(d.limit, 0, 1_000_000_000) ? { limit: d.limit } : {}),
      ...(e.code === 'rate_limited' && isCount(d.retryAfterSec, 1, 3600) ? { retryAfterSec: d.retryAfterSec } : {}),
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The connector

/** One id of an update, as its local id spells it. */
interface UpdateRef { readonly id: LocalId; readonly mailbox: string; readonly uidValidity: number; readonly uid: number }
/** One mailbox group of an update: the ids naming that mailbox (as spelled), and where they go (null: they stay). */
interface UpdateGroup { readonly mailbox: string; readonly refs: readonly UpdateRef[]; readonly dest: string | null }

/** What the generic connector adds to the shared code; the iCloud preset passes nothing. */
export interface ImapMailOptions {
  /** Read folder names by the wider table (wideNameRole). */
  readonly wideNames?: boolean;
}

/** A connector instance over the handles of one binding in one tool call (no I/O here). */
export function createImapMail(h: ConnectorHandles<unknown>, options: ImapMailOptions = {}): MailConnector {
  const wide = options.wideNames === true;
  const handle = h.imap;
  if (handle === undefined) throw internal();
  const imap: ImapHandle = handle;

  async function listContainers(o?: MailListOptions): Promise<MailContainerListDto> {
    const counts = o !== undefined && o.counts === true;
    const fresh = o !== undefined && o.fresh === true;
    return imap('read', async (s) => {
      const view = await s.folders(fresh ? { fresh: true } : undefined);
      const index = indexFolders(view);
      const out: MailContainerDto[] = [];
      let statusCalls = 0;
      let vanished = false;
      for (const e of view.entries) {
        let c: { readonly messages: number | null; readonly unseen: number | null } | null = null;
        if (counts && isSelectable(e) && statusCalls < STATUS_MAX && h.deadlineAt - h.now() > STATUS_RESERVE_MS) {
          statusCalls += 1;
          try {
            const st = await s.status(e.name);
            c = { messages: st.messages, unseen: st.unseen };
          } catch (err) {
            if (!(err instanceof BridgeError) || !s.usable) throw err;
            if (err.code === 'not_found') vanished = true;   // counts stay null; the folder list is re-read next time
          }
        }
        out.push(describe(e.name, view, index, wide, c));
      }
      if (vanished) await s.forgetFolders();
      return out;
    });
  }

  async function resolveContainer(ref: MailContainerRef): Promise<MailContainerDto> {
    const want = wanted(ref);
    return imap('read', async (s) => {
      if (want.kind === 'role') {
        const name = await s.roleFolder(want.role);
        return describeIn(name, await s.folders(), wide);
      }
      if (want.kind === 'ref') {
        const name = await s.resolveFolder(want.text, want.field);
        return describeIn(name, await s.folders(), wide);
      }
      // A local: the current view, no refresh (served from the session's memo when the call already read it).
      return describeIn(want.name, await s.folders(), wide);
    });
  }

  async function search(q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    const mailbox = mailboxOf(q.container);
    const pos = page.position === null ? null : unpackImapPosition(page.position);
    if (page.position !== null && pos === null) throw internal();
    const withSnippets = q.includeSnippets === true;
    return imap('read', async (s) => {
      let sel: ImapSelected;
      try {
        sel = await s.examine(mailbox, pos !== null ? { expectUidValidity: pos.uv } : {});
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'not_found') await s.forgetFolders();
        throw e;
      }
      const found = await s.search({
        ...(q.from !== undefined ? { from: q.from } : {}),
        ...(q.to !== undefined ? { to: q.to } : {}),
        ...(q.subject !== undefined ? { subject: q.subject } : {}),
        ...(q.text !== undefined ? { text: q.text } : {}),
        ...(q.since !== undefined ? { since: q.since } : {}),
        ...(q.before !== undefined ? { before: q.before } : {}),
        ...(q.unreadOnly === true ? { unseen: true } : {}),
        ...(q.flaggedOnly === true ? { flagged: true } : {}),
        ...(pos !== null ? { uidBelow: pos.u } : {}),
      }, page.limit);
      const summaries = await s.fetchSummaries(found.uids, withSnippets ? { snippetBytes: KIT_LIMITS.snippetFetchBytes } : {});
      const items = summaries.map((m) => envelope(sel, m.uid, m, withSnippets));
      const last = found.uids.at(-1);
      let next: MailSearchPageDto['next'] = null;
      if (found.more && last !== undefined && last > 1) {
        next = packImapPosition(sel.name, sel.uidValidity, last);
        if (next === null) throw internal();
      }
      return { items, next };
    });
  }

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    const ref = unpackMessageLocal(id);
    if (ref === null) throw internal();
    const mode = o.mode;
    let field: 'replyToId' | 'forwardId' | undefined;
    if (o.mode === 'original') {
      if (o.field !== 'replyToId' && o.field !== 'forwardId') throw internal();
      field = o.field;
    } else if (mode !== 'get' && mode !== 'attachment') {
      throw internal();
    }
    const notFound = (): BridgeError => (field !== undefined ? new BridgeError('not_found', { field }) : new BridgeError('not_found'));
    const bodyOptions = (size: number): { readonly partialBytes?: number } => (isFullParse(size) ? {} : { partialBytes: KIT_LIMITS.partialFetchBytes });
    return imap('read', async (s) => {
      // examineRef: the id's mailbox, requiring its UIDVALIDITY.
      let sel: ImapSelected;
      try {
        sel = await s.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'not_found') {
          await s.forgetFolders();
          throw new BridgeError('not_found', field !== undefined ? { field } : { reason: 'mailbox' });
        }
        if (e instanceof BridgeError && e.code === 'stale_id' && field !== undefined) throw new BridgeError('stale_id', { field });
        throw e;
      }
      if (mode === 'get') {
        // FLAGS, RFC822.SIZE and INTERNALDATE in one listing FETCH (BODY.PEEK: never sets \Seen).
        const listed = await s.fetchSummaries([ref.uid]);
        const m = listed.at(0);
        if (m === undefined) throw notFound();
        const size = m.size ?? (await s.fetchSize(ref.uid));
        if (size === null) throw notFound();
        const bytes = await s.fetchBody(ref.uid, bodyOptions(size));
        if (bytes === null) throw notFound();
        return { mode: 'get', bytes, sizeBytes: size, envelope: envelope(sel, ref.uid, m, false) };
      }
      const size = await s.fetchSize(ref.uid);
      if (size === null) throw notFound();
      if (mode === 'attachment') {
        // Attachments of messages over 4 MiB are not read at all (nothing is fetched).
        if (!isFullParse(size)) throw new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
        const bytes = await s.fetchBody(ref.uid);
        if (bytes === null) throw notFound();
        return { mode: 'attachment', bytes, sizeBytes: size };
      }
      const bytes = await s.fetchBody(ref.uid, bodyOptions(size));
      if (bytes === null) throw notFound();
      return { mode: 'original', bytes, sizeBytes: size };
    });
  }

  async function update(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions): Promise<MailUpdateOutcomeDto> {
    // Groups by mailbox AS SPELLED IN THE ID, in order of first appearance (the old service's groupByMailbox).
    const refs: UpdateRef[] = [];
    const mailboxes: string[] = [];
    for (const id of ids) {
      const r = unpackMessageLocal(id);
      if (r === null) throw internal();
      refs.push({ id, mailbox: r.mailbox, uidValidity: r.uidValidity, uid: r.uid });
      if (!mailboxes.includes(r.mailbox)) mailboxes.push(r.mailbox);
    }
    // Destinations: moveTo for every group; else the group's own entry of the per-source table, read through its own
    // properties only (null: the group stays); else none.
    const moveTo = change.moveTo === undefined ? null : mailboxOf(change.moveTo.local);
    const perSource = new Map<string, string | null>();
    const table = o === undefined ? undefined : o.destinations;
    if (table !== undefined) {
      for (const [source, target] of Object.entries(table)) perSource.set(source, target === null ? null : mailboxOf(target.local));
    }
    const groups: UpdateGroup[] = mailboxes.map((mailbox) => ({
      mailbox,
      refs: refs.filter((r) => r.mailbox === mailbox),
      dest: moveTo !== null ? moveTo : (perSource.get(containerLocal(mailbox)) ?? null),
    }));
    const plus: ImapStoreFlag[] = [];
    const minus: ImapStoreFlag[] = [];
    if (change.markRead === true) plus.push('\\Seen');
    if (change.markRead === false) minus.push('\\Seen');
    if (change.flagged === true) plus.push('\\Flagged');
    if (change.flagged === false) minus.push('\\Flagged');

    return imap('write', async (s) => {
      const out = new Map<string, MailUpdateResultDto>();
      const fail = (r: UpdateRef, error: ErrorCode): void => {
        out.set(r.id, { local: r.id, ok: false, newLocal: null, error });
      };
      // updateGroup: SELECT, the UIDVALIDITY check, the presence FETCH, STORE + then -, then the move.
      const runGroup = async (g: UpdateGroup): Promise<void> => {
        const sel = await s.select(g.mailbox);
        const live = g.refs.filter((r) => {
          if (r.uidValidity === sel.uidValidity) return true;
          fail(r, 'stale_id');
          return false;
        });
        if (live.length === 0) return;
        // UID STORE/MOVE silently skip missing UIDs: find out which messages exist first (BODY.PEEK, changes nothing).
        const listed = await s.fetchSummaries(live.map((r) => r.uid));
        const present = new Set<number>();
        for (const m of listed) present.add(m.uid);
        const targets = live.filter((r) => {
          if (present.has(r.uid)) return true;
          fail(r, 'not_found');
          return false;
        });
        if (targets.length === 0) return;
        const uids = targets.map((r) => r.uid);
        if (plus.length > 0) await s.storeFlags(uids, '+', plus);
        if (minus.length > 0) await s.storeFlags(uids, '-', minus);
        const dest = g.dest;
        if (dest === null || sameFolder(dest, sel.name)) {
          for (const r of targets) out.set(r.id, { local: r.id, ok: true, newLocal: null, error: null });
          return;
        }
        const moved = await s.move(uids, dest);
        const newUids = new Map<number, number>();
        for (const [from, to] of moved.newUids) newUids.set(from, to);
        const mapped = moved.uidValidity !== null && newUids.size > 0;
        for (const r of targets) {
          const newUid = newUids.get(r.uid);
          // With a COPYUID mapping, a UID it does not list was not moved (it vanished meanwhile).
          if (mapped && newUid === undefined) fail(r, 'not_found');
          else out.set(r.id, { local: r.id, ok: true, newLocal: messageLocalOrNull(dest, moved.uidValidity, newUid), error: null });
        }
      };

      let firstFatal: MailErrorDto | null = null;
      let broken = false;
      for (const g of groups) {
        if (broken) {
          for (const r of g.refs) fail(r, 'upstream_unavailable');
          continue;
        }
        try {
          await runGroup(g);
        } catch (e) {
          if (!(e instanceof BridgeError)) throw e;
          if (e.code === 'not_found' && e.detail.reason === 'mailbox') await s.forgetFolders();
          for (const r of g.refs) if (!out.has(r.id)) fail(r, e.code);
          if (firstFatal === null && e.code !== 'not_found' && e.code !== 'stale_id' && e.code !== 'outcome_unknown') firstFatal = fatalOf(e);
          if (!s.usable) broken = true;
        }
      }
      const results = ids.map((id): MailUpdateResultDto => out.get(id) ?? { local: id, ok: false, newLocal: null, error: 'internal' });
      return { results, firstFatal };
    });
  }

  /**
   * The messages named by `ids` as the listing shows them (the mail filter's read): per mailbox and UIDVALIDITY of the
   * ids, in order of first appearance, EXAMINE expecting it, then the search's listing FETCH of those UIDs. Read
   * commands only. A missing mailbox is handled as fetchMessage handles it (forgetFolders), but answered as items.
   */
  async function describeIds(ids: readonly LocalId[], o: MailDescribeOptions): Promise<MailDescribeDto> {
    const { snippets } = o as { readonly snippets?: unknown };
    if (typeof snippets !== 'boolean') throw internal();
    // Every id is read before the first command, so a malformed one sends nothing.
    const refs: UpdateRef[] = [];
    const sources: { readonly mailbox: string; readonly uidValidity: number }[] = [];
    for (const id of ids) {
      const r = unpackMessageLocal(id);
      if (r === null) throw internal();
      refs.push({ id, mailbox: r.mailbox, uidValidity: r.uidValidity, uid: r.uid });
      if (!sources.some((x) => x.mailbox === r.mailbox && x.uidValidity === r.uidValidity)) sources.push({ mailbox: r.mailbox, uidValidity: r.uidValidity });
    }
    if (refs.length === 0) return { items: [] };
    const groups = sources.map((x) => ({
      mailbox: x.mailbox,
      uidValidity: x.uidValidity,
      refs: refs.filter((r) => r.mailbox === x.mailbox && r.uidValidity === x.uidValidity),
    }));
    return imap('read', async (s) => {
      const out = new Map<string, MailDescribeItemDto>();
      for (const g of groups) {
        let sel: ImapSelected;
        try {
          sel = await s.examine(g.mailbox, { expectUidValidity: g.uidValidity });
        } catch (e) {
          if (e instanceof BridgeError && e.code === 'not_found') {
            await s.forgetFolders();
            for (const r of g.refs) out.set(r.id, { local: r.id, found: false, error: 'not_found', reason: 'mailbox' });
            continue;
          }
          if (e instanceof BridgeError && e.code === 'stale_id') {
            for (const r of g.refs) out.set(r.id, { local: r.id, found: false, error: 'stale_id' });
            continue;
          }
          throw e;
        }
        const uids: number[] = [];
        for (const r of g.refs) if (!uids.includes(r.uid)) uids.push(r.uid);
        const summaries = await s.fetchSummaries(uids, snippets ? { snippetBytes: KIT_LIMITS.snippetFetchBytes } : {});
        for (const r of g.refs) {
          const m = summaries.find((x) => x.uid === r.uid);
          if (m !== undefined) out.set(r.id, { local: r.id, found: true, envelope: envelope(sel, m.uid, m, snippets) });
        }
      }
      return { items: ids.map((id): MailDescribeItemDto => out.get(id) ?? { local: id, found: false, error: 'not_found' }) };
    });
  }

  /** APPEND to the container the category resolved; the result's local from APPENDUID (null without it). */
  async function append(m: ComposedMessage, o: MailAppendOptions, flags: readonly ImapAppendFlag[], forgetOnNotFound: boolean): Promise<MailAppendedDto> {
    const mailbox = mailboxOf(o.container.local);
    return imap('write', async (s) => {
      let appended: ImapAppended | null;
      try {
        appended = await s.append(mailbox, m.bytes, flags);
      } catch (e) {
        if (forgetOnNotFound && e instanceof BridgeError && e.code === 'not_found') await s.forgetFolders();
        throw e;
      }
      return { local: appended === null ? null : messageLocalOrNull(mailbox, appended.uidValidity, appended.uid) };
    });
  }

  return Object.freeze({
    listContainers,
    resolveContainer,
    search,
    fetchMessage,
    update,
    describe: describeIds,
    /** \Seen \Draft; not_found drops the folder cache, every error is rethrown unchanged (the category adds its hint). */
    saveDraft: (m: ComposedMessage, o: MailAppendOptions): Promise<MailAppendedDto> => append(m, o, ['\\Seen', '\\Draft'], true),
    /** \Seen; every error rethrown, no cache drop (the old service's Sent copy appended directly). */
    saveSentCopy: (m: ComposedMessage, o: MailAppendOptions): Promise<MailAppendedDto> => append(m, o, ['\\Seen'], false),
  });
}

/**
 * The code half for an IMAP declaration whose base capabilities are `base`: the capabilities are the base list, plus
 * mail.update.move when the logged-in session advertises MOVE or UIDPLUS (the old service's move check, from the capabilities
 * cached at login: no command is sent). Called only inside a call, on the call's session.
 */
export function imapMailImpl(base: readonly MailCapability[], options?: ImapMailOptions): ConnectorImpl<MailConnector, MailCapability, unknown> {
  return {
    capabilities: async (h: ConnectorHandles<unknown>): Promise<readonly MailCapability[]> => {
      const imap: ImapHandle | undefined = h.imap;
      if (imap === undefined) throw internal();
      return imap('read', async (s) => {
        const out = base.slice();
        if ((s.hasCapability('MOVE') || s.hasCapability('UIDPLUS')) && !out.includes('mail.update.move')) out.push('mail.update.move');
        return out;
      });
    },
    create: (h: ConnectorHandles<unknown>): MailConnector => createImapMail(h, options),
  };
}

/** The generic IMAP connector: its declaration (by identity) and this code. */
export const imapConnector = defineConnector(imapDecl, imapMailImpl(imapDecl.baseCapabilities, { wideNames: true }));
