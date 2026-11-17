// The mail category's entries (D6b stage 1): the bodies of the three mail facades MOVED AS THEY WERE, statement for
// statement, from src/mail/service.ts (the iCloud account), src/linked/graph.ts (Microsoft 365) and src/linked/gmail.ts
// (Gmail), which were re-export shims of this module under their old names until D6c deleted them:
//
//   createIcloudMailEntry  was createMailService      (src/mail/service.ts)
//   createGraphMailEntry   was createGraphMailService  (src/linked/graph.ts)
//   createGmailMailEntry   was createGmailMailService  (src/linked/gmail.ts)
//
// Each is `(deps, sctx) =>` exactly the object of today, with today's methods, errors, log lines and order of calls. The
// three headers below are the old files' own, kept with their code. The only edits to the moved code are the import paths
// and two renames forced by sharing one module: the helpers the linked facades take from src/protocols/mailrest/common
// are imported as linkedErrName and linkedIntArg (the iCloud facade has its own errName and intArg, with other bodies).
//
// D6b STAGE 2 additions (everything else is still the moved code): the account of a call is the call's target binding, by its
// connector (mailGroupOf / createMailEntryFor below: icloud-mail → the iCloud entry, graph-mail → the Graph entry, gmail-mail →
// the Gmail entry); `search` takes an optional `folderRef` and `update` an optional `moveToRef` next to the strings they always
// took (a folder the tool layer classified as a role, an exact mailbox name or a container local id; resolved in the entry's own
// session against a listing taken in the call, fresh for a write; ops/folders.ts resolveMailFolderRef), and `listFolders` an
// optional `{ containers: true }`. WITHOUT THEM NOTHING DIFFERS FROM BEFORE, byte for byte (every service-level test and the frozen
// comparisons see today's results); with them the results gain what the new contract shows (container facts, `received`, null
// flags and size of the linked accounts), made by the presenters and operations.
import { normalizeAddress } from '../../core/address';
import type { Family } from '../../core/config';
import type { AppDeps, ServiceContext } from '../../core/context';
import { BridgeError } from '../../core/errors';
import {
  decodeCursor, decodeGmailMessageId, decodeM365MessageId, decodeMessageId, ID_PATTERNS, queryHash, type MessageId,
} from '../../core/ids';
import { LIMITS } from '../../core/limits';
import type { EffectivePolicy } from '../../core/policy';
import { requireBindingPolicy } from '../../config/binding-policy';
import type {
  AttachmentContent, ComposeRequest, DraftResult, MailEnvelope, MailFolder, MailMessage, MailSearchQuery, MailService,
  MailUpdateRequest, MailUpdateResult, Page, ReadMailService, SendResult,
} from '../../core/services';
import { stateCall, type MailRemoveTarget } from '../../core/state';
import { runLinkedMailCall, runMailCall } from '../../gateway/call-context';
import { linkedAccountFor, openVault, type LinkedApi } from '../../gateway/oauth/access';
import {
  errName as linkedErrName, intArg as linkedIntArg, maxCharsArg, searchArgs, searchHashInput,
} from '../../protocols/mailrest/common';
import { isFolderRef, isSkip, isSkipToken } from '../../protocols/mailrest/graph';
import { mailDraft, mailSend, type MailComposeArgs } from './ops/compose';
import { isMailFolderRef, listMailFolders, type MailFolderRef } from './ops/folders';
import { getGmailAttachment, getGmailMessage, listGmailFolders, searchGmail } from './ops/linked-gmail';
import { getGraphAttachment, getGraphMessage, listGraphFolders, searchGraph } from './ops/linked-graph';
import { getMailAttachment, getMailMessage, type MailMessageRef } from './ops/read';
import { runMailRemove } from './ops/remove';
import { searchMail, type MailSearchArgs } from './ops/search';
import { runMailUpdate, type MailUpdateArgs } from './ops/update';
import { ATTACHMENTS_LISTED_MAX } from './present/icloud';

// The names the three old modules have always exported, each re-exported from the one place that uses it.
/** Addresses returned per field (search listings, mail_get) and attachments listed per message: the presenter's caps. */
export { ATTACHMENTS_LISTED_MAX, GET_ADDRESSES_MAX, LIST_ADDRESSES_MAX } from './present/icloud';
/** mail_list_folders: more folders than this → too_large{too_many_folders} (the folder listing operation). */
export { FOLDERS_LISTED_MAX } from './ops/folders';
/** gate_refused{protected_folder}'s hint and the trash cap's reason and hint (the update operation). */
export { PROTECTED_FOLDER_HINT, TRASH_CAP_HINT, TRASH_CAP_REASON } from './ops/update';
/** The `remove` refusals' hints (owner decision 45; the remove operation). */
export { REMOVE_ARCHIVE_MISSING_HINT, REMOVE_TRASH_MISSING_HINT } from './ops/remove';
/** The outcome_unknown hint of a send whose SMTP answer was lost after the message was transmitted (SEC-38). */
export { uncertainSendHint } from './ops/compose';
/** claimOnce('sent-append', Message-ID) lifetime (§7 tool 8): the call context's claim. */
export { SENT_CLAIM_TTL_SEC } from '../../gateway/call-context';
/** Graph's well-known folder names for the bridge's roles; the most folders listed. */
export { GRAPH_FOLDERS_MAX, GRAPH_ROLE_FOLDERS } from '../../protocols/mailrest/graph';
/** System labels for the bridge's roles (Gmail has no archive label); the All Mail pseudo-folder's name. */
export { ALL_MAIL, GMAIL_ROLE_LABELS } from '../../protocols/mailrest/gmail';

// =============================================================================================
// The iCloud account (was src/mail/service.ts). Its header, as it was:
//
// MailService (DESIGN §6.7, §7 tools 2–8, §9.1–§9.3) for the live iCloud account: the FACADE of the mail category
// (D4c-mail plan §1.2, §1.3). `createMailService(deps, sctx)` keeps its export, its signature and its results, so the MCP
// tools and every caller see the same service. Each method does HERE, in today's order and with today's
// errors, everything that comes before the session: the family check, the re-validation of every input, the write policy
// and, for `remove` only, the owner's removed-mail choice. It then runs ONE call through the call context
// (src/gateway/call-context.ts runMailCall: the call's one IMAP session, opened exactly where this service has always
// opened it, the IMAP connector behind the checked connector, and the call context) with ONE category operation
// (src/categories/mail/ops/), which does the rest in today's order:
//
//   method         tool                 here, before the session                             session  operation
//   listFolders    mail_list_folders    family mail.read                                     read     listMailFolders
//   search         mail_search          family mail.read; the query; its hash; the cursor    read     searchMail
//   get            mail_get             family mail.read; the id; maxChars                    read     getMailMessage
//   getAttachment  mail_get_attachment  family mail.read; the id; the index; maxChars         read     getMailAttachment
//   update         mail_update          family mail.write; the request; the write policy     write    runMailUpdate
//                                       `remove` only: then the owner's choice (Durable Object)        runMailRemove
//   saveDraft      mail_draft           family mail.write; the message; the write policy     write    mailDraft
//   send           mail_send            family mail.send; the message; a recipient unless a   write    mailSend
//                                       reply; the write policy
//
// This file reaches neither IMAP nor SMTP (no session, no client, no socket), and its only Durable Object call is that
// removed-mail read. No Workers-runtime module is imported and core/egress.ts is not imported as a value (the Node
// integration tests load this module).
//
// Security properties enforced for every call, whatever the caller (the MCP tool layer, or anything else) does:
//  - family flags: reads need mail.read, flag/move/draft need mail.write, send needs mail.send; otherwise `disabled`
//    (here, first);
//  - every input is re-validated before any I/O (ids, folders, search terms, dates, limits, addresses, sizes) (here);
//  - the binding's write policy (GATEWAY-DESIGN §8) is resolved before any I/O of a write or send; read-only answers
//    disabled{read_only} and nothing is sent, saved or changed (here; the call context hands this very policy object to
//    the operation, so every later decision reads the same policy);
//  - outbound gate (§6.9 rule 1, SEC-18): the composed message's final envelope (To + Cc + Bcc after reply defaults,
//    which come from the attacker-controlled original) goes through the policy-based recipient decision
//    (decideRecipientsFor, over the resolved policy); SMTP is used if and only if EVERY recipient is allowlisted, the
//    allowlist is valid, the policy is not draft-only and the daily send cap (only when the policy sets one) permits,
//    and then RCPT TO is sent for exactly the gate's list (re-checked against the policy and the envelope right
//    before submission, and refused by the call context unless the bytes are this call's composed message and the
//    recipients its recorded decision). Otherwise the message is saved in Drafts and the result says so. A Durable
//    Object failure on the way fails closed (no send) (the send operation, ops/compose.ts, and the call context);
//  - replies and forwards derive recipients, subject and threading headers only through composeMessage (header hygiene,
//    bare addresses, Message-ID syntax checks, SEC-44); nothing from the original reaches the gate any other way (the
//    call context's compose);
//  - reads use EXAMINE and BODY.PEEK only (never \Seen); trash is a move to the Trash role folder, never permanent
//    deletion (SEC-21); a move within one folder is a no-op; nothing is ever moved INTO Drafts or Sent (review D-2:
//    the owner sends what is in Drafts, so a planted "draft" would bypass the outbound gate) (the IMAP connector and the
//    update operation, ops/update.ts);
//  - `remove` moves to the Archive role folder, or to Trash if the owner chose Trash on the owner page (Durable Object
//    `control.mail_remove_to`, read HERE only for `remove`, after the write policy and before any session). Drafts go to
//    Trash; a message already in Trash is left there, and so is one already in Archive when removed mail goes to
//    Archive; a missing Archive folder is refused before any quota or write. Nothing is ever deleted permanently,
//    and nothing goes to Trash unless `trash`, a `moveTo` naming Trash, the owner's Trash setting or a draft put it
//    there (the remove operation, ops/remove.ts);
//  - daily caps (SEC-22), each optional (the resolved policy's caps, none = no cap): send, drafts and mail-updates per
//    UTC day in the DO, plus mail-trash (messages moved into Trash by either route, charged before the move: iCloud
//    empties Trash after ~30 days). A configured cap fails closed on a DO failure; with no cap the action is only
//    counted (best effort: a failure to count never blocks it) (the call context's quota, in the operations' order).
//    IMAP logins per minute (always limited) in the session (src/gateway/sessions/imap.ts);
//  - a lost write is outcome_unknown, never retried (SEC-38); a lost SMTP transaction says the message may or may not
//    have been delivered and that Sent will not hold a copy either way (it is written only after a confirmed send); a
//    failed Sent copy never re-sends and never turns a completed send into an error (the send operation);
//  - capability split: mail_send (mail.send) includes its own draft fallback, as §7 tool 8 specifies ("Send an email
//    (or draft if not allowlisted)"), so it saves a draft even when mail.write (mail_draft, mail_update) is off;
//  - every content field leaves as UntrustedText or a sanitized string, with per-field caps (SEC-30, SEC-36) (the iCloud
//    presenter, src/categories/mail/present/icloud.ts).

/**
 * mail_list_folders asks STATUS (fresh counts) for at most this many folders. The loop is the IMAP connector's
 * (src/connectors/imap/index.ts, whose own constant a connector module keeps private); test/unit/mail/service.test.ts
 * pins the behaviour at this bound.
 */
export const STATUS_MAX = 200;
/** Largest mailbox name inside a MessageId (ids carry ≤ 700 b64url chars). */
const MAX_MAILBOX_UTF8_BYTES = 525;

const SEARCH_KEYS = ['folder', 'folderRef', 'from', 'to', 'subject', 'text', 'since', 'before', 'unreadOnly', 'flaggedOnly', 'limit', 'cursor', 'includeSnippets'] as const;
const UPDATE_KEYS = ['ids', 'markRead', 'flagged', 'moveTo', 'moveToRef', 'trash', 'remove'] as const;

/** D6b stage 2: mail_search's query with the folder as the tool layer classified it (see the header). `folder` stays the caller's text. */
export type MailSearchQueryEx = MailSearchQuery & { folderRef?: MailFolderRef };
/** D6b stage 2: mail_update's request with `moveTo` as the tool layer classified it (see the header). `moveTo` stays the caller's text. */
export type MailUpdateRequestEx = MailUpdateRequest & { moveToRef?: MailFolderRef };

/** D6b stage 2: what the tool layer asks of `listFolders`: the container facts (id, path, kind) instead of today's four fields. */
export interface ListFoldersOpts { readonly containers?: boolean }

/** The connector of a binding → today's service group (src/gateway/tools.ts LegacyGroup): the one place that says which entry serves which connector. */
export function mailGroupOf(connector: string): 'mail' | 'm365' | 'gmail' {
  switch (connector) {
    case 'icloud-mail': return 'mail';
    case 'graph-mail': return 'm365';
    case 'gmail-mail': return 'gmail';
    default: throw new BridgeError('disabled');
  }
}

/** The mail entry of a binding's connector for this call (the account is the call's target binding; the write half exists only for icloud-mail). */
export function createMailEntryFor(deps: AppDeps, sctx: ServiceContext, connector: string): MailService | ReadMailService {
  switch (mailGroupOf(connector)) {
    case 'mail': return createIcloudMailEntry(deps, sctx);
    case 'm365': return createGraphMailEntry(deps, sctx);
    case 'gmail': return createGmailMailEntry(deps, sctx);
  }
}
const COMPOSE_KEYS = ['to', 'cc', 'bcc', 'subject', 'body', 'replyToId', 'forwardId', 'quoteOriginal'] as const;

/** Single-line input: no C0/C1 control at all. */
const LINE_BAD_RE = /[\u0000-\u001f\u007f-\u009f]/;
/** Multi-line input: C0/C1 controls except TAB and LF. */
const TEXT_BAD_RE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/;
const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const encoder = new TextEncoder();

const invalid = (field: string): BridgeError => new BridgeError('invalid_input', { field });

// The validators answer exactly what the operations take: their argument types are these validators' results.
type MessageRef = MailMessageRef;
type ComposeArgs = MailComposeArgs;
type UpdateArgs = MailUpdateArgs;

// ---------------------------------------------------------------------------------------------
// Input re-validation (independent of the tool layer's zod schemas; nothing here does I/O)

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

function objectArg(v: unknown, field: string, keys: readonly string[]): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw invalid(field);
  for (const k of Object.keys(v)) if (!keys.includes(k)) throw invalid(k);
  return v as Record<string, unknown>;
}

function lineArg(v: unknown, field: string, max: number, min = 0): string {
  if (typeof v !== 'string' || v.length < min || v.length > max || LINE_BAD_RE.test(v)) throw invalid(field);
  return v;
}

function optLine(v: unknown, field: string, max: number): string | undefined {
  return v === undefined ? undefined : lineArg(v, field, max);
}

function textArg(v: unknown, field: string, max: number): string {
  if (typeof v !== 'string' || v.length > max || TEXT_BAD_RE.test(v)) throw invalid(field);
  return v;
}

function boolArg(v: unknown, field: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'boolean') throw invalid(field);
  return v;
}

function intArg(v: unknown, field: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) throw invalid(field);
  return v;
}

/** 'YYYY-MM-DD' naming a real calendar date (years 1–9999). */
function dateArg(v: unknown, field: string): string | undefined {
  if (v === undefined) return undefined;
  const m = typeof v === 'string' ? DATE_RE.exec(v) : null;
  if (m === null) throw invalid(field);
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = new Date(Date.UTC(2000, mo - 1, d));
  t.setUTCFullYear(y);
  if (y < 1 || mo < 1 || mo > 12 || t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d) throw invalid(field);
  return v as string;
}

/** D6b stage 2: a classified folder reference (role, local id or exact mailbox name); anything else → invalid_input{field}. */
function refArg(v: unknown, field: string): MailFolderRef {
  if (!isMailFolderRef(v)) throw invalid(field);
  const text = 'role' in v ? v.role : 'local' in v ? v.local : v.mailbox;
  if (LINE_BAD_RE.test(text)) throw invalid(field);
  return v;
}

/** A MessageId whose mailbox name can be sent safely (no controls, fits an id); else invalid_input{field}. */
function messageIdArg(v: unknown, field: string): MessageRef {
  if (typeof v !== 'string') throw invalid(field);
  let d: { mailbox: string; uidValidity: number; uid: number };
  try {
    d = decodeMessageId(v);
  } catch {
    throw invalid(field);
  }
  if (LINE_BAD_RE.test(d.mailbox) || encoder.encode(d.mailbox).byteLength > MAX_MAILBOX_UTF8_BYTES) throw invalid(field);
  return { id: v, ...d };
}

/** A recipient list: ≤ maxRecipients entries, each a valid address (returned normalized: bare, lowercase). */
function addressListArg(v: unknown, field: 'to' | 'cc' | 'bcc'): string[] {
  if (!Array.isArray(v) || v.length > LIMITS.maxRecipients) throw invalid(field);
  return v.map((a) => {
    const n = typeof a === 'string' && a.length <= 254 ? normalizeAddress(a) : null;
    if (n === null) throw invalid(field);
    return n;
  });
}

function composeArg(r: unknown): ComposeArgs {
  const o = objectArg(r, 'request', COMPOSE_KEYS);
  const to = addressListArg(o.to, 'to');
  const cc = o.cc === undefined ? undefined : addressListArg(o.cc, 'cc');
  const bcc = o.bcc === undefined ? undefined : addressListArg(o.bcc, 'bcc');
  if (to.length + (cc?.length ?? 0) + (bcc?.length ?? 0) > LIMITS.maxRecipients) throw invalid('to');
  const subject = lineArg(o.subject, 'subject', LIMITS.subjectMax);
  const body = textArg(o.body, 'body', LIMITS.composeBodyMax);
  const reply = o.replyToId === undefined ? undefined : messageIdArg(o.replyToId, 'replyToId');
  const forward = o.forwardId === undefined ? undefined : messageIdArg(o.forwardId, 'forwardId');
  if (reply !== undefined && forward !== undefined) throw invalid('forwardId');
  const quoteOriginal = boolArg(o.quoteOriginal, 'quoteOriginal');
  return {
    to, ...(cc !== undefined ? { cc } : {}), ...(bcc !== undefined ? { bcc } : {}), subject, body,
    ...(reply !== undefined ? { reply } : {}), ...(forward !== undefined ? { forward } : {}),
    ...(quoteOriginal !== undefined ? { quoteOriginal } : {}),
  };
}

function updateArg(r: unknown): UpdateArgs {
  const o = objectArg(r, 'request', UPDATE_KEYS);
  if (!Array.isArray(o.ids) || o.ids.length < 1 || o.ids.length > LIMITS.mailUpdateMaxIds) throw invalid('ids');
  const refs = o.ids.map((x) => messageIdArg(x, 'ids'));
  if (new Set(refs.map((x) => x.id)).size !== refs.length) throw invalid('ids');
  const markRead = boolArg(o.markRead, 'markRead');
  const flagged = boolArg(o.flagged, 'flagged');
  const trash = boolArg(o.trash, 'trash') === true;
  const moveTo = o.moveTo === undefined ? undefined : lineArg(o.moveTo, 'moveTo', 200, 1);
  const moveToRef = o.moveToRef === undefined ? undefined : refArg(o.moveToRef, 'moveTo');
  if (moveToRef !== undefined && moveTo === undefined) throw invalid('moveTo');
  if (moveTo !== undefined && trash) throw invalid('moveTo');
  const remove = boolArg(o.remove, 'remove') === true;
  if (remove && (trash || moveTo !== undefined)) throw invalid('remove');
  if (markRead === undefined && flagged === undefined && moveTo === undefined && !trash && !remove) throw invalid('action');
  return {
    refs, trash, remove, ...(markRead !== undefined ? { markRead } : {}), ...(flagged !== undefined ? { flagged } : {}),
    ...(moveTo !== undefined ? { moveTo } : {}), ...(moveToRef !== undefined ? { moveToRef } : {}),
  };
}

/** mail_search's query, checked, hashed and its cursor decoded: what the search operation takes. */
async function searchArg(q: unknown): Promise<MailSearchArgs> {
  const o = objectArg(q, 'query', SEARCH_KEYS);
  const folder = lineArg(o.folder, 'folder', 200, 1);
  const folderRef = o.folderRef === undefined ? undefined : refArg(o.folderRef, 'folder');
  const terms = {
    from: optLine(o.from, 'from', 200), to: optLine(o.to, 'to', 200),
    subject: optLine(o.subject, 'subject', 200), text: optLine(o.text, 'text', 200),
  };
  const since = dateArg(o.since, 'since');
  const before = dateArg(o.before, 'before');
  const unreadOnly = boolArg(o.unreadOnly, 'unreadOnly') === true;
  const flaggedOnly = boolArg(o.flaggedOnly, 'flaggedOnly') === true;
  const limit = intArg(o.limit, 'limit', 1, LIMITS.mailSearchMax);
  const includeSnippets = boolArg(o.includeSnippets, 'includeSnippets');
  if (includeSnippets === undefined) throw invalid('includeSnippets');
  // The cursor binds the criteria (not the page size or the snippet choice).
  const qh = await queryHash({
    folder, ...terms, since, before, unreadOnly: unreadOnly || undefined, flaggedOnly: flaggedOnly || undefined,
  });
  let cursor: { f: string; uv: number; u: number } | null = null;
  if (o.cursor !== undefined) {
    if (typeof o.cursor !== 'string' || !ID_PATTERNS.cursor.test(o.cursor)) throw invalid('cursor');
    const c = decodeCursor(o.cursor, 'mail', qh);
    cursor = { f: String(c.f), uv: Number(c.uv), u: Number(c.u) };
  }
  return { folder, ...(folderRef !== undefined ? { folderRef } : {}), terms, since, before, unreadOnly, flaggedOnly, limit, includeSnippets, queryHash: qh, cursor };
}

// ---------------------------------------------------------------------------------------------

export function createIcloudMailEntry(deps: AppDeps, sctx: ServiceContext): MailService {
  const { cfg, state } = deps;
  const log = sctx.log;
  const cid = sctx.correlationId;

  /** Every failure leaves as a BridgeError; anything else becomes `internal` (only the constructor name is logged). */
  async function guarded<T>(op: string, fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  /**
   * The family check, first in every method. The address it answers (the configured mail address, normalized) is the one
   * the call context composes from and submits as the envelope sender; a mail address that does not normalize is
   * `disabled` here, before anything else.
   */
  function requireFamily(f: Family): { address: string } {
    if (cfg.effective[f] !== true || cfg.mail === null) throw new BridgeError('disabled');
    const address = normalizeAddress(cfg.mail.address);
    if (address === null) throw new BridgeError('disabled');
    return { address };
  }

  /**
   * The mail binding's effective policy (GATEWAY-DESIGN §8), resolved once per instance. Called by every write and
   * send method after input validation and before any I/O: no policy → internal{policy_unavailable}, read-only →
   * disabled{read_only}, and nothing is sent, saved or changed. Reads never call it. The call context receives this very
   * object (runMailCall's `policy`), so the quotas, the gate and the recipient re-check all read it.
   */
  let resolvedPolicy: EffectivePolicy | null = null;
  function writePolicy(): EffectivePolicy {
    if (resolvedPolicy === null) resolvedPolicy = requireBindingPolicy(deps, 'mail');
    return resolvedPolicy;
  }

  /**
   * Where `remove` sends mail: the owner's choice (Durable Object, owner page), read only for `remove`, after the
   * write-policy check and before any session. Fails closed: a missing method stays internal{state_method_missing}
   * (GATEWAY-DESIGN §13.4); any other failure, or a value that is neither 'archive' nor 'trash', is
   * internal{state_unavailable}, and nothing moves. The remove operation receives the choice; it never reads it.
   */
  async function removeSetting(): Promise<MailRemoveTarget> {
    let to: unknown;
    try {
      to = await stateCall(state, 'getMailRemoveDefault');
    } catch (e) {
      // Only stateCall's missing-method error is state_method_missing (the check of src/gateway/account-state.ts, restated).
      const methodMissing = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
      log.error('internal_error', { cid, reason: methodMissing ? 'state_method_missing' : 'remove_setting_unavailable', errName: errName(e) });
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
    if (to !== 'archive' && to !== 'trash') {
      log.error('internal_error', { cid, reason: 'remove_setting_invalid', errName: typeof to });
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
    return to;
  }

  // ----- the service: the checks above, then one call (the session where today's service opened it) -----

  return {
    listFolders: (o?: ListFoldersOpts) => guarded('mail_list_folders', async (): Promise<MailFolder[]> => {
      requireFamily('mail.read');
      const containers = o?.containers === true;
      return runMailCall(deps, sctx, { tool: 'mail_list_folders', kind: 'read' }, (ctx, conn) => (containers ? listMailFolders(ctx, conn, true) : listMailFolders(ctx, conn)));
    }),

    search: (q: MailSearchQueryEx) => guarded('mail_search', async (): Promise<Page<MailEnvelope>> => {
      requireFamily('mail.read');
      const a = await searchArg(q);
      return runMailCall(deps, sctx, { tool: 'mail_search', kind: 'read' }, (ctx, conn) => searchMail(ctx, conn, a));
    }),

    get: (id: MessageId, o: { maxChars: number }) => guarded('mail_get', async (): Promise<MailMessage> => {
      requireFamily('mail.read');
      const ref = messageIdArg(id, 'id');
      const maxChars = intArg(objectArg(o, 'options', ['maxChars']).maxChars, 'maxChars', 1000, LIMITS.bodyCharsMax);
      return runMailCall(deps, sctx, { tool: 'mail_get', kind: 'read' }, (ctx, conn) => getMailMessage(ctx, conn, ref, maxChars));
    }),

    getAttachment: (id: MessageId, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (): Promise<AttachmentContent> => {
      requireFamily('mail.read');
      const ref = messageIdArg(id, 'id');
      const idx = intArg(index, 'index', 0, ATTACHMENTS_LISTED_MAX - 1);
      const maxChars = intArg(objectArg(o, 'options', ['maxChars']).maxChars, 'maxChars', 1000, LIMITS.bodyCharsMax);
      return runMailCall(deps, sctx, { tool: 'mail_get_attachment', kind: 'read' }, (ctx, conn) => getMailAttachment(ctx, conn, ref, idx, maxChars));
    }),

    update: (r: MailUpdateRequestEx) => guarded('mail_update', async (): Promise<MailUpdateResult> => {
      requireFamily('mail.write');
      const req = updateArg(r);
      const policy = writePolicy();
      if (!req.remove) return runMailCall(deps, sctx, { tool: 'mail_update', kind: 'write', policy }, (ctx, conn) => runMailUpdate(ctx, conn, req));
      // `remove` only: the owner's setting, read after the read-only check and before any session or login.
      const setting = await removeSetting();
      return runMailCall(deps, sctx, { tool: 'mail_update', kind: 'write', policy }, (ctx, conn) => runMailRemove(ctx, conn, req, setting));
    }),

    saveDraft: (r: ComposeRequest) => guarded('mail_draft', async (): Promise<DraftResult> => {
      requireFamily('mail.write');
      const req = composeArg(r);
      const policy = writePolicy();
      return runMailCall(deps, sctx, { tool: 'mail_draft', kind: 'write', policy }, (ctx, conn) => mailDraft(ctx, conn, req));
    }),

    send: (r: ComposeRequest) => guarded('mail_send', async (): Promise<SendResult> => {
      requireFamily('mail.send');
      const req = composeArg(r);
      // ≥ 1 recipient after defaults (§7 tool 8): without a reply there are no defaults to wait for.
      if (req.to.length + (req.cc?.length ?? 0) + (req.bcc?.length ?? 0) === 0 && req.reply === undefined) throw invalid('to');
      const policy = writePolicy();
      return runMailCall(deps, sctx, { tool: 'mail_send', kind: 'write', policy }, (ctx, conn) => mailSend(ctx, conn, req));
    }),
  };
}

// =============================================================================================
// Microsoft 365 (was src/linked/graph.ts). Its header, as it was:
//
// `m365` over the mail category. `createGraphMailService(deps, sctx)` keeps its export, its signature and its results, so
// the MCP tools and every caller see the same service. Each method does HERE, in today's order and with today's errors,
// everything that comes before the call's first Graph request: the family switch (m365.mail.read), then openVault (the
// account's link, read from storage: a missing, mismatched or unreadable link answers here, before any token is touched),
// then the re-validation of every input. It then runs ONE linked call (src/gateway/call-context.ts runLinkedMailCall: the
// graph-mail connector, src/connectors/graph-mail/index.ts, behind the checked connector, every request leaving through
// handles that ENFORCE its declaration over the vault opened here) with ONE category operation
// (src/categories/mail/ops/linked-graph.ts), which does the rest in today's order and presents the result
// (src/categories/mail/present/graph.ts):
//
//   method         tool                 here, before the first request                          operation
//   listFolders    mail_list_folders    family; openVault                                       listGraphFolders
//   search         mail_search          family; openVault; the query; its hash; the cursor      searchGraph
//   get            mail_get             family; openVault; the id; maxChars                     getGraphMessage
//   getAttachment  mail_get_attachment  family; openVault; the id; the index; maxChars          getGraphAttachment
//
// The cursor stays checked here, as today, before any request: its pattern, its decode (kind 'graph', this query's
// hash), its folder reference and its page token (the predicates of src/protocols/mailrest/graph.ts, today's patterns);
// the operation only compares its folder with the resolved one. `guarded` is today's: the family switch first, then
// openVault and everything after it inside one try, so anything that is not a BridgeError (thrown by the operation or
// the presenter) is the line internal_error {cid, reason: <tool>, errName} and a bare internal, as today; what connector
// code throws reaches it already sanitized by the checked connector.
//
// This file builds no request and reads no token: the vault it opens is handed, as it is, to runLinkedMailCall, whose
// bearer transport is that vault's raw request. The provider helpers live in src/protocols/mailrest/graph.ts, the
// requests in the connector, the orchestration in the operations and the results in the presenter.

export function createGraphMailEntry(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['m365.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'm365')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: linkedErrName(e) });
      throw new BridgeError('internal');
    }
  }

  return {
    listFolders: (o?: ListFoldersOpts) => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      const containers = o?.containers === true;
      return runLinkedMailCall(deps, sctx, { tool: 'mail_list_folders', account: 'm365', api }, (conn) => (containers ? listGraphFolders(conn, true) : listGraphFolders(conn)));
    }),

    search: (q: MailSearchQueryEx) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const { folderRef: ref, ...plain } = q;
      const a = searchArgs(plain);
      const folderRef = ref === undefined ? undefined : refArg(ref, 'folder');
      const qh = await queryHash(searchHashInput(a));
      let cursor: { f: string; t: string } | null = null;
      if (a.cursor !== undefined) {
        if (!ID_PATTERNS.cursor.test(a.cursor)) throw new BridgeError('invalid_input', { field: 'cursor' });
        const c = decodeCursor(a.cursor, 'graph', qh);
        const t = String(c.t);
        if (!isFolderRef(String(c.f)) || !(isSkipToken(t) || isSkip(t))) throw new BridgeError('invalid_input', { field: 'cursor' });
        cursor = { f: String(c.f), t };
      }
      const position = cursor;
      return runLinkedMailCall(deps, sctx, { tool: 'mail_search', account: 'm365', api }, (conn) => (folderRef !== undefined ? searchGraph(conn, a, qh, position, folderRef) : searchGraph(conn, a, qh, position)));
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeM365MessageId(id);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get', account: 'm365', api }, (conn) => getGraphMessage(conn, gid, maxChars));
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeM365MessageId(id);
      const idx = linkedIntArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get_attachment', account: 'm365', api }, (conn) => getGraphAttachment(conn, gid, idx, maxChars));
    }),
  };
}

// =============================================================================================
// Gmail (was src/linked/gmail.ts). Its header, as it was:
//
// account `gmail` over the mail category. `createGmailMailService(deps, sctx)` keeps its export, its signature and its
// results, so the MCP tools and every caller see the same service. Each method does HERE, in today's order and with
// today's errors, everything that comes before the call's first Gmail request: the family switch (gmail.mail.read), then
// openVault (the account's link, read from storage: a missing, mismatched or unreadable link answers here, before any
// token is touched), then the re-validation of every input. It then runs ONE linked call (src/gateway/call-context.ts
// runLinkedMailCall: the gmail-mail connector, src/connectors/gmail-mail/index.ts, behind the checked connector, every
// request leaving through handles that ENFORCE its declaration over the vault opened here) with ONE category operation
// (src/categories/mail/ops/linked-gmail.ts), which does the rest in today's order and presents the result
// (src/categories/mail/present/gmail.ts):
//
//   method         tool                 here, before the first request                          operation
//   listFolders    mail_list_folders    family; openVault                                       listGmailFolders
//   search         mail_search          family; openVault; the query; its hash                  searchGmail
//   get            mail_get             family; openVault; the id; maxChars                     getGmailMessage
//   getAttachment  mail_get_attachment  family; openVault; the id; the index; maxChars          getGmailAttachment
//
// The search cursor is NOT checked here: today's Gmail search resolves the folder first (the `archive` refusal with its
// hint, the role labels and All Mail with no request, else the label list) and only then checks the cursor against it,
// so the operation receives the cursor exactly as searchArgs returned it and keeps that order. `guarded` is today's: the
// family switch first, then openVault and everything after it inside one try, so anything that is not a BridgeError
// (thrown by the operation or the presenter) is the line internal_error {cid, reason: <tool>, errName} and a bare
// internal, as today; what connector code throws reaches it already sanitized by the checked connector.
//
// This file builds no request and reads no token: the vault it opens is handed, as it is, to runLinkedMailCall, whose
// bearer transport is that vault's raw request. The provider helpers live in src/protocols/mailrest/gmail.ts, the
// requests in the connector, the orchestration in the operations and the results in the presenter.

export function createGmailMailEntry(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['gmail.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'gmail')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: linkedErrName(e) });
      throw new BridgeError('internal');
    }
  }

  return {
    listFolders: (o?: ListFoldersOpts) => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      const containers = o?.containers === true;
      return runLinkedMailCall(deps, sctx, { tool: 'mail_list_folders', account: 'gmail', api }, (conn) => (containers ? listGmailFolders(conn, true) : listGmailFolders(conn)));
    }),

    search: (q: MailSearchQueryEx) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const { folderRef: ref, ...plain } = q;
      const a = searchArgs(plain);
      const folderRef = ref === undefined ? undefined : refArg(ref, 'folder');
      const qh = await queryHash(searchHashInput(a));
      return runLinkedMailCall(deps, sctx, { tool: 'mail_search', account: 'gmail', api }, (conn) => (folderRef !== undefined ? searchGmail(conn, a, qh, a.cursor, folderRef) : searchGmail(conn, a, qh, a.cursor)));
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeGmailMessageId(id);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get', account: 'gmail', api }, (conn) => getGmailMessage(conn, gid, maxChars));
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeGmailMessageId(id);
      const idx = linkedIntArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get_attachment', account: 'gmail', api }, (conn) => getGmailAttachment(conn, gid, idx, maxChars));
    }),
  };
}
