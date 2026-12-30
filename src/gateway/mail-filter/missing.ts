// What the filter core knows of each mail connector. Pure: no I/O, no state.
//
// MISSING: what a message or a folder that does not exist answers, per connector and per way of asking.
//
// The owner's mail filter answers a message or folder it hides with exactly these answers, so nothing tells a caught one
// from a missing one. Every row restates what the connector itself answers (src/connectors/{imap,graph-mail,gmail-mail});
// the mail conformance cases compare the two for every connector, and test/unit/gateway/mail-filter/missing.test.ts pins
// the table.
//
// MESSAGES (missingMessage), by the mode of the call:
//   IMAP      get, attachment   not_found; a mailbox that is gone: not_found{reason:'mailbox'}; its UIDVALIDITY changed: stale_id
//             original          the same codes, each with only {field}
//   Graph     get, attachment   not_found (a 404)      original   not_found{field}
//   Gmail     get, attachment   not_found (a 404)      original   not_found{field}      thread   not_found{field:'replyToId'}
//   update    the per-id result's code, bare: not_found, or stale_id (IMAP)
// FOLDERS (missingFolder, missingContainer), by the form of the reference:
//   {role}    unsupported{folder_role_missing}
//   {ref}     not_found{field}; on IMAP a role word written as the reference: unsupported{folder_role_missing}
//   {local}   Graph, Gmail: not_found. IMAP answers no error: a folder that is not listed is DESCRIBED from its name alone
//             (missingContainer), and removal routes a message by that description before the update finds it missing.
//
// REQUESTS (rawPageBound): a handle refuses a request beyond its declaration's limits.requestsPerCall, so a filtered search
// refills only as many provider pages as fit below that ceiling. What one search call sends, by connector:
//   Gmail     the label list, once; per page the id list and one metadata read per hit
//   Graph     the folder tree and the six well-known folders (the listing a folder rule needs) and a second walk (a folder
//             named by its path); per page one list request
//   IMAP      no ceiling is declared (commands of one session are not counted)
import { BridgeError } from '../../core/errors';
import { unpackMailboxLocal } from '../../protocols/imap/local-id';
import { GRAPH_FOLDER_REQUESTS_MAX, GRAPH_ROLES } from '../../protocols/mailrest/graph';
import type { MailContainerDto, MailContainerRef, MailRole } from '../../categories/mail/dto';
import type { DescribeMiss, DescribeMode, MailFilterConnectorId, OriginalField } from './types';

/** The words that name a role instead of a folder (src/protocols/imap/folders.ts resolveFolder; in any letter case). */
const ROLE_WORDS: readonly string[] = Object.freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']);

export function isImapConnector(connector: MailFilterConnectorId): boolean {
  return connector === 'icloud-mail' || connector === 'imap';
}

/** Exactly what `connector` answers for a message that does not exist, in that mode (see the header). `miss` null: the
 *  message was found and is withheld, answered as absent. */
export function missingMessage(connector: MailFilterConnectorId, mode: DescribeMode, field: OriginalField | null, miss: DescribeMiss | null): BridgeError {
  const code = miss === null ? 'not_found' : miss.error;
  if (mode === 'original') return new BridgeError(code, field === null ? {} : { field });
  if (mode === 'thread') return new BridgeError(code, { field: field ?? 'replyToId' });
  if (mode !== 'update' && isImapConnector(connector) && code === 'not_found' && miss?.reason === 'mailbox') {
    return new BridgeError('not_found', { reason: 'mailbox' });
  }
  return new BridgeError(code);
}

/** Exactly what `connector` answers when `ref` names no folder (see the header). */
export function missingFolder(connector: MailFilterConnectorId, ref: MailContainerRef): BridgeError {
  if ('role' in ref) return new BridgeError('unsupported', { reason: 'folder_role_missing' });
  if ('ref' in ref) {
    if (isImapConnector(connector) && ROLE_WORDS.includes(ref.ref.toLowerCase())) return new BridgeError('unsupported', { reason: 'folder_role_missing' });
    return new BridgeError('not_found', { field: ref.field });
  }
  return new BridgeError('not_found');
}

/**
 * What an IMAP connector answers for the local id of a folder that is not listed: one path segment, no role, the role
 * hints its name alone implies, selectable, no counts. Null for a reference that answers missingFolder instead (another
 * connector or form, or a local id that names no mailbox).
 */
export function missingContainer(connector: MailFilterConnectorId, ref: MailContainerRef): MailContainerDto | null {
  if (!isImapConnector(connector) || !('local' in ref)) return null;
  const name = unpackMailboxLocal(ref.local);
  if (name === null) return null;
  const lower = name.toLowerCase();
  const roleHints: MailRole[] = [];
  if (lower === 'sent' || lower === 'sent messages') roleHints.push('sent');
  if (lower === 'drafts') roleHints.push('drafts');
  if (lower === 'trash' || lower === 'deleted messages') roleHints.push('trash');
  return {
    // INBOX holds the inbox role whether it is listed or not (unpackMailboxLocal answers its one canonical spelling).
    local: ref.local, name, fullName: name, path: [name], kind: 'folder', role: name === 'INBOX' ? 'inbox' : null, roleHints, selectable: true, messages: null, unseen: null,
  };
}

/** What one search call sends: at most `before` requests ahead of its pages, and `perPage` for a page of `pageSize` hits. */
export function searchCost(connector: MailFilterConnectorId, pageSize: number): { readonly before: number; readonly perPage: number } {
  if (connector === 'gmail-mail') return { before: 1, perPage: pageSize + 1 };
  if (connector === 'graph-mail') return { before: GRAPH_FOLDER_REQUESTS_MAX + GRAPH_ROLES.length + GRAPH_FOLDER_REQUESTS_MAX, perPage: 1 };
  return { before: 0, perPage: 0 };
}

/**
 * The most provider pages one filtered search may read: `max`, or fewer when the declaration's request ceiling
 * (`requestsPerCall`) would refuse one of them. `pageSize` is the largest page the call asks for. Never under 1: the first
 * page is what an unfiltered search reads.
 */
export function rawPageBound(connector: MailFilterConnectorId, requestsPerCall: number | undefined, pageSize: number, max: number): number {
  const { before, perPage } = searchCost(connector, pageSize);
  if (requestsPerCall === undefined || perPage === 0) return max;
  return Math.max(1, Math.min(max, Math.floor((requestsPerCall - before) / perPage)));
}
