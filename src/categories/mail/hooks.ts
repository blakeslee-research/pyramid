// The mail category's hooks (GATEWAY-CONTRACTS C§2.1 CategoryHooks; GATEWAY-DESIGN "Protected containers"; SEC-60) and
// the role tests over a container's `role` and `roleHints` (D4c-mail plan §2.6). CATEGORY code; pure; no value import of
// the category kit. Everything here is deep-frozen plain data or a function.
//
// The role tests are what the old service's tests on a resolved folder become (src/mail/service.ts at commit 20dd784,
// before it became a facade; line numbers are that commit's, and that version is kept as the test oracle
// test/oracle/mail-service-head.ts):
//  - isProtectedFolder: refuseProtectedDestination (:520-530): the Drafts or Sent role folder, a folder flagged \Drafts or
//    \Sent, or a folder named "drafts", "sent" or "sent messages" in any case;
//  - isTrashFolder: isTrashDestination (:537-543) and isTrashIn (:644-649): the Trash role folder, a folder flagged
//    \Trash, or one named "trash" or "deleted messages" in any case;
//  - isDraftsFolder: isDraftsIn (:636-641): the Drafts role folder, a folder flagged \Drafts, or one named "drafts".
// They are equal to those tests because an IMAP connector reports every one of those facts as `role` or a role hint
// (dto.ts, MailContainerDto.roleHints). The protected set also holds `outbox` and `system`, which no IMAP connector
// reports, so for IMAP it is the old service's {drafts, sent}.
import { freeze } from '../../core/intrinsics';
import type { CategoryHooks, MailCapability } from '../../gateway/contract';
import type { MailContainerDto, MailRole } from './dto';

/** Roles a write may never target, move into or add as a label (C§2.1; the design's protected containers). */
export const MAIL_PROTECTED_FOLDER_ROLES = freeze(['drafts', 'sent', 'outbox', 'system'] as const satisfies readonly MailRole[]);

/**
 * protectedRoles: the folder roles above, per id kind. outbound: mail_send opens an email channel (the recipient gate,
 * draft-only, the send recipe). backup: none for every mail write tool (a mail write is a flag change, a move between
 * the account's own folders or an append, never a destructive overwrite). inspectors: none (the JSON and MIME
 * inspectors of the linked providers arrive with their write routes).
 */
export const mailHooks: CategoryHooks<MailCapability> = freeze({
  protectedRoles: freeze({ folder: MAIL_PROTECTED_FOLDER_ROLES }),
  outbound: freeze({ mail_send: 'email' as const }),
  backup: freeze({ mail_update: 'none' as const, mail_draft: 'none' as const, mail_send: 'none' as const }),
  inspectors: freeze({}),
});

/** What the role tests read of a container. */
export type RoledContainer = Pick<MailContainerDto, 'role' | 'roleHints'>;

/** True when the container holds `role` or is hinted to: `role` ∈ {c.role} ∪ c.roleHints. */
export function holdsRole(c: RoledContainer, role: MailRole): boolean {
  if (c.role === role) return true;
  for (let i = 0; i < c.roleHints.length; i++) if (c.roleHints[i] === role) return true;
  return false;
}

/** SEC-60: a move into (or an append as a label on) this container is refused (the old service's refuseProtectedDestination). */
export function isProtectedFolder(c: RoledContainer): boolean {
  for (let i = 0; i < MAIL_PROTECTED_FOLDER_ROLES.length; i++) if (holdsRole(c, MAIL_PROTECTED_FOLDER_ROLES[i] as MailRole)) return true;
  return false;
}

/** A Trash folder: a move into it counts against the mail-trash cap; `remove` leaves mail already there (the old
 *  service's isTrashDestination and isTrashIn). */
export function isTrashFolder(c: RoledContainer): boolean {
  return holdsRole(c, 'trash');
}

/** A Drafts folder: `remove` sends drafts to Trash (the old service's isDraftsIn). */
export function isDraftsFolder(c: RoledContainer): boolean {
  return holdsRole(c, 'drafts');
}
