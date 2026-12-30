// The mail category module (GATEWAY-CONTRACTS C§2.1; D4c-mail plan §1.2, §1.4). CATEGORY code; it value-imports the
// category kit for defineCategory (one of the kit's pinned importers in test/security/source-scan.test.ts). It is on the
// live path: the registry's CATEGORIES table holds it, and the call context reads it from there.
//
// defineCategory returns it deep-frozen, except its schemas (left as they are: a zod schema caches state on itself). It
// carries no conformance suite (amendment E11, C§20.6): the mail cases (./conformance.ts, test material outside the
// Worker bundle) are joined to the category by the test kit. The tool list stays empty until the new tool surface
// (contract amendment B5).
import { hasOwn, isArray, ownDescriptor } from '../../core/intrinsics';
import { defineCategory } from '../../gateway/category-kit';
import type { CategoryModule, ConnectorMethodTable, Json, MailCapability } from '../../gateway/contract';
import {
  MAIL_CAPABILITIES, MAIL_DTO, MAIL_FOLDER_ROLES, MAIL_ROLES, MailAppendedDto, MailContainerDto, MailContainerListDto, MailFetchedDto,
  MailDescribeDto, MailSearchPageDto, MailUpdateOutcomeDto, ThreadRefDto, type MailConnector,
} from './dto';
import { mailHooks } from './hooks';

/**
 * One row per method of MailConnector (C§6.2 with A-M1 to A-M8): the op it needs, the schema its result is parsed with
 * before category code sees it (SEC-79), whether the method may be absent, and the capability without which the core
 * never calls it. `update` has no `requires`: flag changes need none, and a move's capability (mail.update.move) is
 * checked by the category before any write, from the call's live capabilities, as today's code checks MOVE or UIDPLUS
 * only when something moves. `describe` is the read the core's mail filter asks before a by-id access; it needs no
 * capability.
 */
export const MAIL_CONNECTOR_METHODS = {
  listContainers: { op: 'read', output: MailContainerListDto, optional: false },
  resolveContainer: { op: 'read', output: MailContainerDto, optional: false },
  search: { op: 'read', output: MailSearchPageDto, optional: false },
  fetchMessage: { op: 'read', output: MailFetchedDto, optional: false },
  update: { op: 'write', output: MailUpdateOutcomeDto, optional: true },
  saveDraft: { op: 'write', output: MailAppendedDto, optional: true, requires: 'mail.draft' },
  saveSentCopy: { op: 'write', output: MailAppendedDto, optional: true, requires: 'mail.sentCopy.client' },
  threadRef: { op: 'read', output: ThreadRefDto, optional: true },
  describe: { op: 'read', output: MailDescribeDto, optional: true },
} as const satisfies ConnectorMethodTable<MailConnector, MailCapability>;

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Compile time: exactly one row per method. A method without a row fails the `satisfies` above; a row without a method
 *  fails it as an excess property and fails here. */
export type MailMethodRowsAreExact = Assert<Equal<keyof typeof MAIL_CONNECTOR_METHODS, keyof MailConnector>>;

/** The role of a listed container (a validated MailContainerDto), read as an own data property; null otherwise. */
function containerRoleOf(entry: Json): string | null {
  if (typeof entry !== 'object' || entry === null || isArray(entry)) return null;
  const d = ownDescriptor(entry, 'role');
  const role: unknown = d !== undefined && hasOwn(d, 'value') ? d.value : null;
  for (let i = 0; i < MAIL_ROLES.length; i++) if (MAIL_ROLES[i] === role) return role as string;
  return null;
}

export const mailModule: CategoryModule<'mail', MailConnector, MailCapability> = defineCategory<'mail', MailConnector, MailCapability>({
  id: 'mail',
  title: 'Mail',
  ops: { read: true, write: true, send: true },
  capabilities: MAIL_CAPABILITIES,
  idKinds: {
    /** Message ids: `m` (C§1; v2 form m2.<account>.<b64url(LocalId)>). */
    message: { letter: 'm' },
    /** Mail containers: `f`, listed by listContainers, a role keyword accepted in place of an id. */
    folder: {
      letter: 'f',
      container: { list: 'listContainers', roleKeywords: MAIL_FOLDER_ROLES, roleOf: containerRoleOf, nameMatch: 'exact' },
    },
  },
  /** Today's four mail quota actions with the largest cap each accepts (src/core/config.ts DAILY_CAP_SETTINGS). */
  quotaActions: [
    { name: 'send', maxDaily: 500 },
    { name: 'drafts', maxDaily: 1000 },
    { name: 'mail-updates', maxDaily: 5000 },
    { name: 'mail-trash', maxDaily: 500 },
  ],
  dto: MAIL_DTO,
  connectorMethods: MAIL_CONNECTOR_METHODS,
  tools: [],
  hooks: mailHooks,
  instructions: 'Mail: list folders, search and read messages, mark, move, archive or trash them and save drafts; '
    + 'a message is sent only when every recipient is allowlisted, and is otherwise saved as a draft.',
});
