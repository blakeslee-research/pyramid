// mail_list_folders as a category operation (D4c-mail plan §2.1 rule 1, §2.3): the orchestration of the old mail
// service (src/mail/service.ts at commit 20dd784, `listFolders`, inside its read session; that version is kept as the
// test oracle test/oracle/mail-service-head.ts) moved over the checked mail connector. CATEGORY code. The facade
// (src/mail/service.ts) keeps requireFamily and opens the call's session; this runs inside it.
//
// Order, as in the old service: the folder view (the session's cache, or LIST and the cache write), the
// too-many-folders refusal before any count is asked for, then the STATUS counts over the same view (served from the
// session's folder memo: no second listing), then the output. The STATUS loop itself (at most 200 folders, the 5-second
// reserve before the deadline, a vanished folder dropping the folder cache) is the connector's.
import { BridgeError } from '../../../core/errors';
import type { MailFolder } from '../../../core/services';
import type { CallContext, Checked, MailCapability } from '../../../gateway/contract';
import type { MailConnector } from '../dto';
import { presentFolders } from '../present/icloud';

/** mail_list_folders: more folders than this → too_large{too_many_folders} (the old service's FOLDERS_LISTED_MAX; a unit
 *  test ties the two places together through the test oracle). */
export const FOLDERS_LISTED_MAX = 1_000;

/** Every folder with its role and fresh counts (the old service's MailService.listFolders, after requireFamily, inside the
 *  session). */
export async function listMailFolders(_ctx: CallContext<MailCapability>, conn: Checked<MailConnector>): Promise<MailFolder[]> {
  const view = await conn.listContainers({ counts: false });
  if (view.length > FOLDERS_LISTED_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: FOLDERS_LISTED_MAX });
  const counted = await conn.listContainers({ counts: true });
  return presentFolders(counted);
}
