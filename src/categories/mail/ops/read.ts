// mail_get and mail_get_attachment as category operations (D4c-mail plan §2.1 rule 1, §2.3): the orchestration of the
// old mail service (src/mail/service.ts at commit 20dd784, `get` and `getAttachment`, inside their read sessions; that
// version is kept as the test oracle test/oracle/mail-service-head.ts) moved over the checked mail connector.
// CATEGORY code. The facade keeps requireFamily and the input checks (messageIdArg, the index, maxChars), all before the
// session as in the old service, and passes their results; this runs inside the call's session.
//
// mail_get: EXAMINE with the id's UIDVALIDITY, the listing FETCH, the size, the body (whole up to 4 MiB, else the first
// 2 MiB) are the connector's fetch in `get` mode, with the old service's errors (stale_id, not_found, not_found{reason:'mailbox'}
// after dropping the folder cache); the parse and the result are the presenter's.
// mail_get_attachment: EXAMINE, the size, the too_large refusal above 4 MiB with nothing more fetched, and the body are the
// connector's fetch in `attachment` mode; the extraction is the presenter's.
import { BridgeError } from '../../../core/errors';
import type { MessageId } from '../../../core/ids';
import type { AttachmentContent, MailMessage } from '../../../core/services';
import type { CallContext, Checked, LocalId, MailCapability } from '../../../gateway/contract';
import { unpackMessageLocal } from '../../../protocols/imap/local-id';
import type { MailConnector } from '../dto';
import { presentAttachment, presentMessage } from '../present/icloud';

/** What the facade's messageIdArg returns (src/mail/service.ts MessageRef), unchanged: the id as given and its decoded parts. */
export interface MailMessageRef { readonly id: MessageId; readonly mailbox: string; readonly uidValidity: number; readonly uid: number }

const LEGACY_MESSAGE_PREFIX = 'm1.';

/** The message local id of a validated iCloud message id: the id without its `m1.` prefix (the id is `m1.` + local, byte
 *  for byte). Anything else cannot come from messageIdArg: internal. */
export function messageLocalOf(ref: MailMessageRef): LocalId {
  const id = ref.id;
  if (typeof id !== 'string' || !id.startsWith(LEGACY_MESSAGE_PREFIX)) throw new BridgeError('internal');
  const local = id.slice(LEGACY_MESSAGE_PREFIX.length);
  if (unpackMessageLocal(local) === null) throw new BridgeError('internal');
  return local as LocalId;
}

/** One message as untrusted data, never marked read (the old service's MailService.get, inside the session). */
export async function getMailMessage(_ctx: CallContext<MailCapability>, conn: Checked<MailConnector>, ref: MailMessageRef, maxChars: number): Promise<MailMessage> {
  const fetched = await conn.fetchMessage(messageLocalOf(ref), { mode: 'get' });
  if (fetched.mode !== 'get') throw new BridgeError('internal');
  return presentMessage(fetched, maxChars);
}

/**
 * D6b FIX D-FIX-ATT: the hint of the binary-attachment refusal (unsupported{reason:'binary_attachment'}), which used to carry
 * none. Fixed text: no value of the message (no file name, no type) goes into it. Shared by the three mail accounts.
 */
export const BINARY_ATTACHMENT_HINT = 'This attachment is not text, so it cannot be read here. Other attachments of the same email may be text: '
  + 'mail_get lists each attachment with its type and whether it is readable.';

/** Runs an attachment extraction and adds BINARY_ATTACHMENT_HINT to the binary-attachment refusal (D-FIX-ATT); every other outcome is unchanged. */
export async function withBinaryHint<T>(extract: () => Promise<T>): Promise<T> {
  try {
    return await extract();
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'unsupported' && e.detail.reason === 'binary_attachment' && e.detail.hint === undefined) {
      throw new BridgeError('unsupported', { ...e.detail, hint: BINARY_ATTACHMENT_HINT });
    }
    throw e;
  }
}

/** One text-like attachment as untrusted text (the old service's MailService.getAttachment, inside the session). */
export async function getMailAttachment(
  _ctx: CallContext<MailCapability>, conn: Checked<MailConnector>, ref: MailMessageRef, index: number, maxChars: number,
): Promise<AttachmentContent> {
  const fetched = await conn.fetchMessage(messageLocalOf(ref), { mode: 'attachment' });
  if (fetched.mode !== 'attachment') throw new BridgeError('internal');
  return withBinaryHint(() => presentAttachment(fetched, index, maxChars));
}
