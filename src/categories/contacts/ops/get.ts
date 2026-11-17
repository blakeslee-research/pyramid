// contacts_get as a category operation (GATEWAY-CONTRACTS C§24): the old service's get (src/contacts/service.ts at commit
// 60195b3, kept as test/oracle/contacts-service-head.ts) from its first CardDAV call on, over the checked contacts
// connector. CATEGORY code.
//
// What changed in the move, and nothing else: `cardDav.home()` is conn.book() (one cache read), `cardDav.get(home, path)` is
// conn.snapshot(path), whose body and tag this call's context recorded (the card and its tag are read from
// ctx.snapshotText() and ctx.snapshotOf(), never from a connector's return value), and the card index is the call
// context's. The facade keeps the family check and the id decoding (a bad id is refused there, before any I/O, as before).
import { BridgeError } from '../../../core/errors';
import type { ContactId } from '../../../core/ids';
import type { Contact } from '../../../core/services';
import type { ContactsOperation } from '../../../gateway/contacts-call';
import { VCardDoc } from '../../../protocols/vcard/vcard';
import { isGroupCard, readCard, toContact } from '../../../protocols/vcard/vcard-map';
import { groupNamesFor } from '../index';
import type { ContactsOpsEnv } from './search';

/** contacts_get's input as the facade checked it: the client's `c1.` id and the path it decodes to. */
export interface CheckedGet {
  readonly id: ContactId;
  readonly path: string;
}

export function getOp(_env: ContactsOpsEnv, i: CheckedGet): ContactsOperation<Contact> {
  return async (ctx, conn) => {
    const { id, path } = i;
    const book = await conn.book();
    // The card itself, not the index (§9.8).
    await conn.snapshot(path);
    const snap = ctx.snapshotOf();
    const body = ctx.snapshotText();
    if (snap === null || body === null) throw new BridgeError('internal');
    const doc = VCardDoc.parse(body);
    if (isGroupCard(doc)) throw new BridgeError('not_found');
    const data = readCard(doc);
    let groups: string[] = [];
    try {
      groups = groupNamesFor(await ctx.indexGet(book), data.uid);
    } catch {
      groups = [];   // group names are informational; the index may be unavailable
    }
    return toContact(data, id, snap.etag, groups);
  };
}
