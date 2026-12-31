// The contacts category module (GATEWAY-CONTRACTS C§2.1; D4c-contacts). CATEGORY code; it value-imports the category kit
// for defineCategory (whose importers test/security/source-scan.test.ts pins).
//
// defineCategory returns it deep-frozen, except its schemas. It carries no conformance suite yet (amendment E11, C§20.6):
// the contacts cases (./conformance.ts, test material outside the Worker bundle) are joined to the category by the test
// kit. The tool list stays empty until the new tool surface (contract amendment B5, C§19.1).
import { defineCategory } from '../../gateway/category-kit';
import type { CategoryModule, ConnectorMethodTable, ContactsCapability } from '../../gateway/contract';
import {
  BookPathDto, CardBatchDto, CardBookListDto, CardCreatedDto, CardEtagDto, CardListingDto, CONTACTS_CAPABILITIES, CONTACTS_DTO, ContactsNullDto,
  type ContactsConnector,
} from './dto';
import { contactsHooks } from './hooks';

/**
 * One row per method of ContactsConnector (derived from what the old contacts code asked of CardDAV): the op it needs, the
 * schema its result is parsed with before category code sees it (SEC-79), and whether the method may be absent. The three
 * write methods are op `write` (OpClass has no finer kind): createCard creates (`If-None-Match: *`), putCard overwrites,
 * deleteCard deletes, each on its own declared route. No row has a `requires`: the contacts capabilities
 * (`contacts.provenance.marker` and the others) are not checked in this step, and both declared connectors have them.
 */
export const CONTACTS_CONNECTOR_METHODS = {
  book: { op: 'read', output: BookPathDto, optional: false },
  listCards: { op: 'read', output: CardListingDto, optional: false },
  // S5a: the address books for the owner's connection check.
  listBooks: { op: 'read', output: CardBookListDto, optional: true },
  multiget: { op: 'read', output: CardBatchDto, optional: false },
  snapshot: { op: 'read', output: ContactsNullDto, optional: false },
  createCard: { op: 'write', output: CardCreatedDto, optional: true },
  putCard: { op: 'write', output: CardEtagDto, optional: true },
  deleteCard: { op: 'write', output: ContactsNullDto, optional: true },
} as const satisfies ConnectorMethodTable<ContactsConnector, ContactsCapability>;

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
/** Compile time: exactly one row per method. A method without a row fails the `satisfies` above; a row without a method
 *  fails it as an excess property and fails here. */
export type ContactsMethodRowsAreExact = Assert<Equal<keyof typeof CONTACTS_CONNECTOR_METHODS, keyof ContactsConnector>>;

/**
 * The contacts category: ops read and write (contacts have no send op), the closed capability vocabulary, id kind `c`
 * (contacts; v1 form c1.<b64url(path)>, v2 form c2.<account>.<b64url(path)>), today's two contact quota actions
 * (contact-writes, and deletes) with the largest cap each accepts today (src/core/config.ts DAILY_CAP_SETTINGS), the data
 * model, the method table, no tools yet, the hooks.
 */
export const contactsModule: CategoryModule<'contacts', ContactsConnector, ContactsCapability> = defineCategory<'contacts', ContactsConnector, ContactsCapability>({
  id: 'contacts',
  title: 'Contacts',
  ops: { read: true, write: true, send: false },
  capabilities: CONTACTS_CAPABILITIES,
  idKinds: {
    /** Contacts: `c` (C§1). */
    contact: { letter: 'c' },
  },
  quotaActions: [
    { name: 'contact-writes', maxDaily: 1000 },
    { name: 'deletes', maxDaily: 100 },
  ],
  dto: CONTACTS_DTO,
  connectorMethods: CONTACTS_CONNECTOR_METHODS,
  tools: [],
  hooks: contactsHooks,
  instructions: 'Contacts: search the address book, read a contact, and create, change or delete contacts.',
});
