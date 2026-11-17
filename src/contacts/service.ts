// D6b stage 1: the contacts facade moved, statement for statement, to src/categories/contacts/entry.ts. This file is a
// temporary re-export shim under the old names, so every caller and test that imports it runs unchanged against the moved
// code. It is deleted in stage 3.
export { createContactsEntry as createContactsService, DUPLICATE_NAME_HINT } from '../categories/contacts/entry';
