// The contacts category's hooks (GATEWAY-CONTRACTS C§2.1 CategoryHooks; C§24). CATEGORY code; pure; no value import of the
// category kit. Everything here is deep-frozen plain data or a function.
import { freeze } from '../../core/intrinsics';
import type { CategoryHooks, ContactsCapability } from '../../gateway/contract';

/**
 * outbound: none (a contact write sends nothing). backup: `snapshot` for the two tools that overwrite or delete an existing
 * card (the call context stores this call's recorded GET before the write), none for create (it never overwrites:
 * `If-None-Match: *`). protectedRoles: none. inspectors: none here; the `vcard-contact` snapshot parser and inspector are
 * registered by the gateway (src/gateway/inspect.ts) over src/categories/contacts/inspect.ts. No `validate` hook.
 */
export const contactsHooks: CategoryHooks<ContactsCapability> = freeze({
  protectedRoles: freeze({}),
  outbound: freeze({}),
  backup: freeze({
    contacts_upsert: 'snapshot' as const,
    contacts_delete: 'snapshot' as const,
  }),
  inspectors: freeze({}),
});
