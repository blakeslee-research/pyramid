// contacts_* tools (DESIGN §7 tools 16–19). Thin adapters over ContactsService: contact-point protection, quotas,
// backups and the index all live in the service; this layer validates, calls and explains.
import type { McpServer } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import type { ContactFields, Labeled, PostalAddress } from '../../core/services';
import { ContactFieldsZ, ContactsDeleteInput, ContactsGetInput, ContactsSearchInput, ContactsUpsertInput } from '../schemas';
import { familyAvailable, READ_ONLY, registerBridgeTool, requireService, writeHints, type ToolDeps } from '../server';
import { defined } from './mail';

type LabeledIn = { value: string; label?: string | null | undefined };

function labeled(list: LabeledIn[] | undefined): Labeled[] | undefined {
  return list?.map((x) => ({ value: x.value, label: x.label ?? null }));
}

function contactFields(f: z.output<typeof ContactFieldsZ>): ContactFields {
  const addresses: PostalAddress[] | undefined = f.addresses?.map((a) => ({
    label: a.label ?? null, street: a.street, city: a.city, region: a.region, postalCode: a.postalCode, country: a.country,
  }));
  return defined({
    ...f,
    emails: labeled(f.emails),
    phones: labeled(f.phones),
    urls: labeled(f.urls),
    addresses,
  });
}

export function registerContactsTools(server: McpServer, t: ToolDeps): void {
  if (familyAvailable(t, 'contacts.read', 'contacts')) {
    registerBridgeTool(server, t, {
      name: 'contacts_search', title: 'Search contacts',
      description: 'Find contacts by name, email, phone or organization (case-insensitive substring). Omit query to list everyone.',
      family: 'contacts.read', annotations: READ_ONLY, input: ContactsSearchInput, write: false,
      run: (i) => requireService(t, 'contacts').search(defined({ ...i })),
    });
    registerBridgeTool(server, t, {
      name: 'contacts_get', title: 'Get a contact',
      description: 'Full details of one contact.',
      family: 'contacts.read', annotations: READ_ONLY, input: ContactsGetInput, write: false,
      run: (i) => requireService(t, 'contacts').get(i.id),
    });
  }

  if (familyAvailable(t, 'contacts.write', 'contacts')) {
    registerBridgeTool(server, t, {
      name: 'contacts_upsert', title: 'Create or update a contact',
      description: 'Create a contact (omit id) or update one (id and etag). Supplied fields replace that field, omitted fields are kept, null clears a field. '
        + 'On contacts not created by this bridge (createdByBridge false), existing emails, phones, URLs and addresses can only be added to '
        + '(the supplied list must include every existing value), and the name, nickname and organization can only be filled in when empty, '
        + 'never changed or removed. A new contact (or a rename) may not take a name another contact already has: add the email or phone '
        + 'to the existing contact instead. Such refusals are policy (gate_refused), not errors to work around. Other vCard data is preserved.',
      family: 'contacts.write', annotations: writeHints({ destructive: true }), input: ContactsUpsertInput, write: true,
      run: async (i) => {
        const r = await requireService(t, 'contacts').upsert(defined({ id: i.id, etag: i.etag, fields: contactFields(i.fields) }));
        return { ...r, outcome: r.created ? 'Created.' : `Updated.${r.backupId !== null ? ' The previous version was backed up for the owner.' : ''}` };
      },
    });
    registerBridgeTool(server, t, {
      name: 'contacts_delete', title: 'Delete a contact',
      description: 'Permanently delete a contact (a backup is kept for the owner for 30 days). Requires the etag.',
      family: 'contacts.write', annotations: writeHints({ destructive: true }), input: ContactsDeleteInput, write: true,
      run: async (i) => {
        const r = await requireService(t, 'contacts').delete({ id: i.id, etag: i.etag });
        return { ...r, outcome: 'Deleted. A backup is kept for the owner for 30 days.' };
      },
    });
  }
}
