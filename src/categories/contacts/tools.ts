// contacts_* tools (DESIGN §7 tools 16–19), D6b stage 2: the tool specs of the contacts category, keyed on {category: 'contacts',
// op} and registered by src/gateway/tools.ts (registerCategoryTools) in the order of CONTACTS_TOOLS. Thin adapters over the
// contacts entry (./entry.ts): contact-point protection, quotas, backups and the index all live in the entry and the
// operations; this layer validates, calls and explains.
//
// What the tool layer does for these specs (src/gateway/tools.ts, GATEWAY-DESIGN §9; this file declares, it does not do):
//  - the selectors: `accounts` / `tags` on contacts_search, a required `account` on the two writes; nothing in the descriptions
//    below names an account, a label or a tag (SEC-82): they say "call accounts_list";
//  - ids: the spec's `idFields` are decoded to their legacy form (`c1.`) before `run` / `page` (an id of another account in a
//    write is refused), and its `outputIds` are encoded to the second format (`c2.<account>.`) on the way out. The entry and
//    the operations still receive and return TODAY's first-format ids and today's per-account cursors (D6b plan §1);
//  - fan-out: `page` serves ONE account (`call.target`) one page from that account's own legacy cursor (`req.position`); the
//    core merges the sources by collated full name and shapes `{items, sources, partial, nextCursor}`;
//  - `account` and `tags` on items and results, and the `p2.` cursor handles.
//
// The account of a call is `call.target`. The icloud account's entry is the request's (`call.entry('contacts')`, which the
// unit tests' entry seam can replace); any other account's entry is built here, once per source context.
//
// No value is imported from src/mcp/server.ts: that module imports gateway/tools.ts, which imports this one, so a value read
// at this module's top level would be read before server.ts has evaluated. The annotations are therefore written out here
// (the same four hints, in the same order, as READ_ONLY and writeHints there).
import type { z } from 'zod';
import type { Family } from '../../core/config';
import type { ServiceContext } from '../../core/context';
import type { Contact, ContactFields, ContactsService, ContactSummary, Labeled, PostalAddress } from '../../core/services';
import type { BridgeAnnotations } from '../../mcp/server';
import { ContactFieldsZ, ContactsDeleteInput, ContactsGetInput, ContactsSearchInput, ContactsUpsertInput } from '../../mcp/schemas';
import { accountDeps, isProviderBinding } from '../../gateway/accounts';
import type { AnyToolSpec, FanoutSpec, SingleSpec, ToolCall } from '../../gateway/tools';
import { createContactsEntry } from './entry';

/** Drops keys whose value is undefined (keeps service requests minimal). Same as src/mcp/tools/mail.ts `defined`. */
function defined<T extends object>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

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

/** The label an outcome sentence names when the call has no target (the synthesized iCloud account's label; owner decision 3). */
const DEFAULT_LABEL = 'iCloud';

/** The label of the account of this call, for outcome sentences (the core sanitized it: SEC-88). */
function labelOf(call: ToolCall): string {
  return call.target?.label ?? DEFAULT_LABEL;
}

// READ_ONLY and writeHints({ destructive: true }) of src/mcp/server.ts, written out (see the header).
const READ_ONLY: BridgeAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const WRITE_DESTRUCTIVE: BridgeAnnotations = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false };

/** The families that list a read or a write tool (some one effective): iCloud's, or (S5a) an account at another provider
 *  with this service; which account may do what is its binding's ops. */
const READ_FAMILIES: readonly Family[] = ['contacts.read', 'other.contacts.read'];
const WRITE_FAMILIES: readonly Family[] = ['contacts.write', 'other.contacts.read'];

/** Entries built here for accounts other than icloud, once per source context (building one does no I/O). */
const OWN_ENTRIES = new WeakMap<ServiceContext, Map<string, ContactsService>>();

/**
 * The contacts entry of this call's account. The icloud account's is today's `requireService(t, 'contacts')`
 * (`call.entry`: built once per request, honouring the entry test seam). Any other account gets its
 * own entry over the call's deps and source context, with that account's circuit and policy.
 */
function entryFor(call: ToolCall): ContactsService {
  const account = call.target?.account ?? 'icloud';
  if (account === 'icloud') return call.entry('contacts');
  let per = OWN_ENTRIES.get(call.sctx);
  if (per === undefined) {
    per = new Map();
    OWN_ENTRIES.set(call.sctx, per);
  }
  let e = per.get(account);
  if (e === undefined) {
    // S5a: an account at another provider runs over its own Config (address, own addresses, shared calendars, switches).
    const deps = call.target !== null && isProviderBinding(call.target) ? accountDeps(call.deps, account) : call.deps;
    e = createContactsEntry(deps, call.sctx, account);
    per.set(account, e);
  }
  return e;
}

const search: FanoutSpec<z.output<typeof ContactsSearchInput>, ContactSummary> = {
  name: 'contacts_search', title: 'Search contacts',
  description: 'Find contacts by name, email, phone or organization (case-insensitive substring). Omit query to list everyone. Covers every contacts account '
    + 'you can use unless narrowed with accounts or tags (call accounts_list to see them); results are ordered by name and each carries its account.',
  category: 'contacts', op: 'read', annotations: READ_ONLY, write: false, input: ContactsSearchInput,
  idFields: [], outputIds: [{ path: 'id', kind: 'contact' }], legacyFamilies: READ_FAMILIES,
  targeting: 'fanout', merge: { key: 'fullName', dir: 'asc', compare: 'collated' },
  page: async (i, call, req) => {
    // The category's own cursor of THIS account (today's `p1.` form, carrying today's query hash); the page size and the
    // position are the core's.
    const { cursor: _cursor, ...rest } = i;
    const p = await entryFor(call).search(defined({ ...rest, limit: req.limit, ...(req.position !== null ? { cursor: req.position } : {}) }));
    return { items: p.items, next: p.nextCursor };
  },
};

const get: SingleSpec<z.output<typeof ContactsGetInput>, Contact> = {
  name: 'contacts_get', title: 'Get a contact',
  description: 'Full details of one contact. The account is the one the contact id belongs to.',
  category: 'contacts', op: 'read', annotations: READ_ONLY, write: false, input: ContactsGetInput,
  idFields: [{ path: 'id', kind: 'contact' }], outputIds: [{ path: 'id', kind: 'contact' }],
  legacyFamilies: READ_FAMILIES, targeting: 'byId',
  run: (i, call) => entryFor(call).get(i.id),
};

const upsert: SingleSpec<z.output<typeof ContactsUpsertInput>, { id: string; etag: string | null; created: boolean; backupId: number | null; outcome: string }> = {
  name: 'contacts_upsert', title: 'Create or update a contact',
  description: 'Create a contact (omit id) or update one (id and etag) in the account you name (call accounts_list for the accounts; the id must belong to it). '
    + 'An update requires the etag from the latest contacts_get of that contact; if it changed since, the call fails with a conflict: read it again and retry '
    + 'with the new etag. Supplied fields replace that field, omitted fields are kept, null clears a field. '
    + 'On contacts not created by this bridge (createdByBridge false), existing emails, phones, URLs and addresses can only be added to '
    + '(the supplied list must include every existing value), and the name, nickname and organization can only be filled in when empty, '
    + 'never changed or removed. A new contact (or a rename) may not take a name another contact already has: add the email or phone '
    + 'to the existing contact instead. Such refusals are policy (gate_refused), not errors to get around. Other vCard data is preserved.',
  category: 'contacts', op: 'write', annotations: WRITE_DESTRUCTIVE, write: true, input: ContactsUpsertInput,
  idFields: [{ path: 'id', kind: 'contact' }], outputIds: [{ path: 'id', kind: 'contact' }],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const r = await entryFor(call).upsert(defined({ id: i.id, etag: i.etag, fields: contactFields(i.fields) }));
    const label = labelOf(call);
    return { ...r, outcome: r.created ? `Created in ${label}.` : `Updated in ${label}.${r.backupId !== null ? ' The previous version was backed up for the owner.' : ''}` };
  },
};

const del: SingleSpec<z.output<typeof ContactsDeleteInput>, { deleted: true; backupId: number; outcome: string }> = {
  name: 'contacts_delete', title: 'Delete a contact',
  description: 'Permanently delete a contact in the account you name (the id must belong to it; a backup is kept for the owner for 30 days). '
    + 'Requires the etag from the latest contacts_get of that contact; if it changed since, the call fails with a conflict: read it again and retry with the new etag.',
  category: 'contacts', op: 'write', annotations: WRITE_DESTRUCTIVE, write: true, input: ContactsDeleteInput,
  idFields: [{ path: 'id', kind: 'contact' }], outputIds: [],
  legacyFamilies: WRITE_FAMILIES, targeting: 'account',
  run: async (i, call) => {
    const r = await entryFor(call).delete({ id: i.id, etag: i.etag });
    return { ...r, outcome: `Deleted from ${labelOf(call)}. A backup is kept for the owner for 30 days.` };
  },
};

/** The contacts tools, in today's registration order (reads, then writes). */
export const CONTACTS_TOOLS: readonly AnyToolSpec[] = [search, get, upsert, del];

/**
 * The contacts module's sentence of the server instructions (composed after the core sentence, D§9.10). It names no account,
 * label or tag.
 */
export const CONTACTS_INSTRUCTIONS: string = 'Contacts: contacts_search covers every contacts account you can use (narrow with accounts or tags; see accounts_list); '
  + 'results come ordered by name and carry their account. A contacts write takes the account to act in, and its contact id must belong to it. '
  + 'To change or delete a contact, read it first with contacts_get and pass its latest etag. A contact\'s existing details are protected, and some '
  + 'writes are refused by policy.';
