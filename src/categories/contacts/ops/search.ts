// contacts_search as a category operation (GATEWAY-CONTRACTS C§24): the old service's search (src/contacts/service.ts at
// commit 60195b3, kept as test/oracle/contacts-service-head.ts) from its first CardDAV call on, over the checked contacts
// connector and the call context's index port. CATEGORY code. The facade keeps the family check, the input checks, the
// query hash and the cursor, all before the call, as the old service ran them before any I/O.
import type { ContactSummary, Page } from '../../../core/services';
import type { ContactsOperation } from '../../../gateway/contacts-call';
import { encodeCursor } from '../../../core/ids';
import { matchesQuery, parseSummary, prepareQuery, syncIndex, toSummary, type ContactsOpsTrace } from '../index';

/** What every contacts operation receives from the facade, besides its checked input. */
export interface ContactsOpsEnv {
  /** deps.now, read at exactly the points the old service read it. */
  readonly now: () => number;
  /** The service context's logger and correlation id, for the log lines the call context cannot carry. */
  readonly trace: ContactsOpsTrace;
}

/** contacts_search's input as the facade checked it (the old search before its first CardDAV call). */
export interface CheckedSearch {
  /** The trimmed query text ('' when absent). */
  readonly text: string;
  /** An integer 1..LIMITS.contactsMax. */
  readonly limit: number;
  /** The cursor's offset (0 without a cursor). */
  readonly offset: number;
  /** queryHash({ query: text }). */
  readonly qh: string;
}

export function searchOp(env: ContactsOpsEnv, i: CheckedSearch): ContactsOperation<Page<ContactSummary>> {
  return async (ctx, conn) => {
    const { text, limit, offset, qh } = i;
    const collator = new Intl.Collator('en', { sensitivity: 'base' });
    const synced = await syncIndex({ conn, ctx, trace: env.trace });
    const query = prepareQuery(text);
    const all: ContactSummary[] = [];
    for (const e of synced.entries) {
      const s = parseSummary(e.summaryJson);
      if (s === null || 'bad' in s || 'group' in s || !matchesQuery(s, query)) continue;
      const summary = toSummary(e, s);
      if (summary !== null) all.push(summary);
    }
    all.sort((a, b) => collator.compare(a.fullName, b.fullName) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const items = all.slice(offset, offset + limit);
    const end = offset + items.length;
    const nextCursor = items.length > 0 && end < all.length ? encodeCursor({ k: 'card', q: qh, o: end }) : null;
    return { items, nextCursor };
  };
}

