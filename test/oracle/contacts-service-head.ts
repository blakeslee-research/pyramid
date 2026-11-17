// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/contacts/service.ts as it was at commit 60195b3 (D4c-calendar; blob
// 4d2b8727743662aa47f5087a027eec1cbdd8ebfa), the contacts service, before it became a facade over the contacts call entry, the contacts category operations and the CardDAV connectors. Only the relative import specifiers
// differ from that file: they resolve from test/oracle/, and the modules frozen beside it (src/contacts/service.ts,
// src/contacts/carddav.ts, src/contacts/card-index.ts, src/protocols/dav/client.ts, src/protocols/dav/discovery.ts) are
// imported as their frozen copies instead of the tree's; every other byte below the end marker is the original.
// test/unit/oracle/contacts-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the
// result with the sha256 of `git show 60195b3:src/contacts/service.ts`; any edit to the body fails it. The same test pins the sha256 of every
// tree module the contacts copies still share with the tree (CONTACTS_SHARED_MODULES), so an edit of shared code cannot
// silently change both sides of the comparison.
//
// What it is for: the 'today' side of the contacts comparison tests. They drive the old contacts service and the facade
// (src/contacts/service.ts) through identical CardDAV and state worlds and compare everything observable. It is test code:
// nothing under src/ may import it.
//
// When it goes: delete the three contacts copies and the comparison tests together when the tool-surface phase (P6)
// replaces the legacy tool behaviour these copies define.
// ===== end of the oracle header; below: src/contacts/service.ts at 60195b3, byte for byte except relative import specifiers =====
// ContactsService (DESIGN §6.7, §7 tools 16–19, §9.8). No Workers-runtime module imports and no value imports from
// core/egress.ts (the Node integration tests load this module).
//
// Security properties enforced here, whatever the caller does:
//  - family flags: reads need contacts.read, writes need contacts.write (otherwise `disabled`);
//  - no raw VCF is accepted: every field is validated and escaped (vcard-map.ts), UIDs and resource names are
//    generated here (uppercase UUID);
//  - contact-point protection on cards the bridge did not create (SEC-46), including their identity fields (name,
//    nickname, organization: fill in only), and no two contacts with the same display name (review D-3): a contact
//    cannot be redirected by renaming the real card and creating a look-alike;
//  - daily caps (optional; null = no cap, only counted): every upsert/delete consumes `contact-writes`; a delete also
//    consumes `deletes` (SEC-22, SEC-47);
//  - the previous VCF is backed up BEFORE every overwrite or delete, failing closed (SEC-47);
//  - updates and deletes use If-Match; a lost write response is `outcome_unknown` and is never retried (SEC-38);
//  - nothing in a card (PHOTO URIs, URLs) is ever fetched (SEC-24).
import type { DailyCap } from '../../src/core/config';
import type { AppDeps, ServiceContext } from '../../src/core/context';
import { secretFingerprint } from '../../src/core/secrets';
import { BridgeError } from '../../src/core/errors';
import { sameEtagVersion } from '../../src/core/etag';
import { decodeCursor, decodePathId, encodeCursor, encodePathId, queryHash, type ContactId } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import { capFor, type EffectivePolicy } from '../../src/core/policy';
import { requireBindingPolicy } from '../../src/config/binding-policy';
import type { Contact, ContactFields, ContactsService, ContactSummary, Page } from '../../src/core/services';
import { DavClient } from './dav-client-head';
import { cardIndexApplyFor, cardIndexGetFor, davCircuitPort, LEGACY_ACCOUNT } from '../../src/gateway/account-state';
import { discoverHome, type DavHome } from './dav-discovery-head';
import { CardDav } from './contacts-carddav-head';
import { entryFor, groupNamesFor, isPerson, matchesQuery, parseSummary, prepareQuery, syncIndex, toSummary } from './contacts-card-index-head';
import { VCardDoc } from '../../src/protocols/vcard/vcard';
import { applyFields, displayNameOf, hasName, isGroupCard, nameKey, newCardText, readCard, toContact, validateFields } from '../../src/protocols/vcard/vcard-map';

/** Most existing contact ids named in a duplicate-name refusal. */
const DUPLICATE_IDS_MAX = 5;
export const DUPLICATE_NAME_HINT = 'A contact with this name already exists (its id is in ids). To add an email, phone, URL or '
  + 'address, update that contact instead (contacts_get for its etag, then contacts_upsert with its id): existing contacts '
  + 'can always be added to. Two contacts with the same name are refused so a look-alike cannot capture mail meant for the real one.';

const LINE_BAD_RE = /[\u0000-\u001f\u007f-\u009f]/;

function plain(v: unknown, field: string, keys: readonly string[]): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new BridgeError('invalid_input', { field });
  for (const k of Object.keys(v)) if (!keys.includes(k)) throw new BridgeError('invalid_input', { field: k });
  return v as Record<string, unknown>;
}

function etagArg(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 256 || LINE_BAD_RE.test(v)) throw new BridgeError('invalid_input', { field: 'etag' });
  return v;
}

function idArg(v: unknown): { id: ContactId; path: string } {
  if (typeof v !== 'string') throw new BridgeError('invalid_input', { field: 'id' });
  return { id: v, path: decodePathId('c1', v) };
}

export function createContactsService(deps: AppDeps, sctx: ServiceContext): ContactsService {
  const { state, cfg } = deps;
  const log = sctx.log;
  const cid = sctx.correlationId;
  const dav = new DavClient({ egress: deps.egress, service: 'carddav',
    circuit: davCircuitPort(state, LEGACY_ACCOUNT, () => secretFingerprint(deps.env, 'APPLE_APP_PASSWORD')), log, sctx });
  const cardDav = new CardDav(dav, () => discoverHome(dav, 'carddav', state), log);
  const collator = new Intl.Collator('en', { sensitivity: 'base' });

  /** Every failure leaves as a BridgeError; anything else becomes `internal` (only the constructor name is logged). */
  async function guarded<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      const errName = e !== null && typeof e === 'object' && typeof e.constructor === 'function' ? e.constructor.name : typeof e;
      log.error('internal_error', { cid, upstream: 'carddav', errName });
      throw new BridgeError('internal');
    }
  }

  function requireFamily(f: 'contacts.read' | 'contacts.write'): void {
    if (cfg.effective[f] !== true) throw new BridgeError('disabled');
  }

  /**
   * The contacts binding's effective policy (GATEWAY-DESIGN §8), resolved once per instance. Every write resolves it
   * after input validation and before any I/O (its first quota charge): no policy → internal{policy_unavailable},
   * read-only → disabled{read_only}, and nothing is written. Reads never call it.
   */
  let resolvedPolicy: EffectivePolicy | null = null;
  function writePolicy(): EffectivePolicy {
    if (resolvedPolicy === null) resolvedPolicy = requireBindingPolicy(deps, 'contacts');
    return resolvedPolicy;
  }

  /**
   * One unit of a daily cap. A configured cap fails closed (a DO failure leaves through `guarded` as internal); with no
   * cap (null) the write is only counted, and a failure to count is logged and never blocks it.
   */
  async function consume(key: 'contact-writes' | 'deletes', limit: DailyCap): Promise<void> {
    if (limit === null) {
      try {
        await state.countQuota(key, 1);
      } catch (e) {
        log.warn('quota', { cid, reason: key, decision: 'count_failed', errName: e instanceof Error ? e.constructor.name : typeof e });
      }
      return;
    }
    const r = await state.consumeQuota(key, 1, limit, 'utc-day');
    if (!r.allowed) {
      log.warn('quota', { cid, reason: key, count: r.used });
      throw new BridgeError('daily_cap_reached', { limit: r.limit });
    }
  }

  /** SEC-47: the prior body is stored before any overwrite or delete; a failure or an oversized body blocks the write. */
  async function backup(id: ContactId, op: 'update' | 'delete', body: string): Promise<number> {
    if (body.length > LIMITS.maxBackupChars) throw new BridgeError('too_large', { reason: 'backup_too_large', limit: LIMITS.maxBackupChars });
    try {
      return await state.putBackup({ cid, kind: 'contact', target: id, op, body });
    } catch {
      log.error('internal_error', { cid, upstream: 'carddav', reason: 'backup_failed' });
      throw new BridgeError('internal', { reason: 'backup_failed' });
    }
  }

  /** After a successful write the index update is best effort: the next sync repairs it. Never throws. */
  async function indexAfterWrite(home: DavHome, upsert: { path: string; etag: string | null; text: string } | null, deletePath: string | null): Promise<void> {
    if (home.collectionPath === null) return;
    try {
      const entry = upsert === null ? null : entryFor(upsert.path, upsert.etag, upsert.text);
      const deletes = deletePath !== null ? [deletePath] : upsert !== null && entry === null ? [upsert.path] : [];
      if (entry === null && deletes.length === 0) return;
      await cardIndexApplyFor(state, LEGACY_ACCOUNT, home.collectionPath, entry === null ? [] : [entry], deletes);
    } catch {
      log.warn('upstream', { cid, upstream: 'carddav', reason: 'index_update_failed' });
    }
  }

  /**
   * Refuses a display name that another contact already has (under nameKey), after bringing the index up to date
   * (a failing sync fails closed). `selfPath` is the card being renamed (not a duplicate of itself).
   */
  async function refuseDuplicateName(display: string, selfPath: string | null): Promise<void> {
    const key = nameKey(display);
    if (key.length === 0) return;
    const synced = await syncIndex({ cardDav, state, log, cid });
    let found = false;
    const ids: string[] = [];
    for (const e of synced.entries) {
      if (e.href === selfPath) continue;
      const s = parseSummary(e.summaryJson);
      if (!isPerson(s) || nameKey(s.fn) !== key) continue;
      found = true;
      try {
        if (ids.length < DUPLICATE_IDS_MAX) ids.push(encodePathId('c1', e.href));
      } catch {
        // an unencodable href is still a duplicate; it just cannot be named
      }
    }
    if (!found) return;
    log.warn('gate', { cid, decision: 'refused', reason: 'duplicate_contact_name' });
    throw new BridgeError('gate_refused', { reason: 'duplicate_contact_name', field: 'fullName', ids, hint: DUPLICATE_NAME_HINT });
  }

  /** GET the card, comparing its ETag with the one the caller read (another version → conflict; RFC 9110 weak comparison, D4c-0a). */
  async function readForWrite(home: DavHome, path: string, etag: string): Promise<{ body: string; etag: string; doc: VCardDoc }> {
    const res = await cardDav.get(home, path);
    if (res.etag !== null && !sameEtagVersion(res.etag, etag)) throw new BridgeError('conflict');
    const doc = VCardDoc.parse(res.body);
    // Groups are read-only (§1 non-goals).
    if (isGroupCard(doc)) throw new BridgeError('unsupported', { reason: 'contact_group' });
    return { body: res.body, etag: res.etag ?? etag, doc };
  }

  return {
    search: (q) => guarded(async (): Promise<Page<ContactSummary>> => {
      requireFamily('contacts.read');
      const o = plain(q, 'query', ['query', 'limit', 'cursor']);
      let text = '';
      if (o.query !== undefined) {
        if (typeof o.query !== 'string' || o.query.length > 200 || LINE_BAD_RE.test(o.query)) throw new BridgeError('invalid_input', { field: 'query' });
        text = o.query.trim();
      }
      const limit = o.limit;
      if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > LIMITS.contactsMax) {
        throw new BridgeError('invalid_input', { field: 'limit' });
      }
      const qh = await queryHash({ query: text });
      let offset = 0;
      if (o.cursor !== undefined) {
        if (typeof o.cursor !== 'string') throw new BridgeError('invalid_input', { field: 'cursor' });
        offset = Number(decodeCursor(o.cursor, 'card', qh).o);
      }

      const synced = await syncIndex({ cardDav, state, log, cid });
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
    }),

    get: (idIn) => guarded(async (): Promise<Contact> => {
      requireFamily('contacts.read');
      const { id, path } = idArg(idIn);
      const home = await cardDav.home();
      // The card itself, not the index (§9.8).
      const res = await cardDav.get(home, path);
      const doc = VCardDoc.parse(res.body);
      if (isGroupCard(doc)) throw new BridgeError('not_found');
      const data = readCard(doc);
      let groups: string[] = [];
      try {
        groups = groupNamesFor(await cardIndexGetFor(state, LEGACY_ACCOUNT, home.collectionPath!), data.uid);
      } catch {
        groups = [];   // group names are informational; the index may be unavailable
      }
      return toContact(data, id, res.etag, groups);
    }),

    upsert: (input) => guarded(async () => {
      requireFamily('contacts.write');
      const i = plain(input, 'input', ['id', 'etag', 'fields']);
      if (i.id !== undefined && i.etag === undefined) throw new BridgeError('invalid_input', { field: 'etag' });
      if (i.etag !== undefined && i.id === undefined) throw new BridgeError('invalid_input', { field: 'id' });
      const fields = validateFields(i.fields as ContactFields);

      if (i.id === undefined) {
        // Create.
        if (!hasName(fields)) throw new BridgeError('invalid_input', { field: 'fields' });
        await consume('contact-writes', capFor(writePolicy(), 'contact-writes'));
        // No second contact under an existing name (after the quota, which is charged before any request, SEC-22).
        await refuseDuplicateName(displayNameOf(fields), null);
        const home = await cardDav.home();
        const uid = crypto.randomUUID().toUpperCase();
        const path = `${home.collectionPath!}${uid}.vcf`;
        const text = newCardText(fields, uid, deps.now());
        const { etag } = await cardDav.create(home, path, text);
        await indexAfterWrite(home, { path, etag, text }, null);
        return { id: encodePathId('c1', path), etag, created: true, backupId: null };
      }

      // Update: GET (etag check), protection + edit, backup, PUT If-Match, index.
      const { id, path } = idArg(i.id);
      const etag = etagArg(i.etag);
      await consume('contact-writes', capFor(writePolicy(), 'contact-writes'));
      const home = await cardDav.home();
      const cur = await readForWrite(home, path, etag);
      const nameBefore = nameKey(readCard(cur.doc).fn);
      try {
        applyFields(cur.doc, fields, deps.now());
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'gate_refused') log.warn('gate', { cid, decision: 'refused', reason: e.detail.reason ?? 'gate' });
        throw e;
      }
      // A rename (bridge-created cards, or filling in an empty name) may not take another contact's name.
      const nameAfter = readCard(cur.doc).fn;
      if (nameKey(nameAfter) !== nameBefore) await refuseDuplicateName(nameAfter, path);
      const text = cur.doc.toString();
      const backupId = await backup(id, 'update', cur.body);
      const put = await cardDav.update(home, path, text, cur.etag);
      await indexAfterWrite(home, { path, etag: put.etag, text }, null);
      return { id, etag: put.etag, created: false, backupId };
    }),

    delete: (input) => guarded(async () => {
      requireFamily('contacts.write');
      const i = plain(input, 'input', ['id', 'etag']);
      const { id, path } = idArg(i.id);
      const etag = etagArg(i.etag);
      await consume('contact-writes', capFor(writePolicy(), 'contact-writes'));
      const home = await cardDav.home();
      const cur = await readForWrite(home, path, etag);
      await consume('deletes', capFor(writePolicy(), 'deletes'));
      const backupId = await backup(id, 'delete', cur.body);
      await cardDav.remove(home, path, cur.etag);
      await indexAfterWrite(home, null, path);
      return { deleted: true as const, backupId };
    }),
  };
}
