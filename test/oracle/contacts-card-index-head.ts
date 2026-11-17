// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/contacts/card-index.ts as it was at commit 60195b3 (D4c-calendar; blob
// 8684bf27994ce694d9356fdb364e479db1a819e8), the card index of the old contacts service, before it moved into the contacts category (src/categories/contacts/index.ts). Only the relative import specifiers
// differ from that file: they resolve from test/oracle/, and the modules frozen beside it (src/contacts/service.ts,
// src/contacts/carddav.ts, src/contacts/card-index.ts, src/protocols/dav/client.ts, src/protocols/dav/discovery.ts) are
// imported as their frozen copies instead of the tree's; every other byte below the end marker is the original.
// test/unit/oracle/contacts-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the
// result with the sha256 of `git show 60195b3:src/contacts/card-index.ts`; any edit to the body fails it. The same test pins the sha256 of every
// tree module the contacts copies still share with the tree (CONTACTS_SHARED_MODULES), so an edit of shared code cannot
// silently change both sides of the comparison.
//
// What it is for: the 'today' side of the contacts comparison tests. They drive the old contacts service and the facade
// (src/contacts/service.ts) through identical CardDAV and state worlds and compare everything observable. It is test code:
// nothing under src/ may import it.
//
// When it goes: delete the three contacts copies and the comparison tests together when the tool-surface phase (P6)
// replaces the legacy tool behaviour these copies define.
// ===== end of the oracle header; below: src/contacts/card-index.ts at 60195b3, byte for byte except relative import specifiers =====
// The contact summary index in the Durable Object (DESIGN §9.8 "Index", §6.6 card index). No Workers-runtime imports.
//
// syncIndex(): discover the home → listing PROPFIND (ETags) → cardIndexGet → changed = ETag differs or is absent,
// removed = indexed but no longer listed → addressbook-multiget of the changed hrefs only (PHOTO lines stripped
// before parsing) → cardIndexApply in chunks of ≤ 500 operations. Search runs locally over the index; iCloud's
// addressbook-query is never used.
import { BridgeError } from '../../src/core/errors';
import { sameEtagVersion } from '../../src/core/etag';
import type { CardIndexEntry, BridgeStateApi } from '../../src/core/state';
import type { Logger } from '../../src/core/log';
import { encodePathId } from '../../src/core/ids';
import type { ContactSummary } from '../../src/core/services';
import type { DavHome } from './dav-discovery-head';
import { withHome } from './dav-discovery-head';
import { cardIndexApplyFor, cardIndexGetFor, LEGACY_ACCOUNT } from '../../src/gateway/account-state';
import type { CardDav, MultigetBatch } from './contacts-carddav-head';
import { stripPhoto, VCardDoc } from '../../src/protocols/vcard/vcard';
import { readCard } from '../../src/protocols/vcard/vcard-map';

const APPLY_CHUNK = 500;
const SEARCH_MAX = 2_048;
const SUMMARY_MAX = 65_536;
const ETAG_MAX = 512;
const FN_MAX = 500;
const ORG_MAX = 200;
const LIST_MAX = 20;
const EMAIL_MAX = 254;
const PHONE_MAX = 64;

export interface PersonSummary { v: 1; uid: string | null; fn: string; org: string | null; emails: string[]; phones: string[]; search: string }
export interface GroupSummary { v: 1; uid: string | null; fn: string; group: true; members: string[] }
export interface BadSummary { v: 1; bad: true }
export type Summary = PersonSummary | GroupSummary | BadSummary;

/** Search normalization: `toLocaleLowerCase('en')`, NFKD, combining marks stripped. */
export function normalizeSearch(s: string): string {
  return s.toLocaleLowerCase('en').normalize('NFKD').replace(/\p{M}/gu, '');
}

const capStr = (s: string, max: number): string => (s.length > max ? s.slice(0, max) : s);

/** summaryJson for a card's text (PHOTO stripped first). Always ≤ 65,536 chars. */
export function summarize(text: string): string {
  let data;
  try {
    data = readCard(VCardDoc.parse(stripPhoto(text)));
  } catch {
    return JSON.stringify({ v: 1, bad: true } satisfies BadSummary);
  }
  const fn = capStr(data.fn, FN_MAX);
  if (data.isGroup) {
    const g: GroupSummary = { v: 1, uid: data.uid, fn, group: true, members: [] };
    let size = JSON.stringify(g).length;
    for (const m of data.members) {
      const add = JSON.stringify(m).length + 1;
      if (size + add > SUMMARY_MAX) break;
      g.members.push(m);
      size += add;
    }
    return JSON.stringify(g);
  }
  const emails = data.emails.slice(0, LIST_MAX).map((e) => capStr(e.value, EMAIL_MAX));
  const phones = data.phones.slice(0, LIST_MAX).map((p) => capStr(p.value, PHONE_MAX));
  const parts = [data.fn, data.n.given, data.n.family, data.n.middle, data.n.prefix, data.n.suffix, data.nickname ?? '',
    data.organization ?? '', ...data.emails.map((e) => e.value)];
  // '\u001f' separates fields so a query (which never contains controls) cannot match across two of them.
  let search = '';
  for (const p of parts) {
    const n = normalizeSearch(p.trim());
    if (n.length === 0) continue;
    const next = search.length === 0 ? n : `${search}\u001f${n}`;
    if (next.length > SEARCH_MAX) break;   // lists truncated to fit
    search = next;
  }
  const s: PersonSummary = {
    v: 1, uid: data.uid, fn, org: data.organization === null ? null : capStr(data.organization, ORG_MAX), emails, phones, search,
  };
  return JSON.stringify(s);
}

/** Parses a stored summary; anything malformed → null. */
export function parseSummary(json: string): Summary | null {
  try {
    const v = JSON.parse(json) as Record<string, unknown>;
    if (v === null || typeof v !== 'object' || v.v !== 1) return null;
    if (v.bad === true) return { v: 1, bad: true };
    const uid = typeof v.uid === 'string' ? v.uid : null;
    const fn = typeof v.fn === 'string' ? v.fn : '';
    const strs = (x: unknown): string[] => (Array.isArray(x) ? x.filter((e): e is string => typeof e === 'string') : []);
    if (v.group === true) return { v: 1, uid, fn, group: true, members: strs(v.members) };
    return {
      v: 1, uid, fn, org: typeof v.org === 'string' ? v.org : null, emails: strs(v.emails), phones: strs(v.phones),
      search: typeof v.search === 'string' ? v.search : '',
    };
  } catch {
    return null;
  }
}

export function isPerson(s: Summary | null): s is PersonSummary {
  return s !== null && !('bad' in s) && !('group' in s);
}

export interface SearchQuery { text: string; digits: string | null }

/** Prepares a query: normalized text, plus digits when the query looks like a phone number. */
export function prepareQuery(q: string): SearchQuery {
  const trimmed = q.trim();
  const digits = /^[+\d\s().\/-]+$/.test(trimmed) ? trimmed.replace(/\D/g, '') : '';
  return { text: normalizeSearch(trimmed), digits: digits.length > 0 ? digits : null };
}

/** Case-insensitive, accent-insensitive substring match over names, organization and emails; phones by digits. */
export function matchesQuery(s: PersonSummary, q: SearchQuery): boolean {
  if (q.text.length === 0) return true;
  if (s.search.includes(q.text)) return true;
  if (q.digits !== null) return s.phones.some((p) => p.replace(/\D/g, '').includes(q.digits!));
  return false;
}

/** The ContactSummary for an index entry (null for groups, unparseable cards and unencodable paths). */
export function toSummary(e: CardIndexEntry, s: Summary | null): ContactSummary | null {
  if (!isPerson(s)) return null;
  let id: string;
  try {
    id = encodePathId('c1', e.href);
  } catch {
    return null;
  }
  return { id, fullName: s.fn, organization: s.org, emails: s.emails, phones: s.phones };
}

/** FNs of the groups (as of the last sync) whose members include `uid`. */
export function groupNamesFor(entries: readonly CardIndexEntry[], uid: string | null): string[] {
  if (uid === null) return [];
  const out: string[] = [];
  for (const e of entries) {
    const s = parseSummary(e.summaryJson);
    if (s !== null && 'group' in s && s.members.includes(uid) && s.fn.length > 0) out.push(s.fn);
  }
  return out.sort();
}

/** An index entry for a card that was just written (null when it cannot be stored). */
export function entryFor(path: string, etag: string | null, text: string): CardIndexEntry | null {
  if (etag === null || etag.length === 0 || etag.length > ETAG_MAX || path.length > 2048) return null;
  return { href: path, etag, summaryJson: summarize(text) };
}

async function applyChunked(state: BridgeStateApi, collection: string, upserts: CardIndexEntry[], deletes: string[]): Promise<void> {
  let u = 0;
  let d = 0;
  while (u < upserts.length || d < deletes.length) {
    const del = deletes.slice(d, d + APPLY_CHUNK);
    d += del.length;
    const up = upserts.slice(u, u + (APPLY_CHUNK - del.length));
    u += up.length;
    await cardIndexApplyFor(state, LEGACY_ACCOUNT, collection, up, del);
  }
}

export interface SyncResult { home: DavHome; collection: string; entries: CardIndexEntry[]; fetched: number; removed: number }

/** Brings the index up to date with the server (§9.8 syncIndex). */
export async function syncIndex(o: { cardDav: CardDav; state: BridgeStateApi; log: Logger; cid?: string }): Promise<SyncResult> {
  const { cardDav, state, log } = o;
  // 1–2. Home (rediscovered once if a cached home 404s) and the ETag listing.
  const { home, listed } = await withHome(cardDav.dav, 'carddav', state, async (h) => ({ home: h, listed: await cardDav.list(h) }));
  const collection = home.collectionPath;
  if (collection === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
  // 3. Current index.
  const current = new Map<string, CardIndexEntry>();
  for (const e of await cardIndexGetFor(state, LEGACY_ACCOUNT, collection)) current.set(e.href, e);
  // 4. Diff.
  const listedEtag = new Map<string, string | null>();
  for (const l of listed) listedEtag.set(l.path, l.etag);
  const changed = listed.filter((l) => {
    const c = current.get(l.path);
    return l.etag === null || c === undefined || !sameEtagVersion(c.etag, l.etag);
  }).map((l) => l.path);
  const removed = [...current.keys()].filter((h) => !listedEtag.has(h));
  if (removed.length > 0) {
    await applyChunked(state, collection, [], removed);
    for (const h of removed) current.delete(h);
  }
  // 5–6. Multiget only the changed cards; apply each batch as it completes so progress survives a deadline.
  let fetched = 0;
  let unstorable = 0;
  if (changed.length > 0) {
    await cardDav.multiget(changed, async (b: MultigetBatch) => {
      const upserts: CardIndexEntry[] = [];
      for (const c of b.cards) {
        const e = entryFor(c.path, c.etag ?? listedEtag.get(c.path) ?? null, c.data);
        if (e === null) { unstorable++; continue; }
        upserts.push(e);
      }
      const deletes = b.missing.filter((p) => current.has(p));
      if (upserts.length > 0 || deletes.length > 0) await applyChunked(state, collection, upserts, deletes);
      for (const p of deletes) current.delete(p);
      for (const e of upserts) current.set(e.href, e);
      fetched += upserts.length;
    }, home);
  }
  if (unstorable > 0) log.warn('upstream', { cid: o.cid, upstream: 'carddav', reason: 'card_etag_missing', count: unstorable });
  return { home, collection, entries: [...current.values()], fetched, removed: removed.length };
}
