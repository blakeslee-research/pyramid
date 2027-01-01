// The contact summary index in the Durable Object (DESIGN §9.8 "Index", §6.6 card index) as the contacts category's own
// code: the pure helpers moved byte for byte from the old src/contacts/card-index.ts (at commit 60195b3, kept as the test
// oracle test/oracle/contacts-card-index-head.ts), and syncIndex over the checked connector and the call context's index
// port. No Workers-runtime imports.
//
// syncIndex(): the cards listing (the connector acquires the home, rediscovering once if a cached home 404s, and lists the
// ETags) → the stored index → changed = ETag differs or is absent, removed = indexed but no longer listed → addressbook-
// multiget of the changed paths only (PHOTO lines stripped before parsing) → index apply in chunks of ≤ 500 operations.
// Search runs locally over the index; iCloud's addressbook-query is never used.
//
// THE MULTIGET ORCHESTRATION stays here, as it was in the old CardDav.multiget: batches of at most LIMITS.cardMultigetBatch
// paths, at most 2 in flight, a batch failing with too_large split in half recursively (a single card still too large is
// skipped with the `card_too_large` line), and each completed (sub-)batch applied to the index in completion order. The
// connector's multiget is ONE REPORT.
import { BridgeError } from '../../core/errors';
import { sameEtagVersion } from '../../core/etag';
import type { CardIndexEntry } from '../../core/state';
import { encodePathId } from '../../core/ids';
import { LIMITS } from '../../core/limits';
import type { ContactSummary } from '../../core/services';
import type { ContactsCallContext } from '../../gateway/contacts-call';
import type { Checked, ToolLog } from '../../gateway/contract';
import { stripPhoto, VCardDoc } from '../../protocols/vcard/vcard';
import { composeName, nameKey, readCard } from '../../protocols/vcard/vcard-map';
import type { ContactsConnector, FetchedCardDto } from './dto';

const APPLY_CHUNK = 500;
const SEARCH_MAX = 2_048;
const SUMMARY_MAX = 65_536;
const ETAG_MAX = 512;
const FN_MAX = 500;
const ORG_MAX = 200;
const LIST_MAX = 20;
const EMAIL_MAX = 254;
const PHONE_MAX = 64;

/** `composed`: the name composed from the N parts, present only when it is not the FN (nameKey); clients may show either. */
export interface PersonSummary {
  v: 1; uid: string | null; fn: string; composed?: string; org: string | null; emails: string[]; phones: string[]; search: string;
}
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
  const composed = capStr(composeName(data.n), FN_MAX);
  const s: PersonSummary = {
    v: 1, uid: data.uid, fn, ...(composed.length > 0 && nameKey(composed) !== nameKey(fn) ? { composed } : {}),
    org: data.organization === null ? null : capStr(data.organization, ORG_MAX), emails, phones, search,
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
      v: 1, uid, fn, ...(typeof v.composed === 'string' ? { composed: v.composed } : {}), org: typeof v.org === 'string' ? v.org : null, emails: strs(v.emails), phones: strs(v.phones),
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

async function applyChunked(ctx: ContactsCallContext, collection: string, upserts: CardIndexEntry[], deletes: string[]): Promise<void> {
  let u = 0;
  let d = 0;
  while (u < upserts.length || d < deletes.length) {
    const del = deletes.slice(d, d + APPLY_CHUNK);
    d += del.length;
    const up = upserts.slice(u, u + (APPLY_CHUNK - del.length));
    u += up.length;
    await ctx.indexApply(collection, up, del);
  }
}

/** One completed (sub-)batch of a multiget. */
interface MultigetBatch { cards: readonly FetchedCardDto[]; missing: readonly string[] }

const MAX_IN_FLIGHT = 2;

/**
 * The old CardDav.multiget over the connector's one-REPORT multiget: batches of `cardMultigetBatch`, at most 2 in flight. A
 * batch failing with too_large is split in half recursively; a single card that is still too large is skipped (log
 * card_too_large). `onBatch` receives each completed (sub-)batch in completion order.
 */
async function multigetBatches(conn: Checked<ContactsConnector>, book: string, paths: readonly string[],
  onBatch: (b: MultigetBatch) => Promise<void>, log: ToolLog): Promise<void> {
  const batches: string[][] = [];
  for (let i = 0; i < paths.length; i += LIMITS.cardMultigetBatch) batches.push(paths.slice(i, i + LIMITS.cardMultigetBatch));
  let next = 0;
  const fetchBatch = async (batch: string[]): Promise<void> => {
    let got: MultigetBatch;
    try {
      got = await conn.multiget(book, batch);
    } catch (e) {
      if (!(e instanceof BridgeError) || e.code !== 'too_large') throw e;
      if (batch.length === 1) {
        // Today's line carries no correlation id (`cid: false`).
        log.line({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_too_large', count: 1, cid: false });
        await onBatch({ cards: [], missing: [] });
        return;
      }
      const mid = Math.ceil(batch.length / 2);
      await fetchBatch(batch.slice(0, mid));
      await fetchBatch(batch.slice(mid));
      return;
    }
    // Cards the server did not answer for are neither updated nor removed (the next sync retries them).
    await onBatch({ cards: got.cards, missing: got.missing });
  };
  let failed = false;
  const worker = async (): Promise<void> => {
    while (!failed && next < batches.length) {
      const b = batches[next++]!;
      try {
        await fetchBatch(b);
      } catch (e) {
        failed = true;   // stop the other worker from starting new batches
        throw e;
      }
    }
  };
  const workers: Promise<void>[] = [];
  for (let i = 0; i < Math.min(MAX_IN_FLIGHT, batches.length); i++) workers.push(worker());
  const results = await Promise.allSettled(workers);
  for (const r of results) if (r.status === 'rejected') throw r.reason;
}

export interface SyncResult { collection: string; entries: CardIndexEntry[]; fetched: number; removed: number }

/** Brings the index up to date with the server (§9.8 syncIndex). */
export async function syncIndex(o: { conn: Checked<ContactsConnector>; ctx: ContactsCallContext }): Promise<SyncResult> {
  const { conn, ctx } = o;
  // 1–2. Home (rediscovered once if a cached home 404s) and the ETag listing.
  const listing = await conn.listCards();
  const listed = listing.cards;
  const collection = listing.book;
  // 3. Current index.
  const current = new Map<string, CardIndexEntry>();
  for (const e of await ctx.indexGet(collection)) current.set(e.href, e);
  // 4. Diff.
  const listedEtag = new Map<string, string | null>();
  for (const l of listed) listedEtag.set(l.path, l.etag);
  const changed = listed.filter((l) => {
    const c = current.get(l.path);
    return l.etag === null || c === undefined || !sameEtagVersion(c.etag, l.etag);
  }).map((l) => l.path);
  const removed = [...current.keys()].filter((h) => !listedEtag.has(h));
  if (removed.length > 0) {
    await applyChunked(ctx, collection, [], removed);
    for (const h of removed) current.delete(h);
  }
  // 5–6. Multiget only the changed cards; apply each batch as it completes so progress survives a deadline.
  let fetched = 0;
  let unstorable = 0;
  if (changed.length > 0) {
    await multigetBatches(conn, collection, changed, async (b: MultigetBatch) => {
      const upserts: CardIndexEntry[] = [];
      for (const c of b.cards) {
        const e = entryFor(c.path, c.etag ?? listedEtag.get(c.path) ?? null, c.data);
        if (e === null) { unstorable++; continue; }
        upserts.push(e);
      }
      const deletes = b.missing.filter((p) => current.has(p));
      if (upserts.length > 0 || deletes.length > 0) await applyChunked(ctx, collection, upserts, deletes);
      for (const p of deletes) current.delete(p);
      for (const e of upserts) current.set(e.href, e);
      fetched += upserts.length;
    }, ctx.log);
  }
  if (unstorable > 0) ctx.log.line({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'card_etag_missing', count: unstorable });
  return { collection, entries: [...current.values()], fetched, removed: removed.length };
}
