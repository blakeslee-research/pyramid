// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/contacts/carddav.ts as it was at commit 60195b3 (D4c-calendar; blob
// 23095a591f4b26be4cf5cc58767e53ac8118e75d), the CardDAV module of the old contacts service, before its pure parts moved to src/protocols/dav/carddav.ts for the CardDAV connectors. Only the relative import specifiers
// differ from that file: they resolve from test/oracle/, and the modules frozen beside it (src/contacts/service.ts,
// src/contacts/carddav.ts, src/contacts/card-index.ts, src/protocols/dav/client.ts, src/protocols/dav/discovery.ts) are
// imported as their frozen copies instead of the tree's; every other byte below the end marker is the original.
// test/unit/oracle/contacts-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the
// result with the sha256 of `git show 60195b3:src/contacts/carddav.ts`; any edit to the body fails it. The same test pins the sha256 of every
// tree module the contacts copies still share with the tree (CONTACTS_SHARED_MODULES), so an edit of shared code cannot
// silently change both sides of the comparison.
//
// What it is for: the 'today' side of the contacts comparison tests. They drive the old contacts service and the facade
// (src/contacts/service.ts) through identical CardDAV and state worlds and compare everything observable. It is test code:
// nothing under src/ may import it.
//
// When it goes: delete the three contacts copies and the comparison tests together when the tool-surface phase (P6)
// replaces the legacy tool behaviour these copies define.
// ===== end of the oracle header; below: src/contacts/carddav.ts at 60195b3, byte for byte except relative import specifiers =====
// CardDAV requests over the shared DAV plumbing (DESIGN §9.4 "Address book", §9.5). No Workers-runtime module imports
// and no value imports from core/egress.ts (the Node integration tests load this module).
//
// Every href from the server is converted with pathFromHref (same origin, path rules) and validated with
// resolveResourcePath (a .vcf directly inside the address book); anything else is skipped. Paths are never decoded.
// Only the address-book collection and its .vcf resources are ever requested: URLs found inside cards (PHOTO URIs,
// URL properties, …) are never fetched.
import { BridgeError } from '../../src/core/errors';
import { LIMITS } from '../../src/core/limits';
import type { Logger } from '../../src/core/log';
import type { DavClient } from './dav-client-head';
import type { DavHome } from './dav-discovery-head';
import { pathFromHref, resolveResourcePath } from '../../src/protocols/dav/href';
import { getetagOf, propOk, type DavResponse } from '../../src/protocols/dav/multistatus';
import { el, NS, renderXml } from '../../src/protocols/dav/xml';

const D = (local: string): string => `{${NS.DAV}}${local}`;
const CARD = (local: string): string => `{${NS.CARDDAV}}${local}`;
export const VCARD_CONTENT_TYPE = 'text/vcard; charset=utf-8';

/** §9.4 step 2: the listing body. */
export const LISTING_BODY = renderXml(
  el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.DAV, 'getcontenttype')])]),
  { d: NS.DAV },
);
const ETAG_BODY = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });

/** §9.4 step 3: an addressbook-multiget body for these paths. */
export function multigetBody(paths: readonly string[]): string {
  return renderXml(el(NS.CARDDAV, 'addressbook-multiget', [
    el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.CARDDAV, 'address-data')]),
    ...paths.map((p) => el(NS.DAV, 'href', [p])),
  ]), { d: NS.DAV, card: NS.CARDDAV });
}

export interface ListedCard { path: string; etag: string | null }
export interface FetchedCard { path: string; etag: string | null; data: string }
export interface MultigetBatch { cards: FetchedCard[]; missing: string[]; skipped: string[] }

const MAX_IN_FLIGHT = 2;

function etagOf(r: DavResponse): string | null {
  return getetagOf(r);
}

export class CardDav {
  readonly dav: DavClient;
  private readonly homeFn: () => Promise<DavHome>;
  private readonly log: Logger | null;

  constructor(dav: DavClient, home: () => Promise<DavHome>, log?: Logger) {
    this.dav = dav;
    this.homeFn = home;
    this.log = log ?? null;
  }

  /** The CardDAV home with a non-null address book (else not_found{reason:'addressbook_missing'}). */
  async home(): Promise<DavHome> {
    const h = await this.homeFn();
    if (h.collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
    return h;
  }

  /** The absolute URL of a contact resource path (validated: a .vcf directly inside the address book). */
  urlFor(home: DavHome, path: string): string {
    return resolveResourcePath(home, path, 'contact');
  }

  /** A server href → a validated contact path, or null (skipped). */
  private contactPath(home: DavHome, href: string): string | null {
    try {
      const path = pathFromHref(home, href);
      resolveResourcePath(home, path, 'contact');
      return path;
    } catch {
      return null;
    }
  }

  private collectionUrl(home: DavHome): string {
    if (home.collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });
    return home.origin + home.collectionPath;
  }

  /** §9.4 step 2: PROPFIND Depth 1 on the address book; keeps .vcf resources (or ones typed text/vcard). */
  async list(home?: DavHome): Promise<ListedCard[]> {
    const h = home ?? (await this.home());
    const rs = await this.dav.propfind(this.collectionUrl(h), 1, LISTING_BODY);
    const out: ListedCard[] = [];
    const seen = new Set<string>();
    let skipped = 0;
    for (const r of rs) {
      let path: string;
      try {
        path = pathFromHref(h, r.href);
      } catch {
        skipped++;
        continue;
      }
      if (path === h.collectionPath) continue;
      const ct = propOk(r, D('getcontenttype'))?.text.trim().toLowerCase() ?? '';
      const isCard = path.toLowerCase().endsWith('.vcf') || ct.startsWith('text/vcard');
      if (!isCard) continue;
      if (this.contactPath(h, path) === null || seen.has(path)) {
        skipped++;
        continue;
      }
      seen.add(path);
      out.push({ path, etag: etagOf(r) });
    }
    if (skipped > 0) this.log?.warn('upstream', { upstream: 'carddav', reason: 'card_href_skipped', count: skipped });
    return out;
  }

  /**
   * §9.4 step 3: addressbook-multiget in batches of `cardMultigetBatch`, at most 2 in flight. A batch failing with
   * too_large is split in half recursively; a single card that is still too large is skipped (log card_too_large).
   * `onBatch` receives each completed (sub-)batch in completion order.
   */
  async multiget(paths: readonly string[], onBatch: (b: MultigetBatch) => Promise<void>, home?: DavHome): Promise<void> {
    const h = home ?? (await this.home());
    const url = this.collectionUrl(h);
    const batches: string[][] = [];
    for (let i = 0; i < paths.length; i += LIMITS.cardMultigetBatch) batches.push(paths.slice(i, i + LIMITS.cardMultigetBatch));
    let next = 0;
    const fetchBatch = async (batch: string[]): Promise<void> => {
      let rs: DavResponse[];
      try {
        rs = await this.dav.report(url, 1, multigetBody(batch));
      } catch (e) {
        if (!(e instanceof BridgeError) || e.code !== 'too_large') throw e;
        if (batch.length === 1) {
          this.log?.warn('upstream', { upstream: 'carddav', reason: 'card_too_large', count: 1 });
          await onBatch({ cards: [], missing: [], skipped: [batch[0]!] });
          return;
        }
        const mid = Math.ceil(batch.length / 2);
        await fetchBatch(batch.slice(0, mid));
        await fetchBatch(batch.slice(mid));
        return;
      }
      const wanted = new Set(batch);
      const cards: FetchedCard[] = [];
      const missing: string[] = [];
      const answered = new Set<string>();
      for (const r of rs) {
        const path = this.contactPath(h, r.href);
        if (path === null || !wanted.has(path) || answered.has(path)) continue;
        answered.add(path);
        const data = propOk(r, CARD('address-data'));
        if (data === null) {
          if (r.status === 404 || r.propstats.some((p) => p.status === 404)) missing.push(path);
          continue;
        }
        cards.push({ path, etag: etagOf(r), data: data.text });
      }
      // Cards the server did not answer for are neither updated nor removed (the next sync retries them).
      await onBatch({ cards, missing, skipped: [] });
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

  /** GET one card. */
  async get(home: DavHome, path: string): Promise<{ body: string; etag: string | null }> {
    return this.dav.get(this.urlFor(home, path));
  }

  /** PUT a new card with If-None-Match: *. A missing ETag is looked up with a Depth-0 PROPFIND (best effort). */
  async create(home: DavHome, path: string, body: string): Promise<{ etag: string | null }> {
    const url = this.urlFor(home, path);
    const { etag } = await this.dav.put(url, body, VCARD_CONTENT_TYPE, { ifNoneMatch: '*' });
    return { etag: etag ?? (await this.etagAfterWrite(url)) };
  }

  /** PUT over an existing card with If-Match. */
  async update(home: DavHome, path: string, body: string, ifMatch: string): Promise<{ etag: string | null }> {
    const url = this.urlFor(home, path);
    const { etag } = await this.dav.put(url, body, VCARD_CONTENT_TYPE, { ifMatch });
    return { etag: etag ?? (await this.etagAfterWrite(url)) };
  }

  /** DELETE with If-Match. */
  async remove(home: DavHome, path: string, ifMatch: string): Promise<void> {
    await this.dav.delete(this.urlFor(home, path), ifMatch);
  }

  /** After a successful write, never throws: a failed lookup only means the result carries no etag. */
  private async etagAfterWrite(url: string): Promise<string | null> {
    try {
      const rs = await this.dav.propfind(url, 0, ETAG_BODY);
      for (const r of rs) {
        const e = etagOf(r);
        if (e !== null) return e;
      }
      return null;
    } catch {
      this.log?.warn('upstream', { upstream: 'carddav', reason: 'etag_lookup_failed' });
      return null;
    }
  }
}
