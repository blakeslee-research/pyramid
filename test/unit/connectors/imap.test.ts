// The generic IMAP mail connector (src/connectors/imap/index.ts), which the icloud-mail preset runs too.
//
//  1. CONFORMANCE: the mail conformance suite (src/categories/mail/conformance.ts) over the `imap` manifest.
//  2. DIFFERENTIAL, the proof of "no behaviour change": for every connector method, the OLD mail service (the frozen
//     test oracle test/oracle/mail-service-head.ts: src/mail/service.ts as it was at commit 20dd784, before it became a
//     facade; called "the old service" below, and `today` in the code) and the connector run against two fresh copies
//     of the same scripted IMAP world (iCloud's folders and capabilities: test/kit/scripted-imap-server.ts, plugged in
//     under the real egress, the real session and the real IMAP client). The connector is driven the way the category's
//     operations will drive it (the per-tool walk: resolve, capability, then the method), and the test asserts that
//       - the bytes the IMAP client WROTE are identical, connection for connection, byte for byte (login, every command,
//         every literal, LOGOUT);
//       - the folder-cache calls of the session (get, put, delete) are identical, in order;
//       - the connector's results, mapped by the obvious correspondence (`m1.` + local = the tool's id; the header block run
//         through parseHeaderFields; the message bytes through parseMessage; the cursor through encodeCursor, the
//         functions the old service used), carry the data the old service derived, and its errors are the old service's.
//  3. The manifest's declaration is the registry's very object; create() shares no state between instances; a write
//     method in a read call is refused by the handle before the server sees anything; capabilities() sends nothing; and
//     both connector files pass the connector source rules with zero findings.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ICLOUD_MAIL_SEED, type MailWorldSeed } from '../../../src/categories/mail/conformance';
import type { MailConnector, MailContainerDto, MailFetchedDto, MailUpdateOutcomeDto } from '../../../src/categories/mail/dto';
import { isDraftsFolder, isTrashFolder } from '../../../src/categories/mail/hooks';
import { imapConnector } from '../../../src/connectors/imap/index';
import { imap as imapDecl } from '../../../src/connectors/imap/manifest';
import { icloudMailConnector } from '../../../src/connectors/icloud-mail/index';
import type { ConnectFn } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { encodeCursor, queryHash } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import type { MailSearchQuery, MailService, MailUpdateRequest } from '../../../src/core/services';
import type { ByteTransport } from '../../../src/core/transport';
import type { ComposedMessage, ConnectorHandles, LocalId } from '../../../src/gateway/contract';
import { missingContainer } from '../../../src/gateway/mail-filter/missing';
import { CONNECTOR_DECLS, CONNECTORS } from '../../../src/gateway/registry';
import { createMailService } from '../../oracle/mail-service-head';
import { encodeFolderCache } from '../../../src/protocols/imap/folders';
import { mailboxLocalOfMessage, packMessageLocal } from '../../../src/protocols/imap/local-id';
import { extractAttachment, parseHeaderFields, parseMessage, snippetFromPartial } from '../../../src/protocols/mime/parse';
import { FakeState } from '../../fakes/fake-state';
import { ScriptedConnector } from '../../fakes/scripted-transport';
import { createTestDeps } from '../../fakes/test-deps';
import { runConformance } from '../../kit/conformance';
import { FakeClock } from '../../kit/fake-clock';
import { fakeHandles } from '../../kit/fake-handles';
import { ICLOUD_CAPABILITIES, ScriptedImapServer } from '../../kit/scripted-imap-server';
import { connectorRulesAll, connectorImportTargets, SRC_FILES } from '../../security/scan-lib';
import { expected, FRIEND, pinUuid, smtpSend } from '../mail/helpers';

// ---------------------------------------------------------------------------------------------------------------------
// 1. Conformance

runConformance(imapConnector, {
  settings: { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' },
  notApplicable: { 'mail.update.stable-ids': 'IMAP UIDs change when a message moves (no mail.ids.stable)' },
});

// ---------------------------------------------------------------------------------------------------------------------
// The differential harness

afterEach(() => {
  vi.restoreAllMocks();
});

const IMAP_HOST = 'imap.mail.me.com';
const FOLDER_CACHE_KEY = 'mail:folders';
const MAX_CHARS = 4_000;
const enc = new TextEncoder();

/** What one side of a comparison did. */
interface Side<T> {
  readonly value: T | undefined;
  readonly error: unknown;
  /** Every byte the IMAP client wrote, per connection, in connect order. */
  readonly wire: readonly Uint8Array[];
  /** The session's folder-cache calls, in order. */
  readonly cache: readonly string[];
}

/** A fresh world over `seed`, with the switches of `tweak` (each side gets its own, built the same way). */
type Tweak = (s: ScriptedImapServer) => void;
function worldOf(seed: MailWorldSeed, tweak?: Tweak): ScriptedImapServer {
  const s = new ScriptedImapServer(seed);
  tweak?.(s);
  return s;
}

/** A ConnectFn that records every byte the client writes to an IMAP connection; other hosts go to `other`. */
function tapped(server: ScriptedImapServer, other?: ConnectFn): { connect: ConnectFn; wire: () => Uint8Array[] } {
  const real = server.connect;
  const conns: number[][] = [];
  const connect: ConnectFn = (addr, opts) => {
    if (addr.hostname !== IMAP_HOST) {
      if (other === undefined) throw new Error(`differential: unexpected connection to ${addr.hostname}`);
      return other(addr, opts);
    }
    const t = real(addr, opts);
    const rec: number[] = [];
    conns.push(rec);
    const inner = t.writable.getWriter();
    const writable = new WritableStream<Uint8Array>({
      write: (chunk) => {
        for (const b of chunk) rec.push(b);
        return inner.write(chunk);
      },
      close: () => inner.close(),
      abort: (r) => inner.abort(r),
    });
    const out: ByteTransport = { readable: t.readable, writable, opened: t.opened, closed: t.closed, close: () => t.close() };
    return out;
  };
  return { connect, wire: () => conns.map((c) => Uint8Array.from(c)) };
}

/** FakeState that records the session's folder-cache calls. */
class CacheLog extends FakeState {
  readonly log: string[] = [];
  override async cacheGet(key: Parameters<FakeState['cacheGet']>[0]): Promise<string | null> {
    this.log.push(`get ${key}`);
    return super.cacheGet(key);
  }
  override async cachePut(key: Parameters<FakeState['cachePut']>[0], value: string, ttlSec: number): Promise<void> {
    this.log.push(`put ${key}`);
    return super.cachePut(key, value, ttlSec);
  }
  override async cacheDelete(key: Parameters<FakeState['cacheDelete']>[0]): Promise<void> {
    this.log.push(`delete ${key}`);
    return super.cacheDelete(key);
  }
}

interface SideOptions {
  /** Prime the folder cache with the world's LIST (as a session of an earlier call would have left it), or with the
   *  LIST of another world (a cache that is out of date: a folder vanished since). */
  readonly cached?: boolean | ScriptedImapServer;
  /** `remove`'s owner setting (the old service reads it from the Durable Object). */
  readonly removeTo?: 'archive' | 'trash';
  /** Where non-IMAP connections (SMTP) go. */
  readonly other?: ConnectFn;
  readonly clock?: FakeClock;
}

async function settle<T>(run: () => Promise<T>): Promise<{ value: T | undefined; error: unknown }> {
  try {
    return { value: await run(), error: undefined };
  } catch (e) {
    return { value: undefined, error: e };
  }
}

/** The folder-cache value to prime, or null (the same value the kit's primeFolderCache writes). */
function cacheListing(server: ScriptedImapServer, o: SideOptions): string | null {
  if (o.cached === undefined || o.cached === false) return null;
  return encodeFolderCache((o.cached === true ? server : o.cached).listed())!;
}

/** The old mail service (the oracle) over `server`. */
async function today<T>(server: ScriptedImapServer, run: (svc: MailService) => Promise<T>, o: SideOptions = {}): Promise<Side<T>> {
  const clock = o.clock ?? new FakeClock();
  const state = new CacheLog({ now: clock.now });
  state.mailRemoveTo = o.removeTo ?? 'archive';
  const listing = cacheListing(server, o);
  if (listing !== null) state.cache.set(FOLDER_CACHE_KEY, { value: listing, expiresAt: clock.now() + 600_000 });
  const tap = tapped(server, o.other);
  const t = createTestDeps({ connect: tap.connect, state, now: clock.now });
  const r = await settle(() => run(createMailService(t.deps, t.sctx)));
  return { ...r, wire: tap.wire(), cache: [...state.log] };
}

/** The connector over real handles on `server` (one call: one session, ended at the end). */
async function viaConnector<T>(server: ScriptedImapServer, mode: 'read' | 'write',
  run: (c: MailConnector, h: ConnectorHandles<unknown>) => Promise<T>, o: SideOptions = {}): Promise<Side<T>> {
  const tap = tapped(server);
  Object.defineProperty(server, 'connect', { value: tap.connect, configurable: true });
  const f = fakeHandles(icloudMailConnector, { server, mode, ...(o.clock !== undefined ? { clock: o.clock } : {}) });
  const listing = cacheListing(server, o);
  if (listing !== null) f.state.cache.set(FOLDER_CACHE_KEY, { value: listing, expiresAt: f.clock.now() + 600_000 });
  const r = await settle(() => run(icloudMailConnector.create(f.handles) as MailConnector, f.handles));
  await f.end();
  const cache = f.world.timeline().filter((e) => e.verb.startsWith('cache.')).map((e) => `${e.verb.slice('cache.'.length)} ${e.args}`);
  return { ...r, wire: tap.wire(), cache };
}

/** The wire as text lines (latin1, so literals keep their bytes), with the credential lines redacted. */
function readable(wire: readonly Uint8Array[]): string[][] {
  return wire.map((b) => {
    let s = '';
    for (const x of b) s += String.fromCharCode(x);
    return s.split('\r\n').map((l) => l.replace(/^(\S+ (?:AUTHENTICATE PLAIN|LOGIN)) .*$/, '$1 <redacted>'));
  });
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** The two sides wrote exactly the same bytes and made exactly the same folder-cache calls. */
function expectSameWire(a: Side<unknown>, b: Side<unknown>): void {
  expect(readable(b.wire)).toEqual(readable(a.wire));
  expect(b.wire.length).toBe(a.wire.length);
  for (let i = 0; i < a.wire.length; i++) expect(sameBytes(a.wire[i]!, b.wire[i]!), `connection ${i + 1}: byte-identical`).toBe(true);
  expect(b.cache).toEqual(a.cache);
  expect(a.wire.length).toBeGreaterThan(0);
}

/** A BridgeError as comparable data. */
function errorOf(e: unknown): { code: string; detail: unknown } | string {
  return e instanceof BridgeError ? { code: e.code, detail: { ...e.detail } } : `not a BridgeError: ${String(e)}`;
}

const L = (s: string | null): LocalId => {
  if (s === null) throw new Error('no local');
  return s as LocalId;
};
const msgLocal = (mailbox: string, uv: number, uid: number): LocalId => L(packMessageLocal(mailbox, uv, uid));
const legacy = (local: string): string => `m1.${local}`;

const UV = { inbox: 1001, sent: 1002, drafts: 1003, trash: 1004, archive: 1006, notes: 1007 } as const;

// ---------------------------------------------------------------------------------------------------------------------
// The per-tool walks (what the category's operations do with the connector, in the old service's order)

/** mail_list_folders: the listing, the 1,000 check (category), the STATUS loop. */
async function listWalk(c: MailConnector): Promise<MailContainerDto[]> {
  const first = await c.listContainers({ counts: false });
  if (first.length > 1_000) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1_000 });
  return [...(await c.listContainers({ counts: true }))];
}

/** mail_update without remove: the destination, protection (checked by the cases' data), the move capability, update. */
async function updateWalk(c: MailConnector, h: ConnectorHandles<unknown>, ids: readonly LocalId[], req: { markRead?: boolean; flagged?: boolean; moveTo?: string; trash?: boolean }): Promise<MailUpdateOutcomeDto> {
  let dest: MailContainerDto | null = null;
  if (req.trash === true) dest = await c.resolveContainer({ role: 'trash' });
  else if (req.moveTo !== undefined) dest = await c.resolveContainer({ ref: req.moveTo, field: 'moveTo' });
  const target = dest;
  const needsMove = target !== null && ids.some((id) => mailboxLocalOfMessage(id) !== target.local);
  if (needsMove && !(await icloudMailConnector.capabilities(h)).includes('mail.update.move')) throw new BridgeError('unsupported', { reason: 'move_unavailable' });
  return c.update!(ids, {
    ...(req.markRead !== undefined ? { markRead: req.markRead } : {}),
    ...(req.flagged !== undefined ? { flagged: req.flagged } : {}),
    ...(target !== null ? { moveTo: { local: target.local } } : {}),
  });
}

/** mail_update with remove (the old service's runRemove over the connector): listing, Archive, routes per source container by
 *  role hints, Trash when needed (re-resolving Archive), capability, then ONE update with per-source destinations. */
async function removeWalk(c: MailConnector, h: ConnectorHandles<unknown>, ids: readonly LocalId[], setting: 'archive' | 'trash',
  flags: { markRead?: boolean; flagged?: boolean } = {}): Promise<MailUpdateOutcomeDto> {
  await c.listContainers({ counts: false });
  let archive: MailContainerDto | null = null;
  if (setting === 'archive') {
    archive = await c.resolveContainer({ role: 'archive' });
    await c.listContainers({ counts: false });
    if (isTrashFolder(archive)) throw new BridgeError('unsupported', { reason: 'folder_role_missing', field: 'remove' });
  }
  const sources: string[] = [];
  for (const id of ids) {
    const src = mailboxLocalOfMessage(id)!;
    if (!sources.includes(src)) sources.push(src);
  }
  type To = 'archive' | 'trash' | null;
  const routeAll = async (): Promise<Map<string, To>> => {
    const out = new Map<string, To>();
    for (const src of sources) {
      const box = await c.resolveContainer({ local: src as LocalId });
      if (isTrashFolder(box)) out.set(src, null);
      else if (isDraftsFolder(box)) out.set(src, 'trash');
      else if (setting === 'archive') out.set(src, archive !== null && archive.local === src ? null : 'archive');
      else out.set(src, 'trash');
    }
    return out;
  };
  let routes = await routeAll();
  let trash: MailContainerDto | null = null;
  if (setting === 'trash' || [...routes.values()].includes('trash')) {
    trash = await c.resolveContainer({ role: 'trash' });
    await c.listContainers({ counts: false });
    if (setting === 'archive') {
      archive = await c.resolveContainer({ role: 'archive' });
      await c.listContainers({ counts: false });
      if (isTrashFolder(archive)) throw new BridgeError('unsupported', { reason: 'folder_role_missing', field: 'remove' });
    }
    routes = await routeAll();
  }
  const destOf = (to: To): MailContainerDto | null => (to === 'archive' ? archive : to === 'trash' ? trash : null);
  const needsMove = sources.some((src) => {
    const d = destOf(routes.get(src)!);
    return d !== null && d.local !== src;
  });
  if (needsMove && !(await icloudMailConnector.capabilities(h)).includes('mail.update.move')) throw new BridgeError('unsupported', { reason: 'move_unavailable' });
  const destinations = Object.create(null) as Record<string, { local: LocalId } | null>;
  for (const src of sources) {
    const d = destOf(routes.get(src)!);
    destinations[src] = d === null ? null : { local: d.local };
  }
  return c.update!(ids, flags, { destinations: Object.freeze(destinations) });
}

/** The old service's "nothing was confirmed" aggregation (old service.ts:583-590), which the category applies to the
 *  outcome. */
function aggregate(o: MailUpdateOutcomeDto): { results: { id: string; ok: boolean; newId: string | null; error: string | null }[] } {
  const results = o.results.map((r) => ({ id: legacy(r.local), ok: r.ok, newId: r.newLocal === null ? null : legacy(r.newLocal), error: r.error }));
  if (!results.some((x) => x.ok)) {
    const unknown = results.filter((x) => x.error === 'outcome_unknown').map((x) => x.id);
    if (unknown.length > 0) throw new BridgeError('outcome_unknown', { ids: unknown });
    if (o.firstFatal !== null) throw new BridgeError(o.firstFatal.code, o.firstFatal.detail);
  }
  return { results };
}

/** The old service's update result and the connector's outcome (aggregated as the category does) are the same data. */
async function expectSameUpdate(svc: Side<{ results: { id: string; ok: boolean; newId: string | null; error: string | null }[] }>, conn: Side<MailUpdateOutcomeDto>): Promise<void> {
  expect(conn.error).toBeUndefined();
  const mine = await settle(async () => aggregate(conn.value!));
  if (svc.error !== undefined) {
    expect(errorOf(mine.error)).toEqual(errorOf(svc.error));
    return;
  }
  expect(mine.error).toBeUndefined();
  expect(mine.value!.results).toEqual(svc.value!.results.map((r) => ({ id: r.id, ok: r.ok, newId: r.newId, error: r.error })));
}

/** The APPEND literal of the first APPEND on a wire (the message bytes the old service composed). */
function appendLiteral(wire: readonly Uint8Array[]): Uint8Array {
  for (const b of wire) {
    let s = '';
    for (const x of b) s += String.fromCharCode(x);
    const m = /APPEND [^\r\n]*\{(\d+)\+?\}\r\n/.exec(s);
    if (m !== null) return b.slice(m.index + m[0].length, m.index + m[0].length + Number(m[1]));
  }
  throw new Error('no APPEND on the wire');
}

/** The mailboxes SELECTed on a wire, in order (quotes removed). */
function selected(wire: readonly Uint8Array[]): string[] {
  return readable(wire).flat().map((l) => /^\S+ SELECT (.*)$/.exec(l)?.[1]).filter((x): x is string => x !== undefined).map((x) => x.replace(/^"(.*)"$/, '$1'));
}

const composed = (mode: 'send' | 'draft', bytes: Uint8Array): ComposedMessage => ({
  mode, bytes, messageIdHeader: '<x@icloud.com>', from: 'owner@icloud.com', envelopeRecipients: [],
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. Differential: listing

describe('differential: listContainers against the old service\'s mail_list_folders', () => {
  for (const cached of [false, true]) {
    it(`${cached ? 'cached' : 'uncached'} folder list, with the STATUS loop: the same wire and the same folders`, async () => {
      const svc = await today(worldOf(ICLOUD_MAIL_SEED), (s) => s.listFolders(), { cached });
      const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED), 'read', listWalk, { cached });
      expect(svc.error).toBeUndefined();
      expect(conn.error).toBeUndefined();
      expectSameWire(svc, conn);
      expect(conn.value!.map((x) => ({ name: x.fullName, role: x.role, messages: x.messages, unseen: x.unseen }))).toEqual(svc.value);
      expect(readable(conn.wire).flat().filter((l) => / STATUS /.test(l)).length).toBe(11);   // every selectable folder
    });
  }

  it('a folder that vanished (STATUS answered NO) keeps null counts and drops the folder cache after the loop', async () => {
    const tweak: Tweak = (s) => s.failStatus('Notes', 'no');
    const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.listFolders(), { cached: true });
    const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'read', listWalk, { cached: true });
    expectSameWire(svc, conn);
    expect(conn.cache).toContain(`delete ${FOLDER_CACHE_KEY}`);
    expect(conn.value!.map((x) => ({ name: x.fullName, role: x.role, messages: x.messages, unseen: x.unseen }))).toEqual(svc.value);
  });

  it('a STATUS that breaks the connection fails the listing the same way, after the same commands', async () => {
    const tweak: Tweak = (s) => s.dropAt('STATUS', 3);
    // A read session is re-run once by the session layer after a broken connection; the call context re-runs the
    // whole operation the same way (plan 2.2), so the connector side is run twice over one world here.
    const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.listFolders(), { cached: true });
    const w = worldOf(ICLOUD_MAIL_SEED, tweak);
    const first = await viaConnector(w, 'read', listWalk, { cached: true });
    expect(errorOf(first.error)).toEqual({ code: 'upstream_unavailable', detail: expect.anything() });
    expect(svc.wire.length).toBe(2);
    expect(readable([svc.wire[0]!])).toEqual(readable(first.wire));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. Differential: search

describe('differential: resolveContainer + search against the old service\'s mail_search', () => {
  /** The old service's search input → the category's query, and the cursor's query hash (old
   *  service.ts:786-788). */
  async function hashOf(q: MailSearchQuery): Promise<string> {
    return queryHash({
      folder: q.folder, from: q.from, to: q.to, subject: q.subject, text: q.text, since: q.since, before: q.before,
      unreadOnly: q.unreadOnly === true || undefined, flaggedOnly: q.flaggedOnly === true || undefined,
    });
  }

  async function searchBoth(q: MailSearchQuery, position: { f: string; uv: number; u: number } | null, tweak?: Tweak, cached: boolean | ScriptedImapServer = true) {
    const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.search(q), { cached });
    const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'read', async (c) => {
      const box = await c.resolveContainer({ ref: q.folder, field: 'folder' });
      return c.search({
        container: box.local, includeSnippets: q.includeSnippets,
        ...(q.from !== undefined ? { from: q.from } : {}), ...(q.to !== undefined ? { to: q.to } : {}),
        ...(q.subject !== undefined ? { subject: q.subject } : {}), ...(q.text !== undefined ? { text: q.text } : {}),
        ...(q.since !== undefined ? { since: q.since } : {}), ...(q.before !== undefined ? { before: q.before } : {}),
        ...(q.unreadOnly === true ? { unreadOnly: true as const } : {}), ...(q.flaggedOnly === true ? { flaggedOnly: true as const } : {}),
      }, { limit: q.limit, position });
    }, { cached });
    return { svc, conn };
  }

  /** The envelopes and the cursor carry the old service's data once the presenter runs its functions on them. */
  async function expectSamePage(q: MailSearchQuery, svc: Side<Awaited<ReturnType<MailService['search']>>>, conn: Side<Awaited<ReturnType<MailConnector['search']>>>): Promise<void> {
    expect(svc.error).toBeUndefined();
    expect(conn.error).toBeUndefined();
    const page = conn.value!;
    const items = svc.value!.items;
    expect(page.items.length).toBe(items.length);
    for (let i = 0; i < items.length; i++) {
      const e = page.items[i]!;
      const t = items[i]!;
      if (!('headerBlock' in e)) throw new Error('block form expected');
      const hf = e.headerBlock === null ? null : await parseHeaderFields(e.headerBlock);
      expect(legacy(e.local)).toBe(t.id);
      expect(e.containerName).toBe(t.folder);
      expect(hf?.date ?? e.receivedAt).toBe(t.date);
      expect(hf?.subject).toEqual(t.subject);
      expect((hf?.from ?? []).slice(0, 20).map((a) => ({ name: a.name, address: a.address }))).toEqual(t.from);
      expect(e.flags).toEqual(t.flags);
      expect(e.sizeBytes ?? 0).toBe(t.sizeBytes);
      expect(e.snippet === null ? null : await snippetFromPartial(e.snippet.kind === 'mime' ? e.snippet.bytes : new Uint8Array(0), LIMITS.snippetChars)).toEqual(t.snippet);
    }
    const qh = await hashOf(q);
    const next = page.next;
    expect(next === null ? null : 'uv' in next && 'u' in next ? encodeCursor({ k: 'mail', q: qh, f: next.f, uv: next.uv, u: next.u }) : 'linked').toBe(svc.value!.nextCursor);
  }

  it('three pages of three: the same wire per page, every envelope and every cursor the old service\'s', async () => {
    const q: MailSearchQuery = { folder: 'INBOX', limit: 3, includeSnippets: false };
    let position: { f: string; uv: number; u: number } | null = null;
    let cursor: string | undefined;
    const seen: string[] = [];
    for (let p = 0; p < 3; p++) {
      const page: MailSearchQuery = cursor === undefined ? q : { ...q, cursor };
      const { svc, conn } = await searchBoth(page, position);
      expectSameWire(svc, conn);
      await expectSamePage(q, svc, conn);
      seen.push(...conn.value!.items.map((x) => x.local));
      const next = conn.value!.next;
      position = next !== null && 'uv' in next && 'u' in next ? { f: next.f, uv: next.uv, u: next.u } : null;
      cursor = svc.value!.nextCursor ?? undefined;
    }
    expect(position).toBeNull();
    expect(new Set(seen).size).toBe(7);
  });

  it('snippets, the criteria (a non-ASCII literal included) and a role keyword as the folder', async () => {
    const umlaut = `${String.fromCharCode(0xc4)}rger`;
    for (const q of [
      { folder: 'inbox', limit: 5, includeSnippets: true },
      { folder: 'INBOX', limit: 10, includeSnippets: false, from: 'alice', unreadOnly: true, since: '2026-11-01', before: '2026-12-01' },
      { folder: 'INBOX', limit: 10, includeSnippets: true, text: umlaut, flaggedOnly: true, subject: ' ' },
      { folder: 'Projects/2026', limit: 10, includeSnippets: false, to: 'owner@icloud.com' },
    ] as MailSearchQuery[]) {
      const { svc, conn } = await searchBoth(q, null);
      expectSameWire(svc, conn);
      await expectSamePage(q, svc, conn);
    }
  });

  it('uncached: the resolution lists, then the search; a stale position and a missing folder fail the same way', async () => {
    const q: MailSearchQuery = { folder: 'Notes', limit: 2, includeSnippets: false };
    const a = await searchBoth(q, null, undefined, false);
    expectSameWire(a.svc, a.conn);
    await expectSamePage(q, a.svc, a.conn);
    // A cursor from another UIDVALIDITY: stale_id at EXAMINE.
    const stale = await searchBoth({ ...q, cursor: encodeCursor({ k: 'mail', q: await hashOf(q), f: 'Notes', uv: UV.notes + 1, u: 5 }) }, { f: 'Notes', uv: UV.notes + 1, u: 5 });
    expectSameWire(stale.svc, stale.conn);
    expect(errorOf(stale.conn.error)).toEqual(errorOf(stale.svc.error));
    expect(errorOf(stale.conn.error)).toMatchObject({ code: 'stale_id' });
    // The folder is listed (cached) but gone on the server: EXAMINE NO, the folder cache is dropped, not_found.
    const gone = await searchBoth(q, null, (s) => s.removeMailbox('Notes'), worldOf(ICLOUD_MAIL_SEED));
    expectSameWire(gone.svc, gone.conn);
    expect(errorOf(gone.conn.error)).toEqual(errorOf(gone.svc.error));
    expect(gone.conn.cache).toContain(`delete ${FOLDER_CACHE_KEY}`);
  });

  it('no match: no listing FETCH, no cursor', async () => {
    const q: MailSearchQuery = { folder: 'Junk', limit: 5, includeSnippets: true };
    const { svc, conn } = await searchBoth(q, null);
    expectSameWire(svc, conn);
    await expectSamePage(q, svc, conn);
    expect(conn.value!.items).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. Differential: fetching a message

describe('differential: fetchMessage against the old service\'s mail_get, mail_get_attachment and the original of a reply', () => {
  const inbox = (uid: number, uv: number = UV.inbox, mailbox = 'INBOX'): LocalId => msgLocal(mailbox, uv, uid);

  async function getBoth(id: LocalId, tweak?: Tweak) {
    const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.get(legacy(id), { maxChars: MAX_CHARS }));
    const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'read', (c) => c.fetchMessage(id, { mode: 'get' }));
    return { svc, conn };
  }

  async function expectSameMessage(svc: Side<Awaited<ReturnType<MailService['get']>>>, conn: Side<MailFetchedDto>): Promise<void> {
    expect(svc.error).toBeUndefined();
    expect(conn.error).toBeUndefined();
    const f = conn.value!;
    if (f.mode !== 'get') throw new Error('get expected');
    const p = await parseMessage(f.bytes, { sizeBytes: f.sizeBytes, maxChars: MAX_CHARS });
    const t = svc.value!;
    expect(legacy(f.envelope.local)).toBe(t.id);
    expect(f.envelope.containerName).toBe(t.folder);
    expect(p.date ?? f.envelope.receivedAt).toBe(t.date);
    expect(f.envelope.flags).toEqual(t.flags);
    expect(f.sizeBytes).toBe(t.sizeBytes);
    expect(p.body).toEqual(t.body);
    expect(p.subject).toEqual(t.subject);
    expect(p.attachmentsComplete && p.attachments.length <= 100).toBe(t.attachmentsComplete);
  }

  it('get: EXAMINE, the listing FETCH, the body; the same message', async () => {
    for (const uid of [1, 2, 5]) {
      const { svc, conn } = await getBoth(inbox(uid));
      expectSameWire(svc, conn);
      await expectSameMessage(svc, conn);
    }
  });

  it('get without RFC822.SIZE in the listing: a size FETCH; above 4 MiB: the first 2 MiB', async () => {
    const a = await getBoth(inbox(3), (s) => s.listingWithoutSize());
    expectSameWire(a.svc, a.conn);
    await expectSameMessage(a.svc, a.conn);
    const big = (s: ScriptedImapServer): void => s.addMessage('Notes', { uid: 9, flags: [], internalDate: '09-Nov-2026 09:00:00 +0000', raw: 'Subject: big\r\n\r\nbody\r\n', size: 4 * 1024 * 1024 + 1 });
    const b = await getBoth(msgLocal('Notes', UV.notes, 9), big);
    expectSameWire(b.svc, b.conn);
    await expectSameMessage(b.svc, b.conn);
    expect(readable(b.conn.wire).flat().some((l) => l.includes('BODY.PEEK[]<0.2097152>'))).toBe(true);
  });

  it('get: an absent UID, a stale UIDVALIDITY and a missing mailbox fail the same way, after the same commands', async () => {
    for (const [id, tweak] of [
      [inbox(42), undefined],
      [inbox(1, UV.inbox + 5), undefined],
      [msgLocal('Gone', 77, 1), undefined],
      [msgLocal('Notes', UV.notes, 1), (s: ScriptedImapServer) => s.removeMailbox('Notes')],
    ] as const) {
      const { svc, conn } = await getBoth(id, tweak);
      expectSameWire(svc, conn);
      expect(errorOf(conn.error)).toEqual(errorOf(svc.error));
      expect(svc.error).toBeInstanceOf(BridgeError);
    }
  });

  it('attachment: size FETCH, too_large above 4 MiB with nothing fetched, else the whole body; extractAttachment gives the old service\'s answer', async () => {
    const withAttachment = (s: ScriptedImapServer): void => {
      s.addMessage('Notes', {
        uid: 8, flags: [], internalDate: '09-Nov-2026 09:00:00 +0000', size: null,
        raw: 'From: a@example.org\r\nSubject: with file\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b1"\r\n\r\n'
          + '--b1\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--b1\r\nContent-Type: text/plain; name="a.txt"\r\n'
          + 'Content-Disposition: attachment; filename="a.txt"\r\n\r\nattached text\r\n--b1--\r\n',
      });
      s.addMessage('Notes', { uid: 9, flags: [], internalDate: '09-Nov-2026 09:00:00 +0000', raw: 'Subject: big\r\n\r\nbody\r\n', size: 4 * 1024 * 1024 + 1 });
    };
    for (const [uid, index] of [[8, 0], [8, 5], [9, 0], [1, 0]] as const) {
      const id = msgLocal('Notes', UV.notes, uid);
      const svc = await today(worldOf(ICLOUD_MAIL_SEED, withAttachment), (s) => s.getAttachment(legacy(id), index, { maxChars: MAX_CHARS }));
      const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, withAttachment), 'read', (c) => c.fetchMessage(id, { mode: 'attachment' }));
      expectSameWire(svc, conn);
      if (conn.error !== undefined) {
        expect(errorOf(conn.error)).toEqual(errorOf(svc.error));
        continue;
      }
      const f = conn.value!;
      if (f.mode !== 'attachment') throw new Error('expected the attachment form');
      const mine = await settle(() => extractAttachment(f.bytes, index, { sizeBytes: f.sizeBytes, maxChars: MAX_CHARS }));
      if (svc.error !== undefined) expect(errorOf(mine.error)).toEqual(errorOf(svc.error));
      else expect(mine.value).toEqual(svc.value);
    }
  });

  it('original (a reply\'s draft): EXAMINE, size, body, then the APPEND to Drafts; errors name the field', async () => {
    pinUuid();
    const clock = (): FakeClock => new FakeClock();
    const draftWalk = (local: LocalId, bytes: () => Uint8Array) => async (c: MailConnector) => {
      const drafts = await c.resolveContainer({ role: 'drafts' });
      await c.fetchMessage(local, { mode: 'original', field: 'replyToId' });
      const again = await c.resolveContainer({ role: 'drafts' });
      return c.saveDraft!(composed('draft', bytes()), { container: { local: again.local } }).then((r) => ({ r, drafts }));
    };
    const id = inbox(2);
    const svc = await today(worldOf(ICLOUD_MAIL_SEED), (s) => s.saveDraft({ to: [], subject: 'Re', body: 'ok', replyToId: legacy(id) }), { clock: clock() });
    expect(svc.error).toBeUndefined();
    const literal = appendLiteral(svc.wire);
    const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED), 'write', draftWalk(id, () => literal), { clock: clock() });
    expect(conn.error).toBeUndefined();
    expectSameWire(svc, conn);
    expect(conn.value!.r.local === null ? null : legacy(conn.value!.r.local)).toBe(svc.value!.draftId);
    // The not_found and stale_id of an original name the field, in the old service and here (a missing mailbox drops the cache).
    for (const [bad, tweak] of [[inbox(42), undefined], [inbox(2, UV.inbox + 1), undefined], [msgLocal('Notes', UV.notes, 1), (s: ScriptedImapServer) => s.removeMailbox('Notes')]] as const) {
      const s2 = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.saveDraft({ to: [], subject: 'Re', body: 'ok', replyToId: legacy(bad) }), { clock: clock() });
      const c2 = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'write', draftWalk(bad, () => literal), { clock: clock() });
      expectSameWire(s2, c2);
      expect(errorOf(c2.error)).toEqual(errorOf(s2.error));
      expect(errorOf(c2.error)).toMatchObject({ detail: { field: 'replyToId' } });
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. Differential: update

describe('differential: update against the old service\'s mail_update (with and without remove)', () => {
  const id = (mailbox: string, uv: number, uid: number): LocalId => msgLocal(mailbox, uv, uid);
  const INBOX = (uid: number, uv: number = UV.inbox): LocalId => id('INBOX', uv, uid);

  async function updateBoth(ids: readonly LocalId[], req: Omit<MailUpdateRequest, 'ids'>, o: { tweak?: Tweak; cached?: boolean; seed?: MailWorldSeed; removeTo?: 'archive' | 'trash' } = {}) {
    const seed = o.seed ?? ICLOUD_MAIL_SEED;
    const cached = o.cached ?? true;
    const svc = await today(worldOf(seed, o.tweak), (s) => s.update({ ids: ids.map(legacy), ...req }), { cached, ...(o.removeTo !== undefined ? { removeTo: o.removeTo } : {}) });
    const conn = await viaConnector(worldOf(seed, o.tweak), 'write', (c, h) => (req.remove === true
      ? removeWalk(c, h, ids, o.removeTo ?? 'archive', { ...(req.markRead !== undefined ? { markRead: req.markRead } : {}), ...(req.flagged !== undefined ? { flagged: req.flagged } : {}) })
      : updateWalk(c, h, ids, req)), { cached });
    expectSameWire(svc, conn);
    await expectSameUpdate(svc as Side<never>, conn);
    return { svc, conn };
  }

  it('flags only: SELECT, the presence FETCH, STORE + then STORE - (\\Seen before \\Flagged), no move', async () => {
    const { conn } = await updateBoth([INBOX(1), INBOX(2)], { markRead: true, flagged: false });
    const stores = readable(conn.wire).flat().filter((l) => / UID STORE /.test(l));
    expect(stores.length).toBe(2);
    expect(stores[0]).toMatch(/\+FLAGS\.SILENT \(\\Seen\)$/);
    expect(stores[1]).toMatch(/-FLAGS\.SILENT \(\\Flagged\)$/);
    await updateBoth([INBOX(3)], { markRead: false, flagged: true });
    await updateBoth([INBOX(4), INBOX(6)], { flagged: true }, { cached: false });
  });

  it('a move (iCloud: the UIDPLUS COPY fallback; with MOVE: UID MOVE), a move to Trash, newIds from COPYUID', async () => {
    await updateBoth([INBOX(1), INBOX(4)], { moveTo: 'Archive' });
    await updateBoth([INBOX(1), INBOX(4)], { moveTo: 'Archive', markRead: true }, { tweak: (s) => s.setCapabilities([...ICLOUD_CAPABILITIES, 'MOVE']) });
    await updateBoth([INBOX(2)], { trash: true });
    await updateBoth([INBOX(2)], { trash: true }, { cached: false });
    await updateBoth([INBOX(5)], { moveTo: 'Projects/2026' }, { tweak: (s) => s.copyUid('none') });
    await updateBoth([INBOX(5), INBOX(6)], { moveTo: 'Notes' }, { tweak: (s) => s.copyUid('full', [6]) });
  });

  it('mixed source folders: groups in order of first appearance, as spelled (INBOX and inbox apart)', async () => {
    const { conn } = await updateBoth([id('Notes', UV.notes, 1), INBOX(1), id('Archive', UV.archive, 2), id('inbox', UV.inbox, 3), INBOX(4)], { moveTo: 'Junk' });
    expect(selected(conn.wire)).toEqual(['Notes', 'INBOX', 'Archive', 'INBOX']);
  });

  it('stale and missing ids, and a destination equal to the source (any spelling of INBOX): no move', async () => {
    await updateBoth([INBOX(1, UV.inbox + 1), INBOX(2), INBOX(99)], { moveTo: 'Archive' });
    const same = await updateBoth([INBOX(1), id('inbox', UV.inbox, 2)], { moveTo: 'inbox', flagged: true });
    expect(readable(same.conn.wire).flat().filter((l) => / UID (MOVE|COPY) /.test(l))).toEqual([]);
    await updateBoth([INBOX(99)], { markRead: true });               // nothing confirmed: no error, no fatal
    await updateBoth([INBOX(1, UV.inbox + 1)], { markRead: true });  // all stale
  });

  it('a missing mailbox group drops the folder cache; a refused group is the first fatal error; later groups still run', async () => {
    await updateBoth([id('Gone', 5, 1), INBOX(1)], { markRead: true });
    await updateBoth([id('Notes', UV.notes, 1), INBOX(1)], { markRead: true }, { tweak: (s) => s.removeMailbox('Notes') });
    await updateBoth([INBOX(1), id('Notes', UV.notes, 1)], { markRead: true }, { tweak: (s) => s.failCommand('UID STORE', 'no', 'Notes') });
    await updateBoth([id('Notes', UV.notes, 1)], { moveTo: 'Archive' }, { tweak: (s) => s.failCommand('UID COPY', 'no') });   // all failed: the old service's error
  });

  it('a broken connection mid-batch: later groups fail upstream_unavailable with no command sent', async () => {
    await updateBoth([INBOX(1), id('Notes', UV.notes, 1), id('Archive', UV.archive, 1)], { markRead: true }, { tweak: (s) => s.dropAt('SELECT', 2) });
    await updateBoth([INBOX(1), id('Notes', UV.notes, 1)], { markRead: true }, { tweak: (s) => s.dropAt('UID STORE', 1) });   // outcome_unknown
    await updateBoth([INBOX(1), INBOX(2), id('Notes', UV.notes, 1)], { moveTo: 'Archive' }, { tweak: (s) => s.dropAt('UID EXPUNGE', 1) });
  });

  it('remove (per-source destinations): Archive, Drafts to Trash, Trash and Archive stay (selected, checked, never moved)', async () => {
    const ids = [INBOX(1), id('Drafts', UV.drafts, 1), id('Deleted Messages', UV.trash, 1), id('Archive', UV.archive, 1), id('inbox', UV.inbox, 2)];
    const a = await updateBoth(ids, { remove: true }, { removeTo: 'archive' });
    expect(selected(a.conn.wire)).toEqual(['INBOX', 'Drafts', 'Deleted Messages', 'Archive', 'INBOX']);
    await updateBoth(ids, { remove: true, markRead: true }, { removeTo: 'trash' });
    await updateBoth(ids, { remove: true }, { removeTo: 'archive', cached: false });
    await updateBoth([id('Drafts', UV.drafts, 1), INBOX(3)], { remove: true, flagged: true }, { removeTo: 'archive', tweak: (s) => s.dropAt('UID EXPUNGE', 1) });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. Differential: appends

describe('differential: saveDraft and saveSentCopy against the old service\'s mail_draft and mail_send', () => {
  const draftWalk = (bytes: Uint8Array) => async (c: MailConnector) => {
    await c.resolveContainer({ role: 'drafts' });
    const drafts = await c.resolveContainer({ role: 'drafts' });
    return c.saveDraft!(composed('draft', bytes), { container: { local: drafts.local } });
  };

  it('a draft: APPEND to Drafts with \\Seen \\Draft and exactly the composed bytes; the draft id from APPENDUID', async () => {
    pinUuid();
    for (const [tweak, cached] of [[undefined, true], [undefined, false], [(s: ScriptedImapServer) => s.appendUid(false), true]] as const) {
      const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.saveDraft({ to: [FRIEND], subject: 'Hello', body: 'Draft body' }), { cached, clock: new FakeClock() });
      expect(svc.error).toBeUndefined();
      const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'write', draftWalk(appendLiteral(svc.wire)), { cached });
      expectSameWire(svc, conn);
      expect(conn.value!.local === null ? null : legacy(conn.value!.local)).toBe(svc.value!.draftId);
    }
  });

  it('a refused draft APPEND: sent once, the same error; not_found drops the folder cache', async () => {
    pinUuid();
    for (const answer of ['no', 'bad'] as const) {
      const tweak: Tweak = (s) => s.failCommand('APPEND', answer);
      const svc = await today(worldOf(ICLOUD_MAIL_SEED, tweak), (s) => s.saveDraft({ to: [FRIEND], subject: 'Hello', body: 'Draft body' }), { clock: new FakeClock() });
      expect(svc.error).toBeInstanceOf(BridgeError);
      const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'write', draftWalk(appendLiteral(svc.wire)));
      expectSameWire(svc, conn);
      expect(errorOf(conn.error)).toEqual(errorOf(svc.error));
      expect(readable(conn.wire).flat().filter((l) => / APPEND /.test(l)).length).toBe(1);
    }
  });

  it('the Sent copy after a confirmed send: APPEND to Sent Messages with \\Seen and exactly the sent bytes', async () => {
    pinUuid();
    const clock = new FakeClock();
    const sent = expected('send', { now: clock.now } as never, { to: [FRIEND], subject: 'Hello', body: 'Sent body' });
    const smtp = new ScriptedConnector([smtpSend(sent.bytes, [FRIEND])]);
    const svc = await today(worldOf(ICLOUD_MAIL_SEED), (s) => s.send({ to: [FRIEND], subject: 'Hello', body: 'Sent body' }), { clock, other: smtp.connect });
    expect(svc.error).toBeUndefined();
    expect(svc.value!.sentCopySaved).toBe(true);
    expect(sameBytes(appendLiteral(svc.wire), sent.bytes)).toBe(true);
    const conn = await viaConnector(worldOf(ICLOUD_MAIL_SEED), 'write', async (c) => {
      await c.listContainers({ counts: false });
      // (the SMTP submission runs here, in the call context)
      const box = await c.resolveContainer({ role: 'sent' });
      return c.saveSentCopy!(composed('send', sent.bytes), { container: { local: box.local } });
    });
    expectSameWire(svc, conn);
    expect(conn.error).toBeUndefined();
    expect(readable(conn.wire).flat().some((l) => / APPEND "Sent Messages" \(\\Seen\) /.test(l))).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 3. The manifest, instances, sessions, capabilities, rules

describe('the imap manifest and its instances', () => {
  const SETTINGS = { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' };

  it('is built over the registry\'s very imap declaration, frozen, and held by CONNECTORS', () => {
    expect(imapConnector.decl).toBe(imapDecl);
    expect(imapConnector.decl).toBe(CONNECTOR_DECLS.imap);
    expect(CONNECTORS.imap).toBe(imapConnector);
    expect(Object.isFrozen(imapConnector)).toBe(true);
    // The two IMAP connectors, the two linked HTTP connectors, (D4c-calendar) the two CalDAV connectors and (D4c-contacts) the two
    // CardDAV connectors.
    expect(Object.keys(CONNECTORS).sort()).toEqual(['caldav', 'carddav', 'gmail-mail', 'graph-mail', 'icloud-calendar', 'icloud-contacts', 'icloud-mail', 'imap']);
  });

  it('create() makes no request and two instances share no state (each its own methods, each on its own call)', async () => {
    const f1 = fakeHandles(imapConnector, { mode: 'write', seed: ICLOUD_MAIL_SEED, settings: SETTINGS });
    const f2 = fakeHandles(imapConnector, { mode: 'write', seed: ICLOUD_MAIL_SEED, settings: SETTINGS });
    try {
      const a = imapConnector.create(f1.handles as never) as MailConnector;
      const b = imapConnector.create(f2.handles as never) as MailConnector;
      const a2 = imapConnector.create(f1.handles as never) as MailConnector;
      expect(f1.world.commands()).toEqual([]);
      expect(a).not.toBe(b);
      expect(a).not.toBe(a2);
      expect(a.update).not.toBe(b.update);
      expect(Object.isFrozen(a)).toBe(true);
      // Interleaved use: each instance works on its own world.
      const [ra, rb] = await Promise.all([
        a.update!([msgLocal('INBOX', UV.inbox, 2)], { markRead: true }),
        b.update!([msgLocal('INBOX', UV.inbox, 5)], { flagged: true }),
      ]);
      expect(ra.results.map((r) => r.ok)).toEqual([true]);
      expect(rb.results.map((r) => r.ok)).toEqual([true]);
      expect(f1.world.messages('INBOX')!.find((m) => m.uid === 2)!.flags).toContain('\\Seen');
      expect(f1.world.messages('INBOX')!.find((m) => m.uid === 5)!.flags).not.toContain('\\Flagged');
      expect(f2.world.messages('INBOX')!.find((m) => m.uid === 5)!.flags).toContain('\\Flagged');
      expect(f2.world.messages('INBOX')!.find((m) => m.uid === 2)!.flags).not.toContain('\\Seen');
      // A second instance over the same handles sees the same session but keeps nothing of the first.
      expect((await a2.listContainers()).length).toBe((await a.listContainers()).length);
    } finally {
      await f1.end();
      await f2.end();
    }
  });

  it('a write method in a read call is refused by the handle (internal{read_session}) before anything reaches the server', async () => {
    const f = fakeHandles(imapConnector, { mode: 'read', seed: ICLOUD_MAIL_SEED, settings: SETTINGS });
    try {
      const c = imapConnector.create(f.handles as never) as MailConnector;
      const drafts = await c.resolveContainer({ role: 'drafts' });
      const before = f.world.commands().length;
      for (const p of <(() => Promise<unknown>)[]>[
        () => c.update!([msgLocal('INBOX', UV.inbox, 1)], { markRead: true }),
        () => c.saveDraft!(composed('draft', enc.encode('Subject: x\r\n\r\nx\r\n')), { container: { local: drafts.local } }),
        () => c.saveSentCopy!(composed('send', enc.encode('Subject: x\r\n\r\nx\r\n')), { container: { local: drafts.local } }),
      ]) {
        expect(errorOf((await settle(p)).error)).toEqual({ code: 'internal', detail: { reason: 'read_session' } });
      }
      expect(f.world.commands().slice(before)).toEqual([]);
      expect(f.world.commands().some((x) => x.verb === 'SELECT' || x.verb === 'APPEND' || x.verb === 'UID STORE')).toBe(false);
    } finally {
      await f.end();
    }
  });

  it('capabilities(): the base list, plus mail.update.move with MOVE or UIDPLUS, from the login capabilities (no command)', async () => {
    const base = [...imapDecl.baseCapabilities];
    for (const [caps, move] of [
      [ICLOUD_CAPABILITIES, true], [['IMAP4rev1', 'SASL-IR', 'LITERAL+', 'MOVE'], true], [['IMAP4rev1', 'SASL-IR', 'LITERAL+'], false],
    ] as const) {
      const f = fakeHandles(imapConnector, { mode: 'read', seed: { ...ICLOUD_MAIL_SEED, capabilities: caps }, settings: SETTINGS });
      try {
        expect(await imapConnector.capabilities(f.handles as never)).toEqual(move ? [...base, 'mail.update.move'] : base);
        expect(f.world.commands().map((x) => x.verb).filter((v) => v !== 'AUTHENTICATE' && v !== 'CAPABILITY')).toEqual([]);
        expect(f.world.timeline().filter((x) => x.verb.startsWith('cache.'))).toEqual([]);
      } finally {
        await f.end();
      }
    }
  });

  it('malformed locals from the category are internal before any request', async () => {
    const f = fakeHandles(imapConnector, { mode: 'write', seed: ICLOUD_MAIL_SEED, settings: SETTINGS });
    try {
      const c = imapConnector.create(f.handles as never) as MailConnector;
      for (const p of <(() => Promise<unknown>)[]>[
        () => c.fetchMessage('not a local' as LocalId, { mode: 'get' }),
        () => c.update!(['m.1' as LocalId], { markRead: true }),
        () => c.update!([msgLocal('INBOX', UV.inbox, 1)], { moveTo: { local: '!!' as LocalId } }),
        () => c.search({ container: 'aW5ib3g' as LocalId, includeSnippets: false }, { limit: 5, position: null }),   // 'inbox': not canonical
        () => c.resolveContainer({ local: '' as LocalId }),
        () => c.saveDraft!(composed('draft', enc.encode('x')), { container: { local: '%%' as LocalId } }),
      ]) {
        expect(errorOf((await settle(p)).error)).toEqual({ code: 'internal', detail: {} });
      }
      expect(f.world.commands()).toEqual([]);
    } finally {
      await f.end();
    }
  });
});

describe('the connector source rules hold for both connector files (zero findings)', () => {
  for (const file of ['src/connectors/imap/index.ts', 'src/connectors/icloud-mail/index.ts']) {
    it(file, () => {
      const src = SRC_FILES.get(file);
      expect(src, file).toBeDefined();
      expect(connectorRulesAll(file, src!)).toEqual([]);
      expect(connectorImportTargets(file, src!, SRC_FILES)).toEqual([]);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// 4. The container description is indexed once per listing (linear), and says exactly what the scanning code said.
import { createImapMail } from '../../../src/connectors/imap/index';
import type { ImapFolder, ImapFolderRole, ImapFolderView } from '../../../src/gateway/contract';
import { isSelectable, requireRole, resolveFolder, resolveRoles, roleOf, sameFolder, type FolderEntry } from '../../../src/protocols/imap/folders';
import { packMailboxLocal, unpackMailboxLocal } from '../../../src/protocols/imap/local-id';
import type { MailRole } from '../../../src/categories/mail/dto';

/** VERBATIM the description the connector used before it was indexed (two scans of the whole list per entry): the oracle. */
function describeByScanning(name: string, view: ImapFolderView, counts: { readonly messages: number | null; readonly unseen: number | null } | null): MailContainerDto {
  const holds = (holder: string | null, n: string): boolean => holder !== null && sameFolder(holder, n);
  const entry = view.entries.find((e) => sameFolder(e.name, name));
  const fullName = entry === undefined ? name : entry.name;
  const role = roleOf(fullName, view.roles);
  const flags = new Set<string>();
  for (const e of view.entries) {
    if (!sameFolder(e.name, fullName)) continue;
    for (const f of e.flags) flags.add(f.toLowerCase());
  }
  const lower = fullName.toLowerCase();
  const roles = view.roles;
  const inbox = holds(roles.inbox, fullName);
  const sent = holds(roles.sent, fullName) || flags.has('\\sent') || lower === 'sent' || lower === 'sent messages';
  const drafts = holds(roles.drafts, fullName) || flags.has('\\drafts') || lower === 'drafts';
  const trash = holds(roles.trash, fullName) || flags.has('\\trash') || lower === 'trash' || lower === 'deleted messages';
  const junk = holds(roles.junk, fullName) || flags.has('\\junk');
  const archive = holds(roles.archive, fullName) || flags.has('\\archive');
  const hints: MailRole[] = [];
  if (inbox && role !== 'inbox') hints.push('inbox');
  if (sent && role !== 'sent') hints.push('sent');
  if (drafts && role !== 'drafts') hints.push('drafts');
  if (trash && role !== 'trash') hints.push('trash');
  if (junk && role !== 'junk') hints.push('junk');
  if (archive && role !== 'archive') hints.push('archive');
  const path = entry !== undefined && entry.delimiter !== null ? fullName.split(entry.delimiter) : [fullName];
  const local = packMailboxLocal(fullName);
  if (local === null) throw new BridgeError('internal');
  return {
    local: local as LocalId,
    name: path.at(-1) ?? fullName,
    fullName,
    path,
    kind: 'folder',
    role,
    roleHints: hints,
    selectable: entry === undefined ? true : isSelectable(entry),
    messages: counts === null ? null : counts.messages,
    unseen: counts === null ? null : counts.unseen,
    // S5a: a mailbox flagged as a view is marked for the mail filter.
    ...(['\\all', '\\flagged', '\\important'].some((x) => flags.has(x)) ? { searchFolder: true as const } : {}),
  };
}

/** A connector over a scripted session whose folder view is `view` (no wire: the description is what is under test). */
function connectorOverView(view: ImapFolderView, onFolders?: () => void): MailConnector {
  const session = {
    usable: true,
    folders: async (): Promise<ImapFolderView> => {
      onFolders?.();
      return view;
    },
    status: async () => ({ messages: null, unseen: null, uidValidity: null }),
    forgetFolders: async (): Promise<void> => {},
    roleFolder: async (role: ImapFolderRole): Promise<string> => requireRole(view.roles, role),
    resolveFolder: async (input: string, field: string): Promise<string> => resolveFolder(input, view.entries, view.roles, field),
  };
  const h = { imap: async (_kind: string, work: (s: typeof session) => Promise<unknown>) => work(session), deadlineAt: 0, now: () => 0 };
  return createImapMail(h as unknown as ConnectorHandles<unknown>);
}

function viewOf(entries: readonly FolderEntry[], overrides: Parameters<typeof resolveRoles>[1]): ImapFolderView {
  return { entries: entries.map((e) => ({ name: e.name, delimiter: e.delimiter, flags: e.flags })), roles: resolveRoles(entries, overrides), fromCache: false };
}

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const cps = (...codes: number[]): string => String.fromCodePoint(...codes);
const FLAG_POOL = ['\\Sent', '\\Drafts', '\\Trash', '\\Junk', '\\Archive', '\\HasNoChildren', '\\HasChildren', '\\Noselect', '\\NonExistent', '\\SENT', '\\trash', '\\All', '\\Flagged'];
const NAME_POOL: readonly string[] = [
  'INBOX', 'Inbox', 'inbox', 'iNbOx', 'Sent', 'sent', 'SENT', 'Sent Messages', 'sent messages', 'Drafts', 'drafts', 'DRAFTS', 'Trash', 'trash',
  'Deleted Messages', 'deleted messages', 'Junk', 'junk', 'Archive', 'archive', 'Notes', 'Work', 'Work/Projects', 'Work/Projects/2024', 'Work.Old',
  'INBOX/Receipts', 'INBOX.Sub', 'Sent/2023', 'A/B/C', cps(0x45, 0x6e, 0x74, 0x77, 0xfc, 0x72, 0x66, 0x65), cps(0x9001, 0x4fe1, 0x6e08, 0x307f),
  cps(0x41f, 0x43e, 0x447, 0x442, 0x430), cps(0x1f4e5, 0x20, 0x1f4e4), cps(0x44, 0x65, 0x6c, 0x65, 0x74, 0x65, 0x64, 0x20, 0x49, 0x74, 0x65, 0x6d, 0x73),
  'Brouillons', 'Corbeille', (cps(0xc9, 0x6c, 0xe9) + 'ments envoy' + cps(0xe9, 0x73)).normalize('NFD'), (cps(0xc9, 0x6c, 0xe9) + 'ments envoy' + cps(0xe9, 0x73)).normalize('NFC'),
];

/** A random folder set: names from the pool (so canonical duplicates are common) plus unique ones, flags, delimiters, overrides. */
function randomWorld(r: () => number, size: number): { entries: FolderEntry[]; overrides: Parameters<typeof resolveRoles>[1] } {
  const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
  const entries: FolderEntry[] = [];
  for (let i = 0; i < size; i += 1) {
    const name = r() < 0.5 ? pick(NAME_POOL) : `${pick(NAME_POOL)}${r() < 0.5 ? '/' : '.'}n${Math.floor(r() * (size + 3))}`;
    const flags: string[] = [];
    const nf = r() < 0.5 ? 0 : Math.floor(r() * 4);
    for (let k = 0; k < nf; k += 1) flags.push(pick(FLAG_POOL));
    entries.push({ name, delimiter: r() < 0.1 ? null : pick(['/', '.', '/']), flags });
  }
  const overrides: Record<string, string> = {};
  const roles = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const;
  for (const role of roles) {
    if (r() < 0.25) overrides[role] = entries.length > 0 && r() < 0.7 ? pick(entries).name : pick(NAME_POOL);
  }
  return { entries, overrides };
}

async function settleOf<T>(p: Promise<T>): Promise<{ ok: true; v: T } | { ok: false; e: unknown }> {
  try {
    return { ok: true, v: await p };
  } catch (e) {
    return { ok: false, e };
  }
}

describe('the indexed container description equals the scanning one', () => {
  it('every listed entry and every resolution, over a large seeded space of folder sets', async () => {
    const r = rng(0x1d4c);
    let sets = 0;
    let described = 0;
    let withHints = 0;
    let withDuplicate = 0;
    for (let t = 0; t < 400; t += 1) {
      const size = t === 399 ? 1_200 : t % 40 === 39 ? 300 + Math.floor(r() * 900) : t % 7 === 0 ? 0 : Math.floor(r() * 40);
      const { entries, overrides } = randomWorld(r, size);
      const view = viewOf(entries, overrides);
      const conn = connectorOverView(view);
      sets += 1;
      const listed = await conn.listContainers({ counts: false });
      expect(listed.length).toBe(view.entries.length);
      const canon = new Set<string>();
      for (let i = 0; i < view.entries.length; i += 1) {
        const e = view.entries[i]!;
        expect(listed[i], `entry ${i} ${JSON.stringify(e.name)}`).toEqual(describeByScanning(e.name, view, null));
        described += 1;
        if (listed[i]!.roleHints.length > 0) withHints += 1;
        const key = sameFolder(e.name, 'INBOX') ? 'INBOX' : e.name;
        if (canon.has(key)) withDuplicate += 1;
        canon.add(key);
      }
      // Resolutions: by local (listed spellings, other INBOX spellings, role-named and unlisted names), by role, by ref.
      const names: string[] = [];
      const step = Math.max(1, Math.floor(view.entries.length / 40));
      for (let i = 0; i < view.entries.length; i += step) names.push(view.entries[i]!.name);
      names.push('INBOX', 'inbox', 'InBoX', 'Sent', 'drafts', 'Trash', 'Never Listed', cps(0x4e0d, 0x5b58, 0x5728), 'Work/Never/Listed');
      for (const n of names) {
        const local = packMailboxLocal(n);
        if (local === null) continue;
        const name = unpackMailboxLocal(local)!;
        expect(await conn.resolveContainer({ local: local as LocalId }), n).toEqual(describeByScanning(name, view, null));
        described += 1;
        const byRef = await settleOf(conn.resolveContainer({ ref: n, field: 'folder' }));
        const direct = await settleOf((async () => describeByScanning(resolveFolder(n, view.entries, view.roles, 'folder'), view, null))());
        expect(byRef.ok, n).toBe(direct.ok);
        if (byRef.ok && direct.ok) expect(byRef.v, n).toEqual(direct.v);
      }
      for (const role of ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const) {
        const byRole = await settleOf(conn.resolveContainer({ role }));
        const direct = await settleOf((async () => describeByScanning(requireRole(view.roles, role), view, null))());
        expect(byRole.ok, role).toBe(direct.ok);
        if (byRole.ok && direct.ok) expect(byRole.v, role).toEqual(direct.v);
      }
    }
    // The space really exercised the interesting cases (a vacuous generator would pass anything).
    expect(sets).toBe(400);
    expect(described).toBeGreaterThan(10_000);
    expect(withHints).toBeGreaterThan(200);
    expect(withDuplicate).toBeGreaterThan(500);
  }, 120_000);

  it('hand-built cases: the first listed entry of a canonical name decides; flags are the union; an INBOX spelling joins the INBOX group', async () => {
    const entries: FolderEntry[] = [
      { name: 'iNbOx', delimiter: '/', flags: ['\\HasChildren'] },
      { name: 'Notes', delimiter: '.', flags: ['\\Sent'] },
      { name: 'INBOX', delimiter: '.', flags: ['\\Junk', '\\Noselect'] },
      { name: 'Notes', delimiter: '/', flags: ['\\Archive'] },
      { name: 'Bin', delimiter: '/', flags: ['\\Trash'] },
      { name: 'Keeper', delimiter: '/', flags: ['\\Trash'] },
    ];
    const view = viewOf(entries, { drafts: 'Notes' });
    const conn = connectorOverView(view);
    const listed = await conn.listContainers();
    expect(listed.map((c) => c.fullName)).toEqual(['iNbOx', 'Notes', 'iNbOx', 'Notes', 'Bin', 'Keeper']);
    for (let i = 0; i < entries.length; i += 1) expect(listed[i]).toEqual(describeByScanning(entries[i]!.name, view, null));
    // 'Notes' is listed twice: the first entry's delimiter and selectability, the union of both entries' flags.
    expect(listed[1]!.path).toEqual(['Notes']);
    expect(listed[1]!.role).toBe('sent');   // the first role in MAIL_ROLES order that names it (the \Sent flag; drafts is overridden to it too)
    expect(listed[1]!.roleHints).toEqual(['drafts', 'archive']);
    expect(listed[3]).toEqual(listed[1]);
    // Both INBOX spellings are one folder: the first spelling listed names it (for the second entry too), both entries' flags count.
    expect(listed[0]!.fullName).toBe('iNbOx');
    expect(listed[2]).toEqual(listed[0]);
    expect(listed[0]!.roleHints).toEqual(['junk']);
    expect(listed[0]!.selectable).toBe(true);
    const viaLocal = await conn.resolveContainer({ local: packMailboxLocal('inbox') as LocalId });
    expect(viaLocal).toEqual(describeByScanning('inbox', view, null));
    expect(viaLocal.fullName).toBe('iNbOx');
    // A folder that carries a role flag but is not the role folder gets the hint; an unlisted container, its name only.
    expect(listed[4]!.role).toBe('trash');   // Bin is listed first of the two \Trash folders
    expect(listed[5]!.role).toBeNull();
    expect(listed[5]!.roleHints).toEqual(['trash']);
    const unlisted = await conn.resolveContainer({ local: packMailboxLocal('Drafts') as LocalId });
    expect(unlisted.roleHints).toEqual(['drafts']);
    expect(unlisted.selectable).toBe(true);
    expect(unlisted.path).toEqual(['Drafts']);
  });

  it('is linear: the entries are read a bounded number of times each, however long the list is', async () => {
    const reads = async (n: number, resolve: boolean): Promise<number> => {
      let count = 0;
      const entries: ImapFolder[] = [];
      for (let i = 0; i < n; i += 1) {
        const target = Object.freeze({ name: i % 50 === 0 ? 'inbox' : `Folder ${i % 997}/${i}`, delimiter: '/', flags: Object.freeze(i % 9 === 0 ? ['\\Sent'] : []) });
        entries.push(new Proxy(target, { get: (t, k) => { count += 1; return Reflect.get(t, k) as unknown; } }) as ImapFolder);
      }
      const view: ImapFolderView = { entries, roles: resolveRoles(entries.map((e) => ({ name: e.name, delimiter: e.delimiter, flags: e.flags })), {}), fromCache: true };
      count = 0;
      const conn = connectorOverView(view);
      if (resolve) await conn.resolveContainer({ local: packMailboxLocal('Folder 3/3') as LocalId });
      else expect((await conn.listContainers({ counts: false })).length).toBe(n);
      return count;
    };
    const small = await reads(500, false);
    const big = await reads(1_000, false);
    const bigger = await reads(3_000, false);
    // The scanning description read about 2 * n * n properties (2,000,000 for n = 1,000); linear is a few per entry.
    expect(big).toBeLessThan(20 * 1_000);
    expect(bigger / big).toBeLessThan(3.3);
    expect(big / small).toBeLessThan(2.3);
    const one = await reads(3_000, true);
    expect(one).toBeLessThan(20 * 3_000);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 5. The first fatal error of an update keeps only the detail keys the closed error shape allows for its code
import { MAIL_CONNECTOR_ERROR_CODES, MAIL_CONNECTOR_ERRORS, MailConnectorErrorDto, MailUpdateOutcomeDto as MailUpdateOutcomeSchema } from '../../../src/categories/mail/dto';
import { LINKED_HINTS } from '../../../src/gateway/kit';

/** A connector whose only update group fails at its SELECT with `err` (the smallest seam: a session whose select throws). */
function updateFailingWith(err: BridgeError): MailConnector {
  const session = {
    usable: true,
    forgetFolders: async (): Promise<void> => {},
    select: async (): Promise<never> => {
      throw err;
    },
  };
  const h = { imap: async (_kind: string, work: (s: typeof session) => Promise<unknown>) => work(session), deadlineAt: 0, now: () => 0 };
  return createImapMail(h as unknown as ConnectorHandles<unknown>);
}

describe('update: the first fatal error is held to the closed shape, whatever the group raised', () => {
  const NEVER_FATAL = ['not_found', 'stale_id', 'outcome_unknown'];
  for (const code of MAIL_CONNECTOR_ERROR_CODES) {
    it(`${code}: an error carrying every detail key returns only the keys the shape allows`, async () => {
      const row = MAIL_CONNECTOR_ERRORS[code];
      const reason = row.reasons[0];
      // EVERY key: field, hint, limit and retryAfterSec on every code; a reason only where the vocabulary lists one.
      const detail = { field: 'folder', hint: LINKED_HINTS[0], limit: 4_194_304, retryAfterSec: 30, ...(reason !== undefined ? { reason } : {}) };
      const out = await updateFailingWith(new BridgeError(code, detail as never)).update!([msgLocal('INBOX', UV.inbox, 1)], { markRead: true });
      if (NEVER_FATAL.includes(code)) {
        expect(out.firstFatal).toBeNull();
        expect(out.results.map((r) => r.error)).toEqual([code]);
        return;
      }
      const allowed = [...(reason !== undefined ? ['reason'] : []), ...(code === 'too_large' ? ['limit'] : []), ...(code === 'rate_limited' ? ['retryAfterSec'] : [])];
      expect(out.firstFatal).not.toBeNull();
      expect(out.firstFatal!.code).toBe(code);
      expect(Object.keys(out.firstFatal!.detail).sort()).toEqual(allowed.sort());
      if (code === 'too_large') expect(out.firstFatal!.detail.limit).toBe(4_194_304);
      if (code === 'rate_limited') expect(out.firstFatal!.detail.retryAfterSec).toBe(30);
      expect(MailConnectorErrorDto.safeParse(out.firstFatal).success, JSON.stringify(out.firstFatal)).toBe(true);
      expect(MailUpdateOutcomeSchema.safeParse(out).success).toBe(true);
      expect(out.results.map((r) => r.error)).toEqual([code]);
    });
  }

  it('the first fatal error of the existing differential scenarios is unchanged (refused store, refused copy, dropped connection, refused select, missing mailbox)', async () => {
    const notes = [msgLocal('Notes', UV.notes, 1)];
    const archive = { moveTo: { local: L(packMailboxLocal('Archive')) } };
    const cases: [string, Tweak, typeof archive | { markRead: true }, unknown][] = [
      ['a refused UID STORE', (s) => s.failCommand('UID STORE', 'no', 'Notes'), { markRead: true }, { code: 'upstream_unavailable', detail: { reason: 'store_rejected' } }],
      ['a refused UID COPY', (s) => s.failCommand('UID COPY', 'no'), archive, { code: 'upstream_unavailable', detail: { reason: 'copy_rejected' } }],
      ['a connection dropped at SELECT', (s) => s.dropAt('SELECT', 1), { markRead: true }, { code: 'upstream_unavailable', detail: { reason: 'eof' } }],
      ['a connection dropped at UID STORE (outcome unknown: not fatal)', (s) => s.dropAt('UID STORE', 1), { markRead: true }, null],
      ['a refused SELECT (not found: not fatal)', (s) => s.failCommand('SELECT', 'no', 'Notes'), { markRead: true }, null],
      ['a missing mailbox (not found: not fatal)', (s) => s.removeMailbox('Notes'), { markRead: true }, null],
    ];
    for (const [name, tweak, change, firstFatal] of cases) {
      const r = await viaConnector(worldOf(ICLOUD_MAIL_SEED, tweak), 'write', (c) => c.update!(notes, change));
      expect(r.error, name).toBeUndefined();
      expect((r.value as MailUpdateOutcomeDto).firstFatal, name).toEqual(firstFatal);
    }
  });
});

// =====================================================================================================================
// S5a: what the generic connector adds for accounts at other providers, and what the iCloud preset keeps

describe('S5a: views and wider folder names', () => {
  const entries: FolderEntry[] = [
    { name: 'INBOX', delimiter: '/', flags: [] },
    { name: 'All Mail', delimiter: '/', flags: ['\\All'] },
    { name: 'Starred', delimiter: '/', flags: ['\\FLAGGED'] },
    { name: 'Important', delimiter: '/', flags: ['\\Important'] },
    { name: 'Important notes', delimiter: '/', flags: [] },
    { name: 'Copies', delimiter: '/', flags: ['\\Sent'] },
    { name: 'Gesendet', delimiter: '/', flags: [] },
    { name: 'Entwürfe', delimiter: '/', flags: [] },
    { name: 'Old/Spam', delimiter: '/', flags: [] },
  ];
  const session = (view: ImapFolderView) => ({ usable: true, folders: async () => view, status: async () => ({ messages: 1, unseen: 0, uidValidity: 1 }), forgetFolders: async () => {},
    roleFolder: async (r: ImapFolderRole) => requireRole(view.roles, r), resolveFolder: async (i: string, field: string) => resolveFolder(i, view.entries, view.roles, field) });
  const made = (c: typeof imapConnector | typeof icloudMailConnector, view: ImapFolderView): MailConnector => {
    const s = session(view);
    return c.create({ imap: async (_k: string, work: (x: typeof s) => Promise<unknown>) => work(s), deadlineAt: 0, now: () => 0 } as unknown as Parameters<typeof imapConnector.create>[0]);
  };
  const viewOver = (wideNames: boolean): ImapFolderView => ({ entries, roles: resolveRoles(entries, {}, { wideNames }), fromCache: false });

  it('a mailbox flagged \\All, \\Flagged or \\Important is marked searchFolder, listed or resolved, by both connectors', async () => {
    for (const c of [imapConnector, icloudMailConnector]) {
      const conn = made(c, viewOver(false));
      expect((await conn.listContainers()).filter((x) => x.searchFolder === true).map((x) => x.fullName)).toEqual(['All Mail', 'Starred', 'Important']);
      expect((await conn.resolveContainer({ ref: 'All Mail', field: 'folder' })).searchFolder).toBe(true);
      expect((await conn.resolveContainer({ local: packMailboxLocal('Starred') as LocalId })).searchFolder).toBe(true);
      // Absent, not false, on an ordinary folder.
      expect('searchFolder' in (await conn.resolveContainer({ role: 'inbox' }))).toBe(false);
    }
  });

  it('the generic connector: a folder named like Drafts or Sent is hinted as one, so it stays a protected destination', async () => {
    const hints = async (c: typeof imapConnector | typeof icloudMailConnector, wideNames: boolean) => {
      const out: Record<string, readonly string[]> = {};
      for (const x of await made(c, viewOver(wideNames)).listContainers()) out[x.fullName] = [...(x.role === null ? [] : [`=${x.role}`]), ...x.roleHints];
      return out;
    };
    expect(await hints(imapConnector, true)).toMatchObject({ Copies: ['=sent'], Gesendet: ['sent'], Entwürfe: ['=drafts'], 'Old/Spam': ['=junk'], 'Important notes': [] });
    expect(await hints(icloudMailConnector, false)).toMatchObject({ Copies: ['=sent'], Gesendet: [], Entwürfe: [], 'Old/Spam': [] });
    const conn = made(imapConnector, viewOver(true));
    expect(isDraftsFolder(await conn.resolveContainer({ role: 'drafts' }))).toBe(true);
  });

  it('an unlisted name answers what the mail filter says for a hidden one: only the plain names hint', async () => {
    const conn = made(imapConnector, viewOver(true));
    for (const name of ['Papierkorb', 'Sent Items', 'Never']) expect((await conn.resolveContainer({ local: packMailboxLocal(name) as LocalId })).roleHints, name).toEqual([]);
    for (const name of ['Papierkorb', 'Sent Items', 'Never', 'Trash', 'drafts']) {
      const ref = { local: packMailboxLocal(name) as LocalId };
      expect(await conn.resolveContainer(ref), name).toEqual(missingContainer('imap', ref));
    }
  });
});
