// The contacts operations (src/categories/contacts/{index.ts, ops/{search,get,write}.ts}) over a scripted fake checked
// connector and a fake call context. Every step is recorded on ONE timeline, in order: the connector's methods (`book`,
// `list`, `multiget n`, `snapshot`, `create`, `put`, `delete`), the call context's (`quota key limit`, `backup op`,
// `index.get`, `index.apply up/del`, `now`) and the log lines (RAW, with their fields in the order the code wrote them). The
// expected timelines are the old service's order (src/contacts/service.ts at commit 60195b3, kept as
// test/oracle/contacts-service-head.ts): the old-versus-new statement-by-statement comparison over the real egress is
// test/unit/contacts/facade-differential.test.ts; these cases pin each operation's order, results and errors directly.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import { decodeCursor, encodePathId, queryHash } from '../../../../src/core/ids';
import type { LogFields, Logger } from '../../../../src/core/log';
import type { EffectivePolicy } from '../../../../src/core/policy';
import type { CardIndexEntry } from '../../../../src/core/state';
import type { Checked, RecordedSnapshot } from '../../../../src/gateway/contract';
import type { ContactsCallContext } from '../../../../src/gateway/contacts-call';
import type { ContactsConnector } from '../../../../src/categories/contacts/dto';
import { entryFor, syncIndex } from '../../../../src/categories/contacts/index';
import { getOp } from '../../../../src/categories/contacts/ops/get';
import { searchOp, type ContactsOpsEnv } from '../../../../src/categories/contacts/ops/search';
import { createOp, deleteOp, DUPLICATE_NAME_HINT, updateOp } from '../../../../src/categories/contacts/ops/write';
import { VCardDoc } from '../../../../src/protocols/vcard/vcard';
import { readCard } from '../../../../src/protocols/vcard/vcard-map';
import { validateFields } from '../../../../src/protocols/vcard/vcard-map';
import { BRIDGE_CARD, BRIDGE_UID, GROUP_CARD, simpleCard } from '../../../fixtures/vcard/cards';
import { moduleRefsOf, SRC_FILES, stripSource } from '../../../security/scan-lib';

const BOOK = '/123/carddavhome/card/';
const CID = 'cid-contacts-ops';
const T0 = Date.UTC(2026, 10, 17, 9, 0, 0);
const BRIDGE = `${BOOK}BRIDGE.vcf`;
const idOf = (p: string): string => encodePathId('c1', p);

type Err = () => BridgeError;
interface Card { body: string; etag: string | null }

interface World {
  cards?: Record<string, Card>;
  /** Index entries stored for the book. */
  index?: CardIndexEntry[];
  /** multiget throws too_large when the batch holds more than this many paths (or the poisoned path). */
  tooLargeOver?: number;
  poison?: string;
  /** The create answers this `local` instead of book + uid + '.vcf'. */
  createLocal?: string;
  createEtag?: string | null;
  putEtag?: string | null;
  quota?: (key: string, limit: unknown) => void;
  indexGetFails?: boolean;
  indexApplyFails?: boolean;
  missingMethods?: ('createCard' | 'putCard' | 'deleteCard')[];
}

function run(w: World = {}) {
  const T: string[] = [];
  const cards = new Map<string, Card>(Object.entries(w.cards ?? {}));
  const index = new Map<string, CardIndexEntry>((w.index ?? []).map((e) => [e.href, e]));
  let snap: { path: string; etag: string | null; body: string } | null = null;
  let etagN = 100;
  let inFlight = 0;
  let maxInFlight = 0;
  const raw = (level: string) => (event: string, fields?: Record<string, unknown>): void => { T.push(`L ${level} ${event} ${JSON.stringify(fields ?? {})}`); };
  const log: Logger = { info: raw('info'), warn: raw('warn'), error: raw('error') };
  const env: ContactsOpsEnv = { now: () => { T.push('now'); return T0; } };

  const conn = {
    async book() { T.push('book'); return BOOK; },
    async listCards() {
      T.push('list');
      return { book: BOOK, cards: [...cards.entries()].map(([path, c]) => ({ path, etag: c.etag })) };
    },
    async multiget(book: string, paths: readonly string[]) {
      T.push(`multiget ${paths.length}`);
      inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 1));
      inFlight--;
      expect(book).toBe(BOOK);
      if ((w.tooLargeOver !== undefined && paths.length > w.tooLargeOver) || (w.poison !== undefined && paths.includes(w.poison))) throw new BridgeError('too_large');
      const out: { path: string; etag: string | null; data: string }[] = [];
      const missing: string[] = [];
      for (const p of paths) {
        const c = cards.get(p);
        if (c === undefined) missing.push(p); else out.push({ path: p, etag: c.etag, data: c.body });
      }
      return { cards: out, missing };
    },
    async snapshot(card: string) {
      T.push(`snapshot ${card}`);
      const c = cards.get(card);
      if (c === undefined) throw new BridgeError('not_found');
      snap = { path: card, etag: c.etag, body: c.body };
      return null;
    },
    async createCard(book: string, uid: string, vcf: string) {
      T.push(`create ${book}${uid}.vcf`);
      const local = w.createLocal ?? `${book}${uid}.vcf`;
      const etag = w.createEtag === undefined ? `"e${++etagN}"` : w.createEtag;
      cards.set(local, { body: vcf, etag });
      return { local, etag };
    },
    async putCard(card: string, vcf: string, etag: string) {
      T.push(`put ${card} ${etag}`);
      const e = w.putEtag === undefined ? `"e${++etagN}"` : w.putEtag;
      cards.set(card, { body: vcf, etag: e });
      return { etag: e };
    },
    async deleteCard(card: string, etag: string) {
      T.push(`delete ${card} ${etag}`);
      cards.delete(card);
      return null;
    },
  } as Record<string, unknown>;
  for (const m of w.missingMethods ?? []) delete conn[m];

  const ctx: ContactsCallContext = {
    // The call's log: a line reaches the recording logger with its fields in the order the old code wrote them.
    log: {
      event: () => { throw new Error('ops.test: unexpected ctx.log.event'); },
      line: (l) => {
        const f: LogFields = {};
        if (l.cid !== false) f.cid = CID;
        if (l.upstream !== undefined) f.upstream = l.upstream;
        if (l.decision !== undefined) f.decision = l.decision;
        if (l.reason !== undefined) f.reason = l.reason;
        if (l.count !== undefined) f.count = l.count;
        log[l.level](l.event, f);
      },
    },
    async quota(key, limit) { T.push(`quota ${key} ${String(limit)}`); w.quota?.(key, limit); },
    snapshotOf: () => (snap === null ? null : ({ route: 'card-get', item: snap.path, owner: 'o', host: 'h', collection: BOOK.slice(0, -1), path: snap.path, container: null, status: 200, etag: snap.etag, parsed: null } as unknown as RecordedSnapshot)),
    snapshotText: () => (snap === null ? null : snap.body),
    async backup(op) { T.push(`backup ${op}`); return 7; },
    async indexGet(collection) {
      T.push(`index.get ${collection}`);
      if (w.indexGetFails === true) throw new Error('boom');
      return [...index.values()];
    },
    async indexApply(collection, ups, dels) {
      T.push(`index.apply ${collection} up=${ups.map((u) => u.href).join(',')} del=${dels.join(',')}`);
      if (w.indexApplyFails === true) throw new Error('boom');
      for (const d of dels) index.delete(d);
      for (const u of ups) index.set(u.href, u);
    },
    now: () => T0,
  };
  const checked = conn as unknown as Checked<ContactsConnector>;
  return { T, cards, index, env, ctx, conn: checked, maxInFlight: () => maxInFlight };
}

const POLICY: EffectivePolicy = { readOnly: false, draftOnly: false, allowlist: { set: new Set(), invalid: false }, caps: [
  { scope: 'global', action: 'contact-writes', limit: 50 }, { scope: 'global', action: 'deletes', limit: 5 },
] };
const NO_CAPS: EffectivePolicy = { ...POLICY, caps: [] };

async function code(p: Promise<unknown>): Promise<BridgeError> {
  try { await p; } catch (e) { expect(e).toBeInstanceOf(BridgeError); return e as BridgeError; }
  throw new Error('expected a rejection');
}

const people = (n: number): Record<string, Card> => Object.fromEntries(Array.from({ length: n }, (_, i) => {
  const p = `${BOOK}P${String(i).padStart(3, '0')}.vcf`;
  return [p, { body: simpleCard({ uid: `U${i}`, fn: `Person ${i}`, emails: [`p${i}@example.org`] }), etag: `"t${i}"` }];
}));

describe('syncIndex and search', () => {
  it('the first sync lists, reads the index, multigets in batches of 20 (2 in flight) and applies each batch as it completes', async () => {
    const r = run({ cards: people(45) });
    const out = await searchOp(r.env, { text: '', limit: 100, offset: 0, qh: 'q' })(r.ctx, r.conn);
    expect(out.items).toHaveLength(45);
    expect(r.T.filter((l) => !l.startsWith('index.apply'))).toEqual([
      'list', `index.get ${BOOK}`, 'multiget 20', 'multiget 20', 'multiget 5',
    ]);
    expect(r.T.filter((l) => l.startsWith('index.apply'))).toHaveLength(3);
    expect(r.maxInFlight()).toBe(2);
  });

  it('a second sync with nothing changed lists and reads the index only', async () => {
    const r = run({ cards: people(3) });
    await syncIndex({ conn: r.conn, ctx: r.ctx });
    r.T.length = 0;
    const s = await syncIndex({ conn: r.conn, ctx: r.ctx });
    expect(r.T).toEqual(['list', `index.get ${BOOK}`]);
    expect(s).toMatchObject({ collection: BOOK, fetched: 0, removed: 0 });
  });

  it('drops indexed cards that are no longer listed before it multigets the changed ones', async () => {
    const cards = people(3);
    const gone = `${BOOK}GONE.vcf`;
    const r = run({ cards, index: [{ href: gone, etag: '"g"', summaryJson: '{"v":1}' }] });
    const s = await syncIndex({ conn: r.conn, ctx: r.ctx });
    expect(r.T.slice(0, 3)).toEqual(['list', `index.get ${BOOK}`, `index.apply ${BOOK} up= del=${gone}`]);
    expect(r.T[3]).toBe('multiget 3');
    expect(s).toMatchObject({ fetched: 3, removed: 1 });
  });

  it('splits a batch that is too large in half, in the old order, and skips a single oversized card with the card_too_large line', async () => {
    const r = run({ cards: people(20), tooLargeOver: 4, poison: `${BOOK}P007.vcf` });
    const s = await syncIndex({ conn: r.conn, ctx: r.ctx });
    expect(s.fetched).toBe(19);
    expect(r.T.filter((l) => l.startsWith('multiget')).map((l) => Number(l.slice(9)))).toEqual([20, 10, 5, 3, 2, 5, 3, 2, 1, 2, 10, 5, 3, 2, 5, 3, 2]);
    // The line carries no correlation id, as before.
    expect(r.T.filter((l) => l.includes('card_too_large'))).toEqual(['L warn upstream {"upstream":"carddav","reason":"card_too_large","count":1}']);
  });

  it('a multiget failure that is not too_large ends the sync (batches already applied stay)', async () => {
    const r = run({ cards: people(25) });
    let n = 0;
    const real = (r.conn as unknown as { multiget: (b: string, p: readonly string[]) => Promise<unknown> }).multiget;
    (r.conn as unknown as { multiget: unknown }).multiget = async (b: string, p: readonly string[]) => { if (++n === 2) throw new BridgeError('upstream_unavailable'); return real(b, p); };
    expect((await code(syncIndex({ conn: r.conn, ctx: r.ctx }))).code).toBe('upstream_unavailable');
  });

  it('cards that cannot be stored (no tag anywhere) are counted in one card_etag_missing line, with the correlation id', async () => {
    const r = run({ cards: { [`${BOOK}A.vcf`]: { body: simpleCard({ uid: 'A', fn: 'A' }), etag: null } } });
    await syncIndex({ conn: r.conn, ctx: r.ctx });
    expect(r.T.filter((l) => l.startsWith('L '))).toEqual([`L warn upstream {"cid":"${CID}","upstream":"carddav","reason":"card_etag_missing","count":1}`]);
    expect(r.index.size).toBe(0);
  });

  it('search pages by the offset and answers the cursor of the next page', async () => {
    const r = run({ cards: people(7) });
    const qh = await queryHash({ query: '' });
    const p1 = await searchOp(r.env, { text: '', limit: 3, offset: 0, qh })(r.ctx, r.conn);
    expect(p1.items.map((i) => i.fullName)).toEqual(['Person 0', 'Person 1', 'Person 2']);
    expect(Number(decodeCursor(p1.nextCursor!, 'card', qh).o)).toBe(3);
    const p3 = await searchOp(r.env, { text: '', limit: 3, offset: 6, qh })(r.ctx, r.conn);
    expect(p3.items.map((i) => i.fullName)).toEqual(['Person 6']);
    expect(p3.nextCursor).toBeNull();
    const q = await searchOp(r.env, { text: 'p4@', limit: 5, offset: 0, qh })(r.ctx, r.conn);
    expect(q.items.map((i) => i.fullName)).toEqual(['Person 4']);
  });
});

describe('getOp', () => {
  const grp = `${BOOK}GRP.vcf`;
  it('book, snapshot, the index for the group names: the card and tag are the recorded snapshot', async () => {
    const r = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' }, [grp]: { body: GROUP_CARD, etag: '"g1"' } } });
    const g = await syncIndex({ conn: r.conn, ctx: r.ctx });
    expect(g.entries).toHaveLength(2);
    r.T.length = 0;
    const c = await getOp(r.env, { id: idOf(BRIDGE), path: BRIDGE })(r.ctx, r.conn);
    expect(r.T).toEqual(['book', `snapshot ${BRIDGE}`, `index.get ${BOOK}`]);
    expect(c).toMatchObject({ id: idOf(BRIDGE), etag: '"b1"', fullName: 'Bea Bridge', createdByBridge: true, groups: [] });
  });

  it('a group card is not_found; an unavailable index gives no group names; no snapshot recorded is the bare internal error', async () => {
    const r = run({ cards: { [grp]: { body: GROUP_CARD, etag: '"g1"' }, [BRIDGE]: { body: BRIDGE_CARD, etag: null } }, indexGetFails: true });
    expect((await code(getOp(r.env, { id: idOf(grp), path: grp })(r.ctx, r.conn))).code).toBe('not_found');
    const c = await getOp(r.env, { id: idOf(BRIDGE), path: BRIDGE })(r.ctx, r.conn);
    expect(c.groups).toEqual([]);
    expect(c.etag).toBeNull();
    const none = run({});
    (none.conn as unknown as { snapshot: unknown }).snapshot = async () => null;
    const e = await code(getOp(none.env, { id: idOf(BRIDGE), path: BRIDGE })(none.ctx, none.conn));
    expect(e.code).toBe('internal');
    expect(e.detail).toEqual({});
  });
});

describe('createOp', () => {
  const fields = (f: object) => validateFields(f as never);
  it('quota, the duplicate check (sync), book (a second cache read), uuid, clock, create, index', async () => {
    const r = run({ cards: people(2) });
    const out = await createOp(r.env, POLICY, { fields: fields({ fullName: 'Nina New', emails: [{ value: 'nina@example.org' }] }) })(r.ctx, r.conn);
    const steps = r.T.map((l) => l.replace(/ up=.*/, '').replace(/[A-F0-9-]{36}\.vcf/, 'UID.vcf'));
    expect(steps).toEqual([
      'quota contact-writes 50', 'list', `index.get ${BOOK}`, 'multiget 2', `index.apply ${BOOK}`, 'book', 'now', `create ${BOOK}UID.vcf`, `index.apply ${BOOK}`,
    ]);
    expect(out).toMatchObject({ created: true, backupId: null, etag: expect.stringMatching(/^"e\d+"$/) });
    expect(out.id.startsWith('c1.')).toBe(true);
    expect(r.index.size).toBe(3);
  });

  it('a name with no key skips the duplicate check: one cache read, no listing', async () => {
    const r2 = run({});
    await createOp(r2.env, NO_CAPS, { fields: { fullName: ' ' } as never })(r2.ctx, r2.conn).catch(() => undefined);
    expect(r2.T.filter((l) => l === 'list')).toEqual([]);
    expect(r2.T[0]).toBe('quota contact-writes null');
  });

  it('refuses a second contact under an existing name, naming it, after the quota and with the gate line', async () => {
    const r = run({ cards: people(2) });
    const e = await code(createOp(r.env, POLICY, { fields: fields({ fullName: ' person  1 ' }) })(r.ctx, r.conn));
    expect(e.code).toBe('gate_refused');
    expect(e.detail).toEqual({ reason: 'duplicate_contact_name', field: 'fullName', ids: [idOf(`${BOOK}P001.vcf`)], hint: DUPLICATE_NAME_HINT });
    expect(r.T[0]).toBe('quota contact-writes 50');
    expect(r.T).toContain(`L warn gate {"cid":"${CID}","decision":"refused","reason":"duplicate_contact_name"}`);
    expect(r.T.some((l) => l.startsWith('create'))).toBe(false);
  });

  it('refuses a look-alike whose full name differs but whose name parts compose an existing name (clients may show either)', async () => {
    for (const f of [{ fullName: 'zz', given: 'Person', family: '1' }, { fullName: 'Person 1', given: 'Zed' }]) {
      const r = run({ cards: people(2) });
      const e = await code(createOp(r.env, POLICY, { fields: fields(f) })(r.ctx, r.conn));
      expect(e.detail).toMatchObject({ reason: 'duplicate_contact_name', ids: [idOf(`${BOOK}P001.vcf`)] });
      expect(r.T.some((l) => l.startsWith('create'))).toBe(false);
    }
    // And an existing card that is shown under the name of its parts only.
    const p = `${BOOK}J.vcf`;
    const r = run({ cards: { [p]: { body: simpleCard({ uid: 'J', fn: 'J. D.', emails: ['j@example.org'] }).replace(/^N:.*$/m, 'N:Doe;Jane;;;'), etag: '"j"' } } });
    expect(r.cards.get(p)!.body).toContain('N:Doe;Jane;;;');
    const e = await code(createOp(r.env, POLICY, { fields: fields({ fullName: 'Jane Doe' }) })(r.ctx, r.conn));
    expect(e.detail).toMatchObject({ reason: 'duplicate_contact_name', ids: [idOf(p)] });
  });

  it('a created path other than book + UID + .vcf is the bare internal error, and nothing is indexed', async () => {
    const r = run({ createLocal: `${BOOK}OTHER.vcf` });
    const e = await code(createOp(r.env, NO_CAPS, { fields: fields({ fullName: 'Zed' }) })(r.ctx, r.conn));
    expect(e.code).toBe('internal');
    expect(e.detail).toEqual({});
    expect(r.T.some((l) => l.startsWith('index.apply'))).toBe(false);
  });

  it('a failing index update after the write is swallowed with the index_update_failed line; a created card with no tag is not upserted (its path is dropped from the index)', async () => {
    const r = run({ indexApplyFails: true });
    const out = await createOp(r.env, NO_CAPS, { fields: fields({ fullName: 'Zed' }) })(r.ctx, r.conn);
    expect(out.created).toBe(true);
    expect(r.T[r.T.length - 1]).toBe(`L warn upstream {"cid":"${CID}","upstream":"carddav","reason":"index_update_failed"}`);
    const n = run({ createEtag: null });
    await createOp(n.env, NO_CAPS, { fields: fields({ fullName: 'Zed' }) })(n.ctx, n.conn);
    // Old behaviour kept: no entry can be built, so the path is dropped from the index (a delete, never an upsert).
    const applies = n.T.filter((l) => l.startsWith('index.apply'));
    expect(applies).toHaveLength(1);
    expect(applies[0]).toMatch(/ up= del=\/123\/carddavhome\/card\/[0-9A-F-]+\.vcf$/);
  });

  it('a missing createCard is unsupported{capability_missing} before anything else', async () => {
    const r = run({ missingMethods: ['createCard'] });
    const e = await code(createOp(r.env, POLICY, { fields: fields({ fullName: 'Zed' }) })(r.ctx, r.conn));
    expect(e.code).toBe('unsupported');
    expect(e.detail).toEqual({ reason: 'capability_missing' });
    expect(r.T).toEqual([]);
  });
});

describe('updateOp', () => {
  const cards = (): Record<string, Card> => ({
    [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' },
    [`${BOOK}OTHER.vcf`]: { body: simpleCard({ uid: 'O', fn: 'Other Person' }), etag: '"o1"' },
    [`${BOOK}GRP.vcf`]: { body: GROUP_CARD, etag: '"g1"' },
  });
  const i = (extra: object = {}, etag = '"b1"') => ({ id: idOf(BRIDGE), path: BRIDGE, etag, fields: validateFields({ nickname: 'Bee' } as never), ...extra });

  it('book, snapshot, quota (D-FIX-QUOTA: after the tag comparison), backup, put with the SNAPSHOT tag, index: the edited body is the recorded body edited', async () => {
    const r = run({ cards: cards() });
    const out = await updateOp(r.env, POLICY, i())(r.ctx, r.conn);
    expect(r.T).toEqual([
      'book', `snapshot ${BRIDGE}`, 'quota contact-writes 50', 'now', 'backup update', `put ${BRIDGE} "b1"`, `index.apply ${BOOK} up=${BRIDGE} del=`,
    ]);
    expect(out).toMatchObject({ id: idOf(BRIDGE), created: false, backupId: 7, etag: expect.stringMatching(/^"e\d+"$/) });
    expect(readCard(VCardDoc.parse(r.cards.get(BRIDGE)!.body)).nickname).toBe('Bee');
  });

  it('D-FIX-QUOTA: the quota is charged AFTER the tag comparison: a conflict costs nothing and sends nothing (was: one contact write)', async () => {
    const r = run({ cards: cards() });
    const e = await code(updateOp(r.env, POLICY, i({}, '"stale"'))(r.ctx, r.conn));
    expect(e.code).toBe('conflict');
    expect(r.T).toEqual(['book', `snapshot ${BRIDGE}`]);   // D-FIX-QUOTA: no quota line (was first)
  });

  it('a weak form of the same version is the same version (D4c-0a); the put sends the snapshot tag', async () => {
    const r = run({ cards: cards() });
    await updateOp(r.env, POLICY, i({}, 'W/"b1"'))(r.ctx, r.conn);
    expect(r.T).toContain(`put ${BRIDGE} "b1"`);
  });

  it('a read without a tag is refused right after the read, before the backup (declared difference D-CON-NOETAG)', async () => {
    const c = cards();
    c[BRIDGE]!.etag = null;
    const r = run({ cards: c });
    const e = await code(updateOp(r.env, POLICY, i())(r.ctx, r.conn));
    expect(e.code).toBe('upstream_unavailable');
    expect(e.detail).toEqual({ reason: 'etag_missing' });
    expect(r.T).toEqual(['book', `snapshot ${BRIDGE}`]);   // D-FIX-QUOTA: no quota line (was first)
  });

  it('a group card is unsupported{contact_group}; a missing card is the connector\'s not_found', async () => {
    const r = run({ cards: cards() });
    const grp = `${BOOK}GRP.vcf`;
    const e = await code(updateOp(r.env, POLICY, i({ id: idOf(grp), path: grp }, '"g1"'))(r.ctx, r.conn));
    expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'contact_group' } });
    const m = `${BOOK}NOPE.vcf`;
    expect((await code(updateOp(r.env, POLICY, i({ id: idOf(m), path: m }))(r.ctx, r.conn))).code).toBe('not_found');
  });

  it('a protected change on a foreign card is gate_refused with the gate line, before the backup', async () => {
    const r = run({ cards: cards() });
    const other = `${BOOK}OTHER.vcf`;
    const e = await code(updateOp(r.env, POLICY, i({ id: idOf(other), path: other, fields: validateFields({ fullName: 'Renamed Person' } as never) }, '"o1"'))(r.ctx, r.conn));
    expect(e.code).toBe('gate_refused');
    expect(r.T.some((l) => l.startsWith('L warn gate {"cid":"cid-contacts-ops","decision":"refused","reason":'))).toBe(true);
    expect(r.T.some((l) => l.startsWith('backup'))).toBe(false);
  });

  it('a rename onto another contact\'s name runs the duplicate check (sync) and is refused before the backup', async () => {
    const c = cards();
    const r = run({ cards: c });
    const e = await code(updateOp(r.env, POLICY, i({ fields: validateFields({ fullName: 'other person' } as never) }))(r.ctx, r.conn));
    expect(e).toMatchObject({ code: 'gate_refused', detail: { reason: 'duplicate_contact_name' } });
    expect(r.T.slice(0, 5)).toEqual(['book', `snapshot ${BRIDGE}`, 'quota contact-writes 50', 'now', 'list']);   // D-FIX-QUOTA order
    expect(r.T.some((l) => l.startsWith('backup') || l.startsWith('put'))).toBe(false);
    // Renaming a card onto its own name (a case change) is not a duplicate of itself: no listing.
    const r2 = run({ cards: cards() });
    await updateOp(r2.env, POLICY, i({ fields: validateFields({ fullName: 'BEA BRIDGE' } as never) }))(r2.ctx, r2.conn);
    expect(r2.T.includes('list')).toBe(false);
  });

  it('a change of the name parts alone runs the duplicate check as well', async () => {
    const r = run({ cards: cards() });
    const e = await code(updateOp(r.env, POLICY, i({ fields: validateFields({ given: 'Other', family: 'Person' } as never) }))(r.ctx, r.conn));
    expect(e).toMatchObject({ code: 'gate_refused', detail: { reason: 'duplicate_contact_name' } });
    expect(r.T.some((l) => l.startsWith('backup') || l.startsWith('put'))).toBe(false);
  });

  it('a rename of a bridge-created card reaches both forms of its name', async () => {
    const body = async (f: object): Promise<string> => {
      const r = run({ cards: cards() });
      await updateOp(r.env, POLICY, i({ fields: validateFields(f as never) }))(r.ctx, r.conn);
      return r.cards.get(BRIDGE)!.body;
    };
    const full = await body({ fullName: 'Ada New' });
    expect(full).toMatch(/^FN:Ada New\r$/m);
    expect(full).toMatch(/^N:;Ada New;;;\r$/m);
    const parts = await body({ given: 'Ada' });
    expect(parts).toMatch(/^N:Bridge;Ada;;;\r$/m);
    expect(parts).toMatch(/^FN:Ada Bridge\r$/m);
  });

  it('with no cap the write is only counted: quota gets the null limit', async () => {
    const r = run({ cards: cards() });
    await updateOp(r.env, NO_CAPS, i())(r.ctx, r.conn);
    expect(r.T).toContain('quota contact-writes null');   // D-FIX-QUOTA: after book and snapshot
  });

  it('a quota refusal stops everything after the read: no backup, no write (D-FIX-QUOTA: the read comes first)', async () => {
    const r = run({ cards: cards(), quota: () => { throw new BridgeError('daily_cap_reached', { limit: 50 }); } });
    expect((await code(updateOp(r.env, POLICY, i())(r.ctx, r.conn))).code).toBe('daily_cap_reached');
    expect(r.T).toEqual(['book', `snapshot ${BRIDGE}`, 'quota contact-writes 50']);
  });

  it('the index update after the put is best effort', async () => {
    const r = run({ cards: cards(), indexApplyFails: true });
    const out = await updateOp(r.env, POLICY, i())(r.ctx, r.conn);
    expect(out.created).toBe(false);
    expect(r.T[r.T.length - 1]).toContain('index_update_failed');
  });

  it('a missing putCard is unsupported{capability_missing} before anything else', async () => {
    const r = run({ cards: cards(), missingMethods: ['putCard'] });
    expect(await code(updateOp(r.env, POLICY, i())(r.ctx, r.conn))).toMatchObject({ code: 'unsupported', detail: { reason: 'capability_missing' } });
    expect(r.T).toEqual([]);
  });
});

describe('deleteOp', () => {
  it('book, snapshot, quota(contact-writes) [D-FIX-QUOTA], quota(deletes), backup, delete with the snapshot tag, index delete', async () => {
    const r = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' } }, index: [entryFor(BRIDGE, '"b1"', BRIDGE_CARD)!] });
    const out = await deleteOp(r.env, POLICY, { id: idOf(BRIDGE), path: BRIDGE, etag: '"b1"' })(r.ctx, r.conn);
    expect(r.T).toEqual([
      'book', `snapshot ${BRIDGE}`, 'quota contact-writes 50', 'quota deletes 5', 'backup delete', `delete ${BRIDGE} "b1"`, `index.apply ${BOOK} up= del=${BRIDGE}`,
    ]);
    expect(out).toEqual({ deleted: true, backupId: 7 });
    expect(r.index.size).toBe(0);
  });

  it('D-FIX-QUOTA: a conflict costs nothing (was: the contact write); a deletes refusal comes after the read and before the backup', async () => {
    const r = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' } } });
    expect((await code(deleteOp(r.env, POLICY, { id: idOf(BRIDGE), path: BRIDGE, etag: '"x"' })(r.ctx, r.conn))).code).toBe('conflict');
    expect(r.T).toEqual(['book', `snapshot ${BRIDGE}`]);   // D-FIX-QUOTA: no quota line (was first)
    const d = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' } }, quota: (k) => { if (k === 'deletes') throw new BridgeError('daily_cap_reached', { limit: 5 }); } });
    expect((await code(deleteOp(d.env, POLICY, { id: idOf(BRIDGE), path: BRIDGE, etag: '"b1"' })(d.ctx, d.conn))).code).toBe('daily_cap_reached');
    expect(d.T.some((l) => l.startsWith('backup') || l.startsWith('delete'))).toBe(false);
  });

  it('a read without a tag and a missing deleteCard are refused before any backup', async () => {
    const r = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: null } } });
    expect(await code(deleteOp(r.env, POLICY, { id: idOf(BRIDGE), path: BRIDGE, etag: '"b1"' })(r.ctx, r.conn))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'etag_missing' } });
    expect(r.T.some((l) => l.startsWith('backup'))).toBe(false);
    const m = run({ cards: { [BRIDGE]: { body: BRIDGE_CARD, etag: '"b1"' } }, missingMethods: ['deleteCard'] });
    expect((await code(deleteOp(m.env, POLICY, { id: idOf(BRIDGE), path: BRIDGE, etag: '"b1"' })(m.ctx, m.conn))).code).toBe('unsupported');
    expect(m.T).toEqual([]);
  });
});

describe('structure', () => {
  const OPS = ['index.ts', 'hooks.ts', 'ops/search.ts', 'ops/get.ts', 'ops/write.ts'].map((f) => `src/categories/contacts/${f}`);

  it('the operations import nothing of the service, the egress or the old modules, and no Workers-runtime module', () => {
    for (const f of OPS) {
      const src = SRC_FILES.get(f);
      expect(src, f).toBeDefined();
      for (const r of moduleRefsOf(stripSource(src!))) {
        expect(r.spec ?? '', `${f} → ${r.spec}`).not.toMatch(/contacts\/service|core\/egress|contacts\/card-index|contacts\/carddav|cloudflare:/);
      }
    }
  });

  it('the clock is read only where the old service read it (create, update) and the UID only in create', () => {
    for (const f of ['src/categories/contacts/ops/search.ts', 'src/categories/contacts/ops/get.ts', 'src/categories/contacts/index.ts']) {
      expect(stripSource(SRC_FILES.get(f)!).code, f).not.toMatch(/\.now\(|randomUUID|Date\./);
    }
    expect(stripSource(SRC_FILES.get('src/categories/contacts/ops/write.ts')!).code.match(/randomUUID/g)).toHaveLength(1);
  });

  it('the duplicate-name hint is the old text', () => {
    expect(BRIDGE_UID.length).toBe(36);
    expect(DUPLICATE_NAME_HINT).toMatch(/^A contact with this name already exists \(its id is in ids\)\./);
  });
});
