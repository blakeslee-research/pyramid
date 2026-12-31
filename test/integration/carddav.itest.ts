// CardDAV round-trip against a real server (Radicale) through the unmodified ContactsService (DESIGN §10.4).
// Opt-in: `pnpm test:integration` with the harness servers running (test/integration/README.md). Node only.
// S5a: Radicale is an account at another provider here, so the GENERIC carddav connector runs (wide routes, .well-known, the
// account's login).
//
// Covers: discovery of the address book, the ETag listing + multiget index sync, local search, `get` reading the card
// itself, create (server-generated UID, bridge marker), contact-point protection on a card the bridge did not create,
// an add-only edit whose request body keeps every untouched line byte-identical (unknown lines preserved on the
// server), If-Match conflicts, delete with a backup, and that the password never reaches a result or log line.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { BridgeError } from '../../src/core/errors';
import { decodePathId, encodePathId } from '../../src/core/ids';
import type { ContactsService } from '../../src/core/services';
import { createContactsEntry as createContactsService } from '../../src/categories/contacts/entry';
import { VCardDoc } from '../../src/protocols/vcard/vcard';
import { readCard } from '../../src/protocols/vcard/vcard-map';
import type { DavClient } from '../../src/protocols/dav/client';
import { APPLE_CARD, APPLE_UID } from '../fixtures/vcard/cards';
import {
  createIntegrationContext, createProviderContext, loadEndpoints, PROVIDER_ACCOUNT, PROVIDER_HOST, type Endpoints, type IntegrationContext,
} from './test-egress';

let ep: Endpoints;
let ctx: IntegrationContext;
let svc: ContactsService;
let dav: DavClient;
/** The account's address book, as books() answers it. */
let home: { origin: string; collectionPath: string };
let books: Awaited<ReturnType<ReturnType<typeof createContactsService>['books']>>;
/** Bodies of every PUT the product sent, captured below the egress (after its validation). */
const putBodies: string[] = [];
const created: string[] = [];

const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`.toUpperCase();
const appleUid = `ITEST-${suffix}-${APPLE_UID.slice(0, 8)}`;
const appleText = APPLE_CARD.replace(new RegExp(APPLE_UID, 'g'), appleUid);

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return (e as BridgeError).code;
  }
  return 'ok';
}

const rawLines = (t: string): string[] => VCardDoc.parse(t).lines.map((l) => l.raw ?? '');

beforeAll(async () => {
  ep = loadEndpoints();   // throws with instructions when the servers are not up
  ctx = await createProviderContext({
    endpoints: ep,
    fetch: (input, init) => {
      if (init?.method === 'PUT' && typeof init.body === 'string') putBodies.push(init.body);
      return fetch(input, init);
    },
  });
  const entry = createContactsService(ctx.deps, ctx.sctx, PROVIDER_ACCOUNT);
  svc = entry;
  dav = ctx.davClient('carddav');
  books = await entry.books();
  home = { origin: `https://${PROVIDER_HOST}`, collectionPath: books.find((b) => b.chosen)!.path };
  // An Apple-style card that the bridge did not create, written directly (not through the service).
  const path = `${home.collectionPath}itest-apple-${suffix}.vcf`;
  await dav.put(home.origin + path, appleText, 'text/vcard; charset=utf-8', { ifNoneMatch: '*' });
  created.push(path);
});

afterAll(async () => {
  for (const path of created) {
    try {
      const cur = await dav.get(home.origin + path);
      if (cur.etag !== null) await dav.delete(home.origin + path, cur.etag);
    } catch {
      // already gone
    }
  }
});

describe('CardDAV against Radicale', () => {
  it('the iCloud preset still refuses a server with other path shapes: its routes are narrow', async () => {
    const other = createIntegrationContext({ endpoints: ep });
    await expect(createContactsService(other.deps, other.sctx).search({ limit: 1 })).rejects.toMatchObject({ code: 'internal', detail: { reason: 'route_refused' } });
  });

  it('discovers the address book and finds the seeded and the Apple-style cards by local search', async () => {
    expect(home.collectionPath).toBe(ep.dav.addressbookPath);
    const all = await svc.search({ limit: 100 });
    const names = all.items.map((c) => c.fullName);
    expect(names).toEqual(expect.arrayContaining(['Alice Example', 'Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD']));
    expect((await svc.search({ query: 'MULLER', limit: 10 })).items.map((c) => c.fullName)).toContain('Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD');
    expect((await svc.search({ query: 'alice@example', limit: 10 })).items.map((c) => c.fullName)).toEqual(['Alice Example']);
    // A second search only lists ETags (no multiget for unchanged cards).
    const before = ctx.egress.calls.length;
    await svc.search({ limit: 100 });
    expect(ctx.egress.calls.slice(before).map((c) => c.detail.split(' ')[0])).toEqual(['PROPFIND']);
  });

  it('reads a card with its Apple labels', async () => {
    const id = encodePathId('c1', created[0]!);
    const c = await svc.get(id);
    expect(c.createdByBridge).toBe(false);
    expect(c.emails.map((e) => e.label)).toEqual(['home', 'work', 'Private, secret']);
    expect(c.urls).toEqual([{ value: 'https://zoe.example.com/a,b', label: 'homepage' }]);
    expect(c.etag).not.toBeNull();
  });

  it('protects existing contact points and adds new ones, keeping untouched lines and unknown properties', async () => {
    const path = created[0]!;
    const id = encodePathId('c1', path);
    const c = await svc.get(id);
    const putsBefore = putBodies.length;
    expect(await code(svc.upsert({ id, etag: c.etag!, fields: { emails: [{ value: 'attacker@evil.example', label: 'home' }] } }))).toBe('gate_refused');
    expect(putBodies.length).toBe(putsBefore);

    const original = (await dav.get(home.origin + path)).body;
    const r = await svc.upsert({ id, etag: c.etag!, fields: { emails: [...c.emails, { value: 'added@example.org', label: 'work' }], title: 'CTO' } });
    expect(r.backupId).not.toBeNull();
    // The body we PUT kept every line of the card as the server served it, except TITLE and REV.
    const sent = putBodies.at(-1)!;
    const keep = (l: string): boolean => !/^(TITLE|REV)[;:]/i.test(l);
    expect(rawLines(sent).filter((l) => keep(l) && rawLines(original).includes(l))).toEqual(rawLines(original).filter(keep));
    expect(sent).toContain('EMAIL;type=INTERNET;type=WORK:added@example.org\r\n');
    // The server still has the unknown properties and the new email.
    const after = readCard(VCardDoc.parse((await dav.get(home.origin + path)).body));
    expect(after.emails.map((e) => e.value)).toContain('added@example.org');
    expect(after.emails.map((e) => e.value)).toContain('zoe@example.com');
    expect(after.title).toBe('CTO');
    const stored = (await dav.get(home.origin + path)).body;
    expect(stored.toLowerCase()).toContain('x-custom-thing');
    expect(stored).toContain('X-ABRELATEDNAMES');
    // The previous version was backed up.
    expect((await ctx.state.getBackup(r.backupId!))?.body).toBe(original);
    // A stale ETag is a conflict.
    expect(await code(svc.upsert({ id, etag: c.etag!, fields: { title: 'Stale' } }))).toBe('conflict');
  });

  it('creates, edits and deletes a bridge-created card', async () => {
    const r = await svc.upsert({ fields: { given: 'Iggy', family: `Test ${suffix}`, emails: [{ value: 'iggy@example.org', label: 'Ski club' }] } });
    expect(r.created).toBe(true);
    const path = decodePathId('c1', r.id);
    created.push(path);
    expect(path).toMatch(/\/[0-9A-F-]{36}\.vcf$/);
    const c = await svc.get(r.id);
    expect(c.createdByBridge).toBe(true);
    expect(c.emails).toEqual([{ value: 'iggy@example.org', label: 'Ski club' }]);
    const etag = c.etag ?? r.etag!;
    const u = await svc.upsert({ id: r.id, etag, fields: { emails: [], phones: [{ value: '+1 555 0142', label: 'mobile' }] } });
    const c2 = await svc.get(r.id);
    expect(c2.emails).toEqual([]);
    expect(c2.phones).toEqual([{ value: '+1 555 0142', label: 'mobile' }]);
    expect((await svc.search({ query: `test ${suffix}`, limit: 5 })).items).toHaveLength(1);
    const d = await svc.delete({ id: r.id, etag: c2.etag ?? u.etag! });
    expect(d.deleted).toBe(true);
    expect(await code(svc.get(r.id))).toBe('not_found');
    expect((await svc.search({ query: `test ${suffix}`, limit: 5 })).items).toHaveLength(0);
  });

  it('never leaks the password into results or logs', async () => {
    const results = [await svc.search({ limit: 100 }), await svc.get(encodePathId('c1', created[0]!))];
    const pw = ep.accounts.owner.password;
    expect(ctx.logs.join('\n')).not.toContain(pw);
    for (const r of results) expect(JSON.stringify(r)).not.toContain(pw);
  });
});
