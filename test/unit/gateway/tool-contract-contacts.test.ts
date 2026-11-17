// The contacts rows (17 to 20) of the caller-visible contract of D6b (plan §2): arguments, result keys and their order, errors.
// Driven through the real handler over the fake ContactsService (test/unit/mcp/helpers.ts harness); the fake service is asked
// with TODAY's first-format ids, which the tool layer translates at the boundary. Also here, D6b's small fixes of the contacts
// side, each with its own trigger:
//   D-FIX-BDAY    a birthday without a year is `--MM-DD`, never `1604-MM-DD`;
//   D-FIX-MARKER  a created card carries `X-PYRAMID-CREATED:1` (the SEC-113 writer test: it is read back as bridge-created and
//                 is edited by the bridge-created rules; a card with the old marker stays bridge-created);
//   D-FIX-QUOTA   update and delete charge the contacts quota AFTER the etag comparison; a wildcard etag is refused before any
//                 quota and before any request.
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodePathId } from '../../../src/core/ids';
import { createContactsEntry } from '../../../src/categories/contacts/entry';
import { encodeGlobalId } from '../../../src/gateway/ids';
import { VCardDoc } from '../../../src/protocols/vcard/vcard';
import { applyFields, isBridgeCreated, newCardText, PYRAMID_MARKER, readCard, validateFields } from '../../../src/protocols/vcard/vcard-map';
import { FakeDav } from '../../fakes/fake-dav';
import { FAKE_IDS, fakeContact, fakeContactSummary } from '../../fakes/fake-services';
import { createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { BRIDGE_CARD, simpleCard } from '../../fixtures/vcard/cards';
import { callTool, enveloped, errorOf, harness, listTools, resetSeam } from '../mcp/helpers';

afterEach(resetSeam);

const C = encodeGlobalId('contact', 'icloud', FAKE_IDS.contact);
const ACCT = { account: 'icloud' } as const;
const FANOUT_KEYS = ['items', 'sources', 'partial', 'nextCursor'];

describe('row 17: contacts_search', () => {
  it('arguments: query, limit, accounts, tags, a p2 cursor; a read tool refuses `account` (Δ4); a legacy cursor is stale_id', async () => {
    const h = harness();
    enveloped(await callTool(h, 'contacts_search', { query: 'ada', limit: 10, accounts: ['icloud'] }));
    expect(h.fake.callsTo('contacts', 'search')[0]!.args).toEqual([{ query: 'ada', limit: 10 }]);
    expect(errorOf(await callTool(h, 'contacts_search', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
    expect(errorOf(await callTool(h, 'contacts_search', { accounts: ['nobody'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
    expect(errorOf(await callTool(h, 'contacts_search', { cursor: 'p1.AAAA' }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'cursor' });
    expect(errorOf(await callTool(h, 'contacts_search', { cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA' }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'contacts_search', { limit: 101 }))).toMatchObject({ code: 'invalid_input', field: 'limit' });
  });

  it('result: FanoutResult; each item has id (c2), then account and tags, then today\'s keys', async () => {
    const h = harness();
    const { result } = enveloped(await callTool(h, 'contacts_search', {}));
    expect(Object.keys(result)).toEqual(FANOUT_KEYS);
    expect(Object.keys(result.items[0])).toEqual(['id', 'account', 'tags', 'fullName', 'organization', 'emails', 'phones']);
    expect(result.items[0]).toMatchObject({ id: C, account: 'icloud' });
    expect(result.sources[0]).toMatchObject({ account: 'icloud', label: 'iCloud', status: 'ok', returned: 1, more: false });
    expect(result.nextCursor).toBeNull();
  });

  it('paging: a page with more gives a p2 handle bound to the arguments; the next page resumes from the account\'s own cursor', async () => {
    const h = harness();
    h.fake.contacts.impl.search = async (q) => ({ items: [fakeContactSummary()], nextCursor: q.cursor === undefined ? 'p1.next-position' : null });
    const first = enveloped(await callTool(h, 'contacts_search', { limit: 1 })).result;
    expect(first.nextCursor).toMatch(/^p2\.[A-Za-z0-9_-]{22}$/);
    enveloped(await callTool(h, 'contacts_search', { limit: 1, cursor: first.nextCursor }));
    expect(h.fake.callsTo('contacts', 'search')[1]!.args[0]).toMatchObject({ cursor: 'p1.next-position', limit: 1 });
    expect(errorOf(await callTool(h, 'contacts_search', { query: 'other', limit: 1, cursor: first.nextCursor }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
  });

  it('errors: the only source failing returns its error unchanged', async () => {
    const h = harness();
    h.fake.contacts.impl.search = async () => { throw new BridgeError('not_found', { reason: 'addressbook_missing' }); };
    expect(errorOf(await callTool(h, 'contacts_search', {}))).toMatchObject({ code: 'not_found', reason: 'addressbook_missing' });
  });
});

describe('row 18: contacts_get', () => {
  it('arguments: id is c2; a legacy id is stale_id before anything else is checked', async () => {
    const h = harness();
    enveloped(await callTool(h, 'contacts_get', { id: C }));
    expect(h.fake.callsTo('contacts', 'get')[0]!.args).toEqual([FAKE_IDS.contact]);
    expect(errorOf(await callTool(h, 'contacts_get', { id: FAKE_IDS.contact, bogus: 1 }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'id' });
    expect(errorOf(await callTool(h, 'contacts_get', { id: C, account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
  });

  it('result: id (c2), then account and tags, then today\'s keys; a birthday without a year is --MM-DD', async () => {
    const h = harness();
    h.fake.contacts.impl.get = async (id) => fakeContact({ id, birthday: '--03-05' });
    const { result } = enveloped(await callTool(h, 'contacts_get', { id: C }));
    expect(Object.keys(result).slice(0, 4)).toEqual(['id', 'account', 'tags', 'etag']);
    expect(result).toMatchObject({ id: C, account: 'icloud', birthday: '--03-05' });
  });
});

describe('rows 19 and 20: contacts_upsert and contacts_delete', () => {
  it('arguments: `account` is required (Δ5) and must be a visible account; id is a c2 of it; etag 1 to 512', async () => {
    const h = harness();
    const calls: [string, Record<string, unknown>][] = [
      ['contacts_upsert', { fields: { fullName: 'A' } }],
      ['contacts_upsert', { id: C, etag: '"c1"', fields: { title: 'x' } }],
      ['contacts_delete', { id: C, etag: '"c1"' }],
    ];
    for (const [tool, a] of calls) {
      expect(errorOf(await callTool(h, tool, a)), tool).toMatchObject({ code: 'invalid_input', field: 'account' });
      expect(errorOf(await callTool(h, tool, { ...a, account: 'nobody' })), tool).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_account' });
    }
    expect(errorOf(await callTool(h, 'contacts_delete', { ...ACCT, id: FAKE_IDS.contact, etag: '"c1"' }))).toMatchObject({ code: 'stale_id', reason: 'legacy_format', field: 'id' });
    expect(errorOf(await callTool(h, 'contacts_delete', { ...ACCT, id: C, etag: 'x'.repeat(513) }))).toMatchObject({ code: 'invalid_input', field: 'etag' });
    expect(h.fake.calls).toHaveLength(0);
    enveloped(await callTool(h, 'contacts_delete', { ...ACCT, id: C, etag: 'x'.repeat(512) }));
    enveloped(await callTool(h, 'contacts_upsert', { ...ACCT, id: C, etag: 'x'.repeat(512), fields: { title: 'x' } }));
  });

  it('results: upsert is id (c2), account, then etag, created, backupId, outcome; delete is account first (no `id`)', async () => {
    const h = harness();
    const created = enveloped(await callTool(h, 'contacts_upsert', { ...ACCT, fields: { fullName: 'Grace Hopper' } })).result;
    const updated = enveloped(await callTool(h, 'contacts_upsert', { ...ACCT, id: C, etag: '"c1"', fields: { title: null } })).result;
    const deleted = enveloped(await callTool(h, 'contacts_delete', { ...ACCT, id: C, etag: '"c1"' })).result;
    expect(Object.keys(created)).toEqual(['id', 'account', 'etag', 'created', 'backupId', 'outcome']);
    expect(Object.keys(updated)).toEqual(['id', 'account', 'etag', 'created', 'backupId', 'outcome']);
    expect(Object.keys(deleted)).toEqual(['account', 'deleted', 'backupId', 'outcome']);
    expect(created).toMatchObject({ id: C, account: 'icloud', created: true, outcome: 'Created in iCloud.' });
    expect(updated.outcome).toMatch(/^Updated in iCloud\./);
    expect(deleted).toMatchObject({ account: 'icloud', deleted: true, outcome: 'Deleted from iCloud. A backup is kept for the owner for 30 days.' });
  });

  it('errors from the entry pass unchanged', async () => {
    const h = harness();
    for (const err of [new BridgeError('conflict'), new BridgeError('gate_refused', { reason: 'contact_point_protected', field: 'emails' }), new BridgeError('daily_cap_reached', { limit: 5 })]) {
      h.fake.contacts.impl.delete = async () => { throw err; };
      expect(errorOf(await callTool(h, 'contacts_delete', { ...ACCT, id: C, etag: '"c1"' }))).toMatchObject({ code: err.code, ...err.detail });
    }
  });
});

describe('descriptions (SEC-82): static, never naming an account, a label or a tag; the etag hints are there', () => {
  it('every contacts tool avoids the account names; upsert and delete carry the etag hint and say to call accounts_list', async () => {
    const h = harness();
    const tools = (await listTools(h)).filter((t) => t.name.startsWith('contacts_'));
    expect(tools.map((t) => t.name)).toEqual(['contacts_search', 'contacts_get', 'contacts_upsert', 'contacts_delete']);
    for (const t of tools) expect(t.description, t.name).not.toMatch(/icloud/i);
    expect(tools.find((t) => t.name === 'contacts_search')!.description).toContain('accounts_list');
    expect(tools.find((t) => t.name === 'contacts_upsert')!.description).toContain('accounts_list');
    for (const n of ['contacts_upsert', 'contacts_delete']) expect(tools.find((t) => t.name === n)!.description, n).toMatch(/etag from the latest contacts_get/);
  });
});

describe('D-FIX-BDAY: a birthday without a year is --MM-DD', () => {
  const bday = (line: string): string | null => readCard(VCardDoc.parse(`BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\n${line}\r\nEND:VCARD\r\n`)).birthday;

  it('trigger: BDAY of the sentinel year 1604 with NO X-APPLE-OMIT-YEAR parameter (it read 1604-03-05)', () => {
    expect(bday('BDAY:1604-03-05')).toBe('--03-05');
    expect(bday('BDAY;value=date:16040305')).toBe('--03-05');
    expect(bday('BDAY:1604-03-05T00:00:00Z')).toBe('--03-05');
  });

  it('unchanged: the parameter form, a real year, and the year-less forms', () => {
    expect(bday('BDAY;X-APPLE-OMIT-YEAR=1604:1604-03-05')).toBe('--03-05');
    expect(bday('BDAY:1990-03-05')).toBe('1990-03-05');
    expect(bday('BDAY:--03-05')).toBe('--03-05');
  });
});

describe('D-FIX-MARKER (SEC-113 writer test): a created card carries X-PYRAMID-CREATED:1', () => {
  const NOW = Date.UTC(2026, 10, 17, 9, 0, 0);
  const UID = '0F1E2D3C-4B5A-4978-8796-A5B4C3D2E1F0';

  it('newCardText writes the gateway marker only, and it reads back as bridge-created', () => {
    const text = newCardText(validateFields({ fullName: 'New Person', emails: [{ value: 'n@example.com', label: null }] }), UID, NOW);
    expect(text).toContain(`\r\n${PYRAMID_MARKER}:1\r\n`);
    expect(text).not.toContain('X-ICLOUD-MCP-BRIDGE');
    expect(isBridgeCreated(VCardDoc.parse(text))).toBe(true);
    expect(readCard(VCardDoc.parse(text)).createdByBridge).toBe(true);
  });

  it('such a card is edited by the bridge-created rules (plain replace of contact points, a rename), and keeps its marker', () => {
    const doc = VCardDoc.parse(newCardText(validateFields({ fullName: 'New Person', emails: [{ value: 'n@example.com', label: null }] }), UID, NOW));
    applyFields(doc, validateFields({ fullName: 'Renamed Person', emails: [{ value: 'other@example.com', label: null }] }), NOW);
    const out = doc.toString();
    expect(readCard(VCardDoc.parse(out)).emails).toEqual([{ value: 'other@example.com', label: null }]);
    expect(readCard(VCardDoc.parse(out)).fn).toBe('Renamed Person');
    expect(out).toContain(`${PYRAMID_MARKER}:1`);
  });

  it('a card with the OLD marker is still bridge-created (recognised forever)', () => {
    expect(isBridgeCreated(VCardDoc.parse(BRIDGE_CARD))).toBe(true);
  });
});

describe('D-FIX-QUOTA: the contacts quota is charged after the etag comparison; a wildcard etag never reaches it', () => {
  const BOOK = '/123/carddavhome/card/';
  const P1 = `${BOOK}P1.vcf`;

  function world(env: Record<string, string> = {}) {
    const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
    const etag = dav.putResource(P1, simpleCard({ uid: 'P1', fn: 'Åsa Lindqvist', given: 'Åsa', family: 'Lindqvist', org: 'Nordic AB', emails: ['asa@nordic.example'], phones: [] }));
    const t = createTestDeps({ dav, env });
    return { dav, t, etag, svc: createContactsEntry(t.deps, t.sctx) };
  }
  const id = encodePathId('c1', P1);
  const used = (w: ReturnType<typeof world>): number => w.t.state.quotaUsed('contact-writes', 'utc-day');

  it('trigger (conflict): a stale etag costs nothing (it cost one contact write and one request pair before)', async () => {
    const w = world();
    await expect(w.svc.upsert({ id, etag: '"stale"', fields: { title: 'x' } })).rejects.toMatchObject({ code: 'conflict' });
    await expect(w.svc.delete({ id, etag: '"stale"' })).rejects.toMatchObject({ code: 'conflict' });
    expect(used(w)).toBe(0);
    expect(w.t.state.quotaUsed('deletes', 'utc-day')).toBe(0);
    expect(w.dav.requestsFor('PUT')).toHaveLength(0);
    expect(w.dav.requestsFor('DELETE')).toHaveLength(0);
  });

  it('a matching etag charges the quota once (update) and the delete charges both, after the comparison', async () => {
    const w = world();
    const r = await w.svc.upsert({ id, etag: w.etag, fields: { title: 'x' } });
    expect(used(w)).toBe(1);
    await w.svc.delete({ id, etag: r.etag! });
    expect(used(w)).toBe(2);
    expect(w.t.state.quotaUsed('deletes', 'utc-day')).toBe(1);
  });

  it('a spent cap still refuses an update with a matching etag, after the read and before the backup and the write', async () => {
    const w = world({ LIMIT_CONTACT_WRITES_PER_DAY: '1' });
    await w.svc.upsert({ fields: { fullName: 'One' } });
    await expect(w.svc.upsert({ id, etag: w.etag, fields: { title: 'x' } })).rejects.toMatchObject({ code: 'daily_cap_reached', detail: { limit: 1 } });
    expect(w.t.state.backups).toHaveLength(0);
    expect(w.dav.requestsFor('PUT', P1)).toHaveLength(0);
  });

  it('trigger (wildcard): `*` (also with spaces) is refused as invalid_input{etag} before any quota and before any request', async () => {
    const w = world();
    for (const etag of ['*', ' * ', '*\t']) {
      await expect(w.svc.upsert({ id, etag, fields: { title: 'x' } }), etag).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'etag' } });
      await expect(w.svc.delete({ id, etag }), etag).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'etag' } });
    }
    expect(used(w)).toBe(0);
    expect(w.t.egressCalls).toHaveLength(0);
  });

  it('an etag of 512 characters is accepted by the entry and 513 is not (was 256)', async () => {
    const w = world();
    await expect(w.svc.delete({ id, etag: 'x'.repeat(513) })).rejects.toMatchObject({ code: 'invalid_input', detail: { field: 'etag' } });
    await expect(w.svc.delete({ id, etag: 'x'.repeat(512) })).rejects.toMatchObject({ code: 'conflict' });
  });
});
