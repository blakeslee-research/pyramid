// One funnel for every mail account (DESIGN §14.6), on the D6b stage-2 contract (plan §2): the mail read tools take the
// selectors `accounts` / `tags` and search every account you can use, message ids carry their account (`m2.<account>.…`), work
// accounts are read-only, and a disabled account is refused before any service call.
//
// WHAT CHANGED against the stage-1 file (rewritten around the new surface; every behaviour that still exists is still tested):
//  - the `account` parameter of the read tools and its enum are gone (Δ4: `account` on a read tool is invalid_input{unknown_field});
//    `accounts` / `tags` replace it, never as an enum (SEC-82), and the tool descriptions name no account;
//  - no `account defaults to …`, no "iCloud first" default: with no selector the read tools fan out over every account, and a
//    result item says which account it came from (`account`, `tags`; `sources` lists every account asked);
//  - ids and cursors: second-format ids route by their account segment; a first-format id is stale_id (Δ1); a cursor is a `p2.`
//    handle (the cursor's own account no longer decides anything: the handle binds the account set);
//  - a disabled or unknown account: `unknown_account` / `no_matching_accounts` (identical for unknown and invisible, SEC-81),
//    no longer `disabled{gmail_disabled}`; a read-only account in a write: `disabled`;
//  - the work accounts' search envelopes report `answered: null` and `sizeBytes: null` where the provider cannot tell (D§9.9), and
//    carry `received`; their folder ids are `f2.m365.…` / `f2.gmail.…`;
//  - `account_info` is B's (tools-account.test.ts); only its mail accounts' presence is checked here.
import { afterEach, describe, expect, it } from 'vitest';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import { encodeGlobalId, translateStoredV1 } from '../../../src/gateway/ids';
import { FAKE_IDS, fakeEnvelope } from '../../fakes/fake-services';
import { GMAIL_ADDRESS, LINKED_ENV, M365_ADDRESS } from '../../fakes/fake-linked';
import { callTool, enveloped, errorOf, expectNoCanary, harness, listTools, resetSeam, textOf } from './helpers';

afterEach(resetSeam);

const MO = encodeM365MessageId('AAMkAGI2THVSAAA=');
const MG = encodeGmailMessageId('18c2f0a1b2c3d4e5');
const MO2 = encodeGlobalId('message', 'm365', MO);
const MG2 = encodeGlobalId('message', 'gmail', MG);
const MSG = translateStoredV1(FAKE_IDS.message);
const READ_TOOLS = ['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment'];
const ICLOUD_MAIL_OFF = { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' };
const accountsOf = (items: { account: string }[]): string[] => items.map((i) => i.account);

/** The fake services answer iCloud-format ids by default; a work account's items carry its own first-format ids (an iCloud
 *  id from the m365 entry is an internal error at encoding, as it should be). */
function workIds(h: ReturnType<typeof harness>): void {
  h.fake.m365.impl.search = async () => ({ items: [{ ...fakeEnvelope(), id: MO }] as never, nextCursor: null });
  h.fake.gmail.impl.search = async () => ({ items: [{ ...fakeEnvelope(), id: MG }] as never, nextCursor: null });
  // Folders as the entries list them now (an `id` = the container's local; the stage-1 fake's default has none).
  const inbox = (local: string) => [{ id: local, name: 'Inbox', path: ['Inbox'], kind: 'folder', role: 'inbox', messages: 1, unseen: 0 }] as never;
  h.fake.mail.impl.listFolders = async () => inbox('INBOX');
  h.fake.m365.impl.listFolders = async () => inbox('AAMkInbox');
  h.fake.gmail.impl.listFolders = async () => inbox('INBOX');
}

describe('listing', () => {
  it('with every account on: the same four read tools with the selectors (never an enum), and no description names an account', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    const tools = await listTools(h);
    const names = tools.map((t) => t.name);
    for (const n of READ_TOOLS) expect(names.filter((x) => x === n)).toHaveLength(1);
    const search = tools.find((t) => t.name === 'mail_search')!;
    expect(search.inputSchema.properties.accounts).toMatchObject({ type: 'array' });
    expect(search.inputSchema.properties.tags).toMatchObject({ type: 'array' });
    expect(search.inputSchema.properties.account).toBeUndefined();
    expect(JSON.stringify(search.inputSchema)).not.toMatch(/"enum"/);
    expect(tools.find((t) => t.name === 'mail_list_folders')!.inputSchema.properties.accounts).toBeDefined();
    for (const n of READ_TOOLS) expect(tools.find((t) => t.name === n)!.description, n).not.toMatch(/\b(?:icloud|m365|gmail)\b|work (?:Microsoft|Gmail)/i);
    expect(search.description).toContain('accounts_list');
    // The work accounts add no write tool.
    expect(names.filter((n) => n.startsWith('mail_')).sort()).toEqual([...READ_TOOLS, 'mail_draft', 'mail_send', 'mail_update'].sort());
  });

  it('the published mail tools are the same with and without the work accounts (SEC-82)', async () => {
    const without = (await listTools(harness())).filter((t) => t.name.startsWith('mail_'));
    const withLinked = (await listTools(harness({ env: { ...LINKED_ENV } }))).filter((t) => t.name.startsWith('mail_'));
    expect(withLinked).toEqual(without);
  });

  it('only a work account on: the read tools are listed, the iCloud write tools are not', async () => {
    const h = harness({ env: { ...LINKED_ENV, ...ICLOUD_MAIL_OFF, CAP_GMAIL_MAIL_READ: 'false' } });
    const tools = await listTools(h);
    expect(tools.map((t) => t.name).filter((n) => n.startsWith('mail_')).sort()).toEqual([...READ_TOOLS].sort());
  });

  it('no mail account on: no mail tool at all', async () => {
    const h = harness({ env: { ...ICLOUD_MAIL_OFF } });
    expect((await listTools(h)).map((t) => t.name).filter((n) => n.startsWith('mail_'))).toEqual([]);
  });
});

describe('routing', () => {
  it('accounts selects the services; the query reaches each without the selector; every item and source names its account', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    workIds(h);
    const { result } = enveloped(await callTool(h, 'mail_search', { accounts: ['m365'], subject: 'numbers' }));
    expect(h.fake.callsTo('m365', 'search')[0]!.args).toEqual([{ folder: 'inbox', folderRef: { role: 'inbox' }, subject: 'numbers', limit: 20, includeSnippets: true }]);
    expect(accountsOf(result.items)).toEqual(['m365']);
    expect(result.sources).toMatchObject([{ account: 'm365', status: 'ok' }]);
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(0);
    const folders = enveloped(await callTool(h, 'mail_list_folders', { accounts: ['gmail'] })).result;
    expect(folders.sources).toMatchObject([{ account: 'gmail', status: 'ok' }]);
    expect(h.fake.callsTo('gmail', 'listFolders')).toHaveLength(1);
    expectNoCanary(h);
  });

  it('without a selector the read tools search every account (listing and search), one source each, in target order', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    // The services of the tool layer's own searches carry the server's received time (the merge key).
    workIds(h);
    let n = 0;
    for (const g of ['mail', 'm365', 'gmail'] as const) {
      const id = g === 'mail' ? FAKE_IDS.message : g === 'm365' ? MO : MG;
      h.fake[g].impl.search = async () => ({ items: [{ ...fakeEnvelope(), id, received: `2026-11-10T0${++n}:00:00.000Z` }] as never, nextCursor: null });
    }
    const { result } = enveloped(await callTool(h, 'mail_search', {}));
    expect(result.sources.map((s: { account: string }) => s.account)).toEqual(['icloud', 'm365', 'gmail']);
    expect(accountsOf(result.items).sort()).toEqual(['gmail', 'icloud', 'm365']);
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(1);
    expect(h.fake.callsTo('m365', 'search')).toHaveLength(1);
    expect(h.fake.callsTo('gmail', 'search')).toHaveLength(1);
    const folders = enveloped(await callTool(h, 'mail_list_folders', {})).result;
    expect(folders.sources).toHaveLength(3);
  });

  it('the work accounts\' search envelopes: received merges the accounts newest first; answered and sizeBytes are null where unknown', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    const at = (received: string, id: string = FAKE_IDS.message) => ({ ...fakeEnvelope(), id, received });
    h.fake.mail.impl.search = async () => ({ items: [at('2026-11-10T09:00:00.000Z')] as never, nextCursor: null });
    h.fake.m365.impl.search = async () => ({ items: [{ ...at('2026-11-10T12:00:00.000Z', MO), flags: { seen: true, flagged: false, answered: null, draft: false }, sizeBytes: null }] as never, nextCursor: null });
    h.fake.gmail.impl.search = async () => ({ items: [at('2026-11-10T10:00:00.000Z', MG)] as never, nextCursor: null });
    const { result } = enveloped(await callTool(h, 'mail_search', {}));
    expect(accountsOf(result.items)).toEqual(['m365', 'gmail', 'icloud']);
    expect(result.items[0]).toMatchObject({ received: '2026-11-10T12:00:00.000Z', sizeBytes: null, flags: { answered: null } });
  });

  it('tags narrow the accounts like accounts does; an unknown tag matches nothing', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_search', { tags: ['no-such-tag'] }))).toMatchObject({ code: 'invalid_input', reason: 'no_matching_accounts' });
    expect(h.fake.calls).toHaveLength(0);
  });

  it('mail_get and mail_get_attachment route by the id\'s account, with the first-format id inside', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(enveloped(await callTool(h, 'mail_get', { id: MO2 })).result.account).toBe('m365');
    expect(enveloped(await callTool(h, 'mail_get', { id: MG2 })).result.account).toBe('gmail');
    expect(enveloped(await callTool(h, 'mail_get', { id: MSG })).result.account).toBe('icloud');
    expect(h.fake.callsTo('m365', 'get')[0]!.args[0]).toBe(MO);
    expect(h.fake.callsTo('gmail', 'get')[0]!.args[0]).toBe(MG);
    await callTool(h, 'mail_get_attachment', { id: MG2, index: 1 });
    expect(h.fake.callsTo('gmail', 'getAttachment')[0]!.args.slice(0, 2)).toEqual([MG, 1]);
  });

  it('a first-format id or cursor is stale_id, and `account` on a read tool is refused with a pointer to accounts; no service is reached', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_get', { id: MO }))).toMatchObject({ code: 'stale_id', field: 'id', reason: 'legacy_format' });
    expect(errorOf(await callTool(h, 'mail_get', { id: MG }))).toMatchObject({ code: 'stale_id', field: 'id', reason: 'legacy_format' });
    expect(errorOf(await callTool(h, 'mail_search', { account: 'm365' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
    expect(h.fake.calls).toHaveLength(0);
  });

  it('a disabled or unknown account is refused before any service call (an account with its read op off is visible: plan §2)', async () => {
    // An account the grant sees whose read op is off, when NAMED, answers as a by-id call does (disabled{op_disabled}); when
    // it is only filtered out (no selector, tags) nothing is left: no_matching_accounts. Only an unknown or INVISIBLE account
    // is unknown_account (SEC-81: scope-matrix.test.ts).
    const h = harness({ env: { ...LINKED_ENV, CAP_GMAIL_MAIL_READ: 'false' } });
    const off = errorOf(await callTool(h, 'mail_search', { accounts: ['gmail'] }));
    const unknown = errorOf(await callTool(h, 'mail_search', { accounts: ['exchange'] }));
    expect(off).toMatchObject({ code: 'disabled', reason: 'op_disabled' });
    expect(unknown).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
    expect(errorOf(await callTool(h, 'mail_get', { id: MG2 }))).toMatchObject({ code: 'disabled', reason: 'op_disabled' });
    const i = harness({ env: { ...LINKED_ENV, ...ICLOUD_MAIL_OFF } });
    expect(errorOf(await callTool(i, 'mail_get', { id: MSG }))).toMatchObject({ code: 'disabled', reason: 'op_disabled' });
    expect(h.fake.calls.length + i.fake.calls.length).toBe(0);
  });

  it('rejects malformed accounts and ids', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_search', { accounts: ['Exchange!'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts.0' });
    expect(errorOf(await callTool(h, 'mail_get', { id: 'mz1.abcdefgh' }))).toMatchObject({ code: 'invalid_input', field: 'id' });
    expect(h.fake.calls).toHaveLength(0);
  });

  it('work accounts are read-only: a write that names one is disabled, and the write tools refuse their ids as another account\'s', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_update', { account: 'm365', ids: [MO2], markRead: true })).code).toBe('disabled');
    expect(errorOf(await callTool(h, 'mail_update', { account: 'icloud', ids: [MO2], markRead: true }))).toMatchObject({ code: 'invalid_input', reason: 'cross_account_reference' });
    expect(errorOf(await callTool(h, 'mail_draft', { account: 'icloud', to: ['owner@icloud.com'], subject: 's', body: 'b', replyToId: MG2 }))).toMatchObject({ reason: 'cross_account_reference' });
    expect(errorOf(await callTool(h, 'mail_send', { account: 'icloud', subject: 's', body: 'b', forwardId: MO2, to: ['owner@icloud.com'] }))).toMatchObject({ reason: 'cross_account_reference' });
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('account_info', () => {
  it('lists the mail accounts (a state read only); the first-format fields are gone', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    await h.state.linkPut('m365', 'microsoft', M365_ADDRESS, `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`, ['mail.read']);
    const result = JSON.parse(textOf(await callTool(h, 'account_info', {}))).result;
    expect(result.accounts).toEqual(expect.arrayContaining([
      expect.objectContaining({ account: 'icloud', address: 'owner@icloud.com' }),
      expect.objectContaining({ account: 'm365', address: M365_ADDRESS }),
      expect.objectContaining({ account: 'gmail', address: GMAIL_ADDRESS }),
    ]));
    expect(result.mailAccounts).toBeUndefined();
    expect(result.capabilities).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain('BBBBBBBB');
    expect(h.egressCalls).toEqual([]);
  });
});
