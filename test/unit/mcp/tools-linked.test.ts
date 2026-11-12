// One funnel for every mail account (DESIGN §14.6): the mail read tools take an optional `account`, message ids and
// cursors carry theirs, work accounts are read-only, and a disabled account is refused before any service call.
import { afterEach, describe, expect, it } from 'vitest';
import { encodeCursor, encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import { FAKE_IDS } from '../../fakes/fake-services';
import { GMAIL_ADDRESS, LINKED_ENV, M365_ADDRESS } from '../../fakes/fake-linked';
import { callTool, enveloped, errorOf, expectNoCanary, harness, listTools, resetSeam, textOf } from './helpers';

afterEach(resetSeam);

const MO = encodeM365MessageId('AAMkAGI2THVSAAA=');
const MG = encodeGmailMessageId('18c2f0a1b2c3d4e5');
const READ_TOOLS = ['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment'];
const ICLOUD_MAIL_OFF = { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' };

describe('listing', () => {
  it('with every account on: the same four read tools, describing the accounts, with an account parameter', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    const tools = await listTools(h);
    const names = tools.map((t) => t.name);
    for (const n of READ_TOOLS) expect(names.filter((x) => x === n)).toHaveLength(1);
    const search = tools.find((t) => t.name === 'mail_search')!;
    expect(search.description).toContain('icloud (personal iCloud Mail), m365 (work Microsoft 365, read-only), gmail (work Gmail, read-only)');
    expect(search.inputSchema.properties.account.enum).toEqual(['icloud', 'm365', 'gmail']);
    expect(tools.find((t) => t.name === 'mail_list_folders')!.inputSchema.properties.account).toBeDefined();
    // The work accounts add no write tool.
    expect(names.filter((n) => n.startsWith('mail_')).sort()).toEqual([...READ_TOOLS, 'mail_draft', 'mail_send', 'mail_update'].sort());
  });

  it('only a work account on: the read tools are listed (defaulting to it), the iCloud write tools are not', async () => {
    const h = harness({ env: { ...LINKED_ENV, ...ICLOUD_MAIL_OFF, CAP_GMAIL_MAIL_READ: 'false' } });
    const tools = await listTools(h);
    expect(tools.map((t) => t.name).filter((n) => n.startsWith('mail_')).sort()).toEqual([...READ_TOOLS].sort());
    expect(tools.find((t) => t.name === 'mail_search')!.description).toContain('account defaults to m365');
  });

  it('no mail account on: no mail tool at all', async () => {
    const h = harness({ env: { ...ICLOUD_MAIL_OFF } });
    expect((await listTools(h)).map((t) => t.name).filter((n) => n.startsWith('mail_'))).toEqual([]);
  });
});

describe('routing', () => {
  it('account selects the service; the query reaches it without the account field; the result names the account', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    const { result } = enveloped(await callTool(h, 'mail_search', { account: 'm365', subject: 'numbers' }));
    expect(result.account).toBe('m365');
    expect(h.fake.callsTo('m365', 'search')[0]!.args).toEqual([{ folder: 'inbox', subject: 'numbers', limit: 20, includeSnippets: true }]);
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(0);
    const folders = enveloped(await callTool(h, 'mail_list_folders', { account: 'gmail' })).result;
    expect(folders.account).toBe('gmail');
    expect(h.fake.callsTo('gmail', 'listFolders')).toHaveLength(1);
    expectNoCanary(h);
  });

  it('without an account: iCloud first (unchanged behaviour for existing agents)', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(enveloped(await callTool(h, 'mail_search', {})).result.account).toBe('icloud');
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(1);
  });

  it('mail_get and mail_get_attachment route by the id', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(enveloped(await callTool(h, 'mail_get', { id: MO })).result.account).toBe('m365');
    expect(enveloped(await callTool(h, 'mail_get', { id: MG })).result.account).toBe('gmail');
    expect(enveloped(await callTool(h, 'mail_get', { id: FAKE_IDS.message })).result.account).toBe('icloud');
    expect(h.fake.callsTo('m365', 'get')[0]!.args[0]).toBe(MO);
    expect(h.fake.callsTo('gmail', 'get')[0]!.args[0]).toBe(MG);
    await callTool(h, 'mail_get_attachment', { id: MG, index: 1 });
    expect(h.fake.callsTo('gmail', 'getAttachment')[0]!.args.slice(0, 2)).toEqual([MG, 1]);
  });

  it('a cursor routes to its account; an explicit account that disagrees with it is an invalid cursor', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    const cursor = encodeCursor({ k: 'gmail', q: '0123456789abcdef', f: 'INBOX', t: '12345' });
    await callTool(h, 'mail_search', { cursor });
    expect(h.fake.callsTo('gmail', 'search')).toHaveLength(1);
    expect(errorOf(await callTool(h, 'mail_search', { account: 'm365', cursor }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'mail_search', { cursor: encodeCursor({ k: 'cal', q: '0123456789abcdef', o: 0 }) }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(h.fake.callsTo('m365', 'search')).toHaveLength(0);
  });

  it('a disabled account is refused before any service call, by name or by id', async () => {
    const h = harness({ env: { ...LINKED_ENV, CAP_GMAIL_MAIL_READ: 'false' } });
    expect(errorOf(await callTool(h, 'mail_search', { account: 'gmail' }))).toMatchObject({ code: 'disabled', reason: 'gmail_disabled' });
    expect(errorOf(await callTool(h, 'mail_get', { id: MG })).code).toBe('disabled');
    const i = harness({ env: { ...LINKED_ENV, ...ICLOUD_MAIL_OFF } });
    expect(errorOf(await callTool(i, 'mail_get', { id: FAKE_IDS.message })).code).toBe('disabled');
    expect(h.fake.calls.length + i.fake.calls.length).toBe(0);
  });

  it('rejects unknown accounts and ids', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_search', { account: 'exchange' }))).toMatchObject({ code: 'invalid_input', field: 'account' });
    expect(errorOf(await callTool(h, 'mail_get', { id: 'mz1.abcdefgh' }))).toMatchObject({ code: 'invalid_input', field: 'id' });
    expect(h.fake.calls).toHaveLength(0);
  });

  it('work accounts are read-only: the write tools refuse their ids', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    expect(errorOf(await callTool(h, 'mail_update', { ids: [MO], markRead: true })).code).toBe('invalid_input');
    expect(errorOf(await callTool(h, 'mail_draft', { to: ['owner@icloud.com'], subject: 's', body: 'b', replyToId: MG })).code).toBe('invalid_input');
    expect(errorOf(await callTool(h, 'mail_send', { subject: 's', body: 'b', forwardId: MO, to: ['owner@icloud.com'] })).code).toBe('invalid_input');
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('account_info', () => {
  it('lists the mail accounts with their access and link status (a state read only)', async () => {
    const h = harness({ env: { ...LINKED_ENV } });
    await h.state.linkPut('m365', 'microsoft', M365_ADDRESS, `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`, ['mail.read']);
    const result = JSON.parse(textOf(await callTool(h, 'account_info', {}))).result;
    expect(result.mailAccounts).toEqual([
      { account: 'icloud', address: 'owner@icloud.com', access: 'read-write' },
      { account: 'm365', address: M365_ADDRESS, access: 'read-only', linked: true, linkedAt: expect.any(String) },
      { account: 'gmail', address: GMAIL_ADDRESS, access: 'read-only', linked: false, linkedAt: null },
    ]);
    expect(result.capabilities['m365.mail.read']).toBe(true);
    expect(JSON.stringify(result)).not.toContain('BBBBBBBB');
    expect(h.egressCalls).toEqual([]);
  });
});
