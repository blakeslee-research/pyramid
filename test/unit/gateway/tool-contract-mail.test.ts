// The mail rows of the D6b contract (plan §2, rows 3-9): per tool the published arguments, the result keys in order, and the
// errors, plus the three pieces of mail the contract rests on: folder references resolved against a listing taken in the call
// (SEC-97), the entry results that gain fields only when the tool layer asks (`folderRef`, `listFolders({containers: true})`),
// and the small fixes that belong to mail (D-FIX-ATT here; D-FIX-UNSUB in core/list-unsubscribe.test.ts; D-FIX-NORETRY in
// gateway/call-context.test.ts). The full handler runs over the fake services (the seam of the unit tests); the operations run
// over the scripted checked connector of test/unit/categories/mail/read-fakes.ts. Written, not run, by writer C of stage 2.
import { afterEach, describe, expect, it } from 'vitest';
import { MAIL_INSTRUCTIONS, MAIL_TOOLS } from '../../../src/categories/mail/tools';
import { listMailFolders, resolveMailFolderRef, isMailFolderRef } from '../../../src/categories/mail/ops/folders';
import { BINARY_ATTACHMENT_HINT, getMailAttachment, withBinaryHint, type MailMessageRef } from '../../../src/categories/mail/ops/read';
import { searchMail, type MailSearchArgs } from '../../../src/categories/mail/ops/search';
import { withLinkedFacts } from '../../../src/categories/mail/present/icloud';
import { BridgeError } from '../../../src/core/errors';
import { decodeMessageId, encodeGmailMessageId, encodeMessageId, queryHash } from '../../../src/core/ids';
import type { MailEnvelope } from '../../../src/core/services';
import { encodeGlobalId, translateStoredV1 } from '../../../src/gateway/ids';
import { packMailboxLocal } from '../../../src/protocols/imap/local-id';
import { NESTED_MIXED } from '../../fixtures/mail/mime/messages';
import { smallMessage } from '../../fixtures/mail/service/originals';
import { FAKE_IDS, fakeEnvelope } from '../../fakes/fake-entries';
import { bytes, caught, UV } from '../mail/helpers';
import { container, envelopeOf, fakeConnector, fetchedAttachment, recordingContext, type Reply } from '../categories/mail/read-fakes';
import { callTool, enveloped, errorOf, harness, listTools, resetSeam, type Harness } from '../mcp/helpers';
import { withSettings } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import type { PanelAccount } from '../../../src/settings/doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { parseMessage } from '../../../src/protocols/mime/parse';
import { runToolCore } from '../../../src/gateway/tools';
import { createProviderWorld, PROVIDER_ADDRESS, providerBox, providerDef, providerMessage, providerSeed, type ProviderWorld } from '../../fakes/fake-providers';

afterEach(() => {
  resetSeam();
  resetSettingsCache();
});

/**
 * A harness with Google and Microsoft accounts declared through stored settings (Run 2 S2: the M365_* / GMAIL_* variables
 * configure nothing): the document is stored (the handler loads it per request) and the Config overlaid with it too.
 */
async function panelHarness(accounts: PanelAccount[]): Promise<Harness> {
  resetSettingsCache();
  const h = harness({ env: { LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env> });
  const doc = panelDoc({ apps: await panelApps(), accounts });
  await h.state.settingsApply(0, JSON.stringify(doc), 'seed', null);
  h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(doc));
  return h;
}
const READ_ONLY_SWITCHES = { ops: { read: true, write: false, send: false } };

const ok = (value: unknown): Reply => ({ value });
const fails = (e: unknown): Reply => ({ throws: e });
const MSG = translateStoredV1(FAKE_IDS.message);
const DRAFT = translateStoredV1(FAKE_IDS.draft);
const ACCOUNT = { account: 'icloud' };
const READS = ['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment'];
const specOf = (name: string) => MAIL_TOOLS.find((s) => s.name === name)!;
const published = async (name: string) => (await listTools(harness())).find((t) => t.name === name)!;
const folderItem = (name: string, role: string | null) => ({ id: name, name, path: [name], kind: 'folder', role, messages: 1, unseen: 0 });

// =====================================================================================================================
describe('the mail specs (the stage-2 form)', () => {
  it('seven tools in registration order, with the targeting, id fields, merge and families of plan §2', () => {
    expect(MAIL_TOOLS.map((s) => s.name)).toEqual(['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment', 'mail_update', 'mail_draft', 'mail_send']);
    const row = (n: string) => { const s = specOf(n); return [s.category, s.op, s.targeting, s.write, s.legacyFamilies] as const; };
    const reads = ['mail.read', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read'];
    expect(row('mail_list_folders')).toEqual(['mail', 'read', 'fanout', false, reads]);
    expect(row('mail_search')).toEqual(['mail', 'read', 'fanout', false, reads]);
    expect(row('mail_get')).toEqual(['mail', 'read', 'byId', false, reads]);
    expect(row('mail_get_attachment')).toEqual(['mail', 'read', 'byId', false, reads]);
    // Run 2 S2: a write or send tool's families are iCloud's own or the panel's: a Google, Microsoft or (S5a) other
    // provider's (each account's op decides).
    expect(row('mail_update')).toEqual(['mail', 'write', 'account', true, ['mail.write', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read']]);
    expect(row('mail_draft')).toEqual(['mail', 'write', 'account', true, ['mail.write', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read']]);
    expect(row('mail_send')).toEqual(['mail', 'send', 'account', true, ['mail.send', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read']]);
    const search = specOf('mail_search');
    expect(search.targeting === 'fanout' && search.merge).toEqual({ key: 'received', dir: 'desc', compare: 'instant' });
    expect(specOf('mail_list_folders').idFields).toEqual([]);
    expect(specOf('mail_list_folders').outputIds).toEqual([{ path: 'id', kind: 'folder' }]);
    expect(search.idFields).toEqual([{ path: 'folder', kind: 'folder', accepts: ['id', 'role', 'name'] }]);
    expect(search.outputIds).toEqual([{ path: 'id', kind: 'message' }]);
    expect(specOf('mail_get').idFields).toEqual([{ path: 'id', kind: 'message' }]);
    expect(specOf('mail_get').outputIds).toEqual([{ path: 'id', kind: 'message' }]);
    expect(specOf('mail_update').idFields).toEqual([{ path: 'ids[]', kind: 'message' }, { path: 'moveTo', kind: 'folder', accepts: ['id', 'role', 'name'] }]);
    expect(specOf('mail_update').outputIds).toEqual([{ path: 'results[].id', kind: 'message' }, { path: 'results[].newId', kind: 'message' }]);
    for (const n of ['mail_draft', 'mail_send']) {
      expect(specOf(n).idFields).toEqual([{ path: 'replyToId', kind: 'message' }, { path: 'forwardId', kind: 'message' }]);
      expect(specOf(n).outputIds).toEqual([{ path: 'draftId', kind: 'message' }]);
    }
  });

  it('descriptions are static strings that name no account, label or tag; the module sentence too', () => {
    for (const s of MAIL_TOOLS) {
      expect(typeof s.description, s.name).toBe('string');
      expect(s.description, s.name).not.toMatch(/\b(?:icloud|m365|gmail)\b|work account|Apple Mail|Microsoft 365/i);
    }
    expect(MAIL_INSTRUCTIONS).not.toMatch(/\b(?:icloud|m365|gmail)\b|Apple Mail/i);
    expect(typeof MAIL_INSTRUCTIONS).toBe('string');
    for (const n of ['mail_list_folders', 'mail_search', 'mail_update', 'mail_draft', 'mail_send']) expect(specOf(n).description, n).toContain('accounts_list');
  });
});

// =====================================================================================================================
describe('row 3: mail_list_folders (fanout)', () => {
  it('arguments: none of its own; the core adds accounts and tags, no cursor, no account', async () => {
    const t = await published('mail_list_folders');
    expect(Object.keys(t.inputSchema.properties)).toEqual(['accounts', 'tags']);
    expect(t.inputSchema.required ?? []).toEqual([]);
  });

  it('result: FanoutResult, nextCursor always null; items {id f2, account, tags, name, path, kind, role, messages, unseen}', async () => {
    const h = harness();
    h.fake.mail.impl.listFolders = async () => [folderItem('INBOX', 'inbox'), { ...folderItem('Receipts/2026', null), path: ['Receipts', '2026'] }] as never;
    const { result } = enveloped(await callTool(h, 'mail_list_folders', {}));
    expect(Object.keys(result)).toEqual(['items', 'sources', 'partial', 'nextCursor']);
    expect(result.nextCursor).toBeNull();
    expect(Object.keys(result.items[0])).toEqual(['id', 'account', 'tags', 'name', 'path', 'kind', 'role', 'messages', 'unseen']);
    expect(result.items[0].id).toBe(encodeGlobalId('folder', 'icloud', 'INBOX'));
    expect(result.items[1]).toMatchObject({ name: 'Receipts/2026', path: ['Receipts', '2026'], role: null });
    expect(Object.keys(result.sources[0])).toEqual(expect.arrayContaining(['account', 'label', 'tags', 'status', 'returned', 'more']));
  });

  it('errors: a failing single target returns its own error; today\'s `account` and a cursor are refused', async () => {
    const h = harness();
    h.fake.mail.impl.listFolders = async () => { throw new BridgeError('busy', { retryAfterSec: 3 }); };
    expect(errorOf(await callTool(h, 'mail_list_folders', {}))).toMatchObject({ code: 'busy', retryAfterSec: 3 });
    expect(errorOf(await callTool(h, 'mail_list_folders', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
    expect(errorOf(await callTool(h, 'mail_list_folders', { cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA' }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'mail_list_folders', { accounts: ['nobody'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
  });
});

describe('row 4: mail_search (fanout)', () => {
  it('arguments: folder defaults to inbox; cursor is p2; accounts and tags are appended; no account', async () => {
    const t = await published('mail_search');
    const keys = Object.keys(t.inputSchema.properties);
    expect(keys.slice(-2)).toEqual(['accounts', 'tags']);
    expect(keys).toContain('cursor');
    expect(keys).not.toContain('account');
    expect(t.inputSchema.properties.folder).toMatchObject({ default: 'inbox' });
    expect(t.inputSchema.properties.cursor.pattern).toBe(String.raw`^p2\.[A-Za-z0-9_-]{22}$`);
  });

  it('result: FanoutResult; each item {id m2, account, tags, folder, date, received, from, to, cc, subject, snippet, flags, sizeBytes, hasAttachments}', async () => {
    const h = harness();
    h.fake.mail.impl.search = async () => {
      const { id, folder, date, ...rest } = fakeEnvelope();
      return { items: [{ id, folder, date, received: '2026-11-10T09:30:05.000Z', ...rest }] as never, nextCursor: null };
    };
    const { result } = enveloped(await callTool(h, 'mail_search', {}));
    expect(Object.keys(result)).toEqual(['items', 'sources', 'partial', 'nextCursor']);
    expect(Object.keys(result.items[0])).toEqual([
      'id', 'account', 'tags', 'folder', 'date', 'received', 'from', 'to', 'cc', 'subject', 'snippet', 'flags', 'sizeBytes', 'hasAttachments',
    ]);
    expect(result.items[0]).toMatchObject({ id: MSG, account: 'icloud', received: '2026-11-10T09:30:05.000Z' });
  });

  it('errors: a role a source lacks is that source\'s error; a first-format cursor is stale_id; a p2 cursor of nobody is invalid; today\'s `account` is refused', async () => {
    const h = harness();
    h.fake.mail.impl.search = async () => { throw new BridgeError('unsupported', { reason: 'folder_role_missing' }); };
    expect(errorOf(await callTool(h, 'mail_search', { folder: 'archive' }))).toMatchObject({ code: 'unsupported', reason: 'folder_role_missing' });
    expect(errorOf(await callTool(h, 'mail_search', { cursor: 'p1.abcdefghijklmnopqrst' }))).toMatchObject({ code: 'stale_id', field: 'cursor', reason: 'legacy_format' });
    expect(errorOf(await callTool(h, 'mail_search', { cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA' }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'mail_search', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
  });

  it('a role word keeps the caller\'s spelling for the per-account cursor: INBOX and inbox each page with their own cursor; one\'s cursor is refused for the other', async () => {
    const h = harness();
    const seen: { folder: string; cursor: string | null }[] = [];
    // The fake binds its legacy cursor to the folder text of the query, as the entry's query hash does.
    h.fake.mail.impl.search = async (q) => {
      seen.push({ folder: q.folder, cursor: q.cursor ?? null });
      const mine = `p1.${q.folder}`;
      if (q.cursor !== undefined && q.cursor !== mine) throw new BridgeError('invalid_input', { field: 'cursor' });
      const { id, folder, date, ...rest } = fakeEnvelope();
      return { items: [{ id, folder, date, received: '2026-11-10T09:30:05.000Z', ...rest }] as never, nextCursor: q.cursor === undefined ? mine : null };
    };
    const upper = enveloped(await callTool(h, 'mail_search', { folder: 'INBOX', limit: 1 })).result;
    const lower = enveloped(await callTool(h, 'mail_search', { folder: 'inbox', limit: 1 })).result;
    expect(seen).toEqual([{ folder: 'INBOX', cursor: null }, { folder: 'inbox', cursor: null }]);
    expect(upper.nextCursor).toMatch(/^p2\./);
    expect(lower.nextCursor).toMatch(/^p2\./);
    expect(enveloped(await callTool(h, 'mail_search', { folder: 'INBOX', limit: 1, cursor: upper.nextCursor })).result.nextCursor).toBeNull();
    expect(enveloped(await callTool(h, 'mail_search', { folder: 'inbox', limit: 1, cursor: lower.nextCursor })).result.nextCursor).toBeNull();
    expect(seen.slice(2)).toEqual([{ folder: 'INBOX', cursor: 'p1.INBOX' }, { folder: 'inbox', cursor: 'p1.inbox' }]);
    expect(errorOf(await callTool(h, 'mail_search', { folder: 'inbox', limit: 1, cursor: upper.nextCursor }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(errorOf(await callTool(h, 'mail_search', { folder: 'INBOX', limit: 1, cursor: lower.nextCursor }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
  });
});

describe('rows 5 and 6: mail_get and mail_get_attachment (byId)', () => {
  it('arguments: id is a second-format message id; no selector is added', async () => {
    for (const n of ['mail_get', 'mail_get_attachment']) {
      const t = await published(n);
      expect(t.inputSchema.properties.id.pattern).toBe(String.raw`^m2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$`);
      expect(Object.keys(t.inputSchema.properties)).not.toEqual(expect.arrayContaining(['accounts']));
      expect(Object.keys(t.inputSchema.properties)).not.toEqual(expect.arrayContaining(['account']));
    }
  });

  it('results: today\'s keys plus account and tags right after the id (first for the attachment, which has no id)', async () => {
    const h = harness();
    const get = enveloped(await callTool(h, 'mail_get', { id: MSG })).result;
    expect(Object.keys(get).slice(0, 3)).toEqual(['id', 'account', 'tags']);
    expect(Object.keys(get).slice(3, 6)).toEqual(['folder', 'date', 'from']);   // nothing else moved (`received` is not on mail_get)
    expect(get).not.toHaveProperty('received');
    const att = enveloped(await callTool(h, 'mail_get_attachment', { id: MSG, index: 0 })).result;
    expect(Object.keys(att)).toEqual(['account', 'tags', 'index', 'mimeType', 'text']);
  });

  it('errors: a first-format id is stale_id; a message id of an unknown account is unknown_account; the wrong kind is invalid', async () => {
    const h = harness();
    for (const n of ['mail_get', 'mail_get_attachment']) {
      const extra = n === 'mail_get' ? {} : { index: 0 };
      expect(errorOf(await callTool(h, n, { id: FAKE_IDS.message, ...extra }))).toMatchObject({ code: 'stale_id', field: 'id', reason: 'legacy_format', hint: 'Search again for current ids.' });
      expect(errorOf(await callTool(h, n, { id: encodeGlobalId('message', 'icloud', FAKE_IDS.message).replace('.icloud.', '.nobody.'), ...extra }))).toMatchObject({ code: 'invalid_input' });
      expect(errorOf(await callTool(h, n, { id: translateStoredV1(FAKE_IDS.event), ...extra }))).toMatchObject({ code: 'invalid_input', field: 'id' });
    }
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('rows 7-9: mail_update, mail_draft, mail_send (account)', () => {
  it('arguments: account is required and appended last; ids and moveTo take second-format ids (moveTo also a role or a name)', async () => {
    for (const n of ['mail_update', 'mail_draft', 'mail_send']) {
      const t = await published(n);
      expect(Object.keys(t.inputSchema.properties).at(-1), n).toBe('account');
      expect(t.inputSchema.required, n).toContain('account');
      expect(Object.keys(t.inputSchema.properties), n).not.toContain('accounts');
    }
    const u = await published('mail_update');
    expect(u.inputSchema.properties.ids.items.pattern).toBe(String.raw`^m2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$`);
    expect(u.inputSchema.properties.moveTo.description).toMatch(/role/);
    for (const n of ['mail_draft', 'mail_send']) {
      const t = await published(n);
      expect(t.inputSchema.properties.replyToId.pattern, n).toBe(String.raw`^m2\.[a-z][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{2,1400}$`);
    }
  });

  it('results: account is added; ids are v2; mail_send keeps sentCopySaved and names the label in its outcome', async () => {
    const h = harness();
    const upd = enveloped(await callTool(h, 'mail_update', { ...ACCOUNT, ids: [MSG], markRead: true })).result;
    expect(Object.keys(upd).sort()).toEqual(['account', 'results']);
    expect(upd.results[0].id).toBe(MSG);
    const draft = enveloped(await callTool(h, 'mail_draft', { ...ACCOUNT, to: ['a@example.org'], subject: 's', body: 'b' })).result;
    expect(draft).toMatchObject({ account: 'icloud', draftId: DRAFT });
    expect(Object.keys(draft)).toEqual(expect.arrayContaining(['account', 'draftId', 'messageIdHeader']));
    const sent = enveloped(await callTool(h, 'mail_send', { ...ACCOUNT, to: ['a@example.org'], subject: 's', body: 'b' })).result;
    expect(sent).toMatchObject({ account: 'icloud', disposition: 'sent', sentCopySaved: true, outcome: 'Sent from iCloud.' });
  });

  it('errors: no account is invalid_input{account} (Δ5); an unknown account is unknown_account; first-format ids are stale_id; another account\'s id is cross_account_reference', async () => {
    const h = await panelHarness([panelAccount('m365', 'ms', READ_ONLY_SWITCHES), panelAccount('gmail', 'google', READ_ONLY_SWITCHES)]);
    const body = { to: ['a@example.org'], subject: 's', body: 'b' };
    expect(errorOf(await callTool(h, 'mail_update', { ids: [MSG], markRead: true }))).toMatchObject({ code: 'invalid_input', field: 'account' });
    expect(errorOf(await callTool(h, 'mail_draft', body))).toMatchObject({ code: 'invalid_input', field: 'account' });
    expect(errorOf(await callTool(h, 'mail_send', body))).toMatchObject({ code: 'invalid_input', field: 'account' });
    expect(errorOf(await callTool(h, 'mail_send', { account: 'nobody', ...body }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_account' });
    expect(errorOf(await callTool(h, 'mail_draft', { ...ACCOUNT, ...body, replyToId: FAKE_IDS.message }))).toMatchObject({ code: 'stale_id', field: 'replyToId', reason: 'legacy_format' });
    const gmail = encodeGlobalId('message', 'gmail', encodeGmailMessageId('18c2f0a1b2c3d4e5'));
    expect(errorOf(await callTool(h, 'mail_update', { ...ACCOUNT, ids: [gmail], markRead: true }))).toMatchObject({ code: 'invalid_input', reason: 'cross_account_reference' });
    // An account whose switches are read-only: the write is disabled, whatever it carries.
    expect(errorOf(await callTool(h, 'mail_send', { account: 'gmail', ...body })).code).toBe('disabled');
    expect(h.fake.calls).toHaveLength(0);
  });
});

// =====================================================================================================================
describe('the entry of the call\'s account (Run 2 S2: one per Google or Microsoft account; a second iCloud account is not supported)', () => {
  // A call whose target is a second iCloud mail account (a declared configuration; not live today): the iCloud entry would act in
  // the first account's mailbox, so the answer is a bare `disabled`, before any service is reached.
  const target = (account: string, connector: string) => ({ account, label: 'Second', tags: [], address: null, category: 'mail', binding: { connector }, ops: {}, readOnly: false, draftOnly: false });
  const callFor = (account: string, connector: string) => {
    const reached: string[] = [];
    const call = {
      target: target(account, connector),
      entry: (g: string) => { reached.push(g); return {}; },
      restEntry: (g: string, t: { account: string }) => { reached.push(`${g}:${t.account}`); return {}; },
    };
    return { call: call as never, reached };
  };
  const send = { to: ['a@example.test'], subject: 's', body: 'b' };

  it('a write or a read aimed at another account of the iCloud connector is disabled, with no service reached', async () => {
    for (const [name, input] of [['mail_send', send], ['mail_draft', send], ['mail_update', { ids: [MSG], markRead: true }], ['mail_get', { id: MSG }]] as const) {
      const { call, reached } = callFor('icloud2', 'icloud-mail');
      let e: unknown;
      try { await (specOf(name) as { run: (i: unknown, c: never) => unknown }).run(input, call); } catch (x) { e = x; }
      expect(e, name).toBeInstanceOf(BridgeError);
      expect(e).toMatchObject({ code: 'disabled', detail: {} });
      expect(reached, name).toEqual([]);
    }
  });

  it('iCloud reaches the iCloud entry; every Google or Microsoft account its OWN entry, any number per provider, for reads and writes', async () => {
    const cases = [
      ['icloud', 'icloud-mail', 'mail'], ['m365', 'graph-mail', 'graph:m365'], ['gmail', 'gmail-mail', 'gmail:gmail'],
      ['work', 'graph-mail', 'graph:work'], ['lab', 'graph-mail', 'graph:lab'], ['home', 'gmail-mail', 'gmail:home'],
      // The name is not the provider: an account named `gmail` on graph-mail is a Microsoft account.
      ['gmail', 'graph-mail', 'graph:gmail'],
    ] as const;
    for (const [account, connector, want] of cases) {
      for (const [name, input] of [['mail_get', { id: MSG }], ['mail_update', { ids: [MSG], markRead: true }], ['mail_send', send]] as const) {
        const { call, reached } = callFor(account, connector);
        try { await (specOf(name) as { run: (i: unknown, c: never) => unknown }).run(input, call); } catch { /* the stub entry has no methods */ }
        expect(reached, `${account} ${connector} ${name}`).toEqual([want]);
      }
    }
  });
});

// =====================================================================================================================
// Folder references (ops/folders.ts): resolved inside the entry's session against a listing taken in the call.
describe('resolveMailFolderRef (SEC-97)', () => {
  const INBOX = container({ name: 'INBOX', role: 'inbox' });
  const DRAFTS = container({ name: 'Drafts', role: 'drafts' });
  const ODD = container({ name: 'Trash', role: null });   // a mailbox NAMED like a role that holds no role
  const SHARED = container({ name: 'Shared', selectable: false });
  const LIST = [INBOX, DRAFTS, ODD, SHARED];

  it('isMailFolderRef accepts exactly the three forms', () => {
    for (const v of [{ role: 'inbox' }, { local: 'abc' }, { mailbox: 'x' }]) expect(isMailFolderRef(v)).toBe(true);
    for (const v of [{ role: 'nope' }, { local: '' }, { mailbox: '' }, { role: 'inbox', local: 'a' }, 'inbox', null, [], {}]) expect(isMailFolderRef(v)).toBe(false);
  });

  it('a role asks the connector for the role (after a fresh LIST when fresh); a typed name on a read resolves as today\'s string; a local id and a write\'s name look in the listing, with no role reading', async () => {
    const role = fakeConnector({ resolveContainer: [ok(INBOX)] });
    expect(await resolveMailFolderRef(role.connector, { role: 'inbox' }, 'folder', { fresh: false })).toMatchObject({ fullName: 'INBOX' });
    expect(role.calls).toStrictEqual([{ method: 'resolveContainer', args: [{ role: 'inbox' }] }]);
    const fresh = fakeConnector({ listContainers: [ok(LIST)], resolveContainer: [ok(DRAFTS)] });
    await resolveMailFolderRef(fresh.connector, { role: 'drafts' }, 'moveTo', { fresh: true });
    expect(fresh.calls.map((c) => c.method)).toEqual(['listContainers', 'resolveContainer']);
    expect(fresh.calls[0]!.args).toStrictEqual([{ counts: false, fresh: true }]);
    // A typed exact name on a read resolves exactly as today's folder string did: the connector's own
    // resolveContainer({ref, field}) (no listing of every container: on Graph that would add six well-known reads).
    const named = fakeConnector({ resolveContainer: [ok(container({ name: 'Trash', role: null }))] });
    expect(await resolveMailFolderRef(named.connector, { mailbox: 'Trash' }, 'folder', { fresh: false })).toMatchObject({ fullName: 'Trash', role: null });
    expect(named.calls).toStrictEqual([{ method: 'resolveContainer', args: [{ ref: 'Trash', field: 'folder' }] }]);
    // On a write (fresh) a typed "Trash" is the mailbox named Trash in the fresh listing (role null here), never the Trash role.
    const namedFresh = fakeConnector({ listContainers: [ok(LIST)] });
    expect(await resolveMailFolderRef(namedFresh.connector, { mailbox: 'Trash' }, 'moveTo', { fresh: true })).toMatchObject({ fullName: 'Trash', role: null });
    expect(namedFresh.calls.map((c) => c.method)).toEqual(['listContainers']);
    // A folder named like a role word reached by its ID (an f2 id's local): the listing's exact entry, no role reading.
    const byId = fakeConnector({ listContainers: [ok(LIST)] });
    expect(await resolveMailFolderRef(byId.connector, { local: packMailboxLocal('Trash')! }, 'folder', { fresh: false })).toMatchObject({ fullName: 'Trash', role: null });
    expect(byId.calls.map((c) => c.method)).toEqual(['listContainers']);
    expect(byId.calls[0]!.args).toStrictEqual([{ counts: false }]);
    const byLocal = fakeConnector({ listContainers: [ok(LIST)] });
    expect(await resolveMailFolderRef(byLocal.connector, { local: packMailboxLocal('Drafts')! }, 'moveTo', { fresh: true })).toMatchObject({ fullName: 'Drafts', role: 'drafts' });
  });

  it('a name or local id missing from the listing, or an unselectable one, is not_found{field}; nothing is guessed', async () => {
    for (const ref of [{ mailbox: 'Nowhere' }, { mailbox: 'Shared' }, { local: packMailboxLocal('Nowhere')! }]) {
      const f = fakeConnector({ listContainers: [ok(LIST)] });
      expect(await caught(resolveMailFolderRef(f.connector, ref, 'moveTo', { fresh: true }))).toMatchObject({ code: 'not_found', detail: { field: 'moveTo' } });
    }
  });

  it('a connector error propagates unchanged', async () => {
    const e = new BridgeError('unsupported', { reason: 'folder_role_missing' });
    const f = fakeConnector({ resolveContainer: [fails(e)] });
    expect(await caught(resolveMailFolderRef(f.connector, { role: 'archive' }, 'folder', { fresh: false }))).toBe(e);
  });
});

// =====================================================================================================================
// What the entries return: unchanged for every caller but the tool layer; with `folderRef` / `containers` the new fields.
describe('the entry results gain fields only when the tool layer asks', () => {
  const INBOX = container({ name: 'INBOX', role: 'inbox' });
  const args = async (o: Partial<MailSearchArgs> = {}): Promise<MailSearchArgs> => {
    const terms = { from: undefined, to: undefined, subject: undefined, text: undefined };
    return { folder: 'inbox', terms, unreadOnly: false, flaggedOnly: false, limit: 20, includeSnippets: false, queryHash: await queryHash({ folder: 'inbox', ...terms }), cursor: null, ...o };
  };
  const page = (): unknown => ({ items: [envelopeOf({ uid: 5, raw: smallMessage(5) })], next: null });

  it('mail_list_folders: today\'s four fields, or with containers: id (the mailbox name), name, path, kind, role, messages, unseen', async () => {
    const list = [container({ name: 'INBOX', role: 'inbox', messages: 3, unseen: 1 }), container({ name: 'Clients/Acme', messages: 2, unseen: 0 })];
    const today = fakeConnector({ listContainers: [ok(list), ok(list)] });
    expect(await listMailFolders(recordingContext().ctx, today.connector)).toStrictEqual([
      { name: 'INBOX', role: 'inbox', messages: 3, unseen: 1 }, { name: 'Clients/Acme', role: null, messages: 2, unseen: 0 },
    ]);
    const asked = fakeConnector({ listContainers: [ok(list), ok(list)] });
    const out = await listMailFolders(recordingContext().ctx, asked.connector, true);
    expect(out).toStrictEqual([
      { id: 'INBOX', name: 'INBOX', path: ['INBOX'], kind: 'folder', role: 'inbox', messages: 3, unseen: 1 },
      { id: 'Clients/Acme', name: 'Clients/Acme', path: ['Clients', 'Acme'], kind: 'folder', role: null, messages: 2, unseen: 0 },
    ]);
    expect(Object.keys(out[0]!)).toEqual(['id', 'name', 'path', 'kind', 'role', 'messages', 'unseen']);
  });

  it('mail_search: with no folderRef today\'s envelope (no received); with one, `received` right after `date`, and the folder resolved by reference', async () => {
    const legacy = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok(page())] });
    const a = await searchMail(recordingContext().ctx, legacy.connector, await args());
    expect(legacy.calls[0]).toStrictEqual({ method: 'resolveContainer', args: [{ ref: 'inbox', field: 'folder' }] });
    expect(a.items[0]).not.toHaveProperty('received');
    const viaRef = fakeConnector({ resolveContainer: [ok(INBOX)], search: [ok(page())] });
    const b = await searchMail(recordingContext().ctx, viaRef.connector, await args({ folderRef: { role: 'inbox' } }));
    expect(viaRef.calls[0]).toStrictEqual({ method: 'resolveContainer', args: [{ role: 'inbox' }] });
    expect(Object.keys(b.items[0]!).slice(0, 4)).toEqual(['id', 'folder', 'date', 'received']);
    expect((b.items[0] as MailEnvelope & { received: string }).received).toBe('2026-11-10T12:00:00.000Z');
    // Everything but `received` is the legacy envelope.
    const { received: _r, ...rest } = b.items[0] as MailEnvelope & { received: string };
    expect(rest).toStrictEqual(a.items[0]);
    // A typed exact name resolves as today's folder string did: the connector's resolveContainer({ref, field}), then the search.
    const exact = fakeConnector({ resolveContainer: [ok(container({ name: 'Drafts', role: 'drafts' }))], search: [ok(page())] });
    await searchMail(recordingContext().ctx, exact.connector, await args({ folder: 'Drafts', folderRef: { mailbox: 'Drafts' } }));
    expect(exact.calls.map((c) => c.method)).toEqual(['resolveContainer', 'search']);
    expect(exact.calls[0]!.args).toStrictEqual([{ ref: 'Drafts', field: 'folder' }]);
  });

  it('the linked search envelopes: received added, answered null, size the provider\'s or null (withLinkedFacts)', () => {
    const e = { ...fakeEnvelope(), flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: 0 };
    const out = withLinkedFacts({ items: [e], nextCursor: 'c' }, [{ receivedAt: '2026-11-10T08:00:00.000Z', sizeBytes: null }]);
    expect(out.nextCursor).toBe('c');
    expect(out.items[0]).toStrictEqual({
      id: e.id, folder: e.folder, date: e.date, received: '2026-11-10T08:00:00.000Z', from: e.from, to: e.to, cc: e.cc, subject: e.subject, snippet: e.snippet,
      flags: { seen: true, flagged: false, answered: null, draft: false }, sizeBytes: null, hasAttachments: e.hasAttachments,
    });
    const sized = withLinkedFacts({ items: [e], nextCursor: null }, [{ receivedAt: null, sizeBytes: 1234 }]);
    expect(sized.items[0]).toMatchObject({ received: null, sizeBytes: 1234 });
    expect(() => withLinkedFacts({ items: [e], nextCursor: null }, [])).toThrow();
  });
});

// =====================================================================================================================
// D-FIX-ATT: the binary-attachment refusal gains a hint (it had none).
describe('D-FIX-ATT: the binary-attachment refusal carries a hint', () => {
  const raw = bytes(NESTED_MIXED);
  const ref = (uid: number): MailMessageRef => { const id = encodeMessageId('INBOX', UV, uid); return { id, ...decodeMessageId(id) }; };

  it('getMailAttachment of a PDF: unsupported{binary_attachment, hint}; other refusals keep what they had', async () => {
    const pdf = (await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 })).attachments.find((a) => a.mimeType === 'application/pdf')!.index;
    const f = fakeConnector({ fetchMessage: [ok(fetchedAttachment(raw)), ok(fetchedAttachment(raw))] });
    const e = await caught(getMailAttachment(recordingContext().ctx, f.connector, ref(9), pdf, 50_000));
    expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'binary_attachment', hint: BINARY_ATTACHMENT_HINT } });
    expect(await caught(getMailAttachment(recordingContext().ctx, f.connector, ref(9), 99, 50_000))).toMatchObject({ code: 'not_found', detail: { field: 'index' } });
  });

  it('withBinaryHint adds the hint only to that refusal and only when it has none', async () => {
    const hinted = await caught(withBinaryHint(async () => { throw new BridgeError('unsupported', { reason: 'binary_attachment' }); }));
    expect(hinted).toMatchObject({ code: 'unsupported', detail: { reason: 'binary_attachment', hint: BINARY_ATTACHMENT_HINT } });
    const own = await caught(withBinaryHint(async () => { throw new BridgeError('unsupported', { reason: 'binary_attachment', hint: 'mine' }); }));
    expect(own).toMatchObject({ detail: { hint: 'mine' } });
    const other = new BridgeError('unsupported', { reason: 'search_criteria' });
    expect(await caught(withBinaryHint(async () => { throw other; }))).toBe(other);
    const plain = new Error('x');
    // (not `caught`: that helper requires a BridgeError)
    expect(await withBinaryHint(async () => { throw plain; }).then(() => null, (x: unknown) => x)).toBe(plain);
    expect(await withBinaryHint(async () => 7)).toBe(7);
    expect(BINARY_ATTACHMENT_HINT).not.toMatch(/\.(?:pdf|png|zip)|application\//i);   // fixed text: nothing of the message goes into it
  });

  it('through the tool: the service\'s refusal reaches the caller with its code and reason', async () => {
    const h = harness();
    h.fake.mail.impl.getAttachment = async () => { throw new BridgeError('unsupported', { reason: 'binary_attachment', hint: BINARY_ATTACHMENT_HINT }); };
    expect(errorOf(await callTool(h, 'mail_get_attachment', { id: MSG, index: 0 }))).toMatchObject({ code: 'unsupported', reason: 'binary_attachment', hint: BINARY_ATTACHMENT_HINT });
  });
});

// =====================================================================================================================
// S5a: the same contract for an account at another provider, over the real entry, session, connector and egress (R9: the
// outbound gate, the protected folders and the switches are unchanged).
describe('S5a: the mail tools of a provider account', () => {
  const run = (w: ProviderWorld, name: string, args: Record<string, unknown>): Promise<Record<string, any>> =>
    runToolCore(name, args, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx }) as Promise<Record<string, any>>;
  const idOf = (mailbox: string, uv: number, uid: number): string => encodeGlobalId('message', 'fastmail', encodeMessageId(mailbox, uv, uid), () => 'icloud');
  const folderId = (name: string): string => encodeGlobalId('folder', 'fastmail', name, () => 'icloud');

  it('list, search with its cursor, get: ids name the account, the keys are the contract\'s', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    const list = await run(w, 'mail_list_folders', { accounts: ['fastmail'] });
    expect(Object.keys(list.items[0])).toEqual(['id', 'account', 'tags', 'name', 'path', 'kind', 'role', 'messages', 'unseen']);
    expect(list.items[0]).toMatchObject({ id: folderId('INBOX'), account: 'fastmail', role: 'inbox', messages: 2, unseen: 2 });
    const first = await run(w, 'mail_search', { accounts: ['fastmail'], limit: 1 });
    expect(first.items.map((x: { id: string }) => x.id)).toEqual([idOf('INBOX', 11, 2)]);
    const second = await run(w, 'mail_search', { accounts: ['fastmail'], limit: 1, cursor: first.nextCursor });
    expect(second.items.map((x: { id: string }) => x.id)).toEqual([idOf('INBOX', 11, 1)]);
    expect(second.nextCursor).toBeNull();
    const m = await run(w, 'mail_get', { id: idOf('INBOX', 11, 1) });
    expect(Object.keys(m).slice(0, 3)).toEqual(['id', 'account', 'tags']);
    expect(JSON.stringify(m)).toContain('Body of Lunch');
    expect(w.at('fastmail').imap.commands().some((c) => /STORE|SELECT|EXPUNGE|MOVE|APPEND/.test(c.verb))).toBe(false);
  });

  it('a send needs the send list: someone else, or draft-only, or the account\'s own cap, saves a draft and submits nothing', async () => {
    const to = (address: string) => ({ account: 'fastmail', to: [address], subject: 's', body: 'b' });
    const open = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { dailyCaps: { send: 1 } } }] });
    expect(await run(open, 'mail_send', to('stranger@example.net'))).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted' }, sentCopySaved: null });
    expect(open.at('fastmail').smtp.connections).toBe(0);
    // The owner's own address at the account is no exception: it is not on the send list.
    expect(await run(open, 'mail_send', to(PROVIDER_ADDRESS))).toMatchObject({ disposition: 'draft' });
    expect(await run(open, 'mail_send', to('friend@example.org'))).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: ['friend@example.org'] } });
    expect(await run(open, 'mail_send', to('friend@example.org'))).toMatchObject({ disposition: 'draft', gate: { reason: 'daily_send_cap' } });
    expect(open.at('fastmail').smtp.mails).toHaveLength(1);

    const own = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { outboundAllowlist: ['nobody@example.net'] } }] });
    expect(await run(own, 'mail_send', to('friend@example.org'))).toMatchObject({ disposition: 'draft' });
    const draftOnly = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { draftOnly: true } }] });
    expect(await run(draftOnly, 'mail_send', to('friend@example.org'))).toMatchObject({ disposition: 'draft', gate: { reason: 'draft_only' } });
    expect([own, draftOnly].map((w) => w.at('fastmail').smtp.connections)).toEqual([0, 0]);
  });

  it('nothing is moved into Drafts or Sent, by role, by id or by a name a provider uses for them', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', seed: providerSeed({ mailboxes: [
      providerBox('INBOX', 11, [providerMessage(1, 'Lunch')]), providerBox('Outbox copies', 12, [], ['\\Sent']), providerBox('Gesendet', 13), providerBox('Entwürfe', 14), providerBox('Notes', 15),
    ] }) }] });
    for (const moveTo of ['sent', 'drafts', folderId('Outbox copies'), folderId('Gesendet'), folderId('Entwürfe')]) {
      expect(await caught(run(w, 'mail_update', { account: 'fastmail', ids: [idOf('INBOX', 11, 1)], moveTo })), moveTo).toMatchObject({ code: 'gate_refused', detail: { reason: 'protected_folder' } });
    }
    expect((await run(w, 'mail_update', { account: 'fastmail', ids: [idOf('INBOX', 11, 1)], moveTo: folderId('Notes') })).results[0]).toMatchObject({ ok: true, newId: idOf('Notes', 15, 1) });
  });

  it('switches: read-only refuses a write with its reason, a switched-off op too; another account\'s id is refused; nothing is contacted', async () => {
    const ro = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { readOnly: true } }] });
    expect(await caught(run(ro, 'mail_draft', { account: 'fastmail', to: [], subject: 's', body: 'b' }))).toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
    const noSend = await createProviderWorld({ accounts: [{ id: 'fastmail', def: { mail: { ...providerDef().mail!, ops: { read: true, write: true, send: false } } } }] });
    expect(await caught(run(noSend, 'mail_send', { account: 'fastmail', to: ['friend@example.org'], subject: 's', body: 'b' }))).toMatchObject({ code: 'disabled', detail: { reason: 'op_disabled' } });
    expect(await caught(run(noSend, 'mail_update', { account: 'fastmail', ids: [encodeGlobalId('message', 'icloud', encodeMessageId('INBOX', 11, 1))], markRead: true }))).toMatchObject({ code: 'invalid_input' });
    expect([ro.connects, noSend.connects]).toEqual([[], []]);
  });

  it('a server without what an operation needs says so plainly, and nothing is changed', async () => {
    const bare = await createProviderWorld({ accounts: [{ id: 'fastmail', seed: providerSeed({ capabilities: ['IMAP4rev1', 'SASL-IR'], mailboxes: [providerBox('INBOX', 11, [providerMessage(1, 'Lunch')]), providerBox('Notes', 15)] }) }] });
    expect(await caught(run(bare, 'mail_update', { account: 'fastmail', ids: [idOf('INBOX', 11, 1)], moveTo: folderId('Notes') }))).toMatchObject({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    expect(await caught(run(bare, 'mail_update', { account: 'fastmail', ids: [idOf('INBOX', 11, 1)], remove: true }))).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(await caught(run(bare, 'mail_draft', { account: 'fastmail', to: [], subject: 's', body: 'b' }))).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(bare.at('fastmail').imap.messages('INBOX')!.map((m) => m.flags)).toEqual([[]]);
    expect(bare.at('fastmail').imap.sent('UID STORE')).toEqual([]);
  });
});
