// S5a, rule R7: the owner's mail filter covers an account at another provider from its first request, on every path, through
// the one enforcement point (runMailCall → runAttempt → mailConnectorFor). Everything below runs the mail TOOLS over the real
// entry, call context, filter, IMAP connector, session and egress, against an in-memory IMAP server.
//
//  1. HIDDEN EQUALS MISSING. Two mailboxes, the same but for what the filter hides: in one it exists, in the other it never
//     did. Every mail tool, in every way it can name a message or a folder, answers the two word for word the same, and the
//     hidden message is neither read nor changed.
//  2. A FILTER THAT HIDES NOTHING HERE changes no answer.
//  3. VIEWS: a mailbox flagged \All, \Flagged or \Important lists mail kept elsewhere; under a folder rule it shows nothing.
//  4. WHICH POLICY: the account's own entry, else the settings for all accounts; iCloud's entry is not it. Both connectors.
//  5. A filter that cannot be applied, and deps without a filter, refuse.
import { describe, expect, it } from 'vitest';
import type { MailWorldSeed } from '../../../../src/categories/mail/conformance';
import { BridgeError } from '../../../../src/core/errors';
import { encodeMessageId } from '../../../../src/core/ids';
import { ICLOUD_SERVERS } from '../../../../src/core/provider-endpoints';
import { accountDeps } from '../../../../src/gateway/accounts';
import { encodeGlobalId } from '../../../../src/gateway/ids';
import { filterUnwired, MAIL_FILTER_HINT, MAIL_FILTER_UNKNOWN_HINT } from '../../../../src/gateway/mail-filter/enforce';
import { runToolCore } from '../../../../src/gateway/tools';
import {
  newFilterPolicy, newMailFilterItems, UNREADABLE_SECTION, UNREADABLE_SETTINGS, type FilterPolicy, type FilterRule, type MailFilterItems,
} from '../../../../src/settings/mail-filter-doc';
import { createProviderWorld, providerBox, providerDef, providerMessage, providerSeed, type ProviderWorld, type ProviderWorldOptions } from '../../../fakes/fake-providers';

type Json = Record<string, unknown>;
const ID = 'fastmail';

const policy = (...rules: FilterRule[]): FilterPolicy => ({ ...newFilterPolicy(), rules });
const FROM_BANK: FilterRule = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' };
const folderRule = (value: string): FilterRule => ({ kind: 'folder', value, effect: 'block' });
const forAll = (p: FilterPolicy): MailFilterItems => ({ ...newMailFilterItems(), defaults: p });
const forOne = (id: string, p: FilterPolicy): MailFilterItems => {
  const items = newMailFilterItems();
  items.accounts[id] = p;
  return items;
};

const idOf = (mailbox: string, uv: number, uid: number): string => encodeGlobalId('message', ID, encodeMessageId(mailbox, uv, uid), () => 'icloud');
const folderId = (name: string): string => encodeGlobalId('folder', ID, name, () => 'icloud');

const world = (seed: MailWorldSeed, filter: ProviderWorldOptions['filter'], over: Partial<ProviderWorldOptions> = {}): Promise<ProviderWorld> =>
  createProviderWorld({ accounts: [{ id: ID, seed }], filter, ...over });

async function run(w: ProviderWorld, name: string, args: Json): Promise<Json> {
  return await runToolCore(name, args, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx }) as Json;
}
/** What a call answers: its result, or its error as the caller would see it. */
async function answer(w: ProviderWorld, name: string, args: Json): Promise<unknown> {
  try {
    return { ok: await run(w, name, args) };
  } catch (e) {
    if (!(e instanceof BridgeError)) throw e;
    return { code: e.code, detail: e.detail };
  }
}
const itemsOf = (r: Json): Json[] => r.items as Json[];

// ---------------------------------------------------------------------------------------------------------------------
// The two mailboxes

const SECRET = 'Statement';
const LUNCH = providerMessage(1, 'Lunch');
const BANK_MAIL = providerMessage(2, SECRET, { from: 'Bank <alerts@bank.example>', body: 'Balance 1234' });
const NEWS = providerMessage(3, 'News');

const others = [
  providerBox('Sent', 12, [], ['\\HasNoChildren', '\\Sent']), providerBox('Drafts', 13, [], ['\\HasNoChildren', '\\Drafts']),
  providerBox('Trash', 14, [], ['\\HasNoChildren', '\\Trash']), providerBox('Archive', 16, [], ['\\HasNoChildren', '\\Archive']), providerBox('Notes', 19),
];
const view = (withBank: boolean) => providerBox('All Mail', 18, withBank ? [LUNCH, BANK_MAIL, NEWS] : [LUNCH, NEWS], ['\\HasNoChildren', '\\All']);

/** A message rule: the bank's mail is in INBOX, or never was. */
const messageSeed = (present: boolean): MailWorldSeed => providerSeed({ mailboxes: [
  providerBox('INBOX', 11, present ? [LUNCH, BANK_MAIL, NEWS] : [LUNCH, NEWS]), ...others, view(present),
] });
/** A folder rule: the folder Bank is there with its mail (and All Mail lists that mail), or never was. */
const folderSeed = (present: boolean): MailWorldSeed => providerSeed({ mailboxes: [
  providerBox('INBOX', 11, [LUNCH, NEWS]), ...others, ...(present ? [providerBox('Bank', 17, [providerMessage(1, SECRET, { body: 'Balance 1234' })])] : []), view(present),
] });

/** Every way the mail tools can name `id` (and, with it, a message that is visible). */
function byId(id: string, visible: string): readonly (readonly [string, string, Json])[] {
  const w = { account: ID };
  const mail = { subject: 's', body: 'b' };
  return [
    ['get', 'mail_get', { id }],
    ['get, longer', 'mail_get', { id, maxChars: 50_000 }],
    ['attachment', 'mail_get_attachment', { id, index: 0 }],
    ['mark read', 'mail_update', { ...w, ids: [id], markRead: true }],
    ['flag', 'mail_update', { ...w, ids: [id], flagged: true }],
    ['move', 'mail_update', { ...w, ids: [id], moveTo: folderId('Notes') }],
    ['trash', 'mail_update', { ...w, ids: [id], trash: true }],
    ['remove', 'mail_update', { ...w, ids: [id], remove: true }],
    ['mark read beside a visible one', 'mail_update', { ...w, ids: [visible, id], markRead: true }],
    ['remove beside a visible one', 'mail_update', { ...w, ids: [id, visible], remove: true }],
    ['draft a reply', 'mail_draft', { ...w, to: ['friend@example.org'], ...mail, replyToId: id }],
    ['draft a forward', 'mail_draft', { ...w, to: ['friend@example.org'], ...mail, forwardId: id }],
    ['send a reply', 'mail_send', { ...w, to: ['friend@example.org'], ...mail, replyToId: id }],
    ['send a forward', 'mail_send', { ...w, to: ['friend@example.org'], ...mail, forwardId: id }],
  ];
}
const LISTINGS: readonly (readonly [string, string, Json])[] = [
  ['folders', 'mail_list_folders', { accounts: [ID] }],
  ['inbox', 'mail_search', { accounts: [ID], includeSnippets: true }],
  ['one a page', 'mail_search', { accounts: [ID], limit: 1 }],
  ['by its words', 'mail_search', { accounts: [ID], text: 'Balance' }],
  ['by its sender', 'mail_search', { accounts: [ID], from: 'bank.example' }],
  ['unread', 'mail_search', { accounts: [ID], unreadOnly: true }],
  ['the view', 'mail_search', { accounts: [ID], folder: folderId('All Mail') }],
  ['the view by its name', 'mail_search', { accounts: [ID], folder: 'All Mail', text: 'Balance' }],
  ['the archive', 'mail_search', { accounts: [ID], folder: 'archive' }],
];

/** An answer without what the call draws at random (paging handles). */
const comparable = (v: unknown): unknown => JSON.parse(JSON.stringify(v, (k, x: unknown) => (k === 'nextCursor' && typeof x === 'string' ? '<more>' : x)));

/** The bodies the server was asked for: the UID sets of every whole or partial body FETCH, per mailbox selected before it. */
function bodiesRead(w: ProviderWorld): string[] {
  let box = '';
  const out: string[] = [];
  for (const c of w.at(ID).imap.commands()) {
    if (c.verb === 'EXAMINE' || c.verb === 'SELECT') box = c.mailbox ?? '';
    if (c.verb === 'UID FETCH' && /BODY\.PEEK\[\]/.test(c.args) && !c.args.includes('HEADER.FIELDS')) out.push(`${box} ${c.args.split(' ')[0]!}`);
  }
  return out;
}

// =====================================================================================================================
describe('1. hidden equals missing: every mail tool, over a provider account', () => {
  it.each([...LISTINGS, ...byId(idOf('INBOX', 11, 2), idOf('INBOX', 11, 1)), ...byId(idOf('All Mail', 18, 2), idOf('INBOX', 11, 1))])(
    'a message a sender rule hides: %s (%s)', async (_what, tool, args) => {
      const [there, gone] = [await world(messageSeed(true), forAll(policy(FROM_BANK))), await world(messageSeed(false), forAll(policy(FROM_BANK)))];
      const shown = await answer(there, tool, args);
      expect(comparable(shown)).toEqual(comparable(await answer(gone, tool, args)));
      expect(JSON.stringify(shown)).not.toMatch(/Statement|Balance|bank\.example/);
      // Neither read nor changed, and nothing written about it.
      expect(bodiesRead(there).filter((x) => /(^| |,)2$/.test(x))).toEqual([]);
      const { imap, smtp } = there.at(ID);
      expect(imap.messages('INBOX')!.find((m) => m.uid === 2)).toMatchObject({ flags: [] });
      expect(smtp.mails).toEqual([]);
      expect(there.logs.join('\n')).not.toMatch(/Statement|Balance|bank\.example/);
    });

  const BANK_FOLDER: readonly (readonly [string, string, Json])[] = [
    ['search it by id', 'mail_search', { accounts: [ID], folder: folderId('Bank') }],
    ['search it by name', 'mail_search', { accounts: [ID], folder: 'Bank' }],
    ['move into it', 'mail_update', { account: ID, ids: [idOf('INBOX', 11, 1)], moveTo: folderId('Bank') }],
  ];
  it.each([...LISTINGS, ...BANK_FOLDER, ...byId(idOf('Bank', 17, 1), idOf('INBOX', 11, 1)), ...byId(idOf('All Mail', 18, 2), idOf('INBOX', 11, 1))])(
    'a folder a rule hides, and its mail wherever it is listed: %s (%s)', async (_what, tool, args) => {
      const [there, gone] = [await world(folderSeed(true), forAll(policy(folderRule('Bank')))), await world(folderSeed(false), forAll(policy(folderRule('Bank'))))];
      const shown = await answer(there, tool, args);
      expect(comparable(shown)).toEqual(comparable(await answer(gone, tool, args)));
      expect(JSON.stringify(shown)).not.toMatch(/Statement|Balance|"Bank"/);
      expect(bodiesRead(there).filter((x) => x.startsWith('Bank ') || x.startsWith('All Mail '))).toEqual([]);
      expect(there.at(ID).imap.messages('Bank')).toMatchObject([{ uid: 1, flags: [] }]);
      expect(there.at(ID).smtp.mails).toEqual([]);
    });

  it('a list that is complete says nothing of what it left out: no counts, no more pages', async () => {
    const w = await world(messageSeed(true), forAll(policy(FROM_BANK)));
    for (const f of itemsOf(await run(w, 'mail_list_folders', { accounts: [ID] }))) expect([f.messages, f.unseen]).toEqual([null, null]);
    const r = await run(w, 'mail_search', { accounts: [ID] });
    expect(itemsOf(r).map((m) => m.id)).toEqual([idOf('INBOX', 11, 3), idOf('INBOX', 11, 1)]);
    expect([r.nextCursor, r.partial]).toEqual([null, false]);
    // One line per filtered call: the account and counts, never what was hidden.
    const lines = w.records().filter((x) => x.event === 'mail_filter');
    expect(lines).toHaveLength(2);
    for (const l of lines) expect(l.account).toBe(ID);
    expect(lines[1]).toMatchObject({ hidden: 1, examined: 3 });
  });
});

// =====================================================================================================================
describe('2. a filter that hides nothing in this mailbox changes no answer', () => {
  it.each([...LISTINGS.filter(([what]) => what !== 'folders'), ...byId(idOf('INBOX', 11, 2), idOf('INBOX', 11, 1)).filter(([, tool]) => tool === 'mail_get' || tool === 'mail_get_attachment' || tool === 'mail_update')])(
    '%s (%s)', async (_what, tool, args) => {
      const harmless = policy({ kind: 'domain', value: 'elsewhere.example', effect: 'block', field: 'from' });
      const [plain, filtered] = [await world(messageSeed(true), undefined), await world(messageSeed(true), forAll(harmless))];
      expect(comparable(await answer(filtered, tool, args))).toEqual(comparable(await answer(plain, tool, args)));
    });

  it('and without one the bank\'s mail is there: the tables above are not empty', async () => {
    const w = await world(messageSeed(true), undefined);
    expect(itemsOf(await run(w, 'mail_search', { accounts: [ID], from: 'bank.example' }))).toHaveLength(1);
    expect(JSON.stringify(await run(w, 'mail_get', { id: idOf('INBOX', 11, 2) }))).toContain('Balance 1234');
    const f = await world(folderSeed(true), undefined);
    expect(itemsOf(await run(f, 'mail_search', { accounts: [ID], folder: 'All Mail' }))).toHaveLength(3);
  });
});

// =====================================================================================================================
describe('3. views: \\All, \\Flagged and \\Important', () => {
  it.each(['\\All', '\\Flagged', '\\Important', '\\ALL'])('a mailbox flagged %s shows nothing under a folder rule, and an id from it does not exist', async (flag) => {
    const seed = (flags: string[]) => providerSeed({ mailboxes: [
      providerBox('INBOX', 11, [LUNCH]), providerBox('Bank', 17, [BANK_MAIL]), providerBox('Combined', 18, [LUNCH, BANK_MAIL], flags),
    ] });
    const w = await world(seed(['\\HasNoChildren', flag]), forAll(policy(folderRule('Bank'))));
    expect(await run(w, 'mail_search', { accounts: [ID], folder: 'Combined' })).toMatchObject({ items: [], nextCursor: null });
    for (const uid of [1, 2]) expect(await answer(w, 'mail_get', { id: idOf('Combined', 18, uid) })).toMatchObject({ code: 'not_found' });
    expect(w.at(ID).imap.commands().filter((c) => c.mailbox === 'Combined')).toEqual([]);
    // The flag is what does it: an ordinary folder of that name is shown.
    const ordinary = await world(seed(['\\HasNoChildren']), forAll(policy(folderRule('Bank'))));
    expect(itemsOf(await run(ordinary, 'mail_search', { accounts: [ID], folder: 'Combined' }))).toHaveLength(2);
  });

  it('a sender rule needs no folder: a view shows its mail, without the hidden message', async () => {
    const w = await world(messageSeed(true), forAll(policy(FROM_BANK)));
    expect(itemsOf(await run(w, 'mail_search', { accounts: [ID], folder: 'All Mail' })).map((m) => m.id)).toEqual([idOf('All Mail', 18, 3), idOf('All Mail', 18, 1)]);
  });
});

// =====================================================================================================================
describe('4. which policy applies', () => {
  const inbox = async (w: ProviderWorld): Promise<number> => itemsOf(await run(w, 'mail_search', { accounts: [ID] })).length;

  it('an account without its own entry follows the settings for all accounts, from its first request; its own entry replaces them; another account\'s is not it', async () => {
    expect(await inbox(await world(messageSeed(true), forAll(policy(FROM_BANK))))).toBe(2);
    expect(await inbox(await world(messageSeed(true), forOne(ID, policy(FROM_BANK))))).toBe(2);
    expect(await inbox(await world(messageSeed(true), { ...forAll(policy(FROM_BANK)), accounts: { [ID]: newFilterPolicy() } }))).toBe(3);
    expect(await inbox(await world(messageSeed(true), forOne('icloud', policy(FROM_BANK))))).toBe(3);
  });

  it('two accounts in one search are each judged by their own policy', async () => {
    const mail = { ...providerDef().mail!, imapHost: 'imap.other.example', smtpHost: 'smtp.other.example' };
    const w = await createProviderWorld({ filter: forOne('other', policy(FROM_BANK)), accounts: [{ id: ID, seed: messageSeed(true) },
      { id: 'other', seed: messageSeed(true), def: { address: 'o@example.org', user: 'o@example.org', mail } }] });
    const seen = itemsOf(await run(w, 'mail_search', { accounts: [ID, 'other'] })).map((m) => m.account);
    expect([seen.filter((a) => a === ID).length, seen.filter((a) => a === 'other').length]).toEqual([3, 2]);
  });

  it('a further Apple Account is filtered the same way through the iCloud connector', async () => {
    const def = { kind: 'icloud' as const, address: 'second@icloud.com', user: 'second@icloud.com', mail: { ...providerDef().mail!, ...ICLOUD_SERVERS.mail } };
    const w = await createProviderWorld({ accounts: [{ id: ID, seed: messageSeed(true), def }], filter: forAll(policy(FROM_BANK)) });
    expect(await inbox(w)).toBe(2);
    expect(w.connects).toEqual([{ hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' }]);
    expect(w.at(ID).imap.logins).toEqual([{ user: 'second@icloud.com', ok: true }]);
    const byFolder = await createProviderWorld({ accounts: [{ id: ID, seed: folderSeed(true), def }], filter: forAll(policy(folderRule('Bank'))) });
    expect(itemsOf(await run(byFolder, 'mail_search', { accounts: [ID], folder: 'All Mail' }))).toEqual([]);
  });

  it('a rule by role hides the folder that holds the role by its name alone (the wider names)', async () => {
    const seed = providerSeed({ mailboxes: [providerBox('INBOX', 11, [LUNCH]), providerBox('Archives', 16, [BANK_MAIL])] });
    const w = await world(seed, forAll(policy(folderRule('archive'))));
    expect(itemsOf(await run(w, 'mail_list_folders', { accounts: [ID] })).map((f) => f.name)).toEqual(['INBOX']);
    expect(await answer(w, 'mail_search', { accounts: [ID], folder: 'archive' })).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(await answer(w, 'mail_get', { id: idOf('Archives', 16, 2) })).toMatchObject({ code: 'not_found' });
  });
});

// =====================================================================================================================
describe('5. a filter that cannot be applied refuses', () => {
  it.each([['an unreadable section', UNREADABLE_SECTION, MAIL_FILTER_HINT], ['unreadable settings', UNREADABLE_SETTINGS, MAIL_FILTER_UNKNOWN_HINT]] as const)(
    '%s: every tool that reads or names stored mail, and no message is opened', async (_what, unreadable, hint) => {
      const w = await world(messageSeed(true), unreadable);
      const id = idOf('INBOX', 11, 1);
      for (const [what, tool, args] of [...LISTINGS, ...byId(id, idOf('INBOX', 11, 3))]) {
        // Searches answer it as their one source's error; the calls that make many connections stay under the login limit.
        w.state.quotas.clear();
        expect(await answer(w, tool, args), `${what} (${tool})`).toEqual({ code: 'upstream_unavailable', detail: { reason: 'mail_filter_unavailable', hint } });
      }
      const { imap, smtp } = w.at(ID);
      expect(imap.commands().filter((c) => ['EXAMINE', 'SELECT', 'UID FETCH', 'UID STORE', 'UID MOVE', 'APPEND'].includes(c.verb))).toEqual([]);
      expect(smtp.connections).toBe(0);
      // A draft that names no stored message still works.
      expect(await answer(w, 'mail_draft', { account: ID, to: ['friend@example.org'], subject: 's', body: 'b' })).toHaveProperty('ok');
    });

  it('the account\'s deps carry the request\'s filter; without one they stay without, which the Worker refuses', async () => {
    const w = await world(messageSeed(true), forAll(policy(FROM_BANK)));
    expect(accountDeps(w.deps, ID).mailFilter).toBe(w.deps.mailFilter);
    const bare = await world(messageSeed(true), 'absent');
    expect(filterUnwired(accountDeps(bare.deps, ID).mailFilter, false)).toBe(true);
  });
});
