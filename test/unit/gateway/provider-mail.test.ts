// S5a: mail of accounts at other providers, end to end over the mail tools: the real entry, call context, connector, session,
// SMTP client and egress, against in-memory servers (test/fakes/fake-providers.ts). What sits elsewhere: the contract and the
// outbound gate (tool-contract-mail.test.ts), sessions (sessions.test.ts), submission (send.test.ts), the canary and the hints
// (tool-layer.test.ts), the mail filter (mail-filter/provider-accounts.test.ts).
import { describe, expect, it } from 'vitest';
import { createIcloudMailEntry } from '../../../src/categories/mail/entry';
import { BridgeError } from '../../../src/core/errors';
import { encodeMessageId } from '../../../src/core/ids';
import { encodeGlobalId } from '../../../src/gateway/ids';
import { runToolCore } from '../../../src/gateway/tools';
import { accountDeps, sessionAccountOf } from '../../../src/gateway/accounts';
import { withImapSession } from '../../../src/gateway/sessions/imap';
import type { ProviderAccountDef } from '../../../src/settings/provider-doc';
import { FakeState } from '../../fakes/fake-state';
import {
  createProviderWorld, MAIL_HOST, PROVIDER_ADDRESS, providerBox, providerDef, providerMessage, providerSeed, SMTP_HOST, type ProviderWorld,
} from '../../fakes/fake-providers';
import { TEST_PASSWORD } from '../../fakes/test-deps';

type Json = Record<string, unknown>;
const run = async (w: ProviderWorld, name: string, args: Json): Promise<Json> =>
  await runToolCore(name, args, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx }) as Json;
const itemsOf = (r: Json): Json[] => r.items as Json[];
const idOf = (account: string, mailbox: string, uv: number, uid: number): string => encodeGlobalId('message', account, encodeMessageId(mailbox, uv, uid), () => 'icloud');
const SEND = { account: 'fastmail', to: ['friend@example.org'], subject: 'Hello', body: 'x' };
const mail = (over: Partial<NonNullable<ReturnType<typeof providerDef>['mail']>>) => ({ mail: { ...providerDef().mail!, ...over } });

describe('the cached folder list is of one server, one user and one account of an id', () => {
  const folders = async (w: ProviderWorld): Promise<readonly { name: string; flags: readonly string[] }[]> => {
    const d = accountDeps(w.deps, 'fastmail');
    return (await withImapSession(d, w.sctx, sessionAccountOf(d, 'fastmail'), 'read', (s) => s.folders())).entries;
  };
  const listed = (w: ProviderWorld): number => w.at('fastmail').imap.sent('LIST').length;
  /** On the other server "Archive" is a combined folder: with the old list, a folder rule would not hide what it lists. */
  const combined = providerSeed({ mailboxes: [providerBox('INBOX', 11), providerBox('Archive', 16, [], ['\\HasNoChildren', '\\All'])] });

  it('another host, another user, or the id used again: listed anew; nothing changed: the cache is used', async () => {
    const state = new FakeState({ now: () => Date.now() });
    const world = (def: Partial<ProviderAccountDef>, seed = combined) => createProviderWorld({ state, accounts: [{ id: 'fastmail', def, seed }] });
    const first = await world({}, providerSeed());
    await folders(first);
    expect(listed(first)).toBeGreaterThan(0);
    const same = await world({});
    await folders(same);
    expect(listed(same)).toBe(0);
    // Each differs from the one before it: the host; then the user; then the id is added again as it first was.
    for (const def of [mail({ imapHost: 'imap.other.example' }), { user: 'bob@example.org' }, {}]) {
      const w = await world(def);
      expect((await folders(w)).find((f) => f.name === 'Archive')!.flags, JSON.stringify(def)).toContain('\\All');
      expect(listed(w), JSON.stringify(def)).toBeGreaterThan(0);
    }
  });
});

describe('several accounts beside each other', () => {
  it('one search over iCloud and two providers: merged newest first, each item and source its own account, each server its own login', async () => {
    const seedOf = (subject: string, uid: number) => providerSeed({ mailboxes: [providerBox('INBOX', 11, [providerMessage(uid, subject)])] });
    const w = await createProviderWorld({
      icloud: { seed: seedOf('Apple', 5), password: TEST_PASSWORD },
      accounts: [{ id: 'fastmail', seed: seedOf('First', 9) }, { id: 'other', password: 'fake-other-password', seed: seedOf('Second', 7),
        def: { tag: 'work', address: 'o@example.org', user: 'o', ...mail({ imapHost: 'imap.other.example', smtpHost: 'smtp.other.example' }) } }],
    });
    const r = await run(w, 'mail_search', { accounts: ['icloud', 'fastmail', 'other'] });
    expect(itemsOf(r).map((x) => [x.account, x.tags, x.id])).toEqual([
      ['fastmail', ['personal'], idOf('fastmail', 'INBOX', 11, 9)], ['other', ['work'], idOf('other', 'INBOX', 11, 7)], ['icloud', ['personal'], idOf('icloud', 'INBOX', 11, 5)],
    ]);
    expect((r.sources as Json[]).map((s) => [s.account, s.status])).toEqual([['icloud', 'ok'], ['fastmail', 'ok'], ['other', 'ok']]);
    expect(w.connects.map((c) => c.hostname).sort()).toEqual(['imap.mail.me.com', 'imap.other.example', MAIL_HOST]);
    expect([w.icloud!.logins, w.at('fastmail').imap.logins, w.at('other').imap.logins]).toEqual([
      [{ user: 'owner@icloud.com', ok: true }], [{ user: PROVIDER_ADDRESS, ok: true }], [{ user: 'o', ok: true }]]);
    // iCloud's own calls keep their keys; each account has its own folder cache.
    const keys = w.state.calls.filter((c) => c.method === 'cachePut').map((c) => c.args[0]).sort();
    expect(keys).toEqual(['c:fastmail:mail:folders', 'c:other:mail:folders', 'mail:folders']);
  });

  it('an id of one account is read at that account, whatever the other holds under the same mailbox and number', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }, { id: 'other', seed: providerSeed({ mailboxes: [providerBox('INBOX', 11, [providerMessage(1, 'Elsewhere')])] }),
      def: { address: 'o@example.org', user: 'o', ...mail({ imapHost: 'imap.other.example', smtpHost: 'smtp.other.example' }) } }] });
    expect(JSON.stringify(await run(w, 'mail_get', { id: idOf('fastmail', 'INBOX', 11, 1) }))).toContain('Lunch');
    expect(JSON.stringify(await run(w, 'mail_get', { id: idOf('other', 'INBOX', 11, 1) }))).toContain('Elsewhere');
  });

  it('one account without its password does not keep the others from answering: its source says why', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }, { id: 'keyless', password: null, def: { address: 'k@example.org', user: 'k@example.org', ...mail({ imapHost: 'imap.k.example', smtpHost: 'smtp.k.example' }) } }] });
    const r = await run(w, 'mail_search', { accounts: ['fastmail', 'keyless'] });
    expect([itemsOf(r).length, r.partial]).toEqual([2, true]);
    expect((r.sources as Json[])[1]).toMatchObject({ account: 'keyless', status: 'error', code: 'disabled', reason: 'account_password_missing' });
    expect(w.connects.map((c) => c.hostname)).toEqual([MAIL_HOST]);
  });
});

describe('the Sent copy', () => {
  it('Pyramid saves one, read, in the folder that holds the role', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: mail({ folders: { sent: 'Archive' } }) }] });
    expect(await run(w, 'mail_send', SEND)).toMatchObject({ disposition: 'sent', sentCopySaved: true });
    const { imap, smtp } = w.at('fastmail');
    expect(imap.messages('Archive')).toMatchObject([{ flags: ['\\Seen'] }]);
    expect(imap.messages('Archive')![0]!.raw).toBe(smtp.mails[0]!.data);
    expect(imap.messages('Sent')).toEqual([]);
  });

  it('serverSavesSent: no second copy, and the result says one is there; a draft is still Pyramid\'s to save', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: mail({ serverSavesSent: true }) }] });
    expect(await run(w, 'mail_send', SEND)).toMatchObject({ disposition: 'sent', sentCopySaved: true, outcome: 'Sent from Fastmail.' });
    const { imap, smtp } = w.at('fastmail');
    expect(smtp.mails).toHaveLength(1);
    expect(imap.sent('APPEND')).toEqual([]);
    expect(w.state.callCount('claimOnce')).toBe(0);
    expect(await run(w, 'mail_send', { ...SEND, to: ['stranger@example.net'] })).toMatchObject({ disposition: 'draft', sentCopySaved: null });
    expect(imap.messages('Drafts')).toHaveLength(1);
  });

  it('no Sent folder: the mail is sent all the same, and the result says no copy was saved', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', seed: providerSeed({ mailboxes: [providerBox('INBOX', 11), providerBox('Drafts', 13)] }) }] });
    expect(await run(w, 'mail_send', SEND)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(w.at('fastmail').smtp.mails).toHaveLength(1);
  });
});

describe('servers that differ', () => {
  it('a move: MOVE where the server has it, else COPY, \\Deleted and UID EXPUNGE of exactly that message', async () => {
    const args = { account: 'fastmail', ids: [idOf('fastmail', 'INBOX', 11, 1)], remove: true };
    const modern = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    expect((await run(modern, 'mail_update', args)).results).toMatchObject([{ ok: true, newId: idOf('fastmail', 'Archive', 16, 1), removal: 'archived' }]);
    expect(modern.at('fastmail').imap.sent('UID MOVE')).toHaveLength(1);
    const older = await createProviderWorld({ accounts: [{ id: 'fastmail', seed: providerSeed({ capabilities: ['IMAP4rev1', 'SASL-IR', 'UIDPLUS'] }) }] });
    expect((await run(older, 'mail_update', args)).results).toMatchObject([{ ok: true, removal: 'archived' }]);
    expect(older.at('fastmail').imap.sent('UID MOVE')).toEqual([]);
    expect(older.at('fastmail').imap.sent('UID EXPUNGE').map((c) => c.args)).toEqual(['1']);
    for (const w of [modern, older]) expect([w.at('fastmail').imap.messages('INBOX')!.map((m) => m.uid), w.at('fastmail').imap.messages('Archive')!.length]).toEqual([[2], 1]);
  });

  it('folders under INBOX with a dot, no special-use flag: the roles are found and a path has its segments', async () => {
    const dot = (name: string, uv: number) => ({ ...providerBox(name, uv), delimiter: '.' });
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', seed: providerSeed({ mailboxes: [dot('INBOX', 1), dot('INBOX.Sent', 2), dot('INBOX.Drafts', 3), dot('INBOX.Trash', 4), dot('INBOX.Projects.2026', 5)] }) }] });
    expect(itemsOf(await run(w, 'mail_list_folders', { accounts: ['fastmail'] })).map((f) => [f.name, f.path, f.role])).toEqual([
      ['INBOX', ['INBOX'], 'inbox'], ['INBOX.Sent', ['INBOX', 'Sent'], 'sent'], ['INBOX.Drafts', ['INBOX', 'Drafts'], 'drafts'], ['INBOX.Trash', ['INBOX', 'Trash'], 'trash'],
      ['INBOX.Projects.2026', ['INBOX', 'Projects', '2026'], null],
    ]);
  });

  it('port 587: the send goes through STARTTLS; the reading is untouched by it', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: mail({ smtpPort: 587 }) }] });
    expect(await run(w, 'mail_send', SEND)).toMatchObject({ disposition: 'sent' });
    expect(w.connects).toContainEqual({ hostname: SMTP_HOST, port: 587, secureTransport: 'starttls' });
    expect(w.at('fastmail').smtp.verbs.filter((v) => v.endsWith('plain'))).toEqual(['EHLO plain', 'STARTTLS plain']);
  });
});

describe('the entry', () => {
  it('an account that is not a provider account has none: disabled, before anything', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    for (const id of ['nobody', 'constructor']) {
      expect(() => createIcloudMailEntry(w.deps, w.sctx, id), id).toThrow(BridgeError);
    }
    expect(w.state.calls).toEqual([]);
  });

  it('given the request\'s deps it makes the account\'s own: the draft is from the account\'s address', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }] });
    const r = await createIcloudMailEntry(w.deps, w.sctx, 'fastmail').saveDraft({ to: ['x@example.net'], subject: 's', body: 'b' });
    expect(r.messageIdHeader).toMatch(/@example\.org>$/);
    expect(w.at('fastmail').imap.messages('Drafts')![0]!.raw).toMatch(new RegExp(`^From: <?${PROVIDER_ADDRESS.replace('.', '\\.')}>?\\r$`, 'm'));
  });
});
