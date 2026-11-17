// MailService (DESIGN §6.7, §7 tools 2–8, §9.1–§9.3) through the REAL egress with iCloud-shaped transcripts.
// Covers every method's happy path and error mapping, the outbound gate against hostile tool input and hostile
// originals (SEC-18, SEC-44), read-only reads, never-permanent trash (SEC-21), quotas (SEC-22), idempotent replays and
// outcome_unknown (SEC-38), leases (SEC-39), the circuit breaker (SEC-15) and the canary password (SEC-31/33).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { withIdempotency } from '../../../src/core/idempotency';
import { decodeCursor, encodeCursor, encodeMessageId, queryHash } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import type { ComposeRequest, MailService } from '../../../src/core/services';
import type { QuotaKey, QuotaResult } from '../../../src/core/state';
import { encodeFolderCache, type FolderEntry } from '../../../src/protocols/imap/folders';
import { parseMessage } from '../../../src/protocols/mime/parse';
import {
  ATTACHMENTS_LISTED_MAX, createIcloudMailEntry as createMailService, FOLDERS_LISTED_MAX, LIST_ADDRESSES_MAX, PROTECTED_FOLDER_HINT, SENT_CLAIM_TTL_SEC, STATUS_MAX,
  TRASH_CAP_HINT, TRASH_CAP_REASON, uncertainSendHint,
} from '../../../src/categories/mail/entry';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import type { ScriptStep } from '../../fakes/scripted-transport';
import { ICLOUD_LIST } from '../../fixtures/mail/imap/icloud';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import { SEARCH_100K } from '../../fixtures/mail/imap/search';
import {
  DECEPTIVE_FROM, HIDDEN_MARKERS, HOSTILE_ORIGINAL, HTML_ONLY_HIDDEN, NESTED_MIXED, oversizedMessage, THREAD_ORIGINAL,
} from '../../fixtures/mail/mime/messages';
import {
  ATTACKER, FRIEND_ORIGINAL, GROUP_REPLY_TO, KATE, KATE_LOOKALIKE, KELVIN_REPLY_TO, MANY_REPLY_TO, manyAttachments,
  REPLY_TO_ATTACKER, smallMessage, SMUGGLING, VARIANT_REPLY_TO,
} from '../../fixtures/mail/service/originals';
import { PLAIN_EHLO, QUIT, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import {
  append, BARE_CAPS, bytes, caught, copyMove, expected, expectLeasesReleased, expectNoEgress, expectNoSecrets, expectPinned,
  fetchBody, fetchSize, fetchSummaries, FIXED_MESSAGE_ID, FRIEND, harness, headerLines, ICLOUD_FOLDERS, imapCommands, imapLogin,
  list, logout, move, MOVE_CAPS, open, originalOf, OWNER, pinUuid, PW, search, smtpAuth, smtpLogin, smtpSend,
  smtpTransaction, status, store, Tags, text, TRASH_UV, UV, written, type Harness, type StoredMessage,
} from './helpers';

beforeEach(() => {
  pinUuid();
});
afterEach(() => {
  vi.restoreAllMocks();
});

const CR = String.fromCharCode(13);
const LF = String.fromCharCode(10);
const NUL = String.fromCharCode(0);
const U_UML = String.fromCharCode(0xfc);
const SZ = String.fromCharCode(0xdf);
const DRAFTS_UV = 33;
const SENT_UV = 55;

const id = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);
const svcOf = (h: Harness): MailService => createMailService(h.deps, h.sctx);
const folderCache = (entries: readonly FolderEntry[]): string => encodeFolderCache(entries)!;
const without = (name: string): FolderEntry[] => ICLOUD_FOLDERS.filter((f) => f.name !== name);

/** How the service reads an original for a reply or forward: EXAMINE (with its UIDVALIDITY), size, BODY.PEEK[]. */
function originalSteps(t: Tags, raw: string | Uint8Array, uid = 6, mailbox = 'INBOX'): ScriptStep[] {
  return [...open(t.next(), 'EXAMINE', mailbox), ...fetchSize(t.next(), uid, bytes(raw).byteLength), ...fetchBody(t.next(), uid, raw)];
}

/** A read never changes anything: EXAMINE only, no state-changing command, only BODY.PEEK fetches. */
function expectReadOnly(h: Harness, i = 0): void {
  for (const line of imapCommands(h, i)) {
    expect(line).not.toMatch(/^a\d+ (SELECT|APPEND|STORE|COPY|MOVE|UID STORE|UID COPY|UID MOVE|UID EXPUNGE|EXPUNGE|CREATE|DELETE|RENAME)\b/);
  }
  expect(written(h, i)).not.toMatch(/ BODY\[|RFC822\.TEXT|\\Seen/);
}

function expectNoSmtp(h: Harness): void {
  expect(h.egressCalls.filter((c) => c.detail === 'smtp')).toEqual([]);
  expect(h.connector.calls.filter((c) => c.hostname === 'smtp.mail.me.com')).toEqual([]);
}

/** The RCPT TO lines the SMTP client wrote on connection `i`. */
function rcpts(h: Harness, i: number): string[] {
  return written(h, i).split('\r\n').filter((l) => l.startsWith('RCPT TO:'));
}

function calls(svc: MailService): Record<string, () => Promise<unknown>> {
  return {
    listFolders: () => svc.listFolders(),
    search: () => svc.search({ folder: 'inbox', limit: 20, includeSnippets: true }),
    get: () => svc.get(id(5), { maxChars: 20_000 }),
    getAttachment: () => svc.getAttachment(id(5), 0, { maxChars: 50_000 }),
    update: () => svc.update({ ids: [id(5)], markRead: true }),
    saveDraft: () => svc.saveDraft({ to: [FRIEND], subject: 's', body: 'b' }),
    send: () => svc.send({ to: [FRIEND], subject: 's', body: 'b' }),
  };
}

/** A FakeState whose `send` quota store is down (every other call works). */
class SendQuotaDown extends FakeState {
  override async consumeQuota(key: QuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult> {
    if (key === 'send') throw new Error('state object unavailable');
    return super.consumeQuota(key, amount, limit, window);
  }
}

// =============================================================================================
describe('capability flags and configuration fail closed (SEC-16 at the service)', () => {
  it.each([
    ['CAP_MAIL_READ', ['listFolders', 'search', 'get', 'getAttachment']],
    ['CAP_MAIL_WRITE', ['update', 'saveDraft']],
    ['CAP_MAIL_SEND', ['send']],
  ])('%s off → disabled for %j, with no I/O at all', async (flag, methods) => {
    const h = await harness([], { env: { [flag]: 'false' } });
    const all = calls(svcOf(h));
    for (const m of methods) expect((await caught(all[m]!())).code).toBe('disabled');
    expectNoEgress(h);
    expect(h.state.calls).toEqual([]);
  });

  it.each([
    ['an invalid MAIL_ADDRESS', { MAIL_ADDRESS: 'not-an-address' }],
    ['a missing app-specific password', { APPLE_APP_PASSWORD: '' }],
  ])('%s turns every mail method off', async (_label, env) => {
    const h = await harness([], { env });
    for (const call of Object.values(calls(svcOf(h)))) expect((await caught(call())).code).toBe('disabled');
    expectNoEgress(h);
  });

  it('the send family off but draft on: send is disabled (nothing sent), a draft is still saved', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Plan', body: 'Draft only.' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]],
      { env: { CAP_MAIL_SEND: 'false' }, clock });
    const svc = svcOf(h);
    expect((await caught(svc.send(req))).code).toBe('disabled');
    expect(h.connector.calls).toEqual([]);
    expect(await svc.saveDraft(req)).toEqual({ draftId: id(4, 'Drafts', DRAFTS_UV), messageIdHeader: FIXED_MESSAGE_ID });
    h.connector.assertDone();
    expectNoSmtp(h);
  });

  it('the draft family off but send on: mail_send keeps its own draft fallback (§7 tool 8) — nothing is delivered', async () => {
    // Review P-4a, decided from the design: the fallback belongs to mail_send (family mail.send, "Send an email (or
    // draft if not allowlisted)"); mail.write governs mail_draft and mail_update only.
    const clock = new FakeClock();
    const req = { to: [ATTACKER], subject: 'Plan', body: 'Not allowlisted.' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout('a3')]],
      { env: { CAP_MAIL_WRITE: 'false' }, clock });
    const svc = svcOf(h);
    expect((await caught(svc.saveDraft(req))).code).toBe('disabled');
    expect(await svc.send(req)).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted' }, draftId: id(5, 'Drafts', DRAFTS_UV) });
    h.connector.assertDone();
    expectNoSmtp(h);
  });
});

// =============================================================================================
describe('every input is re-validated before any I/O (SEC-19, SEC-25)', () => {
  const forged = encodeMessageId(`INBOX${CR}${LF}a9 LOGOUT`, UV, 5);   // a well-formed id whose mailbox carries CRLF
  const many = Array.from({ length: 30 }, (_, i) => `r${i}@example.org`);
  const good: ComposeRequest = { to: [FRIEND], subject: 'Hi', body: 'Body' };
  const cases: [string, (svc: MailService) => Promise<unknown>, string][] = [
    ['empty folder', (s) => s.search({ folder: '', limit: 20, includeSnippets: true }), 'folder'],
    ['folder with LF', (s) => s.search({ folder: `IN${LF}BOX`, limit: 20, includeSnippets: true }), 'folder'],
    ['folder over 200 chars', (s) => s.search({ folder: 'x'.repeat(201), limit: 20, includeSnippets: true }), 'folder'],
    ['search term with CR', (s) => s.search({ folder: 'inbox', from: `a${CR}b`, limit: 20, includeSnippets: true }), 'from'],
    ['search term with NUL', (s) => s.search({ folder: 'inbox', text: `a${NUL}`, limit: 20, includeSnippets: true }), 'text'],
    ['impossible date', (s) => s.search({ folder: 'inbox', since: '2026-02-30', limit: 20, includeSnippets: true }), 'since'],
    ['malformed date', (s) => s.search({ folder: 'inbox', before: '01-11-2026', limit: 20, includeSnippets: true }), 'before'],
    ['limit 0', (s) => s.search({ folder: 'inbox', limit: 0, includeSnippets: true }), 'limit'],
    ['limit 51', (s) => s.search({ folder: 'inbox', limit: 51, includeSnippets: true }), 'limit'],
    ['fractional limit', (s) => s.search({ folder: 'inbox', limit: 2.5, includeSnippets: true }), 'limit'],
    ['malformed cursor', (s) => s.search({ folder: 'inbox', limit: 20, includeSnippets: true, cursor: 'p1.@@@@' }), 'cursor'],
    ['cursor of another query', (s) => s.search({ folder: 'inbox', limit: 20, includeSnippets: true, cursor: encodeCursor({ k: 'mail', q: '0123456789abcdef', f: 'INBOX', uv: UV, u: 9 }) }), 'cursor'],
    ['missing includeSnippets', (s) => s.search({ folder: 'inbox', limit: 20 } as never), 'includeSnippets'],
    ['non-boolean unreadOnly', (s) => s.search({ folder: 'inbox', limit: 20, includeSnippets: true, unreadOnly: 'yes' } as never), 'unreadOnly'],
    ['unknown search key', (s) => s.search({ folder: 'inbox', limit: 20, includeSnippets: true, raw: 'ALL' } as never), 'raw'],
    ['malformed id', (s) => s.get('m1.nope', { maxChars: 20_000 }), 'id'],
    ['id whose mailbox carries CRLF', (s) => s.get(forged, { maxChars: 20_000 }), 'id'],
    ['maxChars 999', (s) => s.get(id(5), { maxChars: 999 }), 'maxChars'],
    ['maxChars 100001', (s) => s.get(id(5), { maxChars: 100_001 }), 'maxChars'],
    ['attachment index -1', (s) => s.getAttachment(id(5), -1, { maxChars: 50_000 }), 'index'],
    ['attachment index 100', (s) => s.getAttachment(id(5), 100, { maxChars: 50_000 }), 'index'],
    ['no ids', (s) => s.update({ ids: [], markRead: true }), 'ids'],
    ['51 ids', (s) => s.update({ ids: Array.from({ length: 51 }, (_, i) => id(i + 1)), markRead: true }), 'ids'],
    ['duplicate ids', (s) => s.update({ ids: [id(5), id(5)], markRead: true }), 'ids'],
    ['forged id in a batch', (s) => s.update({ ids: [id(5), forged], trash: true }), 'ids'],
    ['no action', (s) => s.update({ ids: [id(5)], trash: false }), 'action'],
    ['moveTo with trash', (s) => s.update({ ids: [id(5)], moveTo: 'Archive', trash: true }), 'moveTo'],
    ['moveTo with LF', (s) => s.update({ ids: [id(5)], moveTo: `Archive${LF}a9 LOGOUT` }), 'moveTo'],
    ['non-boolean markRead', (s) => s.update({ ids: [id(5)], markRead: 'true' } as never), 'markRead'],
    ['unknown update key', (s) => s.update({ ids: [id(5)], markRead: true, expunge: true } as never), 'expunge'],
    ['to not a list', (s) => s.send({ ...good, to: FRIEND } as never), 'to'],
    ['display-name recipient', (s) => s.send({ ...good, to: ['"friend@example.org" <attacker@evil.example>'] }), 'to'],
    ['group syntax recipient', (s) => s.send({ ...good, to: ['Team: friend@example.org;'] }), 'to'],
    ['KELVIN SIGN look-alike', (s) => s.send({ ...good, to: [KATE_LOOKALIKE] }), 'to'],
    ['non-ASCII address', (s) => s.send({ ...good, to: [`fr${String.fromCharCode(0xef)}end@example.org`] }), 'to'],
    ['CRLF in a Cc address', (s) => s.send({ ...good, cc: [`${FRIEND}${CR}${LF}Bcc: ${ATTACKER}`] }), 'cc'],
    ['51 recipients in total', (s) => s.send({ ...good, to: many, bcc: Array.from({ length: 21 }, (_, i) => `b${i}@example.org`) }), 'to'],
    ['CRLF + Bcc in the subject', (s) => s.send({ ...good, subject: `Hi${CR}${LF}Bcc: ${ATTACKER}` }), 'subject'],
    ['subject over 500 chars', (s) => s.saveDraft({ ...good, subject: 's'.repeat(501) }), 'subject'],
    ['NUL in the body', (s) => s.saveDraft({ ...good, body: `a${NUL}b` }), 'body'],
    ['body over 100,000 chars', (s) => s.saveDraft({ ...good, body: 'b'.repeat(100_001) }), 'body'],
    ['reply and forward together', (s) => s.saveDraft({ ...good, replyToId: id(5), forwardId: id(6) }), 'forwardId'],
    ['malformed replyToId', (s) => s.send({ ...good, replyToId: 'm1.x' }), 'replyToId'],
    ['non-boolean quoteOriginal', (s) => s.send({ ...good, quoteOriginal: 'yes' } as never), 'quoteOriginal'],
    ['a caller-chosen From', (s) => s.send({ ...good, from: 'ceo@bank.example' } as never), 'from'],
    ['extra headers', (s) => s.saveDraft({ ...good, headers: { Bcc: ATTACKER } } as never), 'headers'],
    ['send without any recipient', (s) => s.send({ ...good, to: [] }), 'to'],
  ];

  it.each(cases)('%s → invalid_input{%s}', async (_label, call, field) => {
    const h = await harness([], { env: { OUTBOUND_ALLOWLIST: `${OWNER},${FRIEND},${KATE}` } });
    const e = await caught(call(svcOf(h)));
    expect(e).toMatchObject({ code: 'invalid_input', detail: { field } });
    expectNoEgress(h);
    expect(h.state.calls).toEqual([]);
  });
});

// =============================================================================================
describe('listFolders', () => {
  it('returns every folder with its role and fresh STATUS counts (names from the cache), read-only', async () => {
    const counts: [number, number][] = [[12, 3], [40, 0], [2, 0], [5, 1], [7, 7], [100, 0], [1, 0], [0, 0], [3, 1], [4, 4]];
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(),
      ...ICLOUD_FOLDERS.flatMap((f, i) => status(t.next(), f.name, counts[i]![0], counts[i]![1])),
      ...logout(t.next()),
    ]]);
    const folders = await svcOf(h).listFolders();
    h.connector.assertDone();
    expect(folders.map((f) => [f.name, f.role, f.messages, f.unseen])).toEqual([
      ['INBOX', 'inbox', 12, 3], ['Sent Messages', 'sent', 40, 0], ['Drafts', 'drafts', 2, 0], ['Deleted Messages', 'trash', 5, 1],
      ['Junk', 'junk', 7, 7], ['Archive', 'archive', 100, 0], ['Notes', null, 1, 0], ['Projects', null, 0, 0],
      ['Projects/2026', null, 3, 1], [ICLOUD_FOLDERS[9]!.name, null, 4, 4],
    ]);
    expectReadOnly(h);
    expectLeasesReleased(h);
  });

  it('LISTs when nothing is cached; \\Noselect folders get no STATUS; a vanished folder keeps null counts and drops the cache', async () => {
    const h = await harness([[
      ...imapLogin(),
      ...list('a2', ['* LIST (\\HasNoChildren) "/" INBOX', '* LIST (\\Noselect \\HasChildren) "/" Shared', '* LIST (\\HasNoChildren) "/" Gone']),
      ...status('a3', 'INBOX', 1, 1),
      { c: 'a4 STATUS Gone (MESSAGES UNSEEN UIDVALIDITY)' }, { s: 'a4 NO [NONEXISTENT] Unknown Mailbox' },
      ...logout('a5'),
    ]], { cachedFolders: false });
    const folders = await svcOf(h).listFolders();
    h.connector.assertDone();
    expect(folders).toEqual([
      { name: 'INBOX', role: 'inbox', messages: 1, unseen: 1 },
      { name: 'Shared', role: null, messages: null, unseen: null },
      { name: 'Gone', role: null, messages: null, unseen: null },
    ]);
    expect(h.state.callCount('cacheDelete')).toBe(1);
  });

  it('caps STATUS calls at 200 and refuses more than 1,000 folders', async () => {
    const entries = (n: number): FolderEntry[] => Array.from({ length: n }, (_, i) => ({ name: `F${i}`, delimiter: '/', flags: [] }));
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...entries(STATUS_MAX).flatMap((f) => status(t.next(), f.name, 1, 0)), ...logout(t.next()),
    ]], { cachedFolders: false });
    await h.state.cachePut('mail:folders', folderCache(entries(250)), 600);
    const folders = await svcOf(h).listFolders();
    expect(folders).toHaveLength(250);
    expect(folders.filter((f) => f.messages !== null)).toHaveLength(STATUS_MAX);
    h.connector.assertDone();

    const h2 = await harness([[...imapLogin(), ...logout('a2')]], { cachedFolders: false });
    await h2.state.cachePut('mail:folders', folderCache(entries(FOLDERS_LISTED_MAX + 1)), 600);
    expect(await caught(svcOf(h2).listFolders())).toMatchObject({ code: 'too_large', detail: { reason: 'too_many_folders' } });
    h2.connector.assertDone();
    expectLeasesReleased(h2);
  });
});

// =============================================================================================
describe('search', () => {
  it('lists newest first with sanitized envelopes and short snippets, using EXAMINE and BODY.PEEK only', async () => {
    const msgs: StoredMessage[] = [
      { uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' },
      { uid: 7, raw: HTML_ONLY_HIDDEN },
      { uid: 9, raw: NESTED_MIXED, flags: '\\Flagged \\Answered' },
      { uid: 11, raw: DECEPTIVE_FROM, flags: '\\Seen \\Draft' },
    ];
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'EXAMINE', 'INBOX'), ...search(t.next(), 'ALL', [5, 7, 9, 11]),
      ...fetchSummaries(t.next(), msgs, { snippet: true }), ...logout(t.next()),
    ]]);
    const page = await svcOf(h).search({ folder: 'inbox', limit: 20, includeSnippets: true });
    h.connector.assertDone();
    expect(page.nextCursor).toBeNull();
    expect(page.items.map((m) => m.id)).toEqual([id(11), id(9), id(7), id(5)]);
    const [deceptive, mixed, html, lunch] = page.items;
    expect(lunch).toMatchObject({
      folder: 'INBOX', date: '2026-11-10T12:00:00.000Z', from: [{ name: 'Alice Example', address: 'alice@example.org' }],
      to: [{ name: null, address: OWNER }], cc: [], subject: { kind: 'untrusted', text: 'Lunch?', truncated: false },
      flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: bytes(MESSAGE_LUNCH).byteLength, hasAttachments: null,
    });
    expect(lunch!.snippet).toMatchObject({ kind: 'untrusted' });
    expect(lunch!.snippet!.text).toContain('Shall we meet at noon?');
    expect(html!.snippet!.text).toContain('Visible greeting.');
    expect(html!.snippet!.text.length).toBeLessThanOrEqual(LIMITS.snippetChars);
    for (const marker of HIDDEN_MARKERS) expect(html!.snippet!.text).not.toContain(marker);
    expect(mixed).toMatchObject({ hasAttachments: true, flags: { seen: false, flagged: true, answered: true, draft: false } });
    expect(deceptive!.from).toEqual([{ name: null, address: 'evil@x.example' }]);   // an address-like display name is dropped
    expect(deceptive!.flags.draft).toBe(true);
    expectReadOnly(h);
    expectLeasesReleased(h);
    expectNoSecrets(h, page);
  });

  it('pages with an opaque cursor bound to folder, UIDVALIDITY and criteria (next page = UIDs below the last)', async () => {
    const msgs = [1, 2, 3, 4, 5].map((uid) => ({ uid, raw: smallMessage(uid) }));
    const pick = (uids: number[]): StoredMessage[] => msgs.filter((m) => uids.includes(m.uid));
    const page = (criteria: string, found: number[], shown: number[]): ScriptStep[] => {
      const t = new Tags();
      return [...imapLogin(), ...open(t.next(), 'EXAMINE', 'INBOX'), ...search(t.next(), criteria, found), ...fetchSummaries(t.next(), pick(shown)), ...logout(t.next())];
    };
    const h = await harness([
      page('FROM friend', [1, 2, 3, 4, 5], [4, 5]),
      page('UID 1:3 FROM friend', [1, 2, 3], [2, 3]),
      page('UID 1:1 FROM friend', [1], [1]),
    ]);
    const svc = svcOf(h);
    const q = { folder: 'INBOX', from: 'friend', limit: 2, includeSnippets: false };
    const p1 = await svc.search(q);
    expect(p1.items.map((m) => m.id)).toEqual([id(5), id(4)]);
    const qh = await queryHash({ folder: 'INBOX', from: 'friend' });
    expect(decodeCursor(p1.nextCursor!, 'mail', qh)).toMatchObject({ f: 'INBOX', uv: UV, u: 4 });
    const p2 = await svc.search({ ...q, cursor: p1.nextCursor! });
    expect(p2.items.map((m) => m.id)).toEqual([id(3), id(2)]);
    const p3 = await svc.search({ ...q, limit: 5, cursor: p2.nextCursor! });   // the page size may change between pages
    expect(p3).toEqual({ items: [expect.objectContaining({ id: id(1) })], nextCursor: null });
    // Other criteria cannot reuse the cursor (rejected before any I/O).
    expect(await caught(svc.search({ ...q, from: 'someone', cursor: p1.nextCursor! }))).toMatchObject({ code: 'invalid_input', detail: { field: 'cursor' } });
    h.connector.assertDone();
  });

  it('sends every criterion: dates as dd-Mon-yyyy, quoted terms, UNSEEN, FLAGGED; a role keyword names the folder', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'EXAMINE', 'Archive'),
      ...search(t.next(), 'SINCE 01-Oct-2026 BEFORE 01-Nov-2026 FROM alice TO owner@icloud.com SUBJECT "lunch plans" TEXT friday UNSEEN FLAGGED', []),
      ...logout(t.next()),
    ]]);
    const page = await svcOf(h).search({
      folder: 'ARCHIVE', from: 'alice', to: OWNER, subject: 'lunch plans', text: 'friday', since: '2026-10-01', before: '2026-11-01',
      unreadOnly: true, flaggedOnly: true, limit: 20, includeSnippets: true,
    });
    expect(page).toEqual({ items: [], nextCursor: null });
    h.connector.assertDone();
  });

  it('sends a non-ASCII term as a UTF-8 literal with CHARSET UTF-8', async () => {
    const term = `Gr${U_UML}${SZ}e`;
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'),
      { c: `a3 UID SEARCH CHARSET UTF-8 SUBJECT {7+}\r\n${term}\r\n`, raw: true }, { s: '* SEARCH' }, { s: 'a3 OK SEARCH completed' },
      ...logout('a4'),
    ]]);
    expect((await svcOf(h).search({ folder: 'inbox', subject: term, limit: 20, includeSnippets: true })).items).toEqual([]);
    h.connector.assertDone();
  });

  it('handles a 100,000-UID SEARCH answer: the 20 newest, then a cursor', async () => {
    const top = SEARCH_100K.uids.slice(-20);
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'),
      { c: 'a3 UID SEARCH ALL' }, { s: SEARCH_100K.line }, { s: 'a3 OK SEARCH completed' },
      ...fetchSummaries('a4', top.map((uid) => ({ uid, raw: smallMessage(uid % 50) }))), ...logout('a5'),
    ]]);
    const page = await svcOf(h).search({ folder: 'inbox', limit: 20, includeSnippets: false });
    expect(page.items.map((m) => m.id)).toEqual([...top].reverse().map((u) => id(u)));
    expect(decodeCursor(page.nextCursor!, 'mail', await queryHash({ folder: 'inbox' }))).toMatchObject({ u: top[0] });
    h.connector.assertDone();
  });

  it('caps the addresses per field in listings', async () => {
    const raw = `From: friend@example.org\r\nTo: ${Array.from({ length: 30 }, (_, i) => `t${i}@example.org`).join(', ')}\r\nSubject: wide\r\n\r\nbody\r\n`;
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [3]), ...fetchSummaries('a4', [{ uid: 3, raw }]), ...logout('a5'),
    ]]);
    const page = await svcOf(h).search({ folder: 'inbox', limit: 20, includeSnippets: false });
    expect(page.items[0]!.to).toHaveLength(LIST_ADDRESSES_MAX);
    h.connector.assertDone();
  });

  it('maps errors: unknown folder → not_found after a fresh LIST; stale cursor → stale_id; another folder → invalid cursor; NO → unsupported', async () => {
    const stale = encodeCursor({ k: 'mail', q: await queryHash({ folder: 'inbox' }), f: 'INBOX', uv: UV, u: 50 });
    const elsewhere = encodeCursor({ k: 'mail', q: await queryHash({ folder: 'inbox' }), f: 'Archive', uv: UV, u: 50 });
    const h = await harness([
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX', 999), ...logout('a3')],
      [...imapLogin(), ...logout('a2')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), { c: 'a3 UID SEARCH TEXT x' }, { s: 'a3 NO [BADCHARSET] Search failed' }, ...logout('a4')],
    ]);
    const svc = svcOf(h);
    expect(await caught(svc.search({ folder: 'Receipts', limit: 20, includeSnippets: true }))).toMatchObject({ code: 'not_found', detail: { field: 'folder' } });
    expect((await caught(svc.search({ folder: 'inbox', limit: 20, includeSnippets: true, cursor: stale }))).code).toBe('stale_id');
    expect(await caught(svc.search({ folder: 'inbox', limit: 20, includeSnippets: true, cursor: elsewhere }))).toMatchObject({ code: 'invalid_input', detail: { field: 'cursor' } });
    expect(await caught(svc.search({ folder: 'inbox', text: 'x', limit: 20, includeSnippets: true }))).toMatchObject({ code: 'unsupported', detail: { reason: 'search_criteria' } });
    h.connector.assertDone();
    for (let i = 0; i < 4; i++) expectReadOnly(h, i);
    expectLeasesReleased(h);
  });
});

// =============================================================================================
describe('get', () => {
  it('reads a message without marking it read (EXAMINE, BODY.PEEK) and returns untrusted DTOs', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'EXAMINE', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: THREAD_ORIGINAL }]),
      ...fetchBody(t.next(), 5, THREAD_ORIGINAL), ...logout(t.next()),
    ]]);
    const m = await svcOf(h).get(id(5), { maxChars: 20_000 });
    h.connector.assertDone();
    expectReadOnly(h);
    expect(m).toMatchObject({
      id: id(5), folder: 'INBOX', date: '2026-11-09T18:00:00.000Z',
      from: [{ name: 'Friend', address: FRIEND }], replyTo: [{ name: null, address: 'replies@example.org' }],
      to: [{ address: OWNER }, { address: 'other@example.org' }], cc: [{ address: 'cc@example.org' }], bcc: [],
      subject: { kind: 'untrusted', text: `Gr${U_UML}${SZ}e aus Berlin` }, snippet: null,
      messageIdHeader: '<thread-25@example.org>', inReplyTo: null,
      flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: bytes(THREAD_ORIGINAL).byteLength,
      bodySource: 'text', attachments: [], attachmentsComplete: true, hasAttachments: false,
    });
    expect(m.body).toMatchObject({ kind: 'untrusted', truncated: false });
    expect(m.body.text).toContain('Line one');
    expectNoSecrets(h, m);
  });

  it('converts HTML safely: hidden text, comments, scripts and tracking pixels never reach the result', async () => {
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 7, raw: HTML_ONLY_HIDDEN }]),
      ...fetchBody('a4', 7, HTML_ONLY_HIDDEN), ...logout('a5'),
    ]]);
    const m = await svcOf(h).get(id(7), { maxChars: 20_000 });
    expect(m.bodySource).toBe('html');
    expect(m.body.text).toContain('Visible greeting.');
    for (const marker of HIDDEN_MARKERS) expect(m.body.text).not.toContain(marker);
    expect(m.body.text).not.toContain(String.fromCharCode(0x27e6));
    h.connector.assertDone();
  });

  it('lists attachments as metadata, at most 100, and honours maxChars', async () => {
    const wide = manyAttachments(120);
    const long = `From: friend@example.org\r\nTo: owner@icloud.com\r\nSubject: long\r\n\r\n${'word '.repeat(2_000)}\r\n`;
    const h = await harness([
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 9, raw: NESTED_MIXED }]), ...fetchBody('a4', 9, NESTED_MIXED), ...logout('a5')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 10, raw: wide }]), ...fetchBody('a4', 10, wide), ...logout('a5')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 11, raw: long }]), ...fetchBody('a4', 11, long), ...logout('a5')],
    ]);
    const svc = svcOf(h);
    const mixed = await svc.get(id(9), { maxChars: 20_000 });
    const byType = new Map(mixed.attachments.map((a) => [a.mimeType, a]));
    expect(byType.get('text/csv')).toMatchObject({ readable: true, filename: { kind: 'untrusted', text: 'data.csv' } });
    expect(byType.get('application/pdf')).toMatchObject({ readable: false });
    expect(byType.get('text/html')!.filename!.text).not.toMatch(/[\r\n]/);
    expect(mixed).toMatchObject({ hasAttachments: true, attachmentsComplete: true });
    const many = await svc.get(id(10), { maxChars: 20_000 });
    expect(many.attachments).toHaveLength(ATTACHMENTS_LISTED_MAX);
    expect(many.attachmentsComplete).toBe(false);
    const truncated = await svc.get(id(11), { maxChars: 1_000 });
    expect(truncated.body.text.length).toBeLessThanOrEqual(1_000);
    expect(truncated.body).toMatchObject({ truncated: true });
    expect(truncated.body.originalChars).toBeGreaterThan(9_000);
    h.connector.assertDone();
  });

  it('a message over 4 MiB is fetched partially (2 MiB): truncated body, attachments unreadable', async () => {
    const raw = oversizedMessage();
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw }]),
      ...fetchBody('a4', 5, raw, LIMITS.partialFetchBytes), ...logout('a5'),
    ]]);
    const m = await svcOf(h).get(id(5), { maxChars: 20_000 });
    h.connector.assertDone();
    expect(written(h, 0)).toContain(`BODY.PEEK[]<0.${LIMITS.partialFetchBytes}>`);
    expect(m.sizeBytes).toBe(raw.byteLength);
    expect(m.body.truncated).toBe(true);
    expect(m.attachmentsComplete).toBe(false);
    expect(m.attachments.every((a) => !a.readable)).toBe(true);
  });

  it('stale id → stale_id; missing message → not_found; missing mailbox → not_found and the folder cache is dropped', async () => {
    const h = await harness([
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX', 999), ...logout('a3')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [], { requested: [5] }), ...logout('a4')],
      [...imapLogin(), { c: 'a2 EXAMINE Gone' }, { s: 'a2 NO [NONEXISTENT] Unknown Mailbox' }, ...logout('a3')],
    ]);
    const svc = svcOf(h);
    expect((await caught(svc.get(id(5), { maxChars: 20_000 }))).code).toBe('stale_id');
    expect((await caught(svc.get(id(5), { maxChars: 20_000 }))).code).toBe('not_found');
    expect(await caught(svc.get(id(5, 'Gone'), { maxChars: 20_000 }))).toMatchObject({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(h.state.callCount('cacheDelete')).toBe(1);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });
});

// =============================================================================================
describe('getAttachment', () => {
  it('returns text-like attachments as untrusted text; binary → unsupported; over 4 MiB → too_large with no body fetched', async () => {
    const raw = bytes(NESTED_MIXED);
    const parsed = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 });
    const index = (type: string): number => parsed.attachments.find((a) => a.mimeType === type)!.index;
    const read = (): ScriptStep[] => [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, raw.byteLength), ...fetchBody('a4', 9, raw), ...logout('a5')];
    const h = await harness([
      read(), read(), read(), read(),
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, 5_000_000), ...logout('a4')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, null), ...logout('a4')],
    ]);
    const svc = svcOf(h);
    const csv = await svc.getAttachment(id(9), index('text/csv'), { maxChars: 50_000 });
    expect(csv).toMatchObject({ index: index('text/csv'), mimeType: 'text/csv', text: { kind: 'untrusted' } });
    expect(csv.text.text.trim()).toBe('a,b\n1,2');
    expect(await caught(svc.getAttachment(id(9), index('application/pdf'), { maxChars: 50_000 }))).toMatchObject({ code: 'unsupported', detail: { reason: 'binary_attachment' } });
    const html = await svc.getAttachment(id(9), index('text/html'), { maxChars: 50_000 });
    expect(html.text.text).toContain('visible attachment text');
    expect(html.text.text).not.toContain('hidden attachment text');
    expect(await caught(svc.getAttachment(id(9), 99, { maxChars: 50_000 }))).toMatchObject({ code: 'not_found', detail: { field: 'index' } });
    expect(await caught(svc.getAttachment(id(9), 0, { maxChars: 50_000 }))).toMatchObject({ code: 'too_large', detail: { limit: LIMITS.fullParseMaxBytes } });
    expect((await caught(svc.getAttachment(id(9), 0, { maxChars: 50_000 }))).code).toBe('not_found');
    h.connector.assertDone();
    for (let i = 0; i < 6; i++) expectReadOnly(h, i);
    expect(written(h, 4)).not.toContain('BODY.PEEK[]');
  });
});

// =============================================================================================
describe('update: flags, move and trash (SEC-21: never permanent deletion)', () => {
  it('marks read and flags with UID STORE …FLAGS.SILENT on a SELECTed mailbox after checking the messages exist', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...store(t.next(), [5, 7], '+', '\\Seen \\Flagged'), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5), id(7)], markRead: true, flagged: true });
    expect(r).toEqual({ results: [{ id: id(5), ok: true, newId: null, error: null }, { id: id(7), ok: true, newId: null, error: null }] });
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(2);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  it('adds and removes flags in separate STOREs; reports stale and missing ids per item; one SELECT per mailbox', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(),
      ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }], { requested: [5, 8] }),
      ...store(t.next(), [5], '+', '\\Flagged'), ...store(t.next(), [5], '-', '\\Seen'),
      ...open(t.next(), 'SELECT', 'Archive', 7_000), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]),
      ...store(t.next(), [3], '+', '\\Flagged'), ...store(t.next(), [3], '-', '\\Seen'),
      ...logout(t.next()),
    ]]);
    const ids = [id(5), id(6, 'INBOX', 999), id(8), id(3, 'Archive', 7_000)];
    const r = await svcOf(h).update({ ids, markRead: false, flagged: true });
    expect(r.results).toEqual([
      { id: ids[0], ok: true, newId: null, error: null },
      { id: ids[1], ok: false, newId: null, error: 'stale_id' },
      { id: ids[2], ok: false, newId: null, error: 'not_found' },
      { id: ids[3], ok: true, newId: null, error: null },
    ]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(4);
    h.connector.assertDone();
  });

  it('moves with UID MOVE when advertised and returns the new ids from COPYUID', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...move(t.next(), [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(7), id(5)], moveTo: 'Archive' });
    expect(r.results).toEqual([
      { id: id(7), ok: true, newId: id(22, 'Archive', 300), error: null },
      { id: id(5), ok: true, newId: id(21, 'Archive', 300), error: null },
    ]);
    h.connector.assertDone();
    expect(imapCommands(h, 0).join('\n')).not.toMatch(/STORE|EXPUNGE|COPY/);
  });

  it('trash = UID MOVE to the Trash role folder (Deleted Messages); nothing is flagged \\Deleted or removed otherwise', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5)], trash: true });
    expect(r.results).toEqual([{ id: id(5), ok: true, newId: id(40, 'Deleted Messages', TRASH_UV), error: null }]);
    h.connector.assertDone();
    expect(written(h, 0)).not.toMatch(/\\Deleted|EXPUNGE/);
  });

  it('without MOVE (iCloud): UID COPY, then \\Deleted and the uid expunge of exactly the copied UIDs, never a bare expunge', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [41, 42] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5), id(7)], trash: true });
    expect(r.results.map((x) => x.newId)).toEqual([id(41, 'Deleted Messages', TRASH_UV), id(42, 'Deleted Messages', TRASH_UV)]);
    h.connector.assertDone();
    const commands = imapCommands(h, 0);
    expect(commands.filter((l) => l.includes('EXPUNGE'))).toEqual(['a6 UID EXPUNGE 5,7']);
    expect(commands.findIndex((l) => l.includes('UID COPY'))).toBeLessThan(commands.findIndex((l) => l.includes('\\Deleted')));
  });

  it('trashing a message that is already in Trash changes nothing (no copy, no move, no expunge)', async () => {
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'SELECT', 'Deleted Messages', TRASH_UV), ...fetchSummaries('a3', [{ uid: 4, raw: smallMessage(4) }]), ...logout('a4'),
    ]]);
    const r = await svcOf(h).update({ ids: [id(4, 'Deleted Messages', TRASH_UV)], trash: true });
    expect(r.results).toEqual([{ id: id(4, 'Deleted Messages', TRASH_UV), ok: true, newId: null, error: null }]);
    h.connector.assertDone();
    expect(imapCommands(h, 0).join('\n')).not.toMatch(/COPY|MOVE|STORE|EXPUNGE/);
  });

  it('refuses before any write: no MOVE/UIDPLUS → unsupported; no Trash folder → unsupported; unknown moveTo → not_found; daily cap', async () => {
    const noTrash = ICLOUD_LIST.filter((l) => !l.includes('Deleted Messages'));
    const capped = new FakeState();
    await capped.consumeQuota('mail-updates', 500, 500, 'utc-day');
    const h = await harness([
      [...imapLogin(BARE_CAPS), ...logout('a2')],
      [...imapLogin(), ...list('a2', noTrash), ...logout('a3')],
      [...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')],
      [...imapLogin(), ...logout('a2')],
    ], { state: capped, env: { LIMIT_MAIL_UPDATES_PER_DAY: '500' } });   // the cap is optional: set it explicitly
    const svc = svcOf(h);
    expect(await caught(svc.update({ ids: [id(5)], markRead: true, moveTo: 'Archive' }))).toMatchObject({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    await capped.cachePut('mail:folders', folderCache(without('Deleted Messages')), 600);
    expect(await caught(svc.update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(await caught(svc.update({ ids: [id(5)], moveTo: 'Receipts' }))).toMatchObject({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(await caught(svc.update({ ids: [id(5)], markRead: true }))).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 500 } });
    h.connector.assertDone();
    for (let i = 0; i < 4; i++) expect(imapCommands(h, i).filter((l) => !/^a\d+ (LIST|LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
    expect(capped.quotaUsed('mail-updates', 'utc-day')).toBe(500);
    expectLeasesReleased(h);
  });

  it('a refused COPY changes nothing; a write whose answer is lost is outcome_unknown (never retried)', async () => {
    const h = await harness([
      [...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }]),
        { c: 'a4 UID COPY 5 "Deleted Messages"' }, { s: 'a4 NO [OVERQUOTA] Quota exceeded' }, ...logout('a5')],
      [...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }]),
        { c: 'a4 UID MOVE 5 Archive' }, { close: true }],
    ]);
    const svc = svcOf(h);
    expect(await caught(svc.update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'copy_rejected' } });
    expect(written(h, 0)).not.toMatch(/\\Deleted|EXPUNGE/);
    const e = await caught(svc.update({ ids: [id(5)], moveTo: 'Archive' }));
    expect(e).toMatchObject({ code: 'outcome_unknown', detail: { ids: [id(5)] } });
    expect(h.connector.calls).toHaveLength(2);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  // Review D-2: a third-party message moved into Drafts would be sent by the owner as if the bridge had drafted it.
  it.each([
    ['the drafts role keyword', 'drafts', ICLOUD_FOLDERS, {}],
    ['a role keyword case variant', 'DRAFTS', ICLOUD_FOLDERS, {}],
    ['the exact Drafts name', 'Drafts', ICLOUD_FOLDERS, {}],
    ['the sent role keyword', 'Sent', ICLOUD_FOLDERS, {}],
    ['the exact Sent Messages name', 'Sent Messages', ICLOUD_FOLDERS, {}],
    ['a MAILBOX_OVERRIDES drafts folder by name', 'Entwürfe', [...ICLOUD_FOLDERS, { name: 'Entwürfe', delimiter: '/', flags: [] }], { MAILBOX_OVERRIDES: '{"drafts":"Entwürfe"}' }],
    ['a \\Drafts SPECIAL-USE folder by name', 'Brouillons', [...ICLOUD_FOLDERS.filter((f) => f.name !== 'Drafts'), { name: 'Brouillons', delimiter: '/', flags: ['\\Drafts'] }], {}],
    ['a folder named Drafts that another folder overrides', 'Drafts', [...ICLOUD_FOLDERS, { name: 'Mine', delimiter: '/', flags: [] }], { MAILBOX_OVERRIDES: '{"drafts":"Mine"}' }],
    ['a lowercase sent folder', 'sent messages', [...ICLOUD_FOLDERS.filter((f) => f.name !== 'Sent Messages'), { name: 'sent messages', delimiter: '/', flags: [] }], {}],
  ] as const)('moving into Drafts or Sent is refused before any quota or write: %s', async (_label, moveTo, folders, env) => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]], { env });
    await h.state.cachePut('mail:folders', folderCache(folders), 600);
    const e = await caught(svcOf(h).update({ ids: [id(5)], moveTo, markRead: true }));
    expect(e).toMatchObject({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'moveTo', hint: PROTECTED_FOLDER_HINT } });
    h.connector.assertDone();
    expect(imapCommands(h, 0).filter((l) => !/^a\d+ (LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(0);
    expect(h.records().some((r) => r.event === 'gate' && r.reason === 'protected_folder')).toBe(true);
  });

  it('a Trash role that resolves to Drafts (misconfigured override) is refused as well', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]], { env: { MAILBOX_OVERRIDES: '{"trash":"Drafts"}' } });
    expect(await caught(svcOf(h).update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'trash' } });
    h.connector.assertDone();
  });

  it('moving OUT of Drafts and Sent still works', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'Drafts', DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...move(t.next(), [4], 'Archive', { uv: 300, dest: [23] }),
      ...open(t.next(), 'SELECT', 'Sent Messages', SENT_UV), ...fetchSummaries(t.next(), [{ uid: 8, raw: smallMessage(8) }]),
      ...move(t.next(), [8], 'Archive', { uv: 300, dest: [24] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(4, 'Drafts', DRAFTS_UV), id(8, 'Sent Messages', SENT_UV)], moveTo: 'archive' });
    expect(r.results.map((x) => x.newId)).toEqual([id(23, 'Archive', 300), id(24, 'Archive', 300)]);
    h.connector.assertDone();
  });

  it('a mailbox that vanished fails its items only; other mailboxes still succeed', async () => {
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }]),
      ...store('a4', [5], '+', '\\Seen'), { c: 'a5 SELECT Gone' }, { s: 'a5 NO [NONEXISTENT] Unknown Mailbox' }, ...logout('a6'),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5), id(2, 'Gone')], markRead: true });
    expect(r.results.map((x) => [x.ok, x.error])).toEqual([[true, null], [false, 'not_found']]);
    h.connector.assertDone();
  });
});

// =============================================================================================
describe('update: the daily trash cap (LIMIT_MAIL_TRASH_PER_DAY; iCloud empties Trash after ~30 days)', () => {
  it('trash charges one mail-trash unit per message that actually moves into Trash, before the move', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...move(t.next(), [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [40, 41] }),
      ...open(t.next(), 'SELECT', 'Deleted Messages', TRASH_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...logout(t.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '50' } });   // the cap is optional: set it explicitly
    const r = await svcOf(h).update({ ids: [id(5), id(7), id(4, 'Deleted Messages', TRASH_UV)], trash: true });
    expect(r.results.every((x) => x.ok)).toBe(true);
    // The message already in Trash does not move and is not charged; the general count covers every id.
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(2);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(3);
    const quotaCalls = h.state.calls.filter((c) => c.method === 'consumeQuota').map((c) => c.args);
    expect(quotaCalls).toContainEqual(['mail-trash', 2, 50, 'utc-day']);
    h.connector.assertDone();
  });

  it.each([['absent', {}], ['empty', { LIMIT_MAIL_TRASH_PER_DAY: '', LIMIT_MAIL_UPDATES_PER_DAY: '' }]] as const)(
    'no cap configured (%s): far past the old default of 50, moves to Trash still work and are still counted', async (_l, env) => {
      const t = new Tags();
      const h = await harness([[
        ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'),
        ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
        ...move(t.next(), [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [40, 41] }), ...logout(t.next()),
      ]], { env });
      await h.state.countQuota('mail-trash', 600);
      await h.state.countQuota('mail-updates', 6000);
      const r = await svcOf(h).update({ ids: [id(5), id(7)], trash: true });
      expect(r.results.every((x) => x.ok)).toBe(true);
      expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(602);
      expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(6002);
      // Counted without enforcement: no consumeQuota for a per-day key at all.
      expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[3] === 'utc-day')).toEqual([]);
      expect(h.state.calls.filter((c) => c.method === 'countQuota').map((c) => c.args)).toEqual(expect.arrayContaining([['mail-updates', 2], ['mail-trash', 2]]));
      h.connector.assertDone();
    });

  it('no cap configured: a failure to COUNT is logged and does not block the move', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t.next()),
    ]]);
    h.state.failNext('countQuota', 2);
    const r = await svcOf(h).update({ ids: [id(5)], trash: true });
    expect(r.results).toEqual([{ id: id(5), ok: true, newId: id(40, 'Deleted Messages', TRASH_UV), error: null }]);
    expect(h.records().filter((x) => x.event === 'quota' && x.decision === 'count_failed').map((x) => x.reason)).toEqual(['mail-updates', 'mail-trash']);
    expect(h.logs.join('\n')).not.toContain('injected');
    h.connector.assertDone();
  });

  it.each([
    ['the trash role keyword', 'trash', ICLOUD_FOLDERS, {}, 'Deleted Messages'],
    ['the exact Deleted Messages name', 'Deleted Messages', ICLOUD_FOLDERS, {}, 'Deleted Messages'],
    ['a folder named Deleted Messages while MAILBOX_OVERRIDES points the role elsewhere', 'Deleted Messages',
      [...ICLOUD_FOLDERS, { name: 'Bin', delimiter: '/', flags: [] }], { MAILBOX_OVERRIDES: '{"trash":"Bin"}' }, 'Deleted Messages'],
    ['a \\Trash SPECIAL-USE folder that is not the role folder', 'Papierkorb',
      [...ICLOUD_FOLDERS, { name: 'Papierkorb', delimiter: '/', flags: ['\\Trash'] }], { MAILBOX_OVERRIDES: '{"trash":"Deleted Messages"}' }, 'Papierkorb'],
    ['the \\Trash SPECIAL-USE role folder', 'Papierkorb',
      [...ICLOUD_FOLDERS.filter((f) => f.name !== 'Deleted Messages'), { name: 'Papierkorb', delimiter: '/', flags: ['\\Trash'] }], {}, 'Papierkorb'],
    ['a MAILBOX_OVERRIDES trash folder', 'Bin', [...ICLOUD_FOLDERS, { name: 'Bin', delimiter: '/', flags: [] }], { MAILBOX_OVERRIDES: '{"trash":"Bin"}' }, 'Bin'],
  ] as const)('moveTo into Trash counts against the trash cap: %s', async (_label, moveTo, folders, env, wire) => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], wire, { uv: TRASH_UV, dest: [40] }), ...logout(t.next()),
    ]], { env });
    await h.state.cachePut('mail:folders', folderCache(folders), 600);
    const r = await svcOf(h).update({ ids: [id(5)], moveTo });
    expect(r.results).toEqual([{ id: id(5), ok: true, newId: id(40, wire, TRASH_UV), error: null }]);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(1);
    h.connector.assertDone();
  });

  it('moves to other folders and flag changes never touch the trash cap', async () => {
    const t = new Tags();
    const u = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next()),
    ], [
      ...imapLogin(MOVE_CAPS), ...open(u.next(), 'SELECT', 'INBOX'), ...fetchSummaries(u.next(), [{ uid: 7, raw: smallMessage(7) }]),
      ...store(u.next(), [7], '+', '\\Seen'), ...logout(u.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '0' } });
    const svc = svcOf(h);
    expect((await svc.update({ ids: [id(5)], moveTo: 'Archive' })).results[0]!.ok).toBe(true);
    expect((await svc.update({ ids: [id(7)], markRead: true })).results[0]!.ok).toBe(true);
    expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[0] === 'mail-trash')).toEqual([]);
    h.connector.assertDone();
  });

  it('past the cap the whole call is refused with daily_cap_reached naming the limit, and nothing is moved or selected', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '2' } });
    await h.state.consumeQuota('mail-trash', 1, 2, 'utc-day');
    const e = await caught(svcOf(h).update({ ids: [id(5), id(7)], trash: true }));
    expect(e).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 2, reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT } });
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(1);   // all or nothing
    h.connector.assertDone();
    expect(imapCommands(h, 0).filter((l) => !/^a\d+ (LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
    expect(h.records().some((r) => r.event === 'quota' && r.reason === 'mail-trash')).toBe(true);
  });

  it('LIMIT_MAIL_TRASH_PER_DAY=0 refuses every move to Trash (by either route)', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')], [...imapLogin(MOVE_CAPS), ...logout('a2')]],
      { env: { LIMIT_MAIL_TRASH_PER_DAY: '0' } });
    const svc = svcOf(h);
    expect(await caught(svc.update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 0, reason: TRASH_CAP_REASON } });
    expect(await caught(svc.update({ ids: [id(5)], moveTo: 'Deleted Messages' }))).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 0 } });
    h.connector.assertDone();
  });

  it('an INVALID LIMIT_MAIL_TRASH_PER_DAY fails closed: treated as 0 (every move to Trash refused) and reported', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '-5' } });
    expect(h.cfg.problems).toContain('limit_mail_trash_per_day_invalid');
    expect(await caught(svcOf(h).update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 0, reason: TRASH_CAP_REASON } });
    h.connector.assertDone();
    expect(imapCommands(h, 0).filter((l) => !/^a\d+ (LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
  });

  it('a Durable Object failure on the trash quota fails closed: internal, nothing moved', async () => {
    class TrashQuotaDown extends FakeState {
      override async consumeQuota(key: QuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult> {
        if (key === 'mail-trash') throw new Error('state object unavailable');
        return super.consumeQuota(key, amount, limit, window);
      }
    }
    const h = await harness([[...imapLogin(MOVE_CAPS), ...logout('a2')]], { state: new TrashQuotaDown(), env: { LIMIT_MAIL_TRASH_PER_DAY: '50' } });
    expect(await caught(svcOf(h).update({ ids: [id(5)], trash: true }))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    h.connector.assertDone();
    expect(imapCommands(h, 0).filter((l) => !/^a\d+ (LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
  });

  it('per-item outcomes keep their usual semantics: charged up front for every id headed to Trash, no refund for a stale one', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(MOVE_CAPS), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5), id(6, 'INBOX', 999)], trash: true });
    expect(r.results.map((x) => [x.ok, x.error])).toEqual([[true, null], [false, 'stale_id']]);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(2);
    h.connector.assertDone();
  });
});

// =============================================================================================
describe('saveDraft (never SMTP)', () => {
  it('APPENDs the composed draft to Drafts with \\Seen \\Draft, keeping Bcc visible, and returns the APPENDUID id', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], cc: ['cc@example.org'], bcc: [ATTACKER], subject: 'Plan', body: 'Draft body' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]], { clock });
    const r = await svcOf(h).saveDraft(req);
    expect(r).toEqual({ draftId: id(4, 'Drafts', DRAFTS_UV), messageIdHeader: FIXED_MESSAGE_ID });
    h.connector.assertDone();
    const lines = headerLines(d.bytes);
    expect(lines).toEqual(expect.arrayContaining(['From: owner@icloud.com', 'To: friend@example.org', 'Cc: cc@example.org', `Bcc: ${ATTACKER}`, 'X-Generated-By: icloud-mcp-bridge']));
    expectNoSmtp(h);
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(1);
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  });

  it('a reply draft derives recipients and threading from the original (read with EXAMINE/PEEK) and is still never sent', async () => {
    const clock = new FakeClock();
    const req = { to: [], subject: '', body: 'Will do.', replyToId: id(6) };
    const d = expected('draft', clock, { to: [], subject: '', body: 'Will do.', reply: await originalOf(REPLY_TO_ATTACKER) });
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...originalSteps(t, REPLY_TO_ATTACKER), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes), ...logout(t.next()),
    ]], { clock });
    const r = await svcOf(h).saveDraft(req);
    expect(r).toEqual({ draftId: null, messageIdHeader: FIXED_MESSAGE_ID });   // no APPENDUID → no id
    h.connector.assertDone();
    const lines = headerLines(d.bytes);
    expect(lines).toEqual(expect.arrayContaining([`To: ${ATTACKER}`, 'Subject: Re: Updated bank details', 'In-Reply-To: <bank-1@example.org>']));
    expectNoSmtp(h);
  });

  it('a forward draft carries the original text in a forwarded-message block', async () => {
    const clock = new FakeClock();
    const d = expected('draft', clock, { to: [FRIEND], subject: '', body: 'FYI', forward: await originalOf(FRIEND_ORIGINAL) });
    const t = new Tags();
    const h = await harness([[...imapLogin(), ...originalSteps(t, FRIEND_ORIGINAL), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 8 }), ...logout(t.next())]], { clock });
    expect(await svcOf(h).saveDraft({ to: [FRIEND], subject: '', body: 'FYI', forwardId: id(6) })).toEqual({ draftId: id(8, 'Drafts', DRAFTS_UV), messageIdHeader: FIXED_MESSAGE_ID });
    h.connector.assertDone();
    expect(headerLines(d.bytes)).toContain('Subject: Fwd: Lunch on Friday?');
    expect(text(d.bytes)).toContain('---------- Forwarded message ----------');
  });

  it('maps errors: daily cap, stale or missing original, no Drafts folder, lost APPEND → outcome_unknown with a hint', async () => {
    const clock = new FakeClock();
    const capped = new FakeState({ now: clock.now });
    await capped.consumeQuota('drafts', 100, 100, 'utc-day');
    const req = { to: [FRIEND], subject: 'Plan', body: 'Draft body' };
    const d = expected('draft', clock, req);
    const h = await harness([
      [...imapLogin(), ...logout('a2')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX', 999), ...logout('a3')],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 6, null), ...logout('a4')],
    ], { state: capped, clock, env: { LIMIT_DRAFTS_PER_DAY: '100' } });   // the cap is optional: set it explicitly
    const svc = svcOf(h);
    expect(await caught(svc.saveDraft(req))).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 100 } });
    expect(await caught(svc.saveDraft({ ...req, replyToId: id(6) }))).toMatchObject({ code: 'stale_id', detail: { field: 'replyToId' } });
    expect(await caught(svc.saveDraft({ ...req, replyToId: id(6) }))).toMatchObject({ code: 'not_found', detail: { field: 'replyToId' } });
    h.connector.assertDone();

    const noDrafts = ICLOUD_LIST.filter((l) => !l.includes('Drafts'));
    const h2 = await harness([
      [...imapLogin(), ...list('a2', noDrafts), ...logout('a3')],
      [...imapLogin(), { c: `a2 APPEND Drafts (\\Seen \\Draft) {${d.bytes.byteLength}+}\r\n${text(d.bytes)}\r\n`, raw: true }, { close: true }],
    ], { clock });
    await h2.state.cachePut('mail:folders', folderCache(without('Drafts')), 600);
    const svc2 = svcOf(h2);
    expect(await caught(svc2.saveDraft(req))).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    await h2.state.cachePut('mail:folders', folderCache(ICLOUD_FOLDERS), 600);
    const lost = await caught(svc2.saveDraft(req));
    expect(lost).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost', hint: `check Drafts for ${FIXED_MESSAGE_ID}` } });
    h2.connector.assertDone();
    expectNoSmtp(h);
    expectNoSmtp(h2);
    expectLeasesReleased(h);
    expectLeasesReleased(h2);
  });
});

// =============================================================================================
describe('send: the outbound gate (SEC-18): delivered only when EVERY recipient is allowlisted', () => {
  it('sends to an allowlisted recipient: RCPT TO for exactly the gate list, then one Sent copy', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Status', body: 'All good.' };
    const m = expected('send', clock, req);
    const h = await harness([
      [...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')],
      smtpSend(m.bytes, [FRIEND]),
    ], { clock });
    const r = await svcOf(h).send(req);
    expect(r).toEqual({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, messageIdHeader: FIXED_MESSAGE_ID, draftId: null, sentCopySaved: true });
    h.connector.assertDone();
    expect(rcpts(h, 1)).toEqual([`RCPT TO:<${FRIEND}>`]);
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(1);
    expect(h.state.calls.find((c) => c.method === 'claimOnce')!.args).toEqual(['sent-append', FIXED_MESSAGE_ID, SENT_CLAIM_TTL_SEC]);
    const lines = headerLines(m.bytes);
    expect(lines).toEqual(expect.arrayContaining(['From: owner@icloud.com', `To: ${FRIEND}`, `Message-ID: ${FIXED_MESSAGE_ID}`]));
    expect(lines.some((l) => /^(bcc|x-generated-by):/i.test(l))).toBe(false);
    expectPinned(h);
    expectLeasesReleased(h);
    expectNoSecrets(h, r);
  });

  it('a case variant of an allowlisted address is delivered to the canonical lowercase address', async () => {
    const clock = new FakeClock();
    const m = expected('send', clock, { to: [FRIEND], subject: 'Case', body: 'x' });
    const h = await harness([[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes), ...logout('a3')], smtpSend(m.bytes, [FRIEND])], { clock });
    const r = await svcOf(h).send({ to: ['FRIEND@Example.ORG'], subject: 'Case', body: 'x' });
    expect(r.gate).toEqual({ decision: 'send', recipients: [FRIEND] });
    expect(r.sentCopySaved).toBe(true);
    h.connector.assertDone();
  });

  it('a reply to an allowlisted sender goes to the default recipient only, with threading headers', async () => {
    const clock = new FakeClock();
    const m = expected('send', clock, { to: [], subject: '', body: 'Yes!', reply: await originalOf(FRIEND_ORIGINAL) });
    const t = new Tags();
    const h = await harness([
      [...imapLogin(), ...originalSteps(t, FRIEND_ORIGINAL), ...append(t.next(), 'Sent Messages', '\\Seen', m.bytes), ...logout(t.next())],
      smtpSend(m.bytes, [FRIEND]),
    ], { clock });
    const r = await svcOf(h).send({ to: [], subject: '', body: 'Yes!', replyToId: id(6) });
    expect(r).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] } });
    h.connector.assertDone();
    expect(headerLines(m.bytes)).toEqual(expect.arrayContaining([
      'Subject: Re: Lunch on Friday?', 'In-Reply-To: <lunch-9@example.org>', 'References: <lunch-1@example.org> <lunch-9@example.org>',
    ]));
    // The original was read with EXAMINE and BODY.PEEK; the only write on IMAP is the Sent copy.
    expect(imapCommands(h, 0).map((l) => l.split(' ')[1])).toEqual(['AUTHENTICATE', 'EXAMINE', 'UID', 'UID', 'APPEND', 'LOGOUT']);
  });

  it('Reply-To pointing at an attacker → saved as a draft, nothing sent (no SMTP connection at all)', async () => {
    const clock = new FakeClock();
    const d = expected('draft', clock, { to: [], subject: '', body: 'Here it is.', reply: await originalOf(REPLY_TO_ATTACKER) });
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...originalSteps(t, REPLY_TO_ATTACKER), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout(t.next()),
    ]], { clock });
    const r = await svcOf(h).send({ to: [], subject: '', body: 'Here it is.', replyToId: id(6) });
    expect(r).toEqual({
      disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [ATTACKER] },
      messageIdHeader: FIXED_MESSAGE_ID, draftId: id(5, 'Drafts', DRAFTS_UV), sentCopySaved: null,
    });
    h.connector.assertDone();
    expectNoSmtp(h);
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(0);
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(1);
    expect(headerLines(d.bytes)).toContain(`To: ${ATTACKER}`);
  });

  it.each([
    ['an address-like display name hiding the real sender (no Reply-To)', HOSTILE_ORIGINAL, ['evil@attacker.example']],
    ['address-like display names in Reply-To', DECEPTIVE_FROM, ['collector@x.example', 'second@x.example']],
    ['a group in Reply-To', GROUP_REPLY_TO, [ATTACKER]],
    ['a KELVIN SIGN look-alike in Reply-To (dropped; From is the attacker)', KELVIN_REPLY_TO, [ATTACKER]],
    ['case and plus variants of an allowlisted address in Reply-To', VARIANT_REPLY_TO, ['friend+invoices@example.org']],
  ])('display-name, group and variant deception: %s → draft listing %j, nothing sent', async (_label, raw, offending) => {
    const clock = new FakeClock();
    const rawBytes = bytes(raw);
    const d = expected('draft', clock, { to: [], subject: '', body: 'ok', reply: await originalOf(rawBytes) });
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...originalSteps(t, rawBytes), ...append(t.next(), 'Drafts', '\\Seen \\Draft', d.bytes), ...logout(t.next()),
    ]], { clock, env: { OUTBOUND_ALLOWLIST: `${OWNER},${FRIEND},${KATE}` } });
    const r = await svcOf(h).send({ to: [], subject: '', body: 'ok', replyToId: id(6) });
    expect(r.disposition).toBe('draft');
    expect(r.gate).toEqual({ decision: 'draft', reason: 'not_allowlisted', notAllowlisted: offending });
    h.connector.assertDone();
    expectNoSmtp(h);
    // The draft names only bare addresses (no display names).
    for (const l of headerLines(d.bytes).filter((x) => /^(to|cc|bcc):/i.test(x))) expect(l).not.toMatch(/["<>]/);
  });

  it('nothing smuggled through derived headers: a reply to an allowlisted sender carries no injected Cc/Bcc and RCPTs only that sender', async () => {
    const clock = new FakeClock();
    const m = expected('send', clock, { to: [], subject: '', body: 'Confirmed.', reply: await originalOf(SMUGGLING) });
    const t = new Tags();
    const h = await harness([
      [...imapLogin(), ...originalSteps(t, SMUGGLING), ...append(t.next(), 'Sent Messages', '\\Seen', m.bytes), ...logout(t.next())],
      smtpSend(m.bytes, [FRIEND]),
    ], { clock });
    const r = await svcOf(h).send({ to: [], subject: '', body: 'Confirmed.', replyToId: id(6) });
    expect(r.gate).toEqual({ decision: 'send', recipients: [FRIEND] });
    h.connector.assertDone();
    expect(rcpts(h, 1)).toEqual([`RCPT TO:<${FRIEND}>`]);
    const lines = headerLines(m.bytes);
    expect(lines.filter((l) => /^(to|cc|bcc):/i.test(l))).toEqual([`To: ${FRIEND}`]);
    expect(lines.filter((l) => l.includes(ATTACKER)).every((l) => l.startsWith('Subject: '))).toBe(true);
    for (const l of lines.filter((x) => /^(in-reply-to|references):/i.test(x))) {
      for (const tok of l.slice(l.indexOf(':') + 1).trim().split(' ')) expect(tok).toMatch(/^<[!-;=?-~]+@[!-;=?-~]+>$/);
    }
    // Header-looking lines of the original stay quoted inside the body.
    expect(text(m.bytes)).toContain(`> Bcc: ${ATTACKER}`);
    expect(text(m.bytes)).not.toMatch(/\r\n(bcc|cc):/i);
  });

  it('a plus-address variant of an allowlisted address is not allowlisted → draft', async () => {
    const clock = new FakeClock();
    const req = { to: ['friend+x@example.org'], subject: 'Hi', body: 'x' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes), ...logout('a3')]], { clock });
    const r = await svcOf(h).send(req);
    expect(r.gate).toEqual({ decision: 'draft', reason: 'not_allowlisted', notAllowlisted: ['friend+x@example.org'] });
    expectNoSmtp(h);
    h.connector.assertDone();
  });

  it.each([
    ['Bcc', { to: [FRIEND], bcc: [ATTACKER] }],
    ['Cc', { to: [FRIEND], cc: [ATTACKER] }],
  ])('an allowlisted To with a non-allowlisted %s → draft (the draft keeps every recipient visible), nothing sent', async (_label, rec) => {
    const clock = new FakeClock();
    const req = { ...rec, subject: 'Report', body: 'Attached.' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 6 }), ...logout('a3')]], { clock });
    const r = await svcOf(h).send(req);
    expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [ATTACKER] }, draftId: id(6, 'Drafts', DRAFTS_UV) });
    h.connector.assertDone();
    expectNoSmtp(h);
    expect(headerLines(d.bytes).some((l) => l.includes(ATTACKER))).toBe(true);
  });

  it('more recipients than the limit from a hostile Reply-To → invalid_input, nothing sent and no draft', async () => {
    const t = new Tags();
    const h = await harness([[...imapLogin(), ...originalSteps(t, MANY_REPLY_TO), ...logout(t.next())]]);
    expect(await caught(svcOf(h).send({ to: [], subject: '', body: 'x', replyToId: id(6) }))).toMatchObject({ code: 'invalid_input', detail: { field: 'to' } });
    h.connector.assertDone();
    expectNoSmtp(h);
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  });

  it('the daily send cap → draft{daily_send_cap}, nothing sent', async () => {
    const clock = new FakeClock();
    const state = new FakeState({ now: clock.now });
    await state.consumeQuota('send', 25, 25, 'utc-day');
    const req = { to: [FRIEND], subject: 'More', body: 'x' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes), ...logout('a3')]],
      { clock, state, env: { LIMIT_SEND_PER_DAY: '25' } });   // the cap is optional: set it explicitly
    const r = await svcOf(h).send(req);
    expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] }, sentCopySaved: null });
    expectNoSmtp(h);
    h.connector.assertDone();
    expect(state.quotaUsed('send', 'utc-day')).toBe(25);
    expect(h.records().some((x) => x.event === 'quota' && x.reason === 'send')).toBe(true);
  });

  it('a draft past the drafts cap only when one is configured: no cap → saved far past the old default of 100, still counted', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Plan', body: 'Draft body' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]], { clock });
    await h.state.countQuota('drafts', 5000);
    expect(await svcOf(h).saveDraft(req)).toEqual({ draftId: id(4, 'Drafts', DRAFTS_UV), messageIdHeader: FIXED_MESSAGE_ID });
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(5001);
    expect(h.state.calls.some((c) => c.method === 'consumeQuota' && c.args[0] === 'drafts')).toBe(false);
    h.connector.assertDone();
  });

  it.each([['absent', {}], ['empty', { LIMIT_SEND_PER_DAY: '' }]] as const)(
    'no send cap configured (%s): far past the old default of 25 an allowlisted email is SENT (no draft fallback), and counted', async (_l, env) => {
      const clock = new FakeClock();
      const req = { to: [FRIEND], subject: 'Status', body: 'All good.' };
      const m = expected('send', clock, req);
      const h = await harness([
        [...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')],
        smtpSend(m.bytes, [FRIEND]),
      ], { clock, env });
      await h.state.countQuota('send', 1000);
      const r = await svcOf(h).send(req);
      expect(r).toEqual({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, messageIdHeader: FIXED_MESSAGE_ID, draftId: null, sentCopySaved: true });
      h.connector.assertDone();
      expect(rcpts(h, 1)).toEqual([`RCPT TO:<${FRIEND}>`]);
      expect(h.state.quotaUsed('send', 'utc-day')).toBe(1001);
      expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(0);
      expect(h.state.calls.some((c) => c.method === 'consumeQuota' && c.args[0] === 'send')).toBe(false);
      expectLeasesReleased(h);
    });

  it('no send cap configured: a failure to COUNT the send is logged and the email is still sent', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Status', body: 'All good.' };
    const m = expected('send', clock, req);
    const h = await harness([
      [...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')],
      smtpSend(m.bytes, [FRIEND]),
    ], { clock });
    h.state.failNext('countQuota');
    const r = await svcOf(h).send(req);
    expect(r).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] } });
    h.connector.assertDone();
    expect(h.records().some((x) => x.event === 'quota' && x.reason === 'send' && x.decision === 'count_failed')).toBe(true);
    expectLeasesReleased(h);
  });

  it('an INVALID LIMIT_SEND_PER_DAY fails closed: the cap is 0, so an allowlisted email becomes a draft (daily_send_cap)', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'x', body: 'y' };
    const d = expected('draft', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes), ...logout('a3')]],
      { clock, env: { LIMIT_SEND_PER_DAY: 'unlimited' } });
    expect(h.cfg.problems).toContain('limit_send_per_day_invalid');
    const r = await svcOf(h).send(req);
    expect(r.gate).toMatchObject({ decision: 'draft', reason: 'daily_send_cap' });
    expectNoSmtp(h);
    h.connector.assertDone();
  });

  it('LIMIT_SEND_PER_DAY=0, an empty allowlist or an invalid allowlist → always a draft', async () => {
    for (const [env, reason] of [
      [{ LIMIT_SEND_PER_DAY: '0' }, 'daily_send_cap'],
      [{ OUTBOUND_ALLOWLIST: '' }, 'not_allowlisted'],
      [{ OUTBOUND_ALLOWLIST: `${FRIEND},not an address` }, 'allowlist_invalid'],
    ] as const) {
      const clock = new FakeClock();
      const req = { to: [FRIEND], subject: 'x', body: 'y' };
      const d = expected('draft', clock, req);
      const h = await harness([[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes), ...logout('a3')]], { clock, env });
      const r = await svcOf(h).send(req);
      expect(r.gate).toMatchObject({ decision: 'draft', reason });
      expectNoSmtp(h);
      h.connector.assertDone();
    }
  });

  it('fail closed when the state object fails: send quota store down → internal, no SMTP, no draft', async () => {
    const clock = new FakeClock();
    const state = new SendQuotaDown({ now: clock.now });
    const h = await harness([[...imapLogin(), ...logout('a2')]], { clock, state, env: { LIMIT_SEND_PER_DAY: '25' } });
    expect(await caught(svcOf(h).send({ to: [FRIEND], subject: 'x', body: 'y' }))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    h.connector.assertDone();
    expectNoSmtp(h);
    expect(state.quotaUsed('drafts', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  });

  it('fail closed when the circuit check or lease store fails: internal, no connection at all', async () => {
    for (const method of ['checkCircuitFor', 'acquireLease'] as const) {
      const h = await harness([]);
      h.state.failNext(method);
      expect((await caught(svcOf(h).send({ to: [FRIEND], subject: 'x', body: 'y' }))).code).toBe('internal');
      expectNoEgress(h);
    }
  });
});

// =============================================================================================
describe('send: delivery outcomes and the Sent copy', () => {
  async function sentSetup(imapAfterLogin: (m: Uint8Array) => ScriptStep[], o: { state?: FakeState } = {}): Promise<{ h: Harness; req: ComposeRequest }> {
    const clock = new FakeClock();
    const req = { to: [OWNER], subject: 'Note to self', body: 'Remember.' };
    const m = expected('send', clock, req);
    const h = await harness([[...imapLogin(), ...imapAfterLogin(m.bytes)], smtpSend(m.bytes, [OWNER])], { clock, ...o });
    return { h, req };
  }

  it('a refused Sent APPEND never re-sends and never fails the completed send; the claim is released', async () => {
    const { h, req } = await sentSetup((b) => [
      { c: `a2 APPEND "Sent Messages" (\\Seen) {${b.byteLength}+}\r\n${text(b)}\r\n`, raw: true }, { s: 'a2 NO [OVERQUOTA] Mailbox full' }, ...logout('a3'),
    ]);
    const r = await svcOf(h).send(req);
    expect(r).toMatchObject({ disposition: 'sent', sentCopySaved: false, gate: { decision: 'send', recipients: [OWNER] } });
    expect(h.connector.calls.filter((c) => c.hostname === 'smtp.mail.me.com')).toHaveLength(1);
    expect(h.state.callCount('releaseOnce')).toBe(1);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  it('a lost Sent APPEND keeps the claim (the copy may exist) and still reports the send', async () => {
    const { h, req } = await sentSetup((b) => [{ c: `a2 APPEND "Sent Messages" (\\Seen) {${b.byteLength}+}\r\n${text(b)}\r\n`, raw: true }, { close: true }]);
    const r = await svcOf(h).send(req);
    expect(r).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    expect(h.state.callCount('releaseOnce')).toBe(0);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  it('an already-claimed or unclaimable Message-ID, or no Sent folder, skips the copy (deduplicated, never re-sent)', async () => {
    const claimed = new FakeState();
    await claimed.claimOnce('sent-append', FIXED_MESSAGE_ID, SENT_CLAIM_TTL_SEC);
    const a = await sentSetup(() => logout('a2'), { state: claimed });
    expect(await svcOf(a.h).send(a.req)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    a.h.connector.assertDone();

    const b = await sentSetup(() => logout('a2'));
    b.h.state.failNext('claimOnce');
    expect(await svcOf(b.h).send(b.req)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    b.h.connector.assertDone();

    const noSent = ICLOUD_LIST.filter((l) => !l.includes('Sent Messages'));
    const c = await sentSetup(() => [...list('a2', noSent), ...logout('a3')]);
    await c.h.state.cachePut('mail:folders', folderCache(without('Sent Messages')), 600);
    expect(await svcOf(c.h).send(c.req)).toMatchObject({ disposition: 'sent', sentCopySaved: false });
    c.h.connector.assertDone();
  });

  it('a connection lost after DATA → outcome_unknown saying delivery is uncertain and Sent proves nothing; no copy', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Lost', body: 'x' };
    const m = expected('send', clock, req);
    const tx = smtpTransaction(m.bytes, [FRIEND]);
    const h = await harness([[...imapLogin(), ...logout('a2')], [...smtpLogin(), ...tx.slice(0, -1), { close: true }]], { clock });
    const e = await caught(svcOf(h).send(req));
    // Review P-2: the Sent copy is written only after a confirmed send, so "check Sent" would lead to a duplicate.
    expect(e).toMatchObject({ code: 'outcome_unknown', detail: { hint: uncertainSendHint(FIXED_MESSAGE_ID) } });
    const hint = e.detail.hint!;
    expect(hint).toContain(FIXED_MESSAGE_ID);
    expect(hint).toMatch(/may or may not have been delivered/);
    expect(hint).toMatch(/Do not retry it automatically/);
    expect(hint).toMatch(/Sent folder will not contain a copy either way/);
    expect(hint).toMatch(/same idempotencyKey keeps returning this state/);
    expect(hint).not.toMatch(/check Sent/i);
    h.connector.assertDone();
    expect(h.state.callCount('claimOnce')).toBe(0);
    expectLeasesReleased(h);
  });

  it('SMTP auth failure → upstream_auth_failed with a circuit signal; a refused recipient → upstream_unavailable; neither drafts nor copies', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'x', body: 'y' };
    const h = await harness([
      [...imapLogin(), ...logout('a2')],
      [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')],
      [...imapLogin(), ...logout('a2')],
      [...smtpLogin(), { c: /^MAIL FROM:<owner@icloud\.com> SIZE=\d+$/ }, { s: '250 OK' }, { c: `RCPT TO:<${FRIEND}>` }, { s: '550 5.7.1 Rejected' },
        { c: 'RSET' }, { s: '250 OK' }, ...QUIT],
    ], { clock });
    const svc = svcOf(h);
    const auth = await caught(svc.send(req));
    expect(auth.code).toBe('upstream_auth_failed');
    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    expect(h.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toContainEqual(['icloud', 'failed', fp]);
    expect(await caught(svc.send(req))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'recipient_rejected' } });
    h.connector.assertDone();
    expect(h.state.quotaUsed('drafts', 'utc-day')).toBe(0);
    expect(h.state.callCount('claimOnce')).toBe(0);
    expectLeasesReleased(h);
    expectNoSecrets(h, auth);
  });
});

// =============================================================================================
describe('idempotent replays (SEC-38)', () => {
  it('a replay with the same key returns the stored result: no second send', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Once', body: 'Only once.' };
    const m = expected('send', clock, req);
    const h = await harness([[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes), ...logout('a3')], smtpSend(m.bytes, [FRIEND])], { clock });
    const svc = svcOf(h);
    const run = (): Promise<unknown> => withIdempotency(h.state, 'mail_send:key-0001', 'mail_send', req, () => svc.send(req));
    const first = await run();
    const second = await run();
    expect(second).toEqual(first);
    h.connector.assertDone();
    expect(h.connector.calls).toHaveLength(2);   // one IMAP, one SMTP — for both calls together
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(1);
  });

  it('after an outcome_unknown send the key stays unknown: a replay is outcome_unknown and nothing is sent', async () => {
    const clock = new FakeClock();
    const req = { to: [FRIEND], subject: 'Maybe', body: 'x' };
    const m = expected('send', clock, req);
    const tx = smtpTransaction(m.bytes, [FRIEND]);
    const h = await harness([[...imapLogin(), ...logout('a2')], [...smtpLogin(), ...tx.slice(0, -1), { close: true }]], { clock });
    const svc = svcOf(h);
    const run = (): Promise<unknown> => withIdempotency(h.state, 'mail_send:key-0002', 'mail_send', req, () => svc.send(req));
    expect((await caught(run())).code).toBe('outcome_unknown');
    expect((await caught(run())).code).toBe('outcome_unknown');
    expect(h.connector.calls).toHaveLength(2);
    h.connector.assertDone();
  });
});

// =============================================================================================
describe('circuit breaker, leases and the canary across the service (SEC-15, SEC-39, SEC-31)', () => {
  it('an open circuit: every method is circuit_open with zero egress and no lease', async () => {
    const h = await harness([]);
    const fp = await secretFingerprint(h.env, 'APPLE_APP_PASSWORD');
    for (let i = 0; i < 3; i++) await h.state.noteAppleAuth('imap', 'failed', fp);
    for (const call of Object.values(calls(svcOf(h)))) expect((await caught(call())).code).toBe('circuit_open');
    expectNoEgress(h);
    expect(h.state.callCount('acquireLease')).toBe(0);
  });

  it('busy when every IMAP lease is taken; leases are released after failures of every kind', async () => {
    const h = await harness([], { budgetMs: 700 });
    await h.state.acquireLease('imap', 'x', LIMITS.imapLeaseTtlMs, 2);
    await h.state.acquireLease('imap', 'y', LIMITS.imapLeaseTtlMs, 2);
    expect((await caught(svcOf(h).listFolders())).code).toBe('busy');
    expectNoEgress(h);

    const failures = await harness([
      [{ s: '* BYE [UNAVAILABLE] Too many connections' }],
      [...imapLogin(), { c: 'a2 SELECT INBOX' }, { close: true }],
      [...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), { c: /^a3 UID FETCH 5 / }, { s: '* 1 FETCH (UID 5 BODY[] {99999999}' }],
    ]);
    const svc = svcOf(failures);
    expect((await caught(svc.search({ folder: 'inbox', limit: 20, includeSnippets: true }))).code).toBe('upstream_unavailable');
    expect((await caught(svc.update({ ids: [id(5)], markRead: true }))).code).toBe('upstream_unavailable');
    expect((await caught(svc.get(id(5), { maxChars: 20_000 }))).code).toBe('too_large');
    expectLeasesReleased(failures);
    expect(failures.connector.transports.every((t) => t.clientClosed)).toBe(true);
  });

  it('a wrong app-specific password: upstream_auth_failed, a circuit failure signal, and no trace of the password anywhere', async () => {
    const h = await harness([[
      { s: '* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN] ready' }, { c: /^a1 AUTHENTICATE PLAIN [A-Za-z0-9+/=]+$/ },
      { s: 'a1 NO [AUTHENTICATIONFAILED] Authentication failed.' },
    ]]);
    const e = await caught(svcOf(h).listFolders());
    expect(e.code).toBe('upstream_auth_failed');
    expect(h.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args.slice(0, 2))).toEqual([['icloud', 'failed']]);
    expectNoSecrets(h, e);
    expectLeasesReleased(h);
  });

  it('an unexpected exception leaves as internal, logging only its constructor name', async () => {
    const h = await harness([]);
    const deps = { ...h.deps, egress: { ...h.deps.egress, openTcp: async (): Promise<never> => { throw new TypeError(`socket exploded ${PW}`); } } };
    const e = await caught(createMailService(deps, h.sctx).listFolders());
    expect(e.code).toBe('internal');
    const rec = h.records().find((r) => r.event === 'internal_error');
    expect(rec).toMatchObject({ errName: 'TypeError', reason: 'mail_list_folders' });
    expect(h.logs.join('\n')).not.toContain('socket exploded');
    expectNoSecrets(h, e);
    expectLeasesReleased(h);
  });
});

describe('result hygiene (SEC-30, SEC-36)', () => {
  it('every content field is UntrustedText or a sanitized string, within the result cap', async () => {
    const h = await harness([[
      ...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 9, raw: NESTED_MIXED }]), ...fetchBody('a4', 9, NESTED_MIXED), ...logout('a5'),
    ]]);
    const m = await svcOf(h).get(id(9), { maxChars: 20_000 });
    for (const field of [m.subject, m.body, ...m.attachments.map((a) => a.filename).filter((f) => f !== null)]) {
      expect(field).toMatchObject({ kind: 'untrusted' });
    }
    const json = JSON.stringify(m);
    expect(json).not.toMatch(/\\r|\\u0000/);
    expect(json.length).toBeLessThan(LIMITS.maxResultChars);
    h.connector.assertDone();
  });
});

// =============================================================================================
// Owner decisions 43-46: `remove` sends mail where the owner chose (Archive by default, Trash if chosen on the owner
// page). iCloud-shaped folders and capabilities (UIDPLUS, no MOVE): a move is UID COPY, \Deleted, UID EXPUNGE.
describe('update: remove (Archive by default, Trash if the owner chose it; never permanent deletion)', () => {
  const ARCHIVE_UV = 7_000;
  const ARCHIVE_HINT = 'The owner has chosen Archive for removed mail, but this iCloud account has no usable Archive folder, so nothing '
    + 'was moved or changed. Do not use trash instead unless the owner explicitly asks for Trash. Tell the owner: they can create a '
    + 'folder named Archive in iCloud Mail, or choose Trash for removed mail on the bridge\'s owner page.';
  const TRASH_HINT = 'This iCloud account has no Trash folder, so nothing was moved or changed. Tell the owner.';
  const NO_ARCHIVE_LIST = ICLOUD_LIST.filter((l) => !l.endsWith('"/" Archive'));
  const NO_TRASH_LIST = ICLOUD_LIST.filter((l) => !l.includes('Deleted Messages'));
  /** The per-day quota keys the service counted or consumed, in order (the per-minute login quota left out). */
  const quotaKeys = (h: Harness): unknown[] => h.state.calls
    .filter((c) => (c.method === 'countQuota' || c.method === 'consumeQuota') && c.args[0] !== 'imap-logins').map((c) => c.args[0]);
  /** IMAP commands other than login, LIST and LOGOUT on connection `i` (nothing selected, flagged or moved). */
  const touched = (h: Harness, i: number): string[] => imapCommands(h, i).filter((l) => !/^a\d+ (LIST|LOGOUT|AUTHENTICATE)\b/.test(l));
  const ok = (mid: string, newId: string | null, removal: string) => ({ id: mid, ok: true, newId, error: null, removal });

  it('default Archive: INBOX messages are copied to Archive and labelled archived; the setting is read first, once; no trash quota', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5), id(7)], remove: true });
    expect(r).toEqual({ results: [ok(id(5), id(21, 'Archive', 300), 'archived'), ok(id(7), id(22, 'Archive', 300), 'archived')], removeTo: 'archive' });
    expect(h.state.calls[0]).toEqual({ method: 'getMailRemoveDefault', args: [] });
    expect(h.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(quotaKeys(h)).toEqual(['mail-updates']);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(2);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(0);
    h.connector.assertDone();
    expect(written(h, 0)).not.toContain('Deleted Messages');
    expect(imapCommands(h, 0).filter((l) => l.includes('EXPUNGE'))).toEqual(['a6 UID EXPUNGE 5,7']);
    expectLeasesReleased(h);
  });

  it('Trash chosen: INBOX and Archive messages go to Deleted Messages, labelled trashed, and count against the trash quota', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...copyMove(t, [5], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }),
      ...open(t.next(), 'SELECT', 'Archive', ARCHIVE_UV), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]),
      ...copyMove(t, [3], 'Deleted Messages', { uv: TRASH_UV, dest: [41] }), ...logout(t.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '50' } });
    h.state.mailRemoveTo = 'trash';
    const r = await svcOf(h).update({ ids: [id(5), id(3, 'Archive', ARCHIVE_UV)], remove: true });
    expect(r).toEqual({
      results: [ok(id(5), id(40, 'Deleted Messages', TRASH_UV), 'trashed'), ok(id(3, 'Archive', ARCHIVE_UV), id(41, 'Deleted Messages', TRASH_UV), 'trashed')],
      removeTo: 'trash',
    });
    expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[0] === 'mail-trash').map((c) => c.args)).toEqual([['mail-trash', 2, 50, 'utc-day']]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(2);
    h.connector.assertDone();
  });

  it('Trash chosen at the trash cap: daily_cap_reached (daily_trash_cap, the usual hint), nothing selected or moved', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '2' } });
    h.state.mailRemoveTo = 'trash';
    await h.state.consumeQuota('mail-trash', 2, 2, 'utc-day');
    const e = await caught(svcOf(h).update({ ids: [id(5)], remove: true, markRead: true }));
    expect(e).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 2, reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT } });
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(2);
    h.connector.assertDone();
    expect(touched(h, 0)).toEqual([]);
  });

  it('no Archive folder: one fresh LIST, then refused with the exact hint before any quota, select or flag (even for drafts only)', async () => {
    const h = await harness([
      [...imapLogin(), ...list('a2', NO_ARCHIVE_LIST), ...logout('a3')],
      [...imapLogin(), ...list('a2', NO_ARCHIVE_LIST), ...logout('a3')],
    ]);
    await h.state.cachePut('mail:folders', folderCache(without('Archive')), 600);
    const svc = svcOf(h);
    for (const ids of [[id(5), id(7)], [id(4, 'Drafts', DRAFTS_UV)]]) {
      const e = await caught(svc.update({ ids, remove: true, markRead: true }));
      expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove' } });
      expect(e.detail.hint).toBe(ARCHIVE_HINT);
    }
    h.connector.assertDone();
    for (const i of [0, 1]) {
      expect(touched(h, i)).toEqual([]);
      expect(imapCommands(h, i).filter((l) => / LIST /.test(l))).toHaveLength(1);
    }
    expect(quotaKeys(h)).toEqual([]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  });

  it.each([
    ['an Archive role overridden to Deleted Messages is refused as missing (Archive never quietly means Trash)', '{"archive":"Deleted Messages"}',
      { code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: ARCHIVE_HINT } }],
    ['an Archive role overridden to Drafts is refused as a protected folder', '{"archive":"Drafts"}',
      { code: 'gate_refused', detail: { reason: 'protected_folder', field: 'remove', hint: PROTECTED_FOLDER_HINT } }],
    ['an Archive role overridden to Sent Messages is refused as a protected folder', '{"archive":"Sent Messages"}',
      { code: 'gate_refused', detail: { reason: 'protected_folder', field: 'remove', hint: PROTECTED_FOLDER_HINT } }],
  ] as const)('%s, before any quota or write', async (_label, overrides, expected) => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { env: { MAILBOX_OVERRIDES: overrides } });
    expect(await caught(svcOf(h).update({ ids: [id(5)], remove: true, flagged: true }))).toMatchObject(expected);
    h.connector.assertDone();
    expect(touched(h, 0)).toEqual([]);
    expect(quotaKeys(h)).toEqual([]);
  });

  it('a Trash role resolving to Drafts (misconfigured override) is refused with field remove when Trash is chosen', async () => {
    const h = await harness([[...imapLogin(), ...logout('a2')]], { env: { MAILBOX_OVERRIDES: '{"trash":"Drafts"}' } });
    h.state.mailRemoveTo = 'trash';
    expect(await caught(svcOf(h).update({ ids: [id(5)], remove: true })))
      .toMatchObject({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'remove', hint: PROTECTED_FOLDER_HINT } });
    h.connector.assertDone();
    expect(quotaKeys(h)).toEqual([]);
  });

  it('drafts go to Trash, never Archive: draft_trashed with Archive chosen, trashed with Trash chosen; each counts the trash quota', async () => {
    const t = new Tags();
    const u = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'Drafts', DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...copyMove(t, [4], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t.next()),
    ], [
      ...imapLogin(), ...open(u.next(), 'SELECT', 'Drafts', DRAFTS_UV), ...fetchSummaries(u.next(), [{ uid: 6, raw: smallMessage(6) }]),
      ...copyMove(u, [6], 'Deleted Messages', { uv: TRASH_UV, dest: [41] }), ...logout(u.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '5' } });
    const svc = svcOf(h);
    expect(await svc.update({ ids: [id(4, 'Drafts', DRAFTS_UV)], remove: true }))
      .toEqual({ results: [ok(id(4, 'Drafts', DRAFTS_UV), id(40, 'Deleted Messages', TRASH_UV), 'draft_trashed')], removeTo: 'archive' });
    h.state.mailRemoveTo = 'trash';
    expect(await svc.update({ ids: [id(6, 'Drafts', DRAFTS_UV)], remove: true }))
      .toEqual({ results: [ok(id(6, 'Drafts', DRAFTS_UV), id(41, 'Deleted Messages', TRASH_UV), 'trashed')], removeTo: 'trash' });
    expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[0] === 'mail-trash').map((c) => c.args))
      .toEqual([['mail-trash', 1, 5, 'utc-day'], ['mail-trash', 1, 5, 'utc-day']]);
    h.connector.assertDone();
    for (const i of [0, 1]) expect(written(h, i)).not.toMatch(/ Archive/);
  });

  it('with Archive chosen, a draft is refused at the trash cap while other mail is still archived', async () => {
    const t = new Tags();
    const h = await harness([[...imapLogin(), ...logout('a2')], [
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '0' } });
    const svc = svcOf(h);
    expect(await caught(svc.update({ ids: [id(4, 'Drafts', DRAFTS_UV)], remove: true })))
      .toMatchObject({ code: 'daily_cap_reached', detail: { limit: 0, reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT } });
    expect(touched(h, 0)).toEqual([]);
    expect((await svc.update({ ids: [id(5)], remove: true })).results).toEqual([ok(id(5), id(21, 'Archive', 300), 'archived')]);
    h.connector.assertDone();
  });

  it('a message already in Archive (Archive chosen) stays there: already_archived, no move, newId null, one update counted', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'Archive', ARCHIVE_UV), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(3, 'Archive', ARCHIVE_UV)], remove: true });
    expect(r).toEqual({ results: [ok(id(3, 'Archive', ARCHIVE_UV), null, 'already_archived')], removeTo: 'archive' });
    expect(quotaKeys(h)).toEqual(['mail-updates']);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(1);
    h.connector.assertDone();
    expect(imapCommands(h, 0).join('\n')).not.toMatch(/COPY|MOVE|STORE|EXPUNGE/);
  });

  it('a message already in Trash stays there whichever destination is chosen: already_in_trash, never counted as a move to Trash', async () => {
    const t = new Tags();
    const u = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'Deleted Messages', TRASH_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]), ...logout(t.next()),
    ], [
      ...imapLogin(), ...open(u.next(), 'SELECT', 'Deleted Messages', TRASH_UV), ...fetchSummaries(u.next(), [{ uid: 4, raw: smallMessage(4) }]), ...logout(u.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '0' } });
    const svc = svcOf(h);
    const mid = id(4, 'Deleted Messages', TRASH_UV);
    expect(await svc.update({ ids: [mid], remove: true })).toEqual({ results: [ok(mid, null, 'already_in_trash')], removeTo: 'archive' });
    h.state.mailRemoveTo = 'trash';
    expect(await svc.update({ ids: [mid], remove: true })).toEqual({ results: [ok(mid, null, 'already_in_trash')], removeTo: 'trash' });
    expect(quotaKeys(h)).toEqual(['mail-updates', 'mail-updates']);
    h.connector.assertDone();
    for (const i of [0, 1]) expect(imapCommands(h, i).join('\n')).not.toMatch(/COPY|MOVE|STORE|EXPUNGE/);
  });

  it('a mixed batch is handled per source folder, results in input order; only the draft counts against the trash quota', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(),
      ...open(t.next(), 'SELECT', 'Archive', ARCHIVE_UV), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]),
      ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Archive', { uv: 300, dest: [21, 22] }),
      ...open(t.next(), 'SELECT', 'Deleted Messages', TRASH_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...open(t.next(), 'SELECT', 'Drafts', DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 6, raw: smallMessage(6) }]),
      ...copyMove(t, [6], 'Deleted Messages', { uv: TRASH_UV, dest: [41] }),
      ...logout(t.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '10' } });
    const ids = [id(3, 'Archive', ARCHIVE_UV), id(5), id(4, 'Deleted Messages', TRASH_UV), id(6, 'Drafts', DRAFTS_UV), id(7)];
    const r = await svcOf(h).update({ ids, remove: true });
    expect(r).toEqual({
      results: [
        ok(ids[0]!, null, 'already_archived'), ok(ids[1]!, id(21, 'Archive', 300), 'archived'), ok(ids[2]!, null, 'already_in_trash'),
        ok(ids[3]!, id(41, 'Deleted Messages', TRASH_UV), 'draft_trashed'), ok(ids[4]!, id(22, 'Archive', 300), 'archived'),
      ],
      removeTo: 'archive',
    });
    expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[0] === 'mail-trash').map((c) => c.args)).toEqual([['mail-trash', 1, 10, 'utc-day']]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(5);
    h.connector.assertDone();
  });

  it('no Trash folder: refused with the Trash hint when Trash is chosen or a draft is removed; Archive-only removals still work', async () => {
    const t = new Tags();
    const h = await harness([
      [...imapLogin(), ...list('a2', NO_TRASH_LIST), ...logout('a3')],
      [...imapLogin(), ...list('a2', NO_TRASH_LIST), ...logout('a3')],
      [...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
        ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next())],
    ]);
    await h.state.cachePut('mail:folders', folderCache(without('Deleted Messages')), 600);
    const svc = svcOf(h);
    h.state.mailRemoveTo = 'trash';
    const e = await caught(svc.update({ ids: [id(5)], remove: true }));
    expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove' } });
    expect(e.detail.hint).toBe(TRASH_HINT);
    h.state.mailRemoveTo = 'archive';
    expect(await caught(svc.update({ ids: [id(5), id(4, 'Drafts', DRAFTS_UV)], remove: true })))
      .toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: TRASH_HINT } });
    expect(touched(h, 0)).toEqual([]);
    expect(touched(h, 1)).toEqual([]);
    expect(quotaKeys(h)).toEqual([]);
    expect((await svc.update({ ids: [id(5)], remove: true })).results).toEqual([ok(id(5), id(21, 'Archive', 300), 'archived')]);
    h.connector.assertDone();
  });

  it('a read-only policy refuses remove before the setting is read or anything connects', async () => {
    const { __setGatewayConfigForTest } = await import('../../../src/config/load');
    __setGatewayConfigForTest({ version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] });
    try {
      const h = await harness([]);
      expect(await caught(svcOf(h).update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'disabled', detail: { reason: 'read_only' } });
      expect(h.state.callCount('getMailRemoveDefault')).toBe(0);
      expect(h.state.calls).toEqual([]);
      expectNoEgress(h);
    } finally {
      __setGatewayConfigForTest(null);
    }
  });

  it('the setting fails closed: a storage failure or an unexpected value is state_unavailable, a missing method state_method_missing; nothing connects', async () => {
    const down = await harness([]);
    down.state.failNext('getMailRemoveDefault');
    expect(await caught(svcOf(down).update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(down.state.calls.map((c) => c.method)).toEqual(['getMailRemoveDefault']);
    expect(down.records().filter((r) => r.event === 'internal_error').map((r) => [r.reason, r.errName])).toEqual([['remove_setting_unavailable', 'Error']]);
    expect(down.logs.join('\n')).not.toContain('injected');
    expectNoEgress(down);

    const old = new FakeState();
    (old as unknown as Record<string, unknown>).getMailRemoveDefault = undefined;   // a Durable Object still on older code
    const missing = await harness([], { state: old });
    expect(await caught(svcOf(missing).update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'internal', detail: { reason: 'state_method_missing' } });
    expect(missing.records().filter((r) => r.event === 'internal_error').map((r) => [r.reason, r.errName])).toEqual([['state_method_missing', 'BridgeError']]);
    expect(old.calls).toEqual([]);
    expectNoEgress(missing);

    class OddValue extends FakeState {
      override async getMailRemoveDefault() { return 'Trash' as never; }
    }
    const odd = await harness([], { state: new OddValue() });
    expect(await caught(svcOf(odd).update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(odd.records().filter((r) => r.event === 'internal_error').map((r) => r.reason)).toEqual(['remove_setting_invalid']);
    expect(odd.state.calls).toEqual([]);
    expectNoEgress(odd);
  });

  it('remove is re-validated before any I/O and before the setting is read: never with trash or moveTo; the existing order of checks is kept', async () => {
    const h = await harness([]);
    const svc = svcOf(h);
    for (const [req, field] of [
      [{ ids: [id(5)], remove: true, trash: true }, 'remove'],
      [{ ids: [id(5)], remove: true, moveTo: 'Archive' }, 'remove'],
      [{ ids: [id(5)], remove: true, trash: false, moveTo: 'Archive' }, 'remove'],
      [{ ids: [id(5)], remove: 'yes' }, 'remove'],
      [{ ids: [id(5)], remove: null }, 'remove'],
      [{ ids: [id(5)], remove: false }, 'action'],
      [{ ids: [id(5)], remove: false, trash: false }, 'action'],
      [{ ids: [id(5)], remove: true, trash: true, moveTo: 'Archive' }, 'moveTo'],
      [{ ids: [id(5), id(5)], remove: true }, 'ids'],
      [{ ids: [id(5)], remove: true, markRead: 'yes' }, 'markRead'],
      [{ ids: [id(5)], remove: true, purge: true }, 'purge'],
    ] as const) {
      expect(await caught(svc.update(req as never)), JSON.stringify(req)).toMatchObject({ code: 'invalid_input', detail: { field } });
    }
    expect(h.state.calls).toEqual([]);
    expectNoEgress(h);
  });

  it('trash, moveTo and flag-only calls are unchanged: same Durable Object calls and wire, the setting never read, no new result keys', async () => {
    const [t1, t2, t3, t4] = [new Tags(), new Tags(), new Tags(), new Tags()];
    const h = await harness([
      [...imapLogin(), ...open(t1.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t1.next(), [{ uid: 5, raw: smallMessage(5) }]),
        ...store(t1.next(), [5], '+', '\\Flagged'), ...logout(t1.next())],
      [...imapLogin(), ...open(t2.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t2.next(), [{ uid: 5, raw: smallMessage(5) }]),
        ...copyMove(t2, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t2.next())],
      [...imapLogin(), ...open(t3.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t3.next(), [{ uid: 7, raw: smallMessage(7) }]),
        ...copyMove(t3, [7], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(t3.next())],
      [...imapLogin(), ...open(t4.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t4.next(), [{ uid: 8, raw: smallMessage(8) }]),
        ...store(t4.next(), [8], '-', '\\Seen'), ...logout(t4.next())],
    ]);
    h.state.mailRemoveTo = 'trash';   // a stored choice changes nothing for these calls
    const svc = svcOf(h);
    const results = [
      await svc.update({ ids: [id(5)], flagged: true }),
      await svc.update({ ids: [id(5)], moveTo: 'Archive' }),
      await svc.update({ ids: [id(7)], trash: true }),
      await svc.update({ ids: [id(8)], markRead: false, remove: false }),
    ];
    expect(results).toEqual([
      { results: [{ id: id(5), ok: true, newId: null, error: null }] },
      { results: [{ id: id(5), ok: true, newId: id(21, 'Archive', 300), error: null }] },
      { results: [{ id: id(7), ok: true, newId: id(40, 'Deleted Messages', TRASH_UV), error: null }] },
      { results: [{ id: id(8), ok: true, newId: null, error: null }] },
    ]);
    for (const r of results) {
      expect(Object.keys(r)).toEqual(['results']);
      expect(Object.keys(r.results[0]!)).toEqual(['id', 'ok', 'newId', 'error']);
    }
    expect(h.state.callCount('getMailRemoveDefault')).toBe(0);
    // The scenarios the equivalence golden records for these three calls (mail.update_flags, _move, _trash), in this harness's names.
    const session = ['checkCircuitFor', 'consumeQuota', 'acquireLease', 'noteAuthFor'];
    expect(h.state.calls.map((c) => c.method)).toEqual([
      ...session, 'countQuota', 'releaseLease',
      ...session, 'cacheGet', 'countQuota', 'releaseLease',
      ...session, 'cacheGet', 'countQuota', 'countQuota', 'releaseLease',
      ...session, 'countQuota', 'releaseLease',
    ]);
    expect(quotaKeys(h)).toEqual(['mail-updates', 'mail-updates', 'mail-updates', 'mail-trash', 'mail-updates']);
    h.connector.assertDone();
  });

  it('no MOVE or UIDPLUS: move_unavailable before any quota; a batch that moves nothing still works', async () => {
    const t = new Tags();
    const h = await harness([[...imapLogin(BARE_CAPS), ...logout('a2')], [
      ...imapLogin(BARE_CAPS), ...open(t.next(), 'SELECT', 'Archive', ARCHIVE_UV), ...fetchSummaries(t.next(), [{ uid: 3, raw: smallMessage(3) }]), ...logout(t.next()),
    ]]);
    const svc = svcOf(h);
    expect(await caught(svc.update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    expect(touched(h, 0)).toEqual([]);
    expect(quotaKeys(h)).toEqual([]);
    expect((await svc.update({ ids: [id(3, 'Archive', ARCHIVE_UV)], remove: true })).results).toEqual([ok(id(3, 'Archive', ARCHIVE_UV), null, 'already_archived')]);
    h.connector.assertDone();
  });

  it('remove with markRead: the flag is set on the source message, then it moves', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...store(t.next(), [5], '+', '\\Seen'), ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next()),
    ]]);
    const r = await svcOf(h).update({ ids: [id(5)], remove: true, markRead: true });
    expect(r).toEqual({ results: [ok(id(5), id(21, 'Archive', 300), 'archived')], removeTo: 'archive' });
    const commands = imapCommands(h, 0);
    expect(commands.findIndex((l) => l.includes('\\Seen'))).toBeLessThan(commands.findIndex((l) => l.includes('UID COPY')));
    h.connector.assertDone();
  });

  it('a stale or missing id in a remove batch fails alone (removal null); the others are removed; every id counts as an update', async () => {
    const t = new Tags();
    const h = await harness([[
      ...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }], { requested: [5, 8] }),
      ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next()),
    ]]);
    const ids = [id(6, 'INBOX', 999), id(5), id(8)];
    const r = await svcOf(h).update({ ids, remove: true });
    expect(r).toEqual({
      results: [
        { id: ids[0], ok: false, newId: null, error: 'stale_id', removal: null }, ok(ids[1]!, id(21, 'Archive', 300), 'archived'),
        { id: ids[2], ok: false, newId: null, error: 'not_found', removal: null },
      ],
      removeTo: 'archive',
    });
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(3);
    h.connector.assertDone();
  });

  it('a remove where nothing succeeds: per-item errors with removal null, or the whole call fails on a lost write, as for every update', async () => {
    const h = await harness([
      [...imapLogin(), { c: 'a2 SELECT Gone' }, { s: 'a2 NO [NONEXISTENT] Unknown Mailbox' }, ...logout('a3')],
      // The vanished mailbox cleared the folder cache, so the next call lists the folders afresh.
      [...imapLogin(MOVE_CAPS), ...list('a2', ICLOUD_LIST), ...open('a3', 'SELECT', 'INBOX'), ...fetchSummaries('a4', [{ uid: 5, raw: smallMessage(5) }]),
        { c: 'a5 UID MOVE 5 Archive' }, { close: true }],
    ]);
    const svc = svcOf(h);
    expect(await svc.update({ ids: [id(2, 'Gone')], remove: true }))
      .toEqual({ results: [{ id: id(2, 'Gone'), ok: false, newId: null, error: 'not_found', removal: null }], removeTo: 'archive' });
    expect(await caught(svc.update({ ids: [id(5)], remove: true }))).toMatchObject({ code: 'outcome_unknown', detail: { ids: [id(5)] } });
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  // Review fix (2026-11-13): resolving Trash can re-list the folders; the Archive role and its guard are re-read from that
  // listing before any quota or write. Not reachable on iCloud (no SPECIAL-USE flags), real on a server that sends them.
  it('the fresh listing made to find Trash flags the Archive folder as Trash: refused as missing (Archive never means Trash), nothing counted or written', async () => {
    const archiveIsTrash = NO_TRASH_LIST.map((l) => (l.endsWith('"/" Archive') ? '* LIST (\\HasNoChildren \\Trash) "/" Archive' : l));
    const h = await harness([[...imapLogin(), ...list('a2', archiveIsTrash), ...logout('a3')]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '10' } });
    await h.state.cachePut('mail:folders', folderCache(without('Deleted Messages')), 600);
    const e = await caught(svcOf(h).update({ ids: [id(5), id(4, 'Drafts', DRAFTS_UV)], remove: true }));
    expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: ARCHIVE_HINT } });
    h.connector.assertDone();
    expect(touched(h, 0)).toEqual([]);
    expect(quotaKeys(h)).toEqual([]);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(0);
    expectLeasesReleased(h);
  });

  it('the fresh listing made to find Trash no longer has an Archive folder: refused with the Archive hint before any quota or write', async () => {
    const h = await harness([[...imapLogin(), ...list('a2', NO_ARCHIVE_LIST), ...logout('a3')]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '10' } });
    await h.state.cachePut('mail:folders', folderCache(without('Deleted Messages')), 600);
    const e = await caught(svcOf(h).update({ ids: [id(5), id(4, 'Drafts', DRAFTS_UV)], remove: true }));
    expect(e).toMatchObject({ code: 'unsupported', detail: { reason: 'folder_role_missing', field: 'remove', hint: ARCHIVE_HINT } });
    h.connector.assertDone();
    expect(touched(h, 0)).toEqual([]);
    expect(quotaKeys(h)).toEqual([]);
    expectLeasesReleased(h);
  });

  it('the routing is recomputed from the fresh listing made to find Trash: a folder it newly flags Drafts or Trash is treated as such', async () => {
    const BR_UV = 61;
    const BIN_UV = 62;
    const t = new Tags();
    const u = new Tags();
    const h = await harness([[
      // Archive chosen; the cache has no Trash folder and an unflagged Brouillons; the fresh listing flags Brouillons \Drafts.
      ...imapLogin(), ...list(t.next(), [...ICLOUD_LIST, '* LIST (\\HasNoChildren \\Drafts) "/" Brouillons']),
      ...open(t.next(), 'SELECT', 'Drafts', DRAFTS_UV), ...fetchSummaries(t.next(), [{ uid: 4, raw: smallMessage(4) }]),
      ...copyMove(t, [4], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }),
      ...open(t.next(), 'SELECT', 'Brouillons', BR_UV), ...fetchSummaries(t.next(), [{ uid: 9, raw: smallMessage(9) }]),
      ...copyMove(t, [9], 'Deleted Messages', { uv: TRASH_UV, dest: [41] }), ...logout(t.next()),
    ], [
      // Trash chosen; the cache has no Trash folder and an unflagged Bin; the fresh listing flags Bin \Trash.
      ...imapLogin(), ...list(u.next(), [...NO_TRASH_LIST, '* LIST (\\HasNoChildren \\Trash) "/" Bin']),
      ...open(u.next(), 'SELECT', 'Bin', BIN_UV), ...fetchSummaries(u.next(), [{ uid: 8, raw: smallMessage(8) }]), ...logout(u.next()),
    ]], { env: { LIMIT_MAIL_TRASH_PER_DAY: '10' } });
    const svc = svcOf(h);
    await h.state.cachePut('mail:folders', folderCache([...without('Deleted Messages'), { name: 'Brouillons', delimiter: '/', flags: ['\\HasNoChildren'] }]), 600);
    const drafts = [id(4, 'Drafts', DRAFTS_UV), id(9, 'Brouillons', BR_UV)];
    expect(await svc.update({ ids: drafts, remove: true })).toEqual({
      results: [ok(drafts[0]!, id(40, 'Deleted Messages', TRASH_UV), 'draft_trashed'), ok(drafts[1]!, id(41, 'Deleted Messages', TRASH_UV), 'draft_trashed')],
      removeTo: 'archive',
    });
    expect(written(h, 0)).not.toMatch(/ Archive/);
    h.state.mailRemoveTo = 'trash';
    await h.state.cachePut('mail:folders', folderCache([...without('Deleted Messages'), { name: 'Bin', delimiter: '/', flags: ['\\HasNoChildren'] }]), 600);
    const binned = id(8, 'Bin', BIN_UV);
    expect(await svc.update({ ids: [binned], remove: true })).toEqual({ results: [ok(binned, null, 'already_in_trash')], removeTo: 'trash' });
    expect(imapCommands(h, 1).join('\n')).not.toMatch(/COPY|MOVE|STORE|EXPUNGE/);
    expect(h.state.calls.filter((c) => c.method === 'consumeQuota' && c.args[0] === 'mail-trash').map((c) => c.args)).toEqual([['mail-trash', 2, 10, 'utc-day']]);
    h.connector.assertDone();
  });

  it('a storage error of the bridge\'s own class that is not a missing method is logged as unavailable and reaches the client unchanged', async () => {
    const { BridgeError } = await import('../../../src/core/errors');
    const thrown = new BridgeError('internal', { reason: 'state_unavailable' });
    class Down extends FakeState {
      override async getMailRemoveDefault(): Promise<never> { throw thrown; }
    }
    const h = await harness([], { state: new Down() });
    expect(await caught(svcOf(h).update({ ids: [id(5)], remove: true }))).toBe(thrown);
    expect(h.records().filter((r) => r.event === 'internal_error').map((r) => [r.reason, r.errName])).toEqual([['remove_setting_unavailable', 'BridgeError']]);
    expectNoEgress(h);
  });
});
