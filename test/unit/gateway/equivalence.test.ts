// The D3 equivalence golden (GATEWAY-P4b plan §6): today's tool paths, recorded once on the pre-P4b code, and compared
// on every run. A P4b workstream that changes how the worker reaches iCloud, Microsoft or Google (the secrets broker,
// per-account sessions, the DAV circuit port, the token vault) must leave every scenario below byte-identical, except
// for the changes declared in EXPECTED_RENAMES. What is recorded and how it is normalised: equivalence-harness.ts.
//
// FAILURE. A difference fails the scenario and prints the first divergence (expected line, actual line, context).
// Fix the code; do not regenerate the golden to make a difference go away.
//
// EXPECTED RENAMES (the one declared place for an intended change). The plan replaces some Durable Object calls
// one-for-one at the same code point, adding the account: checkCircuit(fp) → checkCircuitFor('icloud', fp);
// noteAppleAuth(svc, outcome, fp) → noteAuthFor('icloud', outcome, fp); cardIndexGet/Apply(…) → cardIndex2Get/Apply('icloud', …);
// linkedGet/linkedRotate(p, …) → linkGet/linkRotate(p, …). The workstream that switches a call adds ONE entry to
// EXPECTED_RENAMES; the comparison then rewrites the golden's calls accordingly, and everything else (order, keys, the
// fingerprint, every other argument) must still match. Entries, for reference (add only the ones your change makes):
//   { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'mail.', why: 'P4b §4(d), IMAP/SMTP sessions' }
//   { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'calendar.', why: 'P4b §4(d), DAV circuit port' }
//   { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['imap', 'smtp'] }, dropArgs: [0], prependArgs: ['icloud'], why: … }
//   { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['caldav', 'carddav'] }, dropArgs: [0], prependArgs: ['icloud'], why: … }
//   { from: 'cardIndexGet', to: 'cardIndex2Get', prependArgs: ['icloud'], why: … }   (and cardIndexApply → cardIndex2Apply)
//   { from: 'linkedGet', to: 'linkGet', why: … }   (and linkedRotate → linkRotate; the arguments are unchanged)
// A `scenario` filter (a name prefix such as 'mail.', 'calendar.', 'contacts.') limits an entry to the scenarios one
// workstream owns, so the IMAP and DAV switches can land independently; `when` selects by an argument value. Entries
// are tried in order and the first match wins. The table must stay empty while recording.
//
// REGENERATING (only on the pre-P4b code, only for a reviewed reason, e.g. a new scenario): both switches are needed,
//   VITE_EQUIVALENCE_RECORD=1 node_modules/.bin/vitest run test/unit/gateway/equivalence.test.ts -u
// (the path BEFORE `-u`: vitest 5 reads a word after `-u` as its value and would then run the whole suite).
// Without the variable the golden is never written; with the variable but without `-u` the run fails instead of
// writing; with a non-empty EXPECTED_RENAMES it refuses (the golden is the D3 recording, a rename is declared above).
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId, encodePathId } from '../../../src/core/ids';
import { parseMessage } from '../../../src/mail/mime/parse';
import { FakeDav } from '../../fakes/fake-dav';
import { FakeLinked, gmailB64, json, LINKED_ENV, linkDirect, M365_ADDRESS, GMAIL_ADDRESS, rawMessage } from '../../fakes/fake-linked';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import type { ScriptStep } from '../../fakes/scripted-transport';
import { TEST_PASSWORD, TEST_VARS } from '../../fakes/test-deps';
import { APPLE_INVITATION, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../../fixtures/ical/events';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import { NESTED_MIXED, THREAD_ORIGINAL } from '../../fixtures/mail/mime/messages';
import { smallMessage } from '../../fixtures/mail/service/originals';
import { PLAIN_EHLO, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import { APPLE_CARD, BRIDGE_CARD } from '../../fixtures/vcard/cards';
import {
  append, bytes, copyMove, expected, fetchBody, fetchSize, fetchSummaries, ICLOUD_FOLDERS, imapLogin, imapLoginRejected, logout, move,
  MOVE_CAPS, open, OWNER, primeFolders, PW, search, smtpAuth, smtpSend, status, store, Tags, TRASH_UV, UV,
} from '../mail/helpers';
import { canaryForms, record, type Recording, type Scenario, type World } from './equivalence-harness';

// ---------------------------------------------------------------------------------------------------------------------
// Expected renames (empty on the D3 recording; see the header)

export interface ExpectedRename {
  /** The Durable Object method recorded in the golden. */
  from: string;
  /** The method the code under test calls instead, at the same point. */
  to: string;
  /** Only golden calls whose argument `arg` is one of `in` (e.g. noteAppleAuth's service). */
  when?: { arg: number; in: readonly unknown[] };
  /** Argument positions of the golden call that the new call no longer takes. */
  dropArgs?: readonly number[];
  /** Arguments the new call takes first (the account). */
  prependArgs?: readonly unknown[];
  /** Only scenarios whose name starts with this prefix. */
  scenario?: string;
  /** The plan section or reason. */
  why: string;
}

export const EXPECTED_RENAMES: readonly ExpectedRename[] = [
  { from: 'linkedGet', to: 'linkGet', why: 'P4b §3 Vault (WE): the token vault reads the per-account `links` table; account id = provider kind' },
  { from: 'linkedRotate', to: 'linkRotate', why: 'P4b §3 Vault (WE): rotation is a compare-and-swap on the `links` row of the account' },
  // --- WC (IMAP / SMTP sessions and the smtp send recipe): mail scenarios only ---
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'mail.', why: 'P4b §4(d) (WC): the IMAP session and the smtp recipe check the breaker through requireCircuitClosed(account icloud)' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['imap', 'smtp'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'mail.', why: 'P4b §4(d) (WC): the IMAP session and the smtp recipe note auth through noteAuthOutcome(account icloud); the service argument is dropped' },
  // --- WD (DAV circuit port and per-account contact index): calendar and contacts scenarios only ---
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'calendar.', why: 'P4b §4(d) (WD): the DAV client checks the breaker through davCircuitPort(state, icloud)' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['caldav'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'calendar.', why: 'P4b §4(d) (WD): the DAV client notes auth through davCircuitPort(state, icloud); the service argument is dropped' },
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'contacts.', why: 'P4b §4(d) (WD): the DAV client checks the breaker through davCircuitPort(state, icloud)' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['carddav'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'contacts.', why: 'P4b §4(d) (WD): the DAV client notes auth through davCircuitPort(state, icloud); the service argument is dropped' },
  { from: 'cardIndexGet', to: 'cardIndex2Get', prependArgs: ['icloud'], scenario: 'contacts.', why: 'P4b §4(d) (WD): the contact index reads through cardIndexGetFor(state, icloud, …)' },
  { from: 'cardIndexApply', to: 'cardIndex2Apply', prependArgs: ['icloud'], scenario: 'contacts.', why: 'P4b §4(d) (WD): the contact index writes through cardIndexApplyFor(state, icloud, …)' },
];

const RECORD = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_EQUIVALENCE_RECORD === '1';
const GOLDEN_PATH = '../../fixtures/equivalence/d3-golden.json';
const GOLDEN_RAW = Object.values(import.meta.glob('/test/fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0];

interface GoldenScenario { covers: string; events: string[]; results: Recording['results'] }
interface Golden { format: string; recordedOn: string; normalisation: string[]; scenarios: Record<string, GoldenScenario> }

const NORMALISATION = [
  'N1 credentials → placeholders by exact value (password, PLAIN/Basic blobs, fp1 fingerprint, client secrets, link key, fake tokens)',
  'N2 lease holders <cid>.<random> → <holder#n> by first appearance',
  'N3 the envelope nonce → <nonce>',
  'N4 sealed tokens → <sealed#n>; link ids → <linkId:provider>',
  'N5 bodies over 96 bytes (and every non-form HTTP body) → <N bytes sha256:16 hex>',
];

// ---------------------------------------------------------------------------------------------------------------------
// Fixture world pieces

const msgId = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);
const DRAFTS_UV = 33;
const SENT_UV = 55;
const FRIEND = 'friend@example.org';
const STRANGER = 'stranger@evil.example';

const CAL_HOME = '/123/calendars/';
const CAL = { home: `${CAL_HOME}home/`, family: `${CAL_HOME}family/`, holidays: `${CAL_HOME}holidays/` } as const;
const BOOK = '/123/carddavhome/card/';
const calId = (path: string): string => encodePathId('k1', path);
const eventId = (path: string): string => encodePathId('e1', path);
const contactId = (path: string): string => encodePathId('c1', path);

interface Seed { path: string; id: string; etag: string }
interface DavSeeds { dav: FakeDav; weekly: Seed; invite: Seed; gym: Seed; dentist: Seed; apple: Seed; bridge: Seed }

/** The e2e fixture world's iCloud (test/e2e/helpers.ts seedDav): three calendars, four events, two cards. */
function davWorld(): DavSeeds {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD });
  dav.addCalendar(CAL.home, { displayname: 'Home', order: 1, color: '#1BADF8' });
  dav.addCalendar(CAL.family, { displayname: 'Family', order: 0, sharing: { sharedOwner: true, inviteUsers: ['spouse@example.net'] } });
  dav.addCalendar(CAL.holidays, { displayname: 'Holidays', order: 6, readOnly: true, sharing: { source: 'https://example.net/holidays.ics' } });
  const res = (path: string, body: string, id: string): Seed => ({ path, id, etag: dav.putResource(path, body) });
  return {
    dav,
    weekly: res(`${CAL.home}WEEKLY-DST-1.ics`, WEEKLY_DST, eventId(`${CAL.home}WEEKLY-DST-1.ics`)),
    invite: res(`${CAL.home}INVITE-1.ics`, APPLE_INVITATION, eventId(`${CAL.home}INVITE-1.ics`)),
    gym: res(`${CAL.home}PLAIN-2.ics`, PLAIN, eventId(`${CAL.home}PLAIN-2.ics`)),
    dentist: res(`${CAL.home}PLAIN-1.ics`, PLAIN_WITH_EMAIL_ALARM, eventId(`${CAL.home}PLAIN-1.ics`)),
    apple: res(`${BOOK}apple.vcf`, APPLE_CARD, contactId(`${BOOK}apple.vcf`)),
    bridge: res(`${BOOK}bridge.vcf`, BRIDGE_CARD, contactId(`${BOOK}bridge.vcf`)),
  };
}

/** A DAV scenario: a fresh seeded world, then `run` with the seeds. */
function davScenario(name: string, covers: string, run: (w: World, s: DavSeeds) => Promise<void>, o: { authFailure?: boolean } = {}): Scenario {
  let seeds: DavSeeds | null = null;
  return {
    name, covers,
    world: () => { seeds = davWorld(); seeds.dav.authFailure = o.authFailure === true; return { dav: seeds.dav }; },
    run: (w) => run(w, seeds!),
  };
}

/** An iCloud mail scenario: the given connection scripts, the DO folder cache primed (unless `cachedFolders: false`). */
function mailScenario(name: string, covers: string, scripts: () => (ScriptStep[] | { openError: true })[],
  run: (w: World) => Promise<void>, o: { cachedFolders?: boolean; setup?: (w: World) => Promise<void> } = {}): Scenario {
  return {
    name, covers,
    world: () => ({ scripts: scripts() }),
    setup: async (w) => {
      if (o.cachedFolders !== false) await primeFolders(w.fake);
      await o.setup?.(w);
    },
    run,
  };
}

// ----- linked work accounts (test/unit/linked/*.test.ts and test/e2e/linked.test.ts routes) -----

const GID = 'AAMkAGI2THVSAAA=';
const INBOX_ID = 'AQMkInboxFolderId';
const GMID = '18c2f0a1b2c3d4e5';
const LINKED_RAW = rawMessage({ subject: 'Board deck', body: 'Numbers attached.' });

function graphMessage(): Record<string, unknown> {
  return {
    id: GID, receivedDateTime: '2026-11-10T09:30:00Z', subject: 'Quarterly numbers', from: { emailAddress: { name: 'Boss', address: 'Boss@Work.Example' } },
    toRecipients: [{ emailAddress: { name: null, address: M365_ADDRESS } }], ccRecipients: [], bodyPreview: 'Please review the numbers.',
    isRead: false, isDraft: false, flag: { flagStatus: 'flagged' }, hasAttachments: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: '2048' }],
  };
}

function m365Fake(): FakeLinked {
  const wk: Record<string, [string, string]> = {
    inbox: [INBOX_ID, 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
    deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
  };
  return new FakeLinked()
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
      const [id, displayName] = wk[r.url.pathname.split('/').pop()!]!;
      return json(200, { id, displayName });
    })
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [
      { id: INBOX_ID, displayName: 'Inbox', totalItemCount: 12, unreadItemCount: 3, childFolderCount: 1 },
      { id: 'AQMkSent', displayName: 'Sent Items', totalItemCount: 4, unreadItemCount: 0, childFolderCount: 0 },
      { id: 'AQMkProjects', displayName: 'Projects', totalItemCount: 7, unreadItemCount: 1, childFolderCount: 0 },
    ] }))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/mailFolders/${INBOX_ID}/childFolders$`), () => json(200, {
      value: [{ id: 'AQMkClients', displayName: 'Clients', totalItemCount: 2, unreadItemCount: 2, childFolderCount: 0 }],
    }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/inbox\/messages$/, () => json(200, { value: [graphMessage()] }))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${encodeURIComponent(GID)}$`), () => json(200, {
      id: GID, parentFolderId: INBOX_ID, isRead: false, singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(LINKED_RAW.length) }],
    }))
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/mailFolders/${INBOX_ID}$`), () => json(200, { displayName: 'Inbox' }))
    .route('graph.microsoft.com', /\/\$value$/, () => new Response(LINKED_RAW));
}

function gmailFake(): FakeLinked {
  return new FakeLinked()
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [
      { id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'SENT', name: 'SENT', type: 'system' }, { id: 'SPAM', name: 'SPAM', type: 'system' },
      { id: 'Label_7', name: 'Clients/Acme', type: 'user' },
    ] }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, (r) => {
      const id = decodeURIComponent(r.url.pathname.split('/').pop()!);
      return json(200, { id, messagesTotal: id === 'INBOX' ? 40 : 3, messagesUnread: id === 'INBOX' ? 5 : 0 });
    })
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages$/, () => json(200, { messages: [{ id: GMID }] }))
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]+$/, (r) => {
      const format = r.url.searchParams.get('format');
      if (format === 'minimal') return json(200, { id: GMID, labelIds: ['INBOX'], sizeEstimate: LINKED_RAW.length });
      if (format === 'raw') return json(200, { raw: gmailB64(LINKED_RAW) });
      return json(200, {
        id: GMID, labelIds: ['INBOX', 'UNREAD'], snippet: 'Numbers attached.', sizeEstimate: 3000, internalDate: '1794400000000',
        payload: { mimeType: 'text/plain', headers: [
          { name: 'From', value: 'Boss <boss@corp.example>' }, { name: 'To', value: GMAIL_ADDRESS },
          { name: 'Subject', value: 'Board deck' }, { name: 'Date', value: 'Tue, 10 Nov 2026 09:30:00 +0000' },
        ] },
      });
    });
}

function linkedScenario(name: string, covers: string, p: 'm365' | 'gmail', run: (w: World) => Promise<void>): Scenario {
  return {
    name, covers,
    world: () => ({ env: { ...LINKED_ENV }, linked: p === 'm365' ? m365Fake() : gmailFake() }),
    setup: (w) => linkDirect(w.env, w.fake, w.linked!, p),
    run,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The scenarios

const clock0 = (): FakeClock => new FakeClock();

const SCENARIOS: readonly Scenario[] = [
  // ----- iCloud mail -----
  mailScenario('mail.list_folders', 'mail_list_folders: folder cache hit, STATUS per folder (read session)',
    () => { const t = new Tags(); return [[...imapLogin(), ...ICLOUD_FOLDERS.flatMap((f, i) => status(t.next(), f.name, 10 + i, i % 3)), ...logout(t.next())]]; },
    async (w) => { await w.call('mail_list_folders'); }),
  mailScenario('mail.list_folders_uncached', 'mail_list_folders: no cache → LIST and the mail:folders cache write',
    () => [[...imapLogin(), { c: 'a2 LIST "" "*"' }, { s: '* LIST (\\HasNoChildren) "/" INBOX' }, { s: '* LIST (\\HasNoChildren) "/" Archive' },
      { s: 'a2 OK LIST completed' }, ...status('a3', 'INBOX', 3, 1), ...status('a4', 'Archive', 9, 0), ...logout('a5')]],
    async (w) => { await w.call('mail_list_folders'); }, { cachedFolders: false }),
  mailScenario('mail.search', 'mail_search: EXAMINE, UID SEARCH, the listing FETCH with snippets',
    () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [5, 7]),
      ...fetchSummaries('a4', [{ uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' }, { uid: 7, raw: smallMessage(7) }], { snippet: true }), ...logout('a5')]],
    async (w) => { await w.call('mail_search', { folder: 'inbox' }); }),
  mailScenario('mail.get', 'mail_get: EXAMINE, summary FETCH, BODY.PEEK[]',
    () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: THREAD_ORIGINAL }]),
      ...fetchBody('a4', 5, THREAD_ORIGINAL), ...logout('a5')]],
    async (w) => { await w.call('mail_get', { id: msgId(5) }); }),
  mailScenario('mail.get_attachment', 'mail_get_attachment: size check, BODY.PEEK[], a text/csv attachment',
    () => { const raw = bytes(NESTED_MIXED); return [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, raw.byteLength), ...fetchBody('a4', 9, raw), ...logout('a5')]]; },
    async (w) => {
      const raw = bytes(NESTED_MIXED);
      const parsed = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 });
      await w.call('mail_get_attachment', { id: msgId(9), index: parsed.attachments.find((a) => a.mimeType === 'text/csv')!.index });
    }),
  mailScenario('mail.update_flags', 'mail_update markRead + flagged: mail-updates quota, SELECT, UID STORE (write session)',
    () => [[...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...store('a4', [5, 7], '+', '\\Seen \\Flagged'), ...logout('a5')]],
    async (w) => { await w.call('mail_update', { ids: [msgId(5), msgId(7)], markRead: true, flagged: true }); }),
  mailScenario('mail.update_move', 'mail_update moveTo: UID MOVE (MOVE advertised), new ids from COPYUID',
    () => [[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...move('a4', [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout('a5')]],
    async (w) => { await w.call('mail_update', { ids: [msgId(7), msgId(5)], moveTo: 'Archive' }); }),
  mailScenario('mail.update_trash', 'mail_update trash without MOVE: mail-trash quota, UID COPY, \\Deleted, UID EXPUNGE of exactly those UIDs',
    () => { const t = new Tags(); return [[...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [41, 42] }), ...logout(t.next())]]; },
    async (w) => { await w.call('mail_update', { ids: [msgId(5), msgId(7)], trash: true }); }),
  mailScenario('mail.draft', 'mail_draft with an idempotency key: drafts quota, APPEND to Drafts, idempotency and audit rows',
    () => { const d = expected('draft', clock0(), { to: [FRIEND], subject: 'Plan', body: 'Draft body' });
      return [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]]; },
    async (w) => { await w.call('mail_draft', { to: [FRIEND], subject: 'Plan', body: 'Draft body', idempotencyKey: 'eq-draft-0001' }); }),
  mailScenario('mail.send', 'mail_send to an allowlisted recipient: send quota, SMTP (STARTTLS, AUTH, RCPT exactly the gate list), the Sent copy',
    () => { const m = expected('send', clock0(), { to: [FRIEND], subject: 'Status', body: 'All good.' });
      return [[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')], smtpSend(m.bytes, [FRIEND])]; },
    async (w) => { await w.call('mail_send', { to: [FRIEND], subject: 'Status', body: 'All good.', idempotencyKey: 'eq-send-0001' }); }),
  mailScenario('mail.send_as_draft', 'mail_send to a non-allowlisted recipient: no SMTP connection, a draft instead',
    () => { const d = expected('draft', clock0(), { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' });
      return [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout('a3')]]; },
    async (w) => { await w.call('mail_send', { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' }); }),
  mailScenario('mail.imap_auth_failure', 'IMAP credentials rejected: upstream_auth_failed and the circuit failure signal',
    () => [[...imapLoginRejected(), ...logout('a2')]],
    async (w) => { await w.call('mail_list_folders'); }),
  mailScenario('mail.smtp_auth_failure', 'SMTP credentials rejected: upstream_auth_failed, the smtp circuit signal, no draft',
    () => [[...imapLogin(), ...logout('a2')], [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')]],
    async (w) => { await w.call('mail_send', { to: [FRIEND], subject: 'x', body: 'y' }); }),
  mailScenario('mail.login_quota_refused', 'the per-minute IMAP login quota spent: rate_limited before any connection',
    () => [],
    async (w) => { await w.call('mail_list_folders'); },
    { setup: async (w) => { await w.fake.consumeQuota('imap-logins', 20, 20, 'minute'); } }),
  mailScenario('mail.circuit_open', 'the breaker open: circuit_open with no lease and no connection',
    () => [],
    async (w) => { await w.call('mail_search', { folder: 'inbox' }); },
    { setup: async (w) => { for (let i = 0; i < 3; i++) await w.fake.noteAppleAuth('imap', 'failed', await fpOf()); } }),

  // ----- calendar -----
  davScenario('calendar.list_calendars', 'calendar_list_calendars: CalDAV discovery (and its dav:caldav cache write), the home PROPFIND',
    async (w) => { await w.call('calendar_list_calendars'); }),
  davScenario('calendar.list_events', 'calendar_list_events over a month: calendar-query REPORTs, recurrence expansion',
    async (w) => { await w.call('calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } }); }),
  davScenario('calendar.get_event', 'calendar_get_event: GET of one event',
    async (w, s) => { await w.call('calendar_get_event', { eventId: s.gym.id }); }),
  davScenario('calendar.create_event', 'calendar_create_event with an allowlisted attendee: calendar-writes quota, conditional PUT, audit',
    async (w) => { await w.call('calendar_create_event', {
      calendarId: calId(CAL.home), summary: 'Coffee', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' },
      attendees: [{ email: FRIEND, name: 'Friend' }],
    }); }),
  davScenario('calendar.update_event', 'calendar_update_event: read, backup of the prior body, If-Match PUT',
    async (w, s) => { await w.call('calendar_update_event', { eventId: s.gym.id, etag: s.gym.etag, scope: 'all', changes: { summary: 'Gym (evening)' } }); }),
  davScenario('calendar.delete_event', 'calendar_delete_event scope all: deletes quota, backup before the DELETE',
    async (w, s) => { await w.call('calendar_delete_event', { eventId: s.dentist.id, etag: s.dentist.etag, scope: 'all' }); }),
  davScenario('calendar.respond', 'calendar_respond accepted: PARTSTAT on the owner attendee, If-Match PUT',
    async (w, s) => { await w.call('calendar_respond', { eventId: s.invite.id, etag: s.invite.etag, response: 'accepted' }); }),
  davScenario('calendar.auth_failure', 'CalDAV 401: upstream_auth_failed and the caldav circuit failure signal',
    async (w) => { await w.call('calendar_list_calendars'); }, { authFailure: true }),

  // ----- contacts -----
  davScenario('contacts.search', 'contacts_search: CardDAV discovery, the contact-index sync (cardIndexGet/Apply, multiget)',
    async (w) => { await w.call('contacts_search', {}); }),
  davScenario('contacts.get', 'contacts_get: GET of one card, group names from the index',
    async (w, s) => { await w.call('contacts_get', { id: s.apple.id }); }),
  davScenario('contacts.upsert', 'contacts_upsert create: duplicate-name check over the index, contact-writes quota, PUT, index update',
    async (w) => { await w.call('contacts_upsert', { fields: { fullName: 'Nina Neu', emails: [{ value: 'nina@example.org', label: 'home' }] } }); }),
  davScenario('contacts.delete', 'contacts_delete: deletes and contact-writes quotas, backup before the DELETE, index update',
    async (w, s) => { await w.call('contacts_delete', { id: s.bridge.id, etag: s.bridge.etag }); }),
  davScenario('contacts.auth_failure', 'CardDAV 401: upstream_auth_failed and the carddav circuit failure signal',
    async (w) => { await w.call('contacts_search', {}); }, { authFailure: true }),

  // ----- linked work accounts (read-only) -----
  linkedScenario('m365.list_folders', 'Microsoft 365 folders on a cold token: refresh WITH rotation (linkedRotate), then Graph GETs', 'm365',
    async (w) => { await w.call('mail_list_folders', { account: 'm365' }); }),
  linkedScenario('m365.search', 'Microsoft 365 search of the inbox', 'm365',
    async (w) => { await w.call('mail_search', { account: 'm365', folder: 'inbox' }); }),
  linkedScenario('m365.get', 'Microsoft 365 message read (metadata, folder name, raw $value)', 'm365',
    async (w) => { await w.call('mail_get', { id: encodeM365MessageId(GID) }); }),
  linkedScenario('m365.warm_token', 'two Microsoft 365 calls: the second uses the cached access token (no refresh)', 'm365',
    async (w) => { await w.call('mail_search', { account: 'm365', folder: 'inbox' }); await w.call('mail_get', { id: encodeM365MessageId(GID) }); }),
  linkedScenario('gmail.list_folders', 'Gmail labels as folders on a cold token: refresh without rotation', 'gmail',
    async (w) => { await w.call('mail_list_folders', { account: 'gmail' }); }),
  linkedScenario('gmail.search', 'Gmail search of the inbox (list, then metadata per hit)', 'gmail',
    async (w) => { await w.call('mail_search', { account: 'gmail', folder: 'inbox' }); }),
  linkedScenario('gmail.get', 'Gmail message read (minimal, then raw)', 'gmail',
    async (w) => { await w.call('mail_get', { id: encodeGmailMessageId(GMID) }); }),
];

/** Today's circuit fingerprint of the canary password (secretFingerprint's formula), for seeding an open breaker. */
async function fpOf(): Promise<string> {
  return (await sha256Hex(`fp1:${TEST_PASSWORD}`)).slice(0, 16);
}

// ---------------------------------------------------------------------------------------------------------------------
// Comparison

/** The golden's DO calls rewritten by the declared renames (only these may differ from the D3 recording). */
export function applyRenames(scenario: string, events: readonly string[], renames: readonly ExpectedRename[]): string[] {
  return events.map((e) => {
    const m = /^do (\w+) (.*)$/.exec(e);
    if (m === null) return e;
    let args = JSON.parse(m[2]!) as unknown[];
    for (const r of renames) {
      if (r.from !== m[1] || (r.scenario !== undefined && !scenario.startsWith(r.scenario))) continue;
      if (r.when !== undefined && !r.when.in.includes(args[r.when.arg])) continue;
      args = [...(r.prependArgs ?? []), ...args.filter((_, i) => !(r.dropArgs ?? []).includes(i))];
      return `do ${r.to} ${JSON.stringify(args)}`;
    }
    return e;
  });
}

/** One comparable line list: the events, then each tool result as indented JSON lines. */
function lines(events: readonly string[], results: Recording['results']): string[] {
  const out = [...events];
  results.forEach((r, i) => {
    out.push(`result ${i} ${r.tool} isError=${r.isError}`);
    for (const l of JSON.stringify(r.result, null, 2).split('\n')) out.push(`  ${l}`);
  });
  return out;
}

/** null when equal; else a readable report of the first divergence. */
export function firstDivergence(name: string, expected: readonly string[], actual: readonly string[]): string | null {
  const n = Math.max(expected.length, actual.length);
  let i = 0;
  while (i < n && expected[i] === actual[i]) i++;
  if (i === n) return null;
  const ctx = expected.slice(Math.max(0, i - 4), i).map((l) => `    ${l}`);
  return [
    `scenario ${name} diverges from the D3 golden at line ${i + 1} (golden ${expected.length} lines, now ${actual.length}):`,
    ...ctx,
    `  - golden: ${expected[i] ?? '(nothing: the golden ends here)'}`,
    `  + now:    ${actual[i] ?? '(nothing: the recording ends here)'}`,
    ...(expected[i + 1] !== undefined ? [`    golden next: ${expected[i + 1]}`] : []),
    ...(actual[i + 1] !== undefined ? [`    now next:    ${actual[i + 1]}`] : []),
    'Fix the code (or declare an intended Durable Object rename in EXPECTED_RENAMES); never regenerate the golden to hide a difference.',
  ].join('\n');
}

const golden: Golden | null = typeof GOLDEN_RAW === 'string' ? JSON.parse(GOLDEN_RAW) as Golden : null;
const recorded: Record<string, GoldenScenario> = {};

describe('the D3 equivalence golden', () => {
  it('exists, covers exactly the scenarios below, and holds no credential', () => {
    if (RECORD) return;
    expect(golden, `missing ${GOLDEN_PATH}: see "REGENERATING" in this file`).not.toBeNull();
    expect(golden!.format).toBe('pyramid-equivalence/1');
    expect(Object.keys(golden!.scenarios).sort()).toEqual(SCENARIOS.map((s) => s.name).sort());
    const cfgForms = canaryForms({ mail: { address: OWNER, imapUser: OWNER, smtpUser: OWNER, domain: 'icloud.com' }, dav: { user: 'owner@example.com' } } as never);
    for (const f of cfgForms) expect(GOLDEN_RAW as string, `canary form ${f.slice(0, 6)}…`).not.toContain(f);
  });

  it('every declared rename names real Durable Object methods and applies to at least one golden call', () => {
    for (const r of EXPECTED_RENAMES) {
      expect(typeof (FakeState.prototype as unknown as Record<string, unknown>)[r.from], r.from).toBe('function');
      expect(typeof (FakeState.prototype as unknown as Record<string, unknown>)[r.to], r.to).toBe('function');
      if (golden === null) continue;
      const hits = Object.entries(golden.scenarios).some(([name, s]) => applyRenames(name, s.events, [r]).some((e, i) => e !== s.events[i]));
      expect(hits, `rename ${r.from} → ${r.to} matches no golden call`).toBe(true);
    }
  });

  it('the comparison is not vacuous: it reports a changed key, a reordered call and a dropped operation', () => {
    const base = ['do checkCircuit ["<FP>"]', 'do consumeQuota ["imap-logins",1,20,"minute"]', 'egress openTcp imap', 'imap> a1 LOGOUT'];
    expect(firstDivergence('x', base, base)).toBeNull();
    expect(firstDivergence('x', base, [base[0]!, 'do consumeQuota ["imap-logins@a:icloud",1,20,"minute"]', base[2]!, base[3]!])).toContain('line 2');
    expect(firstDivergence('x', base, [base[1]!, base[0]!, base[2]!, base[3]!])).toContain('line 1');
    expect(firstDivergence('x', base, [base[0]!, base[1]!, base[3]!])).toContain('line 3');
    expect(applyRenames('mail.x', ['do noteAppleAuth ["imap","ok","<FP>"]', 'do noteAppleAuth ["caldav","ok","<FP>"]'], [
      { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['imap', 'smtp'] }, dropArgs: [0], prependArgs: ['icloud'], why: 'test' },
    ])).toEqual(['do noteAuthFor ["icloud","ok","<FP>"]', 'do noteAppleAuth ["caldav","ok","<FP>"]']);
  });

  for (const s of SCENARIOS) {
    it(`${s.name}: ${s.covers}`, async () => {
      const r = await record(s, TEST_VARS);
      expect(r.events.length, 'a scenario that records nothing proves nothing').toBeGreaterThan(0);
      expect(r.results.length).toBeGreaterThan(0);
      if (RECORD) {
        recorded[s.name] = { covers: s.covers, events: r.events, results: r.results };
        return;
      }
      const g = golden?.scenarios[s.name];
      expect(g, `${s.name} is not in the golden`).toBeDefined();
      const report = firstDivergence(s.name, lines(applyRenames(s.name, g!.events, EXPECTED_RENAMES), g!.results), lines(r.events, r.results));
      if (report !== null) expect.fail(report);
    });
  }

  if (RECORD) {
    // Runs after every scenario above (tests in a file run in order).
    it('writes the golden (record mode only)', async () => {
      if (EXPECTED_RENAMES.length > 0) throw new Error('equivalence: refusing to record while EXPECTED_RENAMES is non-empty (the golden is the D3 recording)');
      const update = (expect.getState() as unknown as { snapshotState?: { _updateSnapshot?: string } }).snapshotState?._updateSnapshot;
      if (update !== 'all') throw new Error('equivalence: VITE_EQUIVALENCE_RECORD=1 needs `vitest run -u` as well (refusing to write)');
      const missing = SCENARIOS.filter((s) => recorded[s.name] === undefined).map((s) => s.name);
      if (missing.length > 0) throw new Error(`equivalence: not recorded (a scenario failed): ${missing.join(', ')}`);
      const out: Golden = {
        format: 'pyramid-equivalence/1',
        recordedOn: 'D3 code (pre-P4b): src/ as of P4a; regenerate only on the pre-P4b tree',
        normalisation: NORMALISATION,
        scenarios: Object.fromEntries(SCENARIOS.map((s) => [s.name, recorded[s.name]!])),
      };
      await expect(`${JSON.stringify(out, null, 2)}\n`).toMatchFileSnapshot(GOLDEN_PATH);
    });
  }
});
