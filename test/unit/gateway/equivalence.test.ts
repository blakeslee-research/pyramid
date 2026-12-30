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
// D6b STAGE 2 (the visible tool surface). The tools now take and return the new forms, so every scenario is replayed
// through the SAME real tool path with its recorded (today's) inputs LIFTED to the new form and each result PROJECTED
// back, by the stage-2 proof's projection (test/unit/gateway/projection-sides.ts: an id grammar independent of the
// product). The projected replay must equal the golden except for the entries of STAGE2_DECLARED below (closed: each
// entry names its reason and exactly the scenarios it applies to, and each must apply there; anything else is a defect).
// What the projection hides is asserted separately (hiddenProblems): every emitted id is second-format, of the call's
// account, and decodes back to the recorded one; no first-format id or `p1.` cursor is emitted; every item, by-id result
// and write result carries `account` (and `tags` on items and by-id results) right after `id`, or first without one;
// a fan-out result has exactly one `ok` source of the account and `partial: false`.
//
// RUN 2 S2 (Google and Microsoft accounts declared on the owner panel). The 28 iCloud scenarios run with an EMPTY stored
// settings document and must be exactly what they were; the handler's one settings read per call is the harness's counted
// rule D-S2-SETTINGS (equivalence-harness.ts: asserted and removed in every recording). The 7 linked scenarios declare
// `m365` and `gmail` THROUGH STORED SETTINGS (apps `ms` and `google` with the fake providers' client ids, the Microsoft
// authority being the tenant the recording used; accounts `m365` and `gmail` with read-only switches; client secrets
// sealed under their refs; sign-ins sealed in the link3 form) and differ from the golden by exactly the three closed
// entries of S2_DECLARED below, each scoped to the linked scenarios: D-S2-SECRET (the egress reads the app's sealed client
// secret, one secretGet before each token request), D-S2-HEALTH (the vault notes the sign-in's health after each refresh,
// one noteAuthFor) and D-S2-TOKENPATH (the Microsoft token request names the app's token target `ms-token`, its path
// carrying the app's authority where the deployment's tenant was). The rotation write (linkRotate) is the recording's own
// call under its P4b rename; no scope narrowing happens (linkScopesSet does not appear). Every request URL, body and
// result is otherwise identical. The golden file is never regenerated or edited.
//
// REGENERATING (only on the pre-P4b code, only for a reviewed reason, e.g. a new scenario): both switches are needed,
//   VITE_EQUIVALENCE_RECORD=1 node_modules/.bin/vitest run test/unit/gateway/equivalence.test.ts -u
// (the path BEFORE `-u`: vitest 5 reads a word after `-u` as its value and would then run the whole suite).
// Without the variable the golden is never written; with the variable but without `-u` the run fails instead of
// writing; with a non-empty EXPECTED_RENAMES it refuses (the golden is the D3 recording, a rename is declared above).
import { beforeAll, describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId, encodePathId } from '../../../src/core/ids';
import { parseMessage } from '../../../src/protocols/mime/parse';
import { FakeDav } from '../../fakes/fake-dav';
import {
  FakeLinked, gmailB64, json, M365_ADDRESS, GMAIL_ADDRESS, GMAIL_CLIENT, GMAIL_SECRET, LINK_KEY, M365_CLIENT, M365_SECRET, M365_TENANT, rawMessage,
} from '../../fakes/fake-linked';
import type { OAuthApp } from '../../../src/gateway/oauth/providers';
import { secretRefOf } from '../../../src/settings/doc';
import { panelAccount as oauthPanelAccount, seedAppSecret, seedLink, seedSettings } from './oauth/helpers';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import type { ScriptStep } from '../../fakes/scripted-transport';
import { TEST_PASSWORD, TEST_VARS } from '../../fakes/test-deps';
import { APPLE_INVITATION, PLAIN, PLAIN_WITH_EMAIL_ALARM, WEEKLY_DST } from '../../fixtures/ical/events';
import { ICLOUD_LIST } from '../../fixtures/mail/imap/icloud';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import { NESTED_MIXED, THREAD_ORIGINAL } from '../../fixtures/mail/mime/messages';
import { smallMessage } from '../../fixtures/mail/service/originals';
import { PLAIN_EHLO, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import { APPLE_CARD, BRIDGE_CARD } from '../../fixtures/vcard/cards';
import {
  append, bytes, copyMove, expected, fetchBody, fetchSize, fetchSummaries, ICLOUD_FOLDERS, imapLogin, imapLoginRejected, list, logout, move,
  MOVE_CAPS, open, OWNER, primeFolders, PW, search, smtpAuth, smtpSend, status, store, Tags, TRASH_UV, UV,
} from '../mail/helpers';
import { ENVELOPE_KEY } from '../../../src/mcp/render';
import { encodeFolderCache } from '../../../src/protocols/imap/folders';
import { canaryForms, EQ_UUID, record, type Recording, type Scenario, type World } from './equivalence-harness';
import { createLegacyProjection, lowerId, nameOfFolderId, type LegacyProjection } from './projection-sides';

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

/**
 * The two panel apps of the linked recordings: the fake providers' client ids; the Microsoft authority is the tenant the
 * recording's token path carried (so the token URL is the recorded one).
 */
export const LINKED_APPS: { readonly ms: OAuthApp; readonly google: OAuthApp } = Object.freeze({
  ms: Object.freeze({ id: 'ms', provider: 'microsoft', clientId: M365_CLIENT, authority: M365_TENANT }),
  google: Object.freeze({ id: 'google', provider: 'google', clientId: GMAIL_CLIENT, authority: 'google' }),
});
const READ_ONLY_SWITCHES = { ops: { read: true, write: false, send: false } };

/**
 * Run 2 S2: `m365` and `gmail` declared THROUGH STORED SETTINGS (apps `ms` and `google`, read-only switches), their client
 * secrets sealed under their refs, and `p` signed in (link3: a pin and the fake's current refresh token, its granted scopes,
 * the recorded address). Setup only: nothing here is recorded.
 */
async function seedLinked(w: World, p: 'm365' | 'gmail'): Promise<void> {
  await seedSettings(w.fake, [LINKED_APPS.ms, LINKED_APPS.google], [
    oauthPanelAccount('m365', 'ms', READ_ONLY_SWITCHES), oauthPanelAccount('gmail', 'google', READ_ONLY_SWITCHES),
  ]);
  await seedAppSecret(w.env, w.fake, LINKED_APPS.ms, M365_SECRET);
  await seedAppSecret(w.env, w.fake, LINKED_APPS.google, GMAIL_SECRET);
  const t = w.linked!.tokens[p];
  await seedLink(w.env, w.fake, p, p === 'm365' ? LINKED_APPS.ms : LINKED_APPS.google, {
    refreshToken: t.refresh, scopes: t.scope.trim().split(/\s+/), address: p === 'm365' ? M365_ADDRESS : GMAIL_ADDRESS,
  });
}

function linkedScenario(name: string, covers: string, p: 'm365' | 'gmail', run: (w: World) => Promise<void>): Scenario {
  return {
    name, covers,
    world: () => ({ env: { LINKED_TOKEN_KEY: LINK_KEY }, linked: p === 'm365' ? m365Fake() : gmailFake() }),
    setup: (w) => seedLinked(w, p),
    run,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The scenarios

const clock0 = (): FakeClock => new FakeClock();

/** The account a recorded scenario's calls act in (today's default is iCloud; the linked scenarios name theirs). */
export function accountOf(scenario: string): 'icloud' | 'm365' | 'gmail' {
  return scenario.startsWith('m365.') ? 'm365' : scenario.startsWith('gmail.') ? 'gmail' : 'icloud';
}

/** The replay in progress: its account and its projection (a fresh one per scenario: its own cursor store). */
const replay: { account: string; projection: LegacyProjection } = { account: 'icloud', projection: createLegacyProjection() };

/** One recorded call, with today's arguments lifted to the new form (ids, selectors, `account` on writes). */
function call(w: World, tool: string, args: Record<string, unknown> = {}): Promise<unknown> {
  return w.call(tool, replay.projection.lift(tool, args, replay.account));
}

const SCENARIOS: readonly Scenario[] = [
  // ----- iCloud mail -----
  mailScenario('mail.list_folders', 'mail_list_folders: folder cache hit, STATUS per folder (read session)',
    () => { const t = new Tags(); return [[...imapLogin(), ...ICLOUD_FOLDERS.flatMap((f, i) => status(t.next(), f.name, 10 + i, i % 3)), ...logout(t.next())]]; },
    async (w) => { await call(w, 'mail_list_folders'); }),
  mailScenario('mail.list_folders_uncached', 'mail_list_folders: no cache → LIST and the mail:folders cache write',
    () => [[...imapLogin(), { c: 'a2 LIST "" "*"' }, { s: '* LIST (\\HasNoChildren) "/" INBOX' }, { s: '* LIST (\\HasNoChildren) "/" Archive' },
      { s: 'a2 OK LIST completed' }, ...status('a3', 'INBOX', 3, 1), ...status('a4', 'Archive', 9, 0), ...logout('a5')]],
    async (w) => { await call(w, 'mail_list_folders'); }, { cachedFolders: false }),
  mailScenario('mail.search', 'mail_search: EXAMINE, UID SEARCH, the listing FETCH with snippets',
    () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [5, 7]),
      ...fetchSummaries('a4', [{ uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' }, { uid: 7, raw: smallMessage(7) }], { snippet: true }), ...logout('a5')]],
    async (w) => { await call(w, 'mail_search', { folder: 'inbox' }); }),
  mailScenario('mail.get', 'mail_get: EXAMINE, summary FETCH, BODY.PEEK[]',
    () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: THREAD_ORIGINAL }]),
      ...fetchBody('a4', 5, THREAD_ORIGINAL), ...logout('a5')]],
    async (w) => { await call(w, 'mail_get', { id: msgId(5) }); }),
  mailScenario('mail.get_attachment', 'mail_get_attachment: size check, BODY.PEEK[], a text/csv attachment',
    () => { const raw = bytes(NESTED_MIXED); return [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, raw.byteLength), ...fetchBody('a4', 9, raw), ...logout('a5')]]; },
    async (w) => {
      const raw = bytes(NESTED_MIXED);
      const parsed = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 });
      await call(w, 'mail_get_attachment', { id: msgId(9), index: parsed.attachments.find((a) => a.mimeType === 'text/csv')!.index });
    }),
  mailScenario('mail.update_flags', 'mail_update markRead + flagged: mail-updates quota, SELECT, UID STORE (write session)',
    () => [[...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...store('a4', [5, 7], '+', '\\Seen \\Flagged'), ...logout('a5')]],
    async (w) => { await call(w, 'mail_update', { ids: [msgId(5), msgId(7)], markRead: true, flagged: true }); }),
  // D6b stage 2 (D-FRESH, STAGE2_DECLARED): a write resolves moveTo against a fresh listing, so the server answers one LIST
  // (the primed cache's own folders) before the SELECT; the commands after it are tagged one later.
  mailScenario('mail.update_move', 'mail_update moveTo: UID MOVE (MOVE advertised), new ids from COPYUID',
    () => [[...imapLogin(MOVE_CAPS), ...list('a2', ICLOUD_LIST), ...open('a3', 'SELECT', 'INBOX'), ...fetchSummaries('a4', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...move('a5', [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout('a6')]],
    async (w) => { await call(w, 'mail_update', { ids: [msgId(7), msgId(5)], moveTo: 'Archive' }); }),
  mailScenario('mail.update_trash', 'mail_update trash without MOVE: mail-trash quota, UID COPY, \\Deleted, UID EXPUNGE of exactly those UIDs',
    () => { const t = new Tags(); return [[...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
      ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
      ...copyMove(t, [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [41, 42] }), ...logout(t.next())]]; },
    async (w) => { await call(w, 'mail_update', { ids: [msgId(5), msgId(7)], trash: true }); }),
  mailScenario('mail.draft', 'mail_draft with an idempotency key: drafts quota, APPEND to Drafts, idempotency and audit rows',
    () => { const d = expected('draft', clock0(), { to: [FRIEND], subject: 'Plan', body: 'Draft body' });
      return [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 4 }), ...logout('a3')]]; },
    async (w) => { await call(w, 'mail_draft', { to: [FRIEND], subject: 'Plan', body: 'Draft body', idempotencyKey: 'eq-draft-0001' }); }),
  mailScenario('mail.send', 'mail_send to an allowlisted recipient: send quota, SMTP (STARTTLS, AUTH, RCPT exactly the gate list), the Sent copy',
    () => { const m = expected('send', clock0(), { to: [FRIEND], subject: 'Status', body: 'All good.' });
      return [[...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 9 }), ...logout('a3')], smtpSend(m.bytes, [FRIEND])]; },
    async (w) => { await call(w, 'mail_send', { to: [FRIEND], subject: 'Status', body: 'All good.', idempotencyKey: 'eq-send-0001' }); }),
  mailScenario('mail.send_as_draft', 'mail_send to a non-allowlisted recipient: no SMTP connection, a draft instead',
    () => { const d = expected('draft', clock0(), { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' });
      return [[...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes, { uv: DRAFTS_UV, uid: 5 }), ...logout('a3')]]; },
    async (w) => { await call(w, 'mail_send', { to: [FRIEND, STRANGER], subject: 'Hello', body: 'Hi both.' }); }),
  mailScenario('mail.imap_auth_failure', 'IMAP credentials rejected: upstream_auth_failed and the circuit failure signal',
    () => [[...imapLoginRejected(), ...logout('a2')]],
    async (w) => { await call(w, 'mail_list_folders'); }),
  mailScenario('mail.smtp_auth_failure', 'SMTP credentials rejected: upstream_auth_failed, the smtp circuit signal, no draft',
    () => [[...imapLogin(), ...logout('a2')], [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth(OWNER, PW, '535 5.7.8 Error: authentication failed')]],
    async (w) => { await call(w, 'mail_send', { to: [FRIEND], subject: 'x', body: 'y' }); }),
  mailScenario('mail.login_quota_refused', 'the per-minute IMAP login quota spent: rate_limited before any connection',
    () => [],
    async (w) => { await call(w, 'mail_list_folders'); },
    { setup: async (w) => { await w.fake.consumeQuota('imap-logins', 20, 20, 'minute'); } }),
  mailScenario('mail.circuit_open', 'the breaker open: circuit_open with no lease and no connection',
    () => [],
    async (w) => { await call(w, 'mail_search', { folder: 'inbox' }); },
    { setup: async (w) => { for (let i = 0; i < 3; i++) await w.fake.noteAppleAuth('imap', 'failed', await fpOf()); } }),

  // ----- calendar -----
  davScenario('calendar.list_calendars', 'calendar_list_calendars: CalDAV discovery (and its dav:caldav cache write), the home PROPFIND',
    async (w) => { await call(w, 'calendar_list_calendars'); }),
  davScenario('calendar.list_events', 'calendar_list_events over a month: calendar-query REPORTs, recurrence expansion',
    async (w) => { await call(w, 'calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } }); }),
  davScenario('calendar.get_event', 'calendar_get_event: GET of one event',
    async (w, s) => { await call(w, 'calendar_get_event', { eventId: s.gym.id }); }),
  davScenario('calendar.create_event', 'calendar_create_event with an allowlisted attendee: calendar-writes quota, conditional PUT, audit',
    async (w) => { await call(w, 'calendar_create_event', {
      calendarId: calId(CAL.home), summary: 'Coffee', start: { dateTime: '2026-11-20T10:00:00Z' }, end: { dateTime: '2026-11-20T11:00:00Z' },
      attendees: [{ email: FRIEND, name: 'Friend' }],
    }); }),
  davScenario('calendar.update_event', 'calendar_update_event: read, backup of the prior body, If-Match PUT',
    async (w, s) => { await call(w, 'calendar_update_event', { eventId: s.gym.id, etag: s.gym.etag, scope: 'all', changes: { summary: 'Gym (evening)' } }); }),
  davScenario('calendar.delete_event', 'calendar_delete_event scope all: deletes quota, backup before the DELETE',
    async (w, s) => { await call(w, 'calendar_delete_event', { eventId: s.dentist.id, etag: s.dentist.etag, scope: 'all' }); }),
  davScenario('calendar.respond', 'calendar_respond accepted: PARTSTAT on the owner attendee, If-Match PUT',
    async (w, s) => { await call(w, 'calendar_respond', { eventId: s.invite.id, etag: s.invite.etag, response: 'accepted' }); }),
  davScenario('calendar.auth_failure', 'CalDAV 401: upstream_auth_failed and the caldav circuit failure signal',
    async (w) => { await call(w, 'calendar_list_calendars'); }, { authFailure: true }),

  // ----- contacts -----
  davScenario('contacts.search', 'contacts_search: CardDAV discovery, the contact-index sync (cardIndexGet/Apply, multiget)',
    async (w) => { await call(w, 'contacts_search', {}); }),
  davScenario('contacts.get', 'contacts_get: GET of one card, group names from the index',
    async (w, s) => { await call(w, 'contacts_get', { id: s.apple.id }); }),
  davScenario('contacts.upsert', 'contacts_upsert create: duplicate-name check over the index, contact-writes quota, PUT, index update',
    async (w) => { await call(w, 'contacts_upsert', { fields: { fullName: 'Nina Neu', emails: [{ value: 'nina@example.org', label: 'home' }] } }); }),
  davScenario('contacts.delete', 'contacts_delete: deletes and contact-writes quotas, backup before the DELETE, index update',
    async (w, s) => { await call(w, 'contacts_delete', { id: s.bridge.id, etag: s.bridge.etag }); }),
  davScenario('contacts.auth_failure', 'CardDAV 401: upstream_auth_failed and the carddav circuit failure signal',
    async (w) => { await call(w, 'contacts_search', {}); }, { authFailure: true }),

  // ----- linked work accounts (read-only) -----
  linkedScenario('m365.list_folders', 'Microsoft 365 folders on a cold token: refresh WITH rotation (linkedRotate), then Graph GETs', 'm365',
    async (w) => { await call(w, 'mail_list_folders', { account: 'm365' }); }),
  linkedScenario('m365.search', 'Microsoft 365 search of the inbox', 'm365',
    async (w) => { await call(w, 'mail_search', { account: 'm365', folder: 'inbox' }); }),
  linkedScenario('m365.get', 'Microsoft 365 message read (metadata, folder name, raw $value)', 'm365',
    async (w) => { await call(w, 'mail_get', { id: encodeM365MessageId(GID) }); }),
  linkedScenario('m365.warm_token', 'two Microsoft 365 calls: the second uses the cached access token (no refresh)', 'm365',
    async (w) => { await call(w, 'mail_search', { account: 'm365', folder: 'inbox' }); await call(w, 'mail_get', { id: encodeM365MessageId(GID) }); }),
  linkedScenario('gmail.list_folders', 'Gmail labels as folders on a cold token: refresh without rotation', 'gmail',
    async (w) => { await call(w, 'mail_list_folders', { account: 'gmail' }); }),
  linkedScenario('gmail.search', 'Gmail search of the inbox (list, then metadata per hit)', 'gmail',
    async (w) => { await call(w, 'mail_search', { account: 'gmail', folder: 'inbox' }); }),
  linkedScenario('gmail.get', 'Gmail message read (minimal, then raw)', 'gmail',
    async (w) => { await call(w, 'mail_get', { id: encodeGmailMessageId(GMID) }); }),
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

// ---------------------------------------------------------------------------------------------------------------------
// D6b stage 2: the declared differences, the projection of results, and what the projection hides

/** One allowed difference: the golden's consecutive lines `golden` (found exactly once) read `now` in the replay. */
export interface DeclaredEdit { readonly golden: readonly string[]; readonly now: readonly string[] }
export interface Declared {
  /** The plan's name of the change. */
  readonly id: string;
  readonly reason: string;
  /** Exactly the scenarios it applies to; in each, every edit must apply. */
  readonly scenarios: readonly string[];
  /** The edits (the same in every scenario of the entry), or per scenario (each listed scenario has its own). */
  readonly edits: readonly DeclaredEdit[] | Readonly<Record<string, readonly DeclaredEdit[]>>;
}

/** The edits of `d` in `scenario` (none when it does not apply there). */
export function editsOf(d: Declared, scenario: string): readonly DeclaredEdit[] {
  if (!d.scenarios.includes(scenario)) return [];
  return Array.isArray(d.edits) ? d.edits : (d.edits as Readonly<Record<string, readonly DeclaredEdit[]>>)[scenario] ?? [];
}

/**
 * Durable Object events the replay drops wherever they occur (plan section 1, stage-2 proof item 2): the `p2.` cursor
 * rows are stage 2's own storage (cursorPut / cursorTake), which the recording predates. Counted per scenario.
 */
export const DROPPED_EVENTS = /^do cursor(Put|Take) /;

/** A result line of `lines()` at the nesting of a field of an enveloped tool result. */
const field = (k: string, v: unknown): string => `      ${JSON.stringify(k)}: ${JSON.stringify(v)}`;
/** One `outcome` sentence, recorded → now. */
const outcome = (was: string, now: string): DeclaredEdit => ({ golden: [field('outcome', was)], now: [field('outcome', now)] });
/** mail.send's stored idempotency row (the inner result, with its outcome sentence). */
const sendIdemRow = (sentence: string): string => `do idemFinish ${JSON.stringify(['mail_send:eq-send-0001', 'done', JSON.stringify({
  disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, messageIdHeader: `<${EQ_UUID}@icloud.com>`, draftId: null, sentCopySaved: true, outcome: sentence,
})])}`;
const MOVE_FETCH = 'UID FETCH 5,7 (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)])';
const CONTACT_WRITES = 'do countQuota ["contact-writes",1]';
/** contacts.upsert's PUT body: recorded with X-ICLOUD-MCP-BRIDGE:1 (238 bytes), now X-PYRAMID-CREATED:1 (236 bytes, same card
 *  otherwise: derived and checked by 'D-FIX-MARKER changes only the marker line' below). */
const UPSERT_BODY = { was: '<238 bytes sha256:6ae4d7f6ecd7bfbf>', now: '<236 bytes sha256:5961f2ab4d971b8f>' };

/** The closed table of stage-2 differences (see the header). Nothing else may differ. */
export const STAGE2_DECLARED: readonly Declared[] = [
  {
    id: 'D-FRESH',
    reason: 'plan section 2 row 7 (SEC-97): a write resolves its container (mail_update moveTo) against a fresh listing: the folder '
      + 'cache read becomes one LIST and its cache write (the same folders the cache held), at that point; the later IMAP commands '
      + 'are tagged one later. The scenario\'s server answers the LIST (its script, above).',
    scenarios: ['mail.update_move'],
    edits: [
      { golden: ['do cacheGet ["mail:folders"]'], now: ['imap> a2 LIST "" "*"', `do cachePut ${JSON.stringify(['mail:folders', encodeFolderCache(ICLOUD_FOLDERS), 600])}`] },
      {
        golden: ['imap> a2 SELECT INBOX', `imap> a3 ${MOVE_FETCH}`, 'imap> a4 UID MOVE 5,7 Archive', 'imap> a5 LOGOUT'],
        now: ['imap> a3 SELECT INBOX', `imap> a4 ${MOVE_FETCH}`, 'imap> a5 UID MOVE 5,7 Archive', 'imap> a6 LOGOUT'],
      },
    ],
  },
  {
    id: 'D-LABEL-OUTCOME',
    reason: 'plan section 2 rows 9, 13-16, 19-20 (owner-confirmed for every write tool): the outcome sentence names the account '
      + 'label; mail.send\'s stored idempotency row holds the inner result, so it carries the same sentence.',
    scenarios: ['mail.send', 'mail.send_as_draft', 'calendar.create_event', 'calendar.update_event', 'calendar.delete_event', 'calendar.respond', 'contacts.upsert', 'contacts.delete'],
    edits: {
      'mail.send': [{ golden: [sendIdemRow('Sent.')], now: [sendIdemRow('Sent from iCloud.')] }, outcome('Sent.', 'Sent from iCloud.')],
      'mail.send_as_draft': [outcome(
        'Not sent: saved as a draft for the owner to review in Apple Mail, because some recipients are not on the owner\'s outbound allowlist. Nothing was delivered to anyone.',
        'Not sent: saved as a draft in iCloud for the owner to review, because some recipients are not on the owner\'s outbound allowlist. Nothing was delivered to anyone.')],
      'calendar.create_event': [outcome('Created. iCloud will email invitations or updates to 1 allowlisted attendee(s).', 'Created in iCloud. iCloud will email invitations or updates to 1 allowlisted attendee(s).')],
      'calendar.update_event': [outcome('Updated. No invitations were sent.', 'Updated in iCloud. No invitations were sent.')],
      'calendar.delete_event': [outcome('Deleted. No invitations were sent.', 'Deleted from iCloud. No invitations were sent.')],
      'calendar.respond': [outcome('Response saved. iCloud notifies the organizer.', 'Response saved in iCloud. iCloud notifies the organizer.')],
      'contacts.upsert': [outcome('Created.', 'Created in iCloud.')],
      'contacts.delete': [outcome('Deleted. A backup is kept for the owner for 30 days.', 'Deleted from iCloud. A backup is kept for the owner for 30 days.')],
    },
  },
  {
    id: 'D-FIX-MARKER',
    reason: 'plan section 2 row 19: a created contact carries X-PYRAMID-CREATED:1 instead of X-ICLOUD-MCP-BRIDGE:1 (the PUT body).',
    scenarios: ['contacts.upsert'],
    edits: [
      { golden: [`egress davFetch body ${UPSERT_BODY.was}`], now: [`egress davFetch body ${UPSERT_BODY.now}`] },
      { golden: [`wire fetch body ${UPSERT_BODY.was}`], now: [`wire fetch body ${UPSERT_BODY.now}`] },
    ],
  },
  {
    id: 'D-FIX-QUOTA',
    reason: 'plan section 2 row 20: contacts_delete charges contact-writes after the etag comparison (read for write), right '
      + 'before the deletes quota, not first.',
    scenarios: ['contacts.delete'],
    edits: [
      { golden: [CONTACT_WRITES, 'do cacheGet ["dav:carddav"]'], now: ['do cacheGet ["dav:carddav"]'] },
      { golden: ['do countQuota ["deletes",1]'], now: [CONTACT_WRITES, 'do countQuota ["deletes",1]'] },
    ],
  },
];

// ---------------------------------------------------------------------------------------------------------------------
// Run 2 S2: the three declared, closed entries of the linked recordings (see the header)

const LINKED_SCENARIOS = ['m365.list_folders', 'm365.search', 'm365.get', 'm365.warm_token', 'gmail.list_folders', 'gmail.search', 'gmail.get'] as const;
const M365_SCENARIOS = LINKED_SCENARIOS.filter((n) => n.startsWith('m365.'));
const GMAIL_SCENARIOS = LINKED_SCENARIOS.filter((n) => n.startsWith('gmail.'));
/** The recorded Microsoft token request (its egress line), with the deployment's tenant in the path and the old target name. */
const M365_TOKEN_FORM = 'form={"grant_type":"refresh_token","refresh_token":"<m365 refresh token 1>","scope":"offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read"} max=65536';
const M365_TOKEN_EGRESS = (target: string, authority: string): string => `egress linkedFetch ${target} /${authority}/oauth2/v2.0/token ${M365_TOKEN_FORM}`;
const M365_TOKEN_WIRE = `wire fetch POST https://login.microsoftonline.com/${M365_TENANT}/oauth2/v2.0/token auth=- ["content-type: application/x-www-form-urlencoded","user-agent: icloud-mcp-bridge/1"]`;
const GMAIL_TOKEN_WIRE = 'wire fetch POST https://oauth2.googleapis.com/token auth=- ["content-type: application/x-www-form-urlencoded","user-agent: icloud-mcp-bridge/1"]';
const GMAIL_TOKEN_BODY = 'wire fetch body "grant_type=refresh_token&refresh_token=<gmail refresh token 1>&client_id=123456789-abcdef0123.apps.googleusercontent.com&client_secret=<GMAIL_CLIENT_SECRET>"';
const M365_ROTATE = 'do linkRotate ["m365","<linkId:m365>","<sealed#1>"]';
const healthLine = (account: string): string => `do noteAuthFor ${JSON.stringify([account, 'ok', 'oauth'])}`;
const secretLine = (ref: string): string => `do secretGet ${JSON.stringify([ref])}`;

/** The secret refs of the two apps (`app:<id>:<first 12 hex of sha256(clientId)>`), computed before the scenarios run. */
const S2_REFS: { ms: string; google: string } = { ms: '', google: '' };
beforeAll(async () => {
  S2_REFS.ms = await secretRefOf(LINKED_APPS.ms);
  S2_REFS.google = await secretRefOf(LINKED_APPS.google);
});

/** The closed table of Run 2 S2 differences of the linked recordings. Nothing else may differ. */
export function s2Declared(refs: { readonly ms: string; readonly google: string } = S2_REFS): readonly Declared[] {
  const perScenario = (f: (n: string) => readonly DeclaredEdit[]): Record<string, readonly DeclaredEdit[]> =>
    Object.fromEntries(LINKED_SCENARIOS.map((n) => [n, f(n)]));
  return [
    {
      id: 'D-S2-TOKENPATH',
      reason: 'plan 3.8, 5.1: the Microsoft token request is the panel app\'s: the egress target `ms-token` (it was `m365-token`), '
        + 'the path carrying the app\'s authority where the deployment\'s tenant was (the recording\'s app has that same tenant, so '
        + 'the URL the provider receives is unchanged). Google\'s token target was already `google-token`.',
      scenarios: [...M365_SCENARIOS],
      edits: [{ golden: [M365_TOKEN_EGRESS('m365-token', M365_TENANT)], now: [M365_TOKEN_EGRESS('ms-token', M365_TENANT)] }],
    },
    {
      id: 'D-S2-SECRET',
      reason: 'plan 3.7, 3.8, 5.1: the client secret is a sealed panel secret: after validating a token request and before sending it, '
        + 'the egress reads it from the Durable Object (secretGet of the app\'s ref, through the secrets broker), one per token request.',
      scenarios: [...LINKED_SCENARIOS],
      edits: perScenario((n) => (n.startsWith('m365.')
        ? [{ golden: [M365_TOKEN_WIRE], now: [secretLine(refs.ms), M365_TOKEN_WIRE] }]
        : [{ golden: [GMAIL_TOKEN_WIRE], now: [secretLine(refs.google), GMAIL_TOKEN_WIRE] }])),
    },
    {
      id: 'D-S2-HEALTH',
      reason: 'plan 3.13, 5.1: after each refresh the vault notes the sign-in\'s auth health (noteAuthFor ok, fingerprint `oauth`), which '
        + 'account_info reads as relink_required after a failure; Microsoft: after the rotation write, Google: after the token answer.',
      scenarios: [...LINKED_SCENARIOS],
      edits: perScenario((n) => (n.startsWith('m365.')
        ? [{ golden: [M365_ROTATE], now: [M365_ROTATE, healthLine('m365')] }]
        : [{ golden: [GMAIL_TOKEN_BODY], now: [GMAIL_TOKEN_BODY, healthLine('gmail')] }])),
    },
  ];
}

/** The golden's lines with every declared edit of `scenario` applied; throws when an edit does not apply exactly once. */
export function applyDeclared(scenario: string, golden: readonly string[], table: readonly Declared[]): string[] {
  let out = [...golden];
  for (const d of table) {
    if (d.scenarios.includes(scenario) && editsOf(d, scenario).length === 0) throw new Error(`declared ${d.id}: no edit for ${scenario}`);
    for (const e of editsOf(d, scenario)) {
      const at: number[] = [];
      for (let i = 0; i + e.golden.length <= out.length; i++) {
        if (e.golden.every((l, j) => out[i + j] === l)) at.push(i);
      }
      if (at.length !== 1) throw new Error(`declared ${d.id}: an edit matches ${at.length} times in ${scenario} (must be exactly once): ${e.golden[0] ?? '(empty)'}`);
      out = [...out.slice(0, at[0]), ...e.now, ...out.slice(at[0]! + e.golden.length)];
    }
  }
  return out;
}

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v);

const FANOUT_TOOLS: ReadonlySet<string> = new Set(['mail_list_folders', 'mail_search', 'calendar_list_calendars', 'calendar_list_events', 'contacts_search']);
const BY_ID_TOOLS: ReadonlySet<string> = new Set(['mail_get', 'mail_get_attachment', 'calendar_get_event', 'contacts_get']);

/** The tool result inside today's untrusted-data envelope (or the result itself when it is not enveloped). */
function inner(result: unknown): { inner: unknown; wrap: (x: unknown) => unknown } {
  if (isRec(result) && typeof result[ENVELOPE_KEY] === 'string' && Object.prototype.hasOwnProperty.call(result, 'result')) {
    return { inner: result.result, wrap: (x) => ({ ...result, result: x }) };
  }
  return { inner: result, wrap: (x) => x };
}

/** The replay's results projected back to today's shape (errors are not projected: they carry no ids or labels). */
function projected(results: Recording['results'], account: string, p: LegacyProjection): Recording['results'] {
  return results.map((r) => {
    if (r.isError) return r;
    const e = inner(r.result);
    return { ...r, result: e.wrap(p.project(r.tool, e.inner, account)) };
  });
}

/** Every string inside a value (deep, keys excluded). */
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, out);
  else if (isRec(v)) for (const x of Object.values(v)) strings(x, out);
  return out;
}

const FIRST_FORMAT = /^(m1|mo1|mg1|k1|e1|c1|p1)\./;
const SECOND_FORMAT = /^([mfkec])2\.([a-z][a-z0-9-]{1,30})\.(.+)$/;

/** Where the contract puts the labels: right after `id`, or first without one; `tags` (an array of strings) next. */
function labelProblem(o: unknown, account: string, withTags: boolean, where: string): string | null {
  if (!isRec(o)) return `${where}: not an object`;
  const ks = Object.keys(o);
  const at = ks.indexOf('id') + 1;
  if (ks[at] !== 'account' || o.account !== account) return `${where}: account is not ${account} at position ${at} (${ks.join(',')})`;
  if (withTags) {
    if (ks[at + 1] !== 'tags' || !Array.isArray(o.tags) || !o.tags.every((t) => typeof t === 'string')) return `${where}: tags not right after account`;
  } else if (ks.includes('tags')) {
    return `${where}: a write result carries tags`;
  }
  if (ks.includes('unsubscribe') && ks[ks.length - 1] !== 'unsubscribe') return `${where}: unsubscribe is not the last key`;
  return null;
}

/**
 * What the projection hides, for one result of the replay against the golden's result of the same call: second-format
 * ids only (of the account, each decoding to a string of the recorded result; an iCloud folder id to a recorded folder
 * name; a linked account's folder id has no first form and is only checked for its account), no first-format id, the
 * labels where the contract puts them, and one `ok` source with `partial: false`.
 */
export function hiddenProblems(tool: string, result: unknown, isError: boolean, goldenResult: unknown, account: string): string[] {
  const problems: string[] = [];
  const now = inner(result).inner;
  if (isError) {
    if (isRec(now) && isRec(now.error) && (Object.prototype.hasOwnProperty.call(now.error, 'account'))) problems.push('an error carries account');
    return problems;
  }
  const recorded = new Set(strings(inner(goldenResult).inner));
  for (const s of strings(now)) {
    if (FIRST_FORMAT.test(s)) problems.push(`first-format id emitted: ${s}`);
    const m = SECOND_FORMAT.exec(s);
    if (m === null) continue;
    if (m[2] !== account) { problems.push(`id of another account: ${s}`); continue; }
    if (m[1] === 'f') {
      if (account === 'icloud') {
        const name = nameOfFolderId(s);
        if (name === null || !recorded.has(name)) problems.push(`folder id decodes to no recorded folder name: ${s}`);
      }
      continue;
    }
    const low = lowerId(s);
    if (low === s || !recorded.has(low as string)) problems.push(`id does not decode to a recorded id: ${s} → ${String(low)}`);
  }
  if (FANOUT_TOOLS.has(tool)) {
    if (!isRec(now)) return [...problems, 'fan-out result is not an object'];
    const ks = Object.keys(now);
    if (ks.slice(0, 4).join(',') !== 'items,sources,partial,nextCursor') problems.push(`fan-out keys: ${ks.join(',')}`);
    if (now.partial !== false) problems.push('partial is not false');
    const src = now.sources;
    if (!Array.isArray(src) || src.length !== 1 || !isRec(src[0]) || src[0].account !== account || src[0].status !== 'ok') {
      problems.push(`sources is not one ok source of ${account}: ${JSON.stringify(src)}`);
    }
    if (Array.isArray(now.items)) now.items.forEach((it, i) => { const p = labelProblem(it, account, true, `items[${i}]`); if (p !== null) problems.push(p); });
  } else {
    const p = labelProblem(now, account, BY_ID_TOOLS.has(tool), 'result');
    if (p !== null) problems.push(p);
  }
  return problems;
}

const golden: Golden | null = typeof GOLDEN_RAW === 'string' ? JSON.parse(GOLDEN_RAW) as Golden : null;
const recorded: Record<string, GoldenScenario> = {};
/** Dropped cursor events per scenario (DROPPED_EVENTS). */
const dropCounts: Record<string, number> = {};
/** VITE_EQUIVALENCE_DIFF=1 prints every difference of a failing scenario (an LCS line diff), not only the first. */
const DIFF_ALL = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_EQUIVALENCE_DIFF === '1';

/** Every difference between two line lists, as `- golden` / `+ now` lines with their golden line numbers. */
function allDifferences(a: readonly string[], b: readonly string[]): string[] {
  const n = a.length;
  const m = b.length;
  const L: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i]![j] = a[i] === b[j] ? L[i + 1]![j + 1]! + 1 : Math.max(L[i + 1]![j]!, L[i]![j + 1]!);
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { i++; j++; continue; }
    if (j < m && (i === n || L[i]![j + 1]! >= L[i + 1]![j]!)) { out.push(`+${i + 1} ${b[j]}`); j++; } else { out.push(`-${i + 1} ${a[i]}`); i++; }
  }
  return out;
}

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

  it('stage 2: the declared table is closed (only the plan\'s changes, each scoped to golden scenarios, each edit a real change)', () => {
    const allowed = new Set(['D-FRESH', 'D-LABEL-OUTCOME', 'D-FIX-URL', 'D-FIX-BDAY', 'D-FIX-MARKER', 'D-FIX-QUOTA', 'D-FIX-UNSUB',
      'D-FIX-ATT', 'D-FIX-RETRY', 'D-FIX-ALARM', 'D-FIX-DAVHOME']);
    expect(STAGE2_DECLARED.map((d) => d.id)).toEqual(['D-FRESH', 'D-LABEL-OUTCOME', 'D-FIX-MARKER', 'D-FIX-QUOTA']);
    for (const d of STAGE2_DECLARED) {
      expect(allowed.has(d.id), d.id).toBe(true);
      expect(d.scenarios.length, d.id).toBeGreaterThan(0);
      for (const n of d.scenarios) {
        expect(SCENARIOS.map((s) => s.name), `${d.id} names ${n}`).toContain(n);
        expect(editsOf(d, n).length, `${d.id} in ${n}`).toBeGreaterThan(0);
        for (const e of editsOf(d, n)) expect(e.now, `${d.id} in ${n}: an edit that changes nothing`).not.toEqual(e.golden);
      }
      if (!Array.isArray(d.edits)) expect(Object.keys(d.edits).sort(), d.id).toEqual([...d.scenarios].sort());
    }
    // An edit must match exactly once, else the scenario fails (not silently skipped).
    expect(() => applyDeclared('x', ['a', 'b', 'a'], [{ id: 'T', reason: 't', scenarios: ['x'], edits: [{ golden: ['a'], now: ['c'] }] }])).toThrow(/2 times/);
    expect(() => applyDeclared('x', ['b'], [{ id: 'T', reason: 't', scenarios: ['x'], edits: [{ golden: ['a'], now: ['c'] }] }])).toThrow(/0 times/);
    expect(applyDeclared('x', ['a', 'b'], [{ id: 'T', reason: 't', scenarios: ['x'], edits: [{ golden: ['a', 'b'], now: ['c'] }] }])).toEqual(['c']);
    expect(applyDeclared('y', ['a'], [{ id: 'T', reason: 't', scenarios: ['x'], edits: [{ golden: ['a'], now: ['c'] }] }])).toEqual(['a']);
  });

  it('stage 2: what the projection hides is checked (a first-format id, a wrong account, a misplaced label, a second source)', () => {
    const g = { [ENVELOPE_KEY]: 'n', notice: '', result: { eventId: 'e1.L2E', etag: '"1"' } };
    const ok = { [ENVELOPE_KEY]: 'n', notice: '', result: { account: 'icloud', eventId: 'e2.icloud.L2E', etag: '"1"' } };
    expect(hiddenProblems('calendar_update_event', ok, false, g, 'icloud')).toEqual([]);
    expect(hiddenProblems('calendar_update_event', { ...ok, result: { account: 'icloud', eventId: 'e1.L2E', etag: '"1"' } }, false, g, 'icloud')).toHaveLength(1);
    expect(hiddenProblems('calendar_update_event', { ...ok, result: { account: 'icloud', eventId: 'e2.m365.L2E', etag: '"1"' } }, false, g, 'icloud')).toHaveLength(1);
    expect(hiddenProblems('calendar_update_event', { ...ok, result: { eventId: 'e2.icloud.L2E', account: 'icloud', etag: '"1"' } }, false, g, 'icloud')).toHaveLength(1);
    expect(hiddenProblems('calendar_update_event', { ...ok, result: { account: 'icloud', eventId: 'e2.icloud.L2F', etag: '"1"' } }, false, g, 'icloud')).toHaveLength(1);
    const item = { id: 'c2.icloud.L2E', account: 'icloud', tags: [], fullName: 'A' };
    const src = { account: 'icloud', label: 'iCloud', tags: [], status: 'ok', returned: 1, more: false };
    const gs = { [ENVELOPE_KEY]: 'n', notice: '', result: { items: [{ id: 'c1.L2E', fullName: 'A' }], nextCursor: null } };
    const fan = (r: unknown): unknown => ({ [ENVELOPE_KEY]: 'n', notice: '', result: r });
    expect(hiddenProblems('contacts_search', fan({ items: [item], sources: [src], partial: false, nextCursor: null }), false, gs, 'icloud')).toEqual([]);
    expect(hiddenProblems('contacts_search', fan({ items: [item], sources: [src, src], partial: false, nextCursor: null }), false, gs, 'icloud')).toHaveLength(1);
    expect(hiddenProblems('contacts_search', fan({ items: [item], sources: [src], partial: true, nextCursor: null }), false, gs, 'icloud')).toHaveLength(1);
    expect(hiddenProblems('contacts_search', fan({ items: [{ ...item, tags: undefined }], sources: [src], partial: false, nextCursor: null }), false, gs, 'icloud')).toHaveLength(1);
  });

  it('Run 2 S2: the declared table of the linked recordings is closed (three entries, linked scenarios only, each edit a real change that applies)', () => {
    const table = s2Declared();
    expect(table.map((d) => d.id)).toEqual(['D-S2-TOKENPATH', 'D-S2-SECRET', 'D-S2-HEALTH']);
    expect(S2_REFS.ms).toMatch(/^app:ms:[0-9a-f]{12}$/);
    expect(S2_REFS.google).toMatch(/^app:google:[0-9a-f]{12}$/);
    for (const d of table) {
      for (const n of d.scenarios) {
        expect(LINKED_SCENARIOS as readonly string[], `${d.id} names ${n}`).toContain(n);
        expect(editsOf(d, n).length, `${d.id} in ${n}`).toBeGreaterThan(0);
        for (const e of editsOf(d, n)) expect(e.now, `${d.id} in ${n}`).not.toEqual(e.golden);
      }
      if (!Array.isArray(d.edits)) expect(Object.keys(d.edits).sort(), d.id).toEqual([...d.scenarios].sort());
    }
    // No iCloud scenario is touched; every linked scenario gets exactly the secret read and the health note, Microsoft also the path.
    for (const n of SCENARIOS.map((x) => x.name)) {
      const ids = table.filter((d) => d.scenarios.includes(n)).map((d) => d.id);
      expect(ids, n).toEqual(n.startsWith('m365.') ? ['D-S2-TOKENPATH', 'D-S2-SECRET', 'D-S2-HEALTH'] : n.startsWith('gmail.') ? ['D-S2-SECRET', 'D-S2-HEALTH'] : []);
      // Each edit applies exactly once to the golden (with the P4b renames), so none is vacuous.
      if (golden !== null) expect(() => applyDeclared(n, lines(applyRenames(n, golden.scenarios[n]!.events, EXPECTED_RENAMES), []), table)).not.toThrow();
    }
  });

  it('Run 2 S2: tools/list and a read call are byte-identical with an empty stored document and with PANEL_SETTINGS=off (apart from the settings read)', async () => {
    const s = SCENARIOS.find((x) => x.name === 'mail.list_folders')!;
    const runWith = async (env: Record<string, string>): Promise<{ r: Recording; listing: unknown }> => {
      let listing: unknown = null;
      replay.account = 'icloud';
      replay.projection = createLegacyProjection();
      const r = await record({
        ...s, world: async () => ({ ...(await s.world()), env }),
        setup: async (w) => { await s.setup?.(w); listing = await w.list(); },
      }, TEST_VARS);
      return { r, listing };
    };
    const empty = await runWith({});
    const off = await runWith({ PANEL_SETTINGS: 'off' });
    expect(empty.listing).toEqual(off.listing);
    expect(JSON.stringify(empty.listing)).toBe(JSON.stringify(off.listing));
    expect(empty.r.events).toEqual(off.r.events);
    expect(empty.r.results).toEqual(off.r.results);
    expect(empty.r.settingsReads).toEqual(['do settingsGet [-1]']);
    // The one read under the switch: the mail filter survives PANEL_SETTINGS=off, so the stored document is still read.
    expect(off.r.settingsReads).toEqual(['do settingsGet [-1]']);
  });

  it('stage 2, D-FIX-MARKER changes only the marker line: the created card with the old marker has the recorded digest', async () => {
    const s = SCENARIOS.find((x) => x.name === 'contacts.upsert')!;
    let dav: FakeDav | null = null;
    replay.account = 'icloud';
    replay.projection = createLegacyProjection();
    await record({ ...s, world: async () => { const o = await s.world(); dav = o.dav ?? null; return o; } }, TEST_VARS);
    const created = [...dav!.resources.values()].filter((r) => r.body.includes('X-PYRAMID-CREATED'));
    expect(created).toHaveLength(1);
    const body = created[0]!.body;
    expect(body.split('\r\n').filter((l) => /^X-(PYRAMID-CREATED|ICLOUD-MCP-BRIDGE)/.test(l))).toEqual(['X-PYRAMID-CREATED:1']);
    const digest = async (text: string): Promise<string> => {
      const b = new TextEncoder().encode(text);
      const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map((x) => x.toString(16).padStart(2, '0')).join('').slice(0, 16);
      return `<${b.byteLength} bytes sha256:${h}>`;
    };
    expect(await digest(body)).toBe(UPSERT_BODY.now);
    expect(await digest(body.replace('\r\nX-PYRAMID-CREATED:1\r\n', '\r\nX-ICLOUD-MCP-BRIDGE:1\r\n'))).toBe(UPSERT_BODY.was);
  });

  for (const s of SCENARIOS) {
    it(`${s.name}: ${s.covers}`, async () => {
      replay.account = accountOf(s.name);
      replay.projection = createLegacyProjection();
      const r = await record(s, TEST_VARS);
      expect(r.events.length, 'a scenario that records nothing proves nothing').toBeGreaterThan(0);
      expect(r.results.length).toBeGreaterThan(0);
      if (RECORD) {
        recorded[s.name] = { covers: s.covers, events: r.events, results: r.results };
        return;
      }
      const g = golden?.scenarios[s.name];
      expect(g, `${s.name} is not in the golden`).toBeDefined();
      // What the projection hides.
      expect(r.results.map((x) => x.tool)).toEqual(g!.results.map((x) => x.tool));
      const hidden = r.results.flatMap((x, i) => hiddenProblems(x.tool, x.result, x.isError, g!.results[i]!.result, replay.account).map((p) => `result ${i}: ${p}`));
      expect(hidden, `${s.name}: what the projection hides`).toEqual([]);
      // The projected replay against the golden, under the declared table.
      const dropped = r.events.filter((e) => DROPPED_EVENTS.test(e));
      dropCounts[s.name] = dropped.length;
      const now = lines(r.events.filter((e) => !DROPPED_EVENTS.test(e)), projected(r.results, replay.account, replay.projection));
      const want = applyDeclared(s.name, lines(applyRenames(s.name, g!.events, EXPECTED_RENAMES), g!.results), [...STAGE2_DECLARED, ...s2Declared()]);
      // D-S2-SETTINGS: one settings read per call, checked and removed by the harness.
      expect(r.settingsReads.length, 'one settings read per call').toBe(r.results.length);
      const report = firstDivergence(s.name, want, now);
      if (report !== null && DIFF_ALL) console.log(`=== ${s.name}\n${allDifferences(want, now).join('\n')}`);
      if (report !== null) expect.fail(report);
    });
  }

  it('stage 2: no recorded scenario pages, so no cursor event was dropped (DROPPED_EVENTS stays the plan\'s rule, unused here)', () => {
    if (RECORD) return;
    // Runs after every scenario above (tests in a file run in order); a scenario that did not run is missing here.
    expect(Object.keys(dropCounts).sort()).toEqual(SCENARIOS.map((s) => s.name).sort());
    expect(Object.entries(dropCounts).filter(([, n]) => n > 0)).toEqual([]);
  });

  if (RECORD) {
    // Runs after every scenario above (tests in a file run in order).
    it('writes the golden (record mode only)', async () => {
      throw new Error('equivalence: refusing to record: since D6b stage 2 the scenarios replay LIFTED inputs (the golden is the D3 recording, never regenerated)');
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
