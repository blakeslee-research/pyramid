// v2 replay (D4c-mail plan §2.5 "Proof", 1): every recorded MAIL scenario of the equivalence golden
// (test/fixtures/equivalence/d3-golden.json) is replayed with each input message id and folder name rewritten to its v2
// form (m2.<account>.…, f2.icloud.…), through the real tool path (the MCP handler, the input schemas, the real services
// and egress, over the same fakes). The recorded Durable Object calls, wire commands and rendered results must be
// IDENTICAL to the golden: the v2 input is translated to the legacy form at the tool boundary and nothing downstream sees a
// difference. In particular every id and cursor the tools EMIT is still the legacy form.
//
// The scenarios are restated from test/unit/gateway/equivalence.test.ts (which does not export them; importing that file
// would register its whole suite here). Each is also replayed with its ORIGINAL v1 input and compared with the golden, which
// proves the restatement is faithful: if it drifted from the recording, the v1 replay fails first. Role keywords (`inbox`)
// are not ids and stay as they are. The comparison helpers and the declared Durable Object renames are restated too
// (only the entries that apply to mail scenarios matter here; the list is the equivalence test's, verbatim).
import { describe, expect, it } from 'vitest';
import { b64urlEncode, sha256Hex } from '../../../src/core/crypto';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId } from '../../../src/core/ids';
import { parseMessage } from '../../../src/mail/mime/parse';
import { packMailboxLocal } from '../../../src/protocols/imap/local-id';
import { FakeLinked, gmailB64, json, LINKED_ENV, linkDirect, M365_ADDRESS, GMAIL_ADDRESS, rawMessage } from '../../fakes/fake-linked';
import { FakeClock } from '../../fakes/fake-state';
import type { ScriptStep } from '../../fakes/scripted-transport';
import { TEST_PASSWORD, TEST_VARS } from '../../fakes/test-deps';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import { NESTED_MIXED, THREAD_ORIGINAL } from '../../fixtures/mail/mime/messages';
import { FRIEND_ORIGINAL, REPLY_TO_ATTACKER, smallMessage } from '../../fixtures/mail/service/originals';
import { PLAIN_EHLO, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';
import {
  append, bytes, copyMove, expected, fetchBody, fetchSize, fetchSummaries, ICLOUD_FOLDERS, imapLogin, imapLoginRejected, logout, move,
  MOVE_CAPS, open, originalOf, OWNER, primeFolders, PW, search, smtpAuth, smtpSend, status, store, Tags, TRASH_UV, UV,
} from '../mail/helpers';
import { record, type Recording, type Scenario, type World } from './equivalence-harness';

// ---------------------------------------------------------------------------------------------------------------------
// The v2 rewrite of inputs

/** How a scenario's input ids and folder names are spelled: as recorded (v1), or rewritten to their v2 form. */
type Form = 'v1' | 'v2';

/** A legacy message id in the requested form. */
function idIn(form: Form, legacy: string): string {
  if (form === 'v1') return legacy;
  if (legacy.startsWith('m1.')) return `m2.icloud.${b64urlEncode(legacy.slice(3))}`;
  if (legacy.startsWith('mo1.')) return `m2.m365.${legacy.slice(4)}`;
  if (legacy.startsWith('mg1.')) return `m2.gmail.${b64urlEncode(legacy.slice(4))}`;
  throw new Error('not a legacy message id');
}
/** An exact iCloud folder name in the requested form (role keywords are not ids and are never passed here). */
function folderIn(form: Form, name: string): string {
  return form === 'v1' ? name : `f2.icloud.${b64urlEncode(packMailboxLocal(name)!)}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// The mail scenarios of the golden (restated verbatim from equivalence.test.ts, with the inputs passed through idIn and
// folderIn)

const msgId = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);
const DRAFTS_UV = 33;
const SENT_UV = 55;
const FRIEND = 'friend@example.org';
const STRANGER = 'stranger@evil.example';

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

const clock0 = (): FakeClock => new FakeClock();

/** Today's circuit fingerprint of the canary password (secretFingerprint's formula), for seeding an open breaker. */
async function fpOf(): Promise<string> {
  return (await sha256Hex(`fp1:${TEST_PASSWORD}`)).slice(0, 16);
}

/** The 22 mail scenarios, with their inputs in `form`. `rewrites` counts the inputs the v2 form changes. */
function mailScenarios(form: Form): { scenarios: Scenario[]; rewrites: Record<string, number> } {
  const rewrites: Record<string, number> = {};
  const id = (scenario: string, legacy: string): string => { rewrites[scenario] = (rewrites[scenario] ?? 0) + 1; return idIn(form, legacy); };
  const folder = (scenario: string, name: string): string => { rewrites[scenario] = (rewrites[scenario] ?? 0) + 1; return folderIn(form, name); };
  const scenarios: Scenario[] = [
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
      async (w) => { await w.call('mail_get', { id: id('mail.get', msgId(5)) }); }),
    mailScenario('mail.get_attachment', 'mail_get_attachment: size check, BODY.PEEK[], a text/csv attachment',
      () => { const raw = bytes(NESTED_MIXED); return [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...fetchSize('a3', 9, raw.byteLength), ...fetchBody('a4', 9, raw), ...logout('a5')]]; },
      async (w) => {
        const raw = bytes(NESTED_MIXED);
        const parsed = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 1_000 });
        await w.call('mail_get_attachment', { id: id('mail.get_attachment', msgId(9)), index: parsed.attachments.find((a) => a.mimeType === 'text/csv')!.index });
      }),
    mailScenario('mail.update_flags', 'mail_update markRead + flagged: mail-updates quota, SELECT, UID STORE (write session)',
      () => [[...imapLogin(), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
        ...store('a4', [5, 7], '+', '\\Seen \\Flagged'), ...logout('a5')]],
      async (w) => { await w.call('mail_update', { ids: [id('mail.update_flags', msgId(5)), id('mail.update_flags', msgId(7))], markRead: true, flagged: true }); }),
    mailScenario('mail.update_move', 'mail_update moveTo: UID MOVE (MOVE advertised), new ids from COPYUID',
      () => [[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
        ...move('a4', [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout('a5')]],
      async (w) => { await w.call('mail_update', { ids: [id('mail.update_move', msgId(7)), id('mail.update_move', msgId(5))], moveTo: folder('mail.update_move', 'Archive') }); }),
    mailScenario('mail.update_trash', 'mail_update trash without MOVE: mail-trash quota, UID COPY, \\Deleted, UID EXPUNGE of exactly those UIDs',
      () => { const t = new Tags(); return [[...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'),
        ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
        ...copyMove(t, [5, 7], 'Deleted Messages', { uv: TRASH_UV, dest: [41, 42] }), ...logout(t.next())]]; },
      async (w) => { await w.call('mail_update', { ids: [id('mail.update_trash', msgId(5)), id('mail.update_trash', msgId(7))], trash: true }); }),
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

    linkedScenario('m365.list_folders', 'Microsoft 365 folders on a cold token: refresh WITH rotation (linkedRotate), then Graph GETs', 'm365',
      async (w) => { await w.call('mail_list_folders', { account: 'm365' }); }),
    linkedScenario('m365.search', 'Microsoft 365 search of the inbox', 'm365',
      async (w) => { await w.call('mail_search', { account: 'm365', folder: 'inbox' }); }),
    linkedScenario('m365.get', 'Microsoft 365 message read (metadata, folder name, raw $value)', 'm365',
      async (w) => { await w.call('mail_get', { id: id('m365.get', encodeM365MessageId(GID)) }); }),
    linkedScenario('m365.warm_token', 'two Microsoft 365 calls: the second uses the cached access token (no refresh)', 'm365',
      async (w) => { await w.call('mail_search', { account: 'm365', folder: 'inbox' }); await w.call('mail_get', { id: id('m365.warm_token', encodeM365MessageId(GID)) }); }),
    linkedScenario('gmail.list_folders', 'Gmail labels as folders on a cold token: refresh without rotation', 'gmail',
      async (w) => { await w.call('mail_list_folders', { account: 'gmail' }); }),
    linkedScenario('gmail.search', 'Gmail search of the inbox (list, then metadata per hit)', 'gmail',
      async (w) => { await w.call('mail_search', { account: 'gmail', folder: 'inbox' }); }),
    linkedScenario('gmail.get', 'Gmail message read (minimal, then raw)', 'gmail',
      async (w) => { await w.call('mail_get', { id: id('gmail.get', encodeGmailMessageId(GMID)) }); }),
  ];
  return { scenarios, rewrites };
}

// ---------------------------------------------------------------------------------------------------------------------
// Comparison (restated from equivalence.test.ts)

interface ExpectedRename {
  from: string; to: string; when?: { arg: number; in: readonly unknown[] }; dropArgs?: readonly number[];
  prependArgs?: readonly unknown[]; scenario?: string;
}
/** equivalence.test.ts EXPECTED_RENAMES, verbatim except the `why` texts. */
const EXPECTED_RENAMES: readonly ExpectedRename[] = [
  { from: 'linkedGet', to: 'linkGet' },
  { from: 'linkedRotate', to: 'linkRotate' },
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'mail.' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['imap', 'smtp'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'mail.' },
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'calendar.' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['caldav'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'calendar.' },
  { from: 'checkCircuit', to: 'checkCircuitFor', prependArgs: ['icloud'], scenario: 'contacts.' },
  { from: 'noteAppleAuth', to: 'noteAuthFor', when: { arg: 0, in: ['carddav'] }, dropArgs: [0], prependArgs: ['icloud'], scenario: 'contacts.' },
  { from: 'cardIndexGet', to: 'cardIndex2Get', prependArgs: ['icloud'], scenario: 'contacts.' },
  { from: 'cardIndexApply', to: 'cardIndex2Apply', prependArgs: ['icloud'], scenario: 'contacts.' },
];

function applyRenames(scenario: string, events: readonly string[]): string[] {
  return events.map((e) => {
    const m = /^do (\w+) (.*)$/.exec(e);
    if (m === null) return e;
    let args = JSON.parse(m[2]!) as unknown[];
    for (const r of EXPECTED_RENAMES) {
      if (r.from !== m[1] || (r.scenario !== undefined && !scenario.startsWith(r.scenario))) continue;
      if (r.when !== undefined && !r.when.in.includes(args[r.when.arg])) continue;
      args = [...(r.prependArgs ?? []), ...args.filter((_, i) => !(r.dropArgs ?? []).includes(i))];
      return `do ${r.to} ${JSON.stringify(args)}`;
    }
    return e;
  });
}

function lines(events: readonly string[], results: Recording['results']): string[] {
  const out = [...events];
  results.forEach((r, i) => {
    out.push(`result ${i} ${r.tool} isError=${r.isError}`);
    for (const l of JSON.stringify(r.result, null, 2).split('\n')) out.push(`  ${l}`);
  });
  return out;
}

function firstDivergence(name: string, expectedLines: readonly string[], actual: readonly string[]): string | null {
  const n = Math.max(expectedLines.length, actual.length);
  let i = 0;
  while (i < n && expectedLines[i] === actual[i]) i++;
  if (i === n) return null;
  return [
    `scenario ${name} diverges from the D3 golden at line ${i + 1}:`,
    `  - golden: ${expectedLines[i] ?? '(nothing)'}`,
    `  + now:    ${actual[i] ?? '(nothing)'}`,
  ].join('\n');
}

const GOLDEN_RAW = Object.values(import.meta.glob('/test/fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0];
interface GoldenScenario { covers: string; events: string[]; results: Recording['results'] }
const golden = JSON.parse(GOLDEN_RAW as string) as { scenarios: Record<string, GoldenScenario> };

/** Every string inside a value (deep). */
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, out);
  else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) strings(x, out);
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------

/** How many ids and folder names each golden mail scenario passes as input (the rest pass none: role keywords are not ids). */
const V2_INPUTS: Readonly<Record<string, number>> = {
  'mail.get': 1, 'mail.get_attachment': 1, 'mail.update_flags': 2, 'mail.update_move': 3, 'mail.update_trash': 2,
  'm365.get': 1, 'm365.warm_token': 1, 'gmail.get': 1,
};

describe('v2 replay of the golden\'s mail scenarios', () => {
  const v1 = mailScenarios('v1');
  const v2 = mailScenarios('v2');

  it('covers every mail scenario of the golden (22), and the v2 form rewrites every id and folder name they pass', () => {
    const mailNames = Object.keys(golden.scenarios).filter((n) => /^(mail|m365|gmail)\./.test(n)).sort();
    expect(mailNames).toHaveLength(22);
    expect(v2.scenarios.map((s) => s.name).sort()).toEqual(mailNames);
    for (const s of v2.scenarios) expect(s.covers, s.name).toBe(golden.scenarios[s.name]!.covers);
  });

  for (const [form, set] of [['v1', v1], ['v2', v2]] as const) {
    for (const s of set.scenarios) {
      it(`${form} ${s.name}`, async () => {
        const r = await record(s, TEST_VARS);
        // The scenario passed exactly the ids and folder names the table says it does (counted while it ran, so this holds
        // whatever order the tests run in), each of them in the form under test.
        expect(set.rewrites[s.name] ?? 0, `${form} ${s.name} ids passed`).toBe(V2_INPUTS[s.name] ?? 0);
        const g = golden.scenarios[s.name]!;
        const report = firstDivergence(s.name, lines(applyRenames(s.name, g.events), g.results), lines(r.events, r.results));
        if (report !== null) expect.fail(report);
        // Every id and cursor the tools emitted is the legacy form: none is shaped like a v2 id or cursor.
        for (const str of [...strings(r.results), ...r.events]) expect(str).not.toMatch(/\b[mfp]2\.[a-z]/);
      });
    }
  }

  it('the v2 inputs really were v2: the rewritten scenarios pass 11 message ids and 1 folder name in v2 form (each counted by its own test above)', () => {
    expect(Object.values(V2_INPUTS).reduce((a, b) => a + b, 0)).toBe(12);
    for (const name of Object.keys(V2_INPUTS)) expect(v2.scenarios.map((s) => s.name), name).toContain(name);
    expect(idIn('v2', msgId(5))).toMatch(/^m2\.icloud\./);
    expect(idIn('v2', encodeM365MessageId(GID))).toMatch(/^m2\.m365\./);
    expect(idIn('v2', encodeGmailMessageId(GMID))).toMatch(/^m2\.gmail\./);
    expect(folderIn('v2', 'Archive')).toMatch(/^f2\.icloud\./);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Replay beyond the golden: a new-form SEARCH folder, new-form replyToId / forwardId, new-form ids with an idempotency key,
// the role-word folder ids, and the folder ids of one account given to another. These scenarios are not in the golden, so
// each is replayed twice, in v1 and v2 form, and the two recordings (every Durable Object call, wire command and rendered
// result) must be identical; where the golden already has the same call (mail.search) the v2 replay is compared with it.

/** The lines of a recording, as the golden comparison renders them. */
const linesOf = (r: Recording): string[] => lines(r.events, r.results);

async function expectSame(name: string, a: Scenario, b: Scenario): Promise<Recording> {
  const ra = await record(a, TEST_VARS);
  const rb = await record(b, TEST_VARS);
  const report = firstDivergence(name, linesOf(ra), linesOf(rb));
  if (report !== null) expect.fail(report);
  for (const str of [...strings(rb.results), ...rb.events]) expect(str).not.toMatch(/\b[mfp]2\.[a-z]/);
  return rb;
}

/** The iCloud scenarios outside the golden, with their inputs in `form`; `count` counts the ids and folder names passed. */
async function extraScenarios(form: Form): Promise<{ s: Record<string, Scenario>; count: { n: number } }> {
  const count = { n: 0 };
  const id = (legacy: string): string => { count.n++; return idIn(form, legacy); };
  const folder = (name: string): string => { count.n++; return folderIn(form, name); };
  const replyDraft = expected('draft', clock0(), { to: [], subject: '', body: 'Will do.', reply: await originalOf(REPLY_TO_ATTACKER) });
  const fwdDraft = expected('draft', clock0(), { to: [FRIEND], subject: '', body: 'FYI', forward: await originalOf(FRIEND_ORIGINAL) });
  const originalSteps = (t: Tags, raw: string): ScriptStep[] =>
    [...open(t.next(), 'EXAMINE', 'INBOX'), ...fetchSize(t.next(), 6, bytes(raw).byteLength), ...fetchBody(t.next(), 6, raw)];
  const s: Record<string, Scenario> = {
    // A search of a named folder (the golden's mail.search uses the role keyword `inbox`, which is not an id).
    'mail.search_folder': mailScenario('mail.search_folder', 'mail_search of the folder Archive by name or id',
      () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'Archive'), ...search('a3', 'ALL', [5, 7]),
        ...fetchSummaries('a4', [{ uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' }, { uid: 7, raw: smallMessage(7) }], { snippet: true }), ...logout('a5')]],
      async (w) => { await w.call('mail_search', { folder: folder('Archive') }); }),
    'mail.search_inbox_id': mailScenario('mail.search', 'the golden mail.search with INBOX given by name or id',
      () => [[...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [5, 7]),
        ...fetchSummaries('a4', [{ uid: 5, raw: MESSAGE_LUNCH, flags: '\\Seen' }, { uid: 7, raw: smallMessage(7) }], { snippet: true }), ...logout('a5')]],
      async (w) => { await w.call('mail_search', { folder: folder('INBOX') }); }),
    'mail.draft_reply': mailScenario('mail.draft_reply', 'mail_draft replying to a message, with an idempotency key, sent twice (the retry replays)',
      () => { const t = new Tags(); return [[...imapLogin(), ...originalSteps(t, REPLY_TO_ATTACKER),
        ...append(t.next(), 'Drafts', '\\Seen \\Draft', replyDraft.bytes), ...logout(t.next())]]; },
      async (w) => {
        const a = { to: [], subject: '', body: 'Will do.', replyToId: id(msgId(6)), idempotencyKey: 'rp-draft-0001' };
        await w.call('mail_draft', a);
        await w.call('mail_draft', a);
      }),
    'mail.draft_forward': mailScenario('mail.draft_forward', 'mail_draft forwarding a message, with an idempotency key, sent twice (the retry replays)',
      () => { const t = new Tags(); return [[...imapLogin(), ...originalSteps(t, FRIEND_ORIGINAL),
        ...append(t.next(), 'Drafts', '\\Seen \\Draft', fwdDraft.bytes, { uv: DRAFTS_UV, uid: 8 }), ...logout(t.next())]]; },
      async (w) => {
        const a = { to: [FRIEND], subject: '', body: 'FYI', forwardId: id(msgId(6)), idempotencyKey: 'fw-draft-0001' };
        await w.call('mail_draft', a);
        await w.call('mail_draft', a);
      }),
    'mail.update_move_keyed': mailScenario('mail.update_move_keyed', 'mail_update moveTo with an idempotency key, sent twice (the retry replays)',
      () => [[...imapLogin(MOVE_CAPS), ...open('a2', 'SELECT', 'INBOX'), ...fetchSummaries('a3', [{ uid: 5, raw: smallMessage(5) }, { uid: 7, raw: smallMessage(7) }]),
        ...move('a4', [5, 7], 'Archive', { uv: 300, dest: [21, 22] }), ...logout('a5')]],
      async (w) => {
        const a = { ids: [id(msgId(7)), id(msgId(5))], moveTo: folder('Archive'), idempotencyKey: 'mv-keyed-0001' };
        await w.call('mail_update', a);
        await w.call('mail_update', a);
      }),
  };
  return { s, count };
}

describe('v2 replay beyond the golden (iCloud)', () => {
  for (const name of ['mail.search_folder', 'mail.draft_reply', 'mail.draft_forward', 'mail.update_move_keyed']) {
    it(`${name}: the v2 replay equals the v1 replay`, async () => {
      const v1 = await extraScenarios('v1');
      const v2 = await extraScenarios('v2');
      const r = await expectSame(name, v1.s[name]!, v2.s[name]!);
      expect(v2.count.n).toBeGreaterThan(0);
      expect(v1.count.n).toBe(v2.count.n);
      expect(v2.count.n).toBe({ 'mail.search_folder': 1, 'mail.draft_reply': 1, 'mail.draft_forward': 1, 'mail.update_move_keyed': 3 }[name]);
      if (name !== 'mail.search_folder') {
        // The retry with the same key and the same (new-form) input was recognised as the same request: it replayed the first
        // result, and only one IMAP session was opened (the script has one: a second would fail the run).
        expect(r.results).toHaveLength(2);
        expect(r.results[1]!.isError).toBe(false);
        expect(r.results[1]!.result).toEqual(r.results[0]!.result);
      }
    });
  }

  it('mail.search with INBOX given by id equals the golden mail.search (role keyword inbox)', async () => {
    const v2 = await extraScenarios('v2');
    const r = await record(v2.s['mail.search_inbox_id']!, TEST_VARS);
    const g = golden.scenarios['mail.search']!;
    const report = firstDivergence('mail.search', lines(applyRenames('mail.search', g.events), g.results), linesOf(r));
    if (report !== null) expect.fail(report);
    expect(v2.count.n).toBe(1);
  });

  it('the draft with a new-form key retry fingerprints like the legacy one: the recorded idempotency calls are identical', async () => {
    const v1 = await extraScenarios('v1');
    const v2 = await extraScenarios('v2');
    const a = await record(v1.s['mail.draft_reply']!, TEST_VARS);
    const b = await record(v2.s['mail.draft_reply']!, TEST_VARS);
    const idem = (r: Recording): string[] => r.events.filter((e) => /^do (idem|recordAudit|beginIdem|putIdem)/i.test(e) || /idem/i.test(e));
    expect(idem(a).length).toBeGreaterThan(0);
    expect(idem(b)).toEqual(idem(a));
  });

  // ----- role words: a folder id whose decoded name is a role word -----
  // TODAY a new-form folder id is turned into its mailbox NAME and the name is resolved by the folder resolver, which
  // treats a role word as the role: the id of the mailbox named `Sent` reaches the account's SENT folder, whatever the
  // mailbox of that name is. That is the name path, and it is wrong for an id: the next tool surface MUST resolve folder ids
  // by their local id (the mailbox name an id stands for is a name, never a role), not through this path.
  const ROLE_WORDS: readonly (readonly [string, string])[] = [
    ['Sent', 'Sent Messages'], ['Trash', 'Deleted Messages'], ['Archive', 'Archive'], ['Drafts', 'Drafts'], ['Junk', 'Junk'],
  ];
  for (const [word, resolved] of ROLE_WORDS) {
    it(`a folder id of the name ${word} resolves, through the name path, to the role folder ${resolved} (as the plain name does)`, async () => {
      const make = (form: Form): Scenario => mailScenario('mail.search_role', 'role word', () => [[...imapLogin(), ...open('a2', 'EXAMINE', resolved), ...search('a3', 'ALL', []), ...logout('a4')]],
        async (w) => { await w.call('mail_search', { folder: folderIn(form, word) }); });
      const r = await expectSame(word, make('v1'), make('v2'));
      expect(r.results[0]!.isError).toBe(false);
      expect(r.events).toContain(`imap> a2 EXAMINE ${resolved.includes(' ') ? `"${resolved}"` : resolved}`);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// An iCloud folder id given to a linked account (explicit account, or none while the first readable account is linked) is
// the literal string, which matches no folder: the same wire traffic and the same result as any other unmatched name, not a
// search of the folder the id stands for. (At the commit before the id decoder the string was passed on as it is, the
// Microsoft and Gmail services resolve a folder argument by role word, then by exact or case-insensitive name against the
// listed folders or labels, and answer not_found{folder} when nothing matches.)

describe('an iCloud folder id given to a linked account is a literal that matches no folder', () => {
  const ICLOUD_OFF = { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' };
  type Case = { label: string; provider: 'm365' | 'gmail'; env: Record<string, string>; account?: 'm365' | 'gmail'; names: string[] };
  const CASES: Case[] = [
    { label: 'gmail explicit', provider: 'gmail', env: {}, account: 'gmail', names: ['INBOX', 'Clients/Acme', 'Archive'] },
    { label: 'm365 explicit', provider: 'm365', env: {}, account: 'm365', names: ['INBOX', 'Projects', 'Archive'] },
    { label: 'm365 first readable (iCloud off)', provider: 'm365', env: ICLOUD_OFF, names: ['INBOX', 'Projects'] },
    { label: 'gmail first readable (iCloud and Microsoft off)', provider: 'gmail', env: { ...ICLOUD_OFF, CAP_M365_MAIL_READ: 'false' }, names: ['INBOX', 'Clients/Acme'] },
  ];
  const world = (c: Case, folder: string): Scenario => ({
    name: 'linked.probe', covers: 'a folder string given to a linked account',
    world: () => ({ env: { ...LINKED_ENV, ...c.env }, linked: c.provider === 'm365' ? m365Fake() : gmailFake() }),
    setup: (w) => linkDirect(w.env, w.fake, w.linked!, c.provider),
    run: async (w) => { await w.call('mail_search', { ...(c.account === undefined ? {} : { account: c.account }), folder }); },
  });
  const MISSING = 'No such folder';

  for (const c of CASES) {
    for (const name of c.names) {
      it(`${c.label}: the id of ${name} behaves as the unmatched literal ${MISSING}`, async () => {
        const id = folderIn('v2', name);
        const probe = await record(world(c, id), TEST_VARS);
        const control = await record(world(c, MISSING), TEST_VARS);
        expect(probe.results).toHaveLength(1);
        expect(probe.results[0]!.isError).toBe(true);
        expect(JSON.stringify(probe.results[0]!.result)).toContain('not_found');
        expect(JSON.stringify(probe.results[0]!.result)).toContain('folder');
        // The Archive name carries Gmail's special hint at the name path: the literal must not reach it either.
        expect(JSON.stringify(probe.results[0]!.result)).not.toContain('All Mail');
        // Same Durable Object calls, same wire requests (a label or folder listing, then nothing: no message list), same result.
        const report = firstDivergence(c.label, linesOf(control), linesOf(probe));
        if (report !== null) expect.fail(report);
        expect(probe.events.filter((e) => /\/messages(\?|$)|\/mailFolders\/[^/]+\/messages/.test(e))).toEqual([]);
      });
    }
    it(`${c.label}: the plain name INBOX does find its folder (so the unmatched result above is the id's doing)`, async () => {
      const r = await record(world(c, 'INBOX'), TEST_VARS);
      expect(r.results[0]!.isError).toBe(false);
    });
  }

  it('on the iCloud account (picked by default, or by name) the same id is the folder it names, with the linked accounts also on', async () => {
    for (const extra of [{}, { account: 'icloud' }]) {
      const r = await record({
        name: 'mail.search_icloud_id', covers: 'an iCloud folder id with every mail account enabled',
        world: () => ({ env: { ...LINKED_ENV }, scripts: [[...imapLogin(), ...open('a2', 'EXAMINE', 'Archive'), ...search('a3', 'ALL', []), ...logout('a4')]] }),
        setup: (w) => primeFolders(w.fake),
        run: async (w) => { await w.call('mail_search', { ...extra, folder: folderIn('v2', 'Archive') }); },
      }, TEST_VARS);
      expect(r.results[0]!.isError, JSON.stringify(extra)).toBe(false);
      expect(r.events).toContain('imap> a2 EXAMINE Archive');
    }
  });
});
