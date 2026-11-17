// ImapClient driven by iCloud-shaped transcripts (DESIGN §9.1, §9.9; SEC-15 signal, SEC-21, SEC-25, SEC-31/33 canary).
import { describe, expect, it } from 'vitest';
import { loginPassword, secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { decodeCursor, decodeMessageId, encodeCursor, encodeMessageId } from '../../../src/core/ids';
import { LIMITS } from '../../../src/core/limits';
import {
  decodeMailboxName, expandUidSet, IMAP_DEFAULTS, ImapClient, internalDateToIso, isImapAuthFailure, toMailFlags, type ImapClientOptions,
} from '../../../src/protocols/imap/client';
import { mailbox } from '../../../src/protocols/imap/commands';
import { resolveRoles } from '../../../src/protocols/imap/folders';
import { encode as utf7Encode } from '../../../src/protocols/imap/utf7';
import { ScriptedConnector, ScriptedTransport, type ScriptStep } from '../../fakes/scripted-transport';
import { captureLogger, createTestDeps, TEST_PASSWORD } from '../../fakes/test-deps';
import { ICLOUD_CAPS, ICLOUD_GREETING, ICLOUD_LIST, ICLOUD_USER, icloudExamine, icloudLogin, plainIr } from '../../fixtures/mail/imap/icloud';
import { HEADER_INVOICE, HEADER_LUNCH, MESSAGE_LUNCH, serverSteps, wire } from '../../fixtures/mail/imap/messages';
import { oversizedSearchLine, SEARCH_100K } from '../../fixtures/mail/imap/search';

const enc = new TextEncoder();
const dec = new TextDecoder();
const PW = TEST_PASSWORD;
const IR = plainIr(ICLOUD_USER, PW);
const UV = 1_700_000_001;
const BASE: ImapClientOptions = { ...IMAP_DEFAULTS, kind: 'write', commandTimeoutMs: 2_000 };

interface Harness { t: ScriptedTransport; c: ImapClient; lines: string[] }

function setup(steps: ScriptStep[], o: Partial<ImapClientOptions> = {}): Harness {
  const t = new ScriptedTransport(steps);
  const cap = captureLogger();
  const c = new ImapClient(t, { ...BASE, log: cap.log, ...o });
  return { t, c, lines: cap.lines };
}

/** Greeting + SASL-IR login (tag a1); the next command is a2. */
async function session(steps: ScriptStep[], o: { caps?: string } & Partial<ImapClientOptions> = {}): Promise<Harness> {
  const { caps, ...rest } = o;
  const h = setup([...icloudLogin(PW, caps), ...steps], rest);
  await h.c.greeting();
  await h.c.login(ICLOUD_USER, PW);
  return h;
}

function openInbox(tag: string, mode: 'SELECT' | 'EXAMINE' = 'SELECT', uidValidity = UV, exists = 10): ScriptStep[] {
  return [
    { c: `${tag} ${mode} INBOX` },
    { s: `* ${exists} EXISTS` },
    { s: `* OK [UIDVALIDITY ${uidValidity}] UIDs valid` },
    { s: `${tag} OK [READ-WRITE] ${mode} completed` },
  ];
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

/** SEC-31/33: neither the password nor its base64 form appears in a log line or an error. */
function expectNoSecrets(h: { lines: string[] }, errors: unknown[] = []): void {
  const all = [h.lines.join('\n'), ...errors.map((e) => JSON.stringify({ m: (e as Error).message, d: (e as BridgeError).detail }))].join('\n');
  expect(all).not.toContain(PW);
  expect(all).not.toContain(IR);
  expect(all).not.toContain(btoa(PW));
}

describe('greeting, capabilities and login', () => {
  it('logs in with SASL-IR as iCloud expects and adopts the post-login capabilities', async () => {
    const h = setup(icloudLogin(PW));
    await h.c.greeting();
    expect(h.c.hasCapability('AUTH=PLAIN')).toBe(true);
    expect(h.c.hasCapability('sasl-ir')).toBe(true);
    await h.c.login(ICLOUD_USER, PW);
    expect(h.c.hasCapability('UIDPLUS')).toBe(true);
    expect(h.c.hasCapability('LITERAL+')).toBe(true);
    expect(h.c.hasCapability('MOVE')).toBe(false);
    expect(h.c.hasCapability('AUTH=ATOKEN')).toBe(false);   // the pre-login set is discarded
    h.t.assertDone();
    expectNoSecrets(h);
  });

  it('sends CAPABILITY when the greeting has none, and the credentials after "+" without SASL-IR', async () => {
    const h = setup([
      { s: '* OK IMAP4rev1 server ready' },
      { c: 'a1 CAPABILITY' }, { s: '* CAPABILITY IMAP4rev1 AUTH=PLAIN' }, { s: 'a1 OK CAPABILITY completed' },
      { c: 'a2 AUTHENTICATE PLAIN' }, { s: '+ ' }, { c: IR }, { s: 'a2 OK Logged in' },
      { c: 'a3 CAPABILITY' }, { s: '* CAPABILITY IMAP4rev1 MOVE UIDPLUS' }, { s: 'a3 OK done' },
    ]);
    await h.c.greeting();
    await h.c.login(ICLOUD_USER, PW);
    expect([...h.c.capabilities].sort()).toEqual(['IMAP4REV1', 'MOVE', 'UIDPLUS']);
    h.t.assertDone();
    expectNoSecrets(h);
  });

  it('cancels an unexpected challenge and reports it without a circuit signal', async () => {
    const h = setup([
      { s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${IR}` }, { s: '+ ' }, { c: '*' }, { s: 'a1 BAD Authentication cancelled' },
    ]);
    await h.c.greeting();
    const e = await caught(h.c.login(ICLOUD_USER, PW));
    expect(e).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'auth_protocol' } });
    expect(isImapAuthFailure(e)).toBe(false);
    h.t.assertDone();
    expectNoSecrets(h, [e]);
  });

  it('counts a NO as an auth failure only when the server received the credentials (no SASL-IR)', async () => {
    const before = setup([{ s: '* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready' }, { c: 'a1 AUTHENTICATE PLAIN' }, { s: 'a1 NO [CANNOT] Mechanism disabled' }]);
    await before.c.greeting();
    const e1 = await caught(before.c.login(ICLOUD_USER, PW));
    expect(e1).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'login_rejected' } });
    expect(isImapAuthFailure(e1)).toBe(false);
    expect(before.t.written()).not.toContain(IR);
    before.t.assertDone();

    const after = setup([
      { s: '* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready' }, { c: 'a1 AUTHENTICATE PLAIN' }, { s: '+ ' }, { c: IR },
      { s: 'a1 NO [AUTHENTICATIONFAILED] Authentication failed.' },
    ]);
    await after.c.greeting();
    const e2 = await caught(after.c.login(ICLOUD_USER, PW));
    expect(isImapAuthFailure(e2)).toBe(true);
    after.t.assertDone();
    expectNoSecrets(after, [e2]);
  });

  it('never sends credentials when AUTH=PLAIN is not advertised', async () => {
    const h = setup([{ s: '* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=XOAUTH2] ready' }]);
    await h.c.greeting();
    expect(await caught(h.c.login(ICLOUD_USER, PW))).toMatchObject({ code: 'unsupported', detail: { reason: 'auth_plain_missing' } });
    expect(h.t.written()).toBe('');
    h.t.assertDone();
  });

  it.each([
    'a1 NO [AUTHENTICATIONFAILED] Authentication failed.',
    'a1 NO Invalid credentials',
    'a1 NO [EXPIRED] Password expired',
    'a1 NO [CONTACTADMIN] Account locked',
  ])('maps %j to upstream_auth_failed (the circuit failure signal) without echoing the password', async (answer) => {
    const h = setup([{ s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${IR}` }, { s: answer }]);
    await h.c.greeting();
    const e = await caught(h.c.login(ICLOUD_USER, PW));
    expect(e.code).toBe('upstream_auth_failed');
    expect(isImapAuthFailure(e)).toBe(true);
    h.t.assertDone();
    expectNoSecrets(h, [e]);
  });

  it.each([
    ['a1 NO [UNAVAILABLE] Service temporarily unavailable', 'upstream_unavailable', 'login_unavailable'],
    ['a1 NO [SERVERBUG] Internal error', 'upstream_unavailable', 'login_unavailable'],
    ['a1 NO [LIMIT] Too many login attempts', 'rate_limited', 'login_throttled'],
    ['a1 NO [INUSE] Too many connections', 'rate_limited', 'login_throttled'],
    ['a1 BAD Invalid command', 'upstream_unavailable', 'login_rejected'],
  ])('maps the throttled/temporary answer %j to %s without a circuit signal', async (answer, code, reason) => {
    const h = setup([{ s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${IR}` }, { s: answer }]);
    await h.c.greeting();
    const e = await caught(h.c.login(ICLOUD_USER, PW));
    expect(e).toMatchObject({ code, detail: { reason } });
    expect(isImapAuthFailure(e)).toBe(false);
    h.t.assertDone();
    expectNoSecrets(h, [e]);
  });

  it.each([
    ['a BYE greeting', 'greeting_bye', [{ s: '* BYE [UNAVAILABLE] Try again later' }]],
    ['a PREAUTH greeting', 'greeting_preauth', [{ s: '* PREAUTH Logged in as owner' }]],
    ['EOF before the greeting', 'no_greeting', [{ close: true }]],
    ['a garbage line', 'greeting_invalid', [{ s: 'garbage' }]],
    ['a tagged line', 'greeting_invalid', [{ s: 'a1 OK not a greeting' }]],
    ['a data response', 'greeting_invalid', [{ s: '* 1 EXISTS' }]],
    ['an oversized line', 'greeting_invalid', [{ s: `* OK ${'x'.repeat(70_000)}` }]],
  ] as [string, string, ScriptStep[]][])('rejects %s as upstream_unavailable{%s}', async (_label, reason, steps) => {
    const h = setup(steps);
    expect(await caught(h.c.greeting())).toMatchObject({ code: 'upstream_unavailable', detail: { reason } });
    expect(h.c.usable).toBe(false);
    expect(h.t.written()).toBe('');
    h.t.assertDone();
  });

  it('times out waiting for a greeting instead of hanging', async () => {
    const h = setup([], { commandTimeoutMs: 50 });
    const started = Date.now();
    expect(await caught(h.c.greeting())).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'no_greeting' } });
    expect(Date.now() - started).toBeLessThan(1_500);
  });

  it('starts no command after the caller deadline or an abort', async () => {
    const late = setup([{ s: ICLOUD_GREETING }], { deadlineAt: Date.now() - 1 });
    expect(await caught(late.c.greeting())).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
    const aborted = setup([{ s: ICLOUD_GREETING }], { signal: AbortSignal.abort() });
    expect(await caught(aborted.c.greeting())).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'deadline' } });
    expect(late.t.written() + aborted.t.written()).toBe('');
  });

  it('drives the circuit breaker through the real egress: 3 rejected logins open it; throttling does not count', async () => {
    const reject = (): ScriptStep[] => [
      { s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${IR}` }, { s: 'a1 NO [AUTHENTICATIONFAILED] Authentication failed.' },
    ];
    const throttled: ScriptStep[] = [{ s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${IR}` }, { s: 'a1 NO [UNAVAILABLE] Try later' }];
    const conn = new ScriptedConnector([reject(), throttled, reject(), icloudLogin(PW), reject(), reject(), reject()]);
    const deps = createTestDeps({ connect: conn.connect });
    const fp = await secretFingerprint(deps.env, 'APPLE_APP_PASSWORD');
    const user = deps.cfg.mail!.imapUser;
    const password = loginPassword(deps.env, 'APPLE_APP_PASSWORD')!;
    // What src/mail/session.ts does with a login outcome (DESIGN §9.1 step 4).
    const attempt = async (): Promise<string> => {
      const transport = await deps.egress.openTcp('imap', LIMITS.imapConnectMs);
      const c = new ImapClient(transport, { ...BASE, log: deps.log });
      try {
        await c.greeting();
        await c.login(user, password);
        await deps.state.noteAppleAuth('imap', 'ok', fp);
        return 'ok';
      } catch (e) {
        if (isImapAuthFailure(e)) await deps.state.noteAppleAuth('imap', 'failed', fp);
        return (e as BridgeError).code;
      } finally {
        await c.close();
      }
    };
    expect(await attempt()).toBe('upstream_auth_failed');
    expect(await attempt()).toBe('upstream_unavailable');
    expect(await attempt()).toBe('upstream_auth_failed');
    expect(await deps.state.checkCircuit(fp)).toMatchObject({ open: false, consecutiveFailures: 2 });
    expect(await attempt()).toBe('ok');
    expect(await deps.state.checkCircuit(fp)).toMatchObject({ open: false, consecutiveFailures: 0 });
    for (let i = 0; i < 3; i++) expect(await attempt()).toBe('upstream_auth_failed');
    expect((await deps.state.checkCircuit(fp)).open).toBe(true);
    conn.assertDone();
    expect(conn.calls).toHaveLength(7);
    expect(conn.calls.every((x) => x.hostname === 'imap.mail.me.com' && x.port === 993 && x.secureTransport === 'on')).toBe(true);
    expect(conn.transports.every((t) => t.clientClosed)).toBe(true);
    const logs = deps.logs.join('\n');
    expect(logs).not.toContain(TEST_PASSWORD);
    expect(logs).not.toContain(IR);
  });

  it('never sends ENABLE, ID, IDLE, CLOSE, ESEARCH options or BODYSTRUCTURE, even when advertised', async () => {
    const h = await session([
      { c: 'a2 LIST "" "*"' }, ...ICLOUD_LIST.map((s) => ({ s })), { s: 'a2 OK LIST completed' },
      ...icloudExamine('a3', UV, 2),
      { c: 'a4 UID SEARCH ALL' }, { s: '* ENABLED CONDSTORE' }, { s: '* SEARCH 1 2' }, { s: 'a4 OK SEARCH completed' },
      { c: /^a5 UID FETCH 1:2 \(UID FLAGS RFC822\.SIZE INTERNALDATE BODY\.PEEK\[HEADER\.FIELDS \(.*\)\]\)$/ }, { s: 'a5 OK FETCH completed' },
      { c: 'a6 LOGOUT' }, { s: '* BYE Logging out' }, { s: 'a6 OK LOGOUT completed' },
    ], { caps: `${ICLOUD_CAPS} QRESYNC UTF8=ACCEPT IDLE ESEARCH PARTIAL` });
    await h.c.list();
    await h.c.examine('INBOX');
    await h.c.fetchSummaries((await h.c.search({}, 20)).uids);
    await h.c.logout();
    await h.c.close();
    const commands = h.t.written().split('\r\n').filter((l) => /^a\d+ /.test(l)).map((l) => l.split(' ')[1]);
    expect(new Set(commands)).toEqual(new Set(['AUTHENTICATE', 'LIST', 'EXAMINE', 'UID', 'LOGOUT']));
    expect(h.t.written()).not.toMatch(/BODYSTRUCTURE|RETURN \(|ENABLE|IDLE/);
    h.t.assertDone();
  });
});

describe('mailboxes: LIST, STATUS, SELECT/EXAMINE, UIDVALIDITY', () => {
  it('lists iCloud folders (no special-use attributes) and resolves roles by name', async () => {
    const h = await session([
      { c: 'a2 LIST "" "*"' },
      ...ICLOUD_LIST.map((s) => ({ s })),
      { s: '* LIST (\\HasNoChildren) "/" Inbox' },                 // another spelling of INBOX: de-duplicated
      { s: '* LIST (\\HasNoChildren) "/" &Jjo' },                  // malformed modified UTF-7: skipped
      { s: '* LIST (\\HasNoChildren) "/" "&AMQ-&APw-"' },          // non-canonical spelling: skipped
      { s: '* LIST (\\HasNoChildren) "/" "bad&AAk-tab"' },          // decodes to a control character: skipped
      ...serverSteps(wire('* LIST (\\HasNoChildren) "/" ', { literal: 'Reisen 2026' })),
      { s: '* LIST (\\Noselect \\HasChildren) "/" Shared' },
      { s: 'a2 OK LIST completed' },
    ]);
    const entries = await h.c.list();
    expect(entries.map((e) => e.name)).toEqual([
      'INBOX', 'Sent Messages', 'Drafts', 'Deleted Messages', 'Junk', 'Archive', 'Notes', 'Projects', 'Projects/2026', 'Ärger',
      'Reisen 2026', 'Shared',
    ]);
    expect(entries[0]).toEqual({ name: 'INBOX', delimiter: '/', flags: ['\\HasNoChildren'] });
    expect(resolveRoles(entries, {})).toEqual({
      inbox: 'INBOX', sent: 'Sent Messages', drafts: 'Drafts', trash: 'Deleted Messages', junk: 'Junk', archive: 'Archive',
    });
    expect(h.lines.some((l) => l.includes('"reason":"mailbox_name_skipped"') && l.includes('"count":3'))).toBe(true);
    h.t.assertDone();
  });

  it('asks for RETURN (SPECIAL-USE) when advertised and resolves roles by flag', async () => {
    const h = await session([
      { c: 'a2 LIST "" "*" RETURN (SPECIAL-USE)' },
      { s: '* LIST (\\HasNoChildren) "." INBOX' },
      { s: '* LIST (\\HasNoChildren \\Sent) "." "Sent Items"' },
      { s: '* LIST (\\HasNoChildren \\Trash) "." Bin' },
      { s: '* LIST (\\HasNoChildren \\Drafts) "." Drafts' },
      { s: 'a2 OK LIST completed' },
    ], { caps: 'IMAP4rev1 SPECIAL-USE MOVE UIDPLUS' });
    expect(resolveRoles(await h.c.list(), {})).toMatchObject({ sent: 'Sent Items', trash: 'Bin', drafts: 'Drafts', junk: null });
    h.t.assertDone();
  });

  it('maps a refused LIST to upstream_unavailable', async () => {
    const h = await session([{ c: 'a2 LIST "" "*"' }, { s: 'a2 NO [UNAVAILABLE] try later' }]);
    expect(await caught(h.c.list())).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'list_unavailable' } });
    h.t.assertDone();
  });

  it('returns STATUS counts; a NO keeps the connection usable', async () => {
    const h = await session([
      { c: 'a2 STATUS "Sent Messages" (MESSAGES UNSEEN UIDVALIDITY)' },
      { s: '* STATUS "Sent Messages" (MESSAGES 12 UNSEEN 0 UIDVALIDITY 7)' }, { s: 'a2 OK STATUS completed' },
      { c: 'a3 STATUS INBOX (MESSAGES UNSEEN UIDVALIDITY)' }, { s: '* STATUS INBOX (MESSAGES 231)' }, { s: 'a3 OK done' },
      { c: 'a4 STATUS Gone (MESSAGES UNSEEN UIDVALIDITY)' }, { s: 'a4 NO [NONEXISTENT] Mailbox does not exist' },
      { c: 'a5 STATUS Notes (MESSAGES UNSEEN UIDVALIDITY)' }, { s: '* STATUS Other (MESSAGES 1 UNSEEN 1 UIDVALIDITY 1)' }, { s: 'a5 OK done' },
    ]);
    expect(await h.c.status('Sent Messages')).toEqual({ messages: 12, unseen: 0, uidValidity: 7 });
    expect(await h.c.status('inbox')).toEqual({ messages: 231, unseen: null, uidValidity: null });
    expect(await caught(h.c.status('Gone'))).toMatchObject({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(h.c.usable).toBe(true);
    expect(await h.c.status('Notes')).toEqual({ messages: null, unseen: null, uidValidity: null });
    h.t.assertDone();
  });

  it('never trusts EXAMINE: after iCloud answers READ-WRITE, writes are refused before anything is sent', async () => {
    const h = await session(icloudExamine('a2', UV, 3));
    expect(await h.c.examine('INBOX')).toEqual({ name: 'INBOX', mode: 'examine', uidValidity: UV, exists: 3 });
    const before = h.t.written();
    expect(await caught(h.c.storeFlags([1], '+', ['\\Seen']))).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.storeFlags([1], '-', ['\\Flagged']))).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.move([1], 'Archive'))).toMatchObject({ code: 'internal' });
    expect(h.t.written()).toBe(before);
    expect(h.c.usable).toBe(true);
    h.t.assertDone();
  });

  it('changes flags with FLAGS.SILENT on a SELECTed mailbox', async () => {
    const h = await session([
      ...openInbox('a2'),
      { c: 'a3 UID STORE 5,7 +FLAGS.SILENT (\\Seen)' }, { s: 'a3 OK STORE completed' },
      { c: 'a4 UID STORE 9 -FLAGS.SILENT (\\Seen \\Flagged)' }, { s: '* 3 FETCH (FLAGS ())' }, { s: 'a4 OK STORE completed' },
      { c: 'a5 UID STORE 9 +FLAGS.SILENT (\\Flagged)' }, { s: 'a5 NO [CANNOT] Not permitted' },
    ]);
    expect((await h.c.select('INBOX')).mode).toBe('select');
    await h.c.storeFlags([7, 5], '+', ['\\Seen']);
    await h.c.storeFlags([9], '-', ['\\Seen', '\\Flagged']);
    expect(await caught(h.c.storeFlags([9], '+', ['\\Flagged']))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'store_rejected' } });
    expect(h.c.usable).toBe(true);
    h.t.assertDone();
  });

  it('a UIDVALIDITY that differs from the id/cursor → stale_id, and nothing more is sent for that mailbox', async () => {
    const h = await session(openInbox('a2', 'EXAMINE', 222));
    expect(await caught(h.c.examine('INBOX', { expectUidValidity: 111 }))).toMatchObject({ code: 'stale_id' });
    const before = h.t.written();
    expect(await caught(h.c.search({}, 20))).toMatchObject({ code: 'stale_id' });
    expect(await caught(h.c.fetchBody(5))).toMatchObject({ code: 'stale_id' });
    expect(h.t.written()).toBe(before);
    h.t.assertDone();
  });

  it('a UIDVALIDITY change mid-session → stale_id for reads, outcome_unknown for writes', async () => {
    const r = await session([
      ...openInbox('a2'),
      { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }, { s: '* OK [UIDVALIDITY 999] Mailbox recreated' }, { s: '* 1 FETCH (UID 5 RFC822.SIZE 100)' },
      { s: 'a3 OK FETCH completed' },
    ]);
    await r.c.select('INBOX');
    expect(await caught(r.c.fetchSize(5))).toMatchObject({ code: 'stale_id' });
    expect(await caught(r.c.search({}, 5))).toMatchObject({ code: 'stale_id' });
    r.t.assertDone();
    expect(r.lines.some((l) => l.includes('uidvalidity_changed'))).toBe(true);

    const w = await session([
      ...openInbox('a2'),
      { c: 'a3 UID STORE 5 +FLAGS.SILENT (\\Seen)' }, { s: '* OK [UIDVALIDITY 999] Mailbox recreated' }, { s: 'a3 OK STORE completed' },
    ]);
    await w.c.select('INBOX');
    expect(await caught(w.c.storeFlags([5], '+', ['\\Seen']))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'uidvalidity_changed' } });
    w.t.assertDone();
  });

  it('fails closed without UIDVALIDITY, and a failed SELECT deselects', async () => {
    const h = await session([
      { c: 'a2 EXAMINE INBOX' }, { s: '* 3 EXISTS' }, { s: 'a2 OK [READ-WRITE] EXAMINE completed' },
      ...openInbox('a3'),
      { c: 'a4 SELECT Gone' }, { s: 'a4 NO [NONEXISTENT] No such mailbox' },
    ]);
    expect(await caught(h.c.examine('INBOX'))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'uidvalidity_missing' } });
    expect(h.c.selected).toBeNull();
    await h.c.select('INBOX');
    expect(h.c.selected?.uidValidity).toBe(UV);
    expect(await caught(h.c.select('Gone'))).toMatchObject({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(h.c.selected).toBeNull();
    expect(await caught(h.c.search({}, 5))).toMatchObject({ code: 'internal' });
    h.t.assertDone();
  });
});

describe('search', () => {
  it('parses a 100,000-UID SEARCH reply under the 4 MiB cap, keeping only the top results, and pages with a cursor', async () => {
    const top = [...SEARCH_100K.uids].sort((a, b) => b - a);
    const lowest = top[19]!;
    const h = await session([
      ...icloudExamine('a2', UV, 100_000),
      { c: 'a3 UID SEARCH ALL' }, { s: SEARCH_100K.line }, { s: 'a3 OK SEARCH completed' },
      { c: `a4 UID SEARCH UID 1:${lowest - 1} UNSEEN` }, { s: '* SEARCH 3 1 2' }, { s: 'a4 OK SEARCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(await h.c.search({}, 20)).toEqual({ uids: top.slice(0, 20), more: true, total: 100_000 });
    expect(await h.c.search({ uidBelow: lowest, unseen: true }, 20)).toEqual({ uids: [3, 2, 1], more: false, total: 3 });
    h.t.assertDone();
  });

  it('rejects a SEARCH reply over 4 MiB as too_large{search_result} and abandons the connection', async () => {
    const h = await session([...icloudExamine('a2', UV, 1), { c: 'a3 UID SEARCH ALL' }, { s: oversizedSearchLine(LIMITS.imapSearchMaxLineBytes) }]);
    await h.c.examine('INBOX');
    expect(await caught(h.c.search({}, 20))).toMatchObject({ code: 'too_large', detail: { reason: 'search_result' } });
    expect(h.c.usable).toBe(false);
    expect(await caught(h.c.search({}, 20))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'connection_broken' } });
    await h.c.logout();   // skipped on a broken connection
    h.t.assertDone();
  });

  it('maps NO/BAD to unsupported{search_criteria} and stays usable', async () => {
    const h = await session([
      ...icloudExamine('a2', UV, 4),
      { c: 'a3 UID SEARCH TEXT invoice' }, { s: 'a3 NO [CANNOT] TEXT search is not supported' },
      { c: 'a4 UID SEARCH FROM alice' }, { s: 'a4 BAD Parse error' },
      { c: 'a5 UID SEARCH ALL' }, { s: '* SEARCH 4' }, { s: 'a5 OK SEARCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(await caught(h.c.search({ text: 'invoice' }, 20))).toMatchObject({ code: 'unsupported', detail: { reason: 'search_criteria' } });
    expect(await caught(h.c.search({ from: 'alice' }, 20))).toMatchObject({ code: 'unsupported', detail: { reason: 'search_criteria' } });
    expect((await h.c.search({}, 20)).uids).toEqual([4]);
    h.t.assertDone();
  });

  it('sends non-ASCII terms as a {n+} literal with CHARSET UTF-8 under LITERAL+ (iCloud)', async () => {
    const h = await session([
      ...icloudExamine('a2', UV, 9),
      { c: 'a3 UID SEARCH CHARSET UTF-8 SUBJECT {7+}' }, { c: 'Grüße UNSEEN' }, { s: '* SEARCH 4 9' }, { s: 'a3 OK SEARCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(await h.c.search({ subject: 'Grüße', unseen: true }, 20)).toEqual({ uids: [9, 4], more: false, total: 2 });
    h.t.assertDone();
  });

  it('waits for "+" before a synchronizing literal, and never sends it when the server refuses first', async () => {
    const h = await session([
      ...icloudExamine('a2', UV, 9),
      { c: 'a3 UID SEARCH CHARSET UTF-8 SUBJECT {7}' }, { s: '+ Ready for literal data' }, { c: 'Grüße UNSEEN' },
      { s: '* SEARCH 4' }, { s: 'a3 OK SEARCH completed' },
      { c: 'a4 UID SEARCH CHARSET UTF-8 TEXT {5}' }, { s: 'a4 NO [BADCHARSET (US-ASCII)] Charset not supported' },
      { c: 'a5 UID SEARCH ALL' }, { s: '* SEARCH' }, { s: 'a5 OK SEARCH completed' },
    ], { caps: 'IMAP4rev1 UIDPLUS' });
    await h.c.examine('INBOX');
    expect(await h.c.search({ subject: 'Grüße', unseen: true }, 20)).toEqual({ uids: [4], more: false, total: 1 });
    expect(await caught(h.c.search({ text: 'Café' }, 20))).toMatchObject({ code: 'unsupported', detail: { reason: 'search_criteria' } });
    expect(h.t.written()).not.toContain('Café');
    expect(await h.c.search({}, 20)).toEqual({ uids: [], more: false, total: 0 });
    h.t.assertDone();
  });

  it('uses non-synchronizing literals under LITERAL- only up to 4096 bytes', async () => {
    const big = enc.encode(`Subject: x\r\n\r\n${'y'.repeat(5_000)}\r\n`);
    const h = await session([
      ...icloudExamine('a2', UV, 9),
      { c: 'a3 UID SEARCH CHARSET UTF-8 SUBJECT {7+}' }, { c: 'Grüße' }, { s: '* SEARCH 4' }, { s: 'a3 OK SEARCH completed' },
      { c: `a4 APPEND Drafts (\\Seen \\Draft) {${big.byteLength}}` }, { s: '+ go ahead' }, { c: `${dec.decode(big)}\r\n` },
      { s: 'a4 OK [APPENDUID 5 6] APPEND completed' },
    ], { caps: 'IMAP4rev1 UIDPLUS LITERAL-' });
    await h.c.examine('INBOX');
    expect((await h.c.search({ subject: 'Grüße' }, 5)).uids).toEqual([4]);
    expect(await h.c.append('Drafts', big, ['\\Seen', '\\Draft'])).toEqual({ uidValidity: 5, uid: 6 });
    h.t.assertDone();
  });

  it('fails a search with malformed SEARCH data after reading through its completion (stays in sync)', async () => {
    const h = await session([
      ...icloudExamine('a2', UV, 9),
      { c: 'a3 UID SEARCH ALL' }, { s: '* SEARCH 1 2 garbage' }, { s: 'a3 OK SEARCH completed' },
      { c: 'a4 UID SEARCH ALL' }, { s: '* SEARCH 1' }, { s: 'a4 OK SEARCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(await caught(h.c.search({}, 20))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'malformed_search' } });
    expect(h.c.usable).toBe(true);
    expect((await h.c.search({}, 20)).uids).toEqual([1]);
    h.t.assertDone();
  });

  it('answers a cursor at UID 1 without any I/O and validates its arguments', async () => {
    const h = await session(icloudExamine('a2', UV, 9));
    await h.c.examine('INBOX');
    const before = h.t.written();
    expect(await h.c.search({ uidBelow: 1 }, 20)).toEqual({ uids: [], more: false, total: 0 });
    for (const limit of [0, -1, 1.5, 10_001]) expect(await caught(h.c.search({}, limit))).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.search({ uidBelow: 0 }, 20))).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.search({ from: 'x\r\nA9 LOGOUT' }, 20))).toMatchObject({ code: 'invalid_input', detail: { field: 'from' } });
    expect(h.t.written()).toBe(before);
    h.t.assertDone();
  });
});

describe('fetch', () => {
  const LISTING = 'UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)]';

  it('fetches listing data with literals split across reads, tolerating malformed FETCH responses', async () => {
    const msg1 = wire(
      '* 1 FETCH (UID 5 FLAGS (\\Seen \\Flagged) RFC822.SIZE 1234 INTERNALDATE "10-Nov-2026 12:00:01 +0000" '
      + 'BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)] ', { literal: HEADER_LUNCH },
      ' BODY[]<0> ', { literal: MESSAGE_LUNCH }, ')',
    );
    const msg2 = wire(
      '* 2 FETCH (UID 7 FLAGS () RFC822.SIZE abc INTERNALDATE " 9-Nov-2026 08:30:00 +0100" '
      + 'BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)] ', { literal: HEADER_INVOICE }, ' BODY[]<0> NIL)',
    );
    const h = await session([
      ...openInbox('a2', 'EXAMINE'),
      { c: `a3 UID FETCH 5,7,9,11 (${LISTING} BODY.PEEK[]<0.16384>)` },
      ...serverSteps(msg1, 7),
      { s: '* 3 FETCH (UID abc FLAGS (\\Seen))' },          // malformed UID: dropped
      { s: '* 4 FETCH (UID 11 FLAGS (\\Seen)' },            // unbalanced parentheses: dropped
      { s: '* 9 FETCH (FLAGS (\\Deleted))' },               // an unsolicited update without UID: ignored
      { s: '* 10 FETCH (UID 99 FLAGS (\\Seen))' },          // not requested: ignored
      ...serverSteps(msg2, 3),
      { s: 'a3 OK FETCH completed' },
    ]);
    await h.c.examine('INBOX');
    const out = await h.c.fetchSummaries([5, 7, 9, 11], { snippetBytes: LIMITS.snippetFetchBytes });
    expect(out.map((m) => m.uid)).toEqual([5, 7]);
    expect(out[0]).toMatchObject({ uid: 5, flags: ['\\Seen', '\\Flagged'], size: 1234, internalDate: '10-Nov-2026 12:00:01 +0000' });
    expect(dec.decode(out[0]!.header!)).toBe(HEADER_LUNCH);
    expect(dec.decode(out[0]!.snippet!)).toBe(MESSAGE_LUNCH);
    expect(out[1]).toMatchObject({ uid: 7, flags: [], size: null, internalDate: ' 9-Nov-2026 08:30:00 +0100', snippet: null });
    expect(dec.decode(out[1]!.header!)).toBe(HEADER_INVOICE);
    expect(toMailFlags(out[0]!.flags)).toEqual({ seen: true, flagged: true, answered: false, draft: false });
    expect(internalDateToIso(out[1]!.internalDate)).toBe('2026-11-09T07:30:00.000Z');
    expect(h.lines.some((l) => l.includes('"reason":"malformed_response"'))).toBe(true);
    expect(h.t.written()).not.toMatch(/BODY\[|BODYSTRUCTURE|RFC822\.TEXT/);
    h.t.assertDone();
  });

  it('fetches the full message with BODY.PEEK[], or the partial form for a large one', async () => {
    const h = await session([
      ...openInbox('a2', 'EXAMINE'),
      { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }, { s: '* 1 FETCH (UID 5 RFC822.SIZE 4194304)' }, { s: 'a3 OK FETCH completed' },
      { c: 'a4 UID FETCH 5 (UID BODY.PEEK[])' }, ...serverSteps(wire('* 1 FETCH (UID 5 BODY[] ', { literal: MESSAGE_LUNCH }, ')'), 5),
      { s: 'a4 OK FETCH completed' },
      { c: 'a5 UID FETCH 6 (UID RFC822.SIZE)' }, { s: '* 2 FETCH (UID 6 RFC822.SIZE 6000000)' }, { s: 'a5 OK FETCH completed' },
      { c: 'a6 UID FETCH 6 (UID BODY.PEEK[]<0.2097152>)' },
      ...serverSteps(wire('* 2 FETCH (UID 6 BODY[]<0> ', { literal: 'partial bytes, longer than asked' }, ')')),
      { s: 'a6 OK FETCH completed' },
      { c: 'a7 UID FETCH 8 (UID RFC822.SIZE)' }, { s: 'a7 OK FETCH completed' },
      { c: 'a8 UID FETCH 8 (UID BODY.PEEK[])' }, { s: '* 3 FETCH (UID 8 BODY[] {5)' }, { s: 'a8 OK FETCH completed' },
      { c: 'a9 UID FETCH 9 (UID BODY.PEEK[])' }, { s: '* 4 FETCH (UID 9 FLAGS (\\Seen))' }, { s: 'a9 OK FETCH completed' },
      { c: 'a10 UID FETCH 10 (UID RFC822.SIZE)' }, { s: '* 5 FETCH (UID 10 RFC822.SIZE NIL)' }, { s: 'a10 OK FETCH completed' },
      { c: 'a11 UID FETCH 11 (UID RFC822.SIZE)' }, { s: '* 6 FETCH (UID 11 RFC822.SIZE 5' }, { s: 'a11 OK FETCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(await h.c.fetchSize(5)).toBe(LIMITS.fullParseMaxBytes);
    expect(dec.decode((await h.c.fetchBody(5))!)).toBe(MESSAGE_LUNCH);
    expect(await h.c.fetchSize(6)).toBe(6_000_000);
    expect(dec.decode((await h.c.fetchBody(6, { partialBytes: LIMITS.partialFetchBytes }))!)).toBe('partial bytes, longer than asked');
    expect(await h.c.fetchSize(8)).toBeNull();
    expect(await caught(h.c.fetchBody(8))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'malformed_fetch' } });
    expect(await caught(h.c.fetchBody(9))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'malformed_fetch' } });
    expect(await caught(h.c.fetchSize(10))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'malformed_fetch' } });
    // Only a malformed answer: reported as such, not as a missing message.
    expect(await caught(h.c.fetchSize(11))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'malformed_fetch' } });
    expect(h.c.usable).toBe(true);
    h.t.assertDone();
  });

  it('truncates a partial body the server over-delivers', async () => {
    const h = await session([
      ...openInbox('a2', 'EXAMINE'),
      { c: 'a3 UID FETCH 6 (UID BODY.PEEK[]<0.4>)' }, ...serverSteps(wire('* 2 FETCH (UID 6 BODY[]<0> ', { literal: 'abcdefgh' }, ')')),
      { s: 'a3 OK FETCH completed' },
    ]);
    await h.c.examine('INBOX');
    expect(dec.decode((await h.c.fetchBody(6, { partialBytes: 4 }))!)).toBe('abcd');
    h.t.assertDone();
  });

  it('treats an untagged BYE mid-command as upstream_unavailable and abandons the connection', async () => {
    const h = await session([
      ...openInbox('a2', 'EXAMINE'), { c: 'a3 UID FETCH 5 (UID BODY.PEEK[])' }, { s: '* BYE Server shutting down' }, { close: true },
    ]);
    await h.c.examine('INBOX');
    expect(await caught(h.c.fetchBody(5))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'bye' } });
    expect(h.c.usable).toBe(false);
    expect(await caught(h.c.fetchBody(5))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'connection_broken' } });
    await h.c.logout();
    await h.c.close();
    expect(h.t.clientClosed).toBe(true);
    h.t.assertDone();
  });
});

describe('move (SEC-21) and append', () => {
  it('uses UID MOVE when advertised, mapping new UIDs from COPYUID', async () => {
    const h = await session([
      ...openInbox('a2'),
      { c: 'a3 UID MOVE 5,7 "Deleted Messages"' },
      { s: '* OK [COPYUID 99 5,7 100:101] Moved' }, { s: '* 2 EXPUNGE' }, { s: '* 1 EXPUNGE' }, { s: 'a3 OK Move completed' },
    ], { caps: `${ICLOUD_CAPS} MOVE` });
    await h.c.select('INBOX');
    expect(await h.c.move([7, 5], 'Deleted Messages')).toEqual({ method: 'move', uidValidity: 99, newUids: new Map([[5, 100], [7, 101]]) });
    expect(h.t.written()).not.toMatch(/COPY|STORE|EXPUNGE/);
    h.t.assertDone();
  });

  it('without MOVE but with UIDPLUS: COPY, then \\Deleted and UID EXPUNGE on exactly the copied UIDs', async () => {
    const h = await session([
      ...openInbox('a2'),
      { c: 'a3 UID COPY 5,7 Archive' }, { s: 'a3 OK [COPYUID 99 5,7 100:101] Copy completed' },
      { c: 'a4 UID STORE 5,7 +FLAGS.SILENT (\\Deleted)' }, { s: 'a4 OK Store completed' },
      { c: 'a5 UID EXPUNGE 5,7' }, { s: '* 2 EXPUNGE' }, { s: '* 1 EXPUNGE' }, { s: 'a5 OK Expunge completed' },
      { c: 'a6 UID COPY 5,7 Archive' }, { s: 'a6 OK [COPYUID 99 7 102] Copy completed' },
      { c: 'a7 UID STORE 7 +FLAGS.SILENT (\\Deleted)' }, { s: 'a7 OK Store completed' },
      { c: 'a8 UID EXPUNGE 7' }, { s: 'a8 OK Expunge completed' },
      { c: 'a9 UID COPY 12 Archive' }, { s: 'a9 OK Copy completed' },
      { c: 'a10 UID STORE 12 +FLAGS.SILENT (\\Deleted)' }, { s: 'a10 OK Store completed' },
      { c: 'a11 UID EXPUNGE 12' }, { s: 'a11 OK Expunge completed' },
    ]);
    await h.c.select('INBOX');
    expect(await h.c.move([5, 7], 'Archive')).toEqual({ method: 'copy', uidValidity: 99, newUids: new Map([[5, 100], [7, 101]]) });
    expect(await h.c.move([7, 5], 'Archive')).toEqual({ method: 'copy', uidValidity: 99, newUids: new Map([[7, 102]]) });
    expect(await h.c.move([12], 'Archive')).toEqual({ method: 'copy', uidValidity: null, newUids: new Map() });
    const removals = h.t.written().split('\r\n').filter((l) => l.includes('EXPUNGE'));
    expect(removals).toEqual(['a5 UID EXPUNGE 5,7', 'a8 UID EXPUNGE 7', 'a11 UID EXPUNGE 12']);
    h.t.assertDone();
  });

  it('without MOVE or UIDPLUS: unsupported{move_unavailable} and nothing is sent', async () => {
    const h = await session(openInbox('a2'), { caps: 'IMAP4rev1 LITERAL+' });
    await h.c.select('INBOX');
    const before = h.t.written();
    expect(await caught(h.c.move([5], 'Archive'))).toMatchObject({ code: 'unsupported', detail: { reason: 'move_unavailable' } });
    expect(h.t.written()).toBe(before);
    h.t.assertDone();
  });

  it('never removes anything when the copy is refused or the move cannot complete', async () => {
    const refused = await session([...openInbox('a2'), { c: 'a3 UID COPY 5 Gone' }, { s: 'a3 NO [TRYCREATE] No such mailbox' }]);
    await refused.c.select('INBOX');
    expect(await caught(refused.c.move([5], 'Gone'))).toMatchObject({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(refused.t.written()).not.toMatch(/STORE|EXPUNGE/);
    refused.t.assertDone();

    const storeFails = await session([
      ...openInbox('a2'),
      { c: 'a3 UID COPY 5 Archive' }, { s: 'a3 OK [COPYUID 99 5 100] Copy completed' },
      { c: 'a4 UID STORE 5 +FLAGS.SILENT (\\Deleted)' }, { s: 'a4 NO [CANNOT] Not permitted' },
    ]);
    await storeFails.c.select('INBOX');
    expect(await caught(storeFails.c.move([5], 'Archive'))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'move_incomplete' } });
    expect(storeFails.t.written()).not.toMatch(/EXPUNGE/);
    storeFails.t.assertDone();

    const lost = await session([...openInbox('a2'), { c: 'a3 UID COPY 5 Archive' }, { close: true }]);
    await lost.c.select('INBOX');
    expect(await caught(lost.c.move([5], 'Archive'))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost' } });
    expect(lost.t.written()).not.toMatch(/STORE|EXPUNGE/);
    lost.t.assertDone();

    const bye = await session([...openInbox('a2'), { c: 'a3 UID MOVE 5 Archive' }, { s: '* BYE Server shutting down' }, { close: true }],
      { caps: `${ICLOUD_CAPS} MOVE` });
    await bye.c.select('INBOX');
    expect(await caught(bye.c.move([5], 'Archive'))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost' } });
    bye.t.assertDone();
  });

  it('APPENDs with {n+} under LITERAL+ and returns APPENDUID', async () => {
    const msg = enc.encode(MESSAGE_LUNCH);
    const h = await session([
      { c: `a2 APPEND "Sent Messages" (\\Seen) {${msg.byteLength}+}` }, { c: `${MESSAGE_LUNCH}\r\n` },
      { s: 'a2 OK [APPENDUID 1700000002 42] APPEND completed' },
    ]);
    expect(await h.c.append('Sent Messages', msg, ['\\Seen'])).toEqual({ uidValidity: 1_700_000_002, uid: 42 });
    h.t.assertDone();
  });

  it('APPENDs with a synchronizing literal; a refusal before "+" never sends the message; a lost reply → outcome_unknown', async () => {
    const msg = enc.encode(MESSAGE_LUNCH);
    const h = await session([
      { c: `a2 APPEND Drafts (\\Seen \\Draft) {${msg.byteLength}}` }, { s: '+ Ready for literal data' }, { c: `${MESSAGE_LUNCH}\r\n` },
      { s: 'a2 OK APPEND completed' },
      { c: `a3 APPEND Gone (\\Seen) {${msg.byteLength}}` }, { s: 'a3 NO [TRYCREATE] Mailbox does not exist' },
      { c: `a4 APPEND Drafts (\\Seen \\Draft) {${msg.byteLength}}` }, { s: '+ Ready for literal data' }, { c: `${MESSAGE_LUNCH}\r\n` },
      { close: true },
    ], { caps: 'IMAP4rev1 UIDPLUS' });
    expect(await h.c.append('Drafts', msg, ['\\Seen', '\\Draft'])).toBeNull();
    expect(await caught(h.c.append('Gone', msg, ['\\Seen']))).toMatchObject({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(h.t.written().split('Shall we meet').length - 1).toBe(1);   // the refused APPEND never sent its message
    expect(await caught(h.c.append('Drafts', msg, ['\\Seen', '\\Draft']))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost' } });
    h.t.assertDone();
  });

  it('refuses an APPEND larger than the literal cap before sending anything', async () => {
    const h = await session([], { maxLiteralBytes: 16 });
    expect(await caught(h.c.append('Drafts', enc.encode('x'.repeat(17)), ['\\Seen']))).toMatchObject({
      code: 'too_large', detail: { reason: 'message_too_large' },
    });
    expect(h.t.written()).not.toContain('APPEND');
    h.t.assertDone();
  });
});

describe('robustness', () => {
  it('times out a command the server never answers and abandons the connection', async () => {
    const h = await session([...openInbox('a2', 'EXAMINE'), { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }], { commandTimeoutMs: 100 });
    await h.c.examine('INBOX');
    const started = Date.now();
    expect(await caught(h.c.fetchSize(5))).toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'timeout' } });
    expect(Date.now() - started).toBeLessThan(1_500);
    expect(h.c.usable).toBe(false);
    h.t.assertDone();
  });

  it('a timed-out write is outcome_unknown', async () => {
    const h = await session([...openInbox('a2'), { c: 'a3 UID STORE 5 +FLAGS.SILENT (\\Seen)' }], { commandTimeoutMs: 100 });
    await h.c.select('INBOX');
    expect(await caught(h.c.storeFlags([5], '+', ['\\Seen']))).toMatchObject({ code: 'outcome_unknown', detail: { reason: 'connection_lost' } });
    h.t.assertDone();
  });

  it.each([
    ['an unexpected continuation', 'upstream_unavailable', 'unexpected_continuation', [{ s: '+ More please' }]],
    ['a completion with a foreign tag', 'upstream_unavailable', 'unexpected_tag', [{ s: 'a9 OK stray completion' }]],
    ['a malformed completion', 'upstream_unavailable', 'malformed_response', [{ s: 'a3 PERHAPS' }]],
    ['a malformed response and then silence', 'upstream_unavailable', 'timeout', [{ s: '* 1 FETCH (UID 5 BODY[] {99999})' }]],
    ['a literal over the cap', 'too_large', 'literal_too_large', [{ s: '* 1 FETCH (UID 5 BODY[] {5000}' }]],
    ['a line over 64 KiB', 'too_large', 'line_too_long', [{ s: `* 1 FETCH (UID 5 FLAGS (${'x'.repeat(70_000)}))` }]],
    ['EOF inside a literal', 'upstream_unavailable', 'eof', [{ s: '* 1 FETCH (UID 5 BODY[] {10}' }, { s: '01234' }, { close: true }]],
  ] as [string, string, string, ScriptStep[]][])('%s → %s{%s}, connection abandoned', async (_label, code, reason, steps) => {
    const h = await session([...openInbox('a2', 'EXAMINE'), { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }, ...steps],
      { maxLiteralBytes: 1_000, commandTimeoutMs: 300 });
    await h.c.examine('INBOX');
    expect(await caught(h.c.fetchSize(5))).toMatchObject({ code, detail: { reason } });
    expect(h.c.usable).toBe(false);
    h.t.assertDone();
  });

  it('bounds the bytes one command may consume (a flood of untagged responses)', async () => {
    const flood = Array.from({ length: 200 }, (): ScriptStep => ({ s: `* OK ${'z'.repeat(100)}` }));
    const h = await session([...openInbox('a2', 'EXAMINE'), { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }, ...flood], { maxCommandBytes: 10_000 });
    await h.c.examine('INBOX');
    expect(await caught(h.c.fetchSize(5))).toMatchObject({ code: 'too_large', detail: { reason: 'response_too_large' } });
    expect(h.c.usable).toBe(false);
  });

  it('runs one command at a time', async () => {
    const h = await session([
      ...openInbox('a2', 'EXAMINE'),
      { c: 'a3 UID FETCH 5 (UID RFC822.SIZE)' }, { s: '* 1 FETCH (UID 5 RFC822.SIZE 10)' }, { s: 'a3 OK FETCH completed' },
    ]);
    await h.c.examine('INBOX');
    const first = h.c.fetchSize(5);
    expect(await caught(h.c.fetchSize(6))).toMatchObject({ code: 'internal' });
    expect(await first).toBe(10);
    h.t.assertDone();
  });

  it('logs out best-effort and closes', async () => {
    const h = await session([{ c: 'a2 LOGOUT' }, { s: '* BYE iCloud IMAP logging out' }, { s: 'a2 OK LOGOUT completed' }]);
    await h.c.logout();
    await h.c.close();
    await h.c.logout();
    await h.c.close();
    expect(h.c.usable).toBe(false);
    expect(h.t.clientClosed).toBe(true);
    expect(await caught(h.c.list())).toMatchObject({ code: 'internal' });
    h.t.assertDone();
    const abrupt = await session([{ c: 'a2 LOGOUT' }, { s: '* BYE bye' }, { close: true }]);
    await abrupt.c.logout();
    abrupt.t.assertDone();
  });

  it('refuses commands in the wrong state', async () => {
    const h = setup([{ s: ICLOUD_GREETING }]);
    expect(await caught(h.c.list())).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.login(ICLOUD_USER, PW))).toMatchObject({ code: 'internal' });
    await h.c.greeting();
    expect(await caught(h.c.greeting())).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.examine('INBOX'))).toMatchObject({ code: 'internal' });
    expect(await caught(h.c.login(ICLOUD_USER, 'pw\u0000x'))).toMatchObject({ code: 'internal' });
    expect(h.t.written()).toBe('');
    expect(() => new ImapClient(new ScriptedTransport([]), { ...BASE, commandTimeoutMs: 0 })).toThrow(BridgeError);
  });
});

describe('helpers', () => {
  it('toMailFlags', () => {
    expect(toMailFlags(['\\SEEN', '\\Answered', '\\draft', '$Junk'])).toEqual({ seen: true, flagged: false, answered: true, draft: true });
    expect(toMailFlags(null)).toEqual({ seen: false, flagged: false, answered: false, draft: false });
  });

  it.each([
    ['17-Jul-1996 02:44:25 -0700', '1996-07-17T09:44:25.000Z'],
    [' 1-Feb-2026 00:00:00 +0100', '2026-01-31T23:00:00.000Z'],
    ['29-Feb-2024 12:00:00 +0000', '2024-02-29T12:00:00.000Z'],
    ['29-Feb-2026 12:00:00 +0000', null],
    ['17-Jxx-1996 02:44:25 -0700', null],
    ['17-Jul-1996 25:44:25 -0700', null],
    ['1996-07-17T02:44:25Z', null],
  ])('internalDateToIso(%j) = %j', (s, iso) => {
    expect(internalDateToIso(s)).toBe(iso);
  });

  it('expandUidSet', () => {
    expect(expandUidSet('4,6:8')).toEqual([4, 6, 7, 8]);
    expect(expandUidSet('8:6')).toEqual([6, 7, 8]);
    for (const bad of ['', '1:*', '0', '1,,2', 'a', '4294967296', '1:20000', null]) expect(expandUidSet(bad)).toBeNull();
  });

  it('decodeMailboxName keeps only canonical, control-free names that fit an id', () => {
    expect(decodeMailboxName('Inbox')).toBe('INBOX');
    expect(decodeMailboxName('&AMQ-rger')).toBe('Ärger');
    expect(decodeMailboxName('&AMQ-&APw-')).toBeNull();
    expect(decodeMailboxName('a&AA0ACg-b')).toBeNull();
    expect(decodeMailboxName('x'.repeat(525))).toBe('x'.repeat(525));
    expect(decodeMailboxName('x'.repeat(526))).toBeNull();
    expect(decodeMailboxName('')).toBeNull();
  });

  it('every name it exposes fits a MessageId, a mail cursor and a command (no internal error downstream)', () => {
    const backslash = String.fromCharCode(92);
    const longest = [
      '日'.repeat(175),               // 3-byte characters
      `${'💌'.repeat(131)}x`,          // surrogate pairs
      '"'.repeat(525),                 // doubled by JSON escaping
      backslash.repeat(525),           // doubled by JSON escaping
      '&é'.repeat(175),                // the longest modified UTF-7 form (1,225 chars)
    ];
    const q = '0123456789abcdef';
    for (const name of longest) {
      expect(enc.encode(name).byteLength).toBe(525);
      const wireName = utf7Encode(name);
      expect(decodeMailboxName(wireName)).toBe(name);
      expect(() => mailbox(name)).not.toThrow();
      expect(decodeMessageId(encodeMessageId(name, 4_294_967_295, 4_294_967_295)).mailbox).toBe(name);
      const cursor = encodeCursor({ k: 'mail', q, f: name, uv: 4_294_967_295, u: 4_294_967_295 });
      expect(decodeCursor(cursor, 'mail', q).f).toBe(name);
      // One more byte and the name is never exposed (LIST skips it; resolveFolder then says not_found).
      expect(decodeMailboxName(utf7Encode(`${name}x`))).toBeNull();
    }
    expect(utf7Encode('&é'.repeat(175)).length).toBe(1_225);
  });
});
