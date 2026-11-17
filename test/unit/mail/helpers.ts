// Shared harness for the mail session and service suites (DESIGN §10.1). Every connection goes through the REAL egress
// (createTestDeps) with only the final socket replaced by a ScriptedConnector, so the pinned hosts/ports are exercised.
// Transcripts are iCloud-shaped (test/fixtures/mail/imap/icloud.ts): SASL-IR login, post-login capabilities with
// UIDPLUS + LITERAL+ and no MOVE, no SPECIAL-USE, EXAMINE answered READ-WRITE.
//
// Message bytes are deterministic: the service's Message-ID UUID is pinned with `pinUuid()` and the Date header comes
// from the harness FakeClock, so APPEND literals and SMTP DATA can be matched byte for byte (expected bytes are built
// with the real composeMessage from the same inputs).
import { expect, vi } from 'vitest';
import { toToolError, BridgeError } from '../../../src/core/errors';
import type { Env } from '../../../src/core/env';
import { LIMITS } from '../../../src/core/limits';
import { mailbox as wireMailbox, uidSet } from '../../../src/protocols/imap/commands';
import { encodeFolderCache, type FolderEntry } from '../../../src/protocols/imap/folders';
import { composeMessage, originalFromParsed, type ComposeInput, type ComposeResult, type OriginalMessage } from '../../../src/protocols/mime/compose';
import { parseMessage } from '../../../src/protocols/mime/parse';
import { dotStuff } from '../../../src/protocols/smtp/client';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ScriptedConnector, type ScriptStep } from '../../fakes/scripted-transport';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { ICLOUD_CAPS, ICLOUD_GREETING, ICLOUD_USER, plainIr } from '../../fixtures/mail/imap/icloud';
import { wire } from '../../fixtures/mail/imap/messages';
import { PLAIN_EHLO, QUIT, STARTTLS, tlsEhlo } from '../../fixtures/mail/smtp/transcripts';

export const PW = TEST_PASSWORD;
export const OWNER = 'owner@icloud.com';
export const FRIEND = 'friend@example.org';
export const UV = 1_700_000_001;
export const TRASH_UV = 1_700_000_099;
export const FIXED_UUID = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
export const FIXED_MESSAGE_ID = `<${FIXED_UUID}@icloud.com>`;
/** Post-login capabilities with MOVE (iCloud's set does not advertise it, U-3). */
export const MOVE_CAPS = `${ICLOUD_CAPS} MOVE`;
/** Neither MOVE nor UIDPLUS: moves are unsupported. */
export const BARE_CAPS = 'IMAP4rev1 SASL-IR LITERAL+';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function bytes(s: string | Uint8Array): Uint8Array {
  return typeof s === 'string' ? enc.encode(s) : s;
}

export function text(b: Uint8Array): string {
  return dec.decode(b);
}

// ---------------------------------------------------------------------------------------------
// Harness

export interface Harness extends TestDeps { connector: ScriptedConnector; clock: FakeClock }

export interface HarnessOptions {
  env?: Partial<Env>;
  budgetMs?: number;
  state?: FakeState;
  clock?: FakeClock;
  /** Prime the DO folder cache with the iCloud folder list (default true): no LIST in the transcript. */
  cachedFolders?: boolean;
}

/** createTestDeps around a ScriptedConnector (one script per connection, in connect order) and a FakeClock. */
export async function harness(scripts: (ScriptStep[] | { openError: true })[], o: HarnessOptions = {}): Promise<Harness> {
  const clock = o.clock ?? new FakeClock();
  const connector = new ScriptedConnector(scripts);
  const state = o.state ?? new FakeState({ now: clock.now });
  const t = createTestDeps({ connect: connector.connect, ...(o.env !== undefined ? { env: o.env } : {}), ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}), state, now: clock.now });
  if (o.cachedFolders !== false) await primeFolders(state);
  return { ...t, connector, clock };
}

/** Pins the Message-ID UUID the service draws (restore with vi.restoreAllMocks()). */
export function pinUuid(uuid: string = FIXED_UUID): void {
  vi.spyOn(crypto, 'randomUUID').mockReturnValue(uuid as ReturnType<Crypto['randomUUID']>);
}

const A_UMLAUT = String.fromCharCode(0xc4);

/** The folders of ICLOUD_LIST as the client decodes them. */
export const ICLOUD_FOLDERS: readonly FolderEntry[] = [
  { name: 'INBOX', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Sent Messages', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Drafts', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Deleted Messages', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Junk', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Archive', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Notes', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: 'Projects', delimiter: '/', flags: ['\\HasChildren'] },
  { name: 'Projects/2026', delimiter: '/', flags: ['\\HasNoChildren'] },
  { name: `${A_UMLAUT}rger`, delimiter: '/', flags: ['\\HasNoChildren'] },
];

export async function primeFolders(state: FakeState, entries: readonly FolderEntry[] = ICLOUD_FOLDERS): Promise<void> {
  const value = encodeFolderCache(entries);
  if (value === null) throw new Error('folder cache value too large');
  await state.cachePut('mail:folders', value, 600);
  state.calls.length = 0;   // priming is setup, not part of the behaviour under test
}

// ---------------------------------------------------------------------------------------------
// IMAP transcript pieces

/** Hands out a2, a3, … (a1 is the login). */
export class Tags {
  private n: number;
  constructor(start = 2) { this.n = start; }
  next(): string { return `a${this.n++}`; }
}

/** Greeting and a successful SASL-IR login as a1 with the exact credentials. */
export function imapLogin(caps: string = ICLOUD_CAPS, user: string = ICLOUD_USER, pw: string = PW): ScriptStep[] {
  return [
    { s: ICLOUD_GREETING },
    { c: `a1 AUTHENTICATE PLAIN ${plainIr(user, pw)}` },
    { s: `a1 OK [CAPABILITY ${caps}] Authentication successful` },
  ];
}

/** Greeting and a rejected login (the server received the credentials). */
export function imapLoginRejected(answer = 'a1 NO [AUTHENTICATIONFAILED] Authentication failed.'): ScriptStep[] {
  return [{ s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${plainIr(ICLOUD_USER, PW)}` }, { s: answer }];
}

export function list(tag: string, lines: readonly string[]): ScriptStep[] {
  return [{ c: `${tag} LIST "" "*"` }, ...lines.map((s) => ({ s })), { s: `${tag} OK LIST completed` }];
}

export function open(tag: string, mode: 'EXAMINE' | 'SELECT', name: string, uv: number = UV, exists = 10): ScriptStep[] {
  return [
    { c: `${tag} ${mode} ${wireMailbox(name)}` },
    { s: '* FLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen)' },
    { s: `* ${exists} EXISTS` },
    { s: '* 0 RECENT' },
    { s: `* OK [UIDVALIDITY ${uv}] UIDs valid.` },
    { s: `${tag} OK [READ-WRITE] ${mode} completed` },   // iCloud says READ-WRITE even to EXAMINE
  ];
}

export function status(tag: string, name: string, messages: number, unseen: number): ScriptStep[] {
  return [
    { c: `${tag} STATUS ${wireMailbox(name)} (MESSAGES UNSEEN UIDVALIDITY)` },
    { s: `* STATUS ${wireMailbox(name)} (MESSAGES ${messages} UNSEEN ${unseen} UIDVALIDITY ${UV})` },
    { s: `${tag} OK STATUS completed` },
  ];
}

export function search(tag: string, criteria: string, uids: readonly number[]): ScriptStep[] {
  return [
    { c: `${tag} UID SEARCH ${criteria}` },
    { s: uids.length > 0 ? `* SEARCH ${uids.join(' ')}` : '* SEARCH' },
    { s: `${tag} OK SEARCH completed` },
  ];
}

export interface StoredMessage { uid: number; raw: string | Uint8Array; flags?: string; internalDate?: string; size?: number }

const SUMMARY_FIELDS = 'FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE';
const LISTING = `UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (${SUMMARY_FIELDS})]`;
const WANTED_HEADERS = new Set(SUMMARY_FIELDS.toLowerCase().split(' '));

/** What BODY[HEADER.FIELDS (…)] returns: the wanted header fields (with continuation lines) and a blank line. */
export function headerFields(raw: Uint8Array): Uint8Array {
  let bin = '';
  for (const b of raw) bin += String.fromCharCode(b);
  const end = bin.indexOf('\r\n\r\n');
  const head = end < 0 ? bin : bin.slice(0, end);
  const fields: string[] = [];
  for (const line of head.split('\r\n')) {
    if (/^[ \t]/.test(line) && fields.length > 0) fields[fields.length - 1] += `\r\n${line}`;
    else fields.push(line);
  }
  const kept = fields.filter((f) => WANTED_HEADERS.has(f.slice(0, Math.max(0, f.indexOf(':'))).trim().toLowerCase()));
  const out = `${kept.map((f) => `${f}\r\n`).join('')}\r\n`;
  return Uint8Array.from(out, (c) => c.charCodeAt(0));
}

/** The listing FETCH (and its answer) for `msgs`; `requested` overrides the UIDs the client asks for. */
export function fetchSummaries(tag: string, msgs: readonly StoredMessage[], o: { snippet?: boolean; requested?: readonly number[] } = {}): ScriptStep[] {
  const uids = o.requested ?? msgs.map((m) => m.uid);
  const steps: ScriptStep[] = [{ c: `${tag} UID FETCH ${uidSet(uids)} (${LISTING}${o.snippet === true ? ` BODY.PEEK[]<0.${LIMITS.snippetFetchBytes}>` : ''})` }];
  msgs.forEach((m, i) => {
    const raw = bytes(m.raw);
    const pieces: (string | { literal: Uint8Array })[] = [
      `* ${i + 1} FETCH (UID ${m.uid} FLAGS (${m.flags ?? ''}) RFC822.SIZE ${m.size ?? raw.byteLength} `
        + `INTERNALDATE "${m.internalDate ?? '10-Nov-2026 12:00:00 +0000'}" BODY[HEADER.FIELDS (${SUMMARY_FIELDS})] `,
      { literal: headerFields(raw) },
    ];
    if (o.snippet === true) pieces.push(' BODY[]<0> ', { literal: raw.slice(0, LIMITS.snippetFetchBytes) });
    pieces.push(')');
    steps.push({ s: wire(...pieces) });
  });
  steps.push({ s: `${tag} OK FETCH completed` });
  return steps;
}

export function fetchSize(tag: string, uid: number, size: number | null): ScriptStep[] {
  return [
    { c: `${tag} UID FETCH ${uid} (UID RFC822.SIZE)` },
    ...(size === null ? [] : [{ s: `* 1 FETCH (UID ${uid} RFC822.SIZE ${size})` }]),
    { s: `${tag} OK FETCH completed` },
  ];
}

/** BODY.PEEK[] (or the partial form): the answer carries `raw` (cut to `partial` bytes). */
export function fetchBody(tag: string, uid: number, raw: string | Uint8Array, partial?: number): ScriptStep[] {
  const all = bytes(raw);
  const item = partial === undefined ? 'BODY.PEEK[]' : `BODY.PEEK[]<0.${partial}>`;
  const body = partial === undefined ? all : all.slice(0, partial);
  return [
    { c: `${tag} UID FETCH ${uid} (UID ${item})` },
    { s: wire(`* 1 FETCH (UID ${uid} ${partial === undefined ? 'BODY[]' : 'BODY[]<0>'} `, { literal: body }, ')') },
    { s: `${tag} OK FETCH completed` },
  ];
}

export function store(tag: string, uids: readonly number[], op: '+' | '-', flags: string): ScriptStep[] {
  return [{ c: `${tag} UID STORE ${uidSet(uids)} ${op}FLAGS.SILENT (${flags})` }, { s: `${tag} OK STORE completed` }];
}

/** UID MOVE (MOVE advertised), answered with COPYUID when `copyUid` is given. */
export function move(tag: string, uids: readonly number[], dest: string, copyUid?: { uv: number; dest: readonly number[] }): ScriptStep[] {
  return [
    { c: `${tag} UID MOVE ${uidSet(uids)} ${wireMailbox(dest)}` },
    ...(copyUid !== undefined ? [{ s: `* OK [COPYUID ${copyUid.uv} ${uidSet(uids)} ${copyUid.dest.join(',')}] Moved` }] : []),
    ...[...uids].reverse().map((_, i) => ({ s: `* ${uids.length - i} EXPUNGE` })),
    { s: `${tag} OK MOVE completed` },
  ];
}

/** The UIDPLUS fallback: UID COPY, \Deleted on exactly those UIDs, the uid expunge of exactly those UIDs. */
export function copyMove(tags: Tags, uids: readonly number[], dest: string, copyUid: { uv: number; dest: readonly number[] }): ScriptStep[] {
  const [c, s, x] = [tags.next(), tags.next(), tags.next()];
  return [
    { c: `${c} UID COPY ${uidSet(uids)} ${wireMailbox(dest)}` },
    { s: `${c} OK [COPYUID ${copyUid.uv} ${uidSet(uids)} ${copyUid.dest.join(',')}] COPY completed` },
    { c: `${s} UID STORE ${uidSet(uids)} +FLAGS.SILENT (\\Deleted)` }, { s: `${s} OK STORE completed` },
    { c: `${x} UID EXPUNGE ${uidSet(uids)}` }, { s: `${x} OK done` },
  ];
}

/** APPEND with a LITERAL+ literal (iCloud advertises LITERAL+); the message is matched byte for byte. */
export function append(tag: string, name: string, flags: string, message: Uint8Array, appendUid?: { uv: number; uid: number }): ScriptStep[] {
  return [
    { c: `${tag} APPEND ${wireMailbox(name)} (${flags}) {${message.byteLength}+}\r\n${text(message)}\r\n`, raw: true },
    { s: `${tag} OK ${appendUid !== undefined ? `[APPENDUID ${appendUid.uv} ${appendUid.uid}] ` : ''}APPEND completed` },
  ];
}

export function logout(tag: string): ScriptStep[] {
  return [{ c: `${tag} LOGOUT` }, { s: '* BYE Logging out' }, { s: `${tag} OK LOGOUT completed` }];
}

// ---------------------------------------------------------------------------------------------
// SMTP transcript pieces

/** AUTH PLAIN with exactly the mail credentials. */
export function smtpAuth(user = OWNER, pw = PW, reply = '235 2.7.0 Authentication successful'): ScriptStep[] {
  return [{ c: `AUTH PLAIN ${btoa(`\u0000${user}\u0000${pw}`)}` }, { s: reply }];
}

/** Greeting, EHLO, STARTTLS, EHLO over TLS, AUTH. */
export function smtpLogin(): ScriptStep[] {
  return [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(), ...smtpAuth()];
}

/** MAIL FROM, one RCPT TO per recipient (in order), DATA and the dot-stuffed message, then `final`. */
export function smtpTransaction(message: Uint8Array, rcpts: readonly string[], final = '250 2.0.0 OK queued'): ScriptStep[] {
  const data = dotStuff(message);
  const steps: ScriptStep[] = [{ c: `MAIL FROM:<${OWNER}> SIZE=${data.byteLength}` }, { s: '250 2.1.0 Sender OK' }];
  for (const r of rcpts) steps.push({ c: `RCPT TO:<${r}>` }, { s: '250 2.1.5 Recipient OK' });
  steps.push({ c: 'DATA' }, { s: '354 Start mail input; end with <CRLF>.<CRLF>' }, { c: text(data), raw: true }, { s: final });
  return steps;
}

/** A complete, successful submission. */
export function smtpSend(message: Uint8Array, rcpts: readonly string[]): ScriptStep[] {
  return [...smtpLogin(), ...smtpTransaction(message, rcpts), ...QUIT];
}

// ---------------------------------------------------------------------------------------------
// Expected messages

/** composeMessage as the service calls it (fixed sender, pinned UUID, the harness clock). */
export function expected(mode: 'send' | 'draft', clock: FakeClock, input: Partial<ComposeInput>): ComposeResult {
  return composeMessage({ mode, from: OWNER, to: [], subject: '', body: '', now: clock.now(), uuid: () => FIXED_UUID, ...input });
}

/** The OriginalMessage the service derives from a raw original. */
export async function originalOf(raw: string | Uint8Array): Promise<OriginalMessage> {
  const b = bytes(raw);
  return originalFromParsed(await parseMessage(b, { sizeBytes: b.byteLength, maxChars: LIMITS.composeBodyMax }));
}

/** The header lines of a composed message (unfolded), e.g. to assert there is no Bcc line. */
export function headerLines(message: Uint8Array | string): string[] {
  const s = typeof message === 'string' ? message : text(message);
  const head = s.slice(0, s.indexOf('\r\n\r\n'));
  return head.replace(/\r\n[ \t]/g, ' ').split('\r\n');
}

// ---------------------------------------------------------------------------------------------
// Assertions

export async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

/** SEC-31/33: the canary password (and its SASL forms) appears in no log line, result or error (incl. its payload). */
export function expectNoSecrets(h: { logs: string[] }, ...values: unknown[]): void {
  const forms = [PW, btoa(PW), plainIr(ICLOUD_USER, PW), btoa(`\u0000${OWNER}\u0000${PW}`)];
  const blobs = [h.logs.join('\n')];
  for (const v of values) {
    if (v instanceof Error) {
      blobs.push(JSON.stringify({ message: v.message, stack: v.stack, detail: (v as BridgeError).detail }), JSON.stringify(toToolError(v, 'cid')));
    } else {
      blobs.push(JSON.stringify(v) ?? '');
    }
  }
  for (const b of blobs) for (const f of forms) expect(b).not.toContain(f);
}

/** No connection of any kind was attempted. */
export function expectNoEgress(h: Harness): void {
  expect(h.egressCalls).toEqual([]);
  expect(h.connector.calls).toEqual([]);
}

/** Every connection went to a pinned target. */
export function expectPinned(h: Harness): void {
  for (const c of h.connector.calls) {
    expect([
      'imap.mail.me.com:993:on', 'smtp.mail.me.com:587:starttls',
    ]).toContain(`${c.hostname}:${c.port}:${c.secureTransport}`);
  }
}

/** No IMAP or SMTP lease is left behind. */
export function expectLeasesReleased(h: Harness): void {
  expect(h.state.leaseHolders('imap')).toEqual([]);
  expect(h.state.leaseHolders('smtp')).toEqual([]);
}

/** What the client wrote on connection `i`, decoded. */
export function written(h: Harness, i: number): string {
  const t = h.connector.transports[i];
  if (t === undefined) throw new Error(`no connection ${i}`);
  return t.written();
}

/** The tagged IMAP command lines the client wrote on connection `i` (without literals). */
export function imapCommands(h: Harness, i: number): string[] {
  return written(h, i).split('\r\n').filter((l) => /^a\d+ [A-Z]/.test(l));
}
