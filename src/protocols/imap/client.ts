// Minimal IMAP client over the injected ByteTransport (DESIGN §9.1). Strictly sequential: one command at a time.
// The session layer (src/gateway/sessions/imap.ts) opens the transport, runs greeting() → login() → work → logout() → close(),
// and turns login() outcomes into circuit-breaker signals (see isImapAuthFailure).
//
// Safety properties (SEC-21, SEC-25, §9.1, §9.9):
//  - never sends ENABLE, ID, IDLE, ESEARCH/PARTIAL, CLOSE, LOGIN, BODYSTRUCTURE or a non-PEEK fetch;
//  - reads use EXAMINE and never issue a state-changing command; STORE, COPY, MOVE and removal require a mailbox this
//    client opened with SELECT (iCloud answers EXAMINE with READ-WRITE, so the server's mode is never trusted);
//  - messages are removed only by the MOVE fallback (UIDPLUS without MOVE): the uid expunge of exactly the UIDs that
//    were just copied and flagged \Deleted;
//  - credentials are written to the transport only (SASL PLAIN, base64) and never logged or placed in an error;
//  - every read has a deadline and size caps; any protocol or I/O failure leaves the client unusable ("broken");
//  - a failure after a state-changing command was completely sent → outcome_unknown (writes are never retried here);
//  - a UIDVALIDITY that differs from the selected mailbox's → stale_id (reads) / outcome_unknown (writes);
//  - session kind (SEC-100, GATEWAY-P4b plan §4(c)): every client is created for a 'read' or a 'write' session (a
//    required option). In a read session every state-changing command (anything `exec` runs with `write: true`: STORE,
//    COPY, MOVE, the uid expunge, APPEND) and SELECT are refused with internal{read_session} before anything is
//    rendered or written; EXAMINE, SEARCH, FETCH, STATUS, LIST and CAPABILITY are unaffected. A write session behaves
//    exactly as before.
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import type { Logger } from '../../core/log';
import type { MailFlags } from '../../core/services';
import { StreamReader, StreamWriter, type ByteTransport } from '../../core/transport';
import {
  buildAppend, buildAuthenticatePlain, buildCapability, buildExamine, buildList, buildLogout, buildSelect, buildStatus,
  buildUidCopy, buildUidExpunge, buildUidFetchBody, buildUidFetchSize, buildUidFetchSummaries, buildUidMove,
  buildUidSearch, buildUidStoreDeleted, buildUidStoreFlags, isUid, MAX_MAILBOX_WIRE_CHARS, plainInitialResponse,
  renderCommand, type AppendFlag, type Command, type SearchCriteria, type StoreFlag,
} from './commands';
import { isInbox, MAX_FOLDERS, sameFolder, type FolderEntry } from './folders';
import {
  fetchItems, MAX_TOP_K, readResponse, tokenCount, tokenText, tokenUint32, TopK, type ImapResponse, type Token,
} from './parser';
import { decode as utf7Decode, encode as utf7Encode } from './utf7';

export type { AppendFlag, SearchCriteria, StoreFlag } from './commands';
export type { FolderEntry } from './folders';

/** What a session may do: 'read' never sends a state-changing command or SELECT (SEC-100). */
export type ImapClientKind = 'read' | 'write';

export interface ImapClientOptions {
  /** Required: the session kind, fixed for the client's lifetime. */
  kind: ImapClientKind;
  /** Deadline of each command, from its start (LIMITS.imapCommandMs). */
  commandTimeoutMs: number;
  /** Largest literal accepted from the server (LIMITS.imapMaxLiteralBytes); also the largest APPEND. */
  maxLiteralBytes: number;
  /** Line cap for `* SEARCH` data while a UID SEARCH is outstanding (LIMITS.imapSearchMaxLineBytes). */
  searchMaxLineBytes: number;
  /** Optional: diagnostics as `upstream` events with reason codes only (never content). */
  log?: Logger;
  /** Optional: the caller's overall deadline (epoch ms); each command ends at the earlier of the two deadlines. */
  deadlineAt?: number;
  /** Optional: once aborted, no further command starts. */
  signal?: AbortSignal;
  /** Optional: most bytes read for one command across all its responses (default MAX_COMMAND_BYTES). */
  maxCommandBytes?: number;
}

/** The DESIGN §6.10 limits as constructor options: `new ImapClient(t, { ...IMAP_DEFAULTS, log, deadlineAt })`. */
export const IMAP_DEFAULTS: Readonly<Pick<ImapClientOptions, 'commandTimeoutMs' | 'maxLiteralBytes' | 'searchMaxLineBytes'>> = Object.freeze({
  commandTimeoutMs: LIMITS.imapCommandMs,
  maxLiteralBytes: LIMITS.imapMaxLiteralBytes,
  searchMaxLineBytes: LIMITS.imapSearchMaxLineBytes,
});

export interface SelectedMailbox {
  /** The decoded mailbox name ('INBOX' for any spelling of it). */
  readonly name: string;
  /** How this client opened it; only 'select' permits state-changing commands. */
  readonly mode: 'examine' | 'select';
  readonly uidValidity: number;
  readonly exists: number | null;
}

export interface MailboxStatus { readonly messages: number | null; readonly unseen: number | null; readonly uidValidity: number | null }

export interface SearchResult {
  /** At most `limit` UIDs, highest (newest) first. */
  readonly uids: number[];
  /** True when more than `limit` messages matched (the next page is UIDs below the last one returned). */
  readonly more: boolean;
  /** How many numbers the server reported. */
  readonly total: number;
}

export interface MessageSummary {
  readonly uid: number;
  /** FLAGS as received (e.g. '\\Seen'), or null when absent. */
  readonly flags: readonly string[] | null;
  /** RFC822.SIZE, or null when absent or malformed. */
  readonly size: number | null;
  /** INTERNALDATE as received (see internalDateToIso), or null. */
  readonly internalDate: string | null;
  /** The BODY[HEADER.FIELDS (…)] bytes, or null. */
  readonly header: Uint8Array | null;
  /** The first `snippetBytes` of the raw message, when requested and returned. */
  readonly snippet: Uint8Array | null;
}

export interface MoveResult {
  /** 'move' = UID MOVE; 'copy' = the UIDPLUS fallback (copy, flag \Deleted, uid expunge of exactly those UIDs). */
  readonly method: 'move' | 'copy';
  /** The destination UIDVALIDITY from [COPYUID …], or null. */
  readonly uidValidity: number | null;
  /** Source UID → destination UID, from [COPYUID …] (empty when absent). */
  readonly newUids: ReadonlyMap<number, number>;
}

export interface AppendResult { readonly uidValidity: number; readonly uid: number }

/** Most bytes read for one command, across all its responses (memory and CPU bound against a misbehaving server). */
export const MAX_COMMAND_BYTES = 32 * 1024 * 1024;
const LOGOUT_TIMEOUT_MS = 5_000;
const MAX_SEARCH_LIMIT = MAX_TOP_K - 1;
/** A MessageId carries b64url(mailbox) in ≤ 700 chars, i.e. ≤ 525 UTF-8 bytes. */
const MAX_NAME_UTF8_BYTES = 525;
const MAX_FLAGS = 64;
const MAX_FLAG_CHARS = 128;
const MAX_CAPABILITIES = 1_000;
/** RFC 5530 codes that mean "try later", not "wrong credentials". */
const THROTTLE_CODES: ReadonlySet<string> = new Set(['LIMIT', 'INUSE']);
const UNAVAILABLE_CODES: ReadonlySet<string> = new Set(['UNAVAILABLE', 'SERVERBUG']);
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;
const encoder = new TextEncoder();

type Phase = 'new' | 'greeted' | 'authenticated' | 'logout';
type Rejectable = 'list' | 'status' | 'select' | 'fetch' | 'store' | 'copy' | 'move' | 'append';

interface ExecOptions {
  /** State-changing command: a failure once it was completely sent → outcome_unknown. */
  write?: boolean;
  /** Receives every untagged response, including malformed ones (`malformed: true`). */
  onUntagged?: (r: ImapResponse) => void;
  /** An outstanding UID SEARCH: its top-K sink. */
  search?: TopK;
  /** LOGOUT: an untagged BYE is expected. */
  logout?: boolean;
  timeoutMs?: number;
}

interface CommandCtx { bytes: number; malformed: number; malformedSearch: boolean; uidValidityChanged: boolean }

const internal = (): BridgeError => new BridgeError('internal');
const readSession = (): BridgeError => new BridgeError('internal', { reason: 'read_session' });
const malformedFetch = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'malformed_fetch' });

function utf8Length(s: string): number {
  return encoder.encode(s).byteLength;
}

/**
 * A LIST/STATUS mailbox name as received → its decoded name, or null when it cannot be used safely: malformed or
 * non-canonical modified UTF-7, control characters, or too long for a MessageId. Any spelling of INBOX → 'INBOX'.
 * Every name returned therefore fits encodeMessageId and a mail cursor's `f`, and `mailbox()` accepts it.
 */
export function decodeMailboxName(raw: string): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_MAILBOX_WIRE_CHARS) return null;
  if (isInbox(raw)) return 'INBOX';
  let name: string;
  try {
    name = utf7Decode(raw);
    if (utf7Encode(name) !== raw) return null;
  } catch {
    return null;
  }
  if (name.length === 0 || CONTROL_RE.test(name) || utf8Length(name) > MAX_NAME_UTF8_BYTES) return null;
  return name;
}

/** Expands a UID set such as `4,6:8` (≤ 10,000 UIDs, each 1 … 2^32-1), ascending within each range; else null. */
export function expandUidSet(s: string | null): number[] | null {
  if (s === null || !/^\d{1,10}(?::\d{1,10})?(?:,\d{1,10}(?::\d{1,10})?)*$/.test(s)) return null;
  const out: number[] = [];
  for (const part of s.split(',')) {
    const [a, b] = part.split(':');
    const x = Number(a);
    const y = b === undefined ? x : Number(b);
    if (!isUid(x) || !isUid(y)) return null;
    const lo = Math.min(x, y);
    const hi = Math.max(x, y);
    if (out.length + (hi - lo + 1) > 10_000) return null;
    for (let u = lo; u <= hi; u++) out.push(u);
  }
  return out;
}

interface CopyUid { uidValidity: number; source: number[] | null; mapping: Map<number, number> }

function parseCopyUid(args: readonly Token[]): CopyUid | null {
  const uidValidity = tokenUint32(args[0]);
  if (uidValidity === null) return null;
  const source = expandUidSet(tokenText(args[1]));
  const dest = expandUidSet(tokenText(args[2]));
  const mapping = new Map<number, number>();
  if (source !== null && dest !== null && source.length === dest.length) source.forEach((u, i) => mapping.set(u, dest[i]!));
  return { uidValidity, source, mapping };
}

function moveResult(method: 'move' | 'copy', uids: readonly number[], copy: CopyUid | null): MoveResult {
  const wanted = new Set(uids);
  const newUids = new Map<number, number>();
  if (copy !== null) for (const [from, to] of copy.mapping) if (wanted.has(from)) newUids.set(from, to);
  return { method, uidValidity: copy?.uidValidity ?? null, newUids };
}

function listEntry(data: readonly Token[]): FolderEntry | null {
  const [flagsTok, delimTok, nameTok] = data;
  if (flagsTok === undefined || flagsTok.type !== 'list' || delimTok === undefined || nameTok === undefined) return null;
  const flags: string[] = [];
  for (const f of flagsTok.items) {
    if (f.type !== 'atom') return null;
    if (f.value.length <= MAX_FLAG_CHARS && !CONTROL_RE.test(f.value) && flags.length < MAX_FLAGS) flags.push(f.value);
  }
  let delimiter: string | null = null;
  if (delimTok.type === 'string' || delimTok.type === 'atom') {
    const d = tokenText(delimTok);
    delimiter = d !== null && d.length === 1 && !CONTROL_RE.test(d) ? d : null;
  } else if (delimTok.type !== 'nil') {
    return null;
  }
  if (nameTok.type === 'list' || nameTok.type === 'nil') return null;
  const raw = tokenText(nameTok);
  const name = raw === null ? null : decodeMailboxName(raw);
  return name === null ? null : { name, delimiter, flags };
}

function statusData(data: readonly Token[], wanted: string): MailboxStatus | null {
  const [nameTok, listTok] = data;
  const raw = tokenText(nameTok);
  const name = raw === null ? null : decodeMailboxName(raw);
  if (name === null || !sameFolder(name, wanted) || listTok === undefined || listTok.type !== 'list') return null;
  let messages: number | null = null;
  let unseen: number | null = null;
  let uidValidity: number | null = null;
  const items = listTok.items;
  for (let i = 0; i + 1 < items.length; i += 2) {
    const k = items[i];
    const key = k !== undefined && k.type === 'atom' ? k.value.toUpperCase() : '';
    if (key === 'MESSAGES') messages = tokenCount(items[i + 1]);
    else if (key === 'UNSEEN') unseen = tokenCount(items[i + 1]);
    else if (key === 'UIDVALIDITY') uidValidity = tokenUint32(items[i + 1]);
  }
  return { messages, unseen, uidValidity };
}

function flagList(t: Token | undefined): string[] | null {
  if (t === undefined || t.type !== 'list') return null;
  const out: string[] = [];
  for (const f of t.items) {
    if (f.type === 'atom' && f.value.length <= MAX_FLAG_CHARS && out.length < MAX_FLAGS) out.push(f.value);
  }
  return out;
}

function stringBytes(t: Token | undefined): Uint8Array | null {
  return t !== undefined && t.type === 'string' ? t.value : null;
}

function stringText(t: Token | undefined): string | null {
  return t !== undefined && t.type === 'string' ? tokenText(t) : null;
}

function summary(uid: number, items: ReadonlyMap<string, Token>, snippetBytes: number | undefined): MessageSummary {
  const snippet = stringBytes(items.get('BODY[]'));
  return {
    uid,
    flags: flagList(items.get('FLAGS')),
    size: tokenCount(items.get('RFC822.SIZE')),
    internalDate: stringText(items.get('INTERNALDATE')),
    header: stringBytes(items.get('BODY[HEADER]')),
    snippet: snippet !== null && snippetBytes !== undefined && snippet.byteLength > snippetBytes ? snippet.slice(0, snippetBytes) : snippet,
  };
}

/**
 * The circuit-breaker signal of a `login()` outcome: true exactly when the server rejected the credentials
 * (`upstream_auth_failed` → noteAppleAuth('imap','failed')). A resolved login() → 'ok'. Every other error
 * (throttling `rate_limited`, `upstream_unavailable`, `unsupported`, `internal`) carries no signal.
 */
export function isImapAuthFailure(e: unknown): boolean {
  return e instanceof BridgeError && e.code === 'upstream_auth_failed';
}

/** FLAGS → MailFlags (system flags compared case-insensitively). */
export function toMailFlags(flags: readonly string[] | null): MailFlags {
  const set = new Set((flags ?? []).map((f) => f.toLowerCase()));
  return { seen: set.has('\\seen'), flagged: set.has('\\flagged'), answered: set.has('\\answered'), draft: set.has('\\draft') };
}

const MONTHS: Readonly<Record<string, number>> = {
  jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
};

/** INTERNALDATE ('17-Jul-1996 02:44:25 -0700', day possibly space-padded) → ISO 8601 UTC, or null when invalid. */
export function internalDateToIso(s: string | null): string | null {
  if (typeof s !== 'string') return null;
  const m = /^ ?(\d{1,2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(s);
  if (m === null) return null;
  const day = Number(m[1]);
  const month = MONTHS[(m[2] ?? '').toLowerCase()];
  const year = Number(m[3]);
  const [h, mi, sec, zh, zm] = [Number(m[4]), Number(m[5]), Number(m[6]), Number(m[8]), Number(m[9])];
  if (month === undefined || year < 1900 || h > 23 || mi > 59 || sec > 60 || zh > 23 || zm > 59) return null;
  const d = new Date(Date.UTC(2000, month, day, h, mi, Math.min(sec, 59)));
  d.setUTCFullYear(year);
  if (d.getUTCMonth() !== month || d.getUTCDate() !== day) return null;
  const offsetMs = (zh * 60 + zm) * 60_000 * (m[7] === '-' ? -1 : 1);
  return new Date(d.getTime() - offsetMs).toISOString();
}

export class ImapClient {
  private readonly reader: StreamReader;
  private readonly writer: StreamWriter;
  private readonly o: ImapClientOptions;
  /** The session kind (constructor option), fixed for the client's lifetime. */
  readonly kind: ImapClientKind;
  private caps = new Set<string>();
  private capsKnown = false;
  private phase: Phase = 'new';
  private sel: { info: SelectedMailbox; stale: boolean } | null = null;
  private tagSeq = 0;
  private busy = false;
  private broken = false;
  private closed = false;

  constructor(private readonly t: ByteTransport, o: ImapClientOptions) {
    const positive = (n: unknown): boolean => typeof n === 'number' && Number.isFinite(n) && n > 0;
    const posInt = (n: unknown): boolean => typeof n === 'number' && Number.isInteger(n) && n > 0;
    if (typeof o !== 'object' || o === null || !positive(o.commandTimeoutMs) || !posInt(o.maxLiteralBytes)
      || !posInt(o.searchMaxLineBytes) || (o.maxCommandBytes !== undefined && !posInt(o.maxCommandBytes))
      || (o.kind !== 'read' && o.kind !== 'write')) {
      throw internal();
    }
    this.kind = o.kind;
    Object.defineProperty(this, 'kind', { value: o.kind, writable: false, configurable: false, enumerable: true });   // frozen
    this.o = { ...o };
    this.reader = new StreamReader(t.readable, { maxLineBytes: LIMITS.imapMaxLineBytes });
    this.writer = new StreamWriter(t.writable);
  }

  /** Current capabilities, uppercased (the greeting's before login, the post-login set after). */
  get capabilities(): ReadonlySet<string> {
    return new Set(this.caps);
  }

  hasCapability(name: string): boolean {
    return this.caps.has(name.toUpperCase());
  }

  get selected(): SelectedMailbox | null {
    return this.sel?.info ?? null;
  }

  /** False after a protocol/I/O failure, logout() or close(): open a new session. */
  get usable(): boolean {
    return !this.broken && !this.closed && this.phase !== 'logout';
  }

  // ----- Connection -----

  /**
   * Reads the server greeting. `* OK` continues (capabilities from its [CAPABILITY …] code when present);
   * `* BYE` → upstream_unavailable{reason:'greeting_bye'}; `* PREAUTH` (never expected; fail closed) →
   * {reason:'greeting_preauth'}; EOF/timeout before it → {reason:'no_greeting'} (safe to retry on a new connection);
   * anything else → {reason:'greeting_invalid'}.
   */
  async greeting(): Promise<void> {
    if (this.phase !== 'new') throw internal();
    this.assertReady();
    this.busy = true;
    let r: ImapResponse;
    try {
      ({ response: r } = await readResponse(this.reader, {
        deadlineAt: this.commandDeadline(), maxLineBytes: LIMITS.imapMaxLineBytes,
        maxLiteralBytes: this.o.maxLiteralBytes, maxResponseBytes: LIMITS.imapMaxResponseBytes,
      }));
    } catch (e) {
      this.broken = true;
      const reason = e instanceof BridgeError && e.code === 'upstream_unavailable'
        && ['eof', 'timeout', 'read_error'].includes(e.detail.reason ?? '') ? 'no_greeting' : 'greeting_invalid';
      this.note(reason);
      throw new BridgeError('upstream_unavailable', { reason });
    } finally {
      this.busy = false;
    }
    if (r.tag === '*' && r.kind === 'OK' && r.malformed !== true) {
      if (r.code?.name === 'CAPABILITY') this.setCaps(r.code.args);
      this.phase = 'greeted';
      return;
    }
    this.broken = true;
    const reason = r.tag === '*' && r.kind === 'BYE' ? 'greeting_bye'
      : r.tag === '*' && r.kind === 'PREAUTH' ? 'greeting_preauth' : 'greeting_invalid';
    this.note(reason);
    throw new BridgeError('upstream_unavailable', { reason });
  }

  /** CAPABILITY: replaces the known capability set. */
  async capability(): Promise<ReadonlySet<string>> {
    if (this.phase === 'new') throw internal();
    const got: { tokens: readonly Token[] | null } = { tokens: null };
    const r = await this.exec(buildCapability(), {
      onUntagged: (u) => { if (u.kind === 'CAPABILITY' && u.malformed !== true) got.tokens = u.data; },
    });
    if (r.kind !== 'OK') throw new BridgeError('upstream_unavailable', { reason: 'capability_rejected' });
    const tokens = got.tokens ?? (r.code?.name === 'CAPABILITY' ? r.code.args : null);
    if (tokens === null) throw new BridgeError('upstream_unavailable', { reason: 'capability_missing' });
    this.setCaps(tokens);
    return this.capabilities;
  }

  /**
   * AUTHENTICATE PLAIN: with SASL-IR the credentials ride on the command line, else they follow the '+'.
   * Capabilities come from the greeting (else a CAPABILITY command first); without AUTH=PLAIN nothing is sent
   * (unsupported{reason:'auth_plain_missing'}). Afterwards the post-login capabilities come from the OK's
   * [CAPABILITY …] code, else a fresh CAPABILITY.
   * Outcomes — tagged OK: resolves (circuit 'ok'); tagged NO to the credentials: upstream_auth_failed (circuit
   * 'failed'), except NO with [LIMIT]/[INUSE] → rate_limited{reason:'login_throttled'} and [UNAVAILABLE]/[SERVERBUG]
   * → upstream_unavailable{reason:'login_unavailable'} (no circuit signal); a NO before the credentials were sent
   * (no SASL-IR) or BAD → upstream_unavailable{reason:'login_rejected'}; an unexpected challenge is cancelled →
   * upstream_unavailable{reason:'auth_protocol'}. No error carries any part of the credentials.
   */
  async login(user: string, password: string): Promise<void> {
    if (this.phase !== 'greeted') throw internal();
    if (!this.capsKnown) await this.capability();
    if (!this.caps.has('AUTH=PLAIN')) throw new BridgeError('unsupported', { reason: 'auth_plain_missing' });
    const { r, credentialsSent } = await this.authenticate(plainInitialResponse(user, password), this.caps.has('SASL-IR'));
    if (r.kind === 'OK') {
      this.phase = 'authenticated';
      this.caps = new Set();
      this.capsKnown = false;
      if (r.code?.name === 'CAPABILITY' && r.code.args.length > 0) this.setCaps(r.code.args);
      else await this.capability();
      return;
    }
    const code = r.code?.name;
    if (r.kind === 'NO' && code !== undefined && THROTTLE_CODES.has(code)) {
      throw new BridgeError('rate_limited', { reason: 'login_throttled' });
    }
    if (r.kind === 'NO' && code !== undefined && UNAVAILABLE_CODES.has(code)) {
      throw new BridgeError('upstream_unavailable', { reason: 'login_unavailable' });
    }
    // Only a refusal of credentials the server actually received counts against the circuit breaker.
    if (r.kind === 'NO' && credentialsSent) throw new BridgeError('upstream_auth_failed');
    throw new BridgeError('upstream_unavailable', { reason: 'login_rejected' });
  }

  /** LOGOUT, best effort (never throws), then the client is unusable. Call close() afterwards. */
  async logout(): Promise<void> {
    if (this.closed || this.broken || this.busy || this.phase === 'new' || this.phase === 'logout') return;
    try {
      await this.exec(buildLogout(), { logout: true, timeoutMs: Math.min(this.o.commandTimeoutMs, LOGOUT_TIMEOUT_MS) });
    } catch {
      // Best effort.
    }
    this.phase = 'logout';
  }

  /** Closes the transport (idempotent, never throws). */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.t.close();
    } catch {
      // Already closed.
    }
  }

  // ----- Mailboxes -----

  /**
   * `LIST "" "*"` (with RETURN (SPECIAL-USE) when advertised). Names are decoded from modified UTF-7; entries whose
   * names are malformed, non-canonical, contain controls or are too long for ids are skipped (logged as a count).
   * More than MAX_FOLDERS → too_large{reason:'too_many_folders'}.
   */
  async list(): Promise<FolderEntry[]> {
    this.requireAuth();
    const entries: FolderEntry[] = [];
    const seen = new Set<string>();
    const acc = { skipped: 0, overflow: false };
    const r = await this.exec(buildList(this.caps.has('SPECIAL-USE')), {
      onUntagged: (u) => {
        if (u.kind !== 'LIST' || u.malformed === true) return;
        const e = listEntry(u.data);
        if (e === null) {
          acc.skipped++;
          return;
        }
        if (seen.has(e.name)) return;
        if (entries.length >= MAX_FOLDERS) {
          acc.overflow = true;
          return;
        }
        seen.add(e.name);
        entries.push(e);
      },
    });
    if (acc.skipped > 0) this.note('mailbox_name_skipped', acc.skipped);
    if (r.kind !== 'OK') throw this.rejected(r, 'list');
    if (acc.overflow) throw new BridgeError('too_large', { reason: 'too_many_folders' });
    return entries;
  }

  /** `STATUS <mbox> (MESSAGES UNSEEN UIDVALIDITY)`; fields the server omits are null. NO → not_found{reason:'mailbox'}. */
  async status(mailbox: string): Promise<MailboxStatus> {
    this.requireAuth();
    const command = buildStatus(mailbox);
    const got: { s: MailboxStatus | null } = { s: null };
    const r = await this.exec(command, {
      onUntagged: (u) => {
        if (u.kind !== 'STATUS' || u.malformed === true) return;
        const s = statusData(u.data, mailbox);
        if (s !== null) got.s = s;
      },
    });
    if (r.kind !== 'OK') throw this.rejected(r, 'status');
    return got.s ?? { messages: null, unseen: null, uidValidity: null };
  }

  /** EXAMINE, for reads. `expectUidValidity` (from an id or cursor) that differs → stale_id. */
  async examine(mailbox: string, o: { expectUidValidity?: number } = {}): Promise<SelectedMailbox> {
    return this.open(mailbox, 'examine', o.expectUidValidity);
  }

  /** SELECT, for writes (the only mode that permits storeFlags/move). `expectUidValidity` that differs → stale_id. */
  async select(mailbox: string, o: { expectUidValidity?: number } = {}): Promise<SelectedMailbox> {
    this.requireWriteSession();   // a read session never SELECTs (nothing is sent)
    return this.open(mailbox, 'select', o.expectUidValidity);
  }

  // ----- Reads (selected mailbox, either mode) -----

  /**
   * UID SEARCH, keeping only the `limit` + 1 highest UIDs while the response streams in (a bounded heap; the SEARCH
   * line may reach searchMaxLineBytes, beyond → too_large{reason:'search_result'}). Tagged NO/BAD →
   * unsupported{reason:'search_criteria'}. `uidBelow: 1` matches nothing and sends nothing.
   */
  async search(criteria: SearchCriteria, limit: number): Promise<SearchResult> {
    this.requireSelected();
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_SEARCH_LIMIT) throw internal();
    if (criteria?.uidBelow !== undefined) {
      if (!isUid(criteria.uidBelow)) throw internal();
      if (criteria.uidBelow === 1) return { uids: [], more: false, total: 0 };
    }
    const command = buildUidSearch(criteria);
    const top = new TopK(limit + 1);
    const r = await this.exec(command, { search: top });
    if (r.kind !== 'OK') throw new BridgeError('unsupported', { reason: 'search_criteria' });
    const all = top.descending();
    return { uids: all.slice(0, limit), more: all.length > limit, total: top.seen };
  }

  /**
   * The listing FETCH: UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (…)], plus BODY.PEEK[]<0.n> when
   * `snippetBytes` is given. Results follow the order of `uids`; a message the server did not return, or whose FETCH
   * response was malformed, is omitted.
   */
  async fetchSummaries(uids: readonly number[], o: { snippetBytes?: number } = {}): Promise<MessageSummary[]> {
    this.requireSelected();
    if (uids.length === 0) return [];
    const got = await this.fetchInto(buildUidFetchSummaries(uids, o.snippetBytes), uids);
    const out: MessageSummary[] = [];
    const done = new Set<number>();
    for (const uid of uids) {
      if (done.has(uid)) continue;
      done.add(uid);
      const items = got.items.get(uid);
      if (items !== undefined) out.push(summary(uid, items, o.snippetBytes));
    }
    return out;
  }

  /** RFC822.SIZE of one message; null when it does not exist. A malformed answer → upstream_unavailable{reason:'malformed_fetch'}. */
  async fetchSize(uid: number): Promise<number | null> {
    this.requireSelected();
    const got = await this.fetchInto(buildUidFetchSize(uid), [uid]);
    const items = got.items.get(uid);
    if (items === undefined) {
      if (got.malformed > 0) throw malformedFetch();
      return null;
    }
    const size = tokenCount(items.get('RFC822.SIZE'));
    if (size === null) throw malformedFetch();
    return size;
  }

  /**
   * The raw message with BODY.PEEK[] (never sets \Seen), or its first `partialBytes` with BODY.PEEK[]<0.n>.
   * Null when the message does not exist; a malformed answer → upstream_unavailable{reason:'malformed_fetch'}.
   */
  async fetchBody(uid: number, o: { partialBytes?: number } = {}): Promise<Uint8Array | null> {
    this.requireSelected();
    const got = await this.fetchInto(buildUidFetchBody(uid, o.partialBytes), [uid]);
    const items = got.items.get(uid);
    if (items === undefined) {
      if (got.malformed > 0) throw malformedFetch();
      return null;
    }
    const body = items.get('BODY[]');
    if (body === undefined) throw malformedFetch();
    if (body.type === 'nil') return new Uint8Array(0);
    if (body.type !== 'string') throw malformedFetch();
    return o.partialBytes !== undefined && body.value.byteLength > o.partialBytes ? body.value.slice(0, o.partialBytes) : body.value;
  }

  // ----- Writes (a mailbox this client SELECTed; never after EXAMINE) -----

  /** `UID STORE <set> +FLAGS.SILENT (…)` / `-FLAGS.SILENT (…)` for \Seen and \Flagged. */
  async storeFlags(uids: readonly number[], op: '+' | '-', flags: readonly StoreFlag[]): Promise<void> {
    this.requireWritable();
    const r = await this.exec(buildUidStoreFlags(uids, op, flags), { write: true });
    if (r.kind !== 'OK') throw this.rejected(r, 'store');
  }

  /**
   * Moves messages. With MOVE: `UID MOVE`. Else with UIDPLUS: `UID COPY`, then `UID STORE +FLAGS.SILENT (\Deleted)`
   * and the uid expunge, both on exactly the copied UIDs (those listed in [COPYUID …], else the requested ones, which
   * the successful copy covered). Else unsupported{reason:'move_unavailable'} with nothing sent. A refused MOVE or
   * COPY changes nothing (not_found / upstream_unavailable); any failure after the copy → outcome_unknown.
   */
  async move(uids: readonly number[], dest: string): Promise<MoveResult> {
    this.requireWritable();
    if (this.caps.has('MOVE')) {
      const command = buildUidMove(uids, dest);
      const got: { copy: CopyUid | null } = { copy: null };
      const r = await this.exec(command, {
        write: true,
        onUntagged: (u) => {
          if (u.malformed !== true && u.kind === 'OK' && u.code?.name === 'COPYUID') got.copy = parseCopyUid(u.code.args);
        },
      });
      if (r.kind !== 'OK') throw this.rejected(r, 'move');
      const copy = got.copy ?? (r.code?.name === 'COPYUID' ? parseCopyUid(r.code.args) : null);
      return moveResult('move', uids, copy);
    }
    if (!this.caps.has('UIDPLUS')) throw new BridgeError('unsupported', { reason: 'move_unavailable' });
    const rc = await this.exec(buildUidCopy(uids, dest), { write: true });
    if (rc.kind !== 'OK') throw this.rejected(rc, 'copy');
    const copy = rc.code?.name === 'COPYUID' ? parseCopyUid(rc.code.args) : null;
    const requested = [...new Set(uids)];
    const source = copy === null || copy.source === null ? null : new Set(copy.source);
    const copied = source === null ? requested : requested.filter((u) => source.has(u));
    if (copied.length > 0) {
      try {
        const rs = await this.exec(buildUidStoreDeleted(copied), { write: true });
        if (rs.kind !== 'OK') throw new BridgeError('outcome_unknown', { reason: 'move_incomplete' });
        const rx = await this.exec(buildUidExpunge(copied), { write: true });
        if (rx.kind !== 'OK') throw new BridgeError('outcome_unknown', { reason: 'move_incomplete' });
      } catch (e) {
        throw e instanceof BridgeError && e.code === 'outcome_unknown' ? e : new BridgeError('outcome_unknown', { reason: 'move_incomplete' });
      }
    }
    return moveResult('copy', uids, copy);
  }

  /**
   * `APPEND <mbox> (<flags>) {n}` (`{n+}` with LITERAL+, else waits for '+'). Needs no selected mailbox.
   * Returns [APPENDUID uv uid] when present, else null. Larger than maxLiteralBytes → too_large.
   */
  async append(mailbox: string, message: Uint8Array, flags: readonly AppendFlag[]): Promise<AppendResult | null> {
    this.requireAuth();
    if (!(message instanceof Uint8Array)) throw internal();
    if (message.byteLength > this.o.maxLiteralBytes) throw new BridgeError('too_large', { reason: 'message_too_large' });
    const r = await this.exec(buildAppend(mailbox, flags, message), { write: true });
    if (r.kind !== 'OK') throw this.rejected(r, 'append');
    if (r.code?.name !== 'APPENDUID') return null;
    const uidValidity = tokenUint32(r.code.args[0]);
    const uid = tokenUint32(r.code.args[1]);
    return uidValidity !== null && uid !== null ? { uidValidity, uid } : null;
  }

  // ----- Internals -----

  private setCaps(tokens: readonly Token[]): void {
    const caps = new Set<string>();
    for (const t of tokens) {
      const s = t.type === 'atom' ? t.value : t.type === 'number' ? t.raw : null;
      if (s !== null && s.length <= 128 && caps.size < MAX_CAPABILITIES) caps.add(s.toUpperCase());
    }
    this.caps = caps;
    this.capsKnown = true;
  }

  private note(reason: string, count?: number): void {
    this.o.log?.warn('upstream', count === undefined ? { upstream: 'imap', reason } : { upstream: 'imap', reason, count });
  }

  private requireAuth(): void {
    if (this.phase !== 'authenticated') throw internal();
  }

  private requireSelected(): SelectedMailbox {
    this.requireAuth();
    if (this.sel === null) throw internal();
    if (this.sel.stale) throw new BridgeError('stale_id');
    return this.sel.info;
  }

  /** SEC-100: a read session refuses every state-changing command and SELECT, before anything is sent. */
  private requireWriteSession(): void {
    if (this.kind !== 'write') throw readSession();
  }

  /** EXAMINE is never trusted to be read-only, so it never permits a write either: writes need SELECT. */
  private requireWritable(): void {
    this.requireWriteSession();
    if (this.requireSelected().mode !== 'select') throw internal();
  }

  private assertReady(): void {
    if (this.busy || this.closed || this.phase === 'logout') throw internal();
    if (this.broken) throw new BridgeError('upstream_unavailable', { reason: 'connection_broken' });
    if (this.o.signal?.aborted === true || (this.o.deadlineAt !== undefined && Date.now() >= this.o.deadlineAt)) {
      throw new BridgeError('upstream_unavailable', { reason: 'deadline' });
    }
  }

  private commandDeadline(timeoutMs: number = this.o.commandTimeoutMs): number {
    return Math.min(Date.now() + timeoutMs, this.o.deadlineAt ?? Number.POSITIVE_INFINITY);
  }

  /** Non-synchronizing literals: LITERAL+ always, LITERAL- up to 4096 bytes (RFC 7888). */
  private nonSync(n: number): boolean {
    return this.caps.has('LITERAL+') || (this.caps.has('LITERAL-') && n <= 4096);
  }

  private async next(deadlineAt: number, o: ExecOptions, ctx: CommandCtx): Promise<ImapResponse> {
    const { response, bytes } = await readResponse(this.reader, {
      deadlineAt,
      maxLineBytes: LIMITS.imapMaxLineBytes,
      maxLiteralBytes: this.o.maxLiteralBytes,
      maxResponseBytes: LIMITS.imapMaxResponseBytes,
      ...(o.search !== undefined ? { search: { sink: o.search, maxLineBytes: this.o.searchMaxLineBytes } } : {}),
    });
    ctx.bytes += bytes;
    if (ctx.bytes > (this.o.maxCommandBytes ?? MAX_COMMAND_BYTES)) throw new BridgeError('too_large', { reason: 'response_too_large' });
    return response;
  }

  /** Handles one response that is not this command's tagged completion. */
  private dispatch(r: ImapResponse, o: ExecOptions, ctx: CommandCtx): void {
    if (r.tag === '+') throw new BridgeError('upstream_unavailable', { reason: 'unexpected_continuation' });
    if (r.tag !== '*') throw new BridgeError('upstream_unavailable', { reason: 'unexpected_tag' });
    if (r.malformed === true) {
      if (r.kind === 'SEARCH') ctx.malformedSearch = true;
      else ctx.malformed++;
    } else if (r.kind === 'BYE') {
      if (o.logout === true) return;
      throw new BridgeError('upstream_unavailable', { reason: 'bye' });
    } else if (this.sel !== null && r.kind === 'OK' && r.code?.name === 'UIDVALIDITY'
      && tokenUint32(r.code.args[0]) !== this.sel.info.uidValidity) {
      ctx.uidValidityChanged = true;
    }
    o.onUntagged?.(r);
  }

  private async awaitContinuation(tag: string, deadlineAt: number, o: ExecOptions, ctx: CommandCtx): Promise<ImapResponse | null> {
    for (;;) {
      const r = await this.next(deadlineAt, o, ctx);
      if (r.tag === '+') return null;
      if (r.tag === tag) return r;   // refused before the literal was sent
      this.dispatch(r, o, ctx);
    }
  }

  /** Marks the client broken; a write that was completely sent becomes outcome_unknown. */
  private failed(e: unknown, unknownOutcome: boolean): BridgeError {
    this.broken = true;
    const err = e instanceof BridgeError ? e : new BridgeError('upstream_unavailable', { reason: 'io_error' });
    this.note(err.detail.reason ?? err.code);
    return unknownOutcome ? new BridgeError('outcome_unknown', { reason: 'connection_lost' }) : err;
  }

  /** Post-completion checks (the stream is in sync here, so these do not break the connection). */
  private finish(r: ImapResponse, o: ExecOptions, ctx: CommandCtx): ImapResponse {
    if (ctx.malformed > 0) this.note('malformed_response', ctx.malformed);
    if (this.sel !== null && r.code?.name === 'UIDVALIDITY' && tokenUint32(r.code.args[0]) !== this.sel.info.uidValidity) {
      ctx.uidValidityChanged = true;
    }
    if (ctx.uidValidityChanged && this.sel !== null) {
      this.sel.stale = true;
      this.note('uidvalidity_changed');
      throw o.write === true ? new BridgeError('outcome_unknown', { reason: 'uidvalidity_changed' }) : new BridgeError('stale_id');
    }
    if (ctx.malformedSearch) throw new BridgeError('upstream_unavailable', { reason: 'malformed_search' });
    return r;
  }

  /** Sends one tagged command (waiting for '+' before each synchronizing literal) and returns its completion. */
  private async exec(command: Command, o: ExecOptions = {}): Promise<ImapResponse> {
    if (o.write === true) this.requireWriteSession();   // the single write chokepoint: refused before any I/O
    this.assertReady();
    const tag = `a${this.tagSeq + 1}`;
    const segments = renderCommand(tag, command, (n) => this.nonSync(n));   // invalid input fails before any I/O
    this.tagSeq++;
    this.busy = true;
    const deadlineAt = this.commandDeadline(o.timeoutMs);
    const ctx: CommandCtx = { bytes: 0, malformed: 0, malformedSearch: false, uidValidityChanged: false };
    const progress = { sent: false };
    let tagged: ImapResponse;
    try {
      tagged = await this.transact(tag, segments, deadlineAt, o, ctx, progress);
    } catch (e) {
      throw this.failed(e, o.write === true && progress.sent);
    } finally {
      this.busy = false;
    }
    return this.finish(tagged, o, ctx);
  }

  private async transact(tag: string, segments: readonly Uint8Array[], deadlineAt: number, o: ExecOptions,
    ctx: CommandCtx, progress: { sent: boolean }): Promise<ImapResponse> {
    for (let i = 0; i < segments.length; i++) {
      if (i > 0) {
        const early = await this.awaitContinuation(tag, deadlineAt, o, ctx);
        if (early !== null) return early;
      }
      if (i === segments.length - 1) progress.sent = true;
      await this.writer.write(segments[i]!);
    }
    for (;;) {
      const r = await this.next(deadlineAt, o, ctx);
      if (r.tag === tag) return r;
      this.dispatch(r, o, ctx);
    }
  }

  /**
   * AUTHENTICATE PLAIN; the initial response is written to the transport and nowhere else. `credentialsSent` tells
   * whether the server received them before its completion (with SASL-IR always; else only after its '+').
   */
  private async authenticate(ir: string, saslIr: boolean): Promise<{ r: ImapResponse; credentialsSent: boolean }> {
    this.assertReady();
    const tag = `a${this.tagSeq + 1}`;
    const segments = renderCommand(tag, buildAuthenticatePlain(saslIr ? ir : null), () => false);
    this.tagSeq++;
    this.busy = true;
    const deadlineAt = this.commandDeadline();
    const ctx: CommandCtx = { bytes: 0, malformed: 0, malformedSearch: false, uidValidityChanged: false };
    const o: ExecOptions = {};
    let answered = saslIr;
    let cancelled = false;
    try {
      await this.writer.write(segments[0]!);
      for (;;) {
        const r = await this.next(deadlineAt, o, ctx);
        if (r.tag === tag) {
          if (cancelled) throw new BridgeError('upstream_unavailable', { reason: 'auth_protocol' });
          return { r, credentialsSent: answered };
        }
        if (r.tag === '+') {
          if (!answered) {
            answered = true;
            await this.writer.write(encoder.encode(`${ir}\r\n`));
          } else if (!cancelled) {
            cancelled = true;   // an unexpected challenge: cancel the exchange (RFC 3501 §6.2.2)
            await this.writer.write(encoder.encode('*\r\n'));
          } else {
            throw new BridgeError('upstream_unavailable', { reason: 'auth_protocol' });
          }
          continue;
        }
        this.dispatch(r, o, ctx);
      }
    } catch (e) {
      throw this.failed(e, false);
    } finally {
      this.busy = false;
    }
  }

  private async open(mailbox: string, mode: 'examine' | 'select', expectUidValidity?: number): Promise<SelectedMailbox> {
    this.requireAuth();
    if (expectUidValidity !== undefined && !isUid(expectUidValidity)) throw internal();
    const command = mode === 'select' ? buildSelect(mailbox) : buildExamine(mailbox);
    this.sel = null;   // SELECT/EXAMINE deselects first, even when it fails (RFC 3501)
    const got: { uidValidity: number | null; conflict: boolean; exists: number | null } = { uidValidity: null, conflict: false, exists: null };
    const r = await this.exec(command, {
      onUntagged: (u) => {
        if (u.malformed === true) return;
        if (u.kind === 'OK' && u.code?.name === 'UIDVALIDITY') {
          const v = tokenUint32(u.code.args[0]);
          if (got.uidValidity !== null && v !== got.uidValidity) got.conflict = true;
          got.uidValidity = v;
        } else if (u.kind === 'EXISTS' && u.num !== undefined) {
          got.exists = u.num;
        }
      },
    });
    if (r.kind !== 'OK') throw this.rejected(r, 'select');
    const uidValidity = got.uidValidity ?? (r.code?.name === 'UIDVALIDITY' ? tokenUint32(r.code.args[0]) : null);
    if (got.conflict || uidValidity === null) throw new BridgeError('upstream_unavailable', { reason: 'uidvalidity_missing' });
    const info: SelectedMailbox = Object.freeze({ name: isInbox(mailbox) ? 'INBOX' : mailbox, mode, uidValidity, exists: got.exists });   // frozen: callers hold the very record the client consults
    this.sel = { info, stale: false };
    if (expectUidValidity !== undefined && expectUidValidity !== uidValidity) {
      this.sel.stale = true;
      throw new BridgeError('stale_id');
    }
    return info;
  }

  private async fetchInto(command: Command, uids: readonly number[]): Promise<{ items: Map<number, Map<string, Token>>; malformed: number }> {
    const wanted = new Set(uids);
    const items = new Map<number, Map<string, Token>>();
    const acc = { malformed: 0 };
    const r = await this.exec(command, {
      onUntagged: (u) => {
        if (u.malformed === true) {
          acc.malformed++;
          return;
        }
        if (u.kind !== 'FETCH') return;
        const map = fetchItems(u.data);
        if (map === null) {
          acc.malformed++;
          return;
        }
        const uidTok = map.get('UID');
        if (uidTok === undefined) return;   // an unsolicited flag update without UID
        const uid = tokenUint32(uidTok);
        if (uid === null) {
          acc.malformed++;
          return;
        }
        if (!wanted.has(uid)) return;
        const prev = items.get(uid);
        if (prev === undefined) items.set(uid, map);
        else for (const [k, v] of map) prev.set(k, v);
      },
    });
    if (r.kind !== 'OK') throw this.rejected(r, 'fetch');
    return { items, malformed: acc.malformed };
  }

  /** A tagged NO/BAD → a typed error (nothing was changed; the connection stays usable). */
  private rejected(r: ImapResponse, what: Rejectable): BridgeError {
    const code = r.code?.name;
    if (code === 'TRYCREATE' || code === 'NONEXISTENT') return new BridgeError('not_found', { reason: 'mailbox' });
    if (code !== undefined && (UNAVAILABLE_CODES.has(code) || THROTTLE_CODES.has(code))) {
      return new BridgeError('upstream_unavailable', { reason: `${what}_unavailable` });
    }
    if (r.kind === 'NO' && (what === 'select' || what === 'status')) return new BridgeError('not_found', { reason: 'mailbox' });
    return new BridgeError('upstream_unavailable', { reason: `${what}_rejected` });
  }
}
