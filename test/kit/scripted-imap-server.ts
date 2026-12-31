// Test kit (GATEWAY-CONTRACTS C§15): an in-memory IMAP server over a mutable mail world. Test code.
//
// WHERE IT SITS. `server.connect` is a ConnectFn, the seam test/fakes/scripted-transport.ts's ScriptedConnector uses: it
// is handed to createTestDeps({ connect }), so every byte goes through the REAL egress (host and port pins), the REAL
// session layer (src/gateway/sessions/imap.ts: circuit, login quota, lease, login, folder memo and cache) and the REAL
// IMAP client (src/protocols/imap/client.ts: command building, literals, parsing, read-session refusals). Unlike the
// ScriptedTransport, which plays a fixed transcript, this server ANSWERS: it parses each command the client writes and
// replies from the world, so a connector can issue any sequence of commands and the test reads the world afterwards.
//
// It speaks exactly what the client sends: AUTHENTICATE PLAIN (SASL-IR), CAPABILITY, LIST "" "*" [RETURN (SPECIAL-USE)],
// STATUS, EXAMINE, SELECT, UID SEARCH, UID FETCH (listing, size, body, partial body), UID STORE, UID COPY, UID MOVE,
// UID EXPUNGE, APPEND (synchronizing and LITERAL+ literals) and LOGOUT, with iCloud's answers by default (greeting and
// capabilities from test/fixtures/mail/imap/icloud.ts: UIDPLUS and LITERAL+, no MOVE, no SPECIAL-USE; EXAMINE answered
// READ-WRITE). Anything else gets a tagged BAD.
//
// Behaviour switches (see MailConformanceWorld in src/categories/mail/conformance.ts): a mailbox that vanishes right after
// a LIST; a refused STATUS; any command refused with NO or BAD; the connection dropped at the n-th occurrence of a verb
// (EOF instead of an answer); COPY/MOVE without COPYUID or with entries left out; APPEND without APPENDUID; a listing
// FETCH without RFC822.SIZE; a slow command that advances the kit's clock before it answers.
//
// S5a: setGreeting, acceptOnly and the special-use attributes of a mailbox seed (\Sent … \All, \Flagged, \Important) make it
// an ordinary provider's server (PROVIDER_GREETING, PROVIDER_CAPABILITIES).
//
// Every command is recorded (verb, decoded mailbox, the rest of the line, connection number); AUTHENTICATE is recorded
// without its argument, so no credential is ever kept.
import type { ConnectFn } from '../../src/core/egress';
import type { ByteTransport } from '../../src/core/transport';
import type {
  MailWorldBoxSeed, MailWorldCommand, MailWorldMessage, MailWorldMessageSeed, MailWorldSeed,
} from '../../src/categories/mail/conformance';
import { expandUidSet } from '../../src/protocols/imap/client';
import { mailbox as wireMailbox, uidSet } from '../../src/protocols/imap/commands';
import { isInbox, sameFolder } from '../../src/protocols/imap/folders';
import { decode as utf7Decode } from '../../src/protocols/imap/utf7';
import { ICLOUD_CAPS, ICLOUD_GREETING } from '../fixtures/mail/imap/icloud';

const enc = new TextEncoder();
const dec = new TextDecoder();

/** iCloud's post-login capabilities as a list (no MOVE, no SPECIAL-USE). */
export const ICLOUD_CAPABILITIES: readonly string[] = Object.freeze(ICLOUD_CAPS.split(' '));
/** The INTERNALDATE given to a message whose seed names none, and to an APPEND. */
export const DEFAULT_INTERNAL_DATE = '10-Nov-2026 12:00:00 +0000';
const SUMMARY_FIELDS = new Set(['from', 'to', 'cc', 'subject', 'date', 'message-id', 'content-type']);

interface Msg { uid: number; flags: string[]; internalDate: string; raw: Uint8Array; size: number | null }
interface Box { name: string; delimiter: string | null; attributes: string[]; uidValidity: number; uidNext: number; listed: boolean; messages: Msg[] }

function concat(parts: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.byteLength;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

/** What BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)] returns: those fields and a blank line. */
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
  const kept = fields.filter((f) => SUMMARY_FIELDS.has(f.slice(0, Math.max(0, f.indexOf(':'))).trim().toLowerCase()));
  return Uint8Array.from(`${kept.map((f) => `${f}\r\n`).join('')}\r\n`, (c) => c.charCodeAt(0));
}

/** The unfolded value of header `name` (case-insensitive), decoded as UTF-8; '' when absent. */
function headerValue(raw: Uint8Array, name: string): string {
  const text = dec.decode(raw);
  const end = text.indexOf('\r\n\r\n');
  const head = (end < 0 ? text : text.slice(0, end)).replace(/\r\n[ \t]/g, ' ');
  const want = name.toLowerCase();
  const out: string[] = [];
  for (const line of head.split('\r\n')) {
    const i = line.indexOf(':');
    if (i > 0 && line.slice(0, i).trim().toLowerCase() === want) out.push(line.slice(i + 1).trim());
  }
  return out.join(' ');
}

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
/** 'dd-Mon-yyyy…' → yyyymmdd as a number (the date part of an INTERNALDATE or a search date). */
function dayNumber(s: string): number {
  const m = /^ ?(\d{1,2})-([A-Za-z]{3})-(\d{4})/.exec(s);
  if (m === null) return NaN;
  return Number(m[3]) * 10_000 + (MONTHS.indexOf(m[2]!.toLowerCase()) + 1) * 100 + Number(m[1]);
}

// ---------------------------------------------------------------------------------------------------------------------
// The argument reader: text parts of the command interleaved with literal payloads

class Args {
  private part = 0;
  private pos = 0;
  constructor(private readonly parts: readonly (string | Uint8Array)[]) {}

  private cur(): string | Uint8Array | undefined { return this.parts[this.part]; }

  skipSpace(): void {
    for (;;) {
      const c = this.cur();
      if (typeof c !== 'string') return;
      while (this.pos < c.length && c[this.pos] === ' ') this.pos++;
      if (this.pos < c.length) return;
      if (this.part >= this.parts.length - 1) return;
      this.part++;
      this.pos = 0;
    }
  }

  atEnd(): boolean {
    this.skipSpace();
    const c = this.cur();
    return c === undefined || (typeof c === 'string' && this.pos >= c.length && this.part === this.parts.length - 1);
  }

  /** An atom, a quoted string, or a literal (decoded as UTF-8). */
  astring(): string | null {
    this.skipSpace();
    const c = this.cur();
    if (c instanceof Uint8Array) {
      this.part++;
      this.pos = 0;
      return dec.decode(c);
    }
    if (c === undefined) return null;
    if (this.pos >= c.length) {
      const next = this.parts[this.part + 1];
      if (next instanceof Uint8Array) {
        this.part += 2;
        this.pos = 0;
        return dec.decode(next);
      }
      return null;
    }
    if (c[this.pos] === '"') {
      let out = '';
      let i = this.pos + 1;
      for (; i < c.length && c[i] !== '"'; i++) {
        if (c[i] === '\\') i++;
        out += c[i] ?? '';
      }
      this.pos = i + 1;
      return out;
    }
    let i = this.pos;
    while (i < c.length && c[i] !== ' ') i++;
    const out = c.slice(this.pos, i);
    this.pos = i;
    return out;
  }

  /** The literal payload that follows (APPEND), or null. */
  literal(): Uint8Array | null {
    this.skipSpace();
    const c = this.cur();
    if (c instanceof Uint8Array) {
      this.part++;
      return c;
    }
    const next = this.parts[this.part + 1];
    if (typeof c === 'string' && this.pos >= c.length && next instanceof Uint8Array) {
      this.part += 2;
      this.pos = 0;
      return next;
    }
    return null;
  }

  /** The rest of the current text part. */
  restOfText(): string {
    this.skipSpace();
    const c = this.cur();
    if (typeof c !== 'string') return '';
    const out = c.slice(this.pos);
    this.pos = c.length;
    return out;
  }

  /** Everything not yet read, literals shown as {n}. */
  describeRest(): string {
    const out: string[] = [];
    for (let i = this.part; i < this.parts.length; i++) {
      const p = this.parts[i]!;
      out.push(typeof p === 'string' ? (i === this.part ? p.slice(this.pos) : p) : `{${p.byteLength}}`);
    }
    return out.join('').trim();
  }
}

/** A mailbox argument: decoded from modified UTF-7; any spelling of INBOX → 'INBOX'. */
function decodeMailbox(wire: string | null): string | null {
  if (wire === null || wire.length === 0) return null;
  if (isInbox(wire)) return 'INBOX';
  try {
    return utf7Decode(wire);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The server

export interface ImapWorldHooks {
  /** Called with `ms` when a slow command arrives (the kit advances its clock). */
  advance?(ms: number): void;
  /** Every recorded command, as it arrives (the kit's timeline). */
  record?(c: MailWorldCommand): void;
}

/** The greeting of an ordinary IMAP server (S5a): the capabilities before the login, AUTH=PLAIN and SASL-IR among them. */
export const PROVIDER_GREETING = '* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ AUTH=PLAIN AUTH=LOGIN] ready.';
/** Its capabilities after the login: MOVE, UIDPLUS and SPECIAL-USE, which iCloud lacks but for UIDPLUS. */
export const PROVIDER_CAPABILITIES: readonly string[] = Object.freeze([
  'IMAP4rev1', 'SASL-IR', 'LITERAL+', 'UIDPLUS', 'MOVE', 'SPECIAL-USE', 'LIST-EXTENDED', 'CHILDREN', 'NAMESPACE', 'ENABLE', 'IDLE',
]);

export class ScriptedImapServer {
  private caps: string[] = [...ICLOUD_CAPABILITIES];
  private greetingLine: string = ICLOUD_GREETING;
  /** The one login the server accepts (S5a); null: every login, as before. */
  private accepted: { readonly user: string; readonly password: string } | null = null;
  /** The logins seen, in order: whether each was accepted, and the user name; never a password. */
  readonly logins: { readonly user: string; readonly ok: boolean }[] = [];
  private boxes: Box[] = [];
  private planted: string[] = [];
  private readonly received: MailWorldCommand[] = [];
  private readonly occurrences = new Map<string, number>();
  // switches
  private readonly vanishing = new Set<string>();
  private readonly failing: { verb: string; answer: 'no' | 'bad'; mailbox: string | null }[] = [];
  private readonly drops: { verb: string; occurrence: number }[] = [];
  private readonly slow = new Map<string, number>();
  private copyMode: 'full' | 'none' = 'full';
  private copyOmit = new Set<number>();
  private appendUidOn = true;
  private sizeInListing = true;
  /** Connections opened so far. */
  connections = 0;
  hooks: ImapWorldHooks = {};

  constructor(seed?: MailWorldSeed) {
    if (seed !== undefined) this.load(seed);
  }

  // ---- set-up ----

  load(seed: MailWorldSeed): void {
    this.caps = [...seed.capabilities];
    this.boxes = [];
    this.planted = [...seed.canaries];
    for (const b of seed.mailboxes) this.addMailbox(b);
  }

  setCapabilities(caps: readonly string[]): void { this.caps = [...caps]; }
  capabilities(): readonly string[] { return [...this.caps]; }
  /** S5a: the first line of every later connection. */
  setGreeting(line: string): void { this.greetingLine = line; }
  get greeting(): string { return this.greetingLine; }
  /** S5a: accept only this login; any other AUTHENTICATE PLAIN is refused as a wrong password. */
  acceptOnly(user: string, password: string): void { this.accepted = { user, password }; }
  /** Judges and records one initial response (base64 of NUL user NUL password). */
  judgeLogin(response: string): boolean {
    let parts: string[] = [];
    try {
      parts = dec.decode(Uint8Array.from(atob(response), (c) => c.charCodeAt(0))).split('\0');
    } catch {
      parts = [];
    }
    const user = parts[1] ?? '';
    const ok = this.accepted === null || (parts.length === 3 && user === this.accepted.user && parts[2] === this.accepted.password);
    this.logins.push({ user, ok });
    return ok;
  }
  canaries(): readonly string[] { return [...this.planted]; }
  plant(...canaries: string[]): void { this.planted.push(...canaries); }

  addMailbox(b: MailWorldBoxSeed): void {
    if (this.find(b.name) !== null) throw new Error(`ScriptedImapServer: mailbox ${JSON.stringify(b.name)} exists`);
    const box: Box = {
      name: isInbox(b.name) ? 'INBOX' : b.name, delimiter: b.delimiter, attributes: [...b.attributes], uidValidity: b.uidValidity,
      uidNext: 1, listed: b.listed, messages: [],
    };
    this.boxes.push(box);
    for (const m of b.messages) this.addMessage(b.name, m);
  }

  removeMailbox(name: string): void {
    this.boxes = this.boxes.filter((b) => !sameFolder(b.name, name));
  }

  addMessage(mailbox: string, m: MailWorldMessageSeed): void {
    const box = this.require(mailbox);
    if (box.messages.some((x) => x.uid === m.uid)) throw new Error(`ScriptedImapServer: UID ${m.uid} exists in ${mailbox}`);
    box.messages.push({ uid: m.uid, flags: [...m.flags], internalDate: m.internalDate, raw: enc.encode(m.raw), size: m.size });
    box.messages.sort((a, b) => a.uid - b.uid);
    box.uidNext = Math.max(box.uidNext, m.uid + 1);
  }

  setUidValidity(mailbox: string, uv: number): void { this.require(mailbox).uidValidity = uv; }
  uidValidityOf(mailbox: string): number | null { return this.find(mailbox)?.uidValidity ?? null; }

  /** The LIST entries now (name, delimiter, attributes), as the client would decode them. */
  listed(): { name: string; delimiter: string | null; flags: string[] }[] {
    return this.boxes.filter((b) => b.listed).map((b) => ({ name: b.name, delimiter: b.delimiter, flags: [...b.attributes] }));
  }

  messages(mailbox: string): readonly MailWorldMessage[] | null {
    const box = this.find(mailbox);
    return box === null ? null : box.messages.map((m) => ({ uid: m.uid, flags: [...m.flags], raw: dec.decode(m.raw), size: m.size ?? m.raw.byteLength }));
  }

  // ---- switches ----

  vanishAfterList(name: string): void { this.vanishing.add(name); }
  failStatus(name: string, answer: 'no' | 'bad'): void { this.failCommand('STATUS', answer, name); }
  failCommand(verb: string, answer: 'no' | 'bad', mailbox?: string): void {
    this.failing.push({ verb: verb.toUpperCase(), answer, mailbox: mailbox ?? null });
  }
  dropAt(verb: string, occurrence: number): void { this.drops.push({ verb: verb.toUpperCase(), occurrence }); }
  copyUid(mode: 'full' | 'none', omit: readonly number[] = []): void {
    this.copyMode = mode;
    this.copyOmit = new Set(omit);
  }
  appendUid(on: boolean): void { this.appendUidOn = on; }
  listingWithoutSize(): void { this.sizeInListing = false; }
  advanceOn(verb: string, ms: number): void { this.slow.set(verb.toUpperCase(), ms); }

  // ---- inspection ----

  commands(): readonly MailWorldCommand[] { return [...this.received]; }
  /** Commands of one verb. */
  sent(verb: string): readonly MailWorldCommand[] { return this.received.filter((c) => c.verb === verb.toUpperCase()); }

  // ---- connections ----

  readonly connect: ConnectFn = () => {
    this.connections++;
    return new Connection(this, this.connections);
  };

  // ---- internals (used by Connection) ----

  find(name: string): Box | null {
    return this.boxes.find((b) => sameFolder(b.name, name)) ?? null;
  }

  private require(name: string): Box {
    const b = this.find(name);
    if (b === null) throw new Error(`ScriptedImapServer: no mailbox ${JSON.stringify(name)}`);
    return b;
  }

  record(c: MailWorldCommand): void {
    this.received.push(c);
    this.hooks.record?.(c);
  }

  /** The n-th occurrence of `verb` in this world; whether the connection must drop instead of answering it. */
  arrive(verb: string): { drop: boolean } {
    const n = (this.occurrences.get(verb) ?? 0) + 1;
    this.occurrences.set(verb, n);
    const ms = this.slow.get(verb);
    if (ms !== undefined) this.hooks.advance?.(ms);
    return { drop: this.drops.some((d) => d.verb === verb && d.occurrence === n) };
  }

  refusal(verb: string, mailbox: string | null): 'no' | 'bad' | null {
    for (const f of this.failing) {
      if (f.verb !== verb) continue;
      if (f.mailbox === null || (mailbox !== null && sameFolder(f.mailbox, mailbox))) return f.answer;
    }
    return null;
  }

  afterList(): void {
    for (const name of this.vanishing) this.removeMailbox(name);
    this.vanishing.clear();
  }

  get copyUidMode(): 'full' | 'none' { return this.copyMode; }
  omitted(uid: number): boolean { return this.copyOmit.has(uid); }
  get appendUidAnswered(): boolean { return this.appendUidOn && this.caps.some((c) => c.toUpperCase() === 'UIDPLUS'); }
  get listingSize(): boolean { return this.sizeInListing; }
  hasCap(name: string): boolean { return this.caps.some((c) => c.toUpperCase() === name); }

  copyInto(dest: Box, m: Msg): number {
    const uid = dest.uidNext++;
    dest.messages.push({ uid, flags: [...m.flags], internalDate: m.internalDate, raw: m.raw, size: m.size });
    dest.messages.sort((a, b) => a.uid - b.uid);
    return uid;
  }
}

/** A world over `seed` (iCloud's capabilities and no mailbox when omitted). */
export function scriptedImapServer(seed?: MailWorldSeed): ScriptedImapServer {
  return new ScriptedImapServer(seed);
}

// ---------------------------------------------------------------------------------------------------------------------
// One connection: a ByteTransport whose readable carries the server's answers

class Connection implements ByteTransport {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  readonly opened: Promise<void> = Promise.resolve();
  readonly closed: Promise<void>;
  private ctl!: ReadableStreamDefaultController<Uint8Array>;
  private resolveClosed!: () => void;
  private ended = false;
  private buf = new Uint8Array(0);
  private parts: (string | Uint8Array)[] = [];
  private need = 0;
  private selected: { box: Box; mode: 'examine' | 'select' } | null = null;

  constructor(private readonly w: ScriptedImapServer, private readonly id: number) {
    this.readable = new ReadableStream<Uint8Array>({ start: (c) => { this.ctl = c; } });
    this.writable = new WritableStream<Uint8Array>({ write: (chunk) => this.onBytes(chunk), close: () => undefined });
    this.closed = new Promise<void>((r) => { this.resolveClosed = r; });
    this.send(this.w.greeting);
  }

  close(): Promise<void> {
    this.end();
    return Promise.resolve();
  }

  private end(): void {
    if (this.ended) return;
    this.ended = true;
    try { this.ctl.close(); } catch { /* already closed */ }
    this.resolveClosed();
  }

  private send(s: string | Uint8Array): void {
    if (this.ended) return;
    this.ctl.enqueue(typeof s === 'string' ? enc.encode(s.endsWith('\r\n') ? s : `${s}\r\n`) : s);
  }

  private onBytes(chunk: Uint8Array): void {
    if (this.ended) throw new Error('ScriptedImapServer: connection closed');
    const merged = new Uint8Array(this.buf.byteLength + chunk.byteLength);
    merged.set(this.buf);
    merged.set(chunk, this.buf.byteLength);
    this.buf = merged;
    for (;;) {
      if (this.ended) return;
      if (this.need > 0) {
        if (this.buf.byteLength < this.need) return;
        this.parts.push(this.buf.slice(0, this.need));
        this.buf = this.buf.slice(this.need);
        this.need = 0;
        continue;
      }
      let lf = -1;
      for (let i = 1; i < this.buf.byteLength; i++) if (this.buf[i] === 0x0a && this.buf[i - 1] === 0x0d) { lf = i; break; }
      if (lf < 0) return;
      const line = dec.decode(this.buf.subarray(0, lf - 1));
      this.buf = this.buf.slice(lf + 1);
      const m = /\{(\d+)(\+?)\}$/.exec(line);
      if (m !== null) {
        this.parts.push(line.slice(0, line.length - m[0].length));
        this.need = Number(m[1]);
        if (m[2] !== '+') this.send('+ Ready for literal data');
        continue;
      }
      this.parts.push(line);
      const parts = this.parts;
      this.parts = [];
      this.command(parts);
    }
  }

  private command(parts: (string | Uint8Array)[]): void {
    const first = parts[0];
    if (typeof first !== 'string') return this.send('* BAD malformed');
    const sp = first.indexOf(' ');
    const tag = sp < 0 ? first : first.slice(0, sp);
    const a = new Args([sp < 0 ? '' : first.slice(sp + 1), ...parts.slice(1)]);
    let verb = (a.astring() ?? '').toUpperCase();
    if (verb === 'UID') verb = `UID ${(a.astring() ?? '').toUpperCase()}`;

    // The mailbox argument, decoded, for the commands that carry one (before any other argument except a UID set).
    let mailbox: string | null = null;
    let set: string | null = null;
    if (verb === 'STATUS' || verb === 'EXAMINE' || verb === 'SELECT' || verb === 'APPEND') {
      mailbox = decodeMailbox(a.astring());
    } else if (verb === 'UID COPY' || verb === 'UID MOVE') {
      set = a.astring();
      mailbox = decodeMailbox(a.astring());
    }
    const args = verb === 'AUTHENTICATE' ? '' : (set !== null ? `${set} ${a.describeRest()}` : a.describeRest()).trim();
    this.w.record({ verb, mailbox, args, session: this.id });

    const { drop } = this.w.arrive(verb);
    if (drop) return this.end();
    const refusal = this.w.refusal(verb, mailbox ?? this.selected?.box.name ?? null);
    if (refusal !== null) return this.send(`${tag} ${refusal === 'no' ? 'NO' : 'BAD'} refused by the world`);

    switch (verb) {
      case 'AUTHENTICATE':
        if (!this.w.judgeLogin(/^PLAIN (\S+)$/i.exec(a.restOfText())?.[1] ?? '')) return this.send(`${tag} NO [AUTHENTICATIONFAILED] Authentication failed.`);
        return this.send(`${tag} OK [CAPABILITY ${this.w.capabilities().join(' ')}] Authentication successful`);
      case 'CAPABILITY':
        this.send(`* CAPABILITY ${this.w.capabilities().join(' ')}`);
        return this.send(`${tag} OK CAPABILITY completed`);
      case 'LOGOUT':
        this.send('* BYE Logging out');
        this.send(`${tag} OK LOGOUT completed`);
        return this.end();
      case 'LIST': return this.list(tag);
      case 'STATUS': return this.status(tag, mailbox);
      case 'EXAMINE': case 'SELECT': return this.open(tag, verb, mailbox);
      case 'UID SEARCH': return this.search(tag, a);
      case 'UID FETCH': return this.fetchItems(tag, a.restOfText());
      case 'UID STORE': return this.store(tag, a.restOfText());
      case 'UID COPY': case 'UID MOVE': return this.copy(tag, verb, set, mailbox);
      case 'UID EXPUNGE': return this.expunge(tag, a.astring());
      case 'APPEND': return this.append(tag, mailbox, a);
      default: return this.send(`${tag} BAD unknown command`);
    }
  }

  private list(tag: string): void {
    for (const b of this.w.listed()) {
      const delim = b.delimiter === null ? 'NIL' : `"${b.delimiter.replace(/[\\"]/g, (m) => `\\${m}`)}"`;
      this.send(`* LIST (${b.flags.join(' ')}) ${delim} ${wireMailbox(b.name)}`);
    }
    this.send(`${tag} OK LIST completed`);
    this.w.afterList();
  }

  private status(tag: string, name: string | null): void {
    const box = name === null ? null : this.w.find(name);
    if (box === null) return this.send(`${tag} NO [NONEXISTENT] Mailbox does not exist`);
    const unseen = box.messages.filter((m) => !m.flags.some((f) => f.toLowerCase() === '\\seen')).length;
    this.send(`* STATUS ${wireMailbox(box.name)} (MESSAGES ${box.messages.length} UNSEEN ${unseen} UIDVALIDITY ${box.uidValidity})`);
    this.send(`${tag} OK STATUS completed`);
  }

  private open(tag: string, verb: string, name: string | null): void {
    this.selected = null;
    const box = name === null ? null : this.w.find(name);
    if (box === null) return this.send(`${tag} NO [NONEXISTENT] Mailbox does not exist`);
    this.send('* FLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen)');
    this.send(`* ${box.messages.length} EXISTS`);
    this.send('* 0 RECENT');
    this.send(`* OK [UIDVALIDITY ${box.uidValidity}] UIDs valid.`);
    this.send(`* OK [UIDNEXT ${box.uidNext}] Predicted next UID.`);
    this.selected = { box, mode: verb === 'SELECT' ? 'select' : 'examine' };
    this.send(`${tag} OK [READ-WRITE] ${verb} completed`);   // iCloud says READ-WRITE even to EXAMINE
  }

  private requireSelected(tag: string): Box | null {
    if (this.selected === null) {
      this.send(`${tag} BAD no mailbox selected`);
      return null;
    }
    return this.selected.box;
  }

  private search(tag: string, a: Args): void {
    const box = this.requireSelected(tag);
    if (box === null) return;
    const terms: string[] = [];
    while (!a.atEnd()) {
      const t = a.astring();
      if (t === null) break;
      terms.push(t);
    }
    const tests: ((m: Msg) => boolean)[] = [];
    let i = terms[0]?.toUpperCase() === 'CHARSET' ? 2 : 0;
    while (i < terms.length) {
      const k = terms[i++]!.toUpperCase();
      const v = (): string => terms[i++] ?? '';
      if (k === 'ALL') continue;
      if (k === 'UNSEEN') tests.push((m) => !m.flags.some((f) => f.toLowerCase() === '\\seen'));
      else if (k === 'FLAGGED') tests.push((m) => m.flags.some((f) => f.toLowerCase() === '\\flagged'));
      else if (k === 'UID') {
        const set = new Set(expandUidSet(v()) ?? []);
        tests.push((m) => set.has(m.uid));
      } else if (k === 'SINCE') {
        const d = dayNumber(v());
        tests.push((m) => dayNumber(m.internalDate) >= d);
      } else if (k === 'BEFORE') {
        const d = dayNumber(v());
        tests.push((m) => dayNumber(m.internalDate) < d);
      } else if (k === 'FROM' || k === 'TO' || k === 'SUBJECT') {
        const want = v().toLowerCase();
        tests.push((m) => headerValue(m.raw, k).toLowerCase().includes(want));
      } else if (k === 'TEXT') {
        const want = v().toLowerCase();
        tests.push((m) => dec.decode(m.raw).toLowerCase().includes(want));
      } else {
        return this.send(`${tag} BAD unknown search key`);
      }
    }
    const uids = box.messages.filter((m) => tests.every((t) => t(m))).map((m) => m.uid);
    this.send(uids.length > 0 ? `* SEARCH ${uids.join(' ')}` : '* SEARCH');
    this.send(`${tag} OK SEARCH completed`);
  }

  private fetchItems(tag: string, rest: string): void {
    const box = this.requireSelected(tag);
    if (box === null) return;
    const m = /^(\S+) \((.*)\)$/.exec(rest);
    const uids = m === null ? null : expandUidSet(m[1]!);
    if (m === null || uids === null) return this.send(`${tag} BAD malformed FETCH`);
    const items = m[2]!;
    const header = items.includes('BODY.PEEK[HEADER.FIELDS');
    const partial = /BODY\.PEEK\[\]<0\.(\d+)>/.exec(items);
    const whole = /BODY\.PEEK\[\](?!<)/.test(items);
    const wanted = new Set(uids);
    box.messages.forEach((msg, idx) => {
      if (!wanted.has(msg.uid)) return;
      const pieces: Uint8Array[] = [enc.encode(`* ${idx + 1} FETCH (UID ${msg.uid}`)];
      const text = (s: string): void => { pieces.push(enc.encode(s)); };
      const literal = (b: Uint8Array): void => { text(`{${b.byteLength}}\r\n`); pieces.push(b); };
      if (/(^| )FLAGS( |$)/.test(items)) text(` FLAGS (${msg.flags.join(' ')})`);
      if (items.includes('RFC822.SIZE') && (this.w.listingSize || !header)) text(` RFC822.SIZE ${msg.size ?? msg.raw.byteLength}`);
      if (items.includes('INTERNALDATE')) text(` INTERNALDATE "${msg.internalDate}"`);
      if (header) {
        text(' BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE)] ');
        literal(headerFields(msg.raw));
      }
      if (partial !== null) {
        text(' BODY[]<0> ');
        literal(msg.raw.slice(0, Number(partial[1])));
      } else if (whole) {
        text(' BODY[] ');
        literal(msg.raw);
      }
      text(')\r\n');
      this.send(concat(pieces));
    });
    this.send(`${tag} OK FETCH completed`);
  }

  private store(tag: string, rest: string): void {
    const box = this.requireSelected(tag);
    if (box === null) return;
    const m = /^(\S+) ([+-])FLAGS\.SILENT \(([^)]*)\)$/.exec(rest);
    const uids = m === null ? null : expandUidSet(m[1]!);
    if (m === null || uids === null) return this.send(`${tag} BAD malformed STORE`);
    if (this.selected?.mode !== 'select') return this.send(`${tag} NO [READ-ONLY] mailbox is not selected read-write`);
    const flags = m[3]!.split(' ').filter((f) => f.length > 0);
    for (const msg of box.messages) {
      if (!uids.includes(msg.uid)) continue;
      if (m[2] === '+') for (const f of flags) { if (!msg.flags.includes(f)) msg.flags.push(f); }
      else msg.flags = msg.flags.filter((f) => !flags.includes(f));
    }
    this.send(`${tag} OK STORE completed`);
  }

  private copy(tag: string, verb: string, set: string | null, destName: string | null): void {
    const box = this.requireSelected(tag);
    if (box === null) return;
    const uids = expandUidSet(set);
    if (uids === null) return this.send(`${tag} BAD malformed ${verb}`);
    if (this.selected?.mode !== 'select') return this.send(`${tag} NO [READ-ONLY] mailbox is not selected read-write`);
    if (verb === 'UID MOVE' && !this.w.hasCap('MOVE')) return this.send(`${tag} BAD MOVE is not supported`);
    const dest = destName === null ? null : this.w.find(destName);
    if (dest === null) return this.send(`${tag} NO [TRYCREATE] Mailbox does not exist`);
    const src: number[] = [];
    const dst: number[] = [];
    const moved: Msg[] = [];
    for (const msg of box.messages) {
      if (!uids.includes(msg.uid) || this.w.omitted(msg.uid)) continue;
      src.push(msg.uid);
      dst.push(this.w.copyInto(dest, msg));
      moved.push(msg);
    }
    const code = this.w.copyUidMode === 'full' && src.length > 0 ? `[COPYUID ${dest.uidValidity} ${uidSet(src)} ${dst.join(',')}] ` : '';
    if (verb === 'UID COPY') return this.send(`${tag} OK ${code}COPY completed`);
    if (code !== '') this.send(`* OK ${code}Moved`);
    for (const msg of moved) {
      const idx = box.messages.indexOf(msg);
      box.messages.splice(idx, 1);
      this.send(`* ${idx + 1} EXPUNGE`);
    }
    this.send(`${tag} OK MOVE completed`);
  }

  private expunge(tag: string, set: string | null): void {
    const box = this.requireSelected(tag);
    if (box === null) return;
    const uids = expandUidSet(set);
    if (uids === null) return this.send(`${tag} BAD malformed EXPUNGE`);
    if (this.selected?.mode !== 'select') return this.send(`${tag} NO [READ-ONLY] mailbox is not selected read-write`);
    for (let i = box.messages.length - 1; i >= 0; i--) {
      const msg = box.messages[i]!;
      if (uids.includes(msg.uid) && msg.flags.includes('\\Deleted')) {
        box.messages.splice(i, 1);
        this.send(`* ${i + 1} EXPUNGE`);
      }
    }
    this.send(`${tag} OK EXPUNGE completed`);
  }

  private append(tag: string, name: string | null, a: Args): void {
    let flags: string[] = [];
    const rest = a.restOfText();
    const fm = /^\(([^)]*)\)/.exec(rest);
    if (fm !== null) flags = fm[1]!.split(' ').filter((f) => f.length > 0);
    const body = a.literal();
    if (body === null) return this.send(`${tag} BAD APPEND without a message`);
    const box = name === null ? null : this.w.find(name);
    if (box === null) return this.send(`${tag} NO [TRYCREATE] Mailbox does not exist`);
    const uid = box.uidNext++;
    box.messages.push({ uid, flags, internalDate: DEFAULT_INTERNAL_DATE, raw: body, size: null });
    this.send(`${tag} OK ${this.w.appendUidAnswered ? `[APPENDUID ${box.uidValidity} ${uid}] ` : ''}APPEND completed`);
  }
}
