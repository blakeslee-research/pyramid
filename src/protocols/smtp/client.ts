// SMTP submission client (DESIGN s.9.2, SEC-26) over an injected ByteTransport (plaintext on 587, then STARTTLS; or, S5a, a
// connection that has TLS from its start, port 465, on which STARTTLS is never spoken).
// - On a plaintext connection STARTTLS is mandatory: not advertised, a refused or failed upgrade, or bytes buffered at the upgrade point
//   (StreamReader.release() throws) -> fail closed, connection closed, nothing else sent. AUTH only after TLS.
// - Envelope addresses are strictly validated bare addresses (normalizeAddress); the caller passes only the outbound
//   gate's `recipients`.
// - Credentials are never logged, echoed or attached to errors; errors carry only fixed reasons.
// - The message is CRLF-normalized and dot-stuffed; it must be 7-bit (composeMessage guarantees this).
// - After the final '.', a lost connection, timeout or unparseable reply -> outcome_unknown.
// This module does no logging and never calls the egress: the session (src/mail/session.ts) opens the transport.
import { normalizeAddress } from '../../core/address';
import { BridgeError, type ErrorCode, type SafeDetail } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import { StreamReader, StreamWriter, type ByteTransport } from '../../core/transport';

export interface SmtpClientOptions {
  /** Timeout for each reply (s.9.2: 30 s, LIMITS.smtpStepMs). */
  stepTimeoutMs: number;
  /** EHLO argument (cfg.hostname). */
  ehloName: string;
  /** Optional absolute deadline (epoch ms, e.g. sctx.deadlineAt); every step timeout is capped by it. */
  deadlineAt?: number;
  /** Hard cap on the dot-stuffed message size even when SIZE is not advertised (default 25 MiB). */
  maxMessageBytes?: number;
}

export interface SmtpCredentials { user: string; password: string }
export interface SmtpEnvelope { from: string; recipients: readonly string[] }
export interface SmtpReply { code: number; lines: string[] }

/** Reply lines are <= 1000 bytes including CRLF (s.9.2). */
export const SMTP_MAX_LINE_BYTES = 1000;
const MAX_REPLY_LINES = 100;
const DEFAULT_MAX_MESSAGE_BYTES = 25 * 1024 * 1024;
const QUIT_TIMEOUT_MS = 5_000;
const HOSTNAME_RE = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8');

const fail = (code: ErrorCode, detail: SafeDetail = {}): BridgeError => new BridgeError(code, detail);
const unavailable = (reason: string): BridgeError => fail('upstream_unavailable', { reason });

/**
 * CRLF normalization + dot-stuffing + terminator (s.9.2): bare LF and bare CR become CRLF, a line-initial '.' is
 * doubled, the data ends with CRLF, then `.CRLF`. Rejects (`internal`) NUL, 8-bit bytes, and lines > 998 octets.
 */
export function dotStuff(message: Uint8Array): Uint8Array {
  const out = new Uint8Array(message.byteLength * 2 + 5);
  let n = 0;
  let lineLen = 0;
  let atLineStart = true;
  const newline = (): void => {
    out[n++] = 0x0d; out[n++] = 0x0a;
    lineLen = 0;
    atLineStart = true;
  };
  for (let i = 0; i < message.byteLength; i++) {
    const b = message[i]!;
    if (b === 0x0d) {
      if (message[i + 1] === 0x0a) i++;
      newline();
      continue;
    }
    if (b === 0x0a) { newline(); continue; }
    if (b === 0x00) throw fail('internal', { reason: 'nul_in_message' });
    if (b >= 0x80) throw fail('internal', { reason: 'not_7bit' });
    if (atLineStart && b === 0x2e) out[n++] = 0x2e;
    atLineStart = false;
    out[n++] = b;
    if (++lineLen > 998) throw fail('internal', { reason: 'line_too_long' });
  }
  if (!atLineStart) newline();
  out[n++] = 0x2e; out[n++] = 0x0d; out[n++] = 0x0a;
  return out.slice(0, n);
}

/** EHLO keywords (uppercase) -> parameter string (uppercase-insensitive callers). The greeting line is skipped. */
export function parseEhlo(reply: SmtpReply): Map<string, string> {
  const caps = new Map<string, string>();
  for (const line of reply.lines.slice(1)) {
    const m = /^([A-Za-z0-9][A-Za-z0-9-]*)(?:[ =](.*))?$/.exec(line.trim());
    if (m) caps.set(m[1]!.toUpperCase(), (m[2] ?? '').trim());
  }
  return caps;
}

type State = 'new' | 'plain' | 'tls' | 'authed' | 'closed';

export class SmtpClient {
  private transport: ByteTransport;
  private reader: StreamReader | null = null;
  private writer: StreamWriter | null = null;
  private state: State = 'new';
  private caps: Map<string, string> = new Map();
  private readonly o: Required<Omit<SmtpClientOptions, 'deadlineAt'>> & { deadlineAt: number };

  constructor(t: ByteTransport, o: SmtpClientOptions) {
    if (!Number.isFinite(o.stepTimeoutMs) || o.stepTimeoutMs <= 0) throw fail('internal');
    if (typeof o.ehloName !== 'string' || !HOSTNAME_RE.test(o.ehloName)) throw fail('internal');
    this.transport = t;
    this.o = {
      stepTimeoutMs: o.stepTimeoutMs,
      ehloName: o.ehloName,
      deadlineAt: o.deadlineAt !== undefined && Number.isFinite(o.deadlineAt) ? o.deadlineAt : Number.POSITIVE_INFINITY,
      maxMessageBytes: o.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES,
    };
  }

  /** Capabilities from the most recent EHLO (after STARTTLS, only the post-TLS EHLO counts). */
  get capabilities(): ReadonlyMap<string, string> { return this.caps; }
  /** True once the connection has TLS (STARTTLS completed, or TLS from the start). */
  get secure(): boolean { return this.state === 'tls' || this.state === 'authed'; }

  // ------------------------------------------------------------------ low level

  private timeout(cap = this.o.stepTimeoutMs): number {
    const ms = Math.min(cap, this.o.deadlineAt - Date.now());
    if (ms <= 0) throw unavailable('deadline');
    return ms;
  }

  private async readReply(cap?: number): Promise<SmtpReply> {
    if (this.reader === null) throw fail('internal');
    const timeoutMs = this.timeout(cap);
    const deadline = Date.now() + timeoutMs;
    const lines: string[] = [];
    let code = 0;
    for (;;) {
      let raw: Uint8Array;
      try {
        raw = await this.reader.readLine(Math.max(1, deadline - Date.now()), SMTP_MAX_LINE_BYTES - 2);
      } catch (e) {
        if (e instanceof BridgeError && e.code === 'too_large') throw unavailable('reply_too_long');
        throw e instanceof BridgeError ? e : unavailable('read_error');
      }
      const line = dec.decode(raw);
      const m = /^([2-5]\d\d)(?:([ -])(.*))?$/.exec(line);
      if (!m) throw unavailable('bad_reply');
      const c = Number(m[1]);
      if (code !== 0 && c !== code) throw unavailable('bad_reply');
      code = c;
      lines.push(m[3] ?? '');
      if (m[2] !== '-') return { code, lines };
      if (lines.length >= MAX_REPLY_LINES) throw unavailable('bad_reply');
    }
  }

  private async command(line: string): Promise<void> {
    if (this.writer === null) throw fail('internal');
    if (/[\r\n\0]/.test(line)) throw fail('internal');
    await this.writer.write(`${line}\r\n`);
  }

  private async closeQuietly(): Promise<void> {
    if (this.state === 'closed') return;
    this.state = 'closed';
    try { this.reader?.release(); } catch { /* buffered data: closing anyway */ }
    try { this.writer?.release(); } catch { /* ignore */ }
    this.reader = null;
    this.writer = null;
    try { await this.transport.close(); } catch { /* ignore */ }
  }

  /** Runs `fn`; on any error closes the connection (fail closed) and rethrows a BridgeError. */
  private async guarded<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      await this.closeQuietly();
      throw e instanceof BridgeError ? e : unavailable('protocol_error');
    }
  }

  private async ehlo(): Promise<void> {
    await this.command(`EHLO ${this.o.ehloName}`);
    const r = await this.readReply();
    if (r.code !== 250) throw unavailable('ehlo_rejected');
    this.caps = parseEhlo(r);
  }

  // ------------------------------------------------------------------ public API

  /**
   * Greeting (220), EHLO, STARTTLS (mandatory), EHLO again over TLS. Errors (connection closed on every one):
   * upstream_unavailable with reason greeting_rejected | ehlo_rejected | starttls_missing | starttls_failed |
   * unexpected_buffered_data | timeout | eof | deadline | bad_reply | reply_too_long.
   * With `implicitTls` the caller opened the transport with TLS from the start (port 465): greeting and one EHLO, no STARTTLS,
   * whatever the server offers. Never set it for a plaintext transport: AUTH is sent after it.
   */
  async start(o: { readonly implicitTls?: boolean } = {}): Promise<void> {
    if (this.state !== 'new') throw fail('internal');
    const implicitTls = o.implicitTls === true;
    await this.guarded(async () => {
      const t = this.transport;
      try {
        await withTimeout(t.opened, this.timeout());
      } catch (e) {
        throw e instanceof BridgeError ? e : unavailable('connect_failed');
      }
      this.reader = new StreamReader(t.readable, { maxLineBytes: SMTP_MAX_LINE_BYTES - 2 });
      this.writer = new StreamWriter(t.writable);
      this.state = 'plain';
      const greeting = await this.readReply();
      if (greeting.code !== 220) throw unavailable('greeting_rejected');
      await this.ehlo();
      if (implicitTls) {
        // A transport that can still be upgraded is a plaintext one: never go on to AUTH over it.
        if (typeof t.startTls === 'function') throw fail('internal');
        this.state = 'tls';
        return;
      }
      if (!this.caps.has('STARTTLS') || typeof t.startTls !== 'function') throw unavailable('starttls_missing');
      await this.command('STARTTLS');
      const r = await this.readReply();
      if (r.code !== 220) throw unavailable('starttls_failed');
      // Any byte already buffered here arrived in plaintext after the 220: an injection attempt. release() throws.
      this.reader.release();
      this.writer.release();
      this.reader = null;
      this.writer = null;
      this.caps = new Map();
      let t2: ByteTransport;
      try {
        t2 = t.startTls();
        await withTimeout(t2.opened, this.timeout());
      } catch {
        throw unavailable('starttls_failed');
      }
      this.transport = t2;
      this.reader = new StreamReader(t2.readable, { maxLineBytes: SMTP_MAX_LINE_BYTES - 2 });
      this.writer = new StreamWriter(t2.writable);
      this.state = 'tls';
      await this.ehlo();
    });
  }

  /**
   * AUTH PLAIN with an initial response (only over TLS). 235 -> ok. 535/534 -> upstream_auth_failed (the
   * session reports it to the circuit breaker). PLAIN not advertised -> upstream_unavailable{auth_unavailable};
   * 4xx -> upstream_unavailable{auth_temporary}; anything else -> upstream_unavailable{auth_rejected}.
   * The connection is closed on every error.
   */
  async authenticate(cred: SmtpCredentials): Promise<void> {
    if (this.state !== 'tls') throw fail('internal');
    await this.guarded(async () => {
      const { user, password } = cred;
      if (typeof user !== 'string' || typeof password !== 'string' || user.length === 0 || password.length === 0
        || /[\0\r\n]/.test(user) || /[\0\r\n]/.test(password)) {
        throw fail('internal', { reason: 'credentials_invalid' });
      }
      const mechs = (this.caps.get('AUTH') ?? '').toUpperCase().split(/\s+/);
      if (!mechs.includes('PLAIN')) throw unavailable('auth_unavailable');
      const token = base64(enc.encode(`\0${user}\0${password}`));
      await this.command(`AUTH PLAIN ${token}`);
      const r = await this.readReply();
      if (r.code === 235) { this.state = 'authed'; return; }
      if (r.code === 535 || r.code === 534) throw fail('upstream_auth_failed');
      if (r.code >= 400 && r.code < 500) throw unavailable('auth_temporary');
      throw unavailable('auth_rejected');
    });
  }

  /**
   * One transaction: MAIL FROM (with SIZE when advertised), RCPT TO for each recipient, DATA, the dot-stuffed
   * message, and the final reply.
   * - Envelope not strictly valid (bare normalized addresses, 1-50 unique recipients) -> internal, nothing sent.
   * - Larger than the advertised SIZE (or the hard cap) -> too_large{limit}, QUIT sent, nothing transmitted.
   * - MAIL FROM: 552 -> too_large; 4xx/5xx -> upstream_unavailable{sender_rejected}.
   * - Any non-2xx RCPT -> RSET, QUIT, upstream_unavailable{recipient_rejected}. DATA not 354 -> RSET, QUIT,
   *   upstream_unavailable{data_rejected}.
   * - After the final '.': 250 -> done; 552 -> too_large; 4xx -> upstream_unavailable{message_deferred};
   *   5xx -> upstream_unavailable{message_rejected}; connection lost / timeout / bad reply -> outcome_unknown.
   * The connection is closed on every error; after success call quit().
   */
  async send(env: SmtpEnvelope, message: Uint8Array): Promise<void> {
    if (this.state !== 'authed') throw fail('internal');
    const from = strictAddress(env.from);
    if (!Array.isArray(env.recipients) || env.recipients.length === 0 || env.recipients.length > LIMITS.maxRecipients) {
      throw fail('internal', { reason: 'envelope_invalid' });
    }
    const rcpts = env.recipients.map(strictAddress);
    if (new Set(rcpts).size !== rcpts.length) throw fail('internal', { reason: 'envelope_invalid' });
    if (!(message instanceof Uint8Array)) throw fail('internal');
    const data = dotStuff(message);

    const sizeParam = /^\d{1,12}$/.test(this.caps.get('SIZE') ?? '') ? Number(this.caps.get('SIZE')) : 0;
    const limit = sizeParam > 0 ? Math.min(sizeParam, this.o.maxMessageBytes) : this.o.maxMessageBytes;
    if (data.byteLength > limit) {
      await this.quit();
      throw fail('too_large', { limit });
    }

    await this.guarded(async () => {
      await this.command(`MAIL FROM:<${from}>${this.caps.has('SIZE') ? ` SIZE=${data.byteLength}` : ''}`);
      const mr = await this.readReply();
      if (mr.code === 552) throw fail('too_large', { limit });
      if (mr.code !== 250) throw unavailable('sender_rejected');

      for (const rcpt of rcpts) {
        await this.command(`RCPT TO:<${rcpt}>`);
        const rr = await this.readReply();
        if (rr.code !== 250 && rr.code !== 251) {
          await this.abortTransaction();
          throw unavailable('recipient_rejected');
        }
      }

      await this.command('DATA');
      const dr = await this.readReply();
      if (dr.code !== 354) {
        await this.abortTransaction();
        throw unavailable('data_rejected');
      }

      // From here on the server may have the complete message: any loss is outcome_unknown.
      let final: SmtpReply;
      try {
        await this.writer!.write(data);
        final = await this.readReply();
      } catch {
        throw fail('outcome_unknown', { reason: 'connection_lost_after_data' });
      }
      if (final.code === 250) return;
      if (final.code === 552) throw fail('too_large', { limit });
      if (final.code >= 400 && final.code < 500) throw unavailable('message_deferred');
      if (final.code >= 500) throw unavailable('message_rejected');
      throw fail('outcome_unknown', { reason: 'unexpected_reply_after_data' });
    });
  }

  /** RSET then QUIT (best effort, short timeouts); the caller throws the real error. */
  private async abortTransaction(): Promise<void> {
    try {
      await this.command('RSET');
      await this.readReply(QUIT_TIMEOUT_MS);
    } catch { /* best effort */ }
    await this.quit();
  }

  /** QUIT (best effort, never throws), then close. */
  async quit(): Promise<void> {
    if (this.state === 'closed') return;
    try {
      if (this.writer !== null && this.reader !== null) {
        await this.command('QUIT');
        await this.readReply(QUIT_TIMEOUT_MS);
      }
    } catch { /* best effort */ }
    await this.closeQuietly();
  }

  /** Closes the connection without QUIT. Idempotent, never throws. */
  async close(): Promise<void> {
    await this.closeQuietly();
  }
}

/** The address if it is already a bare normalized address, else `internal` (envelope values come from the gate). */
function strictAddress(a: unknown): string {
  if (typeof a !== 'string') throw fail('internal', { reason: 'envelope_invalid' });
  const n = normalizeAddress(a);
  if (n === null || n !== a) throw fail('internal', { reason: 'envelope_invalid' });
  return n;
}

function base64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const t = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(unavailable('timeout')), ms); });
  try {
    return await Promise.race([p, t]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
