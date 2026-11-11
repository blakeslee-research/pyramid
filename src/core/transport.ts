// Byte transport abstraction and line/exact readers (DESIGN §6.5). No `cloudflare:*` imports (Node tests load this).
import { BridgeError } from './errors';

export interface ByteTransport {
  readonly readable: ReadableStream<Uint8Array>; readonly writable: WritableStream<Uint8Array>;
  readonly opened: Promise<void>; readonly closed: Promise<void>; close(): Promise<void>;
  startTls?(): ByteTransport;            // STARTTLS upgrade; callers release reader/writer locks first
}

type ReadResult = ReadableStreamReadResult<Uint8Array>;

function toU8(chunk: unknown): Uint8Array {
  if (chunk instanceof Uint8Array) return chunk;
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  if (ArrayBuffer.isView(chunk)) return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  if (typeof chunk === 'string') return new TextEncoder().encode(chunk);
  throw new BridgeError('upstream_unavailable', { reason: 'bad_chunk' });
}

const unavailable = (reason: string): BridgeError => new BridgeError('upstream_unavailable', { reason });

/**
 * Buffered reader. `readLine` returns one line without its terminator (CRLF, or a bare LF);
 * a line longer than the cap → too_large; EOF or timeout → upstream_unavailable.
 */
export class StreamReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly maxLineBytes: number;
  private buf: Uint8Array = new Uint8Array(4096);
  private start = 0;
  private end = 0;
  private scanFrom = 0;       // bytes [start, scanFrom) are known to contain no LF
  private pending: Promise<ReadResult> | null = null;
  private eof = false;
  private released = false;

  constructor(readable: ReadableStream<Uint8Array>, opts: { maxLineBytes: number }) {
    if (!Number.isInteger(opts.maxLineBytes) || opts.maxLineBytes < 1) throw new BridgeError('internal');
    this.reader = readable.getReader();
    this.maxLineBytes = opts.maxLineBytes;
  }

  private get buffered(): number {
    return this.end - this.start;
  }

  private append(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    if (this.end + chunk.byteLength > this.buf.byteLength) {
      const needed = this.buffered + chunk.byteLength;
      if (needed <= this.buf.byteLength && this.start > 0) {
        this.buf.copyWithin(0, this.start, this.end);
      } else {
        let size = this.buf.byteLength;
        while (size < needed) size *= 2;
        const next = new Uint8Array(size);
        next.set(this.buf.subarray(this.start, this.end));
        this.buf = next;
      }
      this.end -= this.start;
      this.scanFrom -= this.start;
      this.start = 0;
    }
    this.buf.set(chunk, this.end);
    this.end += chunk.byteLength;
  }

  /** Reads one more chunk into the buffer, or throws at the deadline / EOF. */
  private async fill(deadlineAt: number): Promise<void> {
    if (this.released) throw new BridgeError('internal');
    if (this.eof) throw unavailable('eof');
    const remaining = deadlineAt - Date.now();
    if (remaining <= 0) throw unavailable('timeout');
    if (this.pending === null) this.pending = this.reader.read();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<'timeout'>((resolve) => { timer = setTimeout(() => resolve('timeout'), remaining); });
    let res: ReadResult | 'timeout';
    try {
      res = await Promise.race([this.pending, timeout]);
    } catch {
      this.pending = null;
      this.eof = true;
      throw unavailable('read_error');
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
    // On timeout the read stays pending and is reused by the next call (a read cannot be cancelled alone).
    if (res === 'timeout') throw unavailable('timeout');
    this.pending = null;
    if (res.done) {
      this.eof = true;
      throw unavailable('eof');
    }
    this.append(toU8(res.value));
  }

  async readLine(timeoutMs: number, maxLineBytes?: number): Promise<Uint8Array> {
    const max = maxLineBytes ?? this.maxLineBytes;
    if (!Number.isInteger(max) || max < 1) throw new BridgeError('internal');
    const deadlineAt = Date.now() + timeoutMs;
    for (;;) {
      const lf = this.buf.subarray(this.scanFrom, this.end).indexOf(0x0a);
      if (lf >= 0) {
        const lfAt = this.scanFrom + lf;
        let lineEnd = lfAt;
        if (lineEnd > this.start && this.buf[lineEnd - 1] === 0x0d) lineEnd -= 1;
        if (lineEnd - this.start > max) throw new BridgeError('too_large', { reason: 'line_too_long' });
        const line = this.buf.slice(this.start, lineEnd);
        this.start = lfAt + 1;
        this.scanFrom = this.start;
        if (this.start === this.end) { this.start = 0; this.end = 0; this.scanFrom = 0; }
        return line;
      }
      this.scanFrom = this.end;
      // max content bytes plus a possible trailing CR still waiting for its LF
      if (this.buffered > max + 1) throw new BridgeError('too_large', { reason: 'line_too_long' });
      await this.fill(deadlineAt);
    }
  }

  async readExact(n: number, timeoutMs: number): Promise<Uint8Array> {
    if (!Number.isInteger(n) || n < 0) throw new BridgeError('internal');
    const deadlineAt = Date.now() + timeoutMs;
    while (this.buffered < n) await this.fill(deadlineAt);
    const out = this.buf.slice(this.start, this.start + n);
    this.start += n;
    this.scanFrom = Math.max(this.scanFrom, this.start);
    if (this.start === this.end) { this.start = 0; this.end = 0; this.scanFrom = 0; }
    return out;
  }

  /** Releases the stream lock. Throws if buffered bytes remain (e.g. data injected before a STARTTLS upgrade). */
  release(): void {
    if (this.released) return;
    if (this.buffered > 0 || this.pending !== null) {
      throw new BridgeError('upstream_unavailable', { reason: 'unexpected_buffered_data' });
    }
    this.released = true;
    this.reader.releaseLock();
  }
}

const encoder = new TextEncoder();

export class StreamWriter {
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private released = false;

  constructor(w: WritableStream<Uint8Array>) {
    this.writer = w.getWriter();
  }

  async write(d: Uint8Array | string): Promise<void> {
    if (this.released) throw new BridgeError('internal');
    const bytes = typeof d === 'string' ? encoder.encode(d) : d;
    try {
      await this.writer.write(bytes);
    } catch {
      throw unavailable('write_error');
    }
  }

  release(): void {
    if (this.released) return;
    this.released = true;
    this.writer.releaseLock();
  }
}
