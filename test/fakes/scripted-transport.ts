// ScriptedTransport (DESIGN §10.1): an in-memory ByteTransport that plays a scripted server and checks every
// byte the client writes. Works for IMAP (TLS from the start) and SMTP (plaintext, then `startTls()`).
//
// Steps, consumed in order:
//   { s: string | Uint8Array }   server bytes. A string not ending in '\n' gets '\r\n' appended. Consecutive server
//                                steps are delivered as soon as the script reaches them.
//   { c: string | RegExp }       an expected client write. A string not ending in '\n' must be followed by '\r\n';
//                                a string ending in '\n' (or with `raw: true`) is matched byte for byte.
//                                A RegExp consumes one CRLF-terminated line and is tested against it without the CRLF.
//   { tls: true }                the client must call `startTls()` here (after releasing its reader/writer locks).
//   { close: true }              the server closes the connection (the client sees EOF; later writes reject).
// A non-matching or unexpected write rejects that write AND is recorded; `assertDone()` throws the first mismatch
// and also fails when steps remain. Call it at the end of every test.
import type { ConnectFn } from '../../src/core/egress';
import type { ByteTransport } from '../../src/core/transport';

export type ScriptStep =
  | { s: string | Uint8Array }
  | { c: string | RegExp; raw?: boolean }
  | { tls: true }
  | { close: true };

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8');

function serverBytes(s: string | Uint8Array): Uint8Array {
  if (typeof s !== 'string') return s;
  return enc.encode(s.endsWith('\n') ? s : `${s}\r\n`);
}

function describe(step: ScriptStep | undefined): string {
  if (step === undefined) return 'end of script';
  if ('s' in step) return `server ${JSON.stringify(typeof step.s === 'string' ? step.s : dec.decode(step.s))}`;
  if ('c' in step) return `client ${step.c instanceof RegExp ? step.c.toString() : JSON.stringify(step.c)}`;
  if ('tls' in step) return 'startTls()';
  return 'server close';
}

/** One readable/writable pair: the initial connection, or the connection after STARTTLS. */
class Segment implements ByteTransport {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  readonly opened: Promise<void>;
  readonly closed: Promise<void>;
  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private readableDone = false;

  constructor(private readonly owner: ScriptedTransport, readonly upgraded: boolean, openError: boolean) {
    this.readable = new ReadableStream<Uint8Array>({ start: (c) => { this.controller = c; } });
    this.writable = new WritableStream<Uint8Array>({
      write: (chunk) => owner.onClientWrite(this, chunk),
      close: () => undefined,
    });
    this.opened = openError ? Promise.reject(new Error('scripted connect failure')) : Promise.resolve();
    this.opened.catch(() => undefined);
    this.closed = owner.closedPromise;
  }

  enqueue(b: Uint8Array): void {
    if (!this.readableDone) this.controller.enqueue(b);
  }

  endReadable(): void {
    if (this.readableDone) return;
    this.readableDone = true;
    try { this.controller.close(); } catch { /* already closed */ }
  }

  close(): Promise<void> {
    this.owner.clientClose();
    return Promise.resolve();
  }

  startTls?(): ByteTransport;
}

export class ScriptedTransport implements ByteTransport {
  /** Every byte the client wrote, in order (across the STARTTLS upgrade). */
  readonly clientBytes: number[] = [];
  /** Mismatches and protocol errors, in order. */
  readonly errors: Error[] = [];
  /** Whether the client called `close()`, and whether the TLS upgrade happened. */
  clientClosed = false;
  upgraded = false;
  serverClosed = false;

  private readonly steps: ScriptStep[];
  private cursor = 0;
  private pending = new Uint8Array(0);
  private segment: Segment;
  private resolveClosed!: () => void;
  readonly closedPromise: Promise<void>;

  constructor(steps: ScriptStep[], opts: { openError?: boolean } = {}) {
    this.steps = [...steps];
    this.closedPromise = new Promise<void>((r) => { this.resolveClosed = r; });
    this.segment = this.makeSegment(false, opts.openError === true);
    this.advance();
  }

  get readable(): ReadableStream<Uint8Array> { return this.first.readable; }
  get writable(): WritableStream<Uint8Array> { return this.first.writable; }
  get opened(): Promise<void> { return this.first.opened; }
  get closed(): Promise<void> { return this.closedPromise; }
  close(): Promise<void> { this.clientClose(); return Promise.resolve(); }
  startTls(): ByteTransport { return this.first.startTls!(); }

  private first!: Segment;

  private makeSegment(upgraded: boolean, openError: boolean): Segment {
    const seg = new Segment(this, upgraded, openError);
    if (!upgraded) {
      this.first = seg;
      seg.startTls = () => this.onStartTls(seg);
    }
    return seg;
  }

  /** Everything the client wrote, decoded as UTF-8. */
  written(): string {
    return dec.decode(new Uint8Array(this.clientBytes));
  }

  /** True when every step has been consumed. */
  get done(): boolean {
    return this.cursor >= this.steps.length;
  }

  /** Throws the first recorded mismatch, or an error naming the next unconsumed step. */
  assertDone(): void {
    if (this.errors.length > 0) throw this.errors[0]!;
    if (!this.done) throw new Error(`ScriptedTransport: script not finished; next step is ${describe(this.steps[this.cursor])}`);
    if (this.pending.length > 0) throw new Error(`ScriptedTransport: unmatched client bytes ${JSON.stringify(dec.decode(this.pending))}`);
  }

  private fail(msg: string): Error {
    const e = new Error(`ScriptedTransport: ${msg}`);
    this.errors.push(e);
    return e;
  }

  /** Delivers server steps and closes until the script waits for the client. */
  private advance(): void {
    for (;;) {
      const step = this.steps[this.cursor];
      if (step === undefined) return;
      if ('s' in step) {
        this.segment.enqueue(serverBytes(step.s));
        this.cursor++;
        continue;
      }
      if ('close' in step) {
        this.serverClosed = true;
        this.segment.endReadable();
        this.resolveClosed();
        this.cursor++;
        continue;
      }
      return;
    }
  }

  onClientWrite(seg: Segment, chunk: Uint8Array): void {
    if (seg !== this.segment) throw this.fail('write on a stream replaced by STARTTLS');
    if (this.serverClosed) throw new Error('ScriptedTransport: connection closed by server');
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk as ArrayBuffer);
    for (const b of bytes) this.clientBytes.push(b);
    const merged = new Uint8Array(this.pending.length + bytes.length);
    merged.set(this.pending);
    merged.set(bytes, this.pending.length);
    this.pending = merged;
    this.match();
  }

  private match(): void {
    for (;;) {
      if (this.pending.length === 0) return;
      const step = this.steps[this.cursor];
      if (step === undefined || !('c' in step)) {
        const got = dec.decode(this.pending);
        this.pending = new Uint8Array(0);
        throw this.fail(`unexpected client write ${JSON.stringify(got)}; expected ${describe(step)}`);
      }
      if (step.c instanceof RegExp) {
        const lf = this.pending.indexOf(0x0a);
        if (lf < 0) return;   // wait for the rest of the line
        const end = lf > 0 && this.pending[lf - 1] === 0x0d ? lf - 1 : lf;
        const line = dec.decode(this.pending.subarray(0, end));
        this.pending = this.pending.slice(lf + 1);
        if (!step.c.test(line)) throw this.fail(`client wrote ${JSON.stringify(line)}; expected ${step.c.toString()}`);
      } else {
        const exact = step.raw === true || step.c.endsWith('\n') ? step.c : `${step.c}\r\n`;
        const want = enc.encode(exact);
        const n = Math.min(want.length, this.pending.length);
        for (let i = 0; i < n; i++) {
          if (this.pending[i] !== want[i]) {
            const got = dec.decode(this.pending);
            this.pending = new Uint8Array(0);
            throw this.fail(`client wrote ${JSON.stringify(got)}; expected ${JSON.stringify(exact)}`);
          }
        }
        if (this.pending.length < want.length) return;   // a prefix so far: wait for more bytes
        this.pending = this.pending.slice(want.length);
      }
      this.cursor++;
      this.advance();
    }
  }

  private onStartTls(seg: Segment): ByteTransport {
    const step = this.steps[this.cursor];
    if (seg !== this.segment || this.upgraded) throw this.fail('startTls() called twice');
    if (step === undefined || !('tls' in step)) throw this.fail(`startTls() called; expected ${describe(step)}`);
    if (this.pending.length > 0) throw this.fail('startTls() with unmatched client bytes pending');
    if (seg.readable.locked || seg.writable.locked) throw this.fail('startTls() while the reader or writer lock is held');
    this.upgraded = true;
    seg.endReadable();
    const next = new Segment(this, true, false);
    this.segment = next;
    this.cursor++;
    this.advance();
    return next;
  }

  clientClose(): void {
    if (this.clientClosed) return;
    this.clientClosed = true;
    this.segment.endReadable();
    this.resolveClosed();
  }
}

/** A ConnectFn for `createEgress(env, cfg, { connect })` that hands out one ScriptedTransport per script, in order. */
export class ScriptedConnector {
  readonly transports: ScriptedTransport[] = [];
  readonly calls: { hostname: string; port: number; secureTransport: 'on' | 'starttls' }[] = [];
  private next = 0;

  /** Each entry is one connection's script; `{ openError: true }` makes that connection fail before `opened`. */
  constructor(private readonly scripts: (ScriptStep[] | { openError: true })[]) {}

  readonly connect: ConnectFn = (addr, opts) => {
    this.calls.push({ hostname: addr.hostname, port: addr.port, secureTransport: opts.secureTransport });
    const script = this.scripts[this.next++];
    if (script === undefined) throw new Error('ScriptedConnector: no script left for this connection');
    const t = Array.isArray(script) ? new ScriptedTransport(script) : new ScriptedTransport([], { openError: true });
    this.transports.push(t);
    return t;
  };

  /** assertDone() on every transport that was opened successfully. */
  assertDone(): void {
    for (const t of this.transports) if (t.errors.length > 0 || !t.done) t.assertDone();
    if (this.next < this.scripts.length) throw new Error(`ScriptedConnector: ${this.scripts.length - this.next} script(s) never used`);
  }
}
