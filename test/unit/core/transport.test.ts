// StreamReader / StreamWriter (DESIGN §6.5): line and size caps, EOF/timeout mapping, exact reads, and the STARTTLS
// buffered-data guard (release() refuses while bytes injected before the upgrade are still buffered).
import { describe, expect, it } from 'vitest';
import { BridgeError, type ErrorCode } from '../../../src/core/errors';
import { StreamReader, StreamWriter } from '../../../src/core/transport';
import { ScriptedTransport } from '../../fakes/scripted-transport';

const enc = new TextEncoder();
const dec = new TextDecoder();
const str = (b: Uint8Array): string => dec.decode(b);

/** A readable that yields the given chunks, then closes (or stays open when `hold`). */
function source(chunks: (string | Uint8Array)[], hold = false): ReadableStream<Uint8Array> {
  let i = 0;
  return new ReadableStream<Uint8Array>({
    pull(c) {
      const next = chunks[i++];
      if (next === undefined) {
        if (!hold) c.close();
        return new Promise<void>(() => undefined);
      }
      c.enqueue(typeof next === 'string' ? enc.encode(next) : next);
      return undefined;
    },
  });
}

async function codeOf(p: Promise<unknown> | (() => unknown)): Promise<{ code: ErrorCode | null; reason?: string }> {
  try {
    await (typeof p === 'function' ? p() : p);
  } catch (e) {
    if (e instanceof BridgeError) return { code: e.code, reason: e.detail.reason };
    return { code: null, reason: String(e) };
  }
  return { code: null, reason: 'resolved' };
}

describe('StreamReader.readLine', () => {
  it('splits CRLF and bare-LF lines, across arbitrary chunk boundaries', async () => {
    const r = new StreamReader(source(['* OK hel', 'lo\r', '\nA1 OK done\nlast\r\n']), { maxLineBytes: 100 });
    expect(str(await r.readLine(1000))).toBe('* OK hello');
    expect(str(await r.readLine(1000))).toBe('A1 OK done');
    expect(str(await r.readLine(1000))).toBe('last');
  });

  it('handles one byte per chunk and empty chunks', async () => {
    const bytes = [...enc.encode('ab\r\ncd\r\n')].map((b) => new Uint8Array([b]));
    const r = new StreamReader(source([new Uint8Array(0), ...bytes, new Uint8Array(0)]), { maxLineBytes: 10 });
    expect(str(await r.readLine(1000))).toBe('ab');
    expect(str(await r.readLine(1000))).toBe('cd');
  });

  it('returns empty lines and keeps a CR that is not followed by LF', async () => {
    const r = new StreamReader(source(['\r\n\n a\rb\r\n']), { maxLineBytes: 10 });
    expect(str(await r.readLine(1000))).toBe('');
    expect(str(await r.readLine(1000))).toBe('');
    expect(str(await r.readLine(1000))).toBe(' a\rb');
  });

  it('accepts a line of exactly maxLineBytes and rejects one byte more (too_large)', async () => {
    const ok = new StreamReader(source([`${'x'.repeat(10)}\r\n`]), { maxLineBytes: 10 });
    expect(str(await ok.readLine(1000))).toBe('x'.repeat(10));
    const bad = new StreamReader(source([`${'x'.repeat(11)}\r\n`]), { maxLineBytes: 10 });
    expect(await codeOf(bad.readLine(1000))).toEqual({ code: 'too_large', reason: 'line_too_long' });
  });

  it('stops buffering an endless line at the cap instead of waiting for LF', async () => {
    // A server that streams bytes forever without LF: the reader must give up at ~max, never buffer unboundedly.
    let pulled = 0;
    const endless = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(new Uint8Array(1024).fill(65)); } });
    const r = new StreamReader(endless, { maxLineBytes: 4096 });
    expect(await codeOf(r.readLine(5000))).toEqual({ code: 'too_large', reason: 'line_too_long' });
    expect(pulled).toBeLessThanOrEqual(8);
  });

  it('per-call max overrides the default (the SEARCH cap)', async () => {
    const long = `* SEARCH ${'1 '.repeat(2000)}`;
    const r = new StreamReader(source([`${long}\r\nshort-but-over-default\r\n`]), { maxLineBytes: 16 });
    expect(str(await r.readLine(1000, 10_000))).toBe(long);
    expect(await codeOf(r.readLine(1000))).toEqual({ code: 'too_large', reason: 'line_too_long' });
  });

  it('EOF → upstream_unavailable{eof}, also for a partial line, and stays at EOF', async () => {
    const r = new StreamReader(source(['partial']), { maxLineBytes: 100 });
    expect(await codeOf(r.readLine(1000))).toEqual({ code: 'upstream_unavailable', reason: 'eof' });
    expect(await codeOf(r.readLine(1000))).toEqual({ code: 'upstream_unavailable', reason: 'eof' });
  });

  it('a stream error → upstream_unavailable{read_error} (the error text never escapes)', async () => {
    const s = new ReadableStream<Uint8Array>({ pull(c) { c.error(new Error('ECONNRESET 17.0.0.1 secret')); } });
    const r = new StreamReader(s, { maxLineBytes: 100 });
    expect(await codeOf(r.readLine(1000))).toEqual({ code: 'upstream_unavailable', reason: 'read_error' });
  });

  it('timeout → upstream_unavailable{timeout}; the pending read is reused by the next call', async () => {
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    const s = new ReadableStream<Uint8Array>({ start(c) { ctl = c; } });
    const r = new StreamReader(s, { maxLineBytes: 100 });
    const t0 = Date.now();
    expect(await codeOf(r.readLine(40))).toEqual({ code: 'upstream_unavailable', reason: 'timeout' });
    expect(Date.now() - t0).toBeLessThan(1000);
    const next = r.readLine(1000);
    ctl.enqueue(enc.encode('late line\r\n'));
    expect(str(await next)).toBe('late line');
  });

  it('a zero or negative timeout fails immediately when no line is buffered', async () => {
    const r = new StreamReader(source([], true), { maxLineBytes: 100 });
    expect(await codeOf(r.readLine(0))).toEqual({ code: 'upstream_unavailable', reason: 'timeout' });
    expect(await codeOf(r.readLine(-5))).toEqual({ code: 'upstream_unavailable', reason: 'timeout' });
  });

  it('a buffered line is returned even with a zero timeout', async () => {
    const r = new StreamReader(source(['a\r\nb\r\n']), { maxLineBytes: 10 });
    expect(str(await r.readLine(1000))).toBe('a');
    expect(str(await r.readLine(0))).toBe('b');
  });

  it('rejects invalid caps', () => {
    for (const m of [0, -1, 1.5, Number.NaN]) expect(() => new StreamReader(source([]), { maxLineBytes: m })).toThrow(BridgeError);
  });

  it('rejects an invalid per-call max', async () => {
    const r = new StreamReader(source(['a\r\n']), { maxLineBytes: 10 });
    expect((await codeOf(r.readLine(1000, 0))).code).toBe('internal');
  });

  it('accepts non-Uint8Array chunk types (ArrayBuffer, DataView) and rejects junk', async () => {
    const ab = enc.encode('x\r\n').buffer;
    const dv = new DataView(enc.encode('yy\r\n').buffer);
    const r = new StreamReader(new ReadableStream({ start(c) { c.enqueue(ab as unknown as Uint8Array); c.enqueue(dv as unknown as Uint8Array); c.close(); } }), { maxLineBytes: 10 });
    expect(str(await r.readLine(1000))).toBe('x');
    expect(str(await r.readLine(1000))).toBe('yy');
    const junk = new StreamReader(new ReadableStream({ start(c) { c.enqueue(42 as unknown as Uint8Array); } }), { maxLineBytes: 10 });
    expect((await codeOf(junk.readLine(1000))).code).toBe('upstream_unavailable');
  });
});

describe('StreamReader.readExact', () => {
  it('reads literals exactly, across chunks, including CR/LF bytes, then continues line reading', async () => {
    const r = new StreamReader(source(['* 1 FETCH {5}\r\nab', '\r\ncX\r\n)\r\n']), { maxLineBytes: 100 });
    expect(str(await r.readLine(1000))).toBe('* 1 FETCH {5}');
    expect(str(await r.readExact(5, 1000))).toBe('ab\r\nc');
    expect(str(await r.readLine(1000))).toBe('X');
    expect(str(await r.readLine(1000))).toBe(')');
  });

  it('readExact(0) returns empty without reading', async () => {
    const r = new StreamReader(source([], true), { maxLineBytes: 10 });
    expect((await r.readExact(0, 10)).byteLength).toBe(0);
  });

  it('a literal larger than the line cap is allowed (literals are bounded by their caller)', async () => {
    const body = 'z'.repeat(5000);
    const r = new StreamReader(source([body]), { maxLineBytes: 10 });
    expect(str(await r.readExact(5000, 1000))).toBe(body);
  });

  it('EOF before n bytes → upstream_unavailable{eof}; invalid n → internal', async () => {
    const r = new StreamReader(source(['abc']), { maxLineBytes: 10 });
    expect(await codeOf(r.readExact(5, 1000))).toEqual({ code: 'upstream_unavailable', reason: 'eof' });
    const r2 = new StreamReader(source(['abc']), { maxLineBytes: 10 });
    for (const n of [-1, 1.5, Number.NaN]) expect((await codeOf(r2.readExact(n, 1000))).code).toBe('internal');
  });

  it('times out on a stalled literal', async () => {
    const r = new StreamReader(source(['ab'], true), { maxLineBytes: 10 });
    expect(await codeOf(r.readExact(5, 40))).toEqual({ code: 'upstream_unavailable', reason: 'timeout' });
  });

  it('copies out of the internal buffer (later reads never mutate a returned line)', async () => {
    const r = new StreamReader(source(['aaaa\r\n', 'bbbb\r\n']), { maxLineBytes: 10 });
    const first = await r.readLine(1000);
    await r.readLine(1000);
    expect(str(first)).toBe('aaaa');
  });
});

describe('StreamReader.release (STARTTLS guard)', () => {
  it('releases the lock when nothing is buffered, so the stream can be re-read', async () => {
    const s = source(['220 ready\r\n', 'next\r\n']);
    const r = new StreamReader(s, { maxLineBytes: 100 });
    expect(str(await r.readLine(1000))).toBe('220 ready');
    r.release();
    expect(s.locked).toBe(false);
    r.release(); // idempotent
    expect((await codeOf(r.readLine(1000))).code).toBe('internal');
  });

  it('refuses to release while bytes injected after the STARTTLS reply are buffered', async () => {
    const r = new StreamReader(source(['220 2.0.0 Ready to start TLS\r\n250-INJECTED\r\n']), { maxLineBytes: 100 });
    expect(str(await r.readLine(1000))).toBe('220 2.0.0 Ready to start TLS');
    expect(await codeOf(() => r.release())).toEqual({ code: 'upstream_unavailable', reason: 'unexpected_buffered_data' });
  });

  it('refuses even a single buffered byte, and a partial line', async () => {
    const r = new StreamReader(source(['220 go\r\nX']), { maxLineBytes: 100 });
    await r.readLine(1000);
    // The 'X' may arrive with the same chunk.
    expect((await codeOf(() => r.release())).code).toBe('upstream_unavailable');
  });

  it('refuses while a read is still pending (e.g. after a timeout)', async () => {
    const r = new StreamReader(source([], true), { maxLineBytes: 100 });
    await codeOf(r.readLine(20));
    expect(await codeOf(() => r.release())).toEqual({ code: 'upstream_unavailable', reason: 'unexpected_buffered_data' });
  });

  it('works with ScriptedTransport through a full STARTTLS upgrade', async () => {
    const t = new ScriptedTransport([{ s: '220 smtp ready' }, { c: 'STARTTLS' }, { s: '220 go ahead' }, { tls: true }, { s: '250 hello over tls' }]);
    const r1 = new StreamReader(t.readable, { maxLineBytes: 100 });
    const w1 = new StreamWriter(t.writable);
    expect(str(await r1.readLine(1000))).toBe('220 smtp ready');
    await w1.write('STARTTLS\r\n');
    expect(str(await r1.readLine(1000))).toBe('220 go ahead');
    r1.release();
    w1.release();
    const t2 = t.startTls();
    const r2 = new StreamReader(t2.readable, { maxLineBytes: 100 });
    expect(str(await r2.readLine(1000))).toBe('250 hello over tls');
    t.assertDone();
  });

  it('detects data the server pipelined in the same segment as its STARTTLS reply', async () => {
    const t = new ScriptedTransport([{ c: 'STARTTLS' }, { s: '220 go ahead\r\n250 AUTH PLAIN\r\n' }]);
    const r = new StreamReader(t.readable, { maxLineBytes: 100 });
    const w = new StreamWriter(t.writable);
    await w.write('STARTTLS\r\n');
    expect(str(await r.readLine(1000))).toBe('220 go ahead');
    expect((await codeOf(() => r.release())).code).toBe('upstream_unavailable');
  });
});

describe('StreamWriter', () => {
  it('writes strings as UTF-8 and bytes as-is', async () => {
    const got: number[] = [];
    const w = new StreamWriter(new WritableStream<Uint8Array>({ write(c) { got.push(...c); } }));
    await w.write('é\r\n');
    await w.write(new Uint8Array([1, 2]));
    expect(got).toEqual([0xc3, 0xa9, 13, 10, 1, 2]);
  });

  it('maps a sink failure to upstream_unavailable{write_error}', async () => {
    const w = new StreamWriter(new WritableStream<Uint8Array>({ write() { throw new Error('EPIPE secret'); } }));
    expect(await codeOf(w.write('x'))).toEqual({ code: 'upstream_unavailable', reason: 'write_error' });
  });

  it('refuses writes after release and releases the lock once', async () => {
    const ws = new WritableStream<Uint8Array>();
    const w = new StreamWriter(ws);
    w.release();
    w.release();
    expect(ws.locked).toBe(false);
    expect((await codeOf(w.write('x'))).code).toBe('internal');
  });
});
