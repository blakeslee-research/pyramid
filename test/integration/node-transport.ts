// Node adapter for the product's socket contract (DESIGN §6.5, §10.4). TEST-ONLY: lives under test/, never importable from src/.
//
// Turns `node:net` / `node:tls` sockets into the `ByteTransport` that src/core/transport.ts defines, and exposes a
// `ConnectFn` with the same signature as the one the Workers egress uses for `cloudflare:sockets` — so the product's
// ImapClient / SmtpClient run unmodified in Node against the local integration servers.
//
//  * `secureTransport: 'on'`       → implicit TLS (IMAPS): `tls.connect`, `opened` resolves on `secureConnect`.
//  * `secureTransport: 'starttls'` → plain TCP; `startTls()` upgrades THE SAME socket with `tls.connect({ socket })`
//                                    (what workerd's `socket.startTls()` does). Callers must release their reader/writer
//                                    locks first; the plain transport's streams are dead afterwards.
//  * `writable.close()` half-closes (FIN) and leaves the readable open; `close()` ends the socket, waits briefly for
//    the peer to close, then destroys it. `allowHalfOpen` is always false: when the peer closes, the socket closes.
//  * Timeouts: a connect timeout (default 10 s) and an optional idle timeout, both surfaced as stream errors.
//
// Trust: only a test CA (or, as a last resort, an explicit `insecureLocalTls`) is accepted, and ONLY for loopback hosts —
// a non-loopback hostname is refused outright, so a misconfigured test can never reach (or skip verification for) a real server.
import { readFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import type { ConnectFn } from '../../src/core/egress';
import type { ByteTransport } from '../../src/core/transport';

export interface NodeTransportOptions {
  /** PEM of the test CA (string/Buffer, or a list). Verification stays ON; the chain must lead to it. */
  ca?: string | Buffer | Array<string | Buffer>;
  /** Convenience: read the CA PEM from this file (the `tls.caPath` in endpoints.json). */
  caPath?: string;
  /** SNI / certificate-name check. IP addresses cannot be sent as SNI, so this defaults to 'localhost' (in the cert's SANs). */
  servername?: string;
  /** Accept ANY server certificate (loopback only). Only for debugging; prefer `ca`. */
  insecureLocalTls?: boolean;
  /** TCP (+ TLS handshake for implicit TLS) must complete within this many ms. Default 10 000. */
  connectTimeoutMs?: number;
  /** Destroy the socket after this many ms without traffic once open. Default 0 = never. */
  idleTimeoutMs?: number;
}

/** True for `localhost`, 127.0.0.0/8, `::1` and IPv4-mapped loopback. */
export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === 'localhost' || h === '::1' || h === '[::1]') return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  return h.startsWith('::ffff:127.');
}

const noop = (): void => undefined;

interface TlsSettings {
  ca: string | Buffer | Array<string | Buffer> | undefined;
  servername: string;
  rejectUnauthorized: boolean;
}

function tlsSettings(o: NodeTransportOptions): TlsSettings {
  const ca = o.ca ?? (o.caPath !== undefined ? readFileSync(o.caPath) : undefined);
  return { ca, servername: o.servername ?? 'localhost', rejectUnauthorized: o.insecureLocalTls !== true };
}

function tlsConnectOptions(s: TlsSettings): tls.ConnectionOptions {
  return {
    servername: s.servername,
    rejectUnauthorized: s.rejectUnauthorized,
    minVersion: 'TLSv1.2',
    ...(s.ca !== undefined ? { ca: s.ca } : {}),
  };
}

/**
 * Wraps one Node socket. `opened` resolves when `openedEvent` fires ('connect' for plain TCP, 'secureConnect' for TLS) and
 * rejects on an earlier error/close/timeout. `upgrade`, when given, becomes `startTls()`.
 */
function wrapSocket(socket: net.Socket, openedEvent: 'connect' | 'secureConnect', o: NodeTransportOptions, upgrade?: () => ByteTransport): ByteTransport {
  const connectTimeoutMs = o.connectTimeoutMs ?? 10_000;
  const idleTimeoutMs = o.idleTimeoutMs ?? 0;

  let isOpen = false;
  let settledClosed = false;
  let resolveOpened!: () => void;
  let rejectOpened!: (e: Error) => void;
  let resolveClosed!: () => void;
  let rejectClosed!: (e: Error) => void;
  const opened = new Promise<void>((res, rej) => { resolveOpened = res; rejectOpened = rej; });
  const closed = new Promise<void>((res, rej) => { resolveClosed = res; rejectClosed = rej; });
  opened.catch(noop);   // a failed connect is reported through the egress's race; never an unhandled rejection
  closed.catch(noop);

  const fail = (err: Error): void => {
    if (!isOpen) rejectOpened(err);
    if (!settledClosed) { settledClosed = true; rejectClosed(err); }
  };

  let dataListener: ((chunk: Buffer) => void) | null = null;
  let endListener: (() => void) | null = null;
  let controllerRef: ReadableStreamDefaultController<Uint8Array> | null = null;
  let streamDone = false;
  const finishStream = (err?: Error): void => {
    if (streamDone) return;
    streamDone = true;
    try { if (err !== undefined) controllerRef?.error(err); else controllerRef?.close(); } catch { /* already closed */ }
  };

  socket.on('error', (err: Error) => { fail(err); finishStream(err); });
  socket.on('close', () => {
    if (!isOpen) rejectOpened(new Error('socket closed before it opened'));
    if (!settledClosed) { settledClosed = true; resolveClosed(); }
    finishStream();
  });
  socket.on('timeout', () => {
    socket.destroy(new Error(isOpen ? 'idle timeout' : 'connect timeout'));
  });
  socket.once(openedEvent, () => {
    isOpen = true;
    socket.setTimeout(idleTimeoutMs);   // 0 disables
    resolveOpened();
  });
  socket.setTimeout(connectTimeoutMs);

  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      controllerRef = controller;
      dataListener = (chunk: Buffer): void => {
        socket.pause();                                   // one chunk per read(): the next pull() resumes
        try { controller.enqueue(new Uint8Array(chunk)); } catch { /* stream already closed */ }
      };
      endListener = (): void => finishStream();
      socket.on('data', dataListener);
      socket.on('end', endListener);
      socket.pause();
    },
    pull() { socket.resume(); },
    cancel() { socket.destroy(); },
  }, { highWaterMark: 0 });

  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      return new Promise<void>((resolve, reject) => {
        socket.write(chunk, (err) => (err ? reject(err) : resolve()));
      });
    },
    close() {   // half-close: send FIN, keep reading
      return new Promise<void>((resolve) => {
        if (socket.destroyed || socket.writableEnded) return resolve();
        socket.end(() => resolve());
        void closed.then(resolve, resolve);
      });
    },
    abort() { socket.destroy(); },
  });

  const transport: ByteTransport = {
    readable,
    writable,
    opened,
    closed,
    async close() {
      if (!socket.destroyed) {
        socket.end();
        const timer = setTimeout(() => socket.destroy(), 1_000);
        await closed.catch(noop);
        clearTimeout(timer);
        socket.destroy();
      }
      await closed.catch(noop);
    },
  };
  if (upgrade === undefined) return transport;
  return {
    ...transport,
    startTls: () => {
      // The plain stream is finished: nothing else may consume this socket's data from here on.
      if (dataListener !== null) socket.off('data', dataListener);
      if (endListener !== null) socket.off('end', endListener);
      streamDone = true;
      return upgrade();
    },
  };
}

/**
 * The Node counterpart of the egress's `ConnectFn` (`(addr, { secureTransport, allowHalfOpen }) => ByteTransport`).
 * Throws synchronously for a non-loopback hostname.
 */
export function createNodeConnect(options: NodeTransportOptions = {}): ConnectFn {
  const settings = tlsSettings(options);
  return (addr, opts) => {
    if (!isLoopbackHost(addr.hostname)) {
      throw new Error(`node-transport: refusing to connect to non-loopback host ${JSON.stringify(addr.hostname)} (test-only adapter)`);
    }
    if (opts.allowHalfOpen !== false) throw new Error('node-transport: allowHalfOpen must be false');
    const tlsOpts = tlsConnectOptions(settings);

    if (opts.secureTransport === 'on') {
      const socket = tls.connect({ host: addr.hostname, port: addr.port, ...tlsOpts });   // allowHalfOpen defaults to false
      return wrapSocket(socket, 'secureConnect', options);
    }

    const raw = net.connect({ host: addr.hostname, port: addr.port, allowHalfOpen: false });
    return wrapSocket(raw, 'connect', options, () => {
      const upgraded = tls.connect({ socket: raw, ...tlsOpts });
      return wrapSocket(upgraded, 'secureConnect', options);
    });
  };
}
