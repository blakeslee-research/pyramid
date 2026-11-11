// Small raw messages and FETCH-response builders for IMAP tests. Byte-exact: literal lengths are computed from the
// UTF-8 encoding, and a step built here never gets an implicit CRLF from ScriptedTransport (it is a Uint8Array).
import type { ScriptStep } from '../../../fakes/scripted-transport';

const enc = new TextEncoder();

export const HEADER_LUNCH =
  'From: Alice Example <alice@example.org>\r\nTo: owner@icloud.com\r\nSubject: Lunch?\r\n'
  + 'Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMessage-ID: <lunch-1@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n';

export const MESSAGE_LUNCH = `${HEADER_LUNCH}Shall we meet at noon? Grüße, Alice\r\n`;

export const HEADER_INVOICE =
  'From: billing@example.com\r\nTo: owner@icloud.com\r\nSubject: =?UTF-8?B?UmVjaG51bmcgw5Zs?=\r\n'
  + 'Date: Mon, 09 Nov 2026 08:30:00 +0100\r\nMessage-ID: <inv-77@example.com>\r\nContent-Type: multipart/mixed; boundary="b1"\r\n\r\n';

export function bytes(s: string | Uint8Array): Uint8Array {
  return typeof s === 'string' ? enc.encode(s) : s;
}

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

/** One wire response: text pieces and literal payloads alternate; each literal is announced as `{n}` + CRLF. */
export function wire(...pieces: (string | { literal: string | Uint8Array })[]): Uint8Array {
  const out: Uint8Array[] = [];
  for (const p of pieces) {
    if (typeof p === 'string') {
      out.push(enc.encode(p));
    } else {
      const body = bytes(p.literal);
      out.push(enc.encode(`{${body.byteLength}}\r\n`), body);
    }
  }
  out.push(enc.encode('\r\n'));
  return concat(out);
}

/** The bytes as one server step, or split into chunks of `chunk` bytes (a literal arriving across many reads). */
export function serverSteps(data: Uint8Array, chunk?: number): ScriptStep[] {
  if (chunk === undefined) return [{ s: data }];
  const steps: ScriptStep[] = [];
  for (let i = 0; i < data.byteLength; i += chunk) steps.push({ s: data.slice(i, i + chunk) });
  return steps;
}
