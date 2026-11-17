// Modified UTF-7 mailbox names (RFC 3501 §5.1.3; DESIGN §9.1 "Quoting", SEC-25).
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { decode, encode, isCanonical } from '../../../src/protocols/imap/utf7';

function codeOf(f: () => unknown): { code: string; detail: unknown } | null {
  try {
    f();
    return null;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, detail: (e as BridgeError).detail };
  }
}

describe('utf7.encode / decode', () => {
  it('matches the RFC 3501 example', () => {
    expect(encode('~peter/mail/台北/日本語')).toBe('~peter/mail/&U,BTFw-/&ZeVnLIqe-');
    expect(decode('~peter/mail/&U,BTFw-/&ZeVnLIqe-')).toBe('~peter/mail/台北/日本語');
  });

  it.each([
    ['INBOX', 'INBOX'],
    ['Sent Messages', 'Sent Messages'],
    ['Ärger', '&AMQ-rger'],
    ['Entwürfe', 'Entw&APw-rfe'],
    ['Äü', '&AMQA,A-'],
    ['Tom & Jerry', 'Tom &- Jerry'],
    ['&&', '&-&-'],
    ['📁 Files', '&2D3cwQ- Files'],
    ['a\tb', 'a&AAk-b'],
    ['Привет', '&BB8EQAQ4BDIENQRC-'],
    ['', ''],
  ])('round-trips %j as %j', (name, wire) => {
    expect(encode(name)).toBe(wire);
    expect(decode(wire)).toBe(name);
    expect(isCanonical(wire)).toBe(true);
  });

  it('never emits characters outside printable ASCII and never encodes printable ASCII', () => {
    const samples = ['Ünïcödé/ñ', '日本', '\u007f\u0080', 'x'.repeat(50) + 'é', '💌💌 & 💌'];
    for (const s of samples) {
      const w = encode(s);
      expect(w).toMatch(/^[\x20-\x7e]*$/);
      expect(decode(w)).toBe(s);
    }
  });

  it('rejects a lone surrogate when encoding (invalid_input{field:folder})', () => {
    expect(codeOf(() => encode('bad\ud800x'))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
    expect(codeOf(() => encode('bad\udc00'))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
    expect(codeOf(() => encode('end\ud83d'))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
  });

  it.each([
    ['&', 'unterminated shift'],
    ['&U,BTFw', 'unterminated run'],
    ['&U/BTFw-', "'/' is not in the modified alphabet"],
    ['&a!b-', 'invalid base64 character'],
    ['&AMR-', 'non-zero padding bits'],
    ['&AMQA-', 'a dangling half code unit'],
    ['&A-', 'too short for a code unit'],
    ['&AGE-', "encoded printable ASCII ('a')"],
    ['&2D0-', 'a lone high surrogate'],
    ['&3AE-', 'a lone low surrogate'],
    ['Ärger', 'raw non-ASCII'],
    ['bell\u0007', 'a raw control character'],
    ['tab\there', 'a raw TAB'],
    ['line\r\nbreak', 'raw CR/LF'],
  ])('rejects %j (%s)', (wire) => {
    expect(codeOf(() => decode(wire))).toEqual({ code: 'upstream_unavailable', detail: { reason: 'mailbox_name_invalid' } });
    expect(isCanonical(wire)).toBe(false);
  });

  it('decodes adjacent shifted runs but reports them as non-canonical', () => {
    expect(decode('&AMQ-&APw-')).toBe('Äü');
    expect(isCanonical('&AMQ-&APw-')).toBe(false);
    expect(isCanonical('&AMQA,A-')).toBe(true);
  });
});
