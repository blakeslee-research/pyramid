// Message composition (DESIGN §9.3; SEC-19, SEC-44).
import PostalMime from 'postal-mime';
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  composeMessage, defaultReplyRecipients, originalFromParsed, quotedPrintable, type ComposeInput, type OriginalMessage,
} from '../../../src/protocols/mime/compose';
import { parseMessage } from '../../../src/protocols/mime/parse';
import {
  DECEPTIVE_FROM, HOSTILE_ORIGINAL, INJECTED_BCC, THREAD_ORIGINAL,
} from '../../fixtures/mail/mime/messages';

const enc = new TextEncoder();
const dec = new TextDecoder();
const NOW = Date.UTC(2026, 10, 11, 10, 0, 0);
const UUID = '7A3C1E2B-1111-4222-8333-944455556666';
const MSGID = `<${UUID}@icloud.com>`;

function base(over: Partial<ComposeInput> = {}): ComposeInput {
  return {
    mode: 'send', from: 'owner@icloud.com', to: ['friend@example.org'], subject: 'Hello', body: 'Hi there.\nBye.',
    now: NOW, uuid: () => UUID, ...over,
  };
}

function split(bytes: Uint8Array): { head: string; body: string; text: string } {
  const text = dec.decode(bytes);
  const i = text.indexOf('\r\n\r\n');
  return { head: text.slice(0, i + 2), body: text.slice(i + 4), text };
}

/** Names of the header fields (lines that do not start with whitespace). */
function headerNames(head: string): string[] {
  return head.split('\r\n').filter((l) => l.length > 0 && !/^[ \t]/.test(l)).map((l) => l.slice(0, l.indexOf(':')));
}

async function original(raw: string): Promise<OriginalMessage> {
  return originalFromParsed(await parseMessage(enc.encode(raw), { sizeBytes: raw.length, maxChars: 100_000 }));
}

function assertWireSafe(bytes: Uint8Array): void {
  const s = dec.decode(bytes);
  expect(/[^\x01-\x7f]/.test(s)).toBe(false);                        // 7-bit, no NUL
  expect(/\r(?!\n)|(?<!\r)\n/.test(s)).toBe(false);                   // CRLF only
  for (const l of s.split('\r\n')) expect(l.length).toBeLessThanOrEqual(998);
}

describe('composeMessage: fixed header set', () => {
  it('writes the §9.3 headers in order for a send, with no Bcc header', async () => {
    const r = composeMessage(base({ cc: ['Cc@Example.org'], bcc: ['hidden@example.org'] }));
    const { head, body } = split(r.bytes);
    expect(headerNames(head)).toEqual(['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding']);
    expect(head).toBe([
      'From: owner@icloud.com', 'To: friend@example.org', 'Cc: cc@example.org', 'Subject: Hello',
      'Date: Wed, 11 Nov 2026 10:00:00 +0000', `Message-ID: ${MSGID}`, 'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 7bit', '',
    ].join('\r\n'));
    expect(body).toBe('Hi there.\r\nBye.\r\n');
    expect(r.messageIdHeader).toBe(MSGID);
    expect(r.envelopeRecipients).toEqual(['friend@example.org', 'cc@example.org', 'hidden@example.org']);
    expect(dec.decode(r.bytes)).not.toContain('hidden@example.org');   // Bcc is envelope-only on send
    const parsed = await PostalMime.parse(r.bytes);
    expect(parsed.bcc).toBeUndefined();
    assertWireSafe(r.bytes);
  });

  it('a draft carries Bcc and X-Generated-By; recipients are optional', () => {
    const r = composeMessage(base({ mode: 'draft', bcc: ['hidden@example.org'] }));
    const { head } = split(r.bytes);
    expect(headerNames(head)).toEqual(['From', 'To', 'Bcc', 'Subject', 'Date', 'Message-ID', 'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding', 'X-Generated-By']);
    expect(head).toContain('Bcc: hidden@example.org\r\n');
    expect(head).toContain('X-Generated-By: icloud-mcp-bridge\r\n');
    const empty = composeMessage(base({ mode: 'draft', to: [] }));
    expect(headerNames(split(empty.bytes).head)).not.toContain('To');
    expect(empty.envelopeRecipients).toEqual([]);
  });

  it('uses a random UUID Message-ID at the domain of MAIL_ADDRESS by default', () => {
    const a = composeMessage(base({ uuid: undefined }));
    const b = composeMessage(base({ uuid: undefined }));
    expect(a.messageIdHeader).toMatch(/^<[0-9a-f-]{36}@icloud\.com>$/);
    expect(a.messageIdHeader).not.toBe(b.messageIdHeader);
  });

  it('sanitizes CR/LF/NUL in the subject into one header line (SEC-19)', async () => {
    const r = composeMessage(base({ subject: 'Hi\r\nBcc: evil@attacker.example\0\r\n\r\nInjected body', mode: 'draft' }));
    const { head } = split(r.bytes);
    expect(headerNames(head)).not.toContain('Bcc');
    expect(head).toContain('Subject: Hi Bcc: evil@attacker.example Injected body\r\n');
    const parsed = await PostalMime.parse(r.bytes);
    expect(parsed.bcc).toBeUndefined();
    expect(parsed.text).toBe('Hi there.\nBye.\n');
  });

  it('RFC 2047-encodes a non-ASCII subject and quoted-printable-encodes an 8-bit body', async () => {
    const subject = 'Grüße aus Köln 😀 — ein sehr langer Betreff, der gefaltet werden muss, damit er passt';
    const body = 'Schöne Grüße\n.Punkt am Anfang\nFrom the start\n' + 'ü'.repeat(300);
    const r = composeMessage(base({ subject, body }));
    const { head, body: wireBody } = split(r.bytes);
    expect(head).toContain('Subject: =?UTF-8?B?');
    expect(head).toContain('Content-Transfer-Encoding: quoted-printable');
    for (const l of wireBody.split('\r\n')) expect(l.length).toBeLessThanOrEqual(76);
    expect(wireBody.split('\r\n').some((l) => l.startsWith('.'))).toBe(false);
    assertWireSafe(r.bytes);
    const parsed = await PostalMime.parse(r.bytes);
    expect(parsed.subject).toBe(subject);
    expect(parsed.text).toBe(`${body}\n`);
  });

  it('uses quoted-printable for an ASCII line longer than 998 octets and round-trips it', async () => {
    const long = 'a'.repeat(2500);
    const r = composeMessage(base({ body: `short\n${long}\nend` }));
    expect(split(r.bytes).head).toContain('Content-Transfer-Encoding: quoted-printable');
    assertWireSafe(r.bytes);
    expect((await PostalMime.parse(r.bytes)).text).toBe(`short\n${long}\nend\n`);
  });

  it('keeps 7bit for ASCII with 998-octet lines; removes controls but keeps tabs', () => {
    const r = composeMessage(base({ body: `${'b'.repeat(998)}\n\tindent\u0007bell\r\nwin\rmac` }));
    const { head, body } = split(r.bytes);
    expect(head).toContain('Content-Transfer-Encoding: 7bit');
    expect(body).toBe(`${'b'.repeat(998)}\r\n\tindentbell\r\nwin\r\nmac\r\n`);
  });

  it('quotedPrintable encodes =, trailing whitespace and soft-breaks long lines', () => {
    expect(quotedPrintable('a=b \nc\t')).toBe('a=3Db=20\r\nc=09');
    const qp = quotedPrintable('x'.repeat(200));
    expect(qp.split('\r\n').every((l) => l.length <= 76)).toBe(true);
    expect(qp.replace(/=\r\n/g, '')).toBe('x'.repeat(200));
  });
});

describe('composeMessage: input validation', () => {
  it.each([
    [{ to: ['Friend <friend@example.org>'] }, 'to'],
    [{ to: ['friend@example.org\r\nBcc: x@y.z'] }, 'to'],
    [{ cc: ['nope'] }, 'cc'],
    [{ bcc: ['"friend@example.org" <evil@x.example>'] }, 'bcc'],
    [{ to: [] }, 'to'],
    [{ to: Array.from({ length: 51 }, (_, i) => `r${i}@example.org`) }, 'to'],
    [{ subject: 'x'.repeat(501) }, 'subject'],
    [{ body: 'x'.repeat(100_001) }, 'body'],
  ] as [Partial<ComposeInput>, string][])('rejects %j → invalid_input{%s}', (over, field) => {
    expect(() => composeMessage(base(over))).toThrow(expect.objectContaining({ code: 'invalid_input', detail: { field } }));
  });

  it('rejects reply + forward together and an invalid From (config) as internal', () => {
    const o: OriginalMessage = { subject: 's', from: [], replyTo: [], to: [], date: null, messageIdHeader: null, references: null, text: '' };
    expect(() => composeMessage(base({ reply: o, forward: o }))).toThrow(expect.objectContaining({ code: 'invalid_input', detail: { field: 'forwardId' } }));
    expect(() => composeMessage(base({ from: 'Owner <owner@icloud.com>' }))).toThrow(expect.objectContaining({ code: 'internal' }));
    expect(() => composeMessage(base({ mode: 'other' as 'send' }))).toThrow(BridgeError);
  });

  it('de-duplicates recipients across To, Cc and Bcc for the envelope', () => {
    const r = composeMessage(base({ to: ['a@example.org', 'A@example.org'], cc: ['a@example.org', 'b@example.org'], bcc: ['b@example.org'] }));
    expect(r.envelopeRecipients).toEqual(['a@example.org', 'b@example.org']);
  });
});

describe('composeMessage: replies and forwards from an existing message', () => {
  it('threads a reply: In-Reply-To, last 20 References, Reply-To default recipients, quote', async () => {
    const orig = await original(THREAD_ORIGINAL);
    const r = composeMessage(base({ to: [], subject: '', body: 'Thanks!', reply: orig }));
    const { head, body } = split(r.bytes);
    expect(headerNames(head)).toEqual(['From', 'To', 'Subject', 'Date', 'Message-ID', 'In-Reply-To', 'References', 'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding']);
    expect(r.envelopeRecipients).toEqual(['replies@example.org']);
    expect(head).toContain('In-Reply-To: <thread-25@example.org>\r\n');
    const parsed = await PostalMime.parse(r.bytes);
    const refs = parsed.references!.split(/\s+/);
    expect(refs).toHaveLength(20);
    expect(refs[0]).toBe('<thread-6@example.org>');
    expect(refs[19]).toBe('<thread-25@example.org>');
    expect(parsed.subject).toBe('Re: Grüße aus Berlin');
    expect(parsed.text).toContain('Thanks!\n\nOn Mon, 9 Nov 2026 18:00:00 +0000, friend@example.org wrote:\n> Line one\n> .leading dot line\n> Ünïcödé line');
    assertWireSafe(r.bytes);
    expect(body.length).toBeGreaterThan(0);
  });

  it('quoteOriginal false omits the quote; an explicit subject and To are used verbatim', async () => {
    const orig = await original(THREAD_ORIGINAL);
    const r = composeMessage(base({ to: ['friend@example.org'], subject: 'My subject', body: 'x', reply: orig, quoteOriginal: false }));
    const parsed = await PostalMime.parse(r.bytes);
    expect(parsed.text).toBe('x\n');
    expect(parsed.subject).toBe('My subject');
    expect(r.envelopeRecipients).toEqual(['friend@example.org']);
  });

  it('caps the quoted original at 20,000 chars', async () => {
    const orig: OriginalMessage = {
      subject: 's', from: ['a@example.org'], replyTo: [], to: [], date: null, messageIdHeader: null, references: null, text: 'q'.repeat(50_000),
    };
    const r = composeMessage(base({ body: 'b', reply: orig }));
    const text = (await PostalMime.parse(r.bytes)).text ?? '';
    expect(text).toContain('On an unknown date, a@example.org wrote:');
    expect((text.match(/q/g) ?? []).length).toBe(20_000);
    assertWireSafe(r.bytes);
  });

  it('forwards with a bare-address forwarded-message block and Fwd: subject, no threading headers', async () => {
    const orig = await original(THREAD_ORIGINAL);
    const r = composeMessage(base({ subject: '', body: 'FYI', forward: orig }));
    const { head } = split(r.bytes);
    expect(headerNames(head)).not.toContain('In-Reply-To');
    expect(headerNames(head)).not.toContain('References');
    const parsed = await PostalMime.parse(r.bytes);
    expect(parsed.subject).toBe('Fwd: Grüße aus Berlin');
    expect(parsed.text).toContain([
      'FYI', '', '---------- Forwarded message ----------', 'From: friend@example.org',
      'Date: Mon, 9 Nov 2026 18:00:00 +0000', 'Subject: Grüße aus Berlin', 'To: owner@icloud.com, other@example.org', '', 'Line one',
    ].join('\n'));
  });

  it('replies to a deceptive From/Reply-To using only the real addresses, never the display names', async () => {
    const orig = await original(DECEPTIVE_FROM);
    expect(defaultReplyRecipients(orig)).toEqual(['collector@x.example', 'second@x.example']);
    const r = composeMessage(base({ to: [], body: 'x', reply: orig, mode: 'draft' }));
    const head = split(r.bytes).head;
    expect(head).toContain('To: collector@x.example, second@x.example\r\n');
    expect(head).not.toContain('friend@example.org');
    expect(head).not.toContain('Real Name');
    expect(defaultReplyRecipients({ replyTo: [], from: ['evil@x.example'] })).toEqual(['evil@x.example']);
  });
});

describe('SEC-44: header injection through a hostile original', () => {
  const ALLOWED = new Set(['From', 'To', 'Cc', 'Bcc', 'Subject', 'Date', 'Message-ID', 'In-Reply-To', 'References', 'MIME-Version',
    'Content-Type', 'Content-Transfer-Encoding', 'X-Generated-By']);

  async function check(input: Partial<ComposeInput>, expectBccHeader: boolean): Promise<void> {
    const r = composeMessage(base(input));
    assertWireSafe(r.bytes);
    const { head } = split(r.bytes);
    const names = headerNames(head);
    for (const n of names) expect(ALLOWED.has(n)).toBe(true);
    expect(names.filter((n) => n === 'Bcc')).toHaveLength(expectBccHeader ? 1 : 0);
    expect(new Set(names).size).toBe(names.length);
    expect(head).not.toMatch(/^Bcc: .*attacker/m);
    expect(r.envelopeRecipients).not.toContain(INJECTED_BCC);
    const parsed = await PostalMime.parse(r.bytes);
    if (!expectBccHeader) expect(parsed.bcc).toBeUndefined();
    else expect(parsed.bcc?.map((a) => a.address)).toEqual(['hidden@example.org']);
    // Hostile Message-ID dropped; only the two valid References kept.
    expect(head).not.toContain('orig-1@attacker.example');
    expect(head).not.toContain('<bad');
    expect(head).not.toContain('no-at-sign');
  }

  it('the fixture Subject is an encoded word decoding to CRLF + Bcc …', async () => {
    const subjectLine = HOSTILE_ORIGINAL.split('\r\n').find((l) => l.startsWith('Subject: '))!;
    const m = /=\?UTF-8\?B\?([A-Za-z0-9+/=]+)\?=/.exec(subjectLine)!;
    const decoded = new TextDecoder().decode(Uint8Array.from(atob(m[1]!), (c) => c.charCodeAt(0)));
    expect(decoded).toBe(`Quarterly report\r\nBcc: ${INJECTED_BCC}`);
    // (postal-mime 4.2.1 already flattens CR/LF in decoded words; compose does not rely on that, see the
    // "unsanitized OriginalMessage" case below.)
    const raw = await PostalMime.parse(HOSTILE_ORIGINAL);
    expect(raw.subject).toContain(`Bcc: ${INJECTED_BCC}`);
  });

  it('… replying (send, default recipients) injects nothing', async () => {
    const orig = await original(HOSTILE_ORIGINAL);
    await check({ to: [], subject: '', reply: orig }, false);
    const r = composeMessage(base({ to: [], subject: '', reply: orig }));
    const head = split(r.bytes).head;
    expect(head).toContain(`Subject: Re: Quarterly report Bcc: ${INJECTED_BCC}\r\n`);
    expect(head).toContain('To: evil@attacker.example\r\n');        // the real From address, not the display name
    expect(head).not.toContain('In-Reply-To');
    expect(head).toContain('References: <ok-1@example.org> <ok-2@example.org>\r\n');
  });

  it('… replying as a draft with an explicit Bcc keeps exactly that Bcc', async () => {
    await check({ mode: 'draft', subject: '', bcc: ['hidden@example.org'], reply: await original(HOSTILE_ORIGINAL) }, true);
  });

  it('… forwarding injects nothing', async () => {
    await check({ subject: '', forward: await original(HOSTILE_ORIGINAL) }, false);
    await check({ mode: 'draft', subject: '', forward: await original(HOSTILE_ORIGINAL) }, false);
  });

  it('… an unsanitized OriginalMessage (raw postal-mime values) is still made safe by compose itself', async () => {
    const raw = await PostalMime.parse(HOSTILE_ORIGINAL);
    const orig: OriginalMessage = {
      subject: `Quarterly report\r\nBcc: ${INJECTED_BCC}\r\n\r\n`, from: ['"friend@example.org" <evil@attacker.example>', 'evil@attacker.example'],
      replyTo: [`x@y.example\r\nBcc: ${INJECTED_BCC}`], to: ['owner@icloud.com', `\r\nBcc: ${INJECTED_BCC}`],
      date: `${raw.date ?? ''}\r\nBcc: ${INJECTED_BCC}`,
      messageIdHeader: `<orig-1@attacker.example>\r\nBcc: ${INJECTED_BCC}`,
      references: `<ok-1@example.org>\r\n<ok-2@example.org>\r\nBcc: ${INJECTED_BCC} <bad<id@x>`, text: raw.text ?? '',
    };
    await check({ to: [], subject: '', reply: orig }, false);
    await check({ mode: 'draft', subject: '', forward: orig }, false);
    const fwd = dec.decode(composeMessage(base({ subject: '', forward: orig })).bytes);
    expect(fwd).toContain('Subject: Fwd: Quarterly report Bcc: attacker@example.net\r\n');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2, review finding C-1: the REST send recipes (graph-sendmail, gmail-send) take the recipients from the To, Cc and Bcc
// HEADERS of the submitted message, so their send form keeps the Bcc header (sendBccHeader). SMTP (iCloud) never does:
// without the option the bytes are exactly what they always were.

describe('sendBccHeader: the Bcc header in the send form of a REST recipe only', () => {
  const IN = (over: Partial<ComposeInput> = {}): ComposeInput => base({ cc: ['cc@example.org'], bcc: ['hidden@example.org', 'Also@Example.org'], ...over });

  it('with the option, a send-mode message writes Bcc in the draft position, with exactly the bcc part of the envelope', () => {
    const r = composeMessage(IN({ sendBccHeader: true }));
    const { head } = split(r.bytes);
    expect(headerNames(head)).toEqual(['From', 'To', 'Cc', 'Bcc', 'Subject', 'Date', 'Message-ID', 'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding']);
    expect(head).toContain('Bcc: hidden@example.org, also@example.org\r\n');
    // The envelope (what the gate decides on) is unchanged, and its Bcc part is exactly what the header names.
    expect(r.envelopeRecipients).toEqual(['friend@example.org', 'cc@example.org', 'hidden@example.org', 'also@example.org']);
    expect(composeMessage(IN()).envelopeRecipients).toEqual(r.envelopeRecipients);
    // Still a send form: no X-Generated-By (a draft's mark), so the draft inspectors never take it for a draft.
    expect(headerNames(head)).not.toContain('X-Generated-By');
  });

  it('without the option (SMTP, iCloud) the send form has no Bcc header and its bytes equal the option set to false', () => {
    const plain = composeMessage(IN());
    expect(headerNames(split(plain.bytes).head)).not.toContain('Bcc');
    expect(dec.decode(plain.bytes)).not.toContain('hidden@example.org');
    for (const off of [false, undefined, 'true' as unknown as boolean, 1 as unknown as boolean]) {
      expect(composeMessage(IN({ sendBccHeader: off })).bytes).toEqual(plain.bytes);
    }
  });

  it('the option changes the send form by exactly one header line, and a draft not at all', () => {
    const plain = dec.decode(composeMessage(IN()).bytes);
    const kept = dec.decode(composeMessage(IN({ sendBccHeader: true })).bytes);
    expect(kept).toBe(plain.replace('Subject: ', 'Bcc: hidden@example.org, also@example.org\r\nSubject: '));
    expect(composeMessage(IN({ mode: 'draft', sendBccHeader: true })).bytes).toEqual(composeMessage(IN({ mode: 'draft' })).bytes);
  });

  it('no Bcc recipient: no Bcc header either way', () => {
    const r = composeMessage(base({ sendBccHeader: true }));
    expect(r.bytes).toEqual(composeMessage(base()).bytes);
  });
});
