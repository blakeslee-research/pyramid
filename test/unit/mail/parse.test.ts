// Message parsing (DESIGN §9.1 "Full message", §6.7, §6.8; SEC-30 content hygiene, SEC-44 derived values).
import PostalMime from 'postal-mime';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import {
  extractAttachment, isFullParse, parseHeaderFields, parseMessage, parseRawHeaderFields, snippetFromPartial, toEmailAddresses,
} from '../../../src/protocols/mime/parse';
import {
  DECEPTIVE_FROM, deeplyNested, HIDDEN_MARKERS, HOSTILE_ORIGINAL, HTML_ONLY_HIDDEN, LATIN1, MIXED_TEXT_AND_HTML,
  MULTIPART_ALTERNATIVE, NESTED_MIXED, oversizedMessage, TRUNCATED,
} from '../../fixtures/mail/mime/messages';

const enc = new TextEncoder();
const bytes = (s: string): Uint8Array => enc.encode(s);
const full = (s: string, maxChars = 20_000) => parseMessage(bytes(s), { sizeBytes: bytes(s).byteLength, maxChars });

function assertSafe(text: string): void {
  for (const m of HIDDEN_MARKERS) expect(text).not.toContain(m);
  expect(text).not.toMatch(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/);
  expect(text).not.toMatch(/[\u{e0000}-\u{e007f}]/u);
  expect(text).not.toContain('⟦');
  expect(text).not.toContain('\r');
}

describe('parseMessage: structure', () => {
  it('multipart/alternative → the text part, full parse', async () => {
    const p = await full(MULTIPART_ALTERNATIVE);
    expect(p.bodySource).toBe('text');
    expect(p.body.text.trim()).toBe('Plain version of the message.');
    expect(p.body).toMatchObject({ kind: 'untrusted', truncated: false });
    expect(p.attachments).toEqual([]);
    expect(p.attachmentsComplete).toBe(true);
    expect(p.hasAttachments).toBe(false);
    expect(p.messageIdHeader).toBe('<alt-1@example.org>');
    expect(p.from).toEqual([{ name: 'Friend', address: 'friend@example.org' }]);
    expect(p.date).toBe('2026-11-09T18:00:00.000Z');
    expect(p.subject.text).toBe('alt');
  });

  it('nested multipart with attachments: metadata, readability, text-like extraction only', async () => {
    const raw = bytes(NESTED_MIXED);
    const p = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 20_000 });
    expect(p.body.text.trim()).toBe('See the attached report.');
    expect(p.hasAttachments).toBe(true);
    const byType = new Map(p.attachments.map((a) => [a.mimeType, a]));
    expect([...byType.keys()].sort()).toEqual(['application/pdf', 'message/rfc822', 'text/csv', 'text/html']);
    expect(p.attachments.map((a) => a.index)).toEqual([0, 1, 2, 3]);
    expect(byType.get('text/csv')).toMatchObject({ readable: true, inline: false, filename: { text: 'data.csv' } });
    expect(byType.get('application/pdf')).toMatchObject({ readable: false, sizeBytes: 13, filename: { text: 'r.pdf' } });
    expect(byType.get('message/rfc822')).toMatchObject({ readable: true });
    // An encoded filename carrying CRLF is header-sanitized.
    expect(byType.get('text/html')!.filename!.text).toBe('évil Bcc: x@y.z.html');

    const csv = await extractAttachment(raw, byType.get('text/csv')!.index, { sizeBytes: raw.byteLength, maxChars: 1000 });
    expect(csv).toMatchObject({ mimeType: 'text/csv' });
    expect(csv.text.text.trim()).toBe('a,b\n1,2');
    const eml = await extractAttachment(raw, byType.get('message/rfc822')!.index, { sizeBytes: raw.byteLength, maxChars: 1000 });
    expect(eml.text.text).toContain('Inner body text.');
    const html = await extractAttachment(raw, byType.get('text/html')!.index, { sizeBytes: raw.byteLength, maxChars: 1000 });
    expect(html.text.text).toContain('visible attachment text');
    expect(html.text.text).not.toContain('hidden attachment text');
    await expect(extractAttachment(raw, byType.get('application/pdf')!.index, { sizeBytes: raw.byteLength, maxChars: 1000 }))
      .rejects.toMatchObject({ code: 'unsupported', detail: { reason: 'binary_attachment' } });
    await expect(extractAttachment(raw, 99, { sizeBytes: raw.byteLength, maxChars: 1000 })).rejects.toMatchObject({ code: 'not_found' });
    await expect(extractAttachment(raw, -1, { sizeBytes: raw.byteLength, maxChars: 1000 })).rejects.toMatchObject({ code: 'invalid_input' });
  });

  it('non-UTF-8 charsets: ISO-8859-1 body and subject, ISO-8859-1 and windows-1252 attachments', async () => {
    const raw = bytes(LATIN1);
    const p = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 20_000 });
    expect(p.subject.text).toBe('Grüße');
    expect(p.body.text.trim()).toBe('Schöne Grüße aus Köln');
    expect(p.from).toEqual([{ name: 'Jürgen', address: 'juergen@example.de' }]);
    const notiz = p.attachments.find((a) => a.filename?.text === 'notiz.txt')!;
    const quotes = p.attachments.find((a) => a.filename?.text === 'quotes.txt')!;
    expect((await extractAttachment(raw, notiz.index, { sizeBytes: raw.byteLength, maxChars: 100 })).text.text).toBe('café & crème');
    expect((await extractAttachment(raw, quotes.index, { sizeBytes: raw.byteLength, maxChars: 100 })).text.text).toBe('“quote” €');
  });

  it('truncates the body at maxChars and reports the original length', async () => {
    const p = await full(MULTIPART_ALTERNATIVE, 10);
    expect(p.body.text).toBe('Plain vers');
    expect(p.body.truncated).toBe(true);
    expect(p.body.originalChars).toBeGreaterThan(10);
  });

  it('excessive MIME nesting → too_large{mime_limits}', async () => {
    await expect(full(deeplyNested(30))).rejects.toMatchObject({ code: 'too_large', detail: { reason: 'mime_limits' } });
  });
});

describe('parseMessage: untrusted content', () => {
  it('HTML-only with hidden text, tracking pixel, comments, script/style and invisible chars → safe text', async () => {
    const p = await full(HTML_ONLY_HIDDEN);
    expect(p.bodySource).toBe('html');
    expect(p.body.text).toContain('Visible greeting.');
    expect(p.body.text).toContain('the document [https://example.org/doc]');
    expect(p.body.text).toMatch(/Zero ?width and tag chars; fake marker \[untrusted\]\./);
    assertSafe(p.body.text);
  });

  it('a separate (non-alternative) HTML part is never taken from postal-mime\'s own text rendering', async () => {
    const raw = await PostalMime.parse(MIXED_TEXT_AND_HTML);
    expect(raw.text).toContain('HIDDEN-DISPLAY-NONE');   // the risk this guards against
    const p = await full(MIXED_TEXT_AND_HTML);
    expect(p.bodySource).toBe('html');
    expect(p.body.text).toContain('Plain part.');
    expect(p.body.text).toContain('Html part.');
    assertSafe(p.body.text);
  });

  it('deceptive display names are dropped; groups flattened; invalid addresses dropped', async () => {
    const p = await full(DECEPTIVE_FROM);
    expect(p.from).toEqual([{ name: null, address: 'evil@x.example' }]);
    expect(p.replyTo).toEqual([{ name: null, address: 'collector@x.example' }, { name: 'Real Name', address: 'second@x.example' }]);
    expect(p.to).toEqual([{ name: 'Owner', address: 'owner@icloud.com' }]);
    expect(p.cc.map((a) => a.address)).toEqual(['a@example.org', 'b@example.org']);
    expect(toEmailAddresses([{ name: 'x', address: 'not an address' }, { name: 'n\r\nm', address: 'OK@Example.org' }]))
      .toEqual([{ name: 'n m', address: 'ok@example.org' }]);
  });

  it('hostile Subject / Message-ID / References are sanitized or dropped', async () => {
    const p = await full(HOSTILE_ORIGINAL);
    expect(p.subject.text).toBe('Quarterly report Bcc: attacker@example.net');
    expect(p.messageIdHeader).toBeNull();
    expect(p.inReplyTo).toBeNull();
    expect(p.references).toEqual(['<ok-1@example.org>', '<ok-2@example.org>']);
    expect(p.from).toEqual([{ name: null, address: 'evil@attacker.example' }]);
  });
});

describe('parseMessage: size thresholds', () => {
  it('isFullParse uses LIMITS.fullParseMaxBytes', () => {
    expect(isFullParse(LIMITS.fullParseMaxBytes)).toBe(true);
    expect(isFullParse(LIMITS.fullParseMaxBytes + 1)).toBe(false);
    expect(isFullParse(Number.NaN)).toBe(false);
  });

  it('a message above the full-parse limit takes the partial path: truncated, attachments incomplete and unreadable', async () => {
    const raw = oversizedMessage();
    expect(raw.byteLength).toBeGreaterThan(LIMITS.fullParseMaxBytes);
    const p = await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 20_000 });
    expect(p.attachmentsComplete).toBe(false);
    expect(p.body.truncated).toBe(true);
    expect(p.body.text).toContain('The body before a huge attachment.');
    expect(p.attachments.length).toBeGreaterThan(0);
    expect(p.attachments.every((a) => !a.readable)).toBe(true);
    expect(p.attachments[0]!.sizeBytes).toBeLessThanOrEqual(LIMITS.partialFetchBytes);
    await expect(extractAttachment(raw, 0, { sizeBytes: raw.byteLength, maxChars: 1000 }))
      .rejects.toMatchObject({ code: 'too_large', detail: { limit: 4_194_304 } });
  });

  it('a partial fetch (RFC822.SIZE above the limit) tolerates a message cut mid-part', async () => {
    const p = await parseMessage(bytes(TRUNCATED), { sizeBytes: 5 * 1024 * 1024, maxChars: 20_000 });
    expect(p.attachmentsComplete).toBe(false);
    expect(p.body.truncated).toBe(true);
    expect(p.body.text.trim()).toBe('Start of a very large message.');
    expect(p.attachments).toHaveLength(1);
    expect(p.attachments[0]).toMatchObject({ mimeType: 'application/zip', readable: false });
    await expect(extractAttachment(bytes(TRUNCATED), 0, { sizeBytes: 5 * 1024 * 1024, maxChars: 1000 }))
      .rejects.toMatchObject({ code: 'too_large' });
  });
});

describe('listing helpers', () => {
  it('parseHeaderFields reads the header block and flags multipart/mixed', async () => {
    const head = (s: string): Uint8Array => bytes(s.slice(0, s.indexOf('\r\n\r\n') + 2));
    const mixed = await parseHeaderFields(head(NESTED_MIXED));
    expect(mixed).toMatchObject({ hasAttachments: true, messageIdHeader: '<mixed-1@example.org>', subject: { text: 'report' } });
    expect(mixed.from).toEqual([{ name: 'Friend', address: 'friend@example.org' }]);
    const alt = await parseHeaderFields(head(MULTIPART_ALTERNATIVE));
    expect(alt.hasAttachments).toBeNull();
    const hostile = await parseHeaderFields(head(HOSTILE_ORIGINAL));
    expect(hostile.subject.text).toBe('Quarterly report Bcc: attacker@example.net');
    expect(hostile.messageIdHeader).toBeNull();
  });

  it('parseRawHeaderFields reads the same block without leaving out an address; null when the block cannot be parsed', async () => {
    const recipients = Array.from({ length: 201 }, (_, i) => `u${i}@example.org`).join(', ');
    const block = bytes(`From: Nord <a@x_y.example>\r\nTo: Team: "a b"@example.org, plain@example.org;, Nobody\r\nCc: ${recipients}\r\nSubject: =?utf-8?Q?Caf=C3=A9?=\r\n`);
    const raw = await parseRawHeaderFields(block);
    const shown = await parseHeaderFields(block);
    expect(raw!.from).toEqual([{ name: 'Nord', address: 'a@x_y.example' }]);
    expect(raw!.to).toEqual([{ name: '', address: '"a b"@example.org' }, { name: '', address: 'plain@example.org' }, { name: 'Nobody', address: '' }]);
    expect(raw!.cc).toHaveLength(201);
    expect(raw!.subject).toEqual(shown.subject);
    // What the presenters show is unchanged: only the addresses they accept, at most 200.
    expect([shown.from, shown.to, shown.cc.length]).toEqual([[], [{ name: null, address: 'plain@example.org' }], 200]);
    const tooLarge = bytes(`From: a@example.org\r\nTo: ${'x@y.example, '.repeat(170_000)}z@y.example\r\n`);
    expect(await parseRawHeaderFields(tooLarge)).toBeNull();
    expect((await parseHeaderFields(tooLarge)).from).toEqual([]);
  });

  it('snippetFromPartial: safe text, whitespace collapsed, ≤ 240 chars, null when nothing', async () => {
    const s = await snippetFromPartial(bytes(HTML_ONLY_HIDDEN));
    expect(s).not.toBeNull();
    expect(s!.text.startsWith('Visible greeting.')).toBe(true);
    expect(s!.text.length).toBeLessThanOrEqual(240);
    assertSafe(s!.text);
    const alt = await snippetFromPartial(bytes(MULTIPART_ALTERNATIVE));
    expect(alt!.text).toBe('Plain version of the message.');
    const long = await snippetFromPartial(bytes(`Subject: x\r\n\r\n${'word '.repeat(200)}`));
    expect(long!.text).toHaveLength(240);
    expect(long!.truncated).toBe(true);
    expect(await snippetFromPartial(bytes('Subject: x\r\n\r\n'))).toBeNull();
  });
});
