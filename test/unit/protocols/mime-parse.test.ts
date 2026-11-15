// The message parser's body rules (src/protocols/mime/parse.ts, wired to src/core/body-text.ts, src/core/link-render.ts and
// src/core/list-unsubscribe.ts): which body version is shown (the body-choice rule in read mode; the old choice for
// snippets), how a long body is cut (start and end when the true end of the message is here, the start only otherwise),
// the neutralization of the reserved brackets on every body, attachment and snippet path and its designed limit (header
// values keep them), the link rendering of HTML snippets, and the unsubscribe value. The older parser tests stay in
// test/unit/mail/parse.test.ts. Unusual characters are built from code points.
import { describe, expect, it } from 'vitest';
import { BODY_CUT, MIDDLE_MARKER, visibleChars } from '../../../src/core/body-text';
import { htmlToSafeFullText, sanitizeBodyText, sanitizeText, truncateChars } from '../../../src/core/content';
import { LIMITS } from '../../../src/core/limits';
import { LINK_MARKERS } from '../../../src/core/link-render';
import { extractAttachment, parseMessage, type ParsedMessage, snippetFromPartial } from '../../../src/protocols/mime/parse';
import { b64, MULTIPART_ALTERNATIVE, NESTED_MIXED, word } from '../../fixtures/mail/mime/messages';
import * as NL from '../../fixtures/mail/mime/newsletters';

const enc = new TextEncoder();
const ch = (cp: number): string => String.fromCodePoint(cp);
const L = ch(0x27ea);
const R = ch(0x27eb);
const GL = ch(0x00ab);
const GR = ch(0x00bb);
const S_OPEN = ch(0xe000);
const S_CLOSE = ch(0xe001);
const MIDDLE_WORDS = MIDDLE_MARKER.trim();
const SERVER_MARKERS: readonly string[] = [...Object.values(LINK_MARKERS), MIDDLE_WORDS];
const count = (s: string, sub: string): number => s.split(sub).length - 1;

const bytesOf = (raw: string | Uint8Array): Uint8Array => (typeof raw === 'string' ? enc.encode(raw) : raw);
async function parse(raw: string | Uint8Array, maxChars = 20_000, o: { sizeBytes?: number; endKnown?: boolean } = {}): Promise<ParsedMessage> {
  const b = bytesOf(raw);
  return parseMessage(b, { sizeBytes: o.sizeBytes ?? b.byteLength, maxChars, ...(o.endKnown !== undefined ? { endKnown: o.endKnown } : {}) });
}

/**
 * Every reserved bracket in `s` belongs to one of the server's own markers; returns the markers found. HTML-derived text
 * (`html`) also holds no sentinel character (U+E000/U+E001: they mean something only inside the link run, so plain text
 * keeps them as the mail wrote them).
 */
function onlyServerMarkers(s: string, html = false): string[] {
  const spans = [...s.matchAll(new RegExp(`${L}[^${L}${R}]*${R}`, 'g'))].map((m) => m[0]);
  for (const m of spans) expect(SERVER_MARKERS, m).toContain(m);
  expect(count(s, L)).toBe(spans.length);
  expect(count(s, R)).toBe(spans.length);
  if (html) expect(s.includes(S_OPEN) || s.includes(S_CLOSE)).toBe(false);
  return spans;
}

const lines = (...l: string[]): string => l.join('\r\n');
function plainMessage(body: string, extra: readonly string[] = []): string {
  return lines('From: friend@example.org', 'To: owner@icloud.com', 'Subject: s', ...extra, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', '', body, '');
}
function htmlMessage(html: string, extra: readonly string[] = []): string {
  return lines('From: news@example.org', 'To: owner@icloud.com', 'Subject: s', ...extra, 'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '', html, '');
}
/** A message over the full-parse limit: a text body, then an attachment of about 4.5 MiB (the partial path reads 2 MiB). */
function oversized(body: string, extra: readonly string[] = []): Uint8Array {
  const head = lines(
    'From: friend@example.org', 'To: owner@icloud.com', 'Subject: huge', ...extra, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="H"',
    '', '--H', 'Content-Type: text/plain; charset=utf-8', '', body, '--H', 'Content-Type: text/plain; charset=utf-8; name="log.txt"',
    'Content-Disposition: attachment; filename="log.txt"', 'Content-Transfer-Encoding: base64', '', '',
  );
  const line = `${b64('x'.repeat(57))}\r\n`;
  return enc.encode(`${head}${line.repeat(Math.ceil((4.5 * 1024 * 1024) / line.length))}--H--\r\n`);
}
/** Numbered lines, about 66 characters each. */
const numbered = (n: number): string => Array.from({ length: n }, (_, i) => `Line ${String(i + 1).padStart(4, '0')}: ${'lorem ipsum dolor sit amet '.repeat(2).trim()}`).join('\r\n');

// ---------------------------------------------------------------------------------------------------------------------

describe('body choice (read mode): the HTML version when the plain one is much thinner', () => {
  const PLANNED: readonly (readonly [keyof typeof NL, ParsedMessage['bodySource']])[] = [
    ['N1_STUB_PLAIN', 'html'], ['N2_FULL_PLAIN', 'text'], ['N3_HTML_ONLY_TRACKING', 'html'], ['N3B_CLICK_HERE', 'html'], ['N4_LONG_HTML', 'html'],
    ['N5_LIST_HEADERS', 'html'], ['FAITHFUL_SHORTER_PLAIN', 'text'], ['HIDDEN_HEAVY_HTML', 'text'], ['LINK_HEAVY_HTML', 'text'],
    ['WHITESPACE_ONLY_PLAIN', 'html'], ['HTML_ONLY_SHORT', 'html'], ['PLAIN_ONLY_SHORT', 'text'], ['IMPURE_MIXED', 'html'], ['EMPTY_BODY', 'none'],
    ['MARKER_IMITATION_PLAIN', 'text'], ['MARKER_IMITATION_HTML', 'html'],
  ];
  it.each(PLANNED)('%s → %s', async (name, source) => {
    expect((await parse(NL[name] as string)).bodySource).toBe(source);
  });

  it('every threshold case, with and without padding of the plain part', async () => {
    for (const c of NL.THRESHOLD_CASES) {
      for (const padding of ['none', 'whitespace', 'invisible'] as const) {
        expect((await parse(NL.thresholdMessage(c.plainVisible, c.htmlVisible, padding))).bodySource, `${c.name} ${padding}`).toBe(c.expected);
      }
    }
  });

  it('the stub newsletter (N1) shows its HTML version, footer and unsubscribe link included', async () => {
    const p = await parse(NL.N1_STUB_PLAIN);
    expect(p.body.text).toContain(`[${NL.N1_VIEW_URL}]`);
    expect(p.body.text).toContain('SPRING CATALOGUE');
    expect(p.body.text).toContain(`Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    expect(p.body.truncated).toBe(false);
    expect('middleCut' in p.body).toBe(false);
  });

  it('a faithful plain part stays: the plain text is returned as before (sanitized)', async () => {
    const p = await parse(MULTIPART_ALTERNATIVE);
    expect(p.bodySource).toBe('text');
    expect(p.body.text.trim()).toBe('Plain version of the message.');
    expect((await parse(NESTED_MIXED)).body.text.trim()).toBe('See the attached report.');
  });
});

describe('cutting a long body: start and end when the true end is here, the start only otherwise', () => {
  it('the long newsletter (N4) at 1,000, 20,000 and 100,000: the footer last, the marker once, within the budget', async () => {
    const full = await parse(NL.N4_LONG_HTML, 10_000_000);
    expect(full.body.truncated).toBe(false);
    expect('middleCut' in full.body).toBe(false);
    for (const max of [1_000, 20_000, 100_000]) {
      const p = await parse(NL.N4_LONG_HTML, max);
      const t = p.body.text;
      expect(t.length).toBeLessThanOrEqual(max);
      expect(count(t, MIDDLE_MARKER)).toBe(1);
      expect(t.startsWith('Paragraph 0001:')).toBe(true);
      expect(t.endsWith(NL.N4_FOOTER_TEXT)).toBe(true);
      expect(p.body).toMatchObject({ kind: 'untrusted', truncated: true, originalChars: full.body.text.length, middleCut: true });
      const at = t.indexOf(MIDDLE_MARKER);
      const head = t.slice(0, at);
      const tail = t.slice(at + MIDDLE_MARKER.length);
      expect(full.body.text.startsWith(head) && full.body.text.endsWith(tail)).toBe(true);
      expect(tail.length).toBeLessThanOrEqual(Math.min(Math.floor(max / BODY_CUT.tailDivisor), BODY_CUT.tailMaxChars));
    }
    expect((await parse(NL.N4_LONG_HTML, 20_000)).body.text).toContain(`Unsubscribe [${NL.N4_UNSUBSCRIBE_URL}] ${NL.N4_FOOTER_TEXT}`);
  });

  it('a long plain body is cut the same way, and a body that fits is returned as before', async () => {
    const raw = plainMessage(numbered(600));
    const full = (await parse(raw, 10_000_000)).body.text;
    expect(full.length).toBeGreaterThan(30_000);
    const p = await parse(raw, 20_000);
    expect(p.bodySource).toBe('text');
    expect(count(p.body.text, MIDDLE_MARKER)).toBe(1);
    expect(p.body.text.endsWith(full.slice(-200))).toBe(true);
    expect(p.body.text.length).toBeLessThanOrEqual(20_000);
    const fits = await parse(raw, full.length);
    // The same values as before, plus the (never rendered) flag of a whole body whose end is known.
    expect(fits.body).toEqual({ kind: 'untrusted', text: full, truncated: false, originalChars: full.length, wholeText: true });
  });

  it('below the 1,000 floor the start only is kept, exactly as before (internal callers)', async () => {
    const raw = plainMessage(numbered(600));
    const full = (await parse(raw, 10_000_000)).body.text;
    for (const max of [10, 500, 999]) {
      const p = await parse(raw, max);
      expect(p.body).toEqual({ kind: 'untrusted', text: truncateChars(full, max).text, truncated: true, originalChars: full.length });
    }
  });

  it('a message over the full-parse limit keeps its start only: the end of a 2 MiB slice is not the end of the email', async () => {
    const raw = oversized(numbered(600));
    expect(raw.byteLength).toBeGreaterThan(LIMITS.fullParseMaxBytes);
    const whole = (await parse(raw, 10_000_000)).body.text;
    expect(whole.length).toBeGreaterThan(30_000);
    const p = await parse(raw, 20_000);
    expect(p.attachmentsComplete).toBe(false);
    expect(p.body).toEqual({ kind: 'untrusted', text: truncateChars(whole, 20_000).text, truncated: true, originalChars: whole.length });
    expect(p.body.text.includes(L)).toBe(false);
    // An RFC822.SIZE claim over the limit (the partial fetch of a smaller message) is the same path.
    const small = plainMessage(numbered(600));
    const claim = { sizeBytes: LIMITS.fullParseMaxBytes + 1 };
    const smallWhole = (await parse(small, 10_000_000, claim)).body.text;
    expect((await parse(small, 20_000, claim)).body).toEqual({
      kind: 'untrusted', text: truncateChars(smallWhole, 20_000).text, truncated: true, originalChars: smallWhole.length,
    });
  });

  it('endKnown: false (a caller that sliced the body it rebuilt) keeps the start only; omitted or true cuts start and end', async () => {
    const raw = plainMessage(numbered(600));
    const full = (await parse(raw, 10_000_000)).body.text;
    expect((await parse(raw, 20_000, { endKnown: false })).body).toEqual({ kind: 'untrusted', text: truncateChars(full, 20_000).text, truncated: true, originalChars: full.length });
    expect((await parse(raw, 20_000, { endKnown: true })).body.middleCut).toBe(true);
    expect((await parse(raw, 20_000)).body.middleCut).toBe(true);
  });
});

describe('neutralization: no body, attachment or snippet path can show the reserved brackets except as server markers', () => {
  const imitation = `${L}link address omitted${R} ${L}middle of the email omitted${R} ${L}image link${R} ${L}x${R} ${S_OPEN}O${S_CLOSE}`;
  const longHref = `https://example.org/${'z'.repeat(300)}`;
  const htmlImitation = `<p>${imitation} &#x27EA;link&#x27EB; &#10218;image link&#10219; &#xE000;O&#xE001;</p><pre>${L}pre${R}</pre>`
    + `<p><a href="${longHref}">Read</a></p>`;
  const htmlNoSentinel = `<p>${L}link address omitted${R} &#x27EA;link&#x27EB;</p><pre>${L}pre${R}</pre><p><a href="${longHref}">Read</a></p>`;
  const mixed = lines(
    'From: friend@example.org', 'To: owner@icloud.com', 'Subject: parts', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="X"', '',
    '--X', 'Content-Type: text/plain; charset=utf-8', '', `Body ${imitation}`,
    '--X', 'Content-Type: text/plain; charset=utf-8; name="notes.txt"', 'Content-Disposition: attachment; filename="notes.txt"', '', `Notes ${imitation}`,
    '--X', 'Content-Type: text/html; charset=utf-8; name="page.html"', 'Content-Disposition: attachment; filename="page.html"', '', htmlNoSentinel,
    '--X', 'Content-Type: text/html; charset=utf-8; name="forged.html"', 'Content-Disposition: attachment; filename="forged.html"', '', htmlImitation,
    '--X', 'Content-Type: text/csv; charset=utf-8; name="t.csv"', 'Content-Disposition: attachment; filename="t.csv"', '', `a,${imitation}`,
    '--X--', '',
  );
  const SOURCES: readonly (readonly [string, string])[] = [
    ['plain body', plainMessage(`Start ${imitation}\r\n${numbered(400)}\r\nEnd ${imitation}`)],
    ['HTML body (sentinel: plain-mode rerun)', htmlMessage(htmlImitation)],
    ['HTML body (no sentinel: markers kept)', htmlMessage(`${htmlNoSentinel}${'<p>filler line of text</p>'.repeat(1_500)}<p>${L}end${R}</p>`)],
    ['alternative, plain chosen', NL.alternativeMessage({ subject: 's', id: 'a1', plain: `${imitation} ${'p'.repeat(400)}`, html: `<p>${imitation}</p>` })],
    ['alternative, HTML chosen', NL.alternativeMessage({ subject: 's', id: 'a2', plain: imitation, html: `<p>${'h '.repeat(800)}</p>${htmlNoSentinel}` })],
    ['mixed parts with attachments', mixed],
    ['the plain imitation fixture', NL.MARKER_IMITATION_PLAIN], ['the HTML imitation fixture', NL.MARKER_IMITATION_HTML],
  ];

  it.each(SOURCES)('%s', async (_name, raw) => {
    for (const max of [1_000, 20_000, 100_000]) {
      const p = await parse(raw, max);
      const markers = onlyServerMarkers(p.body.text, p.bodySource === 'html');
      expect(markers.filter((m) => m === MIDDLE_WORDS).length).toBe(p.body.middleCut === true ? 1 : 0);
      for (const a of p.attachments.filter((x) => x.readable)) {
        for (const am of [1_000, 50_000]) {
          const t = await extractAttachment(bytesOf(raw), a.index, { sizeBytes: bytesOf(raw).byteLength, maxChars: am });
          onlyServerMarkers(t.text.text, t.mimeType === 'text/html');
        }
      }
    }
    const s = await snippetFromPartial(bytesOf(raw));
    if (s !== null) onlyServerMarkers(s.text);
  });

  it('sentinel characters in plain text stay as the mail wrote them and never become a marker', async () => {
    const p = await parse(plainMessage(`a ${S_OPEN}O${S_CLOSE} b ${S_OPEN}I${S_CLOSE}`));
    expect(p.body.text.trim()).toBe(`a ${S_OPEN}O${S_CLOSE} b ${S_OPEN}I${S_CLOSE}`);
    expect(onlyServerMarkers(p.body.text)).toEqual([]);
  });

  it('the imitations come out as guillemets, and the server marker of an omitted address is still there', async () => {
    const p = await parse(htmlMessage(htmlNoSentinel));
    expect(p.body.text).toContain(`${GL}link address omitted${GR} ${GL}link${GR}`);
    expect(p.body.text).toContain(`${GL}pre${GR}`);
    expect(onlyServerMarkers(p.body.text)).toEqual([LINK_MARKERS.addressOmitted]);
    const plain = await parse(plainMessage(`a ${L}middle of the email omitted${R} b`));
    expect(plain.body.text.trim()).toBe(`a ${GL}middle of the email omitted${GR} b`);
    const att = await extractAttachment(bytesOf(mixed), 0, { sizeBytes: bytesOf(mixed).byteLength, maxChars: 1_000 });
    expect(att.text.text).toContain(`Notes ${GL}link address omitted${GR}`);
  });

  it('the designed limit: a subject, a display name and a filename keep the reserved brackets (header values are not body text)', async () => {
    const raw = lines(
      `From: ${word(`Shop ${L}link address omitted${R}`)} <shop@example.org>`, 'To: owner@icloud.com',
      `Subject: ${word(`Sale ${L}middle of the email omitted${R}`)}`, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="Y"', '',
      '--Y', 'Content-Type: text/plain; charset=utf-8', '', 'Body.',
      '--Y', `Content-Type: text/plain; charset=utf-8; name="${word(`f ${L}image link${R}.txt`)}"`, 'Content-Disposition: attachment', '', 'x',
      '--Y--', '',
    );
    const p = await parse(raw);
    expect(p.subject.text).toBe(`Sale ${L}middle of the email omitted${R}`);
    expect(p.from[0]?.name).toBe(`Shop ${L}link address omitted${R}`);
    expect(p.attachments[0]?.filename?.text).toBe(`f ${L}image link${R}.txt`);
    expect(p.body.text.trim()).toBe('Body.');
  });
});

describe('snippets: the old choice, the new link rendering for HTML', () => {
  const snip = async (raw: string): Promise<string | null> => (await snippetFromPartial(bytesOf(raw)))?.text ?? null;

  it('the choice is the old one and is never measured: the stub newsletter (N1) still gives its plain stub', async () => {
    expect(await snip(NL.N1_STUB_PLAIN)).toBe(`View this email in your browser: ${NL.N1_VIEW_URL}`);
    expect(await snippetFromPartial(bytesOf(NL.WHITESPACE_ONLY_PLAIN))).toEqual({ kind: 'untrusted', text: '', truncated: false, originalChars: 0 });
    const hidden = await snip(NL.HIDDEN_HEAVY_HTML);
    expect(hidden!.startsWith('Our spring catalogue is here.')).toBe(true);
    expect(hidden).not.toContain('Hidden preheader');
    expect(sanitizeText(hidden!)).toBe(hidden);
  });

  it('an HTML snippet is converted in plain mode: no note; a short address in brackets, mailto with its scheme, a text-less link bare', async () => {
    expect((await snip(NL.N3_HTML_ONLY_TRACKING))!.startsWith(`${NL.N3_IMAGE_LINK_URL} Our spring catalogue`)).toBe(true);
    const long = `https://example.org/${'q'.repeat(300)}`;
    expect(await snip(htmlMessage(`<p>Hi <a href="${long}">read</a> there</p>`))).toBe('Hi read there');
    expect(await snip(htmlMessage(`<p>Hi <a href="${long}">Unsubscribe</a> there</p>`))).toBe('Hi Unsubscribe there');
    expect(await snip(htmlMessage('<p>Write <a href="mailto:a@b.example">to us</a></p>'))).toBe('Write to us [mailto:a@b.example]');
    expect(await snip(htmlMessage('<p>See <a href="https://example.org/x">this</a></p>'))).toBe('See this [https://example.org/x]');
    expect(await snip(htmlMessage(`<p>Logo <a href="${long}"><img src="y"></a> and <a href="tel:+15555550100">call</a></p>`))).toBe('Logo and call [tel:+15555550100]');
  });

  it('a snippet holds no notes: thirty long links leave only their text (the notes no longer take up the 240 characters)', async () => {
    const long = `https://example.org/${'q'.repeat(300)}`;
    const s = await snippetFromPartial(bytesOf(htmlMessage(Array.from({ length: 30 }, (_, i) => `<a href="${long}${i}">w${i}</a>`).join(' '))));
    expect(s!.text).toBe(Array.from({ length: 30 }, (_, i) => `w${i}`).join(' '));
    expect(s!.truncated).toBe(false);
  });

  it('newsletters sharing a header (view link and logo link, both long): no note before the issue, as before the link rule', async () => {
    for (let i = 0; i < 25; i += 1) {
      const s = await snip(NL.sharedHeaderNewsletter(i));
      expect(s!.startsWith(`View this email in your browser TRAIL SEASON IS HERE Our new range of trail shoes, issue ${i}.`), String(i)).toBe(true);
      expect(onlyServerMarkers(s!)).toEqual([]);
    }
  });

  it('plain snippets neutralize the brackets and are otherwise unchanged', async () => {
    expect(await snip(plainMessage(`Hello ${L}image link${R}\r\n\r\nworld`))).toBe(`Hello ${GL}image link${GR} world`);
    expect(await snip(plainMessage('Hello\r\n\r\n  world'))).toBe('Hello world');
  });
});

describe('the unsubscribe value', () => {
  it('the bulk-sender pair with one-click (N5); the key is the last one of the parsed message', async () => {
    const p = await parse(NL.N5_LIST_HEADERS);
    expect(p.unsubscribe).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
    expect(Object.keys(p).at(-1)).toBe('unsubscribe');
    expect(p.body.text).toContain(`unsubscribe by email [${NL.N5_MAILTO_LINK}]`);
  });

  it('absent (no key at all, never null) without a usable header', async () => {
    for (const raw of [
      MULTIPART_ALTERNATIVE, NL.N1_STUB_PLAIN, NL.N4_LONG_HTML,
      plainMessage('x', ['List-Unsubscribe: <https://a.example.org/u>', 'List-Unsubscribe: <https://b.example.org/u>']),
      plainMessage('x', ['List-Unsubscribe: <http://a.example.org/u>, <javascript:alert(1)>']),
      plainMessage('x', ['List-Unsubscribe : <https://evil.example.org/u>']),
    ]) {
      const p = await parse(raw);
      expect('unsubscribe' in p).toBe(false);
    }
  });

  it('read on the partial path too (the headers are in the first 2 MiB); a folded value; an attached message never counts', async () => {
    const big = await parse(oversized('body', ['List-Unsubscribe: <mailto:u@list.example.org>']));
    expect(big.unsubscribe).toEqual({ https: [], mailto: [{ address: 'u@list.example.org', subject: null, body: null }], oneClick: false });
    const folded = await parse(plainMessage('x', ['List-Unsubscribe: <https://list.example.org/u?t=abc', '  def>', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click']));
    expect(folded.unsubscribe).toEqual({ https: ['https://list.example.org/u?t=abcdef'], mailto: [], oneClick: true });
    const attached = lines(
      'From: a@example.org', 'To: owner@icloud.com', 'Subject: Fwd', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b1"', '',
      '--b1', 'Content-Type: text/plain', '', 'See attached.', '--b1', 'Content-Type: message/rfc822', '',
      'From: list@list.example.org', 'Subject: News', 'List-Unsubscribe: <https://list.example.org/u>', 'Content-Type: text/plain', '', 'Hi', '--b1--', '',
    );
    expect('unsubscribe' in (await parse(attached))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The long-address, whole-body, snippet and nested-body rules, through the real parser.

describe('a long address the plain part writes out is shown in the HTML version', () => {
  it('a stub plain part that writes out both long addresses: the HTML version is chosen and keeps them; the snippet keeps the stub', async () => {
    for (const raw of [NL.PLAIN_SHOWS_LONG_ADDRESS, NL.PLAIN_SHOWS_LONG_ADDRESS_UNLABELLED]) {
      const p = await parse(raw);
      expect(p.bodySource).toBe('html');
      expect(p.body.text.startsWith(`View in browser [${NL.PLAIN_SHOWN_VIEW_URL}]`)).toBe(true);
      expect(p.body.text).toContain(`click here [${NL.PLAIN_SHOWN_STOP_URL}].`);
      expect(onlyServerMarkers(p.body.text, true)).toEqual([]);
      expect('unsubscribe' in p).toBe(false);
    }
    expect(await snippetFromPartial(bytesOf(NL.PLAIN_SHOWS_LONG_ADDRESS))).toMatchObject({ text: `View this email in your browser: ${NL.PLAIN_SHOWN_VIEW_URL} Unsubscribe: ${NL.PLAIN_SHOWN_STOP_URL}`.slice(0, 240) });
  });

  it('the body choice\'s measure does not move: the HTML\'s visible characters without annotations are the same with the plain part', async () => {
    const email = (await import('postal-mime')).default;
    const parsed = await email.parse(bytesOf(NL.PLAIN_SHOWS_LONG_ADDRESS_UNLABELLED));
    const html = parsed.html ?? '';
    const plain = sanitizeBodyText(parsed.text ?? '');
    const a = htmlToSafeFullText(html);
    const b = htmlToSafeFullText(html, { plainPart: plain });
    expect(a.clean).toContain(`click here ${LINK_MARKERS.addressOmitted}.`);
    expect(b.clean).toContain(`click here [${NL.PLAIN_SHOWN_STOP_URL}].`);
    expect(visibleChars(b.clean) - b.annotationVisibleChars).toBe(visibleChars(a.clean) - a.annotationVisibleChars);
  });

  it('not for an HTML attachment, and not without a plain part (HTML only)', async () => {
    const url = NL.PLAIN_SHOWN_STOP_URL;
    const html = `<p>Not for you? <a href="${url}">click here</a>.</p>`;
    const mixed = lines(
      'From: friend@example.org', 'To: owner@icloud.com', 'Subject: s', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="X"', '',
      '--X', 'Content-Type: text/plain; charset=utf-8', '', `See ${url}`,
      '--X', 'Content-Type: text/html; charset=utf-8; name="a.html"', 'Content-Disposition: attachment; filename="a.html"', '', html, '--X--', '',
    );
    const att = await extractAttachment(bytesOf(mixed), 0, { sizeBytes: bytesOf(mixed).byteLength, maxChars: 10_000 });
    expect(att.text.text).toContain(`click here ${LINK_MARKERS.addressOmitted}.`);
    expect((await parse(htmlMessage(html))).body.text).toContain(`click here ${LINK_MARKERS.addressOmitted}.`);
  });
});

describe('the whole-body flag (wholeText): set exactly on an uncut body of at least 1,000 characters whose end is known', () => {
  /** A plain message whose body reads back as exactly `n` characters (the message's final line end is one of them). */
  const ofLength = (n: number): string => plainMessage('w'.repeat(n - 1));

  it('at the 1,000-character bound', async () => {
    const at = await parse(ofLength(1_000), 20_000);
    expect(at.body).toEqual({ kind: 'untrusted', text: `${'w'.repeat(999)}\n`, truncated: false, originalChars: 1_000, wholeText: true });
    const below = await parse(ofLength(999), 20_000);
    expect(below.body).toEqual({ kind: 'untrusted', text: `${'w'.repeat(998)}\n`, truncated: false, originalChars: 999 });
  });

  it('never on a cut body, a partial message, a sliced rebuilt body, or a body cut below the floor', async () => {
    const raw = plainMessage(numbered(600));
    expect((await parse(raw, 10_000_000)).body.wholeText).toBe(true);
    const cut = await parse(raw, 20_000);
    expect(cut.body.middleCut).toBe(true);
    expect('wholeText' in cut.body).toBe(false);
    expect('wholeText' in (await parse(raw, 10_000_000, { endKnown: false })).body).toBe(false);
    expect('wholeText' in (await parse(raw, 500)).body).toBe(false);
    expect('wholeText' in (await parse(oversized(numbered(600)), 10_000_000)).body).toBe(false);
    expect('wholeText' in (await parse(raw, 10_000_000, { sizeBytes: LIMITS.fullParseMaxBytes + 1 })).body).toBe(false);
  });

  it('on an HTML body as on a plain one; the long report at maxChars 100,000 fits and is flagged', async () => {
    expect((await parse(NL.N1_STUB_PLAIN, 20_000)).body.wholeText).toBe(true);
    const report = await parse(NL.LONG_REPORT, 100_000);
    expect(report.body).toMatchObject({ truncated: false, originalChars: NL.LONG_REPORT_CHARS, wholeText: true });
    expect(report.body.text.endsWith('END-OF-REPORT\n')).toBe(true);
    const at80 = await parse(NL.LONG_REPORT, 80_000);
    expect(at80.body.middleCut).toBe(true);
    expect('wholeText' in at80.body).toBe(false);
  });
});

describe('unsubscribe links, the nested-body fix and the sentinel rerun, through the real parser', () => {
  it('footers whose long address used to be left out keep it, except the one over 2,048 characters', async () => {
    for (const [name, address, footer] of NL.LOST_ADDRESS_FOOTERS) {
      const t = (await parse(NL.footerNewsletter(`footer-${name.length}`, footer))).body.text;
      if (address.length > 2_048) expect(t, name).toContain(LINK_MARKERS.addressOmitted);
      else expect(t, name).toContain(`[${address}]`);
    }
  });

  it('the digest at maxChars 20,000: the final link keeps its address in the kept end', async () => {
    const p = await parse(NL.SECTIONED_DIGEST, 20_000);
    expect(p.body.middleCut).toBe(true);
    expect(p.body.text).toContain(`Unsubscribe from all emails [${NL.DIGEST_ALL_URL}]`);
    expect(p.body.text.trimEnd().endsWith(`Unsubscribe from all emails [${NL.DIGEST_ALL_URL}]`)).toBe(true);
  });

  it('a body nested in a hidden block stays hidden; the visible text stays', async () => {
    expect((await parse(NL.NESTED_BODY_IN_HIDDEN)).body.text.trim()).toBe('VISIBLE: your parcel is on its way.');
    expect((await snippetFromPartial(bytesOf(NL.NESTED_BODY_IN_HIDDEN)))?.text).toBe('VISIBLE: your parcel is on its way.');
  });

  it('a sentinel character in an HTML body: the plain-mode rerun keeps the text and drops only the long address', async () => {
    const p = await parse(htmlMessage(`<p>${S_OPEN}O${S_CLOSE} keep this text</p><p><a href="https://example.org/${'z'.repeat(300)}">Read</a></p>`));
    expect(p.bodySource).toBe('html');
    expect(p.body.text.trim()).toBe('O keep this text\n\nRead');
  });
});
