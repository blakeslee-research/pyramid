// The shared linked-mail pieces of src/protocols/mailrest/common.ts that carry the unsubscribe field and the body rules to
// work-account results: messageFromParsed (the `unsubscribe` key last, absent rather than null, the body object passed
// through), the rebuilt-message keep-set and its four restatements (graph.ts SYNTH_HEADER_NAMES, gmail.ts
// REBUILT_HEADER_NAMES, the fake connectors' KEEP in test/unit/categories/mail/linked-fakes.ts, the conformance suite's
// REBUILD_KEEP in src/categories/mail/conformance.ts), the end-known signal of
// synthesizeAndParse (a sliced body keeps its start only), and plainSnippet's neutralization of the reserved brackets.
import { describe, expect, it } from 'vitest';
import { REBUILD_KEEP as CONFORMANCE_KEEP } from '../../../src/categories/mail/conformance';
import { MIDDLE_MARKER } from '../../../src/core/body-text';
import { sanitizeText, untrusted, type UntrustedText } from '../../../src/core/content';
import { LIMITS } from '../../../src/core/limits';
import { renderSuccess } from '../../../src/mcp/render';
import { messageFromParsed, plainSnippet, synthesizeAndParse } from '../../../src/protocols/mailrest/common';
import { REBUILT_HEADER_NAMES, REBUILT_HEADERS_MAX, keptRebuiltHeaders } from '../../../src/protocols/mailrest/gmail';
import { keptHeaders, SYNTH_HEADER_NAMES, SYNTH_HEADERS_MAX } from '../../../src/protocols/mailrest/graph';
import { parseMessage, type ParsedMessage } from '../../../src/protocols/mime/parse';
import { KEEP as FAKE_KEEP } from '../categories/mail/linked-fakes';
import {
  N5_EXPECTED_UNSUBSCRIBE, N5_LIST_HEADERS, N5_LIST_UNSUBSCRIBE, PLAIN_ONLY_SHORT,
} from '../../fixtures/mail/mime/newsletters';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const parse = (raw: string, maxChars = 20_000): Promise<ParsedMessage> => {
  const b = enc(raw);
  return parseMessage(b, { sizeBytes: b.byteLength, maxChars });
};
const META = { id: 'mo1.AAAAAAAA', folder: 'Inbox', dateFallback: null, flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: 1234 };
const ONE_CLICK = 'List-Unsubscribe=One-Click';

/** The keys messageFromParsed returned before the field existed, in order. */
const KEYS_BEFORE = [
  'id', 'folder', 'date', 'from', 'to', 'cc', 'subject', 'snippet', 'flags', 'sizeBytes', 'hasAttachments', 'replyTo', 'bcc',
  'messageIdHeader', 'inReplyTo', 'body', 'bodySource', 'attachments', 'attachmentsComplete',
];

/** The pinned keep-set: the ten headers kept before, then the two List-Unsubscribe names. */
const PINNED_KEEP = [
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
];

// =====================================================================================================================
describe('messageFromParsed: the unsubscribe key', () => {
  it('present: the parse\'s value, as the LAST key, after attachmentsComplete; every other key as before', async () => {
    const p = await parse(N5_LIST_HEADERS);
    expect(p.unsubscribe).toEqual(N5_EXPECTED_UNSUBSCRIBE);
    const m = messageFromParsed(p, META);
    expect(Object.keys(m)).toEqual([...KEYS_BEFORE, 'unsubscribe']);
    expect(m.unsubscribe).toEqual(N5_EXPECTED_UNSUBSCRIBE);
    // Plain strings, not untrusted-text objects.
    expect(typeof m.unsubscribe!.https[0]).toBe('string');
    expect(typeof m.unsubscribe!.mailto[0]!.address).toBe('string');
    // The rest is exactly what the builder makes of the same parse without the field.
    const { unsubscribe: _u, ...rest } = p;
    expect(Object.keys(rest)).not.toContain('unsubscribe');
    const { unsubscribe: _v, ...mRest } = m;
    expect(JSON.stringify(mRest)).toBe(JSON.stringify(messageFromParsed(rest as ParsedMessage, META)));
  });

  it('absent: no key at all (never null, never undefined-valued)', async () => {
    const p = await parse(PLAIN_ONLY_SHORT);
    expect('unsubscribe' in p).toBe(false);
    const m = messageFromParsed(p, META);
    expect(Object.keys(m)).toEqual(KEYS_BEFORE);
    expect('unsubscribe' in m).toBe(false);
    expect(JSON.stringify(m)).not.toContain('unsubscribe');
  });

  it('the body is the parse\'s own object (a head-and-tail body keeps its middleCut flag)', async () => {
    const long = `From: a@example.org\r\nSubject: long\r\nContent-Type: text/plain\r\n\r\n${'start '.repeat(4_000)}${'z'.repeat(10)} THE END\r\n`;
    const p = await parse(long, 5_000);
    expect(p.body.middleCut).toBe(true);
    const m = messageFromParsed(p, META);
    expect(m.body).toBe(p.body);
    expect(m.body.text.trimEnd().endsWith('THE END')).toBe(true);
  });
});

// =====================================================================================================================
// The keep-set: synthesizeAndParse's private SYNTH_HEADERS, observed through its output, and its four restatements.

/** A probe value per kept name whose presence the parsed message shows; `base` always holds one List-Unsubscribe. */
const PROBES: Record<string, string> = {
  'from': 'Probe <probe-from@example.org>', 'to': 'probe-to@example.org', 'cc': 'probe-cc@example.org', 'bcc': 'probe-bcc@example.org',
  'reply-to': 'probe-rt@example.org', 'subject': 'Probe subject', 'date': 'Tue, 10 Nov 2026 09:30:00 +0000',
  'message-id': '<probe-mid@example.org>', 'in-reply-to': '<probe-irt@example.org>', 'references': '<probe-ref@example.org>',
  // A second instance: the field disappears (two List-Unsubscribe headers give none).
  'list-unsubscribe': '<https://other.example.org/u>',
  'list-unsubscribe-post': ONE_CLICK,
};
const BASE = [{ name: 'List-Unsubscribe', value: '<https://list.example.org/u?t=1>' }];
const synth = (headers: { name: string; value: string }[], body: { kind: 'html' | 'text'; content: string } | null = { kind: 'text', content: 'b' }, maxChars = 5_000): Promise<ParsedMessage> =>
  synthesizeAndParse({ headers, body, attachments: [], maxChars });

/** Whether synthesizeAndParse keeps header `name` (spelled `spelling`): the output changes when the probe is added. */
async function kept(name: string, spelling = name): Promise<boolean> {
  const without = await synth(BASE);
  const withIt = await synth([...BASE, { name: spelling, value: PROBES[name] ?? 'text/html; charset=utf-8' }]);
  return JSON.stringify(withIt) !== JSON.stringify(without);
}

describe('the rebuilt-message keep-set and its restatements', () => {
  it('graph.ts SYNTH_HEADER_NAMES, gmail.ts REBUILT_HEADER_NAMES, the fake connectors\' KEEP and the conformance suite\'s REBUILD_KEEP are one list (pinned)', () => {
    expect([...SYNTH_HEADER_NAMES]).toEqual(PINNED_KEEP);
    expect([...REBUILT_HEADER_NAMES]).toEqual(PINNED_KEEP);
    expect([...FAKE_KEEP]).toEqual(PINNED_KEEP);
    // The rebuilt-message conformance case fails any connector that keeps a header outside this copy.
    expect([...CONFORMANCE_KEEP]).toEqual(PINNED_KEEP);
    expect(Object.isFrozen(SYNTH_HEADER_NAMES)).toBe(true);
    expect(Object.isFrozen(REBUILT_HEADER_NAMES)).toBe(true);
    expect(SYNTH_HEADERS_MAX).toBe(200);
    expect(REBUILT_HEADERS_MAX).toBe(200);
  });

  it('synthesizeAndParse keeps every name of the list, in any case; it drops look-alikes and others', async () => {
    for (const name of PINNED_KEEP) {
      expect(await kept(name), name).toBe(true);
      expect(await kept(name, name.toUpperCase()), `${name} upper`).toBe(true);
    }
    // A name that would show if kept (a second Content-Type) and look-alikes of the new names: dropped.
    for (const other of ['content-type', 'list-unsubscribe ', ' list-unsubscribe', 'list-unsubscribe-posts', 'x-list-unsubscribe', 'list-id']) {
      expect(await kept('x', other), other).toBe(false);
    }
  });

  it('the field of a rebuilt message: N5\'s headers give N5\'s field, through the full list and through each prefilter', async () => {
    const headers = [
      { name: 'From', value: 'Example Shop <news@news.example.org>' }, { name: 'Subject', value: 'Weekly list digest' },
      { name: 'List-Unsubscribe', value: N5_LIST_UNSUBSCRIBE }, { name: 'List-Unsubscribe-Post', value: ONE_CLICK },
      { name: 'List-Id', value: '<weekly.list.example.org>' }, { name: 'Received', value: 'by x' },
    ];
    const full = await synth(headers);
    expect(full.unsubscribe).toEqual(N5_EXPECTED_UNSUBSCRIBE);
    expect(await synth(keptHeaders(headers).map((h) => ({ ...h })))).toEqual(full);
    expect(await synth(keptRebuiltHeaders(headers).map((h) => ({ name: h.name, value: h.value })))).toEqual(full);
    expect(await synth(headers.filter((h) => FAKE_KEEP.has(h.name.toLowerCase())))).toEqual(full);
    expect(keptHeaders(headers).map((h) => h.name)).toEqual(['From', 'Subject', 'List-Unsubscribe', 'List-Unsubscribe-Post']);
  });

  it('the kept-header cap still holds: never more than 200, the first ones, whatever mix of names', async () => {
    const names = [...PINNED_KEEP, 'List-Unsubscribe', 'LIST-UNSUBSCRIBE-POST', 'X-Other'];
    const list = Array.from({ length: 900 }, (_, i) => ({ name: names[i % names.length]!, value: `<https://h${i}.example.org/u>` }));
    const g = keptHeaders(list);
    const m = keptRebuiltHeaders(list);
    expect(g).toHaveLength(200);
    expect(m).toHaveLength(200);
    const expected = list.filter((h) => PINNED_KEEP.includes(h.name.toLowerCase())).slice(0, 200);
    expect(g).toEqual(expected);
    expect(m).toEqual(expected);
    // synthesizeAndParse over the full list equals it over either prefilter (its own count stops at 200 too).
    const full = await synth(list);
    expect(await synth(g.map((h) => ({ ...h })))).toEqual(full);
    expect(full.unsubscribe).toBeUndefined();   // many List-Unsubscribe instances: no field
  });
});

// =====================================================================================================================
describe('synthesizeAndParse: the end-known signal', () => {
  const SYNTH_BODY_MAX = LIMITS.partialFetchBytes;

  it('a body that was not sliced keeps its start and its end around the middle marker', async () => {
    const content = `${'begin '.repeat(5_000)}\nTHE END OF THE BODY`;
    const p = await synth([{ name: 'Subject', value: 'x' }], { kind: 'text', content }, 5_000);
    expect(p.body.middleCut).toBe(true);
    expect(p.body.text.split(MIDDLE_MARKER)).toHaveLength(2);
    expect(p.body.text.trimEnd().endsWith('THE END OF THE BODY')).toBe(true);
    expect(p.body.text.length).toBeLessThanOrEqual(5_000);
    expect(p.body.originalChars).toBe(content.length);
  });

  it('a body sliced at the synthesized cap has no known end: its start only, as before (no marker, no flag)', async () => {
    const content = `${'a'.repeat(SYNTH_BODY_MAX - 1)}\nTHE END THAT WAS SLICED OFF`;
    const p = await synth([{ name: 'Subject', value: 'x' }], { kind: 'text', content }, 5_000);
    expect(p.body.truncated).toBe(true);
    expect(p.body.middleCut).toBeUndefined();
    expect(p.body.text).not.toContain(MIDDLE_MARKER.trim());
    expect(p.body.text).toBe('a'.repeat(5_000));
    expect(p.body.originalChars).toBeGreaterThanOrEqual(SYNTH_BODY_MAX - 1);
    expect(p.body.originalChars).toBeLessThanOrEqual(SYNTH_BODY_MAX);
  });

  it('exactly the cap is not sliced: the end is known', async () => {
    const content = `${'b'.repeat(SYNTH_BODY_MAX - 8)}\nTHE END`;
    expect(content.length).toBe(SYNTH_BODY_MAX);
    const p = await synth([{ name: 'Subject', value: 'x' }], { kind: 'text', content }, 5_000);
    expect(p.body.middleCut).toBe(true);
    expect(p.body.text.trimEnd().endsWith('THE END')).toBe(true);
  });

  it('no body at all: nothing sliced, an empty body', async () => {
    const p = await synth([{ name: 'Subject', value: 'x' }], null, 5_000);
    expect(p.body.text).toBe('');
    expect(p.body.middleCut).toBeUndefined();
  });
});

// =====================================================================================================================
describe('plainSnippet: provider previews neutralized like every other snippet', () => {
  const L = String.fromCharCode(0x27ea);
  const R = String.fromCharCode(0x27eb);
  /** plainSnippet as it was before (sanitizeText only). */
  const before = (s: unknown): UntrustedText | null => {
    if (typeof s !== 'string') return null;
    const flat = sanitizeText(s).replace(/\s+/g, ' ').trim();
    return flat.length === 0 ? null : untrusted(flat, LIMITS.snippetChars);
  };
  const neutral = (s: string): string => s.split(L).join('«').split(R).join('»');

  it('a forged server marker comes out in guillemets', () => {
    const s = plainSnippet(`Hello ${L}middle of the email omitted${R} and ${L}link address omitted${R}.`)!;
    expect(s.text).toBe('Hello «middle of the email omitted» and «link address omitted».');
    expect(s.text).not.toMatch(new RegExp(`[${L}${R}]`));
  });

  it('text without the brackets: byte for byte as before (seeded strings, controls, invisibles, envelope brackets, long text)', () => {
    let a = 7;
    const r = (): number => { a = (a * 1103515245 + 12345) >>> 0; return a / 2 ** 32; };
    const alphabet = ['a', 'Z', ' ', '\t', '\n', '\r\n', '\u0000', '\u0007',
      ...[0x200b, 0x202e, 0x27e6, 0x27e7, 0x301a, 0xe9, 0x1f600, 0x2028, 0xab, 0xbb].map((c) => String.fromCodePoint(c)), '&amp;'];
    const cases: unknown[] = ['', '   ', 'Please   review\nthe numbers.', 'x'.repeat(500), 42, null, undefined];
    for (let i = 0; i < 400; i++) cases.push(Array.from({ length: Math.floor(r() * 400) }, () => alphabet[Math.floor(r() * alphabet.length)]).join(''));
    for (const c of cases) expect(plainSnippet(c)).toEqual(before(c));
  });

  it('with the brackets: the old result with ⟪ ⟫ replaced, same truncated and originalChars (one for one: the cut does not move)', () => {
    const cases = [`${L}x${R}`, `${L.repeat(300)}`, `${'w '.repeat(119)}${L}${R}tail`, `${'y'.repeat(239)}${L}${'z'.repeat(50)}`, ` \n${R}\t${L} `];
    for (const c of cases) {
      const now = plainSnippet(c)!;
      const old = before(c)!;
      expect(now.text).toBe(neutral(old.text));
      expect(now.text.length).toBe(old.text.length);
      expect(now.truncated).toBe(old.truncated);
      expect(now.originalChars).toBe(old.originalChars);
      expect(now).toEqual(before(neutral(c)));
    }
  });

  it('idempotent: a snippet run through again is unchanged', () => {
    for (const c of [`a ${L}b${R} c`, 'plain', `⟦x⟧ ${L}${R}`]) {
      const once = plainSnippet(c)!;
      expect(plainSnippet(once.text)).toEqual(once);
    }
  });
});

// =====================================================================================================================
describe('the field in the rendered result: inside the envelope, sanitized, never shortened', () => {
  const LONG_HTTPS = `https://list.example.org/u?t=${'a'.repeat(1_900)}`;

  it('a result over the size cap: bodies shortened, every unsubscribe string intact, plain strings', async () => {
    const raw = [
      'From: Example <news@news.example.org>', 'Subject: big', `List-Unsubscribe: <mailto:unsub@list.example.org?subject=go>, <${LONG_HTTPS}>`,
      `List-Unsubscribe-Post: ${ONE_CLICK}`, 'Content-Type: text/plain; charset=utf-8', '', `${'body text '.repeat(9_000)}END`, '',
    ].join('\r\n');
    const m = messageFromParsed(await parse(raw, 100_000), META);
    const out = JSON.parse((renderSuccess('mail_get', { account: 'm365', ...m }, 'nonce-1', 20_000).content[0] as { text: string }).text);
    expect(out.resultTruncated).toBe(true);
    expect(out.result.body.truncated).toBe(true);
    expect(out.result.body.text.length).toBeLessThan(20_000);
    expect(out.result.unsubscribe).toStrictEqual({
      https: [LONG_HTTPS], mailto: [{ address: 'unsub@list.example.org', subject: 'go', body: null }], oneClick: true,
    });
    expect(Object.keys(out.result).at(-1)).toBe('unsubscribe');
  });
});
