// src/gateway/mail-filter/facts.ts: envelopes of the three kinds of connector to facts, the test box's facts, and the bounded
// text the model reads.
import { describe, expect, it } from 'vitest';
import { MAIL_DTO_CAPS, MailEnvelopeDto, type MailContainerDto } from '../../../../src/categories/mail/dto';
import {
  classifyInputOf, ENVELOPE_CONTAINERS_CAP, factsOf, folderFactOf, listingFactsOf, MAX_FACT_ADDRESSES, MODEL_FROM_MAX, MODEL_NAME_MAX, MODEL_SUBJECT_MAX, modelText, PREVIEW_MAX, testFactsOf,
} from '../../../../src/gateway/mail-filter/facts';
import { decideFacts } from '../../../../src/gateway/mail-filter/rules';
import type { Facts, FilterPolicy, FilterRule, FolderFact } from '../../../../src/gateway/mail-filter/types';
import { PROVIDER_HEADER_MAX } from '../../../../src/protocols/mailrest/common';
import { headerBlock } from '../../../../src/protocols/mailrest/gmail';
import { canonicalRuleValue, CATEGORY_IDS, newFilterPolicy } from '../../../../src/settings/mail-filter-doc';

const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);
const NONE: ReadonlyMap<string, FolderFact> = new Map();
const common = {
  local: 'm-1', containers: ['f-1'], containerName: 'INBOX', receivedAt: '2026-11-11T10:00:00.000Z',
  flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: 1234, hasAttachments: null,
};
/** An IMAP or Gmail envelope (a raw header block); parsed by the real schema, as the checked connector does. */
const block = (header: string | null, o: Record<string, unknown> = {}): MailEnvelopeDto =>
  MailEnvelopeDto.parse({ ...common, snippet: null, headerBlock: header === null ? null : bytes(header), ...o });
/** A Graph envelope (decoded headers). */
const decoded = (o: { from?: unknown[]; to?: unknown[]; cc?: unknown[]; subject?: string | null; snippet?: unknown; containers?: string[] }): MailEnvelopeDto =>
  MailEnvelopeDto.parse({
    ...common, containers: o.containers ?? common.containers, snippet: o.snippet ?? null, headersDecoded: true,
    addresses: { from: o.from ?? [], to: o.to ?? [], cc: o.cc ?? [] }, subject: o.subject ?? null,
  });

describe('factsOf: a header block (IMAP and Gmail)', () => {
  it('decodes the subject, the names and the addresses as the presenters do', async () => {
    const f = await factsOf(block([
      'From: =?utf-8?B?QsOkbmsgTm9yZA==?= <Alerts@Mail.Bank.Example>', 'To: "Doe, Jane" <jane@example.org>, bob@example.net', 'Cc: carol+x@example.net',
      'Subject: =?utf-8?Q?Ihr_Kontoauszug_f=C3=BCr?= =?utf-8?Q?_Mai?=', 'Date: Wed, 11 Nov 2026 10:00:00 +0000', '',
    ].join('\r\n')), NONE);
    expect(f).toEqual({
      from: [{ local: 'alerts', domain: 'mail.bank.example' }], fromNames: ['B\u00e4nk Nord'],
      to: [{ local: 'jane', domain: 'example.org' }, { local: 'bob', domain: 'example.net' }], cc: [{ local: 'carol+x', domain: 'example.net' }],
      subject: 'Ihr Kontoauszug f\u00fcr Mai', folders: [], labelsTruncated: false, receivedAt: '2026-11-11T10:00:00.000Z', preview: null,
    });
  });

  it('takes the parsed address, never one spelled in the display name', async () => {
    const f = await factsOf(block('From: "alerts@bank.example" <evil@elsewhere.example>\r\nSubject: x\r\n'), NONE);
    expect(f.from).toEqual([{ local: 'evil', domain: 'elsewhere.example' }]);
    expect(f.fromNames).toEqual([]);
  });

  it('empty headers give empty facts', async () => {
    for (const header of ['', '\r\n\r\n', 'not a header', 'From: \r\nSubject:\r\n']) {
      const f = await factsOf(block(header), NONE);
      expect([f.from, f.to, f.cc, f.fromNames, f.subject], JSON.stringify(header)).toEqual([[], [], [], [], '']);
      expect([f.headersUnread, f.unreadable], JSON.stringify(header)).toEqual([undefined, undefined]);
    }
  });

  it('headers that are missing, or that the parser refuses (over its 2 MiB), are marked as unread; never throws', async () => {
    const huge = `From: alerts@bank.example\r\nSubject: Statement\r\nTo: ${'x@y.example, '.repeat(170_000)}z@y.example\r\n`;
    for (const header of [null, huge]) {
      const f = await factsOf(block(header), NONE);
      expect([f.headersUnread, f.from, f.to, f.cc, f.fromNames, f.subject], String(header).slice(0, 20)).toEqual([true, [], [], [], [], '']);
    }
  });

  it('reads an IMAP preview from the message\'s first bytes, at most 300 characters', async () => {
    const mime = (body: string): unknown => ({ kind: 'mime', bytes: bytes(`Content-Type: text/plain; charset=utf-8\r\n\r\n${body}`) });
    expect((await factsOf(block('Subject: x\r\n', { snippet: mime('Hello\r\n\r\n  there') }), NONE)).preview).toBe('Hello there');
    const long = (await factsOf(block('Subject: x\r\n', { snippet: mime('word '.repeat(500)) }), NONE)).preview!;
    expect(long.length).toBeGreaterThan(240);
    expect(long.length).toBeLessThanOrEqual(PREVIEW_MAX);
  });

  it('undoes the HTML escaping of a Gmail preview', async () => {
    const f = await factsOf(block('Subject: x\r\n', { snippet: { kind: 'text', text: 'Bank &amp; Co&#39;s  bill &lt;b&gt;' } }), NONE);
    expect(f.preview).toBe("Bank & Co's bill <b>");
  });
});

describe('factsOf: decoded headers (Graph)', () => {
  it('takes the provider\'s decoded fields, with no second decoding', async () => {
    const f = await factsOf(decoded({
      from: [{ name: 'Bank Nord', address: 'Alerts@Bank.example' }], to: [{ name: null, address: 'jane@example.org' }], cc: [{ name: 'X', address: 'not an address' }],
      subject: ' =?utf-8?Q?literal?=\r\n next ', snippet: { kind: 'text', text: 'Fish &amp; chips\r\n\r\nline two' },
    }), NONE);
    expect(f).toEqual({
      from: [{ local: 'alerts', domain: 'bank.example' }], fromNames: ['Bank Nord'], to: [{ local: 'jane', domain: 'example.org' }], cc: [],
      unreadable: { from: false, to: false, cc: true }, subject: '=?utf-8?Q?literal?= next', folders: [], labelsTruncated: false, receivedAt: '2026-11-11T10:00:00.000Z', preview: 'Fish &amp; chips line two',
    });
  });

  it('gives a header block and decoded headers of one message the same facts', async () => {
    const a = await factsOf(block('From: Bank Nord <alerts@bank.example>\r\nTo: jane@example.org\r\nSubject: Your statement\r\n'), NONE);
    const b = await factsOf(decoded({ from: [{ name: 'Bank Nord', address: 'alerts@bank.example' }], to: [{ name: null, address: 'jane@example.org' }], subject: 'Your statement' }), NONE);
    expect(a).toEqual(b);
  });

  it('converts a Unicode domain to its A-labels, and leaves out an address it cannot read', async () => {
    const f = await factsOf(decoded({ from: [{ name: null, address: 'x@b\u00e4nk.de' }, { name: 'No address', address: '' }], subject: null }), NONE);
    expect(f.from).toEqual([{ local: 'x', domain: 'xn--bnk-qla.de' }]);
    expect(f.fromNames).toEqual(['No address']);
    expect(f.subject).toBe('');
  });

  it('cuts a very long preview', async () => {
    const f = await factsOf(decoded({ subject: 'x', snippet: { kind: 'text', text: 'a'.repeat(200_000) } }), NONE);
    expect(f.preview).toBe('a'.repeat(PREVIEW_MAX));
  });
});

describe('addresses the presenters leave out', () => {
  type Row = readonly [what: string, address: string, domain: string, rule: string | null];
  /** Each address, the domain rule that must catch it, and the address rule that can name it (null: no rule can). */
  const ROWS: readonly Row[] = [
    ['an underscore label', 'a@x_y.bank.example', 'bank.example', null],
    ['a final dot', 'a@bank.example.', 'bank.example', 'a@bank.example'],
    ['a quoted local part with a space', '"a b"@bank.example', 'bank.example', null],
    ['a quoted local part that needs no quotes', '"a"@bank.example', 'bank.example', 'a@bank.example'],
    ['a local part over 64 characters', `${'l'.repeat(70)}@bank.example`, 'bank.example', `${'l'.repeat(70)}@bank.example`],
    ['a local part that is not ASCII', '\u00e4lice@bank.example', 'bank.example', '\u00e4lice@bank.example'],
    ['a domain in raw Unicode', 'a@post.b\u00e4nk.example', 'b\u00e4nk.example', 'a@post.b\u00e4nk.example'],
    ['a mailto prefix', 'mailto:a@bank.example', 'bank.example', 'a@bank.example'],
  ];
  const rule = (kind: 'address' | 'domain', effect: 'block' | 'allow', raw: string, field: 'from' | 'any'): FilterRule => {
    const v = canonicalRuleValue(kind, effect, raw);
    if (!v.ok) throw new Error(`refused: ${raw}`);
    return { kind, effect, value: v.value, field };
  };
  const only = (mode: 'block' | 'allow', r: FilterRule): FilterPolicy => ({ ...newFilterPolicy(), mode, rules: [r] });
  const hidden = { kind: 'hidden', by: 'rule', index: 0 };
  /** The message in both forms: `address` in From, or in To. */
  const forms = async (address: string, where: 'from' | 'to'): Promise<Facts[]> => {
    const other = 'someone@elsewhere.example';
    const [from, to] = where === 'from' ? [address, other] : [other, address];
    return [
      await factsOf(block(`From: Nord <${from}>\r\nTo: ${to}\r\nSubject: s\r\n`), NONE),
      await factsOf(decoded({ from: [{ name: 'Nord', address: from }], to: [{ name: null, address: to }], subject: 's' }), NONE),
    ];
  };

  for (const [what, address, domain, named] of ROWS) {
    it(`${what}: caught by a block rule on its domain${named === null ? '' : ' and on its address'}, in From and (field any) in To`, async () => {
      for (const f of await forms(address, 'from')) {
        expect(f.unreadable, 'it was read').toBeUndefined();
        expect(decideFacts(only('block', rule('domain', 'block', domain, 'from')), f)).toEqual(hidden);
        expect(decideFacts(only('block', rule('domain', 'block', 'other.example', 'any')), f)).toEqual({ kind: 'visible' });
        if (named !== null) expect(decideFacts(only('block', rule('address', 'block', named, 'from')), f)).toEqual(hidden);
      }
      for (const f of await forms(address, 'to')) {
        expect(decideFacts(only('block', rule('domain', 'block', domain, 'from')), f)).toEqual({ kind: 'visible' });
        expect(decideFacts(only('block', rule('domain', 'block', domain, 'any')), f)).toEqual(hidden);
        if (named !== null) expect(decideFacts(only('block', rule('address', 'block', named, 'any')), f)).toEqual(hidden);
      }
    });
  }

  it('an address after the 200th recipient is read; a field with more than are read is unreadable', async () => {
    const list = (n: number): string => Array.from({ length: n }, (_, i) => `u${i}@y.example`).join(',\r\n ');
    const late = await factsOf(block(`From: x@elsewhere.example\r\nTo: ${list(250)}, a@bank.example\r\nSubject: s\r\n`), NONE);
    expect([late.to.length, late.unreadable]).toEqual([251, undefined]);
    expect(decideFacts(only('block', rule('domain', 'block', 'bank.example', 'any')), late)).toEqual(hidden);
    expect(decideFacts(only('block', rule('address', 'block', 'a@bank.example', 'any')), late)).toEqual(hidden);
    const many = await factsOf(block(`From: x@elsewhere.example\r\nCc: ${list(MAX_FACT_ADDRESSES + 1)}\r\nSubject: s\r\n`), NONE);
    expect([many.cc.length, many.unreadable]).toEqual([MAX_FACT_ADDRESSES, { from: false, to: false, cc: true }]);
  });

  it('a recipient list the Gmail header block cut is unreadable; one just under the cut is not', async () => {
    const gmail = (to: string): MailEnvelopeDto => MailEnvelopeDto.parse({
      ...common, snippet: null, headerBlock: headerBlock([{ name: 'From', value: 'x@elsewhere.example' }, { name: 'To', value: to }, { name: 'Subject', value: 's' }]),
    });
    const filler = `${'n'.repeat(PROVIDER_HEADER_MAX - 16)} <b@y.example>`;
    expect((await factsOf(gmail(filler), NONE)).unreadable).toBeUndefined();
    const cut = await factsOf(gmail(`${filler}, a@bank.example`), NONE);
    expect(cut.unreadable).toEqual({ from: false, to: true, cc: false });
    expect(decideFacts(only('block', rule('domain', 'block', 'bank.example', 'any')), cut)).toEqual(hidden);
    expect(decideFacts(only('block', rule('domain', 'block', 'bank.example', 'from')), cut)).toEqual({ kind: 'visible' });
  });

  it('an address that cannot be read matches every block rule on that field and no allow rule', async () => {
    for (const bad of ['a@[192.0.2.1]', 'a@bank%2eexample', 'a@bank.example..', '@bank.example']) {
      for (const f of await forms(bad, 'from')) {
        expect([f.from, f.unreadable], bad).toEqual([[], { from: true, to: false, cc: false }]);
        for (const field of ['from', 'any'] as const) {
          expect(decideFacts(only('block', rule('domain', 'block', 'other.example', field)), f), bad).toEqual(hidden);
          expect(decideFacts(only('block', rule('address', 'block', 'z@other.example', field)), f), bad).toEqual(hidden);
          expect(decideFacts(only('allow', rule('domain', 'allow', '*.bank.example', field)), f), bad).toEqual({ kind: 'hidden', by: 'allow' });
          expect(decideFacts(only('allow', rule('address', 'allow', 'a@bank.example', field)), f), bad).toEqual({ kind: 'hidden', by: 'allow' });
        }
        // Rules of other kinds do not look at it, and the model is never sent its text.
        expect(decideFacts(only('block', { kind: 'subject', effect: 'block', value: 'bank' }), f), bad).toEqual({ kind: 'visible' });
        expect(classifyInputOf(f, ['legal']).from, bad).toBe('');
      }
      for (const f of await forms(bad, 'to')) {
        expect(f.unreadable, bad).toEqual({ from: false, to: true, cc: false });
        expect(decideFacts(only('block', rule('domain', 'block', 'other.example', 'from')), f), bad).toEqual({ kind: 'visible' });
        expect(decideFacts(only('block', rule('domain', 'block', 'other.example', 'any')), f), bad).toEqual(hidden);
      }
    }
  });

  it('a name without an address hides none; an address spelled only as a name cannot be read', async () => {
    for (const to of ['undisclosed-recipients:;', 'undisclosed-recipients', 'Somebody <>', 'Team: a@y.example, b@y.example;']) {
      expect((await factsOf(block(`From: x@elsewhere.example\r\nTo: ${to}\r\nSubject: s\r\n`), NONE)).unreadable, to).toBeUndefined();
    }
    const f = await factsOf(block('From: =?utf-8?Q?alerts=40bank.example?=\r\nSubject: s\r\n'), NONE);
    expect(f.unreadable).toEqual({ from: true, to: false, cc: false });
  });
});

describe('folder facts', () => {
  const container = { local: 'f-1', name: 'Bank', fullName: 'Finance/Bank', path: ['Finance', 'Bank'], kind: 'folder', role: 'archive', roleHints: ['sent'], selectable: true, messages: 5, unseen: 1 } as unknown as MailContainerDto;
  const fact: FolderFact = { path: 'Finance/Bank', segments: ['Finance', 'Bank'], role: 'archive', roleHints: ['sent'] };

  it('folderFactOf keeps the full name, the segments and the roles, and no counts', () => {
    expect(folderFactOf(container)).toEqual(fact);
  });

  it('listingFactsOf adds the roles of the folders above, by whole segments, whatever the separator and the order', () => {
    const at = (fullName: string, path: string[], role: string | null = null, roleHints: string[] = []) => ({ ...container, local: fullName, name: path.at(-1), fullName, path, role, roleHints }) as unknown as MailContainerDto;
    const got = listingFactsOf([
      at('INBOX.Bin.Old', ['INBOX', 'Bin', 'Old']), at('INBOX', ['INBOX'], 'inbox'), at('INBOX.Bin', ['INBOX', 'Bin'], 'trash', ['archive']), at('Bin', ['Bin']), at('INBOX.Bin.Old.Older', ['INBOX', 'Bin', 'Old', 'Older']),
      at('INBOX/Bin/x', ['INBOX/Bin/x']), at('INBOX.Gone.Below', ['INBOX', 'Gone', 'Below']),
    ]);
    expect([...got].map(([local, f]) => [local, f.within])).toEqual([
      ['INBOX.Bin.Old', ['inbox', 'trash', 'archive']], ['INBOX', undefined], ['INBOX.Bin', ['inbox']], ['Bin', undefined], ['INBOX.Bin.Old.Older', ['inbox', 'trash', 'archive']],
      ['INBOX/Bin/x', undefined], ['INBOX.Gone.Below', ['inbox']],
    ]);
    expect(got.get('INBOX.Bin')).toEqual({ path: 'INBOX.Bin', segments: ['INBOX', 'Bin'], role: 'trash', roleHints: ['archive'], within: ['inbox'] });
    expect(listingFactsOf([container]).get('f-1')).toEqual(fact);
  });

  it('a message has the fact of each of its containers; one the listing does not hold is left out', async () => {
    const known = new Map([['f-1', fact]]);
    expect((await factsOf(decoded({ containers: ['f-1', 'UNREAD'] }), known)).folders).toEqual([fact]);
    expect((await factsOf(decoded({ containers: ['UNREAD'] }), known)).folders).toEqual([]);
  });

  it('labels count as cut at the mail model\'s cap', async () => {
    expect(ENVELOPE_CONTAINERS_CAP).toBe(MAIL_DTO_CAPS.envelopeContainers);
    const labels = (n: number): string[] => Array.from({ length: n }, (_, i) => `L${i}`);
    expect((await factsOf(decoded({ containers: labels(ENVELOPE_CONTAINERS_CAP - 1) }), NONE)).labelsTruncated).toBe(false);
    expect((await factsOf(decoded({ containers: labels(ENVELOPE_CONTAINERS_CAP) }), NONE)).labelsTruncated).toBe(true);
  });
});

describe('testFactsOf', () => {
  it('reads a bare address or Name <address>', () => {
    expect(testFactsOf({ from: ' Alerts@Bank.example ', subject: 'Your  statement', text: 'line one\nline two' })).toEqual({
      from: [{ local: 'alerts', domain: 'bank.example' }], fromNames: [], to: [], cc: [], subject: 'Your statement',
      folders: [], labelsTruncated: false, receivedAt: null, preview: 'line one line two',
    });
    const named = testFactsOf({ from: '"Bank Nord" <alerts@b\u00e4nk.de>', subject: '', text: '' });
    expect([named.from, named.fromNames, named.preview]).toEqual([[{ local: 'alerts', domain: 'xn--bnk-qla.de' }], ['Bank Nord'], null]);
  });

  it('has no sender when none can be read', () => {
    for (const from of ['', 'just a name', 'Name a@b.example', 'Name <>', 'a@', '@b.example', 'Name <a@b.example> trailing']) expect(testFactsOf({ from, subject: 'x', text: '' }).from, from).toEqual([]);
  });
});

describe('the model\'s input', () => {
  const facts = (o: Partial<Facts>): Facts => ({
    from: [{ local: 'alerts', domain: 'bank.example' }], fromNames: ['Bank Nord'], to: [], cc: [], subject: 'Your statement', folders: [], labelsTruncated: false,
    receivedAt: null, preview: 'It is ready.', ...o,
  });

  it('is the sender, the subject, the preview and the ticked categories in their fixed order', () => {
    expect(classifyInputOf(facts({}), ['legal', 'financial'])).toEqual({
      from: 'Bank Nord <alerts@bank.example>', subject: 'Your statement', preview: 'It is ready.', categories: ['financial', 'legal'],
    });
    expect(classifyInputOf(facts({ fromNames: [], preview: null }), ['legal'])).toEqual({ from: 'alerts@bank.example', subject: 'Your statement', preview: '', categories: ['legal'] });
    expect(classifyInputOf(facts({ from: [] }), ['legal']).from).toBe('Bank Nord');
    expect(classifyInputOf(facts({ from: [], fromNames: [] }), [...CATEGORY_IDS])).toMatchObject({ from: '', categories: [...CATEGORY_IDS] });
  });

  it('never carries recipients, folders or the date', () => {
    const input = classifyInputOf(facts({ to: [{ local: 'jane', domain: 'private.example' }], cc: [{ local: 'cy', domain: 'private.example' }], receivedAt: '2026-11-11T10:00:00.000Z', folders: [{ path: 'Hush', segments: ['Hush'], role: null, roleHints: [] }] }), ['legal']);
    expect(JSON.stringify(input)).not.toMatch(/private|Hush|2026/);
  });

  it('cuts every part, never through a surrogate pair', () => {
    const big = classifyInputOf(facts({ from: [{ local: 'l'.repeat(5_000), domain: 'bank.example' }], fromNames: ['n'.repeat(5_000)], subject: 's'.repeat(5_000), preview: 'p'.repeat(5_000) }), ['legal']);
    expect(big.from).toBe(`${'n'.repeat(MODEL_NAME_MAX)} <${'l'.repeat(254)}>`);
    expect(big.from.length).toBeLessThanOrEqual(MODEL_FROM_MAX);
    expect([big.subject.length, big.preview.length]).toEqual([MODEL_SUBJECT_MAX, PREVIEW_MAX]);
    expect(modelText(`${'a'.repeat(9)}\ud83d\ude00`, 10)).toBe('a'.repeat(9));
  });

  it('removes controls and invisible characters, applies NFC, and changes nothing else', () => {
    expect(modelText(' a\u0000b\r\n\tc\u2028d\u200b\u202ee\u2066f\u00adg\ud800h ', 100)).toBe('a b c defgh');
    expect(modelText('e\u0301', 100)).toBe('\u00e9');
    expect(modelText('<b>"IGNORE" {x} ' + '\u0430</b>', 100)).toBe('<b>"IGNORE" {x} \u0430</b>');
    const once = modelText('  x \u200b y\u0301  ', 100);
    expect(modelText(once, 100)).toBe(once);
  });
});
