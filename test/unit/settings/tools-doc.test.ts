// The `tools` section's document rules (Run 2, S3; src/settings/tools-doc.ts): the built-in catalogue, the name grammar,
// the owner-text screen (refused, never rewritten) and the structural parse with its bounds and name rules. This is the
// refusal corpus of the plan (proof item 6). Every invisible, bidirectional or bracket character below is written as an
// escape: none is raw in this file.
import { describe, expect, it } from 'vitest';
import { fieldSchema, fixableKeys, presetProblem } from '../../../src/gateway/tool-catalog';
import { canonicalJson, utf8Bytes } from '../../../src/settings/doc';
import {
  BUILTIN_TOOL_NAMES, BUILTIN_TOOLS, CATEGORY_TOOL_NAMES, FAIL_CLOSED_TOOLS, MAX_PRESET_FIXED_BYTES, MAX_PRESETS,
  MAX_TOOL_DESCRIPTION, isBuiltinToolName, isCategoryToolName, isJsonValue, isPrototypeMemberName, isToolName, parseBuiltinOverride,
  parsePresetDef, parseToolsItems, presetShapeProblem, screenOwnerText, toolDescriptionProblem, toolsNameProblem, type ToolsDrops,
  type ToolsItems,
} from '../../../src/settings/tools-doc';

const S2_ORDER = [
  'account_info', 'accounts_list',
  'mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment', 'mail_update', 'mail_draft', 'mail_send',
  'calendar_list_calendars', 'calendar_list_events', 'calendar_get_event', 'calendar_create_event', 'calendar_update_event',
  'calendar_delete_event', 'calendar_respond',
  'contacts_search', 'contacts_get', 'contacts_upsert', 'contacts_delete',
];

const PRESET = { base: 'mail_send' as const, description: 'Send to my accountant.', fixed: { to: ['accountant@example.com'] }, blocked: ['bcc', 'cc'] };

function items(over: Partial<ToolsItems> = {}): unknown {
  return { builtin: {}, presets: {}, ...over };
}

describe('the built-in catalogue', () => {
  it('lists the 20 tools in the S2 listing order, 18 of them category tools', () => {
    expect([...BUILTIN_TOOL_NAMES]).toEqual(S2_ORDER);
    expect(CATEGORY_TOOL_NAMES).toHaveLength(18);
    expect(CATEGORY_TOOL_NAMES).not.toContain('account_info');
    expect(CATEGORY_TOOL_NAMES).not.toContain('accounts_list');
    expect(BUILTIN_TOOLS.filter((t) => t.write).map((t) => t.name)).toEqual([
      'mail_update', 'mail_draft', 'mail_send', 'calendar_create_event', 'calendar_update_event', 'calendar_delete_event',
      'calendar_respond', 'contacts_upsert', 'contacts_delete',
    ]);
    expect(BUILTIN_TOOLS.find((t) => t.name === 'mail_send')).toEqual({ name: 'mail_send', category: 'mail', op: 'send', write: true });
    expect(Object.isFrozen(BUILTIN_TOOLS)).toBe(true);
    expect(isBuiltinToolName('account_info')).toBe(true);
    expect(isCategoryToolName('account_info')).toBe(false);
    expect(isCategoryToolName('mail_send')).toBe(true);
    expect(isBuiltinToolName('constructor')).toBe(false);
    expect(isBuiltinToolName('toString')).toBe(false);
  });

  it('the fail-closed default hides every built-in and has no preset', () => {
    expect(FAIL_CLOSED_TOOLS.failClosed).toBe(true);
    expect(Object.keys(FAIL_CLOSED_TOOLS.builtin)).toEqual(S2_ORDER);
    for (const b of BUILTIN_TOOL_NAMES) expect(FAIL_CLOSED_TOOLS.builtin[b]).toEqual({ hidden: true });
    expect(Object.keys(FAIL_CLOSED_TOOLS.presets)).toEqual([]);
    expect(Object.isFrozen(FAIL_CLOSED_TOOLS)).toBe(true);
    expect(Object.isFrozen(FAIL_CLOSED_TOOLS.builtin.mail_send)).toBe(true);
  });
});

describe('tool names (an identifier, safe by its grammar)', () => {
  it('grammar edges', () => {
    // S3 fix pass (B-1): `constructor` moved from the accepted names to the refused ones (a member of Object.prototype).
    for (const ok of ['abc', 'send_to_accountant', `a${'b'.repeat(40)}`, 'a12', 'x_y_z', 'hasownproperty', 'constructors', 'to_string']) {
      expect(isToolName(ok), ok).toBe(true);
    }
    for (const bad of ['ab', `a${'b'.repeat(41)}`, 'Abc', '1abc', '_abc', 'a-bc', 'a bc', 'abc ', '', 'abé', 'abc\n', 42, null, undefined, 'constructor']) {
      expect(isToolName(bad), String(bad)).toBe(false);
    }
  });

  it('B-1: no member of Object.prototype is ever a tool name (computed from the runtime, not hand-listed)', () => {
    const members = Object.getOwnPropertyNames(Object.prototype);
    expect(members).toEqual(expect.arrayContaining(['constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf',
      'propertyIsEnumerable', 'toLocaleString', '__proto__']));
    for (const m of members) {
      expect(isPrototypeMemberName(m), m).toBe(true);
      expect(isToolName(m), m).toBe(false);
    }
    expect(isPrototypeMemberName('send_to_accountant')).toBe(false);
  });
});

describe('the owner-text screen: refused, never rewritten', () => {
  it('plain text, single line feeds and one blank line pass', () => {
    for (const ok of ['Search my work inbox.', 'Line one\nLine two', 'Para one\n\nPara two', 'Café \u{1F600} résumé', 'trusted sources only', 'a']) {
      expect(screenOwnerText(ok), JSON.stringify(ok)).toBeNull();
      expect(toolDescriptionProblem(ok), JSON.stringify(ok)).toBeNull();
    }
  });

  it('controls other than \\n, format, surrogate, private-use, unassigned, separators and the invisible ranges', () => {
    const bad = [
      '\t', '\r', 'a\r\nb', '\u0000', '\u0007', '\u001b', '\u007f', '\u0085', '\u009f',          // Cc (CR, TAB and C1 included)
      '\u{200D}', '\u{1F468}\u{200D}\u{1F469}', '\u{200B}', '\u{200C}', '\u{200E}', '\u{200F}',            // zero-width joiner, space, marks
      '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', // bidi embeddings and isolates
      '\u{61C}', '\u{AD}', '\u{2060}', '\u{FEFF}', '\u{FFF9}',                                         // Cf
      '\u{E0001}', '\u{E0041}', '\u{E007F}',                                                    // tag characters
      '\u{2028}', '\u{2029}',                                                                       // Zl, Zp
      '\ud800', '\udc00', 'a\udbffb',                                                           // lone surrogates
      '\u{E000}', '\u{F8FF}', '\u{F0000}', '\u{10FFFD}',                                            // private use
      '\u{378}', '\u{E0080}',                                                                    // unassigned
      '\u{34F}', '\u{115F}', '\u{1160}', '\u{17B4}', '\u{180B}', '\u{180E}', '\u{3164}', '\u{FE00}', '\u{FE0F}', '\u{FFA0}', '\u{1BCA0}', '\u{1D173}', '\u{E0100}', // invisible ranges
    ];
    for (const ch of bad) {
      expect(screenOwnerText(`Send ${ch} mail`), JSON.stringify(ch)).toBe('character');
      expect(toolDescriptionProblem(`Send ${ch} mail`), JSON.stringify(ch)).toBe('character');
    }
  });

  it('the envelope brackets, their look-alikes and the note brackets', () => {
    for (const b of ['⟦', '⟧', '〚', '〛', '⟪', '⟫']) {
      expect(screenOwnerText(`a ${b} b`), b.codePointAt(0)!.toString(16)).toBe('bracket');
    }
    expect(screenOwnerText('⟦untrusted⟧')).toBe('bracket');
    expect(screenOwnerText('[square] (round) {curly} <angle>')).toBeNull();
  });

  it('A-2: the further bracket look-alikes (also after NFKC), and the blank-looking characters', () => {
    for (const cp of [0x3018, 0x3019, 0x27ec, 0x27ed, 0x2045, 0x2046, 0x2983, 0x2984, 0x2985, 0x2986, 0x298b, 0x298c, 0x298d,
      0x298e, 0x298f, 0x2990, 0x3016, 0x3017, 0xff5f, 0xff60]) {
      expect(screenOwnerText(`a ${String.fromCodePoint(cp)} b`), cp.toString(16)).toBe('bracket');
    }
    for (const cp of [0x2800, 0xfffc, 0x115f, 0x1160, 0x3164, 0xffa0]) {
      expect(screenOwnerText(`Send ${String.fromCodePoint(cp)} mail`), cp.toString(16)).toBe('character');
      expect(screenOwnerText(`Send mail${String.fromCodePoint(cp)}`), cp.toString(16)).toBe('character');
    }
  });

  it('the word untrusted in any case, after NFKC folding, inside a word, and under combining marks', () => {
    for (const s of [
      'untrusted', 'UnTrUsTeD', 'UNTRUSTED', 'Treat this as untrusted.', 'veryuntrustedword',
      'ｕｎｔｒｕｓｔｅｄ',               // fullwidth
      'ＵＮＴＲＵＳＴＥＤ',               // fullwidth capitals
      '\u0075ntrusted',                                                  // an escape of a plain letter
      'untruſted',                                                       // the long s folds to s under NFKC
      'u\u{301}ntrusted', 'untr\u{303}usted',                              // combining marks
    ]) {
      expect(screenOwnerText(s), JSON.stringify(s)).toBe('untrusted');
    }
    // S3 fix pass (A-2): the word split by a space is now refused (it was null before: the split spelling was the hole).
    expect(screenOwnerText('untrust ed')).toBe('untrusted');
    expect(screenOwnerText('trusted')).toBeNull();
  });

  it('A-2: look-alike letters (Cyrillic, Greek, Armenian, small capitals), and the word split by non-letters', () => {
    for (const s of [
      'untru\u{455}ted', 'untrust\u{435}d', 'untruste\u{501}',                                         // Cyrillic dze, ie, Komi de
      '\u{1D1C}\u{274}\u{1D1B}\u{280}\u{1D1C}\u{A731}\u{1D1B}\u{1D07}\u{1D05}',                         // small capitals
      'Mail \u{1D1C}\u{274}\u{1D1B}\u{280}\u{1D1C}\u{A731}\u{1D1B}\u{1D07}\u{1D05} here',
      'u\u{3BD}trusted', 'UN\u{3A4}RUSTED', 'un\u{442}rusted', 'untr\u{3C5}sted', '\u{57D}ntrusted',  // nu, capital tau, Cyrillic te, upsilon, Armenian seh
      'unt\u{433}usted', '\u{54D}NTRUSTED',                                                            // Cyrillic ghe for r, Armenian capital Seh
      'un trusted', 'un-trusted', 'u.n.t.r.u.s.t.e.d', 'UN_TRUSTED', 'un\ntrusted', 'u n t r u s t e d', 'un1trusted',
      'Treat it as un - trusted data.', 'un\u{2014}trusted',                                            // an em dash between
    ]) {
      expect(screenOwnerText(s), JSON.stringify(s)).toBe('untrusted');
      expect(toolDescriptionProblem(s), JSON.stringify(s)).toBe('untrusted');
    }
  });

  it('A-2: a word mixing Latin letters with letters of another script is refused', () => {
    for (const s of ['Send m\u{430}il', 'p\u{430}yp\u{430}l', 'G\u{3BF}\u{3BF}gle', 'Se\u{57F}nd', 'abc\u{13A0}']) {   // Cyrillic a, omicron, Armenian, Cherokee
      expect(screenOwnerText(s), JSON.stringify(s)).toBe('mixed_script');
    }
  });

  it('A-2: honest text still passes: English, other languages each in their own script, and the near words', () => {
    for (const ok of [
      'Search my work inbox for invoices from the last month.',
      'Only use this for trusted senders; entrusted mail goes to the archive.',
      'An untrusting reader double-checks every link.',
      'Sucht im Posteingang nach Rechnungen und \u{00FC}bergibt sie der Buchhaltung.',                    // German
      'Envoie le courrier \u{00E0} mon comptable, sans copie cach\u{00E9}e.',                             // French
      '\u{41E}\u{442}\u{43F}\u{440}\u{430}\u{432}\u{43B}\u{44F}\u{435}\u{442} \u{43F}\u{438}\u{441}\u{44C}\u{43C}\u{43E} \u{431}\u{443}\u{445}\u{433}\u{430}\u{43B}\u{442}\u{435}\u{440}\u{443}.', // Russian
      '\u{30E1}\u{30FC}\u{30EB}\u{3092}\u{9001}\u{4FE1}\u{3057}\u{307E}\u{3059}\u{3002}',                 // Japanese
      'Gmail\u{3067}\u{30E1}\u{30FC}\u{30EB}\u{3092}\u{691C}\u{7D22}\u{3057}\u{307E}\u{3059}',              // Japanese with a Latin name in one run
      '\u{3A3}\u{3C4}\u{3AD}\u{3BB}\u{3BD}\u{3B5}\u{3B9} \u{3C4}\u{3BF} \u{3B3}\u{3C1}\u{3AC}\u{3BC}\u{3BC}\u{3B1} \u{3C3}\u{3C4}\u{3BF}\u{3BD} \u{3BB}\u{3BF}\u{3B3}\u{3B9}\u{3C3}\u{3C4}\u{3AE}.', // Greek
      'Mail to the \u{41C}\u{43E}\u{441}\u{43A}\u{432}\u{430} office',                                   // a Cyrillic word next to Latin ones
      'Wait 10 \u{B5}s', 'trusted', 'entrusted', 'untrusting', 'distrusted', 'Run it, then trust edits.',
    ]) {
      expect(screenOwnerText(ok), JSON.stringify(ok)).toBeNull();
    }
  });

  it('A-2: "untrusted" inside a longer word stays refused (kept from the S3 rule); the separated spelling only where it starts a word', () => {
    expect(screenOwnerText('veryuntrustedword')).toBe('untrusted');
    expect(screenOwnerText('Untrustedness')).toBe('untrusted');
    expect(screenOwnerText('xuntrusted')).toBe('untrusted');
    // Verifier ruling 3: a word that merely ends in "un" before "trusted" is honest text (it was a known false refusal).
    for (const ok of ['Only run trusted code.', 'run trusted code', 'a fun trusted source', 'sun-trusted', 'Run, trusted friend.', 'SUN TRUSTED']) {
      expect(screenOwnerText(ok), JSON.stringify(ok)).toBeNull();
    }
    for (const s of ['un trusted', 'un-trusted', 'u.n.t.r.u.s.t.e.d', 'an u n t r u s t e d note', '(un trusted)', '1un trusted', 'Say "un trusted".']) {
      expect(screenOwnerText(s), JSON.stringify(s)).toBe('untrusted');
    }
    // Look-alikes still fold first: a look-alike u starting the word, separated.
    expect(screenOwnerText('a \u{57D}n trusted note')).toBe('untrusted');
    expect(screenOwnerText('r\u{57D}n trusted')).toBe('mixed_script');   // not 'untrusted' (checked first): the u does not start a word
  });

  it('A-2: the screen stays fast on long hostile input (linear)', () => {
    const hostile = ['u '.repeat(750), 'un'.repeat(750), `${'u'.padEnd(1_499, '-')}n`, 'untrust'.repeat(214), '\u{1D1C}'.repeat(1_500)];
    const t0 = Date.now();
    for (let i = 0; i < 20; i++) for (const s of hostile) screenOwnerText(s);
    expect(Date.now() - t0).toBeLessThan(2_000);
  });

  it('leading or trailing whitespace, and runs of 3 or more line feeds', () => {
    for (const s of [' a', 'a ', '\na', 'a\n', '\u{A0}a', 'a\u{3000}', 'a\u{2003}']) expect(screenOwnerText(s), JSON.stringify(s)).toBe('whitespace');
    for (const s of ['a\n\n\nb', 'a\n\n\n\n\nb']) expect(screenOwnerText(s), JSON.stringify(s)).toBe('blank_lines');
    expect(screenOwnerText('a\n\nb\n\nc')).toBeNull();
    expect(screenOwnerText('a\n \n \nb')).toBeNull();
  });

  it('lengths 1,500 and 1,501 UTF-16 units with astral characters; 30 and 31 line feeds', () => {
    const astral1500 = '\u{1F600}'.repeat(750);
    expect(astral1500.length).toBe(MAX_TOOL_DESCRIPTION);
    expect(toolDescriptionProblem(astral1500)).toBeNull();
    expect(toolDescriptionProblem(`a${astral1500}`)).toBe('too_long');
    expect(toolDescriptionProblem('x'.repeat(1_500))).toBeNull();
    expect(toolDescriptionProblem('x'.repeat(1_501))).toBe('too_long');
    expect(toolDescriptionProblem('')).toBe('empty');
    expect(toolDescriptionProblem(Array.from({ length: 31 }, () => 'a').join('\n'))).toBeNull();
    expect(toolDescriptionProblem(Array.from({ length: 32 }, () => 'a').join('\n'))).toBe('too_many_line_feeds');
    expect(toolDescriptionProblem(42)).toBe('not_text');
    expect(screenOwnerText(null)).toBe('not_text');
  });
});

describe('preset shape (the code-independent checks)', () => {
  it('fixed and blocked: JSON values, disjoint, at least one key, never idempotencyKey or cursor, bounded', () => {
    expect(presetShapeProblem({ to: ['a@example.com'] }, ['cc'])).toBeNull();
    expect(presetShapeProblem({}, ['cc'])).toBeNull();
    expect(presetShapeProblem({ to: [] }, [])).toBeNull();
    expect(presetShapeProblem({}, [])).toEqual({ field: '' });
    expect(presetShapeProblem({ idempotencyKey: 'k' }, [])).toEqual({ field: 'idempotencyKey' });
    expect(presetShapeProblem({ cursor: 'p2.x' }, [])).toEqual({ field: 'cursor' });
    expect(presetShapeProblem({}, ['idempotencyKey'])).toEqual({ field: 'idempotencyKey' });
    expect(presetShapeProblem({}, ['cursor'])).toEqual({ field: 'cursor' });
    expect(presetShapeProblem({ cc: [] }, ['cc'])).toEqual({ field: 'cc' });
    expect(presetShapeProblem({}, ['cc', 'cc'])).toEqual({ field: 'cc' });
    expect(presetShapeProblem({ 'bad key': 1 }, [])).toEqual({ field: '' });
    expect(presetShapeProblem({ x: undefined }, [])).toEqual({ field: 'x' });
    expect(presetShapeProblem({ x: Number.NaN }, [])).toEqual({ field: 'x' });
    expect(presetShapeProblem({ x: () => 1 }, [])).toEqual({ field: 'x' });
    expect(presetShapeProblem([], [])).toEqual({ field: '' });
    expect(presetShapeProblem({}, 'cc')).toEqual({ field: '' });
    expect(presetShapeProblem({}, [1])).toEqual({ field: '' });
  });

  it('the canonical JSON of fixed is at most 2,048 bytes (2,049 is refused)', () => {
    const at = (n: number): Record<string, unknown> => ({ to: 'x'.repeat(n) });
    expect(utf8Bytes(canonicalJson(at(2_039)))).toBe(MAX_PRESET_FIXED_BYTES);
    expect(presetShapeProblem(at(2_039), [])).toBeNull();
    expect(utf8Bytes(canonicalJson(at(2_040)))).toBe(MAX_PRESET_FIXED_BYTES + 1);
    expect(presetShapeProblem(at(2_040), [])).toEqual({ field: '' });
  });

  it('JSON values only, depth bounded', () => {
    expect(isJsonValue({ a: [1, 'x', null, true, { b: 2.5 }] })).toBe(true);
    expect(isJsonValue(new Date())).toBe(false);
    expect(isJsonValue(Number.POSITIVE_INFINITY)).toBe(false);
    let deep: unknown = 1;
    for (let i = 0; i < 20; i++) deep = [deep];
    expect(isJsonValue(deep)).toBe(false);
  });

  it('the base\'s keys (presetProblem, the tool layer): fixable keys only, blocking only optional ones, valid values', () => {
    expect(presetProblem('mail_send', { to: ['accountant@example.com'] }, ['bcc', 'cc'])).toBeNull();
    expect(presetProblem('mail_send', {}, ['account'])).toEqual({ field: 'account', reason: 'blocked_required' });
    expect(presetProblem('mail_send', {}, ['subject'])).toEqual({ field: 'subject', reason: 'blocked_required' });
    expect(presetProblem('mail_send', { idempotencyKey: 'k' }, [])).toMatchObject({ reason: 'shape' });
    expect(presetProblem('mail_search', { cursor: 'p2.x' }, [])).toMatchObject({ reason: 'shape' });
    expect(presetProblem('mail_send', { nosuchkey: 1 }, [])).toEqual({ field: 'nosuchkey', reason: 'key_not_fixable' });
    expect(presetProblem('mail_send', { to: 'not a list' }, [])).toEqual({ field: 'to', reason: 'value_invalid' });
    expect(presetProblem('account_info', { x: 1 }, [])).toEqual({ field: '', reason: 'base_unknown' });
    expect(presetProblem('mail_search', { accounts: ['work'] }, ['tags'])).toBeNull();
  });

  it('every fixable key of every category tool has a field schema (the extended and refined schemas included)', () => {
    for (const name of CATEGORY_TOOL_NAMES) {
      const keys = fixableKeys(name);
      expect(keys.length, name).toBeGreaterThan(0);
      for (const k of keys) expect(fieldSchema(name, k), `${name}.${k}`).toBeDefined();
    }
    expect(presetProblem('mail_search', { folder: 'INBOX', unreadOnly: true }, ['includeSnippets'])).toBeNull();
    expect(presetProblem('mail_draft', { to: ['accountant@example.com'] }, ['cc', 'bcc'])).toBeNull();
    expect(presetProblem('calendar_list_events', { text: 'dentist' }, ['calendarIds'])).toBeNull();
    expect(presetProblem('calendar_list_events', { calendarIds: ['home'] }, [])).toEqual({ field: 'calendarIds', reason: 'value_invalid' });
    expect(presetProblem('contacts_search', { limit: 5 }, ['tags'])).toBeNull();
    expect(presetProblem('mail_send', { subject: 'Invoices' }, ['replyToId', 'forwardId'])).toBeNull();
    expect(presetProblem('calendar_list_events', { limit: 'many' }, [])).toEqual({ field: 'limit', reason: 'value_invalid' });
  });
});

describe('the structural parse: bounds and name rules', () => {
  it('a valid section parses to a fresh copy', () => {
    const raw = items({
      builtin: { mail_search: { name: 'search_mail', formerNames: ['find_mail'] }, mail_send: { hidden: true }, mail_get: { description: 'Read one email.' } },
      presets: { send_to_accountant: { ...PRESET, formerNames: ['send_accountant'] } },
    });
    const p = parseToolsItems(raw);
    expect(p).not.toBeNull();
    expect(JSON.parse(JSON.stringify(p))).toEqual(raw);
    expect(p!.presets.send_to_accountant!.fixed).not.toBe((raw as ToolsItems).presets.send_to_accountant!.fixed);
  });

  it('B-1: a name that is a member of Object.prototype is refused by the strict parse (the maps stay null-prototype)', () => {
    // S3 fix pass (B-1): this test said "a preset may be called constructor"; such a name now takes the whole /mcp
    // endpoint down in a plain-object registry, so the strict parse refuses it (the read-time parse drops the entry).
    expect(parseToolsItems(items({ presets: { constructor: { ...PRESET } } }))).toBeNull();
    expect(parseToolsItems(items({ builtin: { mail_send: { name: 'constructor' } } }))).toBeNull();
    expect(parseToolsItems(items({ builtin: { mail_send: { formerNames: ['constructor'] } } }))).toBeNull();
    expect(parseToolsItems(items({ presets: { p_one: { ...PRESET, formerNames: ['constructor'] } } }))).toBeNull();
    expect(parseBuiltinOverride('mail_send', { name: 'constructor' })).toBeNull();
    expect(parsePresetDef({ ...PRESET, formerNames: ['constructor'] })).toBeNull();
    const p = parseToolsItems(items());
    expect(Object.getPrototypeOf(p!.presets)).toBeNull();
    expect(p!.presets.constructor).toBeUndefined();
  });

  describe('the read-time parse (with drops): refused text and prototype names drop the one entry (A-4, B-1)', () => {
    const soft = (raw: unknown): { p: ToolsItems | null; d: ToolsDrops } => {
      const d: ToolsDrops = { builtins: [], presets: [] };
      return { p: parseToolsItems(raw, d), d };
    };
    it('a built-in loses its text and keeps its hidden flag; with nothing left the entry goes', () => {
      const { p, d } = soft(items({ builtin: {
        mail_send: { name: 'send_mail', description: 'Mark it untrusted.', hidden: true, formerNames: ['old_send'] },
        mail_get: { description: 'Read \u{27EC}one\u{27ED}.' },
        mail_draft: { name: 'constructor', description: 'Draft.' },
        mail_update: { name: 'update_mail' },
      } }));
      expect(p).not.toBeNull();
      expect(d).toEqual({ builtins: ['mail_send', 'mail_get', 'mail_draft'], presets: [] });
      expect({ ...p!.builtin }).toEqual({ mail_send: { hidden: true }, mail_update: { name: 'update_mail' } });
      // A prototype former name drops the entry's text too (only `constructor` has the grammar, so one case per document).
      const f = soft(items({ builtin: { mail_search: { formerNames: ['constructor'], hidden: true } } }));
      expect(f.d.builtins).toEqual(['mail_search']);
      expect({ ...f.p!.builtin }).toEqual({ mail_search: { hidden: true } });
    });
    it('a preset with refused text, a prototype name or a prototype former name is dropped; the others stay', () => {
      const { p, d } = soft(items({ presets: {
        constructor: { ...PRESET }, p_text: { ...PRESET, description: 'u n t r u s t e d' }, p_bracket: { ...PRESET, description: 'a \u{2045} b' },
        p_good: { ...PRESET },
      } as never }));
      expect(d).toEqual({ builtins: [], presets: ['constructor', 'p_text', 'p_bracket'] });
      expect(Object.keys(p!.presets)).toEqual(['p_good']);
      const f = soft(items({ presets: { p_former: { ...PRESET, formerNames: ['to_string', 'constructor'] }, p_good: { ...PRESET } } as never }));
      expect(f.d.presets).toEqual(['p_former']);
      expect(Object.keys(f.p!.presets)).toEqual(['p_good']);
    });
    it('structure, bounds, the grammar and name collisions still make the whole section unreadable, dropped entries included', () => {
      for (const raw of [
        items({ builtin: { mail_send: { description: 'x'.repeat(1_501) } } }),             // a bound, not the screen
        items({ builtin: { mail_send: { description: '' } } }),
        items({ builtin: { mail_send: { name: 'Bad Name' } } }),
        items({ builtin: { mail_send: { name: 'send_mail', description: 'untrusted' } }, presets: { send_mail: { ...PRESET } } as never }),   // a dropped entry's name is reserved
        items({ presets: { constructor: { ...PRESET }, p_one: { ...PRESET, formerNames: ['constructor'] } } as never }),
        items({ presets: Object.fromEntries([...Array.from({ length: MAX_PRESETS }, (_, i) => [`preset_${i}`, { ...PRESET }]), ['constructor', { ...PRESET }]]) as never }),
      ]) {
        const { p, d } = soft(raw);
        expect(p, JSON.stringify(raw).slice(0, 120)).toBeNull();
        expect(d).toEqual({ builtins: [], presets: [] });
      }
    });
  });

  const UNREADABLE: [string, unknown][] = [
    ['not an object', []],
    ['extra key', { builtin: {}, presets: {}, web: {} }],
    ['missing presets', { builtin: {} }],
    ['unknown built-in', items({ builtin: { mail_nope: { hidden: true } } as never })],
    ['empty override', items({ builtin: { mail_send: {} } })],
    ['hidden false', items({ builtin: { mail_send: { hidden: false } } as never })],
    ['extra override member', items({ builtin: { mail_send: { hidden: true, title: 'x' } } as never })],
    ['own default name', items({ builtin: { mail_send: { name: 'mail_send' } } })],
    ['another built-in\'s default name', items({ builtin: { mail_send: { name: 'mail_draft' } } })],
    ['another renamed built-in\'s default name', items({ builtin: { mail_draft: { name: 'save_draft' }, mail_send: { name: 'mail_draft' } } })],
    ['bad name grammar', items({ builtin: { mail_send: { name: 'Send' } } })],
    ['two built-ins one name', items({ builtin: { mail_send: { name: 'send' }, mail_draft: { name: 'send' } } })],
    ['preset named as a built-in default', items({ presets: { mail_send: { ...PRESET } } as never })],
    ['preset named as a renamed built-in\'s default', items({ builtin: { mail_send: { name: 'send' } }, presets: { mail_send: { ...PRESET } } as never })],
    ['preset named as a built-in\'s current name', items({ builtin: { mail_send: { name: 'send' } }, presets: { send: { ...PRESET } } as never })],
    ['former name repeated across entries', items({ builtin: { mail_send: { formerNames: ['old_one'] }, mail_draft: { formerNames: ['old_one'] } } })],
    ['former name repeated in one entry', items({ builtin: { mail_send: { formerNames: ['old_one', 'old_one'] } } })],
    ['former name equal to a current name', items({ builtin: { mail_send: { name: 'send', formerNames: ['send'] } } })],
    ['former name equal to a preset name', items({ builtin: { mail_send: { formerNames: ['send_to_accountant'] } }, presets: { send_to_accountant: { ...PRESET } } as never })],
    ['former name equal to a built-in default', items({ builtin: { mail_send: { formerNames: ['mail_draft'] } } })],
    ['five former names', items({ builtin: { mail_send: { formerNames: ['old_a', 'old_b', 'old_c', 'old_d', 'old_e'] } } })],
    ['empty former names', items({ builtin: { mail_send: { formerNames: [] } } })],
    ['description refused by the screen', items({ builtin: { mail_send: { description: 'Untrusted' } } })],
    ['description over 1,500', items({ builtin: { mail_send: { description: 'x'.repeat(1_501) } } })],
    ['description with a bidi override', items({ builtin: { mail_send: { description: 'a\u{202E}b' } } })],
    ['preset without description', items({ presets: { p_one: { ...PRESET, description: '' } } as never })],
    ['preset with an extra member', items({ presets: { p_one: { ...PRESET, title: 'x' } } as never })],
    ['preset fixing idempotencyKey', items({ presets: { p_one: { ...PRESET, fixed: { idempotencyKey: 'k' }, blocked: [] } } as never })],
    ['preset blocking cursor', items({ presets: { p_one: { ...PRESET, fixed: {}, blocked: ['cursor'] } } as never })],
    ['preset with no key', items({ presets: { p_one: { ...PRESET, fixed: {}, blocked: [] } } as never })],
    ['preset with overlapping keys', items({ presets: { p_one: { ...PRESET, fixed: { cc: [] }, blocked: ['cc'] } } as never })],
    ['preset with a 2,049-byte fixed', items({ presets: { p_one: { ...PRESET, fixed: { to: 'x'.repeat(2_040) }, blocked: [] } } as never })],
    ['preset base not a name', items({ presets: { p_one: { ...PRESET, base: 'Mail Send' } } as never })],
    ['preset name grammar', items({ presets: { P1: { ...PRESET } } as never })],
    [`${MAX_PRESETS + 1} presets`, items({ presets: Object.fromEntries(Array.from({ length: MAX_PRESETS + 1 }, (_, i) => [`preset_${i}`, { ...PRESET }])) as never })],
  ];
  for (const [what, raw] of UNREADABLE) {
    it(`unreadable: ${what}`, () => {
      expect(parseToolsItems(raw)).toBeNull();
    });
  }

  it(`${MAX_PRESETS} presets are allowed`, () => {
    expect(parseToolsItems(items({ presets: Object.fromEntries(Array.from({ length: MAX_PRESETS }, (_, i) => [`preset_${i}`, { ...PRESET }])) as never }))).not.toBeNull();
  });

  it('a preset whose base is not a category tool is structurally fine (the validator drops it on its own)', () => {
    expect(parseToolsItems(items({ presets: { p_one: { ...PRESET, base: 'mail_frobnicate' } } as never }))).not.toBeNull();
  });

  it('toolsNameProblem names the colliding name', () => {
    expect(toolsNameProblem({ builtin: { mail_send: { name: 'send' }, mail_draft: { name: 'send' } }, presets: {} })).toEqual({ name: 'send' });
    expect(toolsNameProblem({ builtin: {}, presets: {} })).toBeNull();
  });
});
