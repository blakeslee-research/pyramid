// The `mailFilter` section (src/settings/mail-filter-doc.ts, read by validate.ts and store.ts): the defaults of a new
// section, every bound, the canonical form of a rule's value, the three states of the view (no filter, a readable filter,
// one that cannot be applied), the per-account lookup, the fingerprints, and the regression net: with no section stored
// the view says "no filter" and the Config overlay returns the very same object. Special characters are built from code
// points, never written.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MAIL_FOLDER_ROLES } from '../../../src/categories/mail/dto';
import { AccountIdZ } from '../../../src/config/schema';
import { parseConfig, withSettings } from '../../../src/core/config';
import { ALL_SECTION_NAMES, CODE_SETTINGS_VERSION, EMPTY_VIEW, FAIL_CLOSED, SECTION_BUDGETS, canonicalJson, utf8Bytes, type PanelDoc } from '../../../src/settings/doc';
import {
  CATEGORY_IDS, DEFAULT_FILTER_AI, FOLDER_ROLE_WORDS, MAIL_FILTER_MIN_READER, MAX_AI_DAILY_CALLS, MAX_FILTER_ACCOUNTS,
  MAX_MAIL_FILTER_SECTION_BYTES, MAX_RULES_IN_SECTION, MAX_RULES_PER_POLICY, MAX_RULE_VALUE, UNREADABLE_SECTION, UNREADABLE_SETTINGS,
  accountFilter, canonicalAddr, canonicalDomain, canonicalRuleValue, foldFilterText, isFilterAccountId, isThreshold, mailFilterVersion,
  mailFilterViewOf, newFilterPolicy, newMailFilterItems, normalizeFilterText, parseMailFilterItems, policyAsksModel, policyFor, policyIsOff,
  ruleDigest, storedValueProblem,
  type FilterPolicy, type FilterRule, type ReadyMailFilter, type RuleKind,
} from '../../../src/settings/mail-filter-doc';
import { SETTINGS_CACHE_TTL_MS, loadSettings, resetSettingsCache } from '../../../src/settings/store';
import { parseStoredDoc, validateDoc } from '../../../src/settings/validate';
import { createTestDeps, testEnv, type TestDeps } from '../../fakes/test-deps';
import { panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

const cp = (...n: number[]): string => String.fromCodePoint(...n);
const UNREADABLE = [{ code: 'settings_section_unreadable', section: 'mailFilter' }];
const BANK: FilterRule = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' };

const policy = (over: Partial<FilterPolicy> = {}): FilterPolicy => ({ ...newFilterPolicy(), ...over });
function items(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { defaults: policy(), accounts: {}, ai: { ...DEFAULT_FILTER_AI }, ...over };
}
function doc(content: unknown, minReader: unknown = 1): PanelDoc {
  return { v: 1, sections: { mailFilter: { minReader, items: content } } } as unknown as PanelDoc;
}
function ready(over: Record<string, unknown> = {}): ReadyMailFilter {
  const v = validateDoc(doc(items(over))).view.mailFilter;
  if (v === null || v.state !== 'ready') throw new Error('not readable');
  return v;
}
const readable = (content: unknown): boolean => validateDoc(doc(content)).view.mailFilter?.state === 'ready';

describe('no section: the identity', () => {
  it('nothing stored, an empty document, other sections only: no filter, and the very same Config object', () => {
    const cfg = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY }));
    expect(parseStoredDoc('').view).toBe(EMPTY_VIEW);
    expect(validateDoc({ v: 1, sections: {} }).view).toBe(EMPTY_VIEW);
    expect(EMPTY_VIEW.mailFilter).toBeNull();
    expect(withSettings(cfg, panelSnapshot({ v: 1, sections: {} } as PanelDoc))).toBe(cfg);
    const policyOnly = panelDoc({ policy: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } });
    expect(validateDoc(policyOnly).view.mailFilter).toBeNull();
    expect(accountFilter(null, 'icloud')).toEqual({ state: 'off' });
  });

  it('a document holding only a mail filter, readable or not, leaves the Config identical too', () => {
    const cfg = parseConfig(testEnv({ LINKED_TOKEN_KEY: STRONG_KEY }));
    expect(withSettings(cfg, panelSnapshot(doc(items({ defaults: policy({ rules: [BANK] }) }))))).toBe(cfg);
    expect(withSettings(cfg, panelSnapshot(doc({ rules: [] }, 2)))).toBe(cfg);
  });
});

describe('the defaults of a new section', () => {
  it('nothing filtered; Clef-flash, 2,000 calls a day, threshold 0.40; readable; fresh each time', () => {
    const n = newMailFilterItems();
    expect(n.defaults).toEqual({ mode: 'block', rules: [], categories: [], ai: false });
    expect(Object.keys(n.accounts)).toEqual([]);
    expect(n.ai).toEqual({ model: 'clef-flash', dailyCalls: 2_000, threshold: 0.4 });
    n.defaults.rules.push(BANK);
    expect(newMailFilterItems().defaults.rules).toEqual([]);
    const v = validateDoc(doc(JSON.parse(canonicalJson(newMailFilterItems()))));
    expect(v.problems).toEqual([]);
    expect(v.view.mailFilter!.state).toBe('ready');
    expect(accountFilter(v.view.mailFilter, 'icloud')).toEqual({ state: 'off' });
  });

  it('is a known section with minReader 1 and its own 64 KiB budget', () => {
    expect(MAIL_FILTER_MIN_READER).toBe(1);
    expect(MAIL_FILTER_MIN_READER).toBeLessThanOrEqual(CODE_SETTINGS_VERSION);
    expect(ALL_SECTION_NAMES).toContain('mailFilter');
    expect(MAX_MAIL_FILTER_SECTION_BYTES).toBe(64 * 1_024);
    expect(SECTION_BUDGETS.find((g) => g.group === 'mailFilter')).toEqual({ group: 'mailFilter', sections: ['mailFilter'], bytes: MAX_MAIL_FILTER_SECTION_BYTES });
  });

  it('the literals restated here match the code they stand for', () => {
    expect([...FOLDER_ROLE_WORDS]).toEqual([...MAIL_FOLDER_ROLES]);
    for (const id of ['icloud', 'work', 'a1', 'a', 'A1', 'a_b', '1a', '*', '', 'x'.repeat(31), 'x'.repeat(32), 'constructor']) {
      expect(isFilterAccountId(id), id).toBe(AccountIdZ.safeParse(id).success);
    }
  });
});

describe('a readable section', () => {
  it('keeps every member, deep-frozen; the stored document is untouched', () => {
    const own = policy({ mode: 'allow', rules: [{ kind: 'folder', value: 'Work/Shared', effect: 'allow' }], categories: ['financial', 'security'], ai: true, aiDailyCalls: 0 });
    const d = doc(items({ defaults: policy({ rules: [BANK] }), accounts: { icloud: own }, ai: { model: 'clef-2', dailyCalls: 0, threshold: 0.8 } }));
    const v = validateDoc(d);
    expect(v.problems).toEqual([]);
    const f = v.view.mailFilter as ReadyMailFilter;
    expect(f.state).toBe('ready');
    expect(f.defaults).toEqual(policy({ rules: [BANK] }));
    expect(f.accounts.icloud).toEqual(own);
    expect(f.ai).toEqual({ model: 'clef-2', dailyCalls: 0, threshold: 0.8 });
    for (const x of [f, f.defaults, f.defaults.rules, f.defaults.rules[0], f.accounts, f.accounts.icloud, f.ai]) expect(Object.isFrozen(x)).toBe(true);
    expect(v.doc).toEqual(d);
    expect(v.present.has('mailFilter')).toBe(true);
  });

  it('an own entry replaces the defaults wholly; every other account, future ones included, follows the defaults', () => {
    const f = ready({ defaults: policy({ rules: [BANK], categories: ['medical'], ai: true, aiDailyCalls: 5 }), accounts: { work: policy() } });
    expect(policyFor(f, 'work')).toEqual(policy());
    expect(accountFilter(f, 'work')).toEqual({ state: 'off' });
    for (const id of ['icloud', 'not-yet-added', '*']) expect(policyFor(f, id)).toBe(f.defaults);
    expect(accountFilter(f, 'icloud')).toEqual({ state: 'on', policy: f.defaults, ai: f.ai });
  });

  it('an account id that is a member of Object.prototype is an ordinary id', () => {
    const f = ready({ defaults: policy({ rules: [BANK] }) });
    expect(policyFor(f, 'constructor')).toBe(f.defaults);
    const own = validateDoc(JSON.parse(`{"v":1,"sections":{"mailFilter":{"minReader":1,"items":{"defaults":${canonicalJson(policy())},"accounts":{"constructor":${
      canonicalJson(policy({ rules: [BANK] }))}},"ai":${canonicalJson(DEFAULT_FILTER_AI)}}}}}`)).view.mailFilter as ReadyMailFilter;
    expect(policyFor(own, 'constructor').rules).toEqual([BANK]);
    expect(policyFor(own, 'icloud').rules).toEqual([]);
  });

  it('a policy is off only when nothing can be caught', () => {
    const allow: FilterRule = { kind: 'subject', value: 'hello', effect: 'allow' };
    expect(policyIsOff(policy())).toBe(true);
    expect(policyIsOff(policy({ ai: true }))).toBe(true);              // no ticked category: the model is never asked
    expect(policyIsOff(policy({ rules: [allow] }))).toBe(true);        // allow rules do nothing in block mode
    expect(policyIsOff(policy({ rules: [BANK] }))).toBe(false);
    expect(policyIsOff(policy({ categories: ['legal'] }))).toBe(false);
    expect(policyIsOff(policy({ mode: 'allow' }))).toBe(false);        // allows nothing: hides everything
    expect(policyAsksModel(policy({ ai: true }))).toBe(false);
    expect(policyAsksModel(policy({ ai: true, categories: ['legal'] }))).toBe(true);
  });
});

describe('bounds: anything outside them makes the whole section unreadable', () => {
  const rule = (over: Record<string, unknown>): Record<string, unknown> => items({ defaults: { ...policy(), rules: [{ ...BANK, ...over }] } });
  const cases: [string, unknown][] = [
    ['items not an object', []],
    ['an unknown member', { ...items(), extra: 1 }],
    ['no defaults', { accounts: {}, ai: { ...DEFAULT_FILTER_AI } }],
    ['no ai', { defaults: policy(), accounts: {} }],
    ['accounts not a map', items({ accounts: [] })],
    ['an account id outside the grammar', items({ accounts: { 'Not An Id': policy() } })],
    ['the defaults marker as an account id', items({ accounts: { '*': policy() } })],
    ['an own entry that is not a policy', items({ accounts: { work: {} } })],
    ['an unknown policy member', items({ defaults: { ...policy(), note: 'x' } })],
    ['an unknown mode', items({ defaults: { ...policy(), mode: 'both' } })],
    ['an unknown category', items({ defaults: { ...policy(), categories: ['sports'] } })],
    ['a repeated category', items({ defaults: { ...policy(), categories: ['legal', 'legal'] } })],
    ['categories out of order', items({ defaults: { ...policy(), categories: ['legal', 'financial'] } })],
    ['ai not a boolean', items({ defaults: { ...policy(), ai: 'yes' } })],
    ['an account budget below 0', items({ defaults: { ...policy(), aiDailyCalls: -1 } })],
    ['an account budget over the bound', items({ defaults: { ...policy(), aiDailyCalls: MAX_AI_DAILY_CALLS + 1 } })],
    ['a fractional budget', items({ ai: { ...DEFAULT_FILTER_AI, dailyCalls: 1.5 } })],
    ['a global budget over the bound', items({ ai: { ...DEFAULT_FILTER_AI, dailyCalls: MAX_AI_DAILY_CALLS + 1 } })],
    ['a threshold between steps', items({ ai: { ...DEFAULT_FILTER_AI, threshold: 0.42 } })],
    ['a threshold below the range', items({ ai: { ...DEFAULT_FILTER_AI, threshold: 0.15 } })],
    ['a threshold above the range', items({ ai: { ...DEFAULT_FILTER_AI, threshold: 0.85 } })],
    ['a model that is not offered', items({ ai: { ...DEFAULT_FILTER_AI, model: 'clef' } })],
    ['a rule of an unknown kind', rule({ kind: 'regex' })],
    ['a rule of an unknown effect', rule({ effect: 'hide' })],
    ['a domain rule without a field', items({ defaults: { ...policy(), rules: [{ kind: 'domain', value: 'bank.example', effect: 'block' }] } })],
    ['a subject rule with a field', items({ defaults: { ...policy(), rules: [{ kind: 'subject', value: 'tax', effect: 'block', field: 'any' }] } })],
    ['a rule with an unknown member', rule({ note: 'x' })],
    ['a value not in its canonical form', rule({ value: 'Bank.Example' })],
    ['a line feed in a value', items({ defaults: { ...policy(), rules: [{ kind: 'subject', value: 'tax\nreturn', effect: 'block' }] } })],
    ['too many rules in one policy', items({ defaults: { ...policy(), rules: Array.from({ length: MAX_RULES_PER_POLICY + 1 }, (_, i) => ({ ...BANK, value: `b${i}.example` })) } })],
  ];
  for (const [what, content] of cases) {
    it(what, () => {
      const d = doc(content);
      const v = validateDoc(d);
      expect(v.view.mailFilter).toBe(UNREADABLE_SECTION);
      expect(v.view.mailFilter).toBe(FAIL_CLOSED.mailFilter);
      expect(v.problems).toEqual(UNREADABLE);
      expect(v.doc).toEqual(d);   // kept verbatim
      // It cannot say whom it protects: the same for every account.
      for (const id of ['icloud', 'work', 'future']) expect(accountFilter(v.view.mailFilter, id)).toEqual({ state: 'unreadable', cause: 'section' });
    });
  }

  it('a minReader above 1, a broken shell, items null or absent', () => {
    for (const sec of [{ minReader: 2, items: items() }, { minReader: 0, items: items() }, { minReader: 1, items: items(), x: 1 }, { minReader: 1, items: null }, { minReader: 1 }, {}, null, 'x']) {
      const v = validateDoc({ v: 1, sections: { mailFilter: sec } });
      expect(v.view.mailFilter, JSON.stringify(sec)).toBe(UNREADABLE_SECTION);
      expect(v.problems, JSON.stringify(sec)).toEqual(UNREADABLE);
    }
  });

  it('at each bound it is still readable', () => {
    expect(readable(items({ defaults: policy({ rules: Array.from({ length: MAX_RULES_PER_POLICY }, (_, i) => ({ ...BANK, value: `b${i}.example` })) }) }))).toBe(true);
    expect(readable(items({ defaults: policy({ categories: [...CATEGORY_IDS], ai: true, aiDailyCalls: MAX_AI_DAILY_CALLS }), ai: { model: 'clef-2', dailyCalls: MAX_AI_DAILY_CALLS, threshold: 0.2 } }))).toBe(true);
    const accounts = (n: number): Record<string, unknown> => Object.fromEntries(Array.from({ length: n }, (_, i) => [`a${i}x`, policy()]));
    expect(readable(items({ accounts: accounts(MAX_FILTER_ACCOUNTS) }))).toBe(true);
    expect(readable(items({ accounts: accounts(MAX_FILTER_ACCOUNTS + 1) }))).toBe(false);
  });

  it('1,000 rules in the whole section, the defaults and every own entry together', () => {
    const rules = (n: number): FilterRule[] => Array.from({ length: n }, (_, i) => ({ kind: 'subject', value: `w${i}`, effect: 'block' }));
    const five = { a1: policy({ rules: rules(200) }), a2: policy({ rules: rules(200) }), a3: policy({ rules: rules(200) }), a4: policy({ rules: rules(200) }) };
    expect(MAX_RULES_IN_SECTION).toBe(1_000);
    expect(parseMailFilterItems(items({ defaults: policy({ rules: rules(200) }), accounts: five }))).not.toBeNull();
    expect(parseMailFilterItems(items({ defaults: policy({ rules: rules(200) }), accounts: { ...five, a5: policy({ rules: rules(1) }) } }))).toBeNull();
  });

  it('the whole section at most 64 KiB, even within every other bound', () => {
    const long = (i: number): FilterRule => ({ kind: 'folder', value: `${String(i).padStart(4, '0')}${'x'.repeat(MAX_RULE_VALUE - 4)}`, effect: 'block' });
    const of = (n: number): Record<string, unknown> => items({ defaults: policy({ rules: Array.from({ length: n }, (_, i) => long(i)) }), accounts: { a1: policy({ rules: Array.from({ length: n }, (_, i) => long(i)) }) } });
    const bytes = (n: number): number => utf8Bytes(canonicalJson({ minReader: 1, items: of(n) }));
    expect(bytes(100)).toBeLessThan(MAX_MAIL_FILTER_SECTION_BYTES);
    expect(readable(of(100))).toBe(true);
    expect(bytes(150)).toBeGreaterThan(MAX_MAIL_FILTER_SECTION_BYTES);
    expect(parseMailFilterItems(of(150))).not.toBeNull();
    expect(readable(of(150))).toBe(false);
  });

  it('thresholds are exactly the multiples of 0.05 from 0.20 to 0.80', () => {
    const good = [0.2, 0.25, 0.3, 0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65, 0.7, 0.75, 0.8];
    for (const t of good) expect(isThreshold(t), String(t)).toBe(true);
    for (const t of [0.19, 0.21, 0.1, 0.81, 0.85, 1, 0, -0.4, NaN, Infinity, '0.4', null]) expect(isThreshold(t), String(t)).toBe(false);
  });
});

describe('normalisation', () => {
  it('text: width, case and format characters; folding also drops diacritics', () => {
    expect(normalizeFilterText(`${cp(0xff34)}AX${cp(0x200d)}es`)).toBe('taxes');
    expect(foldFilterText(`R${cp(0xe9)}sum${cp(0x65, 0x301)}`)).toBe('resume');
  });

  it('domains: A-labels, case, one final dot; what does not convert is null', () => {
    const umlaut = `b${cp(0xe4)}nk.de`;
    expect(canonicalDomain(umlaut)).toBe('xn--bnk-qla.de');
    expect(canonicalDomain(`B${cp(0xc4)}NK.de.`)).toBe('xn--bnk-qla.de');
    expect(canonicalDomain('XN--BNK-QLA.DE')).toBe('xn--bnk-qla.de');
    expect(canonicalDomain('mail_out.example.com')).toBe('mail_out.example.com');
    for (const bad of ['', 'a b.example', 'a/b.example', 'user@bank.example', 'bank.example:80', 'bank.example?x', 'bank.example#x', 'ba%6ek.example', 'bank.example..', '.bank.example', 'bank..example', '[::1]', 'x'.repeat(2_000)]) {
      expect(canonicalDomain(bad), bad.slice(0, 30)).toBeNull();
    }
  });

  it('addresses split at the last @; a display name is not an address', () => {
    expect(canonicalAddr('Alice+Tag@Example.COM')).toEqual({ local: 'alice+tag', domain: 'example.com' });
    expect(canonicalAddr('"a@b"@example.com')).toEqual({ local: '"a@b"', domain: 'example.com' });
    for (const bad of ['', 'alice', '@example.com', 'alice@', 'Alice <alice@example.com>']) expect(canonicalAddr(bad), bad).toBeNull();
  });
});

describe('the canonical form of a rule\'s value', () => {
  const canon = (kind: RuleKind, raw: unknown, effect: 'block' | 'allow' = 'block'): string => {
    const r = canonicalRuleValue(kind, effect, raw);
    return r.ok ? `= ${r.value}` : r.reason;
  };

  it('address', () => {
    expect(canon('address', ' Alice@Example.com ')).toBe('= alice@example.com');
    expect(canon('address', `alice@b${cp(0xe4)}nk.de`)).toBe('= alice@xn--bnk-qla.de');
    for (const bad of ['alice', 'alice@localhost', 'Alice <alice@example.com>', 'a b@example.com', 'a@b@example.com', 'alice@1.2.3.4', '"a"@example.com']) expect(canon('address', bad), bad).toBe('address');
  });

  it('domain: `*.` is kept on an allow rule and dropped from a block rule, which covers the subdomains anyway', () => {
    expect(canon('domain', 'Bank.Example')).toBe('= bank.example');
    expect(canon('domain', '*.Bank.Example')).toBe('= bank.example');
    expect(canon('domain', '*.Bank.Example', 'allow')).toBe('= *.bank.example');
    expect(canon('domain', 'bank.example', 'allow')).toBe('= bank.example');
    expect(storedValueProblem('domain', 'block', '*.bank.example')).toBe('wildcard');
    for (const bad of ['bank.*', '*bank.example', '*.*.example', '*']) expect(canon('domain', bad), bad).toBe('wildcard');
    for (const bad of ['localhost', 'https://bank.example', 'alice@bank.example', '10.0.0.1', 'under_score.example', '-x.example']) expect(canon('domain', bad), bad).toBe('domain');
  });

  it('subject: a word or phrase, one `*` ending its last word', () => {
    expect(canon('subject', '  Tax Return ')).toBe('= Tax Return');
    expect(canon('subject', 'tax*')).toBe('= tax*');
    expect(canon('subject', `caf${cp(0x65, 0x301)}*`)).toBe(`= caf${cp(0xe9)}*`);
    for (const bad of ['*', '...', '- -']) expect(canon('subject', bad), bad).toBe('no_word');
    for (const bad of ['*tax', 'tax *', 'ta*x', 'tax**', 'tax!*', `t${cp(0xff0a)}x`]) expect(canon('subject', bad), bad).toBe('wildcard');
  });

  it('folder: a role word in lower case, or a name kept as written, without outer spaces and slashes', () => {
    expect(canon('folder', 'Inbox')).toBe('= inbox');
    expect(canon('folder', ' JUNK ')).toBe('= junk');
    expect(canon('folder', '/Trash/')).toBe('= trash');
    expect(canon('folder', 'Finance/Bank A')).toBe('= Finance/Bank A');
    expect(canon('folder', ' Finance')).toBe('= Finance');
    expect(canon('folder', ' //Finance/Bank// ')).toBe('= Finance/Bank');
    // Nothing left, an empty part, or a space next to a slash: such a rule would match no folder.
    for (const bad of ['/', ' // ', 'a//b', 'a /b', 'a/ b', '/ a', 'a /', 'a/b /c']) expect(canon('folder', bad), JSON.stringify(bad)).toBe('folder_path');
    expect(storedValueProblem('folder', 'block', 'Inbox')).not.toBeNull();
    // A label with an emoji presentation selector (a mark, not a format character) can be named.
    expect(canon('folder', `${cp(0x2764, 0xfe0f)} Health`)).toBe(`= ${cp(0x2764, 0xfe0f)} Health`);
  });

  it('every kind: 1 to 254 units on one line, none of the refused character classes', () => {
    for (const kind of ['address', 'domain', 'folder', 'subject'] as const) {
      expect(canon(kind, 5)).toBe('not_text');
      expect(canon(kind, undefined)).toBe('not_text');
      expect(canon(kind, '')).toBe('empty');
      expect(canon(kind, '   ')).toBe('empty');
      expect(canon(kind, 'x'.repeat(MAX_RULE_VALUE + 1))).toBe('too_long');
      // A line feed, a tab, NUL, a zero-width space, a right-to-left override, a lone surrogate, a private-use and an
      // unassigned code point, the line and paragraph separators.
      for (const bad of ['\n', '\t', cp(0), cp(0x200b), cp(0x202e), String.fromCharCode(0xd800), cp(0xe000), cp(0x378), cp(0x2028), cp(0x2029)]) {
        expect(canon(kind, `a${bad}b.example`), `${kind} ${bad.charCodeAt(0).toString(16)}`).toBe('character');
        expect(canon(kind, `ab.example${bad}`), `${kind} final ${bad.charCodeAt(0).toString(16)}`).toBe('character');
        expect(storedValueProblem(kind, 'block', `a${bad}b.example`)).toBe('character');
      }
    }
    expect(canon('folder', 'x'.repeat(MAX_RULE_VALUE))).toBe(`= ${'x'.repeat(MAX_RULE_VALUE)}`);
  });

  it('every kind: a character that renders as nothing or as a blank is refused, never removed', () => {
    // No-break and other spaces, the Hangul fillers, the Braille blank, the grapheme joiner, the Khmer and Mongolian
    // invisibles, the object replacement character, zero-width characters and bidirectional controls.
    const blanks = [0x00a0, 0x1680, 0x2002, 0x2007, 0x202f, 0x205f, 0x3000, 0x3164, 0x1160, 0x115f, 0xffa0, 0x2800, 0x034f, 0x17b4, 0x180b, 0xfffc,
      0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x200e, 0x200f, 0x061c, 0x202a, 0x202e, 0x2066, 0x2069];
    for (const kind of ['address', 'domain', 'folder', 'subject'] as const) {
      for (const b of blanks) {
        expect(canon(kind, `a${cp(b)}b.example`), `${kind} ${b.toString(16)}`).toBe('character');
        expect(canon(kind, `ab.example${cp(b)}`), `${kind} final ${b.toString(16)}`).toBe('character');
        expect(storedValueProblem(kind, 'block', `a${cp(b)}b.example`)).toBe('character');
      }
    }
    // A variation selector that changes nothing is refused; one that is part of an emoji, a keycap or a Han name is not.
    expect(canon('subject', `tax${cp(0xfe0f)}`)).toBe('character');
    expect(canon('subject', `tax${cp(0xe0100)}`)).toBe('character');
    for (const fine of [`${cp(0x2764, 0xfe0f)} Health`, `${cp(0x845b, 0xe0100)}`, `${cp(0x31, 0xfe0f, 0x20e3)} urgent`, 'Two  words']) {
      expect(canon('folder', fine), fine).toBe(`= ${fine}`);
    }
  });

  it('is stable: a canonical value is its own canonical form and is accepted as stored', () => {
    const raws: [RuleKind, string][] = [['address', 'Bob+X@Example.org'], ['domain', '*.Shop.Example'], ['domain', `b${cp(0xe4)}nk.de`], ['subject', 'Your PIN*'], ['folder', 'ARCHIVE'], ['folder', 'A/b C']];
    for (const [kind, raw] of raws) {
      for (const effect of ['block', 'allow'] as const) {
        const r = canonicalRuleValue(kind, effect, raw);
        if (!r.ok) throw new Error(`${kind} ${raw}: ${r.reason}`);
        expect(canonicalRuleValue(kind, effect, r.value)).toEqual(r);
        expect(storedValueProblem(kind, effect, r.value)).toBeNull();
      }
    }
  });
});

describe('the settings cannot be known: fail closed', () => {
  let clock = 1_000_000;
  let now = 13_000_000;
  function deps(): TestDeps {
    return createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }, now: () => ++clock });
  }
  async function seed(t: TestDeps, d: unknown): Promise<void> {
    const head = await t.state.settingsGet(-1);
    const r = await t.state.settingsApply(head.rev, canonicalJson(d), 'seed', null);
    if (!r.ok) throw new Error('seed lost');
  }
  const filterOf = async (t: TestDeps, fail = false) => {
    if (fail) t.state.failNext('settingsGet');
    return (await loadSettings(t.deps, 'cid')).view.mailFilter;
  };
  beforeEach(() => {
    resetSettingsCache();
    now = 13_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
  });
  afterEach(() => { resetSettingsCache(); vi.restoreAllMocks(); });

  it('a document that is not a version-1 document counts as holding an unreadable filter', () => {
    for (const raw of ['not json', '[]', '{"v":2,"sections":{}}', '{"v":2,"sections":{"mailFilter":{}}}']) expect(parseStoredDoc(raw).view.mailFilter, raw).toEqual({ state: 'unreadable', cause: 'section' });
  });

  it('the store unavailable with nothing known: unreadable for every account, because of the settings', async () => {
    const f = await filterOf(deps(), true);
    expect(f).toBe(UNREADABLE_SETTINGS);
    expect(accountFilter(f, 'icloud')).toEqual({ state: 'unreadable', cause: 'settings' });
  });

  it('a young head without the section: still no filter; past its lifetime: unreadable', async () => {
    const t = deps();
    await seed(t, { v: 1, sections: { icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } } });
    expect(await filterOf(t)).toBeNull();
    now += SETTINGS_CACHE_TTL_MS - 1;
    expect(await filterOf(t, true)).toBeNull();
    now += 1;
    expect(await filterOf(t, true)).toBe(UNREADABLE_SETTINGS);
  });

  it('a young head that held the section, readable, unreadable or catching nothing: unreadable (it may have been tightened since)', async () => {
    for (const content of [doc(items({ defaults: policy({ rules: [BANK] }) })), doc(items()), doc({}, 2)]) {
      resetSettingsCache();
      const t = deps();
      await seed(t, content);
      expect((await filterOf(t))!.state).toBe(canonicalJson(content).includes('"minReader":2') ? 'unreadable' : 'ready');
      expect(await filterOf(t, true)).toBe(UNREADABLE_SETTINGS);
      // The store answers again: the stored filter is back.
      expect((await filterOf(t))).not.toBe(UNREADABLE_SETTINGS);
    }
  });

  it('PANEL_SETTINGS=off keeps a readable filter: the same view as with the switch on, and nothing else of the document', async () => {
    const t = createTestDeps({ env: { PANEL_SETTINGS: 'off' } });
    await seed(t, { v: 1, sections: {
      mailFilter: { minReader: 1, items: items({ defaults: policy({ rules: [BANK] }) }) },
      policy: { minReader: 1, items: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } },
      tools: { minReader: 2, items: {} },
    } });
    t.state.calls.length = 0;
    const snap = await loadSettings(t.deps, 'cid');
    expect(snap).toMatchObject({ rev: -1, doc: null, source: 'off', problems: [] });
    expect(snap.view).toEqual({ ...EMPTY_VIEW, mailFilter: snap.view.mailFilter });
    expect(snap.view.mailFilter).toMatchObject({ state: 'ready', defaults: { rules: [BANK] } });
    expect(accountFilter(snap.view.mailFilter, 'icloud').state).toBe('on');
    expect(t.state.callCount('settingsGet')).toBe(1);
    // One snapshot per head, so nothing is rebuilt per request.
    expect(await loadSettings(t.deps, 'cid')).toBe(snap);
  });

  it('PANEL_SETTINGS=off with a section or document that cannot be read: unreadable, as with the switch on', async () => {
    for (const content of [doc({}, 2), { v: 2, sections: {} }]) {
      resetSettingsCache();
      const t = createTestDeps({ env: { PANEL_SETTINGS: 'off' } });
      await seed(t, content);
      const snap = await loadSettings(t.deps, 'cid');
      expect(snap.source).toBe('off');
      expect(snap.view).toEqual({ ...EMPTY_VIEW, mailFilter: { state: 'unreadable', cause: 'section' } });
      expect(snap.problems.length).toBe(1);
    }
  });

  it('PANEL_SETTINGS=off and the read fails: only the mail filter is unreadable', async () => {
    const t = createTestDeps({ env: { PANEL_SETTINGS: 'off' } });
    t.state.failNext('settingsGet');
    const snap = await loadSettings(t.deps, 'cid');
    expect(snap).toMatchObject({ rev: -1, doc: null, source: 'off', problems: [{ code: 'settings_unavailable' }] });
    expect(snap.view).toEqual({ ...EMPTY_VIEW, mailFilter: UNREADABLE_SETTINGS });
  });

  it('PANEL_SETTINGS=off with no filter stored: nothing changes', async () => {
    for (const content of [null, { v: 1, sections: {} }]) {
      resetSettingsCache();
      const t = createTestDeps({ env: { PANEL_SETTINGS: 'off' } });
      if (content !== null) await seed(t, content);
      const snap = await loadSettings(t.deps, 'cid');
      expect(snap).toMatchObject({ rev: -1, doc: null, source: 'off', problems: [] });
      expect(snap.view).toBe(EMPTY_VIEW);
    }
  });

  it('the same head gives the same view object, so nothing is rebuilt per request', async () => {
    const t = deps();
    await seed(t, doc(items({ defaults: policy({ rules: [BANK] }) })));
    const f = await filterOf(t);
    expect(await filterOf(t)).toBe(f);
  });
});

describe('fingerprints', () => {
  it('a rule\'s digest: 16 hex, none of its text, and every member counts', async () => {
    const d = await ruleDigest(BANK);
    expect(d).toMatch(/^[0-9a-f]{16}$/);
    expect(await ruleDigest({ ...BANK })).toBe(d);
    const others: FilterRule[] = [{ ...BANK, value: 'other.example' }, { kind: 'domain', value: 'bank.example', effect: 'allow', field: 'any' },
      { kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' }, { kind: 'subject', value: 'bank.example', effect: 'block' }];
    const all = await Promise.all(others.map((r) => ruleDigest(r)));
    expect(new Set([d, ...all]).size).toBe(5);
  });

  it('the filter\'s version: the same for the same content, another for any change', async () => {
    const a = ready({ defaults: policy({ rules: [BANK] }) });
    const v = await mailFilterVersion(a);
    expect(v).toMatch(/^[0-9a-f]{16}$/);
    expect(await mailFilterVersion(ready({ defaults: policy({ rules: [BANK] }) }))).toBe(v);
    for (const other of [ready(), ready({ defaults: policy({ rules: [BANK], ai: true }) }), ready({ defaults: policy({ rules: [BANK] }), accounts: { work: policy() } }),
      ready({ defaults: policy({ rules: [BANK] }), ai: { ...DEFAULT_FILTER_AI, threshold: 0.45 } })]) {
      expect(await mailFilterVersion(other)).not.toBe(v);
    }
  });

  it('the view is a copy: the items it was made from stay mutable', () => {
    const n = newMailFilterItems();
    const f = mailFilterViewOf(n);
    n.defaults.rules.push(BANK);
    expect(f.defaults.rules).toEqual([]);
  });
});
