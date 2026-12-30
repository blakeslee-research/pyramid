// The mail-filter forms (src/auth/mail-filter-form.ts): each posted form becomes exactly one planner edit with the
// confirm page's normalised fields, or a refusal in plain words; nothing is guessed. Also the test box's fields. Pure.
import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_REASON, CATEGORY_REASON, DAILY_CALLS_REASON, DUPLICATE_FIELD_REASON, EFFECT_REASON, FIELD_REASON, GMAIL_ARCHIVE_REASON, KIND_REASON, MAIL_FILTER_EDITS,
  MODEL_REASON, MODE_REASON, STALE_RULE_REASON, SWITCH_REASON, TEST_ACCOUNT_REASON, TEST_CHARACTER_REASON, TEST_FROM_REASON, TEST_LONG_REASON,
  THRESHOLD_REASON, isMailFilterEdit, mailFilterPagePath, parseMailFilterEdit, parseMailFilterTest, ruleValueReason,
  type MailFilterFormResult,
} from '../../../src/auth/mail-filter-form';
import { ruleDigest, type FilterRule } from '../../../src/settings/mail-filter-doc';

const CTX = { accounts: ['icloud', 'work', 'personal'] } as const;
const form = (fields: Record<string, string> | [string, string][]): URLSearchParams => new URLSearchParams(fields);
const parse = (fields: Record<string, string>): MailFilterFormResult => {
  const r = parseMailFilterEdit(fields.edit ?? '', form(fields), CTX);
  if (r === null) throw new Error(`not a mail filter edit: ${fields.edit}`);
  return r;
};
const ok = (fields: Record<string, string>): Extract<MailFilterFormResult, { ok: true }> => {
  const r = parse(fields);
  if (!r.ok) throw new Error(`refused: ${r.reasons.join(' | ')}`);
  return r;
};
const refused = (fields: Record<string, string>): string[] => {
  const r = parse(fields);
  if (r.ok) throw new Error('accepted');
  return r.reasons;
};
const add = (over: Record<string, string> = {}): Record<string, string> => ({
  edit: 'mf-rule-add', account: 'work', kind: 'domain', value: 'bank.example', effect: 'block', field: '', ...over,
});

describe('which edits are mail filter edits', () => {
  it('nine names; anything else is null, so the other forms are untouched', () => {
    expect([...MAIL_FILTER_EDITS]).toEqual([
      'mf-rule-add', 'mf-rule-remove', 'mf-mode', 'mf-category', 'mf-ai', 'mf-own', 'mf-defaults', 'mf-global', 'mf-off',
    ]);
    for (const e of MAIL_FILTER_EDITS) expect(isMailFilterEdit(e)).toBe(true);
    for (const e of ['mf-', 'mf-rule', 'allow-add', 'tool-hide', '']) {
      expect(isMailFilterEdit(e)).toBe(false);
      expect(parseMailFilterEdit(e, form({ edit: e }), CTX)).toBeNull();
    }
  });

  it('the page path of a target', () => {
    expect(mailFilterPagePath()).toBe('/owner/mail-filter');
    expect(mailFilterPagePath('*')).toBe('/owner/mail-filter?account=*');
    expect(mailFilterPagePath('work')).toBe('/owner/mail-filter?account=work');
  });
});

describe('mf-rule-add', () => {
  it('a domain rule: the usual choice looks at anyone when hiding, at the sender when allowing; the page leads back to the account', () => {
    const block = ok(add());
    expect(block.edit).toEqual({ kind: 'mf.rule.add', account: 'work', rule: { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' } });
    expect(block.fields).toEqual({ edit: 'mf-rule-add', account: 'work', kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' });
    expect(block.back).toBe('/owner/mail-filter?account=work');
    expect(block.home).toBe(block.back);
    const allow = ok(add({ effect: 'allow' }));
    expect(allow.edit).toMatchObject({ rule: { effect: 'allow', field: 'from' } });
    expect(allow.fields.field).toBe('from');
    expect(ok(add({ field: 'from' })).edit).toMatchObject({ rule: { field: 'from' } });
    expect(ok(add({ effect: 'allow', field: 'any' })).edit).toMatchObject({ rule: { field: 'any' } });
  });

  it('the value is stored in the one canonical form, and posting that form again changes nothing', () => {
    const address = ok(add({ kind: 'address', value: '  Alice@Example.COM ' }));
    expect(address.fields.value).toBe('alice@example.com');
    expect(ok(address.fields).fields).toEqual(address.fields);
    // An international domain is shown (and approved) as the form it is compared in.
    const idn = ok(add({ value: 'bänk.example' }));
    expect(idn.fields.value).toBe('xn--bnk-qla.example');
    expect(ok(idn.fields).edit).toEqual(idn.edit);
  });

  it('subject and folder rules carry no field, and a chosen field is refused rather than ignored', () => {
    const subject = ok(add({ kind: 'subject', value: 'tax*' }));
    expect(subject.edit).toEqual({ kind: 'mf.rule.add', account: 'work', rule: { kind: 'subject', value: 'tax*', effect: 'block' } });
    expect(subject.fields.field).toBe('');
    expect(ok(add({ kind: 'folder', value: 'Finance/Bank', account: '*' })).edit)
      .toEqual({ kind: 'mf.rule.add', account: '*', rule: { kind: 'folder', value: 'Finance/Bank', effect: 'block' } });
    expect(ok(add({ kind: 'folder', value: 'Inbox' })).fields.value).toBe('inbox');
    for (const kind of ['subject', 'folder']) {
      for (const field of ['from', 'any']) expect(refused(add({ kind, field, value: 'statements' }))).toEqual([FIELD_REASON]);
    }
  });

  it('a folder value is stored without outer spaces or slashes; one that could name no folder is refused in plain words', () => {
    expect(ok(add({ kind: 'folder', value: '  /Finance/Bank/ ' })).fields.value).toBe('Finance/Bank');
    for (const value of ['/', '//', 'Finance//Bank', 'Finance /Bank', 'Finance/ Bank', '/ Finance']) {
      expect(refused(add({ kind: 'folder', value })), JSON.stringify(value)).toEqual([ruleValueReason('folder', 'folder_path')]);
    }
    expect(ruleValueReason('folder', 'folder_path')).toContain('not a folder name');
  });

  it('a character that only looks like a blank is refused, never removed', () => {
    for (const cp of [0x00a0, 0x3000, 0x2007, 0x3164, 0x1160, 0x115f, 0xffa0, 0x2800, 0x034f]) {
      for (const kind of ['subject', 'folder']) {
        expect(refused(add({ kind, value: `tax${String.fromCodePoint(cp)}return` })), `${kind} ${cp.toString(16)}`)
          .toEqual([ruleValueReason(kind as 'subject', 'character')]);
      }
    }
  });

  it('`archive` is refused on a Gmail account’s own settings only', () => {
    const ctx = { accounts: CTX.accounts, gmail: ['work'] };
    const run = (over: Record<string, string>): MailFilterFormResult => parseMailFilterEdit('mf-rule-add', form(add(over)), ctx)!;
    for (const effect of ['block', 'allow']) {
      expect(run({ kind: 'folder', value: ' Archive/ ', effect })).toMatchObject({ ok: false, reasons: [GMAIL_ARCHIVE_REASON] });
    }
    expect(GMAIL_ARCHIVE_REASON).toContain('All Mail');
    expect(run({ kind: 'folder', value: 'archive', account: '*' }).ok).toBe(true);
    expect(run({ kind: 'folder', value: 'archive', account: 'icloud' }).ok).toBe(true);
    expect(run({ kind: 'folder', value: 'Archive/2020' }).ok).toBe(true);
    expect(run({ kind: 'subject', value: 'archive' }).ok).toBe(true);
  });

  it('refuses a value that is not of its kind, in plain words that never quote it', () => {
    const cases: [string, string, string][] = [
      ['address', 'not-an-address', ruleValueReason('address', 'address')],
      ['address', 'Bank <a@bank.example>', ruleValueReason('address', 'address')],
      ['domain', 'bank example', ruleValueReason('domain', 'domain')],
      ['domain', 'ban*.example', ruleValueReason('domain', 'wildcard')],
      ['subject', '!!!', ruleValueReason('subject', 'no_word')],
      ['subject', 'ta*x', ruleValueReason('subject', 'wildcard')],
      ['subject', '', ruleValueReason('subject', 'empty')],
      ['subject', 'x'.repeat(255), ruleValueReason('subject', 'too_long')],
    ];
    for (const [kind, value, reason] of cases) {
      const got = refused(add({ kind, value }));
      expect(got, `${kind} ${JSON.stringify(value)}`).toEqual([reason]);
      if (value.length > 4) expect(got.join(' ')).not.toContain(value);
    }
  });

  it('a hidden character or a line break never gets in: what the confirm page shows is what the passkey approves', () => {
    for (const bad of ['tax\nreturn', 'tax\rreturn', 'tax\treturn', 'tax\u200b', '\u202exat', 'tax\u2028', 'tax\u2029', 'tax\u0000']) {
      for (const kind of ['subject', 'folder', 'domain', 'address']) {
        const r = parse(add({ kind, value: kind === 'address' ? `a${bad}@bank.example` : kind === 'domain' ? `ba${bad}.example` : bad }));
        expect(r.ok, `${kind} ${JSON.stringify(bad)}`).toBe(false);
      }
    }
  });

  it('refuses an unknown kind, effect or field and an account that is not one of the accounts', () => {
    expect(refused(add({ kind: 'sender' }))).toEqual([KIND_REASON]);
    expect(refused(add({ effect: 'hide' }))).toEqual([EFFECT_REASON]);
    expect(refused(add({ field: 'to' }))).toEqual([SWITCH_REASON]);
    for (const account of ['', 'ghost', 'global', '**', 'Work', '__proto__', 'constructor']) {
      expect(refused(add({ account })), account).toEqual([ACCOUNT_REASON]);
    }
  });

  it('a field sent twice refuses the whole form', () => {
    const p = form([...Object.entries(add()), ['value', 'other.example']]);
    const r = parseMailFilterEdit('mf-rule-add', p, CTX);
    expect(r).toEqual({ ok: false, reasons: [DUPLICATE_FIELD_REASON], back: '/owner/mail-filter?account=work' });
  });
});

describe('mf-rule-remove carries the digest of the rule it removes', () => {
  const rule: FilterRule = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' };

  it('passes the index and the digest on to the planner', async () => {
    const digest = await ruleDigest(rule);
    expect(digest).toMatch(/^[0-9a-f]{16}$/);
    const r = ok({ edit: 'mf-rule-remove', account: 'work', index: '2', digest });
    expect(r.edit).toEqual({ kind: 'mf.rule.remove', account: 'work', index: 2, digest });
    expect(r.fields).toEqual({ edit: 'mf-rule-remove', account: 'work', index: '2', digest });
    // Another rule at that place would have another digest, whatever differs.
    for (const other of [{ ...rule, field: 'from' as const }, { ...rule, effect: 'allow' as const }, { ...rule, value: 'bank.test' }]) {
      expect(await ruleDigest(other)).not.toBe(digest);
    }
  });

  it('refuses an index or digest that is not in its grammar', () => {
    const digest = '0123456789abcdef';
    for (const [index, d] of [['', digest], ['-1', digest], ['01', digest], ['1.5', digest], ['200', digest], ['0', ''], ['0', 'ABCDEF0123456789'],
      ['0', '0123456789abcde'], ['0', `${digest}0`]] as const) {
      expect(refused({ edit: 'mf-rule-remove', account: '*', index, digest: d }), `${index} ${d}`).toEqual([STALE_RULE_REASON]);
    }
  });
});

describe('the other forms', () => {
  it('mode, category, AI, own settings, back to all accounts, off', () => {
    expect(ok({ edit: 'mf-mode', account: '*', mode: 'allow' }).edit).toEqual({ kind: 'mf.mode.set', account: '*', mode: 'allow' });
    expect(refused({ edit: 'mf-mode', account: '*', mode: 'open' })).toEqual([MODE_REASON]);
    expect(ok({ edit: 'mf-category', account: 'work', category: 'medical', on: '1' }).edit)
      .toEqual({ kind: 'mf.category.set', account: 'work', category: 'medical', on: true });
    expect(ok({ edit: 'mf-category', account: 'work', category: 'medical', on: '0' }).fields.on).toBe('0');
    expect(refused({ edit: 'mf-category', account: 'work', category: 'sport', on: '1' })).toEqual([CATEGORY_REASON]);
    expect(refused({ edit: 'mf-category', account: 'work', category: 'medical', on: 'yes' })).toEqual([SWITCH_REASON]);
    expect(ok({ edit: 'mf-ai', account: 'icloud', on: '1' }).edit).toEqual({ kind: 'mf.ai.set', account: 'icloud', on: true });
    expect(refused({ edit: 'mf-ai', account: 'icloud', on: '' })).toEqual([SWITCH_REASON]);
    expect(ok({ edit: 'mf-own', account: 'work' }).edit).toEqual({ kind: 'mf.own', account: 'work' });
    expect(ok({ edit: 'mf-defaults', account: 'work' }).edit).toEqual({ kind: 'mf.defaults', account: 'work' });
    // The settings for all accounts have no "own" settings.
    expect(refused({ edit: 'mf-own', account: '*' })).toEqual([ACCOUNT_REASON]);
    expect(refused({ edit: 'mf-defaults', account: '*' })).toEqual([ACCOUNT_REASON]);
    const off = ok({ edit: 'mf-off' });
    expect(off.edit).toEqual({ kind: 'mf.off' });
    expect(off.home).toBe('/owner/mail-filter');
  });

  it('the AI settings: all three, each in its grammar', () => {
    const good = { edit: 'mf-global', model: 'clef-2', dailyCalls: ' 5000 ', threshold: '0.45' };
    const r = ok(good);
    expect(r.edit).toEqual({ kind: 'mf.global.set', model: 'clef-2', dailyCalls: 5000, threshold: 0.45 });
    expect(r.fields).toEqual({ edit: 'mf-global', model: 'clef-2', dailyCalls: '5000', threshold: '0.45' });
    for (const t of ['0.20', '0.80', '0.2', '0.40']) expect(ok({ ...good, threshold: t }).edit).toMatchObject({ threshold: Number(t) });
    expect(ok({ ...good, dailyCalls: '0' }).edit).toMatchObject({ dailyCalls: 0 });
    expect(refused({ ...good, model: 'clef' })).toEqual([MODEL_REASON]);
    for (const dailyCalls of ['', '-1', '1.5', '50001', '1e3', '0100', 'many']) expect(refused({ ...good, dailyCalls }), dailyCalls).toEqual([DAILY_CALLS_REASON]);
    for (const threshold of ['', '0', '0.19', '0.81', '0.42', '1', '.4', '40%']) expect(refused({ ...good, threshold }), threshold).toEqual([THRESHOLD_REASON]);
    expect(refused({ edit: 'mf-global', model: '', dailyCalls: '', threshold: '' })).toEqual([MODEL_REASON, DAILY_CALLS_REASON, THRESHOLD_REASON]);
  });
});

describe('the test box fields', () => {
  const accounts = ['icloud', 'work'];
  const good = { account: 'work', from: 'Your Bank <alerts@bank.example>', subject: 'Statement ready', text: 'Your statement is ready.' };

  it('takes what was typed', () => {
    expect(parseMailFilterTest(form(good), accounts)).toEqual({ input: good, reasons: [] });
    expect(parseMailFilterTest(form({ ...good, subject: '', text: '' }), accounts).reasons).toEqual([]);
  });

  it('refuses an unknown account, a missing sender, over-long fields, control characters and repeated fields', () => {
    expect(parseMailFilterTest(form({ ...good, account: '*' }), accounts).reasons).toEqual([TEST_ACCOUNT_REASON]);
    expect(parseMailFilterTest(form({ ...good, account: 'ghost' }), accounts).reasons).toEqual([TEST_ACCOUNT_REASON]);
    expect(parseMailFilterTest(form({ ...good, from: '   ' }), accounts).reasons).toEqual([TEST_FROM_REASON]);
    const long = parseMailFilterTest(form({ ...good, from: 'a'.repeat(321), subject: 's'.repeat(301), text: 't'.repeat(301) }), accounts);
    expect(long.reasons).toEqual([TEST_LONG_REASON]);
    // What is shown again is cut to the limits.
    expect([long.input.from.length, long.input.subject.length, long.input.text.length]).toEqual([320, 300, 300]);
    expect(parseMailFilterTest(form({ ...good, subject: 'a\nb' }), accounts).reasons).toEqual([TEST_CHARACTER_REASON]);
    expect(parseMailFilterTest(form({ ...good, text: 'a\u0007b' }), accounts).reasons).toEqual([TEST_CHARACTER_REASON]);
    expect(parseMailFilterTest(form([...Object.entries(good), ['from', 'x@y.example']]), accounts).reasons).toEqual([DUPLICATE_FIELD_REASON]);
  });
});
