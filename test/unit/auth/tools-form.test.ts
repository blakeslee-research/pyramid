// The tool and preset forms as settings edits (src/auth/tools-form.ts): every argument type's strict conversion and refusal, the
// normalized fields the confirm page posts again (the same edit comes back out), one tool or one preset per form, and the edits
// of the other forms (hide, show, restore, rename, describe, remove). Written against the real catalogue of built-in tools.
import { describe, expect, it } from 'vitest';
import {
  NAME_REASON, TOOLS_EDITS, argKind, fixedValueLine, isToolsEdit, lf, parseToolsEdit, toolArgViews, toolArgViewsTyped, valueText, type ToolsFormResult,
} from '../../../src/auth/tools-form';

const ctx = { accounts: ['icloud', 'work-mail'] };

/** A form body; an array value is a field sent several times (a group of checkboxes). */
function form(o: Record<string, string | string[]>): URLSearchParams {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) for (const x of Array.isArray(v) ? v : [v]) p.append(k, x);
  return p;
}

type Ok = Extract<ToolsFormResult, { ok: true }>;
function okOf(r: ToolsFormResult | null): Ok {
  expect(r, 'a tools edit').not.toBeNull();
  expect(r?.ok, JSON.stringify(r)).toBe(true);
  return r as Ok;
}
function reasonsOf(r: ToolsFormResult | null): string[] {
  expect(r, 'a tools edit').not.toBeNull();
  expect(r?.ok, JSON.stringify(r)).toBe(false);
  return (r as Extract<ToolsFormResult, { ok: false }>).reasons;
}

const put = (builtin: string, rest: Record<string, string | string[]>): ToolsFormResult | null => parseToolsEdit('preset-put', form({
  edit: 'preset-put', previous: '', builtin, name: 'my_tool', description: 'Does one thing.', ...rest,
}), ctx);

describe('which edits are tool and preset forms', () => {
  it('seven edit names; anything else is not one of these forms', () => {
    expect([...TOOLS_EDITS]).toEqual(['tool-rename', 'tool-describe', 'tool-hide', 'tool-show', 'tool-restore', 'preset-put', 'preset-remove']);
    for (const e of TOOLS_EDITS) expect(isToolsEdit(e)).toBe(true);
    for (const e of ['undo', 'allow-add', 'app-put', 'tool', 'Tool-hide', 'tool-hide ', '']) {
      expect(isToolsEdit(e), e).toBe(false);
      expect(parseToolsEdit(e, form({ edit: e, builtin: 'mail_send' }), ctx), e).toBeNull();
    }
  });
});

describe('how each argument is entered, from its own JSON schema', () => {
  it('argKind: the type decides the input', () => {
    expect(argKind('flag', { type: 'boolean' })).toBe('boolean');
    expect(argKind('n', { type: 'integer', minimum: 1 })).toBe('integer');
    expect(argKind('n', { type: 'number' })).toBe('number');
    expect(argKind('mode', { type: 'string', enum: ['a', 'b'] })).toBe('enum');
    expect(argKind('mode', { enum: ['a', 'b'] })).toBe('enum');
    expect(argKind('q', { type: 'string', maxLength: 200 })).toBe('text');
    expect(argKind('q', { type: 'string', maxLength: 201 })).toBe('longtext');
    expect(argKind('q', { type: 'string' })).toBe('longtext');
    expect(argKind('id', { type: 'string', pattern: '^m2\\.' })).toBe('text');
    expect(argKind('list', { type: 'array', items: { type: 'string' } })).toBe('lines');
    expect(argKind('list', { type: 'array', items: { type: 'object' } })).toBe('json');
    expect(argKind('o', { type: 'object' })).toBe('json');
    expect(argKind('u', { anyOf: [{ type: 'string' }, { type: 'string', pattern: 'x' }] })).toBe('text');
    expect(argKind('u', { anyOf: [{ type: 'string' }, { type: 'object' }] })).toBe('json');
    expect(argKind('u', {})).toBe('json');
    // The two selector arguments name accounts, whatever else the schema says.
    expect(argKind('account', { type: 'string', pattern: '^a' })).toBe('account');
    expect(argKind('accounts', { type: 'array', items: { type: 'string' } })).toBe('accounts');
    expect(argKind('account', { type: 'boolean' })).toBe('boolean');
  });

  it('the send tool: to, cc and bcc are lists, account is a choice of accounts and cannot be taken away, the tool’s own words explain them', () => {
    const args = toolArgViews('mail_send', {}, []);
    const by = (k: string) => args.find((a) => a.key === k);
    expect(by('to')).toMatchObject({ kind: 'lines', required: false, mode: 'claude', value: '' });
    expect(by('to')?.description).toContain('Recipient addresses');
    expect(by('cc')).toMatchObject({ kind: 'lines', required: false });
    expect(by('bcc')).toMatchObject({ kind: 'lines', required: false });
    expect(by('account')).toMatchObject({ kind: 'account', required: true });
    expect(by('quoteOriginal')).toMatchObject({ kind: 'boolean' });
    // Retry keys and cursors are never fixable.
    expect(args.map((a) => a.key)).not.toContain('idempotencyKey');
    expect(args.map((a) => a.key)).not.toContain('cursor');
    expect(toolArgViews('mail_search', {}, []).map((a) => a.key)).not.toContain('cursor');
  });

  it('a fan-out tool names accounts and tags; numbers carry their range', () => {
    const args = toolArgViews('contacts_search', {}, []);
    const by = (k: string) => args.find((a) => a.key === k);
    expect(by('accounts')).toMatchObject({ kind: 'accounts', required: false });
    expect(by('tags')).toMatchObject({ kind: 'lines', required: false });
    expect(by('query')).toMatchObject({ kind: 'text' });
    expect(by('limit')).toMatchObject({ kind: 'integer', min: 1 });
    expect(typeof by('limit')?.max).toBe('number');
    expect(toolArgViews('calendar_respond', {}, []).find((a) => a.key === 'response')).toMatchObject({ kind: 'enum', required: true, options: ['accepted', 'declined', 'tentative'] });
    expect(toolArgViews('contacts_upsert', {}, []).find((a) => a.key === 'fields')).toMatchObject({ kind: 'json', required: true });
  });

  it('an existing preset: fixed values as the inputs show them, removed arguments as such; the guided form starts as the plan says', () => {
    const args = toolArgViews('mail_send', { to: ['a@example.org', 'b@example.org'], quoteOriginal: false }, ['cc']);
    const by = (k: string) => args.find((a) => a.key === k);
    expect(by('to')).toMatchObject({ mode: 'value', value: 'a@example.org\nb@example.org' });
    expect(by('quoteOriginal')).toMatchObject({ mode: 'value', value: 'false' });
    expect(by('cc')).toMatchObject({ mode: 'blocked', value: '' });
    expect(by('bcc')).toMatchObject({ mode: 'claude' });
    const g = toolArgViews('mail_send', {}, [], 'send-only-to');
    const gb = (k: string) => g.find((a) => a.key === k);
    expect(gb('to')).toMatchObject({ mode: 'value', value: '' });
    expect(gb('cc')).toMatchObject({ mode: 'blocked' });
    expect(gb('bcc')).toMatchObject({ mode: 'blocked' });
    expect(gb('subject')).toMatchObject({ mode: 'claude' });
    // The guide belongs to the send tool alone.
    expect(toolArgViews('mail_draft', {}, [], 'send-only-to').every((a) => a.mode === 'claude')).toBe(true);
  });

  it('values as text and back: valueText and fixedValueLine', () => {
    expect(valueText('lines', ['a', 'b'])).toBe('a\nb');
    expect(valueText('accounts', ['icloud', 'work-mail'])).toBe('icloud\nwork-mail');
    expect(valueText('json', { a: 1 })).toBe('{"a":1}');
    expect(valueText('boolean', true)).toBe('true');
    expect(valueText('boolean', false)).toBe('false');
    expect(valueText('number', 2.5)).toBe('2.5');
    expect(valueText('integer', 7)).toBe('7');
    expect(valueText('text', 'x')).toBe('x');
    expect(valueText('text', 5)).toBe('');
    expect(fixedValueLine('x')).toBe('x');
    // Fix pass (C-4, changed expectation): a list is shown as JSON, not joined with ", " (which made ["a, b"] and ["a","b"] read the same).
    expect(fixedValueLine(['a@example.org', 'b@example.org'])).toBe('["a@example.org","b@example.org"]');
    expect(fixedValueLine(['a, b'])).toBe('["a, b"]');
    expect(fixedValueLine(['a, b'])).not.toBe(fixedValueLine(['a', 'b']));
    expect(fixedValueLine(3)).toBe('3');
    expect(fixedValueLine(true)).toBe('true');
    expect(fixedValueLine({ a: [1] })).toBe('{"a":[1]}');
    expect(lf('a\r\nb\rc\nd')).toBe('a\nb\nc\nd');
  });
});

describe('preset-put: what was typed becomes values, strictly', () => {
  const guided = {
    'fix.to': 'value', 'val.to': 'a@example.org\r\n  b@example.org  \r\n\r\n', 'fix.cc': 'blocked', 'fix.bcc': 'blocked',
  };

  it('the "send only to" preset: a list one entry per line (each trimmed, empty lines ignored), two arguments removed', () => {
    const r = okOf(put('mail_send', guided));
    expect(r.edit).toEqual({
      kind: 'preset.put', name: 'my_tool',
      preset: { base: 'mail_send', description: 'Does one thing.', fixed: { to: ['a@example.org', 'b@example.org'] }, blocked: ['cc', 'bcc'] },
    });
    // The confirm page posts these fields again: the same edit comes out, and nothing is typed twice.
    expect(r.fields).toEqual({
      edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'my_tool', description: 'Does one thing.',
      'fix.to': 'value', 'val.to': 'a@example.org\nb@example.org', 'fix.cc': 'blocked', 'fix.bcc': 'blocked',
    });
    expect(okOf(parseToolsEdit('preset-put', form(r.fields), ctx)).edit).toEqual(r.edit);
    expect(r.home).toBe('/owner/tools?saved=my_tool');
    expect(r.back).toBe('/owner/preset?new=1&base=mail_send');
  });

  it('a textarea’s CRLF becomes LF in the description and in every text value; nothing else is rewritten', () => {
    const r = okOf(put('mail_send', {
      // Fix pass (C-4, changed input): the fixed value no longer ends with a line break (a fixed text value that starts or ends
      // with whitespace is refused now, see the C-4 tests below); its CRLF inside the text still becomes LF.
      description: 'Line one.\r\nLine two. ', 'fix.body': 'value', 'val.body': 'Hello,\r\n\r\n  indented',
    }));
    const edit = r.edit as Extract<Ok['edit'], { kind: 'preset.put' }>;
    // Spaces are kept exactly: the owner-text screen (the planner) decides about the trailing space.
    expect(edit.preset.description).toBe('Line one.\nLine two. ');
    expect(edit.preset.fixed).toEqual({ body: 'Hello,\n\n  indented' });
    expect(okOf(parseToolsEdit('preset-put', form(r.fields), ctx)).edit).toEqual(r.edit);
  });

  it('whole numbers: plain digits in range; 5.0, 05, 1e3, +5, 0x10, spaces inside and an empty box are refused', () => {
    const limit = (v: string): ToolsFormResult | null => put('contacts_search', { 'fix.limit': 'value', 'val.limit': v });
    const fixed = (r: ToolsFormResult | null): unknown => (okOf(r).edit as { preset: { fixed: unknown } }).preset.fixed;
    expect(fixed(limit('5'))).toEqual({ limit: 5 });
    expect(fixed(limit(' 7 '))).toEqual({ limit: 7 });   // surrounding spaces only
    for (const bad of ['5.0', '05', '1e3', '+5', '0x10', '5 0', '', '-', 'five', '1,000', '9'.repeat(17)]) expect(reasonsOf(limit(bad)).join(' '), bad).toContain('limit:');
    // Out of range by the tool's own schema.
    expect(reasonsOf(limit('0')).join(' ')).toContain('at least 1');
    expect(reasonsOf(limit('99999999999')).join(' ')).toMatch(/at most|out of range/);
    expect(fixed(limit('5'))).toEqual({ limit: 5 });
    expect(okOf(parseToolsEdit('preset-put', form(okOf(limit('5')).fields), ctx)).edit).toEqual(okOf(limit('5')).edit);
  });

  it('yes/no and a list of choices: exactly the offered values', () => {
    const quote = (v: string): ToolsFormResult | null => put('mail_send', { 'fix.quoteOriginal': 'value', 'val.quoteOriginal': v });
    expect((okOf(quote('false')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ quoteOriginal: false });
    expect((okOf(quote('true')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ quoteOriginal: true });
    for (const bad of ['yes', 'no', 'TRUE', '1', '', ' true']) expect(reasonsOf(quote(bad)).join(' '), bad).toContain('quoteOriginal:');
    const resp = (v: string): ToolsFormResult | null => put('calendar_respond', { 'fix.response': 'value', 'val.response': v });
    expect((okOf(resp('accepted')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ response: 'accepted' });
    for (const bad of ['maybe', 'Accepted', '', 'accepted ']) expect(reasonsOf(resp(bad)).join(' '), bad).toContain('response:');
  });

  it('accounts: one of the configured accounts, or several (a list of the configured accounts), each at most once', () => {
    const one = (v: string): ToolsFormResult | null => put('mail_send', { 'fix.account': 'value', 'val.account': v, 'fix.to': 'value', 'val.to': 'a@example.org' });
    expect((okOf(one('work-mail')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ account: 'work-mail', to: ['a@example.org'] });
    for (const bad of ['nobody', '', 'Work-Mail', 'work-mail ']) expect(reasonsOf(one(bad)).join(' '), bad).toContain('account:');
    const many = (v: string[]): ToolsFormResult | null => put('contacts_search', { 'fix.accounts': 'value', 'val.accounts': v });
    expect((okOf(many(['icloud', 'work-mail'])).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ accounts: ['icloud', 'work-mail'] });
    // On the confirm page the group arrives as one field, one id per line.
    const posted = okOf(many(['icloud', 'work-mail'])).fields;
    expect(posted['val.accounts']).toBe('icloud\nwork-mail');
    expect(okOf(parseToolsEdit('preset-put', form(posted), ctx)).edit).toEqual(okOf(many(['icloud', 'work-mail'])).edit);
    expect(reasonsOf(many([])).join(' ')).toContain('tick at least one account');
    expect(reasonsOf(many(['icloud', 'icloud'])).join(' ')).toContain('accounts:');
    expect(reasonsOf(many(['icloud', 'nobody'])).join(' ')).toContain('accounts:');
  });

  it('a structured value is JSON in the advanced box; text must not be empty', () => {
    const fields = (v: string): ToolsFormResult | null => put('contacts_upsert', { 'fix.fields': 'value', 'val.fields': v });
    expect((okOf(fields('{ "fullName": "A B" }')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ fields: { fullName: 'A B' } });
    expect(okOf(fields('{ "fullName": "A B" }')).fields['val.fields']).toBe('{"fullName":"A B"}');
    for (const bad of ['', '   ', '{not json', "{'a': 1}", '{"a": undefined}']) expect(reasonsOf(fields(bad)).join(' '), bad).toContain('fields:');
    expect(reasonsOf(fields(`"${'x'.repeat(5000)}"`)).join(' ')).toContain('too long');
    const text = (v: string): ToolsFormResult | null => put('contacts_search', { 'fix.query': 'value', 'val.query': v });
    expect((okOf(text('Bob')).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ query: 'Bob' });
    expect(reasonsOf(text('')).join(' ')).toContain('query:');
  });

  it('every argument has exactly one of three states; a contradiction is refused, never quietly dropped', () => {
    const r = reasonsOf(put('mail_send', { 'fix.cc': '', 'val.cc': 'x@example.org', 'fix.to': 'value', 'val.to': 'a@example.org' }));
    expect(r.join(' ')).toContain('cc:');
    expect(r.join(' ')).toContain('Claude sets this');
    const b = reasonsOf(put('mail_send', { 'fix.cc': 'blocked', 'val.cc': 'x@example.org', 'fix.to': 'value', 'val.to': 'a@example.org' }));
    expect(b.join(' ')).toContain('Claude cannot set this');
    expect(reasonsOf(put('mail_send', { 'fix.to': 'sometimes', 'val.to': 'a@example.org' })).join(' ')).toContain('choose who decides');
    // A required argument can be fixed but never taken away.
    expect(reasonsOf(put('mail_send', { 'fix.account': 'blocked' })).join(' ')).toContain('cannot be taken away');
    expect(reasonsOf(put('contacts_upsert', { 'fix.fields': 'blocked' })).join(' ')).toContain('cannot be taken away');
    // Nothing fixed or removed: the preset would be the built-in itself.
    expect(reasonsOf(put('mail_send', {})).join(' ')).toContain('at least one argument');
    // Left to Claude with empty boxes is fine.
    expect(okOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org', 'fix.cc': '', 'val.cc': '' })).fields['fix.cc']).toBeUndefined();
  });
});

describe('preset-put: one preset per form, only this tool’s arguments', () => {
  it('a field sent twice is refused, whichever it is', () => {
    const base = { edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'my_tool', description: 'x', 'fix.to': 'value', 'val.to': 'a@example.org' };
    for (const dup of ['name', 'description', 'builtin', 'previous', 'fix.to', 'val.to']) {
      const p = form(base);
      p.append(dup, 'again');
      expect(reasonsOf(parseToolsEdit('preset-put', p, ctx)).join(' '), dup).toContain('sent more than once');
    }
    expect(okOf(parseToolsEdit('preset-put', form(base), ctx)).ok).toBe(true);
  });

  it('an argument the tool does not have is refused, so a second preset cannot ride along', () => {
    expect(reasonsOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org', 'fix.nonsense': 'value', 'val.nonsense': 'x' })).join(' ')).toContain('does not have');
    expect(reasonsOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org', 'val.nonsense': 'x' })).join(' ')).toContain('does not have');
    // Retry keys and paging cursors are not arguments a preset can fix.
    expect(reasonsOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org', 'fix.idempotencyKey': 'value', 'val.idempotencyKey': 'k' })).join(' ')).toContain('does not have');
    expect(reasonsOf(put('mail_search', { 'fix.limit': 'value', 'val.limit': '5', 'fix.cursor': 'value', 'val.cursor': 'p2.x' })).join(' ')).toContain('does not have');
  });

  it('the name follows the identifier grammar (nothing is lower-cased or repaired); the built-in must be a category tool', () => {
    const named = (name: string): ToolsFormResult | null => put('mail_send', { name, 'fix.to': 'value', 'val.to': 'a@example.org' });
    expect(okOf(named('send_to_accountant')).ok).toBe(true);
    expect((okOf(named('  send_to_accountant ')).edit as { name: string }).name).toBe('send_to_accountant');   // spaces around only
    for (const bad of ['Send', 'ab', 'a'.repeat(42), 'send-to', '1send', 'send to', '', '_send']) expect(reasonsOf(named(bad)), bad).toEqual([NAME_REASON]);
    expect(okOf(named('a'.repeat(41))).ok).toBe(true);
    for (const bad of ['accounts_list', 'account_info', 'nope', '', 'MAIL_SEND']) {
      expect(reasonsOf(put(bad, { 'fix.to': 'value', 'val.to': 'a@example.org' })).join(' '), bad).toContain('mail, calendar or contacts');
    }
  });

  it('`previous` names the preset being changed or renamed; a bad one is refused', () => {
    const r = okOf(put('mail_send', { previous: 'old_name', 'fix.to': 'value', 'val.to': 'a@example.org' }));
    expect(r.edit).toMatchObject({ kind: 'preset.put', name: 'my_tool', previous: 'old_name' });
    expect(r.back).toBe('/owner/preset?name=old_name');
    expect(okOf(parseToolsEdit('preset-put', form(r.fields), ctx)).edit).toEqual(r.edit);
    expect(reasonsOf(put('mail_send', { previous: 'Old Name', 'fix.to': 'value', 'val.to': 'a@example.org' })).join(' ')).toContain('does not exist');
    const fresh = okOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org' }));
    expect((fresh.edit as { previous?: string }).previous).toBeUndefined();
  });
});

describe('the other tool forms', () => {
  it('rename: the name as typed (spaces around it only), one built-in per form', () => {
    const r = okOf(parseToolsEdit('tool-rename', form({ edit: 'tool-rename', builtin: 'mail_search', name: ' search_mail ' }), ctx));
    expect(r.edit).toEqual({ kind: 'tool.set', base: 'mail_search', name: 'search_mail' });
    expect(r.fields).toEqual({ edit: 'tool-rename', builtin: 'mail_search', name: 'search_mail' });
    expect(r.back).toBe('/owner/tool?base=mail_search');
    expect(r.home).toBe('/owner/tools');
    for (const bad of ['Search', 'se', 'search mail', '', 'a'.repeat(42)]) {
      expect(reasonsOf(parseToolsEdit('tool-rename', form({ edit: 'tool-rename', builtin: 'mail_search', name: bad }), ctx)), bad).toEqual([NAME_REASON]);
    }
    // Both core tools can be renamed too.
    expect(okOf(parseToolsEdit('tool-rename', form({ edit: 'tool-rename', builtin: 'accounts_list', name: 'my_accounts' }), ctx)).edit)
      .toEqual({ kind: 'tool.set', base: 'accounts_list', name: 'my_accounts' });
  });

  it('describe: CRLF becomes LF and nothing else changes (the screen is the planner’s)', () => {
    const r = okOf(parseToolsEdit('tool-describe', form({ edit: 'tool-describe', builtin: 'mail_get', description: 'Reads one email.\r\nSecond line.\r' }), ctx));
    expect(r.edit).toEqual({ kind: 'tool.set', base: 'mail_get', description: 'Reads one email.\nSecond line.\n' });
    expect(r.fields.description).toBe('Reads one email.\nSecond line.\n');
    expect(okOf(parseToolsEdit('tool-describe', form(r.fields), ctx)).edit).toEqual(r.edit);
  });

  it('hide, show and restore take the built-in alone; the owner returns to the Tools page', () => {
    const hide = okOf(parseToolsEdit('tool-hide', form({ edit: 'tool-hide', builtin: 'mail_send' }), ctx));
    expect(hide.edit).toEqual({ kind: 'tool.set', base: 'mail_send', hidden: true });
    expect(hide.fields).toEqual({ edit: 'tool-hide', builtin: 'mail_send' });
    expect(hide.home).toBe('/owner/tools');
    expect(okOf(parseToolsEdit('tool-show', form({ edit: 'tool-show', builtin: 'mail_send' }), ctx)).edit).toEqual({ kind: 'tool.set', base: 'mail_send', hidden: false });
    expect(okOf(parseToolsEdit('tool-restore', form({ edit: 'tool-restore', builtin: 'mail_send' }), ctx)).edit)
      .toEqual({ kind: 'tool.set', base: 'mail_send', name: null, description: null });
  });

  it('an unknown built-in, a missing one, a built-in sent twice, and any case or spacing of a name are refused', () => {
    for (const edit of ['tool-rename', 'tool-describe', 'tool-hide', 'tool-show', 'tool-restore'] as const) {
      for (const builtin of ['nope', '', 'MAIL_SEND', 'mail_send ', 'mail send', '../mail_send']) {
        const r = reasonsOf(parseToolsEdit(edit, form({ edit, builtin, name: 'send_mail', description: 'x' }), ctx));
        expect(r.join(' '), `${edit} ${builtin}`).toContain('not one of the built-in tools');
      }
      const p = form({ edit, builtin: 'mail_send', name: 'send_mail', description: 'x' });
      p.append('builtin', 'mail_draft');
      expect(reasonsOf(parseToolsEdit(edit, p, ctx)).join(' '), edit).toContain('sent more than once');
    }
    // The settings revision the confirm page posts as `base` is never read as a built-in.
    expect(reasonsOf(parseToolsEdit('tool-hide', form({ edit: 'tool-hide', base: 'mail_send' }), ctx)).join(' ')).toContain('not one of the built-in tools');
  });

  it('remove a preset: a valid name, once', () => {
    const r = okOf(parseToolsEdit('preset-remove', form({ edit: 'preset-remove', name: 'send_to_accountant' }), ctx));
    expect(r.edit).toEqual({ kind: 'preset.remove', name: 'send_to_accountant' });
    expect(r.fields).toEqual({ edit: 'preset-remove', name: 'send_to_accountant' });
    expect(r.home).toBe('/owner/tools');
    for (const bad of ['', 'Bad Name', 'x', '../x']) expect(reasonsOf(parseToolsEdit('preset-remove', form({ edit: 'preset-remove', name: bad }), ctx)).join(' '), bad).toContain('does not exist');
    const p = form({ edit: 'preset-remove', name: 'one_tool' });
    p.append('name', 'two_tool');
    expect(reasonsOf(parseToolsEdit('preset-remove', p, ctx)).join(' ')).toContain('sent more than once');
  });
});

// ---------------------------------------------------------------------------------------------
// S3 fix pass. C-4: a fixed text value the owner cannot see is refused (never rewritten); C-2: a refused form carries what was
// typed, so the refusal page can show the editor again.
describe('C-4: a fixed text value must be visible (refused, never rewritten)', () => {
  // Invisible characters are written as escapes only.
  const HIDDEN = ['zero\u200Bwidth', 'rtl\u202Etext', 'isolate\u2066x', 'sep\u2028x', 'para\u2029x', 'tab\there', 'bell\u0007x', 'soft\u00ADhyphen', 'bom\uFEFFx',
    'nul\u0000x', 'del\u007Fx', 'nel\u0085x'];
  const EDGES = [' lead', 'trail ', '\u00A0nbsp-lead', 'nbsp-trail\u00A0', '\u3000wide'];

  it('a text and a long text value with a control, format or invisible character, or a line or paragraph separator, is refused with the field named and why', () => {
    for (const [base, key] of [['contacts_search', 'query'], ['mail_send', 'body']] as const) {
      for (const v of HIDDEN) {
        const r = reasonsOf(put(base, { [`fix.${key}`]: 'value', [`val.${key}`]: v })).join(' ');
        expect(r, `${key} ${JSON.stringify(v)}`).toContain(`${key}: the value has a hidden or control character`);
        expect(r, `${key} ${JSON.stringify(v)}`).toContain('Remove it, or retype the value');
      }
    }
  });

  it('leading or trailing whitespace (a space, a no-break space, an ideographic space, a line break) is refused, in the middle it is fine', () => {
    for (const [base, key] of [['contacts_search', 'query'], ['mail_send', 'body']] as const) {
      for (const v of EDGES) {
        const r = reasonsOf(put(base, { [`fix.${key}`]: 'value', [`val.${key}`]: v })).join(' ');
        expect(r, `${key} ${JSON.stringify(v)}`).toContain(`${key}: the value starts or ends with a space or an empty line`);
      }
    }
    // A long text (a message body) may hold line feeds, but not at either end.
    for (const v of ['x\n', '\ny', '\n', 'x\r\n']) {
      expect(reasonsOf(put('mail_send', { 'fix.body': 'value', 'val.body': v })).join(' '), JSON.stringify(v)).toContain('body: the value starts or ends with a space or an empty line');
    }
    expect((okOf(put('contacts_search', { 'fix.query': 'value', 'val.query': 'Bob  Smith' })).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ query: 'Bob  Smith' });
    // A long text may hold line feeds inside (a fixed message body); a plain text value may not (a line feed is a control character there).
    expect((okOf(put('mail_send', { 'fix.body': 'value', 'val.body': 'Hello,\n\nThanks.' })).edit as { preset: { fixed: unknown } }).preset.fixed).toEqual({ body: 'Hello,\n\nThanks.' });
  });

  it('the screen reads the value as typed: a CRLF is still only a line feed, and an entry of a list is checked too', () => {
    expect(reasonsOf(put('mail_send', { 'fix.to': 'value', 'val.to': 'a@example.org\r\nb\u200B@example.org' })).join(' ')).toContain('to: the value has a hidden or control character');
    // A list's entries are trimmed (as before), so spaces around an entry are not a refusal.
    expect((okOf(put('mail_send', { 'fix.to': 'value', 'val.to': '  a@example.org \n b@example.org' })).edit as { preset: { fixed: unknown } }).preset.fixed)
      .toEqual({ to: ['a@example.org', 'b@example.org'] });
  });

  it('a structured (JSON) value is refused when any string or key inside it holds a hidden character; its own escapes are not hidden', () => {
    const fields = (v: string): ToolsFormResult | null => put('contacts_upsert', { 'fix.fields': 'value', 'val.fields': v });
    expect(reasonsOf(fields('{"fullName":"A\\u200BB"}')).join(' ')).toContain('fields: the value has a hidden or control character');
    expect(reasonsOf(fields('{"full\\u202ENname":"A"}')).join(' ')).toContain('fields: the value has a hidden or control character');
    expect(reasonsOf(fields('{"fullName":["x","y\\u2028"]}')).join(' ')).toContain('hidden or control character');
    expect(okOf(fields('{"fullName":"A\\nB"}')).fields['val.fields']).toBe('{"fullName":"A\\nB"}');
  });

  it('an accepted value comes back out unchanged: the posted fields plan the very same edit', () => {
    const r = okOf(put('contacts_search', { 'fix.query': 'value', 'val.query': 'Bob Smith' }));
    expect(okOf(parseToolsEdit('preset-put', form(r.fields), ctx)).edit).toEqual(r.edit);
  });
});

describe('C-2: a refused form carries what was typed', () => {
  it('preset-put: every field as typed (CRLF as LF), argument by argument, converted or not', () => {
    const r = put('mail_send', {
      description: 'Line one.\r\nLine two.', 'fix.to': 'value', 'val.to': 'a@example.org\r\nb@example.org', 'fix.cc': 'blocked', 'fix.body': 'value', 'val.body': ' not accepted ',
    });
    expect(r?.ok).toBe(false);
    const typed = (r as Extract<ToolsFormResult, { ok: false }>).typed;
    expect(typed).toEqual({
      edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'my_tool', description: 'Line one.\nLine two.',
      'fix.to': 'value', 'val.to': 'a@example.org\nb@example.org', 'fix.cc': 'blocked', 'fix.body': 'value', 'val.body': ' not accepted ',
    });
    // The views the editor shows again: who decides each argument, and the value as typed.
    const args = toolArgViewsTyped('mail_send', typed!);
    const by = (k: string) => args.find((a) => a.key === k);
    expect(by('to')).toMatchObject({ mode: 'value', value: 'a@example.org\nb@example.org' });
    expect(by('cc')).toMatchObject({ mode: 'blocked', value: '' });
    expect(by('body')).toMatchObject({ mode: 'value', value: ' not accepted ' });
    expect(by('subject')).toMatchObject({ mode: 'claude', value: '' });
    // A value typed for an argument Claude sets stays visible (the reason says which one).
    const c = put('mail_send', { 'fix.cc': '', 'val.cc': 'x@example.org', 'fix.to': 'value', 'val.to': 'a@example.org' }) as Extract<ToolsFormResult, { ok: false }>;
    expect(c.typed?.['val.cc']).toBe('x@example.org');
    expect(toolArgViewsTyped('mail_send', c.typed!).find((a) => a.key === 'cc')).toMatchObject({ mode: 'claude', value: 'x@example.org' });
  });

  it('tool-rename: the name as typed (spaces around it trimmed); a refused description form is the planner’s, so it carries nothing here', () => {
    const r = parseToolsEdit('tool-rename', form({ edit: 'tool-rename', builtin: 'mail_search', name: ' Bad Name ' }), ctx);
    expect(reasonsOf(r)).toEqual([NAME_REASON]);
    expect((r as Extract<ToolsFormResult, { ok: false }>).typed).toEqual({ edit: 'tool-rename', builtin: 'mail_search', name: 'Bad Name' });
  });

  it('a form that cannot be trusted (a field sent twice, an unknown tool or base) carries nothing back', () => {
    const p = form({ edit: 'tool-rename', builtin: 'mail_search', name: 'Bad Name' });
    p.append('name', 'other');
    expect((parseToolsEdit('tool-rename', p, ctx) as Extract<ToolsFormResult, { ok: false }>).typed).toBeUndefined();
    expect((parseToolsEdit('tool-rename', form({ edit: 'tool-rename', builtin: 'nope', name: 'x' }), ctx) as Extract<ToolsFormResult, { ok: false }>).typed).toBeUndefined();
    const d = form({ edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'Bad Name', description: 'x', 'fix.to': 'value', 'val.to': 'a@example.org' });
    d.append('description', 'again');
    expect((parseToolsEdit('preset-put', d, ctx) as Extract<ToolsFormResult, { ok: false }>).typed).toBeUndefined();
    expect((parseToolsEdit('preset-put', form({ edit: 'preset-put', builtin: 'accounts_list', name: 'my_accounts', description: 'x' }), ctx) as Extract<ToolsFormResult, { ok: false }>).typed).toBeUndefined();
  });
});
