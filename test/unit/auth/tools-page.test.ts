// The Tools page, the tool editor, the preset editor and the preview (src/auth/pages/tools.ts), and the preview on the confirm
// page (changes.ts planPage): each page with data, empty and with failed parts; every owner-typed string (names, descriptions,
// fixed values, argument descriptions, the preview's schema) hostile; the "send only to certain people" block; forms that
// carry both tokens and post to the plan step. Pure functions of their view models: no I/O.
import { describe, expect, it } from 'vitest';
import {
  ACCOUNTS_LIST_HIDE_TEXT, DESCRIPTION_ADDED_TEXT, DESCRIPTION_RULES_TEXT, FIXED_NOT_SHOWN_TEXT, NAME_RULES_TEXT, NEW_CONVERSATION_TEXT, OWNER_SECTIONS, PRESETS_KEEP_WORKING_TEXT, RENAME_STOPS_TEXT,
  SEND_ALLOWLIST_TEXT, TOOLS_FAIL_CLOSED_TEXT, TOOLS_OFF_TEXT, TOOLS_UNAVAILABLE_TEXT, planPage, presetEditPage, previewBlock, toolEditPage,
  toolsPage, usableText,
  type PlanView, type PresetEditView, type ToolArgView, type ToolEditView, type ToolPreviewView, type ToolRowView, type ToolsPageView,
} from '../../../src/auth/pages';
import { firstLine } from '../../../src/auth/pages/tools';
import { htmlEscape, newNonce } from '../../../src/core/http';
import { withoutSiteIcon } from './helpers';

const NOW = Date.UTC(2026, 10, 18, 12);
const XSS = `<script>alert(1)</script>"'\`<img src=x onerror=alert(2)>&amp;`;
const XSS_ESCAPED = '&lt;script&gt;alert(1)&lt;&#x2F;script&gt;&quot;&#39;&#96;&lt;img src=x onerror=alert(2)&gt;&amp;amp;';
const PRE_BREAKOUT = '</pre><script>alert(3)</script><pre>';

const frame = (over: Record<string, unknown> = {}) => ({
  now: NOW, csrf: XSS, actionToken: XSS, sessionExpiresAt: NOW + 600_000, hostname: XSS, notice: null as string | null, ...over,
});

/** No raw markup from the payload survives, no tag has an inline handler, and the payload appears escaped. */
function expectEscaped(html: string): void {
  expect(html).not.toContain('<script>alert');
  expect(html).not.toContain('<img src=x');
  expect(html).not.toContain(PRE_BREAKOUT);
  expect(html).not.toContain('</pre><script>');
  const markup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '<script></script>').replace(/"[^"]*"/g, '""');
  expect(markup).not.toMatch(/<[^>]*\son[a-z]+\s*=/i);
  expect(html).toContain(XSS_ESCAPED);
  // Every <pre> that opens closes, and only where we closed it.
  expect((html.match(/<pre\b/g) ?? []).length).toBe((html.match(/<\/pre>/g) ?? []).length);
}

function expectNonceOnly(html: string, nonce: string): void {
  const attrs = [...html.matchAll(/<(?:script|style)\b([^>]*)>/g)].map((m) => m[1]);
  for (const a of attrs) expect(a).toBe(` nonce="${nonce}"`);
  expect(html).not.toMatch(/javascript:/i);
}

const forms = (html: string): string[] => [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)].map((m) => m[0]);
const postForms = (html: string): string[] => forms(html).filter((f) => /method="post"/.test(f));

/** Every POST form carries both tokens and posts to one of the owner's own endpoints. */
function expectOwnerForms(html: string): void {
  for (const f of postForms(html)) {
    expect(f).toMatch(/action="\/owner\/(action|settings\/plan|settings\/apply)"/);
    expect(f).toContain(`<input type="hidden" name="csrf" value="${XSS_ESCAPED}">`);
    expect(f).toContain(`<input type="hidden" name="at" value="${XSS_ESCAPED}">`);
  }
}

function expectSelfContained(html: string): void {
  expect(withoutSiteIcon(html)).not.toMatch(/<(link|img|iframe|object|embed)\b/i);
  expect(html).not.toMatch(/\b(src|href|action)="https?:/i);
  expect(html).not.toMatch(/@import|url\(/);
}

/** The settings forms of a page: their `edit` and their hidden fields (unescaped), in order. */
function settingsForms(html: string): { edit: string; fields: Record<string, string> }[] {
  return forms(html).filter((f) => f.includes('action="/owner/settings/plan"')).map((f) => {
    const fields: Record<string, string> = {};
    for (const m of f.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) fields[m[1] as string] = m[2] as string;
    return { edit: fields.edit ?? '', fields };
  });
}

const OK = { ok: true } as const;
const NOT_NOW = { ok: false, reason: XSS } as const;

function preview(over: Partial<ToolPreviewView> = {}): ToolPreviewView {
  return {
    name: XSS, title: XSS, description: `${XSS}\n\n${PRE_BREAKOUT}\nThis is the owner's preset.`, listed: true, usable: OK,
    inputSchema: { type: 'object', properties: { to: { type: 'array', description: PRE_BREAKOUT, items: { type: 'string', pattern: XSS } } }, additionalProperties: false },
    ...over,
  };
}

function row(over: Partial<ToolRowView> = {}): ToolRowView {
  return {
    base: 'mail_send', category: 'mail', name: XSS, renamed: true, title: XSS, description: `${XSS}\nSecond line.`, redescribed: true,
    defaultDescription: 'Send an email.', hidden: false, usable: OK,
    presets: [{
      name: XSS, base: 'mail_send', baseName: XSS, description: `${XSS}\nmore`, fixed: [{ key: 'to', value: PRE_BREAKOUT }, { key: XSS, value: XSS }],
      blocked: ['cc', XSS], usable: OK,
    }],
    canPreset: true, ...over,
  };
}

const rows = (): ToolRowView[] => [
  row({ base: 'accounts_list', category: 'core', name: 'accounts_list', renamed: false, title: 'List accounts', description: 'Lists the accounts.', redescribed: false, presets: [], canPreset: false }),
  row(),
  row({ base: 'mail_search', name: 'mail_search', renamed: false, redescribed: false, description: 'Search email.', hidden: true, usable: NOT_NOW, presets: [] }),
  row({ base: 'mail_get', name: 'mail_get', renamed: false, redescribed: false, description: 'Read one email.', usable: NOT_NOW, presets: [] }),
  row({ base: 'contacts_search', category: 'contacts', name: 'contacts_search', renamed: false, redescribed: false, description: 'Find a contact.', presets: [] }),
];

function toolsView(over: Partial<ToolsPageView> = {}): ToolsPageView {
  return { ...frame(), tools: rows(), failClosed: false, problems: [XSS], settingsOff: false, saved: null, ...over };
}

const page = (over: Partial<ToolsPageView> = {}): string => toolsPage(toolsView({ csrf: 'c', actionToken: 'a', notice: null, problems: [], ...over }), newNonce());

describe('the Tools page', () => {
  it('escapes every owner-typed value, is nonce-only, self-contained, and its forms carry both tokens', () => {
    const nonce = newNonce();
    const html = toolsPage(toolsView({ saved: { preset: XSS, base: 'mail_send', baseName: XSS, baseHidden: false } }), nonce);
    expect(html).toContain('data-section="tools"');
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expectOwnerForms(html);
    expectSelfContained(html);
    expect(html.match(/<meta name="referrer"[^>]*>/g)).toEqual(['<meta name="referrer" content="same-origin">']);
    // The names of the built-in and of a preset are identifiers; even so, nothing of them is used as markup in a link.
    expect(html).not.toMatch(/href="[^"]*<script/);
  });

  it('the navigation lists Tools and marks it as the current page', () => {
    const nav = /<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(page())?.[1] ?? '';
    expect([...nav.matchAll(/<a href="([^"]*)"/g)].map((m) => m[1])).toEqual(OWNER_SECTIONS.map((s) => s.href));
    expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
    expect(nav).toContain('<a href="/owner/tools" aria-current="page">Tools</a>');
  });

  it('always says that tool changes show in a NEW Claude conversation, and that a rename stops the old name at once', () => {
    const html = page();
    expect(html).toContain(`<p class="panel" id="tools-new-conversation"><strong>${htmlEscape(NEW_CONVERSATION_TEXT)}</strong>`);
    expect(html).toContain(htmlEscape(RENAME_STOPS_TEXT));
    // Also with nothing to show, and when the settings could not be read.
    expect(page({ tools: [] })).toContain('id="tools-new-conversation"');
    expect(page({ tools: null })).toContain('id="tools-new-conversation"');
  });

  it('opens with “Let Claude send only to certain people”: three plain steps and a button to the guided preset form', () => {
    const html = page();
    const guide = /<section class="panel steps-box" id="guide-send-only">([\s\S]*?)<\/section>/.exec(html)?.[1] ?? '';
    expect(guide).toContain('<h2>Let Claude send only to certain people</h2>');
    expect(guide.match(/<li>/g)).toHaveLength(3);
    expect(guide).toContain('Hide the built-in send tool');
    expect(guide).toContain('href="/owner/policy"');
    expect(guide).toContain('Until you do, your tool only saves drafts for you to send yourself.');
    expect(guide).not.toContain('(Policy page)');
    expect(guide).toContain('<a class="button" id="guide-send-button" href="/owner/preset?new=1&amp;base=mail_send&amp;guide=send-only-to">');
    expect(guide).toContain(htmlEscape(NEW_CONVERSATION_TEXT));
    // It comes before the list of tools.
    expect(html.indexOf('id="guide-send-only"')).toBeLessThan(html.indexOf('id="tools"'));
    // No button when nothing can be changed.
    expect(page({ settingsOff: true })).not.toContain('id="guide-send-button"');
    expect(page({ failClosed: true })).not.toContain('id="guide-send-button"');
    expect(page({ tools: rows().filter((r) => r.base !== 'mail_send') })).not.toContain('id="guide-send-button"');
  });

  it('one card per built-in tool, grouped; its name, description and state in plain words', () => {
    const html = page();
    expect(html.match(/<article class="card tool"/g)).toHaveLength(5);
    expect(html).toContain('<h2>Basics</h2>');
    expect(html).toContain('<h2>Mail</h2>');
    expect(html).toContain('<h2>Contacts</h2>');
    expect(html).not.toContain('<h2>Calendar</h2>');
    const card = (base: string): string => new RegExp(`<article class="card tool" data-tool="${base}"[\\s\\S]*?</article>`).exec(html)?.[0] ?? '';
    expect(card('mail_send')).toContain('data-state="shown"');
    expect(card('mail_send')).toContain('<span class="badge ok">Shown</span>');
    expect(card('mail_send')).toContain('(renamed by you)');
    expect(card('mail_send')).toContain('(your description)');
    expect(card('mail_send')).toContain('Built-in: <code>mail_send</code>');
    expect(card('mail_search')).toContain('data-state="hidden"');
    expect(card('mail_search')).toContain('<span class="badge off">Hidden</span>');
    expect(card('mail_get')).toContain('data-state="unavailable"');
    expect(card('mail_get')).toContain('<span class="badge attention">Not available now</span>');
    expect(card('mail_get')).toContain(`data-reason="unavailable">${XSS_ESCAPED}</p>`);
    // A hidden tool that would not work either says so.
    expect(card('mail_search')).toContain('It would not work now either');
  });

  it('only the first line of a description is listed, cut with an ellipsis', () => {
    expect(firstLine('One.\nTwo.')).toBe('One. …');
    expect(firstLine('One.')).toBe('One.');
    expect(firstLine('x'.repeat(300)).length).toBeLessThanOrEqual(180);
    expect(firstLine('x'.repeat(300)).endsWith('…')).toBe(true);
    expect(page()).toContain(`${XSS_ESCAPED} …`);
    expect(page()).not.toContain('Second line.');
  });

  it('presets sit under their built-in, with what they fix and remove, Change and Remove; every category tool says presets keep working when hidden', () => {
    const html = page();
    const send = new RegExp('<article class="card tool" data-tool="mail_send"[\\s\\S]*?</article>').exec(html)?.[0] ?? '';
    expect(send).toContain('<div class="presets" id="presets-mail_send">');
    expect(send).toMatch(/data-preset="[^"]*"><code>/);
    expect(send).toContain('<code>to</code> = <span class="mono">&lt;&#x2F;pre&gt;&lt;script&gt;alert(3)&lt;&#x2F;script&gt;&lt;pre&gt;</span>');
    expect(send).toContain('<code>cc</code> taken away');
    expect(send).toContain(`href="/owner/preset?name=${htmlEscape(encodeURIComponent(XSS))}"`);
    expect(send).toContain('href="/owner/preset?new=1&amp;base=mail_send"');
    expect(send).toContain('>Add a preset</a>');
    expect(settingsForms(send).map((f) => f.edit)).toEqual(['tool-hide', 'preset-remove']);
    expect(html.match(new RegExp(htmlEscape(PRESETS_KEEP_WORKING_TEXT), 'g'))).toHaveLength(4);   // every category tool, not the core one
    expect(new RegExp('<article class="card tool" data-tool="accounts_list"[\\s\\S]*?</article>').exec(html)?.[0]).not.toContain('Presets');
    expect(new RegExp('<article class="card tool" data-tool="mail_get"[\\s\\S]*?</article>').exec(html)?.[0]).toContain('none yet');
  });

  it('Hide and Show are one-button settings forms for the one built-in; the core list tool carries its warning', () => {
    const html = page();
    const forms2 = settingsForms(html);
    expect(forms2.filter((f) => f.edit === 'tool-hide').map((f) => f.fields.builtin)).toEqual(['accounts_list', 'mail_send', 'mail_get', 'contacts_search']);
    expect(forms2.filter((f) => f.edit === 'tool-show').map((f) => f.fields.builtin)).toEqual(['mail_search']);
    expect(forms2.filter((f) => f.edit === 'preset-remove')).toHaveLength(1);
    for (const f of forms2) expect(f.fields.base, 'the confirm page owns the field called base').toBeUndefined();
    expect(html).toContain(htmlEscape(ACCOUNTS_LIST_HIDE_TEXT));
    expect(html.match(/data-note="accounts-list"/g)).toHaveLength(1);
    expect(page({ tools: rows().map((r) => (r.base === 'accounts_list' ? { ...r, hidden: true } : r)) })).not.toContain('data-note="accounts-list"');
  });

  it('nothing can be changed while panel settings are off or the stored tool settings are unreadable', () => {
    for (const [name, over, text, id] of [
      ['off', { settingsOff: true }, TOOLS_OFF_TEXT, 'tools-off'],
      ['fail closed', { failClosed: true }, TOOLS_FAIL_CLOSED_TEXT, 'tools-fail-closed'],
    ] as const) {
      const html = page(over);
      expect(html, name).toContain(`id="${id}"`);
      expect(html, name).toContain(htmlEscape(text));
      // Only the header's Sign out form is left.
      expect(settingsForms(html), name).toEqual([]);
      expect(html, name).not.toContain('>Add a preset</a>');
      expect(html, name).not.toContain('Change name or description');
    }
  });

  it('empty and failed parts: unavailable says so; an empty catalogue says so; settings problems are listed', () => {
    const failed = page({ tools: null });
    expect(failed).toContain(`<p class="warn" id="tools-unavailable">${htmlEscape(TOOLS_UNAVAILABLE_TEXT)}</p>`);
    expect(failed).not.toContain('id="guide-send-only"');
    expect(failed).not.toContain('class="card tool"');
    expect(page({ tools: [] })).toContain('id="tools-empty"');
    const problems = page({ problems: [XSS, 'Second problem.'] });
    expect(problems).toContain('<div class="warn" id="settings-problems"><strong>Settings problems:</strong>');
    expect(problems).toContain(`<li>${XSS_ESCAPED}</li><li>Second problem.</li>`);
    expect(page()).not.toContain('id="settings-problems"');
  });

  it('right after a preset is saved: one click hides its built-in (a restricting change); nothing when it is already hidden', () => {
    const html = page({ saved: { preset: 'send_to_accountant', base: 'mail_send', baseName: 'mail_send', baseHidden: false } });
    const box = /<div class="panel" id="preset-saved"[\s\S]*?<\/div>/.exec(html)?.[0] ?? '';
    expect(box).toContain('data-preset="send_to_accountant"');
    expect(box).toContain('<code>send_to_accountant</code> is saved.');
    expect(box).toContain(htmlEscape(NEW_CONVERSATION_TEXT));
    expect(box).toContain('Hide this tool</button>');
    expect(box).toContain('no passkey is asked');
    const hide = settingsForms(box);
    expect(hide).toHaveLength(1);
    expect(hide[0]).toMatchObject({ edit: 'tool-hide', fields: { builtin: 'mail_send' } });
    const hidden = page({ saved: { preset: 'send_to_accountant', base: 'mail_send', baseName: 'mail_send', baseHidden: true } });
    expect(hidden).toContain('is already hidden');
    expect(settingsForms(/<div class="panel" id="preset-saved"[\s\S]*?<\/div>/.exec(hidden)?.[0] ?? '')).toEqual([]);
    expect(page()).not.toContain('id="preset-saved"');
  });
});

describe('the preview of what Claude will see', () => {
  it('shows the name, the title, the description with the fixed sentences, the schema, and whether Claude can use it', () => {
    const html = previewBlock(preview(), 'preview');
    expect(html).toContain('<h3>What Claude will see</h3>');
    expect(html).toContain(`<code data-preview="name">${XSS_ESCAPED}</code>`);
    expect(html).toContain(`<dd data-preview="title">${XSS_ESCAPED}</dd>`);
    expect(html).toContain('<span id="preview-usable" data-usable="yes">yes</span>');
    expect(html).toContain("This is the owner&#39;s preset.");
    expect(html).toContain('<pre class="preview" data-preview="description">');
    expect(html).toContain('<pre class="preview" data-preview="schema">');
    expect(html).toContain('<details open>');
  });

  it('every part of it is escaped, including a </pre> in a description, a fixed value or the schema', () => {
    const html = previewBlock(preview(), 'preview');
    expectEscaped(html);
    expect(html).not.toContain('</pre><script>');
    expect(html).toContain('&lt;&#x2F;pre&gt;&lt;script&gt;alert(3)&lt;&#x2F;script&gt;&lt;pre&gt;');
    // The schema is shown as JSON text: its keys and strings are escaped like everything else.
    const schema = /<pre class="preview" data-preview="schema">([\s\S]*?)<\/pre>/.exec(html)?.[1] ?? '';
    expect(schema).toContain('&quot;type&quot;: &quot;object&quot;');
    expect(schema).not.toContain('<');
  });

  it('says plainly when the tool is hidden, and why Claude cannot use it when it cannot', () => {
    expect(previewBlock(preview({ listed: false }), 'p')).toContain('data-usable="hidden">Claude does not see this tool: it is hidden.</span>');
    const no = previewBlock(preview({ usable: NOT_NOW }), 'p');
    expect(no).toContain(`data-usable="no">no: ${XSS_ESCAPED}</span>`);
    expect(usableText(OK)).toBe('yes');
    expect(usableText({ ok: false, reason: 'No account has mail.' })).toBe('no: No account has mail.');
  });

  it('an unserialisable schema does not break the page', () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => previewBlock(preview({ inputSchema: cyclic }), 'p')).not.toThrow();
    expect(previewBlock(preview({ inputSchema: undefined }), 'p')).toContain('data-preview="schema">null</pre>');
  });
});

function editView(over: Partial<ToolEditView> = {}): ToolEditView {
  return { ...frame(), row: row(), preview: preview(), failClosed: false, problems: [XSS], settingsOff: false, ...over };
}

describe('the tool editor', () => {
  const html = (over: Partial<ToolEditView> = {}): string => toolEditPage(editView({ csrf: 'c', actionToken: 'a', problems: [], ...over }), newNonce());

  it('escapes every owner-typed value and keeps its forms to the owner endpoints', () => {
    const nonce = newNonce();
    const out = toolEditPage(editView(), nonce);
    expect(out).toContain('data-section="tools"');
    expectEscaped(out);
    expectNonceOnly(out, nonce);
    expectOwnerForms(out);
    expectSelfContained(out);
  });

  it('forms: rename, re-describe, hide, restore; one built-in per form; the current text is in the boxes exactly', () => {
    const out = html();
    const f = settingsForms(out);
    expect(f.map((x) => x.edit)).toEqual(['tool-rename', 'tool-describe', 'tool-hide', 'tool-restore', 'preset-remove']);
    for (const x of f.slice(0, 4)) expect(x.fields.builtin).toBe('mail_send');
    expect(out).toContain(`<input type="text" name="name" value="${XSS_ESCAPED}" maxlength="41" required`);
    // A leading line break is always written, so the box holds exactly the description.
    expect(out).toContain(`<textarea name="description" rows="8" maxlength="1500" required autocomplete="off" spellcheck="false">\n${XSS_ESCAPED}\nSecond line.</textarea>`);
    expect(out).toContain(htmlEscape(RENAME_STOPS_TEXT));
    expect(out).toContain('The built-in description');
    expect(out).toContain('<pre class="preview" id="default-description">Send an email.</pre>');
    expect(out).toContain('Review the new name');
    expect(out).toContain('Review the new description');
  });

  it('says what is not accepted before a refusal: the name rule beside the name box, the description rules beside the description box', () => {
    const out = html();
    expect(out).toContain(htmlEscape(NAME_RULES_TEXT));
    expect(out).toContain(`<p class="muted">${htmlEscape(DESCRIPTION_RULES_TEXT)} ${htmlEscape(DESCRIPTION_ADDED_TEXT)}</p>`);
    for (const part of ['1,500 characters', 'at most 30 lines', 'no hidden or control characters', 'mixes two alphabets', '“untrusted”', 'bracket characters', 'other people’s text']) {
      expect(DESCRIPTION_RULES_TEXT, part).toContain(part);
    }
    for (const part of ['3 to 41 characters', 'lowercase letters, digits and underscores', 'starting with a letter', 'another tool or preset already has', 'reserves']) {
      expect(NAME_RULES_TEXT, part).toContain(part);
    }
  });

  it('hiding a tool has one label everywhere: Hide this tool', () => {
    expect(html()).toContain('Hide this tool</button>');
    expect(html()).not.toContain('>Hide it<');
    expect(page()).toContain('Hide this tool</button>');
    expect(page()).not.toContain('>Hide it<');
    expect(page()).not.toContain('Hide the built-in tool');
  });

  it('a hidden tool offers Show it again (needs the passkey, says so); a plain one offers no restore', () => {
    const hidden = html({ row: row({ hidden: true }) });
    expect(settingsForms(hidden).map((x) => x.edit)).toContain('tool-show');
    expect(settingsForms(hidden).map((x) => x.edit)).not.toContain('tool-hide');
    expect(hidden).toContain('asks for your passkey');
    const plain = html({ row: row({ renamed: false, redescribed: false, name: 'mail_send', description: 'Send an email.' }) });
    expect(settingsForms(plain).map((x) => x.edit)).not.toContain('tool-restore');
    // The core list tool carries the warning about the instructions.
    const core = html({ row: row({ base: 'accounts_list', category: 'core', presets: [], canPreset: false }) });
    expect(core).toContain(htmlEscape(ACCOUNTS_LIST_HIDE_TEXT));
    expect(core).not.toContain('Presets of this tool');
    expect(html()).toContain('<h2>Presets of this tool</h2>');
  });

  it('shows the preview of the current state', () => {
    const out = html();
    expect(out).toContain('id="preview"');
    expect(out.indexOf('id="preview"')).toBeLessThan(out.indexOf('id="tool-rename-form"'));
    expect(html({ preview: null })).not.toContain('What Claude will see');
  });

  it('an unknown or unreadable tool says so and offers nothing; so do settings that are off or unreadable', () => {
    const none = html({ row: null });
    expect(none).toContain(`id="tool-unavailable">${htmlEscape(TOOLS_UNAVAILABLE_TEXT)}`);
    expect(settingsForms(none)).toEqual([]);
    for (const over of [{ settingsOff: true }, { failClosed: true }] as const) {
      const out = html(over);
      expect(settingsForms(out)).toEqual([]);
      expect(out).toContain('id="tool-summary"');
    }
  });
});

function arg(over: Partial<ToolArgView> & Pick<ToolArgView, 'key' | 'kind'>): ToolArgView {
  return { required: false, description: '', mode: 'claude', value: '', ...over };
}

function presetView(over: Partial<PresetEditView> = {}): PresetEditView {
  return {
    ...frame(), mode: 'edit',
    form: {
      previous: 'send_to_accountant', name: 'send_to_accountant', base: 'mail_send', baseName: 'mail_send', baseTitle: XSS, baseDescription: 'Send an email.',
      description: `${XSS}\nline two`, guide: null,
      args: [
        arg({ key: 'to', kind: 'lines', description: XSS, mode: 'value', value: `a@example.org\n${XSS}` }),
        arg({ key: 'cc', kind: 'lines', mode: 'blocked' }),
        arg({ key: 'subject', kind: 'text', maxLength: 120, mode: 'value', value: XSS }),
        arg({ key: 'body', kind: 'longtext', mode: 'value', value: `a\n${PRE_BREAKOUT}` }),
        arg({ key: 'quoteOriginal', kind: 'boolean', mode: 'value', value: 'false' }),
        arg({ key: 'limit', kind: 'integer', min: 1, max: 50, mode: 'value', value: '5' }),
        arg({ key: 'ratio', kind: 'number', mode: 'claude' }),
        arg({ key: 'response', kind: 'enum', options: ['accepted', XSS], mode: 'value', value: XSS, required: true }),
        arg({ key: 'account', kind: 'account', required: true, description: 'The account to act in.', mode: 'value', value: 'work-mail' }),
        arg({ key: 'accounts', kind: 'accounts', mode: 'value', value: 'icloud\nwork-mail' }),
        arg({ key: 'fields', kind: 'json', mode: 'value', value: `{"a":"${PRE_BREAKOUT}"}` }),
      ],
    },
    bases: [{ base: 'mail_send', name: XSS, title: XSS }, { base: 'calendar_respond', name: 'calendar_respond', title: 'Respond' }, { base: 'contacts_get', name: 'contacts_get', title: 'Get a contact' }],
    accounts: [{ id: 'icloud', label: 'iCloud' }, { id: 'work-mail', label: XSS }],
    preview: preview(), failClosed: false, problems: [XSS], settingsOff: false, ...over,
  };
}

describe('the preset editor', () => {
  const out = (over: Partial<PresetEditView> = {}): string => presetEditPage(presetView({ csrf: 'c', actionToken: 'a', problems: [], ...over }), newNonce());

  it('escapes every owner-typed value, is nonce-only and self-contained, and posts to the owner endpoints', () => {
    const nonce = newNonce();
    const html = presetEditPage(presetView(), nonce);
    expect(html).toContain('data-section="tools"');
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expectOwnerForms(html);
    expectSelfContained(html);
  });

  it('one form, one preset: previous and builtin are hidden fields; the name and description are the preset’s; nothing of the confirm page’s `base`', () => {
    const html = out();
    const f = settingsForms(html).find((x) => x.edit === 'preset-put');
    expect(f?.fields).toMatchObject({ edit: 'preset-put', previous: 'send_to_accountant', builtin: 'mail_send' });
    expect(f?.fields.base).toBeUndefined();
    expect(settingsForms(html).filter((x) => x.edit === 'preset-put')).toHaveLength(1);
    expect(html).toContain('<input type="text" name="name" value="send_to_accountant" maxlength="41" required');
    expect(html).toContain(`<textarea name="description" rows="6" maxlength="1500" required autocomplete="off" spellcheck="false">\n${XSS_ESCAPED}\nline two</textarea>`);
    expect(html).toContain(htmlEscape(FIXED_NOT_SHOWN_TEXT));
    expect(html).toContain(htmlEscape(NAME_RULES_TEXT));
    expect(html).toContain(htmlEscape(DESCRIPTION_RULES_TEXT));
    expect(html).toContain('Review the change');
    // The remove form takes the preset's current name.
    expect(settingsForms(html).find((x) => x.edit === 'preset-remove')?.fields.name).toBe('send_to_accountant');
  });

  it('each argument: the tool’s own description, three choices (the third only for an optional one), and an input fitted to its type', () => {
    const html = out();
    const fs = (key: string): string => new RegExp(`<fieldset class="arg" data-arg="${key}">[\\s\\S]*?</fieldset>`).exec(html)?.[0] ?? '';
    expect(html.match(/<fieldset class="arg"/g)).toHaveLength(11);
    // to: a list, one per line; its documentation is the tool's; fixed.
    expect(fs('to')).toContain(`<p class="doc">${XSS_ESCAPED}</p>`);
    expect(fs('to')).toContain('<input type="radio" name="fix.to" value="value" checked>');
    expect(fs('to')).toContain('<input type="radio" name="fix.to" value=""> <span>Claude sets this</span>');
    expect(fs('to')).toContain('Claude cannot set this');
    expect(fs('to')).toContain(`<textarea name="val.to" rows="4" autocomplete="off" spellcheck="false">\na@example.org\n${XSS_ESCAPED}</textarea>`);
    expect(fs('to')).toContain('One entry per line');
    // cc: removed.
    expect(fs('cc')).toContain('<input type="radio" name="fix.cc" value="blocked" checked>');
    // a one-line text, with its limit; a long text in a box.
    expect(fs('subject')).toContain(`<input type="text" name="val.subject" value="${XSS_ESCAPED}" autocomplete="off" spellcheck="false" maxlength="120">`);
    expect(fs('body')).toContain('<textarea name="val.body" rows="3"');
    // yes/no, a whole number with its range, a number, a choice, an account, several accounts, JSON.
    expect(fs('quoteOriginal')).toContain('<option value="false" selected>no</option>');
    expect(fs('quoteOriginal')).toContain('<option value="">(choose)</option>');
    expect(fs('limit')).toContain('name="val.limit" value="5"');
    expect(fs('limit')).toContain('A whole number (1 to 50).');
    expect(fs('ratio')).toContain('A number.');
    expect(fs('ratio')).toContain('<input type="radio" name="fix.ratio" value="" checked>');
    expect(fs('response')).toContain(`<option value="${XSS_ESCAPED}" selected>${XSS_ESCAPED}</option>`);
    expect(fs('account')).toContain('<option value="work-mail" selected>');
    expect(fs('account')).toContain(`${XSS_ESCAPED} (work-mail)`);
    expect(fs('accounts')).toContain('<input type="checkbox" name="val.accounts" value="icloud" checked>');
    expect(fs('accounts')).toContain('<input type="checkbox" name="val.accounts" value="work-mail" checked>');
    expect(fs('fields')).toContain('Advanced: this value is structured.');
    expect(fs('fields')).toContain('&lt;&#x2F;pre&gt;');
    // A required argument can be fixed or left to Claude, never taken away.
    expect(fs('response')).toContain('<span class="req">required</span>');
    expect(fs('response')).not.toContain('value="blocked"');
    expect(fs('account')).not.toContain('value="blocked"');
    expect(fs('account')).toContain('cannot be taken away');
  });

  it('the guided "send only to" form starts with the recipient to fix and cc and bcc taken away, and says the allowlist still applies', () => {
    const html = out({
      mode: 'new', preview: null,
      form: {
        previous: '', name: '', base: 'mail_send', baseName: 'mail_send', baseTitle: 'Send an email', baseDescription: 'Send an email.', description: '', guide: 'send-only-to',
        args: [arg({ key: 'to', kind: 'lines', mode: 'value' }), arg({ key: 'cc', kind: 'lines', mode: 'blocked' }), arg({ key: 'bcc', kind: 'lines', mode: 'blocked' }), arg({ key: 'subject', kind: 'text' })],
      },
    });
    expect(html).toContain('id="guide-note"');
    expect(html).toContain(htmlEscape(SEND_ALLOWLIST_TEXT));
    expect(html).toContain('<input type="radio" name="fix.to" value="value" checked>');
    expect(html).toContain('<input type="radio" name="fix.cc" value="blocked" checked>');
    expect(html).toContain('<input type="radio" name="fix.bcc" value="blocked" checked>');
    expect(html).toContain('<input type="radio" name="fix.subject" value="" checked>');
    expect(html).toContain('Review the new tool');
    expect(html).toContain('id="preview-later"');
    expect(settingsForms(html).map((f) => f.edit)).toEqual(['preset-put']);
    expect(settingsForms(html)[0]?.fields.previous).toBe('');
    expect(html).not.toContain('Remove this preset');
    // An ordinary new preset has no guide note.
    expect(out({ mode: 'new', preview: null, form: { ...presetView().form!, previous: '', guide: null } })).not.toContain('id="guide-note"');
  });

  it('a new preset without a chosen tool offers the category tools to base it on', () => {
    const html = out({ mode: 'new', form: null, preview: null });
    expect(html).toContain('id="preset-bases"');
    expect(html).toContain('<h3>Mail</h3>');
    expect(html).toContain('<h3>Calendar</h3>');
    expect(html).toContain('<h3>Contacts</h3>');
    expect(html).toContain('href="/owner/preset?new=1&amp;base=calendar_respond"');
    expect(html).not.toContain('<form class="settings"');
    expect(html).not.toContain('<h3>Basics</h3>');
  });

  it('an existing preset shows what Claude sees of it now; unknown, unreadable, off and fail-closed show nothing to change', () => {
    expect(out()).toContain('id="preview"');
    expect(out({ preview: null })).not.toContain('id="preview"');
    const unknown = out({ mode: 'unavailable', form: null, preview: null });
    expect(unknown).toContain('id="preset-unavailable"');
    expect(settingsForms(unknown)).toEqual([]);
    for (const over of [{ settingsOff: true }, { failClosed: true }] as const) {
      const html = out(over);
      expect(settingsForms(html)).toEqual([]);
      expect(html).not.toContain('id="preset-form"');
    }
    expect(out({ settingsOff: true })).toContain(htmlEscape(TOOLS_OFF_TEXT));
    expect(out({ failClosed: true })).toContain(htmlEscape(TOOLS_FAIL_CLOSED_TEXT));
  });
});

describe('the confirm page shows what Claude will see (the planned state)', () => {
  const planView = (over: Partial<PlanView> = {}): PlanView => ({
    ...frame(), section: 'tools', summary: 'Preset send_to_accountant added (based on mail_send)', direction: 'widen', hash: 'f'.repeat(64),
    lines: [{ what: 'Preset x: the description Claude reads', before: null, after: `Line one\n${XSS}\nLine three` }],
    fields: { edit: 'preset-put', name: 'x', base: '3' }, secretAgain: false, stepUp: { challenge: 'c' }, message: null, back: '/owner/tools',
    preview: { heading: 'Preset send_to_accountant', note: 'This is how the preset will be listed.', after: preview() },
    ...over,
  });
  const plan = (over: Partial<PlanView> = {}): string => planPage(planView(over), newNonce());

  it('the preview comes with the before and after, escaped, and the description is shown in full with its line breaks kept', () => {
    const html = plan();
    expect(html).toContain('data-section="tools"');
    // The confirm page's own heading is "After this change"; the box under it keeps "What Claude will see" (wording pass: the two
    // headings used to be the same words one under the other).
    expect(html).toContain('<h2>After this change</h2>');
    expect(html).toContain('<h3>What Claude will see</h3>');
    expect(html).toContain('id="plan-preview-note">Preset send_to_accountant: This is how the preset will be listed.</p>');
    expect(html).toContain('id="plan-preview"');
    expectEscaped(html);
    expectOwnerForms(html);
    // The passkey approves exactly this text: all of it, in a cell that keeps its line breaks.
    expect(html).toContain(`<span class="after">Line one\n${XSS_ESCAPED}\nLine three</span>`);
    // The preview sits between the lines and the confirm form.
    expect(html.indexOf('id="plan-lines"')).toBeLessThan(html.indexOf('id="plan-preview"'));
    expect(html.indexOf('id="plan-preview"')).toBeLessThan(html.indexOf('id="confirm-change"'));
  });

  it('a removal has a note and no preview; any other change has no preview section at all', () => {
    const removal = plan({ preview: { heading: 'Preset x', note: 'The preset is removed.', after: null } });
    expect(removal).toContain('The preset is removed.');
    expect(removal).not.toContain('id="plan-preview"');
    expect(plan({ preview: null })).not.toContain('What Claude will see');
    const absent = planView();
    delete absent.preview;
    expect(planPage(absent, newNonce())).not.toContain('What Claude will see');
  });
});
