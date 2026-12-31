// Web tools (GET /owner/web-tools) and the web tool editor (GET /owner/web-tool?new=1 or ?id=<tool>): the web addresses the
// owner lets Claude call. A web tool is one fixed address with {placeholders} Claude fills in, a key Claude never sees, and
// limits. The editor needs no script: when the address or the body holds a placeholder without a row, the review answers
// with the same editor and a row for it. The test box runs the SAVED tool only.
//
// Every change goes through the confirm page first (settingsForm, settingsButton); these pages never decide whether a change
// needs the passkey (the settings classifier does, and the confirm page shows its verdict). Pure functions of their view
// models; EVERY value is escaped, and what the owner typed or a service answered is untrusted wherever it appears. A stored
// key is in no view, and the key field is never filled in.
import {
  badge, checkField, esc, fmtInt, hiddenFields, ownerShell, selectField, settingsButton, settingsForm, table, textField, textareaField,
  tokenKeyBanner,
} from './layout';
import type {
  ToolPreviewView, WebArgRowView, WebKeyState, WebPlanPreview, WebTestView, WebToolEditView, WebToolFormView, WebToolRowView, WebToolsPageView,
} from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const WEB_TOOLS_LEAD = 'A web tool lets Claude call one web address that you choose, for example to look up the weather or to add an item to a list in another service. You decide the address, what Claude may fill in, how often it can be used and which key is sent. Claude never sees the key, and it cannot change the address.';
export const WEB_TOOLS_UNAVAILABLE_TEXT = 'The web tools could not be read just now. Reload the page to try again.';
export const WEB_TOOLS_OFF_TEXT = 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off), so there are no web tools for Claude and nothing can be changed here. Your web tools stay stored and come back when panel settings are switched on.';
export const WEB_TOOLS_FAIL_CLOSED_TEXT = 'The stored web tool settings cannot be read by this version of Pyramid, so Claude sees no web tools. To bring them back, open the Changes page and undo the last change to the web tools; undoing asks for your passkey.';
export const NO_WEB_TOOLS_TEXT = 'You have no web tools yet.';
export const WEB_NEW_CONVERSATION_TEXT = 'Start a new Claude conversation to see a new or changed web tool. Switching a tool off takes effect at once.';
export const WEB_DROPPED_TEXT = 'These stored web tools no longer work with this version and are switched off, so Claude does not see them:';

/** The warning for arguments Claude may fill with free text. `host`: the service, or 'that service' while unknown. */
export function freeTextWarning(keys: readonly string[], host: string): string {
  return `Claude can type free text into ${keys.join(', ')}. Whatever Claude puts there leaves Pyramid and goes to ${host}, and that could include something from your mail, calendar or contacts.`;
}
/** The warning for a tool that changes things at the other service. */
export function changeToolWarning(host: string): string {
  return `This tool can change things at ${host}. Once it is saved and switched on, Claude can run it without asking you first, as often as its limits allow, with any values you let it fill in.`;
}

export const WEB_ADDRESS_HINT = 'Starts with https://. Put {a_name} where Claude should fill something in: a whole part of the path, or a whole value after the question mark, for example https://api.example.com/v1/places/{city}?units=metric. Do not put a key in the address or in a fixed header: it would be stored readable and shown on pages. A key goes in the key field below.';
export const WEB_BODY_HINT = 'Optional, for POST, PUT and PATCH: JSON. A placeholder is a whole text value, for example {"title": "{title}"}; a number or yes/no placeholder is written the same way and sent as a number or yes/no.';
export const WEB_ARGS_HINT = 'One row for each {placeholder} in the address, the headers or the body. A row appears when you press the review button with a new placeholder.';
export const WEB_HEADERS_HINT = 'Optional fixed headers, such as Accept = application/json. Do not put a key here: use the key field below. A value may be a whole {placeholder}.';
export const WEB_KEY_HINT = 'The key is stored encrypted, is sent only to the address above, and is never shown again.';
export const WEB_KEY_STORED_TEXT = 'A key is stored. Leave the field empty to keep it, or type a new one to replace it. If you change the service (the host name) or the tool is new, type the key again.';
export const WEB_KEY_MISSING_TEXT = 'No key is stored for this tool, so Claude’s calls are refused until you save one.';
export const WEB_TEST_LEAD = 'This runs the tool as it is saved now, not what is typed in the form below, and also while it is switched off. It counts against the tool’s limits and appears in Activity.';
export const WEB_REFUSED_TEXT = 'What you typed is still in the form below. Fix what is marked, then review the change again. A key has to be typed again.';

const KEY_STATE_TEXT: Readonly<Record<WebKeyState, string>> = Object.freeze({
  none: 'sends no key', stored: 'stored', missing: 'missing', unavailable: 'unavailable',
});

// ---------------------------------------------------------------------------------------------
// Small pieces

const editorHref = (id: string): string => `/owner/web-tool?id=${esc(encodeURIComponent(id))}`;
const NEW_HREF = '/owner/web-tool?new=1';

function problemsBox(problems: readonly string[]): string {
  return problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>\n`;
}

function statusBanners(v: { failClosed: boolean; settingsOff: boolean }): string {
  return `${v.settingsOff ? `<p class="warn" id="web-off">${esc(WEB_TOOLS_OFF_TEXT)}</p>\n` : ''}${v.failClosed ? `<p class="danger" id="web-fail-closed">${esc(WEB_TOOLS_FAIL_CLOSED_TEXT)}</p>\n` : ''}`;
}

const ofLimit = (used: number | null, limit: number | null): string =>
  `${used === null ? 'unknown' : fmtInt(used)} ${limit === null ? '(no daily limit)' : `of ${fmtInt(limit)}`}`;

// ---------------------------------------------------------------------------------------------
// The list

function toolRow(v: WebToolsPageView, t: WebToolRowView): string[] {
  const canEdit = !v.settingsOff && !v.failClosed;
  const actions = canEdit ? [
    `<a href="${editorHref(t.id)}">Open</a>`,
    t.enabled ? settingsButton(v, 'web-switch', { id: t.id, on: '0' }, 'Switch off') : settingsButton(v, 'web-switch', { id: t.id, on: '1' }, 'Switch on'),
    settingsButton(v, 'web-remove', { id: t.id }, 'Remove'),
  ].join(' ') : `<a href="${editorHref(t.id)}">Open</a>`;
  return [
    `<code data-web-tool="${esc(t.id)}">${esc(t.name)}</code><br><span class="muted">${t.effect === 'change' ? 'Can change things' : 'Reads'}</span>`,
    `<span class="mono">${esc(t.host)}</span>`,
    t.enabled ? badge('ok', 'On') : badge('off', 'Off'),
    `<span class="num" data-used>${esc(ofLimit(t.used, t.limit))}</span>`,
    t.key === 'missing' ? badge('attention', 'Key missing') : `<span data-key="${esc(t.key)}">${esc(KEY_STATE_TEXT[t.key])}</span>`,
    actions,
  ];
}

export function webToolsPage(v: WebToolsPageView, nonce: string): string {
  const canEdit = !v.settingsOff && !v.failClosed && v.tools !== null;
  let list: string;
  if (v.tools === null) list = `<p class="warn" id="web-unavailable">${esc(WEB_TOOLS_UNAVAILABLE_TEXT)}</p>`;
  else if (v.tools.length === 0) list = v.settingsOff || v.failClosed ? '' : `<div class="empty" id="web-empty">${esc(NO_WEB_TOOLS_TEXT)}</div>`;
  else list = table(['Tool', 'Service', 'State', 'Calls today (UTC)', 'Key', ''], v.tools.map((t) => toolRow(v, t)), { id: 'web-tools' });
  const dropped = v.dropped.length === 0 ? '' : `<div class="warn" id="web-dropped"><p>${esc(WEB_DROPPED_TEXT)}</p><ul>${v.dropped.map((d) => `<li data-dropped-web="${esc(d.id)}"><code>${esc(d.name)}</code>${canEdit ? ` ${settingsButton(v, 'web-remove', { id: d.id }, 'Remove')}` : ''}</li>`).join('')}</ul></div>\n`;
  const add = canEdit ? `<p><a class="button" id="web-new" href="${NEW_HREF}">New web tool</a></p>` : '';
  const total = canEdit ? `<h2>All web tools together</h2>
<p id="web-total">Calls today: <span class="num">${esc(ofLimit(v.totalUsed, v.totalLimit))}</span></p>
${settingsForm(v, 'web-daily', {}, textField('dailyCalls', 'Most calls a day, all web tools together (empty: no limit)', v.totalLimit === null ? '' : String(v.totalLimit), { maxlength: 6 }), 'Review the limit', { id: 'web-daily-form' })}` : '';
  const body = `${tokenKeyBanner(v.tokenKeyMissing)}${problemsBox(v.problems)}${statusBanners(v)}${dropped}<p class="panel" id="web-new-conversation">${esc(WEB_NEW_CONVERSATION_TEXT)}</p>
${add}
${list}
${total}`;
  return ownerShell('web-tools', 'Web tools', WEB_TOOLS_LEAD, v, nonce, body);
}

// ---------------------------------------------------------------------------------------------
// What Claude reads, and what is sent (shared with the confirm page)

/** What Claude sees of a web tool: name, title, the description with the fixed sentences, and the input schema. */
export function webClaudeBlock(p: ToolPreviewView, id = 'web-claude'): string {
  let schema: string;
  try {
    schema = JSON.stringify(p.inputSchema, null, 2) ?? 'null';
  } catch {
    schema = '?';
  }
  return `<div class="preview-box" id="${esc(id)}">
<h3>What Claude will read</h3>
<dl>
<dt>Name</dt><dd><code data-preview="name">${esc(p.name)}</code></dd>
<dt>Title</dt><dd data-preview="title">${esc(p.title)}</dd>
</dl>
<h4>Description</h4>
<pre class="preview" data-preview="description">${esc(p.description)}</pre>
<details open><summary>The fields Claude fills in (technical form)</summary>
<pre class="preview" data-preview="schema">${esc(schema)}</pre>
</details>
</div>`;
}

/** The confirm page's part for a web tool change: where the request goes, as a template, and what Claude will read. */
export function webPlanSection(p: WebPlanPreview | null | undefined): string {
  if (p === undefined || p === null) return '';
  const r = p.request;
  const request = r === null ? '' : `<div class="preview-box" id="web-request">
<h3>What will be sent, and where</h3>
<p class="big">To <strong class="mono" data-web="host">${esc(r.host)}</strong></p>
<pre class="preview" data-web="address">${esc(`${r.method} ${r.address}`)}</pre>
<dl>
<dt>Fixed headers</dt><dd data-web="headers">${r.headers.length === 0 ? 'none' : r.headers.map((h) => `<code>${esc(h)}</code>`).join('<br>')}</dd>
<dt>Key</dt><dd data-web="auth">${esc(r.auth)}${r.keyNote === '' ? '' : ` ${esc(r.keyNote)}`}</dd>
<dt>Limits</dt><dd data-web="limits">${esc(r.limits)}</dd>
<dt>Switched</dt><dd data-web="enabled">${r.enabled ? 'on' : 'off'}</dd>
</dl>
${r.body === null ? '' : `<h4>Body</h4>\n<pre class="preview" data-web="body">${esc(r.body)}</pre>`}
</div>`;
  return `<h2>After this change</h2>
<p id="plan-web-note">${esc(p.heading)}: ${esc(p.note)}</p>
${request}
${p.claude === null ? '' : webClaudeBlock(p.claude)}
`;
}

// ---------------------------------------------------------------------------------------------
// The editor

function fieldErrors(v: WebToolEditView, field: string): string {
  const list = Object.prototype.hasOwnProperty.call(v.errors, field) ? v.errors[field] ?? [] : [];
  return list.map((e) => `<p class="warn" data-error="${esc(field)}">${esc(e)}</p>`).join('');
}

const METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => ({ value: m, text: m }));
const EFFECT_OPTIONS = [
  { value: '', text: 'The usual for the method (GET reads, everything else changes)' },
  { value: 'read', text: 'Only reads (nothing changes at the service)' },
  { value: 'change', text: 'Changes things at the service' },
];
const TYPE_OPTIONS = [
  { value: 'text', text: 'Free text' }, { value: 'choice', text: 'One of a list you give' }, { value: 'integer', text: 'A whole number' },
  { value: 'number', text: 'A number' }, { value: 'boolean', text: 'Yes or no' },
];
const FORMAT_OPTIONS = [
  { value: 'any', text: 'Any text' }, { value: 'word', text: 'One word (letters, digits, - and _)' },
  { value: 'digits', text: 'Digits only' }, { value: 'date', text: 'A date (2026-01-31)' },
];
const AUTH_OPTIONS = [
  { value: 'none', text: 'No key' }, { value: 'bearer', text: 'As a bearer token (Authorization: Bearer …)' },
  { value: 'basic', text: 'As a password (basic sign-in with a username)' }, { value: 'header', text: 'In a header you name' },
  { value: 'query', text: 'In the address, as a value you name' },
];

function argRow(v: WebToolEditView, a: WebArgRowView): string {
  const n = (part: string): string => `arg.${a.key}.${part}`;
  const required = a.requiredFixed
    ? `<p class="hint">Part of the path, so Claude always has to fill it in.</p><input type="hidden" name="${esc(n('required'))}" value="1">`
    : checkField(n('required'), 'Claude always has to fill this in', a.required);
  return `<fieldset class="arg" data-web-arg="${esc(a.key)}">
<legend><span class="name">{${esc(a.key)}}</span></legend>
${fieldErrors(v, `arg.${a.key}`)}
${selectField(n('type'), 'What Claude may put here', TYPE_OPTIONS, a.type)}
${textField(n('description'), 'What it means (Claude reads this)', a.description, { maxlength: 200, required: true })}
${required}
<p class="hint">Fill in only what belongs to the kind chosen above.</p>
${textField(n('maxLength'), 'Free text: most characters (empty: 200; at most 2,000)', a.maxLength, { maxlength: 5 })}
${selectField(n('format'), 'Free text: allowed form', FORMAT_OPTIONS, a.format)}
${textareaField(n('choices'), 'List: the values Claude may choose, one per line', a.choices, { rows: 3 })}
${textField(n('min'), 'Number: smallest', a.min, { maxlength: 20 })}
${textField(n('max'), 'Number: largest', a.max, { maxlength: 20 })}
</fieldset>`;
}

/** Header rows: the stored or typed ones, then two empty ones, at most 8. */
function headerRows(v: WebToolEditView, f: WebToolFormView): string {
  const rows = [...f.headers];
  const count = Math.min(8, rows.length + 2);
  let out = '';
  for (let i = 0; i < count; i++) {
    const h = rows[i] ?? { name: '', value: '' };
    out += `<div class="actions">${textField(`h.${i}.name`, `Header ${i + 1} name`, h.name, { maxlength: 64 })}${textField(`h.${i}.value`, `Header ${i + 1} value`, h.value, { maxlength: 512 })}</div>`;
  }
  return `<h3>Headers</h3><p class="muted">${esc(WEB_HEADERS_HINT)}</p>\n${fieldErrors(v, 'headers')}${out}`;
}

function keyNote(v: WebToolEditView): string {
  if (v.key === 'stored') return `<p class="muted" id="web-key-state" data-key="stored">${esc(WEB_KEY_STORED_TEXT)}</p>`;
  if (v.key === 'missing') return `<p class="warn" id="web-key-state" data-key="missing">${esc(WEB_KEY_MISSING_TEXT)}</p>`;
  return '';
}

/** The names of the free-text arguments of the form (the ones the free-text warning is about). */
export function freeTextKeys(args: readonly Pick<WebArgRowView, 'key' | 'type' | 'format'>[]): string[] {
  return args.filter((a) => a.type === 'text' && (a.format === 'any' || a.format === '')).map((a) => a.key);
}

function hostOf(url: string): string {
  const m = /^https:\/\/([A-Za-z0-9.-]{1,253})(?:[/?]|$)/.exec(url);
  return m === null ? 'that service' : (m[1] as string);
}

function formWarnings(f: WebToolFormView): string {
  const host = hostOf(f.url);
  const free = freeTextKeys(f.args);
  const changes = f.effect === 'change' || (f.effect === '' && f.method !== 'GET') || f.method === 'PUT' || f.method === 'PATCH' || f.method === 'DELETE';
  return `${free.length === 0 ? '' : `<p class="warn" id="web-warn-text">${esc(freeTextWarning(free, host))}</p>\n`}${changes && !f.isNew ? `<p class="warn" id="web-warn-change">${esc(changeToolWarning(host))}</p>\n` : ''}`;
}

function editorForm(v: WebToolEditView, f: WebToolFormView): string {
  const inner = `${fieldErrors(v, 'name')}${textField('name', 'Name (what Claude calls the tool)', f.name, { maxlength: 41, required: true, placeholder: 'weather_today', hint: '3 to 41 characters: lowercase letters, digits and underscores, starting with a letter.' })}
${fieldErrors(v, 'description')}${textareaField('description', 'What Claude reads about this tool', f.description, { rows: 5, maxlength: 1500, required: true, hint: 'Say what the tool is for and when to use it. Pyramid adds fixed sentences naming the service.' })}
<h3>The request</h3>
${fieldErrors(v, 'method')}${selectField('method', 'Method', METHOD_OPTIONS, f.method)}
${fieldErrors(v, 'effect')}${selectField('effect', 'What the call does', EFFECT_OPTIONS, f.effect, 'PUT, PATCH and DELETE always count as changing things.')}
${fieldErrors(v, 'url')}${textField('url', 'Address', f.url, { maxlength: 2000, required: true, placeholder: 'https://api.example.com/v1/places/{city}', hint: WEB_ADDRESS_HINT })}
${fieldErrors(v, 'body')}${textareaField('body', 'Body (optional)', f.body, { rows: 5, maxlength: 8192, hint: WEB_BODY_HINT })}
${headerRows(v, f)}
<h3>What Claude may fill in</h3>
<p class="muted">${esc(WEB_ARGS_HINT)}</p>
${fieldErrors(v, 'args')}${f.args.length === 0 ? '<p class="muted" id="web-no-args">No placeholders yet.</p>' : f.args.map((a) => argRow(v, a)).join('\n')}
<h3>The key</h3>
${keyNote(v)}
${fieldErrors(v, 'auth')}${selectField('auth', 'How the key is sent', AUTH_OPTIONS, f.authKind)}
${textField('authUsername', 'Username (basic sign-in only)', f.authUsername, { maxlength: 128 })}
${textField('authHeader', 'Header name (“in a header” only)', f.authHeader, { maxlength: 64, placeholder: 'X-Api-Key' })}
${textField('authQuery', 'Name in the address (“in the address” only)', f.authQuery, { maxlength: 64, placeholder: 'api_key' })}
${fieldErrors(v, 'secret')}${textField('secret', 'Key', '', { type: 'password', maxlength: 2048, hint: WEB_KEY_HINT })}
<h3>Limits</h3>
${fieldErrors(v, 'dailyLimit')}${textField('dailyLimit', 'Most calls a day (empty: no limit)', f.dailyLimit, { maxlength: 6 })}
${fieldErrors(v, 'perMinute')}${textField('perMinute', 'Most calls a minute (1 to 60)', f.perMinute, { maxlength: 3 })}
${fieldErrors(v, 'maxChars')}${textField('maxChars', 'Most characters of an answer given to Claude (2,000 to 64,000)', f.maxChars, { maxlength: 6 })}
${checkField('enabled', 'Switched on: Claude can use it', f.enabled)}`;
  return settingsForm(v, 'web-put', { id: f.id, create: f.isNew ? '1' : '0' }, inner,
    f.isNew ? 'Review the new web tool' : 'Review the change', { id: 'web-form' });
}

// ---------------------------------------------------------------------------------------------
// The test box

function testInput(a: WebTestView['args'][number]): string {
  const name = `test.${a.key}`;
  const label = `${a.key}${a.required ? '' : ' (optional)'}`;
  if (a.type === 'boolean') {
    return selectField(name, label, [{ value: '', text: '(leave out)' }, { value: 'true', text: 'yes' }, { value: 'false', text: 'no' }], a.value, a.description);
  }
  if (a.type === 'choice') {
    return selectField(name, label, [{ value: '', text: '(leave out)' }, ...a.choices.map((c) => ({ value: c, text: c }))], a.value, a.description);
  }
  return textField(name, label, a.value, { maxlength: 2000, hint: a.description });
}

function testSection(v: WebToolEditView, t: WebTestView): string {
  const reasons = t.reasons.length === 0 ? ''
    : `<div class="warn" id="web-test-refused"><ul>${t.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`;
  const r = t.result;
  const result = r === null ? '' : `<div class="preview-box" id="web-test-result" data-outcome="${esc(r.outcome)}">
<h3>Result of the test</h3>
<p><strong>${esc(r.headline)}</strong></p>
<p class="muted">${r.status === null ? '' : `Status ${esc(String(r.status))} · `}${esc(fmtInt(r.ms))} ms</p>
${r.answer === '' ? '' : `<h4>The answer, as Claude would get it</h4>\n<pre class="preview" data-test="answer">${esc(r.answer)}</pre>`}
</div>`;
  const really = t.effect === 'change'
    ? checkField('really', `Really run it: this can change things at ${t.host}`, false) : '';
  return `<h2 id="test">Test the saved tool</h2>
<p class="muted">${esc(WEB_TEST_LEAD)}</p>
${reasons}${result}
<form class="settings" id="web-test-form" method="post" action="/owner/web-tools/test">${hiddenFields(v, { id: t.id })}${t.args.map(testInput).join('\n')}
${really}<button type="submit">Run the saved tool</button></form>`;
}

export function webToolEditPage(v: WebToolEditView, nonce: string): string {
  const back = '<p><a href="/owner/web-tools">Back to the web tools</a></p>';
  const head = `${tokenKeyBanner(v.tokenKeyMissing)}${problemsBox(v.problems)}${statusBanners(v)}`;
  const f = v.form;
  if (f === null) {
    return ownerShell('web-tools', 'Web tool', '', v, nonce,
      `${head}<p class="warn" id="web-tool-unavailable">That web tool could not be read, or it does not exist (any more). Reload the page, or go back to the Web tools page.</p>\n${back}`);
  }
  const canEdit = !v.settingsOff && !v.failClosed;
  const refused = !v.refused ? '' : `<div class="warn" id="edit-refused"><p><strong>Nothing was saved.</strong> ${esc(WEB_REFUSED_TEXT)}</p>${v.reasons.length === 0 ? '' : `<ul>${v.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>`}</div>\n`;
  const saved = v.test;
  const manage = f.isNew || !canEdit || saved === null ? '' : `<div class="panel" id="web-summary" data-web-tool="${esc(f.id)}">
<p>${saved.enabled ? badge('ok', 'On') : badge('off', 'Off')} <span class="mono">${esc(saved.host)}</span></p>
<div class="actions">${saved.enabled ? settingsButton(v, 'web-switch', { id: f.id, on: '0' }, 'Switch off') : settingsButton(v, 'web-switch', { id: f.id, on: '1' }, 'Switch on')} ${settingsButton(v, 'web-remove', { id: f.id }, 'Remove')}</div>
<p class="muted">Switching off and removing only restrict, so no passkey is asked.</p></div>\n`;
  const test = saved === null || !canEdit ? '' : testSection(v, saved);
  const form = canEdit ? editorForm(v, f) : '';
  const title = f.isNew ? 'New web tool' : saved?.name ?? f.name;
  const lead = f.isNew ? WEB_TOOLS_LEAD : 'Change this web tool. Each change is shown to you before it is saved.';
  return ownerShell('web-tools', title, lead, v, nonce, `${head}${refused}${manage}${formWarnings(f)}${test}
${f.isNew || !canEdit ? '' : '<h2>Change it</h2>'}
${form}
${back}`);
}
