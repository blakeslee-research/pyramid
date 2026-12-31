// Tools (GET /owner/tools), the tool editor (GET /owner/tool?base=<built-in>) and the preset editor (GET /owner/preset?new=1
// or ?name=<preset>): what Claude sees as its tools, and how the owner changes it. Per built-in tool: rename it, re-describe
// it, hide or show it, or restore its built-in name and description. Presets: a built-in with some arguments fixed (or taken
// away) under a name and description of the owner's, such as "send to my accountant". The preset form is built from the
// built-in's own arguments; the preview shows exactly what Claude will read (name, title, description with the fixed sentences
// the code appends, input schema) and whether Claude can use the tool now.
//
// Every change goes through the confirm page first (settingsForm); this page never decides whether a change needs the
// passkey (the settings classifier does, and the confirm page shows its verdict). Pure functions of their view models; EVERY
// value is escaped, and the owner-typed ones (names, descriptions, fixed values) are untrusted wherever they appear: in
// markup, in attributes, in form values and inside <pre>.
import {
  badge, esc, ownerShell, settingsButton, settingsForm, textField, textareaField, type FormTokens,
} from './layout';
import type {
  PresetEditView, PresetFormView, ToolArgView, ToolCategoryName, ToolEditView, ToolPreviewView, ToolPresetView, ToolRowView, ToolsPageView,
  ToolUsableView,
} from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const TOOLS_UNAVAILABLE_TEXT = 'The tools could not be read just now. Reload the page to try again.';
export const TOOLS_OFF_TEXT = 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off): tools cannot be changed here. While they are off, every tool you hid is visible again under its built-in name, and your presets are stored but ignored. Your hidden tools, names, descriptions and presets apply again when panel settings are switched back on.';
export const DROPPED_PRESETS_TEXT = 'These presets no longer work with this version and are switched off, so Claude does not see them. This can happen when the built-in tool a preset is based on has changed, or when its name or text is no longer accepted:';
/** Under the list of switched-off presets, only where Remove is offered. */
export const DROPPED_REMOVE_TEXT = 'Remove deletes the stored preset; nothing else changes. You can make a new preset afterwards.';
export const DROPPED_BUILTIN_TEXT = 'The name or description you gave it is no longer accepted, so Claude sees the built-in text. To use your own again, write a new one.';
export const REFUSED_EDIT_TEXT = 'What you typed is still in the form below. Fix what is listed here, then review the change again.';
export const TOOLS_FAIL_CLOSED_TEXT = 'The stored tool settings cannot be read by this version of Pyramid, so for safety every built-in tool and preset is hidden from Claude. Web tools, if you have any, are still listed. To bring the hidden tools back, open the Changes page and undo the last change to the tools; undoing asks for your passkey.';
export const NEW_CONVERSATION_TEXT = 'Start a new Claude conversation to see tool changes.';
export const NEW_CONVERSATION_DETAIL = 'A hidden tool stops working at once. Names, descriptions and new presets are read when a conversation starts, so a conversation that is already open keeps the old ones.';
export const PRESETS_KEEP_WORKING_TEXT = 'Presets keep working when you hide this tool.';
export const RENAME_STOPS_TEXT = 'A renamed tool’s old name stops working at once. Claude needs a new conversation to learn the new name.';
export const FIXED_NOT_SHOWN_TEXT = 'Claude is not told the fixed values up front, but it will see them in results (for example who a message was sent to, or which account answered), so a fixed value is not a secret. Write them here if Claude should know them beforehand.';
export const SEND_ALLOWLIST_TEXT = 'A fixed recipient still has to be on the send allowlist (Policy page), or the message is saved as a draft for you to send yourself.';
export const ACCOUNTS_LIST_HIDE_TEXT = 'Claude’s instructions mention accounts_list, so hiding it can confuse Claude.';
export const DESCRIPTION_RULES_TEXT = 'Plain text of up to 1,500 characters on at most 30 lines, with no hidden or control characters and no word that mixes two alphabets. The word “untrusted” and certain bracket characters are not accepted either, because Pyramid uses them to mark other people’s text for Claude.';
/** Beside the description box: what Pyramid appends to whatever the owner writes. */
export const DESCRIPTION_ADDED_TEXT = 'Pyramid adds fixed sentences about the tool’s rules after your text; they cannot be removed.';
export const NAME_RULES_TEXT = 'Use 3 to 41 characters: lowercase letters, digits and underscores, starting with a letter. A name another tool or preset already has, or one Pyramid reserves (such as constructor), is refused.';
export const PRESET_RULES_TEXT = 'Every rule of the built-in tool still applies to a preset: switches, the send allowlist, draft-only and the daily limits.';
export const ARGUMENT_RULES_TEXT = 'For each argument choose who decides it: Claude, or you. An argument you fix is hidden from Claude and always has your value. Where the tool allows it, you can also take an argument away so Claude cannot set it at all.';

const CATEGORY_TITLE: Readonly<Record<ToolCategoryName, string>> = Object.freeze({
  core: 'Basics', mail: 'Mail', calendar: 'Calendar', contacts: 'Contacts',
});
const CATEGORY_ORDER: readonly ToolCategoryName[] = ['core', 'mail', 'calendar', 'contacts'];

// ---------------------------------------------------------------------------------------------
// Small pieces

/** A line of text cut to `max` characters at a code-point boundary, with an ellipsis when it was cut (display only). */
function cut(s: string, max: number): string {
  const chars = Array.from(s);
  return chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : s;
}

/** The first line of a description, cut for a list (the editor shows all of it). */
export function firstLine(description: string, max = 180): string {
  const nl = description.indexOf('\n');
  const line = nl < 0 ? description : description.slice(0, nl);
  return cut(line, max) + (nl >= 0 && line.length <= max ? ' …' : '');
}

/** "yes" or "no: reason", for "Claude can use it now". */
export function usableText(u: ToolUsableView): string {
  return u.ok ? 'yes' : `no: ${u.reason}`;
}

function stateBadge(row: ToolRowView): string {
  if (row.hidden) return badge('off', 'Hidden');
  return row.usable.ok ? badge('ok', 'Shown') : badge('attention', 'Not available now');
}

/** A JSON value as indented text; a value that cannot be written as JSON reads as its string form. */
function jsonText(v: unknown): string {
  try {
    return JSON.stringify(v, null, 2) ?? 'null';
  } catch {
    return String(v);
  }
}

function problemsBox(problems: readonly string[]): string {
  return problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>\n`;
}

function statusBanners(v: { failClosed: boolean; settingsOff: boolean }): string {
  return `${v.settingsOff ? `<p class="warn" id="tools-off">${esc(TOOLS_OFF_TEXT)}</p>\n` : ''}${v.failClosed ? `<p class="danger" id="tools-fail-closed">${esc(TOOLS_FAIL_CLOSED_TEXT)}</p>\n` : ''}`;
}

const NEW_CONVERSATION = `<p class="panel" id="tools-new-conversation"><strong>${esc(NEW_CONVERSATION_TEXT)}</strong> ${esc(NEW_CONVERSATION_DETAIL)}</p>`;

const presetHref = (name: string): string => `/owner/preset?name=${esc(encodeURIComponent(name))}`;
const newPresetHref = (base: string, guide = false): string => `/owner/preset?new=1&amp;base=${esc(encodeURIComponent(base))}${guide ? '&amp;guide=send-only-to' : ''}`;
const toolHref = (base: string): string => `/owner/tool?base=${esc(encodeURIComponent(base))}`;

// ---------------------------------------------------------------------------------------------
// The preview: exactly what Claude will read

/**
 * What Claude sees for one tool: its name, title, the description with the fixed sentences the code appends, and the input
 * schema, each in a box that shows the text as it is (escaped; `</pre>` or a script in any of it stays text), and whether
 * Claude can use the tool now. `id` is the element id of the block.
 */
export function previewBlock(p: ToolPreviewView, id = 'preview'): string {
  const usable = !p.listed
    ? '<span id="preview-usable" data-usable="hidden">Claude does not see this tool: it is hidden.</span>'
    : `<span id="preview-usable" data-usable="${p.usable.ok ? 'yes' : 'no'}">${esc(usableText(p.usable))}</span>`;
  return `<div class="preview-box" id="${esc(id)}">
<h3>What Claude will see</h3>
<dl>
<dt>Name</dt><dd><code data-preview="name">${esc(p.name)}</code></dd>
<dt>Title</dt><dd data-preview="title">${esc(p.title)}</dd>
<dt>Claude can use it now</dt><dd>${usable}</dd>
</dl>
<h4>Description</h4>
<pre class="preview" data-preview="description">${esc(p.description)}</pre>
<details open><summary>The fields Claude fills in (technical form)</summary>
<pre class="preview" data-preview="schema">${esc(jsonText(p.inputSchema))}</pre>
</details>
</div>`;
}

// ---------------------------------------------------------------------------------------------
// The Tools page

function fixedLine(p: ToolPresetView): string {
  const fixed = p.fixed.map((f) => `<code>${esc(f.key)}</code> = <span class="mono">${esc(cut(f.value, 80))}</span>`);
  const blocked = p.blocked.map((k) => `<code>${esc(k)}</code> taken away`);
  const all = [...fixed, ...blocked];
  return all.length === 0 ? '' : `<div class="muted">${all.join(' · ')}</div>`;
}

function presetItem(t: FormTokens, p: ToolPresetView, canEdit: boolean): string {
  const state = p.usable.ok ? '' : ` ${badge('attention', 'Not available now')} <span class="muted">${esc(p.usable.reason)}</span>`;
  const actions = canEdit
    ? ` <a href="${presetHref(p.name)}">Change</a> ${settingsButton(t, 'preset-remove', { name: p.name }, 'Remove')}` : '';
  return `<div data-preset="${esc(p.name)}"><code>${esc(p.name)}</code>${state}${actions}
<div class="desc">${esc(firstLine(p.description))}</div>
${fixedLine(p)}</div>`;
}

function toolCard(v: ToolsPageView, row: ToolRowView): string {
  const canEdit = !v.settingsOff && !v.failClosed;
  const sub = `Built-in: <code>${esc(row.base)}</code>${row.renamed ? ' <span class="muted">(renamed by you)</span>' : ''} · ${esc(row.title)}`;
  const reason = !row.hidden && !row.usable.ok ? `<p class="muted" data-reason="unavailable">${esc(row.usable.reason)}</p>` : row.hidden && !row.usable.ok
    ? `<p class="muted" data-reason="unavailable">It would not work now either: ${esc(row.usable.reason)}</p>` : '';
  const hide = !canEdit ? '' : row.hidden
    ? settingsButton(v, 'tool-show', { builtin: row.base }, 'Show it again')
    : settingsButton(v, 'tool-hide', { builtin: row.base }, 'Hide this tool');
  const warn = row.base === 'accounts_list' && !row.hidden ? `<p class="muted" data-note="accounts-list">${esc(ACCOUNTS_LIST_HIDE_TEXT)}</p>` : '';
  const change = canEdit ? `<a class="button" href="${toolHref(row.base)}">Change name or description</a>` : '';
  const presets = row.canPreset ? `<div class="presets" id="presets-${esc(row.base)}">
<strong>Presets</strong>${row.presets.length === 0 ? ' <span class="muted">none yet</span>' : ''}
${row.presets.map((p) => presetItem(v, p, canEdit)).join('\n')}
<p class="muted">${esc(PRESETS_KEEP_WORKING_TEXT)}</p>
${canEdit ? `<a href="${newPresetHref(row.base)}">Add a preset</a>` : ''}
</div>` : '';
  return `<article class="card tool" data-tool="${esc(row.base)}" id="tool-${esc(row.base)}" data-state="${row.hidden ? 'hidden' : row.usable.ok ? 'shown' : 'unavailable'}">
<div class="head"><div><h3><code data-name>${esc(row.name)}</code></h3><div class="sub">${sub}</div></div>${stateBadge(row)}</div>
<p class="desc" data-description>${esc(firstLine(row.description))}${row.redescribed ? ' <span class="muted">(your description)</span>' : ''}</p>
${reason}${warn}
<div class="actions">${change} ${hide}</div>
${presets}
</article>`;
}

/** The "Let Claude send only to certain people" block, with the button that opens the guided preset form. */
function sendGuide(v: ToolsPageView, send: ToolRowView | undefined): string {
  const canStart = send !== undefined && send.canPreset && !v.settingsOff && !v.failClosed;
  const sendName = send === undefined ? 'mail_send' : send.name;
  return `<section class="panel steps-box" id="guide-send-only">
<h2>Let Claude send only to certain people</h2>
<p>Claude can email anyone on your send allowlist. To limit it to one person or a few, give Claude a send tool of its own with the recipient fixed, and hide the general one. Three steps:</p>
<ol class="steps">
<li><strong>Make a tool of your own</strong> (a preset) from <code>${esc(sendName)}</code> with the recipient fixed (for example your accountant). Claude cannot change the recipient and cannot add cc or bcc.</li>
<li><strong>Hide the built-in send tool</strong>, so Claude can send only through yours. Once you have saved your tool, this page offers it as one click.</li>
<li><strong>Put the address on the send allowlist</strong> (<a href="/owner/policy">Policy</a> page). Until you do, your tool only saves drafts for you to send yourself.</li>
</ol>
${canStart ? `<p><a class="button" id="guide-send-button" href="${newPresetHref('mail_send', true)}">Make a “send only to” tool</a></p>` : ''}
<p class="muted">${esc(NEW_CONVERSATION_TEXT)}</p>
</section>`;
}

/** Right after a preset was saved: offers hiding its built-in, which makes the preset the only way to do that. */
function savedOffer(v: ToolsPageView): string {
  const s = v.saved;
  if (s === null) return '';
  const offer = s.baseHidden
    ? `<p class="muted">The built-in tool <code>${esc(s.baseName)}</code> is already hidden, so Claude can use only your presets of it.</p>`
    : `<p>Claude can still use the built-in tool <code>${esc(s.baseName)}</code> itself. Hide it so Claude can only go through your preset. Hiding only restricts, so no passkey is asked.</p>
${settingsButton(v, 'tool-hide', { builtin: s.base }, 'Hide this tool')}`;
  return `<div class="panel" id="preset-saved" data-preset="${esc(s.preset)}"><p><strong>Your tool <code>${esc(s.preset)}</code> is saved.</strong> ${esc(NEW_CONVERSATION_TEXT)}</p>
${offer}
<p class="muted">${esc(PRESET_RULES_TEXT)}</p></div>
`;
}

/**
 * What the stored settings hold that this version switched off: each preset that no longer fits its built-in (with a Remove
 * button through the normal confirm page) and each built-in whose own name or description could not be used (with a link to
 * its editor). Nothing when there is none. Names are the owner's own text: escaped everywhere.
 */
function droppedSection(v: ToolsPageView): string {
  const d = v.dropped;
  if (d === undefined || (d.presets.length === 0 && d.builtins.length === 0)) return '';
  const canEdit = !v.settingsOff && !v.failClosed;
  const presets = d.presets.length === 0 ? '' : `<p id="dropped-presets-text">${esc(DROPPED_PRESETS_TEXT)}</p>
<ul id="dropped-presets">${d.presets.map((name) => `<li data-dropped-preset="${esc(name)}"><code>${esc(name)}</code>${canEdit ? ` ${settingsButton(v, 'preset-remove', { name }, 'Remove')}` : ''}</li>`).join('')}</ul>${canEdit ? `\n<p class="muted">${esc(DROPPED_REMOVE_TEXT)}</p>` : ''}`;
  const builtins = d.builtins.length === 0 ? '' : `<ul id="dropped-builtins">${d.builtins.map((b) => `<li data-dropped-builtin="${esc(b.base)}"><code>${esc(b.name)}</code> <span class="muted">${esc(DROPPED_BUILTIN_TEXT)}</span>${canEdit ? ` <a href="${toolHref(b.base)}">Open its editor</a>` : ''}</li>`).join('')}</ul>`;
  return `<div class="warn" id="tools-dropped">${presets}${builtins}</div>\n`;
}

/** A refused tool or preset form shown as its editor again: the reasons, and that what was typed is still in the form. */
function refusedBox(r: { readonly reasons: readonly string[] } | undefined): string {
  if (r === undefined) return '';
  return `<div class="warn" id="edit-refused"><p><strong>Nothing was changed.</strong> ${esc(REFUSED_EDIT_TEXT)}</p><ul>${r.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>\n`;
}

export function toolsPage(v: ToolsPageView, nonce: string): string {
  let list: string;
  if (v.tools === null) {
    list = `<p class="warn" id="tools-unavailable">${esc(TOOLS_UNAVAILABLE_TEXT)}</p>`;
  } else if (v.tools.length === 0) {
    list = '<div class="empty" id="tools-empty">No tools are known.</div>';
  } else {
    const rows = v.tools;
    list = `<div id="tools">${CATEGORY_ORDER.map((c) => {
      const inCat = rows.filter((r) => r.category === c);
      return inCat.length === 0 ? '' : `<h2>${esc(CATEGORY_TITLE[c])}</h2>
<div class="toollist" data-category="${esc(c)}">
${inCat.map((r) => toolCard(v, r)).join('\n')}
</div>`;
    }).join('\n')}</div>`;
  }
  const send = v.tools?.find((r) => r.base === 'mail_send');
  const body = `${problemsBox(v.problems)}${statusBanners(v)}${droppedSection(v)}${savedOffer(v)}${NEW_CONVERSATION}
${v.tools === null ? '' : sendGuide(v, send)}
<p class="muted" id="rename-note">${esc(RENAME_STOPS_TEXT)}</p>
${list}`;
  return ownerShell('tools', 'Tools',
    'What Claude can use, and what it reads about each tool. Rename a tool, change what it says about itself, hide it, or make presets: your own versions of a tool with some arguments fixed. Each change is shown to you before it is saved.',
    v, nonce, body);
}

// ---------------------------------------------------------------------------------------------
// The tool editor

function toolEditBody(v: ToolEditView, row: ToolRowView): string {
  const restore = row.renamed || row.redescribed
    ? `<h2>Back to the built-in</h2>
<p>Brings back the built-in name <code>${esc(row.base)}</code> and the built-in description. Restoring only restricts, so no passkey is asked.</p>
${settingsButton(v, 'tool-restore', { builtin: row.base }, 'Restore the built-in name and description')}` : '';
  const hide = row.hidden
    ? `<h2>Hidden</h2>
<p>Claude does not see this tool. ${row.canPreset ? esc(PRESETS_KEEP_WORKING_TEXT) : ''} Showing it again lets Claude do more, so it asks for your passkey.</p>
${settingsButton(v, 'tool-show', { builtin: row.base }, 'Show it again')}`
    : `<h2>Hide this tool</h2>
<p>Claude no longer sees it, and a call to it is refused at once. ${row.canPreset ? esc(PRESETS_KEEP_WORKING_TEXT) : ''} Hiding only restricts, so no passkey is asked.</p>
${row.base === 'accounts_list' ? `<p class="muted" data-note="accounts-list">${esc(ACCOUNTS_LIST_HIDE_TEXT)}</p>` : ''}
${settingsButton(v, 'tool-hide', { builtin: row.base }, 'Hide this tool')}`;
  const presets = row.canPreset
    ? `<h2>Presets of this tool</h2>
<div class="presets" id="presets-${esc(row.base)}">${row.presets.length === 0 ? '<p class="muted">None yet.</p>' : row.presets.map((p) => presetItem(v, p, true)).join('\n')}
<p><a href="${newPresetHref(row.base)}">Add a preset</a></p></div>` : '';
  return `${refusedBox(v.refused)}<div class="panel" id="tool-summary" data-tool="${esc(row.base)}">
<p class="sub">Built-in: <code>${esc(row.base)}</code> · ${esc(row.title)} · ${stateBadge(row)}</p>
${row.hidden || row.usable.ok ? '' : `<p class="muted">${esc(row.usable.reason)}</p>`}
</div>
${NEW_CONVERSATION}
${previewBlockOf(v.preview)}
<h2>Name</h2>
${settingsForm(v, 'tool-rename', { builtin: row.base }, textField('name', 'The name Claude sees', v.refused?.name ?? row.name, {
    maxlength: 41, required: true, hint: `${NAME_RULES_TEXT} ${RENAME_STOPS_TEXT}`,
  }), 'Review the new name', { id: 'tool-rename-form' })}
<h2>Description</h2>
<p class="muted">${esc(DESCRIPTION_RULES_TEXT)} ${esc(DESCRIPTION_ADDED_TEXT)}</p>
${settingsForm(v, 'tool-describe', { builtin: row.base }, textareaField('description', 'What Claude reads about this tool', v.refused?.description ?? row.description, {
    rows: 8, maxlength: 1500, required: true,
  }), 'Review the new description', { id: 'tool-describe-form' })}
${row.defaultDescription === '' ? '' : `<details><summary>The built-in description</summary><pre class="preview" id="default-description">${esc(row.defaultDescription)}</pre></details>`}
${hide}
${restore}
${presets}`;
}

function previewBlockOf(p: ToolPreviewView | null): string {
  return p === null ? '' : previewBlock(p);
}

export function toolEditPage(v: ToolEditView, nonce: string): string {
  const back = '<p><a href="/owner/tools">Back to the tools</a></p>';
  if (v.row === null) {
    return ownerShell('tools', 'Tool', '', v, nonce,
      `${problemsBox(v.problems)}${statusBanners(v)}<p class="warn" id="tool-unavailable">${esc(TOOLS_UNAVAILABLE_TEXT)}</p>\n${back}`);
  }
  const canEdit = !v.settingsOff && !v.failClosed;
  const inner = canEdit ? toolEditBody(v, v.row)
    : `<div class="panel" id="tool-summary" data-tool="${esc(v.row.base)}"><p class="sub">Built-in: <code>${esc(v.row.base)}</code> · ${esc(v.row.title)}</p></div>\n${previewBlockOf(v.preview)}`;
  return ownerShell('tools', v.row.name, 'Change what Claude sees of this tool. Each change is shown to you before it is saved.', v, nonce,
    `${problemsBox(v.problems)}${statusBanners(v)}${inner}\n${back}`);
}

// ---------------------------------------------------------------------------------------------
// The preset editor

/** The input for the fixed value of one argument, fitted to the argument's type. */
function valueInput(a: ToolArgView, accounts: PresetEditView['accounts']): string {
  const name = `val.${a.key}`;
  const nm = esc(name);
  const none = '<option value="">(choose)</option>';
  switch (a.kind) {
    case 'boolean':
      return `<select name="${nm}">${none}<option value="true"${a.value === 'true' ? ' selected' : ''}>yes</option><option value="false"${a.value === 'false' ? ' selected' : ''}>no</option></select>`;
    case 'enum':
      return `<select name="${nm}">${none}${(a.options ?? []).map((o) => `<option value="${esc(o)}"${o === a.value ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    case 'account':
      return `<select name="${nm}">${none}${accounts.map((x) => `<option value="${esc(x.id)}"${x.id === a.value ? ' selected' : ''}>${esc(x.label)} (${esc(x.id)})</option>`).join('')}</select>`;
    case 'accounts': {
      const chosen = new Set(a.value.split('\n').filter((x) => x !== ''));
      return `<div class="accts">${accounts.map((x) => `<label class="check"><input type="checkbox" name="${nm}" value="${esc(x.id)}"${chosen.has(x.id) ? ' checked' : ''}> <span>${esc(x.label)} <span class="muted mono">${esc(x.id)}</span></span></label>`).join('')}</div>`;
    }
    case 'longtext':
      return `<textarea name="${nm}" rows="3" autocomplete="off" spellcheck="false"${a.maxLength !== undefined ? ` maxlength="${a.maxLength}"` : ''}>\n${esc(a.value)}</textarea>`;
    case 'lines':
      return `<textarea name="${nm}" rows="4" autocomplete="off" spellcheck="false">\n${esc(a.value)}</textarea><span class="hint">One entry per line; empty lines are ignored.</span>`;
    case 'json':
      return `<textarea name="${nm}" rows="4" autocomplete="off" spellcheck="false">\n${esc(a.value)}</textarea><span class="hint">Advanced: this value is structured. Enter it as JSON, exactly as the tool expects it.</span>`;
    case 'integer':
    case 'number': {
      const range = a.min !== undefined && a.max !== undefined ? ` (${a.min} to ${a.max})` : a.min !== undefined ? ` (at least ${a.min})` : a.max !== undefined ? ` (at most ${a.max})` : '';
      return `<input type="text" inputmode="decimal" name="${nm}" value="${esc(a.value)}" autocomplete="off" spellcheck="false"><span class="hint">${a.kind === 'integer' ? 'A whole number' : 'A number'}${esc(range)}.</span>`;
    }
    default:
      return `<input type="text" name="${nm}" value="${esc(a.value)}" autocomplete="off" spellcheck="false"${a.maxLength !== undefined ? ` maxlength="${a.maxLength}"` : ''}>`;
  }
}

/** One argument of the form: the tool's own description of it, and who decides it. */
function argFieldset(a: ToolArgView, accounts: PresetEditView['accounts']): string {
  const radio = (value: 'claude' | 'value' | 'blocked', label: string): string =>
    `<label class="check"><input type="radio" name="${esc(`fix.${a.key}`)}" value="${value === 'claude' ? '' : value}"${a.mode === value ? ' checked' : ''}> <span>${esc(label)}</span></label>`;
  return `<fieldset class="arg" data-arg="${esc(a.key)}">
<legend><span class="name">${esc(a.key)}</span>${a.required ? '<span class="req">required</span>' : ''}</legend>
${a.description === '' ? '' : `<p class="doc">${esc(a.description)}</p>`}
${radio('claude', 'Claude sets this')}
${radio('value', 'Fixed to…')}
${valueInput(a, accounts)}
${a.required ? '<p class="hint">The tool needs this argument, so it cannot be taken away.</p>' : radio('blocked', 'Claude cannot set this')}
</fieldset>`;
}

function presetForm(v: PresetEditView, f: PresetFormView): string {
  const hidden: Record<string, string> = { previous: f.previous, builtin: f.base };
  const guide = f.guide === 'send-only-to'
    ? `<div class="panel" id="guide-note"><p>This form is set up for “send only to certain people”: <code>to</code> is fixed, and <code>cc</code> and <code>bcc</code> are taken away, so Claude cannot choose the recipient or copy anyone else. Type the address Claude may send to under <code>to</code>, and give the tool a name such as <code>send_to_accountant</code>.</p><p class="muted">${esc(SEND_ALLOWLIST_TEXT)}</p></div>` : '';
  const inner = `${textField('name', 'Name of your tool', f.name, { maxlength: 41, required: true, hint: NAME_RULES_TEXT, placeholder: 'send_to_accountant' })}
${textareaField('description', 'What Claude reads about your tool', f.description, { rows: 6, maxlength: 1500, required: true, hint: `${FIXED_NOT_SHOWN_TEXT} ${DESCRIPTION_RULES_TEXT} ${DESCRIPTION_ADDED_TEXT}` })}
<h3>Arguments</h3>
<p class="muted">${esc(ARGUMENT_RULES_TEXT)}</p>
${f.args.map((a) => argFieldset(a, v.accounts)).join('\n')}`;
  return `${guide}${settingsForm(v, 'preset-put', hidden, inner, f.previous === '' ? 'Review the new tool' : 'Review the change', { id: 'preset-form' })}`;
}

export function presetEditPage(v: PresetEditView, nonce: string): string {
  const back = '<p><a href="/owner/tools">Back to the tools</a></p>';
  const head = `${problemsBox(v.problems)}${statusBanners(v)}`;
  if (v.mode === 'unavailable' || (v.mode === 'edit' && v.form === null)) {
    return ownerShell('tools', 'Preset', '', v, nonce, `${head}<p class="warn" id="preset-unavailable">That preset could not be read, or it does not exist (any more). Reload the page, or go back to the Tools page to see your presets.</p>\n${back}`);
  }
  if (v.settingsOff || v.failClosed) {
    return ownerShell('tools', 'Preset', '', v, nonce, `${head}${back}`);
  }
  if (v.form === null) {
    // A new preset: first choose the built-in it is based on.
    const groups = CATEGORY_ORDER.filter((c) => c !== 'core').map((c) => {
      const items = v.bases.filter((b) => b.base.startsWith(`${c}_`));
      return items.length === 0 ? '' : `<h3>${esc(CATEGORY_TITLE[c])}</h3><ul>${items.map((b) => `<li><a href="${newPresetHref(b.base)}"><code>${esc(b.name)}</code></a> <span class="muted">${esc(b.title)}</span></li>`).join('')}</ul>`;
    }).join('\n');
    return ownerShell('tools', 'New preset', 'A preset is a built-in tool with some arguments fixed or taken away, under a name of your own. First choose the tool it is based on.', v, nonce,
      `${head}<div id="preset-bases">${groups}</div>\n${back}`);
  }
  const f = v.form;
  const title = f.previous === '' ? 'New preset' : f.name;
  const lead = `A version of ${f.baseName} with some arguments fixed or taken away. ${PRESET_RULES_TEXT}`;
  const preview = v.preview === null ? (f.previous === '' ? '<p class="muted" id="preview-later">The next page shows exactly what Claude will see, before anything is saved.</p>' : '') : previewBlock(v.preview);
  const remove = f.previous === '' ? '' : `<h2>Remove this preset</h2>
<p>Claude no longer sees it. Removing only restricts, so no passkey is asked.</p>
${settingsButton(v, 'preset-remove', { name: f.previous }, 'Remove this preset')}`;
  return ownerShell('tools', title, lead, v, nonce, `${head}${refusedBox(v.refused)}${NEW_CONVERSATION}
<p class="muted">Based on <code>${esc(f.base)}</code>${f.baseName === f.base ? '' : ` (now called <code>${esc(f.baseName)}</code>)`} · ${esc(f.baseTitle)}</p>
${preview}
${presetForm(v, f)}
${remove}
${back}`);
}
