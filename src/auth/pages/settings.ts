// Settings (GET /owner/settings): what applies to every account (the time zone and seven switches), moving what the config
// file says to the panel, what still has no password, key or sign-in, downloading the settings as a file and restoring one,
// and what the config file still holds. An uploaded file that was refused shows this page again with the reasons.
//
// Every change goes through the confirm page first (settingsForm, settingsButton); this page never decides whether a change
// needs the passkey. The download is a plain link and the upload a plain multipart form: no script. Pure function of its view
// model; EVERY value is escaped. No password, key, sign-in or secret name is in the view.
import { RESTORE_PATH, SETTINGS_DOWNLOAD_PATH } from '../settings-form';
import { badge, esc, hiddenFields, ownerShell, settingsButton, settingsForm, table } from './layout';
import type { SettingsFileRowView, SettingsPageView, SettingsSwitchView } from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const SETTINGS_LEAD = 'The settings that apply to every account, what still needs a password, and your settings as a file you can keep.';
export const SETTINGS_OFF_TEXT = 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off): the config file’s values apply, and nothing can be changed, downloaded or restored here.';
export const SETTINGS_UNAVAILABLE_TEXT = 'The stored settings could not be read just now, so nothing can be changed, downloaded or restored here. What is shown below comes from the config file. Reload the page to try again. Until the stored settings can be read again, Claude may be able to do nothing at all, whatever is shown here.';
export const TIME_ZONE_TEXT = 'Claude reads and writes calendar times in this time zone, for every account. Daily limits still start again at 00:00 UTC.';
export const SWITCHES_TEXT = 'These seven switches apply to every account. The switches on each account’s own page can only narrow them further. Switching off is one click; switching on asks for your passkey.';
export const HELD_TEXT = 'If the config file (wrangler.jsonc) switches something off, that always wins: it shows “Held off by the config file” here, and only a change to the config file can lift it.';
export const ROLLBACK_TEXT = 'If you ever go back to an older version of Pyramid, the config file’s values apply again, not the ones set here: your address, sign-in names, folder names, mail connections and time zone come from the file, and a switch you turned off here is ON again if the file says true. To keep something off even then, also set it to false in the config file, or use the switches on the iCloud page and on each account’s page, which older versions understand.';
export const MOVE_TEXT = 'This copies what the config file says now (your iCloud address and sign-in names, folder names, mail connections, time zone and the seven switches) to this panel. Nothing changes for Claude. From then on you change them here and never need to edit the file. What you have already set here stays as it is. It asks for your passkey.';
export const MOVED_ALL_TEXT = 'Everything the config file supplies is on this panel already.';
export const NEEDS_TEXT = 'These cannot work until you type the password or key, or sign in. Each line leads to the page where you do it.';
export const NEEDS_UNAVAILABLE_TEXT = 'What is still missing cannot be worked out just now.';
export const DOWNLOAD_TEXT = 'The file holds your settings: the rules, send lists and limits, the mail filter, tool changes, web tools, accounts and the settings on this page. Keep it somewhere private: it names your accounts, addresses and rules.';
export const NOT_IN_FILE_TEXT = 'Never in the file: passwords, keys, client secrets and sign-ins, your passkeys, Claude’s connection, daily counters, the activity log, backups, the kill switch, where removed mail goes, and what only the config file can set. A key you typed as a fixed header, query or body value of a web tool, instead of in its key field, IS in the file.';
export const STILL_FROM_FILE_TEXT = 'Also not in the file, because these still come from the config file:';
export const MOVE_FIRST_TEXT = 'Use “Move these settings to the panel” above first if the file should hold them.';
export const LEFT_OUT_TEXT = 'Left out as well, because this version cannot use these stored entries:';
export const RESTORE_TEXT = 'Choose a settings file you downloaded. Pyramid first shows you everything it would change; nothing is saved until you confirm with your passkey. A restore replaces all your settings with those in the file, and you can undo it on the Changes page.';
export const CONFIG_FILE_TEXT = 'These lines stay in the config file (wrangler.jsonc). You do not need to edit them: they are the spare copy, and some can only be set there.';

const USE_FILE_LABEL = 'Use the config file’s value again';

// ---------------------------------------------------------------------------------------------
// The sections

function list(id: string, items: readonly string[]): string {
  return `<ul id="${esc(id)}">${items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>`;
}

function timeZoneSection(v: SettingsPageView, editable: boolean): string {
  const z = v.timeZone;
  const now = `<p id="timezone-now" data-source="${z.onPanel ? 'panel' : 'file'}">In use: <code>${esc(z.value)}</code> (${z.onPanel ? 'set on this panel' : 'from the config file'}).${
    z.onPanel && z.file !== '' && z.file !== z.value ? ` The config file says <code>${esc(z.file)}</code>.` : ''}</p>`;
  const box = `<label>Time zone <input type="text" name="timeZone" value="${esc(z.value)}" list="time-zones" maxlength="64" required autocomplete="off" spellcheck="false"><span class="hint">Start typing a city, for example Europe/Berlin.</span></label>
<datalist id="time-zones">${z.choices.map((c) => `<option value="${esc(c)}"></option>`).join('')}</datalist>`;
  const forms = editable ? `${settingsForm(v, 'basics-timezone', {}, box, 'Review the time zone', { id: 'timezone-form' })}${
    z.onPanel ? `\n${settingsButton(v, 'basics-file', { part: 'timeZone' }, USE_FILE_LABEL)}` : ''}` : '';
  return `<h2>Time zone</h2>
<p>${esc(TIME_ZONE_TEXT)}</p>
${now}
${forms}`;
}

function switchSource(s: SettingsSwitchView): string {
  if (s.held) return '<strong data-held>Held off by the config file</strong>';
  if (s.onPanel !== null) return 'This panel';
  return s.file === 'absent' ? 'Nothing sets it, so it is off' : 'The config file';
}

function switchButtons(v: SettingsPageView, s: SettingsSwitchView): string {
  const back = s.onPanel !== null ? settingsButton(v, 'basics-file', { part: s.key }, USE_FILE_LABEL) : '';
  if (s.held) return `<span class="muted">Only the config file can lift this.</span> ${back}`;
  const toggle = settingsButton(v, 'basics-switch', { switch: s.key, on: s.on ? '0' : '1' }, s.on ? 'Switch off' : 'Switch on');
  return `${toggle} ${back}`;
}

function switchesSection(v: SettingsPageView, editable: boolean): string {
  const rows = v.switches.map((s) => [
    `<span data-switch="${esc(s.key)}" data-on="${s.on ? '1' : '0'}">${esc(s.label)}</span>`,
    s.on ? '<strong>On</strong>' : 'Off',
    switchSource(s),
    ...(editable ? [switchButtons(v, s)] : []),
  ]);
  return `<h2 id="switches">What Claude may do at all</h2>
<p>${esc(SWITCHES_TEXT)}</p>
${table(['What', 'Now', 'Set by', ...(editable ? [''] : [])], rows, { id: 'global-switches' })}
<p class="muted" id="held-rule">${esc(HELD_TEXT)}</p>
<p class="warn" id="rollback-note">${esc(ROLLBACK_TEXT)}</p>`;
}

function moveSection(v: SettingsPageView): string {
  if (v.moved === 'all') return `<h2>Move these settings to the panel</h2>\n<p class="muted" id="moved-all">${esc(MOVED_ALL_TEXT)}</p>`;
  return `<h2>Move these settings to the panel</h2>
<p id="move-note">${esc(MOVE_TEXT)}</p>
${settingsButton(v, 'basics-copy', {}, 'Move these settings to the panel')}`;
}

/** Left out altogether when nothing is missing. */
function needsSection(v: SettingsPageView): string {
  if (v.needs !== null && v.needs.length === 0) return '';
  const body = v.needs === null ? `<p class="muted" id="needs-unavailable">${esc(NEEDS_UNAVAILABLE_TEXT)}</p>`
    : `<p>${esc(NEEDS_TEXT)}</p>
<ul id="still-needed">${v.needs.map((n) => `<li><a href="${esc(n.href)}">${esc(n.text)}</a></li>`).join('')}</ul>`;
  return `<h2 id="needed">Still needed</h2>\n${body}`;
}

function downloadSection(v: SettingsPageView): string {
  const d = v.download;
  const fromFile = d.notInFile.length === 0 ? ''
    : `<div class="warn" id="download-not-in-file"><p>${esc(STILL_FROM_FILE_TEXT)}</p>${list('not-in-file', d.notInFile)}${v.moved === 'all' ? '' : `<p>${esc(MOVE_FIRST_TEXT)}</p>`}</div>`;
  const leftOut = d.leftOut.length === 0 ? ''
    : `<div class="warn" id="download-left-out"><p>${esc(LEFT_OUT_TEXT)}</p>${list('left-out', d.leftOut)}</div>`;
  return `<h2 id="download">Download settings</h2>
<p>${esc(DOWNLOAD_TEXT)}</p>
<p class="muted" id="not-in-download">${esc(NOT_IN_FILE_TEXT)}</p>
${fromFile}${leftOut}
<p><a class="button" href="${SETTINGS_DOWNLOAD_PATH}" id="download-settings">Download settings</a></p>`;
}

function restoreSection(v: SettingsPageView): string {
  return `<h2 id="restore">Restore settings</h2>
<p>${esc(RESTORE_TEXT)}</p>
<form class="settings" method="post" action="${RESTORE_PATH}" enctype="multipart/form-data" id="restore-form">${hiddenFields(v, {})}<label>Settings file <input type="file" name="file" accept=".json,application/json" required></label><button type="submit">Check this file</button></form>`;
}

function configFileSection(rows: readonly SettingsFileRowView[]): string {
  if (rows.length === 0) return '';
  const value = (s: string | null, empty: string): string => (s === null ? `<span class="muted">${esc(empty)}</span>` : `<code>${esc(s)}</code>`);
  const body = rows.map((r) => [
    `<span data-variable="${esc(r.variable)}">${esc(r.what)}</span> <code>${esc(r.variable)}</code>`,
    value(r.file, 'not set'),
    `${r.fate === 'file' ? '<span class="muted">only the file sets this</span>' : value(r.panel, 'nothing')}${r.differs ? ` ${badge('attention', 'Differs')}` : ''}`,
    `<span data-fate="${esc(r.fate)}">${esc(r.why)}</span>`,
  ]);
  return `<h2 id="config-file">What the config file still holds</h2>
<p>${esc(CONFIG_FILE_TEXT)}</p>
${table(['Setting', 'Config file', 'This panel', 'Which one counts'], body, { id: 'config-rows' })}`;
}

// ---------------------------------------------------------------------------------------------

export function settingsPage(v: SettingsPageView, nonce: string): string {
  const editable = v.state === 'ok';
  const reasons = v.reasons === undefined || v.reasons.length === 0 ? ''
    : `<div class="warn" id="settings-refused"><p><strong>Nothing was changed.</strong></p><ul>${v.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>\n`;
  const state = v.state === 'off' ? `<p class="warn" id="settings-off">${esc(SETTINGS_OFF_TEXT)}</p>\n`
    : v.state === 'unavailable' ? `<p class="warn" id="settings-unavailable">${esc(SETTINGS_UNAVAILABLE_TEXT)}</p>\n` : '';
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong>${list('settings-problem-list', v.problems)}</div>\n`;
  const parts = [
    timeZoneSection(v, editable),
    switchesSection(v, editable),
    editable ? moveSection(v) : '',
    needsSection(v),
    editable ? downloadSection(v) : '',
    editable ? restoreSection(v) : '',
    configFileSection(v.fileRows),
  ].filter((p) => p !== '');
  return ownerShell('settings', 'Settings', SETTINGS_LEAD, v, nonce, `${reasons}${state}${problems}${parts.join('\n')}`);
}
