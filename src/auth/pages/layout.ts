// The shared frame of the server-rendered pages (DESIGN §5.1, SEC-10). Every interpolated value goes through htmlEscape,
// including values we generated ourselves; structured data for the script travels in escaped data-* attributes. The only
// script and style blocks carry the per-response nonce, and there are no inline event handlers, so the strict CSP set by
// htmlResponse holds (style-src and script-src 'nonce-N' only: no external resources, no web fonts;
// the only images are the site icon's links in the head, served from this origin by ../favicon.ts under img-src 'self').
//
// The owner panel's frame lives here: OWNER_SECTIONS is the navigation (adding a page is one entry plus a page module),
// ownerShell wraps a page body with the header, the navigation, the notice banner and the page title.
import { htmlEscape as esc } from '../../core/http';
import { WEBAUTHN_HELPERS_JS } from '../browser-js';
import type { MailFilterStateView, OwnerFrame, OwnerSection } from './types';

export { esc };

// ---------------------------------------------------------------------------------------------
// Fixed texts

/** Fixed texts for `?notice=` codes; nothing from the query string is ever reflected. */
export const NOTICES: Readonly<Record<string, string>> = Object.freeze({
  enrolled: 'Passkey enrolled. Add a second passkey now, on another device, so that losing one does not lock you out.',
  'revoke-failed': 'Passkey enrolled. The earlier OAuth grants no longer work, but deleting them failed: click “Revoke all grants” below to remove them.',
  'passkey-added': 'Passkey added.',
  'passkey-deleted': 'Passkey deleted.',
  'passkey-needed': 'Nothing was changed: this needs your passkey. Try again and confirm with a passkey you already use here.',
  'passkey-last': 'The last passkey cannot be deleted.',
  'passkey-unknown': 'No such passkey.',
  'kill-on': 'Kill switch is ON: /mcp and /token answer 503 until you turn it off.',
  'kill-off': 'Kill switch is off.',
  'circuit-reset': 'Circuit breaker reset.',
  'grant-revoked': 'Grant revoked.',
  'grants-revoked': 'All grants revoked.',
  'grant-invalid': 'That grant id is not valid.',
  armed: 'Connection armed for 10 minutes. Now start adding or reconnecting the connector from your own Claude and approve with your passkey. Deny any request you did not just start yourself.',
  disarmed: 'Connection disarmed.',
  'linked-m365': 'Microsoft 365 account signed in (read-only).',
  'linked-gmail': 'Gmail account signed in (read-only).',
  'unlinked-m365': 'Microsoft 365 sign-in deleted: the bridge deleted its stored token. To withdraw the app\'s access entirely, also remove it under My Apps (myapps.microsoft.com).',
  'unlinked-gmail': 'Gmail sign-in deleted: the bridge deleted its stored token. To withdraw the app\'s access entirely, also remove it under Google Account → Security → Third-party connections.',
  'unlink-none': 'That account was not signed in.',
  'link-invalid': 'Unknown account type.',
  'mail-remove-archive': 'Removed mail now goes to Archive.',
  'mail-remove-trash': 'Removed mail now goes to Trash. iCloud deletes messages in Trash after about 30 days.',
  // S2: settings changes (the change flow, owner.ts settingsApply) and the clean-up after removing an account.
  'settings-applied': 'Saved. Claude uses the new settings from its next request.',
  // After a change that touched the tools (owner.ts settingsApply): the tool list is read when a conversation starts.
  'settings-applied-tools': 'Saved. Claude uses the new settings from its next request; a changed tool list shows in a new Claude conversation.',
  'secrets-forgotten': 'The stored secrets and web tool keys that nothing uses any more were deleted.',
  'secrets-none': 'There were no unused stored secrets to delete.',
  'account-cleaned': 'The removed account’s stored sign-in and data were deleted.',
  // After a successful sign-in (src/auth/link-account.ts SIGNED_IN_NOTICE); the account card shows the address and kind.
  'signed-in': 'Signed in. The account below shows the address the provider reported and the kind of account.',
});

// ---------------------------------------------------------------------------------------------
// Formatting helpers (pure; every result still goes through esc() before it reaches markup)

/** 1234567 → '1,234,567' (fixed format, independent of any locale). */
export function fmtInt(n: number): string {
  return Number.isSafeInteger(n) ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : '—';
}

/** '1 backup', '2 backups', '1,000 backups'. */
export function plural(n: number, noun: string): string {
  return `${fmtInt(n)} ${noun}${n === 1 ? '' : 's'}`;
}

/** '2026-11-11 12:00:00 UTC'; '—' for null, undefined or a value that is not a time. */
export function fmtTime(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
  try {
    return `${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  } catch {
    return '—';
  }
}

/** '5 min ago', '3 h ago', '2 days ago'; '' when `then` is not a time or lies in the future by more than a minute. */
export function relTime(now: number, then: number | null | undefined): string {
  if (typeof then !== 'number' || !Number.isFinite(then) || !Number.isFinite(now)) return '';
  const s = Math.floor((now - then) / 1000);
  if (s < -60) return '';
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${Math.max(1, m)} min ago`;
  const h = Math.round(s / 3600);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(s / 86400);
  return d === 1 ? '1 day ago' : `${d} days ago`;
}

/** JSON for a data-* attribute (escaped by the caller's esc()). */
export function json(v: unknown): string {
  return JSON.stringify(v ?? null);
}

/** The display name of an account on the health line and in tables. */
export function accountLabel(account: string): string {
  return account === 'icloud' ? 'iCloud' : account;
}

// ---------------------------------------------------------------------------------------------
// Forms and small widgets

/** The two tokens every owner form carries: the session's CSRF token and this page's single-use action token. */
export interface FormTokens { csrf: string; actionToken: string }

/** A POST form to /owner/action: CSRF field, single-use action token and the action name; `confirm` is a data-* attribute the script reads. */
export function actionForm(t: FormTokens, action: string, label: string, opts: { fields?: Record<string, string>; confirm?: string; passkey?: boolean } = {}): string {
  const fields = Object.entries(opts.fields ?? {})
    .map(([k, val]) => `<input type="hidden" name="${esc(k)}" value="${esc(val)}">`).join('');
  const confirm = opts.confirm !== undefined ? ` data-confirm="${esc(opts.confirm)}"` : '';
  // `passkey`: one of owner.ts STEPUP_ACTIONS. The script runs the passkey check and fills the hidden field before the form goes.
  const passkey = opts.passkey === true ? ' data-passkey' : '';
  const stepup = opts.passkey === true ? '<input type="hidden" name="stepup" value="">' : '';
  const status = opts.passkey === true ? '<span class="status" role="status" aria-live="polite"></span>' : '';
  return `<form class="inline" method="post" action="/owner/action"${confirm}${passkey}><input type="hidden" name="csrf" value="${esc(t.csrf)}"><input type="hidden" name="at" value="${esc(t.actionToken)}"><input type="hidden" name="action" value="${esc(action)}">${fields}${stepup}<button type="submit">${esc(label)}</button>${status}</form>`;
}

export function onOff(on: boolean, onText = 'ON', offText = 'off'): string {
  return on ? `<span class="on">${esc(onText)}</span>` : `<span class="off">${esc(offText)}</span>`;
}

/** A small status pill. The text always says the state, so colour is never the only signal. */
export function badge(kind: 'ok' | 'attention' | 'off' | 'unavailable', text: string): string {
  return `<span class="badge ${kind}">${esc(text)}</span>`;
}

/** A table that scrolls sideways instead of overflowing, and stacks into one block per row on a narrow screen. */
export function table(head: readonly string[], rows: readonly (readonly string[])[], opts: { id?: string } = {}): string {
  const id = opts.id !== undefined ? ` id="${esc(opts.id)}"` : '';
  const th = head.map((h) => `<th>${esc(h)}</th>`).join('');
  const body = rows.map((cells) => `<tr>${cells.map((c, i) => `<td data-label="${esc(head[i] ?? '')}">${c}</td>`).join('')}</tr>`).join('');
  return `<div class="tw"><table class="stack"${id}><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/** A list of code-styled items, or an empty-state sentence. */
export function codeList(items: readonly string[], empty: string): string {
  return items.length === 0 ? `<p class="muted">${esc(empty)}</p>` : `<ul>${items.map((i) => `<li><code>${esc(i)}</code></li>`).join('')}</ul>`;
}

// ---------------------------------------------------------------------------------------------
// Settings forms (S2). Every settings change posts to /owner/settings/plan, which shows exactly what will change before
// anything is saved (the confirm page); nothing is changed by these forms directly. Field names: owner.ts SETTINGS_FIELDS.

/** Where every settings form posts. */
export const SETTINGS_PLAN_PATH = '/owner/settings/plan';
export const SETTINGS_APPLY_PATH = '/owner/settings/apply';

/** The hidden inputs of a form: the two tokens and the given fields (all escaped). */
export function hiddenFields(t: FormTokens, fields: Readonly<Record<string, string>>): string {
  const all: [string, string][] = [['csrf', t.csrf], ['at', t.actionToken], ...Object.entries(fields)];
  return all.map(([k, val]) => `<input type="hidden" name="${esc(k)}" value="${esc(val)}">`).join('');
}

/**
 * A settings form: posts `edit` and its fields to the plan step, with the visible inputs `inner` (markup built from escaped
 * values by the caller) and a submit button. The button says what happens next: nothing is saved before the confirm page.
 */
export function settingsForm(t: FormTokens, edit: string, fields: Readonly<Record<string, string>>, inner: string, button: string,
  opts: { id?: string; inline?: boolean } = {}): string {
  const id = opts.id !== undefined ? ` id="${esc(opts.id)}"` : '';
  const cls = opts.inline === true ? 'inline' : 'settings';
  return `<form class="${cls}" method="post" action="${SETTINGS_PLAN_PATH}"${id}>${hiddenFields(t, { edit, ...fields })}${inner}<button type="submit">${esc(button)}</button></form>`;
}

/** A one-button settings form (e.g. "Remove", "Switch off"). */
export function settingsButton(t: FormTokens, edit: string, fields: Readonly<Record<string, string>>, label: string): string {
  return settingsForm(t, edit, fields, '', label, { inline: true });
}

/** A labelled text input with an optional hint under it. */
export function textField(name: string, label: string, value: string, o: {
  maxlength?: number; required?: boolean; hint?: string; type?: 'text' | 'password' | 'email' | 'number'; placeholder?: string; id?: string;
  min?: number; max?: number;
} = {}): string {
  const type = o.type ?? 'text';
  const attrs = [
    `type="${type}"`, `name="${esc(name)}"`,
    type === 'password' ? 'value=""' : `value="${esc(value)}"`,
    o.maxlength !== undefined ? `maxlength="${o.maxlength}"` : '',
    o.min !== undefined ? `min="${o.min}"` : '', o.max !== undefined ? `max="${o.max}"` : '',
    o.required === true ? 'required' : '',
    o.placeholder !== undefined ? `placeholder="${esc(o.placeholder)}"` : '',
    o.id !== undefined ? `id="${esc(o.id)}"` : '',
    'autocomplete="off"', 'spellcheck="false"',
  ].filter((a) => a !== '').join(' ');
  return `<label>${esc(label)} <input ${attrs}>${o.hint !== undefined ? `<span class="hint">${esc(o.hint)}</span>` : ''}</label>`;
}

/** A checkbox that posts '1' when ticked (an unticked box posts nothing, which the server reads as off). */
export function checkField(name: string, label: string, checked: boolean, hint?: string): string {
  return `<label class="check"><input type="checkbox" name="${esc(name)}" value="1"${checked ? ' checked' : ''}> <span>${esc(label)}${hint !== undefined ? `<span class="hint">${esc(hint)}</span>` : ''}</span></label>`;
}

/** A labelled drop-down. */
export function selectField(name: string, label: string, options: readonly { value: string; text: string }[], selected: string, hint?: string): string {
  const opts = options.map((o) => `<option value="${esc(o.value)}"${o.value === selected ? ' selected' : ''}>${esc(o.text)}</option>`).join('');
  return `<label>${esc(label)} <select name="${esc(name)}">${opts}</select>${hint !== undefined ? `<span class="hint">${esc(hint)}</span>` : ''}</label>`;
}

/**
 * A labelled multi-line text box with an optional hint under it. A browser drops the first line break right after the opening
 * tag, so one is always written there: the box then holds exactly `value`, even a value that begins with a line break.
 */
export function textareaField(name: string, label: string, value: string, o: {
  rows?: number; maxlength?: number; required?: boolean; hint?: string; id?: string;
} = {}): string {
  const attrs = [
    `name="${esc(name)}"`, `rows="${o.rows ?? 4}"`,
    o.maxlength !== undefined ? `maxlength="${o.maxlength}"` : '',
    o.required === true ? 'required' : '',
    o.id !== undefined ? `id="${esc(o.id)}"` : '',
    'autocomplete="off"', 'spellcheck="false"',
  ].filter((a) => a !== '').join(' ');
  return `<label>${esc(label)} <textarea ${attrs}>\n${esc(value)}</textarea>${o.hint !== undefined ? `<span class="hint">${esc(o.hint)}</span>` : ''}</label>`;
}

/** The provider's name in plain words. */
export function providerName(p: string | null): string {
  return p === 'google' ? 'Google' : p === 'microsoft' ? 'Microsoft' : 'unknown provider';
}

/**
 * Shown on the Provider apps, Accounts and Add account pages while the deployment secret LINKED_TOKEN_KEY is missing or too
 * weak: without it no client secret, no sign-in, no account password and no web tool key can be stored (the web tool pages,
 * the pages of accounts at other providers and the iCloud page show it too).
 * `wrangler secret put` makes the new value live by itself (it deploys a new version of the Worker), so nothing else has to
 * be deployed.
 */
export const TOKEN_KEY_MISSING_TEXT = 'Pyramid cannot store app secrets, sign-ins, account passwords or web tool keys yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Create a long random value (for example with “openssl rand -base64 36”) and save it with “wrangler secret put LINKED_TOKEN_KEY” in your terminal. It takes effect within moments and nothing else has to be deployed. Then try again.';

/** The banner for TOKEN_KEY_MISSING_TEXT, or '' when the key is fine (or the page was not told). */
export function tokenKeyBanner(missing: boolean | undefined): string {
  return missing === true ? `<p class="warn" id="token-key-missing">${esc(TOKEN_KEY_MISSING_TEXT)}</p>\n` : '';
}

/**
 * A configuration problem code in a sentence the owner can act on, or null for a code with no sentence (then the page shows
 * the code alone). A daily limit code (limit_send_per_day_invalid) names its variable (LIMIT_SEND_PER_DAY).
 */
export function configProblemSentence(code: string): string | null {
  const limit = /^limit_([a-z_]+)_invalid$/.exec(code);
  if (limit !== null) {
    return `The deployment setting LIMIT_${(limit[1] as string).toUpperCase()} is not a whole number in range, so that action is blocked (its limit counts as 0). Correct it in wrangler.jsonc and redeploy, or remove it.`;
  }
  switch (code) {
    case 'linked_token_key_missing': return TOKEN_KEY_MISSING_TEXT;
    case 'setup_token_weak': return 'The deployment secret SETUP_TOKEN is too weak, so it counts as not set and no new passkey can be enrolled. Replace it with a long random value using “wrangler secret put SETUP_TOKEN”.';
    case 'mail_address_invalid': return 'The mail address in the config file (MAIL_ADDRESS in wrangler.jsonc) is missing or is not a valid email address, so iCloud mail cannot be used. Type your address on the iCloud page (under Accounts), in “Your addresses and sign-in names”.';
    case 'imap_user_invalid': return 'The mail sign-in name in the config file (IMAP_USERNAME in wrangler.jsonc) is not valid, so iCloud mail cannot sign in. Type your addresses and sign-in names on the iCloud page (under Accounts).';
    case 'dav_user_missing': return 'The sign-in name for calendars and contacts in the config file (DAV_USERNAME in wrangler.jsonc) is missing or not valid. Type your addresses and sign-in names on the iCloud page (under Accounts).';
    case 'timezone_invalid': return 'The time zone in the config file (OWNER_TIMEZONE in wrangler.jsonc) is not a known time zone. Choose your time zone on the Settings page.';
    case 'mailbox_overrides_invalid': return 'The folder names in the config file (MAILBOX_OVERRIDES in wrangler.jsonc) are not valid. Set your folder names on the iCloud page (under Accounts).';
    case 'password_missing': return 'The deployment secret APPLE_APP_PASSWORD is not set and no password is stored on this panel, so Claude cannot reach iCloud. Type an app-specific password on the iCloud page (under Accounts), or save the secret with “wrangler secret put APPLE_APP_PASSWORD”.';
    case 'allowlist_invalid': return 'The deployment setting OUTBOUND_ALLOWLIST is not valid, so Claude may send to no one (every email is saved as a draft). Correct it in wrangler.jsonc and redeploy.';
    case 'calendar_write_shared_invalid': return 'The deployment setting CALENDAR_WRITE_SHARED is not valid, so Claude may change no shared calendar. Correct it in wrangler.jsonc and redeploy.';
    case 'panel_settings_invalid': return 'The deployment setting PANEL_SETTINGS must be “on” or “off”; any other value is treated as “on”. Correct it in wrangler.jsonc and redeploy.';
    default: return null;
  }
}

/** The configuration problems as one markup string per problem: the sentence when there is one, then the small raw code. */
export function configProblemItems(problems: readonly string[]): string[] {
  return problems.map((p) => {
    const s = configProblemSentence(p);
    return s === null ? `<code>${esc(p)}</code>` : `${esc(s)} <span class="muted mono">${esc(p)}</span>`;
  });
}

/** What each daily limit counts, in the owner's words, by quota action. An unknown action is shown as its own text. */
export const CAP_LABEL: Readonly<Record<string, string>> = Object.freeze({
  send: 'Emails sent per day', drafts: 'Drafts saved per day', 'mail-updates': 'Mail changes per day (move, flag, mark read)',
  'mail-trash': 'Messages moved to Trash per day', 'calendar-writes': 'Calendar changes per day',
  'contact-writes': 'Contact changes per day', deletes: 'Deletes per day',
});

export function capLabel(action: string): string {
  return Object.prototype.hasOwnProperty.call(CAP_LABEL, action) ? (CAP_LABEL[action] as string) : action;
}

// ---------------------------------------------------------------------------------------------
// Styles (one nonce'd <style>; light and dark follow the browser's setting)

export const CSS = `
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--fg:#1b1f24;--mute:#5b6570;--line:#dde1e6;--accent:#2457d6;
--ok:#17713a;--okbg:#e5f4ea;--att:#8a5200;--attbg:#fff3de;--bad:#b3261e;--badbg:#fdeceb;--off:#5b6570;--offbg:#eceef1;
font-family:system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.5;font-size:16px}
@media (prefers-color-scheme:dark){:root{--bg:#111316;--card:#1a1d22;--fg:#e7e9ec;--mute:#9aa3ad;--line:#2d333a;--accent:#8db0ff;
--ok:#63d18d;--okbg:#14291d;--att:#f2b85c;--attbg:#2b2210;--bad:#ff8d84;--badbg:#321a18;--off:#9aa3ad;--offbg:#23272d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg)}
main{max-width:64rem;margin:0 auto;padding:1rem 1rem 3rem}
a{color:var(--accent)}
h1{font-size:1.5rem;line-height:1.25;margin:.4rem 0 .3rem}
h2{font-size:1.05rem;margin:2rem 0 .6rem;padding-bottom:.35rem;border-bottom:1px solid var(--line)}
h3{font-size:.95rem;margin:1.2rem 0 .4rem}
h4{font-size:.9rem;margin:.9rem 0 .3rem}
p{margin:.5rem 0}ul{margin:.4rem 0;padding-left:1.3rem}
.lead,.muted{color:var(--mute)}.lead{margin:0 0 1rem}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88em;overflow-wrap:anywhere}
.top{background:var(--card);border-bottom:1px solid var(--line)}
.top .in{max-width:64rem;margin:0 auto;padding:.6rem 1rem;display:flex;flex-wrap:wrap;gap:.4rem 1rem;align-items:center;justify-content:space-between}
.brand{font-weight:700;letter-spacing:.01em}.brand code{font-weight:400;color:var(--mute);margin-left:.5rem}
.who{display:flex;flex-wrap:wrap;gap:.2rem .7rem;align-items:center;color:var(--mute);font-size:.88rem}
.tabs{max-width:64rem;margin:0 auto;padding:0 1rem;display:flex;gap:.2rem;overflow-x:auto}
.tabs a{display:block;padding:.65rem .9rem;color:var(--mute);text-decoration:none;border-bottom:3px solid transparent;white-space:nowrap}
.tabs a:hover{color:var(--fg)}
.tabs a[aria-current="page"]{color:var(--fg);font-weight:600;border-bottom-color:var(--accent)}
.tabbar{background:var(--card);border-bottom:1px solid var(--line)}
table{border-collapse:collapse;width:100%;font-size:.92rem}
th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:.82rem;white-space:nowrap}
.tw{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:.7rem}
.tw table{margin:0}.tw tr:last-child td{border-bottom:0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.45rem 1.2rem;margin:.5rem 0}
dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
.card,.panel{background:var(--card);border:1px solid var(--line);border-radius:.8rem;padding:.9rem 1.1rem}
.panel{margin:.6rem 0}.panel>:first-child{margin-top:0}.panel>:last-child{margin-bottom:0}
.cards{display:grid;gap:.9rem;grid-template-columns:repeat(auto-fill,minmax(min(100%,22rem),1fr));margin:.6rem 0}
.card h3{margin:0;font-size:1.05rem}
.card .sub{color:var(--mute);font-size:.88rem;overflow-wrap:anywhere}
.card dl{grid-template-columns:6.5rem 1fr;font-size:.92rem}
.card dt{color:var(--mute);font-weight:600}
.head{display:flex;gap:.6rem;justify-content:space-between;align-items:flex-start;margin-bottom:.5rem}
.tiles{display:grid;gap:.8rem;grid-template-columns:repeat(auto-fill,minmax(min(100%,13rem),1fr));margin:.6rem 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:.8rem;padding:.8rem 1rem}
.tile .k{color:var(--mute);font-size:.82rem;font-weight:600}.tile .v{font-size:1.15rem;font-weight:650;margin:.1rem 0}
.tile form{margin-top:.3rem}
.badge{display:inline-block;padding:.05rem .6rem;border-radius:99px;font-size:.8rem;font-weight:650;white-space:nowrap;border:1px solid transparent}
.badge.ok{color:var(--ok);background:var(--okbg)}.badge.attention{color:var(--att);background:var(--attbg)}
.badge.off{color:var(--off);background:var(--offbg)}.badge.unavailable{color:var(--mute);border-color:var(--line)}
.chips{display:flex;flex-wrap:wrap;gap:.3rem;margin:.1rem 0}
.chip{display:inline-block;padding:0 .55rem;border-radius:.4rem;font-size:.82rem;background:var(--offbg);color:var(--fg);overflow-wrap:anywhere}
.chip.no{text-decoration:line-through;color:var(--mute)}
.warn,.notice,.danger{padding:.6rem .9rem;border-radius:.6rem;border:1px solid;margin:.7rem 0}
.warn{color:var(--att);background:var(--attbg);border-color:var(--att)}
.notice{color:var(--ok);background:var(--okbg);border-color:var(--ok)}
.danger{color:var(--bad);background:var(--badbg);border-color:var(--bad)}
.on{color:var(--bad);font-weight:700}.off{color:var(--ok)}
form.inline{display:inline}
button{font:inherit;padding:.38rem .9rem;margin:.15rem .2rem .15rem 0;cursor:pointer;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:.5rem}
button:hover{border-color:var(--accent)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
input,select,textarea{font:inherit;padding:.35rem .5rem;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:.5rem;max-width:100%}
label{display:block;margin:.5rem 0}
.filters{display:flex;flex-wrap:wrap;gap:.6rem 1rem;align-items:flex-end;margin:.6rem 0}
.filters label{margin:0;font-size:.85rem;color:var(--mute);font-weight:600}.filters select{display:block;margin-top:.15rem;min-width:9rem}
.pager{display:flex;gap:1rem;justify-content:space-between;margin:.8rem 0}
.status{min-height:1.4em;font-weight:600}
.empty{padding:1.2rem;text-align:center;color:var(--mute);background:var(--card);border:1px dashed var(--line);border-radius:.7rem}
.num{font-variant-numeric:tabular-nums}
form.settings{background:var(--card);border:1px solid var(--line);border-radius:.8rem;padding:.8rem 1.1rem;margin:.6rem 0}
form.settings label{max-width:34rem}form.settings input[type="text"],form.settings input[type="password"],form.settings input[type="email"],form.settings select{display:block;width:100%;margin-top:.15rem}
form.settings input[type="number"]{display:block;width:9rem;margin-top:.15rem}
.hint{display:block;color:var(--mute);font-size:.82rem;font-weight:400}
label.check{display:flex;gap:.5rem;align-items:flex-start}label.check input{margin-top:.3rem}
.switches{display:grid;gap:.1rem 1.2rem;grid-template-columns:repeat(auto-fill,minmax(min(100%,15rem),1fr))}
.actions{display:flex;flex-wrap:wrap;gap:.2rem .4rem;align-items:center;margin:.5rem 0}
.copy{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}.copy code{padding:.3rem .5rem;background:var(--offbg);border-radius:.4rem}
.diff td.before{color:var(--bad)}.diff td.after{color:var(--ok)}
.diff td span{white-space:pre-wrap;overflow-wrap:anywhere}
pre.preview{margin:.3rem 0;padding:.6rem .8rem;background:var(--offbg);border:1px solid var(--line);border-radius:.5rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.84rem;max-height:26rem}
.preview-box{background:var(--card);border:1px solid var(--line);border-radius:.8rem;padding:.7rem 1.1rem;margin:.6rem 0}
.preview-box h3{margin-top:.2rem}
.toollist{display:grid;gap:.8rem;margin:.6rem 0}
.tool .desc{margin:.3rem 0;overflow-wrap:anywhere}
.tool .presets{margin:.5rem 0 .2rem;padding-left:1rem;border-left:3px solid var(--line)}
.tool .presets>div{margin:.5rem 0}
.arg{border-top:1px solid var(--line);padding:.6rem 0}
.arg:first-of-type{border-top:0}
.arg .name{font-weight:650}
.arg .req{color:var(--att);font-size:.82rem;font-weight:600;margin-left:.4rem}
.arg .doc{color:var(--mute);font-size:.88rem;margin:.1rem 0 .3rem;overflow-wrap:anywhere}
.arg textarea,.arg input[type="text"],.arg input[type="number"],.arg select{display:block;margin:.25rem 0 0 1.6rem;width:calc(100% - 1.6rem)}
.arg .accts label{margin:.15rem 0 .15rem 1.6rem}
form.settings textarea{display:block;width:100%;margin-top:.15rem}
.steps-box ol{margin:.4rem 0}
.big{font-size:1.05rem}
a.button{display:inline-block;padding:.38rem .9rem;margin:.15rem .2rem .15rem 0;border:1px solid var(--accent);border-radius:.5rem;text-decoration:none;background:var(--card)}
fieldset{border:0;padding:0;margin:.6rem 0}legend{font-weight:600;padding:0;margin-bottom:.2rem}
.manage{border-top:1px solid var(--line);margin-top:.6rem;padding-top:.5rem}
details{margin:.5rem 0}summary{cursor:pointer;color:var(--accent)}
ol.steps{padding-left:1.4rem}ol.steps li{margin:.25rem 0}
@media (max-width:40rem){
main{padding:.8rem .8rem 2.5rem}
.tw{border:0;background:none}
table.stack thead{display:none}
table.stack,table.stack tbody{display:block}
table.stack tr{display:block;background:var(--card);border:1px solid var(--line);border-radius:.7rem;margin:.6rem 0;padding:.35rem .8rem}
table.stack td{display:flex;gap:.9rem;justify-content:space-between;border:0;padding:.25rem 0;text-align:right;overflow-wrap:anywhere}
table.stack td::before{content:attr(data-label);flex:none;color:var(--mute);font-weight:600;text-align:left}
table.stack td:empty{display:none}
dl{grid-template-columns:1fr;gap:.1rem}dt{margin-top:.5rem}
.card dl{grid-template-columns:5.5rem 1fr}.card dt{margin-top:0}
}
`;

// ---------------------------------------------------------------------------------------------
// The document

/**
 * Document referrer policy. `no-referrer` everywhere except pages with same-origin <form method="post">: under
 * `no-referrer` (the base header) browsers send `Origin: null` on form POSTs (Fetch, "append a request Origin
 * header"), which the owner endpoints' same-Origin check rightly refuses. `same-origin` restores the real Origin
 * for our own requests and still sends nothing to any other origin; the meta element overrides the header.
 */
export type DocReferrerPolicy = 'no-referrer' | 'same-origin';

/** `extra.bodyAttrs` and `extra.before` are markup built by this module's own callers from escaped values. */
export function layout(title: string, page: string, nonce: string, body: string, withScript: boolean,
  referrer: DocReferrerPolicy = 'no-referrer', extra: { bodyAttrs?: string; before?: string } = {}): string {
  const n = esc(nonce);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="${esc(referrer)}">
<meta name="robots" content="noindex, nofollow">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<title>${esc(title)}</title>
<style nonce="${n}">${CSS}</style>
</head>
<body data-page="${esc(page)}"${extra.bodyAttrs ?? ''}>
${extra.before ?? ''}<main>
${body}
</main>
${withScript ? `<script nonce="${n}">${WEBAUTHN_HELPERS_JS}</script>` : ''}
</body>
</html>
`;
}

// ---------------------------------------------------------------------------------------------
// The owner panel's frame

/** The panel's navigation, in order. A new page is one entry here and a page module that calls ownerShell with its id. */
export const OWNER_SECTIONS: readonly { id: OwnerSection; label: string; href: string }[] = [
  { id: 'overview', label: 'Overview', href: '/owner' },
  { id: 'accounts', label: 'Accounts', href: '/owner/accounts' },
  { id: 'apps', label: 'Provider apps', href: '/owner/apps' },
  { id: 'policy', label: 'Policy', href: '/owner/policy' },
  { id: 'tools', label: 'Tools', href: '/owner/tools' },
  { id: 'web-tools', label: 'Web tools', href: '/owner/web-tools' },
  { id: 'mail-filter', label: 'Mail filter', href: '/owner/mail-filter' },
  { id: 'settings', label: 'Settings', href: '/owner/settings' },
  { id: 'changes', label: 'Changes', href: '/owner/changes' },
  { id: 'activity', label: 'Activity', href: '/owner/activity' },
  { id: 'security', label: 'Security', href: '/owner/security' },
];

/** The navigation with the current page marked (aria-current="page"). */
export function ownerNav(current: OwnerSection): string {
  const links = OWNER_SECTIONS.map((s) => `<a href="${s.href}"${s.id === current ? ' aria-current="page"' : ''}>${esc(s.label)}</a>`).join('');
  return `<div class="tabbar"><nav class="tabs" aria-label="Owner panel sections">${links}</nav></div>`;
}

/** The notice banner for a `?notice=` code: a fixed text, or nothing for an unknown code. */
export function noticeBanner(code: string | null): string {
  const text = code !== null && Object.prototype.hasOwnProperty.call(NOTICES, code) ? NOTICES[code] : undefined;
  return text !== undefined ? `<p class="notice" id="notice" role="status">${esc(text)}</p>\n` : '';
}

/** Shown on the Overview and Accounts pages while the stored mail filter settings cannot be applied (OwnerFrame.mailFilterUnreadable). */
export const MAIL_FILTER_UNREADABLE_TEXT = 'The mail filter’s settings cannot be read, so Claude cannot read mail. To fix it, undo the change on the Changes page (it needs your passkey). If panel settings are switched off for this deployment, switch them on and deploy first.';

/** The one line per mail account the Accounts and Overview pages show, by the filter's state for it. */
export const MAIL_FILTER_STATE_TEXT: Readonly<Record<MailFilterStateView, string>> = Object.freeze({
  on: 'Mail filter: on. Claude does not see the mail it catches.',
  off: 'No mail filter: Claude sees all the mail it may read.',
  unreadable: 'Mail filter: its settings cannot be read, so Claude cannot read this mail.',
  unavailable: 'Mail filter: unavailable right now.',
});

/** The link to the Mail filter page for one account. */
export function mailFilterHref(account: string): string {
  return `/owner/mail-filter?account=${encodeURIComponent(account)}`;
}

/** The line about one account's mail filter, with its link (HTML, every value escaped). */
export function mailFilterLine(account: string, state: MailFilterStateView): string {
  const text = Object.prototype.hasOwnProperty.call(MAIL_FILTER_STATE_TEXT, state) ? MAIL_FILTER_STATE_TEXT[state] : MAIL_FILTER_STATE_TEXT.unavailable;
  return `<span data-mail-filter="${esc(state)}">${esc(text)}</span> <a href="/owner/mail-filter?account=${esc(encodeURIComponent(account))}">Mail filter</a>`;
}

/**
 * One owner page: header (host, session end, Sign out), navigation, notice banner, the page title and lead line, then
 * the body. Every owner page keeps <body data-page="owner"> (the inline script's dispatch key: confirm dialogs and the
 * passkey button) and adds data-section for the current page. Referrer policy is same-origin because of the POST forms.
 */
export function ownerShell(section: OwnerSection, title: string, lead: string, v: OwnerFrame, nonce: string, body: string): string {
  const head = `<header class="top"><div class="in">
<div class="brand">Pyramid <code>${esc(v.hostname)}</code></div>
<div class="who"><span>Signed in · session ends ${esc(fmtTime(v.sessionExpiresAt))}</span>${actionForm(v, 'logout', 'Sign out')}</div>
</div></header>
${ownerNav(section)}
`;
  const filterBroken = v.mailFilterUnreadable === true && (section === 'overview' || section === 'accounts')
    ? `<p class="warn" id="mail-filter-unreadable">${esc(MAIL_FILTER_UNREADABLE_TEXT)}</p>\n` : '';
  const main = `${noticeBanner(v.notice)}${filterBroken}<h1>${esc(title)}</h1>
${lead !== '' ? `<p class="lead">${esc(lead)}</p>\n` : ''}${body}`;
  return layout(`${title} · Pyramid owner`, 'owner', nonce, main, true, 'same-origin', { bodyAttrs: ` data-section="${esc(section)}"`, before: head });
}
