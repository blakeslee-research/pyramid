// Server-rendered HTML (DESIGN §5.1, SEC-10). Every interpolated value goes through htmlEscape, including values
// we generated ourselves; structured data for the script travels in escaped data-* attributes. The only script
// and style blocks carry the per-response nonce, and there are no inline event handlers, so the strict CSP set
// by htmlResponse holds. Pages are returned as strings; callers wrap them with htmlResponse(html, nonce).
import type { Family } from '../core/config';
import { htmlEscape as esc } from '../core/http';
import type { AuditEntry, BackupMeta, ControlState, StorageStats } from '../core/state';
import { WEBAUTHN_HELPERS_JS } from './browser-js';

export interface ConsentView {
  clientName: string;
  clientId: string;
  /** CIMD clients only: the verified domain of the client id URL. */
  clientDomain?: string;
  redirectHost: string;
  redirectIsLoopback: boolean;
  /** The scopes the client asked for (display only; the grant is always ['mcp']). */
  requestedScope: readonly string[];
  resource: string;
  handle: string;
  /** PublicKeyCredentialRequestOptionsJSON for navigator.credentials.get(). */
  options: unknown;
  // No arming information: the page is the same whether or not a connection is armed (review R-5).
}

export interface OwnerGrantView { id: string; clientId: string; scope: readonly string[]; createdAt: number; expiresAt: number | null }
/**
 * Own mode: the redirect URIs registered on the active OAuth client (fixed when it was created), looked up through the
 * provider. 'no_client': none created yet; 'client_missing': the pinned client id is not in the provider's store;
 * 'lookup_failed': the store could not be read.
 */
export type RegisteredRedirectsView = { state: 'registered'; uris: readonly string[] } | { state: 'no_client' }
  | { state: 'client_missing' } | { state: 'lookup_failed' };
export interface OwnerPasskeyView { id: string; name: string; createdAt: number; lastUsedAt: number | null }
export interface OwnerFamilyView { family: Family; flag: boolean; effective: boolean }

export interface OwnerView {
  now: number;
  csrf: string;
  /** Single-use token shared by every form of this rendered page (session.ts issueActionToken). */
  actionToken: string;
  sessionExpiresAt: number;
  hostname: string;
  control: ControlState;
  /** A fixed notice code from NOTICES (unknown codes render nothing). */
  notice: string | null;
  mode: 'own' | 'cimd';
  cimdClientIds: readonly string[];
  /** The CONFIGURED redirect URIs (DEFAULT + OAUTH_EXTRA_REDIRECT_URI): what a newly created client registers. */
  redirectUris: readonly string[];
  /** Own mode: what the active client actually has registered (null in CIMD mode, or when not looked up). */
  registeredRedirects?: RegisteredRedirectsView | null;
  grants: readonly OwnerGrantView[];
  grantsTruncated: boolean;
  passkeys: readonly OwnerPasskeyView[];
  families: readonly OwnerFamilyView[];
  allowlist: readonly string[];
  writableSharedCalendars: readonly string[];
  ip: { enforce: boolean; cidrs: readonly string[] };
  /** Read-only limits; null = an optional daily cap the owner has not set (shown as "no daily cap"). */
  limits: Readonly<Record<string, number | null>>;
  timeZone: string;
  problems: readonly string[];
  audit: readonly AuditEntry[];
  backups: readonly BackupMeta[];
  /** What the state object holds against its storage bounds (null: could not be read; undefined: not shown). */
  storage?: StorageStats | null;
  /** Linked work mail accounts (DESIGN §14); undefined: section not shown. */
  linked?: readonly LinkedAccountView[];
  /** Per-account health (GATEWAY-DESIGN §14; today only `icloud`): null when it could not be read; undefined: not shown. */
  health?: readonly AccountHealthView[] | null;
  /** Where mail_update's `remove` sends mail (owner decision 44): null when it could not be read; undefined: not shown. */
  mailRemove?: 'archive' | 'trash' | null;
}

/** One account's health line: its last successful sign-in and its last error (a code, never upstream text). */
export interface AccountHealthView { account: string; lastOkAt: number | null; lastErrorCode: string | null; lastErrorAt: number | null }

/** The linking area while linking is switched off (GATEWAY-P4b plan §3). */
export const LINKING_PAUSED_NOTE = 'Linking returns in a later update.';
/** The health line when nothing has been recorded for an account yet. */
export const HEALTH_NO_DATA_TEXT = 'no data yet';
/** The health line when the health could not be read. */
export const HEALTH_UNAVAILABLE_TEXT = 'Health is unavailable right now.';

/** One linked-account provider on the owner page. `link` null: not linked; `linkState` null: the DO could not be read. */
export interface LinkedAccountView {
  provider: 'm365' | 'gmail'; name: string;
  /** The configured work address, or null when the provider is not configured. */
  address: string | null;
  /** Variables, client secret and LINKED_TOKEN_KEY are all in place. */
  linkable: boolean;
  /** The read switch is on and the provider is linkable (agents can use it once linked). */
  enabled: boolean;
  link: { address: string; linkedAt: number; updatedAt: number } | null;
  linkStateUnavailable?: boolean;
}

export interface ClientCreatedView { clientId: string; clientSecret: string; rotated: boolean; oldClientRemovalFailed: boolean }

/** Fixed texts for `?notice=` codes; nothing from the query string is ever reflected. */
export const NOTICES: Readonly<Record<string, string>> = Object.freeze({
  enrolled: 'Passkey enrolled. Add a second passkey now, on another device, so that losing one does not lock you out.',
  'revoke-failed': 'Passkey enrolled. The earlier OAuth grants no longer work, but deleting them failed: click “Revoke all grants” below to remove them.',
  'passkey-added': 'Passkey added.',
  'passkey-deleted': 'Passkey deleted.',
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
  'linked-m365': 'Microsoft 365 account linked (read-only).',
  'linked-gmail': 'Gmail account linked (read-only).',
  'unlinked-m365': 'Microsoft 365 account unlinked: the bridge deleted its stored token. To revoke the app\'s access entirely, also remove it under My Apps (myapps.microsoft.com).',
  'unlinked-gmail': 'Gmail account unlinked: the bridge deleted its stored token. To revoke the app\'s access entirely, also remove it under Google Account → Security → Third-party connections.',
  'unlink-none': 'That account was not linked.',
  'link-invalid': 'Unknown account type.',
  'mail-remove-archive': 'Removed mail now goes to Archive.',
  'mail-remove-trash': 'Removed mail now goes to Trash. iCloud deletes messages in Trash after about 30 days.',
});

/** Owner page: the configured redirect URIs differ from those registered on the active client (own mode). */
export const REDIRECT_MISMATCH_TEXT = 'The redirect URIs configured for this bridge (OAUTH_EXTRA_REDIRECT_URI) differ from the ones '
  + 'registered on the active OAuth client, so the configuration change has no effect yet: a client keeps the redirect URIs it was '
  + 'created with. Rotate the OAuth client below, then re-add the connector in Claude with the new client ID and secret '
  + '(click Connect Claude now first).';
/** Owner page: the pinned client id is not in the provider's store (own mode). */
export const CLIENT_MISSING_TEXT = 'The active OAuth client was not found in the provider\'s store, so Claude cannot connect with it. '
  + 'Rotate the OAuth client below, then re-add the connector in Claude with the new client ID and secret.';
/** Owner page: the client could not be looked up (own mode). */
export const CLIENT_LOOKUP_FAILED_TEXT = 'The active OAuth client could not be read just now, so its registered redirect URIs are not shown. Reload the page to try again.';
/** Owner page, under the grant list. */
export const GRANTS_LAG_TEXT = 'This list is read from Workers KV, which is eventually consistent: a grant created or revoked in the '
  + 'last minute or so may be missing from it, or still be shown. “Revoke all grants” takes effect immediately either way.';
/** Owner page: shown when the state object's storage figures could not be read. */
export const STORAGE_UNAVAILABLE_TEXT = 'Storage figures are unavailable right now.';
/** Owner page, "Removed mail": under the current setting, whatever it is. */
export const REMOVED_MAIL_NOTE = 'Drafts always go to Trash. Mail you explicitly ask to put in Trash still goes there, and the bridge never '
  + 'deletes anything permanently. If Archive is chosen and your iCloud account has no Archive folder, removing is refused and nothing moves.';
/** Owner page, "Removed mail": the setting could not be read (no switch is offered). */
export const REMOVED_MAIL_UNAVAILABLE_TEXT = 'Where removed mail goes is unavailable right now.';
/** Owner page, "Removed mail": the confirmation before switching to Trash (switching back to Archive asks nothing). */
export const REMOVED_MAIL_TRASH_CONFIRM = 'Send removed mail to Trash from now on? iCloud deletes messages in Trash after about 30 days.';

/** The "Removed mail" section (owner decision 44): the current setting and one button to switch to the other value. */
function removedMailSection(v: OwnerView): string {
  if (v.mailRemove === undefined) return '';
  const lead = 'When you ask your AI client to remove or delete an email, it goes to';
  const current = v.mailRemove === null
    ? `<p id="mail-remove">${esc(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`
    : `<p id="mail-remove" data-mail-remove="${esc(v.mailRemove)}">${v.mailRemove === 'trash'
      ? `${esc(lead)} <strong>Trash</strong> (iCloud deletes messages in Trash after about 30 days). ${actionForm(v, 'mail-remove-archive', 'Send to Archive instead')}`
      : `${esc(lead)} <strong>Archive</strong>. ${actionForm(v, 'mail-remove-trash', 'Send to Trash instead', { confirm: REMOVED_MAIL_TRASH_CONFIRM })}`}</p>`;
  return `<h2>Removed mail</h2>
${current}
<p id="mail-remove-note">${esc(REMOVED_MAIL_NOTE)}</p>
`;
}

/** 1234567 → '1,234,567' (fixed format, independent of any locale). */
function fmtInt(n: number): string {
  return Number.isSafeInteger(n) ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : '—';
}

/** '1 backup', '2 backups', '1,000 backups'. */
function plural(n: number, noun: string): string {
  return `${fmtInt(n)} ${noun}${n === 1 ? '' : 's'}`;
}

/** The storage lines under the audit and backup views; a store at ≥ 90 % of its bound is highlighted. */
function storageLine(s: StorageStats | null | undefined, which: 'audit' | 'backups'): string {
  if (s === undefined) return '';
  if (s === null) return `<p id="${which}-storage">${esc(STORAGE_UNAVAILABLE_TEXT)}</p>`;
  if (which === 'audit') {
    const text = `Stored: ${plural(s.auditRows, 'audit row')}. At most ${fmtInt(s.auditMaxRows)} are kept, each for 30 days; beyond that the oldest are dropped.`;
    return `<p id="audit-storage"${s.auditRows * 10 >= s.auditMaxRows * 9 ? ' class="warn"' : ''}>${esc(text)}</p>`;
  }
  const text = `Stored: ${plural(s.backups, 'backup')}, ${fmtInt(s.backupBytes)} bytes of at most ${fmtInt(s.backupMaxBytes)}. Each is kept `
    + '30 days; while the total would exceed the bound, calendar and contact changes that need a backup are refused until older backups expire.';
  return `<p id="backups-storage"${s.backupBytes * 10 >= s.backupMaxBytes * 9 ? ' class="warn"' : ''}>${esc(text)}</p>`;
}

/** The state object's schema line (GATEWAY-DESIGN §13.7). 'unavailable' when the figures could not be read or the object
 *  runs older code that does not report them. */
function schemaLine(s: StorageStats | null | undefined): string {
  if (s === undefined) return '';
  const ok = (n: number | undefined): n is number => typeof n === 'number' && Number.isSafeInteger(n);
  const text = s !== null && ok(s.schemaVersion) && ok(s.minReader) && ok(s.codeVersion)
    ? `Storage schema v${s.schemaVersion} (oldest compatible code: v${s.minReader}; this code: v${s.codeVersion})`
    : 'Storage schema: unavailable';
  return `<p id="schema-version">${esc(text)}</p>`;
}

/** Order-insensitive equality of two URI lists. */
function sameUriSet(a: readonly string[], b: readonly string[]): boolean {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((u) => y.has(u));
}

/** The "Redirect URIs" rows of the OAuth client section, and a warning paragraph when one is due. */
function redirectRows(v: OwnerView): { rows: string; warning: string } {
  const codes = (uris: readonly string[]): string => (uris.length === 0 ? 'none' : uris.map((u) => `<code>${esc(u)}</code>`).join('<br>'));
  const r = v.mode === 'own' ? v.registeredRedirects : null;
  if (r === null || r === undefined) return { rows: `<dt>Redirect URIs</dt><dd>${codes(v.redirectUris)}</dd>`, warning: '' };
  switch (r.state) {
    case 'registered': {
      const differs = !sameUriSet(r.uris, v.redirectUris);
      return {
        rows: `<dt>Redirect URIs</dt><dd>${codes(r.uris)}</dd>${differs ? `<dt>Configured redirect URIs</dt><dd>${codes(v.redirectUris)}</dd>` : ''}`,
        warning: differs ? `<p class="warn" id="redirect-mismatch">${esc(REDIRECT_MISMATCH_TEXT)}</p>` : '',
      };
    }
    case 'no_client':
      return { rows: `<dt>Redirect URIs</dt><dd>${codes(v.redirectUris)} (registered when the client is created)</dd>`, warning: '' };
    case 'client_missing':
      return {
        rows: `<dt>Redirect URIs</dt><dd>unknown (client not found)</dd><dt>Configured redirect URIs</dt><dd>${codes(v.redirectUris)}</dd>`,
        warning: `<p class="warn" id="client-missing">${esc(CLIENT_MISSING_TEXT)}</p>`,
      };
    case 'lookup_failed':
      return {
        rows: `<dt>Redirect URIs</dt><dd>unavailable</dd><dt>Configured redirect URIs</dt><dd>${codes(v.redirectUris)}</dd>`,
        warning: `<p class="warn" id="client-lookup-failed">${esc(CLIENT_LOOKUP_FAILED_TEXT)}</p>`,
      };
  }
}

const CSS = `
:root{color-scheme:light dark;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.45}
body{margin:0;padding:1.5rem;max-width:62rem}
h1{font-size:1.4rem;margin:.2rem 0 1rem}h2{font-size:1.1rem;margin:1.8rem 0 .6rem;border-bottom:1px solid #8884;padding-bottom:.2rem}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{text-align:left;padding:.25rem .5rem;border-bottom:1px solid #8883;vertical-align:top}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
.warn{border:2px solid #c60;padding:.6rem .8rem;border-radius:.4rem}
.notice{border:1px solid #2a7;padding:.5rem .8rem;border-radius:.4rem}
.danger{border:2px solid #c22;padding:.6rem .8rem;border-radius:.4rem}
form.inline{display:inline}button{font:inherit;padding:.35rem .8rem;margin:.15rem .2rem .15rem 0;cursor:pointer}
input{font:inherit;padding:.3rem}label{display:block;margin:.5rem 0}
.status{min-height:1.4em;font-weight:600}
.on{color:#c22;font-weight:700}.off{color:#2a7}
`;

/**
 * Document referrer policy. `no-referrer` everywhere except pages with same-origin <form method="post">: under
 * `no-referrer` (the base header) browsers send `Origin: null` on form POSTs (Fetch, "append a request Origin
 * header"), which the owner endpoints' same-Origin check rightly refuses. `same-origin` restores the real Origin
 * for our own requests and still sends nothing to any other origin; the meta element overrides the header.
 */
type DocReferrerPolicy = 'no-referrer' | 'same-origin';

function layout(title: string, page: string, nonce: string, body: string, withScript: boolean, referrer: DocReferrerPolicy = 'no-referrer'): string {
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
<body data-page="${esc(page)}">
<main>
${body}
</main>
${withScript ? `<script nonce="${n}">${WEBAUTHN_HELPERS_JS}</script>` : ''}
</body>
</html>
`;
}

function fmtTime(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
  try {
    return `${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  } catch {
    return '—';
  }
}

/** JSON for a data-* attribute (escaped by the caller's esc()). */
function json(v: unknown): string {
  return JSON.stringify(v ?? null);
}

export function consentPage(v: ConsentView, nonce: string): string {
  const requested = v.requestedScope.length > 0 ? v.requestedScope.map((s) => `<code>${esc(s)}</code>`).join(' ') : '<em>none</em>';
  const body = `
<h1>Connect Claude to this bridge?</h1>
<p class="warn"><strong>Approve only if you started this connection from your own Claude a moment ago.</strong>
If you did not start it yourself, or someone sent you this link, click Deny: someone may be trying to trick you into
granting access to your mail, calendar and contacts.</p>
<dl>
<dt>Client</dt><dd>${esc(v.clientName)}</dd>
${v.clientDomain !== undefined ? `<dt>Client domain</dt><dd><strong>${esc(v.clientDomain)}</strong></dd>` : ''}
<dt>Client ID</dt><dd><code>${esc(v.clientId)}</code></dd>
<dt>Access is sent to</dt><dd><strong>${esc(v.redirectHost)}</strong></dd>
<dt>Access granted</dt><dd><code>mcp</code>: every tool this bridge exposes (requested: ${requested})</dd>
<dt>Resource</dt><dd><code>${esc(v.resource)}</code></dd>
</dl>
${v.redirectIsLoopback ? '<p class="danger"><strong>This sends access to an app on a local computer.</strong> Continue only if you started it yourself.</p>' : ''}
<p>Consent is never remembered: every connection asks for your passkey again.</p>
<div id="ceremony" data-handle="${esc(v.handle)}" data-options="${esc(json(v.options))}">
<button id="approve" type="button">Approve with passkey</button>
<button id="deny" type="button">Deny</button>
</div>
<p id="status" class="status" role="status" aria-live="polite"></p>`;
  return layout('Approve connection', 'consent', nonce, body, true);
}

export function setupPage(nonce: string): string {
  const body = `
<h1>Enroll the owner passkey</h1>
<p>Enter the <code>SETUP_TOKEN</code> you set with <code>wrangler secret put</code>, then create a passkey.</p>
<p class="warn">Completing setup replaces every enrolled passkey, signs out every owner session, disarms the
connection and revokes every OAuth grant.</p>
<label>Setup token <input id="setup-token" type="password" autocomplete="off" spellcheck="false" maxlength="512"></label>
<label>Passkey name (optional) <input id="passkey-name" type="text" autocomplete="off" maxlength="64"></label>
<button id="enroll" type="button">Create passkey</button>
<p id="status" class="status" role="status" aria-live="polite"></p>
<p>Afterwards run <code>wrangler secret delete SETUP_TOKEN</code>.</p>`;
  return layout('Bridge setup', 'setup', nonce, body, true);
}

export function loginPage(nonce: string, notice: string | null = null): string {
  const text = notice === 'session-expired' ? 'Your session ended. Sign in again.' : null;
  const body = `
<h1>Owner sign-in</h1>
${text !== null ? `<p class="notice">${esc(text)}</p>` : ''}
<p>Sign in with one of the passkeys enrolled for this bridge.</p>
<button id="login" type="button">Sign in with passkey</button>
<p id="status" class="status" role="status" aria-live="polite"></p>`;
  return layout('Owner sign-in', 'login', nonce, body, true);
}

/** A local error page; `link` (a same-origin path we choose, never request data) adds one way onwards. */
export function errorPage(message: string, nonce: string, link?: { href: string; text: string }): string {
  const body = `
<h1>Cannot continue</h1>
<p class="warn">${esc(message)}</p>
${link !== undefined ? `<p><a href="${esc(link.href)}">${esc(link.text)}</a></p>` : ''}`;
  return layout('Cannot continue', 'error', nonce, body, false);
}

export function clientCreatedPage(v: ClientCreatedView, nonce: string): string {
  const body = `
<h1>${v.rotated ? 'OAuth client rotated' : 'OAuth client created'}</h1>
<p class="danger"><strong>Copy the client secret now.</strong> It is shown exactly once and cannot be retrieved later.</p>
<dl>
<dt>Client ID</dt><dd><code id="client-id">${esc(v.clientId)}</code></dd>
<dt>Client secret</dt><dd><code id="client-secret">${esc(v.clientSecret)}</code></dd>
</dl>
${v.rotated ? '<p>The previous client can no longer authenticate; its grants were revoked. Re-add the connector in Claude with the new values (arm the connection first).</p>' : '<p>Next: click <strong>Connect Claude now</strong> on the owner page, then add the custom connector in Claude with these values.</p>'}
${v.oldClientRemovalFailed ? '<p class="warn">The previous client record could not be fully removed. It can no longer authenticate here; use “Revoke all grants” on the owner page to be sure none of its grants survive.</p>' : ''}
<p><a href="/owner">Back to the owner page</a></p>`;
  return layout('OAuth client', 'client', nonce, body, false);
}

/**
 * After the work provider's sign-in (link-account.ts): the session cookie is SameSite=Strict and was not sent with the
 * provider's redirect, so linking finishes with this same-origin form. 'same-origin' referrer: the POST must carry Origin.
 */
export function linkFinishPage(v: { providerName: string; address: string; code: string; state: string }, nonce: string): string {
  const body = `
<h1>Finish linking ${esc(v.providerName)}</h1>
<p>Link the ${esc(v.providerName)} account <strong>${esc(v.address)}</strong> to this bridge, read-only?</p>
<p class="warn">Continue only if you started linking from your own owner page a moment ago.</p>
<form method="post" action="/owner/link/finish"><input type="hidden" name="code" value="${esc(v.code)}"><input type="hidden" name="state" value="${esc(v.state)}"><button type="submit">Finish linking</button></form>
<p><a href="/owner">Cancel</a></p>`;
  return layout('Finish linking', 'link-finish', nonce, body, false, 'same-origin');
}

/**
 * The linking area while linking is switched off: the interim note, then each configured work account (and any account
 * still holding a link) with its link status. There is no Link button; Unlink stays for an existing link.
 */
function linkedSection(v: OwnerView, t: FormTokens): string {
  const shown = (v.linked ?? []).filter((a) => a.address !== null || a.link !== null);
  const rows = shown.map((a) => {
    let status: string;
    let actions = '';
    if (a.linkStateUnavailable === true) status = 'status unavailable';
    else if (a.link === null) status = 'not linked';
    else status = `linked as <code>${esc(a.link.address)}</code> since ${esc(fmtTime(a.link.linkedAt))}`;
    if (a.link !== null) actions += actionForm(t, 'linked-unlink', 'Unlink', { fields: { provider: a.provider }, confirm: `Unlink ${a.name}? Agents lose access to it at once.` });
    return `<tr><td>${esc(a.name)}</td><td>${a.address === null ? 'not configured' : `<code>${esc(a.address)}</code>`}</td><td>${onOff(a.enabled, 'on', 'off')}</td><td>${status}</td><td>${actions}</td></tr>`;
  }).join('');
  const table = shown.length === 0
    ? '<p>No work account is configured.</p>'
    : `<table><thead><tr><th>Account</th><th>Configured address</th><th>Agent access</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  return `<p class="notice" id="linking-paused">${esc(LINKING_PAUSED_NOTE)}</p>
${table}
<p>Read-only: agents can list folders, search and read mail of a linked account, never change, send or delete. The bridge keeps only a sealed refresh token. Agent access also needs the account's <code>CAP_*_MAIL_READ</code> switch.</p>`;
}

/** The display name of an account on the health line. */
function accountLabel(account: string): string {
  return account === 'icloud' ? 'iCloud' : account;
}

/** One `<dt>/<dd>` per account: last successful sign-in, last error and when; "no data yet" before anything is recorded. */
function healthRows(health: readonly AccountHealthView[] | null): string {
  if (health === null) return `<dt>Account health</dt><dd>${esc(HEALTH_UNAVAILABLE_TEXT)}</dd>`;
  return health.map((h) => {
    let text: string;
    if (h.lastOkAt === null && h.lastErrorAt === null) text = esc(HEALTH_NO_DATA_TEXT);
    else {
      text = `last successful sign-in ${h.lastOkAt === null ? 'none recorded' : esc(fmtTime(h.lastOkAt))}`;
      if (h.lastErrorAt !== null) {
        const current = h.lastOkAt === null || h.lastErrorAt > h.lastOkAt;
        text += ` · last error <code>${esc(h.lastErrorCode ?? 'unknown')}</code> at ${esc(fmtTime(h.lastErrorAt))}${current ? ' (since the last success)' : ''}`;
      }
    }
    return `<dt>${esc(accountLabel(h.account))} sign-in health</dt><dd data-health="${esc(h.account)}">${text}</dd>`;
  }).join('\n');
}

/** The two tokens every owner form carries: the session's CSRF token and this page's single-use action token. */
interface FormTokens { csrf: string; actionToken: string }

function actionForm(t: FormTokens, action: string, label: string, opts: { fields?: Record<string, string>; confirm?: string } = {}): string {
  const fields = Object.entries(opts.fields ?? {})
    .map(([k, val]) => `<input type="hidden" name="${esc(k)}" value="${esc(val)}">`).join('');
  const confirm = opts.confirm !== undefined ? ` data-confirm="${esc(opts.confirm)}"` : '';
  return `<form class="inline" method="post" action="/owner/action"${confirm}><input type="hidden" name="csrf" value="${esc(t.csrf)}"><input type="hidden" name="at" value="${esc(t.actionToken)}"><input type="hidden" name="action" value="${esc(action)}">${fields}<button type="submit">${esc(label)}</button></form>`;
}

function onOff(on: boolean, onText = 'ON', offText = 'off'): string {
  return on ? `<span class="on">${esc(onText)}</span>` : `<span class="off">${esc(offText)}</span>`;
}

export function ownerPage(v: OwnerView, nonce: string): string {
  const c = v.control;
  const noticeText = v.notice !== null && Object.prototype.hasOwnProperty.call(NOTICES, v.notice) ? NOTICES[v.notice] : undefined;
  const armed = c.connectArmedUntil !== null && c.connectArmedUntil > v.now;

  const grants = v.grants.length === 0
    ? '<p>No grants.</p>'
    : `<table><thead><tr><th>Grant</th><th>Client</th><th>Scope</th><th>Created</th><th>Expires</th><th></th></tr></thead><tbody>${v.grants.map((g) => `<tr><td><code>${esc(g.id)}</code></td><td><code>${esc(g.clientId)}</code></td><td>${esc(g.scope.join(' '))}</td><td>${esc(fmtTime(g.createdAt))}</td><td>${esc(fmtTime(g.expiresAt))}</td><td>${actionForm(v, 'grant-revoke', 'Revoke', { fields: { grantId: g.id }, confirm: 'Revoke this grant? Claude must reconnect (with arming) afterwards.' })}</td></tr>`).join('')}</tbody></table>${v.grantsTruncated ? '<p>Only the first 100 grants are listed.</p>' : ''}`;

  const passkeys = `<table><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>${v.passkeys.map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(fmtTime(p.createdAt))}</td><td>${esc(fmtTime(p.lastUsedAt))}</td><td>${v.passkeys.length > 1 ? actionForm(v, 'passkey-delete', 'Delete', { fields: { credentialId: p.id }, confirm: 'Delete this passkey?' }) : ''}</td></tr>`).join('')}</tbody></table>`;

  const families = `<table><thead><tr><th>Family</th><th>Switch</th><th>Effective</th></tr></thead><tbody>${v.families.map((f) => `<tr><td><code>${esc(f.family)}</code></td><td>${onOff(f.flag, 'on', 'off')}</td><td>${onOff(f.effective, 'on', 'off')}</td></tr>`).join('')}</tbody></table>`;

  const list = (items: readonly string[], empty: string): string => (items.length === 0 ? `<p>${esc(empty)}</p>` : `<ul>${items.map((i) => `<li><code>${esc(i)}</code></li>`).join('')}</ul>`);

  const audit = v.audit.length === 0
    ? '<p>No write calls recorded in the last 30 days.</p>'
    : `<table><thead><tr><th>Time</th><th>Tool</th><th>Outcome</th><th>Decision</th><th>Targets</th><th>Correlation</th></tr></thead><tbody>${v.audit.map((a) => `<tr><td>${esc(fmtTime(a.at))}</td><td><code>${esc(a.tool)}</code></td><td>${esc(a.outcome)}</td><td>${esc(a.decision ?? '')}</td><td class="mono">${a.targets.map((t) => esc(t)).join('<br>')}</td><td><code>${esc(a.cid)}</code></td></tr>`).join('')}</tbody></table>`;

  const backups = v.backups.length === 0
    ? '<p>No backups in the last 30 days.</p>'
    : `<table><thead><tr><th>Time</th><th>Kind</th><th>Operation</th><th>Target</th><th>Bytes</th><th></th></tr></thead><tbody>${v.backups.map((b) => `<tr><td>${esc(fmtTime(b.at))}</td><td>${esc(b.kind)}</td><td>${esc(b.op)}</td><td class="mono">${esc(b.target)}</td><td>${esc(String(b.bytes))}</td><td><a href="/owner/backup/${esc(String(b.id))}">Download</a></td></tr>`).join('')}</tbody></table>`;

  const limits = Object.entries(v.limits).map(([k, n]) => `<dt>${esc(k)}</dt><dd>${n === null ? 'no daily cap' : esc(String(n))}</dd>`).join('');
  const redirects = redirectRows(v);

  const body = `
<h1>iCloud MCP Bridge: owner</h1>
<p><code>${esc(v.hostname)}</code> · session ends ${esc(fmtTime(v.sessionExpiresAt))} ${actionForm(v, 'logout', 'Sign out')}</p>
${noticeText !== undefined ? `<p class="notice" id="notice">${esc(noticeText)}</p>` : ''}
${v.passkeys.length < 2 ? '<p class="danger"><strong>Only one passkey is enrolled.</strong> Add a second passkey on another device below; losing the only passkey means recovery through a new SETUP_TOKEN.</p>' : ''}

<h2>Status</h2>
<dl>
<dt>Kill switch</dt><dd>${onOff(c.killSwitch)} ${c.killSwitch ? actionForm(v, 'kill-off', 'Turn off') : actionForm(v, 'kill-on', 'Turn ON', { confirm: 'Turn the kill switch on? /mcp and /token will answer 503.' })}</dd>
<dt>iCloud circuit breaker</dt><dd>${c.circuit.open ? `<span class="on">OPEN</span> since ${esc(fmtTime(c.circuit.openedAt))}` : '<span class="off">closed</span>'} (consecutive failures: ${esc(String(c.circuit.consecutiveFailures))}) ${actionForm(v, 'circuit-reset', 'Reset')}</dd>
${v.health !== undefined ? `${healthRows(v.health)}\n` : ''}<dt>Configuration problems</dt><dd>${v.problems.length === 0 ? 'none' : v.problems.map((p) => `<code>${esc(p)}</code>`).join(' ')}</dd>
</dl>

<h2>Connect Claude</h2>
<p>${armed ? `Armed until <strong>${esc(fmtTime(c.connectArmedUntil))}</strong>. ${actionForm(v, 'connect-disarm', 'Disarm')}` : `Not armed. ${actionForm(v, 'connect-arm', 'Connect Claude now')}`}</p>
<p>A connection (or reconnection) is accepted only within 10 minutes of clicking <strong>Connect Claude now</strong>, and only with your passkey. Start it from your own Claude; never approve a consent page that someone else sent you.</p>

${removedMailSection(v)}<h2>OAuth client</h2>
<dl>
<dt>Mode</dt><dd><code>${esc(v.mode)}</code></dd>
<dt>Active client ID</dt><dd>${v.mode === 'own' ? (c.oauthClientId !== null ? `<code>${esc(c.oauthClientId)}</code>` : 'none') : v.cimdClientIds.map((id) => `<code>${esc(id)}</code>`).join(' ')}</dd>
${redirects.rows}
</dl>
${redirects.warning}
<p>${actionForm(v, 'client-rotate', c.oauthClientId === null ? 'Create OAuth client' : 'Rotate OAuth client', { confirm: c.oauthClientId === null ? 'Create the OAuth client? Its secret is shown once.' : 'Rotate the OAuth client? The current client and all of its grants stop working.' })}</p>

<h2>Grants</h2>
${grants}
<p>${actionForm(v, 'grants-revoke-all', 'Revoke all grants', { confirm: 'Revoke every grant? Claude must reconnect (with arming) afterwards.' })}</p>
<p id="grants-lag">${esc(GRANTS_LAG_TEXT)}</p>

${v.linked !== undefined ? `<h2>Linked work accounts</h2>\n${linkedSection(v, v)}\n` : ''}
<h2>Passkeys</h2>
${passkeys}
<label>New passkey name (optional) <input id="new-passkey-name" type="text" maxlength="64" autocomplete="off"></label>
<button id="add-passkey" type="button" data-csrf="${esc(v.csrf)}">Add a passkey</button>
<p id="passkey-status" class="status" role="status" aria-live="polite"></p>

<h2>Capabilities (read-only; deploy-time configuration)</h2>
${families}

<h2>Outbound allowlist (read-only)</h2>
${list(v.allowlist, 'Empty: every email becomes a draft.')}
<h3>Writable shared calendars</h3>
${list(v.writableSharedCalendars, 'None.')}
<h3>IP allowlist for /mcp and /token</h3>
<p>${v.ip.enforce ? 'Enforced' : '<span class="on">OFF</span>'}</p>
${list(v.ip.cidrs, 'None.')}
<h3>Limits</h3>
<dl>${limits}<dt>Owner time zone</dt><dd><code>${esc(v.timeZone)}</code></dd></dl>

<h2>Audit (latest 100 write calls)</h2>
${audit}
${storageLine(v.storage, 'audit')}

<h2>Backups (30 days)</h2>
${backups}
${storageLine(v.storage, 'backups')}
${schemaLine(v.storage)}`;
  return layout('Bridge owner', 'owner', nonce, body, true, 'same-origin');
}

/** The public root page: a name and nothing else, so clients that read the homepage can find the icon. */
export function indexPage(nonce: string): string {
  return layout('Pyramid', 'index', nonce, '\n<h1>Pyramid</h1>', false);
}
