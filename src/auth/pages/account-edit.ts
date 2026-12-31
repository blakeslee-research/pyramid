// The account editor (GET /owner/account): add an account (?new=1), change one (?id=<account>: name, switches, the address
// hint, its own send allowlist and daily limits, sign in, remove) or restrict iCloud and set its app-specific password
// (?id=icloud). Accounts at other providers have their own page (./provider-account). Every form posts to the
// confirm page first (settingsForm), which says exactly what will change and whether it lets Claude do more. Also the page
// shown after an account was removed: the clean-up step and its result. Pure functions of their view models; every value is
// escaped.
import {
  capLabel, checkField, esc, fmtTime, hiddenFields, onOff, ownerShell, providerName, selectField, settingsButton, settingsForm, textField,
  tokenKeyBanner, type FormTokens,
} from './layout';
import { signInBlock, signsInThrough, switchesSummary } from './accounts';
import type { AccountEditView, ICloudPasswordView, ICloudSwitchesView, PanelAccountView, RemoveCleanupView, SwitchesView } from './types';

export const ACCOUNT_UNAVAILABLE_TEXT = 'This account could not be read just now, or it does not exist. Go back to the Accounts page and try again.';
export const NEW_ACCOUNT_DRAFTS_TEXT = 'A new account starts with everything switched on. Emails to people who are not on the send allowlist (Policy page) are saved as drafts instead of being sent, so nothing leaves without your say.';
export const WRITE_OFF_TEXT = 'Switching writing off takes effect at once, and reading keeps working. The stored sign-in is kept; if it still carries write permission, this page offers “Sign in again read-only”.';
export const ICLOUD_RESTRICT_TEXT = 'These switches can only restrict what the deployment allows for iCloud; they can never allow more.';
export const MICROSOFT_WITHDRAW_TEXT = 'Microsoft offers no way for Pyramid to withdraw a sign-in. To withdraw the app yourself: for a work or school account open myapps.microsoft.com; for a personal account open your Microsoft account’s privacy page, “Apps and services”, and remove the app.';
export const GOOGLE_WITHDRAW_TEXT = 'To be sure, open your Google Account → Security → “Your connections to third-party apps & services” and remove the app.';
/** The clean-up left the Google sign-in in place because another account here holds the same one (the purge still ran). */
export const REVOKE_SHARED_TEXT = 'Not withdrawn at Google, because another account here uses the same Google sign-in.';
/** S5a: where "Add an account" leads for a provider without an app. */
export const OTHER_PROVIDER_TEXT = 'Not a Google or Microsoft account? Fastmail, mailbox.org, Yahoo, a further iCloud account, or any provider with the standard mail, calendar or contacts servers:';
// S5a: iCloud's app-specific password.
export const ICLOUD_PASSWORD_LEAD = 'Pyramid signs in to iCloud with an app-specific password. You can set it here instead of on the command line; it is stored encrypted and never shown again.';
export const ICLOUD_PASSWORD_WARNING = 'Never type your Apple Account password here. Make an app-specific password at account.apple.com (Sign-In and Security, App-Specific Passwords): it is four groups of four letters.';
export const ICLOUD_SOURCE_TEXT: Readonly<Record<ICloudPasswordView['source'], string>> = Object.freeze({
  panel: 'In use now: the password stored on this panel.',
  deployment: 'In use now: the deployment’s secret APPLE_APP_PASSWORD (set from the command line).',
  none: 'No password is set: Claude cannot reach iCloud.',
});
export const ICLOUD_BACK_NONE_TEXT = 'The deployment has no APPLE_APP_PASSWORD secret, so without this password iCloud stops working.';

/** The switch texts (what each switch means, in the owner's words). */
const SWITCH_TEXT: Readonly<Record<keyof SwitchesView, [string, string]>> = Object.freeze({
  enabled: ['On', 'Claude can use this account at all.'],
  read: ['Read', 'List folders, search and read mail.'],
  write: ['Write', 'Save drafts, move, flag, mark read, and move mail to Trash. Nothing is ever deleted for good.'],
  send: ['Send', 'Send email. Emails to people not on the send allowlist are saved as drafts instead.'],
  readOnly: ['Read-only', 'Nothing can be changed, whatever Write and Send say.'],
  draftOnly: ['Draft-only', 'Emails are always saved as drafts, never sent.'],
});
const SWITCH_ORDER: readonly (keyof SwitchesView)[] = ['enabled', 'read', 'write', 'send', 'readOnly', 'draftOnly'];

function switchInputs(s: SwitchesView, ceiling?: { read: boolean; write: boolean; send: boolean }): string {
  return `<fieldset class="switches"><legend>What Claude may do</legend>${SWITCH_ORDER.map((k) => {
    const [label, hint] = SWITCH_TEXT[k];
    const capped = ceiling !== undefined && (k === 'read' || k === 'write' || k === 'send') && !ceiling[k];
    return checkField(k, label, s[k], capped ? `${hint} The deployment does not allow this, so it stays off.` : hint);
  }).join('')}</fieldset>`;
}

export function capInputs(caps: Readonly<Record<string, number>>, actions: readonly string[], hint: string): string {
  return actions.map((a) => textField(`cap-${a}`, capLabel(a), Object.prototype.hasOwnProperty.call(caps, a) ? String(caps[a]) : '', {
    type: 'number', min: 0, max: 5000, hint,
  })).join('');
}

/** S5a: the way to an account at another provider, under the Google and Microsoft form. */
function otherProvider(): string {
  return `<h2>Another provider</h2>
<p id="add-other-provider">${esc(OTHER_PROVIDER_TEXT)} <a class="button" href="/owner/provider-account?new=1">Another provider</a></p>`;
}

function addForm(v: AccountEditView): string {
  if (v.apps === null) return '<p class="warn" id="apps-unavailable">The provider apps could not be read just now. Reload the page to try again.</p>';
  if (v.apps.length === 0) return '<p id="no-apps">Add a Google or Microsoft app on the <a href="/owner/apps">Provider apps</a> page first.</p>';
  const options = v.apps.map((a) => ({
    value: a.id, text: `${a.label} (${providerName(a.provider)})${a.secretStored === false ? ' (no client secret stored yet)' : ''}`,
  }));
  const defaults: SwitchesView = { enabled: true, read: true, write: true, send: true, readOnly: false, draftOnly: false };
  const inner = textField('label', 'Name (shown on this panel and to Claude)', '', { maxlength: 60, required: true, placeholder: 'Work mail' })
    + selectField('app', 'Signs in through', options, v.apps[0]?.id ?? '')
    + textField('loginHint', 'The address you will sign in with (optional)', '', {
      type: 'email', maxlength: 254, hint: 'It only pre-fills the provider’s sign-in page; Pyramid identifies the account by the sign-in itself.',
    })
    + switchInputs(defaults)
    + `<p class="notice" id="drafts-note">${esc(NEW_ACCOUNT_DRAFTS_TEXT)}</p>`;
  return `${tokenKeyBanner(v.tokenKeyMissing)}${settingsForm(v, 'account-add', {}, inner, 'Review the new account', { id: 'add-account-form' })}
<p class="muted">Next you check the change and confirm it with your passkey (a new account lets Claude do more). Then sign in to the account from the Accounts page.</p>`;
}

export function allowlistSection(t: FormTokens, a: Pick<PanelAccountView, 'id' | 'allowlist'>): string {
  if (a.allowlist === null) {
    return `<h2>Who Claude may send this account’s email to</h2>
<p id="account-allowlist">This account uses the global send allowlist on the <a href="/owner/policy">Policy</a> page.</p>
${settingsButton(t, 'allow-own', { account: a.id, on: '1' }, 'Give this account its own, narrower list')}
<p class="muted">Its own list starts as a copy of the global list. An email is then sent only to people on both lists.</p>`;
  }
  const items = a.allowlist.length === 0 ? '<p class="muted" id="account-allowlist">Empty: every email of this account is saved as a draft.</p>'
    : `<ul id="account-allowlist">${a.allowlist.map((addr) => `<li><code>${esc(addr)}</code> ${settingsButton(t, 'allow-remove', { scope: a.id, address: addr }, 'Remove')}</li>`).join('')}</ul>`;
  return `<h2>Who Claude may send this account’s email to</h2>
<p>This account has its own list. An email is sent only to people on both this list and the global list; to anyone else it is saved as a draft.</p>
${items}
${settingsForm(t, 'allow-add', { scope: a.id }, textField('addresses', 'Add addresses', '', { maxlength: 1200, hint: 'Separate several with spaces or commas.' }), 'Review the addition')}
${settingsButton(t, 'allow-own', { account: a.id, on: '0' }, 'Use only the global list again')}`;
}

function editBody(v: AccountEditView, a: PanelAccountView): string {
  const b = (x: boolean): string => (x ? '1' : '0');
  const sw = a.switches;
  return `<div class="panel" id="account-summary">
<p class="sub"><code>${esc(a.id)}</code> · ${signsInThrough(a)}</p>
<p data-switches>${esc(switchesSummary(sw))}</p>
${signInBlock(a)}
</div>
<h2>Name</h2>
${settingsForm(v, 'account-rename', { account: a.id }, textField('label', 'Name', a.label, { maxlength: 60, required: true }), 'Review the new name')}
<h2>What Claude may do</h2>
${settingsForm(v, 'account-switches', { account: a.id }, switchInputs(sw), 'Review the switches', { id: 'account-switches-form' })}
<p class="muted" id="write-off-note">${esc(WRITE_OFF_TEXT)}</p>
${sw.write && !sw.readOnly ? settingsButton(v, 'account-switches', { account: a.id, enabled: b(sw.enabled), read: b(sw.read), write: '0', send: '0', readOnly: b(sw.readOnly), draftOnly: b(sw.draftOnly) }, 'Turn writing and sending off') : ''}
<h2>Sign-in address hint</h2>
${settingsForm(v, 'account-hint', { account: a.id }, textField('loginHint', 'The address you sign in with (optional)', a.loginHint ?? '', {
    type: 'email', maxlength: 254, hint: 'Only pre-fills the provider’s sign-in page. Leave empty for none.',
  }), 'Review the hint')}
${allowlistSection(v, a)}
<h2>Daily limits of this account</h2>
${settingsForm(v, 'caps-set', { scope: a.id }, capInputs(a.caps, v.capActions, 'Empty: no limit of its own (the global limits still apply).'), 'Review the limits')}
<h2>Remove this account</h2>
<p>Claude loses access at once. A second step, which this page offers right after, deletes the account’s stored sign-in and data${a.provider === 'google' ? ' and withdraws the sign-in at Google' : ''}. You can add the account again later.</p>
${a.provider === 'microsoft' ? `<p class="muted">${esc(MICROSOFT_WITHDRAW_TEXT)}</p>` : ''}
${settingsButton(v, 'account-remove', { account: a.id }, 'Remove this account')}`;
}

function iCloudBody(v: AccountEditView, ic: ICloudSwitchesView): string {
  const current: SwitchesView = ic.switches ?? {
    enabled: true, read: ic.ceiling.read, write: ic.ceiling.write, send: ic.ceiling.send, readOnly: false, draftOnly: false,
  };
  const ceiling = `<p id="icloud-ceiling">The deployment allows: read ${onOff(ic.ceiling.read, 'on', 'off')}, write ${onOff(ic.ceiling.write, 'on', 'off')}, send ${onOff(ic.ceiling.send, 'on', 'off')}.</p>`;
  return `<p class="notice">${esc(ICLOUD_RESTRICT_TEXT)}</p>
${ceiling}
${ic.switches === null ? '<p class="muted" id="icloud-unmanaged">Not managed on the panel yet: the deployment’s settings apply as they are. Saving here starts managing them on the panel.</p>' : ''}
${settingsForm(v, 'icloud-switches', {}, switchInputs(current, ic.ceiling), 'Review the switches', { id: 'icloud-switches-form' })}`;
}

/** S5a: which app-specific password iCloud uses, the box to set one here, and the way back to the deployment's. */
function iCloudPasswordSection(v: AccountEditView): string {
  const p = v.icloudPassword;
  if (p === undefined) return '';
  if (p === null) return '<h2>App-specific password</h2>\n<p class="muted" id="icloud-password-unavailable">Which password is in use cannot be read just now.</p>';
  const stored = p.stored === null || p.stored.state === 'unavailable' ? ''
    : p.stored.state === 'stored' ? ` Stored on ${esc(fmtTime(p.stored.at))}.`
      : ' <span class="on">The stored password cannot be found: type it again, or iCloud does not work.</span>';
  const back = p.source !== 'panel' ? ''
    : `${p.deploymentHasOne ? '' : `<p class="warn" id="icloud-back-none">${esc(ICLOUD_BACK_NONE_TEXT)}</p>\n`}${settingsButton(v, 'icloud-password-back', {}, 'Use the deployment’s password again')}`;
  const form = settingsForm(v, 'icloud-password', {}, textField('secret', p.source === 'panel' ? 'A new app-specific password' : 'App-specific password', '', {
    type: 'password', maxlength: 256, required: true,
  }), 'Review the new password', { id: 'icloud-password-form' });
  return `<h2>App-specific password</h2>
<p>${esc(ICLOUD_PASSWORD_LEAD)}</p>
<p id="icloud-password-source" data-source="${esc(p.source)}">${esc(ICLOUD_SOURCE_TEXT[p.source])}${stored}</p>
<p class="warn" id="icloud-password-warning">${esc(ICLOUD_PASSWORD_WARNING)}</p>
${tokenKeyBanner(v.tokenKeyMissing)}${form}
${back}`;
}

export function accountEditPage(v: AccountEditView, nonce: string): string {
  if (v.mode === 'add') {
    return ownerShell('accounts', 'Add an account', 'A Google or Microsoft mail account. Pick the app it signs in through, a name, and what Claude may do there.', v, nonce, `${addForm(v)}\n${otherProvider()}`);
  }
  if (v.mode === 'icloud') {
    const body = v.icloud === null || v.icloud === undefined
      ? `<p class="warn" id="account-unavailable">${esc(ACCOUNT_UNAVAILABLE_TEXT)}</p>`
      : `${iCloudBody(v, v.icloud)}\n${iCloudPasswordSection(v)}`;
    return ownerShell('accounts', 'iCloud', 'What Claude may do with your iCloud account, and the password Pyramid uses for it.', v, nonce, `${body}\n<p><a href="/owner/accounts">Back to the accounts</a></p>`);
  }
  if (v.account === null) {
    return ownerShell('accounts', 'Account', '', v, nonce, `<p class="warn" id="account-unavailable">${esc(ACCOUNT_UNAVAILABLE_TEXT)}</p>\n<p><a href="/owner/accounts">Back to the accounts</a></p>`);
  }
  return ownerShell('accounts', v.account.label, 'Change this account. Each change is shown to you before it is saved.', v, nonce,
    `${editBody(v, v.account)}\n<p><a href="/owner/accounts">Back to the accounts</a></p>`);
}

const COUNT_TEXT: Readonly<Record<string, [string, string]>> = Object.freeze({
  links: ['stored sign-in', 'stored sign-ins'], circuits: ['sign-in failure counter', 'sign-in failure counters'],
  index: ['search index entry', 'search index entries'], quotas: ['daily counter', 'daily counters'],
  cache: ['cached item', 'cached items'], idempotency: ['remembered request', 'remembered requests'],
  secrets: ['stored secret', 'stored secrets'],
});

/** "1 stored sign-in, 3 daily counters" (kinds with 0 rows are left out); "nothing" when every count is 0. */
export function countsText(counts: Readonly<Record<string, number>>): string {
  const parts = Object.entries(counts).filter(([, n]) => Number.isSafeInteger(n) && n > 0).map(([k, n]) => {
    const t = Object.prototype.hasOwnProperty.call(COUNT_TEXT, k) ? COUNT_TEXT[k] as [string, string] : [k, k] as [string, string];
    return `${n} ${n === 1 ? t[0] : t[1]}`;
  });
  return parts.length === 0 ? 'nothing (there was nothing stored)' : parts.join(', ');
}

/** After removing an account from the settings: the clean-up step (result null) or what it did. */
export function removeCleanupPage(v: RemoveCleanupView, nonce: string): string {
  let body: string;
  if (v.result === null) {
    const what = v.password === true ? 'password' : 'sign-in';
    body = `<p class="notice" id="removed">The account <code>${esc(v.account)}</code> was removed from the settings. Claude can no longer use it.</p>
<p>One more step: delete its stored ${what} and the data Pyramid kept for it${v.provider === 'google' ? ', and withdraw the sign-in at Google' : ''}.</p>
<form method="post" action="/owner/account/remove-cleanup" id="cleanup-form">${hiddenFields(v, { account: v.account, ...(v.app !== null ? { app: v.app } : {}) })}<button type="submit">Delete the stored ${what} and data</button></form>
${v.provider === 'microsoft' ? `<p class="muted">${esc(MICROSOFT_WITHDRAW_TEXT)}</p>` : ''}`;
  } else {
    const r = v.result;
    const revoked = r.revoked === true ? '<p id="revoked">The sign-in was also withdrawn at Google.</p>'
      : r.revoked === 'shared' ? `<p class="notice" id="revoke-shared">${esc(REVOKE_SHARED_TEXT)}</p>`
        : r.revoked === false ? `<p class="warn" id="revoke-failed">Pyramid could not withdraw the sign-in at Google. ${esc(GOOGLE_WITHDRAW_TEXT)}</p>` : '';
    body = `<p class="notice" id="cleaned">Deleted for <code>${esc(v.account)}</code>: ${esc(countsText(r.counts))}.</p>
${revoked}
${v.provider === 'microsoft' ? `<p id="microsoft-withdraw">${esc(MICROSOFT_WITHDRAW_TEXT)}</p>` : ''}`;
  }
  return ownerShell('accounts', 'Remove an account', '', v, nonce, `${body}\n<p><a href="/owner/accounts">Back to the accounts</a></p>`);
}
