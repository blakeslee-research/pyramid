// The account editor (GET /owner/account): add an account (?new=1), change one (?id=<account>: name, switches, the address
// hint, its own send allowlist and daily limits, sign in, remove) or restrict iCloud and set its app-specific password
// (?id=icloud). Accounts at other providers have their own page (./provider-account). Every form posts to the
// confirm page first (settingsForm), which says exactly what will change and whether it lets Claude do more. Also the page
// shown after an account was removed: the clean-up step and its result. Pure functions of their view models; every value is
// escaped.
import { PROVIDER_CHECK_PATH } from '../provider-form';
import {
  capLabel, checkField, esc, fmtTime, hiddenFields, onOff, ownerShell, providerName, selectField, settingsButton, settingsForm, table, textField,
  tokenKeyBanner, type FormTokens,
} from './layout';
import { signInBlock, signsInThrough, switchesSummary } from './accounts';
import { SERVICE_LABEL } from './provider-account';
import type {
  AccountEditView, ICloudBasicsView, ICloudPasswordView, ICloudSwitchesView, PanelAccountView, ProviderServiceCheckView, RemoveCleanupView,
  SwitchesView,
} from './types';

export const ACCOUNT_UNAVAILABLE_TEXT = 'This account could not be read just now, or it does not exist. Go back to the Accounts page and try again.';
export const NEW_ACCOUNT_DRAFTS_TEXT = 'A new account starts with everything switched on. Emails to people who are not on the send allowlist (Policy page) are saved as drafts instead of being sent, so nothing leaves without your say.';
export const WRITE_OFF_TEXT = 'Switching writing off takes effect at once, and reading keeps working. The stored sign-in is kept; if it still carries write permission, this page offers “Sign in again read-only”.';
export const ICLOUD_RESTRICT_TEXT = 'These switches can only restrict what the config file and the Settings page allow for iCloud; they can never allow more.';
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
// S5b: iCloud's addresses, folder names and mail connections, and its connection check.
export const ICLOUD_IDENTITY_LEAD = 'The address Claude sends from, and the names Pyramid signs in with. The app-specific password below must belong to the same Apple Account.';
export const ICLOUD_IDENTITY_CHANGE_TEXT = 'If you change the address, your send list, daily limits, folder names, shared calendars and mail filter stay and then apply to the new address.';
export const ICLOUD_FOLDERS_LEAD = 'Only needed if Pyramid picks the wrong folder. Leave a box empty and the folder is found by itself. Type a name exactly as your mail has it.';
export const ICLOUD_CONNECTIONS_LEAD = 'How many connections to iCloud mail Pyramid may hold at once. More can be faster; fewer is gentler on iCloud.';
export const ICLOUD_CHECK_LEAD = 'Signs in to iCloud mail, sending, calendars and contacts and lists what it finds. It reads no mail, event or contact, and sends and changes nothing. If Pyramid had paused after refused sign-ins, this lets it try again.';
export const ICLOUD_BASICS_UNAVAILABLE_TEXT = 'Your addresses and folder names cannot be read just now. Reload the page to try again.';
export const ICLOUD_REFUSED_TEXT = 'Nothing was saved. What you typed is still in the form below.';
export const ICLOUD_USE_FILE_LABEL = 'Use the config file’s value again';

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
  const ceiling = `<p id="icloud-ceiling">The config file and the Settings page allow: read ${onOff(ic.ceiling.read, 'on', 'off')}, write ${onOff(ic.ceiling.write, 'on', 'off')}, send ${onOff(ic.ceiling.send, 'on', 'off')}.</p>`;
  return `<p class="notice">${esc(ICLOUD_RESTRICT_TEXT)}</p>
${ceiling}
${ic.switches === null ? '<p class="muted" id="icloud-unmanaged">Not managed on the panel yet: the deployment’s settings apply as they are. Saving here starts managing them on the panel.</p>' : ''}
${settingsForm(v, 'icloud-switches', {}, switchInputs(current, ic.ceiling), 'Review the switches', { id: 'icloud-switches-form' })}`;
}

/** S5b: the folders the iCloud page offers. An inbox name from the config file travels along unseen, so it is not lost. */
const ICLOUD_FOLDERS: readonly (readonly [string, string])[] = [
  ['sent', 'Sent mail'], ['drafts', 'Drafts'], ['trash', 'Trash'], ['junk', 'Junk'], ['archive', 'Archive'],
];

const own = (o: Readonly<Record<string, string>>, k: string): string | undefined => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

/** Where a box's value comes from, and the way back to the config file's. */
function sourceLine(v: AccountEditView, part: 'icloud' | 'folders' | 'connections', onPanel: boolean): string {
  const line = `<p class="muted" data-source="${onPanel ? 'panel' : 'file'}" id="source-${part}">${onPanel ? 'Set on this panel.' : 'From the config file.'}</p>`;
  return onPanel ? `${line}\n${settingsButton(v, 'basics-file', { part }, ICLOUD_USE_FILE_LABEL)}` : line;
}

function identityBox(v: AccountEditView, b: ICloudBasicsView): string {
  const i = b.identity.value;
  const typed = b.typed ?? {};
  const value = (name: string, stored: string): string => own(typed, name) ?? stored;
  const inner = textField('address', 'Address Claude sends from', value('address', i?.address ?? ''), { type: 'email', maxlength: 254, required: true })
    + textField('mailUser', 'Sign-in name for mail (only if it is not the address)', value('mailUser', i?.mailUser ?? ''), { maxlength: 254 })
    + textField('calendarUser', 'Sign-in name for calendars and contacts (only if it is not the address)', value('calendarUser', i?.calendarUser ?? ''), { type: 'email', maxlength: 254 })
    + textField('aliases', 'Further addresses of your own (up to 5)', value('aliases', (i?.aliases ?? []).join(' ')), {
      maxlength: 1600, hint: 'Separate with spaces. They are recognised as you in calendar invitations; Claude does not send from them.',
    });
  return `<h2 id="addresses">Your addresses and sign-in names</h2>
<p>${esc(ICLOUD_IDENTITY_LEAD)}</p>
${sourceLine(v, 'icloud', b.identity.onPanel)}
${settingsForm(v, 'basics-icloud', {}, inner, 'Review the addresses', { id: 'icloud-identity-form' })}
<p class="muted">${esc(ICLOUD_IDENTITY_CHANGE_TEXT)}</p>`;
}

function foldersBox(v: AccountEditView, b: ICloudBasicsView): string {
  const typed = b.typed ?? {};
  const stored = b.folders.value;
  const names = (b.check?.services.find((s) => s.service === 'imap')?.folders ?? []).map((f) => f.name);
  const suggestions = names.length === 0 ? '' : `<datalist id="icloud-folder-names">${names.map((n) => `<option value="${esc(n)}"></option>`).join('')}</datalist>`;
  const boxes = ICLOUD_FOLDERS.map(([role, label]) => `<label>${esc(label)} <input type="text" name="folder.${role}" value="${esc(own(typed, `folder.${role}`) ?? own(stored, role) ?? '')}" maxlength="200" placeholder="Found by itself"${
    names.length === 0 ? '' : ' list="icloud-folder-names"'} autocomplete="off" spellcheck="false"></label>`).join('');
  const inbox = own(stored, 'inbox');
  const unseen = inbox === undefined ? '' : `<input type="hidden" name="folder.inbox" value="${esc(inbox)}">`;
  return `<h2 id="folders">Folders</h2>
<p>${esc(ICLOUD_FOLDERS_LEAD)}</p>
${sourceLine(v, 'folders', b.folders.onPanel)}
${settingsForm(v, 'basics-folders', {}, `${unseen}${boxes}${suggestions}`, 'Review the folders', { id: 'icloud-folders-form' })}`;
}

function connectionsBox(v: AccountEditView, b: ICloudBasicsView): string {
  const options = ['1', '2', '3'].map((n) => ({ value: n, text: n }));
  const chosen = own(b.typed ?? {}, 'connections') ?? String(b.connections.value);
  return `<h2 id="connections">Mail connections at once</h2>
<p>${esc(ICLOUD_CONNECTIONS_LEAD)}</p>
${sourceLine(v, 'connections', b.connections.onPanel)}
${settingsForm(v, 'basics-connections', {}, selectField('connections', 'Connections', options, chosen), 'Review the number', { id: 'icloud-connections-form' })}`;
}

/** What the check found for one service. Folder, calendar and address book names are the server's: untrusted. */
function iCloudCheckResult(s: ProviderServiceCheckView): string {
  const head = `<h3>${esc(SERVICE_LABEL[s.service] ?? s.service)}</h3>`;
  if (!s.ok) return `<div data-check="${esc(s.service)}" data-ok="0">${head}<p class="danger">${esc(s.problem ?? 'It did not work.')}</p></div>`;
  let found = '';
  if (s.folders !== null && s.folders.length > 0) {
    found = table(['Folder', 'Used as'], s.folders.map((f) => [
      `<span data-folder>${esc(f.name)}</span>`, f.role === null ? '<span class="muted">an ordinary folder</span>' : esc(f.role),
    ]), { id: 'check-folders' });
  } else if (s.calendars !== null && s.calendars.length > 0) {
    found = `<ul id="check-calendars">${s.calendars.map((c) => `<li><span data-calendar>${esc(c.name)}</span>${c.shared ? ' <span class="muted">(shared by someone else)</span>' : ''}</li>`).join('')}</ul>`;
  } else if (s.books !== null && s.books.length > 0) {
    found = `<ul id="check-books">${s.books.map((k) => `<li><span data-book>${esc(k.name)}</span>${k.chosen ? ' <strong>(in use)</strong>' : ''}</li>`).join('')}</ul>`;
  }
  return `<div data-check="${esc(s.service)}" data-ok="1">${head}<p class="notice">Signed in (${esc(String(Math.max(0, Math.round(s.ms))))} ms).</p>
${found}</div>`;
}

function iCloudCheckSection(v: AccountEditView, b: ICloudBasicsView): string {
  const button = v.icloudPassword?.source === 'none' ? '<p class="warn" id="check-no-password">No password is set, so there is nothing to check yet. Type the app-specific password below first.</p>'
    : `<form method="post" action="${PROVIDER_CHECK_PATH}" id="check-form">${hiddenFields(v, { id: 'icloud' })}<button type="submit">Check the connection</button></form>`;
  let result = '';
  if (b.check !== null) {
    const reasons = b.check.reasons.length === 0 ? ''
      : `<div class="warn" id="check-refused"><ul>${b.check.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`;
    result = `<div id="check-results">${reasons}${b.check.services.map(iCloudCheckResult).join('\n')}</div>`;
  }
  return `<h2 id="check">Check the connection</h2>
<p>${esc(ICLOUD_CHECK_LEAD)}</p>
${button}
${result}`;
}

/** S5b: addresses, folders, connections and the connection check; '' when the view has none. */
function iCloudBasicsSection(v: AccountEditView): string {
  const b = v.icloudBasics;
  if (b === undefined) return '';
  if (b === null) return `<p class="warn" id="icloud-basics-unavailable">${esc(ICLOUD_BASICS_UNAVAILABLE_TEXT)}</p>`;
  const refused = b.reasons.length === 0 ? ''
    : `<div class="warn" id="icloud-refused"><p><strong>${esc(ICLOUD_REFUSED_TEXT)}</strong></p><ul>${b.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>\n`;
  return `${refused}${identityBox(v, b)}
${foldersBox(v, b)}
${connectionsBox(v, b)}
${iCloudCheckSection(v, b)}`;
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
      : `${iCloudBody(v, v.icloud)}\n${[iCloudBasicsSection(v), iCloudPasswordSection(v)].filter((s) => s !== '').join('\n')}`;
    const lead = v.icloudBasics === undefined ? 'What Claude may do with your iCloud account, and the password Pyramid uses for it.'
      : 'What Claude may do with your iCloud account, your addresses and folders, and the password Pyramid uses for it.';
    return ownerShell('accounts', 'iCloud', lead, v, nonce, `${body}\n<p><a href="/owner/accounts">Back to the accounts</a></p>`);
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
