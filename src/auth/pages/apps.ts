// Provider apps (GET /owner/apps): the Google and Microsoft apps (OAuth clients) Pyramid signs accounts in through. Add or
// change one (label, client id, write-only secret, and for Microsoft who may sign in), see whether a secret is stored and
// since when, copy the exact redirect address to register, and read a short how-to per provider. A stored client secret is
// NEVER shown, not even masked: only the time it was stored. Every change goes through the confirm page (settingsForm).
// Pure function of its view model; every value is escaped.
import {
  actionForm, badge, esc, fmtTime, ownerShell, providerName, selectField, settingsButton, settingsForm, textField, tokenKeyBanner, type FormTokens,
} from './layout';
import type { AppsView, ProviderAppView, ProviderKind } from './types';

export const APPS_UNAVAILABLE_TEXT = 'The provider apps could not be read just now. Reload the page to try again.';
export const NO_APPS_TEXT = 'No provider app yet. Add a Google or a Microsoft app below, then add accounts on the Accounts page.';
export const SECRET_WRITE_ONLY_TEXT = 'Pyramid stores the secret sealed and never shows it again, not even in part.';
export const SECRETS_FORGET_CONFIRM = 'Delete every stored client secret that no app uses, every web tool key that no web tool uses and every account password that no account uses? An app, web tool or account you removed can then not be restored with Undo without entering its secret, key or password again.';

const AUTHORITY_TEXT: Readonly<Record<string, string>> = Object.freeze({
  common: 'Any Microsoft account: personal (Outlook.com) and work or school',
  organizations: 'Work or school accounts only',
  consumers: 'Personal Microsoft accounts only (Outlook.com)',
});

function authorityText(a: string): string {
  return Object.prototype.hasOwnProperty.call(AUTHORITY_TEXT, a) ? (AUTHORITY_TEXT[a] as string) : `Only the organisation ${a}`;
}

function secretLine(a: ProviderAppView): string {
  switch (a.secret.state) {
    case 'stored': return `<span data-secret="stored">Stored on ${esc(fmtTime(a.secret.at))}</span>`;
    case 'missing': return `<span data-secret="missing" class="on">Not stored: accounts cannot sign in through this app until you enter its client secret under “Change this app”.</span>`;
    default: return '<span data-secret="unavailable" class="muted">unavailable</span>';
  }
}

/** The Microsoft "who may sign in" inputs: the three standard choices, or one organisation's tenant id or domain. */
function authorityInputs(current: string): string {
  const standard = Object.prototype.hasOwnProperty.call(AUTHORITY_TEXT, current);
  return selectField('authority', 'Who may sign in', [
    { value: 'common', text: AUTHORITY_TEXT.common as string },
    { value: 'organizations', text: AUTHORITY_TEXT.organizations as string },
    { value: 'consumers', text: AUTHORITY_TEXT.consumers as string },
  ], standard ? current : 'common', 'Choose “Any Microsoft account” if you registered the app for “Any Entra ID Tenant + Personal Microsoft accounts”.')
    + textField('tenant', 'Or only one organisation (its tenant ID or domain)', standard ? '' : current, {
      maxlength: 253, hint: 'Leave empty to use the choice above. Fill it in only for an app registered inside one organisation.',
    });
}

/** The fields of an app form (add or change). The secret input is always empty: a secret is write-only. */
function appInputs(provider: ProviderKind, a: ProviderAppView | null): string {
  const label = textField('label', 'Name (shown on this panel)', a?.label ?? (provider === 'google' ? 'Google' : 'Microsoft'), { maxlength: 60, required: true });
  const clientId = textField('clientId', provider === 'google' ? 'Client ID' : 'Application (client) ID', a?.clientId ?? '', {
    maxlength: 256, required: true, hint: a === null ? undefined : 'Changing the client ID needs its secret too.',
  });
  const secret = textField('secret', 'Client secret', '', {
    type: 'password', maxlength: 512, required: a === null,
    hint: a === null ? SECRET_WRITE_ONLY_TEXT : `Leave empty to keep the stored secret. ${SECRET_WRITE_ONLY_TEXT}`,
  });
  return label + clientId + secret + (provider === 'microsoft' ? authorityInputs(a?.authority ?? 'common') : '');
}

function appCard(t: FormTokens, a: ProviderAppView): string {
  const used = a.usedBy.length === 0 ? '<span class="muted">no account yet</span>' : a.usedBy.map((id) => `<code>${esc(id)}</code>`).join(' ');
  const secretBadge = a.secret.state === 'stored' ? badge('ok', 'Ready') : a.secret.state === 'missing' ? badge('attention', 'Secret missing') : badge('unavailable', 'unavailable');
  const remove = a.usedBy.length === 0
    ? settingsButton(t, 'app-remove', { app: a.id }, 'Remove this app')
    : '<p class="muted">To remove this app, first remove the accounts that use it.</p>';
  return `<article class="card" data-app="${esc(a.id)}">
<div class="head"><div><h3>${esc(a.label)}</h3><div class="sub">${esc(providerName(a.provider))} app · <code>${esc(a.id)}</code></div></div>${secretBadge}</div>
<dl>
<dt>Client ID</dt><dd><code>${esc(a.clientId)}</code></dd>
${a.provider === 'microsoft' ? `<dt>Who may sign in</dt><dd>${esc(authorityText(a.authority))} <span class="muted mono">${esc(a.authority)}</span></dd>` : ''}
<dt>Client secret</dt><dd>${secretLine(a)}</dd>
<dt>Used by</dt><dd>${used}</dd>
</dl>
<details><summary>Change this app</summary>
${settingsForm(t, 'app-put', { app: a.id, provider: a.provider }, appInputs(a.provider, a), 'Review the change')}
</details>
<div class="actions">${remove}</div>
</article>`;
}

function redirectBox(v: AppsView): string {
  return `<h2>The redirect address</h2>
<p>Enter exactly this address as the redirect URI of your app (at Google when you create the client; at Microsoft under Authentication, after you have registered the app). No query string, nothing added:</p>
<div class="copy"><code id="redirect-uri">${esc(v.redirectUri)}</code><button type="button" data-copy="redirect-uri" data-status="copy-status">Copy</button><span id="copy-status" class="status" role="status" aria-live="polite"></span></div>`;
}

/** The how-to for registering a Google app (owner deploy checklist, Google). Plain text; addresses are shown, never linked. */
export function googleHowTo(redirectUri: string): string {
  return `<details id="howto-google"><summary>How to register a Google app (about 15 minutes, once)</summary>
<ol class="steps">
<li>Open <code>console.cloud.google.com</code> with your personal Google account and create a project named “Pyramid”.</li>
<li>APIs &amp; Services → Library: enable the <strong>Gmail API</strong>.</li>
<li>Google Auth Platform → Branding: enter an app name and your support and developer email. Add <strong>no logo</strong>.</li>
<li>Audience: <strong>External</strong>, then <strong>Publish app</strong> so its status is “In production”. If you leave it in Testing, every sign-in ends after 7 days.</li>
<li>Data Access → Add or Remove Scopes: <code>openid</code>, <code>…/auth/gmail.modify</code> and <code>…/auth/gmail.readonly</code>. You can ignore the verification prompts for your own use.</li>
<li>Clients → Create client → <strong>Web application</strong>. Authorized redirect URI: <code>${esc(redirectUri)}</code>. Copy the client ID and the secret now: Google shows the secret only once.</li>
<li>Paste both into “Add a Google app” below and confirm with your passkey.</li>
</ol>
<p><strong>Good to know</strong></p>
<ul>
<li>No logo: a logo would start Google’s verification of your app.</li>
<li>At sign-in Google warns that the app is unverified. That is expected for your own use: choose the advanced option and continue to the app.</li>
<li>An unverified app can be used by at most 100 Google accounts over its whole life. That cannot be reset.</li>
<li>Google deletes an OAuth client (the client ID and secret from step 6, not your project) that has gone unused for six months, after a warning email. If that happens, create a new client and enter it under “Change this app”.</li>
<li>A sign-in unused for 6 months, or a Google password change, ends that sign-in; the account then says “Sign in again”.</li>
<li>A work (Google Workspace) account that is blocked: its administrator opens Admin console → Security → Access and data control → API controls → Manage App Access → Configure new app, searches for your client ID and sets it to <strong>Trusted</strong> (this can take up to 24 hours).</li>
</ul>
<p class="muted">More detail: docs/DEPLOY.md, section 29.</p>
</details>`;
}

/** The how-to for registering a Microsoft app (owner deploy checklist, Microsoft). */
export function microsoftHowTo(redirectUri: string): string {
  return `<details id="howto-microsoft"><summary>How to register a Microsoft app (about 15 minutes, once)</summary>
<ol class="steps">
<li>Open <code>entra.microsoft.com</code> with an account that has a directory (also called a tenant): a work or school account, or one with an Azure subscription. A “Default Directory” works. A personal Microsoft account without any directory may not be able to register an app.</li>
<li>Entra ID → App registrations → New registration. Name it “Pyramid”, choose <strong>“Any Entra ID Tenant + Personal Microsoft accounts”</strong>, and register. The form has no redirect address field. Copy the <strong>Application (client) ID</strong>.</li>
<li>Now add the redirect address: Authentication → Add a platform → <strong>Web</strong>. Redirect URI: <code>${esc(redirectUri)}</code>, exactly, with no query string.</li>
<li>Certificates &amp; secrets → New client secret. Copy the secret’s <strong>Value</strong> now, not the Secret ID: the Value is shown only once.</li>
<li>API permissions → Microsoft Graph → <strong>Delegated</strong>: <code>openid</code>, <code>profile</code>, <code>offline_access</code>, <code>User.Read</code>, <code>Mail.Read</code>, <code>Mail.ReadWrite</code>, <code>Mail.Send</code>.</li>
<li>Paste the client ID and the secret Value into “Add a Microsoft app” below, keep “Any Microsoft account”, and confirm with your passkey.</li>
</ol>
<p><strong>Good to know</strong></p>
<ul>
<li>A client secret lasts at most 24 months (Microsoft recommends less than 12). Put a reminder in your calendar a month before it ends.</li>
<li>When it expires, this panel shows “The provider refused this app’s client id or secret”. Create a new secret in Entra, then enter its Value under “Change this app”.</li>
<li>A work or school account that says “Need admin approval”: give its administrator this address, with their tenant and your client ID filled in: <code>https://login.microsoftonline.com/&lt;their tenant&gt;/adminconsent?client_id=&lt;client ID&gt;</code>. Some organisations never allow apps from outside; their administrator can register an app inside the organisation instead, which you add here as a second Microsoft app for that organisation only.</li>
<li>A Microsoft sign-in lapses after 90 days without use; every use renews it.</li>
</ul>
<p class="muted">More detail: docs/DEPLOY.md, section 29.</p>
</details>`;
}

export function appsPage(v: AppsView, nonce: string): string {
  let list: string;
  if (v.apps === null) list = `<p class="warn" id="apps-unavailable">${esc(APPS_UNAVAILABLE_TEXT)}</p>`;
  else if (v.apps.length === 0) list = `<div class="empty" id="apps-empty">${esc(NO_APPS_TEXT)}</div>`;
  else list = `<div class="cards" id="apps">${v.apps.map((a) => appCard(v, a)).join('\n')}</div>`;
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${v.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>\n`;
  const add = v.apps === null ? '' : `<h2>Add an app</h2>
<h3>Add a Google app</h3>
<p class="muted">One Google app serves gmail.com and Google Workspace accounts.</p>
${settingsForm(v, 'app-put', { app: '', provider: 'google' }, appInputs('google', null), 'Review the new app', { id: 'add-google-app' })}
${googleHowTo(v.redirectUri)}
<h3>Add a Microsoft app</h3>
<p class="muted">One Microsoft app serves Outlook.com and work or school accounts.</p>
${settingsForm(v, 'app-put', { app: '', provider: 'microsoft' }, appInputs('microsoft', null), 'Review the new app', { id: 'add-microsoft-app' })}
${microsoftHowTo(v.redirectUri)}`;
  const unused = v.unusedSecrets === null || v.unusedSecrets === 0 ? ''
    : `<h2>Stored secrets nothing uses</h2>
<p id="unused-secrets">${esc(v.unusedSecrets === 1 ? '1 stored secret is' : `${v.unusedSecrets} stored secrets are`)} no longer used by any app, web tool or account (left from a removed app, web tool or account, an earlier client ID, an earlier web tool host or an earlier server or user name of an account).</p>
${actionForm(v, 'secrets-forget-unused', 'Delete unused secrets', { confirm: SECRETS_FORGET_CONFIRM })}`;
  const lead = 'The Google and Microsoft apps Pyramid signs your accounts in through. You register an app once per provider; every account of that provider can use it.';
  const body = `${tokenKeyBanner(v.tokenKeyMissing)}${problems}${list}
${redirectBox(v)}
${add}
${unused}`;
  return ownerShell('apps', 'Provider apps', lead, v, nonce, body);
}
