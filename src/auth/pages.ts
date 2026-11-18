// Server-rendered HTML (DESIGN §5.1, SEC-10). Every interpolated value goes through htmlEscape, including values
// we generated ourselves; structured data for the script travels in escaped data-* attributes. The only script
// and style blocks carry the per-response nonce, and there are no inline event handlers, so the strict CSP set
// by htmlResponse holds. Pages are returned as strings; callers wrap them with htmlResponse(html, nonce).
//
// The owner panel's pages live in ./pages/ (layout, overview, accounts, activity, security; view models in types.ts);
// this file re-exports them all, so every importer keeps working, and holds the non-owner pages (consent, setup, sign-in,
// errors, client created, link finish).
import { esc, json, layout } from './pages/layout';
import type { ClientCreatedView, ConsentView } from './pages/types';

export type {
  AccountCardView, AccountCategory, AccountHealthView, AccountOp, AccountServiceView, AccountStatusView, AccountUsageView, AccountsView,
  ActivityFilter, ActivityView, ClientCreatedView, ConsentView, LinkedAccountView, OverviewView, OwnerFamilyView, OwnerFrame,
  OwnerGrantView, OwnerPasskeyView, OwnerSection, RegisteredRedirectsView, SecurityView,
} from './pages/types';
export {
  NOTICES, OWNER_SECTIONS, layout, ownerNav, ownerShell, relTime,
} from './pages/layout';
export {
  ACCOUNTS_LIST_UNAVAILABLE_TEXT, LINKING_PAUSED_NOTE, NO_ACCOUNTS_TEXT, REMOVED_MAIL_NOTE, REMOVED_MAIL_TRASH_CONFIRM,
  REMOVED_MAIL_UNAVAILABLE_TEXT, accountsPage,
} from './pages/accounts';
export {
  ACTIVITY_EMPTY_TEXT, ACTIVITY_NO_MATCH_TEXT, ACTIVITY_UNAVAILABLE_TEXT, BACKUPS_UNAVAILABLE_TEXT, STORAGE_UNAVAILABLE_TEXT, activityHref, activityPage,
} from './pages/activity';
export {
  ACCOUNTS_UNAVAILABLE_TEXT, HEALTH_NO_DATA_TEXT, HEALTH_UNAVAILABLE_TEXT, RECENT_UNAVAILABLE_TEXT, overviewPage,
} from './pages/overview';
export {
  CLIENT_LOOKUP_FAILED_TEXT, CLIENT_MISSING_TEXT, GRANTS_LAG_TEXT, REDIRECT_MISMATCH_TEXT, securityPage,
} from './pages/security';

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
