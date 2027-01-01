// Security (GET /owner/security): passkeys (list, delete, add), the OAuth client (details, redirect URIs, rotation), grants and
// their revocation, and the IP allowlist. Sign-out is in every page's header. Pure function of its view model; every value is
// escaped, and every form carries the CSRF field and the page's single-use action token.
import { actionForm, codeList, esc, fmtTime, ownerShell, table } from './layout';
import type { SecurityView } from './types';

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

/** Order-insensitive equality of two URI lists. */
export function sameUriSet(a: readonly string[], b: readonly string[]): boolean {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((u) => y.has(u));
}

/** The "Redirect URIs" rows of the OAuth client section, and a warning paragraph when one is due. */
export function redirectRows(v: Pick<SecurityView, 'mode' | 'registeredRedirects' | 'redirectUris'>): { rows: string; warning: string } {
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

export function securityPage(v: SecurityView, nonce: string): string {
  const passkeys = v.passkeys.length === 0
    ? '<p>No passkey is enrolled.</p>'
    : table(['Name', 'Created', 'Last used', ''], v.passkeys.map((p) => [
      esc(p.name), esc(fmtTime(p.createdAt)), esc(fmtTime(p.lastUsedAt)),
      v.passkeys.length > 1 ? actionForm(v, 'passkey-delete', 'Delete', { fields: { credentialId: p.id }, confirm: 'Delete this passkey? Every other signed-in session ends too.', passkey: true }) : '',
    ]), { id: 'passkeys' });

  const grants = v.grants.length === 0
    ? '<p>No grants.</p>'
    : `${table(['Grant', 'Client', 'Scope', 'Created', 'Expires', ''], v.grants.map((g) => [
      `<code>${esc(g.id)}</code>`, `<code>${esc(g.clientId)}</code>`, esc(g.scope.join(' ')), esc(fmtTime(g.createdAt)), esc(fmtTime(g.expiresAt)),
      actionForm(v, 'grant-revoke', 'Revoke', { fields: { grantId: g.id }, confirm: 'Revoke this grant? Claude must reconnect (with arming) afterwards.' }),
    ]), { id: 'grants' })}${v.grantsTruncated ? '<p>Only the first 100 grants are listed.</p>' : ''}`;

  const redirects = redirectRows(v);
  const activeClient = v.mode === 'own'
    ? (v.oauthClientId !== null ? `<code>${esc(v.oauthClientId)}</code>` : 'none')
    : v.cimdClientIds.map((id) => `<code>${esc(id)}</code>`).join(' ');

  const body = `${v.passkeys.length < 2 ? '<p class="danger" id="one-passkey"><strong>Only one passkey is enrolled.</strong> Add a second passkey on another device below; losing the only passkey means recovery through a new SETUP_TOKEN.</p>\n' : ''}<h2>Passkeys</h2>
${passkeys}
<div class="panel">
<label>New passkey name (optional) <input id="new-passkey-name" type="text" maxlength="64" autocomplete="off"></label>
<button id="add-passkey" type="button" data-csrf="${esc(v.csrf)}">Add a passkey</button>
<p id="passkey-status" class="status" role="status" aria-live="polite"></p>
</div>

<h2>OAuth client</h2>
<div class="panel"><dl>
<dt>Mode</dt><dd><code>${esc(v.mode)}</code></dd>
<dt>Active client ID</dt><dd>${activeClient}</dd>
${redirects.rows}
</dl></div>
${redirects.warning}
<p>${actionForm(v, 'client-rotate', v.oauthClientId === null ? 'Create OAuth client' : 'Rotate OAuth client', { passkey: true, confirm: v.oauthClientId === null ? 'Create the OAuth client? Its secret is shown once.' : 'Rotate the OAuth client? The current client and all of its grants stop working.' })}</p>

<h2>Grants</h2>
${grants}
<p>${actionForm(v, 'grants-revoke-all', 'Revoke all grants', { confirm: 'Revoke every grant? Claude must reconnect (with arming) afterwards.' })}</p>
<p id="grants-lag" class="muted">${esc(GRANTS_LAG_TEXT)}</p>

<h2>IP allowlist for /mcp and /token</h2>
<p>${v.ip.enforce ? 'Enforced' : '<span class="on">OFF</span>'}</p>
${codeList(v.ip.cidrs, 'None.')}`;
  return ownerShell('security', 'Security', 'Who can sign in, how Claude connects, and what it has been granted.', v, nonce, body);
}
