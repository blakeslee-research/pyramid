// Server-rendered HTML (DESIGN §5.1, SEC-10). Every interpolated value goes through htmlEscape, including values
// we generated ourselves; structured data for the script travels in escaped data-* attributes. The only script
// and style blocks carry the per-response nonce, and there are no inline event handlers, so the strict CSP set
// by htmlResponse holds. Pages are returned as strings; callers wrap them with htmlResponse(html, nonce).
//
// The owner panel's pages live in ./pages/ (layout, overview, accounts, activity, security, and since S2 apps, account-edit,
// policy and changes, since S3 tools, and the mail filter; view models in types.ts);
// this file re-exports them all, so every importer keeps working, and holds the non-owner pages (consent, setup, sign-in,
// errors, client created, link finish, and the public root page).
import { esc, json, layout } from './pages/layout';
import type { ClientCreatedView, ConsentView } from './pages/types';

export type {
  AccountCardView, AccountCategory, AccountHealthView, AccountOp, AccountServiceView, AccountStatusView, AccountUsageView, AccountsView,
  ActivityFilter, ActivityView, ClientCreatedView, ConsentView, LinkedAccountView, OverviewView, OwnerFamilyView, OwnerFrame,
  OwnerGrantView, OwnerPasskeyView, OwnerSection, RegisteredRedirectsView, SecurityView,
  // S2: the pages that manage settings.
  AccountEditView, AccountsManageView, AppsView, ChangeLineView, ChangeRowView, ChangesView, ICloudSwitchesView, PanelAccountView,
  PlanRefusedView, PlanView, PolicyView, ProviderAppView, ProviderKind, RemoveCleanupView, SecretStateView, SignInView, SwitchesView,
  // S3: the Tools page, the tool and preset editors, the preview, and the Activity page's paged read.
  ActivityPagedView, ActivityToolInfo, PresetEditView, PresetFormView, ToolArgKind, ToolArgView, ToolCategoryName, ToolEditRefusal, ToolEditView,
  ToolPlanPreview, ToolPresetView, ToolPreviewView, ToolRowView, ToolUsableView, ToolsPageView,
  // The mail filter.
  MailFilterAccountView, MailFilterAiView, MailFilterCategoryView, MailFilterPageView, MailFilterPolicyView, MailFilterRuleView,
  MailFilterStateView, MailFilterTestResultView, MailFilterTestView, PlanWarning,
  // S4: web tools.
  WebArgRowView, WebKeyState, WebPlanPreview, WebTestResultView, WebTestView, WebToolEditView, WebToolFormView, WebToolRowView,
  WebToolsPageView,
  // S5a: accounts at other providers and the iCloud password.
  ICloudPasswordView, ProviderAccountSummaryView, ProviderAccountView, ProviderCheckView, ProviderChoiceKey, ProviderFormView,
  ProviderManageView, ProviderPageView, ProviderPlanPreview, ProviderServerView, ProviderServiceCheckView, ProviderServiceName,
  ProviderSwitchesView,
  // S5b: the Settings page, the iCloud settings and the restore check page.
  ICloudBasicsView, ICloudIdentityView, NeedView, RestorePartView, RestorePlanView, SettingsFileRowView, SettingsPageView,
  SettingsSwitchView,
} from './pages/types';
export {
  CONFIG_FILE_TEXT, DOWNLOAD_TEXT, HELD_TEXT, LEFT_OUT_TEXT, MOVE_FIRST_TEXT, MOVE_TEXT, MOVED_ALL_TEXT, NEEDS_TEXT,
  NEEDS_UNAVAILABLE_TEXT, NOT_IN_FILE_TEXT, RESTORE_TEXT, ROLLBACK_TEXT, SETTINGS_LEAD, SETTINGS_OFF_TEXT, SETTINGS_UNAVAILABLE_TEXT,
  STILL_FROM_FILE_TEXT, SWITCHES_TEXT, TIME_ZONE_TEXT, settingsPage,
} from './pages/settings';
export {
  RESTORE_KEPT_TEXT, RESTORE_LINES_HEADING, RESTORE_LOOSER_HEADING, RESTORE_LOOSER_UNNAMED_TEXT, RESTORE_NEEDS_HEADING,
  RESTORE_NEEDS_NONE_TEXT, RESTORE_NEEDS_TEXT, RESTORE_NOTHING_LOOSER_TEXT, RESTORE_OTHER_TEXT, RESTORE_OWN_TEXT, RESTORE_PASSKEY_TEXT,
  RESTORE_REPLACES_HEADING, RESTORE_REPLACES_TEXT, RESTORE_STORED_TEXT, RESTORE_TIGHTER_HEADING, RESTORE_TIGHTER_NONE_TEXT,
  RESTORE_UNKNOWN_TEXT, restoreSections,
} from './pages/restore';
export {
  CHECK_LEAD, CHECK_NO_PASSWORD_TEXT, COMBINED_FOLDER_TEXT, PASSWORD_KEEP_HINT, PROVIDER_LEAD, PROVIDER_OFF_TEXT, PROVIDER_PORTS_TEXT,
  PROVIDER_REFUSED_TEXT, PROVIDER_UNAVAILABLE_TEXT, REMOVE_PROVIDER_TEXT, SERVICE_LABEL, passwordStateLine, providerAccountPage,
  providerPlanSection, providerSwitchFields, providerSwitchesSummary,
} from './pages/provider-account';
export {
  NO_WEB_TOOLS_TEXT, WEB_TOOLS_FAIL_CLOSED_TEXT, WEB_TOOLS_LEAD, WEB_TOOLS_OFF_TEXT, WEB_TOOLS_UNAVAILABLE_TEXT, changeToolWarning,
  freeTextWarning, webPlanSection, webToolEditPage, webToolsPage,
} from './pages/web-tools';
export {
  MAIL_FILTER_STATE_TEXT, MAIL_FILTER_UNREADABLE_TEXT, NOTICES, OWNER_SECTIONS, SETTINGS_APPLY_PATH, SETTINGS_PLAN_PATH, layout, mailFilterHref,
  mailFilterLine, ownerNav, ownerShell, relTime,
} from './pages/layout';
export {
  ACCOUNTS_UNKNOWN_TEXT, AI_IDLE_TEXT, AI_LEAD, AI_NEEDS_CATEGORY_TEXT, ALLOW_IDLE_TEXT, ALLOW_NOTHING_TEXT, ALLOW_SENDER_WARNING, ALLOW_SUBJECT_WARNING,
  BINDING_LINE, BUDGET_EXCEEDS_TEXT, BUDGET_ZERO_TEXT, CATEGORIES_LEAD, CAUGHT_TEXT, DEFAULTS_HINT, DEFAULTS_LABEL, LIMIT_TEXTS,
  MAIL_FILTER_PATH, MAIL_FILTER_TEST_PATH, MODE_TEXTS, MODEL_LABELS, NOT_A_GUARANTEE_TEXT, NOT_CONNECTED_OFF_TEXT, NOT_CONNECTED_ON_TEXT,
  NOT_CONNECTED_TEXT, NO_FILTER_TEXT,
  NO_MAIL_ACCOUNT_TEXT, NO_RULES_TEXT, PRIVACY_STATEMENT, RULE_FIELD_HELP, RULE_KIND_HELP, SWITCHED_OFF_TEXT, TEST_LEAD, UNAVAILABLE_TEXT,
  UNREADABLE_TEXT, USES_DEFAULTS_TEXT, mailFilterPage, ruleParts, ruleSentence, ruleWarning,
  PROVIDER_FOLDER_TEXT, unfilteredProvidersWarning,
  LIMITS_SUMMARY, SWITCHED_OFF_CHANGE_TEXT, SWITCHED_OFF_REPAIR_TEXT, SWITCHED_OFF_STATE_TEXTS, USES_DEFAULTS_SHOWN_TEXT, WITHHELD_HEADING,
  gmailArchiveWarning,
} from './pages/mail-filter';
export {
  ACCOUNTS_LIST_UNAVAILABLE_TEXT, ALLOWS_MORE_TEXT, CARRIES_WRITE_TEXT, LINKING_PAUSED_NOTE, MISSING_SCOPE_TEXT, NO_ACCOUNTS_TEXT,
  NOT_SIGNED_IN_TEXT, PANEL_OFF_TEXT, PASSWORD_LEFTOVERS_TEXT, PROVIDER_DROPPED_TEXT, SHARED_LIMITS_TEXT, REMOVED_MAIL_NOTE, REMOVED_MAIL_TRASH_CONFIRM, REMOVED_MAIL_UNAVAILABLE_TEXT, SIGN_IN_AGAIN_TEXT,
  accountsPage, signInHref, switchesSummary,
} from './pages/accounts';
export {
  APPS_UNAVAILABLE_TEXT, NO_APPS_TEXT, SECRETS_FORGET_CONFIRM, SECRET_WRITE_ONLY_TEXT, appsPage,
} from './pages/apps';
export {
  ICLOUD_BACK_NONE_TEXT, ICLOUD_PASSWORD_LEAD, ICLOUD_PASSWORD_WARNING, ICLOUD_SOURCE_TEXT, OTHER_PROVIDER_TEXT,
  ICLOUD_BASICS_UNAVAILABLE_TEXT, ICLOUD_CHECK_LEAD, ICLOUD_CONNECTIONS_LEAD, ICLOUD_FOLDERS_LEAD, ICLOUD_IDENTITY_CHANGE_TEXT,
  ICLOUD_IDENTITY_LEAD, ICLOUD_REFUSED_TEXT, ICLOUD_USE_FILE_LABEL,
  ACCOUNT_UNAVAILABLE_TEXT, GOOGLE_WITHDRAW_TEXT, ICLOUD_RESTRICT_TEXT, MICROSOFT_WITHDRAW_TEXT, NEW_ACCOUNT_DRAFTS_TEXT, WRITE_OFF_TEXT,
  accountEditPage, countsText, removeCleanupPage,
} from './pages/account-edit';
export {
  ALLOWLIST_EMPTY_TEXT, POLICY_UNMANAGED_TEXT, UNAVAILABLE_PART_TEXT, policyPage,
} from './pages/policy';
export {
  CHANGES_EMPTY_TEXT, CHANGES_UNAVAILABLE_TEXT, DIFF_UNAVAILABLE_TEXT, NARROW_TEXT, SECRET_AGAIN_TEXT, WIDEN_TEXT, changesPage, planPage,
  planRefusedPage, PREVIEW_UNAVAILABLE_TEXT, PASSWORD_AGAIN_TEXT, PASSWORD_REMOVAL_TEXT,
} from './pages/changes';
export {
  ACTIVITY_EMPTY_TEXT, ACTIVITY_NO_MATCH_HERE_TEXT, ACTIVITY_NO_MATCH_TEXT, ACTIVITY_NO_OLDER_TEXT, ACTIVITY_SCAN_ROWS, ACTIVITY_UNAVAILABLE_TEXT,
  BACKUPS_UNAVAILABLE_TEXT, STORAGE_UNAVAILABLE_TEXT, activityHref, activityPage, pagedScopeText, toolCell,
} from './pages/activity';
export {
  ACCOUNTS_LIST_HIDE_TEXT, ARGUMENT_RULES_TEXT, DESCRIPTION_ADDED_TEXT, DESCRIPTION_RULES_TEXT, DROPPED_BUILTIN_TEXT, DROPPED_PRESETS_TEXT,
  DROPPED_REMOVE_TEXT,
  FIXED_NOT_SHOWN_TEXT, NAME_RULES_TEXT, NEW_CONVERSATION_TEXT, REFUSED_EDIT_TEXT,
  PRESETS_KEEP_WORKING_TEXT, PRESET_RULES_TEXT, RENAME_STOPS_TEXT, SEND_ALLOWLIST_TEXT, TOOLS_FAIL_CLOSED_TEXT, TOOLS_OFF_TEXT,
  TOOLS_UNAVAILABLE_TEXT, presetEditPage, previewBlock, toolEditPage, toolsPage, usableText,
} from './pages/tools';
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
 * After the provider's sign-in (link-account.ts): the session cookie is SameSite=Strict and was not sent with the
 * provider's redirect, so signing in finishes with this same-origin form. 'same-origin' referrer: the POST must carry
 * Origin. S2: `address` carries the panel account's id (the provider's address is only known after the exchange).
 */
export function linkFinishPage(v: { providerName: string; address: string; code: string; state: string }, nonce: string): string {
  const body = `
<h1>Finish signing in with ${esc(v.providerName)}</h1>
<p>Store this ${esc(v.providerName)} sign-in for the account <strong>${esc(v.address)}</strong>? What Claude may do there is set by the account’s switches on the owner panel.</p>
<p class="warn">Continue only if you started signing in from your own owner panel a moment ago.</p>
<form method="post" action="/owner/link/finish"><input type="hidden" name="code" value="${esc(v.code)}"><input type="hidden" name="state" value="${esc(v.state)}"><button type="submit">Finish signing in</button></form>
<p><a href="/owner/accounts">Cancel</a></p>`;
  return layout('Finish signing in', 'link-finish', nonce, body, false, 'same-origin');
}

/** The public root page: a name and nothing else, so clients that read the homepage can find the icon. */
export function indexPage(nonce: string): string {
  return layout('Pyramid', 'index', nonce, '\n<h1>Pyramid</h1>', false);
}
