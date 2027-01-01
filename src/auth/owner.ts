// /owner* (DESIGN §3 route table, §2.1, §2.5; SEC-9, SEC-45, SEC-48, SEC-55).
// Sign-in is a passkey assertion that mints a fresh session; every state-changing endpoint requires the session,
// Origin = cfg.origin and the session's CSRF token (forms: x-www-form-urlencoded; WebAuthn: application/json).
// Owner forms also carry a single-use action token, claimed in the DO on use, so a reloaded result page or a stale
// form cannot repeat an action. The one stored preference /owner/action sets, where mail_update's `remove` sends mail
// (Archive or Trash, owner decision 44), widens nothing: agents can already reach both folders with `trash` and `moveTo`,
// and neither deletes anything.
//
// S2: the panel manages settings (the panel settings integrity rule). Every settings change takes the same path: a form
// posts to POST /owner/settings/plan (session, Origin, CSRF, single-use action token), which shows exactly what will
// change, whether it lets Claude do more and the change hash, and changes NOTHING; confirming posts the same edit to
// POST /owner/settings/apply (the same checks and a fresh action token), which plans again from fresh state, refuses a
// different hash (someone else's change landed first: the new plan is shown), and applies through applyChange
// (src/settings/store.ts). Whether a change lets Claude do more is decided by the settings classifier (planChange's
// `direction`), never here; only a 'widen' change needs the passkey step-up bound to its hash (src/auth/stepup.ts), whose
// server-side lockout key this file fills from the request. GET pages only read.
import { getGatewayConfigFor } from '../config/load';
import { QUOTA_ACTIONS, QUOTA_MAX_DAILY, type GatewayConfig, type QuotaAction } from '../config/schema';
import type { AppDeps, RequestScope } from '../core/context';
import type { Env } from '../core/env';
import { ERROR_MESSAGES } from '../core/errors';
import { applyBasics, baseConfigOf, configVarsOf, fileBasicsOf, FAMILIES, withSettings, type Config, type FileBasics } from '../core/config';
import { normalizeAddress } from '../core/address';
import { ID_PATTERNS } from '../core/ids';
import { POLICY_QUOTA_ACTIONS, policyForBinding, type CapScope, type PolicyCap } from '../core/policy';
import {
  stateCall, type AccountHealth, type AccountPurgeCounts, type AuditEntry, type ControlState, type LinkInfo, type MailRemoveTarget,
  type QuotaItem, type SealedSecretInfo, type SettingsHistoryEntry, type SettingsRevision,
} from '../core/state';
import { bindingStatusesWith, visibleBindings, type BindingStatus, type StatusReads, type VisibleBinding } from '../gateway/accounts';
import { isStateMethodMissing } from '../gateway/account-state';
import { previewEntry, toolSurface, type SurfaceEntry } from '../gateway/surface';
import { CATEGORIES } from '../gateway/mail-filter/categories';
import type { AiBinding } from '../gateway/mail-filter/types';
import { TEST_CALLS_PER_DAY, budgetCost, readFilterUsage } from '../gateway/mail-filter/verdicts';
import {
  AI_MODELS, CATEGORY_IDS, DEFAULT_FILTER_AI, MAIL_FILTER_MIN_READER, accountFilter, hasOwnPolicy, newFilterPolicy, parseMailFilterItems, policyAsksModel,
  policyFor, policyIsOff, ruleDigest, type AiModel, type FilterRule, type FrozenFilterPolicy, type MailFilterItems, type MailFilterView,
  type ReadyMailFilter,
} from '../settings/mail-filter-doc';
import { catalogTool, fixableKeys } from '../gateway/tool-catalog';
import { presetTargetProblem } from '../gateway/tools';
import { forgetAccessTokens, revokeStoredLink } from '../gateway/oauth/access';
import { grantExceeds, linkRedirectUri, requestedScopes, scopeAbilities, type OAuthApp } from '../gateway/oauth/providers';
import {
  DEFAULT_SWITCHES, ICLOUD_ACCOUNT, PANEL_SECRET_RE, SECTION_MIN_READER, canonicalJson, emptyDoc, isMicrosoftAuthority, isNormalizedAddress, isPlainLabel,
  type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy, type SettingsProblem, type SettingsSnapshot,
  type SettingsView,
} from '../settings/doc';
import { capLabel, fmtInt, plural } from './pages/layout';
import { changedPathsOf, flattenDoc, partVerdicts, planChange, type PlannedChange, type SettingsEdit } from '../settings/plan';
import { gmailArchiveWarning } from './pages/mail-filter';
import { isMailFilterEdit, parseMailFilterEdit, parseMailFilterTest, ruleValueReason, type MailFilterTestInput } from './mail-filter-form';
import { runTestBox } from './mail-filter-test';
import { applyChange, forgetUnusedSecrets, isUndoable, loadSettings, undoPrior, unusedSecretNames } from '../settings/store';
import {
  BUILTIN_TOOLS, TOOL_NAME_RE, TOOLS_MIN_READER, isBuiltinToolName, isCategoryToolName, type BuiltinToolName, type CategoryToolName, type ToolsView,
} from '../settings/tools-doc';
import { droppedTools, droppedWebTools, validateDoc, type ValidatedDoc } from '../settings/validate';
import { reservedToolNames } from '../settings/tools-doc';
import {
  WEB_DEFAULT_GLOBAL_DAILY, WEB_MIN_READER, isWebId, type WebTool, type WebView,
} from '../settings/web-doc';
import { webPreview } from '../gateway/web-tools/register';
import { readWebUsage } from '../gateway/web-tools/run';
import {
  KEY_FORM_REASON, WEB_TOOLS_PATH, WEB_TOOL_PATH, addressOf, blankForm, fieldOfProblem, formOfTool, newWebToolId, parseWebToolsEdit, webProblemWords,
} from './web-tools-form';
import { runWebTest, testBoxView } from './web-tools-test';
import {
  PROVIDER_ACCOUNT_PATH, PROVIDER_CHECK_PATH, SHARED_ACCOUNT_EDITS, appleShapeWarning, blankProviderForm, formOfAccount,
  isProviderEditName, parseProviderForm, providerAccountPath, providerChoice, PASSWORD_FORM_REASON,
} from './provider-form';
import { providerAccountPage } from './pages/provider-account';
import { CHECK_BUDGET_MS, checkProblemWords, runProviderCheck, type ServiceCheck } from '../gateway/provider-check';
import { PROVIDERS_MIN_READER, storedProviderIds, type ProviderAccount, type ProviderView } from '../settings/provider-doc';
import { droppedProviderAccounts } from '../settings/validate';
import { ICLOUD_SERVERS } from '../core/provider-endpoints';
import { linkCallback, linkFinish, linkStart } from './link-account';
import { parseStepUpField, stepUpOptions, stepUpProof, verifyStepUp, type StepUpProof } from './stepup';
import { sha256Hex } from '../core/crypto';
import { baseHeaders, htmlResponse, jsonResponse, newNonce } from '../core/http';
import { LIMITS } from '../core/limits';
import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import {
  errName, hasMediaType, isSameOrigin, jsonPostGate, methodNotAllowed, notFound, readBodyLimited, readJsonObject, readTextLimited,
} from './edge';
import { ipKey } from './ip';
import {
  MAIL_FILTER_PATH, MAIL_FILTER_TEST_PATH, MODE_TEXTS, MISSING_SCOPE_TEXT, NOTICES, NOT_SIGNED_IN_TEXT, PREVIEW_UNAVAILABLE_TEXT, SIGN_IN_AGAIN_TEXT,
  accountEditPage, accountsPage, activityPage, appsPage, changesPage, clientCreatedPage, errorPage, loginPage, mailFilterPage, overviewPage, planPage,
  planRefusedPage, policyPage, presetEditPage, removeCleanupPage, ruleSentence, securityPage, toolEditPage, toolsPage, TOOLS_FAIL_CLOSED_TEXT,
  WEB_TOOLS_FAIL_CLOSED_TEXT, changeToolWarning, freeTextWarning, webToolEditPage, webToolsPage, settingsPage,
} from './pages';
import type { WebKeyState, WebPlanPreview, WebTestView, WebToolEditView, WebToolFormView, WebToolRowView, WebToolsPageView } from './pages/types';
import type {
  ICloudPasswordView, ProviderAccountSummaryView, ProviderAccountView, ProviderCheckView, ProviderFormView, ProviderManageView,
  ProviderPageView, ProviderPlanPreview, ProviderServerView, ProviderServiceCheckView, ProviderSwitchesView,
} from './pages/types';
import type {
  AccountCardView, AccountHealthView, AccountOp, AccountServiceView, AccountStatusView, AccountUsageView, AccountsManageView,
  ActivityFilter, ActivityPagedView, ChangeLineView, ChangeRowView, ICloudSwitchesView, OwnerFrame, OwnerGrantView, OwnerSection,
  PanelAccountView, PresetEditView, PresetFormView, ProviderAppView, ProviderKind, RegisteredRedirectsView, SecretStateView, SignInView, SwitchesView,
  ToolCategoryName, ToolEditView, ToolPlanPreview, ToolPresetView, ToolPreviewView, ToolRowView, ToolUsableView, ToolsPageView,
  MailFilterAccountView, MailFilterPageView, MailFilterPolicyView, MailFilterStateView, MailFilterTestView, PlanWarning,
} from './pages/types';
// S5b: the Settings page, the iCloud settings, the download and the restore.
import { settingsFileMark } from '../core/secrets';
import { BASICS_MIN_READER, BASICS_SWITCHES, type BasicsSwitch } from '../settings/basics-doc';
import { MAX_SETTINGS_FILE_BYTES, buildSettingsFile, finishSettingsFile, needsOf, parseSettingsFile } from '../settings/transfer';
import { RestoreViewError, restoreView, splitNeeds, type RestoreViewInput } from './restore-view';
import {
  RESTORE_APPLY_PATH, RESTORE_PATH, SETTINGS_DOWNLOAD_PATH, SETTINGS_PAGE_PATH, isSettingsFormName, parseSettingsForm, readRestoreForm,
} from './settings-form';
import type { ICloudBasicsView, ICloudIdentityView, RestorePlanView, SettingsFileRowView, SettingsPageView } from './pages/types';
import { fixedValueLine, parseToolsEdit, toolArgViews, toolArgViewsTyped } from './tools-form';
import { authenticationOptions, checkAuthentication, checkRegistration, clientDataChallenge, credentialName, registrationOptions } from './passkey';
import { OWNER_USER_ID, oauthHelpers, revokeAllOwnerGrants } from './provider';
import { isAccountId, quotaKeyFor } from '../state/state-keys';
import {
  clearSessionCookie, createOwnerSession, endOwnerSession, issueActionToken, readOwnerSession, verifyActionToken, verifyCsrf,
  type OwnerSession,
} from './session';

/** Login challenges are not tied to a browser transaction; they are stateless, single use (claimed) and 300 s. */
export const LOGIN_BIND = 'owner-login';
/** Shown for a resubmitted (reloaded) or otherwise stale owner form; nothing was changed. */
export const STALE_FORM_MESSAGE = 'This owner form was already submitted, so nothing was changed this time. If you just created or rotated the OAuth client, the client ID and secret you were shown are still the current ones. Open the owner page again to continue.';
const ACTION_BODY_MAX = 4096;
/**
 * The two settings routes (/owner/settings/plan and /apply) take a larger body, for the tool forms: a 1,500-unit description of
 * 3-byte characters is 13.5 KB once percent-encoded, plus fixed values (about 6 KB encoded) and the passkey answer (about 2.5 KB).
 * Every other owner POST stays at ACTION_BODY_MAX. The limit is applied after the Origin, session and content-type checks and
 * decided before anything is parsed (readTextLimited stops reading at the limit).
 */
export const SETTINGS_BODY_MAX = 32_768;
/** S5b: the two restore routes take a settings file (multipart) and nothing else takes more than the limits above. */
export const RESTORE_BODY_MAX = MAX_SETTINGS_FILE_BYTES + 65_536;
const SMALL_JSON_MAX = 2048;
const WEBAUTHN_JSON_MAX = 16 * 1024;
const GRANT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CREDENTIAL_ID_RE = /^[A-Za-z0-9_-]{1,512}$/;
const BACKUP_PATH_RE = /^\/owner\/backup\/([1-9][0-9]{0,15})$/;
export const OWNER_ACTIONS = [
  'logout', 'client-rotate', 'grant-revoke', 'grants-revoke-all', 'kill-on', 'kill-off', 'circuit-reset',
  'passkey-delete', 'connect-arm', 'connect-disarm', 'linked-unlink', 'mail-remove-archive', 'mail-remove-trash',
  // S2: delete the sealed client secrets no app refers to (src/settings/store.ts forgetUnusedSecrets); S4: web tool keys too.
  'secrets-forget-unused',
] as const;
export type OwnerAction = (typeof OWNER_ACTIONS)[number];
/**
 * The actions that need a fresh passkey assertion besides the session (SEC-119): each one would otherwise let a stolen owner
 * session keep or widen its access. `client-rotate` shows a client secret, `kill-off` lets agents back in, and deleting a
 * passkey can lock the owner out. Adding a passkey (/owner/passkeys/verify) needs one as well.
 */
export const STEPUP_ACTIONS: readonly OwnerAction[] = Object.freeze(['client-rotate', 'kill-off', 'passkey-delete'] as const);

// The panel's pages (src/auth/pages/layout.ts OWNER_SECTIONS). Every GET page goes through `ownerPageResponse`, so the
// session check, the sign-in redirect and the response headers are one code path.
const OVERVIEW_PATH = '/owner';
const ACCOUNTS_PATH = '/owner/accounts';
const ACTIVITY_PATH = '/owner/activity';
const SECURITY_PATH = '/owner/security';
// S2: the settings pages and the change flow.
const APPS_PATH = '/owner/apps';
const ACCOUNT_PATH = '/owner/account';
const POLICY_PATH = '/owner/policy';
const CHANGES_PATH = '/owner/changes';
// S3: the Tools page, the tool editor and the preset editor.
const TOOLS_PATH = '/owner/tools';
const TOOL_PATH = '/owner/tool';
const PRESET_PATH = '/owner/preset';
// S4: the Web tools page and the web tool editor (WEB_TOOLS_PATH, WEB_TOOL_PATH in ./web-tools-form), and the test button.
const WEB_TEST_PATH = '/owner/web-tools/test';
const PLAN_PATH = '/owner/settings/plan';
const APPLY_PATH = '/owner/settings/apply';
const CLEANUP_PATH = '/owner/account/remove-cleanup';
/** The page each action's form lives on: after the action the owner is sent back there (with the result as a notice code). */
const ACTION_HOME: Readonly<Record<OwnerAction, string>> = Object.freeze({
  logout: '/owner/login',
  'kill-on': OVERVIEW_PATH, 'kill-off': OVERVIEW_PATH, 'circuit-reset': OVERVIEW_PATH, 'connect-arm': OVERVIEW_PATH, 'connect-disarm': OVERVIEW_PATH,
  'mail-remove-archive': ACCOUNTS_PATH, 'mail-remove-trash': ACCOUNTS_PATH, 'linked-unlink': ACCOUNTS_PATH,
  'client-rotate': SECURITY_PATH, 'grant-revoke': SECURITY_PATH, 'grants-revoke-all': SECURITY_PATH, 'passkey-delete': SECURITY_PATH,
  'secrets-forget-unused': APPS_PATH,
});
/** How many of the newest audit rows the Overview shows, and how many the Activity page reads, filters and pages through. */
const OVERVIEW_RECENT_ROWS = 10;
const ACTIVITY_READ_ROWS = 500;
const ACTIVITY_PAGE_SIZE = 25;
/** Backups listed on the Activity page. */
const ACTIVITY_BACKUP_ROWS = 100;
/** Activity filter grammar: a tool name as the tools declare it, an account id as the config schema does, an outcome code. */
const ACTIVITY_TOOL_RE = /^[a-z][a-z0-9_]{0,40}$/;
const ACTIVITY_OFFSET_RE = /^(?:0|[1-9][0-9]{0,3})$/;
/** S3: the call number the paged read starts below. */
const ACTIVITY_BEFORE_RE = /^[1-9][0-9]{0,14}$/;
/** The longest query string an owner page accepts (the filter needs well under 200 characters). */
const OWNER_QUERY_MAX = 512;
/** healthFor and consumeQuotas take at most 32 entries per call. */
const DO_BATCH = 32;

export async function handleOwner(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const m = req.method;
  switch (path) {
    case '/owner/login': {
      if (m !== 'GET') return methodNotAllowed('GET');
      const nonce = newNonce();
      return htmlResponse(loginPage(nonce, url.searchParams.get('notice') === 'session-expired' ? 'session-expired' : null), nonce);
    }
    case '/owner/login/options': return m === 'POST' ? loginOptions(req, deps, scope) : methodNotAllowed('POST');
    case '/owner/login/verify': return m === 'POST' ? loginVerify(req, deps, scope) : methodNotAllowed('POST');
    case OVERVIEW_PATH: return m === 'GET' ? overview(req, url, deps, scope) : methodNotAllowed('GET');
    case ACCOUNTS_PATH: return m === 'GET' ? accounts(req, url, deps, scope) : methodNotAllowed('GET');
    case ACTIVITY_PATH: return m === 'GET' ? activity(req, url, deps, scope) : methodNotAllowed('GET');
    case SECURITY_PATH: return m === 'GET' ? security(req, url, env, deps, scope) : methodNotAllowed('GET');
    case APPS_PATH: return m === 'GET' ? apps(req, url, deps, scope) : methodNotAllowed('GET');
    case ACCOUNT_PATH: return m === 'GET' ? accountEdit(req, url, deps, scope) : methodNotAllowed('GET');
    case POLICY_PATH: return m === 'GET' ? policy(req, url, deps, scope) : methodNotAllowed('GET');
    case CHANGES_PATH: return m === 'GET' ? changes(req, url, deps, scope) : methodNotAllowed('GET');
    case TOOLS_PATH: return m === 'GET' ? tools(req, url, deps, scope) : methodNotAllowed('GET');
    case TOOL_PATH: return m === 'GET' ? toolEdit(req, url, deps, scope) : methodNotAllowed('GET');
    case PRESET_PATH: return m === 'GET' ? presetEdit(req, url, deps, scope) : methodNotAllowed('GET');
    case WEB_TOOLS_PATH: return m === 'GET' ? webTools(req, url, deps, scope) : methodNotAllowed('GET');
    case WEB_TOOL_PATH: return m === 'GET' ? webToolEdit(req, url, deps, scope) : methodNotAllowed('GET');
    case WEB_TEST_PATH: return m === 'POST' ? webToolTest(req, deps, scope) : methodNotAllowed('POST');
    // S5a: an account at another provider, and its connection check.
    case PROVIDER_ACCOUNT_PATH: return m === 'GET' ? providerAccount(req, url, deps, scope) : methodNotAllowed('GET');
    case PROVIDER_CHECK_PATH: return m === 'POST' ? providerCheck(req, deps, scope) : methodNotAllowed('POST');
    case MAIL_FILTER_PATH: return m === 'GET' ? mailFilter(req, url, deps, scope) : methodNotAllowed('GET');
    case MAIL_FILTER_TEST_PATH: return m === 'POST' ? mailFilterTest(req, deps, scope) : methodNotAllowed('POST');
    case PLAN_PATH: return m === 'POST' ? settingsPlan(req, env, deps, scope) : methodNotAllowed('POST');
    case APPLY_PATH: return m === 'POST' ? applySettingsRoute(req, env, deps, scope) : methodNotAllowed('POST');
    case CLEANUP_PATH: return m === 'POST' ? removeCleanup(req, deps, scope) : methodNotAllowed('POST');
    // S5b: the Settings page, the settings file download, and the restore (upload for checking, then confirm).
    case SETTINGS_PAGE_PATH: return m === 'GET' ? settingsPageRoute(req, url, deps, scope) : methodNotAllowed('GET');
    case SETTINGS_DOWNLOAD_PATH: return m === 'GET' ? settingsDownload(req, env, deps, scope) : methodNotAllowed('GET');
    case RESTORE_PATH: return m === 'POST' ? restoreUpload(req, env, deps, scope) : methodNotAllowed('POST');
    case RESTORE_APPLY_PATH: return m === 'POST' ? applySettingsRoute(req, env, deps, scope, 'multipart') : methodNotAllowed('POST');
    case '/owner/action': return m === 'POST' ? ownerAction(req, env, deps, scope) : methodNotAllowed('POST');
    case '/owner/action/options': return m === 'POST' ? actionOptions(req, deps, scope) : methodNotAllowed('POST');
    case '/owner/passkeys/options': return m === 'POST' ? passkeyOptions(req, deps, scope) : methodNotAllowed('POST');
    case '/owner/passkeys/verify': return m === 'POST' ? passkeyVerify(req, deps, scope) : methodNotAllowed('POST');
    // Linking a work mail account (link-account.ts, DESIGN §14.3).
    case '/owner/link/start': return m === 'GET' ? linkStart(req, url, env, deps, scope) : methodNotAllowed('GET');
    case '/owner/link/callback': return m === 'GET' ? linkCallback(url, deps, scope) : methodNotAllowed('GET');
    case '/owner/link/finish': return m === 'POST' ? linkFinish(req, env, deps, scope) : methodNotAllowed('POST');
    default: {
      const b = BACKUP_PATH_RE.exec(path);
      if (b !== null) return m === 'GET' ? backupDownload(req, Number(b[1]), deps, scope) : methodNotAllowed('GET');
      return notFound();
    }
  }
}

/** 303 See Other to a path on our own origin, with base headers. */
function seeOther(deps: AppDeps, path: string, setCookie?: string): Response {
  const h = baseHeaders();
  h.set('Location', `${deps.cfg.origin}${path}`);
  if (setCookie !== undefined) h.append('Set-Cookie', setCookie);
  return new Response(null, { status: 303, headers: h });
}

function errorHtml(status: number, message: string): Response {
  const nonce = newNonce();
  return htmlResponse(errorPage(message, nonce), nonce, { status });
}

// ----- sign-in -----

async function loginOptions(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return gate;
  const body = await readJsonObject(req, SMALL_JSON_MAX);
  if (!body.ok) return jsonResponse(400, { error: 'invalid_request' });
  const ip = await ipKey(scope.clientIp);
  const lock = await deps.state.lockoutStatus('passkey', ip);
  if (lock.locked) {
    const retry = String(Math.max(1, lock.retryAfterSec));
    return jsonResponse(429, { error: 'locked', retryAfterSec: Number(retry) }, { 'Retry-After': retry });
  }
  // The same answer whether or not (and how many) passkeys are enrolled (review R-7): a stateless challenge and no
  // allowCredentials (every passkey is a discoverable credential). Nothing is stored (review R-3).
  const options = await authenticationOptions(deps, 'login', LOGIN_BIND, ip);
  return jsonResponse(200, { options });
}

async function loginVerify(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log } = deps;
  const cid = scope.correlationId;
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return gate;
  const body = await readJsonObject(req, WEBAUTHN_JSON_MAX);
  if (!body.ok) return jsonResponse(400, { error: body.reason === 'too_large' ? 'too_large' : 'invalid_request' });
  const outcome = await checkAuthentication(deps, body.value.response, 'login', LOGIN_BIND, await ipKey(scope.clientIp));
  if (!outcome.ok) {
    log.warn('passkey', { cid, decision: 'login', reason: outcome.reason });
    if (outcome.reason === 'locked') {
      const retry = String(Math.max(1, outcome.retryAfterSec));
      return jsonResponse(429, { error: 'locked', retryAfterSec: Number(retry) }, { 'Retry-After': retry });
    }
    return jsonResponse(403, { error: 'invalid_assertion' });
  }
  // Never carry a pre-existing session id across a login.
  await endOwnerSession(req, deps);
  const session = await createOwnerSession(deps);
  log.info('passkey', { cid, decision: 'login' });
  return jsonResponse(200, { redirectTo: '/owner' }, { 'Set-Cookie': session.setCookie });
}

// ----- the panel's pages (GET) -----
//
// All four pages (Overview, Accounts, Activity, Security) are built by `ownerPageResponse`: the session check (none → 303 to
// the sign-in page), the frame every page carries (CSRF token, this page's single-use action token, the fixed notice) and the
// response headers (htmlResponse: CSP with a per-response nonce, no-store, framing denied) are one code path. A page builder
// gathers its view model from the state object and the configuration with READS ONLY; an independent read that fails marks
// its part "unavailable" (null in the view model) and is logged, and the page still renders.

type PageBuilder = (frame: OwnerFrame, nonce: string) => Promise<string | Response>;

async function ownerPageResponse(req: Request, url: URL, deps: AppDeps, build: PageBuilder): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  const noticeParam = url.searchParams.get('notice');
  const nonce = newNonce();
  const frame: OwnerFrame = {
    now: deps.now(),
    csrf: session.csrf,
    actionToken: await issueActionToken(session),
    sessionExpiresAt: session.expiresAt,
    hostname: deps.cfg.hostname,
    notice: noticeParam !== null && Object.prototype.hasOwnProperty.call(NOTICES, noticeParam) ? noticeParam : null,
  };
  const page = await build(frame, nonce);
  return typeof page === 'string' ? htmlResponse(page, nonce) : page;
}

/** One display-only read: its value, or null (and a warn line naming `reason`) when it fails. */
async function quiet<T>(deps: AppDeps, scope: RequestScope, reason: string, read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason, errName: errName(e) });
    return null;
  }
}

/** Runs `read` at most once; every caller shares the one promise (a failure is shared too). */
function once<T>(read: () => Promise<T>): () => Promise<T> {
  let p: Promise<T> | null = null;
  return () => (p ??= read());
}

// Overview. Durable Object calls, worst case: listCredentials 1, storageStats 1, listAudit 1, healthFor 1 (≤ 32 accounts) = 4,
// plus getControl 1 only when the auth front did not already read it into the scope (it always does for /owner pages), plus
// linkList 1 only when a linked-mail account's status needs it. S2: plus settingsGet 1 (loadSettings), so the panel's accounts
// and rules are counted as Claude sees them. The session lookup and the edge's control read come before.
async function overview(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const { cfg, state } = deps;
    const control = once(() => (scope.control !== undefined ? Promise.resolve(scope.control) : state.getControl()));
    const [ctl, creds, storage, recent, acc] = await Promise.all([
      control(),
      state.listCredentials(),
      quiet(deps, scope, 'storage_stats_failed', () => state.storageStats()),
      quiet(deps, scope, 'recent_audit_failed', () => state.listAudit(OVERVIEW_RECENT_ROWS)),
      gatherAccounts(deps, scope, control, false),
    ]);
    const cards = acc.cards;
    return overviewPage({
      ...frame, ...(mailFilterUnreadable(snap) ? { mailFilterUnreadable: true } : {}),
      mailFilter: cards === null ? null
        : cards.filter(hasMail).map((c) => ({ id: c.id, label: c.label, state: mailFilterState(snap, c.id) })),
      control: ctl,
      problems: cfg.problems,
      passkeyCount: creds.length,
      health: acc.health,
      storage,
      accountsSummary: cards === null ? null : {
        total: cards.length,
        ok: cards.filter((c) => c.status?.state === 'ok').length,
        off: cards.filter((c) => c.status?.state === 'off').length,
        // An account whose status could not be worked out needs a look too.
        attention: cards.filter((c) => c.status === null || c.status.state === 'attention').length,
      },
      recent,
    }, nonce);
  });
}

// Accounts. Durable Object calls, worst case (32 accounts, every action capped at its own scope): linkList 1, healthFor 1,
// consumeQuotas ≤ 7 (up to 224 distinct counters, 32 per call; counters of a shared global or tag scope are read once),
// getMailRemoveDefault 1 = 10; the control state comes from the scope (the edge read it), else one getControl. S2: plus
// settingsGet 1 and secretList 1 (whether each panel account's app has its secret, so Sign in is offered only when it works).
async function accounts(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const { cfg, state } = deps;
    const control = once(() => (scope.control !== undefined ? Promise.resolve(scope.control) : state.getControl()));
    const [acc, mailRemove, secrets] = await Promise.all([
      gatherAccounts(deps, scope, control, true), readMailRemove(deps, scope),
      quiet(deps, scope, 'secret_list_failed', () => stateCall(state, 'secretList')),
    ]);
    const manage = manageView(deps, snap, acc, secrets, signedInQuery(url));
    return accountsPage({
      ...frame, ...(mailFilterUnreadable(snap) ? { mailFilterUnreadable: true } : {}),
      accounts: acc.cards === null ? null : acc.cards.map((c) => (hasMail(c) ? { ...c, mailFilter: mailFilterState(snap, c.id) } : c)),
      usageDay: new Date(deps.now()).toISOString().slice(0, 10),
      problems: cfg.problems,
      tokenKeyMissing: !cfg.linkedTokenKeyStrong,
      manage,
      mailRemove,
      families: FAMILIES.map((f) => ({ family: f, flag: cfg.flags[f], effective: cfg.effective[f] })),
      allowlist: [...cfg.allowlist].sort(),
      writableSharedCalendars: [...cfg.calendarWriteShared].sort(),
      limits: { ...cfg.limits, imapMaxConnections: cfg.imapMaxConnections },
      timeZone: cfg.timeZone,
    }, nonce);
  });
}

/** Where mail_update's `remove` sends mail (owner decision 44). Display only: when it cannot be read (or is neither value), null. */
async function readMailRemove(deps: AppDeps, scope: RequestScope): Promise<MailRemoveTarget | null> {
  const { state } = deps;
  try {
    const to: unknown = await stateCall(state, 'getMailRemoveDefault');
    if (to === 'archive' || to === 'trash') return to;
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'mail_remove_read_failed' });
  } catch (e) {
    deps.log.warn('owner_action', {
      cid: scope.correlationId, reason: isStateMethodMissing(e) ? 'state_method_missing' : 'mail_remove_read_failed', errName: errName(e),
    });
  }
  return null;
}

/** What the account cards and the Overview's summary are built from. null: that part could not be read. */
interface AccountsRead { cards: AccountCardView[] | null; health: AccountHealthView[] | null; links: LinkInfo[] | null }

const CONNECTOR_NAMES: Readonly<Record<string, string>> = Object.freeze({
  'icloud-mail': 'iCloud Mail', 'icloud-calendar': 'iCloud Calendar', 'icloud-contacts': 'iCloud Contacts',
  'graph-mail': 'Microsoft 365 Mail', 'gmail-mail': 'Gmail', imap: 'IMAP mail', caldav: 'CalDAV calendar', carddav: 'CardDAV contacts',
  'google-calendar': 'Google Calendar', 'graph-calendar': 'Microsoft 365 Calendar',
});
const OPS: readonly AccountOp[] = ['read', 'write', 'send'];
/** S5a: the connectors an account other than `icloud` signs in through with a password. */
const PASSWORD_ACCOUNT_CONNECTORS: ReadonlySet<string> = new Set(['imap', 'caldav', 'carddav', 'icloud-mail', 'icloud-calendar', 'icloud-contacts']);
export const PASSWORD_MISSING_REASON = 'No password is stored for this account, or it cannot be opened. Type it again on the account’s page.';
export const PASSWORD_REJECTED_REASON = 'The server refused the password. Type a new one on the account’s page, or check the connection there to try again.';
export const PROVIDER_PAUSED_REASON = 'Paused after repeated refused sign-ins. Check the password on the account’s page, then press “Check the connection” there, which tries again.';
/** Which cap scope reports a daily limit when two caps are equally tight: the account's own, then a tag's, then the global one. */
const scopeRank = (scope: CapScope): number => (scope === 'global' ? 2 : scope.startsWith('tag:') ? 1 : 0);

interface UsagePlan { action: string; limit: number; key: string | null }

/**
 * The account cards (config model, status, health, usage) and the raw health and link rows. Every Durable Object read is
 * independent and its failure only nulls its own part. Fan-out is bounded: the config allows at most 32 accounts, health is one
 * healthFor call, the two reads the status needs (getControl, linkList) are shared by every binding, and usage counters are read
 * 32 at a time through consumeQuotas with amount 0 and no limit, which writes nothing and can refuse nothing (never one call
 * per counter). `withUsage` false (the Overview) skips usage and the link rows, which only the Accounts page shows.
 */
async function gatherAccounts(deps: AppDeps, scope: RequestScope, control: () => Promise<ControlState>, withUsage: boolean): Promise<AccountsRead> {
  const { cfg, state } = deps;
  const linkRows = once(() => state.linkList());
  // The two reads a binding's status needs, answered from this page's one-shot copies: one getControl and one linkList per page.
  const shared: StatusReads = {
    circuitOpen: async () => (await control()).circuit.open === true,
    links: linkRows,
    health: (ids) => state.healthFor([...ids]),
    // S5a: whether each password account's sealed password is stored (names only, one read per page).
    secretNames: once(async () => new Set((await stateCall(state, 'secretList')).map((x) => x.name))),
  };
  let model: GatewayConfig | null = null;
  try {
    const g = getGatewayConfigFor(deps.env, cfg);
    if (g.mode !== 'invalid') model = g;
  } catch {
    model = null;
  }
  if (model === null) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'accounts_config_unavailable' });
    return { cards: null, health: null, links: withUsage ? await quiet(deps, scope, 'linked_list_failed', linkRows) : null };
  }
  const m: GatewayConfig = model;
  const vbs = visibleBindings(deps, { tags: '*' });
  const ids = m.accounts.map((a) => a.id);
  const [statuses, healthRows, links] = await Promise.all([
    bindingStatusesWith({ env: deps.env, cfg }, vbs, shared).catch((): (BindingStatus | null)[] => vbs.map(() => null)),
    quiet(deps, scope, 'health_failed', async (): Promise<AccountHealth[]> => {
      const out: AccountHealth[] = [];
      for (let i = 0; i < ids.length; i += DO_BATCH) out.push(...(await state.healthFor(ids.slice(i, i + DO_BATCH))));
      return out;
    }),
    withUsage ? quiet(deps, scope, 'linked_list_failed', linkRows) : Promise.resolve(null),
  ]);
  const healthOf = new Map<string, AccountHealth>((healthRows ?? []).map((h) => [h.account, h]));
  const bindingsOf = (id: string): { vb: VisibleBinding; status: BindingStatus | null }[] => vbs
    .map((vb, i) => ({ vb, status: statuses[i] ?? null }))
    .filter((x) => x.vb.account === id);

  // Daily limits: per account and action, the TIGHTEST cap over every scope its bindings fall under, with the counter of that
  // scope (so "used of limit" is one coherent pair).
  const plans = new Map<string, UsagePlan[]>();
  if (withUsage) {
    for (const a of m.accounts) {
      const best = new Map<string, { limit: number; scope: CapScope }>();
      for (const { vb } of bindingsOf(a.id)) {
        let caps: readonly PolicyCap[] = [];
        try {
          caps = policyForBinding(m, a.id, vb.category)?.caps ?? [];
        } catch {
          caps = [];
        }
        for (const c of caps) {
          const cur = best.get(c.action);
          if (cur === undefined || c.limit < cur.limit || (c.limit === cur.limit && scopeRank(c.scope) < scopeRank(cur.scope))) {
            best.set(c.action, { limit: c.limit, scope: c.scope });
          }
        }
      }
      plans.set(a.id, POLICY_QUOTA_ACTIONS.filter((act) => best.has(act)).map((act): UsagePlan => {
        const b = best.get(act)!;
        let key: string | null = null;
        try {
          key = quotaKeyFor(b.scope, act);
        } catch {
          key = null;
        }
        return { action: act, limit: b.limit, key };
      }));
    }
  }
  const used = new Map<string, number>();
  const keys = [...new Set([...plans.values()].flatMap((p) => p.flatMap((x) => (x.key === null ? [] : [x.key]))))];
  const batches: string[][] = [];
  for (let i = 0; i < keys.length; i += DO_BATCH) batches.push(keys.slice(i, i + DO_BATCH));
  await Promise.all(batches.map(async (batch) => {
    const items: QuotaItem[] = batch.map((key) => ({ key: key as QuotaItem['key'], amount: 0, limit: null }));
    const r = await quiet(deps, scope, 'usage_failed', () => stateCall(state, 'consumeQuotas', items));
    if (r !== null && r.allowed === true && r.used.length === batch.length) batch.forEach((k, i) => used.set(k, r.used[i]!));
  }));

  const cards = m.accounts.map((a): AccountCardView => {
    const mine = bindingsOf(a.id);
    const h = healthOf.get(a.id);
    const services: AccountServiceView[] = mine.map(({ vb }) => ({
      category: vb.category, connector: CONNECTOR_NAMES[vb.binding.connector] ?? vb.binding.connector, ops: OPS.filter((op) => vb.ops[op]),
    }));
    const plan = plans.get(a.id) ?? [];
    return {
      id: a.id,
      label: a.label,
      tags: a.tags,
      address: a.address,
      status: accountStatus(mine.map((x) => x.status), services, h ?? null, healthRows !== null,
        mine.some(({ vb }) => PASSWORD_ACCOUNT_CONNECTORS.has(vb.binding.connector) && vb.account !== ICLOUD_ACCOUNT)),
      services,
      // Account-wide switches: read-only when no service of the account can change anything; draft-only when any mail
      // service saves instead of sending.
      readOnly: mine.length > 0 && mine.every(({ vb }) => vb.readOnly),
      draftOnly: mine.some(({ vb }) => vb.draftOnly),
      usage: withUsage ? plan.map((p): AccountUsageView => ({ action: p.action, used: p.key === null ? null : (used.get(p.key) ?? null), limit: p.limit })) : [],
      health: healthRows === null ? null : h === undefined ? undefined
        : { account: h.account, lastOkAt: h.lastOkAt, lastErrorCode: h.lastErrorCode, lastErrorAt: h.lastErrorAt },
    };
  });
  const health: AccountHealthView[] | null = healthRows === null ? null : healthRows.map((h) => ({
    account: h.account, lastOkAt: h.lastOkAt, lastErrorCode: h.lastErrorCode, lastErrorAt: h.lastErrorAt,
  }));
  return { cards, health, links };
}

/** The words of the `app_credentials_rejected` status (Accounts cards; the Overview counts it as needing attention). */
export const APP_CREDENTIALS_REJECTED_REASON = 'The provider refused this app’s client id or secret. The secret may have expired or been pasted wrongly: open the app on the Provider apps page and enter its client secret again.';

/**
 * One account's status from its bindings' statuses (null: that read failed), what it may do and its health. `off`: nothing is
 * switched on, or the configuration cannot be used; `attention`: the owner has something to do; null: could not be worked out.
 */
export function accountStatus(statuses: readonly (BindingStatus | null)[], services: readonly AccountServiceView[], health: AccountHealth | null,
  healthKnown: boolean, passwordAccount = false): AccountStatusView | null {
  if (services.length === 0) return { state: 'off', reason: 'No service is set up for this account. Add one on the account’s page.' };
  if (services.every((s) => s.ops.length === 0)) return { state: 'off', reason: 'Every ability of this account is switched off. Switch something on on the account’s page.' };
  if (statuses.includes('config_problem')) return { state: 'off', reason: 'Something in its configuration is wrong, so Claude cannot use it. “Configuration problems” at the top of the Accounts page says what to fix.' };
  if (statuses.includes('app_credentials_rejected')) return { state: 'attention', reason: APP_CREDENTIALS_REJECTED_REASON };
  if (statuses.includes('not_linked')) return { state: 'attention', reason: NOT_SIGNED_IN_TEXT };
  if (statuses.includes('relink_required')) return { state: 'attention', reason: SIGN_IN_AGAIN_TEXT };
  if (statuses.includes('insufficient_scope')) return { state: 'attention', reason: MISSING_SCOPE_TEXT };
  if (statuses.includes('password_missing')) return { state: 'attention', reason: PASSWORD_MISSING_REASON };
  if (statuses.includes('password_rejected')) return { state: 'attention', reason: PASSWORD_REJECTED_REASON };
  if (passwordAccount && (statuses.includes('circuit_open') || health?.circuit.open === true)) return { state: 'attention', reason: PROVIDER_PAUSED_REASON };
  if (statuses.includes('circuit_open') || health?.circuit.open === true) {
    return { state: 'attention', reason: 'Paused after repeated sign-in failures to iCloud. Fix the app-specific password, then press Reset under “iCloud circuit breaker” on the Overview page.' };
  }
  if (health !== null && health.lastErrorAt !== null && (health.lastOkAt === null || health.lastErrorAt > health.lastOkAt)) {
    if (health.lastErrorCode === 'app_credentials_rejected') return { state: 'attention', reason: APP_CREDENTIALS_REJECTED_REASON };
    return { state: 'attention', reason: `Its most recent attempt to sign in failed. Check the account’s password or sign-in, then try again (error code: ${health.lastErrorCode ?? 'unknown'}).` };
  }
  if (statuses.includes(null) || !healthKnown) return null;
  return { state: 'ok', reason: 'Working.' };
}

// Activity. Durable Object calls, worst case: auditQuery 1 (the paged read; with the fallback below, listAudit 1 more), settingsGet
// 1 (the preset names and the accounts the drop-downs offer), listBackups 1, storageStats 1 = 4 (5 in the fallback), whatever the filter.
async function activity(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parseActivityQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'activity_query' });
      return htmlResponse(errorPage('That filter is not valid.', nonce, { href: ACTIVITY_PATH, text: 'Back to the activity log' }), nonce, { status: 400 });
    }
    const { state } = rawDeps;
    const [read, backups, storage, snap] = await Promise.all([
      readAuditPage(rawDeps, scope, q),
      quiet(rawDeps, scope, 'backups_failed', () => state.listBackups(ACTIVITY_BACKUP_ROWS)),
      quiet(rawDeps, scope, 'storage_stats_failed', () => state.storageStats()),
      readSettings(rawDeps, scope),
    ]);
    const deps = overlaid(rawDeps, snap);
    const tools = snap !== null && snap.source === 'store' ? snap.view.tools : null;
    const { filter } = q;
    const common = {
      ...frame, filter, backups, storage, toolInfo: activityToolInfo(tools),
      choices: {
        tools: [...new Set([...activityToolChoices(tools), ...activityWebChoices(snap)])].sort(), accounts: activityAccountChoices(deps),
        outcomes: Object.keys(ERROR_MESSAGES).sort(),
      },
    };
    if (read.kind === 'paged') {
      return activityPage({
        ...common,
        rows: read.rows,
        page: { offset: 0, size: ACTIVITY_PAGE_SIZE, hasOlder: false },
        examined: read.rows === null ? null : read.rows.length,
        ...(read.paged !== null ? { paged: read.paged } : {}),
      }, nonce);
    }
    // The fallback (the storage object still runs older code): S2's read of the newest rows, filtered here, with S2's wording.
    const audit = read.rows;
    const { offset } = q;
    const matching = (audit ?? []).filter((a) => auditRowMatches(a, filter));
    return activityPage({
      ...common,
      rows: audit === null ? null : matching.slice(offset, offset + ACTIVITY_PAGE_SIZE),
      page: { offset, size: ACTIVITY_PAGE_SIZE, hasOlder: matching.length > offset + ACTIVITY_PAGE_SIZE },
      examined: audit === null ? null : audit.length,
    }, nonce);
  });
}

const auditAccountOf = (a: AuditEntry): string => a.account ?? 'icloud';

/**
 * Whether an audit row passes the filter, with the meaning auditQuery gives it: `tool` matches the whole stored value, the part
 * before the first `/` (the built-in) or the part after it (the name called); `account` 'icloud' also matches a row with none;
 * `outcome` 'failed' is anything but ok.
 */
function auditRowMatches(a: AuditEntry, f: ActivityFilter): boolean {
  const slash = a.tool.indexOf('/');
  const toolOk = f.tool === '' || a.tool === f.tool || (slash >= 0 && (a.tool.slice(0, slash) === f.tool || a.tool.slice(slash + 1) === f.tool));
  return toolOk && (f.account === '' || auditAccountOf(a) === f.account)
    && (f.outcome === '' || (f.outcome === 'failed' ? a.outcome !== 'ok' : a.outcome === f.outcome));
}

type AuditPageRead =
  | { kind: 'paged'; rows: readonly AuditEntry[] | null; paged: ActivityPagedView | null }
  | { kind: 'fallback'; rows: readonly AuditEntry[] | null };

/**
 * The audit rows of one Activity page. The paged read (auditQuery) searches all stored calls, a stretch at a time. While the storage
 * object still runs older code (the minutes after a deploy) it answers state_method_missing: the page then reads the newest 500 rows
 * as before. Any other failure is "unavailable" (null rows).
 */
async function readAuditPage(deps: AppDeps, scope: RequestScope, q: { filter: ActivityFilter; before: number | null }): Promise<AuditPageRead> {
  const { state, log } = deps;
  const f = q.filter;
  try {
    const r = await stateCall(state, 'auditQuery',
      { tool: f.tool === '' ? null : f.tool, account: f.account === '' ? null : f.account, outcome: f.outcome === '' ? null : f.outcome },
      q.before, ACTIVITY_PAGE_SIZE);
    // scannedToAt is the time of the row scannedTo names, a match or not, so "searched back to <date>" is shown whenever an
    // older stretch remains.
    return {
      kind: 'paged',
      rows: r.rows.map((x): AuditEntry => ({ ...x })),
      paged: { before: q.before, older: r.scannedTo, searchedBackTo: r.scannedTo === null ? null : r.scannedToAt, reachedStart: r.scannedTo === null },
    };
  } catch (e) {
    if (!isStateMethodMissing(e)) {
      log.warn('owner_action', { cid: scope.correlationId, reason: 'audit_failed', errName: errName(e) });
      return { kind: 'paged', rows: null, paged: null };
    }
    log.warn('owner_action', { cid: scope.correlationId, reason: 'state_method_missing', errName: errName(e) });
  }
  return { kind: 'fallback', rows: await quiet(deps, scope, 'audit_failed', () => state.listAudit(ACTIVITY_READ_ROWS)) };
}

/** What a `<built-in>/<called>` tool value means now: the current presets and the renamed built-ins. */
function activityToolInfo(tools: ToolsView | null): { presets: string[]; renamed: Record<string, string>; presetBases: Record<string, string> } {
  const renamed: Record<string, string> = {};
  const presetBases: Record<string, string> = Object.create(null) as Record<string, string>;
  if (tools !== null) {
    for (const [base, o] of Object.entries(tools.builtin)) if (o?.name !== undefined) renamed[base] = o.name;
    for (const [name, p] of Object.entries(tools.presets)) if (p !== undefined) presetBases[name] = p.base;
  }
  return { presets: tools === null ? [] : Object.keys(tools.presets).sort(), renamed, presetBases };
}

/** The tool names the filter offers: the catalogue's (every built-in, by its default name and by its current one) and the presets. */
function activityToolChoices(tools: ToolsView | null): string[] {
  const out = new Set<string>(BUILTIN_TOOLS.map((t) => t.name));
  if (tools !== null) {
    for (const o of Object.values(tools.builtin)) if (o?.name !== undefined) out.add(o.name);
    for (const n of Object.keys(tools.presets)) out.add(n);
  }
  return [...out].sort();
}

/** S4: the web tools the filter offers: each by its name, and 'web' for all of them; none while there is no web tool. */
function activityWebChoices(snap: SettingsSnapshot | null): string[] {
  const list = snap !== null && snap.source === 'store' ? snap.view.web?.tools ?? [] : [];
  return list.length === 0 ? [] : ['web', ...list.map((t) => t.name)];
}

/** The accounts the filter offers: the configured ones (the iCloud alias included). */
function activityAccountChoices(deps: AppDeps): string[] {
  try {
    return getGatewayConfigFor(deps.env, deps.cfg).accounts.map((a) => a.id).sort();
  } catch {
    return [];
  }
}

/**
 * The Activity page's query string, strictly: the known fields `tool`, `account`, `outcome`, `before` and `offset` each at most
 * once, each in the exact grammar of the thing it names (a tool name, an account id, `ok`, `failed` or an error code; `before` a
 * call number; `offset` a page offset that is a multiple of the page size within the rows the fallback reads), and the whole query
 * string bounded. Anything else about a known field → null (the page answers 400, nothing is read). Unknown parameter names are
 * ignored, as they are on every owner page. `before` pages the paged read, `offset` only the fallback.
 */
function parseActivityQuery(url: URL): { filter: ActivityFilter; offset: number; before: number | null } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const one = (name: string, ok: (v: string) => boolean): string | null => {
    const all = url.searchParams.getAll(name);
    if (all.length === 0) return '';
    const v = all[0]!;
    return all.length === 1 && (v === '' || ok(v)) ? v : null;
  };
  const tool = one('tool', (v) => ACTIVITY_TOOL_RE.test(v));
  const account = one('account', (v) => isAccountId(v));
  const outcome = one('outcome', (v) => v === 'ok' || v === 'failed' || Object.hasOwn(ERROR_MESSAGES, v));
  const offset = one('offset', (v) => ACTIVITY_OFFSET_RE.test(v) && Number(v) <= ACTIVITY_READ_ROWS && Number(v) % ACTIVITY_PAGE_SIZE === 0);
  const before = one('before', (v) => ACTIVITY_BEFORE_RE.test(v) && Number.isSafeInteger(Number(v)));
  if (tool === null || account === null || outcome === null || offset === null || before === null) return null;
  return { filter: { tool, account, outcome }, offset: offset === '' ? 0 : Number(offset), before: before === '' ? null : Number(before) };
}

// Security. Durable Object calls: listCredentials 1 (getControl only when the auth front did not already read it into the
// scope, which it always does for /owner pages); plus two reads of the OAuth provider's KV store (the grant listing and the
// active client). The grant listing is not guarded: the view has no "unavailable" for it, and an empty list would lie.
async function security(req: Request, url: URL, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const { cfg, state } = deps;
    const control = scope.control ?? (await state.getControl());
    const api = oauthHelpers(deps, env);
    const [grantPage, creds, registered] = await Promise.all([
      api.listUserGrants(OWNER_USER_ID, { limit: 100 }),
      state.listCredentials(),
      registeredRedirects(api, cfg.oauth.mode, control.oauthClientId, deps, scope),
    ]);
    const grants: OwnerGrantView[] = grantPage.items
      .map((g) => ({
        id: String(g.id),
        clientId: String(g.clientId),
        scope: Array.isArray(g.scope) ? g.scope.map(String) : [],
        createdAt: Number(g.createdAt) * 1000,
        expiresAt: typeof g.expiresAt === 'number' ? g.expiresAt * 1000 : null,
      }))
      .sort((a, b) => b.createdAt - a.createdAt);
    return securityPage({
      ...frame,
      passkeys: creds.map((c) => ({ id: c.id, name: c.name, createdAt: c.createdAt, lastUsedAt: c.lastUsedAt })),
      mode: cfg.oauth.mode,
      oauthClientId: control.oauthClientId,
      cimdClientIds: cfg.oauth.cimdClientIds,
      redirectUris: cfg.oauth.redirectUris,
      registeredRedirects: registered,
      grants,
      grantsTruncated: grantPage.cursor !== undefined,
      ip: { enforce: cfg.ip.enforce, cidrs: cfg.ip.cidrs },
    }, nonce);
  });
}

/**
 * Own mode: the redirect URIs actually registered on the active client. They are fixed when the client is created
 * (rotateClient), so a later change of OAUTH_EXTRA_REDIRECT_URI only takes effect after a rotation; the page shows the
 * registered list and warns when it differs from the configured one. CIMD mode has no client of ours: null.
 */
async function registeredRedirects(api: OAuthHelpers, mode: 'own' | 'cimd', clientId: string | null, deps: AppDeps,
  scope: RequestScope): Promise<RegisteredRedirectsView | null> {
  if (mode !== 'own') return null;
  if (clientId === null) return { state: 'no_client' };
  try {
    const client = await api.lookupClient(clientId);
    if (client === null) return { state: 'client_missing' };
    const uris = Array.isArray(client.redirectUris) ? client.redirectUris.filter((u): u is string => typeof u === 'string') : [];
    return { state: 'registered', uris };
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'client_lookup_failed', errName: errName(e) });
    return { state: 'lookup_failed' };
  }
}

// ----- actions -----

async function ownerAction(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state } = deps;
  const cid = scope.correlationId;
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login?notice=session-expired');
  if (!hasMediaType(req, 'application/x-www-form-urlencoded')) {
    log.warn('owner_action', { cid, reason: 'content_type' });
    return errorHtml(400, 'Unsupported request.');
  }
  const text = await readTextLimited(req, ACTION_BODY_MAX);
  if (text === null) return errorHtml(400, 'Unsupported request.');
  const params = new URLSearchParams(text);
  if (!(await verifyCsrf(params.get('csrf'), session, req, deps))) {
    log.warn('owner_action', { cid, reason: 'csrf' });
    return errorHtml(403, 'This page is out of date. Reload the owner page and try again.');
  }
  const action = params.get('action');
  if (action === null || !(OWNER_ACTIONS as readonly string[]).includes(action)) return errorHtml(400, 'Unknown action.');
  // Single use: the page's action token must be this session's and unused; it is claimed before anything changes.
  // A browser "resubmit" of a result page (e.g. the one showing a new client secret) therefore changes nothing.
  const at = params.get('at');
  const stale = (): Response => {
    log.warn('owner_action', { cid, reason: 'stale_form' });
    const nonce = newNonce();
    return htmlResponse(errorPage(STALE_FORM_MESSAGE, nonce, { href: '/owner', text: 'Open the owner page' }), nonce, { status: 409 });
  };
  if (!(await verifyActionToken(at, session))) return stale();
  const claimTtl = Math.max(60, Math.ceil((session.expiresAt - deps.now()) / 1000) + 60);
  if (!(await state.claimUse('owner-action', await sha256Hex(at ?? ''), claimTtl))) return stale();
  if (STEPUP_ACTIONS.includes(action as OwnerAction)) {
    // After the token is claimed, so a resubmitted form still answers "already submitted"; the page it returns to has a new one.
    const answer = parseStepUpField(params.get('stepup'), STEPUP_FIELD_MAX);
    const confirmed = answer !== null && await verifyStepUp(deps, session, await actionHash(action, params.get('credentialId'), at ?? ''),
      stepUpProof(answer, await ipKey(scope.clientIp)));
    if (!confirmed) {
      log.warn('owner_action', { cid, decision: action, reason: answer === null ? 'stepup_required' : 'stepup_invalid' });
      return seeOther(deps, `${ACTION_HOME[action as OwnerAction]}?notice=passkey-needed`);
    }
  }
  log.info('owner_action', { cid, decision: action });
  const api = oauthHelpers(deps, env);
  // The owner stays where they were: back to the page this action's form lives on, with the result as a fixed notice code.
  const home = ACTION_HOME[action as OwnerAction];
  const back = (notice: string): Response => seeOther(deps, `${home}?notice=${notice}`);
  switch (action as OwnerAction) {
    case 'logout':
      await endOwnerSession(req, deps);
      return seeOther(deps, '/owner/login', clearSessionCookie());
    case 'client-rotate':
      return rotateClient(api, deps, scope);
    case 'grant-revoke': {
      const grantId = params.get('grantId') ?? '';
      if (!GRANT_ID_RE.test(grantId)) return back('grant-invalid');
      await api.revokeGrant(grantId, OWNER_USER_ID);
      return back('grant-revoked');
    }
    case 'grants-revoke-all': {
      // The guarantee: every grant stamped so far is invalid at once, even one KV listing has not caught up with
      // (P-2). Deleting the listed grants from KV is hygiene.
      await state.advanceGrantsNotBefore();
      const n = await revokeAllOwnerGrants(api);
      log.info('owner_action', { cid, decision: 'grants-revoke-all', count: n });
      return back('grants-revoked');
    }
    case 'kill-on':
      await state.setKillSwitch(true);
      return back('kill-on');
    case 'kill-off':
      await state.setKillSwitch(false);
      return back('kill-off');
    // Where mail_update's `remove` sends mail (owner decision 44): one action per value, nothing read from the form.
    case 'mail-remove-archive':
      await stateCall(state, 'setMailRemoveDefault', 'archive');
      return back('mail-remove-archive');
    case 'mail-remove-trash':
      await stateCall(state, 'setMailRemoveDefault', 'trash');
      return back('mail-remove-trash');
    case 'circuit-reset':
      await state.resetCircuitFor('icloud');
      return back('circuit-reset');
    case 'passkey-delete': {
      const id = params.get('credentialId') ?? '';
      if (!CREDENTIAL_ID_RE.test(id) || !(await state.listCredentials()).some((c) => c.id === id)) {
        return back('passkey-unknown');
      }
      // Every other session ends with it: one that was signed in with the deleted passkey must not outlive it.
      return back((await state.deleteCredential(id, session.tokenHash)) ? 'passkey-deleted' : 'passkey-last');
    }
    case 'connect-arm':
      await state.armConnect(deps.now() + LIMITS.connectArmMs);
      return back('armed');
    case 'connect-disarm':
      await state.disarmConnect();
      return back('disarmed');
    case 'linked-unlink': {
      const p = params.get('provider');
      if (p !== 'm365' && p !== 'gmail') return back('link-invalid');
      const removed = await state.linkDelete(p);
      forgetAccessTokens();
      return back(removed ? `unlinked-${p}` : 'unlink-none');
    }
    case 'secrets-forget-unused': {
      // Deletes only sealed secrets the head document no longer names (src/settings/store.ts decides which); nothing from
      // the form is read. An app removed earlier can then not be restored by Undo without entering its secret again.
      const r = await forgetUnusedSecrets(deps);
      log.info('owner_action', { cid, decision: 'secrets-forget-unused', count: r.deleted });
      return back(r.deleted > 0 ? 'secrets-forgotten' : 'secrets-none');
    }
  }
}

/** What the passkey assertion for an action is bound to: the action, the passkey it names and the page's single-use token. */
function actionHash(action: string, credentialId: string | null, at: string): Promise<string> {
  return sha256Hex(JSON.stringify(['owner-action', action, credentialId ?? '', at]));
}

/** POST /owner/action/options: the passkey request options for one of STEPUP_ACTIONS, bound to exactly that form. */
async function actionOptions(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const checked = await jsonWithCsrf(req, deps, scope, SMALL_JSON_MAX);
  if (!checked.ok) return checked.response;
  const { action, at, credentialId } = checked.body;
  if (typeof action !== 'string' || !(STEPUP_ACTIONS as readonly string[]).includes(action)
    || typeof at !== 'string' || !(await verifyActionToken(at, checked.session))
    || !(credentialId === undefined || (typeof credentialId === 'string' && CREDENTIAL_ID_RE.test(credentialId)))) {
    return jsonResponse(400, { error: 'invalid_request' });
  }
  const hash = await actionHash(action, credentialId ?? null, at);
  return jsonResponse(200, { options: await stepUpOptions(deps, checked.session, hash, await ipKey(scope.clientIp)) });
}

/**
 * Creates the pre-registered confidential client (DESIGN §2.1 step 1: no tokenEndpointAuthMethod, so Basic and
 * post both work), pins it in the DO, then deletes the previous client (which revokes its grants). The plaintext
 * secret exists only in this response.
 */
async function rotateClient(api: OAuthHelpers, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state } = deps;
  const cid = scope.correlationId;
  const previous = (await state.getControl()).oauthClientId;
  const created = await api.createClient({
    redirectUris: [...cfg.oauth.redirectUris],
    clientName: 'Claude',
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
  });
  if (typeof created.clientSecret !== 'string' || created.clientSecret.length === 0) {
    await api.deleteClient(created.clientId);
    throw new Error('createClient returned no secret');
  }
  await state.setOAuthClientId(created.clientId);
  // Every earlier grant (of any client) stops working at once; deleting the old client below also revokes its
  // grants from KV, but that relies on an eventually consistent listing (P-2).
  await state.advanceGrantsNotBefore();
  let removalFailed = false;
  if (previous !== null && previous !== created.clientId) {
    try {
      await api.deleteClient(previous);
    } catch (e) {
      removalFailed = true;
      log.error('internal_error', { cid, route: '/owner/action', reason: 'old_client_delete_failed', errName: errName(e) });
    }
  }
  const nonce = newNonce();
  return htmlResponse(clientCreatedPage({
    clientId: created.clientId,
    clientSecret: created.clientSecret,
    rotated: previous !== null,
    oldClientRemovalFailed: removalFailed,
  }, nonce), nonce);
}

// ----- adding a passkey -----
// Two ceremonies: an existing passkey confirms (a session alone must never be able to enroll its own passkey, which would
// then pass every other step-up), then the new one is created. The confirmation is bound to the registration challenge, which
// is single use and bound to the session.

/** What the confirming assertion is bound to. */
function addPasskeyHash(registrationChallenge: string): Promise<string> {
  return sha256Hex(JSON.stringify(['add-passkey', registrationChallenge]));
}

type JsonSessionCheck = { ok: true; session: OwnerSession; body: Record<string, unknown> } | { ok: false; response: Response };

async function jsonWithCsrf(req: Request, deps: AppDeps, scope: RequestScope, maxBytes: number): Promise<JsonSessionCheck> {
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return { ok: false, response: gate };
  const session = await readOwnerSession(req, deps);
  if (session === null) return { ok: false, response: jsonResponse(401, { error: 'no_session' }) };
  const body = await readJsonObject(req, maxBytes);
  if (!body.ok) return { ok: false, response: jsonResponse(400, { error: body.reason === 'too_large' ? 'too_large' : 'invalid_request' }) };
  if (!(await verifyCsrf(body.value.csrf, session, req, deps))) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'csrf' });
    return { ok: false, response: jsonResponse(403, { error: 'csrf' }) };
  }
  return { ok: true, session, body: body.value };
}

async function passkeyOptions(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const checked = await jsonWithCsrf(req, deps, scope, SMALL_JSON_MAX);
  if (!checked.ok) return checked.response;
  const ip = await ipKey(scope.clientIp);
  const options = await registrationOptions(deps, 'add-passkey', checked.session.tokenHash, ip);
  const confirm = await stepUpOptions(deps, checked.session, await addPasskeyHash(options.challenge), ip);
  return jsonResponse(200, { options, confirm });
}

async function passkeyVerify(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const checked = await jsonWithCsrf(req, deps, scope, WEBAUTHN_JSON_MAX);
  if (!checked.ok) return checked.response;
  // The confirmation first: without it nothing of the registration is used up.
  const response = checked.body.response as { response?: { clientDataJSON?: unknown } } | null | undefined;
  const cdj = typeof response === 'object' && response !== null ? response.response?.clientDataJSON : undefined;
  const challenge = typeof cdj === 'string' ? clientDataChallenge(cdj) : null;
  if (challenge === null) return jsonResponse(400, { error: 'registration_failed' });
  const answer = typeof checked.body.stepup === 'string' ? parseStepUpField(checked.body.stepup, STEPUP_FIELD_MAX) : null;
  if (answer === null || !(await verifyStepUp(deps, checked.session, await addPasskeyHash(challenge), stepUpProof(answer, await ipKey(scope.clientIp))))) {
    log.warn('passkey', { cid, decision: 'add', reason: answer === null ? 'stepup_required' : 'stepup_invalid' });
    return jsonResponse(403, { error: 'passkey_needed' });
  }
  const reg = await checkRegistration(deps, checked.body.response, 'add-passkey', checked.session.tokenHash);
  if (!reg.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: reg.reason });
    return jsonResponse(400, { error: 'registration_failed' });
  }
  const outcome = await state.enrollCredential({
    mode: 'add', credential: { ...reg.credential, name: credentialName(checked.body.name, deps.now()) }, sessionHash: checked.session.tokenHash,
  });
  if (!outcome.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: outcome.reason });
    return jsonResponse(outcome.reason === 'no_session' ? 401 : 409, { error: outcome.reason });
  }
  log.info('owner_action', { cid, decision: 'passkey-add' });
  // The add-a-passkey button is on the Security page, so the owner returns there.
  return jsonResponse(200, { redirectTo: `${SECURITY_PATH}?notice=passkey-added` });
}

// ----- backups -----

async function backupDownload(req: Request, id: number, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  if (!Number.isSafeInteger(id) || id < 1) return notFound();
  const backup = await deps.state.getBackup(id);
  if (backup === null) return notFound();
  const isEvent = backup.meta.kind === 'event';
  const h = baseHeaders();
  h.set('Content-Type', isEvent ? 'text/calendar; charset=utf-8' : 'text/vcard; charset=utf-8');
  h.set('Content-Disposition', `attachment; filename="backup-${id}.${isEvent ? 'ics' : 'vcf'}"`);
  // Third-party content: never rendered as a document of our origin.
  h.set('Content-Security-Policy', "default-src 'none'; sandbox");
  h.set('X-Frame-Options', 'DENY');
  deps.log.info('owner_action', { cid: scope.correlationId, decision: 'backup-download' });
  return new Response(backup.body, { status: 200, headers: h });
}

// =====================================================================================================================
// S2: the settings pages and the change flow
//
// Reads, per page (Durable Object calls, worst case; the session lookup and the edge's control read come before):
//   Provider apps   settingsGet 1, secretList 1
//   Account editor  settingsGet 1, secretList 1, linkList 1, healthFor 1
//   Policy          settingsGet 1
//   Changes         settingsHistory(26) 1 (25 shown; the 26th says whether older ones exist and whether the 25th can be
//                   undone), plus settingsRevision 2 when one change's details are shown (that revision and the one before)
// A part whose read fails says "unavailable"; the rest renders. settingsHistory reads each document's length, so it is
// asked for small pages only.

const CHANGES_PAGE_SIZE = 25;
/** The step-up answer (JSON: challenge and assertion) inside the confirm form; the whole form stays within SETTINGS_BODY_MAX. */
const STEPUP_FIELD_MAX = 3500;
const HASH_RE = /^[0-9a-f]{64}$/;
const REV_RE = /^[1-9][0-9]{0,9}$/;
const BASE_RE = /^(?:0|[1-9][0-9]{0,9})$/;
const APP_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
const CLIENT_ID_RE = /^[\x21-\x7e]{1,256}$/;
/** At most this many addresses are added by one form. */
const ADD_ADDRESSES_MAX = 50;
/** The readable diff of a change shows at most this many lines (and says how many more there are). */
const DIFF_LINES_MAX = 200;
const MAX_ALLOWLIST_ENTRIES = 200;

export const CONFLICT_MESSAGE = 'Someone else’s change (or one from another tab) was saved first, so this change now looks different. Check it again below; nothing has been saved yet.';
/** A conflict after the new client secret of an existing app was already stored (applyChange's secretWritten). */
export const SECRET_WRITTEN_CONFLICT_MESSAGE = 'The new client secret is stored and already in use. The rest of this change was not saved, because someone else’s change (or one from another tab) was saved first. Check the change again below and apply it again.';
/** The clean-up refused because the stored settings could not be read for sure. */
export const CLEANUP_SETTINGS_UNREADABLE = 'The stored settings could not be read, so Pyramid cannot be sure this account was removed. Nothing was deleted. Try again once the settings can be read.';
export const SECRET_MISMATCH_MESSAGE = 'The client secret you pasted the second time is different from the first one. Nothing was saved. Start again and paste the same secret both times.';
export const STEPUP_REQUIRED_MESSAGE = 'This change lets Claude do more, so it needs your passkey. Nothing was saved yet.';
export const STEPUP_FAILED_MESSAGE = 'The passkey check failed or took too long. Nothing was saved. Try again.';
export const SECRET_AGAIN_MISSING = 'Paste the client secret once more to confirm the change. Nothing was saved.';

/** The stored settings of this request. loadSettings reports a failed read as source 'unavailable'; a throw is null. */
async function readSettings(deps: AppDeps, scope: RequestScope): Promise<SettingsSnapshot | null> {
  try {
    return await loadSettings(deps, scope.correlationId);
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'settings_read_failed', errName: errName(e) });
    return null;
  }
}

/** deps whose configuration has the stored settings applied, as Claude's requests see it (withSettings; never throws). */
function overlaid(deps: AppDeps, snap: SettingsSnapshot | null): AppDeps {
  if (snap === null) return deps;
  const cfg = withSettings(deps.cfg, snap);
  if (cfg === deps.cfg) return deps;
  return { env: deps.env, cfg, log: deps.log, state: deps.state, egress: deps.egress, now: () => deps.now() };
}

const SECTION_TEXT: Readonly<Record<string, string>> = Object.freeze({
  apps: 'Provider apps', accounts: 'Accounts', icloud: 'iCloud switches', policy: 'Policy (allowlist, limits, shared calendars)',
  tools: 'Tools', mailFilter: 'Mail filter', web: 'Web tools', providers: 'Accounts at other providers',
  basics: 'iCloud addresses and folders, time zone, switches for every account',
});
const PROBLEM_TEXT: Readonly<Record<string, string>> = Object.freeze({
  settings_section_unreadable: 'This part of the stored settings cannot be read by this version of Pyramid, so its safest form applies (nothing is allowed that it does not know).',
  settings_doc_invalid: 'The stored settings could not be read, so every part applies in its safest form.',
  settings_unavailable: 'The settings could not be read just now. Nothing was changed. Try again in a moment.',
  settings_off: 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off), so nothing can be changed here.',
  settings_too_large: 'The settings would become too large. Remove something first.',
  settings_no_change: 'This would change nothing.',
  edit_invalid: 'That form was not filled in correctly.',
  app_invalid: 'The app’s details are not valid: check the name, the client ID and, for Microsoft, who may sign in.',
  app_unknown: 'That provider app does not exist (any more).',
  app_in_use: 'This app is still used by an account. Remove those accounts first.',
  app_provider_changed: 'An app cannot change between Google and Microsoft. Add a new app instead.',
  secret_invalid: 'A client secret is 8 to 512 characters, without spaces.',
  secret_required: 'Enter the client secret: a new app, or a changed client ID, needs it.',
  account_invalid: 'The account’s details are not valid.',
  account_unknown: 'That account does not exist (any more).',
  account_duplicate: 'An account with this id already exists.',
  account_reserved: 'That account id is reserved.',
  account_app_unknown: 'The chosen provider app does not exist.',
  too_many: 'There are too many entries (apps, accounts, addresses or calendars). Remove some first.',
  policy_invalid: 'The rules are not valid: check the addresses, the limits and the calendar ids.',
  icloud_invalid: 'The iCloud switches are not valid.',
  undo_unavailable: 'This change can no longer be undone: the version before it is no longer kept.',
  // S3: the tools.
  tool_invalid: 'That change to the tool was not accepted. Nothing was changed. Reload the page and try again.',
  tool_name_taken: 'That name is already used by another tool or preset, including a preset that is switched off (it keeps its name until you remove it). Choose a different name.',
  tool_text_refused: 'That description is not accepted. Change the text and try again.',
  preset_invalid: 'That preset does not fit its built-in tool. Change the fixed or removed arguments and try again.',
  preset_unknown: 'That preset does not exist (any more). Open the Tools page to see your presets.',
  preset_dropped: 'A preset no longer fits its built-in tool, so Claude does not see it. You can remove it on the Tools page.',
  tool_text_dropped: 'A stored name or description of this tool is no longer accepted, so Claude sees the tool with its built-in text. You can write a new one on the Tools page.',
  section_budget: 'The tool settings would become too large. Remove something first.',
  // The mail filter (its refusals are told apart by field and reason: mailFilterProblem).
  mail_filter_invalid: 'That change to the mail filter was not accepted. Nothing was changed. Reload the page and try again.',
  mail_filter_stale: 'The list of rules changed since the page was loaded, so nothing was removed. Open the Mail filter page again.',
  // S4: the web tools (a refused field also says why, from webReasonText).
  web_tool_invalid: 'That web tool was not accepted. Nothing was changed.',
  web_tool_unknown: 'That web tool does not exist (any more). Open the Web tools page to see your web tools.',
  web_tool_dropped: 'A stored web tool no longer works with this version, so Claude does not see it. You can remove it on the Web tools page.',
  web_key_required: 'Type the key: none is stored for this tool and this service. A new or changed service needs the key again.',
  web_key_invalid: KEY_FORM_REASON,
  web_limit_invalid: 'That daily limit is not accepted.',
  // S5a: accounts at other providers (a refused field also says which and why, from providerProblemWords).
  provider_invalid: 'The account’s details are not accepted.',
  provider_unknown: 'That account does not exist (any more), or cannot be changed as it is stored.',
  provider_duplicate: 'This account is here already.',
  provider_account_dropped: 'A stored account at another provider cannot be used by this version of Pyramid, so Claude does not see it. You can remove it on the Accounts page.',
  provider_password_required: 'Type the password: none is stored for these servers and this user name. A changed server, port or user name needs the password again.',
  provider_password_invalid: PASSWORD_FORM_REASON,
  sealing_key_missing: 'A secret cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved. Set that secret first with “wrangler secret put LINKED_TOKEN_KEY”, then enter it again.',
});

/** S5a: the form's name of a provider account's field, for a refusal of the planner. */
const PROVIDER_FIELD_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  label: 'Name', tag: 'Kind of account', address: 'Email address', aliases: 'Further addresses of your own', user: 'User name',
  smtpUser: 'User name for sending', 'mail/imapHost': 'Incoming mail server', 'mail/smtpHost': 'Outgoing mail server',
  'mail/smtpPort': 'Port of the outgoing server', 'mail/folders': 'Folders', 'mail/folders/inbox': 'Folder for the inbox',
  'mail/folders/sent': 'Folder for sent mail', 'mail/folders/drafts': 'Folder for drafts', 'mail/folders/trash': 'Folder for trash',
  'mail/folders/junk': 'Folder for junk', 'mail/folders/archive': 'Folder for the archive', 'calendar/root': 'Calendar server',
  'calendar/hosts': 'Further calendar server names', 'calendar/shared': 'Shared calendars', 'contacts/root': 'Contacts server',
  'contacts/hosts': 'Further contacts server names', 'contacts/book': 'Address book', outboundAllowlist: 'Send list', dailyCaps: 'Daily limits',
});
/** S5a: why a provider account's field is refused, by the reason code of src/settings/provider-doc.ts. */
const PROVIDER_REASON_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  shape: 'This is not filled in correctly.',
  out_of_range: 'This value is not allowed.',
  too_many: 'There are too many entries.',
  too_long: 'This is too long.',
  duplicate: 'The same entry is there twice.',
  character: 'There is a character or a space here that is not allowed (a user name for calendars or contacts cannot hold a colon).',
  address_invalid: 'This is not a valid email address.',
  address_required: 'Mail needs the email address.',
  no_service: 'Tick at least one of Mail, Calendar and Contacts.',
  host_invalid: 'This must be a server name such as imap.example.org: no IP address, port or user name, and no name starting “xn--”.',
  host_forbidden: 'This server may not be used: it is Pyramid itself, or a name for a private or local network.',
  host_is_icloud: 'This is Apple’s server. Use the choice “iCloud (another Apple Account)” instead.',
  host_denied: 'This service is reached in its own way: add a Google or Microsoft account under “Add an account” instead.',
  icloud_servers: 'An iCloud account uses Apple’s servers only.',
  id_invalid: 'Choose a different name.',
  id_taken: 'This account’s id is in use now. Start again from Add an account.',
  same_mailbox: 'Another account here already signs in with this user name at this server. One mailbox can be only one account.',
  own_icloud: 'This is your own iCloud account, which Pyramid already has.',
  password_ref: 'The stored password does not belong to this account.',
});

/** A refused or dropped provider account in plain words: the field's name and why. null: the general sentence of the code. */
function providerProblemWords(p: SettingsProblem): string | null {
  if (p.section !== 'providers' || p.reason === undefined) return null;
  if (p.code !== 'provider_invalid' && p.code !== 'provider_duplicate' && p.code !== 'provider_account_dropped') return null;
  const why = Object.hasOwn(PROVIDER_REASON_WORDS, p.reason) ? PROVIDER_REASON_WORDS[p.reason] : undefined;
  if (why === undefined) return null;
  const field = (p.field ?? '').replace(/\/hosts\/[0-9]+$/, '/hosts');
  const at = Object.hasOwn(PROVIDER_FIELD_WORDS, field) ? PROVIDER_FIELD_WORDS[field] : undefined;
  const words = at === undefined ? why : `${at}: ${why}`;
  if (p.code !== 'provider_account_dropped') return words;
  return `The stored account ${p.account ?? ''} cannot be used, so Claude does not see it (you can remove it on the Accounts page). ${words}`;
}

/** An unreadable mail filter, as the pages that list settings problems say it (the Mail filter page has its own banner). */
export const MAIL_FILTER_UNREADABLE_PROBLEM = 'The mail filter’s settings cannot be read by this version of Pyramid, so Claude cannot read mail. Undo the change that broke them on the Changes page (it needs your passkey), or deploy the version that wrote them.';

/** The mail filter's own words for a refused change; null: the general sentence of the code applies. */
function mailFilterProblem(p: SettingsProblem, edit: SettingsEdit | undefined): string | null {
  if (p.section !== 'mailFilter') return null;
  if (p.code === 'settings_section_unreadable') return MAIL_FILTER_UNREADABLE_PROBLEM;
  if (p.code === 'too_many') return 'There are too many rules (at most 200 in one list and 1,000 in all) or accounts with their own settings. Remove some first.';
  if (p.code === 'section_budget') return 'The mail filter settings would become too large. Remove some rules first.';
  if (p.code !== 'mail_filter_invalid') return null;
  if (p.field === 'account' && p.reason === 'no_own_entry') return 'This account uses the settings for all accounts. Give it its own settings first.';
  if (p.field === 'account' && p.reason === 'has_own_entry') return 'This account already has its own settings.';
  if (p.field === 'on' && p.reason === 'needs_category') return 'AI checking needs at least one ticked category. Tick one first.';
  if (p.field === 'rule' && p.reason === 'duplicate') return 'That rule is already in the list.';
  if (p.field === 'value' && edit !== undefined && edit.kind === 'mf.rule.add') {
    return ruleValueReason(edit.rule.kind, p.reason as Parameters<typeof ruleValueReason>[1]);
  }
  return null;
}

/** Why a tool or preset name was refused although it fits the grammar: a few names are reserved (the form checks the grammar first). */
export const RESERVED_NAME_MESSAGE = 'That name is reserved by Pyramid, so no tool or preset can use it. Choose another name.';
/** A name that is the built-in name of a tool (another tool's own name, or a preset named like a built-in). */
export const BUILTIN_NAME_MESSAGE = 'That is the name of a built-in tool, so it cannot be used for another tool or a preset. Choose a different name.';

/** Why a description was refused, in plain words (by the owner-text screen's reason code). */
const DESCRIPTION_REFUSAL: Readonly<Record<string, string>> = Object.freeze({
  not_text: 'The description must be text.',
  empty: 'The description cannot be empty. Write what Claude should read about the tool.',
  too_long: 'The description is too long: at most 1,500 characters. Shorten it.',
  too_many_line_feeds: 'The description has too many lines: at most 30. Join some lines.',
  character: 'The description contains a character that is not allowed (a control or invisible character). Remove it, or retype the text.',
  bracket: 'The description contains certain bracket characters (or look-alikes of them) that Pyramid reserves for marking text written by other people. Remove them.',
  untrusted: 'The description cannot contain the word “untrusted”: Pyramid uses it to mark other people’s text for Claude. Remove the word.',
  mixed_script: 'The description is not accepted: a word mixes letters from two alphabets, which can disguise text. Retype that word in one alphabet.',
  whitespace: 'The description cannot start or end with spaces or empty lines. Remove them.',
  blank_lines: 'The description cannot have more than one empty line in a row. Remove the extra empty lines.',
});

/** Why a preset does not fit its built-in tool, in plain words (by the catalogue's reason code). */
function presetRefusal(reason: string | undefined, field: string | undefined): string {
  const arg = field !== undefined && field !== '' ? `“${field}”` : 'one of the arguments';
  switch (reason) {
    case 'key_not_fixable': return `${arg} is not an argument this tool lets you fix or take away. Reload the page and try again.`;
    case 'blocked_required': return `${arg} is required by the tool, so it cannot be taken away. Let Claude set it, or fix it to a value.`;
    case 'value_invalid': return `The value for ${arg} is not accepted by the built-in tool. Change the value and try again.`;
    case 'base_unknown': return 'A preset can be based on a mail, calendar or contacts tool only. Start again from the Tools page.';
    default: return `The arguments you fixed or took away are not valid${field !== undefined && field !== '' ? ` (${arg})` : ''}: fix or take away at least one, each at most once, and keep the fixed values under 2,048 bytes.`;
  }
}

/**
 * A settings problem in plain words (codes and identifiers only ever; never a value). `edit`, when known, tells a built-in's own
 * name from another tool's name in a refused rename (the planner's code is the same for both).
 */
/** S5b: the form's name of a basics field, and why it is refused (the codes of src/settings/basics-doc.ts). */
const BASICS_FIELD_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  icloud: 'Your addresses and sign-in names', address: 'Address Claude sends from', mailUser: 'Sign-in name for mail',
  calendarUser: 'Sign-in name for calendars and contacts', aliases: 'Further addresses of your own', folders: 'Folders',
  'folders/inbox': 'Folder for the inbox', 'folders/sent': 'Folder for sent mail', 'folders/drafts': 'Folder for drafts',
  'folders/trash': 'Folder for trash', 'folders/junk': 'Folder for junk', 'folders/archive': 'Folder for the archive',
  connections: 'Mail connections at once', timeZone: 'Time zone',
});
const BASICS_REASON_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  shape: 'This is not filled in correctly.',
  address_invalid: 'That is not a valid email address.',
  user_invalid: 'That is not a name Apple can sign in with.',
  too_many: 'Enter at most 5 further addresses.',
  duplicate: 'An address is there twice, or is the address Claude sends from.',
  too_long: 'That is too long.',
  character: 'That holds a character that is not allowed.',
  out_of_range: 'Choose 1, 2 or 3.',
  zone_unknown: 'That time zone is not known. Use a name such as Europe/London.',
  same_mailbox: 'A second Apple Account on this panel already signs in with this name, and one mailbox can be only one account. Remove that account first.',
  nothing_to_copy: 'The panel already holds everything the config file supplies, so there is nothing to move.',
});
export const BASICS_UNREADABLE_TEXT = 'Your addresses, folder names, time zone and switches cannot be read by this version of Pyramid, so Claude can read, change and send nothing. Undo the change that broke them on the Changes page (it needs your passkey).';

/** S5b: why an uploaded file is no settings file this version can read (the reasons of src/settings/transfer.ts). */
const RESTORE_REASON_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  shape: 'The file is not filled in as a settings file is.',
  too_large: 'The file is larger than 1.5 MB, so it was not read.',
  not_utf8: 'The file is not UTF-8 text, so it was not read.',
  not_json: 'The file is not JSON, so it is not a settings file.',
  too_deep: 'The file is nested too deeply to be a settings file.',
  not_settings_file: 'This is not a Pyramid settings file.',
  newer_version: 'This file was made by a newer version of Pyramid. Restore it on that version.',
  unknown_section: 'This file holds settings this version of Pyramid does not know, so nothing of it was used. Restore it on the version that made it.',
  unknown_member: 'The file holds something a settings file of this version does not have.',
  not_covered: 'The file holds a part it says it does not speak for.',
  model_invalid: 'No usable set of accounts would come of this file.',
  not_all_covered: 'The stored settings cannot be read, so only a file that speaks for every part of the settings can replace them, and this one leaves parts out. Restore a complete settings file, or undo the change that broke the settings on the Changes page.',
});
const SECRET_MEMBERS: ReadonlySet<string> = new Set(['secretRef', 'keyRef', 'passwordRef']);

function restoreProblemWords(p: SettingsProblem): string {
  const text = p.field !== undefined && SECRET_MEMBERS.has(p.field) ? 'The file names a stored secret, which no settings file may do.'
    : RESTORE_REASON_WORDS[p.reason ?? ''] ?? 'The file cannot be restored.';
  const where = p.section !== undefined && Object.hasOwn(SECTION_TEXT, p.section) ? ` (${SECTION_TEXT[p.section]})` : '';
  return `${text}${where}`;
}

const SHOWABLE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * S5b: what problemText says for these codes is about what is stored and in use ("Claude does not see it"). A refused file
 * changes nothing, so a restore says what the file would do instead; true also of a kept entry the file would make unusable.
 */
const RESTORE_CODE_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  settings_section_unreadable: 'A part of the settings cannot be read by this version of Pyramid, so this file cannot be restored as it is.',
  web_tool_dropped: 'With this file, a web tool could not be used by this version of Pyramid.',
  preset_dropped: 'With this file, a preset would no longer fit its built-in tool.',
  tool_text_dropped: 'With this file, a name or description of a tool would not be accepted.',
  provider_account_dropped: 'With this file, an account at another provider could not be used by this version of Pyramid.',
  basics_dropped: 'This file holds a time zone this version of Pyramid does not know.',
});

/**
 * S5b: one reason a restore is refused, naming the entry. Nothing of the file is in it but codes, known section names and ids
 * of the expected form.
 */
function restoreRefusalText(p: SettingsProblem, edit: SettingsEdit): string {
  const id = (v: string | undefined): string | undefined => (v !== undefined && SHOWABLE_ID_RE.test(v) ? v : undefined);
  const clean: SettingsProblem = {
    ...p, account: id(p.account), app: id(p.app), tool: id(p.tool), preset: id(p.preset), webTool: id(p.webTool),
  };
  const own = Object.hasOwn(RESTORE_CODE_WORDS, p.code) ? RESTORE_CODE_WORDS[p.code] : undefined;
  const section = p.section !== undefined && Object.hasOwn(SECTION_TEXT, p.section) ? ` (${SECTION_TEXT[p.section]})` : '';
  const text = p.code === 'section_budget' ? 'The settings of one part of the file are too large.'
    : own !== undefined ? `${own}${section}` : problemText(clean, edit);
  const who = ([['account', clean.account], ['app', clean.app], ['tool', clean.tool], ['preset', clean.preset], ['web tool', clean.webTool]] as const)
    .flatMap(([what, v]) => (v === undefined || text.includes(`${what} ${v}`) ? [] : [`${what} ${v}`]));
  return who.length === 0 ? text : `${text} (${who.join(', ')})`;
}

export function problemText(p: SettingsProblem, edit?: SettingsEdit): string {
  // S5b: the basics section and a refused settings file have their own sentences.
  if (p.code === 'settings_section_unreadable' && p.section === 'basics') return BASICS_UNREADABLE_TEXT;
  if (p.code === 'basics_dropped') return 'The stored time zone is not one this version knows, so the config file’s time zone applies. Choose your time zone again on the Settings page.';
  if (p.code === 'basics_invalid') {
    const at = BASICS_FIELD_WORDS[p.field ?? ''];
    const why = BASICS_REASON_WORDS[p.reason ?? ''] ?? 'This change to the settings was not accepted.';
    return at === undefined ? why : `${at}: ${why}`;
  }
  if (p.code === 'restore_invalid') return restoreProblemWords(p);
  // The tools section unreadable: the Tools page's own sentence (what Claude sees, and what to do), with nothing appended.
  if (p.code === 'settings_section_unreadable' && p.section === 'tools') return TOOLS_FAIL_CLOSED_TEXT;
  // S4: the web tools' own sentences; a refused definition names the field and says why.
  if (p.code === 'settings_section_unreadable' && p.section === 'web') return WEB_TOOLS_FAIL_CLOSED_TEXT;
  if (p.code === 'section_budget' && p.section === 'web') return 'The web tool settings would become too large. Remove a web tool or shorten its texts first.';
  if (p.code === 'web_tool_invalid' && p.reason !== undefined) {
    const at = WEB_FIELD_WORDS[fieldOfProblem(p.field ?? '').split('.')[0] ?? ''];
    return `${at === undefined ? 'The web tool' : at}: ${webProblemWords(p.field ?? '', p.reason)}`;
  }
  const providerText = providerProblemWords(p);
  if (providerText !== null) return providerText;
  const filterText = mailFilterProblem(p, edit);
  // The unreadable mail filter: its own sentence, like the tools'.
  if (p.code === 'settings_section_unreadable' && filterText !== null) return filterText;
  let base = filterText ?? (Object.prototype.hasOwnProperty.call(PROBLEM_TEXT, p.code) ? PROBLEM_TEXT[p.code] as string : 'The change cannot be made.');
  if (p.code === 'tool_text_refused' && p.reason !== undefined && Object.hasOwn(DESCRIPTION_REFUSAL, p.reason)) base = DESCRIPTION_REFUSAL[p.reason] as string;
  // The forms check the name grammar first, so a name the planner still refuses for `name` is a reserved one.
  if ((p.code === 'tool_invalid' || p.code === 'preset_invalid') && p.field === 'name') base = RESERVED_NAME_MESSAGE;
  else if (p.code === 'preset_invalid') base = presetRefusal(p.reason, p.field);
  if (p.code === 'tool_name_taken') {
    const wanted = edit !== undefined && (edit.kind === 'tool.set' || edit.kind === 'preset.put') ? edit.name : p.preset;
    if (typeof wanted === 'string' && isBuiltinToolName(wanted)) base = BUILTIN_NAME_MESSAGE;
  }
  const where = [
    p.section !== undefined && Object.prototype.hasOwnProperty.call(SECTION_TEXT, p.section) ? SECTION_TEXT[p.section] as string : null,
    p.account !== undefined ? `account ${p.account}` : null,
    p.app !== undefined ? `app ${p.app}` : null,
    p.tool !== undefined ? `tool ${p.tool}` : null,
    p.preset !== undefined ? `preset ${p.preset}` : null,
  ].filter((x): x is string => x !== null);
  return where.length === 0 ? base : `${base} (${where.join(', ')})`;
}

/** S4: the editor's name of a web tool's form field, for a refusal of the planner. */
const WEB_FIELD_WORDS: Readonly<Record<string, string | undefined>> = Object.freeze({
  name: 'Name', description: 'Description', method: 'Method', effect: 'What the call does', url: 'Address', headers: 'Headers', body: 'Body',
  args: 'What Claude may fill in', arg: 'What Claude may fill in', auth: 'How the key is sent', secret: 'Key', dailyLimit: 'Calls a day',
  perMinute: 'Calls a minute', maxChars: 'Characters of an answer',
});

/** The problems of a snapshot in plain words; a snapshot that could not be read at all says so. */
function snapshotProblems(snap: SettingsSnapshot | null): string[] {
  if (snap === null || snap.source === 'unavailable') return [PROBLEM_TEXT.settings_unavailable as string];
  if (snap.source === 'off') return [PROBLEM_TEXT.settings_off as string];
  return [...new Set(snap.problems.map((x) => problemText(x)))];
}

/** The stored tools section of a document exactly as stored (null when there is none), so a section that could not be read still counts. */
function rawToolsSection(doc: unknown): unknown {
  const sections: unknown = isObj(doc) ? doc.sections : undefined;
  return isObj(sections) && Object.hasOwn(sections, 'tools') ? sections.tools : null;
}

/** S4: the stored web tools of a document, which are part of Claude's tool list too (null when there are none). */
function rawWebTools(doc: unknown): unknown {
  const sections: unknown = isObj(doc) ? doc.sections : undefined;
  const web: unknown = isObj(sections) && Object.hasOwn(sections, 'web') ? sections.web : undefined;
  const items: unknown = isObj(web) ? web.items : undefined;
  return isObj(items) && isObj(items.tools) && Object.keys(items.tools).length > 0 ? items.tools : null;
}

/** Whether a change took anything away from or added anything to the tools section or the web tools (what cannot be compared counts as touched). */
function toolsTouched(before: unknown, after: unknown): boolean {
  try {
    return canonicalJson(rawToolsSection(before)) !== canonicalJson(rawToolsSection(after))
      || canonicalJson(rawWebTools(before)) !== canonicalJson(rawWebTools(after))
      // S5b: a switch for every account changes which tools are listed.
      || canonicalJson(rawSwitches(before)) !== canonicalJson(rawSwitches(after));
  } catch {
    return true;
  }
}

/** S5b: the stored switches for every account, as stored (null when there are none). */
function rawSwitches(doc: unknown): unknown {
  const sections: unknown = isObj(doc) ? doc.sections : undefined;
  const basics: unknown = isObj(sections) && Object.hasOwn(sections, 'basics') ? sections.basics : undefined;
  const items: unknown = isObj(basics) ? basics.items : undefined;
  return isObj(items) && isObj(items.switches) && Object.keys(items.switches).length > 0 ? items.switches : null;
}

/** The problems a tools page lists: the sentence about unreadable tool settings is the page's own red line already, so it is not repeated. */
function toolsPageProblems(snap: SettingsSnapshot | null): string[] {
  return snapshotProblems(snap).filter((x) => x !== TOOLS_FAIL_CLOSED_TEXT);
}

const b01 = (x: boolean): string => (x ? '1' : '0');

function toSwitches(s: Readonly<AccountSwitches>): SwitchesView {
  return { enabled: s.enabled, read: s.ops.read, write: s.ops.write, send: s.ops.send, readOnly: s.readOnly, draftOnly: s.draftOnly };
}

/** What the deployment allows iCloud (the ceiling the panel's iCloud switches can only restrict). */
function iCloudCeiling(cfg: Config): { read: boolean; write: boolean; send: boolean } {
  const e = cfg.effective;
  return {
    read: e['mail.read'] === true || e['calendar.read'] === true || e['contacts.read'] === true,
    write: e['mail.write'] === true || e['calendar.write'] === true || e['contacts.write'] === true,
    send: e['mail.send'] === true,
  };
}

function iCloudView(cfg: Config, snap: SettingsSnapshot | null): ICloudSwitchesView | null {
  if (snap === null || snap.source !== 'store') return null;
  return { switches: snap.view.icloud === null ? null : toSwitches(snap.view.icloud), ceiling: iCloudCeiling(cfg) };
}

function secretState(ref: string, secrets: readonly SealedSecretInfo[] | null): SecretStateView {
  if (secrets === null) return { state: 'unavailable' };
  const s = secrets.find((x) => x.name === ref);
  return s === undefined ? { state: 'missing' } : { state: 'stored', at: s.at };
}

/** The sign-in state of a panel account from its `links` row, its switches and its sign-in health (display only). */
function signInView(a: Readonly<PanelAccount>, provider: ProviderKind | null, links: readonly LinkInfo[] | null,
  health: readonly AccountHealthView[] | null): SignInView {
  if (links === null) return { state: 'unavailable' };
  const row = links.find((l) => l.account === a.id);
  if (row === undefined) return { state: 'none' };
  const p: ProviderKind = provider ?? row.provider;
  const ops = a.readOnly ? { read: a.ops.read, write: false, send: false } : { ...a.ops };
  let allowsMore = false;
  let missing = false;
  let carriesWrite = false;
  try {
    const requested = requestedScopes(p, ops, a.draftOnly);
    const need = scopeAbilities(p, requested);
    const have = scopeAbilities(p, row.scopes);
    allowsMore = grantExceeds(p, row.scopes, requested);
    missing = a.enabled && ((need.read && !have.read) || (need.write && !have.write) || (need.send && !have.send));
    carriesWrite = !ops.write && !ops.send && have.write;
  } catch {
    // display only: leave the warnings off
  }
  const h = health?.find((x) => x.account === a.id);
  const authFailed = h !== undefined && h.lastErrorCode === 'upstream_auth_failed' && h.lastErrorAt !== null
    && (h.lastOkAt === null || h.lastErrorAt > h.lastOkAt);
  const broken = (provider !== null && row.provider !== provider) || authFailed;
  return {
    state: 'signed-in', address: row.address, kind: null, since: row.linkedAt, updatedAt: row.updatedAt,
    allowsMore, missing, carriesWrite, broken,
  };
}

function panelAccountView(cfg: Config, a: Readonly<PanelAccount>, apps: Readonly<Record<string, Readonly<PanelApp>>>,
  links: readonly LinkInfo[] | null, health: readonly AccountHealthView[] | null, secrets: readonly SealedSecretInfo[] | null): PanelAccountView {
  const app = Object.prototype.hasOwnProperty.call(apps, a.app) ? apps[a.app] ?? null : null;
  const provider: ProviderKind | null = app?.provider ?? null;
  let blocked: string | null = null;
  if (app === null) blocked = 'Its provider app is missing: add the app again on the Provider apps page, or remove this account.';
  else if (secretState(app.secretRef, secrets).state === 'missing') blocked = 'Its provider app has no client secret stored: enter it on the Provider apps page, under “Change this app”.';
  else if (!cfg.linkedTokenKeyStrong) blocked = 'Signing in is not possible yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Save a long random value with “wrangler secret put LINKED_TOKEN_KEY” in your terminal; nothing else has to be deployed.';
  const caps: Record<string, number> = {};
  for (const [k, n] of Object.entries(a.dailyCaps ?? {})) if (typeof n === 'number') caps[k] = n;
  return {
    id: a.id, label: a.label, app: a.app, appLabel: app?.label ?? null, provider,
    switches: toSwitches(a), loginHint: a.loginHint ?? null,
    signIn: signInView(a, provider, links, health),
    canSignIn: blocked === null, signInBlocked: blocked,
    allowlist: a.outboundAllowlist === undefined ? null : [...a.outboundAllowlist],
    caps,
  };
}

type SignedInQuery = { account: string; kind: 'personal' | 'organisation' | null; extra: boolean };

/**
 * The query a successful sign-in lands with (src/auth/link-account.ts: notice=signed-in&account=&kind=&grant=), strictly:
 * each at most once and in its grammar, else nothing is shown. The account must also be a panel account (manageView).
 */
function signedInQuery(url: URL): SignedInQuery | null {
  const p = url.searchParams;
  if (p.get('notice') !== 'signed-in' || url.search.length > OWNER_QUERY_MAX) return null;
  if (['account', 'kind', 'grant'].some((k) => p.getAll(k).length > 1)) return null;
  const account = p.get('account') ?? '';
  const kind = p.get('kind');
  const grant = p.get('grant');
  if (!isAccountId(account) || account === ICLOUD_ACCOUNT) return null;
  if (kind !== null && kind !== 'personal' && kind !== 'organisation') return null;
  if (grant !== null && grant !== 'exact' && grant !== 'extra') return null;
  return { account, kind: kind === 'personal' || kind === 'organisation' ? kind : null, extra: grant === 'extra' };
}

/** The Accounts page's management part (S2). */
function manageView(deps: AppDeps, snap: SettingsSnapshot | null, acc: AccountsRead, secrets: readonly SealedSecretInfo[] | null,
  signedIn: SignedInQuery | null = null): AccountsManageView {
  if (snap !== null && snap.source === 'off') return { panelAccounts: [], icloud: null, hasApps: null, leftovers: null, panelOff: true };
  if (snap === null || snap.source !== 'store') return { panelAccounts: null, icloud: null, hasApps: null, leftovers: null, panelOff: false };
  const apps = snap.view.apps ?? {};
  const list = snap.view.accounts ?? [];
  const panelAccounts = list.map((a) => {
    const v = panelAccountView(deps.cfg, a, apps, acc.links, acc.health, secrets);
    // The kind is known only right after a sign-in (it is held inside the sealed sign-in, never in a row).
    if (signedIn !== null && signedIn.account === a.id && v.signIn.state === 'signed-in') return { ...v, signIn: { ...v.signIn, kind: signedIn.kind } };
    return v;
  });
  const shownSignIn = signedIn !== null && list.some((a) => a.id === signedIn.account) ? signedIn : null;
  // Leftovers (and their irreversible clean-up) only when every account the stored settings hold is known for sure.
  const stored = storedAccountIds(snap);
  const known = new Set<string>([ICLOUD_ACCOUNT, ...list.map((a) => a.id), ...(stored ?? []), ...(acc.cards ?? []).map((c) => c.id)]);
  const leftovers = stored === null || acc.links === null || acc.cards === null ? null
    : acc.links.filter((l) => !known.has(l.account)).map((l) => ({ account: l.account, provider: l.provider, address: l.address }));
  return {
    panelAccounts, icloud: iCloudView(deps.cfg, snap), hasApps: Object.keys(apps).length > 0, leftovers, panelOff: false, signedIn: shownSignIn,
    ...(stored === null ? { leftoversUnknown: true } : {}),
    providers: providerManageView(snap, stored === null || acc.cards === null ? null : known, secrets),
  };
}

/**
 * Every account id the stored settings hold (from the validated view AND the raw document, so an account the validator
 * dropped still counts), or null when that cannot be known for sure: the settings are not from the store, the stored
 * document is not a readable version-1 document, or its accounts section is present but unreadable. Nothing irreversible
 * (a sign-in's clean-up) may be offered or done for an account unless this says the settings do not hold it.
 */
export function storedAccountIds(snap: SettingsSnapshot | null): Set<string> | null {
  if (snap === null || snap.source !== 'store') return null;
  if (snap.doc === null && snap.rev !== 0) return null;
  if (snap.problems.some((p) => p.code === 'settings_doc_invalid' || p.code === 'settings_unavailable'
    || (p.code === 'settings_section_unreadable' && (p.section === 'accounts' || p.section === 'providers')))) return null;
  const ids = new Set<string>((snap.view.accounts ?? []).map((a) => a.id));
  // S5a: the accounts at other providers count too, or the clean-up could purge a live one.
  for (const a of snap.view.providers?.accounts ?? []) ids.add(a.id);
  const sections: unknown = snap.doc === null ? {} : (snap.doc as { sections?: unknown }).sections;
  if (!isObj(sections)) return null;
  if (Object.prototype.hasOwnProperty.call(sections, 'accounts')) {
    const sec = sections.accounts;
    const items = isObj(sec) ? sec.items : undefined;
    if (!Array.isArray(items)) return null;
    for (const a of items as unknown[]) {
      if (!isObj(a) || typeof a.id !== 'string') return null;
      ids.add(a.id);
    }
  }
  if (Object.prototype.hasOwnProperty.call(sections, 'providers')) {
    // Every stored entry, one the read dropped included; items that cannot be read say nothing for sure.
    const sec = sections.providers;
    const stored = isObj(sec) ? storedProviderIds(sec.items) : null;
    if (stored === null) return null;
    for (const id of stored) ids.add(id);
  }
  return ids;
}
// ----- GET /owner/apps -----

async function apps(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const [snap, secrets] = await Promise.all([
      readSettings(deps, scope),
      quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList')),
    ]);
    let list: ProviderAppView[] | null = null;
    let unused: number | null = null;
    if (snap !== null && snap.source === 'store') {
      const accountsOf = (id: string): string[] => (snap.view.accounts ?? []).filter((a) => a.app === id).map((a) => a.id);
      list = Object.entries(snap.view.apps ?? {})
        .map(([id, a]): ProviderAppView => ({
          id, provider: a.provider, label: a.label, clientId: a.clientId, authority: a.authority,
          secret: secretState(a.secretRef, secrets), usedBy: accountsOf(id),
        }))
        .sort((x, y) => (x.label < y.label ? -1 : x.label > y.label ? 1 : x.id < y.id ? -1 : 1));
      if (secrets !== null) {
        try {
          unused = unusedSecretNames(secrets, snap.doc).length;
        } catch {
          unused = null;
        }
      }
    }
    return appsPage({ ...frame, apps: list, redirectUri: linkRedirectUri(deps.cfg), unusedSecrets: unused, problems: snapshotProblems(snap), tokenKeyMissing: !deps.cfg.linkedTokenKeyStrong }, nonce);
  });
}

// ----- GET /owner/account -----

type AccountQuery = { mode: 'add' } | { mode: 'icloud' } | { mode: 'edit'; id: string };

/** ?new=1, ?id=icloud or ?id=<account id>, each at most once; anything else about them is null (400). */
function parseAccountQuery(url: URL): AccountQuery | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const ids = url.searchParams.getAll('id');
  const news = url.searchParams.getAll('new');
  if (ids.length > 1 || news.length > 1) return null;
  if (news.length === 1) return news[0] === '1' && ids.length === 0 ? { mode: 'add' } : null;
  const id = ids[0];
  if (id === undefined) return null;
  if (id === ICLOUD_ACCOUNT) return { mode: 'icloud' };
  return isAccountId(id) ? { mode: 'edit', id } : null;
}

async function accountEdit(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parseAccountQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'account_query' });
      return htmlResponse(errorPage('That account address is not valid.', nonce, { href: ACCOUNTS_PATH, text: 'Back to the accounts' }), nonce, { status: 400 });
    }
    const [snap, secrets] = await Promise.all([
      readSettings(rawDeps, scope),
      quiet(rawDeps, scope, 'secret_list_failed', () => stateCall(rawDeps.state, 'secretList')),
    ]);
    const deps = overlaid(rawDeps, snap);
    const ok = snap !== null && snap.source === 'store';
    const appRows = snap !== null && snap.source === 'store' ? Object.entries(snap.view.apps ?? {}).map(([id, a]) => ({
      id, label: a.label, provider: a.provider, secretStored: secrets === null ? null : secrets.some((s) => s.name === a.secretRef),
    })) : null;
    const base = { ...frame, apps: appRows, capActions: [...QUOTA_ACTIONS] as string[], tokenKeyMissing: !rawDeps.cfg.linkedTokenKeyStrong };
    if (q.mode === 'add') return accountEditPage({ ...base, mode: 'add', account: null }, nonce);
    if (q.mode === 'icloud') {
      return accountEditPage(await icloudPageView(rawDeps, scope, snap, secrets, frame, {}), nonce);
    }
    // S5a: an account at another provider has its own page.
    if (ok && snap !== null && (snap.view.providers?.accounts ?? []).some((x) => x.id === q.id)) return seeOther(rawDeps, providerAccountPath(q.id));
    const a = ok && snap !== null ? (snap.view.accounts ?? []).find((x) => x.id === q.id) : undefined;
    if (a === undefined || snap === null) return accountEditPage({ ...base, mode: 'edit', account: null }, nonce);
    const [links, healthRows] = await Promise.all([
      quiet(deps, scope, 'linked_list_failed', () => deps.state.linkList()),
      quiet(deps, scope, 'health_failed', () => deps.state.healthFor([a.id])),
    ]);
    const health: AccountHealthView[] | null = healthRows === null ? null
      : healthRows.map((h) => ({ account: h.account, lastOkAt: h.lastOkAt, lastErrorCode: h.lastErrorCode, lastErrorAt: h.lastErrorAt }));
    const account = panelAccountView(deps.cfg, a, snap.view.apps ?? {}, links, health, secrets);
    return accountEditPage({ ...base, mode: 'edit', account }, nonce);
  });
}

// ----- GET /owner/policy -----

/** The deployment's LIMIT_*_PER_DAY by quota action (they still apply on top of the panel's limits). */
function deploymentCaps(cfg: Config): Record<string, number | null> {
  const l = cfg.limits;
  return {
    send: l.sendPerDay, drafts: l.draftsPerDay, 'mail-updates': l.mailUpdatesPerDay, 'mail-trash': l.mailTrashPerDay,
    'calendar-writes': l.calendarWritesPerDay, 'contact-writes': l.contactWritesPerDay, deletes: l.deletesPerDay,
  };
}

/** The deployment's own allowlist and shared calendars (what an unmanaged policy shows, and what the first change copies in). */
function deploymentLists(cfg: Config): { allowlist: string[]; calendars: string[] } {
  return {
    allowlist: [...cfg.allowlist].filter((a) => isNormalizedAddress(a)).sort().slice(0, MAX_ALLOWLIST_ENTRIES),
    calendars: [...cfg.calendarWriteShared].filter((c) => ID_PATTERNS.calendar.test(c)).sort().slice(0, 100),
  };
}

async function policy(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const snap = await readSettings(deps, scope);
    const ok = snap !== null && snap.source === 'store';
    const pol = ok && snap !== null ? snap.view.policy : null;
    const dep = deploymentLists(deps.cfg);
    const caps: Record<string, number> = {};
    if (pol !== null) for (const [k, n] of Object.entries(pol.dailyCaps)) if (typeof n === 'number') caps[k] = n;
    return policyPage({
      ...frame,
      managed: pol !== null,
      allowlist: !ok ? null : pol !== null ? [...pol.outboundAllowlist] : dep.allowlist,
      caps: !ok ? null : caps,
      sharedCalendars: !ok ? null : pol !== null ? [...pol.writableSharedCalendars] : dep.calendars,
      accounts: !ok || snap === null ? null : [...(snap.view.accounts ?? []), ...(snap.view.providers?.accounts ?? [])].map((a) => {
        const c: Record<string, number> = {};
        for (const [k, n] of Object.entries(a.dailyCaps ?? {})) if (typeof n === 'number') c[k] = n;
        return { id: a.id, label: a.label, allowlist: a.outboundAllowlist === undefined ? null : [...a.outboundAllowlist], caps: c };
      }),
      capActions: [...QUOTA_ACTIONS],
      deploymentCaps: deploymentCaps(deps.cfg),
      ceilings: deploymentCeilings(deps.cfg),
      problems: snapshotProblems(snap),
    }, nonce);
  });
}

/** The deployment ceilings over the panel's lists (OUTBOUND_ALLOWLIST, CALENDAR_WRITE_SHARED; null: not set). */
function deploymentCeilings(cfg: Config): { recipients: readonly string[] | null; calendars: readonly string[] | null } {
  const c = baseConfigOf(cfg).legacyCeilings;
  return { recipients: c.outboundAllowlist, calendars: c.writableSharedCalendars };
}

/**
 * What `next` adds to a panel list, compared list by list with `cur` (the global send list, each account's own send list,
 * the shared calendars; an unmanaged policy counts as the deployment's lists), that a deployment ceiling keeps out: such
 * an entry has no effect while the ceiling stands (the page says so), but the change is still 'widen' and needs the
 * passkey, because it takes effect as soon as the ceiling is widened or removed (S2 fix pass, A-1). Sorted, unique.
 */
function ceilingKept(cfg: Config, cur: SettingsView, next: SettingsView): string[] {
  const { recipients, calendars } = deploymentCeilings(cfg);
  const dep = deploymentLists(cfg);
  const out = new Set<string>();
  const added = (before: readonly string[], after: readonly string[], ceiling: readonly string[] | null): void => {
    if (ceiling === null) return;
    for (const x of after) if (!before.includes(x) && !ceiling.includes(x)) out.add(x);
  };
  if (next.policy !== null) {
    added(cur.policy?.outboundAllowlist ?? dep.allowlist, next.policy.outboundAllowlist, recipients);
    added(cur.policy?.writableSharedCalendars ?? dep.calendars, next.policy.writableSharedCalendars, calendars);
  }
  for (const a of next.accounts ?? []) {
    const before = (cur.accounts ?? []).find((x) => x.id === a.id)?.outboundAllowlist ?? [];
    added(before, a.outboundAllowlist ?? [], recipients);
  }
  return [...out].sort();
}

// ----- GET /owner/changes -----

/** ?before=<rev> (a page further back) and ?rev=<rev> (that change's details), each at most once; else null (400). */
function parseChangesQuery(url: URL): { before: number | null; rev: number | null } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const one = (name: string): number | null | undefined => {
    const all = url.searchParams.getAll(name);
    if (all.length === 0) return null;
    const v = all[0];
    return all.length === 1 && v !== undefined && REV_RE.test(v) ? Number(v) : undefined;
  };
  const before = one('before');
  const rev = one('rev');
  if (before === undefined || rev === undefined) return null;
  return { before, rev };
}

/** A stored revision's JSON text as a value, or null when it does not parse (display only). '' is the empty document. */
function parseDocText(text: string): unknown {
  if (text === '') return { v: 1, sections: {} };
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

async function changes(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const q = parseChangesQuery(url);
    if (q === null) {
      deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'changes_query' });
      return htmlResponse(errorPage('That page of the change log is not valid.', nonce, { href: CHANGES_PATH, text: 'Back to the change log' }), nonce, { status: 400 });
    }
    const { state } = deps;
    const rev = q.rev;
    const [hist, after, before] = await Promise.all([
      quiet(deps, scope, 'settings_history_failed', (): Promise<SettingsHistoryEntry[]> => stateCall(state, 'settingsHistory', CHANGES_PAGE_SIZE + 1, q.before)),
      rev === null ? Promise.resolve(null)
        : quiet(deps, scope, 'settings_revision_failed', (): Promise<SettingsRevision | null> => stateCall(state, 'settingsRevision', rev)),
      rev === null || rev <= 1 ? Promise.resolve(null)
        : quiet(deps, scope, 'settings_revision_failed', (): Promise<SettingsRevision | null> => stateCall(state, 'settingsRevision', rev - 1)),
    ]);
    let rows: ChangeRowView[] | null = null;
    let older: number | null = null;
    if (hist !== null) {
      const shownRows = hist.slice(0, CHANGES_PAGE_SIZE);
      const kept = new Set(hist.map((h) => h.rev));
      // Undo of N restores the document before N (src/settings/store.ts isUndoable, the planner's own rule): offered for
      // revision 1 (before it is the empty document) and when N - 1 is a kept revision this page can see; never for the
      // oldest kept revision, never for a row whose predecessor this page cannot see.
      rows = shownRows.map((h, i): ChangeRowView => ({
        rev: h.rev, at: h.at, summary: h.summary, undoOf: h.undoOf, canUndo: isUndoable(h.rev, kept), head: q.before === null && i === 0,
      }));
      const last = shownRows[shownRows.length - 1];
      older = hist.length > CHANGES_PAGE_SIZE && last !== undefined ? last.rev : null;
    }
    let selected: { rev: number; at: number; summary: string; lines: readonly ChangeLineView[] | null } | null = null;
    if (rev !== null && after !== null) {
      const beforeDoc = rev === 1 ? parseDocText('') : before === null ? null : parseDocText(before.doc);
      const afterDoc = parseDocText(after.doc);
      let lines: ChangeLineView[] | null = null;
      if (beforeDoc !== null && afterDoc !== null) {
        try {
          // A section missing from a stored document meant "the deployment's values"; today's are the best stand-in.
          lines = docLines(sectionsOf(beforeDoc), sectionsOf(afterDoc), new Set(), deploymentFallback(deps.cfg));
        } catch {
          lines = null;
        }
      }
      selected = { rev: after.rev, at: after.at, summary: after.summary, lines };
    }
    return changesPage({ ...frame, rows, page: { before: q.before, size: CHANGES_PAGE_SIZE, older }, selected }, nonce);
  });
}

// ----- the mail filter: what the panel reads of the settings and the filter core -----
//
// GET /owner/mail-filter (Durable Object calls, worst case: settingsGet 1, consumeQuotas with amount 0 for today's counters,
// at most 3 batches) and POST /owner/mail-filter/test (formGate, settingsGet 1, at most one budgeted model call). Both only
// read, apart from the day's AI counters that a test-box model call adds to. The mail-filter changes are settings forms and
// go through the plan and apply steps like every other change.

/**
 * Whether the Overview and Accounts pages warn that the mail filter cannot be applied: only when the stored settings were read
 * (never after a failed read) and the filter in them is unreadable. The deployment's switch-off PANEL_SETTINGS=off keeps the
 * filter, so it warns too.
 */
export function mailFilterUnreadable(snap: SettingsSnapshot | null): boolean {
  if (snap === null || snap.source === 'unavailable') return false;
  return snap.view.mailFilter?.state === 'unreadable' && snap.view.mailFilter.cause === 'section';
}

/** Whether the mail filter hides anything of `account`'s mail, as this request's settings have it. */
export function mailFilterState(snap: SettingsSnapshot | null, account: string): MailFilterStateView {
  if (snap === null || snap.source === 'unavailable') return 'unavailable';
  return accountFilter(snap.view.mailFilter, account).state;
}

const hasMail = (c: AccountCardView): boolean => c.services.some((s) => s.category === 'mail');

function mailFilterSettingsState(snap: SettingsSnapshot | null): MailFilterPageView['settings'] {
  if (snap === null || snap.source === 'unavailable') return 'unavailable';
  const view = snap.view.mailFilter;
  if (view === null) return 'none';
  if (view.state === 'ready') return 'stored';
  // Under PANEL_SETTINGS=off a failed read keeps the source 'off', and the filter's cause says it.
  return view.cause === 'settings' ? 'unavailable' : 'unreadable';
}

const readyFilter = (snap: SettingsSnapshot | null): ReadyMailFilter | null =>
  snap !== null && snap.source !== 'unavailable' && snap.view.mailFilter?.state === 'ready' ? snap.view.mailFilter : null;

/** The Gmail accounts: by the configuration, and by the app of every account added on the panel (switched off ones too). */
function gmailAccounts(deps: AppDeps, snap: SettingsSnapshot | null): Set<string> {
  const out = new Set<string>();
  try {
    const model = getGatewayConfigFor(deps.env, deps.cfg);
    if (model.mode !== 'invalid') for (const a of model.accounts) if (a.services.mail?.connector === 'gmail-mail') out.add(a.id);
  } catch {
    // The panel's accounts below are known without the configuration.
  }
  const apps = snap?.view.apps ?? {};
  for (const a of snap?.view.accounts ?? []) if (Object.hasOwn(apps, a.app) && apps[a.app]?.provider === 'google') out.add(a.id);
  return out;
}

/**
 * The Gmail accounts whose policy under `filter` (its own entry, else the settings for all accounts) holds a folder rule for
 * `archive`, named for the owner. Gmail has no Archive folder, so such a rule does nothing there.
 */
function gmailArchiveNames(deps: AppDeps, snap: SettingsSnapshot | null, filter: ReadyMailFilter): string[] {
  const gmail = gmailAccounts(deps, snap);
  return mailAccounts(deps, snap).list
    .filter((a) => gmail.has(a.id) && policyFor(filter, a.id).rules.some((r) => r.kind === 'folder' && r.value === 'archive'))
    .map((a) => (a.label === a.id ? a.id : `${a.label} (${a.id})`));
}

/**
 * The accounts the mail filter pages offer: those with mail in the configuration, every account added on the panel (a
 * switched-off one too: its filter can be set up first), and those the filter already has settings for. `complete` false:
 * the configuration could not be read. `deps` carries the settings (overlaid).
 */
function mailAccounts(deps: AppDeps, snap: SettingsSnapshot | null): { list: { id: string; label: string }[]; complete: boolean } {
  const labels = new Map<string, string>();
  let complete = false;
  try {
    const model = getGatewayConfigFor(deps.env, deps.cfg);
    if (model.mode !== 'invalid') {
      complete = true;
      for (const a of model.accounts) if (Object.hasOwn(a.services, 'mail')) labels.set(a.id, a.label);
    }
  } catch {
    complete = false;
  }
  for (const a of snap?.view.accounts ?? []) if (!labels.has(a.id)) labels.set(a.id, a.label);
  // S5a: every account at another provider that has mail, switched-off ones too.
  for (const a of snap?.view.providers?.accounts ?? []) if (a.mail !== null && !labels.has(a.id)) labels.set(a.id, a.label);
  const filter = readyFilter(snap);
  if (filter !== null) for (const id of Object.keys(filter.accounts)) if (!labels.has(id)) labels.set(id, id);
  return { list: [...labels].map(([id, label]) => ({ id, label })), complete };
}

/** The label of a category by id (the id itself when unknown). */
const categoryLabel = (id: string): string =>
  Object.hasOwn(CATEGORIES, id) ? CATEGORIES[id as keyof typeof CATEGORIES].label : id;

/** What applies under a policy, in one plain line. */
function policySummary(p: FrozenFilterPolicy): string {
  if (policyIsOff(p)) return 'nothing is hidden';
  const blocks = p.rules.filter((r) => r.effect === 'block').length;
  const parts: string[] = [];
  if (p.mode === 'allow') parts.push(`only what you allow (${plural(p.rules.length - blocks, 'allow rule')})`);
  if (blocks > 0) parts.push(plural(blocks, 'hide rule'));
  if (p.categories.length > 0) parts.push(p.categories.map(categoryLabel).join(', '));
  if (policyAsksModel(p)) parts.push('AI check');
  return parts.join('; ');
}

async function policyView(p: FrozenFilterPolicy): Promise<MailFilterPolicyView> {
  return {
    mode: p.mode, ai: p.ai, categories: [...p.categories], aiDailyCalls: p.aiDailyCalls ?? null,
    rules: await Promise.all(p.rules.map(async (r, index) => ({
      index, kind: r.kind, value: r.value, effect: r.effect,
      field: r.kind === 'address' || r.kind === 'domain' ? r.field : null,
      digest: await ruleDigest(r),
    }))),
  };
}

const MODEL_NAMES: Readonly<Record<AiModel, string>> = Object.freeze({ 'clef-flash': 'Clef-flash', 'clef-2': 'Clef 2' });

/** What a daily budget costs on one model if it is all used (an estimate), in plain words. */
function costSentence(model: AiModel, dailyCalls: number): string {
  const c = budgetCost(model, dailyCalls);
  const calls = `${plural(dailyCalls, 'check')} a day on ${MODEL_NAMES[model]}`;
  if (c.freeShare <= 1) {
    return `${calls} fit in Cloudflare’s free daily allowance (which covers about ${fmtInt(c.freeCalls)} checks), so they cost nothing.`;
  }
  const day = c.paidUsdPerDay < 0.01 ? 'less than $0.01' : `about $${c.paidUsdPerDay.toFixed(2)}`;
  const month = c.paidUsdPerDay * 30 < 0.01 ? '' : ` (about $${(c.paidUsdPerDay * 30).toFixed(2)} a month)`;
  return `${calls} is more than Cloudflare’s free daily allowance (which covers about ${fmtInt(c.freeCalls)} checks): on the Workers Paid plan the rest costs ${day} a day${month}.`;
}

/** The chosen model's cost at the chosen budget, then the other model's at the same budget, so the two can be compared. */
function costText(model: AiModel, dailyCalls: number): { text: string; exceedsFree: boolean } {
  const others = AI_MODELS.filter((m) => m !== model);
  return {
    text: [`Estimate if the whole budget is used: ${costSentence(model, dailyCalls)}`, ...others.map((m) => `For comparison, ${costSentence(m, dailyCalls)}`)].join(' '),
    exceedsFree: budgetCost(model, dailyCalls).freeShare > 1,
  };
}

/** The view model of the Mail filter page for one target ('*' or an account id). `deps` carries the settings (overlaid). */
async function mailFilterView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot | null, frame: OwnerFrame, target: string,
  test: MailFilterTestView): Promise<MailFilterPageView> {
  const settings = mailFilterSettingsState(snap);
  // Whether there is a filter (or room for one) to show; under the deployment's switch-off it is shown and cannot be changed.
  const shown = settings === 'none' || settings === 'stored';
  const { list, complete } = mailAccounts(deps, snap);
  const filter = readyFilter(snap);
  const usage = shown
    ? await quiet(deps, scope, 'filter_usage_failed', () => readFilterUsage(deps.state, list.map((a) => a.id))) : null;
  const effective = (id: string): FrozenFilterPolicy => (filter === null ? newFilterPolicy() : policyFor(filter, id));
  const accounts: MailFilterAccountView[] = list.map((a) => {
    const used = usage !== null && Object.hasOwn(usage.accounts, a.id) ? usage.accounts[a.id] : undefined;
    return {
      id: a.id, label: a.label, own: filter !== null && hasOwnPolicy(filter, a.id), state: mailFilterState(snap, a.id),
      summary: shown ? policySummary(effective(a.id)) : '',
      aiUsed: used?.classified ?? null, withheld: used?.withheld ?? null, unchecked: used?.unchecked ?? null,
    };
  });
  const known = target === '*' || list.some((a) => a.id === target);
  const ai = filter?.ai ?? DEFAULT_FILTER_AI;
  const others = (snap?.view.providers?.accounts ?? []).filter((a) => a.mail !== null);
  const cost = costText(ai.model, ai.dailyCalls);
  return {
    ...frame, settings, switchedOff: snap !== null && snap.source === 'off',
    ...(others.length === 0 ? {} : {
      providerMail: { accounts: others.map((a) => a.label), unfiltered: others.filter((a) => mailFilterState(snap, a.id) === 'off').map((a) => a.label) },
    }),
    gmailArchive: filter === null ? [] : gmailArchiveNames(deps, snap, filter),
    accounts: complete || list.length > 0 ? accounts : null,
    target,
    policy: shown && known ? await policyView(target === '*' ? (filter === null ? newFilterPolicy() : filter.defaults) : effective(target)) : null,
    categories: CATEGORY_IDS.map((id) => ({ id, label: CATEGORIES[id].label, catches: CATEGORIES[id].description })),
    ai: shown
      ? {
        model: ai.model, dailyCalls: ai.dailyCalls, threshold: ai.threshold, connected: deps.env.AI !== undefined && deps.env.AI !== null,
        inUse: filter !== null && (filter.defaults.ai || Object.values(filter.accounts).some((p) => p.ai)),
        cost: cost.text, exceedsFree: cost.exceedsFree,
      }
      : null,
    usage: {
      aiTotal: usage?.classifiedGlobal ?? null, testUsed: usage?.tests ?? null, testCap: TEST_CALLS_PER_DAY,
      day: new Date(deps.now()).toISOString().slice(0, 10),
    },
    problems: snapshotProblems(snap).filter((x) => x !== MAIL_FILTER_UNREADABLE_PROBLEM && x !== PROBLEM_TEXT.settings_off),
    test,
  };
}

const blankTest = (account: string): MailFilterTestView => ({ account, from: '', subject: '', text: '', result: null, reasons: [] });

/** ?account=<id>|* and the notice code, each at most once; anything else is null (400). No account: the settings for all. */
function parseMailFilterQuery(url: URL): { target: string } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  for (const k of url.searchParams.keys()) if (k !== 'account' && k !== 'notice') return null;
  const all = url.searchParams.getAll('account');
  if (all.length > 1 || url.searchParams.getAll('notice').length > 1) return null;
  const a = all[0];
  if (a === undefined) return { target: '*' };
  return a === '*' || isAccountId(a) ? { target: a } : null;
}

async function mailFilter(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parseMailFilterQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'mail_filter_query' });
      return htmlResponse(errorPage('That address is not valid.', nonce, { href: MAIL_FILTER_PATH, text: 'Back to the mail filter' }), nonce, { status: 400 });
    }
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const first = q.target !== '*' ? q.target : mailAccounts(deps, snap).list[0]?.id ?? '';
    return mailFilterPage(await mailFilterView(deps, scope, snap, frame, q.target, blankTest(first)), nonce);
  });
}

/**
 * POST /owner/mail-filter/test: would this message be hidden? The checks of every owner form, then the answer on the Mail
 * filter page. Changes no setting; nothing is logged.
 */
async function mailFilterTest(req: Request, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  const g = await formGate(req, rawDeps, scope);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const snap = await readSettings(rawDeps, scope);
  const deps = overlaid(rawDeps, snap);
  const { input, reasons } = parseMailFilterTest(params, mailAccounts(deps, snap).list.map((a) => a.id));
  const test: MailFilterTestView = { ...input, result: null, reasons };
  if (reasons.length === 0) {
    if (snap === null || snap.source === 'unavailable') test.reasons = [PROBLEM_TEXT.settings_unavailable as string];
    else Object.assign(test, await answerTest(deps, snap, input));
  }
  const nonce = newNonce();
  const target = mailAccounts(deps, snap).list.some((a) => a.id === input.account) ? input.account : '*';
  const view = await mailFilterView(deps, scope, snap, await postFrame(rawDeps, session), target, test);
  return htmlResponse(mailFilterPage(view, nonce), nonce, { status: test.reasons.length > 0 ? 422 : 200 });
}

async function answerTest(deps: AppDeps, snap: SettingsSnapshot, input: MailFilterTestInput): Promise<Pick<MailFilterTestView, 'result' | 'reasons'>> {
  return runTestBox(snap.view.mailFilter, input, { state: deps.state, now: () => deps.now(), ai: deps.env.AI as AiBinding | undefined });
}

// ----- GET /owner/tools, GET /owner/tool, GET /owner/preset (S3) -----
//
// Durable Object calls, worst case, each page: settingsGet 1 (the stored settings; the configuration and the accounts' switches come
// from the deployment and are read without I/O). A settings page that cannot read them says so and offers nothing to change.

/** The tools part of a settings read: whether it could be read, whether panel settings are off, and the validated view. */
function toolsState(snap: SettingsSnapshot | null): { readable: boolean; off: boolean; view: ToolsView | null; failClosed: boolean } {
  const readable = snap !== null && snap.source !== 'unavailable';
  const view = readable && snap !== null ? snap.view.tools : null;
  return { readable, off: snap !== null && snap.source === 'off', view, failClosed: view !== null && view.failClosed === true };
}

const CATEGORY_NOUN: Readonly<Record<string, string>> = Object.freeze({ mail: 'mail', calendar: 'calendars', contacts: 'contacts' });
const OP_VERB: Readonly<Record<string, string>> = Object.freeze({ read: 'read', write: 'change', send: 'send' });

/** Whether Claude could use a built-in now were it shown (the tool layer's condition: the family, and an account with the op on). */
function baseUsable(deps: AppDeps, base: BuiltinToolName): ToolUsableView {
  const spec = catalogTool(base)?.spec ?? null;
  if (spec === null) return { ok: true };   // the two core tools are always there
  const noun = CATEGORY_NOUN[spec.category] ?? spec.category;
  const verb = OP_VERB[spec.op] ?? spec.op;
  if (!spec.legacyFamilies.some((f) => deps.cfg.effective[f] === true)) {
    // S5b: the switch for every account is the panel's unless the config file holds it off.
    const sw = `${spec.category}.${spec.op}` as BasicsSwitch;
    if (BASICS_SWITCHES.includes(sw) && deps.cfg.switchVars[sw] !== 'off' && deps.cfg.flags[sw] !== true) {
      return { ok: false, reason: `Switched off for every account (Settings page), so no account can ${verb} ${noun}.` };
    }
    return { ok: false, reason: `The deployment does not allow Claude to ${verb} ${noun}, so no account can. To allow it, change the CAP_ setting in wrangler.jsonc and redeploy.` };
  }
  const bindings = visibleBindings(deps, { tags: '*' }, spec.category);
  if (bindings.length === 0) return { ok: false, reason: `No account is set up for ${noun} (Accounts page).` };
  if (bindings.some((vb) => vb.ops[spec.op] === true)) return { ok: true };
  if (spec.op !== 'read' && bindings.every((vb) => vb.readOnly)) return { ok: false, reason: 'Every account that has it is read-only (Accounts page).' };
  return { ok: false, reason: `No account may ${verb} ${noun} now: its switches or the rules switch it off (Accounts and Policy pages).` };
}

/** Whether Claude could use a preset now: its built-in's condition, and an account its fixed account, accounts and tags still leave. */
function presetUsable(deps: AppDeps, scope: RequestScope, entry: SurfaceEntry): ToolUsableView {
  const b = baseUsable(deps, entry.base);
  if (!b.ok) return b;
  const spec = catalogTool(entry.base)?.spec ?? null;
  const problem = spec === null ? null : presetTargetProblem(spec, entry, { deps, scope, nonce: '' });
  if (problem === 'account_gone') {
    return { ok: false, reason: 'An account this preset is fixed to is no longer available, so Claude does not see it; edit or remove the preset.' };
  }
  if (problem !== null) {
    return { ok: false, reason: 'No account that the account, accounts or tags it is fixed to name can do this now. Change the preset, or check the Accounts page.' };
  }
  return { ok: true };
}

/** The 20 built-in tools as the Tools page shows them: what the owner changed, the state, and the presets under each. */
function toolRows(deps: AppDeps, scope: RequestScope, view: ToolsView | null): ToolRowView[] {
  const defaults = toolSurface(null);
  const surface = toolSurface(view);
  return BUILTIN_TOOLS.flatMap((info): ToolRowView[] => {
    const e0 = defaults.byName(info.name);
    if (e0 === undefined) return [];
    const ov = view !== null && Object.hasOwn(view.builtin, info.name) ? view.builtin[info.name] : undefined;
    const baseName = ov?.name ?? info.name;
    const order = info.category === 'core' ? [] : fixableKeys(info.name);
    const presets = surface.entries.filter((x) => x.kind === 'preset' && x.base === info.name).map((x): ToolPresetView => ({
      name: x.published,
      base: info.name,
      baseName,
      description: view?.presets[x.published]?.description ?? '',
      fixed: order.filter((k) => Object.hasOwn(x.fixed, k)).map((k) => ({ key: k, value: fixedValueLine(x.fixed[k]) })),
      blocked: order.filter((k) => x.blocked.includes(k)),
      usable: presetUsable(deps, scope, x),
    }));
    return [{
      base: info.name,
      category: info.category as ToolCategoryName,
      name: baseName,
      renamed: ov?.name !== undefined,
      title: e0.title,
      description: ov?.description ?? e0.description,
      redescribed: ov?.description !== undefined,
      defaultDescription: e0.description,
      hidden: ov?.hidden === true,
      usable: baseUsable(deps, info.name),
      presets,
      canPreset: info.category !== 'core',
    }];
  });
}

/** What Claude sees of a built-in (`builtin`) or a preset (`preset`) under `view`; null when it is not part of the surface. */
function previewOf(deps: AppDeps, scope: RequestScope, view: ToolsView | null, key: { builtin: BuiltinToolName } | { preset: string }): ToolPreviewView | null {
  const entries = toolSurface(view).entries;
  const builtin = 'builtin' in key ? key.builtin : null;
  const preset = 'preset' in key ? key.preset : null;
  const entry = builtin !== null
    ? entries.find((x) => x.kind === 'builtin' && x.base === builtin)
    : entries.find((x) => x.kind === 'preset' && x.published === preset);
  if (entry === undefined) return null;
  try {
    const p = previewEntry(entry);
    return {
      name: p.name, title: p.title, description: p.description, inputSchema: p.inputSchema, listed: !entry.hidden,
      usable: entry.kind === 'preset' ? presetUsable(deps, scope, entry) : baseUsable(deps, entry.base),
    };
  } catch {
    return null;
  }
}

/** The configured accounts (the iCloud alias included): id and name; [] when the configuration cannot be read. */
function accountChoices(deps: AppDeps): { id: string; label: string }[] {
  try {
    return getGatewayConfigFor(deps.env, deps.cfg).accounts.map((a) => ({ id: a.id, label: a.label }));
  } catch {
    return [];
  }
}

/** ?saved=<preset name> (at most once, in the name grammar), the one parameter /owner/tools reads; else null (400). */
function parseToolsQuery(url: URL): { saved: string | null } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const all = url.searchParams.getAll('saved');
  if (all.length === 0) return { saved: null };
  const v = all[0]!;
  return all.length === 1 && TOOL_NAME_RE.test(v) ? { saved: v } : null;
}

/** ?base=<built-in default name>, exactly once; else null (400). */
function parseToolQuery(url: URL): { base: BuiltinToolName } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const all = url.searchParams.getAll('base');
  const v = all[0];
  return all.length === 1 && v !== undefined && isBuiltinToolName(v) ? { base: v } : null;
}

type PresetQuery = { mode: 'new'; base: CategoryToolName | null; guide: 'send-only-to' | null } | { mode: 'edit'; name: string };

/**
 * ?new=1 (a new preset; optionally &base=<category tool>, and with base=mail_send also &guide=send-only-to) or ?name=<preset>;
 * each parameter at most once and no other combination; else null (400).
 */
function parsePresetQuery(url: URL): PresetQuery | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const p = url.searchParams;
  const news = p.getAll('new');
  const bases = p.getAll('base');
  const names = p.getAll('name');
  const guides = p.getAll('guide');
  if ([news, bases, names, guides].some((a) => a.length > 1)) return null;
  const name = names[0];
  if (name !== undefined) {
    return news.length === 0 && bases.length === 0 && guides.length === 0 && TOOL_NAME_RE.test(name) ? { mode: 'edit', name } : null;
  }
  if (news[0] !== '1') return null;
  const base = bases[0];
  if (base !== undefined && !isCategoryToolName(base)) return null;
  const guide = guides[0];
  if (guide !== undefined && (guide !== 'send-only-to' || base !== 'mail_send')) return null;
  return { mode: 'new', base: base !== undefined && isCategoryToolName(base) ? base : null, guide: guide === 'send-only-to' ? 'send-only-to' : null };
}

async function tools(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parseToolsQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'tools_query' });
      return htmlResponse(errorPage('That address is not valid.', nonce, { href: TOOLS_PATH, text: 'Back to the tools' }), nonce, { status: 400 });
    }
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const st = toolsState(snap);
    const rows = st.readable ? toolRows(deps, scope, st.view) : null;
    let saved: ToolsPageView['saved'] = null;
    if (q.saved !== null && rows !== null && st.view !== null && Object.hasOwn(st.view.presets, q.saved)) {
      const base = st.view.presets[q.saved]?.base;
      const row = rows.find((r) => r.base === base);
      if (base !== undefined && row !== undefined) saved = { preset: q.saved, base, baseName: row.name, baseHidden: row.hidden };
    }
    // What the read switched off (a preset that no longer fits its built-in, a built-in's own text that could not be used): listed
    // so the owner can remove it, from the stored settings only (never under the deployment's switch-off).
    const gone = snap !== null && snap.source === 'store' ? droppedTools(snap) : { presets: [] as string[], builtins: [] as string[] };
    const dropped: NonNullable<ToolsPageView['dropped']> = {
      presets: gone.presets.filter((n) => TOOL_NAME_RE.test(n)),
      builtins: gone.builtins.filter(isBuiltinToolName).map((b) => ({ base: b as string, name: rows?.find((r) => r.base === b)?.name ?? b })),
    };
    return toolsPage({
      ...frame, tools: rows, failClosed: st.failClosed, settingsOff: st.off, saved, problems: st.off ? [] : toolsPageProblems(snap), dropped,
    }, nonce);
  });
}

async function toolEdit(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parseToolQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'tool_query' });
      return htmlResponse(errorPage('That tool address is not valid.', nonce, { href: TOOLS_PATH, text: 'Back to the tools' }), nonce, { status: 400 });
    }
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const st = toolsState(snap);
    const row = st.readable ? toolRows(deps, scope, st.view).find((r) => r.base === q.base) ?? null : null;
    const view: ToolEditView = {
      ...frame, row, failClosed: st.failClosed, settingsOff: st.off, problems: st.off ? [] : toolsPageProblems(snap),
      preview: row === null ? null : previewOf(deps, scope, st.view, { builtin: q.base }),
    };
    return toolEditPage(view, nonce);
  });
}

async function presetEdit(req: Request, url: URL, rawDeps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, rawDeps, async (frame, nonce) => {
    const q = parsePresetQuery(url);
    if (q === null) {
      rawDeps.log.warn('owner_action', { cid: scope.correlationId, reason: 'preset_query' });
      return htmlResponse(errorPage('That preset address is not valid.', nonce, { href: TOOLS_PATH, text: 'Back to the tools' }), nonce, { status: 400 });
    }
    const snap = await readSettings(rawDeps, scope);
    const deps = overlaid(rawDeps, snap);
    const st = toolsState(snap);
    const base: Omit<PresetEditView, 'mode' | 'form' | 'preview'> = {
      ...frame, bases: [], accounts: accountChoices(deps), failClosed: st.failClosed, settingsOff: st.off, problems: st.off ? [] : toolsPageProblems(snap),
    };
    if (!st.readable) return presetEditPage({ ...base, mode: q.mode === 'new' ? 'new' : 'unavailable', form: null, preview: null }, nonce);
    const defaults = toolSurface(null);
    const nameOf = (b: BuiltinToolName): string => (st.view !== null && Object.hasOwn(st.view.builtin, b) ? st.view.builtin[b]?.name : undefined) ?? b;
    if (q.mode === 'new') {
      const bases = BUILTIN_TOOLS.filter((t) => t.category !== 'core')
        .map((t) => ({ base: t.name as string, name: nameOf(t.name), title: defaults.byName(t.name)?.title ?? t.name }));
      if (q.base === null) return presetEditPage({ ...base, bases, mode: 'new', form: null, preview: null }, nonce);
      const e0 = defaults.byName(q.base);
      return presetEditPage({
        ...base, bases, mode: 'new', preview: null,
        form: {
          previous: '', name: '', base: q.base, baseName: nameOf(q.base), baseTitle: e0?.title ?? q.base, baseDescription: e0?.description ?? '',
          description: '', args: toolArgViews(q.base, {}, [], q.guide), guide: q.guide,
        },
      }, nonce);
    }
    const def = st.view !== null && Object.hasOwn(st.view.presets, q.name) ? st.view.presets[q.name] : undefined;
    if (def === undefined) return presetEditPage({ ...base, mode: 'unavailable', form: null, preview: null }, nonce);
    const e0 = defaults.byName(def.base);
    return presetEditPage({
      ...base, mode: 'edit', preview: previewOf(deps, scope, st.view, { preset: q.name }),
      form: {
        previous: q.name, name: q.name, base: def.base, baseName: nameOf(def.base), baseTitle: e0?.title ?? def.base,
        baseDescription: e0?.description ?? '', description: def.description, args: toolArgViews(def.base, def.fixed, def.blocked, null), guide: null,
      },
    }, nonce);
  });
}

// ----- GET /owner/provider-account, POST /owner/provider-account/check (S5a) -----
//
// Durable Object calls, worst case, the page: settingsGet 1, secretList 1. The check additionally signs in to the account's
// servers (src/gateway/provider-check.ts). No page ever holds a password: only whether one is stored. Every change goes
// through /owner/settings/plan and /apply.

/** An account's password reference has this name; the account id is its middle part. */
const PASSWORD_SECRET_RE = /^acct:([a-z][a-z0-9-]{1,30}):[0-9a-f]{12}$/;

/** Where an account's password goes, as the pages say it. */
function providerServers(a: Pick<ProviderAccount, 'kind' | 'mail' | 'calendar' | 'contacts'>): ProviderServerView[] {
  const out: ProviderServerView[] = [];
  if (a.mail !== null) {
    out.push({ what: 'Incoming mail (IMAP)', host: `${a.mail.imapHost}, port 993` });
    out.push({ what: 'Outgoing mail (SMTP)', host: `${a.mail.smtpHost}, port ${a.mail.smtpPort}` });
  }
  for (const [d, what] of [[a.calendar, 'Calendars (CalDAV)'], [a.contacts, 'Contacts (CardDAV)']] as const) {
    if (d === null) continue;
    out.push({ what, host: a.kind === 'icloud' ? `${d.root} and Apple’s numbered iCloud servers behind it` : d.root });
    for (const h of d.hosts) out.push({ what: `${what}, also`, host: h });
  }
  return out;
}

const ICLOUD_SERVER_LIST: readonly ProviderServerView[] = providerServers({
  kind: 'icloud', mail: { ...ICLOUD_SERVERS.mail, ops: { read: true, write: true, send: true }, folders: {}, serverSavesSent: false },
  calendar: { root: ICLOUD_SERVERS.calendar.root, hosts: [], ops: { read: true, write: true }, shared: [] },
  contacts: { root: ICLOUD_SERVERS.contacts.root, hosts: [], ops: { read: true, write: true }, book: null },
});

function providerSwitches(a: Readonly<ProviderAccount>): ProviderSwitchesView {
  return {
    enabled: a.enabled, readOnly: a.readOnly, draftOnly: a.draftOnly, mail: a.mail === null ? null : { ...a.mail.ops },
    calendar: a.calendar === null ? null : { ...a.calendar.ops }, contacts: a.contacts === null ? null : { ...a.contacts.ops },
  };
}

function providerSummary(a: Readonly<ProviderAccount>, secrets: readonly SealedSecretInfo[] | null): ProviderAccountSummaryView {
  return {
    id: a.id, label: a.label, kind: a.kind, switches: providerSwitches(a), password: secretState(a.passwordRef, secrets),
    servers: providerServers(a),
  };
}

function providerAccountView(snap: SettingsSnapshot, a: Readonly<ProviderAccount>, secrets: readonly SealedSecretInfo[] | null): ProviderAccountView {
  const caps: Record<string, number> = {};
  for (const [k, n] of Object.entries(a.dailyCaps ?? {})) if (typeof n === 'number') caps[k] = n;
  const folders: Record<string, string> = {};
  for (const [k, n] of Object.entries(a.mail?.folders ?? {})) if (typeof n === 'string') folders[k] = n;
  return {
    ...providerSummary(a, secrets), allowlist: a.outboundAllowlist === undefined ? null : [...a.outboundAllowlist], caps,
    shared: [...(a.calendar?.shared ?? [])], folders, book: a.contacts?.book ?? null,
    mailFilter: a.mail === null ? null : mailFilterState(snap, a.id),
  };
}

/** The Accounts page's part about these accounts. `known` null: which ids are live is not sure, so no leftover is offered. */
function providerManageView(snap: SettingsSnapshot, known: ReadonlySet<string> | null, secrets: readonly SealedSecretInfo[] | null): ProviderManageView {
  const accounts = (snap.view.providers?.accounts ?? []).map((a) => providerSummary(a, secrets));
  const dropped = droppedProviderAccounts(snap).map((d) => d.id);
  const passwordLeftovers = known === null || secrets === null ? null : [...new Set(secrets.flatMap((s) => {
    const id = PASSWORD_SECRET_RE.exec(s.name)?.[1];
    return id === undefined || id === ICLOUD_ACCOUNT || known.has(id) ? [] : [id];
  }))].sort();
  return {
    accounts, dropped, passwordLeftovers,
    problems: [...new Set(snap.problems.filter((p) => p.section === 'providers').map((p) => problemText(p)))],
  };
}

/** Which password iCloud uses now; null: the settings could not be read. `cfg` is the deployment's, without the settings. */
function iCloudPasswordView(cfg: Config, snap: SettingsSnapshot | null, secrets: readonly SealedSecretInfo[] | null): ICloudPasswordView | null {
  if (snap === null || snap.source !== 'store') return null;
  const deploymentHasOne = baseConfigOf(cfg).hasApplePassword;
  const ref = sectionsOf(snap.doc).providers?.icloudRef ?? '';
  if (snap.view.providers?.icloudPassword === true) return { source: 'panel', stored: secretState(ref, secrets), deploymentHasOne };
  return { source: deploymentHasOne ? 'deployment' : 'none', stored: null, deploymentHasOne };
}

// ----- what the confirm page says about a password -----

const isPasswordEdit = (edit: SettingsEdit): boolean => edit.kind === 'provider.put' || edit.kind === 'icloud.password';

export const PROVIDER_ADD_WIDEN_TEXT = 'A new account needs your passkey, because it decides where a password is sent and what Claude may read and do there. Confirm exactly this change.';
export const PROVIDER_CHANGE_WIDEN_TEXT = 'This change needs your passkey, because it can change where a password is sent, which password is used, or what Claude may do. Confirm exactly this change.';
export const ICLOUD_PASSWORD_WIDEN_TEXT = 'Changing which password signs in to iCloud needs your passkey. Confirm exactly this change.';
export const SENDS_TYPED_LEAD = 'The password you type will be sent to these servers, and to no other:';
export const SENDS_STORED_LEAD = 'The stored password is sent to these servers, and to no other:';
export const ICLOUD_SET_NOTE = 'This password is stored here, encrypted, and used for iCloud from then on instead of the deployment’s secret.';
export const ICLOUD_BACK_NOTE = 'iCloud signs in with the deployment’s secret APPLE_APP_PASSWORD again. The password stored here is no longer used.';
export const ICLOUD_BACK_NONE_WARNING = 'This deployment has no APPLE_APP_PASSWORD secret, so Claude will not be able to reach iCloud after this change.';

function providerWidenText(edit: SettingsEdit): string | null {
  if (edit.kind === 'icloud.password') return ICLOUD_PASSWORD_WIDEN_TEXT;
  if (edit.kind === 'provider.put') return edit.create ? PROVIDER_ADD_WIDEN_TEXT : PROVIDER_CHANGE_WIDEN_TEXT;
  return null;
}

/** What Claude may do with an account as it would be saved, one sentence each. */
function providerMay(a: Readonly<ProviderAccount>): string[] {
  if (!a.enabled) return ['Nothing: the account is switched off.'];
  const change = !a.readOnly;
  const out: string[] = [];
  if (a.mail !== null) {
    const o = a.mail.ops;
    if (o.read) out.push('Read mail: list folders, search and read messages and attachments.');
    if (o.write && change) out.push('Change mail: save drafts, move, flag, mark read, and move mail to Trash (nothing is deleted for good).');
    if (o.send && change) {
      out.push(a.draftOnly ? 'Write emails as drafts only; nothing is sent.'
        : 'Send email to people on your send allowlist; an email to anyone else is saved as a draft.');
    }
  }
  if (a.calendar !== null) {
    if (a.calendar.ops.read) out.push('Read calendars and events.');
    if (a.calendar.ops.write && change) {
      const n = a.calendar.shared.length;
      out.push(`Create, change and delete events in your own calendars${n === 0 ? '; calendars others share with you stay read-only.' : `, and in ${plural(n, 'shared calendar')} you listed.`}`);
    }
  }
  if (a.contacts !== null) {
    if (a.contacts.ops.read) out.push('Read contacts.');
    if (a.contacts.ops.write && change) out.push('Create, change and delete contacts.');
  }
  if (a.readOnly) out.push('Read-only: nothing can be changed or sent.');
  return out.length === 0 ? ['Nothing: every ability is switched off.'] : out;
}

/** The confirm page's part for a password account or the iCloud password, from the planned settings; null for any other change. */
function providerPlanPreview(cfg: Config, planned: { providers: ProviderView | null; mailFilter: MailFilterView | null }, e: EditOk): ProviderPlanPreview | null {
  const edit = e.edit;
  if (edit.kind === 'icloud.password') {
    const set = edit.password !== null;
    const shape = appleShapeWarning(e.secret);
    return {
      heading: 'iCloud app-specific password', note: set ? ICLOUD_SET_NOTE : ICLOUD_BACK_NOTE,
      servers: set ? ICLOUD_SERVER_LIST : null, serversLead: SENDS_TYPED_LEAD, may: [], filter: null,
      warnings: set ? (shape === null ? [] : [shape]) : baseConfigOf(cfg).hasApplePassword ? [] : [ICLOUD_BACK_NONE_WARNING],
    };
  }
  if (edit.kind !== 'provider.put' && edit.kind !== 'provider.update') return null;
  const a = planned.providers?.accounts.find((x) => x.id === edit.id);
  if (a === undefined) {
    return { heading: 'Account', note: PREVIEW_UNAVAILABLE_TEXT, servers: null, serversLead: '', may: [], filter: null, warnings: [] };
  }
  const own = planned.mailFilter?.state === 'ready' && hasOwnPolicy(planned.mailFilter, a.id);
  const shape = a.kind === 'icloud' ? appleShapeWarning(e.secret) : null;
  return {
    heading: `Account ${a.label}`, note: 'This is the account as it will be once the change is saved.',
    servers: providerServers(a), serversLead: e.secret !== null ? SENDS_TYPED_LEAD : SENDS_STORED_LEAD, may: providerMay(a),
    filter: a.mail === null ? null : accountFilter(planned.mailFilter, a.id).state, filterOwn: own,
    warnings: shape === null ? [] : [shape],
  };
}

// ----- the page and the check -----

type ProviderQuery = { mode: 'choose' } | { mode: 'new'; choice: string } | { mode: 'edit'; id: string };

/** ?new=1, ?new=1&choice=<key> or ?id=<account id> (and the notice code), each at most once; anything else is null (400). */
function parseProviderQuery(url: URL): ProviderQuery | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  for (const k of url.searchParams.keys()) {
    if (!['new', 'choice', 'id', 'notice'].includes(k) || url.searchParams.getAll(k).length > 1) return null;
  }
  const news = url.searchParams.get('new');
  const choice = url.searchParams.get('choice');
  const id = url.searchParams.get('id');
  if (news !== null) {
    if (news !== '1' || id !== null) return null;
    if (choice === null) return { mode: 'choose' };
    return providerChoice(choice) === null ? null : { mode: 'new', choice };
  }
  return choice === null && id !== null && isAccountId(id) && id !== ICLOUD_ACCOUNT ? { mode: 'edit', id } : null;
}

/** The page's view model. `form`: what was typed, instead of what is stored. */
async function providerPageView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot | null, frame: OwnerFrame,
  mode: 'choose' | 'new' | 'edit', id: string, over: { form?: ProviderFormView; reasons?: readonly string[]; check?: ProviderCheckView } = {}): Promise<ProviderPageView> {
  const ok = snap !== null && snap.source === 'store';
  const a = ok && mode === 'edit' ? (snap.view.providers?.accounts ?? []).find((x) => x.id === id) : undefined;
  const secrets = a === undefined ? null : await quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList'));
  const off = snap !== null && snap.source === 'off';
  return {
    ...frame, mode,
    form: over.form ?? (a === undefined ? null : formOfAccount(a)),
    account: a === undefined || snap === null ? null : providerAccountView(snap, a, secrets),
    check: over.check ?? null, reasons: over.reasons ?? [], capActions: [...QUOTA_ACTIONS],
    problems: off ? [] : ok ? [...new Set(snap.problems.filter((p) => p.section === 'providers').map((p) => problemText(p)))] : snapshotProblems(snap),
    settingsOff: off, tokenKeyMissing: !deps.cfg.linkedTokenKeyStrong,
  };
}

async function providerAccount(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const q = parseProviderQuery(url);
    if (q === null) {
      deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'account_query' });
      return htmlResponse(errorPage('That account address is not valid.', nonce, { href: ACCOUNTS_PATH, text: 'Back to the accounts' }), nonce, { status: 400 });
    }
    const snap = await readSettings(deps, scope);
    const over = q.mode === 'new' ? { form: blankProviderForm(providerChoice(q.choice)!) } : {};
    return providerAccountPage(await providerPageView(deps, scope, snap, frame, q.mode, q.mode === 'edit' ? q.id : '', over), nonce);
  });
}

/** A refused account form shown again, with what was typed (never the password) and why. */
async function providerRefusedForm(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot,
  form: ProviderFormView, reasons: readonly string[]): Promise<Response> {
  const nonce = newNonce();
  const view = await providerPageView(deps, scope, snap, await postFrame(deps, session), form.isNew ? 'new' : 'edit', form.id, { form, reasons });
  return htmlResponse(providerAccountPage(view, nonce), nonce, { status: 422 });
}

function serviceCheckView(c: ServiceCheck): ProviderServiceCheckView {
  return {
    service: c.service, ok: c.ok, ms: c.ms, folders: c.folders ?? null, calendars: c.calendars ?? null, books: c.books ?? null,
    problem: c.problem === null ? null : checkProblemWords(c.service, c.problem.code, c.problem.reason),
  };
}

export const CHECK_REFUSED_MESSAGE = 'That account cannot be checked: it is not saved (any more), or the settings could not be read. No server was contacted.';
export const CHECK_FAILED_REASON = 'The check could not be run for this account just now. Its services may be switched off for this deployment.';

/**
 * POST /owner/provider-account/check: signs in to the SAVED account `id` and lists what is there (src/gateway/provider-check.ts),
 * and shows that on the account's page. The checks of every owner form come first: a refused request contacts no server. The
 * check sees settings in which this one account is switched on and read-only, so a switched-off account can be checked and
 * nothing can be written.
 */
async function providerCheck(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const g = await formGate(req, deps, scope);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const snap = await readSettings(deps, scope);
  const id = params.get('id') ?? '';
  // S5b: iCloud itself.
  if (id === ICLOUD_ACCOUNT && params.getAll('id').length === 1) return icloudCheck(deps, scope, session, snap);
  const providers = snap !== null && snap.source === 'store' ? snap.view.providers : null;
  const a = params.getAll('id').length === 1 ? providers?.accounts.find((x) => x.id === id) : undefined;
  if (snap === null || providers === null || providers === undefined || a === undefined) {
    return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, [CHECK_REFUSED_MESSAGE], 404);
  }
  const asChecked: ProviderAccount = {
    ...a, enabled: true, readOnly: true,
    mail: a.mail === null ? null : { ...a.mail, ops: { read: true, write: false, send: false } },
    calendar: a.calendar === null ? null : { ...a.calendar, ops: { read: true, write: false } },
    contacts: a.contacts === null ? null : { ...a.contacts, ops: { read: true, write: false } },
  };
  const checkSnap: SettingsSnapshot = {
    ...snap, view: { ...snap.view, providers: { ...providers, accounts: providers.accounts.map((x) => (x.id === a.id ? asChecked : x)) } },
  };
  let check: ProviderCheckView;
  try {
    const sctx = { correlationId: scope.correlationId, deadlineAt: Date.now() + CHECK_BUDGET_MS, signal: AbortSignal.timeout(CHECK_BUDGET_MS), log: deps.log };
    const services = await runProviderCheck(overlaid(deps, checkSnap), sctx, a.id);
    check = { services: services.map(serviceCheckView), reasons: [] };
    deps.log.info('owner_action', { cid: scope.correlationId, decision: 'provider-check', count: services.filter((s) => !s.ok).length });
  } catch (err) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'provider_check_failed', errName: errName(err) });
    check = { services: [], reasons: [CHECK_FAILED_REASON] };
  }
  const nonce = newNonce();
  const view = await providerPageView(deps, scope, snap, await postFrame(deps, session), 'edit', a.id, { check });
  return htmlResponse(providerAccountPage(view, nonce), nonce, { status: check.reasons.length > 0 ? 422 : 200 });
}

// ----- GET /owner/web-tools, GET /owner/web-tool, POST /owner/web-tools/test (S4) -----
//
// Durable Object calls, worst case: settingsGet 1, secretList 1, and for the counters consumeQuotas (amount 0, two batches at
// most). No page ever holds a key: only whether one is stored. Every change goes through /owner/settings/plan and /apply.

/** The web part of a settings read: whether it could be read, whether panel settings are off, and the validated view. */
function webState(snap: SettingsSnapshot | null): { readable: boolean; off: boolean; view: WebView | null; failClosed: boolean } {
  const readable = snap !== null && snap.source !== 'unavailable';
  const view = readable && snap !== null ? snap.view.web : null;
  return { readable, off: snap !== null && snap.source === 'off', view, failClosed: view?.failClosed === true };
}

/** The problems the web pages list: the sentence about unreadable web tool settings is the page's own red line already. */
function webPageProblems(snap: SettingsSnapshot | null): string[] {
  return snapshotProblems(snap).filter((x) => x !== WEB_TOOLS_FAIL_CLOSED_TEXT && x !== PROBLEM_TEXT.settings_off);
}

function webKeyState(t: Readonly<WebTool>, secrets: readonly SealedSecretInfo[] | null): WebKeyState {
  if (t.auth.kind === 'none') return 'none';
  if (secrets === null) return 'unavailable';
  return secrets.some((s) => s.name === t.keyRef) ? 'stored' : 'missing';
}

/** The name a stored entry holds, for one the read dropped ('' when it holds none). */
function storedWebName(doc: unknown, id: string): string {
  const tools = rawWebTools(doc);
  const entry: unknown = isObj(tools) && Object.hasOwn(tools, id) ? tools[id] : undefined;
  return isObj(entry) && typeof entry.name === 'string' && TOOL_NAME_RE.test(entry.name) ? entry.name : '';
}

async function webTools(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const snap = await readSettings(deps, scope);
    const st = webState(snap);
    const list = st.view?.tools ?? [];
    const [secrets, usage] = await Promise.all([
      quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList')),
      list.length === 0 ? Promise.resolve(null) : quiet(deps, scope, 'web_usage_failed', () => readWebUsage(deps.state, list)),
    ]);
    // With no tool nothing was counted and nothing is read: today's calls are then 0.
    const none = list.length === 0;
    const rows: WebToolRowView[] | null = st.readable ? list.map((t) => ({
      id: t.id, name: t.name, description: t.description, host: t.host, method: t.method, effect: t.effect, enabled: t.enabled,
      used: usage === null ? null : usage.tools.get(t.id) ?? 0, limit: t.dailyLimit, key: webKeyState(t, secrets),
    })) : null;
    const gone = snap !== null && snap.source === 'store' ? droppedWebTools(snap) : [];
    const view: WebToolsPageView = {
      ...frame, tools: rows, failClosed: st.failClosed, settingsOff: st.off, problems: st.off ? [] : webPageProblems(snap),
      dropped: gone.map((d) => ({ id: d.id, name: storedWebName(snap?.doc, d.id) || d.id })),
      totalUsed: none ? 0 : usage === null ? null : usage.global,
      totalLimit: st.view === null ? WEB_DEFAULT_GLOBAL_DAILY : st.view.dailyCalls,
      tokenKeyMissing: !deps.cfg.linkedTokenKeyStrong,
    };
    return webToolsPage(view, nonce);
  });
}

/** ?new=1 or ?id=<web tool id>, exactly one of the two and once; else null (400). */
function parseWebToolQuery(url: URL): { mode: 'new' } | { mode: 'edit'; id: string } | null {
  if (url.search.length > OWNER_QUERY_MAX) return null;
  const news = url.searchParams.getAll('new');
  const ids = url.searchParams.getAll('id');
  if (news.length === 1 && ids.length === 0 && news[0] === '1') return { mode: 'new' };
  const id = ids[0];
  return news.length === 0 && ids.length === 1 && id !== undefined && isWebId(id) ? { mode: 'edit', id } : null;
}

/** What the editor shows beside its form: the stored key's state, the test box of the saved tool, and the page's banners. */
async function webEditorView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot | null, frame: OwnerFrame,
  form: WebToolFormView | null, over: Partial<Pick<WebToolEditView, 'errors' | 'reasons' | 'refused' | 'test'>> = {}): Promise<WebToolEditView> {
  const st = webState(snap);
  const stored = form === null ? undefined : st.view?.tools.find((t) => t.id === form.id);
  const secrets = stored === undefined ? null
    : await quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList'));
  return {
    ...frame, form, key: stored === undefined ? 'none' : webKeyState(stored, secrets), errors: {}, reasons: [], refused: false,
    failClosed: st.failClosed, settingsOff: st.off, problems: st.off ? [] : webPageProblems(snap),
    test: stored === undefined ? null : testBoxView(stored), tokenKeyMissing: !deps.cfg.linkedTokenKeyStrong, ...over,
  };
}

async function webToolEdit(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const q = parseWebToolQuery(url);
    if (q === null) {
      deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'web_tool_query' });
      return htmlResponse(errorPage('That web tool address is not valid.', nonce, { href: WEB_TOOLS_PATH, text: 'Back to the web tools' }), nonce, { status: 400 });
    }
    const snap = await readSettings(deps, scope);
    const st = webState(snap);
    const found = q.mode === 'edit' ? st.view?.tools.find((t) => t.id === q.id) : undefined;
    const form = !st.readable ? null : q.mode === 'new' ? blankForm(newWebToolId()) : found === undefined ? null : formOfTool(found);
    return webToolEditPage(await webEditorView(deps, scope, snap, frame, form), nonce);
  });
}

/**
 * POST /owner/web-tools/test: runs the SAVED tool `id` with the typed values (src/auth/web-tools-test.ts) and shows the answer
 * on its editor. The checks of every owner form; the body limit of the settings routes, since a test value may be long.
 */
async function webToolTest(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const g = await formGate(req, deps, scope, SETTINGS_BODY_MAX);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const snap = await readSettings(deps, scope);
  const st = webState(snap);
  const id = params.get('id') ?? '';
  const tool = snap !== null && snap.source === 'store' ? st.view?.tools.find((t) => t.id === id) : undefined;
  if (tool === undefined) {
    return refusedResponse(deps, session, 'web-tools', WEB_TOOLS_PATH,
      ['That web tool cannot be tested: it is not saved (any more), or the settings could not be read. Nothing was sent.'], 404);
  }
  const test: WebTestView = await runWebTest(tool, params, { deps, cid: scope.correlationId, dailyCalls: st.view?.dailyCalls ?? null });
  const nonce = newNonce();
  const view = await webEditorView(deps, scope, snap, await postFrame(deps, session), formOfTool(tool), { test });
  return htmlResponse(webToolEditPage(view, nonce), nonce, { status: test.reasons.length > 0 ? 422 : 200 });
}

export const KEY_MISMATCH_MESSAGE = 'The key you pasted the second time is different from the first one. Nothing was saved. Start again and paste the same key both times.';
export const KEY_WRITTEN_CONFLICT_MESSAGE = 'The new key is stored and already in use. The rest of this change was not saved, because someone else’s change (or one from another tab) was saved first. Check the change again below and apply it again.';
export const KEY_UNSTORABLE_MESSAGE = 'A key cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved and the key you typed was not kept. Set that secret first with “wrangler secret put LINKED_TOKEN_KEY”, then enter the tool’s key again.';
export const WEB_PUT_WIDEN_TEXT ='A new or changed web tool needs your passkey, because it decides what is sent where. Confirm exactly this change.';
export const WEB_ON_WIDEN_TEXT = 'Switching a web tool on lets Claude use it. Confirm it with your passkey.';

/** The editor to show when the planner refuses a web-put form; undefined for every other form. */
function webRefusal(e: EditOk, reasons: string[]): WebRefusal | undefined {
  return e.webForm === undefined ? undefined : { form: e.webForm, errors: {}, reasons };
}

/** A refused web tool form shown as the editor again, with what was typed and each problem beside its field. */
async function webRefusedForm(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot,
  web: WebRefusal): Promise<Response> {
  const nonce = newNonce();
  const view = await webEditorView(deps, scope, snap, await postFrame(deps, session), web.form,
    { errors: web.errors, reasons: web.reasons, refused: true, test: null });
  return htmlResponse(webToolEditPage(view, nonce), nonce, { status: 422 });
}

/** The words of the confirm page about where the key goes. */
function webAuthWords(t: Readonly<WebTool>): string {
  switch (t.auth.kind) {
    case 'none': return 'No key is sent.';
    case 'bearer': return 'The key is sent in the header “Authorization: Bearer”.';
    case 'basic': return `The key is sent as the password of a basic sign-in with the username ${t.auth.username}.`;
    case 'header': return `The key is sent in the header ${t.auth.name}.`;
    case 'query': return `The key is sent in the address, as the value of ${t.auth.name}. Services often keep addresses in their logs.`;
  }
}

/**
 * The confirm page's part for a web tool change, from the planned document: where the request goes, as a template, and what
 * Claude will read. null for any other change.
 */
function webPlanPreview(planned: WebView | null, edit: SettingsEdit, newKey: boolean): WebPlanPreview | null {
  if (edit.kind === 'web.remove') {
    return {
      heading: 'Web tool', request: null, claude: null,
      note: 'The web tool is removed: Claude no longer sees it, and a call to it is refused. A key stored for it stays until you delete unused secrets on the Provider apps page.',
    };
  }
  if (edit.kind !== 'web.put' && edit.kind !== 'web.switch') return null;
  const tool = planned?.tools.find((t) => t.id === edit.id);
  if (tool === undefined) return { heading: 'Web tool', note: PREVIEW_UNAVAILABLE_TEXT, request: null, claude: null };
  const off = edit.kind === 'web.switch' && !edit.on;
  const note = off ? 'Claude can no longer use it once the change is saved.'
    : !tool.enabled ? 'It is saved switched off, so Claude does not see it until you switch it on.'
      : 'This is the web tool as it will be once the change is saved. A new conversation reads it.';
  let claude: WebPlanPreview['claude'] = null;
  if (!off) {
    try {
      claude = { ...webPreview(tool), listed: tool.enabled, usable: { ok: true } };
    } catch {
      claude = null;
    }
  }
  const all = planned === null || planned.dailyCalls === null ? 'no daily limit' : `${fmtInt(planned.dailyCalls)} a day`;
  return {
    heading: `Web tool ${tool.name}`, note, claude,
    request: off ? null : {
      host: tool.host, method: tool.method, address: addressOf(tool), headers: tool.headers.map((h) => `${h.name}: ${h.value}`),
      body: tool.body === null ? null : JSON.stringify(tool.body, null, 2), auth: webAuthWords(tool),
      keyNote: newKey ? 'You are saving a new key.' : tool.auth.kind === 'none' ? '' : 'The key already stored is kept.',
      enabled: tool.enabled,
      limits: `${tool.dailyLimit === null ? 'No daily limit' : `${fmtInt(tool.dailyLimit)} calls a day`}, ${tool.perMinute} a minute; an answer is cut at ${fmtInt(tool.maxChars)} characters. All web tools together: ${all}.`,
    },
  };
}

/** The warnings of the confirm page for a web tool that is saved or switched on: free text, and changes at the service. */
function webPlanWarnings(planned: WebView | null, edit: SettingsEdit): PlanWarning[] {
  if (edit.kind !== 'web.put' && !(edit.kind === 'web.switch' && edit.on)) return [];
  const tool = planned?.tools.find((t) => t.id === edit.id);
  if (tool === undefined) return [];
  const free = tool.args.filter((a) => a.type === 'text' && a.format === 'any').map((a) => a.key);
  const out: PlanWarning[] = [];
  if (free.length > 0) out.push({ text: freeTextWarning(free, tool.host) });
  if (tool.effect === 'change') out.push({ text: changeToolWarning(tool.host) });
  return out;
}

// ----- readable diffs of two documents (display only; a secret appears only as "stored" or "the secret you entered") -----

export interface DocSections {
  apps: Record<string, Record<string, unknown>> | null;
  accounts: Record<string, unknown>[] | null;
  icloud: Record<string, unknown> | null;
  policy: Record<string, unknown> | null;
  /** S3: the owner's changes to the built-in tools, and the presets (null-prototype maps, whatever the stored keys were). */
  tools: { builtin: Record<string, Record<string, unknown>>; presets: Record<string, Record<string, unknown>> } | null;
  /** The mail filter's items; 'unreadable': a section is there that this code cannot read; null: none. */
  mailFilter: MailFilterItems | 'unreadable' | null;
  /** The stored mail filter section as canonical JSON, so that two unreadable ones can be told apart. Absent: none. */
  mailFilterStored?: string;
  /** S4: the web tools as stored (a null-prototype map) and the daily limit of all together. Absent: no web section. */
  web?: { tools: Record<string, Record<string, unknown>>; dailyCalls: unknown };
  /** S5a: the accounts at other providers as stored (a null-prototype map) and the reference of the iCloud password set on
   *  the panel ('' = none). Absent: no providers section. */
  providers?: { accounts: Record<string, Record<string, unknown>>; icloudRef: string };
  /** S5b: the basics section's items as stored; 'unreadable': a section is there that this code cannot read. Absent: none. */
  basics?: Record<string, unknown> | 'unreadable';
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The four known sections of a stored document, tolerantly (a stored revision may be anything that parsed as JSON). */
export function sectionsOf(doc: unknown): DocSections {
  const out: DocSections = { apps: null, accounts: null, icloud: null, policy: null, tools: null, mailFilter: null };
  if (!isObj(doc) || !isObj(doc.sections)) return out;
  const sections = doc.sections;
  if (Object.hasOwn(sections, 'mailFilter')) {
    const mf = sections.mailFilter;
    out.mailFilterStored = canonicalJson(mf);
    out.mailFilter = isObj(mf) && mf.minReader === MAIL_FILTER_MIN_READER ? parseMailFilterItems(mf.items) ?? 'unreadable' : 'unreadable';
  }
  if (Object.hasOwn(sections, 'basics')) {
    const basics = sections.basics;
    out.basics = isObj(basics) && basics.minReader === BASICS_MIN_READER && isObj(basics.items) && isObj(basics.items.switches)
      ? basics.items : 'unreadable';
  }
  const items = (name: string): unknown => {
    const s = sections[name];
    return isObj(s) ? s.items : undefined;
  };
  const a = items('apps');
  if (isObj(a)) {
    const apps: Record<string, Record<string, unknown>> = {};
    for (const [k, v] of Object.entries(a)) if (isObj(v)) apps[k] = v;
    out.apps = apps;
  }
  const acc = items('accounts');
  if (Array.isArray(acc)) out.accounts = acc.filter(isObj);
  const ic = items('icloud');
  if (isObj(ic)) out.icloud = ic;
  const pol = items('policy');
  if (isObj(pol)) out.policy = pol;
  const pv = items('providers');
  if (isObj(pv)) {
    const accounts = Object.create(null) as Record<string, Record<string, unknown>>;
    const stored: unknown = pv.accounts;
    if (isObj(stored)) {
      for (const k of Object.keys(stored)) {
        if (isObj(stored[k])) Object.defineProperty(accounts, k, { value: stored[k], enumerable: true, writable: true, configurable: true });
      }
    }
    const ic2: unknown = pv.icloudPassword;
    out.providers = { accounts, icloudRef: isObj(ic2) && typeof ic2.ref === 'string' ? ic2.ref : '' };
  }
  const tl = items('tools');
  if (isObj(tl)) {
    const maps = (m: unknown): Record<string, Record<string, unknown>> => {
      const r = Object.create(null) as Record<string, Record<string, unknown>>;
      if (isObj(m)) for (const k of Object.keys(m)) if (isObj(m[k])) Object.defineProperty(r, k, { value: m[k], enumerable: true, writable: true, configurable: true });
      return r;
    };
    out.tools = { builtin: maps(tl.builtin), presets: maps(tl.presets) };
  }
  const web = items('web');
  if (isObj(web) && isObj(web.tools)) {
    const tools = Object.create(null) as Record<string, Record<string, unknown>>;
    const stored = web.tools;
    for (const k of Object.keys(stored)) if (isObj(stored[k])) Object.defineProperty(tools, k, { value: stored[k], enumerable: true, writable: true, configurable: true });
    out.web = { tools, dailyCalls: web.dailyCalls };
  }
  return out;
}

/** S4: one argument of a web tool in words, for the readable difference. */
function webArgWords(a: Record<string, unknown>): string {
  const kind = a.type === 'text' ? `free text, at most ${shown(a.maxLength)} characters, form: ${shown(a.format)}`
    : a.type === 'choice' ? `one of: ${Array.isArray(a.choices) ? a.choices.map(String).join(' | ') : shown(a.choices)}`
      : a.type === 'integer' || a.type === 'number' ? `${a.type === 'integer' ? 'a whole number' : 'a number'} from ${shown(a.min)} to ${shown(a.max)}`
        : a.type === 'boolean' ? 'yes or no' : shown(a.type);
  return `${kind}; ${a.required === true ? 'always filled in' : 'may be left out'}; Claude reads: ${typeof a.description === 'string' ? a.description : ''}`;
}

/** S4: how a web tool's key is sent, in words. `max`: the most characters of a name kept (the check page of a restore: all). */
function webAuthLine(a: unknown, max = 200): string {
  if (!isObj(a)) return shown(a);
  switch (a.kind) {
    case 'none': return 'no key';
    case 'bearer': return 'as a bearer token';
    case 'basic': return `as a password, with the username ${shown(a.username, max)}`;
    case 'header': return `in the header ${shown(a.name, max)}`;
    case 'query': return `in the address, as ${shown(a.name, max)}`;
    default: return shown(a);
  }
}

/** S4: the address template of a stored web tool; a definition that is not well formed reads as its parts. */
function webAddressLine(w: Record<string, unknown>): string {
  const query = Array.isArray(w.query) && w.query.every((q) => isObj(q) && typeof q.name === 'string' && typeof q.value === 'string')
    ? w.query as { name: string; value: string }[] : [];
  return addressOf({ host: String(w.host), path: String(w.path), query });
}

/**
 * S4: the web tools' lines: everything Claude reads and everything that is sent, in full (it is what the passkey approves).
 * The key is only ever "stored" or "the key you entered (new)". A missing section has the default limit of all together.
 */
function flattenWeb(s: DocSections, newSecrets: ReadonlySet<string>, put: (key: string, what: string, v: unknown) => void,
  putText: (key: string, what: string, v: unknown) => void, full = false): void {
  const daily = s.web === undefined ? WEB_DEFAULT_GLOBAL_DAILY : s.web.dailyCalls;
  put('web.daily', 'Web tools: most calls a day, all together', daily ?? 'no limit');
  for (const [id, w] of Object.entries(s.web?.tools ?? {})) {
    const name = `Web tool “${shown(w.name) || id}”`;
    const key = `web.${id}`;
    put(`${key}.name`, `${name}: name`, w.name);
    putText(`${key}.description`, `${name}: the description Claude reads`, w.description);
    put(`${key}.enabled`, `${name}: switched on`, w.enabled);
    put(`${key}.effect`, `${name}: what a call does`, w.effect === 'read' ? 'only reads' : w.effect === 'change' ? 'changes things' : w.effect);
    putText(`${key}.request`, `${name}: what is sent where`, `${shown(w.method)} ${webAddressLine(w)}`);
    if (Array.isArray(w.headers)) {
      for (const h of w.headers) if (isObj(h)) putText(`${key}.header.${String(h.name)}`, `${name}: header ${shown(h.name)}`, String(h.value));
    }
    if (w.body !== null && w.body !== undefined) putText(`${key}.body`, `${name}: body`, JSON.stringify(w.body));
    if (Array.isArray(w.args)) {
      for (const a of w.args) if (isObj(a)) putText(`${key}.arg.${String(a.key)}`, `${name}: Claude fills in ${shown(a.key)}`, webArgWords(a));
    }
    put(`${key}.auth`, `${name}: how the key is sent`, webAuthLine(w.auth, full ? Number.POSITIVE_INFINITY : 200));
    if (typeof w.keyRef === 'string') put(`${key}.key`, `${name}: key`, newSecrets.has(w.keyRef) ? 'the key you entered (new)' : 'stored');
    put(`${key}.dailyLimit`, `${name}: most calls a day`, w.dailyLimit ?? 'no limit');
    put(`${key}.perMinute`, `${name}: most calls a minute`, w.perMinute);
    put(`${key}.maxChars`, `${name}: most characters of an answer`, w.maxChars);
  }
}

/** A display value: strings as they are (cut to 200), booleans as on/off, numbers as written, anything else as JSON. */
function shown(v: unknown, max = 200): string {
  let s: string;
  if (v === true) s = 'on';
  else if (v === false) s = 'off';
  else if (typeof v === 'string') s = v;
  else if (typeof v === 'number') s = String(v);
  else if (v === undefined || v === null) s = '';
  else {
    try {
      s = JSON.stringify(v) ?? '';
    } catch {
      s = '?';
    }
  }
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** In front of a built-in tool's own description in the readable difference: the text is the built-in one, not the owner's. */
export const BUILTIN_TEXT_MARK = '(built-in text)';

interface FlatLine { what: string; value: string }
/** `file`: what the config file says, so that a basics value the panel does not hold reads as the file's. */
export type DiffFallback = { icloud: Readonly<AccountSwitches>; policy: Readonly<PanelPolicy>; file?: FileBasics } | null;

/** What a document says, as keyed lines: one per field and one per list entry, so a diff reads as added, removed, changed.
 *  `full` (the check pages of a restore and of an undo): no value is cut, and accounts and apps are named with their ids. */
function flatten(s: DocSections, newSecrets: ReadonlySet<string>, fallback: DiffFallback, full = false): Map<string, FlatLine> {
  const out = new Map<string, FlatLine>();
  const put = (key: string, what: string, v: unknown): void => {
    const value = shown(v, full ? Number.POSITIVE_INFINITY : 200);
    if (value !== '') out.set(key, { what, value });
  };
  /** A text shown IN FULL (a description is what the passkey approves, so it is never cut). */
  const putText = (key: string, what: string, v: unknown): void => {
    if (typeof v === 'string' && v !== '') out.set(key, { what, value: v });
  };
  const switches = (prefix: string, name: string, o: Record<string, unknown>): void => {
    const ops = isObj(o.ops) ? o.ops : {};
    put(`${prefix}.enabled`, `${name}: switched on`, o.enabled);
    put(`${prefix}.read`, `${name}: read`, ops.read);
    put(`${prefix}.write`, `${name}: write`, ops.write);
    put(`${prefix}.send`, `${name}: send`, ops.send);
    put(`${prefix}.readOnly`, `${name}: read-only`, o.readOnly);
    put(`${prefix}.draftOnly`, `${name}: draft-only`, o.draftOnly);
  };
  const caps = (prefix: string, name: string, c: unknown): void => {
    if (!isObj(c)) return;
    for (const [k, n] of Object.entries(c)) put(`${prefix}.cap.${k}`, `${name}${capLabel(k)}`, n);
  };
  const appsMap = s.apps ?? {};
  for (const [id, a] of Object.entries(appsMap)) {
    const name = `Provider app “${shown(a.label) || id}”${full ? ` (${id})` : ''}`;
    put(`app.${id}.provider`, `${name}: provider`, a.provider === 'google' ? 'Google' : a.provider === 'microsoft' ? 'Microsoft' : a.provider);
    put(`app.${id}.label`, `${name}: name`, a.label);
    put(`app.${id}.clientId`, `${name}: client ID`, a.clientId);
    if (a.provider !== 'google') put(`app.${id}.authority`, `${name}: who may sign in`, a.authority);
    // The value is never known here and never shown; only whether the change stores a new one.
    if (typeof a.secretRef === 'string') put(`app.${id}.secret`, `${name}: client secret`, newSecrets.has(a.secretRef) ? 'the secret you entered (new)' : 'stored');
  }
  for (const a of s.accounts ?? []) {
    const id = shown(a.id);
    const name = `Account “${shown(a.label) || id}”${full ? ` (${id})` : ''}`;
    put(`acct.${id}.label`, `${name}: name`, a.label);
    const appRow = typeof a.app === 'string' && Object.prototype.hasOwnProperty.call(appsMap, a.app) ? appsMap[a.app] : undefined;
    put(`acct.${id}.app`, `${name}: signs in through`, appRow !== undefined ? `${shown(appRow.label)} (${shown(a.app)})` : a.app);
    switches(`acct.${id}`, name, a);
    put(`acct.${id}.hint`, `${name}: sign-in address hint`, a.loginHint);
    if (Array.isArray(a.outboundAllowlist)) {
      put(`acct.${id}.list`, `${name}: send list`, 'its own list');
      for (const x of a.outboundAllowlist) put(`acct.${id}.allow.${shown(x, Number.POSITIVE_INFINITY)}`, `${name}: may send to`, x);
    } else {
      put(`acct.${id}.list`, `${name}: send list`, 'the global list only');
    }
    caps(`acct.${id}`, `${name}: `, a.dailyCaps);
  }
  const ic = s.icloud ?? (fallback === null ? null : (fallback.icloud as unknown as Record<string, unknown>));
  if (ic !== null) switches('icloud', 'iCloud', ic);
  const pol = s.policy ?? (fallback === null ? null : (fallback.policy as unknown as Record<string, unknown>));
  if (pol !== null) {
    if (Array.isArray(pol.outboundAllowlist)) for (const x of pol.outboundAllowlist) put(`policy.allow.${shown(x, Number.POSITIVE_INFINITY)}`, 'Send allowlist', x);
    caps('policy', 'Daily limit: ', pol.dailyCaps);
    if (Array.isArray(pol.writableSharedCalendars)) for (const x of pol.writableSharedCalendars) put(`policy.cal.${shown(x, Number.POSITIVE_INFINITY)}`, 'Shared calendar Claude may change', x);
  }
  // S3: the tools. Both sides list all 20 built-ins (a default reads as the default), so a section added or removed as a whole
  // reads as the changes it makes. Names and descriptions are what Claude will read: shown in full, escaped by the page.
  const tl = s.tools;
  const identity = toolSurface(null);
  for (const info of BUILTIN_TOOLS) {
    const o = tl !== null && Object.hasOwn(tl.builtin, info.name) ? tl.builtin[info.name] : undefined;
    const label = `Tool ${info.name}`;
    putText(`tool.${info.name}.name`, `${label}: the name Claude sees`, typeof o?.name === 'string' ? o.name : info.name);
    // A description the owner did not write reads as the built-in text itself, marked as such, so a new description that is word for
    // word the built-in one (or the text of an old placeholder) is still a visible difference, and a restored one shows what comes back.
    putText(`tool.${info.name}.description`, `${label}: the description Claude reads`,
      typeof o?.description === 'string' ? o.description : `${BUILTIN_TEXT_MARK} ${identity.byName(info.name)?.description ?? '(the built-in description)'}`);
    put(`tool.${info.name}.hidden`, `${label}: shown to Claude`, o?.hidden === true ? 'hidden' : 'shown');
    // The old names are shown in full (never cut): two lists that differ late in the text must not read as equal.
    const former = o?.formerNames;
    if (Array.isArray(former) && former.length > 0) putText(`tool.${info.name}.former`, `${label}: old names that now answer “renamed”`, former.map(String).join(', '));
  }
  if (tl !== null) {
    for (const name of Object.keys(tl.presets)) {
      const p = tl.presets[name];
      if (p === undefined) continue;
      const label = `Preset ${name}`;
      put(`preset.${name}.base`, `${label}: based on`, p.base);
      putText(`preset.${name}.description`, `${label}: the description Claude reads`, p.description);
      if (isObj(p.fixed)) for (const k of Object.keys(p.fixed)) putText(`preset.${name}.fixed.${k}`, `${label}: ${k} fixed to`, fixedValueLine(p.fixed[k]));
      if (Array.isArray(p.blocked)) for (const k of p.blocked) put(`preset.${name}.blocked.${String(k)}`, `${label}: ${String(k)}`, 'Claude cannot set this');
      const former = p.formerNames;
      if (Array.isArray(former) && former.length > 0) putText(`preset.${name}.former`, `${label}: old names that now answer “renamed”`, former.map(String).join(', '));
    }
  }
  // S4: the web tools.
  flattenWeb(s, newSecrets, put, putText, full);
  // S5a: the accounts at other providers and iCloud's password.
  flattenProviders(s, newSecrets, put, caps, full);
  // S5b: iCloud's addresses, folders and connections, the time zone and the switches for every account.
  flattenBasics(s, fallback?.file ?? null, put);
  return out;
}

const GLOBAL_SWITCH_WORDS: Readonly<Record<BasicsSwitch, string>> = Object.freeze({
  'mail.read': 'read mail', 'mail.write': 'change mail', 'mail.send': 'send mail', 'calendar.read': 'read calendars',
  'calendar.write': 'change calendars', 'contacts.read': 'read contacts', 'contacts.write': 'change contacts',
});
const FOLDER_LINE_ROLES = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const;

/**
 * S5b: the lines of the basics section. A value the panel does not hold reads as the config file's, and says so, so that both
 * moving a setting here and giving it back to the file read as a change. Nothing held on either side gives no line.
 */
function flattenBasics(s: DocSections, file: FileBasics | null, put: (key: string, what: string, v: unknown) => void): void {
  const b = s.basics;
  if (b === 'unreadable') {
    put('basics.unreadable', 'Addresses, folders, time zone and switches', 'settings that cannot be read (every switch is off)');
    return;
  }
  const items: Record<string, unknown> = b ?? {};
  const fromFile = (v: string): string => (file === null ? 'as the config file says' : `${v} (from the config file)`);
  const id = isObj(items.icloud) ? items.icloud : null;
  const f = file?.icloud ?? null;
  const name = (what: 'mailUser' | 'calendarUser'): string => (id !== null ? (typeof id[what] === 'string' ? String(id[what]) : 'the address')
    : fromFile(f === null ? 'none' : f[what] ?? 'the address'));
  put('basics.address', 'iCloud: address Claude sends from', id !== null ? id.address : fromFile(f?.address ?? 'none'));
  put('basics.mailUser', 'iCloud: sign-in name for mail', name('mailUser'));
  put('basics.calendarUser', 'iCloud: sign-in name for calendars and contacts', name('calendarUser'));
  put('basics.aliases', 'iCloud: further addresses of your own',
    id !== null ? (Array.isArray(id.aliases) && id.aliases.length > 0 ? id.aliases.map(String).join(', ') : 'none') : fromFile('none'));
  const folders = isObj(items.folders) ? items.folders : null;
  put('basics.folders', 'iCloud: folder names', folders === null ? fromFile(file === null || Object.keys(file.folders).length === 0 ? 'found by themselves' : 'set')
    : 'set on this panel (a folder without a name here is found by itself)');
  for (const role of FOLDER_LINE_ROLES) {
    const mine = folders !== null && Object.hasOwn(folders, role) ? String(folders[role]) : null;
    const theirs = file === null ? undefined : file.folders[role];
    put(`basics.folder.${role}`, `iCloud: folder for ${role}`, folders !== null ? mine ?? 'found by itself'
      : theirs === undefined ? (file === null ? 'as the config file says' : 'found by itself') : fromFile(theirs));
  }
  put('basics.connections', 'iCloud: mail connections at once',
    typeof items.connections === 'number' ? items.connections : fromFile(String(file?.connections ?? '')));
  put('basics.timeZone', 'Time zone', typeof items.timeZone === 'string' ? items.timeZone : fromFile(file?.timeZone ?? ''));
  const switches = isObj(items.switches) ? items.switches : {};
  for (const sw of BASICS_SWITCHES) {
    const stored = Object.hasOwn(switches, sw) ? switches[sw] : undefined;
    put(`basics.switch.${sw}`, `Every account: ${GLOBAL_SWITCH_WORDS[sw]}`,
      typeof stored === 'boolean' ? stored : fromFile(file?.switches[sw] === true ? 'on' : 'off'));
  }
}

/** S5a: the lines of the accounts at other providers. A password appears only as "stored" or "the password you entered". */
function flattenProviders(s: DocSections, newSecrets: ReadonlySet<string>, put: (key: string, what: string, v: unknown) => void,
  caps: (prefix: string, name: string, c: unknown) => void, full = false): void {
  // Always a line, so that setting a password and going back to the deployment's both read as a change of it.
  const ref = s.providers?.icloudRef ?? '';
  put('icloud.password', 'iCloud: app-specific password',
    ref === '' ? 'the deployment’s secret' : newSecrets.has(ref) ? 'the new one you entered' : 'the one stored on this panel');
  for (const [id, a] of Object.entries(s.providers?.accounts ?? {})) {
    const name = `Account “${shown(a.label) || id}”${full ? ` (${id})` : ''}`;
    const key = `prov.${id}`;
    const list = (k: string, what: string, v: unknown): void => {
      if (Array.isArray(v)) for (const x of v) put(`${key}.${k}.${shown(x, Number.POSITIVE_INFINITY)}`, `${name}: ${what}`, x);
    };
    put(`${key}.label`, `${name}: name`, a.label);
    put(`${key}.kind`, `${name}: kind of account`, a.kind === 'icloud' ? 'another Apple Account' : 'another provider');
    put(`${key}.tag`, `${name}: personal or work`, a.tag);
    put(`${key}.address`, `${name}: email address`, a.address);
    list('alias', 'further address of your own', a.aliases);
    put(`${key}.user`, `${name}: user name`, a.user);
    put(`${key}.smtpUser`, `${name}: user name for sending`, a.smtpUser);
    put(`${key}.enabled`, `${name}: switched on`, a.enabled);
    put(`${key}.readOnly`, `${name}: read-only`, a.readOnly);
    put(`${key}.draftOnly`, `${name}: draft-only`, a.draftOnly);
    const mail = a.mail;
    if (isObj(mail)) {
      put(`${key}.imap`, `${name}: incoming mail server`, mail.imapHost);
      put(`${key}.smtp`, `${name}: outgoing mail server`, mail.smtpHost);
      put(`${key}.smtpPort`, `${name}: port of the outgoing server`, mail.smtpPort);
      put(`${key}.sentCopy`, `${name}: the server saves sent mail itself`, mail.serverSavesSent);
      const ops = isObj(mail.ops) ? mail.ops : {};
      put(`${key}.mail.read`, `${name}: read mail`, ops.read);
      put(`${key}.mail.write`, `${name}: change mail`, ops.write);
      put(`${key}.mail.send`, `${name}: send mail`, ops.send);
      if (isObj(mail.folders)) for (const [role, folder] of Object.entries(mail.folders)) put(`${key}.folder.${role}`, `${name}: folder for ${role}`, folder);
    }
    for (const [service, what] of [['calendar', 'calendar'], ['contacts', 'contacts']] as const) {
      const d = a[service];
      if (!isObj(d)) continue;
      put(`${key}.${service}.root`, `${name}: ${what} server`, d.root);
      list(`${service}.host`, `further ${what} server`, d.hosts);
      const ops = isObj(d.ops) ? d.ops : {};
      put(`${key}.${service}.read`, `${name}: read ${service === 'calendar' ? 'calendars' : 'contacts'}`, ops.read);
      put(`${key}.${service}.write`, `${name}: change ${service === 'calendar' ? 'calendars' : 'contacts'}`, ops.write);
      list(`${service}.shared`, 'shared calendar Claude may change', d.shared);
      put(`${key}.${service}.book`, `${name}: address book`, d.book);
    }
    if (Array.isArray(a.outboundAllowlist)) {
      put(`${key}.list`, `${name}: send list`, 'its own list');
      list('allow', 'may send to', a.outboundAllowlist);
    } else if (isObj(mail)) {
      put(`${key}.list`, `${name}: send list`, 'the global list only');
    }
    caps(key, `${name}: `, a.dailyCaps);
    if (typeof a.passwordRef === 'string') put(`${key}.password`, `${name}: password`, newSecrets.has(a.passwordRef) ? 'the password you entered (new)' : 'stored');
  }
}

/**
 * The readable difference between two documents. `newSecrets`: the secret names the change writes (shown as a new secret,
 * never its value). `fallback`: what a missing iCloud or policy section means (the deployment's values), or null.
 */
function docLines(before: DocSections, after: DocSections, newSecrets: ReadonlySet<string>, fallback: DiffFallback): ChangeLineView[] {
  return capLines(docLinesAll(before, after, newSecrets, fallback));
}

/** Every line of the readable difference (docLines without the cut). */
export function docLinesAll(before: DocSections, after: DocSections, newSecrets: ReadonlySet<string>, fallback: DiffFallback,
  full = false): ChangeLineView[] {
  const b = flatten(before, new Set(), fallback, full);
  const a = flatten(after, newSecrets, fallback, full);
  const lines: ChangeLineView[] = [];
  for (const key of new Set([...b.keys(), ...a.keys()])) {
    const x = b.get(key);
    const y = a.get(key);
    if (x?.value === y?.value) continue;
    const what = (y ?? x)?.what ?? key;
    lines.push({ what, before: x?.value ?? null, after: y?.value ?? null });
  }
  lines.push(...mailFilterLines(before.mailFilter, after.mailFilter));
  // Two sections that cannot be read look alike in words, but they are not the same settings.
  if (before.mailFilter === 'unreadable' && after.mailFilter === 'unreadable' && before.mailFilterStored !== after.mailFilterStored) {
    lines.push({ what: 'Mail filter', before: UNREADABLE_WORDS, after: OTHER_UNREADABLE_WORDS });
  }
  return lines;
}

// ----- the mail filter's lines of the readable difference -----

/** What a missing mail filter amounts to: nothing filtered, the default model, budget and threshold. */
const NO_MAIL_FILTER: MailFilterItems = Object.freeze({ defaults: newFilterPolicy(), accounts: {}, ai: { ...DEFAULT_FILTER_AI } });

const UNREADABLE_WORDS = 'settings that cannot be read (Claude cannot read mail)';
const OTHER_UNREADABLE_WORDS = 'different settings that cannot be read either (Claude still cannot read mail)';

// ----- what the confirm page says about the mail filter beside its lines -----

/**
 * For each set of accounts this change moves from "everything except what the filter catches" to "only what I allow": the
 * allow rules that will take effect, or that without one Claude will see no mail. `before` null or unreadable: no filter
 * was being applied, so it counts as "everything except".
 */
function allowModeWarnings(before: MailFilterView | null, after: ReadyMailFilter): PlanWarning[] {
  const was = before !== null && before.state === 'ready' ? before : null;
  const out: PlanWarning[] = [];
  const ids = [...new Set([...Object.keys(was?.accounts ?? {}), ...Object.keys(after.accounts)])].sort();
  for (const id of [null, ...ids]) {
    const x = was === null ? newFilterPolicy() : id === null ? was.defaults : policyFor(was, id);
    const y = id === null ? after.defaults : policyFor(after, id);
    if (x.mode !== 'block' || y.mode !== 'allow') continue;
    const who = id === null ? 'the accounts without their own settings' : `account ${id}`;
    const allows = y.rules.filter((r) => r.effect === 'allow')
      .map((r) => ruleSentence({ ...r, field: r.kind === 'address' || r.kind === 'domain' ? r.field : null }));
    out.push(allows.length === 0
      ? { text: `There is no allow rule, so Claude will see no mail from ${who} until an allow rule is added.` }
      : { text: `After saving, Claude sees from ${who} only the mail these allow rules let through and the filter does not catch:`, items: allows });
  }
  return out;
}

/** The confirm page's warnings for a change of the mail filter. */
function mailFilterWarnings(deps: AppDeps, snap: SettingsSnapshot, planned: PlannedChange, after: MailFilterView | null): PlanWarning[] {
  if (after === null || after.state !== 'ready' || !planned.changedPaths.some((p) => p.startsWith('mailFilter'))) return [];
  const out = allowModeWarnings(snap.view.mailFilter, after);
  const gmail = gmailArchiveNames(deps, snap, after);
  if (gmail.length > 0) out.push({ text: gmailArchiveWarning(gmail) });
  return out;
}

export const MODEL_WIDEN_TEXT = 'Another model may judge mail differently, so mail that is hidden today could become visible to Claude. Confirm the change of model with your passkey.';
export const MODEL_AND_MORE_WIDEN_TEXT = 'This change lets Claude do more. It also changes the AI model, which may judge mail differently, so mail that is hidden today could become visible. Confirm it with your passkey.';
export const MODEL_STEPUP_REQUIRED_MESSAGE = 'Changing the AI model needs your passkey, because another model may judge mail differently. Nothing was saved yet.';

/** How a change of the AI model stands in a plan: not at all, as the only thing that could show more, or beside others. */
function modelChange(before: MailFilterView | null, after: MailFilterView | null, changedPaths: readonly string[]): 'none' | 'only' | 'also' {
  if (before?.state !== 'ready' || after?.state !== 'ready' || before.ai.model === after.ai.model) return 'none';
  const only = changedPaths.every((p) => p.startsWith('mailFilter/ai/'))
    && after.ai.dailyCalls <= before.ai.dailyCalls && after.ai.threshold <= before.ai.threshold;
  return only ? 'only' : 'also';
}

/**
 * What a change does to the mail filter, in plain words. The settings for all accounts, and every account that has its own on
 * either side, are compared by what APPLIES to them before and after (an account's own entry, else the settings for all), so
 * an account that only gets or drops its own copy shows that, and nothing else unless something differs. A rule is shown in
 * full: it is what the passkey approves.
 */
function mailFilterLines(before: MailFilterItems | 'unreadable' | null, after: MailFilterItems | 'unreadable' | null): ChangeLineView[] {
  if (before === null && after === null) return [];
  const lines: ChangeLineView[] = [];
  const line = (what: string, x: string | null, y: string | null): void => {
    if (x !== y) lines.push({ what, before: x, after: y });
  };
  const presence = (s: MailFilterItems | 'unreadable' | null): string => (s === null ? 'not set up' : s === 'unreadable' ? UNREADABLE_WORDS : 'set up');
  line('Mail filter', presence(before), presence(after));
  if (after === 'unreadable') return lines;
  const a = before === null || before === 'unreadable' ? NO_MAIL_FILTER : before;
  const b = after ?? NO_MAIL_FILTER;
  const ids = [...new Set([...Object.keys(a.accounts), ...Object.keys(b.accounts)])].sort();
  const own = (s: MailFilterItems, id: string): boolean => Object.hasOwn(s.accounts, id);
  const applies = (s: MailFilterItems, id: string | null): FrozenFilterPolicy =>
    (id !== null && own(s, id) ? s.accounts[id] ?? s.defaults : s.defaults);
  for (const id of [null, ...ids]) {
    const name = id === null ? 'Mail filter for all accounts without their own settings' : `Mail filter for account ${id}`;
    if (id !== null) {
      const words = (s: MailFilterItems): string => (own(s, id) ? 'its own settings' : 'the settings for all accounts');
      line(`${name}: settings`, words(a), words(b));
    }
    const x = applies(a, id);
    const y = applies(b, id);
    line(`${name}: what Claude sees`, MODE_TEXTS[x.mode], MODE_TEXTS[y.mode]);
    const key = (r: Readonly<FilterRule>): string => canonicalJson(r);
    const had = new Set(x.rules.map(key));
    const has = new Set(y.rules.map(key));
    const sentence = (r: Readonly<FilterRule>): string => ruleSentence({ ...r, field: r.kind === 'address' || r.kind === 'domain' ? r.field : null });
    for (const r of x.rules) if (!has.has(key(r))) lines.push({ what: name, before: sentence(r), after: null });
    for (const r of y.rules) if (!had.has(key(r))) lines.push({ what: name, before: null, after: sentence(r) });
    for (const c of CATEGORY_IDS) {
      line(`${name}: ${categoryLabel(c)} mail`, x.categories.includes(c) ? 'hidden' : 'not hidden', y.categories.includes(c) ? 'hidden' : 'not hidden');
    }
    line(`${name}: AI check`, x.ai ? 'on' : 'off', y.ai ? 'on' : 'off');
    const cap = (p: FrozenFilterPolicy): string => (p.aiDailyCalls === undefined ? 'only the overall budget' : String(p.aiDailyCalls));
    line(`${name}: its own daily limit of AI checks`, cap(x), cap(y));
  }
  line('Mail filter: AI model', a.ai.model, b.ai.model);
  line('Mail filter: AI checks a day, for all accounts', String(a.ai.dailyCalls), String(b.ai.dailyCalls));
  line('Mail filter: how sure the AI must be before a message is hidden', a.ai.threshold.toFixed(2), b.ai.threshold.toFixed(2));
  return lines;
}

/** At most DIFF_LINES_MAX lines, then one line saying how many more there are. */
function capLines(lines: ChangeLineView[]): ChangeLineView[] {
  if (lines.length > DIFF_LINES_MAX) {
    const more = lines.length - DIFF_LINES_MAX;
    return [...lines.slice(0, DIFF_LINES_MAX), { what: `and ${more} more line${more === 1 ? '' : 's'}`, before: null, after: null }];
  }
  return lines;
}

/** The document paths (flattenDoc) the readable difference shows. */
const SHOWN_PATH_RE = new RegExp('^(?:apps/[^/]+/(?:provider|label|clientId|authority|secretRef)'
  + '|accounts/[^/]+/(?:id|label|app|enabled|ops/(?:read|write|send)|readOnly|draftOnly|loginHint|outboundAllowlist|dailyCaps/[^/]+)'
  + '|icloud/(?:enabled|ops/(?:read|write|send)|readOnly|draftOnly)'
  + '|policy/(?:outboundAllowlist|writableSharedCalendars|dailyCaps/[^/]+)'
  // S3: a built-in's name, description, hidden flag and old names; a preset as a whole or by member.
  + '|tools/builtin/[^/]+(?:/(?:name|description|hidden|formerNames))?'
  + '|tools/presets/[^/]+(?:/(?:base|description|fixed|blocked|formerNames)(?:/.*)?)?'
  // S5a: the accounts at other providers and iCloud's password (flattenProviders). An unreadable section is not shown.
  + '|providers/icloudPassword(?:/.*)?'
  + '|providers/accounts/[^/]+/(?:label|kind|tag|address|aliases|user|smtpUser|enabled|readOnly|draftOnly|outboundAllowlist|passwordRef|password|mail|calendar|contacts|dailyCaps)(?:/.*)?'
  // S4: the web tools (flattenWeb); `key` is the path a new key is planned under. An unreadable section (`web/items`) is not shown.
  + '|web/dailyCalls'
  + '|web/tools/[^/]+/(?:name|description|enabled|effect|method|host|path|query|headers|body|args|auth|keyRef|key|dailyLimit|perMinute|maxChars)(?:/.*)?'
  // The mail filter (mailFilterLines); `items` is a section this code cannot read, which its own line names.
  // S5b: the basics section (flattenBasics); `items` is a section this code cannot read, which its own line names.
  + '|basics/(?:icloud/(?:address|mailUser|calendarUser|aliases)|folders(?:/[a-z]+)?|connections|timeZone|switches/[a-z.]+|items)'
  + '|mailFilter/(?:defaults|accounts|ai|items)(?:/.*)?)$');

/**
 * How many changed settings of `cur` → `next` the readable difference does not show (a changed minReader, a section this
 * version does not know, a field outside the known ones, a malformed entry). A known section added or removed as a whole
 * with its usual minReader is shown through its fields and not counted. A failure counts as 1, so the page still says that
 * something is not listed rather than nothing.
 */
function unlistedChanges(cur: PanelDoc, next: PanelDoc): number {
  try {
    const a = flattenDoc(cur);
    const b = flattenDoc(next);
    let n = 0;
    for (const p of changedPathsOf(a, b)) {
      const parts = p.split('/');
      const section = parts[0] ?? '';
      const known = Object.prototype.hasOwnProperty.call(SECTION_MIN_READER, section) || section === 'tools' || section === 'mailFilter' || section === 'web'
        || section === 'providers' || section === 'basics';
      if (parts.length === 2 && parts[1] === 'minReader' && known) {
        const usual = canonicalJson(section === 'tools' ? TOOLS_MIN_READER : section === 'mailFilter' ? MAIL_FILTER_MIN_READER
          : section === 'web' ? WEB_MIN_READER : section === 'providers' ? PROVIDERS_MIN_READER : section === 'basics' ? BASICS_MIN_READER
            : SECTION_MIN_READER[section as keyof typeof SECTION_MIN_READER]);
        const one = a.has(p) !== b.has(p);
        if (one && (a.get(p) ?? b.get(p)) === usual) continue;
        n++;
        continue;
      }
      if (!SHOWN_PATH_RE.test(p)) n++;
    }
    return n;
  } catch {
    return 1;
  }
}

/** What missing iCloud and policy sections mean today (the deployment's values), for the plan's "before" column. */
function deploymentFallback(cfg: Config): { icloud: AccountSwitches; policy: PanelPolicy; file: FileBasics } {
  const lists = deploymentLists(cfg);
  return {
    // No section restricts nothing (the passkey rule reads it the same way). What the config file allows is a separate limit:
    // shown here, a missing password or a switch the panel turned on would read as "off".
    icloud: { ...DEFAULT_SWITCHES, ops: { ...DEFAULT_SWITCHES.ops } },
    policy: { outboundAllowlist: lists.allowlist, dailyCaps: {}, writableSharedCalendars: lists.calendars },
    file: fileBasicsOf(cfg),
  };
}
// ----- the edit forms (SETTINGS_FIELDS) -----
//
// Every settings form posts `edit` and that edit's fields (src/auth/pages/layout.ts settingsForm); the confirm page posts
// the same fields again, normalized, with any id the plan derived (a new app's or account's), plus `hash` and `base`, and,
// for a change that lets Claude do more, `stepup`. A client secret is never put back into a page: the plan step records
// only `secretSet=1` and the confirm form asks for the secret again.
//
//   app-put           app ('' = new), provider (google|microsoft), label, clientId, authority, tenant, secret
//   app-remove        app
//   account-add       label, app, loginHint, enabled, read, write, send, readOnly, draftOnly ('1' = on), account (derived)
//   account-rename    account, label
//   account-switches  account, enabled, read, write, send, readOnly, draftOnly
//   account-hint      account, loginHint ('' = none)
//   account-remove    account
//   icloud-switches   enabled, read, write, send, readOnly, draftOnly
//   allow-add         scope (global | <account>), addresses (separated by spaces, commas or semicolons)
//   allow-remove      scope, address
//   allow-own         account, on (1: its own list, a copy of the global one as it applies now; 0: the global list only)
//   caps-set          scope (global | <account>), cap-<action> for each quota action ('' = no limit)
//   calendar-add      calendar
//   calendar-remove   calendar
//   undo              rev
//   S3, read by src/auth/tools-form.ts (one tool or one preset per form; `builtin` is a built-in's default name):
//   tool-rename       builtin, name
//   tool-describe     builtin, description
//   tool-hide, tool-show, tool-restore   builtin
//   preset-put        previous ('' = new), builtin, name, description, fix.<argument>, val.<argument>
//   preset-remove     name

interface EditOk {
  ok: true;
  edit: SettingsEdit;
  /** The normalized fields the confirm page posts again (never a secret). */
  fields: Record<string, string>;
  /** The client secret this edit stores (write-only), or null. */
  secret: string | null;
  section: OwnerSection;
  back: string;
  /** Where the owner lands after the change is saved. */
  home: string;
  /** account-remove, provider-remove: what the clean-up step needs. */
  removal?: { account: string; app: string | null; provider: ProviderKind | null; password?: boolean };
  /** S5a, provider-put of an account's details: what was typed, so that a refusal of the planner can show the form again. */
  providerForm?: ProviderFormView;
  /** S4, web-put: what was typed, so that a refusal of the planner can show the editor again. */
  webForm?: WebToolFormView;
}
/** S4: a refused web-put form: what was typed, and what is wrong with it, by field and in general. */
interface WebRefusal { form: WebToolFormView; errors: Record<string, string[]>; reasons: string[] }
/** `typed`: a refused tool or preset form's fields as the owner typed them (normalized), so the editor can be shown again with them. */
interface EditBad {
  ok: false; reasons: string[]; section: OwnerSection; back: string; typed?: Record<string, string>; web?: WebRefusal;
  /** S5a: a refused provider account form, to be shown again (never with its password). */
  provider?: ProviderFormView;
}
interface EditContext { deps: AppDeps; snap: SettingsSnapshot; scope: RequestScope }

const accountHref = (id: string): string => `${ACCOUNT_PATH}?id=${encodeURIComponent(id)}`;

/** The ids a new account must not take: panel accounts, configured accounts, and accounts that still hold a stored sign-in. */
async function takenAccountIds(ctx: EditContext): Promise<Set<string> | null> {
  const taken = new Set<string>([ICLOUD_ACCOUNT, ...(ctx.snap.view.accounts ?? []).map((a) => a.id)]);
  // S5a: the accounts at other providers, stored ones the read dropped included.
  for (const a of ctx.snap.view.providers?.accounts ?? []) taken.add(a.id);
  const sections: unknown = ctx.snap.doc === null ? undefined : (ctx.snap.doc as { sections?: unknown }).sections;
  const providers: unknown = isObj(sections) && Object.hasOwn(sections, 'providers') ? sections.providers : undefined;
  for (const id of (isObj(providers) ? storedProviderIds(providers.items) : null) ?? []) taken.add(id);
  try {
    for (const a of getGatewayConfigFor(ctx.deps.env, withSettings(ctx.deps.cfg, ctx.snap)).accounts) taken.add(a.id);
  } catch {
    // the configured ids are a courtesy here; the settings code refuses a duplicate anyway
  }
  // A removed account whose clean-up was not finished still has its sign-in row: its id must not be reused, or the new
  // account would find the old sign-in.
  const links = await quiet(ctx.deps, ctx.scope, 'linked_list_failed', () => ctx.deps.state.linkList());
  if (links === null) return null;
  for (const l of links) taken.add(l.account);
  return taken;
}

/** An account id from a label: lowercase letters, digits and dashes, starting with a letter; a number is added when taken. */
export function deriveAccountId(label: string, taken: ReadonlySet<string>): string | null {
  let s = label.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  if (!/^[a-z]/.test(s)) s = `account-${s}`.replace(/-+$/, '');
  s = s.slice(0, 24).replace(/-+$/, '');
  if (s.length < 2) s = 'account';
  for (let i = 1; i < 100; i++) {
    const id = i === 1 ? s : `${s}-${i}`;
    if (isAccountId(id) && id !== ICLOUD_ACCOUNT && !taken.has(id)) return id;
  }
  return null;
}

/** A new app's id: its provider's name, then -2, -3, … when taken. */
export function deriveAppId(provider: 'google' | 'microsoft', taken: ReadonlySet<string>): string | null {
  for (let i = 1; i < 100; i++) {
    const id = i === 1 ? provider : `${provider}-${i}`;
    if (!taken.has(id)) return id;
  }
  return null;
}

/** policy.set: the patch alone when the panel manages the rules, else the deployment's values with the patch on top. */
function policyEdit(ctx: EditContext, patch: Partial<PanelPolicy>): SettingsEdit {
  if (ctx.snap.view.policy !== null) return { kind: 'policy.set', patch };
  const dep = deploymentLists(ctx.deps.cfg);
  return { kind: 'policy.set', patch: { outboundAllowlist: dep.allowlist, dailyCaps: {}, writableSharedCalendars: dep.calendars, ...patch } };
}

function globalAllowlist(ctx: EditContext): string[] {
  return ctx.snap.view.policy !== null ? [...ctx.snap.view.policy.outboundAllowlist] : deploymentLists(ctx.deps.cfg).allowlist;
}

function globalCalendars(ctx: EditContext): string[] {
  return ctx.snap.view.policy !== null ? [...ctx.snap.view.policy.writableSharedCalendars] : deploymentLists(ctx.deps.cfg).calendars;
}

const LABEL_REASON = 'Enter a name of 1 to 60 characters (letters, digits, spaces and punctuation).';
const HINT_REASON = 'The sign-in address hint is not a valid email address.';

/** S5b: the fields of the iCloud page's settings forms, shown again after a refusal. */
const ICLOUD_FORM_FIELDS = [
  'address', 'mailUser', 'calendarUser', 'aliases', 'folder.inbox', 'folder.sent', 'folder.drafts', 'folder.trash', 'folder.junk',
  'folder.archive', 'connections',
] as const;

/** Reads the edit of a settings form (plan) or of a confirm form (apply). Reads only the fields the edit names. */
async function parseEdit(params: URLSearchParams, ctx: EditContext, stage: 'plan' | 'apply'): Promise<EditOk | EditBad> {
  const dup = new Set<string>();
  const get = (n: string): string => {
    const all = params.getAll(n);
    if (all.length > 1) dup.add(n);
    return all[0] ?? '';
  };
  const flag = (n: string): boolean => get(n) === '1';
  const view = ctx.snap.view;
  const appsMap = view.apps ?? {};
  const accounts = view.accounts ?? [];
  const bad = (section: OwnerSection, back: string, ...reasons: string[]): EditBad => ({ ok: false, reasons, section, back });
  const switches = (): AccountSwitches => ({
    enabled: flag('enabled'), ops: { read: flag('read'), write: flag('write'), send: flag('send') }, readOnly: flag('readOnly'), draftOnly: flag('draftOnly'),
  });
  const switchFields = (s: AccountSwitches): Record<string, string> => ({
    enabled: b01(s.enabled), read: b01(s.ops.read), write: b01(s.ops.write), send: b01(s.ops.send), readOnly: b01(s.readOnly), draftOnly: b01(s.draftOnly),
  });
  const label = (): string | null => {
    const l = get('label').replace(/\s+/g, ' ').trim();
    return isPlainLabel(l) ? l : null;
  };
  /** undefined: no hint; null: not an address. */
  const hint = (): string | null | undefined => {
    const h = get('loginHint').trim();
    return h === '' ? undefined : normalizeAddress(h);
  };
  const account = (): Readonly<PanelAccount> | null => {
    const id = get('account');
    return accounts.find((a) => a.id === id) ?? null;
  };
  /** An account's own send list and limits, whichever kind of account `id` is (S5a). */
  const ownRules = (id: string): { id: string; outboundAllowlist?: readonly string[]; href: string; update: (patch: OwnRulesPatch) => SettingsEdit } | null => {
    const panel = accounts.find((x) => x.id === id);
    if (panel !== undefined) {
      return { id, outboundAllowlist: panel.outboundAllowlist, href: accountHref(id), update: (patch) => ({ kind: 'account.update', id, patch }) };
    }
    const other = (view.providers?.accounts ?? []).find((x) => x.id === id);
    return other === undefined ? null
      : { id, outboundAllowlist: other.outboundAllowlist, href: providerAccountPath(id), update: (patch) => ({ kind: 'provider.update', id, patch }) };
  };
  const edit = get('edit');
  let r: EditOk | EditBad;
  // S5a: the forms of the accounts at other providers (src/auth/provider-form.ts): their own, and the forms every account has
  // when they name one of them.
  const passwordAccounts = view.providers?.accounts ?? [];
  if (isSettingsFormName(edit)) {
    // S5b: the Settings page's and the iCloud settings' forms (src/auth/settings-form.ts).
    const f = parseSettingsForm(edit, get);
    const back = f?.back ?? SETTINGS_PAGE_PATH;
    const section: OwnerSection = back === SETTINGS_PAGE_PATH ? 'settings' : 'accounts';
    if (f === null || !f.ok) {
      // What was typed on the iCloud page is shown there again.
      const typed: Record<string, string> = { edit };
      for (const n of ICLOUD_FORM_FIELDS) if (params.has(n)) typed[n] = get(n);
      r = { ...bad(section, back, ...(f === null ? [PROBLEM_TEXT.edit_invalid as string] : f.reasons)), typed };
    } else r = { ok: true, edit: f.edit, fields: f.fields, secret: null, section, back: f.back, home: f.home };
  } else if (isProviderEditName(edit) || (SHARED_ACCOUNT_EDITS.has(edit) && passwordAccounts.some((a) => a.id === get('account')))) {
    const f = await parseProviderForm(edit, get, { stage, accounts: passwordAccounts, takenIds: () => takenAccountIds(ctx), deriveId: deriveAccountId });
    if (f === null) r = bad('accounts', ACCOUNTS_PATH, PROBLEM_TEXT.account_unknown as string);
    else if (!f.ok) r = { ...bad('accounts', f.back, ...f.reasons), ...(f.form !== undefined ? { provider: f.form } : {}) };
    else {
      r = {
        ok: true, edit: f.edit, fields: f.fields, secret: f.secret, section: 'accounts', back: f.back, home: f.home,
        ...(f.form !== undefined ? { providerForm: f.form } : {}),
        ...(f.removed !== undefined ? { removal: { account: f.removed, app: null, provider: null, password: true } } : {}),
      };
    }
  } else switch (edit) {
    case 'app-put': {
      const provider = get('provider');
      if (provider !== 'google' && provider !== 'microsoft') { r = bad('apps', APPS_PATH, 'Unknown provider.'); break; }
      const reasons: string[] = [];
      const lbl = label();
      if (lbl === null) reasons.push(LABEL_REASON);
      const clientId = get('clientId').trim();
      if (!CLIENT_ID_RE.test(clientId)) reasons.push('Enter the client ID exactly as the provider shows it (no spaces).');
      const tenant = get('tenant').trim().toLowerCase();
      const authority = provider === 'google' ? 'google' : tenant !== '' ? tenant : get('authority');
      if (provider === 'microsoft' && !isMicrosoftAuthority(authority)) reasons.push('Choose who may sign in, or enter a valid tenant ID or domain.');
      let secret = '';
      if (stage === 'plan') secret = get('secret').trim();
      else if (get('secretSet') === '1') {
        secret = get('secret').trim();
        if (secret === '') reasons.push(SECRET_AGAIN_MISSING);
      }
      if (secret !== '' && !PANEL_SECRET_RE.test(secret)) reasons.push(PROBLEM_TEXT.secret_invalid as string);
      let id = get('app');
      if (id === '') {
        id = stage === 'plan' ? deriveAppId(provider, new Set(Object.keys(appsMap))) ?? '' : '';
        if (id === '') reasons.push('No free id for a new app: remove an app first.');
      } else if (!APP_ID_RE.test(id)) reasons.push('Unknown app.');
      if (reasons.length > 0 || lbl === null) { r = bad('apps', APPS_PATH, ...reasons); break; }
      const app: Omit<PanelApp, 'secretRef'> = { provider, label: lbl, clientId, authority };
      r = {
        ok: true, edit: { kind: 'app.put', id, app, ...(secret !== '' ? { secret } : {}) },
        fields: { edit, app: id, provider, label: lbl, clientId, authority, tenant: '', secretSet: secret !== '' ? '1' : '' },
        secret: secret !== '' ? secret : null, section: 'apps', back: APPS_PATH, home: APPS_PATH,
      };
      break;
    }
    case 'app-remove': {
      const id = get('app');
      r = APP_ID_RE.test(id)
        ? { ok: true, edit: { kind: 'app.remove', id }, fields: { edit, app: id }, secret: null, section: 'apps', back: APPS_PATH, home: APPS_PATH }
        : bad('apps', APPS_PATH, 'Unknown app.');
      break;
    }
    case 'account-add': {
      const back = `${ACCOUNT_PATH}?new=1`;
      const reasons: string[] = [];
      const lbl = label();
      if (lbl === null) reasons.push(LABEL_REASON);
      const app = get('app');
      if (!Object.prototype.hasOwnProperty.call(appsMap, app)) reasons.push('Choose one of your provider apps.');
      const h = hint();
      if (h === null) reasons.push(HINT_REASON);
      if (reasons.length > 0 || lbl === null || h === null) { r = bad('accounts', back, ...reasons); break; }
      const taken = await takenAccountIds(ctx);
      if (taken === null) { r = bad('accounts', back, 'Pyramid could not check which account names are free just now. Nothing was changed. Try again.'); break; }
      let id = get('account');
      if (id === '' && stage === 'plan') id = deriveAccountId(lbl, taken) ?? '';
      if (id === '' || !isAccountId(id) || id === ICLOUD_ACCOUNT || taken.has(id)) {
        r = bad('accounts', back, stage === 'plan' && get('account') === '' ? 'Choose a different name.' : 'This account’s id is in use now. Start again from Add an account.');
        break;
      }
      const sw = switches();
      const acct: PanelAccount = { id, label: lbl, app, ...sw, ops: { ...sw.ops }, ...(h !== undefined ? { loginHint: h } : {}) };
      r = {
        ok: true, edit: { kind: 'account.add', account: acct },
        fields: { edit, account: id, label: lbl, app, loginHint: h ?? '', ...switchFields(sw) },
        secret: null, section: 'accounts', back, home: ACCOUNTS_PATH,
      };
      break;
    }
    case 'account-rename':
    case 'account-switches':
    case 'account-hint':
    case 'account-remove': {
      const a = account();
      if (a === null) { r = bad('accounts', ACCOUNTS_PATH, PROBLEM_TEXT.account_unknown as string); break; }
      const back = accountHref(a.id);
      if (edit === 'account-rename') {
        const lbl = label();
        r = lbl === null ? bad('accounts', back, LABEL_REASON) : {
          ok: true, edit: { kind: 'account.update', id: a.id, patch: { label: lbl } }, fields: { edit, account: a.id, label: lbl },
          secret: null, section: 'accounts', back, home: back,
        };
      } else if (edit === 'account-switches') {
        const sw = switches();
        r = {
          ok: true, edit: { kind: 'account.update', id: a.id, patch: { enabled: sw.enabled, ops: { ...sw.ops }, readOnly: sw.readOnly, draftOnly: sw.draftOnly } },
          fields: { edit, account: a.id, ...switchFields(sw) }, secret: null, section: 'accounts', back, home: ACCOUNTS_PATH,
        };
      } else if (edit === 'account-hint') {
        const h = hint();
        r = h === null ? bad('accounts', back, HINT_REASON) : {
          ok: true, edit: { kind: 'account.update', id: a.id, patch: { loginHint: h } }, fields: { edit, account: a.id, loginHint: h ?? '' },
          secret: null, section: 'accounts', back, home: back,
        };
      } else {
        const app = Object.prototype.hasOwnProperty.call(appsMap, a.app) ? appsMap[a.app] ?? null : null;
        r = {
          ok: true, edit: { kind: 'account.remove', id: a.id }, fields: { edit, account: a.id }, secret: null, section: 'accounts', back, home: ACCOUNTS_PATH,
          removal: { account: a.id, app: a.app, provider: app?.provider ?? null },
        };
      }
      break;
    }
    case 'icloud-switches': {
      const sw = switches();
      r = {
        ok: true, edit: { kind: 'icloud.set', switches: sw }, fields: { edit, ...switchFields(sw) }, secret: null,
        section: 'accounts', back: `${ACCOUNT_PATH}?id=${ICLOUD_ACCOUNT}`, home: ACCOUNTS_PATH,
      };
      break;
    }
    case 'allow-add':
    case 'allow-remove': {
      const scopeId = get('scope');
      const global = scopeId === 'global';
      const a = global ? null : ownRules(scopeId);
      const section: OwnerSection = global ? 'policy' : 'accounts';
      const back = global ? POLICY_PATH : a === null ? ACCOUNTS_PATH : a.href;
      if (!global && a === null) { r = bad(section, back, PROBLEM_TEXT.account_unknown as string); break; }
      if (a !== null && a.outboundAllowlist === undefined) { r = bad(section, back, 'This account uses the global list. Give it its own list first.'); break; }
      const cur = a !== null ? [...(a.outboundAllowlist ?? [])] : globalAllowlist(ctx);
      let next: string[];
      let field: Record<string, string>;
      if (edit === 'allow-add') {
        const raw = get('addresses').split(/[\s,;]+/).filter((x) => x.length > 0);
        if (raw.length === 0) { r = bad(section, back, 'Enter at least one address.'); break; }
        if (raw.length > ADD_ADDRESSES_MAX) { r = bad(section, back, `Add at most ${ADD_ADDRESSES_MAX} addresses at a time.`); break; }
        const invalid = raw.filter((x) => normalizeAddress(x) === null);
        if (invalid.length > 0) {
          r = bad(section, back, ...invalid.slice(0, 5).map((x) => `Not a valid email address: ${x.length > 80 ? `${x.slice(0, 79)}…` : x}`));
          break;
        }
        const adds = [...new Set(raw.map((x) => normalizeAddress(x) ?? ''))].filter((x) => x !== '');
        next = [...new Set([...cur, ...adds])];
        field = { addresses: adds.join(' ') };
      } else {
        const addr = normalizeAddress(get('address'));
        if (addr === null || !cur.includes(addr)) { r = bad(section, back, 'That address is not on the list (any more).'); break; }
        next = cur.filter((x) => x !== addr);
        field = { address: addr };
      }
      if (next.length > MAX_ALLOWLIST_ENTRIES) { r = bad(section, back, `A list can hold at most ${MAX_ALLOWLIST_ENTRIES} addresses.`); break; }
      const e: SettingsEdit = a === null ? policyEdit(ctx, { outboundAllowlist: next }) : a.update({ outboundAllowlist: next });
      r = { ok: true, edit: e, fields: { edit, scope: scopeId, ...field }, secret: null, section, back, home: back };
      break;
    }
    case 'allow-own': {
      const a = ownRules(get('account'));
      if (a === null) { r = bad('accounts', ACCOUNTS_PATH, PROBLEM_TEXT.account_unknown as string); break; }
      const back = a.href;
      const on = get('on');
      if (on === '1') {
        if (a.outboundAllowlist !== undefined) { r = bad('accounts', back, 'This account already has its own list.'); break; }
        // A copy of the global list as it applies now (the panel's list within the deployment's ceiling): nothing changes
        // for the account until the owner removes an entry.
        const list = [...withSettings(ctx.deps.cfg, ctx.snap).allowlist].filter((x) => isNormalizedAddress(x)).sort().slice(0, MAX_ALLOWLIST_ENTRIES);
        r = { ok: true, edit: a.update({ outboundAllowlist: list }), fields: { edit, account: a.id, on }, secret: null, section: 'accounts', back, home: back };
      } else if (on === '0') {
        if (a.outboundAllowlist === undefined) { r = bad('accounts', back, 'This account already uses only the global list.'); break; }
        r = { ok: true, edit: a.update({ outboundAllowlist: undefined }), fields: { edit, account: a.id, on }, secret: null, section: 'accounts', back, home: back };
      } else r = bad('accounts', back, PROBLEM_TEXT.edit_invalid as string);
      break;
    }
    case 'caps-set': {
      const scopeId = get('scope');
      const global = scopeId === 'global';
      const a = global ? null : ownRules(scopeId);
      const section: OwnerSection = global ? 'policy' : 'accounts';
      const back = global ? POLICY_PATH : a === null ? ACCOUNTS_PATH : a.href;
      if (!global && a === null) { r = bad(section, back, PROBLEM_TEXT.account_unknown as string); break; }
      const caps: Partial<Record<QuotaAction, number>> = {};
      const field: Record<string, string> = {};
      const reasons: string[] = [];
      for (const act of QUOTA_ACTIONS) {
        const v = get(`cap-${act}`).trim();
        field[`cap-${act}`] = v;
        if (v === '') continue;
        const max = QUOTA_MAX_DAILY[act];
        if (!/^[0-9]{1,6}$/.test(v) || Number(v) > max) { reasons.push(`${capLabel(act)}: enter a whole number from 0 to ${max}, or leave it empty.`); continue; }
        caps[act] = Number(v);
        field[`cap-${act}`] = String(Number(v));
      }
      if (reasons.length > 0) { r = bad(section, back, ...reasons); break; }
      const e: SettingsEdit = a === null ? policyEdit(ctx, { dailyCaps: caps })
        : a.update({ dailyCaps: Object.keys(caps).length === 0 ? undefined : caps });
      r = { ok: true, edit: e, fields: { edit, scope: scopeId, ...field }, secret: null, section, back, home: back };
      break;
    }
    case 'calendar-add':
    case 'calendar-remove': {
      const id = get('calendar').trim();
      if (id.length > 1500 || !ID_PATTERNS.calendar.test(id)) { r = bad('policy', POLICY_PATH, 'That is not a calendar id as Claude reports it (it starts with k1.).'); break; }
      const cur = globalCalendars(ctx);
      if (edit === 'calendar-add' && cur.includes(id)) { r = bad('policy', POLICY_PATH, 'That calendar is already on the list.'); break; }
      if (edit === 'calendar-remove' && !cur.includes(id)) { r = bad('policy', POLICY_PATH, 'That calendar is not on the list (any more).'); break; }
      const next = edit === 'calendar-add' ? [...cur, id] : cur.filter((x) => x !== id);
      r = { ok: true, edit: policyEdit(ctx, { writableSharedCalendars: next }), fields: { edit, calendar: id }, secret: null, section: 'policy', back: POLICY_PATH, home: POLICY_PATH };
      break;
    }
    case 'undo': {
      const rev = get('rev');
      r = REV_RE.test(rev)
        ? { ok: true, edit: { kind: 'undo', rev: Number(rev) }, fields: { edit, rev }, secret: null, section: 'changes', back: CHANGES_PATH, home: CHANGES_PATH }
        : bad('changes', CHANGES_PATH, PROBLEM_TEXT.edit_invalid as string);
      break;
    }
    default: {
      // The mail filter's forms (src/auth/mail-filter-form.ts): they refuse a field sent twice themselves.
      if (isMailFilterEdit(edit)) {
        const withStored = overlaid(ctx.deps, ctx.snap);
        const f = parseMailFilterEdit(edit, params, {
          accounts: mailAccounts(withStored, ctx.snap).list.map((a) => a.id), gmail: [...gmailAccounts(withStored, ctx.snap)],
        });
        if (f !== null) {
          r = f.ok ? { ok: true, edit: f.edit, fields: f.fields, secret: null, section: 'mail-filter', back: f.back, home: f.home }
            : bad('mail-filter', f.back, ...f.reasons);
          break;
        }
      }
      // S4: the web tool forms (src/auth/web-tools-form.ts); they refuse a field sent twice themselves.
      const w = await parseWebToolsEdit(edit, params, { publicHostname: ctx.deps.cfg.hostname, takenNames: takenWebNames(ctx, params.get('id') ?? '') }, stage);
      if (w !== null) {
        // A typed key needs the sealing secret: without it, refuse in words here (both steps), not at the sealing.
        if (w.ok && w.secret !== null && !ctx.deps.cfg.linkedTokenKeyStrong) {
          const reasons = [KEY_UNSTORABLE_MESSAGE];
          r = { ...bad('web-tools', w.back, ...reasons), ...(w.form !== undefined ? { web: { form: w.form, errors: {}, reasons } } : {}) };
          break;
        }
        r = w.ok
          ? {
            ok: true, edit: w.edit, fields: w.fields, secret: w.secret, section: 'web-tools', back: w.back, home: w.home,
            ...(w.form !== undefined ? { webForm: w.form } : {}),
          }
          : { ...bad('web-tools', w.back, ...w.reasons), ...(w.form !== null ? { web: { form: w.form, errors: w.errors, reasons: w.reasons } } : {}) };
        break;
      }
      // S3: the tool and preset forms (src/auth/tools-form.ts). Their field names are their own (the confirm page's `base` is the
      // revision), and they refuse a field sent twice themselves.
      const t = parseToolsEdit(edit, params, { accounts: configuredAccountIds(ctx) });
      if (t === null) r = bad('overview', OVERVIEW_PATH, 'Unknown change.');
      else if (!t.ok) r = { ...bad('tools', t.back, ...t.reasons), ...(t.typed !== undefined ? { typed: t.typed } : {}) };
      else r = { ok: true, edit: t.edit, fields: t.fields, secret: null, section: 'tools', back: t.back, home: t.home };
    }
  }
  if (dup.size > 0) return bad(r.section, r.back, 'A field of the form was sent more than once. Nothing was changed. Reload the page and try again.');
  // S5a: every secret the panel stores needs the sealing secret; without it, refuse in words on both steps, before planning.
  if (r.ok && r.secret !== null && !ctx.deps.cfg.linkedTokenKeyStrong) {
    if (r.edit.kind === 'app.put') return bad(r.section, r.back, CLIENT_SECRET_UNSTORABLE_MESSAGE);
    return { ...bad(r.section, r.back, PASSWORD_UNSTORABLE_MESSAGE), ...(r.providerForm !== undefined ? { provider: r.providerForm } : {}) };
  }
  return r;
}

/** S5a: the fields of an account that its own send list and limits forms change. */
type OwnRulesPatch = { outboundAllowlist?: string[] | undefined; dailyCaps?: Partial<Record<QuotaAction, number>> | undefined };

export const CLIENT_SECRET_UNSTORABLE_MESSAGE = 'A client secret cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved and the client secret you typed was not kept. Set that secret first with “wrangler secret put LINKED_TOKEN_KEY”, then enter the client secret again.';
export const PASSWORD_UNSTORABLE_MESSAGE = 'A password cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved and the password you typed was not kept. Set that secret first with “wrangler secret put LINKED_TOKEN_KEY”, then enter the password again.';
export const PASSWORD_MISMATCH_MESSAGE = 'The password you typed the second time is different from the first one. Nothing was saved. Start again and type the same password both times.';
export const PASSWORD_WRITTEN_CONFLICT_MESSAGE = 'The password was stored, but the rest of this change was not saved, because someone else’s change (or one from another tab) was saved first. If the account’s servers did not change, the new password is already in use. Check the change again below and apply it again.';

/** S4: the names other tools hold, which the web tool `id` may not take: the built-ins, presets and other web tools. */
function takenWebNames(ctx: EditContext, id: string): Set<string> {
  const sections: unknown = ctx.snap.doc === null ? undefined : (ctx.snap.doc as { sections?: unknown }).sections;
  const tools: unknown = isObj(sections) && Object.hasOwn(sections, 'tools') ? sections.tools : undefined;
  const names = reservedToolNames(isObj(tools) ? tools.items : null);
  for (const t of ctx.snap.view.web?.tools ?? []) if (t.id !== id) names.add(t.name);
  return names;
}

/** The ids of the configured accounts (the iCloud alias included) as Claude's requests see them; [] when the configuration cannot be read. */
function configuredAccountIds(ctx: EditContext): string[] {
  try {
    return getGatewayConfigFor(ctx.deps.env, withSettings(ctx.deps.cfg, ctx.snap)).accounts.map((a) => a.id);
  } catch {
    return [];
  }
}

// ----- POST /owner/settings/plan, POST /owner/settings/apply, POST /owner/account/remove-cleanup -----

/** `file`: of a multipart form only, what became of its `file` member (the restore routes). */
type FormGate = { ok: true; session: OwnerSession; params: URLSearchParams; file: { uploaded: boolean; badText: boolean } }
  | { ok: false; response: Response };

/**
 * The checks every state-changing owner form passes, in the order /owner/action uses: same Origin, a session, a
 * form-urlencoded body within `maxBytes` (ACTION_BODY_MAX; SETTINGS_BODY_MAX for the two settings routes, the limit decided
 * before anything is parsed), this session's CSRF token, and a fresh action token of this session, claimed (single use)
 * before anything else happens. S5b: `body` 'multipart' (the two restore routes, RESTORE_BODY_MAX) takes a
 * multipart/form-data body instead; every other check is the same.
 */
async function formGate(req: Request, deps: AppDeps, scope: RequestScope, maxBytes: number = ACTION_BODY_MAX,
  body: 'form' | 'multipart' = 'form'): Promise<FormGate> {
  const { cfg, log, state } = deps;
  const cid = scope.correlationId;
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid, reason: 'origin' });
    return { ok: false, response: errorHtml(403, 'Cross-origin request refused.') };
  }
  const session = await readOwnerSession(req, deps);
  if (session === null) return { ok: false, response: seeOther(deps, '/owner/login?notice=session-expired') };
  if (!hasMediaType(req, body === 'form' ? 'application/x-www-form-urlencoded' : 'multipart/form-data')) {
    log.warn('owner_action', { cid, reason: 'content_type' });
    return { ok: false, response: errorHtml(400, 'Unsupported request.') };
  }
  const tooLarge = (): FormGate => {
    log.warn('owner_action', { cid, reason: 'body_too_large' });
    return { ok: false, response: errorHtml(400, 'This form is too large to process. Nothing was changed.') };
  };
  let params: URLSearchParams;
  let file = { uploaded: false, badText: false };
  if (body === 'form') {
    const text = await readTextLimited(req, maxBytes);
    if (text === null) return tooLarge();
    params = new URLSearchParams(text);
  } else {
    const bytes = await readBodyLimited(req, maxBytes);
    if (bytes === null) return tooLarge();
    const form = await readRestoreForm(bytes, req.headers.get('Content-Type') ?? '');
    if (!form.ok) {
      log.warn('owner_action', { cid, reason: 'multipart_malformed' });
      return { ok: false, response: errorHtml(400, 'Unsupported request.') };
    }
    params = form.params;
    file = { uploaded: form.uploaded, badText: form.badText };
  }
  if (!(await verifyCsrf(params.get('csrf'), session, req, deps))) {
    log.warn('owner_action', { cid, reason: 'csrf' });
    return { ok: false, response: errorHtml(403, 'This page is out of date. Reload the owner page and try again.') };
  }
  const at = params.get('at');
  const stale = (): FormGate => {
    log.warn('owner_action', { cid, reason: 'stale_form' });
    const nonce = newNonce();
    return { ok: false, response: htmlResponse(errorPage(STALE_FORM_MESSAGE, nonce, { href: '/owner', text: 'Open the owner page' }), nonce, { status: 409 }) };
  };
  if (!(await verifyActionToken(at, session))) return stale();
  const claimTtl = Math.max(60, Math.ceil((session.expiresAt - deps.now()) / 1000) + 60);
  if (!(await state.claimUse('owner-action', await sha256Hex(at ?? ''), claimTtl))) return stale();
  return { ok: true, session, params, file };
}

/** The frame of a page answering a POST, with a fresh action token for its own forms. */
async function postFrame(deps: AppDeps, session: OwnerSession): Promise<OwnerFrame> {
  return {
    now: deps.now(), csrf: session.csrf, actionToken: await issueActionToken(session), sessionExpiresAt: session.expiresAt,
    hostname: deps.cfg.hostname, notice: null,
  };
}

async function refusedResponse(deps: AppDeps, session: OwnerSession, section: OwnerSection, back: string, reasons: readonly string[],
  status = 422): Promise<Response> {
  const nonce = newNonce();
  return htmlResponse(planRefusedPage({ ...(await postFrame(deps, session)), section, reasons, back }, nonce), nonce, { status });
}

/**
 * S3: the settings forms the owner types text into on the Tools pages. A refused one is shown as its EDITOR again, filled with
 * what was typed (every owner page is no-store and every field autocomplete=off, so the browser's Back button would bring back an
 * empty form), with the reasons above it. The typed values go back only to the owner who typed them, escaped, into form fields;
 * nothing is stored.
 */
const TYPED_TOOL_FORMS: ReadonlySet<string> = new Set(['tool-rename', 'tool-describe', 'preset-put']);

/** The editor of a refused tool-rename, tool-describe or preset-put form with `fields` (the normalized typed fields); null when it cannot be built. */
async function typedEditorResponse(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot,
  fields: Readonly<Record<string, string>>, reasons: readonly string[]): Promise<Response | null> {
  const od = overlaid(deps, snap);
  const st = toolsState(snap);
  if (!st.readable || st.off || st.failClosed) return null;
  const edit = fields.edit ?? '';
  const base = fields.builtin ?? '';
  const nameOf = (b: BuiltinToolName): string => (st.view !== null && Object.hasOwn(st.view.builtin, b) ? st.view.builtin[b]?.name : undefined) ?? b;
  const common = { failClosed: st.failClosed, settingsOff: st.off, problems: toolsPageProblems(snap) };
  if (edit === 'tool-rename' || edit === 'tool-describe') {
    if (!isBuiltinToolName(base)) return null;
    const row = toolRows(od, scope, st.view).find((r) => r.base === base);
    if (row === undefined) return null;
    const nonce = newNonce();
    const view: ToolEditView = {
      ...(await postFrame(deps, session)), ...common, row, preview: previewOf(od, scope, st.view, { builtin: base }),
      refused: { reasons, ...(edit === 'tool-rename' ? { name: fields.name ?? '' } : { description: fields.description ?? '' }) },
    };
    return htmlResponse(toolEditPage(view, nonce), nonce, { status: 422 });
  }
  if (edit === 'preset-put') {
    if (!isCategoryToolName(base)) return null;
    const previous = fields.previous ?? '';
    const existing = previous !== '' && st.view !== null && Object.hasOwn(st.view.presets, previous);
    const e0 = toolSurface(null).byName(base);
    const form: PresetFormView = {
      previous: existing ? previous : '', name: fields.name ?? '', base, baseName: nameOf(base), baseTitle: e0?.title ?? base,
      baseDescription: e0?.description ?? '', description: fields.description ?? '', args: toolArgViewsTyped(base, fields), guide: null,
    };
    const nonce = newNonce();
    const view: PresetEditView = {
      ...(await postFrame(deps, session)), ...common, bases: [], accounts: accountChoices(od), mode: existing ? 'edit' : 'new', form,
      preview: existing ? previewOf(od, scope, st.view, { preset: previous }) : null, refused: { reasons },
    };
    return htmlResponse(presetEditPage(view, nonce), nonce, { status: 422 });
  }
  return null;
}

/**
 * A refused settings form: for a tool-rename, tool-describe or preset-put form (`typed` = its normalized fields) the editor again
 * with what was typed and the reasons; for any other form the plain refusal page.
 */
async function refusedForm(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot, section: OwnerSection, back: string,
  reasons: readonly string[], typed: Readonly<Record<string, string>> | undefined, web?: WebRefusal, provider?: ProviderFormView): Promise<Response> {
  // S5b: a refused iCloud settings form is the iCloud page with what was typed; a refused form of the Settings page, or a
  // refused settings file, is the Settings page with the reasons.
  const named = typed?.edit ?? '';
  if (named === 'restore' || isSettingsFormName(named)) {
    return section === 'accounts' ? icloudPageResponse(deps, scope, session, { reasons, typed: typed ?? {} }, 422)
      : settingsRefusedResponse(deps, scope, session, reasons, 422);
  }
  // S5a: a refused account form is the form again, with what was typed (never the password).
  if (provider !== undefined) return providerRefusedForm(deps, scope, session, snap, provider, reasons);
  // S4: a refused web tool form is its editor again.
  if (web !== undefined) return webRefusedForm(deps, scope, session, snap, web);
  if (typed !== undefined && TYPED_TOOL_FORMS.has(typed.edit ?? '')) {
    const page = await typedEditorResponse(deps, scope, session, snap, typed, reasons);
    if (page !== null) return page;
  }
  return refusedResponse(deps, session, section, back, reasons);
}

/** The settings as they are now, or the refusal page when they cannot be changed (the read failed, or they are off). */
async function writableSettings(deps: AppDeps, scope: RequestScope, session: OwnerSession): Promise<SettingsSnapshot | Response> {
  const snap = await readSettings(deps, scope);
  if (snap === null || snap.source !== 'store') return refusedResponse(deps, session, 'overview', OVERVIEW_PATH, snapshotProblems(snap), 503);
  return snap;
}

/** planChange for a parsed edit (an undo also gets the revision it restores). A throw is a refusal, never a plan. */
async function planFor(deps: AppDeps, env: Env, scope: RequestScope, snap: SettingsSnapshot, e: EditOk): Promise<PlannedChange | { refused: string[] }> {
  try {
    const prior = e.edit.kind === 'undo' ? await undoPrior(deps, e.edit.rev) : undefined;
    const p = await planChange(snap, e.edit, env, deps.cfg, prior);
    if ('refused' in p) return { refused: [...new Set(p.refused.map((x) => (e.edit.kind === 'restore' ? restoreRefusalText(x, e.edit) : problemText(x, e.edit))))] };
    return p;
  } catch (err) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'settings_plan_failed', errName: errName(err) });
    return { refused: ['This change could not be worked out just now. Nothing was changed. Try again.'] };
  }
}

/** S5b: what the confirm page of a change of iCloud's address or sign-in names says beside its lines. */
function identityWarnings(cfg: Config, planned: SettingsView, edit: SettingsEdit): PlanWarning[] {
  if (edit.kind !== 'basics.icloud') return [];
  const password = planned.providers?.icloudPassword === true ? 'the app-specific password stored on this panel'
    : baseConfigOf(cfg).hasApplePassword ? 'the deployment’s secret APPLE_APP_PASSWORD' : 'no password: none is set';
  const out: PlanWarning[] = [
    { text: `iCloud signs in with ${password}. It must belong to the Apple Account of these sign-in names.` },
    { text: 'Your send list, daily limits, folder names, shared calendars and mail filter stay, and apply to the address in use after this change.' },
  ];
  if ((planned.basics?.icloud?.aliases.length ?? 0) > 0) {
    out.push({ text: 'Your further addresses count as you in calendar invitations, so Claude may put them in an event without the send list. Claude does not send from them.' });
  }
  return out;
}

/** The confirm page of `planned`, with the passkey request options bound to its hash when it lets Claude do more. */
async function planResponse(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot, e: EditOk,
  planned: PlannedChange, message: string | null): Promise<Response> {
  // S5b: a restore has its own check page, which must be complete or is not shown at all.
  if (e.edit.kind === 'restore') return restoreCheckResponse(deps, scope, session, snap, e, e.edit.file, planned, message);
  const nonce = newNonce();
  const frame = await postFrame(deps, session);
  const widen = planned.direction === 'widen';
  const stepUp = widen ? await stepUpOptions(deps, session, planned.hash, await ipKey(scope.clientIp)) : null;
  let lines: ChangeLineView[];
  // What the shown lines leave out: the lines past the cut, and changes the readable difference cannot show at all.
  let unlisted = 0;
  // An undo can take back a whole restore: nothing of it is cut, and the mail filter's lines (a removed rule) come first.
  const undo = e.edit.kind === 'undo';
  try {
    // Only the NAMES of the secrets the change writes are used here, never their values.
    const all = docLinesAll(sectionsOf(snap.doc), sectionsOf(planned.next), new Set(planned.secretPuts.map((s) => s.name)),
      deploymentFallback(deps.cfg), undo);
    const filter = (l: ChangeLineView): boolean => l.what.startsWith('Mail filter');
    lines = undo ? [...all.filter(filter), ...all.filter((l) => !filter(l))] : capLines(all);
    unlisted = undo ? 0 : Math.max(0, all.length - DIFF_LINES_MAX);
  } catch {
    lines = [];
    unlisted = 1;
  }
  unlisted += unlistedChanges(snap.doc ?? emptyDoc(), planned.next);
  let kept: string[];
  let plannedTools: ToolsView | null = null;
  // false when the planned tool list could not be worked out: the preview is then not shown (it must never fall back to the
  // built-in default and call that "what Claude will see").
  let plannedKnown = false;
  let warnings: PlanWarning[] = [];
  let widenText: string | null = null;
  // S4: the planned web tools, for the preview and the warnings of a web tool change.
  let plannedWeb: WebView | null = null;
  // S5a: where a password goes and what Claude may do, for a change of a password account or of iCloud's password.
  let provider: ProviderPlanPreview | null = null;
  try {
    const plannedView = validateDoc(planned.next).view;
    plannedTools = plannedView.tools;
    plannedKnown = true;
    plannedWeb = plannedView.web;
    provider = providerPlanPreview(deps.cfg, plannedView, e);
    kept = ceilingKept(deps.cfg, snap.view, plannedView);
    warnings = [...mailFilterWarnings(overlaid(deps, snap), snap, planned, plannedView.mailFilter), ...webPlanWarnings(plannedWeb, e.edit),
      ...identityWarnings(deps.cfg, plannedView, e.edit)];
    const model = widen ? modelChange(snap.view.mailFilter, plannedView.mailFilter, planned.changedPaths) : 'none';
    widenText = model === 'only' ? MODEL_WIDEN_TEXT : model === 'also' ? MODEL_AND_MORE_WIDEN_TEXT
      : widen && e.edit.kind === 'web.put' ? WEB_PUT_WIDEN_TEXT : widen && e.edit.kind === 'web.switch' ? WEB_ON_WIDEN_TEXT
        : widen ? providerWidenText(e.edit) : null;
  } catch {
    kept = [];
  }
  const web = webPlanPreview(plannedWeb, e.edit, planned.secretPuts.length > 0);
  return htmlResponse(planPage({
    ...frame, section: e.section, summary: planned.summary, direction: planned.direction, hash: planned.hash, lines, warnings, widenText,
    fields: { ...e.fields, base: String(planned.base) }, secretAgain: e.secret !== null, stepUp, message, back: e.back, ceilingKept: kept,
    unlisted, removal: e.removal === undefined ? null : { provider: e.removal.provider, ...(e.removal.password === true ? { password: true } : {}) },
    preview: toolPlanPreview(overlaid(deps, snap), scope, plannedTools, e.edit, plannedKnown),
    ...(web !== null ? { web } : {}), ...(e.section === 'web-tools' ? { secretLabel: 'Key' } : {}),
    ...(provider !== null ? { provider } : {}),
    ...(isPasswordEdit(e.edit) ? { secretLabel: e.edit.kind === 'icloud.password' ? 'App-specific password' : 'Password' } : {}),
  }, nonce), nonce);
}

/**
 * What Claude will see once a tool or preset change is saved (the planned state); null for any other change. `plannedKnown`
 * false: the planned tool list could not be worked out, so a tool or preset change says the preview cannot be shown (it never
 * shows the built-in default as "what Claude will see").
 */
export function toolPlanPreview(deps: AppDeps, scope: RequestScope, planned: ToolsView | null, edit: SettingsEdit, plannedKnown = true): ToolPlanPreview | null {
  if (!plannedKnown && (edit.kind === 'tool.set' || edit.kind === 'preset.put')) {
    return { heading: edit.kind === 'tool.set' ? `Tool ${edit.base}` : `Preset ${edit.name}`, after: null, note: PREVIEW_UNAVAILABLE_TEXT };
  }
  switch (edit.kind) {
    case 'tool.set': {
      const after = previewOf(deps, scope, planned, { builtin: edit.base });
      return {
        heading: `Tool ${edit.base}`, after,
        note: after !== null && !after.listed
          ? 'Claude will not see this tool once the change is saved, because it is hidden.'
          : 'This is how the tool will be listed to Claude once the change is saved. A new conversation reads it.',
      };
    }
    case 'preset.put': {
      const after = previewOf(deps, scope, planned, { preset: edit.name });
      return {
        heading: `Preset ${edit.name}`, after,
        note: after === null ? 'The preset would not be listed to Claude.' : 'This is how the preset will be listed to Claude once the change is saved. A new conversation reads it.',
      };
    }
    case 'preset.remove':
      return { heading: `Preset ${edit.name}`, after: null, note: 'The preset is removed: Claude no longer sees it, and a call to it is refused from then on.' };
    default:
      return null;
  }
}

/** POST /owner/settings/plan: shows exactly what an edit would change. It changes nothing (the action token is spent). */
async function settingsPlan(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const g = await formGate(req, deps, scope, SETTINGS_BODY_MAX);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const snap = await writableSettings(deps, scope, session);
  if (snap instanceof Response) return snap;
  const e = await parseEdit(params, { deps, snap, scope }, 'plan');
  if (!e.ok) return refusedForm(deps, scope, session, snap, e.section, e.back, e.reasons, e.typed, e.web, e.provider);
  const planned = await planFor(deps, env, scope, snap, e);
  if ('refused' in planned) return refusedForm(deps, scope, session, snap, e.section, e.back, planned.refused, e.fields, webRefusal(e, planned.refused), e.providerForm);
  deps.log.info('owner_action', { cid: scope.correlationId, decision: 'settings-plan', direction: planned.direction });
  return planResponse(deps, scope, session, snap, e, planned, null);
}

/**
 * POST /owner/settings/apply: plans the posted edit again from fresh state; a hash other than the confirmed one is shown as
 * a new plan (nothing saved). A widening change carries the passkey answer, which reaches applyChange as a proof whose
 * lockout key comes from this request, never from the form. applyChange plans once more and compares-and-sets.
 */
async function applySettingsRoute(req: Request, env: Env, deps: AppDeps, scope: RequestScope,
  body: 'form' | 'multipart' = 'form'): Promise<Response> {
  const { log } = deps;
  const cid = scope.correlationId;
  const g = await formGate(req, deps, scope, body === 'form' ? SETTINGS_BODY_MAX : RESTORE_BODY_MAX, body);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const posted = params.get('hash') ?? '';
  const postedBase = params.get('base') ?? '';
  if (params.getAll('hash').length !== 1 || params.getAll('base').length !== 1 || !HASH_RE.test(posted) || !BASE_RE.test(postedBase)) {
    log.warn('owner_action', { cid, reason: 'settings_apply_malformed' });
    return errorHtml(400, 'Unsupported request.');
  }
  const snap = await writableSettings(deps, scope, session);
  if (snap instanceof Response) return snap;
  // S5b: the restore apply route reads the file again from the form; the ordinary routes never take a restore.
  let e: EditOk | EditBad;
  if (body === 'multipart') {
    if (params.get('edit') !== 'restore') return errorHtml(400, 'Unsupported request.');
    const r = restoreEditOf(params.get('file') ?? '', g.file.badText);
    if ('reasons' in r) return settingsRefusedResponse(deps, scope, session, r.reasons, 422);
    e = r.e;
  } else e = await parseEdit(params, { deps, snap, scope }, 'apply');
  if (!e.ok) return refusedForm(deps, scope, session, snap, e.section, e.back, e.reasons, e.typed, e.web, e.provider);
  const planned = await planFor(deps, env, scope, snap, e);
  if ('refused' in planned) return refusedForm(deps, scope, session, snap, e.section, e.back, planned.refused, e.fields, webRefusal(e, planned.refused), e.providerForm);
  if (planned.hash !== posted) {
    // Same base revision and a secret in the edit: the only thing that can differ is the secret pasted the second time.
    // A new plan would be bound to that second secret, so the owner starts again instead.
    if (e.secret !== null && String(planned.base) === postedBase) {
      log.info('owner_action', { cid, decision: 'settings-apply', reason: 'secret_mismatch' });
      return refusedResponse(deps, session, e.section, e.back,
        [e.edit.kind === 'web.put' ? KEY_MISMATCH_MESSAGE : isPasswordEdit(e.edit) ? PASSWORD_MISMATCH_MESSAGE : SECRET_MISMATCH_MESSAGE], 409);
    }
    log.info('owner_action', { cid, decision: 'settings-apply', reason: 'replanned' });
    // A restore is planned from the file and the stored document alone: on the same base revision only the file can differ.
    const otherFile = e.edit.kind === 'restore' && String(planned.base) === postedBase;
    return planResponse(deps, scope, session, snap, e, planned, otherFile ? RESTORE_FILE_CHANGED_MESSAGE : CONFLICT_MESSAGE);
  }
  let proof: StepUpProof | null = null;
  if (planned.direction === 'widen') {
    const answer = parseStepUpField(params.get('stepup'), STEPUP_FIELD_MAX);
    proof = answer === null ? null : stepUpProof(answer, await ipKey(scope.clientIp));
  }
  const result = await applyChange(deps, planned, proof, session);
  if ('rev' in result) {
    log.info('owner_action', { cid, decision: 'settings-apply', direction: planned.direction, rev: result.rev });
    if (e.removal !== undefined) {
      const nonce = newNonce();
      return htmlResponse(removeCleanupPage({ ...(await postFrame(deps, session)), ...e.removal, result: null }, nonce), nonce);
    }
    // The sentence about a changed tool list is only true after a change that touched the tools (an undo included).
    const touchedTools = toolsTouched(snap.doc, planned.next);
    return seeOther(deps, `${e.home}${e.home.includes('?') ? '&' : '?'}notice=${touchedTools ? 'settings-applied-tools' : 'settings-applied'}`);
  }
  if ('conflict' in result) {
    const written = result.secretWritten === true;
    log.info('owner_action', { cid, decision: 'settings-apply', reason: written ? 'conflict_secret_written' : 'conflict' });
    const fresh = await writableSettings(deps, scope, session);
    // The refusal page says "Nothing was changed", which is not true once the secret is stored: say what happened instead.
    const stored = e.edit.kind === 'web.put' ? KEY_WRITTEN_CONFLICT_MESSAGE
      : isPasswordEdit(e.edit) ? PASSWORD_WRITTEN_CONFLICT_MESSAGE : SECRET_WRITTEN_CONFLICT_MESSAGE;
    if (fresh instanceof Response) return written ? errorHtml(409, stored) : fresh;
    const again = await planFor(deps, env, scope, fresh, e);
    if ('refused' in again) return written ? errorHtml(409, stored) : refusedForm(deps, scope, session, fresh, e.section, e.back, again.refused, e.fields, webRefusal(e, again.refused), e.providerForm);
    return planResponse(deps, scope, session, fresh, e, again, written ? stored : CONFLICT_MESSAGE);
  }
  log.warn('owner_action', { cid, decision: 'settings-apply', reason: result.refused });
  const needed = modelChange(snap.view.mailFilter, validateDoc(planned.next).view.mailFilter, planned.changedPaths) === 'only'
    ? MODEL_STEPUP_REQUIRED_MESSAGE : STEPUP_REQUIRED_MESSAGE;
  return planResponse(deps, scope, session, snap, e, planned, result.refused === 'stepup_required' ? needed : STEPUP_FAILED_MESSAGE);
}

/**
 * POST /owner/account/remove-cleanup: after an account was removed from the settings, deletes what the state object still
 * holds for it (accountPurge: its stored sign-in, counters, cache, index entries, remembered requests and sealed secrets)
 * and, for Google, first withdraws the sign-in at Google (that needs the stored refresh token) unless another panel account
 * holds the same sign-in ('shared': nothing is withdrawn, the purge still runs). Refused for iCloud, while the account is
 * still in the settings (the validated view or the raw stored document) or the configuration, and when the settings cannot
 * be read for sure (storedAccountIds: an unreadable document or accounts section is never read as "removed").
 */
async function removeCleanup(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const g = await formGate(req, deps, scope);
  if (!g.ok) return g.response;
  const { session, params } = g;
  const account = params.get('account') ?? '';
  const appParam = params.get('app') ?? '';
  if (params.getAll('account').length !== 1 || params.getAll('app').length > 1 || !isAccountId(account) || account === ICLOUD_ACCOUNT
    || (appParam !== '' && !APP_ID_RE.test(appParam))) {
    return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, ['Unknown account.'], 400);
  }
  const snap = await writableSettings(deps, scope, session);
  if (snap instanceof Response) return snap;
  // The fail-closed view of an unreadable accounts section (or document) is empty: never read "absent" from it.
  const stored = storedAccountIds(snap);
  if (stored === null) {
    return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, [CLEANUP_SETTINGS_UNREADABLE], 503);
  }
  if (stored.has(account) || (snap.view.accounts ?? []).some((a) => a.id === account)) {
    return refusedResponse(deps, session, 'accounts', accountHref(account), ['This account is still in the settings: remove it on its page first. Nothing was deleted.'], 409);
  }
  try {
    if (getGatewayConfigFor(deps.env, withSettings(deps.cfg, snap)).accounts.some((a) => a.id === account)) {
      return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, ['This account belongs to the deployment’s configuration and cannot be cleaned up here.'], 409);
    }
  } catch {
    return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, ['The configuration could not be read just now. Nothing was deleted. Try again.'], 503);
  }
  const row = (await state.linkList()).find((l) => l.account === account) ?? null;
  const provider: ProviderKind | null = row?.provider ?? null;
  let revoked: boolean | 'shared' | null = null;
  if (row !== null && row.provider === 'google') {
    // The app the account signed in through when known, then every other Google app (the seal opens only with the right
    // one, so a forged app id only fails to open it).
    const apps = snap.view.apps ?? {};
    const oauthApp = (id: string, a: Readonly<PanelApp>): OAuthApp => ({ id, provider: a.provider, clientId: a.clientId, authority: a.authority });
    const googleApps = Object.entries(apps).filter(([, a]) => a.provider === 'google');
    const ordered = [...googleApps.filter(([id]) => id === appParam), ...googleApps.filter(([id]) => id !== appParam)];
    // Every OTHER panel account of the same provider with its app: when one of them holds the same Google sign-in,
    // withdrawing it at Google would sign that account out too, so it is left in place ('shared').
    const others = (snap.view.accounts ?? []).flatMap((a) => {
      if (a.id === account || !Object.prototype.hasOwnProperty.call(apps, a.app)) return [];
      const app = apps[a.app];
      return app === undefined || app.provider !== 'google' ? [] : [{ account: a.id, app: oauthApp(a.app, app) }];
    });
    revoked = false;
    for (const [id, a] of ordered) {
      const out = await revokeStoredLink(deps, account, oauthApp(id, a), others);
      if (out === 'unopenable') continue;
      revoked = out === 'revoked' ? true : out === 'none' ? null : out === 'shared' ? 'shared' : false;
      break;
    }
  }
  const counts: AccountPurgeCounts = await stateCall(state, 'accountPurge', account);
  forgetAccessTokens();
  log.info('owner_action', {
    cid, decision: 'account-cleanup',
    reason: revoked === null ? 'revoke_none' : revoked === 'shared' ? 'revoke_shared' : revoked ? 'revoke_yes' : 'revoke_no',
  });
  const nonce = newNonce();
  return htmlResponse(removeCleanupPage({
    ...(await postFrame(deps, session)), account, provider, app: appParam === '' ? null : appParam,
    // S5a: without a stored sign-in and an app, it was an account that signs in with a password.
    ...(row === null && appParam === '' ? { password: true } : {}),
    result: { counts: { ...counts }, revoked },
  }, nonce), nonce);
}

// =====================================================================================================================
// S5b: GET /owner/settings, GET /owner/settings/download, POST /owner/settings/restore (and /apply, through
// applySettingsRoute), and the iCloud page's addresses, folders, connections and connection check.
//
// Every change goes through the plan / check / apply flow above; nothing here writes a setting. The download and the pages only
// read. An uploaded file is never stored: it travels in a hidden field to the confirm step, where it is parsed, planned and
// hashed again, and the passkey is bound to that hash. Nothing of a refused file is echoed but codes, known section names and
// ids of the expected form; no log line holds any text of a file.

export const RESTORE_CHOOSE_REASON = 'Choose a settings file first. Nothing was changed.';
/** The confirm step carried a file other than the one the check page was made from, and the stored settings are the same. */
export const RESTORE_FILE_CHANGED_MESSAGE = 'This is not the file that was checked, so nothing was saved. Below is the check for the file as it is now.';
export const RESTORE_INCOMPLETE_TEXT = 'Pyramid could not show everything this file would change, so it was not restored. Nothing was changed. Try again in a moment.';
export const DOWNLOAD_FAILED_TEXT = 'The settings file could not be made just now. Nothing was downloaded.';
const DOWNLOAD_UNAVAILABLE_PROBLEM = 'A settings file cannot be made just now.';
/** The most reasons a refused file is answered with. */
const RESTORE_REASONS_MAX = 20;

/** The edit of a restore from the file's text, or why it is no settings file this version can read. */
function restoreEditOf(text: string, badText: boolean): { e: EditOk } | { reasons: string[] } {
  if (badText) return { reasons: [RESTORE_REASON_WORDS.not_utf8 as string] };
  const parsed = parseSettingsFile(text);
  if ('refused' in parsed) return { reasons: [...new Set(parsed.refused.map((p) => restoreProblemWords(p)))].slice(0, RESTORE_REASONS_MAX) };
  return {
    e: {
      ok: true, edit: { kind: 'restore', file: parsed.canonical }, fields: { edit: 'restore' }, secret: null, section: 'settings',
      back: SETTINGS_PAGE_PATH, home: SETTINGS_PAGE_PATH,
    },
  };
}

/** POST /owner/settings/restore: the upload, for checking. It changes and stores nothing (the action token is spent). */
async function restoreUpload(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const g = await formGate(req, deps, scope, RESTORE_BODY_MAX, 'multipart');
  if (!g.ok) return g.response;
  const { session, params, file } = g;
  if ([...params.keys()].some((k) => k !== 'csrf' && k !== 'at' && k !== 'file')) return errorHtml(400, 'Unsupported request.');
  const snap = await writableSettings(deps, scope, session);
  if (snap instanceof Response) return snap;
  const refuse = (reasons: readonly string[]): Promise<Response> => {
    deps.log.info('owner_action', { cid: scope.correlationId, decision: 'settings-restore-check', reason: 'refused', count: reasons.length });
    return settingsRefusedResponse(deps, scope, session, reasons, 422);
  };
  const text = params.get('file') ?? '';
  // A file, not a field's text: only an upload's bytes are decoded strictly.
  if (!file.uploaded || (!file.badText && text === '')) return refuse([RESTORE_CHOOSE_REASON]);
  const r = restoreEditOf(text, file.badText);
  if ('reasons' in r) return refuse(r.reasons);
  const planned = await planFor(deps, env, scope, snap, r.e);
  if ('refused' in planned) return refuse(planned.refused);
  deps.log.info('owner_action', { cid: scope.correlationId, decision: 'settings-restore-check', direction: planned.direction });
  return planResponse(deps, scope, session, snap, r.e, planned, null);
}

/** The stored settings as a validated document; one that cannot be read at all stays unreadable. */
function currentValidated(snap: SettingsSnapshot): ValidatedDoc {
  if (snap.doc === null && snap.problems.length > 0) return { doc: null, view: snap.view, problems: snap.problems, present: new Set() };
  return validateDoc(snap.doc ?? emptyDoc());
}

/** What restoreView takes from the readable difference between `cur` and a document: every line, uncut. */
export function restoreDiff(cfg: Config, cur: PanelDoc): Pick<RestoreViewInput, 'linesOf' | 'shownPath' | 'fallback'> {
  const before = sectionsOf(cur);
  const fallback = deploymentFallback(cfg);
  return {
    linesOf: (doc) => docLinesAll(before, sectionsOf(doc), new Set(), fallback, true),
    shownPath: (p) => SHOWN_PATH_RE.test(p),
    fallback,
  };
}

/** What the check page of a planned restore shows of `text` (the file it was planned from). Throws when it cannot be complete. */
async function restorePlanView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot, text: string, planned: PlannedChange): Promise<RestorePlanView> {
  const parsed = parseSettingsFile(text);
  if ('refused' in parsed) throw new RestoreViewError('unknown_part');
  const cur = currentValidated(snap);
  const next = validateDoc(planned.next);
  const [secrets, links, ownMark] = await Promise.all([
    quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList')),
    quiet(deps, scope, 'linked_list_failed', () => deps.state.linkList()),
    settingsFileMark(deps.env, parsed.unmarked),
  ]);
  return restoreView({
    file: parsed.file,
    mark: ownMark === null ? 'unknown' : parsed.file.mark === ownMark ? 'own' : 'other',
    cur, next,
    verdicts: partVerdicts(deps.env, deps.cfg, cur, next),
    needs: needsOf(next.view),
    stored: secrets === null ? null : new Set(secrets.map((s) => s.name)),
    links,
    ...restoreDiff(deps.cfg, cur.doc ?? emptyDoc()),
    cfg: deps.cfg,
  });
}

/**
 * The check page of a restore, with the passkey request bound to the change hash (a restore always needs the passkey). The view
 * is built first: without a complete one there is no page, no passkey request and nothing to confirm.
 */
async function restoreCheckResponse(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot, e: EditOk, text: string,
  planned: PlannedChange, message: string | null): Promise<Response> {
  let view: RestorePlanView;
  let kept: string[];
  try {
    view = await restorePlanView(deps, scope, snap, text, planned);
    kept = ceilingKept(deps.cfg, snap.view, validateDoc(planned.next).view);
  } catch (err) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'restore_view_failed', errName: errName(err) });
    return settingsRefusedResponse(deps, scope, session, [RESTORE_INCOMPLETE_TEXT], 422);
  }
  const stepUp = await stepUpOptions(deps, session, planned.hash, await ipKey(scope.clientIp));
  const nonce = newNonce();
  return htmlResponse(planPage({
    ...(await postFrame(deps, session)), section: 'settings', summary: planned.summary, direction: planned.direction, hash: planned.hash,
    lines: [], warnings: [], widenText: null, fields: { ...e.fields, base: String(planned.base) }, secretAgain: false, stepUp, message,
    back: e.back, ceilingKept: kept, unlisted: 0, removal: null, preview: null, restore: view, file: text,
  }, nonce), nonce);
}

// ----- the Settings page -----

const SWITCH_LABELS: Readonly<Record<BasicsSwitch, string>> = Object.freeze({
  'mail.read': 'Read mail', 'mail.write': 'Change mail', 'mail.send': 'Send mail', 'calendar.read': 'Read calendars',
  'calendar.write': 'Change calendars', 'contacts.read': 'Read contacts', 'contacts.write': 'Change contacts',
});

/**
 * Every variable of the config file, by what becomes of it (PLAN 5a, 5b): 'copy' = the panel's value counts when it has one,
 * 'limit' = a limit on top of the panel's, 'file' = only the file sets it. test/unit/auth/owner-settings.test.ts holds it equal to CONFIG_VARS.
 */
export const FILE_VARIABLES: readonly { variable: string; what: string; fate: SettingsFileRowView['fate'] }[] = [
  { variable: 'MAIL_ADDRESS', what: 'Address Claude sends from', fate: 'copy' },
  { variable: 'IMAP_USERNAME', what: 'Sign-in name for mail', fate: 'copy' },
  { variable: 'DAV_USERNAME', what: 'Sign-in name for calendars and contacts', fate: 'copy' },
  { variable: 'OWNER_TIMEZONE', what: 'Time zone', fate: 'copy' },
  { variable: 'MAILBOX_OVERRIDES', what: 'Folder names', fate: 'copy' },
  { variable: 'IMAP_MAX_CONNECTIONS', what: 'Mail connections at once', fate: 'copy' },
  { variable: 'CAP_MAIL_READ', what: 'Read mail', fate: 'copy' },
  { variable: 'CAP_MAIL_WRITE', what: 'Change mail', fate: 'copy' },
  { variable: 'CAP_MAIL_SEND', what: 'Send mail', fate: 'copy' },
  { variable: 'CAP_CALENDAR_READ', what: 'Read calendars', fate: 'copy' },
  { variable: 'CAP_CALENDAR_WRITE', what: 'Change calendars', fate: 'copy' },
  { variable: 'CAP_CONTACTS_READ', what: 'Read contacts', fate: 'copy' },
  { variable: 'CAP_CONTACTS_WRITE', what: 'Change contacts', fate: 'copy' },
  { variable: 'OUTBOUND_ALLOWLIST', what: 'Send list', fate: 'limit' },
  { variable: 'CALENDAR_WRITE_SHARED', what: 'Shared calendars Claude may change', fate: 'limit' },
  { variable: 'LIMIT_SEND_PER_DAY', what: 'Emails sent a day', fate: 'limit' },
  { variable: 'LIMIT_DRAFTS_PER_DAY', what: 'Drafts a day', fate: 'limit' },
  { variable: 'LIMIT_MAIL_UPDATES_PER_DAY', what: 'Mail changes a day', fate: 'limit' },
  { variable: 'LIMIT_MAIL_TRASH_PER_DAY', what: 'Emails moved to the Trash a day', fate: 'limit' },
  { variable: 'LIMIT_CALENDAR_WRITES_PER_DAY', what: 'Calendar changes a day', fate: 'limit' },
  { variable: 'LIMIT_CONTACT_WRITES_PER_DAY', what: 'Contact changes a day', fate: 'limit' },
  { variable: 'LIMIT_DELETES_PER_DAY', what: 'Deletions a day', fate: 'limit' },
  { variable: 'PUBLIC_HOSTNAME', what: 'This gateway’s address', fate: 'file' },
  { variable: 'OAUTH_CLIENT_MODE', what: 'How Claude identifies itself', fate: 'file' },
  { variable: 'OAUTH_EXTRA_REDIRECT_URI', what: 'Extra sign-in return address', fate: 'file' },
  { variable: 'IP_ALLOWLIST_MODE', what: 'Who may connect', fate: 'file' },
  { variable: 'IP_ALLOWLIST_EXTRA', what: 'Extra addresses that may connect', fate: 'file' },
  { variable: 'PANEL_SETTINGS', what: 'Switching panel settings off', fate: 'file' },
  { variable: 'BRIDGE_DISABLED', what: 'Switching the whole gateway off', fate: 'file' },
];

/** The daily caps' quota actions by the LIMIT_ variable over them. */
const LIMIT_ACTIONS: Readonly<Record<string, QuotaAction>> = Object.freeze({
  LIMIT_SEND_PER_DAY: 'send', LIMIT_DRAFTS_PER_DAY: 'drafts', LIMIT_MAIL_UPDATES_PER_DAY: 'mail-updates',
  LIMIT_MAIL_TRASH_PER_DAY: 'mail-trash', LIMIT_CALENDAR_WRITES_PER_DAY: 'calendar-writes',
  LIMIT_CONTACT_WRITES_PER_DAY: 'contact-writes', LIMIT_DELETES_PER_DAY: 'deletes',
});

function fileRows(deps: AppDeps, view: SettingsView | null): SettingsFileRowView[] {
  const vars: Readonly<Record<string, string | null>> = configVarsOf(deps.env);
  const basics = view?.basics ?? null;
  const policy = view?.policy ?? null;
  const file = fileBasicsOf(deps.cfg);
  const id = basics?.icloud ?? null;
  const fid = file.icloud;
  const folderText = (f: Readonly<Partial<Record<string, string>>>): string => canonicalJson(f);
  const out: SettingsFileRowView[] = [];
  for (const { variable, what, fate } of FILE_VARIABLES) {
    const inFile = vars[variable] ?? null;
    let panel: string | null = null;
    /** What the file's value amounts to, in the form `panel` has. */
    let means: string | null = inFile;
    let why = fate === 'copy' ? 'The panel’s value counts when it has one.'
      : fate === 'limit' ? 'A limit on top of the panel’s: the smaller one counts.'
        : 'Only the config file can set this. It is read before any stored setting.';
    const sw = BASICS_SWITCHES.find((s) => `CAP_${s.replace('.', '_').toUpperCase()}` === variable);
    if (sw !== undefined) {
      const stored = basics !== null && Object.hasOwn(basics.switches, sw) ? basics.switches[sw] : undefined;
      panel = stored === undefined ? null : String(stored);
      means = String(file.switches[sw]);
      why = 'Anything but true here switches it off, whatever the panel says. With true, or nothing, the panel decides.';
    } else if (variable === 'MAIL_ADDRESS') {
      panel = id?.address ?? null;
      means = fid?.address ?? inFile;
    } else if (variable === 'IMAP_USERNAME') {
      panel = id === null ? null : id.mailUser ?? id.address;
      means = fid === null ? inFile : fid.mailUser ?? fid.address;
    } else if (variable === 'DAV_USERNAME') {
      panel = id === null ? null : id.calendarUser ?? id.address;
      means = fid === null ? inFile : fid.calendarUser ?? fid.address;
    } else if (variable === 'OWNER_TIMEZONE') {
      panel = basics?.timeZone ?? null;
      means = file.timeZone;
    } else if (variable === 'MAILBOX_OVERRIDES') {
      panel = basics === null || basics.folders === null ? null : folderText(basics.folders);
      means = folderText(file.folders);
    } else if (variable === 'IMAP_MAX_CONNECTIONS') {
      panel = basics === null || basics.connections === null ? null : String(basics.connections);
      means = String(file.connections);
    } else if (variable === 'OUTBOUND_ALLOWLIST') {
      panel = policy === null ? null : [...policy.outboundAllowlist].sort().join(',');
      means = [...deps.cfg.allowlist].sort().join(',');
    } else if (variable === 'CALENDAR_WRITE_SHARED') {
      panel = policy === null ? null : [...policy.writableSharedCalendars].sort().join(',');
      means = [...deps.cfg.calendarWriteShared].sort().join(',');
    } else if (fate === 'limit') {
      const n = policy?.dailyCaps[LIMIT_ACTIONS[variable] as QuotaAction];
      panel = n === undefined ? null : String(n);
    }
    // A limit or a file-only line that the file does not set says nothing.
    if (fate !== 'copy' && inFile === null) continue;
    out.push({ variable, what, file: inFile, panel, differs: panel !== null && panel !== means, fate, why });
  }
  return out;
}

/** What has no password, key or sign-in; null when that cannot be worked out. */
async function settingsNeeds(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot): Promise<SettingsPageView['needs']> {
  const [secrets, links] = await Promise.all([
    quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList')),
    quiet(deps, scope, 'linked_list_failed', () => deps.state.linkList()),
  ]);
  const split = splitNeeds(snap.view, needsOf(snap.view), secrets === null ? null : new Set(secrets.map((s) => s.name)), links);
  if (split === null) return null;
  const base = baseConfigOf(deps.cfg);
  const cfg = applyBasics(base, snap.view.basics);
  if (snap.view.providers?.icloudPassword !== true && !base.hasApplePassword && (cfg.mail !== null || cfg.dav !== null)) {
    split.needs.unshift({ text: 'iCloud needs its app-specific password', href: `${ACCOUNT_PATH}?id=${ICLOUD_ACCOUNT}` });
  }
  return split.needs;
}

/** The view of the Settings page; `reasons`: why a form of it, or an uploaded file, was refused. */
async function settingsView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot | null, frame: OwnerFrame,
  reasons: readonly string[]): Promise<SettingsPageView> {
  const state = snap !== null && snap.source === 'store' ? 'ok' : snap !== null && snap.source === 'off' ? 'off' : 'unavailable';
  const view = state === 'ok' && snap !== null ? snap.view : null;
  const basics = view?.basics ?? null;
  const base = baseConfigOf(deps.cfg);
  const file = fileBasicsOf(base);
  const now = applyBasics(base, basics);
  const held = BASICS_SWITCHES.map((s) => basics !== null && Object.hasOwn(basics.switches, s));
  const has = [
    ...(file.icloud === null ? [] : [basics !== null && basics.icloud !== null]),
    basics !== null && basics.folders !== null, basics !== null && basics.connections !== null, basics !== null && basics.timeZone !== null,
    ...held,
  ];
  const vars = configVarsOf(deps.env);
  const notInFile = [
    ...((basics?.icloud ?? null) === null && file.icloud !== null ? ['Your iCloud address and sign-in names'] : []),
    ...((basics?.folders ?? null) === null && Object.keys(file.folders).length > 0 ? ['Your iCloud folder names'] : []),
    ...((basics?.connections ?? null) === null && vars.IMAP_MAX_CONNECTIONS !== null ? ['Mail connections at once'] : []),
    ...((basics?.timeZone ?? null) === null && vars.OWNER_TIMEZONE !== null ? ['Your time zone'] : []),
    ...(held.every((x) => x) ? [] : ['Switches for every account that you have not set here']),
  ];
  const problems = state === 'ok' ? snapshotProblems(snap) : [];
  let needs: SettingsPageView['needs'] = null;
  let leftOut: string[] = [];
  if (state === 'ok' && snap !== null) {
    needs = await settingsNeeds(deps, scope, snap);
    const built = await quiet(deps, scope, 'settings_file_failed', () => buildSettingsFile(snap, deps.now(), deps.cfg.hostname));
    if (built === null) problems.push(DOWNLOAD_UNAVAILABLE_PROBLEM);
    else {
      leftOut = [
        ...built.leftOut.sections.map((s) => `The whole part “${Object.hasOwn(SECTION_TEXT, s) ? SECTION_TEXT[s] : s}”`),
        ...built.leftOut.entries,
      ];
    }
  }
  return {
    ...frame, state, problems, ...(reasons.length > 0 ? { reasons } : {}),
    timeZone: {
      value: now.timeZone, onPanel: (basics?.timeZone ?? null) !== null, file: file.timeZone,
      choices: ['UTC', ...Intl.supportedValuesOf('timeZone').filter((z) => z !== 'UTC')],
    },
    switches: BASICS_SWITCHES.map((key) => ({
      key, label: SWITCH_LABELS[key], on: now.flags[key] === true, held: base.switchVars[key] === 'off',
      onPanel: basics !== null && Object.hasOwn(basics.switches, key) ? basics.switches[key] === true : null, file: base.switchVars[key],
    })),
    moved: has.every((x) => x) ? 'all' : has.some((x) => x) ? 'some' : 'none',
    fileRows: fileRows(deps, view), needs, download: { notInFile, leftOut },
  };
}

async function settingsPageRoute(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) =>
    settingsPage(await settingsView(deps, scope, await readSettings(deps, scope), frame, []), nonce));
}

/** The Settings page again after a refused form or file. */
async function settingsRefusedResponse(deps: AppDeps, scope: RequestScope, session: OwnerSession, reasons: readonly string[],
  status: number): Promise<Response> {
  const snap = await readSettings(deps, scope);
  const nonce = newNonce();
  const view = await settingsView(deps, scope, snap, await postFrame(deps, session), reasons);
  return htmlResponse(settingsPage(view, nonce), nonce, { status });
}

// ----- GET /owner/settings/download -----

/**
 * The settings file (R1, R2): the owner's session, never for a request another site makes, served as an attachment that is
 * never rendered. It is built by the settings code, which reads it back with the restore's own code, marked here, and logged
 * without its content.
 */
async function settingsDownload(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  // The session cookie is SameSite=Strict; a browser that says the request comes from elsewhere is refused anyway.
  const site = req.headers.get('Sec-Fetch-Site');
  const origin = req.headers.get('Origin');
  if (site === 'cross-site' || site === 'same-site' || (origin !== null && origin !== deps.cfg.origin)) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  const snap = await readSettings(deps, scope);
  if (snap === null || snap.source !== 'store') {
    return refusedResponse(deps, session, 'settings', SETTINGS_PAGE_PATH, snapshotProblems(snap), 503);
  }
  const now = deps.now();
  let text: string;
  try {
    const built = await buildSettingsFile(snap, now, deps.cfg.hostname);
    text = finishSettingsFile(built.unmarked, await settingsFileMark(env, built.unmarked));
    // What is served is a file this version restores, size included.
    if ('refused' in parseSettingsFile(text)) throw new Error('unreadable');
  } catch (err) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'settings_download_failed', errName: errName(err) });
    return refusedResponse(deps, session, 'settings', SETTINGS_PAGE_PATH, [DOWNLOAD_FAILED_TEXT], 500);
  }
  const h = baseHeaders();
  h.set('Content-Type', 'application/json; charset=utf-8');
  h.set('Content-Disposition', `attachment; filename="pyramid-settings-${new Date(now).toISOString().slice(0, 10)}.json"`);
  h.set('Cache-Control', 'no-store');
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('Content-Security-Policy', "default-src 'none'; sandbox");
  h.set('X-Frame-Options', 'DENY');
  deps.log.info('owner_action', { cid: scope.correlationId, decision: 'settings-download' });
  return new Response(text, { status: 200, headers: h });
}

// ----- the iCloud page (/owner/account?id=icloud) and its connection check -----

interface ICloudPageExtra { check?: ProviderCheckView; reasons?: readonly string[]; typed?: Readonly<Record<string, string>> }

/** The addresses, folders and connections boxes; null when the settings cannot be read, undefined when panel settings are off. */
function icloudBasicsView(cfg: Config, snap: SettingsSnapshot | null, extra: ICloudPageExtra): ICloudBasicsView | null | undefined {
  if (snap !== null && snap.source === 'off') return undefined;
  if (snap === null || snap.source !== 'store') return null;
  const basics = snap.view.basics;
  const file = fileBasicsOf(cfg);
  const identity = (i: ICloudIdentityView | null): ICloudIdentityView | null => (i === null ? null
    : { address: i.address, mailUser: i.mailUser, calendarUser: i.calendarUser, aliases: [...i.aliases] });
  const mine = basics?.icloud ?? null;
  return {
    identity: { value: identity(mine ?? file.icloud), onPanel: mine !== null, file: identity(file.icloud) },
    folders: {
      value: { ...(basics?.folders ?? file.folders) } as Record<string, string>, onPanel: (basics?.folders ?? null) !== null,
      file: { ...file.folders } as Record<string, string>,
    },
    connections: { value: basics?.connections ?? file.connections, onPanel: (basics?.connections ?? null) !== null, file: file.connections },
    check: extra.check ?? null, reasons: extra.reasons ?? [], ...(extra.typed !== undefined ? { typed: extra.typed } : {}),
  };
}

async function icloudPageView(deps: AppDeps, scope: RequestScope, snap: SettingsSnapshot | null, secrets: readonly SealedSecretInfo[] | null,
  frame: OwnerFrame, extra: ICloudPageExtra): Promise<Parameters<typeof accountEditPage>[0]> {
  const boxes = icloudBasicsView(deps.cfg, snap, extra);
  return {
    ...frame, apps: null, capActions: [...QUOTA_ACTIONS] as string[], tokenKeyMissing: !deps.cfg.linkedTokenKeyStrong,
    mode: 'icloud', account: null,
    icloud: iCloudView(applyBasics(baseConfigOf(deps.cfg), snap?.view.basics), snap), icloudPassword: iCloudPasswordView(deps.cfg, snap, secrets),
    ...(boxes !== undefined ? { icloudBasics: boxes } : {}),
  };
}

/** The iCloud page as the answer to a POST: after the connection check, or with a refused form. */
async function icloudPageResponse(deps: AppDeps, scope: RequestScope, session: OwnerSession, extra: ICloudPageExtra,
  status: number): Promise<Response> {
  const [snap, secrets] = await Promise.all([
    readSettings(deps, scope),
    quiet(deps, scope, 'secret_list_failed', () => stateCall(deps.state, 'secretList')),
  ]);
  const nonce = newNonce();
  const view = await icloudPageView(deps, scope, snap, secrets, await postFrame(deps, session), extra);
  return htmlResponse(accountEditPage(view, nonce), nonce, { status });
}

/**
 * The connection check of iCloud itself: as for another account, the check sees settings in which the account is switched on
 * and read-only. The switches for every account still hold. Nothing is read, changed or sent.
 */
async function icloudCheck(deps: AppDeps, scope: RequestScope, session: OwnerSession, snap: SettingsSnapshot | null): Promise<Response> {
  if (snap === null || snap.source !== 'store') return refusedResponse(deps, session, 'accounts', ACCOUNTS_PATH, [CHECK_REFUSED_MESSAGE], 404);
  const checkSnap: SettingsSnapshot = {
    ...snap, view: { ...snap.view, icloud: { enabled: true, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: false } },
  };
  let check: ProviderCheckView;
  try {
    const sctx = { correlationId: scope.correlationId, deadlineAt: Date.now() + CHECK_BUDGET_MS, signal: AbortSignal.timeout(CHECK_BUDGET_MS), log: deps.log };
    const services = await runProviderCheck(overlaid(deps, checkSnap), sctx, ICLOUD_ACCOUNT);
    check = { services: services.map(serviceCheckView), reasons: [] };
    deps.log.info('owner_action', { cid: scope.correlationId, decision: 'provider-check', count: services.filter((s) => !s.ok).length });
  } catch (err) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'provider_check_failed', errName: errName(err) });
    check = { services: [], reasons: [CHECK_FAILED_REASON] };
  }
  return icloudPageResponse(deps, scope, session, { check }, check.reasons.length > 0 ? 422 : 200);
}
