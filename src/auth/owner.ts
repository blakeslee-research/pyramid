// /owner* (DESIGN §3 route table, §2.1, §2.5; SEC-9, SEC-45, SEC-48, SEC-55).
// Sign-in is a passkey assertion that mints a fresh session; every state-changing endpoint requires the session,
// Origin = cfg.origin and the session's CSRF token (forms: x-www-form-urlencoded; WebAuthn: application/json).
// Owner forms also carry a single-use action token, claimed in the DO on use, so a reloaded result page or a stale
// form cannot repeat an action. Nothing here can change the allowlist, capability flags, policies or limits. The one
// stored preference it sets, where mail_update's `remove` sends mail (Archive or Trash, owner decision 44), widens
// nothing: agents can already reach both folders with `trash` and `moveTo`, and neither deletes anything.
import { getGatewayConfigFor } from '../config/load';
import type { GatewayConfig } from '../config/schema';
import type { AppDeps, RequestScope } from '../core/context';
import type { Env } from '../core/env';
import { ERROR_MESSAGES } from '../core/errors';
import { FAMILIES, isLinkable, LINKED_FAMILY, LINKED_PROVIDERS } from '../core/config';
import { POLICY_QUOTA_ACTIONS, policyForBinding, type CapScope, type PolicyCap } from '../core/policy';
import {
  stateCall, type AccountHealth, type AuditEntry, type ControlState, type LinkInfo, type MailRemoveTarget, type QuotaItem,
} from '../core/state';
import { bindingStatusesWith, visibleBindings, type BindingStatus, type StatusReads, type VisibleBinding } from '../gateway/accounts';
import { isStateMethodMissing } from '../gateway/account-state';
import { forgetAccessTokens } from '../gateway/oauth/access';
import { PROVIDER_NAMES } from '../gateway/oauth/providers';
import { linkCallback, linkFinish, linkStart } from './link-account';
import { sha256Hex } from '../core/crypto';
import { baseHeaders, htmlResponse, jsonResponse, newNonce } from '../core/http';
import { LIMITS } from '../core/limits';
import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import {
  errName, hasMediaType, isSameOrigin, jsonPostGate, methodNotAllowed, notFound, readJsonObject, readTextLimited,
} from './edge';
import { ipKey } from './ip';
import {
  NOTICES, accountsPage, activityPage, clientCreatedPage, errorPage, loginPage, overviewPage, securityPage,
} from './pages';
import type {
  AccountCardView, AccountHealthView, AccountOp, AccountServiceView, AccountStatusView, AccountUsageView, ActivityFilter,
  LinkedAccountView, OwnerFrame, OwnerGrantView, RegisteredRedirectsView,
} from './pages/types';
import { authenticationOptions, checkAuthentication, checkRegistration, credentialName, registrationOptions } from './passkey';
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
const SMALL_JSON_MAX = 2048;
const WEBAUTHN_JSON_MAX = 16 * 1024;
const GRANT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CREDENTIAL_ID_RE = /^[A-Za-z0-9_-]{1,512}$/;
const BACKUP_PATH_RE = /^\/owner\/backup\/([1-9][0-9]{0,15})$/;
export const OWNER_ACTIONS = [
  'logout', 'client-rotate', 'grant-revoke', 'grants-revoke-all', 'kill-on', 'kill-off', 'circuit-reset',
  'passkey-delete', 'connect-arm', 'connect-disarm', 'linked-unlink', 'mail-remove-archive', 'mail-remove-trash',
] as const;
export type OwnerAction = (typeof OWNER_ACTIONS)[number];

// The panel's four pages (src/auth/pages/layout.ts OWNER_SECTIONS). Every GET page goes through `ownerPageResponse`, so the
// session check, the sign-in redirect and the response headers are one code path.
const OVERVIEW_PATH = '/owner';
const ACCOUNTS_PATH = '/owner/accounts';
const ACTIVITY_PATH = '/owner/activity';
const SECURITY_PATH = '/owner/security';
/** The page each action's form lives on: after the action the owner is sent back there (with the result as a notice code). */
const ACTION_HOME: Readonly<Record<OwnerAction, string>> = Object.freeze({
  logout: '/owner/login',
  'kill-on': OVERVIEW_PATH, 'kill-off': OVERVIEW_PATH, 'circuit-reset': OVERVIEW_PATH, 'connect-arm': OVERVIEW_PATH, 'connect-disarm': OVERVIEW_PATH,
  'mail-remove-archive': ACCOUNTS_PATH, 'mail-remove-trash': ACCOUNTS_PATH, 'linked-unlink': ACCOUNTS_PATH,
  'client-rotate': SECURITY_PATH, 'grant-revoke': SECURITY_PATH, 'grants-revoke-all': SECURITY_PATH, 'passkey-delete': SECURITY_PATH,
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
    case '/owner/action': return m === 'POST' ? ownerAction(req, env, deps, scope) : methodNotAllowed('POST');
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
// linkList 1 only when a linked-mail account's status needs it. The session lookup and the edge's control read come before.
async function overview(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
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
      ...frame,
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
// getMailRemoveDefault 1 = 10; the control state comes from the scope (the edge read it), else one getControl.
async function accounts(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const { cfg, state } = deps;
    const control = once(() => (scope.control !== undefined ? Promise.resolve(scope.control) : state.getControl()));
    const [acc, mailRemove] = await Promise.all([gatherAccounts(deps, scope, control, true), readMailRemove(deps, scope)]);
    // The legacy link rows (m365, gmail), display only. The account id of a work account of kind p is p.
    const linked: LinkedAccountView[] = LINKED_PROVIDERS.map((p) => {
      const l = acc.links?.find((x) => x.account === p);
      return {
        provider: p, name: PROVIDER_NAMES[p], address: cfg.linked[p]?.address ?? null, linkable: isLinkable(cfg, p),
        enabled: cfg.effective[LINKED_FAMILY[p]] === true,
        link: l === undefined ? null : { address: l.address, linkedAt: l.linkedAt, updatedAt: l.updatedAt },
        linkStateUnavailable: acc.links === null,
      };
    });
    return accountsPage({
      ...frame,
      accounts: acc.cards,
      usageDay: new Date(deps.now()).toISOString().slice(0, 10),
      problems: cfg.problems,
      linked,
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
    linked: async () => new Set((await linkRows()).map((l) => l.account)),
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
      status: accountStatus(mine.map((x) => x.status), services, h ?? null, healthRows !== null),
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

/**
 * One account's status from its bindings' statuses (null: that read failed), what it may do and its health. `off`: nothing is
 * switched on, or the configuration cannot be used; `attention`: the owner has something to do; null: could not be worked out.
 */
function accountStatus(statuses: readonly (BindingStatus | null)[], services: readonly AccountServiceView[], health: AccountHealth | null,
  healthKnown: boolean): AccountStatusView | null {
  if (services.length === 0) return { state: 'off', reason: 'No service is set up for this account.' };
  if (services.every((s) => s.ops.length === 0)) return { state: 'off', reason: 'Every ability of this account is switched off.' };
  if (statuses.includes('config_problem')) return { state: 'off', reason: 'Its configuration has a problem, so Claude cannot use it (see the configuration problems).' };
  if (statuses.includes('not_linked')) return { state: 'attention', reason: 'Not linked yet: no sign-in is stored for this account.' };
  if (statuses.includes('relink_required')) return { state: 'attention', reason: 'The sign-in no longer works: link this account again.' };
  if (statuses.includes('insufficient_scope')) return { state: 'attention', reason: 'The sign-in lacks a permission it needs: link this account again.' };
  if (statuses.includes('circuit_open') || health?.circuit.open === true) {
    return { state: 'attention', reason: 'Paused after repeated sign-in failures. Fix the password, then reset the breaker on the Overview page.' };
  }
  if (health !== null && health.lastErrorAt !== null && (health.lastOkAt === null || health.lastErrorAt > health.lastOkAt)) {
    return { state: 'attention', reason: `Its most recent attempt to sign in failed (${health.lastErrorCode ?? 'unknown'}).` };
  }
  if (statuses.includes(null) || !healthKnown) return null;
  return { state: 'ok', reason: 'Working.' };
}

// Activity. Durable Object calls: listAudit 1 (the newest 500 rows), listBackups 1, storageStats 1 = 3, whatever the filter.
async function activity(req: Request, url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return ownerPageResponse(req, url, deps, async (frame, nonce) => {
    const q = parseActivityQuery(url);
    if (q === null) {
      deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'activity_query' });
      return htmlResponse(errorPage('That filter is not valid.', nonce, { href: ACTIVITY_PATH, text: 'Back to the activity log' }), nonce, { status: 400 });
    }
    const { state } = deps;
    const [audit, backups, storage] = await Promise.all([
      quiet(deps, scope, 'audit_failed', () => state.listAudit(ACTIVITY_READ_ROWS)),
      quiet(deps, scope, 'backups_failed', () => state.listBackups(ACTIVITY_BACKUP_ROWS)),
      quiet(deps, scope, 'storage_stats_failed', () => state.storageStats()),
    ]);
    const { filter, offset } = q;
    const accountOf = (a: AuditEntry): string => a.account ?? 'icloud';
    // Bounded in-memory filtering of the rows listAudit returned: at most 500 rows, then one page of them.
    const matching = (audit ?? []).filter((a) => (filter.tool === '' || a.tool === filter.tool)
      && (filter.account === '' || accountOf(a) === filter.account)
      && (filter.outcome === '' || (filter.outcome === 'failed' ? a.outcome !== 'ok' : a.outcome === filter.outcome)));
    const distinct = (f: (a: AuditEntry) => string): string[] => [...new Set((audit ?? []).map(f))].sort();
    return activityPage({
      ...frame,
      rows: audit === null ? null : matching.slice(offset, offset + ACTIVITY_PAGE_SIZE),
      filter,
      choices: { tools: distinct((a) => a.tool), accounts: distinct(accountOf), outcomes: distinct((a) => a.outcome) },
      page: { offset, size: ACTIVITY_PAGE_SIZE, hasOlder: matching.length > offset + ACTIVITY_PAGE_SIZE },
      examined: audit === null ? null : audit.length,
      backups,
      storage,
    }, nonce);
  });
}

/**
 * The Activity page's query string, strictly: the known fields `tool`, `account`, `outcome` and `offset` each at most once,
 * each in the exact grammar of the thing it names (a tool name, an account id, `ok`, `failed` or an error code; a page offset
 * that is a multiple of the page size within the rows read), and the whole query string bounded. Anything else about a known
 * field → null (the page answers 400, nothing is read). Unknown parameter names are ignored, as they are on every owner page.
 */
function parseActivityQuery(url: URL): { filter: ActivityFilter; offset: number } | null {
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
  if (tool === null || account === null || outcome === null || offset === null) return null;
  return { filter: { tool, account, outcome }, offset: offset === '' ? 0 : Number(offset) };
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
      return back((await state.deleteCredential(id)) ? 'passkey-deleted' : 'passkey-last');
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
  }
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
  const options = await registrationOptions(deps, 'add-passkey', checked.session.tokenHash, await ipKey(scope.clientIp));
  return jsonResponse(200, { options });
}

async function passkeyVerify(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const checked = await jsonWithCsrf(req, deps, scope, WEBAUTHN_JSON_MAX);
  if (!checked.ok) return checked.response;
  const reg = await checkRegistration(deps, checked.body.response, 'add-passkey', checked.session.tokenHash);
  if (!reg.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: reg.reason });
    return jsonResponse(400, { error: 'registration_failed' });
  }
  const outcome = await state.enrollCredential({ mode: 'add', credential: { ...reg.credential, name: credentialName(checked.body.name, deps.now()) } });
  if (!outcome.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: outcome.reason });
    return jsonResponse(409, { error: outcome.reason });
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
