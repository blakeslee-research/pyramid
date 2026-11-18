// View models of the server-rendered pages (DESIGN §5.1). W3 (src/auth/owner.ts) builds these view models from the
// gateway's state and configuration; W2 (the page modules next to this file) renders them. Pages are pure functions
// from a view model to an HTML string: no I/O, no environment access, and nothing secret is ever part of a view.
// Every string a view carries is untrusted text to the renderer, which escapes it.
import type { Family } from '../../core/config';
import type { AuditEntry, BackupMeta, ControlState, StorageStats } from '../../core/state';

// ---------------------------------------------------------------------------------------------
// Non-owner pages (unchanged)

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

export interface ClientCreatedView { clientId: string; clientSecret: string; rotated: boolean; oldClientRemovalFailed: boolean }

// ---------------------------------------------------------------------------------------------
// Parts shared by the owner pages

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
/** One account's health line: its last successful sign-in and its last error (a code, never upstream text). */
export interface AccountHealthView { account: string; lastOkAt: number | null; lastErrorCode: string | null; lastErrorAt: number | null }

/** One linked-account provider (the legacy m365/gmail link rows). `link` null: not linked; `linkState` null: the DO could not be read. */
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

/**
 * The sections of the owner panel (S2: seven). Adding a page: a new id here, one entry in OWNER_SECTIONS (layout.ts), a page
 * module. The account editor (/owner/account) and the confirm page of a change are shown under the section they belong to.
 */
export type OwnerSection = 'overview' | 'accounts' | 'apps' | 'policy' | 'changes' | 'activity' | 'security';

/**
 * What every owner page needs for its frame: the header (host, session, sign out), the notice banner and the two tokens
 * every form carries (the session's CSRF token and this page's single-use action token, session.ts issueActionToken).
 */
export interface OwnerFrame {
  now: number;
  csrf: string;
  /** Single-use token shared by every form of this rendered page. */
  actionToken: string;
  sessionExpiresAt: number;
  hostname: string;
  /** A fixed notice code from NOTICES (unknown codes render nothing). */
  notice: string | null;
}

// ---------------------------------------------------------------------------------------------
// Overview: is everything working, and the few switches the owner reaches for

export interface OverviewView extends OwnerFrame {
  control: ControlState;
  /** Configuration problems (codes). */
  problems: readonly string[];
  /** How many passkeys are enrolled (fewer than two shows the "add a second passkey" warning). */
  passkeyCount: number;
  /** Per-account sign-in health: null when it could not be read; undefined: not shown. */
  health?: readonly AccountHealthView[] | null;
  /** The state object's storage figures and schema: null could not be read; undefined: not shown. */
  storage?: StorageStats | null;
  /** The accounts at a glance: null could not be read; undefined: not shown. `attention` + `off` + `ok` = `total`. */
  accountsSummary?: { total: number; ok: number; attention: number; off: number } | null;
  /** The newest few audit rows (display only): null could not be read; undefined: not shown. */
  recent?: readonly AuditEntry[] | null;
}

// ---------------------------------------------------------------------------------------------
// Accounts (read-only in S1a)

/** The tool categories an account can serve. */
export type AccountCategory = 'mail' | 'calendar' | 'contacts';
export type AccountOp = 'read' | 'write' | 'send';

/** `ok`: working. `attention`: something needs the owner (reason says what). `off`: switched off or unusable by configuration. */
export interface AccountStatusView { state: 'ok' | 'attention' | 'off'; /** One plain-language sentence. */ reason: string }

/** One service of an account: the connector behind a category and what Claude may do through it (after every policy). */
export interface AccountServiceView {
  category: AccountCategory;
  /** A display name of the connector, e.g. 'iCloud Mail', 'Gmail'. */
  connector: string;
  /** The operations Claude may use here now; empty: none. */
  ops: readonly AccountOp[];
}

/**
 * Today's use of one daily limit by one account. `used` null: that count could not be read ("unavailable"). `limit` null:
 * no limit applies. `action` is the quota action ('send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes',
 * 'contact-writes', 'deletes'); an unknown action is shown as its own text.
 */
export interface AccountUsageView { action: string; used: number | null; limit: number | null }

export interface AccountCardView {
  /** The immutable account id. */
  id: string;
  label: string;
  tags: readonly string[];
  /** The account's primary address, when it has one. */
  address: string | null;
  /** null: the status could not be worked out (shown as "unavailable"). */
  status: AccountStatusView | null;
  services: readonly AccountServiceView[];
  /** The account-wide switches: read-only (no changes at all), draft-only (mail is saved as drafts, never sent). */
  readOnly: boolean;
  draftOnly: boolean;
  /** Today's usage per daily limit, in display order; null: could not be read; empty: nothing is counted for this account. */
  usage: readonly AccountUsageView[] | null;
  /** Sign-in health of this account: null could not be read; undefined: not tracked. */
  health?: AccountHealthView | null;
}

export interface AccountsView extends OwnerFrame {
  /** null: the account configuration could not be read ("unavailable"); [] shows the empty state. */
  accounts: readonly AccountCardView[] | null;
  /** The quota day the usage counts belong to, as 'YYYY-MM-DD' (UTC). */
  usageDay: string;
  /** Configuration problems (codes). */
  problems: readonly string[];
  /** Linked work accounts (the legacy link rows, with their Unlink form); undefined: section not shown. */
  linked?: readonly LinkedAccountView[];
  /** Where mail_update's `remove` sends mail (owner decision 44): null could not be read; undefined: not shown. */
  mailRemove?: 'archive' | 'trash' | null;
  // The rules that apply to every account (read-only).
  families: readonly OwnerFamilyView[];
  allowlist: readonly string[];
  writableSharedCalendars: readonly string[];
  /** Read-only limits; null = an optional daily cap the owner has not set (shown as "no daily cap"). */
  limits: Readonly<Record<string, number | null>>;
  timeZone: string;
  /** S2: adding, switching and signing in accounts; undefined: not shown (the S1a page). */
  manage?: AccountsManageView;
  /** The deployment secret LINKED_TOKEN_KEY is missing or too weak (no sign-in can be stored): the page says so. */
  tokenKeyMissing?: boolean;
}

// ---------------------------------------------------------------------------------------------
// Activity: the audit trail

/**
 * The filter as applied. Every field is '' for "any". The audit rows carry no other filterable field, and the state
 * object lists only the newest N rows (listAudit(limit), N ≤ 500), so W3 filters the rows it got and pages with `offset`.
 * - `tool`: exact tool name. `account`: exact account id ('icloud' also matches rows that carry none).
 * - `outcome`: 'ok' (succeeded), 'failed' (any outcome but ok) or an exact error code.
 */
export interface ActivityFilter { tool: string; account: string; outcome: string }

export interface ActivityView extends OwnerFrame {
  /** The rows of this page, newest first, already filtered and sliced by W3; null: could not be read. */
  rows: readonly AuditEntry[] | null;
  filter: ActivityFilter;
  /** The choices offered by the filter form, taken from the rows read (sorted by W3). */
  choices: { tools: readonly string[]; accounts: readonly string[]; outcomes: readonly string[] };
  /** Paging: rows skipped, rows per page, and whether older rows exist beyond this page (newer ones exist when offset > 0). */
  page: { offset: number; size: number; hasOlder: boolean };
  /** How many of the newest rows were examined to build the list (the state object offers at most 500). */
  examined: number | null;
  /** Backups of what was changed (30 days), newest first: null could not be read; undefined: not shown. */
  backups?: readonly BackupMeta[] | null;
  /** The state object's storage figures: null could not be read; undefined: not shown. */
  storage?: StorageStats | null;
}

// ---------------------------------------------------------------------------------------------
// Security: passkeys, the OAuth client, grants

export interface SecurityView extends OwnerFrame {
  passkeys: readonly OwnerPasskeyView[];
  mode: 'own' | 'cimd';
  /** The active OAuth client id pinned in the state object (own mode); null: none created yet. */
  oauthClientId: string | null;
  cimdClientIds: readonly string[];
  /** The CONFIGURED redirect URIs (DEFAULT + OAUTH_EXTRA_REDIRECT_URI): what a newly created client registers. */
  redirectUris: readonly string[];
  /** Own mode: what the active client actually has registered (null in CIMD mode, or when not looked up). */
  registeredRedirects?: RegisteredRedirectsView | null;
  grants: readonly OwnerGrantView[];
  grantsTruncated: boolean;
  ip: { enforce: boolean; cidrs: readonly string[] };
}

// ---------------------------------------------------------------------------------------------
// S2: the pages that manage settings (Provider apps, the account editor, Policy, Changes, the confirm page)
//
// Every value below is display data built by owner.ts from the stored settings document, the state object and the
// configuration. NOTHING SECRET is ever part of a view: a stored client secret appears only as the time it was stored.

export type ProviderKind = 'google' | 'microsoft';

/** The six switches of an account, as the owner sets them (not the effective result after the deployment's rules). */
export interface SwitchesView { enabled: boolean; read: boolean; write: boolean; send: boolean; readOnly: boolean; draftOnly: boolean }

/** Whether a client secret is stored for an app's current client id: when, or not, or unknown (the list could not be read). */
export type SecretStateView = { state: 'stored'; at: number } | { state: 'missing' } | { state: 'unavailable' };

/** One provider app (a Google or Microsoft OAuth client the owner registered). */
export interface ProviderAppView {
  id: string;
  provider: ProviderKind;
  label: string;
  clientId: string;
  /** Microsoft: common, organizations, consumers, a tenant id or domain. Google: 'google'. */
  authority: string;
  secret: SecretStateView;
  /** The ids of the accounts that sign in through this app. */
  usedBy: readonly string[];
}

/** A part of a settings page that could not be read is null; the rest of the page renders. */
export interface AppsView extends OwnerFrame {
  /** null: the settings could not be read. */
  apps: readonly ProviderAppView[] | null;
  /** The exact redirect address to register at Google and Microsoft: https://<host>/owner/link/callback. */
  redirectUri: string;
  /** How many stored secrets no app refers to any more (offered for deletion); null: unknown. */
  unusedSecrets: number | null;
  /** Settings problems in plain words (a section that could not be read, and so on). */
  problems: readonly string[];
  /** The deployment secret LINKED_TOKEN_KEY is missing or too weak (no app secret or sign-in can be stored): the page says so. */
  tokenKeyMissing?: boolean;
}

/** The sign-in stored for a panel account. */
export type SignInView =
  | { state: 'none' }
  | { state: 'unavailable' }
  | {
    state: 'signed-in';
    /** The display address the provider reported at sign-in. */
    address: string;
    /** 'personal' or 'organisation' when known; null when not recorded. */
    kind: 'personal' | 'organisation' | null;
    since: number;
    updatedAt: number;
    /** The sign-in allows more than the switches need (Pyramid blocks the rest). */
    allowsMore: boolean;
    /** The sign-in lacks a permission an enabled switch needs: sign in again. */
    missing: boolean;
    /** Writing (or sending) is off but the stored sign-in still carries write permission. */
    carriesWrite: boolean;
    /** The sign-in no longer works (refused by the provider, or unreadable): sign in again. */
    broken: boolean;
  };

/** One account managed on the panel (Google or Microsoft), as the Accounts page and the editor show it. */
export interface PanelAccountView {
  id: string;
  label: string;
  app: string;
  /** null: the app it names is missing. */
  appLabel: string | null;
  provider: ProviderKind | null;
  switches: SwitchesView;
  loginHint: string | null;
  signIn: SignInView;
  /** Sign-in is possible now (the app exists and its secret is stored); otherwise `signInBlocked` says why. */
  canSignIn: boolean;
  signInBlocked: string | null;
  /** The account's own send allowlist; null: it has none (only the global list applies). */
  allowlist: readonly string[] | null;
  /** The account's own daily limits (action → limit); absent actions have none of their own. */
  caps: Readonly<Record<string, number>>;
}

/** The iCloud account's panel switches: they can only restrict what the deployment allows. */
export interface ICloudSwitchesView {
  /** null: the iCloud section is not managed by the panel (the deployment's settings apply as they are). */
  switches: SwitchesView | null;
  /** What the deployment allows (the ceiling the switches restrict). */
  ceiling: { read: boolean; write: boolean; send: boolean };
}

/** The Accounts page's management part (S2). Absent on a deployment with panel settings switched off. */
export interface AccountsManageView {
  /** Accounts on the panel; null: the settings could not be read. */
  panelAccounts: readonly PanelAccountView[] | null;
  icloud: ICloudSwitchesView | null;
  /** Whether at least one provider app exists (else Add account points to Provider apps first). */
  hasApps: boolean | null;
  /** Stored sign-ins of accounts that are no longer in the settings (a clean-up was not finished). */
  leftovers: readonly { account: string; provider: ProviderKind; address: string }[] | null;
  /**
   * The stored settings could not be read for sure (the document or its accounts section is unreadable), so which sign-ins
   * are left over is unknown: the page says so and offers no clean-up.
   */
  leftoversUnknown?: boolean;
  /** Panel settings switched off by the deployment (PANEL_SETTINGS=off): nothing can be managed here. */
  panelOff: boolean;
  /**
   * Right after a successful sign-in (?notice=signed-in&account=&kind=&grant=, validated by owner.ts and only for a panel
   * account that exists): which account, what kind, and whether the sign-in allows more than the switches asked for.
   */
  signedIn?: { account: string; kind: 'personal' | 'organisation' | null; extra: boolean } | null;
}

export interface AccountEditView extends OwnerFrame {
  mode: 'add' | 'edit' | 'icloud';
  /** edit: the account (null: it could not be read or does not exist). add: null. */
  account: PanelAccountView | null;
  /** The apps an account can sign in through; null: could not be read. */
  apps: readonly { id: string; label: string; provider: ProviderKind; secretStored: boolean | null }[] | null;
  /** icloud mode: the iCloud switches. */
  icloud?: ICloudSwitchesView | null;
  /** The quota actions a daily limit can be set for, in display order. */
  capActions: readonly string[];
  /** The deployment secret LINKED_TOKEN_KEY is missing or too weak (no sign-in can be stored): the page says so. */
  tokenKeyMissing?: boolean;
}

/** The global rules (Policy page). */
export interface PolicyView extends OwnerFrame {
  /** false: the panel does not manage the rules yet; the deployment's values are shown and the first change copies them in. */
  managed: boolean;
  /** null: could not be read. */
  allowlist: readonly string[] | null;
  /** action → limit; absent actions have no limit. null: could not be read. */
  caps: Readonly<Record<string, number>> | null;
  sharedCalendars: readonly string[] | null;
  /** The accounts with their own lists or limits (shown with a link to edit them). null: could not be read. */
  accounts: readonly { id: string; label: string; allowlist: readonly string[] | null; caps: Readonly<Record<string, number>> }[] | null;
  capActions: readonly string[];
  /** The deployment's own limits (LIMIT_*_PER_DAY) by quota action, which still apply on top of the panel's (null: none set). */
  deploymentCaps: Readonly<Record<string, number | null>>;
  /**
   * The deployment ceilings that also limit the panel's lists (Config.legacyCeilings): `recipients` is OUTBOUND_ALLOWLIST,
   * `calendars` CALENDAR_WRITE_SHARED; null = that variable is not set (no ceiling); an empty list = set and empty (nobody,
   * none). Absent: no ceiling is shown.
   */
  ceilings?: { recipients: readonly string[] | null; calendars: readonly string[] | null };
  problems: readonly string[];
}

/** One readable line of a change: what, before, after (plain words; never a secret). */
export interface ChangeLineView { what: string; before: string | null; after: string | null }

/** One revision in the change log. */
export interface ChangeRowView {
  rev: number;
  at: number;
  /** The summary written when the change was applied (plain words). */
  summary: string;
  /** The revision this change undid, if it was an undo. */
  undoOf: number | null;
  /** Whether undo is offered (never for the oldest kept revision). */
  canUndo: boolean;
  /** Whether this is the newest revision (the head). */
  head: boolean;
}

export interface ChangesView extends OwnerFrame {
  /** Newest first; null: the history could not be read. */
  rows: readonly ChangeRowView[] | null;
  /** Paging: `before` is the rev this page starts below (null: from the newest); `older` the value for the next page. */
  page: { before: number | null; size: number; older: number | null };
  /** The change whose readable diff is shown (?rev=N), with its lines; lines null: could not be worked out. */
  selected: { rev: number; at: number; summary: string; lines: readonly ChangeLineView[] | null } | null;
}

/** What the confirm page of a change shows, and what its form posts back. */
export interface PlanView extends OwnerFrame {
  section: OwnerSection;
  /** The summary of the change (plain words, built by the settings code). */
  summary: string;
  /** 'widen': the change lets Claude do more and needs the passkey. */
  direction: 'narrow' | 'widen';
  hash: string;
  lines: readonly ChangeLineView[];
  /** The hidden fields that say what to change, posted again on confirm. Never a secret. */
  fields: Readonly<Record<string, string>>;
  /** The change stores a client secret: the confirm form asks for it once more (it is never shown back). */
  secretAgain: boolean;
  /** widen: the passkey request options for the step-up (bound to `hash`). */
  stepUp: unknown;
  /**
   * What the change adds to a panel list (a send list or the shared calendars) that a deployment ceiling (OUTBOUND_ALLOWLIST,
   * CALENDAR_WRITE_SHARED) keeps out, so it has no effect while that ceiling stands. Absent or empty: none.
   */
  ceilingKept?: readonly string[];
  /** A fixed sentence above the plan (someone else's change landed first, the passkey check failed, ...); null: none. */
  message: string | null;
  /** Where Cancel leads (a fixed panel path). */
  back: string;
  /**
   * How many changed settings the lines above do not show (lines past the cut, a changed minReader, a section or field this
   * version does not know). Above 0 the page says so plainly above the confirm button. Absent: 0.
   */
  unlisted?: number;
  /** The change removes an account: the page says the clean-up step that follows and what it deletes. Absent or null: not one. */
  removal?: { provider: ProviderKind | null } | null;
}

/** A change that cannot be made: the reasons in plain words. */
export interface PlanRefusedView extends OwnerFrame { section: OwnerSection; reasons: readonly string[]; back: string }

/** After an account was removed from the settings: the clean-up step, or its result. */
export interface RemoveCleanupView extends OwnerFrame {
  account: string;
  provider: ProviderKind | null;
  /** The app the account signed in through (posted with the clean-up so a Google sign-in can be withdrawn); null: unknown. */
  app: string | null;
  /** null: the clean-up has not run yet (the page offers it). */
  result: null | {
    /** Rows deleted per kind. */
    counts: Readonly<Record<string, number>>;
    /**
     * Google: whether the sign-in was withdrawn at Google; null: not attempted (not Google, or nothing stored); 'shared':
     * not withdrawn because another account here uses the same Google sign-in (the purge still ran).
     */
    revoked: boolean | 'shared' | null;
  };
}

// ---------------------------------------------------------------------------------------------
// The exported page functions (implemented in overview.ts, accounts.ts, activity.ts, security.ts; pages.ts re-exports all)
//
//   overviewPage(v: OverviewView, nonce: string): string     GET /owner
//   accountsPage(v: AccountsView, nonce: string): string     GET /owner/accounts
//   activityPage(v: ActivityView, nonce: string): string     GET /owner/activity   (filter form: GET, fields tool, account, outcome, offset)
//   securityPage(v: SecurityView, nonce: string): string     GET /owner/security
//
//   appsPage(v: AppsView, nonce)                    GET /owner/apps
//   accountEditPage(v: AccountEditView, nonce)      GET /owner/account?id=<account> | ?new=1 | ?id=icloud
//   policyPage(v: PolicyView, nonce)                GET /owner/policy
//   changesPage(v: ChangesView, nonce)              GET /owner/changes?before=<rev>&rev=<rev>
//   planPage(v: PlanView, nonce)                    POST /owner/settings/plan (and a re-plan from POST /owner/settings/apply)
//   planRefusedPage(v: PlanRefusedView, nonce)      a change that cannot be made
//   removeCleanupPage(v: RemoveCleanupView, nonce)  after removing an account; POST /owner/account/remove-cleanup
//
// Every one is wrapped by the caller with htmlResponse(html, nonce). The S1a forms post to /owner/action with the same
// field names and action names as before ('csrf', 'at', 'action', plus 'grantId', 'credentialId', 'provider'). Every
// settings form posts to /owner/settings/plan with 'csrf', 'at', 'edit' and the edit's own fields (layout.ts settingsForm;
// the field grammar is owner.ts SETTINGS_FIELDS). planPage and planRefusedPage live in changes.ts, removeCleanupPage in
// account-edit.ts.
// Every non-owner page (consent, setup, sign-in, error, client created, link finish) keeps its name and signature (pages.ts).
//
// Query parameters of GET /owner/activity (read by W3, written by the page's form and paging links):
//   tool, account, outcome   the filter ('' or absent = any)
//   offset                   rows skipped (a multiple of page.size); absent = 0
