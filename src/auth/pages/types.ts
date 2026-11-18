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

/** The four sections of the owner panel. Adding a page: a new id here, one entry in OWNER_SECTIONS (layout.ts), a page module. */
export type OwnerSection = 'overview' | 'accounts' | 'activity' | 'security';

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
// The exported page functions (implemented in overview.ts, accounts.ts, activity.ts, security.ts; pages.ts re-exports all)
//
//   overviewPage(v: OverviewView, nonce: string): string     GET /owner
//   accountsPage(v: AccountsView, nonce: string): string     GET /owner/accounts
//   activityPage(v: ActivityView, nonce: string): string     GET /owner/activity   (filter form: GET, fields tool, account, outcome, offset)
//   securityPage(v: SecurityView, nonce: string): string     GET /owner/security
//
// Every one is wrapped by the caller with htmlResponse(html, nonce). All forms post to /owner/action with the same
// field names and action names as before ('csrf', 'at', 'action', plus 'grantId', 'credentialId', 'provider').
// Every non-owner page (consent, setup, sign-in, error, client created, link finish) keeps its name and signature (pages.ts).
//
// Query parameters of GET /owner/activity (read by W3, written by the page's form and paging links):
//   tool, account, outcome   the filter ('' or absent = any)
//   offset                   rows skipped (a multiple of page.size); absent = 0
