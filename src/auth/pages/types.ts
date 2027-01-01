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
 * The sections of the owner panel (eleven). Adding a page: a new id here, one entry in OWNER_SECTIONS (layout.ts), a page
 * module. The account editor (/owner/account), the tool and preset editors (/owner/tool, /owner/preset) and the confirm page
 * of a change are shown under the section they belong to.
 */
export type OwnerSection = 'overview' | 'accounts' | 'apps' | 'policy' | 'tools' | 'web-tools' | 'mail-filter' | 'settings' | 'changes' | 'activity' | 'security';

/**
 * Whether the mail filter hides anything of one account's mail: 'on' (it does), 'off' (no filter applies), 'unreadable' (the
 * stored filter settings cannot be read, so Claude reads no mail), 'unavailable' (the settings could not be read just now).
 */
export type MailFilterStateView = 'on' | 'off' | 'unreadable' | 'unavailable';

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
  /**
   * The stored mail filter settings were read but cannot be applied: the Overview and Accounts pages (ownerShell) show one
   * plain warning that Claude cannot read mail until that is undone. Absent or false: nothing is shown. It also applies
   * under the deployment's switch-off, which keeps the mail filter.
   */
  mailFilterUnreadable?: boolean;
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
  /** Per mail account, whether the mail filter applies; null could not be worked out; undefined: not shown. */
  mailFilter?: readonly { id: string; label: string; state: MailFilterStateView }[] | null;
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
  /** Whether the mail filter applies to this account's mail; undefined: it has no mail (nothing is shown). */
  mailFilter?: MailFilterStateView;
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

/**
 * S3: how the paged read (auditQuery) is shown. Absent on the view: the page was built from the newest-500 read of S2 (the
 * fallback while the storage object still runs older code), with S2's wording and its `page` offsets.
 */
export interface ActivityPagedView {
  /** The `before` this page starts below (null: from the newest call). */
  before: number | null;
  /** The `before` of the "Older" link (the lowest call number looked at); null: nothing older is stored. */
  older: number | null;
  /** When the oldest call this page looked at happened (ms; auditQuery's scannedToAt): set whenever `older` is; null when
   *  nothing older remains (or, defensively, when not known). */
  searchedBackTo: number | null;
  /** The oldest stored call was looked at: nothing older remains. */
  reachedStart: boolean;
}

/**
 * What a tool name in an audit row means, for the Tool column: a row's tool is `<base>` or, when the call used another name
 * than the built-in one, `<base>/<called>` (src/mcp/audit.ts). `presets`: the current preset names; `renamed`: the current name
 * of each renamed built-in, by its built-in name.
 */
export interface ActivityToolInfo {
  presets: readonly string[]; renamed: Readonly<Record<string, string>>;
  /** Each current preset's built-in (its default name), by the preset's name; absent: every preset name reads as a preset of the row's tool. */
  presetBases?: Readonly<Record<string, string>>;
}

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
  /** S3: the paged read's paging and reach; absent: the S2 newest-500 read. */
  paged?: ActivityPagedView;
  /** S3: what a `<base>/<called>` tool value means (the current presets and renames); absent: every called name reads as a preset. */
  toolInfo?: ActivityToolInfo;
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
  /** S5a: the accounts at other providers; absent: not shown. */
  providers?: ProviderManageView;
}

export interface AccountEditView extends OwnerFrame {
  mode: 'add' | 'edit' | 'icloud';
  /** edit: the account (null: it could not be read or does not exist). add: null. */
  account: PanelAccountView | null;
  /** The apps an account can sign in through; null: could not be read. */
  apps: readonly { id: string; label: string; provider: ProviderKind; secretStored: boolean | null }[] | null;
  /** icloud mode: the iCloud switches. */
  icloud?: ICloudSwitchesView | null;
  /** S5a, icloud mode: which app-specific password is in use; null: the settings could not be read; absent: not shown. */
  icloudPassword?: ICloudPasswordView | null;
  /** S5b, icloud mode: the address, sign-in names, folders and connection count; null: the settings could not be read;
   *  absent: not shown. */
  icloudBasics?: ICloudBasicsView | null;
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

/** A sentence on the confirm page about what a change will do, and the list it introduces (rules in plain words). */
export interface PlanWarning { text: string; items?: readonly string[] }

/** What the confirm page of a change shows, and what its form posts back. */
export interface PlanView extends OwnerFrame {
  section: OwnerSection;
  /** The summary of the change (plain words, built by the settings code). */
  summary: string;
  /** 'widen': the change lets Claude do more and needs the passkey. */
  direction: 'narrow' | 'widen';
  /** widen: the sentence that says why the passkey is asked, when the general one would not (absent or null: that one). */
  widenText?: string | null;
  /** What the change will do that its lines alone do not say (the mail filter). Absent or empty: nothing. */
  warnings?: readonly PlanWarning[];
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
  removal?: { provider: ProviderKind | null; password?: boolean } | null;
  /** S3: a tool or preset change: what Claude will see afterwards (the planned state). Absent or null: not a tools change. */
  preview?: ToolPlanPreview | null;
  /** S4: a web tool change: what will be sent where and what Claude will read (the planned state). Absent or null: not one. */
  web?: WebPlanPreview | null;
  /** S4: the label of the field that asks for a secret again (absent: 'Client secret'). */
  secretLabel?: string;
  /** S5a: a change to a password account or the iCloud password: where the password goes and what Claude may do. */
  provider?: ProviderPlanPreview | null;
  /** S5b: the change restores a settings file: the page is the restore check page (./restore), always with the passkey. */
  restore?: RestorePlanView;
  /** S5b: the file's canonical text, posted again on confirm (then the form is multipart, to the restore apply route). */
  file?: string;
}

/** A change that cannot be made: the reasons in plain words. */
export interface PlanRefusedView extends OwnerFrame {
  section: OwnerSection; reasons: readonly string[]; back: string;
}

/** After an account was removed from the settings: the clean-up step, or its result. */
export interface RemoveCleanupView extends OwnerFrame {
  account: string;
  provider: ProviderKind | null;
  /** The app the account signed in through (posted with the clean-up so a Google sign-in can be withdrawn); null: unknown. */
  app: string | null;
  /** S5a: the account signed in with a password (an account at another provider), not through an app. */
  password?: boolean;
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
// S3: tools (the Tools page, the tool editor, the preset editor) and the preview of what Claude will see
//
// Every string in these views that the owner typed (a tool name, a description, a fixed value) is untrusted text to the
// renderer, which escapes it wherever it appears: in markup, in attributes, in form values and inside <pre>. Nothing secret.

/** One reading of "can Claude use this right now": yes, or no with the reason in plain words. */
export type ToolUsableView = { ok: true } | { ok: false; reason: string };

/** What Claude sees for one tool, exactly as the tool list would carry it, and whether Claude can use it now. */
export interface ToolPreviewView {
  name: string;
  title: string;
  /** The description as Claude reads it, including the fixed sentences the code adds. */
  description: string;
  /** The input schema as published (a JSON value; shown as JSON). */
  inputSchema: unknown;
  /** false: the tool is not in Claude's list at all (a hidden built-in). */
  listed: boolean;
  usable: ToolUsableView;
}

/** The planned state of the tool or preset a change touches, for the confirm page. */
export interface ToolPlanPreview {
  /** A short heading, e.g. 'Preset send_to_accountant' (identifiers only). */
  heading: string;
  /** What Claude sees after the change; null: the change removes the preset (the note says so). */
  after: ToolPreviewView | null;
  note: string;
}

/** The groups the Tools page lists the built-in tools in ('core': the two tools every conversation has). */
export type ToolCategoryName = 'core' | 'mail' | 'calendar' | 'contacts';

/** One preset, as a line under its built-in. `fixed` is one readable line per fixed argument (a value as text). */
export interface ToolPresetView {
  name: string;
  /** The built-in's default name (the preset's base) and its name now. */
  base: string;
  baseName: string;
  description: string;
  fixed: readonly { key: string; value: string }[];
  blocked: readonly string[];
  usable: ToolUsableView;
}

/** One built-in tool with what the owner changed about it. */
export interface ToolRowView {
  /** The built-in's default name, which never changes and identifies it. */
  base: string;
  category: ToolCategoryName;
  /** The name Claude sees now; `renamed`: it differs from the default. */
  name: string;
  renamed: boolean;
  title: string;
  /** The description in force (the owner's, or the built-in one); `redescribed`: it is the owner's. */
  description: string;
  redescribed: boolean;
  /** The built-in description (what "restore" brings back); '' when it cannot be told. */
  defaultDescription: string;
  hidden: boolean;
  /** Whether Claude could use it now were it shown (accounts, switches and rules). */
  usable: ToolUsableView;
  presets: readonly ToolPresetView[];
  /** Presets can be based on it (the 18 category tools; not the two core tools). */
  canPreset: boolean;
}

export interface ToolsPageView extends OwnerFrame {
  /** null: the settings could not be read. */
  tools: readonly ToolRowView[] | null;
  /** The stored tools settings cannot be read: every tool is hidden until that is undone. */
  failClosed: boolean;
  /** Settings problems in plain words. */
  problems: readonly string[];
  /** Panel settings switched off by the deployment (PANEL_SETTINGS=off): nothing can be changed here. */
  settingsOff: boolean;
  /** Right after a preset was saved (?saved=<name>, validated): which, and whether its built-in can be hidden now. */
  saved: { preset: string; base: string; baseName: string; baseHidden: boolean } | null;
  /**
   * What the stored settings hold that this version switched off: presets that no longer fit their built-in (each can be removed
   * here), and built-ins whose own name or description could not be used (the built-in text is shown). Absent or empty: nothing.
   */
  dropped?: { presets: readonly string[]; builtins: readonly { base: string; name: string }[] };
}

/**
 * A refused tool-name or tool-description form shown as the editor again: the reasons in plain words and what was typed (the
 * field the refused form carried; the other keeps its value). Only the owner who typed them sees these values; nothing is stored.
 */
export interface ToolEditRefusal { reasons: readonly string[]; name?: string; description?: string }

export interface ToolEditView extends OwnerFrame {
  /** null: the built-in is unknown or the settings could not be read. */
  row: ToolRowView | null;
  /** What Claude sees now. */
  preview: ToolPreviewView | null;
  failClosed: boolean;
  problems: readonly string[];
  settingsOff: boolean;
  /** A refused form of this editor, shown again with what was typed; absent: the editor as it is stored. */
  refused?: ToolEditRefusal;
}

/** How an argument is entered in the preset form (chosen from the argument's JSON type). */
export type ToolArgKind = 'text' | 'longtext' | 'boolean' | 'integer' | 'number' | 'enum' | 'lines' | 'account' | 'accounts' | 'json';

/** One fixable argument of a preset's built-in, as the form shows it. */
export interface ToolArgView {
  key: string;
  /** The built-in refuses a call without it (it cannot be removed, only fixed or left to Claude). */
  required: boolean;
  /** The built-in tool's own description of the argument ('' when it has none). */
  description: string;
  kind: ToolArgKind;
  /** enum: the allowed values. */
  options?: readonly string[];
  min?: number;
  max?: number;
  maxLength?: number;
  /** What the form holds now: Claude sets it, it is fixed to `value`, or Claude cannot set it. */
  mode: 'claude' | 'value' | 'blocked';
  /** The fixed value in the form of the input (text; ids and entries one per line; JSON for 'json'); '' when none. */
  value: string;
}

export interface PresetFormView {
  /** The preset's name before this edit ('' when it is new); posted as `previous` so a rename keeps its history. */
  previous: string;
  name: string;
  base: string;
  baseName: string;
  baseTitle: string;
  /** The built-in's own description (code text), for reference above the preset's own. */
  baseDescription: string;
  description: string;
  args: readonly ToolArgView[];
  /** 'send-only-to': the guided form (the recipient fixed, cc and bcc removed). */
  guide: 'send-only-to' | null;
}

export interface PresetEditView extends OwnerFrame {
  /** 'new' without a chosen base: the page offers the bases (`bases`). 'unavailable': the preset or base is unknown, or unreadable. */
  mode: 'new' | 'edit' | 'unavailable';
  form: PresetFormView | null;
  /** The category tools a preset can be based on (mode 'new' without a base). */
  bases: readonly { base: string; name: string; title: string }[];
  /** The configured accounts (for an argument that names accounts). */
  accounts: readonly { id: string; label: string }[];
  /** What Claude sees of the preset now (an existing preset); null for a new one. */
  preview: ToolPreviewView | null;
  failClosed: boolean;
  problems: readonly string[];
  settingsOff: boolean;
  /** A refused preset form shown as the editor again (`form` holds what was typed); absent: the editor as it is stored. */
  refused?: { reasons: readonly string[] };
}

// ---------------------------------------------------------------------------------------------
// The mail filter (GET /owner/mail-filter and the answer of POST /owner/mail-filter/test)
//
// Rule values, folder names, account labels and everything typed into the test box are owner-typed or mail-derived text:
// the renderer escapes every one of them wherever it appears.

/** One rule of a filter policy, as the numbered list shows it. */
export interface MailFilterRuleView {
  /** Its position in the list, from 0 (what the Remove form posts). */
  index: number;
  kind: 'address' | 'domain' | 'folder' | 'subject';
  value: string;
  effect: 'block' | 'allow';
  /** address and domain rules only: the sender, or anyone on the message; null for the others. */
  field: 'from' | 'any' | null;
  /** The digest of the rule (what the Remove form posts, so a stale page cannot remove another rule). */
  digest: string;
}

/** The filter settings of one target: all accounts without their own ('*'), or one account. */
export interface MailFilterPolicyView {
  mode: 'block' | 'allow';
  rules: readonly MailFilterRuleView[];
  /** The ids of the ticked built-in categories. */
  categories: readonly string[];
  ai: boolean;
  /** This account's own daily cap of AI checks; null: only the overall budget applies. */
  aiDailyCalls: number | null;
}

/** One mail account in the page's list. */
export interface MailFilterAccountView {
  id: string;
  label: string;
  /** It has settings of its own (otherwise it uses the settings for all accounts). */
  own: boolean;
  /** Whether a filter applies to it now. */
  state: MailFilterStateView;
  /** One plain line of what applies (empty when unknown). */
  summary: string;
  /** Today's AI checks of this account and times a message of it was withheld; null: could not be read. */
  aiUsed: number | null;
  withheld: number | null;
  /** How many of those could not be checked (the AI was unavailable, for example), rather than hidden; null: could not be read. */
  unchecked: number | null;
}

/** A built-in category as the page offers it. */
export interface MailFilterCategoryView { id: string; label: string; catches: string }

/** The AI settings that apply to every account. */
export interface MailFilterAiView {
  model: 'clef-flash' | 'clef-2';
  dailyCalls: number;
  threshold: number;
  /** The deployment has the Workers AI binding. */
  connected: boolean;
  /** AI checking is on for some account, or for the settings for all accounts. */
  inUse: boolean;
  /** What the chosen daily budget costs on the chosen model, in plain words; null: not known. */
  cost: string | null;
  /** The budget is more than the model's free daily allowance covers. */
  exceedsFree: boolean;
}

/** The answer of the test box. */
export interface MailFilterTestResultView {
  /** 'unchecked': the AI would have to judge it and could not, so a real message like it would stay hidden. */
  outcome: 'hidden' | 'shown' | 'unchecked';
  /** e.g. 'Would be hidden: rule 3 (domain bank.example)'. */
  headline: string;
  /** Further plain sentences (what was not tested, scores); may be empty. */
  notes: readonly string[];
}

/** The test box: what it holds now and, after a test, the answer or why the form was refused. */
export interface MailFilterTestView {
  account: string;
  from: string;
  subject: string;
  text: string;
  result: MailFilterTestResultView | null;
  reasons: readonly string[];
}

export interface MailFilterPageView extends OwnerFrame {
  /** S5a: the mail accounts at other providers (labels), and those among them no filter applies to. Absent: none exists. */
  providerMail?: { accounts: readonly string[]; unfiltered: readonly string[] };
  /**
   * The state of the mail filter itself: 'none': no filter is stored (Claude sees all mail it may read); 'stored': a readable
   * filter is stored; 'unreadable': one is stored but cannot be applied (Claude reads no mail); 'unavailable': the settings
   * could not be read just now.
   */
  settings: 'none' | 'stored' | 'unreadable' | 'unavailable';
  /** Panel settings are switched off by the deployment (PANEL_SETTINGS=off): the filter above still applies, and nothing
   *  can be changed. Absent or false: the switch is on. */
  switchedOff?: boolean;
  /** The Gmail accounts whose settings hold a folder rule for `archive`, which hides nothing there. Absent or empty: none. */
  gmailArchive?: readonly string[];
  /** The mail accounts; null: the account configuration could not be read. */
  accounts: readonly MailFilterAccountView[] | null;
  /** What the editor part shows: '*' (all accounts without their own settings) or an account id. */
  target: string;
  /** The settings that apply to `target` now; null: not known (unreadable, unavailable, or an unknown account). */
  policy: MailFilterPolicyView | null;
  categories: readonly MailFilterCategoryView[];
  /** null: not known. */
  ai: MailFilterAiView | null;
  /** Today's AI checks in all and by the test box; null: could not be read. `day` is the UTC day they are counted for. */
  usage: { aiTotal: number | null; testUsed: number | null; testCap: number; day: string };
  /** Settings problems in plain words. */
  problems: readonly string[];
  test: MailFilterTestView;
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
// Query parameters of GET /owner/activity (read by owner.ts, written by the page's form and paging links):
//   tool, account, outcome   the filter ('' or absent = any)
//   before                   S3: the call number the page starts below (the "Older" link's value); absent = from the newest
//   offset                   the S2 newest-500 read only (the fallback): rows skipped, a multiple of the page size; absent = 0
//
// S3 (tools.ts): toolsPage(v: ToolsPageView, nonce)        GET /owner/tools
//                toolEditPage(v: ToolEditView, nonce)      GET /owner/tool?base=<built-in name>
//                presetEditPage(v: PresetEditView, nonce)  GET /owner/preset?new=1[&base=<category tool>[&guide=send-only-to]] | ?name=<preset>
//
// The mail filter (mail-filter.ts): mailFilterPage(v: MailFilterPageView, nonce)   GET /owner/mail-filter[?account=<id>|*]
// and the answer of POST /owner/mail-filter/test (fields account, from, subject, text). Its changes are settings forms
// (edits mf-rule-add, mf-rule-remove, mf-mode, mf-category, mf-ai, mf-own, mf-defaults, mf-global, mf-off; fields in
// src/auth/mail-filter-form.ts).

// ---------------------------------------------------------------------------------------------
// S4: web tools (the Web tools page, the editor, the test box, the confirm page's preview)
//
// Every string the owner typed (a name, a description, an address, a header) and everything a web service answered is
// untrusted text to the renderer. A stored key is in NO view: only whether one is stored.

/** Whether the key a web tool sends is stored: 'none' = the tool sends no key. */
export type WebKeyState = 'none' | 'stored' | 'missing' | 'unavailable';

export interface WebToolRowView {
  id: string;
  name: string;
  description: string;
  host: string;
  method: string;
  effect: 'read' | 'change';
  enabled: boolean;
  /** Calls charged today (null: the counters could not be read). */
  used: number | null;
  /** The tool's own daily limit (null: none). */
  limit: number | null;
  key: WebKeyState;
}

export interface WebToolsPageView extends OwnerFrame {
  /** null: the settings could not be read. */
  tools: readonly WebToolRowView[] | null;
  /** The stored web tool settings cannot be read: no web tool is listed to Claude. */
  failClosed: boolean;
  problems: readonly string[];
  settingsOff: boolean;
  /** Stored tools this version switched off (they can be removed here). */
  dropped: readonly { id: string; name: string }[];
  /** Today's calls of all web tools together and the limit on them (null: unknown / no limit). */
  totalUsed: number | null;
  totalLimit: number | null;
  /** LINKED_TOKEN_KEY is missing or too weak, so no key can be stored. */
  tokenKeyMissing?: boolean;
}

/** One row of the editor: what Claude may put at one placeholder. Text fields as typed. */
export interface WebArgRowView {
  key: string;
  type: 'text' | 'choice' | 'integer' | 'number' | 'boolean';
  required: boolean;
  /** A placeholder in the address path is always required. */
  requiredFixed: boolean;
  description: string;
  maxLength: string;
  format: string;
  /** One per line. */
  choices: string;
  min: string;
  max: string;
}

/** The editor's fields, as strings exactly as the form holds them. */
export interface WebToolFormView {
  id: string;
  isNew: boolean;
  name: string;
  description: string;
  method: string;
  /** 'read' | 'change'; '' = the method's usual choice. */
  effect: string;
  url: string;
  body: string;
  headers: readonly { name: string; value: string }[];
  args: readonly WebArgRowView[];
  authKind: string;
  authUsername: string;
  authHeader: string;
  authQuery: string;
  dailyLimit: string;
  perMinute: string;
  maxChars: string;
  enabled: boolean;
}

/** The answer of one test run, for the owner only. */
export interface WebTestResultView {
  /** 'answer': the service answered; 'refused': the call was not made or got no usable answer. */
  outcome: 'answer' | 'refused';
  /** The HTTP status (null when there is none). */
  status: number | null;
  ms: number;
  /** A plain sentence (what happened). */
  headline: string;
  /** The answer as Claude would get it (the result's JSON text), or ''. */
  answer: string;
}

export interface WebToolEditView extends OwnerFrame {
  /** null: the tool is unknown or the settings could not be read. */
  form: WebToolFormView | null;
  key: WebKeyState;
  /** Problems by form field (see src/auth/web-tools-form.ts WEB_FIELDS); shown beside the field. */
  errors: Readonly<Record<string, readonly string[]>>;
  /** Reasons that belong to no one field; shown above the form. */
  reasons: readonly string[];
  /** A refused or incomplete form shown again with what was typed. */
  refused: boolean;
  failClosed: boolean;
  problems: readonly string[];
  settingsOff: boolean;
  /** The SAVED tool as the test box runs it; null for a new tool (nothing to test yet). */
  test: WebTestView | null;
  /** LINKED_TOKEN_KEY is missing or too weak, so no key can be stored. */
  tokenKeyMissing?: boolean;
}

export interface WebTestView {
  id: string;
  name: string;
  host: string;
  enabled: boolean;
  effect: 'read' | 'change';
  args: readonly { key: string; type: WebArgRowView['type']; required: boolean; description: string; choices: readonly string[]; value: string }[];
  result: WebTestResultView | null;
  reasons: readonly string[];
}

/** What the confirm page of a web tool change shows beside the lines. */
export interface WebPlanPreview {
  heading: string;
  note: string;
  /** null: the change removes the tool or cannot be previewed. */
  request: null | {
    host: string;
    method: string;
    /** The whole address as a template, with {placeholders}; never a key. */
    address: string;
    /** 'Name: value' lines of the fixed headers. */
    headers: readonly string[];
    body: string | null;
    /** How the key is sent, in words. */
    auth: string;
    /** What happens to the key with this change, in words ('' = nothing to say). */
    keyNote: string;
    enabled: boolean;
    limits: string;
  };
  claude: ToolPreviewView | null;
}

// ---------------------------------------------------------------------------------------------
// S5a: accounts at other providers (GET /owner/provider-account) and the iCloud password. A password is in no view: only
// whether one is stored and since when.

/** The ready-made choices of the first step (src/auth/provider-form.ts PROVIDER_CHOICES). */
export type ProviderChoiceKey = 'fastmail' | 'mailbox' | 'yahoo' | 'icloud' | 'other';

/** What the account form holds: what the owner typed or what is stored. Never a password. */
export interface ProviderFormView {
  /** '' while the account is new. */
  id: string;
  isNew: boolean;
  choice: ProviderChoiceKey;
  /** 'icloud': the servers are Apple's and are not offered as fields. */
  kind: 'standard' | 'icloud';
  label: string;
  tag: 'personal' | 'work';
  address: string;
  /** Further own addresses, separated by spaces. */
  aliases: string;
  user: string;
  smtpUser: string;
  mail: boolean;
  calendar: boolean;
  contacts: boolean;
  imapHost: string;
  smtpHost: string;
  smtpPort: '465' | '587';
  serverSavesSent: boolean;
  calendarRoot: string;
  calendarHosts: string;
  contactsRoot: string;
  contactsHosts: string;
}

/** One server a password goes to. */
export interface ProviderServerView { what: string; host: string }

/** The switches of a password account; null: the account does not have that service. */
export interface ProviderSwitchesView {
  enabled: boolean;
  readOnly: boolean;
  draftOnly: boolean;
  mail: { read: boolean; write: boolean; send: boolean } | null;
  calendar: { read: boolean; write: boolean } | null;
  contacts: { read: boolean; write: boolean } | null;
}

/** One account at another provider as the Accounts page shows it. */
export interface ProviderAccountSummaryView {
  id: string;
  label: string;
  kind: 'standard' | 'icloud';
  switches: ProviderSwitchesView;
  /** Whether its password is stored. */
  password: SecretStateView;
  servers: readonly ProviderServerView[];
}

/** The same with everything its own page shows. */
export interface ProviderAccountView extends ProviderAccountSummaryView {
  /** The account's own send allowlist; null: none of its own. */
  allowlist: readonly string[] | null;
  caps: Readonly<Record<string, number>>;
  /** Calendar ids, shared by others, that Claude may change. */
  shared: readonly string[];
  /** The folders the owner chose, by role. */
  folders: Readonly<Record<string, string>>;
  /** The address book the owner chose; null: found by itself. */
  book: string | null;
  /** Whether the mail filter applies to it; null: it has no mail. */
  mailFilter: MailFilterStateView | null;
}

/** The Accounts page's part about accounts at other providers. */
export interface ProviderManageView {
  /** null: the settings could not be read. */
  accounts: readonly ProviderAccountSummaryView[] | null;
  /** Stored accounts this version cannot apply (they can be removed). */
  dropped: readonly string[];
  /** Account ids that are no longer in the settings but still have a stored password; null: unknown. */
  passwordLeftovers: readonly string[] | null;
  /** Problems of the stored accounts in plain words. */
  problems: readonly string[];
}

/** Which password iCloud uses now. */
export interface ICloudPasswordView {
  /** 'panel': the one stored here; 'deployment': the Worker secret; 'none': neither. */
  source: 'panel' | 'deployment' | 'none';
  /** The stored panel password; only with source 'panel'. */
  stored: SecretStateView | null;
  /** The deployment also has its own secret (so taking the panel's back leaves iCloud working). */
  deploymentHasOne: boolean;
}

export type ProviderServiceName = 'imap' | 'smtp' | 'caldav' | 'carddav';

/** What the connection check found for one service. */
export interface ProviderServiceCheckView {
  service: ProviderServiceName;
  ok: boolean;
  ms: number;
  folders: readonly { name: string; role: string | null; view: boolean }[] | null;
  calendars: readonly { name: string; id: string; shared: boolean; readOnly: boolean }[] | null;
  books: readonly { path: string; name: string; chosen: boolean }[] | null;
  /** Why it failed, in plain words; null when it worked. */
  problem: string | null;
}

export interface ProviderCheckView {
  services: readonly ProviderServiceCheckView[];
  /** Why the check could not be run at all. */
  reasons: readonly string[];
}

export interface ProviderPageView extends OwnerFrame {
  /** 'choose': the ready-made choices; 'new': the form of a new account; 'edit': one stored account. */
  mode: 'choose' | 'new' | 'edit';
  /** null in mode 'choose', and when the account could not be read or does not exist. */
  form: ProviderFormView | null;
  account: ProviderAccountView | null;
  check: ProviderCheckView | null;
  /** Why the form that was just sent is refused; empty: nothing was refused. */
  reasons: readonly string[];
  capActions: readonly string[];
  problems: readonly string[];
  settingsOff: boolean;
  tokenKeyMissing?: boolean;
}

/** The confirm page's part about a password: where it goes, what Claude may do, which mail filter applies. */
export interface ProviderPlanPreview {
  heading: string;
  note: string;
  /** null: this change sends no password anywhere new (nothing to say). */
  servers: readonly ProviderServerView[] | null;
  /** The sentence above the servers. */
  serversLead: string;
  /** What Claude may do with the account, one sentence each. */
  may: readonly string[];
  /** The mail filter of this account; null: no mail. */
  filter: 'on' | 'off' | 'unreadable' | 'unavailable' | null;
  /** The account has mail filter settings of its own (else those for all accounts apply). */
  filterOwn?: boolean;
  /** Further plain warnings. */
  warnings: readonly string[];
}

// ---------------------------------------------------------------------------------------------
// S5b: the Settings page (GET /owner/settings), the iCloud page's addresses, folders and connections, and the restore check
// page. No password, key, sign-in or secret name is in any of these views.

/** Something that has no password, key or sign-in: the sentence, and the panel page where it is typed. */
export interface NeedView { text: string; href: string }

/** One of the seven switches for every account. */
export interface SettingsSwitchView {
  /** 'mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read' or 'contacts.write'. */
  key: string;
  label: string;
  /** What applies now. */
  on: boolean;
  /** The config file holds it off (its CAP_ variable is there and is not "true"): the panel cannot switch it on. */
  held: boolean;
  /** What the panel has stored; null: nothing, the config file's value applies. */
  onPanel: boolean | null;
  /** The config file's variable: "true", anything else, or not there. */
  file: 'on' | 'off' | 'absent';
}

/** One variable of the config file, its value beside the panel's. */
export interface SettingsFileRowView {
  variable: string;
  /** What it is, in the owner's words. */
  what: string;
  /** The value in the config file; null: the file does not set it. */
  file: string | null;
  /** The value the panel has; null: the panel has none. */
  panel: string | null;
  differs: boolean;
  /** 'copy': the panel's value counts instead; 'limit': a limit on top of the panel's; 'file': only the file can set it. */
  fate: 'copy' | 'limit' | 'file';
  /** One line: why it stays, or which of the two wins. */
  why: string;
}

export interface SettingsPageView extends OwnerFrame {
  /** 'off': panel settings are switched off (PANEL_SETTINGS=off); 'unavailable': the stored settings cannot be read. */
  state: 'ok' | 'off' | 'unavailable';
  /** Settings problems in plain words. */
  problems: readonly string[];
  /** Why an uploaded file (or a form of this page) was refused; absent or empty: nothing was refused. */
  reasons?: readonly string[];
  timeZone: { value: string; onPanel: boolean; file: string; choices: readonly string[] };
  switches: readonly SettingsSwitchView[];
  /** How much of what the config file supplies is on the panel already. */
  moved: 'none' | 'some' | 'all';
  fileRows: readonly SettingsFileRowView[];
  /** null: it could not be worked out. */
  needs: readonly NeedView[] | null;
  /** notInFile: what a download does not hold because it still comes from the config file; leftOut: stored entries this
   *  version could not use and therefore leaves out. */
  download: { notInFile: readonly string[]; leftOut: readonly string[] };
}

/** The address Claude sends from, the sign-in names (null: the address) and further own addresses of iCloud. */
export interface ICloudIdentityView {
  address: string;
  mailUser: string | null;
  calendarUser: string | null;
  aliases: readonly string[];
}

/** The iCloud page's three boxes: what applies (`value`), whether the panel has it, and the config file's value. */
export interface ICloudBasicsView {
  identity: { value: ICloudIdentityView | null; onPanel: boolean; file: ICloudIdentityView | null };
  /** Folder names by role; a role that is absent is found by itself. */
  folders: { value: Readonly<Record<string, string>>; onPanel: boolean; file: Readonly<Record<string, string>> };
  connections: { value: number; onPanel: boolean; file: number };
  /** What the last connection check found; null: none was run. */
  check: ProviderCheckView | null;
  /** Why the form that was just sent is refused; empty: nothing was refused. */
  reasons: readonly string[];
  /** A refused form: what was typed, by form field name (address, mailUser, calendarUser, aliases, folder.<role>,
   *  connections), shown again instead of what applies. Absent: nothing was refused. */
  typed?: Readonly<Record<string, string>>;
}

/** One part (settings section) of a restore, with every line it changes. */
export interface RestorePartView {
  name: string;
  title: string;
  /** The passkey classifier's own verdict on this part alone. */
  verdict: 'widen' | 'narrow';
  lines: readonly ChangeLineView[];
}

/** What the restore check page shows (src/auth/restore-view.ts). */
export interface RestorePlanView {
  /** As the file says it: when it was made, where, and at which change. */
  made: { at: number | null; hostname: string | null; revision: number | null };
  /** 'own': made by this Pyramid and not changed since; 'other': not; 'unknown': it cannot be told here. */
  mark: 'own' | 'other' | 'unknown';
  looser: readonly PlanWarning[];
  tighter: readonly PlanWarning[];
  needs: readonly NeedView[];
  /** Stored secrets and sign-ins that entries of the file will use. */
  usesStored: readonly string[];
  /** What the file does not speak for, which stays as it is. */
  kept: readonly string[];
  parts: readonly RestorePartView[];
}
