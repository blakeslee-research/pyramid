// PROVISIONAL connector tables for the typed config (GATEWAY-DESIGN §7, GATEWAY-CONTRACTS C§16). The config loader needs
// each connector's category, auth kind, OAuth provider, supported operations and settings schema before any connector
// exists. In a later phase (P4b/P4c) these tables are REPLACED by the connector manifests and the registry
// (`CONNECTORS` in src/gateway/registry.ts, C§2.4); nothing here is a manifest, and nothing outside src/config reads it.
// Pure data and zod schemas only: no work at module load beyond building them.
import { z } from 'zod';
import type { MailboxRole } from '../core/config';

/** The categories (C§2.4 `CATEGORIES` keys). */
export const CATEGORY_IDS = ['mail', 'calendar', 'contacts'] as const;
export type CategoryId = (typeof CATEGORY_IDS)[number];

export type OpClass = 'read' | 'write' | 'send';
export const OP_CLASSES: readonly OpClass[] = Object.freeze(['read', 'write', 'send'] as const);

export type AuthKind = 'password' | 'oauth2' | 'custom';
export type OAuthProvider = 'microsoft' | 'google';

const MAILBOX_ROLE_NAMES = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const satisfies readonly MailboxRole[];
const MailRoleZ = z.enum(MAILBOX_ROLE_NAMES);
/** A folder name assigned to a role: the MAILBOX_OVERRIDES value rule (src/core/config.ts parseMailboxOverrides). */
const FolderNameZ = z.string().min(1).max(200).refine((v) => !/[\u0000-\u001f\u007f-\u009f]/.test(v));
/** IMAP leases: settings may only lower the ceiling. Today's IMAP_MAX_CONNECTIONS accepts 1..3, so the ceiling is 3. */
const MaxConnectionsZ = z.number().int().min(1).max(3);

const ImapCommonSettings = {
  maxConnections: MaxConnectionsZ.optional(),
  mailboxOverrides: z.partialRecord(MailRoleZ, FolderNameZ).optional(),
};
/** `icloud-mail` (C§13): pinned hosts; only the lease count and the role overrides are settable. */
export const IcloudMailSettingsZ = z.object(ImapCommonSettings).strict();
/** `imap` (C§13): owner-configured hosts (checked against the owner-host rules, D§12.3) and the SMTP port. */
export const ImapSettingsZ = z.object({
  imapHost: z.string().max(253), smtpHost: z.string().max(253),
  smtpPort: z.union([z.literal(465), z.literal(587)]).optional(),
  ...ImapCommonSettings,
}).strict();
/** Connectors with no settings. */
export const NoSettingsZ = z.object({}).strict();
/** Every calendar connector's settings extend this (C§7.1 `CalendarSettingsBase`). */
export const CalendarSettingsBaseZ = z.object({
  writableShared: z.array(z.string().max(1500)).max(50).optional(),
}).strict();
const ExtraHostsZ = z.array(z.string().max(253)).max(8);
/** `caldav`: an https root whose host passes the owner-host rules, exact extra hosts, and writable shared calendars. */
export const CaldavSettingsZ = z.object({
  root: z.string().max(2048), extraHosts: ExtraHostsZ.optional(),
  writableShared: z.array(z.string().max(1500)).max(50).optional(),
}).strict();
/** `carddav`: an https root, exact extra hosts and (S5a) the path of the chosen address book. */
export const CarddavSettingsZ = z.object({
  root: z.string().max(2048), extraHosts: ExtraHostsZ.optional(), book: z.string().max(1024).optional(),
}).strict();

/** Where a connector's settings hold hosts that must pass the owner-host rules (D§12.3). */
export interface HostSettings {
  /** Settings keys holding a bare hostname. */
  readonly hosts?: readonly string[];
  /** Settings key holding an https:// URL whose host is checked. */
  readonly url?: string;
  /** Settings key holding a list of bare hostnames. */
  readonly hostList?: string;
}

export interface ConnectorSpec {
  readonly category: CategoryId;
  readonly auth: AuthKind;
  /** Set iff `auth` is 'oauth2'. */
  readonly provider?: OAuthProvider;
  /** The operations the connector can perform (a requested op outside this raises `ops_unsupported`). */
  readonly ops: Readonly<Record<OpClass, boolean>>;
  readonly settings: z.ZodType;
  readonly hostSettings?: HostSettings;
}

const RWS = Object.freeze({ read: true, write: true, send: true });
const RW = Object.freeze({ read: true, write: true, send: false });

/** The connectors named in C§16's settings table. */
export const CONNECTOR_SPECS = Object.freeze({
  'icloud-mail': { category: 'mail', auth: 'password', ops: RWS, settings: IcloudMailSettingsZ },
  imap: { category: 'mail', auth: 'password', ops: RWS, settings: ImapSettingsZ, hostSettings: { hosts: ['imapHost', 'smtpHost'] } },
  // Work-mail writes and sends are an opt-in of P9 (decision 14); the connectors support them (send recipes
  // graph-sendmail and gmail-send, C§3), so the config may ask for them.
  'graph-mail': { category: 'mail', auth: 'oauth2', provider: 'microsoft', ops: RWS, settings: NoSettingsZ },
  'gmail-mail': { category: 'mail', auth: 'oauth2', provider: 'google', ops: RWS, settings: NoSettingsZ },
  'icloud-calendar': { category: 'calendar', auth: 'password', ops: RW, settings: CalendarSettingsBaseZ },
  caldav: { category: 'calendar', auth: 'password', ops: RW, settings: CaldavSettingsZ, hostSettings: { url: 'root', hostList: 'extraHosts' } },
  'google-calendar': { category: 'calendar', auth: 'oauth2', provider: 'google', ops: RW, settings: CalendarSettingsBaseZ },
  'graph-calendar': { category: 'calendar', auth: 'oauth2', provider: 'microsoft', ops: RW, settings: CalendarSettingsBaseZ },
  'icloud-contacts': { category: 'contacts', auth: 'password', ops: RW, settings: NoSettingsZ },
  carddav: { category: 'contacts', auth: 'password', ops: RW, settings: CarddavSettingsZ, hostSettings: { url: 'root', hostList: 'extraHosts' } },
} as const satisfies Record<string, ConnectorSpec>);

export type ConnectorId = keyof typeof CONNECTOR_SPECS;
export const CONNECTOR_IDS: readonly ConnectorId[] = Object.freeze(Object.keys(CONNECTOR_SPECS) as ConnectorId[]);
export type ConnectorIdOf<C extends CategoryId> =
  { [K in ConnectorId]: (typeof CONNECTOR_SPECS)[K]['category'] extends C ? K : never }[ConnectorId];
export type SettingsOf<K extends ConnectorId> = z.input<(typeof CONNECTOR_SPECS)[K]['settings']>;

/** The connector spec for `id`, or null when `id` is not a known connector (never reads the prototype chain). */
export function connectorSpec(id: string): ConnectorSpec | null {
  return Object.prototype.hasOwnProperty.call(CONNECTOR_SPECS, id) ? (CONNECTOR_SPECS as Record<string, ConnectorSpec>)[id] ?? null : null;
}
