// The one Worker `Env` (DESIGN §6.1). `worker-configuration.d.ts` holds runtime types only.
import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import type { BridgeState } from '../state/bridge-state';

export interface Env {
  OAUTH_KV: KVNamespace; STATE: DurableObjectNamespace<BridgeState>; RL_MCP?: RateLimit; RL_AUTH?: RateLimit;
  OAUTH_PROVIDER?: OAuthHelpers;
  APPLE_APP_PASSWORD?: string; SETUP_TOKEN?: string;
  PUBLIC_HOSTNAME?: string; MAIL_ADDRESS?: string; IMAP_USERNAME?: string; DAV_USERNAME?: string;
  OWNER_TIMEZONE?: string; OUTBOUND_ALLOWLIST?: string; CALENDAR_WRITE_SHARED?: string;
  CAP_MAIL_READ?: string; CAP_MAIL_WRITE?: string; CAP_MAIL_SEND?: string; CAP_CALENDAR_READ?: string;
  CAP_CALENDAR_WRITE?: string; CAP_CONTACTS_READ?: string; CAP_CONTACTS_WRITE?: string;
  OAUTH_CLIENT_MODE?: string; OAUTH_EXTRA_REDIRECT_URI?: string; IP_ALLOWLIST_MODE?: string; IP_ALLOWLIST_EXTRA?: string;
  // Optional per-day action caps, none shipped: absent or empty = no cap (see DAILY_CAP_SETTINGS in config.ts).
  LIMIT_SEND_PER_DAY?: string; LIMIT_DRAFTS_PER_DAY?: string; LIMIT_MAIL_UPDATES_PER_DAY?: string; LIMIT_MAIL_TRASH_PER_DAY?: string;
  LIMIT_CALENDAR_WRITES_PER_DAY?: string; LIMIT_CONTACT_WRITES_PER_DAY?: string; LIMIT_DELETES_PER_DAY?: string;
  IMAP_MAX_CONNECTIONS?: string; MAILBOX_OVERRIDES?: string; BRIDGE_DISABLED?: string;
  // Linked work mail accounts (DESIGN §14), read-only. Vars: the switches, and each provider's identity and app ids.
  CAP_M365_MAIL_READ?: string; CAP_GMAIL_MAIL_READ?: string;
  M365_MAIL_ADDRESS?: string; M365_TENANT_ID?: string; M365_CLIENT_ID?: string; GMAIL_ADDRESS?: string; GMAIL_CLIENT_ID?: string;
  // Secrets: each provider's OAuth client secret, and the key that seals the stored refresh tokens.
  M365_CLIENT_SECRET?: string; GMAIL_CLIENT_SECRET?: string; LINKED_TOKEN_KEY?: string;
}

/**
 * A handler object whose `fetch` is required. Same shape as the OAuth provider's internal
 * `ExportedHandlerWithFetch`, which the package does not export (scaffold correction, DESIGN Appendix C).
 */
export type ExportedHandlerWithFetch<E = Env, Props = unknown> = ExportedHandler<E, unknown, unknown, Props> &
  Pick<Required<ExportedHandler<E, unknown, unknown, Props>>, 'fetch'>;

type BridgeEnv = Env;

declare global {
  namespace Cloudflare {
    // Types the `env` export of the workers runtime module (used by tests) as the bridge Env.
    // eslint-disable-next-line @typescript-eslint/no-empty-object-type
    interface Env extends BridgeEnv {}
    // Types the `exports` export of the workers runtime module (e2e tests: `exports.default.fetch`).
    interface GlobalProps {
      mainModule: typeof import('../index');
      durableNamespaces: 'BridgeState';
    }
  }
}
