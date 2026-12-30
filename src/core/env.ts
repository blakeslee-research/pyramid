// The one Worker `Env` (DESIGN §6.1). `worker-configuration.d.ts` holds runtime types only.
import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import type { BridgeState } from '../state/bridge-state';

export interface Env {
  OAUTH_KV: KVNamespace; STATE: DurableObjectNamespace<BridgeState>; RL_MCP?: RateLimit; RL_AUTH?: RateLimit;
  OAUTH_PROVIDER?: OAuthHelpers;
  /** Workers AI, for the owner's mail filter only (src/gateway/mail-filter/classifier.ts). Optional: without it the filter's
   *  rules and categories work, and mail that needs the model is hidden as "could not be checked". */
  AI?: Ai;
  APPLE_APP_PASSWORD?: string; SETUP_TOKEN?: string;
  PUBLIC_HOSTNAME?: string; MAIL_ADDRESS?: string; IMAP_USERNAME?: string; DAV_USERNAME?: string;
  // OUTBOUND_ALLOWLIST and CALENDAR_WRITE_SHARED: optional legacy ceilings over the panel's lists since Run 2 S2.
  OWNER_TIMEZONE?: string; OUTBOUND_ALLOWLIST?: string; CALENDAR_WRITE_SHARED?: string;
  CAP_MAIL_READ?: string; CAP_MAIL_WRITE?: string; CAP_MAIL_SEND?: string; CAP_CALENDAR_READ?: string;
  CAP_CALENDAR_WRITE?: string; CAP_CONTACTS_READ?: string; CAP_CONTACTS_WRITE?: string;
  OAUTH_CLIENT_MODE?: string; OAUTH_EXTRA_REDIRECT_URI?: string; IP_ALLOWLIST_MODE?: string; IP_ALLOWLIST_EXTRA?: string;
  // Optional per-day action caps, none shipped: absent or empty = no cap (see DAILY_CAP_SETTINGS in config.ts).
  LIMIT_SEND_PER_DAY?: string; LIMIT_DRAFTS_PER_DAY?: string; LIMIT_MAIL_UPDATES_PER_DAY?: string; LIMIT_MAIL_TRASH_PER_DAY?: string;
  LIMIT_CALENDAR_WRITES_PER_DAY?: string; LIMIT_CONTACT_WRITES_PER_DAY?: string; LIMIT_DELETES_PER_DAY?: string;
  IMAP_MAX_CONNECTIONS?: string; MAILBOX_OVERRIDES?: string; BRIDGE_DISABLED?: string;
  // Break-glass (Run 2): "off" ignores the stored panel settings (deployment values only, no panel accounts), except the
  // mail filter, which keeps applying.
  PANEL_SETTINGS?: string;
  // Secret: the key that seals stored refresh tokens and panel-entered client secrets. Google and Microsoft accounts and
  // their apps are managed on the owner panel (Run 2, S2), so no provider variable or client secret remains here.
  LINKED_TOKEN_KEY?: string;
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
