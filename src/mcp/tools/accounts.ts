// accounts_list (GATEWAY-DESIGN §9.3; D6b plan §2 row 2). The accounts the grant can use, per category: label, tags,
// connector, access after policy, capabilities and status, plus every tag. Reads the configuration model and the
// Durable Object (binding status only); calls no provider. Rendered inside the untrusted envelope: labels and tags are
// owner configuration, sanitized by the renderer, but still data. Registered by src/mcp/tools/account.ts
// (registerAccountTools), right after account_info.
import type { CategoryName } from '../../gateway/contract';
import { accountsListView, type GrantView } from '../../gateway/accounts';
import { connectorManifest } from '../../gateway/registry';
import type { ToolDeps } from '../server';

export const ACCOUNTS_LIST_TITLE = 'List accounts';

/** S3, the declared description change (D-S3-STATUS): the words inserted into the S2 text, after `not_linked, `. */
export const ACCOUNTS_LIST_S3_INSERTION = 'app_credentials_rejected, ';

export const ACCOUNTS_LIST_DESCRIPTION = 'The accounts you can use and their tags. Per account: account (the id to pass as accounts or account), '
  + 'label, status, and per category (mail, calendar, contacts) its tags, connector, access after the owner\'s policy (read-only, '
  + 'read-write, read-write-send, or read-write-draft: sends are saved as drafts for the owner), capabilities and, when it is not '
  + 'ok, status (not_linked, app_credentials_rejected, relink_required, insufficient_scope, circuit_open, config_problem). Call this first. Read tools search '
  + 'every account listed unless you pass accounts or tags; every write needs account. category limits the list to one category.';

/** The capabilities a connector declares (its manifest's base capabilities; none for an unknown connector). */
function capabilitiesOf(connector: string): readonly string[] {
  return connectorManifest(connector)?.decl.baseCapabilities ?? [];
}

/** The accounts_list result: accountsListView (src/gateway/accounts.ts) of the bindings `grant` sees. */
export async function accountsList(t: ToolDeps, grant: GrantView, category?: CategoryName): Promise<unknown> {
  return accountsListView(t.deps, grant, category, capabilitiesOf);
}
