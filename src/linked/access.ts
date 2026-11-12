// Thin wrapper over the token vault (src/gateway/oauth/access.ts, P4b) that keeps today's names until P4c: the linked
// account of kind `p` is the account `p` (the synthesized ids are `m365` and `gmail`). Tests and the e2e suite import
// forgetLinkedAccessTokens from here; nothing under src/ needs this module any more.
import type { LinkedProvider } from '../core/config';
import type { AppDeps, ServiceContext } from '../core/context';
import { forgetAccessTokens, linkedAccountFor, openVault, type LinkedApi } from '../gateway/oauth/access';

export type { LinkedApi } from '../gateway/oauth/access';
export { parseJsonObject, statusError } from '../gateway/oauth/access';

/** Forgets every access token cached in this isolate (after an unlink or re-link; other isolates re-check the link per call). */
export function forgetLinkedAccessTokens(): void {
  forgetAccessTokens();
}

/** Opens the linked work account of kind `p` for one call (see openVault for every refusal). */
export async function openLinkedApi(deps: AppDeps, sctx: ServiceContext, p: LinkedProvider): Promise<LinkedApi> {
  return openVault(deps, sctx, linkedAccountFor(deps.cfg, p));
}
