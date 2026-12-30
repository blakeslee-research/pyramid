// The effective policy of one of the live account's services, for the write and send paths (GATEWAY-DESIGN §8, P2).
// The mail, calendar and contacts services call requireBindingPolicy lazily (once per service instance) in every write
// or send method, after input validation and the capability-family check and before any upstream I/O; reads never
// consult policy. It fails CLOSED:
//  - the model throws, is invalid, or has no `icloud` account or no binding for the category → internal{policy_unavailable}
//    (nothing is sent, no draft is saved, nothing is written upstream);
//  - the effective policy is read-only → disabled{read_only}.
// The model is derived from the SAME `Config` the service holds (getGatewayConfigFor), so a service built from a parsed
// test Config sees that Config's accounts. On /mcp that Config is the request's settings overlay (withSettings, Run 2
// S2), so panel accounts, the panel's iCloud switches and its policy are read here with no change to this function.
// Logs carry only a reason and an error's constructor name, never a value.
import type { Config } from '../core/config';
import type { Env } from '../core/env';
import { BridgeError } from '../core/errors';
import type { Logger } from '../core/log';
import { policyForBinding, type EffectivePolicy } from '../core/policy';
import { getGatewayConfigFor } from './load';
import type { CategoryId } from './schema';

/** The account today's services act for (GATEWAY-DESIGN §7.5, §13.5). */
export const LEGACY_ACCOUNT = 'icloud';

/**
 * D6b: `account` names the binding's account (the call's target binding); omitted → today's `icloud`, so every caller
 * written before D6b keeps its exact behaviour. An account without a binding for `category` fails closed as above.
 */
export function requireBindingPolicy(deps: { env: Env; cfg: Config; log?: Logger }, category: CategoryId, account: string = LEGACY_ACCOUNT): EffectivePolicy {
  let policy: EffectivePolicy | null = null;
  try {
    policy = policyForBinding(getGatewayConfigFor(deps.env, deps.cfg), account, category);
  } catch (e) {
    const errName = e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
      ? (e as { constructor: { name: string } }).constructor.name : typeof e;
    deps.log?.error('config', { reason: 'policy_unavailable', errName });
    throw new BridgeError('internal', { reason: 'policy_unavailable' });
  }
  if (policy === null) {
    deps.log?.error('config', { reason: 'policy_unavailable' });
    throw new BridgeError('internal', { reason: 'policy_unavailable' });
  }
  if (policy.readOnly) throw new BridgeError('disabled', { reason: 'read_only' });
  return policy;
}
