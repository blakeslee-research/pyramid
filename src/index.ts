// Worker entry (DESIGN §5.1).
import { handleFetch, handleScheduled } from './app';
import type { Env } from './core/env';

export default {
  fetch: handleFetch,
  scheduled: (_c, env, ctx) => ctx.waitUntil(handleScheduled(env)),
} satisfies ExportedHandler<Env>;

export { BridgeState } from './state/bridge-state';
