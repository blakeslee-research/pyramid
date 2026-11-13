// Worker entry (DESIGN §5.1).
import './core/intrinsics'; // FIRST: captures the built-ins before any other module is evaluated (GATEWAY-DESIGN §6.9).
import { handleFetch, handleScheduled } from './app';
import type { Env } from './core/env';

export default {
  fetch: handleFetch,
  scheduled: (_c, env, ctx) => ctx.waitUntil(handleScheduled(env)),
} satisfies ExportedHandler<Env>;

export { BridgeState } from './state/bridge-state';
