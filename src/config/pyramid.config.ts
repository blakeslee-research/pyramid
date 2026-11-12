// The gateway's typed config (GATEWAY-DESIGN §7). No accounts are declared yet, so the accounts are synthesized from
// today's wrangler vars (§7.5) and nothing moves out of the environment. Imports only ./schema (source-scan rule);
// only src/config/load.ts imports this module. Check it with `pnpm check:config`.
import { defineConfig } from './schema';

export default defineConfig({
  version: 1,
  tags: {
    personal: { description: 'Personal accounts' },
    work: { description: 'Work accounts' },
  },
  accounts: [],
});
