// `pnpm check:config` (GATEWAY-DESIGN §7.7): validates src/config/pyramid.config.ts against wrangler.jsonc in plain
// Node (no Workers runtime). Its one file is matched by no other vitest config.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/tools/check-config.ts'],
  },
});
