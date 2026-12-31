// MCP end-to-end tests in workerd (DESIGN §10.2). `pnpm test:e2e`. Identical to vitest.config.ts except `include`.
import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { dropDependencySourcemaps } from './test/tools/drop-dependency-sourcemaps';
import { derivedWranglerConfig } from './test/tools/wrangler-test-config';

export default defineConfig({
  plugins: [dropDependencySourcemaps(), cloudflareTest({ wrangler: { configPath: derivedWranglerConfig() }, miniflare: { bindings: {
    PUBLIC_HOSTNAME: 'bridge.test', MAIL_ADDRESS: 'owner@icloud.com', DAV_USERNAME: 'owner@example.com',
    APPLE_APP_PASSWORD: 'canary-pw-7Q2xZ-do-not-log', OUTBOUND_ALLOWLIST: 'owner@icloud.com,friend@example.org',
    CAP_MAIL_READ: 'true', CAP_MAIL_WRITE: 'true', CAP_MAIL_SEND: 'true', CAP_CALENDAR_READ: 'true',
    CAP_CALENDAR_WRITE: 'true', CAP_CONTACTS_READ: 'true', CAP_CONTACTS_WRITE: 'true' } } })],
  test: { include: ['test/e2e/**/*.test.ts'] },
});
