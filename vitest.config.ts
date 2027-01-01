// Unit + security tests in workerd (DESIGN §10.1). `pnpm test`.
import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { dropDependencySourcemaps } from './test/tools/drop-dependency-sourcemaps';
import { derivedWranglerConfig } from './test/tools/wrangler-test-config';

export default defineConfig({
  // dropDependencySourcemaps keeps each test file's module payload under workerd's 32 MiB message limit (see its header).
  plugins: [dropDependencySourcemaps({ src: true }),cloudflareTest({ wrangler: { configPath: derivedWranglerConfig() }, miniflare: { bindings: {
    PUBLIC_HOSTNAME: 'bridge.test', MAIL_ADDRESS: 'owner@icloud.com', DAV_USERNAME: 'owner@example.com',
    APPLE_APP_PASSWORD: 'canary-pw-7Q2xZ-do-not-log', OUTBOUND_ALLOWLIST: 'owner@icloud.com,friend@example.org',
    CAP_MAIL_READ: 'true', CAP_MAIL_WRITE: 'true', CAP_MAIL_SEND: 'true', CAP_CALENDAR_READ: 'true',
    CAP_CALENDAR_WRITE: 'true', CAP_CONTACTS_READ: 'true', CAP_CONTACTS_WRITE: 'true' } } })],
  test: { include: ['test/unit/**/*.test.ts', 'test/security/**/*.test.ts', 'test/review/**/*.test.ts'] },
});
