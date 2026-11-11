// Protocol integration tests in Node against Dockerized open-source servers (DESIGN §10.4). Opt-in: `pnpm test:integration`.
// Needs `docker compose -f test/integration/docker-compose.yml up -d` first. Modules under test must not import `cloudflare:*`.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/integration/**/*.itest.ts'],
    testTimeout: 60_000,
    hookTimeout: 120_000,
    fileParallelism: false,
  },
});
