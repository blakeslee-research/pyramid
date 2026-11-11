// Environment isolation (SEC-99, P0): with `nodejs_compat_do_not_populate_process_env` in wrangler.jsonc, vars and secrets
// never appear in process.env. The tests run on workerd with that config, and vitest.config.ts binds the canary password
// below as APPLE_APP_PASSWORD, so a regression in the flag shows up here.
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

/** The APPLE_APP_PASSWORD value vitest.config.ts binds for tests. */
const CANARY = 'canary-pw-7Q2xZ-do-not-log';

describe('process.env carries no bindings (SEC-99)', () => {
  it('the canary secret is bound for the Worker (so the checks below are meaningful)', () => {
    expect((env as unknown as Record<string, unknown>).APPLE_APP_PASSWORD).toBe(CANARY);
  });

  it('process.env has no APPLE_APP_PASSWORD and no value equal to the canary', () => {
    expect(process.env.APPLE_APP_PASSWORD).toBeUndefined();
    for (const [k, v] of Object.entries(process.env)) expect(v, k).not.toBe(CANARY);
    expect(JSON.stringify(process.env)).not.toContain(CANARY);
  });

  it('process.env has none of the other bound vars either', () => {
    for (const k of ['PUBLIC_HOSTNAME', 'MAIL_ADDRESS', 'DAV_USERNAME', 'OUTBOUND_ALLOWLIST', 'CAP_MAIL_SEND']) {
      expect(process.env[k], k).toBeUndefined();
    }
  });
});
