// The P1 dark launch in src/app.ts (GATEWAY-DESIGN §18, P1): the gateway model is built on every request but never
// used, so a failure in it must not change the response, and is logged once, by error class only.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { env as runtimeEnv } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { __setFrontFactoryForTest, handleFetch } from '../../../src/app';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import type { Env } from '../../../src/core/env';
import { TEST_VARS } from '../../fakes/test-deps';

type FrontFactory = Parameters<typeof __setFrontFactoryForTest>[0];

let frontCalls = 0;
let logLines: string[] = [];
const fakeFront: FrontFactory = () => ({ fetch: async () => { frontCalls++; return new Response('front', { status: 200 }); } });

function envWith(over: Record<string, unknown> = {}): Env {
  const { OAUTH_KV, STATE, RL_MCP, RL_AUTH } = runtimeEnv as Env;
  return { OAUTH_KV, STATE, RL_MCP, RL_AUTH, ...TEST_VARS, ...over } as Env;
}

async function run(path: string, over: Record<string, unknown> = {}): Promise<Response> {
  const ctx = createExecutionContext();
  const res = await handleFetch(new Request(`https://bridge.test${path}`), envWith(over), ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

const records = (): Record<string, unknown>[] => logLines.map((l) => JSON.parse(l) as Record<string, unknown>);

class CanaryFailure extends Error {}

beforeEach(() => {
  frontCalls = 0;
  logLines = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logLines.push(a.map(String).join(' ')); });
  __setFrontFactoryForTest(fakeFront);
});

afterEach(() => {
  __setFrontFactoryForTest(null);
  __setGatewayConfigForTest(null);
  vi.restoreAllMocks();
});

describe('dark launch of the gateway model', () => {
  it('logs nothing extra on the normal path (shipped file, and a broken literal that the loader absorbs)', async () => {
    for (const lit of [null, { version: 99 }]) {
      __setGatewayConfigForTest(lit);
      logLines = [];
      const res = await run('/owner');
      expect(res.status).toBe(200);
      expect(records().map((r) => r.event)).toEqual(['request']);
    }
  });

  it.each(['/owner', '/mcp'])('serves %s normally when the gateway model throws, with exactly one warning carrying no message or value', async (path) => {
    __setGatewayConfigForTest(null, new CanaryFailure(`CANARY-message ${TEST_VARS.APPLE_APP_PASSWORD} owner@icloud.com`));
    const res = await run(path);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('front');
    expect(frontCalls).toBe(1);
    const warns = records().filter((r) => r.reason === 'gateway_config_error');
    expect(warns).toHaveLength(1);
    expect(warns[0]).toEqual({ level: 'warn', event: 'config', cid: expect.any(String), reason: 'gateway_config_error', errName: 'CanaryFailure' });
    expect(records().filter((r) => r.level !== 'info')).toHaveLength(1);
    const all = logLines.join('\n');
    for (const s of ['CANARY', TEST_VARS.APPLE_APP_PASSWORD!, 'owner@icloud.com']) expect(all).not.toContain(s);
  });

  it('a request the config refuses still answers 503 as before, whatever the gateway model does', async () => {
    __setGatewayConfigForTest(null, new CanaryFailure('x'));
    const res = await run('/mcp', { PUBLIC_HOSTNAME: 'Bad Host' });
    expect(res.status).toBe(503);
    expect(records().filter((r) => r.event === 'config').map((r) => r.reason)).toEqual(['gateway_config_error', 'hostname_invalid']);
  });
});
