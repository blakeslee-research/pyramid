// Scheduled maintenance (DESIGN §5.1, §11 step 15): bounded, resumable purge of expired/orphaned OAuth data.
import { env as workerEnv } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { PURGE_BATCH_SIZE, PURGE_CURSOR_KEY, PURGE_MAX_ROUNDS, runMaintenance } from '../../../src/auth/maintenance';
import { oauthHelpers } from '../../../src/auth/provider';
import { createTestDeps } from '../../fakes/test-deps';
import { CLAUDE_CALLBACK, RESOURCE } from './helpers';

const KV = workerEnv.OAUTH_KV;

async function orphanGrants(n: number): Promise<string[]> {
  const ids: string[] = [];
  const now = Math.floor(Date.now() / 1000);
  for (let i = 0; i < n; i++) {
    const id = `orph${String(i).padStart(12, '0')}`;
    ids.push(id);
    await KV.put(`grant:owner:${id}`, JSON.stringify({
      id, clientId: 'deleted-client', userId: 'owner', scope: ['mcp'], metadata: {}, encryptedProps: 'x', createdAt: now, resource: RESOURCE,
    }));
  }
  return ids;
}

/** KV is isolated per test file but shared by the tests of one file; these tests count globally, so start clean. */
async function wipeKv(): Promise<void> {
  for (;;) {
    const page = await KV.list();
    await Promise.all(page.keys.map((k) => KV.delete(k.name)));
    if (page.list_complete) return;
  }
}

beforeEach(wipeKv);

describe('runMaintenance', () => {
  it('purges grants whose client no longer exists, keeps live ones, and clears the cursor when done', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: KV } });
    const api = oauthHelpers(t.deps);
    const live = await api.createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Claude' });
    const { redirectTo } = await api.completeAuthorization({
      request: { responseType: 'code', clientId: live.clientId, redirectUri: CLAUDE_CALLBACK, scope: ['mcp'], state: 's',
        codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', codeChallengeMethod: 'S256', resource: RESOURCE },
      userId: 'owner', metadata: {}, scope: ['mcp'], props: { v: 1 },
    });
    const liveGrant = (new URL(redirectTo).searchParams.get('code') ?? '').split(':')[1] ?? '';
    const [orphan] = await orphanGrants(1);
    await runMaintenance(t.deps);
    expect(await KV.get(`grant:owner:${orphan}`)).toBeNull();
    expect(await KV.get(`grant:owner:${liveGrant}`)).not.toBeNull();
    expect(await KV.get(PURGE_CURSOR_KEY)).toBeNull();
    expect(t.records()).toContainEqual({ level: 'info', event: 'request', route: 'scheduled', reason: 'purge_done', count: 1 });
  });

  it('works in bounded batches and resumes from a persisted cursor on the next run', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: KV } });
    const n = PURGE_BATCH_SIZE * PURGE_MAX_ROUNDS + 20;
    const ids = await orphanGrants(n);
    await runMaintenance(t.deps);
    const remaining = async (): Promise<number> => (await Promise.all(ids.map((id) => KV.get(`grant:owner:${id}`)))).filter((v) => v !== null).length;
    expect(await remaining()).toBe(20);
    expect(await KV.get(PURGE_CURSOR_KEY)).toMatch(/^grants:/);
    expect(t.records().at(-1)).toMatchObject({ reason: 'purge_partial', count: PURGE_BATCH_SIZE * PURGE_MAX_ROUNDS });
    await runMaintenance(t.deps);
    expect(await remaining()).toBe(0);
    expect(await KV.get(PURGE_CURSOR_KEY)).toBeNull();
    expect(t.records().at(-1)).toMatchObject({ reason: 'purge_done', count: 20 });
  });

  it('restarts the sweep when the saved cursor is unusable', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: KV } });
    const [orphan] = await orphanGrants(1);
    await KV.put(PURGE_CURSOR_KEY, 'not-a-cursor');
    await runMaintenance(t.deps);
    expect(await KV.get(`grant:owner:${orphan}`)).toBeNull();
    expect(await KV.get(PURGE_CURSOR_KEY)).toBeNull();
  });

  it('never throws; a KV outage is logged by constructor name only', async () => {
    const failing = new Proxy({}, { get: () => async () => { throw new TypeError('KV down: secret-ish detail'); } }) as unknown as KVNamespace;
    const t = createTestDeps({ env: { OAUTH_KV: failing } });
    await expect(runMaintenance(t.deps)).resolves.toBeUndefined();
    const last = t.records().at(-1);
    expect(last).toEqual({ level: 'error', event: 'internal_error', route: 'scheduled', reason: 'purge_failed', errName: 'TypeError' });
    expect(t.logs.join('\n')).not.toContain('secret-ish');
  });
});
