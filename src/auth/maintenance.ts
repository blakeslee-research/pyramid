// Scheduled maintenance (DESIGN §5.1, §11 step 15): the daily cron purges expired and orphaned OAuth grants and
// tokens from OAUTH_KV in bounded batches (the DO prunes its own rows from its alarm). The sweep's resume cursor is
// kept in KV between runs so later runs continue where an earlier one stopped. Never throws.
import type { AppDeps } from '../core/context';
import { errName } from './edge';
import { oauthHelpers } from './provider';

/** KV keys checked per phase per call; each check is at least one KV read. */
export const PURGE_BATCH_SIZE = 50;
/** Calls per run, keeping a run well inside the per-invocation subrequest budget. */
export const PURGE_MAX_ROUNDS = 4;
/** Our own key in OAUTH_KV (outside the provider's `grant:`/`token:`/`client:` prefixes). */
export const PURGE_CURSOR_KEY = 'bridge-maintenance:purge-cursor';
const CURSOR_TTL_SEC = 7 * 86_400;

export async function runMaintenance(deps: AppDeps): Promise<void> {
  const { env, log } = deps;
  try {
    let cursor: string | undefined;
    try {
      const saved = await env.OAUTH_KV.get(PURGE_CURSOR_KEY);
      if (typeof saved === 'string' && saved.length > 0 && saved.length <= 4096) cursor = saved;
    } catch (e) {
      log.warn('internal_error', { route: 'scheduled', reason: 'purge_cursor_read', errName: errName(e) });
    }
    const api = oauthHelpers(deps);
    let purged = 0;
    let done = false;
    for (let round = 0; round < PURGE_MAX_ROUNDS; round++) {
      let result;
      try {
        result = await api.purgeExpiredData(cursor === undefined ? { batchSize: PURGE_BATCH_SIZE } : { batchSize: PURGE_BATCH_SIZE, cursor });
      } catch (e) {
        // A saved cursor that no longer works (expired KV list cursor) restarts the sweep once.
        if (round !== 0 || cursor === undefined) throw e;
        cursor = undefined;
        result = await api.purgeExpiredData({ batchSize: PURGE_BATCH_SIZE });
      }
      purged += result.grantsPurged + result.tokensPurged;
      if (result.done) {
        done = true;
        cursor = undefined;
        break;
      }
      cursor = result.cursor;
      if (cursor === undefined) break;
    }
    if (cursor === undefined) await env.OAUTH_KV.delete(PURGE_CURSOR_KEY);
    else await env.OAUTH_KV.put(PURGE_CURSOR_KEY, cursor, { expirationTtl: CURSOR_TTL_SEC });
    log.info('request', { route: 'scheduled', reason: done ? 'purge_done' : 'purge_partial', count: purged });
  } catch (e) {
    log.error('internal_error', { route: 'scheduled', reason: 'purge_failed', errName: errName(e) });
  }
}
