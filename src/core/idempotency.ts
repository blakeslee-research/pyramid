// At-most-once writes keyed by a client idempotency key (DESIGN §6.12, SEC-38).
import { sha256Hex } from './crypto';
import { BridgeError } from './errors';
import { canonicalJson } from './ids';
import type { BridgeStateApi } from './state';

/**
 * No key → `run()`. Otherwise fingerprint = sha256(canonical input JSON without `idempotencyKey`), then
 * `idemBegin`: new → run and store; done → stored result; in_progress → `in_progress`;
 * unknown → `outcome_unknown`; mismatch → `invalid_input{field:'idempotencyKey'}`.
 * `run` throwing `outcome_unknown` marks the record unknown; any other error deletes it (retry allowed).
 */
export async function withIdempotency<T>(
  state: BridgeStateApi,
  key: string | undefined,
  tool: string,
  input: unknown,
  run: () => Promise<T>,
): Promise<T> {
  if (key === undefined) return run();
  const fingerprint = await sha256Hex(canonicalJson(input, ['idempotencyKey']));
  const begun = await state.idemBegin(key, tool, fingerprint);
  switch (begun.state) {
    case 'done':
      return JSON.parse(begun.resultJson) as T;
    case 'in_progress':
      throw new BridgeError('in_progress');
    case 'unknown':
      throw new BridgeError('outcome_unknown');
    case 'mismatch':
      throw new BridgeError('invalid_input', { field: 'idempotencyKey' });
    case 'new':
      break;
    default:
      throw new BridgeError('internal');
  }

  let result: T;
  try {
    result = await run();
  } catch (e) {
    const outcome = e instanceof BridgeError && e.code === 'outcome_unknown' ? 'unknown' : 'failed';
    await state.idemFinish(key, outcome).catch(() => undefined);
    throw e;
  }
  const json = JSON.stringify(result) ?? 'null';
  try {
    await state.idemFinish(key, 'done', json);
  } catch {
    // The write happened but cannot be replayed (e.g. result too large to store): a retry must not re-apply it.
    await state.idemFinish(key, 'unknown').catch(() => undefined);
  }
  return result;
}
