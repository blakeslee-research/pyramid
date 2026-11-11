// Safe errors (DESIGN §6.3, SEC-33): toToolError never reads cause/message, copies only typed SafeDetail fields,
// and maps anything else to 'internal'.
import { describe, expect, it } from 'vitest';
import { BridgeError, ERROR_MESSAGES, toToolError, type ErrorCode } from '../../../src/core/errors';
import { TEST_PASSWORD } from '../../fakes/test-deps';

const CODES: readonly ErrorCode[] = [
  'invalid_input', 'not_found', 'stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy', 'rate_limited',
  'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled', 'outcome_unknown', 'in_progress', 'internal',
];

const TABLE: Readonly<Record<ErrorCode, [boolean, string]>> = {
  invalid_input: [false, 'The request was invalid.'],
  not_found: [false, 'The item no longer exists.'],
  stale_id: [false, 'The mailbox changed since this id was issued; search again for fresh ids.'],
  conflict: [false, 'The item changed since it was read; fetch it again and retry with the new etag.'],
  gate_refused: [false, 'Refused by the outbound safety policy.'],
  readonly_calendar: [false, 'That calendar is read-only.'],
  daily_cap_reached: [false, 'The daily limit for this action has been reached.'],
  busy: [true, 'The mailbox is busy with other requests; retry in a few seconds.'],
  rate_limited: [true, 'Too many requests; retry later.'],
  too_large: [false, 'The result or item is too large.'],
  unsupported: [false, 'This operation is not supported by the server.'],
  upstream_unavailable: [true, 'iCloud is temporarily unavailable; retry later.'],
  upstream_auth_failed: [false, 'iCloud rejected the app-specific password. If the Apple Account password was changed, all app-specific passwords were revoked; the owner must create a new one and update the Worker secret.'],
  circuit_open: [false, 'iCloud access is paused after repeated authentication failures. The owner must update the app-specific password and reset the breaker on the owner page.'],
  disabled: [false, 'This capability is disabled.'],
  outcome_unknown: [false, 'The write may or may not have been applied. Check the current state before retrying.'],
  in_progress: [true, 'The same idempotency key is still being processed.'],
  internal: [false, 'Internal error.'],
};

describe('ERROR_MESSAGES', () => {
  it('matches the §6.3 table exactly and is frozen', () => {
    expect(Object.keys(ERROR_MESSAGES).sort()).toEqual([...CODES].sort());
    for (const c of CODES) expect(ERROR_MESSAGES[c], c).toEqual({ retryable: TABLE[c][0], message: TABLE[c][1] });
    expect(Object.isFrozen(ERROR_MESSAGES)).toBe(true);
  });
});

describe('BridgeError', () => {
  it('carries only its code as the message and keeps the cause internal', () => {
    const cause = new Error(`upstream said ${TEST_PASSWORD}`);
    const e = new BridgeError('upstream_unavailable', { reason: 'network' }, { cause });
    expect(e.message).toBe('upstream_unavailable');
    expect(e.name).toBe('BridgeError');
    expect(e.code).toBe('upstream_unavailable');
    expect(e.detail).toEqual({ reason: 'network' });
    expect(e.cause).toBe(cause);
    expect(e).toBeInstanceOf(Error);
    expect(new BridgeError('internal').detail).toEqual({});
  });
});

describe('toToolError', () => {
  it.each(CODES)('maps BridgeError(%s) to its fixed message and retryability', (code) => {
    expect(toToolError(new BridgeError(code), 'cid123')).toEqual({ error: { code, message: TABLE[code][1], retryable: TABLE[code][0], correlationId: 'cid123' } });
  });

  it('copies only typed SafeDetail fields', () => {
    const e = new BridgeError('gate_refused', {
      field: 'to', reason: 'participants_not_allowlisted', limit: 50, retryAfterSec: 3, ids: ['m1.x', 7 as unknown as string, 'm1.y'], hint: 'h',
      // not SafeDetail:
      password: TEST_PASSWORD, upstream: 'NO [AUTHENTICATIONFAILED] for owner@icloud.com', stack: 'x',
    } as never);
    expect(toToolError(e, 'c')).toEqual({ error: {
      code: 'gate_refused', message: TABLE.gate_refused[1], retryable: false, correlationId: 'c',
      field: 'to', reason: 'participants_not_allowlisted', limit: 50, retryAfterSec: 3, ids: ['m1.x', 'm1.y'], hint: 'h',
    } });
  });

  it('drops wrongly typed detail values', () => {
    const e = new BridgeError('too_large', { field: 1, reason: { x: 1 }, limit: '5', retryAfterSec: Number.NaN, ids: 'm1.a', hint: null } as never);
    expect(toToolError(e, 'c').error).toEqual({ code: 'too_large', message: TABLE.too_large[1], retryable: false, correlationId: 'c' });
  });

  it('caps ids at 50', () => {
    const ids = Array.from({ length: 80 }, (_v, i) => `id${i}`);
    expect(toToolError(new BridgeError('not_found', { ids }), 'c').error.ids).toHaveLength(50);
  });

  it('detail can never override code, message, retryable or correlationId', () => {
    const e = new BridgeError('busy', { code: 'internal', message: TEST_PASSWORD, retryable: false, correlationId: 'forged' } as never);
    expect(toToolError(e, 'real')).toEqual({ error: { code: 'busy', message: TABLE.busy[1], retryable: true, correlationId: 'real' } });
  });

  it.each([
    ['a plain Error', new Error(`database at 10.0.0.1 password=${TEST_PASSWORD}`)],
    ['a TypeError', new TypeError(TEST_PASSWORD)],
    ['a string', TEST_PASSWORD],
    ['null', null],
    ['undefined', undefined],
    ['an object posing as BridgeError', { code: 'not_found', detail: { hint: TEST_PASSWORD }, message: TEST_PASSWORD }],
    ['a BridgeError-prototype object with an unknown code', Object.assign(Object.create(BridgeError.prototype) as object, { code: 'toString', detail: { hint: TEST_PASSWORD } })],
    ['a BridgeError with an unknown code', new BridgeError('nope' as ErrorCode, { hint: TEST_PASSWORD })],
    ['a BridgeError with __proto__ code', new BridgeError('__proto__' as ErrorCode)],
  ])('maps %s to internal without reading it', (_l, e) => {
    const out = toToolError(e, 'cid');
    expect(out).toEqual({ error: { code: 'internal', message: 'Internal error.', retryable: false, correlationId: 'cid' } });
    expect(JSON.stringify(out)).not.toContain(TEST_PASSWORD);
  });

  it('never touches message, cause or stack (throwing getters are not invoked)', () => {
    const e = new BridgeError('not_found', { field: 'id' });
    for (const k of ['message', 'cause', 'stack']) {
      Object.defineProperty(e, k, { get: () => { throw new Error(`read ${k}`); } });
    }
    expect(toToolError(e, 'c').error.code).toBe('not_found');
    const plain = new Error('x');
    for (const k of ['message', 'cause', 'stack']) {
      Object.defineProperty(plain, k, { get: () => { throw new Error(`read ${k}`); } });
    }
    expect(toToolError(plain, 'c').error.code).toBe('internal');
  });

  it('never includes upstream text in the serialized payload', () => {
    const e = new BridgeError('upstream_auth_failed', {}, { cause: new Error(`535 5.7.8 auth failed for owner@icloud.com ${TEST_PASSWORD}`) });
    const s = JSON.stringify(toToolError(e, 'c'));
    expect(s).not.toContain(TEST_PASSWORD);
    expect(s).not.toContain('535');
    expect(s).not.toContain('owner@icloud.com');
  });
});
