// Typed, safe errors (DESIGN §6.3). Nothing here ever reads an error's `cause` or `message`.

export type ErrorCode = 'invalid_input' | 'not_found' | 'stale_id' | 'conflict' | 'gate_refused' | 'readonly_calendar'
  | 'daily_cap_reached' | 'busy' | 'rate_limited' | 'too_large' | 'unsupported' | 'upstream_unavailable'
  | 'upstream_auth_failed' | 'circuit_open' | 'disabled' | 'outcome_unknown' | 'in_progress' | 'internal';

export type SafeDetail = { field?: string; reason?: string; limit?: number; retryAfterSec?: number; ids?: string[]; hint?: string };

export class BridgeError extends Error {
  constructor(readonly code: ErrorCode, readonly detail: SafeDetail = {}, options?: { cause?: unknown }) {
    // The message is the code only: never upstream text.
    super(code, options);
    this.name = 'BridgeError';
  }
}

export interface ToolErrorPayload {
  error: { code: ErrorCode; message: string; retryable: boolean; correlationId: string } & SafeDetail;
}

export const ERROR_MESSAGES: Readonly<Record<ErrorCode, { message: string; retryable: boolean }>> = Object.freeze({
  invalid_input: { message: 'The request was invalid.', retryable: false },
  not_found: { message: 'The item no longer exists.', retryable: false },
  stale_id: { message: 'The mailbox changed since this id was issued; search again for fresh ids.', retryable: false },
  conflict: { message: 'The item changed since it was read; fetch it again and retry with the new etag.', retryable: false },
  gate_refused: { message: 'Refused by the outbound safety policy.', retryable: false },
  readonly_calendar: { message: 'That calendar is read-only.', retryable: false },
  daily_cap_reached: { message: 'The daily limit for this action has been reached.', retryable: false },
  busy: { message: 'The mailbox is busy with other requests; retry in a few seconds.', retryable: true },
  rate_limited: { message: 'Too many requests; retry later.', retryable: true },
  too_large: { message: 'The result or item is too large.', retryable: false },
  unsupported: { message: 'This operation is not supported by the server.', retryable: false },
  upstream_unavailable: { message: 'iCloud is temporarily unavailable; retry later.', retryable: true },
  upstream_auth_failed: {
    message: 'iCloud rejected the app-specific password. If the Apple Account password was changed, all app-specific passwords were revoked; the owner must create a new one and update the Worker secret.',
    retryable: false,
  },
  circuit_open: {
    message: 'iCloud access is paused after repeated authentication failures. The owner must update the app-specific password and reset the breaker on the owner page.',
    retryable: false,
  },
  disabled: { message: 'This capability is disabled.', retryable: false },
  outcome_unknown: { message: 'The write may or may not have been applied. Check the current state before retrying.', retryable: false },
  in_progress: { message: 'The same idempotency key is still being processed.', retryable: true },
  internal: { message: 'Internal error.', retryable: false },
});

const DETAIL_KEYS = ['field', 'reason', 'limit', 'retryAfterSec', 'ids', 'hint'] as const;

/** Copies only the allowlisted, correctly typed SafeDetail fields. */
function safeDetail(d: SafeDetail): SafeDetail {
  const out: SafeDetail = {};
  for (const k of DETAIL_KEYS) {
    const v = (d as Record<string, unknown>)[k];
    if (v === undefined) continue;
    if (k === 'limit' || k === 'retryAfterSec') {
      if (typeof v === 'number' && Number.isFinite(v)) out[k] = v;
    } else if (k === 'ids') {
      if (Array.isArray(v)) out.ids = v.filter((x): x is string => typeof x === 'string').slice(0, 50);
    } else if (typeof v === 'string') {
      out[k] = v;
    }
  }
  return out;
}

/** Non-BridgeError → 'internal'. Never reads `cause` or `message`. */
export function toToolError(e: unknown, correlationId: string): ToolErrorPayload {
  const isBridge = e instanceof BridgeError && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, e.code);
  const code: ErrorCode = isBridge ? (e as BridgeError).code : 'internal';
  const { message, retryable } = ERROR_MESSAGES[code];
  const detail = isBridge ? safeDetail((e as BridgeError).detail ?? {}) : {};
  return { error: { ...detail, code, message, retryable, correlationId } };
}
