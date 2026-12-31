// Allowlisted structured logger (DESIGN §6.4). The only module allowed to touch `console.`.
import type { Family } from './config';

export type LogEvent = 'request' | 'auth_reject' | 'ip_reject' | 'rate_limited' | 'kill_switch' | 'oauth_error' | 'consent'
  | 'passkey' | 'setup' | 'owner_action' | 'tool_call' | 'upstream' | 'circuit' | 'gate' | 'quota' | 'compat' | 'config'
  | 'audit' | 'internal_error' | 'owner_settings' | 'mail_filter' | 'web_tool';

export interface LogFields {
  cid?: string; route?: string; method?: string; status?: number; durMs?: number; tool?: string; code?: string;
  called?: string;   // S3: the published tool name a call used, only when it differs from `tool` (the base)
  upstream?: 'imap' | 'smtp' | 'caldav' | 'carddav' | 'graph' | 'gmail' | 'm365-token' | 'google-token'; attempt?: number; count?: number; decision?: string;
  reason?: string; family?: Family; adjust?: string; errName?: string;   // errName: constructor name only
  connector?: string;   // a connector id only (LOG_CONNECTOR_ID_RE); anything else is dropped
  // S2, the `owner_settings` line (one per applied panel settings change): the new revision, whether the change only
  // narrowed what agents may do, and the PATHS that changed (never a value). `paths` keeps only well-formed paths
  // (LOG_SETTINGS_PATH_RE), in order, at most LOG_SETTINGS_PATHS_MAX of them; it is written joined with ','.
  rev?: number; direction?: 'narrow' | 'widen'; paths?: readonly string[];
  // The `mail_filter` line (one per filtered mail call; src/gateway/mail-filter/enforce.ts): the account id, how many
  // messages were judged, hidden and left undecided, what the model was asked, and how many provider pages a search read.
  // Counts only: never mail text, an address, a folder or label name, a message id or a rule. `account` keeps only an
  // account id (LOG_ACCOUNT_ID_RE).
  account?: string; examined?: number; hidden?: number; undecided?: number; rawPages?: number; ai?: LogAiCounts;
}

/** The `ai` member of a `mail_filter` line: model calls made, answers taken from the cache, model calls that failed. */
export interface LogAiCounts { readonly asked: number; readonly cached: number; readonly failed: number }

export interface Logger {
  info(e: LogEvent, f?: LogFields): void;
  warn(e: LogEvent, f?: LogFields): void;
  error(e: LogEvent, f?: LogFields): void;
}

const EVENTS: ReadonlySet<string> = new Set<LogEvent>([
  'request', 'auth_reject', 'ip_reject', 'rate_limited', 'kill_switch', 'oauth_error', 'consent', 'passkey', 'setup',
  'owner_action', 'tool_call', 'upstream', 'circuit', 'gate', 'quota', 'compat', 'config', 'audit', 'internal_error',
  'owner_settings', 'mail_filter', 'web_tool',
]);

const STRING_FIELDS = ['cid', 'route', 'method', 'tool', 'called', 'code', 'upstream', 'decision', 'reason', 'family', 'adjust', 'errName', 'connector'] as const;
const NUMBER_FIELDS = ['status', 'durMs', 'attempt', 'count', 'rev', 'examined', 'hidden', 'undecided', 'rawPages'] as const;
const AI_FIELDS = ['asked', 'cached', 'failed'] as const;
const DIRECTIONS: ReadonlySet<string> = new Set(['narrow', 'widen']);
/** One settings path as src/settings/plan.ts flattens a document (`apps/<id>/clientId`, `accounts/<id>/ops/write`,
 *  `policy/dailyCaps/send`, `basics/switches/mail.send`, `accounts/#malformed`): section, ids and field names only, never a value. */
export const LOG_SETTINGS_PATH_RE = /^[A-Za-z#][A-Za-z0-9#_./-]{0,127}$/;
/** At most this many paths on one line; more are cut and marked with a final `+`. */
export const LOG_SETTINGS_PATHS_MAX = 50;
const UPSTREAMS: ReadonlySet<string> = new Set(['imap', 'smtp', 'caldav', 'carddav', 'graph', 'gmail', 'm365-token', 'google-token']);
const FAMILIES: ReadonlySet<string> = new Set([
  'mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
  'm365.mail.read', 'gmail.mail.read',
  'other.mail.read', 'other.calendar.read', 'other.contacts.read',
]);
/**
 * The only values the `connector` field carries: a connector id, the rule of src/gateway/routes.ts and the contract
 * (`ConnectorDecl.id`). Restated, not imported, so the logger has no dependencies; a unit test keeps the two equal.
 */
export const LOG_CONNECTOR_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
/** The only values the `account` field carries: an account id (src/config/schema.ts AccountIdZ; restated as above). */
export const LOG_ACCOUNT_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
const MAX_CHARS = 64;
/**
 * Code points stripped from every logged string, as inclusive [first, last] ranges: C0, DEL, C1, the U+2028/U+2029
 * line separators, and every invisible/format character that `sanitizeText` removes (content.ts
 * INVISIBLE_CODE_POINT_RANGES; kept here, not imported, so the logger has no dependencies \u2014 a unit test keeps the two
 * in sync). The class is built from numbers so the source stays pure ASCII.
 */
export const LOG_STRIPPED_CODE_POINT_RANGES: readonly (readonly [number, number])[] = Object.freeze([
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160],
  [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f], [0x2028, 0x2029], [0x202a, 0x202e], [0x2060, 0x206f],
  [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfffb], [0x1bca0, 0x1bca3],
  [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
] as const);
const CONTROL_RE = new RegExp(
  `[${LOG_STRIPPED_CODE_POINT_RANGES.map(([lo, hi]) => `\\u{${lo.toString(16)}}-\\u{${hi.toString(16)}}`).join('')}]`, 'gu');

/** Control-strips and truncates to 64 code points. */
function cleanString(s: string): string {
  const stripped = s.replace(CONTROL_RE, '');
  const cps = Array.from(stripped);
  return cps.length > MAX_CHARS ? cps.slice(0, MAX_CHARS).join('') : stripped;
}

/** Builds the allowlisted record. Exported for tests only through `createLogger`'s sink. */
function buildRecord(level: 'info' | 'warn' | 'error', e: LogEvent, f: LogFields | undefined): Record<string, string | number | Record<string, number>> {
  const rec: Record<string, string | number | Record<string, number>> = { level, event: EVENTS.has(e) ? e : 'internal_error' };
  if (!f || typeof f !== 'object') return rec;
  const src = f as Record<string, unknown>;
  for (const k of STRING_FIELDS) {
    const v = src[k];
    if (typeof v !== 'string') continue;
    if (k === 'upstream' && !UPSTREAMS.has(v)) continue;
    if (k === 'family' && !FAMILIES.has(v)) continue;
    if (k === 'connector' && !LOG_CONNECTOR_ID_RE.test(v)) continue;
    // A route is a path: never a query or fragment.
    const value = k === 'route' ? v.split(/[?#]/, 1)[0] ?? '' : v;
    rec[k] = cleanString(value);
  }
  for (const k of NUMBER_FIELDS) {
    const v = src[k];
    if (typeof v === 'number' && Number.isFinite(v)) rec[k] = Math.round(v);
  }
  const account = src.account;
  if (typeof account === 'string' && LOG_ACCOUNT_ID_RE.test(account)) rec.account = account;
  const ai = src.ai;
  if (ai !== null && typeof ai === 'object') {
    const counts: Record<string, number> = {};
    for (const k of AI_FIELDS) {
      const v = (ai as Record<string, unknown>)[k];
      if (typeof v === 'number' && Number.isFinite(v)) counts[k] = Math.round(v);
    }
    rec.ai = counts;
  }
  const direction = src.direction;
  if (typeof direction === 'string' && DIRECTIONS.has(direction)) rec.direction = direction;
  const paths = src.paths;
  if (Array.isArray(paths)) {
    const kept: string[] = [];
    let cut = false;
    for (const p of paths as unknown[]) {
      if (typeof p !== 'string' || !LOG_SETTINGS_PATH_RE.test(p)) continue;
      if (kept.length >= LOG_SETTINGS_PATHS_MAX) {
        cut = true;
        break;
      }
      kept.push(p);
    }
    if (cut) kept.push('+');
    rec.paths = kept.join(',');
  }
  return rec;
}

/** One JSON line per event; default sink `console.log`. A failing sink never throws. */
export function createLogger(sink?: (line: string) => void): Logger {
  const out = sink ?? ((line: string) => console.log(line));
  const emit = (level: 'info' | 'warn' | 'error', e: LogEvent, f?: LogFields): void => {
    try {
      out(JSON.stringify(buildRecord(level, e, f)));
    } catch {
      // Logging must never break a request.
    }
  };
  return {
    info: (e, f) => emit('info', e, f),
    warn: (e, f) => emit('warn', e, f),
    error: (e, f) => emit('error', e, f),
  };
}
