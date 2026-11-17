// The calendar connector error vocabulary (CALENDAR_CONNECTOR_ERRORS and CalendarConnectorErrorDto,
// src/categories/calendar/dto.ts): the table's shape, row by row, and what the schema makes of each error a CalDAV
// connector raises itself. (The data model's caps and connector-facing schemas are covered by interfaces.test.ts; that the
// table is exactly what the connectors' code can raise is errors-scan.test.ts.)
import { describe, expect, it } from 'vitest';
import {
  CALENDAR_CONNECTOR_ERRORS, CALENDAR_ERROR_CODES, CALENDAR_ERROR_FIELDS, CalendarConnectorErrorDto,
} from '../../../../src/categories/calendar/dto';
import { BridgeError, type ErrorCode } from '../../../../src/core/errors';

const T = CALENDAR_CONNECTOR_ERRORS;
const UPSTREAM_REASONS = ['href_invalid', 'href_foreign', 'xml_rejected', 'xml_invalid', 'xml_unexpected', 'discovery_invalid', 'principal_missing', 'home_missing'];
const ok = (v: unknown): boolean => CalendarConnectorErrorDto.safeParse(v).success;

describe('CALENDAR_CONNECTOR_ERRORS: the table', () => {
  it('holds exactly the four codes a CalDAV connector constructs, in ErrorCode order, deep-frozen', () => {
    expect(Object.keys(T)).toEqual(['invalid_input', 'not_found', 'upstream_unavailable', 'internal']);
    const at = Object.keys(T).map((c) => (CALENDAR_ERROR_CODES as readonly string[]).indexOf(c));
    expect(at.every((x) => x >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(Object.isFrozen(T)).toBe(true);
    for (const row of Object.values(T)) expect(Object.isFrozen(row) && Object.isFrozen(row!.keys) && Object.isFrozen(row!.reasons) && Object.isFrozen(row!.fields)).toBe(true);
  });

  it('each row: the detail keys, reasons and fields the connector code gives that code', () => {
    expect(T.invalid_input).toEqual({ keys: ['field'], reasons: [], fields: ['calendarId', 'eventId'] });
    expect(T.not_found).toEqual({ keys: ['reason'], reasons: ['addressbook_missing'], fields: [] });
    expect(T.upstream_unavailable).toEqual({ keys: ['reason'], reasons: UPSTREAM_REASONS, fields: [] });
    expect(T.internal).toEqual({ keys: [], reasons: [], fields: [] });
  });

  it('the rows are consistent: reasons only on a row with the reason key, fields only on a row with the field key, all well formed', () => {
    for (const [code, row] of Object.entries(T)) {
      expect(row!.reasons.length === 0 || row!.keys.includes('reason'), code).toBe(true);
      expect(row!.fields.length === 0 || row!.keys.includes('field'), code).toBe(true);
      for (const r of row!.reasons) expect(r, code).toMatch(/^[a-z][a-z0-9_]{0,40}$/);
      for (const f of row!.fields) expect(CALENDAR_ERROR_FIELDS as readonly string[], code).toContain(f);
      expect(new Set(row!.reasons).size).toBe(row!.reasons.length);
      expect(row!.keys.every((k) => ['field', 'reason', 'limit', 'retryAfterSec'].includes(k))).toBe(true);
    }
  });

  it('no row for what only the core or the category raise, or what is raised below the connector and passed on by identity', () => {
    for (const code of ['stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy', 'rate_limited', 'too_large', 'unsupported',
      'upstream_auth_failed', 'circuit_open', 'disabled', 'outcome_unknown', 'in_progress'] as const satisfies readonly ErrorCode[]) {
      expect(Object.hasOwn(T, code), code).toBe(false);
    }
  });
});

describe('CalendarConnectorErrorDto: each error a CalDAV connector raises, as the checked connector parses it', () => {
  /** Every error the table admits: bare, and with each listed reason and each listed field. */
  const admitted = (): { code: string; detail: Record<string, string> }[] => {
    const out: { code: string; detail: Record<string, string> }[] = [];
    for (const [code, row] of Object.entries(T)) {
      out.push({ code, detail: {} });
      for (const reason of row!.reasons) out.push({ code, detail: { reason } });
      for (const field of row!.fields) out.push({ code, detail: { field } });
    }
    return out;
  };

  it('accepts each one and yields an equal fresh copy, keys in the same order', () => {
    const all = admitted();
    expect(all).toHaveLength(4 + 2 + 1 + 8);
    for (const e of all) {
      const r = CalendarConnectorErrorDto.safeParse(e);
      expect(r.success, JSON.stringify(e)).toBe(true);
      if (!r.success) continue;
      expect(JSON.stringify(r.data)).toBe(JSON.stringify(e));
      expect(r.data).not.toBe(e);
      expect(r.data.detail).not.toBe(e.detail);
    }
  });

  it('the errors the connector code really builds are among them (as BridgeError objects, read as plain data)', () => {
    for (const e of [
      new BridgeError('invalid_input', { field: 'eventId' }), new BridgeError('invalid_input', { field: 'calendarId' }), new BridgeError('not_found'),
      new BridgeError('upstream_unavailable', { reason: 'href_foreign' }), new BridgeError('upstream_unavailable', { reason: 'xml_rejected' }),
      new BridgeError('upstream_unavailable', { reason: 'principal_missing' }), new BridgeError('internal'),
    ]) expect(ok({ code: e.code, detail: { ...e.detail } }), `${e.code} ${JSON.stringify(e.detail)}`).toBe(true);
  });

  it('refuses a reason or field outside the row, a key the row does not allow, and every other code', () => {
    for (const v of [
      { code: 'invalid_input', detail: { field: 'id' } },                     // resolveResourcePath's contact field: never the calendar's
      { code: 'invalid_input', detail: { field: 'eventId', reason: 'x' } },
      { code: 'invalid_input', detail: { reason: 'path' } },
      { code: 'not_found', detail: { reason: 'not_invited' } },               // the category's respond refusal
      { code: 'not_found', detail: { field: 'eventId' } },
      { code: 'upstream_unavailable', detail: { reason: 'malformed' } },      // the kit's; not reachable from these connectors
      { code: 'upstream_unavailable', detail: { reason: 'server_error' } },   // raised by the DAV transport: passed on by identity
      { code: 'upstream_unavailable', detail: { reason: 'etag_missing' } },   // the category's
      { code: 'upstream_unavailable', detail: { reason: 'href_skipped' } },   // a log line's reason, never an error's
      { code: 'upstream_unavailable', detail: { retryAfterSec: 3 } },
      { code: 'internal', detail: { reason: 'backup_failed' } },
      { code: 'internal', detail: { limit: 1 } },
      { code: 'conflict', detail: {} }, { code: 'too_large', detail: {} }, { code: 'outcome_unknown', detail: {} },
      { code: 'readonly_calendar', detail: {} }, { code: 'upstream_auth_failed', detail: {} },
    ]) expect(ok(v), JSON.stringify(v)).toBe(false);
  });

  it('refuses a hint, ids, an unknown key, a missing detail, an accessor and a value that is not plain data', () => {
    expect(ok({ code: 'not_found', detail: { hint: 'Fetch the event first.' } })).toBe(false);
    expect(ok({ code: 'not_found', detail: { ids: ['e1.x'] } })).toBe(false);
    expect(ok({ code: 'internal', detail: {}, extra: true })).toBe(false);
    expect(ok({ code: 'internal' })).toBe(false);
    let read = false;
    const getter = { code: 'internal', get detail(): object { read = true; return {}; } };
    expect(ok(getter)).toBe(false);
    expect(read).toBe(false);
    expect(ok(new BridgeError('internal'))).toBe(false);
    const r = CalendarConnectorErrorDto.safeParse({ code: 'internal', detail: { reason: 'x' } });
    expect(r.success).toBe(false);
    if (!r.success) expect(JSON.stringify(r.error.issues)).not.toContain('"x"');
  });
});
