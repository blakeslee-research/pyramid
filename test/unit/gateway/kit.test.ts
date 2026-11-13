// src/gateway/kit.ts and src/gateway/dto-common.ts (GATEWAY-CONTRACTS C§1, C§11; GATEWAY-P4c plan §5(f), §7 W1). Every
// helper on good and malformed input; every error is a BridgeError with a closed code and reason that never repeats the
// value it was given; and the kit reaches nothing a connector could not import itself.
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { AccountIdZ as ConfigAccountIdZ, MAX_TAGS, TagZ as ConfigTagZ } from '../../../src/config/schema';
import { BridgeError as CoreBridgeError } from '../../../src/core/errors';
import type { HttpResponse, Json, LocalId } from '../../../src/gateway/contract';
import {
  ACCOUNT_ID_RE, AccountIdZ, AddressZ, Bytes, ConnectorPageZ, DateTimeZ, DateZ, EtagZ, Instant, jsonBytes, LocalIdZ,
  LOCAL_ID_RE as DTO_LOCAL_ID_RE, MAX_POSITION_BYTES, MAX_SOURCE_TAGS, PositionZ, RawText, RecurrenceIdZ, SourceLabelZ, TAG_RE, TagZ, TimeZoneZ,
} from '../../../src/gateway/dto-common';
import * as kit from '../../../src/gateway/kit';
import {
  asLocal, basicRecurrenceId, BridgeError, defineConnectorDecl, isPlainJson, json, jsonBody, LOCAL_ID_RE, packLocal,
  recurrenceIdOf, retryAfterSec, statusToError, unpackLocal,
} from '../../../src/gateway/kit';
import { DateTimeZ as SchemasDateTimeZ, DateZ as SchemasDateZ, RecurrenceIdZ as SchemasRecurrenceIdZ, TimeZoneZ as SchemasTimeZoneZ } from '../../../src/mcp/schemas';
import { importsOf, moduleScopeViolations, resolveSpec, SRC_FILES, stripSource, valueImportClosure } from '../../security/scan-lib';

const SECRET = 'zz-canary-value-7f3a91';

const res = (status: number, headers: Record<string, string> = {}, body: Uint8Array | string = ''): HttpResponse => ({
  status, headers, body: typeof body === 'string' ? new TextEncoder().encode(body) : body, finalUrl: 'https://api.example.com/x',
});

/** Runs `f`, which must throw a BridgeError, and returns it after checking that nothing about it repeats `canary`. */
function refusal(f: () => unknown, canary: string = SECRET): BridgeError {
  let caught: unknown = null;
  try {
    f();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(BridgeError);
  const e = caught as BridgeError;
  expect(e.message).toBe(e.code);
  expect(e.cause).toBeUndefined();
  expect(JSON.stringify(e.detail)).not.toContain(canary);
  expect(String(e.stack ?? '').split('\n')[0]).not.toContain(canary);
  return e;
}

const codeOf = (e: BridgeError | null): unknown => (e === null ? null : { code: e.code, ...e.detail });

describe('kit: module hygiene', () => {
  const KIT = 'src/gateway/kit.ts';
  const src = SRC_FILES.get(KIT)!;

  it('value-imports only src/core/errors (which a connector may import itself), and the contract as types only', () => {
    const refs = importsOf(stripSource(src).noComments).map((r) => `${resolveSpec(KIT, r.spec)}|${r.typeOnly ? 'type' : 'value'}`).sort();
    expect(refs).toEqual(['src/core/errors|type', 'src/core/errors|value', 'src/core/errors|value', 'src/gateway/contract|type']);
    const closure = valueImportClosure(SRC_FILES, KIT);
    expect([...closure.modules.keys()].sort()).toEqual(['src/core/errors.ts', KIT]);
    expect([...closure.packages.keys()]).toEqual([]);
    expect([...closure.unresolved.keys()]).toEqual([]);
  });

  it('does no work at module load (the module-scope rule), and re-exports the one BridgeError class', () => {
    expect(moduleScopeViolations(KIT, src)).toEqual([]);
    expect(BridgeError).toBe(CoreBridgeError);
    expect(Object.keys(kit).sort()).toEqual([
      'BridgeError', 'LOCAL_ID_RE', 'asLocal', 'basicRecurrenceId', 'defineConnectorDecl', 'isPlainJson', 'json', 'jsonBody', 'packLocal',
      'recurrenceIdOf', 'retryAfterSec', 'statusToError', 'unpackLocal',
    ]);
  });

  it('dto-common does no work at module load either, and no live-path module imports the new modules yet', () => {
    expect(moduleScopeViolations('src/gateway/dto-common.ts', SRC_FILES.get('src/gateway/dto-common.ts')!)).toEqual([]);
    const importers: string[] = [];
    for (const [file, s] of SRC_FILES) {
      for (const r of importsOf(stripSource(s).noComments)) {
        if (!r.spec.startsWith('.')) continue;
        const t = resolveSpec(file, r.spec);
        if (t === 'src/gateway/kit' || t === 'src/gateway/dto-common') importers.push(`${file} -> ${t}`);
      }
    }
    // Only dto-common itself (for LOCAL_ID_RE and isPlainJson), and later workstreams' new gateway and connector files.
    expect(importers.filter((x) => !/^src\/(?:gateway\/(?:routes|hosts|registry|handles|inspect|checked-egress)|connectors\/)/.test(x)))
      .toEqual(['src/gateway/dto-common.ts -> src/gateway/kit']);
  });
});

describe('kit: statusToError', () => {
  it('2xx and 304 are not errors', () => {
    for (const s of [200, 201, 204, 207, 299, 304]) expect(statusToError(res(s)), String(s)).toBeNull();
  });

  it('maps every other status to the shared error, by class', () => {
    const cases: [number, unknown][] = [
      [401, { code: 'upstream_auth_failed' }],
      [404, { code: 'not_found' }], [410, { code: 'not_found' }],
      [409, { code: 'conflict' }], [412, { code: 'conflict' }],
      [413, { code: 'too_large' }],
      [403, { code: 'upstream_unavailable', reason: 'forbidden' }],
      [500, { code: 'upstream_unavailable', reason: 'upstream_status' }], [502, { code: 'upstream_unavailable', reason: 'upstream_status' }],
      [503, { code: 'upstream_unavailable', reason: 'upstream_status' }], [599, { code: 'upstream_unavailable', reason: 'upstream_status' }],
      [400, { code: 'upstream_unavailable', reason: 'unexpected_status' }], [405, { code: 'upstream_unavailable', reason: 'unexpected_status' }],
      [301, { code: 'upstream_unavailable', reason: 'unexpected_status' }], [302, { code: 'upstream_unavailable', reason: 'unexpected_status' }],
      [100, { code: 'upstream_unavailable', reason: 'unexpected_status' }], [0, { code: 'upstream_unavailable', reason: 'unexpected_status' }],
    ];
    for (const [s, want] of cases) {
      const e = statusToError(res(s, { 'x-detail': SECRET }, `{"error":"${SECRET}"}`));
      expect(codeOf(e), String(s)).toEqual(want);
      expect(e?.message).toBe(e?.code);
      expect(JSON.stringify(e?.detail)).not.toContain(SECRET);
    }
  });

  it('404/410 may answer stale_id instead, and nothing else changes', () => {
    expect(codeOf(statusToError(res(404), { notFound: 'stale_id' }))).toEqual({ code: 'stale_id' });
    expect(codeOf(statusToError(res(410), { notFound: 'stale_id' }))).toEqual({ code: 'stale_id' });
    expect(codeOf(statusToError(res(410), { notFound: 'not_found' }))).toEqual({ code: 'not_found' });
    expect(codeOf(statusToError(res(409), { notFound: 'stale_id' }))).toEqual({ code: 'conflict' });
    // A value outside the closed set is not passed through.
    expect(codeOf(statusToError(res(404), { notFound: 'internal' as 'stale_id' | 'not_found' }))).toEqual({ code: 'not_found' });
  });

  it('429 carries retryAfterSec from the header (delta or date), else 60', () => {
    const now = Date.UTC(2026, 10, 12, 12, 0, 0);
    expect(codeOf(statusToError(res(429, { 'retry-after': '7' })))).toEqual({ code: 'rate_limited', retryAfterSec: 7 });
    expect(codeOf(statusToError(res(429, { 'retry-after': 'Thu, 12 Nov 2026 12:02:00 GMT' }), { nowMs: now }))).toEqual({ code: 'rate_limited', retryAfterSec: 120 });
    expect(codeOf(statusToError(res(429)))).toEqual({ code: 'rate_limited', retryAfterSec: 60 });
    expect(codeOf(statusToError(res(429, { 'retry-after': SECRET })))).toEqual({ code: 'rate_limited', retryAfterSec: 60 });
  });
});

describe('kit: retryAfterSec', () => {
  const now = Date.UTC(2026, 10, 12, 12, 0, 0);

  it('reads delta-seconds, clamped to 1..3600', () => {
    expect(retryAfterSec('120')).toBe(120);
    expect(retryAfterSec(' 30 ')).toBe(30);
    expect(retryAfterSec('0')).toBe(1);
    expect(retryAfterSec('3600')).toBe(3600);
    expect(retryAfterSec('3601')).toBe(3600);
    expect(retryAfterSec('9999999999')).toBe(3600);
  });

  it('reads an IMF-fixdate HTTP date relative to the clock given, clamped', () => {
    expect(retryAfterSec('Thu, 12 Nov 2026 12:00:30 GMT', now)).toBe(30);
    expect(retryAfterSec('Thu, 12 Nov 2026 12:00:30 GMT', now + 500)).toBe(30);   // rounded up
    expect(retryAfterSec('Thu, 12 Nov 2026 11:00:00 GMT', now)).toBe(1);          // in the past
    expect(retryAfterSec('Fri, 13 Nov 2026 12:00:00 GMT', now)).toBe(3600);       // too far
    // Without a clock argument the real clock is used: a date long past clamps to 1.
    expect(retryAfterSec('Mon, 01 Jan 2001 00:00:00 GMT')).toBe(1);
  });

  it('answers 60 for anything absent or unparseable', () => {
    for (const h of [undefined, '', '   ', 'abc', '-5', '1.5', '1e3', '0x10', '12345678901', 'Thu, 31 Feb 2026 12:00:00 GMT',
      'Thursday, 12-Nov-26 12:00:00 GMT', 'Thu Nov 12 12:00:00 2026', 'Thu, 12 Nov 2026 25:00:00 GMT', 'Thu, 12 Nov 2026 12:00:00 UTC',
      `${'1'.repeat(65)}`, SECRET]) {
      expect(retryAfterSec(h, now), String(h)).toBe(60);
    }
    expect(retryAfterSec(42 as unknown as string)).toBe(60);
  });
});

describe('kit: json and jsonBody', () => {
  it('parses a JSON object body, BOM tolerated', () => {
    expect(json(res(200, {}, '{"a":1,"b":[true,null,"x"],"c":{"d":"é"}}'))).toEqual({ a: 1, b: [true, null, 'x'], c: { d: 'é' } });
    expect(json(res(200, {}, new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode('{"a":2}')])))).toEqual({ a: 2 });
    // A "__proto__" key stays an own data property and changes no prototype.
    const o = json(res(200, {}, '{"__proto__":{"polluted":true}}'));
    expect(Object.getPrototypeOf(o)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('refuses a non-object, invalid JSON or bad UTF-8 as upstream_unavailable{malformed}, never echoing the body', () => {
    for (const body of ['[1,2]', 'null', '"x"', '42', 'true', '', `{"a":"${SECRET}"`, `${SECRET}`, `{"a":1}trailing-${SECRET}`]) {
      expect(codeOf(refusal(() => json(res(200, {}, body)))), body).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    }
    expect(codeOf(refusal(() => json(res(200, {}, new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])))))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => json(res(200, {}, new Uint8Array([0xed, 0xa0, 0x80])))))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
  });

  it('isPlainJson accepts plain data only', () => {
    for (const v of [null, true, false, 0, -1.5, '', 'x', [], [1, [2, [3]]], {}, { a: { b: [null] } }, Object.assign(Object.create(null) as object, { a: 1 })]) {
      expect(isPlainJson(v), JSON.stringify(v)).toBe(true);
    }
    class Thing { a = 1; }
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    const cyclicArray: unknown[] = [];
    cyclicArray.push(cyclicArray);
    let deep: unknown = 1;
    for (let i = 0; i < 70; i++) deep = [deep];
    let ok: unknown = 1;
    for (let i = 0; i < 60; i++) ok = { v: ok };
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [1, , 3];
    for (const [what, v] of [
      ['undefined', undefined], ['a function', () => 1], ['NaN', Number.NaN], ['Infinity', Number.POSITIVE_INFINITY], ['a bigint', 1n],
      ['a symbol', Symbol('s')], ['a Map', new Map()], ['a Set', new Set()], ['a Date', new Date(0)], ['a Uint8Array', new Uint8Array(1)],
      ['a class instance', new Thing()], ['a cycle', cyclic], ['an array cycle', cyclicArray], ['a sparse array', sparse],
      ['an undefined property', { a: undefined }], ['a nested function', { a: [{ b: () => 1 }] }], ['a toJSON method', { toJSON: () => 'x' }],
      ['a symbol key', { [Symbol('k')]: 1 }], ['nesting deeper than 64', deep], ['a boxed string', new String('x')],
    ] as const) expect(isPlainJson(v), what).toBe(false);
    expect(isPlainJson(ok)).toBe(true);
    // A shared (non-cyclic) reference is fine.
    const shared = { a: 1 };
    expect(isPlainJson({ x: shared, y: shared, z: [shared, shared] })).toBe(true);
  });

  it('jsonBody stringifies plain data and refuses anything else as a bare internal error', () => {
    expect(jsonBody({ a: [1, 'two', null, { b: false }] })).toBe('{"a":[1,"two",null,{"b":false}]}');
    expect(jsonBody('x')).toBe('"x"');
    expect(jsonBody(null)).toBe('null');
    for (const v of [{ secret: SECRET, f: () => SECRET }, { secret: SECRET, d: new Date(0) }, [SECRET, undefined], { n: Number.NaN, s: SECRET }]) {
      expect(codeOf(refusal(() => jsonBody(v as unknown as Json)))).toEqual({ code: 'internal' });
    }
  });
});

describe('kit: LocalIds', () => {
  it('LOCAL_ID_RE: printable ASCII without space, 1 to 1000 characters; dto-common shares the same expression', () => {
    expect(DTO_LOCAL_ID_RE).toBe(LOCAL_ID_RE);
    for (const s of ['a', '!', '~', 'a/b%20c', 'x'.repeat(1000), '<event>@cal']) expect(LOCAL_ID_RE.test(s), s).toBe(true);
    for (const s of ['', ' ', 'a b', 'x'.repeat(1001), 'é', 'a\nb', 'a\tb', '\x7f', 'a\u0000']) expect(LOCAL_ID_RE.test(s), JSON.stringify(s)).toBe(false);
  });

  it('asLocal accepts a valid value and refuses anything else as malformed, without echoing it', () => {
    expect(asLocal('INBOX.42.7')).toBe('INBOX.42.7');
    for (const s of ['', `${SECRET} with space`, `${SECRET}\n`, `${SECRET}é`, SECRET.repeat(100)]) {
      expect(codeOf(refusal(() => asLocal(s))), s.slice(0, 30)).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    }
    for (const v of [null, undefined, 42, {}]) expect(codeOf(refusal(() => asLocal(v as unknown as string)))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
  });

  it('packLocal/unpackLocal round-trip any parts, "/" and "%" included', () => {
    for (const parts of [['a'], ['calendar id', 'event/1'], ['', ''], ['100%', 'a/b/c', 'ü€😀', ' '], ['/1234/calendars/home/', 'ABC-123.ics']]) {
      const id = packLocal(...parts);
      expect(LOCAL_ID_RE.test(id)).toBe(true);
      expect(unpackLocal(id, parts.length)).toEqual(parts);
      expect(id.split('/')).toHaveLength(parts.length);
    }
    expect(packLocal('cal id', 'ev/1')).toBe('cal%20id/ev%2F1');
  });

  it('unpackLocal answers null for the wrong part count, a non-canonical or broken escape, or a bad id', () => {
    const id = packLocal('a', 'b');
    expect(unpackLocal(id, 1)).toBeNull();
    expect(unpackLocal(id, 3)).toBeNull();
    for (const n of [0, -1, 1.5, Number.NaN]) expect(unpackLocal(id, n)).toBeNull();
    expect(unpackLocal('%41/b' as LocalId, 2)).toBeNull();          // 'A' written as %41: not packLocal's form
    expect(unpackLocal('a%2fb' as LocalId, 1)).toBeNull();           // lowercase hex: not packLocal's form
    expect(unpackLocal('a%2Fb' as LocalId, 1)).toEqual(['a/b']);
    expect(unpackLocal('%E0%A4%A' as LocalId, 1)).toBeNull();         // truncated escape
    expect(unpackLocal('%FF' as LocalId, 1)).toBeNull();              // not UTF-8
    expect(unpackLocal('a(b)' as LocalId, 1)).toEqual(['a(b)']);
    expect(unpackLocal('a b' as LocalId, 1)).toBeNull();
    expect(unpackLocal('' as LocalId, 1)).toBeNull();
    expect(unpackLocal(null as unknown as LocalId, 1)).toBeNull();
  });

  it('packLocal refuses no parts, a lone surrogate, a non-string or an over-long result as malformed, without echoing', () => {
    expect(codeOf(refusal(() => packLocal()))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => packLocal(''))) ).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => packLocal(SECRET, `x\ud800${SECRET}`)))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => packLocal(SECRET, 42 as unknown as string)))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => packLocal(SECRET.repeat(30), ' '.repeat(400))))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
  });
});

describe('kit: recurrence ids', () => {
  it('basicRecurrenceId gives the iCalendar basic form', () => {
    expect(basicRecurrenceId('2026-11-14T18:00:00Z')).toBe('20261114T180000Z');
    expect(basicRecurrenceId('2026-11-14')).toBe('20261114');
    expect(basicRecurrenceId('2028-02-29')).toBe('20280229');
  });

  it('basicRecurrenceId refuses anything else as invalid_input{field:recurrenceId}, without echoing', () => {
    for (const r of ['2026-02-30', '2027-02-29', '2026-13-01', '2026-11-14T24:00:00Z', '2026-11-14T18:60:00Z', '2026-11-14T18:00:00+01:00',
      '2026-11-14T18:00:00', '2026-11-14T18:00Z', '20261114', '', `2026-11-14T18:00:00Z${SECRET}`, SECRET]) {
      expect(codeOf(refusal(() => basicRecurrenceId(r))), r).toEqual({ code: 'invalid_input', field: 'recurrenceId' });
    }
    expect(codeOf(refusal(() => basicRecurrenceId(42 as unknown as string)))).toEqual({ code: 'invalid_input', field: 'recurrenceId' });
  });

  it('recurrenceIdOf keeps a date and converts a dateTime with Z or an offset to UTC', () => {
    expect(recurrenceIdOf({ date: '2026-11-14' })).toBe('2026-11-14');
    expect(recurrenceIdOf({ dateTime: '2026-11-14T18:00:00Z' })).toBe('2026-11-14T18:00:00Z');
    expect(recurrenceIdOf({ dateTime: '2026-11-14T18:00:00+01:00' })).toBe('2026-11-14T17:00:00Z');
    expect(recurrenceIdOf({ dateTime: '2026-11-14T18:00:00-05:30' })).toBe('2026-11-14T23:30:00Z');
    expect(recurrenceIdOf({ dateTime: '2026-11-14T23:30:00-01:00' })).toBe('2026-11-15T00:30:00Z');
    expect(recurrenceIdOf({ dateTime: '2026-01-01T00:30:00+01:00' })).toBe('2025-12-31T23:30:00Z');
    expect(recurrenceIdOf({ dateTime: '2026-11-14T18:00:00.987Z' })).toBe('2026-11-14T18:00:00Z');
    expect(recurrenceIdOf({ dateTime: '0099-06-01T12:00:00Z' })).toBe('0099-06-01T12:00:00Z');
    // The result always passes today's RecurrenceId validator.
    for (const t of [{ date: '2026-11-14' }, { dateTime: '2026-11-14T18:00:00+14:00' }]) expect(RecurrenceIdZ.safeParse(recurrenceIdOf(t)).success).toBe(true);
  });

  it('recurrenceIdOf refuses a floating time, both or neither field, an impossible value, or a year out of range as malformed', () => {
    for (const t of [
      {}, { date: '2026-11-14', dateTime: '2026-11-14T18:00:00Z' }, { dateTime: '2026-11-14T18:00:00' }, { dateTime: '2026-11-14T18:00Z' },
      { date: '2026-02-30' }, { date: '2026-11-14T00:00:00Z' }, { dateTime: '2026-02-30T18:00:00Z' }, { dateTime: '2026-11-14T18:00:00+19:00' },
      { dateTime: '2026-11-14T18:00:00+01:60' }, { dateTime: '0000-01-01T00:30:00+01:00' }, { dateTime: '9999-12-31T23:30:00-01:00' },
      { date: SECRET }, { dateTime: `2026-11-14T18:00:00Z ${SECRET}` }, { date: 20261114 as unknown as string },
    ]) expect(codeOf(refusal(() => recurrenceIdOf(t))), JSON.stringify(t)).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
    expect(codeOf(refusal(() => recurrenceIdOf(null as unknown as { date: string })))).toEqual({ code: 'upstream_unavailable', reason: 'malformed' });
  });
});

describe('kit: defineConnectorDecl', () => {
  const settings = z.object({ root: z.string().max(10) }).strict();
  const make = () => defineConnectorDecl({
    id: 'kit-test', category: 'contacts', label: 'Kit test', contract: 1, settings, baseCapabilities: [],
    limits: { concurrency: 1, requestMs: 1000, maxResponseBytes: 1024 },
    auth: { kind: 'password', protocols: ['http-basic'] },
    egress: { http: [{ name: 'dav', host: { setting: 'root' }, auth: 'basic', routes: [{ name: 'card-get', method: 'GET', path: '/(?<owner>[^/]+)/(?<item>[^/]+)', class: 'read', item: 'item', owner: 'owner', snapshot: { owner: 'path', etag: 'header' } }] }] },
  });

  it('returns the declaration itself, deep-frozen, with the settings schema left unfrozen and working', () => {
    const d = make();
    expect(d.id).toBe('kit-test');
    expect(Object.isFrozen(d)).toBe(true);
    for (const v of [d.limits, d.auth, d.auth.protocols, d.egress, d.egress.http, d.egress.http[0], d.egress.http[0].host, d.egress.http[0].routes,
      d.egress.http[0].routes[0], d.egress.http[0].routes[0].snapshot, d.baseCapabilities]) expect(Object.isFrozen(v)).toBe(true);
    expect(d.settings).toBe(settings);
    expect(Object.isFrozen(settings)).toBe(false);
    expect(settings.safeParse({ root: 'x' }).success).toBe(true);
    expect(settings.safeParse({ root: 'x', extra: 1 }).success).toBe(false);
    expect(() => { (d.egress.http[0].routes as unknown as unknown[]).push({}); }).toThrow(TypeError);
  });

  it('never throws, even on a shared, cyclic or typed-array value that no real declaration holds', () => {
    const shared = { fixed: 'a.example.com' } as const;
    expect(() => defineConnectorDecl({
      id: 'kit-test-2', category: 'mail', label: 'x', contract: 1, settings, baseCapabilities: [], limits: { concurrency: 1, requestMs: 1, maxResponseBytes: 1 },
      auth: { kind: 'password', protocols: ['imap', 'smtp'] }, egress: { imap: { host: shared }, smtp: { host: shared, ports: [587] } },
    })).not.toThrow();
    const odd = { id: 'x', loop: {} as Record<string, unknown>, bytes: new Uint8Array(2), settings };
    odd.loop.self = odd.loop;
    expect(() => defineConnectorDecl(odd as never)).not.toThrow();
    expect(Object.isFrozen(odd.loop)).toBe(true);
  });
});

describe('dto-common', () => {
  it('re-exports today\'s date, time and zone validators unchanged', () => {
    expect(DateZ).toBe(SchemasDateZ);
    expect(DateTimeZ).toBe(SchemasDateTimeZ);
    expect(RecurrenceIdZ).toBe(SchemasRecurrenceIdZ);
    expect(TimeZoneZ).toBe(SchemasTimeZoneZ);
  });

  it('account ids and tags follow exactly the typed config\'s rules', () => {
    expect(MAX_SOURCE_TAGS).toBe(MAX_TAGS);
    const samples = ['icloud', 'work', 'a', 'ab', 'a-', 'a1', '1a', 'A', 'a.b', 'a_b', 'é', '', 'x'.repeat(24), 'x'.repeat(25), 'x'.repeat(31), 'x'.repeat(32), ' a', 'a '];
    for (const s of samples) {
      expect(AccountIdZ.safeParse(s).success, `account ${s}`).toBe(ConfigAccountIdZ.safeParse(s).success);
      expect(ACCOUNT_ID_RE.test(s), `account ${s}`).toBe(ConfigAccountIdZ.safeParse(s).success);
      expect(TagZ.safeParse(s).success, `tag ${s}`).toBe(ConfigTagZ.safeParse(s).success);
      expect(TAG_RE.test(s), `tag ${s}`).toBe(ConfigTagZ.safeParse(s).success);
    }
    for (const v of [null, 1, {}, ['icloud']]) {
      expect(AccountIdZ.safeParse(v).success).toBe(false);
      expect(TagZ.safeParse(v).success).toBe(false);
    }
  });

  it('LocalIdZ, SourceLabelZ', () => {
    expect(LocalIdZ.safeParse('a/b').success).toBe(true);
    for (const v of ['', 'a b', 'x'.repeat(1001), 1, null]) expect(LocalIdZ.safeParse(v).success).toBe(false);
    expect(SourceLabelZ.safeParse({ account: 'icloud', tags: [] }).success).toBe(true);
    expect(SourceLabelZ.safeParse({ account: 'work', tags: ['a', 'b'] }).success).toBe(true);
    for (const v of [
      { account: 'icloud' }, { account: 'Icloud', tags: [] }, { account: 'icloud', tags: ['a', 'a'] }, { account: 'icloud', tags: ['A'] },
      { account: 'icloud', tags: Array.from({ length: 9 }, (_, i) => `t${i}`) }, { account: 'icloud', tags: [], extra: 1 },
    ]) expect(SourceLabelZ.safeParse(v).success, JSON.stringify(v)).toBe(false);
  });

  it('RawText, Bytes, EtagZ, AddressZ', () => {
    expect(RawText(3).safeParse('abc').success).toBe(true);
    expect(RawText(3).safeParse('abcd').success).toBe(false);
    expect(Bytes(2).safeParse(new Uint8Array(2)).success).toBe(true);
    expect(Bytes(2).safeParse(new Uint8Array(3)).success).toBe(false);
    expect(Bytes(2).safeParse([1, 2]).success).toBe(false);
    expect(EtagZ.safeParse('"abc-1"').success).toBe(true);
    for (const v of ['', 'é', 'a\nb', 'x'.repeat(257)]) expect(EtagZ.safeParse(v).success).toBe(false);
    expect(AddressZ.safeParse('a@b').success).toBe(true);
    expect(AddressZ.safeParse('ab').success).toBe(false);
  });

  it('Instant: ISO 8601 with Z or an offset, at most milliseconds, a real calendar time', () => {
    for (const s of ['2026-11-14T18:00:00Z', '2026-11-14T18:00:00.123Z', '2026-11-14T18:00:00+01:00', '2028-02-29T00:00:00-14:00', '2026-12-31T23:59:59Z']) {
      expect(Instant.safeParse(s).success, s).toBe(true);
    }
    for (const s of ['2026-11-14T18:00:00', '2026-11-14', '2026-11-14T18:00Z', '2026-11-14T18:00:00.1234Z', '2026-02-30T00:00:00Z', '2027-02-29T00:00:00Z',
      '2026-13-01T00:00:00Z', '2026-11-14T24:00:00Z', '2026-11-14T18:60:00Z', '2026-11-14T18:00:60Z', '2026-11-14T18:00:00+19:00', '2026-11-14T18:00:00+01:60',
      '2026-11-14 18:00:00Z', ' 2026-11-14T18:00:00Z']) {
      expect(Instant.safeParse(s).success, s).toBe(false);
    }
  });

  it('jsonBytes and PositionZ: plain JSON of at most 4 KiB serialized', () => {
    expect(jsonBytes({ a: 'é' })).toBe(new TextEncoder().encode('{"a":"é"}').byteLength);
    expect(jsonBytes(null)).toBe(4);
    for (const v of [undefined, () => 1, Number.NaN, new Map(), new Date(0), { a: undefined }]) expect(jsonBytes(v)).toBe(Infinity);
    const exact = 'x'.repeat(MAX_POSITION_BYTES - 2);   // two quote characters
    expect(jsonBytes(exact)).toBe(MAX_POSITION_BYTES);
    expect(PositionZ.safeParse(exact).success).toBe(true);
    expect(PositionZ.safeParse(`${exact}x`).success).toBe(false);
    expect(PositionZ.safeParse('é'.repeat(2047)).success).toBe(true);    // 4094 + 2 bytes
    expect(PositionZ.safeParse('é'.repeat(2048)).success).toBe(false);
    for (const v of [42, { uidBelow: 17, mailbox: 'INBOX' }, ['a', 1], null]) expect(PositionZ.safeParse(v).success).toBe(true);
    for (const v of [undefined, new Date(0), { a: () => 1 }]) expect(PositionZ.safeParse(v).success).toBe(false);
  });

  it('ConnectorPageZ: strict, at most 500 items, positions one per item', () => {
    const Page = ConnectorPageZ(z.object({ id: z.string() }).strict());
    expect(Page.safeParse({ items: [{ id: 'a' }], next: null }).success).toBe(true);
    expect(Page.safeParse({ items: [{ id: 'a' }, { id: 'b' }], next: { o: 2 }, positions: [1, 2] }).success).toBe(true);
    expect(Page.safeParse({ items: [], next: null, positions: [] }).success).toBe(true);
    for (const v of [
      { items: [{ id: 'a' }], next: null, positions: [1, 2] }, { items: [{ id: 'a' }], next: null, positions: [] },
      { items: [{ id: 'a' }], next: null, extra: 1 }, { items: [{ id: 'a', x: 1 }], next: null }, { items: [{ id: 'a' }] },
      { items: Array.from({ length: 501 }, (_, i) => ({ id: String(i) })), next: null }, { items: [], next: 'x'.repeat(5000) },
      { items: [], next: undefined },
    ]) expect(Page.safeParse(v).success, JSON.stringify(v).slice(0, 80)).toBe(false);
  });
});
