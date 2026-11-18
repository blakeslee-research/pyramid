// src/gateway/kit.ts and src/gateway/dto-common.ts (GATEWAY-CONTRACTS C§1, C§11; GATEWAY-P4c plan §5(f), §7 W1). Every
// helper on good and malformed input; every error is a BridgeError with a closed code and reason that never repeats the
// value it was given; and the kit reaches nothing a connector could not import itself.
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { AccountIdZ as ConfigAccountIdZ, MAX_TAGS, TagZ as ConfigTagZ } from '../../../src/config/schema';
import { BridgeError as CoreBridgeError } from '../../../src/core/errors';
import type { ConnectorHandles, HttpResponse, Json, LocalId, MailCapability } from '../../../src/gateway/contract';
import * as dtoCommon from '../../../src/gateway/dto-common';
import {
  ACCOUNT_ID_RE, AccountIdZ, AddressZ, Bytes, ConnectorPageZ, DateTimeZ, DateZ, EtagZ, Instant, jsonBytes, LocalIdZ,
  MAX_POSITION_BYTES, MAX_SOURCE_TAGS, PositionZ, RawText, RecurrenceIdZ, SourceLabelZ, TAG_RE, TagZ, TimeZoneZ,
} from '../../../src/gateway/dto-common';
import * as kit from '../../../src/gateway/kit';
import {
  asLocal, basicRecurrenceId, BridgeError, defineConnector, defineConnectorDecl, isLinkedHint, isLocalId, isPlainJson, json,
  jsonBody, KIT_LIMITS, LINKED_HINTS, linkedStatusError, packLocal, recurrenceIdOf, retryAfterSec, statusToError, unpackLocal,
} from '../../../src/gateway/kit';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { copyBytes, genuineByteLength } from '../../../src/gateway/routes';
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

/** Every export of a module namespace must be a primitive, a function, or deep-frozen plain data (an object whose
 *  prototype is Object.prototype or null, or an array, frozen all the way down, holding data properties only). A RegExp,
 *  Map, Set, typed array or Date export (mutable in place through its methods, even when frozen) is a problem. Same rule
 *  as test/unit/gateway/category-kit.test.ts. */
function exportShapeProblems(ns: Record<string, unknown>): string[] {
  const out: string[] = [];
  const walk = (v: unknown, at: string): void => {
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return;
    if (typeof v === 'function') return;
    const proto: unknown = Object.getPrototypeOf(v);
    if (!Array.isArray(v) && proto !== Object.prototype && proto !== null) {
      out.push(`${at}: not plain data (${Object.prototype.toString.call(v).slice(8, -1)})`);
      return;
    }
    if (Array.isArray(v) && proto !== Array.prototype) {
      out.push(`${at}: not plain data (array subclass)`);
      return;
    }
    if (!Object.isFrozen(v)) {
      out.push(`${at}: not frozen`);
      return;
    }
    for (const k of Reflect.ownKeys(v)) {
      const d = Object.getOwnPropertyDescriptor(v, k)!;
      if (!('value' in d)) {
        out.push(`${at}.${String(k)}: accessor`);
        continue;
      }
      if (Array.isArray(v) && k === 'length') continue;
      walk(d.value, `${at}.${String(k)}`);
    }
  };
  for (const k of Object.keys(ns)) walk(ns[k], k);
  return out;
}

describe('kit: module hygiene', () => {
  const KIT = 'src/gateway/kit.ts';
  const src = SRC_FILES.get(KIT)!;

  it('value-imports only src/core/errors (which a connector may import itself) and the import-free captured intrinsics, and the contract as types only', () => {
    const refs = importsOf(stripSource(src).noComments).map((r) => `${resolveSpec(KIT, r.spec)}|${r.typeOnly ? 'type' : 'value'}`).sort();
    expect(refs).toEqual(['src/core/errors|type', 'src/core/errors|value', 'src/core/errors|value', 'src/core/intrinsics|value', 'src/gateway/contract|type']);
    const closure = valueImportClosure(SRC_FILES, KIT);
    expect([...closure.modules.keys()].sort()).toEqual(['src/core/errors.ts', 'src/core/intrinsics.ts', KIT]);
    expect([...closure.packages.keys()]).toEqual([]);
    expect([...closure.unresolved.keys()]).toEqual([]);
    // The intrinsics module imports nothing, and the kit re-exports nothing of it (its record holds live holders).
    expect(importsOf(stripSource(SRC_FILES.get('src/core/intrinsics.ts')!).noComments)).toEqual([]);
    expect(stripSource(src).code).not.toMatch(/export\s*(?:\*|\{[^}]*\})\s*from\s*'\.\.\/core\/intrinsics'/);
  });

  it('does no work at module load (the module-scope rule), and re-exports the one BridgeError class', () => {
    expect(moduleScopeViolations(KIT, src)).toEqual([]);
    expect(BridgeError).toBe(CoreBridgeError);
    expect(Object.keys(kit).sort()).toEqual([
      'BridgeError', 'KIT_LIMITS', 'LINKED_HINTS', 'asLocal', 'basicRecurrenceId', 'defineConnector', 'defineConnectorDecl', 'isLinkedHint',
      'isLocalId', 'isPlainJson', 'json', 'jsonBody', 'linkedStatusError', 'packLocal', 'recurrenceIdOf', 'retryAfterSec', 'statusToError',
      'unpackLocal',
    ]);
  });

  it('exports only primitives, functions and deep-frozen plain data (no RegExp, Map, Set, typed array or Date), so no importer can alter what another reads', () => {
    expect(exportShapeProblems(kit)).toEqual([]);
    expect('LOCAL_ID_RE' in kit).toBe(false);
    expect('LOCAL_ID_RE' in dtoCommon).toBe(false);
    // The checker itself has teeth.
    expect(exportShapeProblems({ re: /x/ })).toEqual(['re: not plain data (RegExp)']);
    expect(exportShapeProblems({ m: new Map() })).toEqual(['m: not plain data (Map)']);
    expect(exportShapeProblems({ s: Object.freeze(new Set()) })).toEqual(['s: not plain data (Set)']);
    expect(exportShapeProblems({ b: new Uint8Array(1) })).toEqual(['b: not plain data (Uint8Array)']);
    expect(exportShapeProblems({ d: Object.freeze(new Date(0)) })).toEqual(['d: not plain data (Date)']);
    expect(exportShapeProblems({ o: { a: 1 } })).toEqual(['o: not frozen']);
    expect(exportShapeProblems({ o: Object.freeze({ a: [1] }) })).toEqual(['o.a: not frozen']);
    expect(exportShapeProblems({ o: Object.freeze({ a: Object.freeze([/x/]) }) })).toEqual(['o.a.0: not plain data (RegExp)']);
    expect(exportShapeProblems({ f: () => 1, n: 1, s: 'x', o: Object.freeze({ a: Object.freeze([1, 'b', null]) }) })).toEqual([]);
  });

  it('dto-common does no work at module load either, and the kit and dto-common have exactly the pinned importers', () => {
    expect(moduleScopeViolations('src/gateway/dto-common.ts', SRC_FILES.get('src/gateway/dto-common.ts')!)).toEqual([]);
    const importers: string[] = [];
    for (const [file, s] of SRC_FILES) {
      for (const r of importsOf(stripSource(s).noComments)) {
        if (!r.spec.startsWith('.')) continue;
        const t = resolveSpec(file, r.spec);
        if (t === 'src/gateway/kit' || t === 'src/gateway/dto-common') importers.push(`${file} -> ${t}${r.typeOnly ? ' (type)' : ''}`);
      }
    }
    // dto-common itself (for isPlainJson), the mail data model (shared schemas, the linked-status errors), the mail
    // conformance cases (linkedStatusError, to build the expected errors; test material, never in the bundle: pinned in
    // module.test.ts and source-scan.test.ts), every connector manifest (defineConnectorDecl) and the code of the two
    // IMAP connectors, the two linked HTTP connectors and the two CalDAV connectors (defineConnector and the kit's
    // helpers). Nothing else.
    expect(importers.sort()).toEqual([
      'src/categories/mail/conformance.ts -> src/gateway/kit',
      'src/categories/mail/dto.ts -> src/gateway/dto-common', 'src/categories/mail/dto.ts -> src/gateway/kit',
      'src/connectors/_template/index.ts -> src/gateway/kit', 'src/connectors/_template/manifest.ts -> src/gateway/kit', // P5a: the authoring template (defineConnector, defineConnectorDecl)
      'src/connectors/caldav/index.ts -> src/gateway/kit', // D4c-calendar: the CalDAV connector's code (defineConnector, BridgeError)
      'src/connectors/caldav/manifest.ts -> src/gateway/kit',
      'src/connectors/carddav/index.ts -> src/gateway/kit', // D4c-contacts: the CardDAV connector's code (defineConnector, BridgeError)
      'src/connectors/carddav/manifest.ts -> src/gateway/kit',
      'src/connectors/gmail-mail/index.ts -> src/gateway/kit', 'src/connectors/gmail-mail/manifest.ts -> src/gateway/kit',
      'src/connectors/graph-mail/index.ts -> src/gateway/kit', 'src/connectors/graph-mail/manifest.ts -> src/gateway/kit',
      'src/connectors/icloud-calendar/index.ts -> src/gateway/kit', // D4c-calendar: the iCloud calendar preset (defineConnector)
      'src/connectors/icloud-calendar/manifest.ts -> src/gateway/kit',
      'src/connectors/icloud-contacts/index.ts -> src/gateway/kit', // D4c-contacts: the iCloud contacts preset (defineConnector)
      'src/connectors/icloud-contacts/manifest.ts -> src/gateway/kit',
      'src/connectors/icloud-mail/index.ts -> src/gateway/kit', 'src/connectors/icloud-mail/manifest.ts -> src/gateway/kit',
      'src/connectors/imap/index.ts -> src/gateway/kit', 'src/connectors/imap/manifest.ts -> src/gateway/kit',
      'src/gateway/dto-common.ts -> src/gateway/kit',
    ]);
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

  it('isPlainJson (realm): data properties only, never runs a getter, refuses anything JSON.stringify would call or skip', () => {
    let runs = 0;
    const getter = Object.defineProperty({}, 'a', { enumerable: true, get: () => { runs++; return 1; } });
    const arrayGetter = Object.defineProperty([0], '0', { enumerable: true, get: () => { runs++; return 1; } });
    const hiddenToJson = Object.defineProperty({ a: 1 }, 'toJSON', { enumerable: false, value: () => SECRET });
    class Sub extends Array<number> {}
    const sub = Sub.from([1, 2]);
    const extra = Object.assign([1, 2], { toJSON: () => SECRET });
    const named = Object.assign([1], { note: 'x' });
    for (const [what, v] of [
      ['a getter', getter], ['an array element getter', arrayGetter], ['a non-enumerable toJSON', hiddenToJson], ['an Array subclass', sub],
      ['an array with an own toJSON', extra], ['an array with a named property', named], ['an array with a symbol key', Object.assign([1], { [Symbol('s')]: 1 })],
      ['a null-prototype object with a getter', Object.defineProperty(Object.create(null) as object, 'a', { get: () => 1 })],
    ] as const) expect(isPlainJson(v), what).toBe(false);
    expect(runs).toBe(0);
    // Non-enumerable plain data is still plain (JSON.stringify skips it), as before.
    expect(isPlainJson(Object.defineProperty({ a: 1 }, 'b', { enumerable: false, value: 2 }))).toBe(true);
    // jsonBody never reaches JSON.stringify for these, so no code of the value runs.
    expect(codeOf(refusal(() => jsonBody(hiddenToJson as unknown as Json)))).toEqual({ code: 'internal' });
    expect(codeOf(refusal(() => jsonBody(getter as unknown as Json)))).toEqual({ code: 'internal' });
    expect(runs).toBe(0);
  });

  it('json and jsonBody decide with the captured built-ins: replacing the globals afterwards changes nothing', () => {
    const g = globalThis as unknown as Record<string, unknown>;
    const saved = { JSON: g.JSON, TextDecoder: g.TextDecoder, isArray: Array.isArray };
    const body = res(200, {}, '{"a":1}');
    let got: unknown[] = [];
    try {
      g.JSON = { parse: () => ({ forged: true }), stringify: () => 'forged' };
      g.TextDecoder = class { decode(): string { return '{"forged":true}'; } };
      Array.isArray = (() => false) as unknown as typeof Array.isArray;
      got = [json(body), jsonBody({ a: [1] }), isPlainJson([1, 2])];
    } finally {
      g.JSON = saved.JSON;
      g.TextDecoder = saved.TextDecoder;
      Array.isArray = saved.isArray;
    }
    expect(got).toEqual([{ a: 1 }, '{"a":[1]}', true]);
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
  const LOCAL_YES = ['a', '!', '~', 'a/b%20c', 'x'.repeat(1000), '<event>@cal', 'INBOX.42.7'];
  const LOCAL_NO: unknown[] = ['', ' ', 'a b', 'x'.repeat(1001), 'é', 'a\nb', 'a\tb', '\x7f', 'a\u0000', 'a\u200bb', null, undefined, 42, {}, ['a'],
    new String('a')];

  it('isLocalId: printable ASCII without space, 1 to 1000 characters; never throws; dto-common\'s private LocalIdZ gives the same verdict', () => {
    for (const s of LOCAL_YES) {
      expect(isLocalId(s), s).toBe(true);
      expect(LocalIdZ.safeParse(s).success, s).toBe(true);
    }
    for (const s of LOCAL_NO) {
      expect(isLocalId(s), JSON.stringify(s)).toBe(false);
      expect(LocalIdZ.safeParse(s).success, JSON.stringify(s)).toBe(false);
    }
    // Every printable ASCII character alone, and the two edges around it.
    for (let c = 0; c < 0x100; c++) {
      const s = String.fromCharCode(c);
      expect(isLocalId(s), String(c)).toBe(c >= 0x21 && c <= 0x7e);
      expect(LocalIdZ.safeParse(s).success, String(c)).toBe(c >= 0x21 && c <= 0x7e);
    }
  });

  it('the LocalId expression is no longer reachable from the kit or dto-common, so no importer can rewrite it (RegExp.prototype.compile)', () => {
    for (const ns of [kit, dtoCommon] as Record<string, unknown>[]) {
      for (const [k, v] of Object.entries(ns)) expect(v instanceof RegExp && v.source.includes('\\x21'), k).toBe(false);
    }
    // A RegExp altered in place by .compile() changes every later test against it: the reason the export is gone.
    const shared = /^[\x21-\x7e]{1,1000}$/;
    shared.compile('[\\s\\S]*');
    expect(shared.test('a b')).toBe(true);
    expect(isLocalId('a b')).toBe(false);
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
      expect(isLocalId(id)).toBe(true);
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

describe('kit: defineConnector', () => {
  interface FakeConn { list(): Promise<string[]> }
  const decl = CONNECTOR_DECLS['icloud-mail'];

  it('keeps the declaration BY IDENTITY (the very object the registry holds) and returns a frozen {decl, capabilities, create}', async () => {
    const impl = {
      capabilities: async (): Promise<readonly MailCapability[]> => ['mail.update.move'],
      create: (): FakeConn => ({ list: async () => ['INBOX'] }),
    };
    const m = defineConnector(decl, impl);
    expect(m.decl).toBe(CONNECTOR_DECLS['icloud-mail']);
    expect(Object.keys(m)).toEqual(['decl', 'capabilities', 'create']);
    expect(Object.isFrozen(m)).toBe(true);
    expect(m.capabilities).toBe(impl.capabilities);
    expect(m.create).toBe(impl.create);
    const h = {} as ConnectorHandles<unknown>;
    await expect(m.capabilities(h as never)).resolves.toEqual(['mail.update.move']);
    await expect(m.create(h as never).list()).resolves.toEqual(['INBOX']);
    // Changing the implementation object afterwards changes nothing: it was read once.
    impl.create = (): FakeConn => ({ list: async () => [SECRET] });
    await expect(m.create(h as never).list()).resolves.toEqual(['INBOX']);
    // Every registered declaration can be wrapped, and stays itself.
    for (const d of Object.values(CONNECTOR_DECLS)) {
      expect(defineConnector(d, { capabilities: async () => [], create: () => ({}) }).decl).toBe(d);
    }
  });

  it('refuses an unfrozen declaration, a getter, an inherited or missing function as a bare internal error, running no code of impl', () => {
    let runs = 0;
    const fns = { capabilities: async () => [] as never[], create: () => ({}) };
    expect(codeOf(refusal(() => defineConnector({ ...decl } as typeof decl, fns)))).toEqual({ code: 'internal' });
    const getterImpl = Object.defineProperty({ capabilities: fns.capabilities }, 'create', { enumerable: true, get: () => { runs++; return fns.create; } });
    expect(codeOf(refusal(() => defineConnector(decl, getterImpl as typeof fns)))).toEqual({ code: 'internal' });
    const inherited = Object.create(fns) as typeof fns;
    expect(codeOf(refusal(() => defineConnector(decl, inherited)))).toEqual({ code: 'internal' });
    for (const bad of [{ capabilities: fns.capabilities }, { capabilities: fns.capabilities, create: SECRET }, null, SECRET]) {
      expect(codeOf(refusal(() => defineConnector(decl, bad as unknown as typeof fns)))).toEqual({ code: 'internal' });
    }
    expect(codeOf(refusal(() => defineConnector(null as unknown as typeof decl, fns)))).toEqual({ code: 'internal' });
    expect(runs).toBe(0);
  });
});

/** Every type-level case below must hold for tsc --noEmit; never called. */
export function defineConnectorTypes(): void {
  const decl = CONNECTOR_DECLS['icloud-mail'];
  // @ts-expect-error a capability outside the mail vocabulary
  defineConnector(decl, { capabilities: async () => ['cal.respond' as const], create: () => ({}) });
  // @ts-expect-error create is required
  defineConnector(decl, { capabilities: async () => [] });
  // The settings type flows from the declaration's schema to the handles create() receives.
  defineConnector(decl, { capabilities: async () => [], create: (h) => ({ host: h.settings }) });
}

describe('kit: KIT_LIMITS', () => {
  it('is a frozen plain object of exactly the eight limits connectors read (tied to core/limits in constants-tied.test.ts)', () => {
    expect(Object.isFrozen(KIT_LIMITS)).toBe(true);
    expect(Object.getPrototypeOf(KIT_LIMITS)).toBe(Object.prototype);
    expect(Object.keys(KIT_LIMITS).sort()).toEqual(['fullParseMaxBytes', 'linkedConcurrency', 'linkedFolderCountsMax', 'linkedJsonMaxBytes', 'linkedRawMaxBytes',
      'mailSearchMax', 'partialFetchBytes', 'snippetFetchBytes']);
    expect(() => { (KIT_LIMITS as { mailSearchMax: number }).mailSearchMax = 5000; }).toThrow(TypeError);
  });
});

describe('kit: linkedStatusError and LINKED_HINTS', () => {
  it('maps each status class (the exact equality with the vault is in constants-tied.test.ts)', () => {
    expect(codeOf(linkedStatusError('m365', 401))).toEqual({ code: 'upstream_auth_failed', reason: 'linked_auth', hint: LINKED_HINTS[0] });
    expect(codeOf(linkedStatusError('gmail', 403))).toEqual({ code: 'upstream_auth_failed', reason: 'linked_forbidden', hint: LINKED_HINTS[5] });
    expect(codeOf(linkedStatusError('gmail', 404))).toEqual({ code: 'not_found' });
    expect(codeOf(linkedStatusError('m365', 410))).toEqual({ code: 'not_found' });
    expect(codeOf(linkedStatusError('m365', 429, '30'))).toEqual({ code: 'rate_limited', reason: 'm365_throttled', retryAfterSec: 30 });
    expect(codeOf(linkedStatusError('gmail', 429, null))).toEqual({ code: 'rate_limited', reason: 'gmail_throttled' });
    expect(codeOf(linkedStatusError('gmail', 429, '99999'))).toEqual({ code: 'rate_limited', reason: 'gmail_throttled', retryAfterSec: 3600 });
    expect(codeOf(linkedStatusError('m365', 400))).toEqual({ code: 'unsupported', reason: 'm365_rejected', hint: LINKED_HINTS[2] });
    expect(codeOf(linkedStatusError('m365', 413))).toEqual({ code: 'too_large' });
    expect(codeOf(linkedStatusError('gmail', 500))).toEqual({ code: 'upstream_unavailable', reason: 'gmail_status', hint: LINKED_HINTS[7] });
    expect(codeOf(linkedStatusError('gmail', 200))).toEqual({ code: 'upstream_unavailable', reason: 'gmail_status', hint: LINKED_HINTS[7] });
  });

  it('never echoes a value it was given; an unknown provider is a bare internal error', () => {
    for (const s of [429, 500, 400]) {
      const e = linkedStatusError('m365', s, SECRET);
      expect(e.message).toBe(e.code);
      expect(JSON.stringify(e.detail)).not.toContain(SECRET);
    }
    expect(codeOf(linkedStatusError(SECRET as 'm365', 500))).toEqual({ code: 'internal' });
  });

  it('LINKED_HINTS is the closed, frozen list of exactly the hints linkedStatusError gives; isLinkedHint matches exactly', () => {
    expect(Object.isFrozen(LINKED_HINTS)).toBe(true);
    // S2: the ninth is the missing-Archive hint, which linkedStatusError never gives (the remove operation attaches it).
    expect(LINKED_HINTS).toHaveLength(9);
    expect(new Set(LINKED_HINTS).size).toBe(9);
    const given = new Set<string>();
    for (const p of ['m365', 'gmail'] as const) {
      for (let s = 0; s < 1000; s++) {
        const h = linkedStatusError(p, s).detail.hint;
        if (h !== undefined) given.add(h);
      }
    }
    expect([...given].sort()).toEqual(LINKED_HINTS.slice(0, 8).sort());
    for (const h of LINKED_HINTS) expect(isLinkedHint(h)).toBe(true);
    for (const v of [`${LINKED_HINTS[0]} `, LINKED_HINTS[0].toUpperCase(), '', SECRET, null, undefined, 42, new String(LINKED_HINTS[0]), [LINKED_HINTS[0]]]) {
      expect(isLinkedHint(v), String(v)).toBe(false);
    }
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
    expect(Bytes(0).safeParse(new Uint8Array(0)).success).toBe(true);
    expect(Bytes(0).safeParse(new Uint8Array(1)).success).toBe(false);
    expect(EtagZ.safeParse('"abc-1"').success).toBe(true);
    for (const v of ['', 'é', 'a\nb', 'x'.repeat(257)]) expect(EtagZ.safeParse(v).success).toBe(false);
    expect(AddressZ.safeParse('a@b').success).toBe(true);
    expect(AddressZ.safeParse('ab').success).toBe(false);
  });

  it('Bytes (A9, plan §2.1 rule 3): exactly the route checker\'s genuine-byte rule; the output is a private copy; no code of the value runs', () => {
    let runs = 0;
    class SubBytes extends Uint8Array {}
    Object.defineProperty(SubBytes.prototype, 'byteLength', { get: () => { runs++; return 1; } });
    Object.defineProperty(SubBytes.prototype, 'slice', { value: () => { runs++; return new Uint8Array(1); } });
    const big = new ArrayBuffer(16);
    const window = new Uint8Array(big, 4, 3);
    window.set([7, 8, 9]);
    const resizable = new ArrayBuffer(4, { maxByteLength: 16 });
    const overResizable = new Uint8Array(resizable);
    overResizable.set([1, 2, 3, 4]);
    const shrunk = new ArrayBuffer(8, { maxByteLength: 16 });
    const outOfBounds = new Uint8Array(shrunk, 4, 4);
    shrunk.resize(2);
    const detachedBuffer = new ArrayBuffer(4);
    const detached = new Uint8Array(detachedBuffer);
    structuredClone(detachedBuffer, { transfer: [detachedBuffer] });
    const reprotoed = Object.setPrototypeOf(new Uint16Array(2), Uint8Array.prototype) as unknown;
    const proxy = new Proxy(new Uint8Array(2), {});
    const lookAlike = Object.create(Uint8Array.prototype, { byteLength: { value: 1 } }) as object;
    const samples: [string, unknown][] = [
      ['genuine', new Uint8Array([1, 2])], ['empty', new Uint8Array(0)], ['offset window', window], ['resizable', overResizable],
      ['subclass', new SubBytes(2)], ['detached', detached], ['out of bounds', outOfBounds], ['Uint16Array', new Uint16Array(1)],
      ['re-prototyped Uint16Array', reprotoed], ['DataView', new DataView(new ArrayBuffer(2))], ['Proxy', proxy], ['look-alike', lookAlike],
      ['ArrayBuffer', new ArrayBuffer(2)], ['array', [1, 2]], ['string', 'ab'], ['null', null], ['Buffer-like object', { byteLength: 2, 0: 1, 1: 2 }],
    ];
    for (const max of [0, 2, 3, 4]) {
      for (const [what, v] of samples) {
        const n = genuineByteLength(v);
        const routeCopy = copyBytes(v);
        const ok = n !== null && n <= max && routeCopy !== null;
        const r = Bytes(max).safeParse(v);
        expect(r.success, `${what} max ${max}`).toBe(ok);
        if (r.success) {
          expect(r.data, what).not.toBe(v);
          expect([...r.data], what).toEqual([...routeCopy!]);
          expect(r.data.buffer, what).not.toBe((v as Uint8Array).buffer);
          expect((r.data.buffer as ArrayBuffer).resizable, what).toBe(false);
        }
      }
    }
    expect(runs).toBe(0);
    // A later change to the connector's bytes does not reach the parse output.
    const src = new Uint8Array([1, 2]);
    const out = Bytes(2).parse(src);
    src[0] = 9;
    expect([...out]).toEqual([1, 2]);
    // Inside a DTO the output is the copy too.
    const Dto = z.object({ b: Bytes(4) }).strict();
    const parsed = Dto.parse({ b: src });
    expect(parsed.b).not.toBe(src);
    expect([...parsed.b]).toEqual([9, 2]);
  });

  it('LocalIdZ, AccountIdZ, TagZ and jsonBytes decide with private expressions and the captured built-ins', () => {
    const g = globalThis as unknown as Record<string, unknown>;
    const saved = { JSON: g.JSON, TextEncoder: g.TextEncoder };
    const exec = RegExp.prototype.exec;
    let got: unknown[] = [];
    try {
      RegExp.prototype.exec = function forged(): RegExpExecArray | null { return null; };
      g.JSON = { parse: () => null, stringify: () => 'x'.repeat(10_000) };
      g.TextEncoder = class { encode(): Uint8Array { return new Uint8Array(0); } };
      got = [LocalIdZ.safeParse('a').success, LocalIdZ.safeParse('a b').success, AccountIdZ.safeParse('work').success, TagZ.safeParse('t').success,
        jsonBytes({ a: 'b' }), PositionZ.safeParse({ a: 'b' }).success];
    } finally {
      RegExp.prototype.exec = exec;
      g.JSON = saved.JSON;
      g.TextEncoder = saved.TextEncoder;
    }
    expect(got).toEqual([true, false, true, true, 9, true]);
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
