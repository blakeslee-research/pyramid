// Constants that are deliberately restated in two places (a module that must not import the other) are tied together
// here, so one cannot change without this test failing (D4c-0 review C-N2, B-F6, A-note):
//  - the DAV methods the handles' DAV adapter carries = the DAV methods the egress layer accepts;
//  - each DAV manifest's declared concurrency = today's in-flight constant (contacts MAX_IN_FLIGHT; calendar sequential);
//  - the logger's closed `upstream` list contains every endpoint name of the registry (else an observation line would
//    silently lose its `upstream` field);
//  - the connector-id rule restated in routes.ts, core/log.ts and config/schema.ts gives one verdict on a shared sample;
//  - the handles' legacy cache keys = the state layer's legacy keys = the keys today's code stores, and the checker's
//    reserved connector ids = their first segments;
//  - the checker's pathname cap is at least today's DAV href cap (no path today's DAV code can send is longer).
import { describe, expect, it } from 'vitest';
import { BindingZ } from '../../../src/config/schema';
import { createLogger, LOG_CONNECTOR_ID_RE } from '../../../src/core/log';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { LEGACY_CACHE_KEYS } from '../../../src/gateway/handles';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { compileManifest, MAX_PATHNAME, parseTarget, RESERVED_CONNECTOR_IDS } from '../../../src/gateway/routes';
import { isValidPath, splitAbsoluteHref } from '../../../src/protocols/dav/href';
import { LEGACY_CACHE_KEYS as STATE_LEGACY_CACHE_KEYS } from '../../../src/state/state-keys';

const RAW: Record<string, string> = {
  ...import.meta.glob('/src/gateway/handles.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/core/egress.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/categories/contacts/index.ts', { query: '?raw', import: 'default', eager: true }),   // D4c-contacts: the multiget fan-out moved here from src/contacts/carddav.ts
  ...import.meta.glob('/src/protocols/ical/*.ts', { query: '?raw', import: 'default', eager: true }),   // D6c: src/calendar/ is gone (shims deleted); the calendar code is these and the entry
  ...import.meta.glob('/src/categories/calendar/entry.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/dav/connector-io.ts', { query: '?raw', import: 'default', eager: true }),   // D6c: src/protocols/dav/discovery.ts is deleted; the key is in davHomeCacheKey
  ...import.meta.glob('/src/gateway/sessions/imap.ts', { query: '?raw', import: 'default', eager: true }),
} as Record<string, string>;
const src = (path: string): string => {
  const s = RAW[path];
  if (typeof s !== 'string') throw new Error(`missing source ${path}`);
  return s;
};
const DECLS = Object.entries(CONNECTOR_DECLS) as [string, ConnectorManifestDecl][];

/** The quoted names inside `const <name>…= new Set…([ … ])` of a source file. */
function setLiteral(source: string, name: string): string[] {
  const m = new RegExp(`const ${name}\\b[^=]*=\\s*new Set(?:<[^>]*>)?\\(\\[([^\\]]*)\\]\\)`).exec(source);
  if (m === null) throw new Error(`no Set literal ${name}`);
  return [...m[1]!.matchAll(/'([^']*)'/g)].map((x) => x[1]!).sort();
}

describe('restated constants agree', () => {
  it('DAV_METHODS: the handles\' DAV adapter carries exactly the methods the egress layer accepts', () => {
    const handles = setLiteral(src('/src/gateway/handles.ts'), 'DAV_METHODS');
    const egress = setLiteral(src('/src/core/egress.ts'), 'DAV_METHODS');
    expect(handles).toEqual(egress);
    expect(egress).toEqual(['DELETE', 'GET', 'PROPFIND', 'PUT', 'REPORT']);
  });

  it('DAV concurrency: contacts declare today\'s MAX_IN_FLIGHT; calendar declares 1 and today\'s calendar code never fans out', () => {
    const m = /const MAX_IN_FLIGHT = (\d+);/.exec(src('/src/categories/contacts/index.ts'));
    expect(m).not.toBeNull();
    const inFlight = Number(m![1]);
    for (const id of ['carddav', 'icloud-contacts']) expect(CONNECTOR_DECLS[id as 'carddav'].limits.concurrency, id).toBe(inFlight);
    for (const id of ['caldav', 'icloud-calendar']) expect(CONNECTOR_DECLS[id as 'caldav'].limits.concurrency, id).toBe(1);
    const calendar = Object.entries(RAW).filter(([p]) => p.startsWith('/src/protocols/ical/') || p === '/src/categories/calendar/entry.ts');
    expect(calendar.length).toBeGreaterThan(0);
    for (const [p, s] of calendar) expect(/Promise\.(?:all|allSettled|any|race)\b|IN_FLIGHT/.test(s), p).toBe(false);
  });

  it('the logger keeps the `upstream` field for every endpoint name of the registry', () => {
    const names = [...new Set(DECLS.flatMap(([, d]) => (d.egress.http ?? []).map((e) => e.name)))].sort();
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      const lines: string[] = [];
      createLogger((l) => lines.push(l)).warn('upstream', { upstream: name as never });
      expect((JSON.parse(lines[0]!) as Record<string, unknown>).upstream, name).toBe(name);
    }
  });

  it('the connector-id rule (routes.ts, core/log.ts, config/schema.ts) gives one verdict on a shared sample', () => {
    const sample = [
      'ab', 'a', 'a-', 'a0', 'icloud-mail', 'graph-mail', 'x'.repeat(31), 'x'.repeat(32), 'A', 'Ab', '1a', '-a', 'a_b', 'a.b', 'a b',
      '', 'é', 'ab\n', ' ab', 'ab-', 'a--b', 'dav-x', 'mail-a',
    ];
    const base = DECLS.find(([id]) => id === 'icloud-calendar')![1];
    for (const id of sample) {
      const viaRoutes = (() => {
        const r = compileManifest({ ...base, id }, 'pyramid.example.net');
        return r.ok || !r.problems.some((p) => p.code === 'connector_id_invalid');
      })();
      const viaLog = LOG_CONNECTOR_ID_RE.test(id);
      const viaConfig = BindingZ.safeParse({ connector: id }).success;
      expect([viaRoutes, viaLog, viaConfig], JSON.stringify(id)).toEqual([viaLog, viaLog, viaLog]);
    }
  });

  it('the legacy cache keys agree across the handles, the state layer and the code that stores them; the reserved ids are their first segments', () => {
    const handles = Object.values(LEGACY_CACHE_KEYS).flat().sort();
    expect(handles).toEqual([...STATE_LEGACY_CACHE_KEYS].sort());
    expect(src('/src/protocols/dav/connector-io.ts')).toContain("if (service === 'caldav') return 'dav:caldav';");
    expect(src('/src/protocols/dav/connector-io.ts')).toContain("if (service === 'carddav') return 'dav:carddav';");
    expect(src('/src/gateway/sessions/imap.ts')).toContain("const FOLDER_CACHE_KEY = 'mail:folders';");
    const firstSegments = [...new Set(STATE_LEGACY_CACHE_KEYS.map((k) => k.split(':')[0]!))].sort();
    expect([...RESERVED_CONNECTOR_IDS].sort()).toEqual(firstSegments);
    // Each of them, as a connector id, is refused at compile time.
    const base = DECLS.find(([id]) => id === 'icloud-calendar')![1];
    for (const id of firstSegments) {
      const r = compileManifest({ ...base, id }, 'pyramid.example.net');
      expect(r.ok ? [] : r.problems.map((p) => p.code), id).toContain('connector_id_reserved');
    }
  });
});

describe('A-note: the checker\'s pathname cap is at least today\'s DAV cap', () => {
  it('today\'s longest DAV path (href.ts MAX_HREF_CHARS) is accepted by parseTarget; one longer is refused by both', () => {
    const longest = `/${'a'.repeat(2047)}`;
    expect(isValidPath(longest)).toBe(true);
    expect(isValidPath(`${longest}a`)).toBe(false);
    expect(MAX_PATHNAME).toBeGreaterThanOrEqual(longest.length);
    expect(parseTarget(longest).ok).toBe(true);
    // DavClient.checkUrl splits every request URL with splitAbsoluteHref, which refuses a URL longer than the same cap,
    // so a path sent today is shorter still.
    expect(splitAbsoluteHref(`https://p1-caldav.icloud.com${longest}`)).toBeNull();
    expect(splitAbsoluteHref(`https://p1-caldav.icloud.com/${'a'.repeat(2047 - 'https://p1-caldav.icloud.com'.length)}`)).not.toBeNull();
  });
});

// D4c-mail-1 "realm" (plan §1.4, §2.8): two more restatements a connector-importable module must make, because a
// connector may reach neither core/limits (its LIMITS object is not frozen) nor the token vault (it is core).
//  - the kit's KIT_LIMITS = the core LIMITS values it copies;
//  - the kit's linkedStatusError = the vault's statusError, for every status, both providers and every Retry-After form.
describe('D4c-mail-1: the kit\'s restated constants agree with core', () => {
  it('KIT_LIMITS holds exactly the eight limits connectors read, each equal to LIMITS (D4c-mail-3 A-M18: linkedConcurrency)', async () => {
    const { KIT_LIMITS } = await import('../../../src/gateway/kit');
    const { LIMITS } = await import('../../../src/core/limits');
    const keys = [
      'fullParseMaxBytes', 'partialFetchBytes', 'snippetFetchBytes', 'linkedJsonMaxBytes', 'linkedRawMaxBytes', 'linkedFolderCountsMax', 'mailSearchMax',
      'linkedConcurrency',
    ];
    expect(keys).toHaveLength(8);
    expect(KIT_LIMITS.linkedConcurrency).toBe(LIMITS.linkedConcurrency);
    expect(Object.keys(KIT_LIMITS).sort()).toEqual([...keys].sort());
    for (const k of keys) expect((KIT_LIMITS as Record<string, unknown>)[k], k).toBe((LIMITS as Record<string, unknown>)[k]);
    expect(Object.isFrozen(KIT_LIMITS)).toBe(true);
  });

  it('linkedStatusError gives exactly the vault\'s statusError (code, detail, key order, hint) for every status and Retry-After value', async () => {
    const { linkedStatusError } = await import('../../../src/gateway/kit');
    const { statusError } = await import('../../../src/gateway/oauth/access');
    const retryAfters: (string | null)[] = [
      null, '', '0', '1', '7', '30', '3600', '3601', '999999', '1000000', '0000012', ' 12 ', '\t5', '1.5', '-1', '+3', '1e3', '0x10', 'abc',
      'Thu, 12 Nov 2026 12:02:00 GMT', '12, 13', 'zz-canary-value-7f3a91',
    ];
    const statuses: number[] = [];
    for (let s = 0; s <= 999; s++) statuses.push(s);
    statuses.push(1000, -1, 404.5, Number.NaN);
    let compared = 0;
    for (const p of ['m365', 'gmail'] as const) {
      for (const status of statuses) {
        for (const ra of retryAfters) {
          // The vault reads Retry-After from the response's Headers; the kit gets the header value the handle passes on.
          const headers = new Headers(ra === null ? {} : { 'retry-after': ra });
          const vault = statusError(p, { status, headers, bytes: new Uint8Array(0) });
          const kit = linkedStatusError(p, status, headers.get('retry-after'));
          const label = `${p} ${status} ${JSON.stringify(ra)}`;
          expect(kit.code, label).toBe(vault.code);
          expect(JSON.stringify(kit.detail), label).toBe(JSON.stringify(vault.detail));
          expect(kit.message, label).toBe(vault.message);
          compared++;
          if (status !== 429) break;   // Retry-After matters for 429 only; one value suffices elsewhere
        }
      }
      // The header's raw value (not normalized by Headers) gives the same answer for 429.
      for (const ra of retryAfters) {
        const headers = new Headers(ra === null ? {} : { 'retry-after': ra });
        expect(JSON.stringify(linkedStatusError(p, 429, ra).detail), JSON.stringify(ra))
          .toBe(JSON.stringify(statusError(p, { status: 429, headers, bytes: new Uint8Array(0) }).detail));
      }
    }
    expect(compared).toBe(2 * (statuses.length - 1 + retryAfters.length));
  });
});

// D4c-mail-1 "realm" (plan §2.12, §2.9 item 3): the checker's restated DAV header allowlist, and its byte primitives,
// which now delegate to src/core/intrinsics.ts. Imported dynamically so this file's import block stays as it was.
describe('the checker\'s basic-auth header allowlist is the DAV adapter\'s header names', () => {
  it('routes.ts DAV_CALLER_HEADERS = handles.ts DAV_HEADER_SPELLING lowercase names, in order; basic allows exactly those', async () => {
    const { DAV_HEADER_SPELLING } = await import('../../../src/gateway/handles');
    const { CALLER_HEADERS_BY_AUTH, DAV_CALLER_HEADERS } = await import('../../../src/gateway/routes');
    const names = DAV_HEADER_SPELLING.map(([lower, spelled]) => {
      expect(spelled.toLowerCase()).toBe(lower);
      return lower;
    });
    expect([...DAV_CALLER_HEADERS]).toEqual(names);
    expect([...CALLER_HEADERS_BY_AUTH.get('basic')!]).toEqual(names);
    // The checker module must not import the handles (it stays out of what the handles pull in).
    const routesSrc = (import.meta.glob('/src/gateway/routes.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/gateway/routes.ts']!;
    expect(routesSrc).not.toMatch(/from '\.\/handles'/);
  });
});

describe('the checker\'s byte primitives agree with the intrinsics module\'s and with their former implementation', () => {
  // The checker's implementation before D4c-mail-1, restated with this file's pristine references (the oracle).
  const isView0 = ArrayBuffer.isView;
  const protoOf0 = Object.getPrototypeOf;
  const U8_PROTO0: object = Uint8Array.prototype;
  const TA_PROTO0 = protoOf0(Uint8Array.prototype) as object;
  const TAG0 = Object.getOwnPropertyDescriptor(TA_PROTO0, Symbol.toStringTag)!.get!;
  const LEN0 = Object.getOwnPropertyDescriptor(TA_PROTO0, 'byteLength')!.get!;
  const apply0 = Reflect.apply;
  const U8 = Uint8Array;
  const genuine0 = (v: unknown): v is Uint8Array =>
    typeof v === 'object' && v !== null && isView0(v) && apply0(TAG0, v, []) === 'Uint8Array' && protoOf0(v) === U8_PROTO0;
  const length0 = (v: unknown): number | null => {
    if (!genuine0(v)) return null;
    const n = apply0(LEN0, v, []);
    return typeof n === 'number' ? n : null;
  };
  const copy0 = (v: unknown): Uint8Array | null => {
    if (!genuine0(v)) return null;
    try { return new U8(v); } catch { return null; }
  };

  function table(): readonly (readonly [string, unknown])[] {
    const detached = new Uint8Array([1, 2, 3]);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    const rab = new ArrayBuffer(8, { maxByteLength: 16 });
    const tracking = new Uint8Array(rab);
    tracking.set([1, 2, 3, 4, 5, 6, 7, 8]);
    const window = new Uint8Array(rab, 4, 4);
    const rab2 = new ArrayBuffer(8, { maxByteLength: 16 });
    const outOfBounds = new Uint8Array(rab2, 4, 4);
    rab2.resize(2);
    const lying = new Uint8Array([9, 9]);
    Object.defineProperty(lying, 'byteLength', { get: () => 1000 });
    class Sub extends Uint8Array {}
    const shared = new Uint8Array(new SharedArrayBuffer(3));
    shared.set([7, 8, 9]);
    return [
      ['a Uint8Array', new Uint8Array([1, 2, 3])], ['an empty Uint8Array', new Uint8Array(0)],
      ['a view with an offset', new Uint8Array(new Uint8Array([0, 1, 2, 3, 4]).buffer, 1, 3)],
      ['a subclass', new Sub([1, 2])], ['a Proxy over a Uint8Array', new Proxy(new Uint8Array(2), {})],
      ['a Proxy lying about its prototype', new Proxy(new Uint8Array(2), { getPrototypeOf: () => Uint8Array.prototype })],
      ['a Uint16Array', new Uint16Array(2)], ['an Int8Array', new Int8Array(2)], ['a Uint8ClampedArray', new Uint8ClampedArray(2)],
      ['a re-prototyped Uint16Array', Object.setPrototypeOf(new Uint16Array(2), Uint8Array.prototype)],
      ['a re-prototyped DataView', Object.setPrototypeOf(new DataView(new ArrayBuffer(2)), Uint8Array.prototype)],
      ['an object inheriting Uint8Array.prototype', Object.create(Uint8Array.prototype)], ['a DataView', new DataView(new ArrayBuffer(2))],
      ['an ArrayBuffer', new ArrayBuffer(2)], ['an array', [1, 2]], ['an array-like', { length: 1, 0: 1 }], ['a string', 'ab'],
      ['null', null], ['undefined', undefined], ['a number', 3],
      ['a detached Uint8Array', detached], ['a length-tracking view of a resizable buffer', tracking],
      ['a fixed view of a resizable buffer', window], ['a view out of bounds of a shrunk buffer', outOfBounds],
      ['a Uint8Array with an own byteLength getter', lying], ['a view of a shared buffer', shared],
    ];
  }

  it('genuineByteLength and copyBytes (routes.ts) = the intrinsics module\'s = the former implementation, value by value', async () => {
    const R = await import('../../../src/gateway/routes');
    const I = await import('../../../src/core/intrinsics');
    const rows = table();
    expect(rows.length).toBeGreaterThanOrEqual(26);
    let genuine = 0;
    for (const [label, v] of rows) {
      const want = length0(v);
      expect(R.genuineByteLength(v), label).toBe(want);
      expect(I.genuineByteLength(v), label).toBe(want);
      expect(I.isGenuineUint8Array(v), label).toBe(genuine0(v));
      const c0 = copy0(v);
      for (const c of [R.copyBytes(v), I.copyGenuineBytes(v)]) {
        if (c0 === null) {
          expect(c, label).toBeNull();
          continue;
        }
        expect(c, label).not.toBeNull();
        expect(c, label).not.toBe(v);
        expect(Object.getPrototypeOf(c), label).toBe(Uint8Array.prototype);
        expect([...c!], label).toEqual([...c0]);
        expect(c!.byteOffset, label).toBe(0);
        expect(c!.buffer.byteLength, label).toBe(c0.byteLength);
        expect(Object.prototype.toString.call(c!.buffer), label).toBe('[object ArrayBuffer]');
      }
      if (want !== null) genuine++;
    }
    // Both outcomes are exercised: genuine views (including detached and resizable ones) and everything else.
    expect(genuine).toBeGreaterThanOrEqual(8);
    expect(rows.length - genuine).toBeGreaterThanOrEqual(15);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The account-id and tag rules restated PRIVATELY (D4c-mail-1 "realm": no exported RegExp decides; each module keeps its
// own literal, so no importer can alter it) in src/gateway/dto-common.ts (AccountIdZ, TagZ) and src/gateway/category-kit.ts
// (accountArg) agree with the typed config model's own rules (src/config/schema.ts AccountIdZ, TagZ): the same verdict
// over a table of ids that covers both length boundaries of each rule and every printable ASCII character (and a few
// non-ASCII look-alikes) in the first and in a later position, and the literals themselves are the same text.
import { AccountIdZ as ConfigAccountIdZ, TagZ as ConfigTagZ } from '../../../src/config/schema';
import { ACCOUNT_ID_RE, AccountIdZ as DtoAccountIdZ, TAG_RE, TagZ as DtoTagZ } from '../../../src/gateway/dto-common';
import { accountArg } from '../../../src/gateway/category-kit';

describe('the restated account-id and tag rules agree with the config model', () => {
  const RULE_SOURCES: Record<string, string> = {
    ...import.meta.glob('/src/config/schema.ts', { query: '?raw', import: 'default', eager: true }),
    ...import.meta.glob('/src/gateway/dto-common.ts', { query: '?raw', import: 'default', eager: true }),
    ...import.meta.glob('/src/gateway/category-kit.ts', { query: '?raw', import: 'default', eager: true }),
  } as Record<string, string>;
  const rules = (path: string, re: RegExp): string[] => [...(RULE_SOURCES[path] ?? '').matchAll(re)].map((m) => m[1]!);

  /** Every candidate: boundary lengths, each printable ASCII character first and inside, non-ASCII, line breaks. */
  const candidates = (): string[] => {
    const out = new Set<string>(['', 'a', 'ab', 'icloud', 'm365', 'gmail', 'work-2', 'a-', 'a--b', '-ab', '1ab', 'Ab', 'aB', 'ab\n', '\nab', 'ab ', ' ab', 'a.b', 'a_b']);
    for (let n = 1; n <= 34; n++) { out.add('a'.repeat(n)); out.add(`a${'1'.repeat(n - 1)}`); out.add(`a${'-'.repeat(n - 1)}`); }
    for (let c = 0x20; c <= 0x7e; c++) {
      const ch = String.fromCharCode(c);
      out.add(`${ch}ab`); out.add(`a${ch}b`); out.add(`ab${ch}`);
    }
    for (const c of [0xe9, 0x430, 0x131, 0x212a, 0xa0, 0x200b, 0x09, 0x0d, 0x2028, 0xff41]) { const ch = String.fromCharCode(c); out.add(`a${ch}b`); out.add(`${ch}ab`); }
    return [...out];
  };

  it('the literals are the same text in all three files', () => {
    const config = rules('/src/config/schema.ts', /export const AccountIdZ = z\.string\(\)\.regex\((\/[^\n]*\/)\);/g);
    const configTag = rules('/src/config/schema.ts', /export const TagZ = z\.string\(\)\.regex\((\/[^\n]*\/)\);/g);
    expect(config).toEqual(['/^[a-z][a-z0-9-]{1,30}$/']);
    expect(configTag).toEqual(['/^[a-z][a-z0-9-]{0,23}$/']);
    expect(rules('/src/gateway/dto-common.ts', /^const ACCOUNT_ID = (\/[^\n]*\/);$/gm)).toEqual(config);
    expect(rules('/src/gateway/dto-common.ts', /^const TAG = (\/[^\n]*\/);$/gm)).toEqual(configTag);
    expect(rules('/src/gateway/category-kit.ts', /^const ACCOUNT_ID = (\/[^\n]*\/);$/gm)).toEqual(config);
    expect(String(ACCOUNT_ID_RE)).toBe(config[0]);
    expect(String(TAG_RE)).toBe(configTag[0]);
  });

  it('account ids: the config model, dto-common (AccountIdZ and ACCOUNT_ID_RE) and category-kit (accountArg) give one verdict', () => {
    const table = candidates();
    let valid = 0;
    for (const id of table) {
      const want = ConfigAccountIdZ.safeParse(id).success;
      const label = JSON.stringify(id);
      expect(DtoAccountIdZ.safeParse(id).success, label).toBe(want);
      expect(ACCOUNT_ID_RE.test(id), label).toBe(want);
      let kit: boolean;
      try { accountArg(id); kit = true; } catch { kit = false; }
      expect(kit, label).toBe(want);
      if (want) {
        valid++;
        expect(accountArg(id), label).toEqual(id === 'icloud' ? {} : { account: id });
      }
    }
    // Both verdicts are exercised, at both length boundaries.
    expect(valid).toBeGreaterThanOrEqual(40);
    expect(table.length - valid).toBeGreaterThanOrEqual(150);
    for (const [id, ok] of [['a', false], ['ab', true], ['a'.repeat(31), true], ['a'.repeat(32), false]] as const) expect(ConfigAccountIdZ.safeParse(id).success, id).toBe(ok);
    // Not a string: the config and dto validators refuse; accountArg passes nothing for no account and refuses the rest.
    for (const v of [1, true, {}, ['ab'], Symbol('ab')]) {
      expect(ConfigAccountIdZ.safeParse(v).success).toBe(false);
      expect(DtoAccountIdZ.safeParse(v).success).toBe(false);
      expect(() => accountArg(v as never)).toThrow();
    }
    expect(accountArg(null)).toEqual({});
    expect(accountArg(undefined)).toEqual({});
  });

  it('tags: the config model and dto-common (TagZ and TAG_RE) give one verdict', () => {
    const table = candidates();
    let valid = 0;
    for (const tag of table) {
      const want = ConfigTagZ.safeParse(tag).success;
      const label = JSON.stringify(tag);
      expect(DtoTagZ.safeParse(tag).success, label).toBe(want);
      expect(TAG_RE.test(tag), label).toBe(want);
      if (want) valid++;
    }
    expect(valid).toBeGreaterThanOrEqual(40);
    expect(table.length - valid).toBeGreaterThanOrEqual(150);
    for (const [tag, ok] of [['', false], ['a', true], ['a'.repeat(24), true], ['a'.repeat(25), false]] as const) expect(ConfigTagZ.safeParse(tag).success, tag).toBe(ok);
    for (const v of [1, null, {}, ['a']]) {
      expect(ConfigTagZ.safeParse(v).success).toBe(false);
      expect(DtoTagZ.safeParse(v).success).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// D4c-calendar (C§23.5, C§23.7): the transport below the calendar handles is today's DavClient (DavClient.send), which
// ignores the handle's timeout and response limit and passes its own constants on every attempt (LIMITS.davRequestMs,
// capped by the time left, and LIMITS.davMaxResponseBytes). So each calendar declaration's request time must be
// LIMITS.davRequestMs and every one of its routes' response limits LIMITS.davMaxResponseBytes: otherwise the handle would
// state a bound the transport does not keep (and, since the handle no longer measures a decoded DAV body again, the
// transport's cap IS the route limit). Imported dynamically, so this file's import block stays as it was.
describe('the calendar declarations\' request time and response limits are the DAV client\'s', () => {
  it('requestMs = LIMITS.davRequestMs; the declared response limit and every route\'s = LIMITS.davMaxResponseBytes; the client passes exactly those', async () => {
    const { LIMITS } = await import('../../../src/core/limits');
    for (const id of ['caldav', 'icloud-calendar'] as const) {
      const d = CONNECTOR_DECLS[id] as ConnectorManifestDecl;
      expect(d.limits.requestMs, id).toBe(LIMITS.davRequestMs);
      expect(d.limits.maxResponseBytes, id).toBe(LIMITS.davMaxResponseBytes);
      const routes = (d.egress.http ?? []).flatMap((e) => e.routes);
      expect(routes.map((r) => r.name).sort(), id).toEqual([
        'calendar-probe', 'event-create', 'event-delete', 'event-etag', 'event-get', 'event-put', 'events-query', 'home-list', 'home-set', 'principal',
        // S5a: only the generic declaration asks /.well-known; iCloud's routes are as they were.
        ...(id === 'caldav' ? ['well-known'] : []),
      ]);
      for (const r of routes) expect(r.maxResponseBytes ?? d.limits.maxResponseBytes, `${id} ${r.name}`).toBe(LIMITS.davMaxResponseBytes);
    }
    expect(LIMITS.davRequestMs).toBe(20_000);
    expect(LIMITS.davMaxResponseBytes).toBe(8 * 1024 * 1024);
    // The one egress call the client makes (exchange, which send uses) passes those two constants.
    const client = (import.meta.glob('/src/protocols/dav/client.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/protocols/dav/client.ts']!;
    expect(client.match(/this\.o\.egress\.davFetch\(/g)).toHaveLength(1);
    expect(client).toContain('timeoutMs: Math.min(LIMITS.davRequestMs, remaining), maxResponseBytes: LIMITS.davMaxResponseBytes,');
  });
});
