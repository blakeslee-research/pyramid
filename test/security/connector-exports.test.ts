// Frozen exports (D4c-mail-1 "realm", plan §2.9 item 2). Connector modules share one JavaScript realm with the gateway
// core, so anything MUTABLE that a module a connector may import exports is shared state: a namespace table, a header-name
// list, options handed to a library, a marker table, and above all a regular-expression OBJECT (the legacy `compile`
// method replaces its matcher even on a frozen object, so core code validating with the same object would validate with
// whatever the connector made of it). This test walks, AT RUN TIME, the namespace of every module a connector may import:
//  - the gateway kit (`src/gateway/kit`), and
//  - every connector-safe protocol module (the list is `SAFE_PROTOCOLS` of ./scan-lib, the very list rule C1 of
//    ./connector-rules.test.ts enforces, so the two cannot drift; the test also ties the walked list to rule C1 itself),
// and asserts that EVERY export is a primitive, a function (a class included) or plain data that is frozen all the way
// down; that nothing anywhere in an export, at any depth, is a regular expression, map, set, weak collection, typed
// array, array buffer, date, promise or proxy (or any other non-plain object); and that no exported function or class
// carries a writable own static data property.
//
// The walk uses own property descriptors and never runs a getter. One exception, stated here so it is not a surprise: the
// TOP LEVEL of a module namespace under vite's module runner is an object of accessor properties (one live-binding thunk
// per export; a native ES module namespace has data descriptors instead). Those loader thunks are read, only for an object
// that has exactly that shape (null prototype, own `Symbol.toStringTag` 'Module'); every accessor below the top level is a
// failure and is never called.
//
// Not covered, deliberately: the `prototype` object of a function or class (connector rule C4 bans `.prototype`,
// `.constructor`, `__proto__` and `getPrototypeOf`, so it is unreachable by name), and the properties of native
// constructors a class extends (`Error.stackTraceLimit` is a global, covered by connector rule C13).
import { types } from 'node:util';
import { describe, expect, it } from 'vitest';
import PostalMime from 'postal-mime';
import { connectorRules, SAFE_PROTOCOLS, SRC_FILES } from './scan-lib';
import * as kit from '../../src/gateway/kit';
import { isMessageId, newMessageId } from '../../src/protocols/mime/headers';
import { parseMessage, PARSE_OPTIONS } from '../../src/protocols/mime/parse';
import {
  DECEPTIVE_FROM, deeplyNested, HOSTILE_ORIGINAL, HTML_ONLY_HIDDEN, LATIN1, MIXED_TEXT_AND_HTML, MULTIPART_ALTERNATIVE, NESTED_MIXED,
  oversizedMessage, THREAD_ORIGINAL, TRUNCATED,
} from '../fixtures/mail/mime/messages';

type Ns = Readonly<Record<PropertyKey, unknown>>;

const KIT = 'src/gateway/kit';

// ---------------------------------------------------------------------------------------------
// The walk

/** Brand checks (internal slots: no user code runs, and they hold for objects whose prototype was swapped). */
const BRANDS: readonly (readonly [what: string, is: (v: object) => boolean])[] = [
  ['a regular expression', (v) => types.isRegExp(v)],
  ['a map', (v) => types.isMap(v)],
  ['a set', (v) => types.isSet(v)],
  ['a weak map', (v) => types.isWeakMap(v)],
  ['a weak set', (v) => types.isWeakSet(v)],
  ['a weak reference', (v) => v instanceof WeakRef],
  ['a finalization registry', (v) => v instanceof FinalizationRegistry],
  ['a typed array', (v) => types.isTypedArray(v)],
  ['a data view', (v) => types.isDataView(v)],
  ['an array buffer', (v) => types.isAnyArrayBuffer(v)],
  ['a date', (v) => types.isDate(v)],
  ['a promise', (v) => types.isPromise(v)],
  ['a boxed primitive', (v) => types.isBoxedPrimitive(v)],
  ['a generator object', (v) => types.isGeneratorObject(v)],
  ['an error', (v) => types.isNativeError(v)],
];

const SKIPPED_FUNCTION_KEYS: readonly PropertyKey[] = ['length', 'name', 'prototype', 'arguments', 'caller'];

const isClass = (f: Function): boolean => /^class\b/.test(Function.prototype.toString.call(f));
const isNative = (f: Function): boolean => /\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(f));
const keyName = (k: string | symbol): string => (typeof k === 'symbol' ? `[${String(k)}]` : /^[A-Za-z_$][\w$]*$/.test(k) ? `.${k}` : /^(0|[1-9]\d*)$/.test(k) ? `[${k}]` : `[${JSON.stringify(k)}]`);

/** Everything wrong with one value (and what it holds), as "path: reason" lines. Never calls a getter, never mutates. */
export function problemsOf(value: unknown, path: string, seen: WeakSet<object> = new WeakSet()): string[] {
  const out: string[] = [];
  const walk = (v: unknown, at: string): void => {
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return; // primitive (symbol and bigint included)
    if (seen.has(v)) return;
    seen.add(v);
    if (types.isProxy(v)) { out.push(`${at}: a proxy`); return; }
    if (typeof v === 'function') { walkFunction(v as Function, at); return; }
    for (const [what, is] of BRANDS) if (is(v)) { out.push(`${at}: ${what}`); return; }
    const proto = Object.getPrototypeOf(v);
    const plain = proto === null || proto === Object.prototype || (Array.isArray(v) && proto === Array.prototype);
    if (!plain) { out.push(`${at}: a non-plain object`); return; }
    if (!Object.isFrozen(v)) out.push(`${at}: ${Array.isArray(v) ? 'an array' : 'an object'} that is not frozen`);
    for (const k of Reflect.ownKeys(v)) {
      const d = Object.getOwnPropertyDescriptor(v, k)!;
      if ('value' in d) walk(d.value, `${at}${keyName(k)}`);
      else out.push(`${at}${keyName(k)}: an accessor property (not read)`);
    }
  };
  const walkFunction = (f: Function, at: string): void => {
    // The function and, for a class, every non-native class it extends (its statics are reachable as `Derived.x`).
    // (An async or generator function's prototype is an ordinary object, not a function: the loop ends there.)
    for (let c: unknown = f; typeof c === 'function' && c !== Function.prototype && !isNative(c); c = Object.getPrototypeOf(c)) {
      if (types.isProxy(c)) { out.push(`${at}: a proxy in the class chain`); return; }
      const where = c === f ? at : `${at} (inherited from a parent class)`;
      for (const k of Reflect.ownKeys(c)) {
        if (SKIPPED_FUNCTION_KEYS.includes(k)) continue;
        const d = Object.getOwnPropertyDescriptor(c, k)!;
        if (!('value' in d)) { out.push(`${where}${keyName(k)}: a static accessor property (not read)`); continue; }
        if (d.writable === true) out.push(`${where}${keyName(k)}: a writable own static data property`);
        walk(d.value, `${where}${keyName(k)}`);
      }
      const p = Object.getOwnPropertyDescriptor(c, 'prototype');
      if (isClass(c) && p !== undefined && p.writable === true) out.push(`${where}.prototype: writable`);
    }
  };
  walk(value, path);
  return out;
}

const hasTag = (ns: object): boolean => {
  const d = Object.getOwnPropertyDescriptor(ns, Symbol.toStringTag);
  return d !== undefined && 'value' in d && d.value === 'Module';
};

/** True for an object shaped like a vite module-runner namespace (the only place a getter is ever read; see the header). */
export const isLoaderNamespace = (ns: object): boolean => Object.getPrototypeOf(ns) === null && hasTag(ns);

/** Every problem in the namespace `ns` of the module `label`. */
export function namespaceProblems(label: string, ns: Ns): string[] {
  const out: string[] = [];
  const seen = new WeakSet<object>();
  const loader = isLoaderNamespace(ns);
  for (const k of Reflect.ownKeys(ns)) {
    if (k === Symbol.toStringTag && loader) continue;
    const d = Object.getOwnPropertyDescriptor(ns, k)!;
    const at = `${label}${keyName(k)}`;
    if ('value' in d) out.push(...problemsOf(d.value, at, seen));
    else if (loader && typeof d.get === 'function') out.push(...problemsOf(d.get.call(ns), at, seen)); // the loader's live-binding thunk
    else out.push(`${at}: an accessor property (not read)`);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// The modules a connector may import

const LOADERS = import.meta.glob('/src/protocols/**/*.ts', {} as never) as unknown as Record<string, () => Promise<Ns>>;

/** Module paths (without `.ts`): the rules' connector-safe protocol list, sorted, then the kit. */
const WALKED: readonly string[] = [...[...SAFE_PROTOCOLS].sort(), KIT];

async function namespaceOf(m: string): Promise<Ns> {
  if (m === KIT) return kit as unknown as Ns;
  const load = LOADERS[`/${m}.ts`];
  if (load === undefined) throw new Error(`${m}: no such module under src/protocols`);
  return load();
}

describe('the modules this test walks are the modules connectors may import', () => {
  it('the list is not empty and is the rules\' connector-safe list plus the kit', () => {
    expect(SAFE_PROTOCOLS.size).toBeGreaterThanOrEqual(17);
    expect(WALKED).toEqual([...[...SAFE_PROTOCOLS].sort(), KIT]);
    expect(new Set(WALKED).size).toBe(WALKED.length);
    expect(WALKED.at(-1)).toBe(KIT);
    expect(WALKED.filter((m) => m !== KIT).every((m) => m.startsWith('src/protocols/'))).toBe(true);
  });

  it('rule C1 accepts a value import of exactly the walked modules, among all of src/protocols and the kit', () => {
    const FILE = 'src/connectors/icloud-mail/index.ts';
    const relative = (m: string): string => `../../${m.replace(/^src\//, '')}`;
    const allowed = (m: string): boolean => connectorRules(FILE, `import { x } from '${relative(m)}';`).every((v) => !v.rule.startsWith('C1'));
    const protocols = [...SRC_FILES.keys()].filter((f) => f.startsWith('src/protocols/')).map((f) => f.replace(/\.ts$/, '')).sort();
    expect(protocols.length).toBeGreaterThan(WALKED.length - 1);
    expect(protocols.filter(allowed)).toEqual(WALKED.filter((m) => m !== KIT));
    expect(allowed(KIT)).toBe(true);
  });

  it('every walked module loads and exposes at least one export', async () => {
    for (const m of WALKED) {
      const ns = await namespaceOf(m);
      expect(Object.getPrototypeOf(ns) === null || Object.prototype.toString.call(ns) === '[object Module]', m).toBe(true);
      expect(Reflect.ownKeys(ns).filter((k) => k !== Symbol.toStringTag).length, m).toBeGreaterThan(0);
    }
  });

  it('the node:util brand checks the walk relies on exist in this runtime', () => {
    for (const name of ['isProxy', 'isRegExp', 'isMap', 'isSet', 'isWeakMap', 'isWeakSet', 'isTypedArray', 'isDataView', 'isAnyArrayBuffer', 'isDate', 'isPromise', 'isBoxedPrimitive', 'isGeneratorObject', 'isNativeError'] as const) {
      expect(typeof types[name], name).toBe('function');
    }
    expect(types.isProxy(new Proxy({}, {}))).toBe(true);
    expect(types.isProxy({})).toBe(false);
  });
});

describe('every export of every module a connector may import is a primitive, a function or deep-frozen plain data', () => {
  for (const m of WALKED) {
    it(m, async () => {
      expect(namespaceProblems(m, await namespaceOf(m))).toEqual([]);
    });
  }
});

describe('the four fixed exports are frozen, and the regular expression is not exported', () => {
  it('NS, HEADER_NAMES, PARSE_OPTIONS and PROVENANCE_MARKERS are frozen', async () => {
    const { NS } = (await namespaceOf('src/protocols/dav/xml')) as { NS: object };
    const { HEADER_NAMES, ...headers } = (await namespaceOf('src/protocols/mime/headers')) as { HEADER_NAMES: readonly string[] };
    const { PARSE_OPTIONS } = (await namespaceOf('src/protocols/mime/parse')) as { PARSE_OPTIONS: object };
    const { PROVENANCE_MARKERS } = (await namespaceOf('src/protocols/vcard/vcard-map')) as { PROVENANCE_MARKERS: readonly string[] };
    for (const o of [NS, HEADER_NAMES, PARSE_OPTIONS, PROVENANCE_MARKERS]) expect(Object.isFrozen(o)).toBe(true);
    expect(HEADER_NAMES.length).toBe(13);
    expect(PROVENANCE_MARKERS).toEqual(['X-ICLOUD-MCP-BRIDGE', 'X-PYRAMID-CREATED']);
    expect('MESSAGE_ID_RE' in headers).toBe(false);
    expect(typeof (headers as unknown as { isMessageId: unknown }).isMessageId).toBe('function');
  });
});

// ---------------------------------------------------------------------------------------------
// The frozen parse options: postal-mime only READS its options object (checked in its source and dist: every use of
// `this.options` is a property read of a limit or a flag; the options are never handed to a sub-parser or a MIME node, a
// nested message gets a fresh literal), so freezing it changes nothing. Proved here by running the library over the fixtures
// with the frozen options and with a mutable copy: the results must be byte-identical (ArrayBuffers compared by content),
// including the error a limit raises.

const hex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const serialize = (v: unknown): string => JSON.stringify(v, (_k, x: unknown) => (x instanceof ArrayBuffer ? `ArrayBuffer:${hex(x)}` : x), 1);
const enc = new TextEncoder();

async function outcome(options: object, raw: Uint8Array): Promise<string> {
  try {
    return serialize(await new PostalMime(options).parse(raw));
  } catch (e) {
    return `error:${(e as { code?: unknown }).code ?? String(e)}`;
  }
}

describe('PARSE_OPTIONS is frozen and postal-mime never writes to it', () => {
  const FIXTURES: readonly (readonly [string, Uint8Array])[] = [
    ['HOSTILE_ORIGINAL', enc.encode(HOSTILE_ORIGINAL)], ['DECEPTIVE_FROM', enc.encode(DECEPTIVE_FROM)], ['THREAD_ORIGINAL', enc.encode(THREAD_ORIGINAL)],
    ['MULTIPART_ALTERNATIVE', enc.encode(MULTIPART_ALTERNATIVE)], ['NESTED_MIXED', enc.encode(NESTED_MIXED)], ['LATIN1', enc.encode(LATIN1)],
    ['HTML_ONLY_HIDDEN', enc.encode(HTML_ONLY_HIDDEN)], ['MIXED_TEXT_AND_HTML', enc.encode(MIXED_TEXT_AND_HTML)], ['TRUNCATED', enc.encode(TRUNCATED)],
    ['oversizedMessage()', oversizedMessage()], ['deeplyNested(30) (over the nesting limit)', enc.encode(deeplyNested(30))],
    ['deeplyNested(5)', enc.encode(deeplyNested(5))],
  ];

  it('the exported options are frozen, hold exactly the three s.9.1 values, and the copy used below is not frozen', () => {
    expect(Object.isFrozen(PARSE_OPTIONS)).toBe(true);
    expect(PARSE_OPTIONS).toEqual({ attachmentEncoding: 'arraybuffer', maxNestingDepth: 20, maxPartCount: 500 });
    expect(Object.isFrozen({ ...PARSE_OPTIONS })).toBe(false);
  });

  for (const [name, raw] of FIXTURES) {
    it(`${name}: identical result with the frozen options and with a mutable copy, and the options are untouched`, async () => {
      const before = serialize(PARSE_OPTIONS);
      const frozen = await outcome(PARSE_OPTIONS, raw);
      const mutable = await outcome({ ...PARSE_OPTIONS }, raw);
      expect(frozen).toBe(mutable);
      expect(frozen.length).toBeGreaterThan(10);
      expect(serialize(PARSE_OPTIONS)).toBe(before);
      expect(Object.isFrozen(PARSE_OPTIONS)).toBe(true);
      // The real entry point (which parses with the frozen object) accepts the fixture or refuses it with a BridgeError, never a TypeError.
      try {
        await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars: 20_000 });
      } catch (e) {
        expect((e as { name?: unknown }).name, String(e)).toBe('BridgeError');
      }
    });
  }

  it('the fixtures include a successful parse, a nesting-limit refusal and an attachment-bearing message (the run is not vacuous)', async () => {
    expect((await outcome(PARSE_OPTIONS, enc.encode(MULTIPART_ALTERNATIVE))).startsWith('error:')).toBe(false);
    expect(await outcome(PARSE_OPTIONS, enc.encode(deeplyNested(30)))).toBe('error:EMAXNESTINGDEPTH');
    expect(await outcome(PARSE_OPTIONS, enc.encode(NESTED_MIXED))).toContain('ArrayBuffer:');
  });
});

// ---------------------------------------------------------------------------------------------
// The predicate replaces the exported regular expression: the same verdict for every input

/** The pattern as it was exported before this change (a private copy, used only to compare verdicts). */
const OLD_MESSAGE_ID_RE = /^<[!-;=?-~]{1,250}@[!-;=?-~]{1,250}>$/;

describe('isMessageId gives exactly the verdict of the old exported pattern', () => {
  const edge = (n: number): string => `<${'a'.repeat(n)}@${'b'.repeat(n)}>`;
  const corpus: unknown[] = [
    '<a@b>', '<abc.def@example.org>', '<a@b>\n', '\n<a@b>', ' <a@b>', '<a@b> ', '<a@b>>', '<<a@b>', '<a@@b>', '<a<b@c>', '<a@b>c', '<@b>', '<a@>', '<>', '', '@', '<a b@c>',
    '<a@b\r\nBcc: x@y>', '<a@b>\0', '<ä@b>', '<a@b> <c@d>', 'a@b', '<a:b@c>', '<a;b@c>', '<a<b@c>', '<a>b@c>', '<a=b@c>', '<a?b@c>', '<a~b@c>', '<a\x7fb@c>', '<a\u2028b@c>',
    edge(1), edge(249), edge(250), edge(251), `<${'a'.repeat(250)}@b>`, `<${'a'.repeat(251)}@b>`, `<a@${'b'.repeat(250)}>`, `<a@${'b'.repeat(251)}>`,
    newMessageId('icloud.com'), newMessageId('mail.example.org', '0E6C4B1A-0000-4000-8000-000000000001'),
    // Every ASCII code unit, as the only character before and after the @.
    ...Array.from({ length: 128 }, (_, c) => `<${String.fromCharCode(c)}@x>`), ...Array.from({ length: 128 }, (_, c) => `<x@${String.fromCharCode(c)}>`),
    null, undefined, 7, {}, [], ['<a@b>'],
  ];

  it('agrees on a corpus that includes the length edges, every ASCII character and non-strings', () => {
    let accepted = 0;
    for (const v of corpus) {
      const expected = OLD_MESSAGE_ID_RE.test(v as string);
      expect(isMessageId(v as string), JSON.stringify(v)).toBe(expected);
      if (expected) accepted++;
    }
    expect(accepted).toBeGreaterThan(80); // most printable characters are valid
    expect(accepted).toBeLessThan(corpus.length - 20);
  });

  it('has no state: repeated and interleaved calls agree', () => {
    for (let i = 0; i < 5; i++) { expect(isMessageId('<a@b>')).toBe(true); expect(isMessageId('<a b@c>')).toBe(false); }
  });
});

// ---------------------------------------------------------------------------------------------
// Must-fail self-checks: synthetic namespaces, so the walk cannot pass vacuously

const freeze = Object.freeze;

describe('self-checks: the walk accepts clean exports', () => {
  class Plain { x = 1; method(): number { return this.x; } static helper(): number { return 1; } }
  Object.freeze(Plain);
  const cyclic: { self?: unknown } = {};
  cyclic.self = cyclic;

  it('primitives, functions, a frozen class, deeply frozen data, a cycle and a null-prototype table', () => {
    const clean: Ns = {
      s: 'x', n: 1, b: true, u: undefined, nul: null, sym: Symbol('s'), big: 10n,
      fn: (a: number): number => a + 1, FnDecl: function named(): void {}, Plain,
      table: freeze({ a: freeze([1, 2, freeze({ deep: freeze(['x']) })]), b: freeze({ c: 'd' }) }),
      cyclic: freeze(cyclic), nullProto: freeze(Object.assign(Object.create(null) as object, { k: 1 })), emptyArray: freeze([]),
    };
    expect(namespaceProblems('clean', clean)).toEqual([]);
  });

  it('a vite-shaped loader namespace (null prototype, tag Module, accessor thunks) is read at its top level only', () => {
    const ns = Object.create(null) as object;
    Object.defineProperty(ns, 'T', { enumerable: true, get: () => freeze({ a: 'b' }) });
    Object.defineProperty(ns, 'L', { enumerable: true, get: () => [1] });
    Object.defineProperty(ns, Symbol.toStringTag, { value: 'Module' });
    expect(isLoaderNamespace(ns)).toBe(true);
    expect(namespaceProblems('m', ns as Ns)).toEqual(['m.L: an array that is not frozen']);
  });
});

describe('self-checks: the walk rejects what it must (every case fails, and names the right path)', () => {
  const one = (label: string, ns: Ns, expected: string): void => {
    it(label, () => {
      const p = namespaceProblems('m', ns);
      expect(p, JSON.stringify(p)).toContain(expected);
    });
  };

  one('an unfrozen nested array', { T: freeze({ list: [1, 2] }) }, 'm.T.list: an array that is not frozen');
  one('an unfrozen top-level object', { T: { a: 1 } }, 'm.T: an object that is not frozen');
  one('an unfrozen object three levels down', { T: freeze({ a: freeze({ b: freeze({ c: { d: 1 } }) }) }) }, 'm.T.a.b.c: an object that is not frozen');
  one('a regular expression three levels down', { T: freeze({ a: freeze({ b: freeze({ re: /x/ }) }) }) }, 'm.T.a.b.re: a regular expression');
  one('a regular expression as an export (frozen does not help: compile still works)', { RE: freeze(/x/) }, 'm.RE: a regular expression');
  one('a regular expression inside an array', { T: freeze([freeze({ re: /x/g })]) }, 'm.T[0].re: a regular expression');
  one('a frozen object holding a map', { T: freeze({ m: freeze(new Map([[1, 2]])) }) }, 'm.T.m: a map');
  one('a set', { S: freeze(new Set([1])) }, 'm.S: a set');
  one('a weak map', { W: new WeakMap() }, 'm.W: a weak map');
  one('a weak set', { W: new WeakSet() }, 'm.W: a weak set');
  one('a weak reference', { W: new WeakRef({}) }, 'm.W: a weak reference');
  one('a typed array', { T: freeze({ a: new Uint8Array(0) }) }, 'm.T.a: a typed array');
  one('a data view', { D: new DataView(new ArrayBuffer(1)) }, 'm.D: a data view');
  one('an array buffer', { T: freeze({ a: new ArrayBuffer(1) }) }, 'm.T.a: an array buffer');
  one('a date', { T: freeze({ a: new Date(0) }) }, 'm.T.a: a date');
  one('a promise', { P: Promise.resolve(1) }, 'm.P: a promise');
  one('a proxy (even over a frozen plain object)', { P: new Proxy(freeze({ a: 1 }), {}) }, 'm.P: a proxy');
  one('a proxy three levels down', { T: freeze({ a: freeze({ b: new Proxy(freeze([]), {}) }) }) }, 'm.T.a.b: a proxy');
  one('a regular expression whose prototype was swapped (brand check, not prototype)', { R: Object.setPrototypeOf(/x/, null) as object }, 'm.R: a regular expression');
  one('a frozen class instance', { I: freeze(new (class Q { a = 1; })()) }, 'm.I: a non-plain object');
  one('a boxed primitive', { B: freeze(Object.assign(new String('x'))) }, 'm.B: a boxed primitive');
  one('an unfrozen array carrying a symbol key', { T: freeze({ [Symbol('k')]: [1] }) }, 'm.T[Symbol(k)]: an array that is not frozen');
  one('a frozen object with an extra unfrozen array on an array', { T: freeze(Object.assign([1], { extra: [2] })) }, 'm.T.extra: an array that is not frozen');
  one('a function carrying a writable data property', { F: Object.assign(() => 1, { cache: 0 }) }, 'm.F.cache: a writable own static data property');
  one('a function carrying a map', { F: Object.assign(() => 1, { cache: new Map() }) }, 'm.F.cache: a map');

  it('a class with a writable static property', () => {
    class C { static n = 0; }
    expect(namespaceProblems('m', { C })).toContain('m.C.n: a writable own static data property');
    class D { static run(): number { return 1; } }
    expect(namespaceProblems('m', { D })).toContain('m.D.run: a writable own static data property'); // a static method is writable too, until the class is frozen
    expect(namespaceProblems('m', { D: Object.freeze(D) })).toEqual([]);
  });

  it('a class whose static is read-only but holds a mutable value', () => {
    class C {}
    Object.defineProperty(C, 'list', { value: [1], writable: false });
    expect(namespaceProblems('m', { C })).toContain('m.C.list: an array that is not frozen');
  });

  it('a static accessor, a static in a parent class, and a non-writable prototype requirement', () => {
    let calls = 0;
    class A { static get g(): number { calls++; return 1; } }
    expect(namespaceProblems('m', { A: Object.freeze(A) })).toContain('m.A.g: a static accessor property (not read)');
    class Base { static shared = 1; }
    class Derived extends Base {}
    expect(namespaceProblems('m', { Derived })).toContain('m.Derived (inherited from a parent class).shared: a writable own static data property');
    expect(calls).toBe(0);
  });

  it('never runs a getter, at any depth, on a synthetic namespace', () => {
    let calls = 0;
    const holder = freeze({ get x(): number { calls++; return 1; } });
    const topLevel = {};
    Object.defineProperty(topLevel, 'T', { enumerable: true, get: () => { calls++; return freeze({}); } });
    expect(namespaceProblems('m', { H: holder })).toEqual(['m.H.x: an accessor property (not read)']);
    expect(namespaceProblems('m', topLevel as Ns)).toEqual(['m.T: an accessor property (not read)']); // not a loader namespace: unread
    expect(calls).toBe(0);
  });

  it('a malicious toStringTag or constructor property does not hide a regular expression', () => {
    const fake = Object.defineProperty(/x/, Symbol.toStringTag, { value: 'Object' });
    Object.defineProperty(fake, 'constructor', { value: Object });
    expect(namespaceProblems('m', { R: fake })).toContain('m.R: a regular expression');
  });
});

// ---------------------------------------------------------------------------------------------
// D4c-mail-1: the walked set is tied to the connector import rule's OWN tables (C1's CONNECTOR_VALUE_MODULES and
// its connector-safe protocol computation, ./scan-lib), so no module can become value-importable by a connector without
// being walked here. src/core/errors left that set in this step: its message table is only shallowly frozen, so C1 now
// accepts it as `import type` only and connectors take BridgeError from the kit (walked above).
import { connectorValueImportable, CONNECTOR_TYPE_ONLY_MODULES, CONNECTOR_VALUE_MODULES } from './scan-lib';

describe('the walked modules are exactly everything the connector import rule lets a connector value-import', () => {
  it('WALKED equals the set derived from the rule\'s tables (value modules plus connector-safe protocols)', () => {
    expect([...WALKED].sort()).toEqual(connectorValueImportable());
    expect(connectorValueImportable()).toEqual([...new Set([...CONNECTOR_VALUE_MODULES, ...SAFE_PROTOCOLS])].sort());
    expect(connectorValueImportable()).not.toContain('src/core/errors');
    expect(CONNECTOR_TYPE_ONLY_MODULES.has('src/core/errors')).toBe(true);
  });

  it('rule C1 itself accepts a value import of exactly that set, probed over every module under src/ outside src/connectors', () => {
    const FILE = 'src/connectors/icloud-mail/index.ts';
    const relative = (m: string): string => `../../${m.replace(/^src\//, '')}`;
    const accepted = (m: string): boolean => connectorRules(FILE, `import { x } from '${relative(m)}';`).every((v) => !v.rule.startsWith('C1'));
    const modules = [...SRC_FILES.keys()].filter((f) => !f.startsWith('src/connectors/')).map((f) => f.replace(/\.ts$/, '')).sort();
    expect(modules.length).toBeGreaterThan(100);
    expect(modules.filter(accepted)).toEqual([...WALKED].sort());
    // The probe is not vacuous: the core errors module and the category kit are refused as value imports, the kit accepted.
    expect(accepted('src/core/errors')).toBe(false);
    expect(accepted('src/gateway/category-kit')).toBe(false);
    expect(accepted(KIT)).toBe(true);
    expect(connectorRules(FILE, "import type { ErrorCode } from '../../core/errors';").filter((v) => v.rule.startsWith('C1'))).toEqual([]);
  });
});
