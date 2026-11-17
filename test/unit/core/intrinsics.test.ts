// src/core/intrinsics.ts (D4c-mail-1 "realm", plan §2.9 items 3-4): the captured record, the accessors, and the tamper
// check realmIntact(), including the false-positive guard (importing the whole app and every module under src/ leaves
// the realm intact) and detection of every captured entry being replaced, deleted, made a non-function or an accessor.
//
// Tests that tamper with the realm do it SYNCHRONOUSLY and restore in a `finally` before any assertion runs: while a
// built-in is replaced, only realmIntact() and the accessor battery run (they use captured functions only), so vitest's
// own code never sees a replaced built-in. The file ends by asserting that the realm is clean.
import { afterAll, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import * as I from '../../../src/core/intrinsics';
import { INTRINSIC_NAMES, INTRINSICS, realmIntact, type IntrinsicName } from '../../../src/core/intrinsics';
import type { Env } from '../../../src/core/env';

// Pristine references for this file's own tampering helpers (taken before any test replaces anything).
const dp = Object.defineProperty;
const gopd = Object.getOwnPropertyDescriptor;
const gpo = Object.getPrototypeOf;
const spo = Object.setPrototypeOf;
const delProp = Reflect.deleteProperty;
const rApply = Reflect.apply;
const fnToString = Function.prototype.toString;
const G = globalThis as unknown as Record<PropertyKey, unknown>;
const TYPED_ARRAY_PROTO = gpo(Uint8Array.prototype) as object;

// The live value of every entry, written out independently of the module (a missing or extra name fails to compile).
const LIVE: { readonly [K in IntrinsicName]: unknown } = {
  'Object': Object, 'Array': Array, 'Number': Number, 'String': String, 'JSON': JSON, 'Reflect': Reflect, 'Math': Math,
  'ArrayBuffer': ArrayBuffer, 'RegExp': RegExp, 'TextDecoder': TextDecoder, 'TextEncoder': TextEncoder, 'URL': URL,
  'Map': Map, 'Set': Set, 'WeakMap': WeakMap, 'WeakSet': WeakSet, 'Uint8Array': Uint8Array,
  'decodeURIComponent': decodeURIComponent, 'encodeURIComponent': encodeURIComponent, 'parseInt': parseInt,
  'Reflect.apply': Reflect.apply,
  'Object.getOwnPropertyDescriptor': Object.getOwnPropertyDescriptor,
  'Object.getOwnPropertyDescriptors': Object.getOwnPropertyDescriptors,
  'Object.getOwnPropertyNames': Object.getOwnPropertyNames, 'Object.getOwnPropertySymbols': Object.getOwnPropertySymbols,
  'Object.getPrototypeOf': Object.getPrototypeOf, 'Object.create': Object.create, 'Object.defineProperty': Object.defineProperty,
  'Object.defineProperties': Object.defineProperties, 'Object.freeze': Object.freeze, 'Object.isFrozen': Object.isFrozen,
  'Object.keys': Object.keys, 'Object.values': Object.values, 'Object.entries': Object.entries, 'Object.hasOwn': Object.hasOwn,
  'Object.prototype': Object.prototype,
  'Array.isArray': Array.isArray, 'Number.isInteger': Number.isInteger, 'Number.isSafeInteger': Number.isSafeInteger,
  'Number.isFinite': Number.isFinite, 'JSON.parse': JSON.parse, 'JSON.stringify': JSON.stringify,
  'Math.floor': Math.floor, 'Math.ceil': Math.ceil, 'Math.min': Math.min, 'Math.max': Math.max,
  'String.fromCharCode': String.fromCharCode, 'ArrayBuffer.isView': ArrayBuffer.isView, 'Uint8Array.prototype': Uint8Array.prototype,
  'Object.prototype.hasOwnProperty': Object.prototype.hasOwnProperty, 'String.prototype.isWellFormed': String.prototype.isWellFormed,
  'RegExp.prototype.exec': RegExp.prototype.exec, 'TextDecoder.prototype.decode': TextDecoder.prototype.decode,
  'TextEncoder.prototype.encode': TextEncoder.prototype.encode,
  'Map.prototype.get': Map.prototype.get, 'Map.prototype.set': Map.prototype.set, 'Map.prototype.has': Map.prototype.has,
  'Set.prototype.has': Set.prototype.has, 'Set.prototype.add': Set.prototype.add,
  'WeakMap.prototype.get': WeakMap.prototype.get, 'WeakMap.prototype.set': WeakMap.prototype.set,
  'WeakMap.prototype.has': WeakMap.prototype.has, 'WeakSet.prototype.has': WeakSet.prototype.has,
  'WeakSet.prototype.add': WeakSet.prototype.add,
  '%TypedArray%.prototype.byteLength': gopd(TYPED_ARRAY_PROTO, 'byteLength')?.get,
  '%TypedArray%.prototype[Symbol.toStringTag]': gopd(TYPED_ARRAY_PROTO, Symbol.toStringTag)?.get,
};

/** Where a connector (or anything) would replace each entry: the object and key the module looks the entry up on. */
function homeOf(name: IntrinsicName): { home: object; key: PropertyKey } {
  if (name === '%TypedArray%.prototype.byteLength') return { home: TYPED_ARRAY_PROTO, key: 'byteLength' };
  if (name === '%TypedArray%.prototype[Symbol.toStringTag]') return { home: TYPED_ARRAY_PROTO, key: Symbol.toStringTag };
  const parts = name.split('.');
  if (parts.length === 1) return { home: globalThis, key: name };
  const holder = INTRINSICS[parts[0] as IntrinsicName] as unknown as Record<string, object>;
  if (parts.length === 2) return { home: holder, key: parts[1]! };
  return { home: holder.prototype!, key: parts[2]! };
}

/** The object on `home`'s chain that owns `key` (where a delete must happen). */
function ownerOf(home: object, key: PropertyKey): object {
  for (let o: object | null = home; o !== null; o = gpo(o) as object | null) if (gopd(o, key) !== undefined) return o;
  throw new Error(`no owner for ${String(key)}`);
}

/** Runs `during` with `key` of `target` changed by `change`, restores the exact previous own descriptor (or absence) in a
 *  finally, and returns what `during` returned. Only captured accessors may run inside `during`. */
function tampered<T>(target: object, key: PropertyKey, change: (t: object, k: PropertyKey) => void, during: () => T): T {
  const saved = gopd(target, key);
  try {
    change(target, key);
    return during();
  } finally {
    if (saved === undefined) delProp(target, key);
    else dp(target, key, saved);
  }
}

/** Every accessor exercised on fixed inputs; returns a fingerprint built from primitives with `+` only (no live
 *  built-in is used here: object, array and regex literals use the realm's intrinsics, not the globals). */
function battery(): string {
  let s = '';
  const add = (v: unknown): void => {
    s += '|' + typeof v + ':' + (v === null || (typeof v !== 'object' && typeof v !== 'function' && typeof v !== 'symbol') ? '' + (v as string) : 'o');
  };
  const sym = Symbol('k');
  const withSym: Record<PropertyKey, number> = { a: 1 };
  withSym[sym] = 2;
  add(I.apply(I.fromCharCode, undefined, [65]));
  add(I.ownDescriptor({ a: 1 }, 'a')?.value);
  add(I.ownDescriptors({ a: 7 }).a?.value);
  add(I.ownNames({ a: 1, b: 2 }).length);
  add(I.ownSymbols(withSym).length);
  add(I.protoOf({}) === I.objectPrototype);
  add(I.protoOf(I.create(null)) === null);
  add(I.protoOf(I.nullObject()) === null);
  const o: { x?: number; y?: number } = {};
  I.defineProperty(o, 'x', { value: 3 });
  I.defineProperties(o, { y: { value: 4 } });
  add(o.x);
  add(o.y);
  add(I.isFrozen(I.freeze({ a: 1 })));
  add(I.isFrozen({ a: 1 }));
  add(I.keys({ a: 1, b: 2 })[1]);
  add(I.values({ a: 5 })[0]);
  add(I.entries({ a: 6 })[0]?.[1]);
  add(I.hasOwn({ a: 1 }, 'a'));
  add(I.hasOwn({ a: 1 }, 'toString'));
  add(I.hasOwnProperty({ a: 1 }, 'a'));
  add(I.hasOwnProperty({ a: 1 }, 'toString'));
  add(I.isArray([]));
  add(I.isArray({ length: 0 }));
  add(I.isInteger(1.5));
  add(I.isInteger(2));
  add(I.isSafeInteger(9007199254740992));
  add(I.isFiniteNumber(Infinity));
  add(I.isFiniteNumber(1));
  add(I.parseIntRadix('ff', 16));
  add(I.floor(1.7));
  add(I.ceil(1.2));
  add(I.min(3, 1, 2));
  add(I.max(3, 1, 2));
  add((I.jsonParse('{"a":[1,2]}') as { a: number[] }).a[1]);
  add(I.jsonStringify({ a: 1, b: 'x' }));
  add(I.jsonStringify(undefined));
  add(I.fromCharCode(104, 105));
  add(I.isWellFormed('ab'));
  add(I.isWellFormed('a' + I.fromCharCode(0xd800)));
  add(I.percentDecode('a%2Fb'));
  add(I.percentDecode('%C3%A9') === I.fromCharCode(0xe9));
  add(I.percentDecodeOrNull('%E0%A4%A'));
  add(I.percentDecodeOrNull('%41'));
  add(I.percentEncode('a b/'));
  const bom = I.newBytes(5);
  bom[0] = 0xef; bom[1] = 0xbb; bom[2] = 0xbf; bom[3] = 0x68; bom[4] = 0x69;
  add(I.utf8Decode(bom, { fatal: true, ignoreBOM: false }));
  add(I.utf8Decode(bom, { fatal: true, ignoreBOM: true }).length);
  const bad = I.newBytes(1);
  bad[0] = 0xff;
  let threw = false;
  try {
    I.utf8Decode(bad, { fatal: true, ignoreBOM: false });
  } catch {
    threw = true;
  }
  add(threw);
  add(I.utf8Decode(bad, { fatal: false, ignoreBOM: false }) === I.fromCharCode(0xfffd));
  add(I.typedArrayByteLength(I.utf8Encode('h' + I.fromCharCode(0xe9))));
  add(I.utf8ByteLength(I.fromCharCode(0xe9)));
  add(I.regExpExec(/a(b)/, 'xab')?.[1]);
  add(I.regExpTest(/^x$/, 'y'));
  add(I.regExpTest(/^x$/, 'x'));
  add(I.parseUrl('https://a.example/p') !== null);
  add(I.parseUrl('nope'));
  add(I.parseUrl('/q', 'https://a.example/p') !== null);
  const m = I.newMap<string, number>();
  I.mapSet(m, 'k', 1);
  add(I.mapGet(m, 'k'));
  add(I.mapHas(m, 'z'));
  const st = I.newSet<string>();
  I.setAdd(st, 'v');
  add(I.setHas(st, 'v'));
  add(I.setHas(st, 'w'));
  const key = {};
  const wm = I.newWeakMap<object, number>();
  I.weakMapSet(wm, key, 9);
  add(I.weakMapGet(wm, key));
  add(I.weakMapHas(wm, {}));
  const ws = I.newWeakSet<object>();
  I.weakSetAdd(ws, key);
  add(I.weakSetHas(ws, key));
  add(I.weakSetHas(ws, {}));
  const b5 = I.newBytes(5);
  add(I.isView(b5));
  add(I.isView({}));
  add(I.protoOf(b5) === I.uint8ArrayPrototype);
  add(I.isGenuineUint8Array(b5));
  add(I.isGenuineUint8Array({}));
  add(I.genuineByteLength(b5));
  add(I.genuineByteLength('x'));
  const copy = I.copyGenuineBytes(b5);
  add(copy !== b5 && copy !== null && I.typedArrayByteLength(copy) === 5);
  add(I.copyGenuineBytes([1]));
  add(I.typedArrayTag(b5));
  add(I.typedArrayTag({}));
  add(I.typedArrayTag(1));
  return s;
}

const BASELINE = battery();
const intactNames = (): readonly IntrinsicName[] => {
  const r = realmIntact();
  return r.intact ? [] : r.changed;
};
const NON_CONFIGURABLE: ReadonlySet<IntrinsicName> = new Set(['Object.prototype', 'Uint8Array.prototype']);

describe('the captured record', () => {
  it('names every entry once, in a frozen list of 66', () => {
    expect(Object.isFrozen(INTRINSIC_NAMES)).toBe(true);
    expect(new Set(INTRINSIC_NAMES).size).toBe(INTRINSIC_NAMES.length);
    expect(INTRINSIC_NAMES.length).toBe(66);
    expect(Object.keys(LIVE)).toEqual([...INTRINSIC_NAMES]);
  });

  it('is frozen, has a null prototype, holds exactly the listed entries, and each is the live built-in of a clean realm', () => {
    expect(Object.isFrozen(INTRINSICS)).toBe(true);
    expect(Object.getPrototypeOf(INTRINSICS)).toBeNull();
    expect(Object.keys(INTRINSICS)).toEqual([...INTRINSIC_NAMES]);
    for (const name of INTRINSIC_NAMES) {
      expect(INTRINSICS[name], name).toBe(LIVE[name]);
      expect(INTRINSICS[name] === undefined || INTRINSICS[name] === null, name).toBe(false);
    }
  });

  it('every captured function is a native built-in (not a JavaScript replacement captured too late)', () => {
    for (const name of INTRINSIC_NAMES) {
      const v: unknown = INTRINSICS[name];
      if (typeof v !== 'function') {
        expect(['JSON', 'Reflect', 'Math', 'Object.prototype', 'Uint8Array.prototype'], name).toContain(name);
        continue;
      }
      expect(rApply(fnToString, v, []) as string, name).toMatch(/\{\s*\[native code\]\s*\}$/);
    }
  });

  it('the two prototype entries cannot be replaced or deleted (non-writable, non-configurable)', () => {
    for (const name of NON_CONFIGURABLE) {
      const { home, key } = homeOf(name);
      const d = gopd(home, key)!;
      expect(d.writable, name).toBe(false);
      expect(d.configurable, name).toBe(false);
      expect(() => dp(home, key, { value: {} }), name).toThrow(TypeError);
      expect(delProp(home, key), name).toBe(false);
    }
  });

  it('the exports are the record\'s functions where they are plain built-ins', () => {
    expect(I.apply).toBe(Reflect.apply);
    expect(I.ownDescriptor).toBe(Object.getOwnPropertyDescriptor);
    expect(I.freeze).toBe(Object.freeze);
    expect(I.keys).toBe(Object.keys);
    expect(I.isInteger).toBe(Number.isInteger);
    expect(I.isFiniteNumber).toBe(Number.isFinite);
    expect(I.percentDecode).toBe(decodeURIComponent);
    expect(I.percentEncode).toBe(encodeURIComponent);
    expect(I.isView).toBe(ArrayBuffer.isView);
    expect(I.objectPrototype).toBe(Object.prototype);
    expect(I.uint8ArrayPrototype).toBe(Uint8Array.prototype);
  });
});

describe('the accessors behave like the built-ins', () => {
  it('number tests', () => {
    for (const v of [0, -0, 1, -1, 1.5, 2 ** 53, 2 ** 53 - 1, -(2 ** 53), NaN, Infinity, -Infinity, '1', null, undefined, 1n, true, {}]) {
      expect(I.isInteger(v), String(v)).toBe(Number.isInteger(v));
      expect(I.isSafeInteger(v), String(v)).toBe(Number.isSafeInteger(v));
      expect(I.isFiniteNumber(v), String(v)).toBe(Number.isFinite(v));
    }
    for (const [s, r] of [['ff', 16], ['10', 10], ['7z', 36], ['x', 16], [' 12', 10], ['0x1f', 16]] as const) {
      expect(I.parseIntRadix(s, r)).toBe(parseInt(s, r));
    }
    for (const v of [1.5, -1.5, 0, -0.2, 3]) {
      expect(I.floor(v)).toBe(Math.floor(v));
      expect(I.ceil(v)).toBe(Math.ceil(v));
    }
    expect(I.min(3, 1, 2)).toBe(1);
    expect(I.max(3, 1, 2)).toBe(3);
    expect(I.min()).toBe(Infinity);
  });

  it('percent decoding and encoding, including the inputs the built-in refuses', () => {
    for (const s of ['', 'abc', 'a%2Fb', '%C3%A9', '%25', '%2e%2E', '+', 'a%20b', '%', '%4', '%zz', '%E0%A4%A', '%C3', '%ED%A0%80', '%F4%90%80%80']) {
      let expected: string | null;
      try {
        expected = decodeURIComponent(s);
      } catch {
        expected = null;
      }
      expect(I.percentDecodeOrNull(s), s).toBe(expected);
      if (expected === null) expect(() => I.percentDecode(s), s).toThrow(URIError);
      else expect(I.percentDecode(s), s).toBe(expected);
    }
    for (const s of ['a b/?#&=', '\u00e9', 'x', '~!*()\'']) expect(I.percentEncode(s)).toBe(encodeURIComponent(s));
    expect(() => I.percentEncode(String.fromCharCode(0xd800))).toThrow(URIError);
  });

  it('UTF-8 decoding and encoding, with both options explicit', () => {
    const inputs = [[], [0x68, 0x69], [0xef, 0xbb, 0xbf, 0x68], [0xc3, 0xa9], [0xff], [0xc3], [0xed, 0xa0, 0x80], [0xf0, 0x9f, 0x98, 0x80]];
    for (const bytes of inputs) {
      const u8 = new Uint8Array(bytes);
      for (const fatal of [true, false]) {
        for (const ignoreBOM of [true, false]) {
          let expected: string | null;
          try {
            expected = new TextDecoder('utf-8', { fatal, ignoreBOM }).decode(u8);
          } catch {
            expected = null;
          }
          const label = `${bytes.join(',')} fatal=${fatal} ignoreBOM=${ignoreBOM}`;
          if (expected === null) expect(() => I.utf8Decode(u8, { fatal, ignoreBOM }), label).toThrow(TypeError);
          else expect(I.utf8Decode(u8, { fatal, ignoreBOM }), label).toBe(expected);
        }
      }
    }
    // A failed fatal decode leaves nothing behind: the next call starts fresh.
    expect(() => I.utf8Decode(new Uint8Array([0xc3]), { fatal: true, ignoreBOM: false })).toThrow(TypeError);
    expect(I.utf8Decode(new Uint8Array([0xa9]), { fatal: false, ignoreBOM: false })).toBe('\ufffd');
    // An ArrayBuffer and a view with an offset decode as the built-in does.
    const buf = new Uint8Array([0x78, 0x68, 0x69, 0x78]);
    expect(I.utf8Decode(buf.buffer, { fatal: true, ignoreBOM: false })).toBe('xhix');
    expect(I.utf8Decode(buf.subarray(1, 3), { fatal: true, ignoreBOM: false })).toBe('hi');
    for (const s of ['', 'hi', '\u00e9', '\ud83d\ude00', 'a' + String.fromCharCode(0xd800)]) {
      expect([...I.utf8Encode(s)], s).toEqual([...new TextEncoder().encode(s)]);
      expect(I.utf8ByteLength(s), s).toBe(new TextEncoder().encode(s).byteLength);
    }
  });

  it('isWellFormed, fromCharCode, JSON', () => {
    for (const s of ['', 'abc', '\ud83d\ude00', String.fromCharCode(0xd800), 'a' + String.fromCharCode(0xdc00) + 'b']) {
      expect(I.isWellFormed(s)).toBe(s.isWellFormed());
    }
    expect(I.fromCharCode(0x41, 0x42)).toBe('AB');
    for (const t of ['{"a":[1,2,{"b":null}]}', '1', '"s"', 'null', '[]']) expect(I.jsonParse(t)).toEqual(JSON.parse(t));
    for (const t of ['', '{a:1}', '[1,]']) expect(() => I.jsonParse(t), t).toThrow(SyntaxError);
    for (const v of [{ a: 1, b: [1, 'x'] }, '\u00e9', 1, null, undefined, [undefined], { f: () => 1 }]) {
      expect(I.jsonStringify(v)).toBe(JSON.stringify(v));
    }
    expect(() => I.jsonStringify(1n)).toThrow(TypeError);
  });

  it('objects and reflection', () => {
    const o = { a: 1, [Symbol('s')]: 2 };
    expect(I.ownNames(o)).toEqual(['a']);
    expect(I.ownSymbols(o)).toHaveLength(1);
    expect(I.keys({ b: 1, a: 2 })).toEqual(['b', 'a']);
    expect(I.values({ b: 1, a: 2 })).toEqual([1, 2]);
    expect(I.entries({ b: 1 })).toEqual([['b', 1]]);
    let ran = false;
    const acc = { get g(): number { ran = true; return 1; } };
    expect('get' in I.ownDescriptor(acc, 'g')!).toBe(true);
    expect(ran).toBe(false);
    expect(I.hasOwn({ a: undefined }, 'a')).toBe(true);
    expect(I.hasOwn({}, 'toString')).toBe(false);
    expect(I.hasOwnProperty({ a: undefined }, 'a')).toBe(true);
    // hasOwnProperty ignores an own `hasOwnProperty` of the receiver.
    expect(I.hasOwnProperty({ hasOwnProperty: () => true }, 'zzz')).toBe(false);
    expect(Object.getPrototypeOf(I.nullObject())).toBeNull();
    expect(I.isArray([])).toBe(true);
    expect(I.isArray(new Proxy([], {}))).toBe(true);
    expect(I.isArray({ length: 0 })).toBe(false);
    expect(I.apply(function (this: { v: number }, x: number) { return this.v + x; }, { v: 1 }, [2])).toBe(3);
  });

  it('regular expressions: exec and test without the live exec of the regex', () => {
    const re = /a(b)?/;
    expect(I.regExpExec(re, 'xab')?.[1]).toBe('b');
    expect(I.regExpTest(re, 'zzz')).toBe(false);
    const g = /a/g;
    expect(I.regExpTest(g, 'aa')).toBe(true);
    expect(g.lastIndex).toBe(1);
    // An own `exec` on the regex (what the built-in test would call) is not used.
    const evil = /^safe$/;
    (evil as unknown as { exec: () => unknown }).exec = () => ['x'];
    expect(evil.test('other')).toBe(true);
    expect(I.regExpTest(evil, 'other')).toBe(false);
  });

  it('URL parsing', () => {
    for (const [input, base] of [['https://a.example/p?q=1', undefined], ['/x', 'https://a.example/p'], ['nope', undefined], ['http://[::1', undefined]] as const) {
      let expected: string | null;
      try {
        expected = new URL(input, base).href;
      } catch {
        expected = null;
      }
      expect(I.parseUrl(input, base)?.href ?? null, input).toBe(expected);
    }
  });

  it('collections', () => {
    const m = I.newMap<string, number>();
    expect(I.mapSet(m, 'a', 1)).toBe(m);
    expect(I.mapGet(m, 'a')).toBe(1);
    expect(I.mapGet(m, 'b')).toBeUndefined();
    expect(I.mapHas(m, 'a')).toBe(true);
    expect(m).toBeInstanceOf(Map);
    const s = I.newSet<number>();
    expect(I.setAdd(s, 1)).toBe(s);
    expect(I.setHas(s, 1) && !I.setHas(s, 2)).toBe(true);
    const k = {};
    const wm = I.newWeakMap<object, string>();
    expect(I.weakMapSet(wm, k, 'v')).toBe(wm);
    expect(I.weakMapGet(wm, k)).toBe('v');
    expect(I.weakMapHas(wm, {})).toBe(false);
    const ws = I.newWeakSet<object>();
    expect(I.weakSetAdd(ws, k)).toBe(ws);
    expect(I.weakSetHas(ws, k) && !I.weakSetHas(ws, {})).toBe(true);
    // The captured methods apply to the receiver, ignoring an own shadowing method on it.
    const shadow = new Set<string>();
    (shadow as unknown as { has: () => boolean }).has = () => true;
    expect(I.setHas(shadow, 'x')).toBe(false);
  });

  it('bytes: only a genuine Uint8Array is accepted, and nothing of the object runs', () => {
    class Sub extends Uint8Array {}
    const buf = new ArrayBuffer(8);
    const offset = new Uint8Array(buf, 2, 3);
    offset.set([1, 2, 3]);
    const reproto = new Uint8Array(2);
    Object.setPrototypeOf(reproto, Object.prototype);
    let trapped = false;
    const proxy = new Proxy(new Uint8Array(2), { get() { trapped = true; return undefined; }, getPrototypeOf() { trapped = true; return Uint8Array.prototype; } });
    for (const [v, genuine] of [
      [new Uint8Array(3), true], [offset, true], [new Sub(2), false], [new Uint8ClampedArray(2), false], [new Int8Array(2), false],
      [new DataView(buf), false], [buf, false], [reproto, false], [proxy, false], [[1, 2], false], [{ length: 1, 0: 1 }, false],
      ['ab', false], [null, false], [undefined, false],
    ] as const) {
      expect(I.isGenuineUint8Array(v)).toBe(genuine);
    }
    expect(trapped).toBe(false);
    expect(I.genuineByteLength(offset)).toBe(3);
    expect(I.genuineByteLength(new Sub(2))).toBeNull();
    const c = I.copyGenuineBytes(offset)!;
    expect([...c]).toEqual([1, 2, 3]);
    expect(c.buffer).not.toBe(buf);
    expect(c.byteOffset).toBe(0);
    expect(I.copyGenuineBytes(new Sub(1))).toBeNull();
    // Detached: length 0, and a copy is refused or empty exactly as the constructor decides.
    const det = new Uint8Array(new ArrayBuffer(4));
    det.buffer.transfer();
    expect(I.genuineByteLength(det)).toBe(0);
    let expectedCopy: number | null;
    try {
      expectedCopy = new Uint8Array(det).byteLength;
    } catch {
      expectedCopy = null;
    }
    expect(I.copyGenuineBytes(det)?.byteLength ?? null).toBe(expectedCopy);
    expect(I.typedArrayTag(new Uint8Array(1))).toBe('Uint8Array');
    expect(I.typedArrayTag(new Sub(1))).toBe('Uint8Array');
    expect(I.typedArrayTag(new Int8Array(1))).toBe('Int8Array');
    expect(I.typedArrayTag({ [Symbol.toStringTag]: 'Uint8Array' })).toBeUndefined();
    expect(I.typedArrayTag('x')).toBeUndefined();
    expect(I.typedArrayByteLength(new Uint16Array(3))).toBe(6);
    expect(() => I.typedArrayByteLength(new DataView(buf))).toThrow(TypeError);
    expect(I.newBytes(4)).toEqual(new Uint8Array(4));
    expect(() => I.newBytes(-1)).toThrow(RangeError);
  });

  it('the battery fingerprint (used by the tamper tests) is stable and covers every accessor', () => {
    expect(battery()).toBe(BASELINE);
    expect(BASELINE.split('|').length).toBe(75); // 74 results, one per `add` line
    expect(BASELINE).not.toContain('undefined:undefined|undefined:undefined|undefined:undefined');
  });
});

describe('realmIntact on a clean realm', () => {
  it('reports intact, as one shared frozen object (no allocation on the clean path)', () => {
    const r = realmIntact();
    expect(r).toEqual({ intact: true });
    expect(Object.isFrozen(r)).toBe(true);
    expect(realmIntact()).toBe(r);
  });
});

describe('the false-positive guard: importing the app and every module under src/ leaves the realm intact', () => {
  it('holds after the entry module, every src module the glob finds, and requests through the entry', async () => {
    const entry = await import('../../../src/index');
    const modules = import.meta.glob('/src/**/*.ts', {} as never) as unknown as Record<string, () => Promise<unknown>>;
    const paths = Object.keys(modules).filter((p) => !p.endsWith('.d.ts'));
    // The app, the tools (D6c: gateway/tools.ts replaces the deleted services/registry.ts), the registry and the eight declarations, the gateway and the libraries they import.
    for (const p of ['app.ts', 'mcp/server.ts', 'gateway/tools.ts', 'gateway/registry.ts', 'gateway/checked-egress.ts', 'gateway/handles.ts',
      'auth/front.ts', 'connectors/caldav/manifest.ts', 'connectors/carddav/manifest.ts', 'connectors/gmail-mail/manifest.ts',
      'connectors/graph-mail/manifest.ts', 'connectors/icloud-calendar/manifest.ts', 'connectors/icloud-contacts/manifest.ts',
      'connectors/icloud-mail/manifest.ts', 'connectors/imap/manifest.ts']) {
      expect(paths.some((x) => x.endsWith(`/src/${p}`)), p).toBe(true);
    }
    expect(paths.length).toBeGreaterThan(100);
    for (const p of paths) await modules[p]!();
    expect(realmIntact()).toEqual({ intact: true });

    // Lazily reached library paths: the OAuth provider's metadata route and the MCP route through the entry module.
    const ctx = createExecutionContext();
    const meta = await entry.default.fetch(new Request('https://bridge.test/.well-known/oauth-authorization-server'), env as unknown as Env, ctx);
    const mcp = await entry.default.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', body: '{}', headers: { 'content-type': 'application/json', 'CF-Connecting-IP': '160.79.104.10' },
    }), env as unknown as Env, ctx);
    await waitOnExecutionContext(ctx);
    expect(meta.status).toBe(200);
    expect(mcp.status).toBe(401); // past the IP check, refused by the OAuth provider for want of a token
    expect(realmIntact()).toEqual({ intact: true });
  });
});

describe('detection: each captured entry, changed in four ways, is reported by name; the accessors keep their answers', () => {
  const MODES: readonly [string, (t: object, k: PropertyKey) => void][] = [
    ['replaced by a function', (t, k) => { dp(t, k, { value: function fake() { return true; }, writable: true, configurable: true }); }],
    ['replaced by a non-function', (t, k) => { dp(t, k, { value: 42, writable: true, configurable: true }); }],
    ['made an accessor that throws', (t, k) => { dp(t, k, { get() { throw new Error('boom'); }, set() { throw new Error('boom'); }, configurable: true }); }],
  ];

  for (const name of INTRINSIC_NAMES) {
    if (NON_CONFIGURABLE.has(name)) continue;
    it(name, () => {
      const { home, key } = homeOf(name);
      const seen: { mode: string; changed: readonly IntrinsicName[]; fingerprint: string }[] = [];
      for (const [mode, change] of MODES) {
        const out = tampered(home, key, change, () => ({ changed: intactNames(), fingerprint: battery() }));
        seen.push({ mode, ...out });
      }
      // Deleted where it is defined (for a global: possibly a prototype of the global object).
      const owner = ownerOf(home, key);
      const deleted = tampered(owner, key, (t, k) => { delProp(t, k); }, () => ({ changed: intactNames(), fingerprint: battery() }));
      seen.push({ mode: 'deleted', ...deleted });
      for (const s of seen) {
        expect(s.changed, `${name} ${s.mode}`).toEqual([name]);
        expect(s.fingerprint, `${name} ${s.mode}`).toBe(BASELINE);
      }
      expect(realmIntact()).toEqual({ intact: true });
    });
  }
});

describe('detection: the three swaps the review demonstrated (B-F3), as plain assignments', () => {
  it('TextDecoder replaced: reported, and utf8Decode still decodes the real bytes', () => {
    const real = G.TextDecoder;
    const bytes = new TextEncoder().encode('DELETE /999/other.vcf');
    let r: readonly IntrinsicName[] = [];
    let decoded = '';
    try {
      G.TextDecoder = class { decode(): string { return 'benign'; } };
      r = intactNames();
      decoded = I.utf8Decode(bytes, { fatal: true, ignoreBOM: false });
    } finally {
      G.TextDecoder = real;
    }
    expect(r).toEqual(['TextDecoder']);
    expect(decoded).toBe('DELETE /999/other.vcf');
  });

  it('decodeURIComponent replaced: reported, and percentDecode still decodes the real item', () => {
    const real = G.decodeURIComponent;
    let r: readonly IntrinsicName[] = [];
    let decoded: string | null = '';
    try {
      G.decodeURIComponent = () => 'snapshot-item.vcf';
      r = intactNames();
      decoded = I.percentDecodeOrNull('other%20item.vcf');
    } finally {
      G.decodeURIComponent = real;
    }
    expect(r).toEqual(['decodeURIComponent']);
    expect(decoded).toBe('other item.vcf');
  });

  it('Number.isInteger replaced: reported, and isInteger still refuses a fraction', () => {
    const real = Number.isInteger;
    let r: readonly IntrinsicName[] = [];
    let answer = true;
    try {
      (Number as { isInteger: (v: unknown) => boolean }).isInteger = () => true;
      r = intactNames();
      answer = I.isInteger(1.5);
    } finally {
      (Number as { isInteger: (v: unknown) => boolean }).isInteger = real;
    }
    expect(r).toEqual(['Number.isInteger']);
    expect(answer).toBe(false);
  });
});

describe('detection: shape of a not-intact result, and never throwing', () => {
  it('several changes are listed in INTRINSIC_NAMES order, in a frozen result', () => {
    const realJ = JSON.stringify;
    const realU = G.URL;
    const realS = Set.prototype.has;
    let r: ReturnType<typeof realmIntact> = { intact: true };
    try {
      Set.prototype.has = () => true;
      JSON.stringify = () => '{}';
      G.URL = function NotUrl() { /* fake */ };
      r = realmIntact();
    } finally {
      Set.prototype.has = realS;
      JSON.stringify = realJ;
      G.URL = realU;
    }
    expect(r).toEqual({ intact: false, changed: ['URL', 'JSON.stringify', 'Set.prototype.has'] });
    expect(Object.isFrozen(r)).toBe(true);
    expect(Object.isFrozen((r as { changed: unknown }).changed)).toBe(true);
    expect(realmIntact()).toEqual({ intact: true });
  });

  it('a holder replaced as a whole is reported as the holder, not as its members', () => {
    const real = G.JSON;
    let r: readonly IntrinsicName[] = [];
    try {
      G.JSON = { parse: () => 1, stringify: () => '' };
      r = intactNames();
    } finally {
      G.JSON = real;
    }
    expect(r).toEqual(['JSON']);
  });

  it('a Proxy with throwing traps put into a prototype chain the check walks does not make it throw', () => {
    const proto = Map.prototype;
    const savedProto = gpo(proto) as object;
    const savedGet = gopd(proto, 'get')!;
    const thrower = new Proxy({}, {
      getOwnPropertyDescriptor() { throw new Error('trap'); }, getPrototypeOf() { throw new Error('trap'); }, get() { throw new Error('trap'); },
    });
    let r: readonly IntrinsicName[] | 'threw' = [];
    try {
      delProp(proto, 'get');
      spo(proto, thrower);
      try {
        r = intactNames();
      } catch {
        r = 'threw';
      }
    } finally {
      spo(proto, savedProto);
      dp(proto, 'get', savedGet);
    }
    expect(r).toEqual(['Map.prototype.get']);
    expect(realmIntact()).toEqual({ intact: true });
  });

  it('a static or prototype member made an accessor is reported even when it returns the original, and its getter never runs', () => {
    const real = JSON.parse;
    const saved = gopd(JSON, 'parse')!;
    let ran = false;
    let r: readonly IntrinsicName[] = [];
    try {
      dp(JSON, 'parse', { get: () => { ran = true; return real; }, configurable: true });
      r = intactNames();
    } finally {
      dp(JSON, 'parse', saved);
    }
    expect(r).toEqual(['JSON.parse']);
    expect(ran).toBe(false);
  });

  it('a global is read by its identifier (SEC-99 rule R3): a getter answering the original is not reported; one answering anything else or throwing is', () => {
    const real = G.parseInt;
    const saved = gopd(globalThis, 'parseInt');
    const withGetter = (get: () => unknown): readonly IntrinsicName[] => {
      try {
        dp(globalThis, 'parseInt', { get, configurable: true });
        return intactNames();
      } finally {
        if (saved === undefined) delProp(globalThis, 'parseInt');
        else dp(globalThis, 'parseInt', saved);
      }
    };
    expect(withGetter(() => real)).toEqual([]);
    expect(withGetter(() => () => 0)).toEqual(['parseInt']);
    expect(withGetter(() => { throw new Error('boom'); })).toEqual(['parseInt']);
    expect(realmIntact()).toEqual({ intact: true });
  });
});

describe('the realm is clean at the end of this file', () => {
  it('realmIntact() reports intact and the live globals are the captured ones', () => {
    expect(realmIntact()).toEqual({ intact: true });
    for (const name of INTRINSIC_NAMES) {
      const { home, key } = homeOf(name);
      const d = gopd(ownerOf(home, key), key)!;
      expect('value' in d ? d.value : d.get, name).toBe(INTRINSICS[name]);
    }
  });
});

afterAll(() => {
  expect(realmIntact()).toEqual({ intact: true });
});
