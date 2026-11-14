// Captured intrinsics and the realm tamper check (D4c-mail-1 "realm"; GATEWAY-DESIGN §6.9, plan §2.9 items 3-4).
//
// WHY. Connector modules share this isolate's realm with the core. A connector can reach free globals and their static
// members by name (`TextDecoder`, `decodeURIComponent`, `Number.isInteger`, `JSON.stringify`, …) and could reassign them,
// which would mislead the request checker and the handles (review finding B-F3: a swapped TextDecoder made the
// inspector see a different body than the one sent; a swapped decodeURIComponent let a DELETE of another item pass the
// snapshot comparison; a swapped Number.isInteger let fractions reach a log line). The connector rules refuse such writes
// statically; this module is the defence in depth behind them:
//
//  - CAPTURE. This module has NO imports and is the FIRST import of src/index.ts, so under ES module evaluation order
//    (imports in order, depth first) its body runs before the app graph and before every connector declaration or
//    connector module. At that point the realm is pristine; every built-in the core's security decisions rely on is read
//    once into module constants and one frozen record (INTRINSICS). The accessors below call only those constants, so a
//    later reassignment of the live global changes nothing they answer.
//  - CHECK. realmIntact() compares the LIVE binding of every captured entry with the captured identity and names the
//    entries that differ, from the closed list INTRINSIC_NAMES (never a value, never a stack). It never throws, decides
//    with captured functions only, and allocates nothing but the property descriptors it reads (plus the result list on
//    the rare not-intact path). OBSERVE FIRST (owner decision 2026-11-13): callers LOG a not-intact result and refuse
//    nothing; a later deploy makes it refuse after clean logs. This module itself never logs and never refuses.
//
// MISSING BUILT-INS. Every entry exists in workerd under this project's compatibility date (the unit suite runs in that
// workerd, and test/unit/core/intrinsics.test.ts asserts each captured function is native). If one were missing or of the
// wrong kind, evaluation throws `intrinsics: <name> missing` (or `… not a function` / `… not an object`): the Worker
// fails to load, so the deploy is refused at upload and `pnpm test:boot` fails, instead of running with an accessor that
// cannot answer. That is deliberate: the alternative (a silent fallback to the live global) is exactly what this module
// exists to avoid.
//
// WHAT THE CHECK SEES.
//  - Statics (`JSON.parse`) and prototype members (`TextDecoder.prototype.decode`): it walks from the CAPTURED holder or
//    prototype up its prototype chain, with the captured getOwnPropertyDescriptor and getPrototypeOf, to the first own
//    property of that name. The entry is intact when that property is the same kind as at capture and holds the same
//    identity (a data property: the same value; an accessor: the same getter, and for a value entry the getter still
//    answers the captured value). A replaced value, a deleted property, a shadowing own property, a non-function, or an
//    accessor installed in its place (even one returning the original, and even one that throws: foreign getters are
//    never run) is reported.
//  - Globals (`TextDecoder`, `JSON`, …): read by their free identifier (a literal reader per name, inside try: a live
//    read of the global object's property, exactly what every other module's reference does) and compared with the
//    captured value. The SEC-99 environment rule R3 (test/security/env-rules.test.ts) allows the global object only as
//    `globalThis.name` (no alias, no descriptor read of it), so a global turned into an accessor runs that getter
//    during the check: one that throws or answers anything else is reported; one that answers the captured value is not
//    (every reader then gets the real built-in). Only `defineProperty` on the global object makes such an accessor, and
//    connectors can name neither (rules C2, C4); a plain `TextDecoder = x` is a data write and is always seen.
//  Holders and prototypes are captured, so `JSON.parse = f` is seen as `JSON.parse`, and `JSON = {…}` as `JSON`.
//
// NOT COVERED (recorded, not silent): other prototype methods the core calls on its own values (`String.prototype.slice`,
// `Array.prototype.push`, iterators, …) are neither captured nor checked: a connector cannot name a prototype (rule C4),
// and the connector write rules cover mutating calls. The `crypto` global and the `fetch` function are deliberately
// neither captured nor checked here: tests legitimately spy on `crypto.randomUUID` and `fetch` around code that will
// create connector handles (the check would report the spies), and src/core/crypto.ts, which wraps the platform's crypto,
// is byte-pinned. Connector files may not name either global at all (rule C2), and the realm rules (C10, C11) flag
// writes to and through shared values, including a shared value first stored into a local container. Capturing the
// cryptographic functions the core relies on (the random source, the signing and digest functions) is still owed.
//
// ADDING AN ENTRY: add its name to INTRINSIC_NAMES (in capture order), its type to IntrinsicTypes, and one capture call
// below in the same position; evaluation throws if the three disagree, and the unit test pins the list.

/** Longest prototype chain walked from a holder or prototype (the real ones are one to three long). */
const MAX_HOPS = 16;

/** The closed list of captured entries, in capture order (the order realmIntact reports them in). */
export const INTRINSIC_NAMES = Object.freeze([
  // Globals: looked up on the global object (and its prototype chain).
  'Object', 'Array', 'Number', 'String', 'JSON', 'Reflect', 'Math', 'ArrayBuffer', 'RegExp', 'TextDecoder', 'TextEncoder',
  'URL', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Uint8Array', 'decodeURIComponent', 'encodeURIComponent', 'parseInt',
  // Statics: looked up on the captured holder.
  'Reflect.apply',
  'Object.getOwnPropertyDescriptor', 'Object.getOwnPropertyDescriptors', 'Object.getOwnPropertyNames',
  'Object.getOwnPropertySymbols', 'Object.getPrototypeOf', 'Object.create', 'Object.defineProperty',
  'Object.defineProperties', 'Object.freeze', 'Object.isFrozen', 'Object.keys', 'Object.values', 'Object.entries',
  'Object.hasOwn', 'Object.prototype',
  'Array.isArray', 'Number.isInteger', 'Number.isSafeInteger', 'Number.isFinite', 'JSON.parse', 'JSON.stringify',
  'Math.floor', 'Math.ceil', 'Math.min', 'Math.max', 'String.fromCharCode', 'ArrayBuffer.isView', 'Uint8Array.prototype',
  // Prototype members: looked up on the captured prototype object.
  'Object.prototype.hasOwnProperty', 'String.prototype.isWellFormed', 'RegExp.prototype.exec',
  'TextDecoder.prototype.decode', 'TextEncoder.prototype.encode',
  'Map.prototype.get', 'Map.prototype.set', 'Map.prototype.has', 'Set.prototype.has', 'Set.prototype.add',
  'WeakMap.prototype.get', 'WeakMap.prototype.set', 'WeakMap.prototype.has', 'WeakSet.prototype.has',
  'WeakSet.prototype.add',
  '%TypedArray%.prototype.byteLength', '%TypedArray%.prototype[Symbol.toStringTag]',
] as const);

export type IntrinsicName = (typeof INTRINSIC_NAMES)[number];

type Getter = (this: unknown) => unknown;

/** The type of each captured entry (INTRINSICS[name]). */
export interface IntrinsicTypes {
  readonly 'Object': ObjectConstructor;
  readonly 'Array': ArrayConstructor;
  readonly 'Number': NumberConstructor;
  readonly 'String': StringConstructor;
  readonly 'JSON': JSON;
  readonly 'Reflect': typeof Reflect;
  readonly 'Math': Math;
  readonly 'ArrayBuffer': ArrayBufferConstructor;
  readonly 'RegExp': RegExpConstructor;
  readonly 'TextDecoder': typeof TextDecoder;
  readonly 'TextEncoder': typeof TextEncoder;
  readonly 'URL': typeof URL;
  readonly 'Map': MapConstructor;
  readonly 'Set': SetConstructor;
  readonly 'WeakMap': WeakMapConstructor;
  readonly 'WeakSet': WeakSetConstructor;
  readonly 'Uint8Array': Uint8ArrayConstructor;
  readonly 'decodeURIComponent': typeof decodeURIComponent;
  readonly 'encodeURIComponent': typeof encodeURIComponent;
  readonly 'parseInt': typeof parseInt;
  readonly 'Reflect.apply': typeof Reflect.apply;
  readonly 'Object.getOwnPropertyDescriptor': typeof Object.getOwnPropertyDescriptor;
  readonly 'Object.getOwnPropertyDescriptors': typeof Object.getOwnPropertyDescriptors;
  readonly 'Object.getOwnPropertyNames': typeof Object.getOwnPropertyNames;
  readonly 'Object.getOwnPropertySymbols': typeof Object.getOwnPropertySymbols;
  readonly 'Object.getPrototypeOf': typeof Object.getPrototypeOf;
  readonly 'Object.create': typeof Object.create;
  readonly 'Object.defineProperty': typeof Object.defineProperty;
  readonly 'Object.defineProperties': typeof Object.defineProperties;
  readonly 'Object.freeze': typeof Object.freeze;
  readonly 'Object.isFrozen': typeof Object.isFrozen;
  readonly 'Object.keys': typeof Object.keys;
  readonly 'Object.values': typeof Object.values;
  readonly 'Object.entries': typeof Object.entries;
  readonly 'Object.hasOwn': typeof Object.hasOwn;
  readonly 'Object.prototype': object;
  readonly 'Array.isArray': typeof Array.isArray;
  readonly 'Number.isInteger': typeof Number.isInteger;
  readonly 'Number.isSafeInteger': typeof Number.isSafeInteger;
  readonly 'Number.isFinite': typeof Number.isFinite;
  readonly 'JSON.parse': typeof JSON.parse;
  readonly 'JSON.stringify': typeof JSON.stringify;
  readonly 'Math.floor': typeof Math.floor;
  readonly 'Math.ceil': typeof Math.ceil;
  readonly 'Math.min': typeof Math.min;
  readonly 'Math.max': typeof Math.max;
  readonly 'String.fromCharCode': typeof String.fromCharCode;
  readonly 'ArrayBuffer.isView': typeof ArrayBuffer.isView;
  readonly 'Uint8Array.prototype': object;
  readonly 'Object.prototype.hasOwnProperty': (this: unknown, key: PropertyKey) => boolean;
  readonly 'String.prototype.isWellFormed': (this: string) => boolean;
  readonly 'RegExp.prototype.exec': (this: RegExp, s: string) => RegExpExecArray | null;
  readonly 'TextDecoder.prototype.decode': (this: TextDecoder, input?: ArrayBuffer | ArrayBufferView) => string;
  readonly 'TextEncoder.prototype.encode': (this: TextEncoder, input?: string) => Uint8Array;
  readonly 'Map.prototype.get': (this: Map<unknown, unknown>, key: unknown) => unknown;
  readonly 'Map.prototype.set': (this: Map<unknown, unknown>, key: unknown, value: unknown) => Map<unknown, unknown>;
  readonly 'Map.prototype.has': (this: Map<unknown, unknown>, key: unknown) => boolean;
  readonly 'Set.prototype.has': (this: Set<unknown>, value: unknown) => boolean;
  readonly 'Set.prototype.add': (this: Set<unknown>, value: unknown) => Set<unknown>;
  readonly 'WeakMap.prototype.get': (this: WeakMap<WeakKey, unknown>, key: WeakKey) => unknown;
  readonly 'WeakMap.prototype.set': (this: WeakMap<WeakKey, unknown>, key: WeakKey, value: unknown) => WeakMap<WeakKey, unknown>;
  readonly 'WeakMap.prototype.has': (this: WeakMap<WeakKey, unknown>, key: WeakKey) => boolean;
  readonly 'WeakSet.prototype.has': (this: WeakSet<WeakKey>, value: WeakKey) => boolean;
  readonly 'WeakSet.prototype.add': (this: WeakSet<WeakKey>, value: WeakKey) => WeakSet<WeakKey>;
  readonly '%TypedArray%.prototype.byteLength': Getter;
  readonly '%TypedArray%.prototype[Symbol.toStringTag]': Getter;
}

// Compile-time pin: IntrinsicTypes has exactly the names of INTRINSIC_NAMES.
type SameKeys<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;
const NAMES_MATCH_TYPES: SameKeys<IntrinsicName, keyof IntrinsicTypes> = true;
void NAMES_MATCH_TYPES;

export type IntrinsicsRecord = { readonly [K in IntrinsicName]: IntrinsicTypes[K] };

// =====================================================================================================================
// Capture (module evaluation only: the realm is pristine here, so the live built-ins used in this section are the real
// ones; nothing in this section runs again after load).

interface Slot {
  readonly name: IntrinsicName;
  /** A global: its literal free-identifier reader (the check calls it inside try). Null for every other entry. */
  readonly read: (() => unknown) | null;
  /** Not a global: where the descriptor walk starts, a CAPTURED holder or prototype (null for a global). */
  readonly home: object | null;
  readonly key: PropertyKey;
  /** The property found was an accessor (its getter is `id`); otherwise a data property (its value is `id`). */
  readonly accessor: boolean;
  readonly id: unknown;
  /** True for a value entry (the record holds the property's value); false for a getter entry (it holds the getter). */
  readonly wantValue: boolean;
  /** The record's value: the property's value, or for a getter entry the getter itself. */
  readonly value: unknown;
}

const capturing: Slot[] = [];
const gopd0 = Object.getOwnPropertyDescriptor;
const gpo0 = Object.getPrototypeOf;

function find0(home: object, key: PropertyKey): PropertyDescriptor | undefined {
  let o: object | null = home;
  for (let hops = 0; hops < MAX_HOPS && o !== null; hops++) {
    const d = gopd0(o, key);
    if (d !== undefined) return d;
    o = gpo0(o) as object | null;
  }
  return undefined;
}

function capture(name: IntrinsicName, home: object, key: PropertyKey, want: 'value' | 'getter'): unknown {
  const d = find0(home, key);
  if (d === undefined) throw new Error(`intrinsics: ${name} missing`);
  const accessor = !Object.hasOwn(d, 'value');
  const id: unknown = accessor ? d.get : d.value;
  if (accessor && typeof id !== 'function') throw new Error(`intrinsics: ${name} missing`);
  if (want === 'getter' && !accessor) throw new Error(`intrinsics: ${name} not a getter`);
  const value: unknown = want === 'getter' ? id : accessor ? Reflect.apply(id as Getter, home, []) : id;
  capturing.push(Object.freeze({ name, read: null, home, key, accessor, id, wantValue: want === 'value', value }));
  return value;
}

function captureGlobal(name: IntrinsicName, read: () => unknown): unknown {
  const value = read();
  if (value === undefined || value === null) throw new Error(`intrinsics: ${name} missing`);
  capturing.push(Object.freeze({ name, read, home: null, key: name, accessor: false, id: value, wantValue: true, value }));
  return value;
}

function asFn<T>(name: IntrinsicName, v: unknown): T {
  if (typeof v !== 'function') throw new Error(`intrinsics: ${name} not a function`);
  return v as T;
}

function asObj<T extends object>(name: IntrinsicName, v: unknown): T {
  if ((typeof v !== 'object' && typeof v !== 'function') || v === null) throw new Error(`intrinsics: ${name} not an object`);
  return v as T;
}

function fn<T>(name: IntrinsicName, home: object, key: PropertyKey): T {
  return asFn<T>(name, capture(name, home, key, 'value'));
}

function obj<T extends object>(name: IntrinsicName, home: object, key: PropertyKey): T {
  return asObj<T>(name, capture(name, home, key, 'value'));
}

function globalFn<T>(name: IntrinsicName, read: () => unknown): T {
  return asFn<T>(name, captureGlobal(name, read));
}

function globalObj<T extends object>(name: IntrinsicName, read: () => unknown): T {
  return asObj<T>(name, captureGlobal(name, read));
}

function getter(name: IntrinsicName, home: object, key: PropertyKey): Getter {
  return capture(name, home, key, 'getter') as Getter;
}

// Globals: one literal free-identifier reader each (SEC-99 rule R3 forbids aliasing the global object or reading its
// descriptors). No name below is shadowed in this module.
const OBJECT = globalFn<ObjectConstructor>('Object', () => Object);
const ARRAY = globalFn<ArrayConstructor>('Array', () => Array);
const NUMBER = globalFn<NumberConstructor>('Number', () => Number);
const STRING = globalFn<StringConstructor>('String', () => String);
const JSON_ = globalObj<JSON>('JSON', () => JSON);
const REFLECT = globalObj<typeof Reflect>('Reflect', () => Reflect);
const MATH = globalObj<Math>('Math', () => Math);
const ARRAY_BUFFER = globalFn<ArrayBufferConstructor>('ArrayBuffer', () => ArrayBuffer);
const REGEXP = globalFn<RegExpConstructor>('RegExp', () => RegExp);
const TEXT_DECODER = globalFn<typeof TextDecoder>('TextDecoder', () => TextDecoder);
const TEXT_ENCODER = globalFn<typeof TextEncoder>('TextEncoder', () => TextEncoder);
const URL_ = globalFn<typeof URL>('URL', () => URL);
const MAP = globalFn<MapConstructor>('Map', () => Map);
const SET = globalFn<SetConstructor>('Set', () => Set);
const WEAK_MAP = globalFn<WeakMapConstructor>('WeakMap', () => WeakMap);
const WEAK_SET = globalFn<WeakSetConstructor>('WeakSet', () => WeakSet);
const UINT8_ARRAY = globalFn<Uint8ArrayConstructor>('Uint8Array', () => Uint8Array);
const DECODE_URI_COMPONENT = globalFn<typeof decodeURIComponent>('decodeURIComponent', () => decodeURIComponent);
const ENCODE_URI_COMPONENT = globalFn<typeof encodeURIComponent>('encodeURIComponent', () => encodeURIComponent);
const PARSE_INT = globalFn<typeof parseInt>('parseInt', () => parseInt);

// Statics, read from the captured holders.
const APPLY = fn<typeof Reflect.apply>('Reflect.apply', REFLECT, 'apply');
const GET_OWN_PROPERTY_DESCRIPTOR = fn<typeof Object.getOwnPropertyDescriptor>('Object.getOwnPropertyDescriptor', OBJECT, 'getOwnPropertyDescriptor');
const GET_OWN_PROPERTY_DESCRIPTORS = fn<typeof Object.getOwnPropertyDescriptors>('Object.getOwnPropertyDescriptors', OBJECT, 'getOwnPropertyDescriptors');
const GET_OWN_PROPERTY_NAMES = fn<typeof Object.getOwnPropertyNames>('Object.getOwnPropertyNames', OBJECT, 'getOwnPropertyNames');
const GET_OWN_PROPERTY_SYMBOLS = fn<typeof Object.getOwnPropertySymbols>('Object.getOwnPropertySymbols', OBJECT, 'getOwnPropertySymbols');
const GET_PROTOTYPE_OF = fn<typeof Object.getPrototypeOf>('Object.getPrototypeOf', OBJECT, 'getPrototypeOf');
const CREATE = fn<typeof Object.create>('Object.create', OBJECT, 'create');
const DEFINE_PROPERTY = fn<typeof Object.defineProperty>('Object.defineProperty', OBJECT, 'defineProperty');
const DEFINE_PROPERTIES = fn<typeof Object.defineProperties>('Object.defineProperties', OBJECT, 'defineProperties');
const FREEZE = fn<typeof Object.freeze>('Object.freeze', OBJECT, 'freeze');
const IS_FROZEN = fn<typeof Object.isFrozen>('Object.isFrozen', OBJECT, 'isFrozen');
const KEYS = fn<typeof Object.keys>('Object.keys', OBJECT, 'keys');
const VALUES = fn<typeof Object.values>('Object.values', OBJECT, 'values');
const ENTRIES = fn<typeof Object.entries>('Object.entries', OBJECT, 'entries');
const HAS_OWN = fn<typeof Object.hasOwn>('Object.hasOwn', OBJECT, 'hasOwn');
const OBJECT_PROTOTYPE = obj<object>('Object.prototype', OBJECT, 'prototype');
const IS_ARRAY = fn<typeof Array.isArray>('Array.isArray', ARRAY, 'isArray');
const IS_INTEGER = fn<typeof Number.isInteger>('Number.isInteger', NUMBER, 'isInteger');
const IS_SAFE_INTEGER = fn<typeof Number.isSafeInteger>('Number.isSafeInteger', NUMBER, 'isSafeInteger');
const IS_FINITE = fn<typeof Number.isFinite>('Number.isFinite', NUMBER, 'isFinite');
const JSON_PARSE = fn<typeof JSON.parse>('JSON.parse', JSON_, 'parse');
const JSON_STRINGIFY = fn<typeof JSON.stringify>('JSON.stringify', JSON_, 'stringify');
const FLOOR = fn<typeof Math.floor>('Math.floor', MATH, 'floor');
const CEIL = fn<typeof Math.ceil>('Math.ceil', MATH, 'ceil');
const MIN = fn<typeof Math.min>('Math.min', MATH, 'min');
const MAX = fn<typeof Math.max>('Math.max', MATH, 'max');
const FROM_CHAR_CODE = fn<typeof String.fromCharCode>('String.fromCharCode', STRING, 'fromCharCode');
const IS_VIEW = fn<typeof ArrayBuffer.isView>('ArrayBuffer.isView', ARRAY_BUFFER, 'isView');
const UINT8_ARRAY_PROTOTYPE = obj<object>('Uint8Array.prototype', UINT8_ARRAY, 'prototype');

// Prototype members, read from the captured prototypes. A constructor's `prototype` property is non-writable and
// non-configurable, so these homes are the realm's own prototype objects.
const TYPED_ARRAY_PROTOTYPE = gpo0(UINT8_ARRAY_PROTOTYPE) as object;
const HAS_OWN_PROPERTY = fn<IntrinsicTypes['Object.prototype.hasOwnProperty']>('Object.prototype.hasOwnProperty', OBJECT_PROTOTYPE, 'hasOwnProperty');
const IS_WELL_FORMED = fn<IntrinsicTypes['String.prototype.isWellFormed']>('String.prototype.isWellFormed', STRING.prototype, 'isWellFormed');
const REGEXP_EXEC = fn<IntrinsicTypes['RegExp.prototype.exec']>('RegExp.prototype.exec', REGEXP.prototype, 'exec');
const DECODE = fn<IntrinsicTypes['TextDecoder.prototype.decode']>('TextDecoder.prototype.decode', TEXT_DECODER.prototype, 'decode');
const ENCODE = fn<IntrinsicTypes['TextEncoder.prototype.encode']>('TextEncoder.prototype.encode', TEXT_ENCODER.prototype, 'encode');
const MAP_GET = fn<IntrinsicTypes['Map.prototype.get']>('Map.prototype.get', MAP.prototype, 'get');
const MAP_SET = fn<IntrinsicTypes['Map.prototype.set']>('Map.prototype.set', MAP.prototype, 'set');
const MAP_HAS = fn<IntrinsicTypes['Map.prototype.has']>('Map.prototype.has', MAP.prototype, 'has');
const SET_HAS = fn<IntrinsicTypes['Set.prototype.has']>('Set.prototype.has', SET.prototype, 'has');
const SET_ADD = fn<IntrinsicTypes['Set.prototype.add']>('Set.prototype.add', SET.prototype, 'add');
const WEAK_MAP_GET = fn<IntrinsicTypes['WeakMap.prototype.get']>('WeakMap.prototype.get', WEAK_MAP.prototype, 'get');
const WEAK_MAP_SET = fn<IntrinsicTypes['WeakMap.prototype.set']>('WeakMap.prototype.set', WEAK_MAP.prototype, 'set');
const WEAK_MAP_HAS = fn<IntrinsicTypes['WeakMap.prototype.has']>('WeakMap.prototype.has', WEAK_MAP.prototype, 'has');
const WEAK_SET_HAS = fn<IntrinsicTypes['WeakSet.prototype.has']>('WeakSet.prototype.has', WEAK_SET.prototype, 'has');
const WEAK_SET_ADD = fn<IntrinsicTypes['WeakSet.prototype.add']>('WeakSet.prototype.add', WEAK_SET.prototype, 'add');
const BYTE_LENGTH_OF = getter('%TypedArray%.prototype.byteLength', TYPED_ARRAY_PROTOTYPE, 'byteLength');
const TAG_OF = getter('%TypedArray%.prototype[Symbol.toStringTag]', TYPED_ARRAY_PROTOTYPE, Symbol.toStringTag);

// The capture order must be exactly INTRINSIC_NAMES (a programming error otherwise: fail at load, not silently).
if (capturing.length !== INTRINSIC_NAMES.length) throw new Error('intrinsics: capture list differs from INTRINSIC_NAMES');
for (let i = 0; i < capturing.length; i++) {
  if (capturing[i]?.name !== INTRINSIC_NAMES[i]) throw new Error('intrinsics: capture order differs from INTRINSIC_NAMES');
}

const SLOTS: readonly Slot[] = Object.freeze(capturing.slice());
const SLOT_COUNT = SLOTS.length;

/** Every captured entry by its exact name (a null-prototype frozen object). Prefer the accessors below. */
export const INTRINSICS: IntrinsicsRecord = (() => {
  const r = Object.create(null) as Record<string, unknown>;
  for (const s of SLOTS) r[s.name] = s.value;
  return Object.freeze(r) as unknown as IntrinsicsRecord;
})();

// =====================================================================================================================
// The tamper check. From here on nothing uses a live built-in: only the captured constants above, `typeof`, `===`,
// index reads of frozen arrays, property reads of own data properties, the literal global readers, and try/catch.

export type RealmCheck =
  | { readonly intact: true }
  | { readonly intact: false; readonly changed: readonly IntrinsicName[] };

const INTACT: RealmCheck = Object.freeze({ intact: true as const });
/** Only if the check itself failed unexpectedly (it cannot in practice): not intact, no entry named. */
const NOT_INTACT_UNKNOWN: RealmCheck = Object.freeze({ intact: false as const, changed: Object.freeze([]) as readonly IntrinsicName[] });

/** True when the live binding of slot `s` is still what was captured. Never throws (a throwing lookup, e.g. a Proxy
 *  inserted into a prototype chain or a global made a throwing accessor, counts as changed). */
function holds(s: Slot): boolean {
  try {
    if (s.read !== null) return s.read() === s.value;
    let o: object | null = s.home;
    for (let hops = 0; hops < MAX_HOPS && o !== null; hops++) {
      const d = GET_OWN_PROPERTY_DESCRIPTOR(o, s.key);
      if (d !== undefined) {
        if (!s.accessor) return HAS_OWN(d, 'value') && d.value === s.id;
        if (!HAS_OWN(d, 'get') || d.get !== s.id) return false;
        // The same native getter: for a value entry it must still answer the captured value (a setter could have
        // stored another one). Running the ORIGINAL getter runs no code of anyone else.
        return !s.wantValue || APPLY(s.id as Getter, s.home, []) === s.value;
      }
      o = GET_PROTOTYPE_OF(o) as object | null;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Whether every captured built-in is still the live one. Returns the shared frozen `{ intact: true }`, or a frozen
 * `{ intact: false, changed }` where `changed` lists the differing entries' names in INTRINSIC_NAMES order (only names
 * from that closed list; never a value or a stack). Never throws. The caller decides what to do (today: log only).
 */
export function realmIntact(): RealmCheck {
  try {
    let changed: IntrinsicName[] | null = null;
    let n = 0;
    for (let i = 0; i < SLOT_COUNT; i++) {
      const s = SLOTS[i] as Slot;
      if (holds(s)) continue;
      if (changed === null) changed = [];
      // Defined, not assigned: an assignment to a fresh index would consult (possibly modified) Array.prototype setters.
      const d = CREATE(null) as PropertyDescriptor;
      d.value = s.name;
      d.enumerable = true;
      d.writable = true;
      d.configurable = true;
      DEFINE_PROPERTY(changed, n, d);
      n += 1;
    }
    if (changed === null) return INTACT;
    const out = CREATE(null) as { intact: false; changed: readonly IntrinsicName[] };
    out.intact = false;
    out.changed = FREEZE(changed);
    return FREEZE(out);
  } catch {
    return NOT_INTACT_UNKNOWN;
  }
}

// =====================================================================================================================
// Accessors. Each one calls captured functions only; use these at security-decision sites instead of the globals.
// The plain functions are the built-ins themselves (same behaviour, same exceptions); the wrappers apply a captured
// prototype method to its receiver.

// --- Reflection and objects
/** Reflect.apply. */
export const apply: typeof Reflect.apply = APPLY;
/** Object.getOwnPropertyDescriptor: reads a descriptor without running a getter (a Proxy's trap still runs). */
export const ownDescriptor: typeof Object.getOwnPropertyDescriptor = GET_OWN_PROPERTY_DESCRIPTOR;
export const ownDescriptors: typeof Object.getOwnPropertyDescriptors = GET_OWN_PROPERTY_DESCRIPTORS;
export const ownNames: typeof Object.getOwnPropertyNames = GET_OWN_PROPERTY_NAMES;
export const ownSymbols: typeof Object.getOwnPropertySymbols = GET_OWN_PROPERTY_SYMBOLS;
export const protoOf: typeof Object.getPrototypeOf = GET_PROTOTYPE_OF;
export const create: typeof Object.create = CREATE;
export const defineProperty: typeof Object.defineProperty = DEFINE_PROPERTY;
export const defineProperties: typeof Object.defineProperties = DEFINE_PROPERTIES;
export const freeze: typeof Object.freeze = FREEZE;
export const isFrozen: typeof Object.isFrozen = IS_FROZEN;
export const keys: typeof Object.keys = KEYS;
export const values: typeof Object.values = VALUES;
export const entries: typeof Object.entries = ENTRIES;
/** Object.hasOwn. */
export const hasOwn: typeof Object.hasOwn = HAS_OWN;
/** Object.prototype.hasOwnProperty applied to `o` (same answer as hasOwn for an object). */
export function hasOwnProperty(o: object, key: PropertyKey): boolean {
  return APPLY(HAS_OWN_PROPERTY, o, [key]);
}
/** A fresh object with a null prototype (Object.create(null)). */
export function nullObject<T extends object = Record<string, unknown>>(): T {
  return CREATE(null) as T;
}
/** The realm's Object.prototype (for `protoOf(v) === objectPrototype` checks). */
export const objectPrototype: object = OBJECT_PROTOTYPE;
export const isArray: typeof Array.isArray = IS_ARRAY;

// --- Numbers and math
export const isInteger: typeof Number.isInteger = IS_INTEGER;
export const isSafeInteger: typeof Number.isSafeInteger = IS_SAFE_INTEGER;
/** Number.isFinite (no coercion; named so as not to shadow the global isFinite). */
export const isFiniteNumber: typeof Number.isFinite = IS_FINITE;
/** parseInt(s, radix) with the radix mandatory. */
export function parseIntRadix(s: string, radix: number): number {
  return PARSE_INT(s, radix);
}
export const floor: typeof Math.floor = FLOOR;
export const ceil: typeof Math.ceil = CEIL;
export const min: typeof Math.min = MIN;
export const max: typeof Math.max = MAX;

// --- JSON
/** JSON.parse(text) without a reviver; throws SyntaxError like the built-in. */
export function jsonParse(text: string): unknown {
  return JSON_PARSE(text);
}
/** JSON.stringify(value) without a replacer or indentation; undefined where the built-in answers undefined. */
export function jsonStringify(value: unknown): string | undefined {
  return JSON_STRINGIFY(value) as string | undefined;
}

// --- Strings, percent-encoding, UTF-8
export const fromCharCode: typeof String.fromCharCode = FROM_CHAR_CODE;
/** String.prototype.isWellFormed applied to `s` (no lone surrogates). */
export function isWellFormed(s: string): boolean {
  return APPLY(IS_WELL_FORMED, s, []);
}
/** decodeURIComponent; throws URIError like the built-in. */
export const percentDecode: typeof decodeURIComponent = DECODE_URI_COMPONENT;
/** decodeURIComponent, or null where the built-in throws (a malformed escape or an invalid UTF-8 sequence). */
export function percentDecodeOrNull(s: string): string | null {
  try {
    return DECODE_URI_COMPONENT(s);
  } catch {
    return null;
  }
}
/** encodeURIComponent; throws URIError on a lone surrogate like the built-in. */
export const percentEncode: typeof encodeURIComponent = ENCODE_URI_COMPONENT;

/** Options for utf8Decode: both are mandatory so no call site relies on a default. */
export interface Utf8DecodeOptions {
  /** true: an invalid sequence throws TypeError; false: it becomes U+FFFD. */
  readonly fatal: boolean;
  /** true: a leading byte-order mark is kept as U+FEFF; false: it is stripped. */
  readonly ignoreBOM: boolean;
}
/** `new TextDecoder('utf-8', options).decode(bytes)`, with the captured constructor and method (a fresh decoder per
 *  call, so no state is shared between calls). */
export function utf8Decode(bytes: ArrayBuffer | ArrayBufferView, options: Utf8DecodeOptions): string {
  const decoder = new TEXT_DECODER('utf-8', { fatal: options.fatal === true, ignoreBOM: options.ignoreBOM === true });
  return APPLY(DECODE, decoder, [bytes]);
}
/** One stateless encoder (TextEncoder holds no state between calls). */
const ENCODER = new TEXT_ENCODER();
/** `new TextEncoder().encode(s)` (lone surrogates become U+FFFD). */
export function utf8Encode(s: string): Uint8Array {
  return APPLY(ENCODE, ENCODER, [s]);
}
/** The UTF-8 byte length of `s` (as utf8Encode(s).byteLength). */
export function utf8ByteLength(s: string): number {
  return APPLY(BYTE_LENGTH_OF, utf8Encode(s), []) as number;
}

// --- Regular expressions
/** RegExp.prototype.exec applied to `re` (reads and, for a global or sticky regex, writes `lastIndex`, as exec does). */
export function regExpExec(re: RegExp, s: string): RegExpExecArray | null {
  return APPLY(REGEXP_EXEC, re, [s]);
}
/** `re.test(s)` computed with the captured exec (the built-in test calls the live `exec`). */
export function regExpTest(re: RegExp, s: string): boolean {
  return APPLY(REGEXP_EXEC, re, [s]) !== null;
}

// --- URL
/** `new URL(input, base)` with the captured constructor, or null where it throws. */
export function parseUrl(input: string, base?: string): URL | null {
  try {
    return base === undefined ? new URL_(input) : new URL_(input, base);
  } catch {
    return null;
  }
}

// --- Collections (constructed empty: the iterable forms would call the live `add`/`set` and iterators)
export function newMap<K, V>(): Map<K, V> {
  return new MAP<K, V>();
}
export function mapGet<K, V>(m: Map<K, V>, key: K): V | undefined {
  return APPLY(MAP_GET, m, [key]) as V | undefined;
}
export function mapSet<K, V>(m: Map<K, V>, key: K, value: V): Map<K, V> {
  APPLY(MAP_SET, m, [key, value]);
  return m;
}
export function mapHas<K>(m: Map<K, unknown>, key: K): boolean {
  return APPLY(MAP_HAS, m, [key]);
}
export function newSet<T>(): Set<T> {
  return new SET<T>();
}
export function setHas<T>(s: ReadonlySet<T>, value: T): boolean {
  return APPLY(SET_HAS, s, [value]);
}
export function setAdd<T>(s: Set<T>, value: T): Set<T> {
  APPLY(SET_ADD, s, [value]);
  return s;
}
export function newWeakMap<K extends WeakKey, V>(): WeakMap<K, V> {
  return new WEAK_MAP<K, V>();
}
export function weakMapGet<K extends WeakKey, V>(m: WeakMap<K, V>, key: K): V | undefined {
  return APPLY(WEAK_MAP_GET, m, [key]) as V | undefined;
}
export function weakMapSet<K extends WeakKey, V>(m: WeakMap<K, V>, key: K, value: V): WeakMap<K, V> {
  APPLY(WEAK_MAP_SET, m, [key, value]);
  return m;
}
export function weakMapHas<K extends WeakKey>(m: WeakMap<K, unknown>, key: K): boolean {
  return APPLY(WEAK_MAP_HAS, m, [key]);
}
export function newWeakSet<T extends WeakKey>(): WeakSet<T> {
  return new WEAK_SET<T>();
}
export function weakSetHas<T extends WeakKey>(s: WeakSet<T>, value: T): boolean {
  return APPLY(WEAK_SET_HAS, s, [value]);
}
export function weakSetAdd<T extends WeakKey>(s: WeakSet<T>, value: T): WeakSet<T> {
  APPLY(WEAK_SET_ADD, s, [value]);
  return s;
}

// --- Bytes (review finding B-F2: a connector-supplied object is examined only through internal slots)
/** ArrayBuffer.isView. */
export const isView: typeof ArrayBuffer.isView = IS_VIEW;
/** The realm's Uint8Array.prototype. */
export const uint8ArrayPrototype: object = UINT8_ARRAY_PROTOTYPE;
/** A fresh zero-filled Uint8Array of `length` bytes (throws RangeError like the constructor). */
export function newBytes(length: number): Uint8Array {
  return new UINT8_ARRAY(length);
}
/** True only for a genuine Uint8Array: a real typed-array view (a Proxy is not one) whose internal tag is Uint8Array and
 *  whose prototype is exactly the realm's Uint8Array.prototype. Runs no code of `v`. */
export function isGenuineUint8Array(v: unknown): v is Uint8Array {
  if (typeof v !== 'object' || v === null || !IS_VIEW(v)) return false;
  return APPLY(TAG_OF, v, []) === 'Uint8Array' && GET_PROTOTYPE_OF(v) === UINT8_ARRAY_PROTOTYPE;
}
/** The internal byte length of a genuine Uint8Array (0 when its buffer is detached), else null. Runs no code of `v`. */
export function genuineByteLength(v: unknown): number | null {
  if (!isGenuineUint8Array(v)) return null;
  const n = APPLY(BYTE_LENGTH_OF, v, []);
  return typeof n === 'number' ? n : null;
}
/** A private copy of a genuine Uint8Array's own window (a fresh, fixed-length, unshared buffer), or null when `v` is not
 *  genuine or cannot be copied (a detached or out-of-bounds view). Reads internal slots only. */
export function copyGenuineBytes(v: unknown): Uint8Array | null {
  if (!isGenuineUint8Array(v)) return null;
  try {
    return new UINT8_ARRAY(v);
  } catch {
    return null;
  }
}
/** %TypedArray%.prototype[Symbol.toStringTag] read from internal slots: 'Uint8Array', … for a typed array, else
 *  undefined (never throws). */
export function typedArrayTag(v: unknown): string | undefined {
  return APPLY(TAG_OF, v, []) as string | undefined;
}
/** %TypedArray%.prototype.byteLength read from internal slots (throws TypeError if `v` is not a typed array). */
export function typedArrayByteLength(v: ArrayBufferView): number {
  return APPLY(BYTE_LENGTH_OF, v, []) as number;
}
