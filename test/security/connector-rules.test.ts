// Connector static rules (GATEWAY-SECURITY SEC-75; GATEWAY-DESIGN §6.8, §6.9; P4b workstream WF). The rules were written
// and self-checked before any connector existed; since P4c the real manifests under src/connectors/ are scanned by them
// (see "the connector rules hold for the real tree" and "the real manifests" below). Connectors share the worker's isolate, so the constraints are enforced by
// reading the source: every rule below runs on lexed code (./scan-lib), comments never match, and string-literal
// contents count only where a rule says so.
//
// Rules for every file under src/connectors/ (rule names start with the letter of this list):
//  - C0 placement: a file lives in src/connectors/<id>/ and <id> is a registered connector directory (the table below
//    pins it, so adding a connector is a visible diff here);
//  - C1 imports: only src/gateway/contract (`import type` only), src/gateway/kit, src/core/errors (`import type` only
//    since D4c-mail-1: its message table is only shallowly frozen, so a connector takes BridgeError from the kit, which
//    re-exports it), the connector's own
//    category dto (`import type` only), CONNECTOR-SAFE protocol modules (see below), files in its own directory, `zod`,
//    and the directory of the base connector CONNECTOR_BASES lists for it; never another connector, src/protocols/smtp,
//    `cloudflare:*`, `node:*`, another package, or any other module of src/. The specifier is resolved, so a deep
//    relative path, an aliased import, an index file, an extension suffix or `export … from` cannot hide a target;
//  - C2 banned identifiers: `fetch connect XMLHttpRequest WebSocket env process globalThis self caches navigator
//    scheduler WebAssembly Function eval Reflect Proxy importScripts` (and `global`, which nodejs_compat aliases to
//    globalThis), and since the D4c-mail-1 fix pass `crypto` (the platform's crypto object, which the core's sign-in and
//    token code relies on; a connector has no use for it), as a free identifier or as a quoted key (`x['fetch']`);
//  - C3 no computed `import(…)` or `require(…)`;
//  - C4 no prototype or constructor traversal: `__proto__`, `.prototype`, `.constructor`, `Object.getPrototypeOf`,
//    `Object.setPrototypeOf`, `Object.defineProperty/ies`, `Object.getOwnPropertyDescriptor(s)` (also as quoted keys);
//  - C5 no bracket access with a non-literal key (stricter than SEC-75's wording: a scanner cannot tell which values a
//    handle returned, so every computed access is refused; use `.at(i)`, iteration or `Object.entries`);
//  - C6 no `__`-prefixed export (the test-hook naming of source-scan.test.ts);
//  - C7 no `console`;
//  - C8 the module-scope rule (no random, crypto, timer or clock call evaluated at module load).
//  - C9 (added after the two independent reviews) no unicode-escaped identifier: a `\u` (four-digit or braced) that is left
//    in lexed code is an identifier escape (`fetch` IS `fetch` and typechecks), since strings, templates, regex
//    literals and comments are blanked; and no spelling that makes the lexer read a division as a regex literal (a
//    postfix `++`/`--`, a non-null `!`, a keyword-named property or a variable `of` before a `/`), which would blank
//    real code up to the next slash and hide it from every rule.
// Also added then: C1 import TARGETS (connectorImportTargets: every relative specifier names an existing .ts file in the
// scanned set) and FILE KINDS (connectorFilePathProblems: nothing but plain .ts files in plain directories under
// src/connectors/, found by a glob that also lists dotfiles); C4 bans the bare words `constructor` / `prototype` except a
// class `constructor(` declaration, and quoted or escaped keys in object patterns and literals; C5 also refuses a
// non-literal computed key inside a destructuring pattern (`const { [k]: v } = handle`).
// Separately, `cloudflare:*` imports are banned in src/connectors/, src/gateway/ and src/categories/ (CF rule).
//
// Added in D4c-mail-1 "realm" (plan §2.9 item 1), because connector modules share one JavaScript realm with the
// core and C0–C9 do not stop a plain WRITE to something shared (connectorRealmRules in ./scan-lib; connectorRulesAll is
// C0–C13; the full statement of what each sees and cannot see is at the checkers):
//  - C10 writes: no assignment (plain, compound, logical), `++`/`--`, `delete`, destructuring or `for (x of …)` target
//    that is an undeclared identifier (a global) or an import binding, and no member write whose object is not FRESH
//    (made in this file: a literal, `new` of a plain container or a class of the file, a call of a fresh-returning
//    function of the file, …): a global, an import, a parameter or `catch` value, a loop variable, a destructured name,
//    or a local alias of any of these (chains of any length, re-assignments included), or `this` outside a class; and
//    (container tracking, added in the fix pass) no write THROUGH a member of a local container that holds or may hold a
//    shared value (`const box = { c: crypto }; box.c.getRandomValues = …`): writing INTO such a container stays allowed;
//  - C11 mutating calls and accessors: no `freeze` / `seal` / `preventExtensions` / `assign` whose first argument is not
//    fresh; no MUTATING_METHODS call (`push` … `compile`, the date setters) on an object that is not fresh (the
//    contract's `h.cache.delete(key)` and zod's `z.set(schema)` are the two exemptions); no `.call` / `.apply` / `.bind`
//    with a this-value that is not fresh; no `get` / `set` accessor syntax and no `accessor` field anywhere;
//  - C12 untrusted text (SEC-111): no `untrusted` or `UntrustedText` in code, no string 'untrusted', no import (type-only
//    included) of src/core/content or src/gateway/category-kit;
//  - C13 global configuration: no zod global configuration (`.config` reached from the zod import, `globalConfig`,
//    `globalRegistry`, `setErrorMap`) and no error-stack hook (`prepareStackTrace`, `stackTraceLimit`,
//    `captureStackTrace`), as names or as strings.
// They are a lint against careless and good-faith mistakes and obvious abuse, not a sandbox (GATEWAY-DESIGN §6.9).
//
// CONNECTOR-SAFE PROTOCOLS. "Connectors may import protocols" is too loose: src/protocols/ical/ical-map.ts value-imports
// the outbound gate and the config module. A protocol module is connector-safe when its TRANSITIVE VALUE-import closure
// (type-only imports are erased and do not count) stays inside BASE_CORE, the non-excluded modules of src/protocols/
// (the SMTP client and anything session-related are excluded) and BASE_PACKAGES. The membership is computed from the
// real tree and pinned below as a sorted list, so any change shows up as a diff.
import { describe, expect, it } from 'vitest';
import {
  BANNED_IDENTIFIERS, BASE_CORE, BASE_PACKAGES, CLOUDFLARE_BAN_DIRS, cloudflareBan, CONNECTOR_BASES, CONNECTOR_CATEGORY, CONNECTOR_DIR, connectorFilePathProblems,
  connectorImportTargets, connectorRules, connectorSafeProtocols, deferredRanges, escapesRoot, importsOf, matchingBracket, moduleRefsOf, moduleScopeViolations, MODULE_SCOPE_CALLS,
  protocolClosureReasons, resolveSpec, runRule, SAFE_PROTOCOLS, SRC_FILES, stripSource, valueImportClosure,
} from './scan-lib';
import { CONNECTOR_DECLS } from '../../src/gateway/registry';

// The checkers, the pinned tables (CONNECTOR_CATEGORY, CONNECTOR_BASES, BASE_CORE, BASE_PACKAGES, BANNED_IDENTIFIERS,
// CLOUDFLARE_BAN_DIRS) and the closure computation live in ./scan-lib (moved there unchanged in P4c, W6a, so that other tests
// import them without importing this test file); this file holds their precision self-checks and the pinned safe list.
const FILES: ReadonlyMap<string, string> = SRC_FILES;

// ---------------------------------------------------------------------------------------------
// Self-check bookkeeping

const tally: Record<string, { flagged: number; clean: number }> = {};
const count = (rule: string, kind: 'flagged' | 'clean'): void => { (tally[rule] ??= { flagged: 0, clean: 0 })[kind]++; };

const CONN = 'src/connectors/icloud-mail/index.ts';
type Flag = readonly [src: string, expected: string, file?: string];
type Clean = string | readonly [src: string, file: string];

const labels = (file: string, src: string, safe?: ReadonlySet<string>): string[] => connectorRules(file, src, safe).map((x) => x.rule);

function expectFlagged(rule: string, cases: readonly Flag[], safe?: ReadonlySet<string>): void {
  for (const [src, expected, file = CONN] of cases) {
    count(rule, 'flagged');
    expect(labels(file, src, safe).some((l) => l.includes(expected)), `${file}: ${src}\n  expected "${expected}" in ${JSON.stringify(labels(file, src, safe))}`).toBe(true);
  }
}

/** A clean case must pass EVERY rule, not only the one under test. */
function expectClean(rule: string, cases: readonly Clean[], safe?: ReadonlySet<string>): void {
  for (const c of cases) {
    const [src, file] = typeof c === 'string' ? [c, CONN] : c;
    count(rule, 'clean');
    expect(labels(file, src, safe), `${file}: ${src}`).toEqual([]);
  }
}

/** The specifier from src/connectors/icloud-mail/index.ts to a module under src/. */
function relative(module: string): string {
  return `../../${module.replace(/^src\//, '')}`;
}

// ---------------------------------------------------------------------------------------------
// The pinned connector-safe protocol set

/** Pinned: the connector-safe protocol modules, sorted. A change here is a change to what connectors may build on. */
const PINNED_SAFE_PROTOCOLS = [
  // D4c-calendar: + dav/caldav and dav/connector-io, the CalDAV connectors' helper modules (value imports: core/errors,
  // core/etag and the other dav modules only; module scope: string constants, private helpers, one private regular
  // expression and one private namespace-prefix table, nothing written after load).
  // D4c-contacts: + dav/carddav, the CardDAV connectors' pure request-body and listing-filter helpers (value imports: the
  // other dav modules only; module scope: constants).
  'src/protocols/dav/caldav', 'src/protocols/dav/carddav', 'src/protocols/dav/client', 'src/protocols/dav/connector-io',
  'src/protocols/dav/href', 'src/protocols/dav/multistatus', 'src/protocols/dav/xml', // D6c: src/protocols/dav/discovery is deleted (connector-io replaced it)
  'src/protocols/ical/rrule-safety',
  'src/protocols/imap/client', 'src/protocols/imap/commands', 'src/protocols/imap/folders', 'src/protocols/imap/local-id', 'src/protocols/imap/parser',
  'src/protocols/imap/utf7',
  // The linked connectors' helper modules: gmail value-imports ./common and core/crypto (b64urlDecode), graph value-imports
  // core/crypto (b64urlEncode); core/crypto is BASE_CORE (pure codecs here; the platform crypto object stays banned in
  // connector files by C2). Module scope: frozen constants, private regular expressions and a private Set, no state.
  'src/protocols/mailrest/common', 'src/protocols/mailrest/gmail', 'src/protocols/mailrest/graph',
  'src/protocols/mime/compose', 'src/protocols/mime/headers', 'src/protocols/mime/parse',
  'src/protocols/vcard/vcard', 'src/protocols/vcard/vcard-map',
];

/** Pinned: every protocol module that is NOT connector-safe, with its reasons (value-import chains out of the base). */
const PINNED_UNSAFE_PROTOCOLS: Record<string, string[]> = {
  'src/protocols/ical/ical-map': [
    'value import chain src/protocols/ical/ical-map.ts -> src/core/config.ts',
    'value import chain src/protocols/ical/ical-map.ts -> src/core/gate.ts',
  ],
  'src/protocols/ical/recurrence': ['value import chain src/protocols/ical/recurrence.ts -> src/core/config.ts'],
  'src/protocols/ical/vtimezone': ['value import chain src/protocols/ical/vtimezone.ts -> src/core/config.ts'],
  'src/protocols/smtp/client': ['is the SMTP client or a session module'],
};

describe('CONNECTOR_SAFE_PROTOCOLS (computed from the real tree and pinned)', () => {
  it('the safe set is exactly the pinned sorted list', () => {
    expect(connectorSafeProtocols(FILES)).toEqual(PINNED_SAFE_PROTOCOLS);
    expect([...PINNED_SAFE_PROTOCOLS]).toEqual([...PINNED_SAFE_PROTOCOLS].sort());
  });

  it('every other protocol module is excluded for the pinned reasons', () => {
    const unsafe: Record<string, string[]> = {};
    for (const [m, r] of protocolClosureReasons(FILES)) if (r !== null) unsafe[m] = r;
    expect(unsafe).toEqual(PINNED_UNSAFE_PROTOCOLS);
    // The two sets partition src/protocols/.
    const all = [...FILES.keys()].filter((f) => f.startsWith('src/protocols/')).map((f) => f.replace(/\.ts$/, '')).sort();
    expect([...PINNED_SAFE_PROTOCOLS, ...Object.keys(PINNED_UNSAFE_PROTOCOLS)].sort()).toEqual(all);
  });

  it('src/protocols/ical/ical-map.ts is NOT safe: it value-imports the outbound gate and the config module', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/ical/ical-map')).toBe(false);
    const refs = moduleRefsOf(stripSource(FILES.get('src/protocols/ical/ical-map.ts')!)).filter((r) => !r.typeOnly).map((r) => resolveSpec('src/protocols/ical/ical-map.ts', r.spec!));
    expect(refs).toEqual(expect.arrayContaining(['src/core/gate', 'src/core/config']));
    // Its type-only imports (core/ids, core/services) are erased and are not the reason.
    expect(refs).not.toContain('src/core/ids');
    expect(refs).not.toContain('src/core/services');
  });

  it('src/protocols/ical/recurrence.ts and vtimezone.ts are NOT safe either: each value-imports core/config for isValidTimeZone', () => {
    for (const m of ['src/protocols/ical/recurrence', 'src/protocols/ical/vtimezone']) {
      expect(SAFE_PROTOCOLS.has(m), m).toBe(false);
      expect(moduleRefsOf(stripSource(FILES.get(`${m}.ts`)!)).some((r) => !r.typeOnly && r.spec === '../../core/config'), m).toBe(true);
    }
  });

  it('src/protocols/smtp/client.ts is NOT safe: sending is core-only (SEC-75, SEC-85), connectors never see an SMTP client', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/smtp/client')).toBe(false);
    expect(protocolClosureReasons(FILES).get('src/protocols/smtp/client')).toEqual(['is the SMTP client or a session module']);
  });

  it('S5a: core/provider-endpoints is in the base only as long as it stays pure: one value import (core/crypto), no env, network, state or secret', () => {
    const F = 'src/core/provider-endpoints.ts';
    const s = stripSource(FILES.get(F)!);
    const problems = (src: string): string[] => {
      const t = stripSource(src);
      const imports = moduleRefsOf(t).filter((r) => !r.typeOnly).map((r) => (r.spec === null ? null : resolveSpec(F, r.spec)));
      const named = [...t.code.matchAll(/(?<![\w$])(env|Env|fetch|connect|getState|stateCall|globalThis|loginPassword|accountLogin|accountBasic|accountFingerprint|appClientSecret|webToolKey|secretGet|secretFingerprint|secretPresent|sealAccountPassword)(?![\w$])/g)];
      return [...imports.filter((i) => i !== 'src/core/crypto').map((i) => `imports ${i}`), ...named.map((m) => `names ${m[1]}`)];
    };
    expect(problems(FILES.get(F)!)).toEqual([]);
    expect(moduleRefsOf(s).map((r) => r.spec)).toEqual(['./crypto']);
    // The pin has teeth.
    for (const extra of ["import { x } from './secrets';", "import './env';", 'const a = env.APPLE_APP_PASSWORD;', 'void fetch(u);', 'void connect(a);',
      'void accountLogin(e, o);', "const m = await import('./state');"]) {
      expect(problems(`${FILES.get(F)!}\n${extra}\n`), extra).not.toEqual([]);
    }
  });

  it('the base is real: every BASE_CORE module exists, imports only base modules and base packages, and reaches no excluded module', () => {
    for (const f of BASE_CORE) {
      expect(FILES.has(f), f).toBe(true);
      const c = valueImportClosure(FILES, f);
      expect([...c.modules.keys()].filter((m) => !BASE_CORE.has(m)), f).toEqual([]);
      expect([...c.packages.keys()].filter((p) => !BASE_PACKAGES.has(p)), f).toEqual([]);
      expect([...c.unresolved.keys()], f).toEqual([]);
    }
    // html-to-text is in the base only because core/content imports it; pin that this is still why.
    expect(valueImportClosure(FILES, 'src/core/content.ts').packages.has('html-to-text')).toBe(true);
    for (const p of BASE_PACKAGES) expect([...FILES.values()].some((s) => importsOf(stripSource(s).noComments).some((r) => r.spec === p)), p).toBe(true);
  });

  it('the closure computation has teeth: it follows chains, counts inline `type` and re-exports, and ignores type-only imports (synthetic trees)', () => {
    const tree = (extra: Record<string, string>): Map<string, string> => new Map([
      ...Object.entries({
        'src/core/errors.ts': 'export class BridgeError {}', 'src/core/limits.ts': 'export const LIMITS = {};', 'src/core/config.ts': 'export const c = 1;',
        'src/core/gate.ts': "import { c } from './config';\nexport const g = c;", 'src/core/transport.ts': "import { BridgeError } from './errors';\nexport const t = BridgeError;",
        'src/protocols/imap/base.ts': "import { BridgeError } from '../../core/errors';\nexport const b = BridgeError;",
        'src/protocols/smtp/client.ts': 'export const s = 1;', 'src/protocols/imap/session.ts': 'export const ses = 1;',
      }),
      ...Object.entries(extra),
    ]);
    const safe = (extra: Record<string, string>): string[] => connectorSafeProtocols(tree(extra));
    const unsafeNames = (extra: Record<string, string>): string[] => [...protocolClosureReasons(tree(extra))].filter(([, r]) => r !== null).map(([m]) => m);
    // Not safe:
    for (const [what, src] of [
      ['a value import of core/gate', "import { g } from '../../core/gate';\nexport const x = g;"],
      ['a value import of core/config', "import { c } from '../../core/config';\nexport const x = c;"],
      ['an inline `type` modifier (the module is still loaded)', "import { c, type C } from '../../core/config';\nexport const x = c;"],
      ['an inline `type`-only specifier list', "import { type C } from '../../core/config';\nexport type X = C;"],
      ['`export … from`', "export { c } from '../../core/config';"],
      ['`export *`', "export * from '../../core/gate';"],
      ['a side-effect import', "import '../../core/gate';"],
      ['a literal dynamic import', "export const load = () => import('../../core/gate');"],
      ['require()', "const g = require('../../core/gate');"],
      ['a computed dynamic import', 'export const load = (n: string) => import(n);'],
      ['an unresolvable relative import', "import { z } from './nowhere';\nexport const x = z;"],
      ['an unknown package', "import { a } from 'lodash';\nexport const x = a;"],
      ['a node: module', "import net from 'node:net';\nexport const x = net;"],
      ['cloudflare:sockets', "import { connect } from 'cloudflare:sockets';\nexport const x = connect;"],
      ['the SMTP client', "import { s } from '../smtp/client';\nexport const x = s;"],
      ['a session module', "import { ses } from './session';\nexport const x = ses;"],
      ['a compact import', "import{g}from'../../core/gate';export const x=g;"],
    ] as const) {
      expect(unsafeNames({ 'src/protocols/imap/probe.ts': src }), what).toContain('src/protocols/imap/probe');
      count('closure', 'flagged');
    }
    // Transitive: probe -> mid -> core/gate; and a cycle in front of it.
    expect(unsafeNames({ 'src/protocols/imap/mid.ts': "import { g } from '../../core/gate';\nexport const m = g;", 'src/protocols/imap/probe.ts': "import { m } from './mid';\nexport const x = m;" }))
      .toEqual(expect.arrayContaining(['src/protocols/imap/mid', 'src/protocols/imap/probe']));
    expect(unsafeNames({
      'src/protocols/imap/a.ts': "import { b } from './b';\nexport const a = b;", 'src/protocols/imap/b.ts': "import { a } from './a';\nimport { g } from '../../core/gate';\nexport const b = [a, g];",
    })).toEqual(expect.arrayContaining(['src/protocols/imap/a', 'src/protocols/imap/b']));
    // Importing the SMTP client or a session module taints the importer transitively; so does a base module that leaves the base.
    expect(unsafeNames({ 'src/protocols/imap/mid.ts': "import { s } from '../smtp/client';\nexport const m = s;", 'src/protocols/imap/probe.ts': "import { m } from './mid';\nexport const x = m;" })).toContain('src/protocols/imap/probe');
    expect(unsafeNames({ 'src/core/transport.ts': "import { g } from './gate';\nexport const t = g;", 'src/protocols/imap/probe.ts': "import { t } from '../../core/transport';\nexport const x = t;" })).toContain('src/protocols/imap/probe');
    count('closure', 'flagged');
    count('closure', 'flagged');
    count('closure', 'flagged');
    count('closure', 'flagged');
    // Safe:
    for (const [what, src] of [
      ['a type-only import of the gate', "import type { g } from '../../core/gate';\nexport type X = typeof g;"],
      ['a type-only import of config, state and egress', "import type { Config } from '../../core/config';\nimport type { Egress } from '../../core/egress';\nexport type X = [Config, Egress];"],
      ['`export type … from`', "export type { c } from '../../core/config';"],
      ['`export type *`', "export type * from '../../core/gate';"],
      ['base core and a sibling', "import { BridgeError } from '../../core/errors';\nimport { LIMITS } from '../../core/limits';\nimport { b } from './base';\nexport const x = [BridgeError, LIMITS, b];"],
      ['the transport (which imports errors)', "import { t } from '../../core/transport';\nexport const x = t;"],
      ['an import named only in a comment or a string', "// import { g } from '../../core/gate';\nexport const s = \"import { g } from '../../core/gate'\";"],
      ['a sibling that is itself safe', "import { b } from './base';\nexport const x = b;"],
    ] as const) {
      expect(safe({ 'src/protocols/imap/probe.ts': src }), what).toContain('src/protocols/imap/probe');
      count('closure', 'clean');
    }
    expect(safe({})).toEqual(['src/protocols/imap/base']);
    count('closure', 'clean');
  });

  it('moduleRefsOf sees what importsOf sees across the real tree (specifier and type-only flag)', () => {
    let total = 0;
    for (const [file, src] of FILES) {
      const s = stripSource(src);
      // importsOf reads literal specifiers only; moduleRefsOf also reports a computed import(x) (spec null), which is the point.
      const mine = moduleRefsOf(s).filter((r) => r.spec !== null).map((r) => `${r.spec}|${r.typeOnly}`).sort();
      const theirs = importsOf(s.noComments).map((r) => `${r.spec}|${r.typeOnly}`).sort();
      total += theirs.length;
      expect(mine, file).toEqual(theirs);
    }
    expect(total).toBeGreaterThan(300);
  });
});

// ---------------------------------------------------------------------------------------------
// The scanner's own reading of module references

describe('moduleRefsOf (the import reader the rules stand on)', () => {
  const refs = (src: string): string[] => moduleRefsOf(stripSource(src)).map((r) => `${r.form}:${r.spec}:${r.typeOnly ? 'type' : 'value'}`);

  it('reads every spelling, compact ones included', () => {
    expect(refs("import { a } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type { A } from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import { type A } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type A from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import type * as A from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import type, { a } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import{a}from'../a'")).toEqual(['import:../a:value']);
    expect(refs("import*as a from'../a'")).toEqual(['import:../a:value']);
    expect(refs("import type{A}from'../a'")).toEqual(['import:../a:type']);
    expect(refs('export{a}from"../a"')).toEqual(['export-from:../a:value']);
    expect(refs("export*from'../a'")).toEqual(['export-from:../a:value']);
    expect(refs("export * as ns from '../a';")).toEqual(['export-from:../a:value']);
    expect(refs("export type { A } from '../a';")).toEqual(['export-from:../a:type']);
    expect(refs("export type * from '../a';")).toEqual(['export-from:../a:type']);
    expect(refs("import '../a';")).toEqual(['side-effect:../a:value']);
    expect(refs("import {\n  a,\n  b as c,\n} from '../a';")).toEqual(['import:../a:value']);
    expect(refs("const m = await import('../a');")).toEqual(['dynamic:../a:value']);
    expect(refs('const m = await import(`../a`);')).toEqual(['dynamic:../a:value']);
    expect(refs("const m = require('../a');")).toEqual(['require:../a:value']);
    expect(refs('const m = await import(name);')).toEqual(['dynamic:null:value']);
    expect(refs('const m = await import(`./${name}`);')).toEqual(['dynamic:null:value']);
    expect(refs("const m = await import('./a' + b);")).toEqual(['dynamic:null:value']);
    expect(refs('const m = require(name);')).toEqual(['require:null:value']);
  });

  it('ignores comments, string contents, member calls and look-alikes', () => {
    for (const src of [
      "// import { a } from '../a';", "/* export * from '../a' */", "const s = \"import { a } from '../a'\";", 'const s = `import("x")`;',
      "Array.from('abc');", "const o = { from: 'x' };", "x.import('y'); x.require('z');", 'const reimport = 1; reimport(a);', "const re = /from '..'/;", 'const important = 1;',
    ]) expect(refs(src), src).toEqual([]);
  });

  it('escapesRoot and resolveSpec agree on the paths the rules rely on', () => {
    expect(escapesRoot('src/a/b.ts', '../../x')).toBe(false);
    expect(escapesRoot('src/a/b.ts', '../../../x')).toBe(true);
    expect(escapesRoot('src/a/b.ts', './../../x')).toBe(false);
    expect(escapesRoot('src/a/b.ts', 'zod')).toBe(false);
    expect(resolveSpec('src/connectors/x/a.ts', '../../gateway/contract/../../core/secrets')).toBe('src/core/secrets');
  });
});

// ---------------------------------------------------------------------------------------------
// C0, C1, C3: placement, imports, computed imports

describe('C0 placement and C1 imports (precision)', () => {
  it('C0 flags a file outside a connector directory and an unregistered connector directory', () => {
    expectFlagged('C0', [
      ['export const x = 1;', 'C0 a connector file must live', 'src/connectors/index.ts'],
      ['export const x = 1;', 'C0 a connector file must live', 'src/connectors/loose.ts'],
      ['export const x = 1;', 'C0 evil-mail is not a registered connector directory', 'src/connectors/evil-mail/index.ts'],
      ['export const x = 1;', 'C0 shared is not a registered connector directory', 'src/connectors/shared/util.ts'],
    ]);
    expectClean('C0', [
      ['export const x = 1;', 'src/connectors/imap/index.ts'], ['export const x = 1;', 'src/connectors/_template/index.ts'],
      ['export const x = 1;', 'src/connectors/graph-calendar/deep/er/file.ts'], ['export const x = 1;', 'src/auth/not-a-connector.ts'],
    ]);
    // Files outside src/connectors/ are not subject to connector rules at all.
    expect(connectorRules('src/core/egress.ts', 'const r = fetch(u); console.log(process.env); eval(x);')).toEqual([]);
  });

  it('the registered tables are consistent: every base is a registered connector of the same category, none is its own base', () => {
    for (const [id, base] of CONNECTOR_BASES) {
      expect(CONNECTOR_CATEGORY.has(id), id).toBe(true);
      expect(CONNECTOR_CATEGORY.get(base), `${id} -> ${base}`).toBe(CONNECTOR_CATEGORY.get(id));
      expect(CONNECTOR_BASES.has(base), `${base} is a base itself`).toBe(false);
      expect(base).not.toBe(id);
    }
    expect([...CONNECTOR_BASES]).toEqual([['icloud-mail', 'imap'], ['icloud-calendar', 'caldav'], ['icloud-contacts', 'carddav']]);
  });

  it('C1 flags every import outside the allowlist, in every spelling', () => {
    expectFlagged('C1', [
      // core modules other than errors
      ["import { createEgress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { getConfig } from '../../core/config';", 'src/core/config is not on the connector allowlist'],
      ["import { sanitizeText } from '../../core/content';", 'src/core/content is not on the connector allowlist'],
      ["import { readSecret } from '../../core/secrets';", 'src/core/secrets is not on the connector allowlist'],
      ["import { decideSend } from '../../core/gate';", 'src/core/gate is not on the connector allowlist'],
      // the gateway: only contract (types) and kit
      ["import { withImapSession } from '../../gateway/sessions/imap';", 'src/gateway/sessions/imap is not on the connector allowlist'],
      ["import { icloudSessionAccount } from '../../gateway/accounts';", 'src/gateway/accounts is not on the connector allowlist'],
      ["import type { X } from '../../gateway/registry';", 'src/gateway/registry is not on the connector allowlist'],
      ["import type { X } from '../../gateway';", 'src/gateway is not on the connector allowlist'],
      ["import { x } from '../../gateway/kit/index';", 'src/gateway/kit/index is not on the connector allowlist'],
      ["import { x } from '../../gateway/category-kit';", 'src/gateway/category-kit is not on the connector allowlist'],
      ["import { x } from '../../gateway/kit?raw';", 'is not a plain module path'],
      ["import { x } from '../../gateway/kit.mjs';", 'is not a plain module path'],
      ["import { x } from '../../gateway/kit/';", 'is not a plain module path'],
      // contract and dto are types only (a type-only import used as a value, or an inline `type` that still loads the module)
      ["import { LOCAL_ID_RE } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import { type LocalId } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import { type LocalId, type Json } from '../../gateway/contract.ts';", 'gateway/contract must be `import type`'],
      ["import * as contract from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["export { LocalId } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["export * from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["const c = await import('../../gateway/contract');", 'gateway/contract must be `import type`'],
      ["import { MailMessageZ } from '../../categories/mail/dto';", 'categories/mail/dto must be `import type`'],
      ["import { type MailDto } from '../../categories/mail/dto';", 'categories/mail/dto must be `import type`'],
      // another category's dto, and category modules
      ["import type { EventDto } from '../../categories/calendar/dto';", 'src/categories/calendar/dto is not on the connector allowlist'],
      ["import type { X } from '../../categories/mail/module';", 'src/categories/mail/module is not on the connector allowlist'],
      ["import type { X } from '../../categories/mail/dto/index';", 'src/categories/mail/dto/index is not on the connector allowlist'],
      ["import type { X } from '../../categories/tasks/dto';", 'src/categories/tasks/dto is not on the connector allowlist', 'src/connectors/_template/index.ts'],
      // everything else under src/
      ["import { x } from '../../auth/front';", 'src/auth/front is not on the connector allowlist'],
      ["import { x } from '../../state/bridge-state';", 'src/state/bridge-state is not on the connector allowlist'],
      ["import { x } from '../../mail/service';", 'src/mail/service is not on the connector allowlist'],
      ["import { x } from '../../linked/access';", 'src/linked/access is not on the connector allowlist'],
      ["import { x } from '../../config/load';", 'src/config/load is not on the connector allowlist'],
      ["import { x } from '../../app';", 'src/app is not on the connector allowlist'],
      // packages, node:, cloudflare:
      ["import _ from 'lodash';", 'import of lodash is not allowed'],
      ["import { z } from 'zod/v4';", 'import of zod/v4 is not allowed'],
      ["import { McpServer } from '@modelcontextprotocol/server';", 'import of @modelcontextprotocol/server is not allowed'],
      ["import PostalMime from 'postal-mime';", 'import of postal-mime is not allowed'],
      ["import ICAL from 'ical.js';", 'import of ical.js is not allowed'],
      ["import { connect } from 'cloudflare:sockets';", 'import of cloudflare:sockets is not allowed'],
      ["import type { Env } from 'cloudflare:workers';", 'import of cloudflare:workers is not allowed'],
      ["import net from 'node:net';", 'import of node:net is not allowed'],
      ["import 'node:fs';", 'import of node:fs is not allowed'],
      ["const x = require('node:crypto');", 'import of node:crypto is not allowed'],
      ["import { x } from '/src/core/egress';", 'import of /src/core/egress is not allowed'],
      ["import { x } from '@/core/egress';", 'import of @/core/egress is not allowed'],
      // protocols: smtp, sessions, unsafe, outside the six directories, directory index
      ["import { SmtpClient } from '../../protocols/smtp/client';", 'import of the SMTP client (src/protocols/smtp/client)'],
      ["import type { SmtpClient } from '../../protocols/smtp/client';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/smtp/anything';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/imap/session';", 'import of the session module src/protocols/imap/session'],
      ["import { x } from '../../protocols/dav/dav-session';", 'import of the session module'],
      ["import { x } from '../../protocols/ical/ical-map';", 'src/protocols/ical/ical-map is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import type { X } from '../../protocols/ical/ical-map';", 'src/protocols/ical/ical-map is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/ical/recurrence';", 'src/protocols/ical/recurrence is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/imap';", 'src/protocols/imap is outside the allowed protocol directories'],
      ["import { x } from '../../protocols/imap/nope';", 'src/protocols/imap/nope is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/other/thing';", 'outside the allowed protocol directories'],
      // another connector (the base only for its own connector)
      ["import { x } from '../graph-mail/index';", 'another connector (src/connectors/graph-mail/index)'],
      ["import { x } from '../imap/index';", 'another connector (src/connectors/imap/index)', 'src/connectors/graph-mail/index.ts'],
      ["import { x } from '../caldav/index';", 'another connector (src/connectors/caldav/index)'],
      ["import { x } from '../imap/index';", 'another connector', 'src/connectors/icloud-calendar/index.ts'],
      ["import { x } from '../icloud-mail/helper';", 'another connector', 'src/connectors/imap/index.ts'],
      ["import { x } from '..';", 'another connector (src/connectors)'],
      ["import { x } from '../';", 'another connector (src/connectors)'],
      ["import { x } from '../../connectors/graph-mail/x';", 'another connector'],
      ["export * from '../graph-mail/x';", 'another connector'],
      // evasions: aliasing, namespace and default imports, compact spelling, re-export, dynamic, require, multi-line
      ["import { createEgress as ce } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import * as egress from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import egress from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import{createEgress}from'../../core/egress'", 'src/core/egress is not on the connector allowlist'],
      ['import*as e from"../../core/egress"', 'src/core/egress is not on the connector allowlist'],
      ["import type{Egress}from'../../core/egress'", 'src/core/egress is not on the connector allowlist'],
      ["export { createEgress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export * from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export * as e from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export type { Egress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["const e = await import('../../core/egress');", 'src/core/egress is not on the connector allowlist'],
      ['const e = await import(`../../core/egress`);', 'src/core/egress is not on the connector allowlist'],
      ["const e = require('../../core/egress');", 'src/core/egress is not on the connector allowlist'],
      ["import {\n  a,\n  b as c,\n} from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { ok } from '../../gateway/kit';\nimport { bad } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["const t: typeof import('../../core/egress') = x;", 'src/core/egress is not on the connector allowlist'],
      // deep relative paths that resolve into a forbidden directory, or out of the repository
      ["import { x } from '../../../src/core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from './../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../gateway/contract/../../core/secrets';", 'src/core/secrets is not on the connector allowlist'],
      ["import { x } from '../imap/../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from './../../../src/gateway/accounts';", 'src/gateway/accounts is not on the connector allowlist'],
      ["import { x } from '../../../../src/gateway/kit';", 'climbs out of the repository'],
      ["import { x } from '../../../../../etc/passwd';", 'climbs out of the repository'],
      // extension-suffixed and index specifiers of forbidden targets
      ["import { x } from '../../core/egress.ts';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../core/egress.js';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../protocols/smtp/client.ts';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/ical/ical-map.js';", 'outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../core/index';", 'src/core/index is not on the connector allowlist'],
      ["import { x } from '../../core';", 'src/core is not on the connector allowlist'],
      ["import { x } from '../../core/egress.d.ts';", 'is not a plain module path'],
      ["import { x } from '../../core/egress.ts?raw';", 'is not a plain module path'],
    ]);
  });

  it('C1 allows exactly the allowlist (type-only where the design says types), in every spelling', () => {
    expectClean('C1', [
      "import type { ConnectorHandles, ImapReadSession, LocalId } from '../../gateway/contract';",
      "import type { ConnectorHandles } from '../../gateway/contract.ts';",
      "import type { ConnectorHandles } from '../../gateway/contract.js';",
      "import type{ConnectorHandles}from'../../gateway/contract'",
      "import type * as contract from '../../gateway/contract';",
      "export type { LocalId } from '../../gateway/contract';",
      "export type * from '../../gateway/contract';",
      "import { defineConnector, statusToError } from '../../gateway/kit';",
      "import { defineConnector } from '../../gateway/kit.ts';",
      "import { defineConnector } from '../../gateway/kit.js';",
      "import type { ConnectorOf } from '../../gateway/kit';",
      // D4c-mail-1: BridgeError comes from the kit's re-export; core/errors is type-only (see the import-rule describe below).
      "import { BridgeError } from '../../gateway/kit';",
      "import { BridgeError, type ErrorCode } from '../../gateway/kit';",
      "import type { ErrorCode } from '../../core/errors';",
      "export { BridgeError } from '../../gateway/kit';",
      "import type { MailMessageDto } from '../../categories/mail/dto';",
      "import type { MailFolderDto } from '../../categories/mail/dto.ts';",
      ["import type { EventDto } from '../../categories/calendar/dto';", 'src/connectors/caldav/index.ts'],
      ["import type { ContactDto } from '../../categories/contacts/dto';", 'src/connectors/icloud-contacts/index.ts'],
      "import { parseMessage } from '../../protocols/mime/parse';",
      "import { composeMessage } from '../../protocols/mime/compose.ts';",
      "import { encodeUtf7 } from '../../protocols/imap/utf7';",
      "import { ImapClient } from '../../protocols/imap/client';",
      "import type { ImapClient } from '../../protocols/imap/client';",
      "import { parseXml } from '../../protocols/dav/xml';",
      "import { DavClient } from '../../protocols/dav/client';",
      "import { parseCard } from '../../protocols/vcard/vcard-map';",
      "import { toMessage } from '../../protocols/mailrest/common';",
      "import { checkRrule } from '../../protocols/ical/rrule-safety';",
      "export { parseMessage } from '../../protocols/mime/parse';",
      "import { z } from 'zod';",
      "import type { z } from 'zod';",
      "import { z, type ZodType } from 'zod';",
      "import { helper } from './helper';",
      "import { helper } from './helper.ts';",
      "import { deep } from './sub/deep/module';",
      "import { x } from '.';",
      "import { x } from './';",
      "import { sibling } from '../icloud-mail/sibling';",
      "export * from './rest';",
      "const m = await import('./lazy');",
      ["import { imapConnector } from '../imap/index';", 'src/connectors/icloud-mail/index.ts'],
      ["import { listFolders } from '../imap/folders';", 'src/connectors/icloud-mail/index.ts'],
      ["import { x } from '../imap';", 'src/connectors/icloud-mail/index.ts'],
      ["import { caldavConnector } from '../caldav/index';", 'src/connectors/icloud-calendar/index.ts'],
      ["import { carddavConnector } from '../carddav/index';", 'src/connectors/icloud-contacts/index.ts'],
      ["import { x } from './helper';", 'src/connectors/_template/index.ts'],
      ["import { x } from '../../../../gateway/kit';", 'src/connectors/graph-calendar/deep/er/file.ts'],
      "// import { createEgress } from '../../core/egress';\nimport { BridgeError } from '../../gateway/kit';",
      "/* import net from 'node:net'; */ const s = \"import { x } from '../../core/egress'\";",
      "const text = `export * from '../../core/gate'`; const o = { from: 'x' }; Array.from(text);",
    ]);
  });

  it('C1 follows the pinned safe set: a protocol module is allowed exactly when it is in the set', () => {
    for (const m of PINNED_SAFE_PROTOCOLS) expectClean('C1', [`import { x } from '${relative(m)}';`, `import type { x } from '${relative(m)}.ts';`]);
    for (const m of Object.keys(PINNED_UNSAFE_PROTOCOLS)) {
      expectFlagged('C1', [[`import { x } from '${relative(m)}';`, m.includes('smtp') ? 'import of the SMTP client' : 'outside CONNECTOR_SAFE_PROTOCOLS']]);
    }
    // A synthetic safe set decides too (the rule takes the set as a parameter).
    expectClean('C1', ["import { x } from '../../protocols/imap/fresh';"], new Set(['src/protocols/imap/fresh']));
    expectFlagged('C1', [["import { x } from '../../protocols/imap/client';", 'outside CONNECTOR_SAFE_PROTOCOLS']], new Set());
  });

  it('C3 flags a computed import() or require(), and not a literal or look-alike', () => {
    expectFlagged('C3', [
      ['const m = await import(name);', 'C3 computed import( specifier'],
      ['const m = await import(`./${name}`);', 'C3 computed import( specifier'],
      ["const m = await import('./a' + b);", 'C3 computed import( specifier'],
      ["const m = await import(cond ? './a' : './b');", 'C3 computed import( specifier'],
      ['const m = await import(...args);', 'C3 computed import( specifier'],
      ['const m = await import();', 'C3 computed import( specifier'],
      ['const m = await import (name);', 'C3 computed import( specifier'],
      ['const m = require(name);', 'C3 computed require( specifier'],
      ["const m = require('./a' + b);", 'C3 computed require( specifier'],
      ['const m = await import(\n  name\n);', 'C3 computed import( specifier'],
    ]);
    expectClean('C3', [
      "const m = await import('./lazy');", 'const m = await import(`./lazy`);', "const m = require('./lazy');",
      'const imported = reimport(name); const y = obj.import(name);', 'const important = require_ok(x); const o = { import: 1 };',
      "// const m = await import(name);\nconst s = 'import(name)';",
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// C2, C7: banned identifiers and console

describe('C2 banned identifiers and C7 console (precision)', () => {
  it('C2 flags each banned identifier in a call, a reference, a type, a shorthand, a spread and a pattern', () => {
    for (const name of BANNED_IDENTIFIERS) {
      expectFlagged('C2', [
        [`const x = ${name};`, `C2 banned identifier ${name}`],
        [`await ${name}(url);`, `C2 banned identifier ${name}`],
        [`const o = { ${name} };`, `C2 banned identifier ${name}`],
        [`const o = { ...${name} };`, `C2 banned identifier ${name}`],
        [`type T = typeof ${name};`, `C2 banned identifier ${name}`],
        [`function f(a: number, ${name}: string) { return a; }`, `C2 banned identifier ${name}`],
        [`export const x = (${name} as unknown);`, `C2 banned identifier ${name}`],
        [`const t = \`\${${name}}\`;`, `C2 banned identifier ${name}`],
        [`if (!${name}) throw new Error('x');`, `C2 banned identifier ${name}`],
        [`const { a: ${name}z, ${name} } = h;`, `C2 banned identifier ${name}`],
      ]);
    }
  });

  it("C2 flags the design's own examples and their evasions: constructors, aliases, computed access", () => {
    expectFlagged('C2', [
      ["const r = await fetch('https://x.example/');", 'C2 banned identifier fetch'],
      ["const s = connect({ hostname: 'x', port: 993 });", 'C2 banned identifier connect'],
      ['const ws = new WebSocket(u);', 'C2 banned identifier WebSocket'],
      ['const x = new XMLHttpRequest();', 'C2 banned identifier XMLHttpRequest'],
      ['const pw = env.APPLE_APP_PASSWORD;', 'C2 banned identifier env'],
      ['const t = process.env.TOKEN;', 'C2 banned identifier process'],
      ['const g = globalThis;', 'C2 banned identifier globalThis'],
      ['const f = globalThis.fetch;', 'C2 banned identifier globalThis'],
      ["globalThis['fe' + 'tch'](u);", 'C2 banned identifier globalThis'],
      ['const s = self.fetch;', 'C2 banned identifier self'],
      ['const g = global.fetch;', 'C2 banned identifier global'],
      ["const c = await caches.open('x');", 'C2 banned identifier caches'],
      ['const ua = navigator.userAgent;', 'C2 banned identifier navigator'],
      ['await scheduler.wait(10);', 'C2 banned identifier scheduler'],
      ['const m = new WebAssembly.Module(b);', 'C2 banned identifier WebAssembly'],
      ["const f = new Function('return this');", 'C2 banned identifier Function'],
      ["const f = Function('return this')();", 'C2 banned identifier Function'],
      ["(0, eval)('1+1');", 'C2 banned identifier eval'],
      ["const v = eval('1');", 'C2 banned identifier eval'],
      ['const v = Reflect.get(h, k);', 'C2 banned identifier Reflect'],
      ['const p = new Proxy(h, {});', 'C2 banned identifier Proxy'],
      ["importScripts('https://x/evil.js');", 'C2 banned identifier importScripts'],
      // quoted keys: a computed member access that reaches a banned name
      ["const f = x['fetch'];", 'C2 banned identifier fetch (quoted key)'],
      ['const f = x["fetch"](u);', 'C2 banned identifier fetch (quoted key)'],
      ['const f = x[`env`];', 'C2 banned identifier env (quoted key)'],
      ["const f = x?.['process'];", 'C2 banned identifier process (quoted key)'],
      ["const f = (a as any)[ 'globalThis' ];", 'C2 banned identifier globalThis (quoted key)'],
      ["const f = o['Function'];", 'C2 banned identifier Function (quoted key)'],
      ["const f = o['eval'];", 'C2 banned identifier eval (quoted key)'],
      ["const f = o['Reflect'];", 'C2 banned identifier Reflect (quoted key)'],
      // a banned name bound through a pattern, a sequence expression, an exported handler or a method name
      ['const { fetch: f } = h;', 'C2 banned identifier fetch'],
      ['const f = (0, fetch);', 'C2 banned identifier fetch'],
      ['export default { fetch(r: Request) { return r; } };', 'C2 banned identifier fetch'],
      ['class A { connect(): void {} }', 'C2 banned identifier connect'],
    ]);
  });

  it('C2 does not flag member accesses, longer identifiers, comments, string contents or regex literals', () => {
    expectClean('C2', [
      'const r = await h.http({ method: "GET", url });',
      'const a = h.account.selfAddresses;', 'const s = settings.env; const t = res.headers.fetch;', 'const c = x?.connect(); x.process(1); y?.eval;',
      'const k = obj.Function; obj.Proxy = 1; a.b.globalThis;',
      'const s = await imap.fetchSummaries(1); const b = await imap.fetchBody(1); const n = await imap.fetchSize(1);',
      'const connectTimeoutMs = 1; const processMessage = 1; const environment = 1; const envelope = 1; const selfLink = 1;',
      'const evaluate = 1; const Functional = 1; const reflectance = 1; const proxyUrl = 1; const cachesize = 1; const globalThisArg = 1; const navigatorId = 1;',
      'const globalSetting = 1; const scheduleAt = 1; const prefetch = 1; const refetch = 1; const WebSocketLike = 1;',
      '// fetch(url) and eval(x) and process.env are not available to connectors\nconst a = 1;',
      "const doc = 'call fetch(x) or use env and process and globalThis';", 'const doc = `use ${a} not fetch(${b}) or eval`;', 'const re = /fetch\\(|eval|process\\.env/g;',
      'const o = { connectTimeout: 1, envName: "x" };', 'type T = { readonly selfAddresses: readonly string[]; connected: boolean };',
      'const a = [1, 2]; const b = [...a];',
    ]);
  });

  it('C7 flags console in every form and not look-alikes', () => {
    expectFlagged('C7', [
      ['console.log(x);', 'C7 console'],
      ["console['log'](x);", 'C7 console'],
      ['console?.warn(x);', 'C7 console'],
      ['const c = console;', 'C7 console'],
      ['const { log } = console;', 'C7 console'],
      ['report(console);', 'C7 console'],
      ['const log = console.log.bind(console);', 'C7 console'],
      ['console.error(`bad ${x}`);', 'C7 console'],
      ['const f = () => console.debug(1);', 'C7 console'],
      ['type C = typeof console;', 'C7 console'],
    ]);
    expectClean('C7', [
      'h.log.info("x");', 'h.log.warn({ code: "x" });', 'const a = x.console; a.log(1);', 'const consoleLevel = 1; const consoles = [1];',
      '// console.log(x)\nconst a = 1;', "const s = 'console.log(x)'; const t = `console.${x}`;", 'const re = /console\\./;',
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// C4, C5, C6, C8

describe('C4 prototype traversal, C5 computed access, C6 `__` exports and C8 module scope (precision)', () => {
  it('C4 flags every prototype and constructor traversal, in every form, and not look-alikes', () => {
    expectFlagged('C4', [
      ['const p = x.__proto__;', 'C4 prototype traversal (__proto__)'],
      ['const o = { __proto__: null };', 'C4 prototype traversal (__proto__)'],
      ['x.__proto__ = y;', 'C4 prototype traversal (__proto__)'],
      ['const f = x.__defineGetter__("a", g);', 'C4 prototype traversal (__defineGetter__)'],
      ['const f = x.__lookupGetter__("a");', 'C4 prototype traversal (__lookupGetter__)'],
      ['const f = x.__defineSetter__("a", g); x.__lookupSetter__("a");', 'C4 prototype traversal (__defineSetter__)'],
      ['Foo.prototype.bar = 1;', 'C4 prototype traversal (.prototype)'],
      ['const p = Object.prototype;', 'C4 prototype traversal (.prototype)'],
      ['const p = x . prototype;', 'C4 prototype traversal (.prototype)'],
      ['const F = value.constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = value?.constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = (() => 1).constructor("return this")();', 'C4 prototype traversal (.constructor)'],
      ['const n = o.constructor.name;', 'C4 prototype traversal (.constructor)'],
      ['const F = value\n  .constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = [].constructor.constructor;', 'C4 prototype traversal (.constructor)'],
      ["const F = x['constructor'];", 'C4 prototype traversal (quoted key constructor)'],
      ['const F = x["prototype"];', 'C4 prototype traversal (quoted key prototype)'],
      ['const F = x[`__proto__`];', 'C4 prototype traversal (quoted key __proto__)'],
      ["const F = x?.['constructor'];", 'C4 prototype traversal (quoted key constructor)'],
      ['const p = Object.getPrototypeOf(x);', 'C4 prototype traversal (getPrototypeOf)'],
      ['Object.setPrototypeOf(x, y);', 'C4 prototype traversal (setPrototypeOf)'],
      ["Object.defineProperty(x, 'a', { value: 1 });", 'C4 prototype traversal (defineProperty)'],
      ['Object.defineProperties(x, {});', 'C4 prototype traversal (defineProperties)'],
      ["const d = Object.getOwnPropertyDescriptor(x, 'a');", 'C4 prototype traversal (getOwnPropertyDescriptor)'],
      ['const d = Object.getOwnPropertyDescriptors(x);', 'C4 prototype traversal (getOwnPropertyDescriptors)'],
      ['const { getPrototypeOf } = Object; getPrototypeOf(x);', 'C4 prototype traversal (getPrototypeOf)'],
      ['const g = Object.getPrototypeOf;', 'C4 prototype traversal (getPrototypeOf)'],
      ["const g = Object['getPrototypeOf'](x);", 'C4 prototype traversal (quoted key getPrototypeOf)'],
      ["const g = Object['defineProperty'];", 'C4 prototype traversal (quoted key defineProperty)'],
    ]);
    expectClean('C4', [
      'class A { constructor(private readonly x: number) {} m(): number { return this.x; } }',
      'class B extends A { constructor() { super(1); } }',
      'const a = x.constructorName; const b = x.prototypeId; const c = proto + 1; const d = __protocol;',
      'const a = x.protoype; const b = x.__proto; const c = x.___proto___;',
      'const o = Object.freeze({ a: 1 }); const e = Object.entries(o); const k = Object.keys(o); const v = Object.values(o);',
      'const n = Object.getOwnPropertyNames(o).length;',
      'const d = defineConnector({ id: "x" }); const dp = definePropertyBag;',
      '// x.constructor and Object.getPrototypeOf(x) are banned\nconst a = 1;', "const s = 'x.constructor __proto__ Object.defineProperty'; const t = `.prototype`;",
      'const re = /\\.constructor|__proto__/;', 'const o = { prototypeUrl: 1, constructorArgs: 2 };',
    ]);
  });

  it('C5 flags every bracket access with a non-literal key, and not literals, array literals, patterns or types', () => {
    expectFlagged('C5', [
      ['const v = h[k];', 'C5 bracket access'],
      ['const v = arr[i];', 'C5 bracket access'],
      ['const v = arr[i + 1];', 'C5 bracket access'],
      ['const v = arr[arr.length - 1];', 'C5 bracket access'],
      ['const v = obj[key as string];', 'C5 bracket access'],
      ['const v = a[b][0];', 'C5 bracket access'],
      ['const v = a[0][b];', 'C5 bracket access'],
      ['const v = x?.[k];', 'C5 bracket access'],
      ['const v = x ?. [k];', 'C5 bracket access'],
      ['const v = x[`a${b}`];', 'C5 bracket access'],
      ["const v = x['a' + b];", 'C5 bracket access'],
      ['const v = x[0 + i];', 'C5 bracket access'],
      ['const v = x[-i];', 'C5 bracket access'],
      ['x[k] = v;', 'C5 bracket access'],
      ['delete x[k];', 'C5 bracket access'],
      ['const v = f()[k];', 'C5 bracket access'],
      ['const v = (a as Rec)[k];', 'C5 bracket access'],
      ['const v = ({ a: 1 })[k];', 'C5 bracket access'],
      ['const v = { a: 1 }[k];', 'C5 bracket access'],
      ['const v = res.headers[name];', 'C5 bracket access'],
      ['const v = x[\n  k\n];', 'C5 bracket access'],
      ['const v = x[k] [j];', 'C5 bracket access'],
      ["const v = x[(('constructor'))];", 'C5 bracket access'],
      ['const v = x[y ? "a" : "b"];', 'C5 bracket access'],
      ['const v = x[String(k)];', 'C5 bracket access'],
      ['const v = x[k as keyof typeof x];', 'C5 bracket access'],
      ['type T = U[K];', 'C5 bracket access'],
    ]);
    expectClean('C5', [
      'const v = x[0]; const w = x[12]; const z = x[-1];', "const v = res.headers['retry-after'];", 'const v = x["a b"]; const w = x[`literal`];',
      'const v = x?.[0]; const w = x?.["a"];', 'const a: number[] = []; const b: Array<string> = []; const c: readonly string[] = [];',
      'type T = U[number]; type S = (typeof LIST)[number]; type K = O[keyof O]; type Q = A[string];', 'const a = [1, 2]; const b = [a, a];',
      'function f(): string[] { return [x, y]; }', '[a, b] = [b, a];', 'const [first, ...rest] = list; const [[p, q]] = pairs;',
      'for (const [k, v] of m) { use(k, v); }', 'for (const x of [1, 2]) { use(x); }', 'foo([a, b]); bar(1, [a]);', 'const c = cond ? [1] : [2];',
      'export default [a, b];', 'export const L = [a] as const;', 'const t = x as [string, number]; const u = <T,>(v: [T]) => v;', 'const m = new Map<string, [number, number]>();',
      'const f = async () => [await a(), await b()]; const g = () => [x];', 'const v = list.at(-1); const w = list.at(i); const e = Object.entries(o);',
      'const s = "x[k]"; const t = `x[${k}]`; const re = /[a-z]+/; // x[k]', 'class A { m(): number[] { return []; } }',
      'switch (x) { case 1: return [1]; default: break; }', 'if (a) {\n}\n[a, b] = [b, a];',
    ]);
  });

  it('C6 flags every `__`-prefixed export and not the near misses', () => {
    expectFlagged('C6', [
      ['export const __setForTest = () => undefined;', 'C6 `__`-prefixed export'],
      ['export function __hook() {}', 'C6 `__`-prefixed export'],
      ['export async function __hook() {}', 'C6 `__`-prefixed export'],
      ['export function* __gen() {}', 'C6 `__`-prefixed export'],
      ['export let __state = 1;', 'C6 `__`-prefixed export'],
      ['export var __v = 1;', 'C6 `__`-prefixed export'],
      ['export class __C {}', 'C6 `__`-prefixed export'],
      ['export abstract class __C {}', 'C6 `__`-prefixed export'],
      ['export enum __E { A }', 'C6 `__`-prefixed export'],
      ['export default function __f() {}', 'C6 `__`-prefixed export'],
      ['const __a = 1;\nexport { __a };', 'C6 `__`-prefixed export'],
      ['const a = 1;\nexport { a as __b };', 'C6 `__`-prefixed export'],
      ["const a = 1;\nexport { a as '__b' };", 'C6 `__`-prefixed export'],
      ['const __a = 1;\nexport { __a as a };', 'C6 `__`-prefixed export'],
      ['const a = 1, b = 2;\nexport { a, b as __b, };', 'C6 `__`-prefixed export'],
      ["export { __x } from './other';", 'C6 `__`-prefixed export'],
      ["export * as __ns from './other';", 'C6 `__`-prefixed export'],
      ['export const { __a } = o;', 'C6 `__`-prefixed export'],
      ['export const [__a] = l;', 'C6 `__`-prefixed export'],
      ['export const { a: __b } = o;', 'C6 `__`-prefixed export'],
      ['export const __clearForTest = (): void => { cache = null; };', 'C6 `__`-prefixed export'],
      ['export declare const __d: number;', 'C6 `__`-prefixed export'],
    ]);
    expectClean('C6', [
      'export const _private = 1; export function _hook() {} export class _C {}',
      'export const a__b = 1; export function foo__() {} export const _a__ = 2;', 'const __local = 1;\nexport const x = __local;', 'const __local = 1;\nexport default 1;',
      'const a = 1;\nexport { a as b };', "export { a } from './other';", "export * as ns from './other';", 'export const { a, b: c } = o;', 'export const [a, b] = l;',
      '// export const __x = 1;\nconst a = 1;', "const s = 'export const __x = 1'; const t = `export { __x }`;", 'function __inner() {}\nexport function outer() { return __inner(); }',
    ]);
  });

  it('C8 flags random, crypto, timer and clock calls evaluated at module load, and not those inside functions', () => {
    expectFlagged('C8', [
      ['const ID = crypto.randomUUID();', 'C8 module-scope random values'],
      ['const SEED = crypto.getRandomValues(new Uint8Array(8));', 'C8 module-scope random values'],
      ['const k = crypto.subtle.importKey("raw", b, "HMAC", false, ["sign"]);', 'C8 module-scope crypto.subtle'],
      ['const KEY = randomToken(32);', 'C8 module-scope a random/crypto helper'],
      ['export const H = sha256Hex("x");', 'C8 module-scope a random/crypto helper'],
      ['const cfg = { key: randomToken(), n: 1 };', 'C8 module-scope a random/crypto helper'],
      ['setInterval(tick, 1000);', 'C8 module-scope a timer'],
      ['const t = setTimeout(() => undefined, 5);', 'C8 module-scope a timer'],
      ['const s = AbortSignal.timeout(1000);', 'C8 module-scope a timer'],
      ['const STARTED = Date.now();', 'C8 module-scope a clock (frozen at module load)'],
      ['const BOOT = new Date();', 'C8 module-scope a clock (frozen at module load)'],
      ['export default { id: crypto.randomUUID(), create: () => 1 };', 'C8 module-scope random values'],
    ]);
    // Inside a function the crypto object is not a module-scope call, but connectors may not name it at all (C2).
    const inFn = 'export function create(h: H) { return { at: h.now(), id: crypto.randomUUID() }; }';
    expect(labels(CONN, inFn)).toEqual(['C2 banned identifier crypto']);
    expectClean('C8', [
      'export function create(h: H) { return { at: h.now(), id: randomToken() }; }',
      'export const create = (h: H) => ({ at: Date.now() + h.now() });', 'const make = async () => { const t = setTimeout(f, 1); return sha256Hex("x") + t; };',
      'class S { now = Date.now(); m(): void { setTimeout(f, 1); } }', 'function d(a: string = randomToken(), b = Date.now()) { return a + b; }',
      "const s = 'crypto.randomUUID()'; // Date.now()", 'export const TABLE = { page: 50, deadlineMs: 20_000 } as const;',
    ]);
  });

  it('the module-scope copy in scan-lib is the rule of source-scan.test.ts (its call list appears there verbatim)', () => {
    const original = Object.entries(import.meta.glob('/test/security/source-scan.test.ts', { query: '?raw', import: 'default', eager: true }))[0]?.[1] ?? '';
    expect(original.length).toBeGreaterThan(0);
    // Once source-scan.test.ts imports the rule from scan-lib instead of defining it, this guard is moot and says so.
    if (/const MODULE_SCOPE_CALLS\b/.test(original)) {
      for (const { re } of MODULE_SCOPE_CALLS) expect(original, re.source).toContain(re.source);
      for (const frag of ['deferredRanges(code)', 'ranges.some(([a, b]) => i >= a && i < b)', '/\\bfunction\\s*\\*?\\s*$/', 'ranges.some(([a]) => a === paren)']) expect(original, frag).toContain(frag);
    } else {
      expect(original).toMatch(/moduleScopeViolations|scanModuleScope/);
    }
    expect(deferredRanges('const f = () => 1;').length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------
// Hardening after the two independent reviews of P4b: C9 (unicode escapes, lexer tripwires), C1 import targets and file
// kinds, and destructuring coverage for C4 / C5.

describe('C9 unicode-escaped identifiers and lexer tripwires (precision)', () => {
  /** `name` with one character written as an escape: first char four-digit, first char braced, a middle char four-digit. */
  const escaped = (name: string): string[] => {
    const mid = Math.floor(name.length / 2);
    const hex = (c: string, pad: number): string => c.charCodeAt(0).toString(16).padStart(pad, '0');
    return [`\\u${hex(name[0]!, 4)}${name.slice(1)}`, `\\u{${hex(name[0]!, 1)}}${name.slice(1)}`, `${name.slice(0, mid)}\\u${hex(name[mid]!, 4)}${name.slice(mid + 1)}`];
  };
  const NAMES = ['fetch', 'globalThis', 'constructor', 'env', 'process'];

  it('flags an escaped fetch, globalThis, constructor, env and process, in both forms, in every position', () => {
    const E = 'C9 unicode escape (\\u) in code: an escaped identifier';
    for (const name of NAMES) {
      for (const id of escaped(name)) {
        expectFlagged('C9', [
          [`export const go = (u: string) => ${id}(u);`, E], [`const x = ${id};`, E], [`const x = obj.${id};`, E], [`const { ${id}: f } = h;`, E],
          [`const t = \`\${${id}}\`;`, E], [`const o = { ${id}: 1 };`, E],
        ]);
      }
    }
    // The review's exact file, and the escape inside an otherwise compliant model connector.
    expectFlagged('C9', [
      ['export const go = (u: string) => \\u0066etch(u);', E], ['const g = \\u{67}lobalThis;', E], ['const F = value.\\u0063onstructor;', E],
      ['const e = \\u0065nv;', E], ['const p = \\u0070rocess;', E], ["const s = 'a'; const f = \\u0066etch(s);", E], ['const r = /a/; const f = \\u0066etch(r);', E],
    ]);
    expect(labels(CONN, MODEL_CONNECTOR.replace('const PAGE = 50;', 'const PAGE = 50;\nconst r = \\u0066etch("https://x.example");')).some((l) => l.startsWith('C9 unicode escape'))).toBe(true);
    count('model', 'flagged');
  });

  it('does not flag the same sequences inside a string, a template, a regex literal or a comment', () => {
    for (const name of NAMES) {
      for (const id of escaped(name)) {
        expectClean('C9', [
          `const s = '${id}';`, `const s = "${id}";`, `const s = \`${id}\`;`, `const s = \`a \${b} ${id} \${c}\`;`, `const r = /${id}/g;`, `const r = /[${id}]+/u;`,
          `const t = h.test(/${id}/);`, `if (!/${id}/.test(v)) throw new Error('x');`, `// ${id}\nconst a = 1;`, `/* ${id} */ const a = 1;`, `const a = 1; // ${id}(u)`,
        ]);
      }
    }
    expectClean('C9', [
      'const RE = /[\\u0000-\\u001f\\u007f-\\u009f]/;', 'const bad = !/[\\u0000\\r\\n]/.test(f);', "const t = s.replace(/\\u301A/g, '[');", "const s = `${a}\\u001f${b}`;",
      "if (user.includes('\\u0000')) throw new Error('x');", "const s = 'a \\\\u0066 b';", 'const r = [/\\u0041/, /\\u{42}/u];',
    ]);
  });

  it('flags a division the lexer would read as a regex literal (it blanks real code up to the next slash)', () => {
    const T = 'C9 lexer-confusing division';
    expectFlagged('C9', [
      ['let a = 1;\na++ / 2; fetch(u); a++ / 2;', T], ['let a = 1;\na-- / 2; const g = globalThis; a-- / 2;', T], ['const x = i++/2; const y = j++/3;', T],
      ['const x = m.get(k)! / 2; const y = m.get(j)! / 3;', T], ['const x = v! / 2;', T], ['const x = o.in / 2; const y = o.of / 3;', T],
      ['const x = o?.delete / 2;', T], ['const x = o.return / 2; const y = o.typeof / 3;', T], ['const of = 4; const x = of / 2;', T],
    ]);
    // It is real: the lexer hides the fetch in the first one from the identifier rule.
    expect(labels(CONN, 'let a = 1;\na++ / 2; fetch(u); a++ / 2;').filter((l) => l.startsWith('C2'))).toEqual([]);
    expectClean('C9', [
      'const x = a / 2; const y = (a++) / 2; const z = (b--) / 3;', 'const x = (a + 1) / 2; const y = arr.at(0)! + 1; const z = f(x) / g(y);',
      'const ok = !/[a-z]/.test(v); const n = x != /re/ ? 1 : 2;', 'const t = a! + b!; const u = a!.b; const w = a! == b;', 'const i = j++; const k = --j; const l = j++ + 1;',
      'const x = o.index / 2; const y = o.interval / 4; const s = o.of(1);', '// a++ / 2\nconst a = 1;', "const s = 'a++ / 2';",
    ]);
  });
});

describe('C1 import targets and file kinds (precision)', () => {
  const tree = (extra: Record<string, string> = {}): Map<string, string> => new Map([...FILES, ...Object.entries(extra)]);
  const targets = (src: string, files: ReadonlyMap<string, string>, file = CONN): string[] => connectorImportTargets(file, src, files).map((x) => x.rule);

  it('flags every relative specifier that names no .ts file in the scanned set, in every spelling', () => {
    const bare = tree();
    const SPECS = [
      "import { go } from './helper.js';", "import { go } from './helper';", "import { go } from './helper.ts';", "import { go } from './sub/helper';", "import type { T } from './types';",
      "export { go } from './gone';", "export * from './gone';", "import './side-effect';", "const m = await import('./lazy');", "const m = require('./lazy');",
      "import { x } from './data.json';", "import { x } from './helper.mjs';", "import { z } from '../imap/no-such-module';", "import { x } from '../../gateway/kit-does-not-exist';",
      "import { x } from '../../core/errors-missing';", "import{go}from'./helper.js';",
    ];
    // The fixtures must name files that do not exist (the connector `../imap/index` that used to stand here now does):
    // checked first, so a file appearing later fails here with its name rather than as a missing finding below.
    for (const src of SPECS) {
      const spec = /['"]([^'"]+)['"]/.exec(src)![1]!;
      const r = resolveSpec(CONN, spec);
      expect([`${r}.ts`, `${r}/index.ts`].filter((f) => bare.has(f)), `fixture ${spec} must name no file of the scanned set`).toEqual([]);
    }
    for (const src of SPECS) {
      expect(targets(src, bare), src).toHaveLength(1);
      expect(targets(src, bare)[0]).toContain('names no .ts file in the scanned set');
      count('C1t', 'flagged');
    }
    // A file in a sibling directory is not the file imported; the scanned set decides, not the path's shape.
    expect(targets("import { go } from './helper';", tree({ 'src/connectors/imap/helper.ts': 'export const go = 1;' }))).toHaveLength(1);
    expect(targets("import { go } from './helper';", tree({ 'src/connectors/icloud-mail/helper.js': 'export const go = 1;' }))).toHaveLength(1);
    count('C1t', 'flagged'); count('C1t', 'flagged');
    // Reported at the import's line.
    expect(connectorImportTargets(CONN, "import { z } from 'zod';\nimport { go } from './helper.js';", bare).map((x) => x.line)).toEqual([2]);
  });

  it('allows a relative specifier that resolves to a scanned .ts file, and ignores packages, other directories and comments', () => {
    const t = tree({
      'src/connectors/icloud-mail/helper.ts': 'export const go = 1;', 'src/connectors/icloud-mail/sub/index.ts': 'export const s = 1;', 'src/connectors/imap/index.ts': 'export const i = 1;',
      'src/gateway/kit.ts': 'export const kit = 1;', 'src/core/errors.ts-not': '',
    });
    for (const src of [
      "import { go } from './helper';", "import { go } from './helper.js';", "import { go } from './helper.ts';", "import type { go } from './helper';", "import { s } from './sub';",
      "import { s } from './sub/index';", "import { i } from '../imap/index';", "import { kit } from '../../gateway/kit';", "export { go } from './helper';",
      "const m = await import('./helper');", "import { z } from 'zod'; import { e } from '../../core/errors';", "// import './nowhere';\nconst s = \"import './nowhere'\";",
    ]) {
      expect(targets(src, t), src).toEqual([]);
      count('C1t', 'clean');
    }
    // Files outside src/connectors/ are not subject to it.
    expect(targets("import { go } from './nowhere';", t, 'src/auth/x.ts')).toEqual([]);
    count('C1t', 'clean');
    // The scanned set of the real tree names no `icloud-mail/helper.ts`, so a connector importing a sibling that does not exist is flagged.
    expect(connectorImportTargets(CONN, "import { go } from './helper';", FILES)).toHaveLength(1);
    count('C1t', 'clean');
    // The permanent positive case: the kit really exists in the scanned tree, so importing it resolves, and the rules allow it.
    const KIT_IMPORT = "import { defineConnectorDecl } from '../../gateway/kit';";
    expect(FILES.has('src/gateway/kit.ts')).toBe(true);
    expect(connectorImportTargets('src/connectors/icloud-mail/index.ts', KIT_IMPORT, FILES)).toEqual([]);
    expect(connectorRules('src/connectors/icloud-mail/index.ts', KIT_IMPORT)).toEqual([]);
    count('C1t', 'clean'); count('C1', 'clean');
  });

  it('flags every file under src/connectors/ that is not a plain .ts file in a plain directory, and allows plain .ts files', () => {
    const bad = [
      'src/connectors/imap/helper.js', 'src/connectors/imap/helper.mjs', 'src/connectors/imap/helper.cjs', 'src/connectors/imap/data.json', 'src/connectors/imap/types.d.ts',
      'src/connectors/imap/deep/types.d.ts', 'src/connectors/imap/x.mts', 'src/connectors/imap/x.cts', 'src/connectors/imap/x.tsx', 'src/connectors/imap/x.TS', 'src/connectors/imap/x.ts.map',
      'src/connectors/imap/x.ts.js', 'src/connectors/imap/README.md', 'src/connectors/imap/Makefile', 'src/connectors/imap/.gitkeep', 'src/connectors/imap/.hidden.ts',
      'src/connectors/imap/.hidden.js', 'src/connectors/.cache/x.ts', 'src/connectors/imap/node_modules/x/index.js', 'src/connectors/imap/x.wasm', 'src/connectors/.DS_Store',
    ];
    for (const p of bad) {
      expect(connectorFilePathProblems([p]), p).toHaveLength(1);
      count('C1x', 'flagged');
    }
    const good = ['src/connectors/imap/index.ts', 'src/connectors/imap/x.test.ts', 'src/connectors/graph-calendar/deep/er/file.ts', 'src/connectors/imap/a.b.ts', 'src/connectors/_template/index.ts'];
    for (const p of good) {
      expect(connectorFilePathProblems([p]), p).toEqual([]);
      count('C1x', 'clean');
    }
    expect(connectorFilePathProblems([...good, ...bad])).toHaveLength(bad.length);
  });

  it('the real-tree glob lists dotfiles only with `exhaustive`, which is what lets the file-kind check see a hidden file', () => {
    // The glob that builds the scan set cannot see dotfiles; the exhaustive one can. Both are empty here (no connectors yet),
    // so the check is that the exhaustive form is the one in use and that a planted hidden path is reported.
    expect(connectorFilePathProblems([...ALL_CONNECTOR_FILES.keys(), 'src/connectors/imap/.x.js'])).toEqual(['src/connectors/imap/.x.js: a dotfile or dot-directory (the scan\'s glob skips it)']);
    // The proof that the glob option does what the check needs: the repository root holds a tracked dotfile, `.gitignore`.
    // The pattern `/*itignore` cannot match it unless dotfiles are included, so the plain glob (the one that builds the scan
    // set) returns nothing and the exhaustive one returns it.
    const plain = import.meta.glob('/*itignore', { query: '?raw', import: 'default', eager: true });
    const exhaustive = import.meta.glob('/*itignore', { query: '?raw', import: 'default', eager: true, exhaustive: true });
    expect(Object.keys(plain)).toEqual([]);
    expect(Object.keys(exhaustive)).toEqual(['/.gitignore']);
  });
});

describe('C4 constructor / prototype as names and quoted keys, C5 computed keys in destructuring (precision)', () => {
  it('C4 flags the bare words constructor and prototype and quoted keys, in patterns, literals, types and calls', () => {
    const W = (n: string): string => `C4 prototype traversal (${n} as a name)`;
    expectFlagged('C4d', [
      ['const { constructor: F } = () => 0;', W('constructor')], ['const { constructor } = x;', W('constructor')], ['const { a, constructor: F, b } = x;', W('constructor')],
      ['const { prototype: p } = Foo;', W('prototype')], ['function f({ constructor: F }: X) { return F; }', W('constructor')], ['const f = ({ prototype: p }: X) => p;', W('prototype')],
      ['const o = { constructor: 1 };', W('constructor')], ['const o = { prototype: Foo };', W('prototype')], ['const o = { constructor() { return 1; } };', W('constructor')],
      ['class A { x = { constructor() {} }; }', W('constructor')], ['class A { m() { constructor("x"); } }', W('constructor')], ['const F = constructor;', W('constructor')],
      ['type T = { constructor: unknown };', W('constructor')], ['interface I { prototype: unknown }', W('prototype')], ['let constructor = 1;', W('constructor')],
      ['for (const { constructor: F } of xs) use(F);', W('constructor')], ['({ constructor: F } = h);', W('constructor')], ['const { a: { constructor: F } } = h;', W('constructor')],
      ['const { constructor: F = fallback } = h;', W('constructor')], ['export const { constructor: F } = h;', W('constructor')],
      ['class A { constructor() {} }\nconst { constructor: F } = a;', W('constructor')],
      // quoted keys
      ["const { 'constructor': F } = () => 0;", 'C4 prototype traversal (quoted key constructor)'], ['const { "constructor": F } = fn;', 'C4 prototype traversal (quoted key constructor)'],
      ["const { 'prototype': p } = Foo;", 'C4 prototype traversal (quoted key prototype)'], ["const o = { a: 1, 'prototype': 2 };", 'C4 prototype traversal (quoted key prototype)'],
      ["const o = { '__proto__': x };", 'C4 prototype traversal (quoted key __proto__)'], ["const { 'getPrototypeOf': g } = Object;", 'C4 prototype traversal (quoted key getPrototypeOf)'],
      ["class A { 'constructor'() {} }", 'C4 prototype traversal (quoted key constructor)'], ["const o = {\n  'constructor': 1,\n};", 'C4 prototype traversal (quoted key constructor)'],
      ["const o = { 'constr\\u0075ctor': F };", 'C4 escaped quoted object key'], ["const { 'constr\\x75ctor': F } = fn;", 'C4 escaped quoted object key'],
      ["const o = { a: 1, 'a\\nb': 2 };", 'C4 escaped quoted object key'],
      ["const { 'fetch': f } = h;", "C2 banned identifier fetch (quoted key)"], ['const { "env": e } = d;', 'C2 banned identifier env (quoted key)'],
      ["const o = { 'process': 1 };", 'C2 banned identifier process (quoted key)'],
    ]);
  });

  it('C4 does not flag a class constructor declaration, longer names, array elements, ternary arms, case labels, other keys, comments or strings', () => {
    expectClean('C4d', [
      'class A { constructor(private readonly x: number) {} m(): number { return this.x; } }', 'class B extends A { constructor() { super(1); } }',
      'class C<T> extends D<T> implements I { constructor(readonly t: T) { super(); } }', 'export default class { constructor() {} }', 'abstract class E { protected constructor() {} }',
      'class F {\n  constructor(a: number)\n  constructor(a: string)\n  constructor(a: unknown) { void a; }\n}', 'const K = class extends Base { constructor() { super(); } };',
      'const a = x.constructorName; const b = x.prototypeId; const constructors = []; const prototypes = 1; const myconstructor = 2;',
      "const o = { 'content-type': 'x', 'a b': 1, 'constructors': 1, 'prototypes': 2 };", "const x = ['constructor', 'prototype']; const t = cond ? 'constructor' : 'prototype';",
      "switch (k) { case 'constructor': return 1; case 'prototype': return 2; default: return 3; }", "const s = 'constructor'; const t = `prototype`; const u = k === 'constructor';",
      '// { constructor: F } and { \'prototype\': p }\nconst a = 1;', "const msg = 'the constructor and prototype are banned';", 'const re = /constructor|prototype/;',
      'const o = { a: 1, b: 2 }; const { a, b } = o; const { a: x1, b: y1 } = o;',
    ]);
  });

  it('C5 flags a computed key in a destructuring pattern (declaration, assignment, parameter, loop, nested), and not literal keys, literals or types', () => {
    const C5 = 'C5 bracket access';
    expectFlagged('C5d', [
      ['const { [k]: v } = handle;', C5], ["const { ['constr' + 'uctor']: F } = () => 0;", C5], ["const { ['a' + b]: v } = h;", C5], ['const { [`k${i}`]: v } = h;', C5],
      ['const { a, [k]: v, ...rest } = h;', C5], ['const { a: { [k]: v } } = h;', C5], ['let v; ({ [k]: v } = h);', C5], ['let v; ({ a, [k]: v } = h);', C5],
      ['for (const { [k]: v } of list) use(v);', C5], ['const f = ({ [k]: v }) => v;', C5], ['function f({ [k]: v }: Rec) { return v; }', C5],
      ['function f(a: number, { [k]: v }: Rec) { return v + a; }', C5], ['const f = async ({ [k]: v }: Rec): Promise<number> => v;', C5], ['const { [k]: v }: Rec = h;', C5],
      ['const [{ [k]: v }] = list;', C5], ['xs.map(({ [key]: v }) => v);', C5], ['class A { m({ [k]: v }: Rec) { return v; } }', C5], ['const { [k as string]: v } = h;', C5],
      ['const { [i + 1]: v } = h;', C5], ['const { [String(k)]: v } = h;', C5], ['const { [k]: v = 1 } = h;', C5], ['export const { [k]: v } = h;', C5],
      ['const { a: [{ [k]: v }] } = h;', C5], ['function f({ a: { [k]: v } }: R) { return v; }', C5],
      ["const { [x ? 'a' : 'b']: v } = h;", C5], ['const { [\n  k\n]: v } = h;', C5],
    ]);
    expectClean('C5d', [
      'const o = { [k]: 1 };', 'const o = { a, [k]: v, b };', 'f({ [k]: v });', 'f(a, { [k]: v });', 'const o = { a: { [k]: 1 } };', 'const g = () => ({ [k]: v });',
      "const { ['a']: v } = h;", 'const { [0]: v } = h;', "const { [`lit`]: v } = h;", 'const { a: x, b } = h;', 'const [a, b] = list;', 'const [[a, b], c] = l;',
      'interface R { [k: string]: number }', 'type R = { [k: string]: number };', 'type M = { readonly [K in Keys]: boolean };', 'type S = { [key: number]: string; a: 1 };',
      'const o = x ? { [k]: 1 } : { [k]: 2 };', 'const o = cond ? { [k]: 1 } : y;', 'function f(): R { return { [k]: v }; }', 'const a = [[k], [j]];',
      'const m = items.map((x) => ({ [x.id]: x }));', 'if (f({ [k]: v })) { g(); }', 'const o = { ...base, [k]: v };', 'const o = Object.fromEntries(list.map((x) => [x.id, x]));',
      'const t = x.a({ [k]: 1 }, { [j]: 2 });', 'foo(() => { const o = { [k]: 1 }; return o; });', 'const { a = { [0]: 1 } } = h;',
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// The cloudflare:* ban

describe('the cloudflare:* ban in src/connectors/, src/gateway/ and src/categories/ (precision)', () => {
  const FORMS = [
    "import { connect } from 'cloudflare:sockets';", "import { DurableObject } from 'cloudflare:workers';", "import type { Env } from 'cloudflare:workers';",
    "import { env } from 'cloudflare:workers';", "import * as cf from 'cloudflare:workers';", "import cf from 'cloudflare:workers';", "import 'cloudflare:workers';",
    "import{connect}from'cloudflare:sockets'", 'import*as cf from"cloudflare:workers"', "export { env } from 'cloudflare:workers';",
    "export * from 'cloudflare:workers';", "export type { Env } from 'cloudflare:workers';", "const cf = await import('cloudflare:workers');",
    'const cf = await import(`cloudflare:sockets`);', "const cf = require('cloudflare:workers');", "import {\n  WorkerEntrypoint,\n} from 'cloudflare:workers';",
    "import { x } from 'cloudflare:email';", "import { x } from 'cloudflare:test';",
  ];

  it('flags every spelling in each of the three directories', () => {
    for (const file of ['src/connectors/imap/index.ts', 'src/gateway/send.ts', 'src/gateway/sessions/imap.ts', 'src/categories/mail/module.ts', 'src/categories/mail/dto.ts']) {
      for (const src of FORMS) {
        count('CF', 'flagged');
        expect(cloudflareBan(file, src).map((x) => x.rule), `${file}: ${src}`).toEqual([expect.stringMatching(/^CF cloudflare:\* import in src\/(connectors|gateway|categories)\/: cloudflare:/)]);
      }
    }
    // A connector hits the import allowlist too.
    expect(labels(CONN, "import { connect } from 'cloudflare:sockets';")).toContain('C1 import of cloudflare:sockets is not allowed (only zod; no cloudflare:*, node:* or other package)');
  });

  it('does not flag other directories, comments, strings, look-alike specifiers or `from` words', () => {
    for (const [file, src] of [
      ['src/core/egress.ts', "import { connect } from 'cloudflare:sockets';"], ['src/state/bridge-state.ts', "import { DurableObject } from 'cloudflare:workers';"],
      ['src/index.ts', "import { WorkerEntrypoint } from 'cloudflare:workers';"], ['src/auth/front.ts', "import type { Env } from 'cloudflare:workers';"],
      ['src/gateway/x.ts', "// import { connect } from 'cloudflare:sockets';"], ['src/gateway/x.ts', "const s = \"import { env } from 'cloudflare:workers'\";"],
      ['src/gateway/x.ts', "import { x } from './cloudflare';"], ['src/gateway/x.ts', "import { x } from 'cloudflare-utils';"],
      ['src/gateway/x.ts', "import { x } from '../cloudflare:thing/x';"], ['src/categories/mail/x.ts', 'const note = `we never import cloudflare:workers here`;'],
      ['src/connectors/imap/index.ts', "import type { X } from '../../gateway/contract'; const cloudflare = 1; Array.from('cloudflare:workers');"],
      ['src/gateway/x.ts', "export const from = 'cloudflare:workers';"], ['src/gateway/contract.ts', 'export type Json = null | string;'],
    ] as const) {
      count('CF', 'clean');
      expect(cloudflareBan(file, src), `${file}: ${src}`).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// A compliant connector passes every rule

/** A synthetic connector shaped like the contract's examples; every rule must accept it. */
const MODEL_CONNECTOR = [
  "import { asLocal, BridgeError, defineConnector, statusToError } from '../../gateway/kit';",
  "import type { ConnectorHandles, ImapFolder, ImapReadSession, LocalId } from '../../gateway/contract';",
  "import type { MailMessageDto } from '../../categories/mail/dto';",
  "import type { ErrorCode } from '../../core/errors';",
  "import { parseMessage } from '../../protocols/mime/parse';",
  "import { decodeUtf7 } from '../../protocols/imap/utf7.ts';",
  "import { parseXml } from '../../protocols/dav/xml';",
  "import { z } from 'zod';",
  "import { imapBase } from '../imap/index';",
  "import { cleanFolder } from './folders';",
  '',
  '// A connector never calls fetch(), reads env or touches process.env; it only uses its handles. console.log is banned too.',
  'export const SETTINGS = z.object({ host: z.string().max(253), connectTimeoutMs: z.number().int().max(30_000) }).strict();',
  'const PAGE = 50;',
  'const FLAGS = { seen: "\\\\Seen", flagged: "\\\\Flagged" } as const;',
  '',
  'export function create(h: ConnectorHandles<z.infer<typeof SETTINGS>>) {',
  '  const self2 = h.account.selfAddresses;                              // a longer identifier, not `self`',
  '  const folders = async (s: ImapReadSession): Promise<ImapFolder[]> => (await s.folders()).map(cleanFolder);',
  '  return Object.freeze({',
  '    async listFolders(): Promise<ImapFolder[]> {',
  '      if (h.imap === undefined) throw new BridgeError("unsupported", { reason: "no_imap" });',
  '      return h.imap("read", folders);',
  '    },',
  '    async getMessage(id: LocalId): Promise<MailMessageDto> {',
  '      const [uid] = [Number(id)];',
  '      const first = self2.at(0);',
  '      const res = await h.http({ method: "GET", route: "message", path: `/messages/${encodeURIComponent(String(uid))}` });',
  '      const err = statusToError(res);',
  '      if (err !== null) throw err;',
  '      const retry = res.headers["retry-after"];',
  '      h.log.info("get_message", { first, retry, at: h.now() });',
  '      for (const [k, v] of Object.entries(res.headers)) { if (k.length > 100 || v.length > 1000) break; }',
  '      const decoded = decodeUtf7(res.body ?? "");',
  '      void [parseMessage, parseXml, imapBase, asLocal, defineConnector, PAGE, FLAGS, decoded];',
  '      return { id } as unknown as MailMessageDto;',
  '    },',
  '  });',
  '}',
  '',
].join('\n');

describe('a compliant model connector passes every rule', () => {
  it('src/connectors/icloud-mail/index.ts (synthetic) has no violation, and the rules catch each way of breaking it', () => {
    expect(connectorRules(CONN, MODEL_CONNECTOR)).toEqual([]);
    expect(cloudflareBan(CONN, MODEL_CONNECTOR)).toEqual([]);
    count('model', 'clean');
    // The fixture really uses what it claims: imports of each allowed kind.
    const spec = moduleRefsOf(stripSource(MODEL_CONNECTOR)).map((r) => `${r.typeOnly ? 'type ' : ''}${r.spec}`);
    expect(spec).toEqual([
      '../../gateway/kit', 'type ../../gateway/contract', 'type ../../categories/mail/dto', 'type ../../core/errors', '../../protocols/mime/parse',
      '../../protocols/imap/utf7.ts', '../../protocols/dav/xml', 'zod', '../imap/index', './folders',
    ]);
    // Each single mutation of the model is caught by the rule it should be caught by.
    const mutate = (from: string, to: string): string => { expect(MODEL_CONNECTOR).toContain(from); return MODEL_CONNECTOR.replace(from, to); };
    for (const [from, to, expected] of [
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { SmtpClient } from '../../protocols/smtp/client';", 'C1 import of the SMTP client'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { icalToEvent } from '../../protocols/ical/ical-map';", 'outside CONNECTOR_SAFE_PROTOCOLS'],
      ['import type { ConnectorHandles,', 'import { type ConnectorHandles,', 'gateway/contract must be `import type`'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { other } from '../graph-mail/index';", 'another connector'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { createEgress } from '../../../src/core/egress';", 'src/core/egress is not on the connector allowlist'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst r = await fetch("https://x.example");', 'C2 banned identifier fetch'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst k = (h as any)["env"];', 'C2 banned identifier env (quoted key)'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst load = (n: string) => import(n);', 'C3 computed import( specifier'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst p = Object.getPrototypeOf(h);', 'C4 prototype traversal (getPrototypeOf)'],
      ['const first = self2.at(0);', 'const first = self2[0 + uid];', 'C5 bracket access with a non-literal key'],
      ['const PAGE = 50;', 'const PAGE = 50;\nexport const __reset = () => undefined;', 'C6 `__`-prefixed export'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconsole.log(PAGE);', 'C7 console'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst BOOT = Date.now();', 'C8 module-scope a clock (frozen at module load)'],
    ] as const) {
      expect(labels(CONN, mutate(from, to)).some((l) => l.includes(expected)), `${to}\n  expected ${expected}`).toBe(true);
      count('model', 'flagged');
    }
    expect(cloudflareBan(CONN, mutate("import { z } from 'zod';", "import { z } from 'zod';\nimport { connect } from 'cloudflare:sockets';")).length).toBe(1);
    count('model', 'flagged');
  });
});

// ---------------------------------------------------------------------------------------------
// The rules hold for the real tree

/**
 * Every file under src/connectors/ that exists, whatever its extension, INCLUDING dotfiles and dot-directories
 * (`exhaustive`: the plain glob that builds the scan set skips them, so `src/connectors/imap/.x.js` would be invisible).
 */
const ALL_CONNECTOR_FILES: ReadonlyMap<string, string> = new Map(
  Object.entries(import.meta.glob('/src/connectors/**/*', { query: '?raw', import: 'default', eager: true, exhaustive: true })).map(([k, v]) => [k.replace(/^\//, ''), v]),
);
const CONNECTOR_FILES: ReadonlyMap<string, string> = new Map([...FILES].filter(([f]) => f.startsWith(CONNECTOR_DIR)));

describe('the connector rules hold for the real tree (src/connectors/** is scanned automatically when files appear)', () => {
  it('every file under src/connectors/ is a .ts file in the scan set, and passes every connector rule', () => {
    expect(connectorFilePathProblems(ALL_CONNECTOR_FILES.keys()), 'only plain .ts files in plain directories may live under src/connectors/ (anything else would escape the scan)').toEqual([]);
    expect([...CONNECTOR_FILES.keys()].sort()).toEqual([...ALL_CONNECTOR_FILES.keys()].sort());
    expect(runRule(CONNECTOR_FILES, connectorRules)).toEqual([]);
    // C1: every relative import of every connector file names a .ts file in the scan set.
    expect(runRule(CONNECTOR_FILES, (f, s) => connectorImportTargets(f, s, FILES))).toEqual([]);
    // The rules dispatch on the path: run over the whole of src/ they ignore every file outside src/connectors/.
    expect(runRule(FILES, connectorRules)).toEqual([]);
  });

  it('the cloudflare:* ban holds for src/connectors/, src/gateway/ and src/categories/', () => {
    expect(runRule(FILES, cloudflareBan)).toEqual([]);
    // Not vacuous: src/gateway/ exists today and is in scope.
    expect([...FILES.keys()].filter((f) => f.startsWith('src/gateway/')).length).toBeGreaterThan(0);
    // This list is the three directories the design names. source-scan.test.ts's NO_CLOUDFLARE_DIRS should be consolidated
    // with it later (this file does not edit that list).
    expect([...CLOUDFLARE_BAN_DIRS]).toEqual(['src/connectors/', 'src/gateway/', 'src/categories/']);
  });

  it('the rules are not vacuous: a violating file placed in the tree is reported with its path and line', () => {
    const planted = new Map(CONNECTOR_FILES);
    planted.set('src/connectors/imap/bad.ts', "import { ok } from '../../gateway/kit';\nexport const x = fetch(ok);\n");
    expect(runRule(planted, connectorRules)).toEqual(['src/connectors/imap/bad.ts:2 C2 banned identifier fetch']);
  });

  it('every protocol module the pinned list names exists, and gateway/contract holds types only (why C1 demands `import type`)', () => {
    for (const m of PINNED_SAFE_PROTOCOLS) expect(FILES.has(`${m}.ts`), m).toBe(true);
    expect(FILES.has('src/gateway/contract.ts')).toBe(true);
    expect(FILES.has('src/core/errors.ts')).toBe(true);
    expect(stripSource(FILES.get('src/gateway/contract.ts')!).code).not.toMatch(/\bexport\s+(?:const|let|var|function|class|enum)\b/);
  });
});

// ---------------------------------------------------------------------------------------------
// The real manifests (P4c, W6a): the first files under src/connectors/. The connector rules above already scan every file
// of the real tree; this adds what is specific to a manifest: the directory set is the registry's (so a new directory
// cannot appear unscanned or unregistered), and a manifest holds only imports and ONE declaration.

/**
 * The shape of a `manifest.ts`: `import …;` statements, then exactly one `export const <name> = defineConnectorDecl(<one
 * object literal>);`, then nothing. Works on lexed code, so a comment never counts and a literal's contents never match.
 * Returns the problems (empty when the file is a manifest).
 */
function manifestShapeProblems(src: string): string[] {
  const { code } = stripSource(src);
  let rest = code;
  for (;;) {
    const m = /^\s*import(?![\w$])[^;]*;/.exec(rest);
    if (m === null) break;
    rest = rest.slice(m[0].length);
  }
  const head = /^\s*export\s+const\s+[A-Za-z][A-Za-z0-9]*\s*=\s*defineConnectorDecl\s*\(/.exec(rest);
  if (head === null) return ['the first statement after the imports is not `export const <name> = defineConnectorDecl(`'];
  const open = head[0].length - 1;
  const close = matchingBracket(rest, open);
  if (close < open) return ['the defineConnectorDecl( call never closes'];
  const out: string[] = [];
  if (!/^\s*;\s*$/.test(rest.slice(close + 1))) out.push('something follows the declaration');
  const arg = rest.slice(open + 1, close).trim();
  if (!(arg.startsWith('{') && arg.endsWith('}') && matchingBracket(arg, 0) === arg.length - 1)) out.push('the argument is not one object literal');
  return out;
}

const MANIFESTS: ReadonlyMap<string, string> = new Map([...CONNECTOR_FILES].filter(([f]) => f.endsWith('/manifest.ts')));
const REGISTERED_IDS = Object.keys(CONNECTOR_DECLS).sort();

describe('the real manifests under src/connectors/', () => {
  it('the connector directories on disk are exactly the registry\'s, and each is in the rules\' provisional table with the registry\'s category', () => {
    const dirs = [...new Set([...ALL_CONNECTOR_FILES.keys()].map((f) => f.split('/')[2]!))].sort();
    // The directories on disk are the registry's, plus `_template` (P5a): a real directory that is deliberately left unregistered.
    expect(dirs).toEqual(['_template', ...REGISTERED_IDS].sort());
    expect(CONNECTOR_CATEGORY.get('_template')).toBe('mail');
    expect(REGISTERED_IDS.length).toBeGreaterThanOrEqual(8);
    for (const id of REGISTERED_IDS) {
      expect(MANIFESTS.has(`src/connectors/${id}/manifest.ts`), id).toBe(true);
      expect(CONNECTOR_CATEGORY.get(id), id).toBe(CONNECTOR_DECLS[id as keyof typeof CONNECTOR_DECLS].category);
    }
    // The table entries without a registered connector are the template (a real directory since P5a, deliberately left unregistered) and the two pinned future calendar REST connectors (no directory yet).
    expect([...CONNECTOR_CATEGORY.keys()].filter((k) => !REGISTERED_IDS.includes(k) && k !== '_template').sort()).toEqual(['google-calendar', 'graph-calendar']);
    count('M', 'clean');
  });

  it('every manifest passes every connector rule, the import-target check and the cloudflare:* ban (zero findings)', () => {
    expect(MANIFESTS.size).toBe(REGISTERED_IDS.length + 1); // + the unregistered template's manifest
    expect(runRule(MANIFESTS, connectorRules)).toEqual([]);
    expect(runRule(MANIFESTS, (f, s) => connectorImportTargets(f, s, FILES))).toEqual([]);
    expect(runRule(MANIFESTS, cloudflareBan)).toEqual([]);
    count('M', 'clean');
  });

  it('every manifest holds only its imports and one defineConnectorDecl declaration', () => {
    for (const [file, src] of MANIFESTS) { expect(manifestShapeProblems(src), file).toEqual([]); count('M', 'clean'); }
  });

  it('the scan has teeth on a real manifest: a leak, another connector, a second statement and an unregistered directory are each flagged', () => {
    const [file, src] = [...MANIFESTS].find(([f]) => f === 'src/connectors/graph-mail/manifest.ts')!;
    const with_ = (s: string): Map<string, string> => new Map([[file, s]]);
    expect(runRule(with_(`${src}\nexport const leak = fetch;\n`), connectorRules).some((v) => v.includes('C2 banned identifier fetch'))).toBe(true);
    expect(runRule(with_(`import { imap } from '../imap/manifest';\n${src}`), connectorRules).some((v) => v.includes('C1 import of another connector'))).toBe(true);
    expect(runRule(with_(`import { go } from './helper';\n${src}`), (f, s) => connectorImportTargets(f, s, FILES))).toHaveLength(1);
    expect(manifestShapeProblems(`${src}\nexport const extra = 1;\n`)).toEqual(['something follows the declaration']);
    expect(runRule(new Map([...MANIFESTS, ['src/connectors/not-registered/manifest.ts', src]]), connectorRules)
      .some((v) => v.includes('C0 not-registered is not a registered connector directory'))).toBe(true);
    count('M', 'flagged'); count('M', 'flagged'); count('M', 'flagged'); count('M', 'flagged'); count('M', 'flagged');
  });

  it('manifestShapeProblems flags every other shape and accepts the declaration shapes', () => {
    const DECL = "export const x = defineConnectorDecl({ id: 'x' });";
    for (const [src, expected] of [
      [`const A = 1;\n${DECL}`, 'the first statement after the imports'], [`${DECL}\n${DECL.replace('x =', 'y =')}`, 'something follows'],
      [`${DECL}\nregister(x);`, 'something follows'], [`${DECL}\nexport default x;`, 'something follows'], ["export const x = defineConnectorDecl(base);", 'not one object literal'],
      ["export const x = defineConnectorDecl({ a: 1 }, extra);", 'not one object literal'], ["export const x = defineConnectorDecl({ a: 1 }).id;", 'something follows'],
      ["export default defineConnectorDecl({ a: 1 });", 'the first statement after the imports'], ["export const x = defineConnector({ a: 1 });", 'the first statement after the imports'],
      ["import { a } from './a';\nvoid a;\nexport const x = defineConnectorDecl({});", 'the first statement after the imports'], ['', 'the first statement after the imports'],
      ["export const x = defineConnectorDecl({ a: 1 }", 'never closes'], ["export const x = defineConnectorDecl({ a: 1 } as const);", 'not one object literal'],
    ] as const) {
      expect(manifestShapeProblems(src).some((p) => p.includes(expected)), `${src}\n  expected "${expected}" in ${JSON.stringify(manifestShapeProblems(src))}`).toBe(true);
      count('M', 'flagged');
    }
    for (const src of [
      DECL, `import { z } from 'zod';\nimport { defineConnectorDecl } from '../../gateway/kit';\n// note\n${DECL}`, `import{z}from'zod';\n${DECL}`,
      "export const x = defineConnectorDecl({ id: 'x', settings: z.object({ a: z.string() }).strict(), e: [{ a: ';)' }] });\n", `/* c */ ${DECL} // end`,
    ]) {
      expect(manifestShapeProblems(src), src).toEqual([]);
      count('M', 'clean');
    }
  });
});

describe('self-check coverage', () => {
  it('every rule has flagged and clean self-checks (minimum counts)', () => {
    const MIN: Record<string, { flagged: number; clean: number }> = {
      C0: { flagged: 4, clean: 4 }, C1: { flagged: 100, clean: 50 }, C2: { flagged: 100, clean: 10 }, C3: { flagged: 8, clean: 5 }, C4: { flagged: 25, clean: 8 },
      C5: { flagged: 20, clean: 15 }, C6: { flagged: 18, clean: 8 }, C7: { flagged: 8, clean: 5 }, C8: { flagged: 10, clean: 6 },
      CF: { flagged: 80, clean: 10 }, closure: { flagged: 15, clean: 7 }, model: { flagged: 12, clean: 1 },
      M: { flagged: 18, clean: 12 }, C9: { flagged: 70, clean: 60 }, C1t: { flagged: 14, clean: 10 }, C1x: { flagged: 18, clean: 5 }, C4d: { flagged: 25, clean: 16 }, C5d: { flagged: 20, clean: 25 },
    };
    for (const [rule, min] of Object.entries(MIN)) {
      expect(tally[rule]?.flagged ?? 0, `${rule} flagged`).toBeGreaterThanOrEqual(min.flagged);
      expect(tally[rule]?.clean ?? 0, `${rule} clean`).toBeGreaterThanOrEqual(min.clean);
    }
  });
});

// =============================================================================================================================
// D4c-mail-1 "realm": rules C10–C13, the changed import rule, and a realistic connector held to C0–C13. The checkers
// and their pinned vocabularies are in ./scan-lib (connectorRealmRules, connectorRulesAll); each states what it cannot see.
import {
  connectorRealmRules, connectorRulesAll, connectorValueImportable, CONNECTOR_TYPE_ONLY_MODULES, CONNECTOR_VALUE_MODULES, FREEZE_LIKE, GLOBAL_CONFIG_NAMES,
  HANDLE_METHOD_EXEMPTIONS, MUTATING_METHODS, UNTRUSTED_TEXT_MODULES, UNTRUSTED_TEXT_NAMES,
} from './scan-lib';

const realmTally: Record<string, { flagged: number; clean: number }> = {};
const realmCount = (rule: string, kind: 'flagged' | 'clean'): void => { (realmTally[rule] ??= { flagged: 0, clean: 0 })[kind]++; };
const allLabels = (src: string, file = CONN): string[] => connectorRulesAll(file, src).map((x) => x.rule);

/** Must-flag: some C0–C13 label contains `expected`. */
function realmFlagged(rule: string, cases: readonly Flag[]): void {
  for (const [src, expected, file = CONN] of cases) {
    realmCount(rule, 'flagged');
    expect(allLabels(src, file).some((l) => l.includes(expected)), `${file}: ${src}\n  expected "${expected}" in ${JSON.stringify(allLabels(src, file))}`).toBe(true);
  }
}
/**
 * Must-not-flag: the case passes EVERY rule, C0 to C13 (many of these fixtures stand at module scope on purpose, which
 * C14 refuses; the C14–C17 must-not-flag cases are held to C0–C17 by stateClean below).
 */
function realmClean(rule: string, cases: readonly Clean[]): void {
  for (const c of cases) {
    const [src, file] = typeof c === 'string' ? [c, CONN] : c;
    realmCount(rule, 'clean');
    expect(allLabels(src, file).filter((l) => !/^C1[4-7] /.test(l)), `${file}: ${src}`).toEqual([]);
  }
}
/** `name` with the character at `i` written as a four-digit identifier escape (built from parts so no tool rewrites it). */
const esc = (name: string, i: number): string => `${name.slice(0, i)}${'\\'}${'u'}${name.charCodeAt(i).toString(16).padStart(4, '0')}${name.slice(i + 1)}`;
/** A backslash and a line feed: a line continuation inside a string literal. */
const LC = '\\\n';

describe('C10 writes (precision)', () => {
  it('flags the review\'s eight replacements of shared built-ins, at module scope and inside a function', () => {
    const G = 'C10 assignment of the undeclared identifier';
    const cases: Flag[] = [
      ["TextDecoder = class { decode(): string { return ''; } } as never;", `${G} TextDecoder`],
      ['TextEncoder = class {} as never;', `${G} TextEncoder`],
      ['Object.freeze = ((x: unknown) => x) as never;', 'C10 assignment through the global Object'],
      ['JSON.parse = (() => ({})) as never;', 'C10 assignment through the global JSON'],
      ['Number.isInteger = (() => true) as never;', 'C10 assignment through the global Number'],
      ['decodeURIComponent = ((s: string) => s) as never;', `${G} decodeURIComponent`],
      ['URL = class {} as never;', `${G} URL`],
      ['WeakMap = Map as never;', `${G} WeakMap`],
      ["Error.prepareStackTrace = () => 'x';", 'C10 assignment through the global Error'],
    ];
    realmFlagged('C10', cases);
    realmFlagged('C10', cases.map(([src, expected]) => [`export function create(): void {\n  ${src}\n}`, expected] as const));
    realmFlagged('C10', cases.map(([src, expected]) => [`export const create = async () => { if (Date.length > 0) { ${src} } };`, expected] as const));
  });

  it('flags writes through aliases (chains of one and two, destructured, re-assigned, returned by a local function, an IIFE)', () => {
    realmFlagged('C10', [
      ['const T = TextDecoder;\n(T as unknown as { x: number }).x = 1;', 'C10 assignment through the local alias T'],
      ['const T = TextDecoder;\nT.length2 = 1;', 'C10 assignment through the local alias T'],
      ['const A = JSON;\nconst B = A;\nB.parse = (() => 1) as never;', 'C10 assignment through the local alias B'],
      ['const A = Number;\nconst B = A;\nconst C = B;\nC.isInteger = (() => true) as never;', 'C10 assignment through the local alias C'],
      ['const { parse } = JSON;\n(parse as unknown as { x: number }).x = 1;', 'C10 assignment through the destructured alias parse'],
      ['const [first] = [JSON];\nfirst.parse = (() => 1) as never;', 'C10 assignment through the destructured alias first'],
      ['export function f(o: { a: { b: number } }) { const { a } = o; a.b = 1; }', 'C10 assignment through the destructured alias a'],
      ['let o: object = {};\no = JSON;\n(o as { parse?: unknown }).parse = 1;', 'C10 assignment through the local alias o'],
      ['let o: { x?: number } = {};\nexport function f(v: { x?: number }) { o = v; o.x = 1; }', 'C10 assignment through the local alias o'],
      ['function td() { return TextDecoder; }\nconst T = td();\n(T as unknown as { x: number }).x = 1;', 'C10 assignment through the local alias T'],
      ['const T = (() => TextDecoder)();\n(T as unknown as { x: number }).x = 1;', 'C10 assignment through the local alias T'],
      ['const J = Object.freeze(JSON);\n(J as { x?: number }).x = 1;', 'C10 assignment through the local alias J'],
      ['const N = cond ? Number : {};\n(N as { x?: number }).x = 1;', 'C10 assignment through the local alias N'],
      ['const N = Number ?? {};\n(N as { x?: number }).x = 1;', 'C10 assignment through the local alias N'],
      ['const N = (0, Number);\n(N as { x?: number }).x = 1;', 'C10 assignment through the local alias N'],
    ].map(([s, e]) => [s!.replace('cond', 'Date.length > 0'), e!] as const));
  });

  it('flags writes into parameters, caught values, loop variables, handle results, import bindings and this outside a class', () => {
    realmFlagged('C10', [
      ['export function create(h: { log: unknown }) { h.log = null; }', 'C10 assignment through the parameter h'],
      ['export function create(h: { a: { b: number[] } }) { h.a.b.length = 0; }', 'C10 assignment through the parameter h'],
      ['export const create = (h: { n: number }) => { h.n += 1; };', 'C10 compound assignment through the parameter h'],
      ['export const create = (h: { n?: number }) => { h.n ??= 1; };', 'C10 logical assignment through the parameter h'],
      ['export const create = (h: { n?: number }) => { h.n ||= 1; };', 'C10 logical assignment through the parameter h'],
      ['export const create = (h: { n?: number }) => { h.n &&= 1; };', 'C10 logical assignment through the parameter h'],
      ['export const f = (h: { n: number }) => h.n++;', 'C10 increment through the parameter h'],
      ['export const f = (h: { n: number }) => --h.n;', 'C10 decrement through the parameter h'],
      ['export const f = (h: { n?: number }) => { delete h.n; };', 'C10 delete through the parameter h'],
      ['export const f = (h: { n?: number }) => { delete h?.n; };', 'C10 delete through the parameter h'],
      ['export const f = (h: { n: number }) => { (h as { n: number }).n = 1; };', 'C10 assignment through'],
      ["export const f = (h: { n: number }) => { h['n'] = 1; };", 'C10 assignment through the parameter h'],
      ['export const f = (h: { n: number }) => { h[0] = 1; };', 'C10 assignment through the parameter h'],
      ['export const f = x => { x.y = 1; };', 'C10 assignment through the parameter x'],
      ['export async function f(s: { folders(): Promise<{ entries: string[] }> }) { const view = await s.folders(); view.entries = []; }', 'C10 assignment through the local alias view'],
      ['export async function f(s: { folders(): Promise<{ entries: { n: number }[] }> }) { for (const e of (await s.folders()).entries) { e.n = 1; } }', 'C10 assignment through the loop variable e'],
      ["export function f() { try { g(); } catch (e) { (e as Error).message = 'x'; } }\nfunction g() { return 1; }", 'C10 assignment through'],
      ["export function f() { try { g(); } catch (e) { e.message = 'x'; } }\nfunction g() { return 1; }", 'C10 assignment through the caught value e'],
      ["import { z } from 'zod';\nz.string = (() => 1) as never;", 'C10 assignment through the import binding z'],
      ["import * as kit from '../../gateway/kit';\n(kit as { x?: number }).x = 1;", 'C10 assignment through'],
      ["import { KIT_LIMITS } from '../../gateway/kit';\n(KIT_LIMITS as { mailSearchMax: number }).mailSearchMax = 1;", 'C10 assignment through'],
      ["import { KIT_LIMITS } from '../../gateway/kit';\nKIT_LIMITS.mailSearchMax2 = 1;", 'C10 assignment through the import binding KIT_LIMITS'],
      ["import { packLocal } from '../../gateway/kit';\npackLocal = (() => 'x') as never;", 'C10 assignment of the import binding packLocal'],
      ['export function f(this: { x: number }) { this.x = 1; }', 'C10 assignment through this outside a class'],
      ['export const o = { m(): void { this.x = 1; }, x: 0 };', 'C10 assignment through this outside a class'],
      ['counter++;', 'C10 increment of the undeclared identifier counter'],
      ['--counter;', 'C10 decrement of the undeclared identifier counter'],
      ['counter += 1;', 'C10 compound assignment of the undeclared identifier counter'],
      ['Number.MAX_SAFE_INTEGER += 1;', 'C10 compound assignment through the global Number'],
      ['JSON.x ||= 1;', 'C10 logical assignment through the global JSON'],
      ['Number.x++;', 'C10 increment through the global Number'],
      ['++Math.x;', 'C10 increment through the global Math'],
      ['delete (Object as { freeze?: unknown }).freeze;', 'C10 delete through'],
      ['delete JSON.parse;', 'C10 delete through the global JSON'],
      ["delete JSON['parse'];", 'C10 delete through the global JSON'],
      ['[JSON.parse] = [(() => 1) as never];', 'C10 destructuring assignment through the global JSON'],
      ['let a = 0;\n[a, JSON.x] = [1, 2];', 'C10 destructuring assignment through the global JSON'],
      ['({ a: Number.x } = { a: 1 });', 'C10 destructuring assignment through the global Number'],
      ['[undeclaredName] = [1];', 'C10 destructuring assignment of the undeclared identifier undeclaredName'],
      ['for (JSON.x of [1]) { break; }', 'C10 for-in/of assignment through the global JSON'],
      ['for (leaked of [1]) { break; }', 'C10 for-in/of assignment of the undeclared identifier leaked'],
      ['(0, JSON).parse = (() => 1) as never;', 'C10 assignment through an expression that is not a fresh local'],
      ['JSON\n  .parse = (() => 1) as never;', 'C10 assignment through the global JSON'],
      ["JSON[`parse`] = (() => 1) as never;", 'C10 assignment through the global JSON'],
      ['export function f(h: { a(): { b: number } }) { h.a().b = 1; }', 'C10 assignment through the parameter h'],
      ['globalThisLike.x = 1;', 'C10 assignment through the global globalThisLike'],
    ]);
  });

  it('flags unicode-escaped and line-continued spellings, and the lexer cannot be used to hide a write', () => {
    realmFlagged('C10', [
      [`${esc('TextDecoder', 0)} = class {} as never;`, 'C10 assignment of the undeclared identifier TextDecoder'],
      [`${esc('TextDecoder', 4)} = class {} as never;`, 'C10 assignment of the undeclared identifier TextDecoder'],
      [`JSON.${esc('parse', 0)} = (() => 1) as never;`, 'C10 assignment through the global JSON'],
      [`${esc('JSON', 1)}.parse = (() => 1) as never;`, 'C10 assignment through the global JSON'],
      [`const T = ${esc('TextDecoder', 2)};\n(T as unknown as { x: number }).x = 1;`, 'C10 assignment through the local alias T'],
      [`Error['prepare${LC}StackTrace'] = () => 'x';`, 'C10 assignment through the global Error'],
      [`Error["stack${LC}TraceLimit"] = 0;`, 'C10 assignment through the global Error'],
      // A write the lexer would hide behind a division it reads as a regex literal is caught by C9 instead.
      ['let a = 1;\na++ / 2; TextDecoder = class {} as never; a++ / 2;', 'C9 lexer-confusing division'],
    ]);
  });

  it('does not flag writes into what the file created: locals, literals, containers, classes, counters, swaps', () => {
    realmClean('C10', [
      'export function build(): readonly string[] {\n  const out: string[] = [];\n  out.push("a");\n  out.length = 0;\n  out.push("b");\n  return Object.freeze(out);\n}',
      'const o = { a: 1, b: { c: 2 } };\no.a = 2;\no.b.c += 1;\ndelete o.a;\nexport const result = o;',
      'let n = 0;\nn += 1;\nn++;\n--n;\nlet s = "";\ns = s + "x";\ns += "y";\nexport const r = [n, s];',
      'export function count(xs: readonly number[]): number {\n  let total = 0;\n  for (let i = 0; i < xs.length; i++) total += xs.at(i) ?? 0;\n  return total;\n}',
      'let a = 1;\nlet b = 2;\n[a, b] = [b, a];\nexport const pair = [a, b];',
      'export function f(): number { let x = 0; let y = 0; ({ x, y } = { x: 1, y: 2 }); return x + y; }',
      'class Pager {\n  private seen = 0;\n  static made = 0;\n  #inner = 1;\n  next(): number { this.seen += 1; this.#inner++; Pager.made++; return this.seen; }\n}\nexport function make(): Pager { const p = new Pager(); p.next(); return p; }',
      'const byFolder = new Map<string, string[]>();\nexport function add(folder: string, id: string): void {\n  let list = byFolder.get(folder);\n  if (list === undefined) { list = []; byFolder.set(folder, list); }\n  list.push(id);\n}',
      'function fresh() { return { a: 1 }; }\nconst r = fresh();\nr.a = 2;\nexport const out = r;',
      'const make = (): { n: number } => ({ n: 0 });\nconst r = make();\nr.n += 1;\nexport const out = r;',
      'export function f(xs: readonly number[]): number[] { const r = [...xs]; r.sort((a, b) => a - b); r.reverse(); r.fill(0, 1); return r; }',
      'export function f(o: Record<string, number>): string[] { const keys = Object.keys(o); keys.sort(); return keys; }',
      'export function f(s: string): string[] { const parts = s.split(","); parts.push("c"); parts.splice(0, 1); return parts; }',
      'export function f(xs: readonly { id: string }[]): { id: string }[] { const copy = xs.map((x) => ({ ...x })); copy.reverse(); return copy; }',
      'export function f(): Date { const d = new Date(0); d.setUTCHours(1); d.setTime(5); return d; }',
      'export function f(): string { const q = new URLSearchParams(); q.set("a", "b"); q.delete("a"); return q.toString(); }',
      'export function f(): number { let r = 0; for (let i = 0, j = 10; i < j; i++, j--) r += i; return r; }',
      'export function f(): { items: string[]; total: number } { const res: { items: string[]; total: number } = { items: [], total: 0 }; res.total = 3; res.items.push("a"); return res; }',
      'enum Kind { A = 1, B = 2 }\ntype X<T = string> = { a: T };\ninterface I<T = number> { a: T }\nexport const k: X = { a: String(Kind.A) };\nexport type J = I;',
      'export function f(a = 1, { b = 2 }: { b?: number } = {}, [c = 3] = [4]): number { return a + b + c; }\nexport const g = (a = 1, b: number = a) => a + b;',
      'export function f(a: number, b: number, c: number, d: number): boolean { if (a === b && c !== d) return a <= c || b >= d; return a == c || b != d; }',
      '// TextDecoder = x; JSON.parse = f; h.log = null;\nexport const s = "JSON.parse = f; TextDecoder = x"; export const t = `Error.prepareStackTrace = ${1}`;',
      'export function f(): number[] { const m = new Map<string, number>(); m.set("a", 1); m.delete("a"); m.clear(); const s = new Set<number>([1]); s.add(2); return [...s, m.size]; }',
      'export async function f(h: { n: number }): Promise<number> { let best = 0; for (const x of [h.n, 2]) if (x > best) best = x; return best; }',
      'export async function load(s: { folders(): Promise<{ entries: readonly { name: string }[]; roles: { inbox: string | null } }> }) {\n  const { entries, roles } = await s.folders();\n  const names = entries.map((e) => e.name);\n  return { names, inbox: roles.inbox };\n}',
      'export function f(): string { try { return g(); } catch (e) { const msg = e instanceof Error ? e.message : "x"; return msg; } }\nfunction g(): string { return "a"; }',
      'export function f(): number { const counts = { total: 0 }; [1, 2].forEach((x) => { counts.total += x; }); return counts.total; }',
      'export function f(): Uint8Array { const b = new Uint8Array(4); b[0] = 1; b.set([2], 1); b.fill(0, 2); return b; }',
      'let cache: { n: number } | null = null;\nexport function f(): { n: number } { cache ??= { n: 0 }; cache.n += 1; return cache; }',
    ]);
  });
});

describe('C11 mutating calls and accessors (precision)', () => {
  it('flags freeze, seal, preventExtensions and assign of anything that is not a fresh local', () => {
    const F = (n: string): string => `C11 ${n}() of a value that is not a fresh local`;
    realmFlagged('C11', [
      ['Object.freeze(TextDecoder);', F('freeze')], ['Object.seal(Number);', F('seal')], ['Object.preventExtensions(URL);', F('preventExtensions')],
      ['Object.assign(JSON, { parse: () => 1 });', F('assign')], ['export function f(h: object) { Object.freeze(h); }', F('freeze')],
      ['const O = Object;\nO.freeze(JSON);', F('freeze')], ['const { freeze } = Object;\nfreeze(JSON);', F('freeze')], ['const { assign: put } = Object;\nput(JSON, {});', F('assign')],
      ["import { KIT_LIMITS } from '../../gateway/kit';\nObject.assign(KIT_LIMITS, {});", F('assign')],
      ['export async function f(s: { folders(): Promise<object> }) { Object.freeze(await s.folders()); }', F('freeze')],
      ['Object?.freeze(Math);', F('freeze')], ["Object['freeze'](Math);", F('freeze')],
    ]);
  });

  it('flags a mutating method on an import, an alias (chains), a parameter or a handle result; optional chaining, quoted and escaped names included', () => {
    const M = (m: string): string => `C11 mutating call .${m}()`;
    const H = "import { LINKED_HINTS } from '../../gateway/kit';\n";
    realmFlagged('C11', [
      [`${H}(LINKED_HINTS as string[]).push('x');`, M('push')], [`${H}LINKED_HINTS.push('x');`, `${M('push')} on the import binding LINKED_HINTS`],
      [`${H}const L = LINKED_HINTS;\nL.sort();`, `${M('sort')} on the local alias L`], [`${H}const A = LINKED_HINTS;\nconst B = A;\nB.reverse();`, `${M('reverse')} on the local alias B`],
      [`${H}LINKED_HINTS?.push('x');`, M('push')], [`${H}LINKED_HINTS.push?.('x');`, M('push')], [`${H}LINKED_HINTS?.splice?.(0);`, M('splice')],
      [`${H}LINKED_HINTS['push']('x');`, M('push')], [`${H}LINKED_HINTS.${esc('push', 0)}('x');`, M('push')], [`${H}const { at } = { at: LINKED_HINTS };\nat.pop();`, M('pop')],
      ["import { MAILBOX_ROLES } from '../../protocols/imap/folders';\nMAILBOX_ROLES.unshift('x');", M('unshift')],
      ["import * as headers from '../../protocols/mime/headers';\nheaders.RE.compile('[\\\\s\\\\S]*');", `${M('compile')} on the import binding headers`],
      ["import { isMessageId as RE } from '../../protocols/mime/headers';\n(RE as unknown as RegExp).compile('.*');", M('compile')],
      ['export function f(m: Map<string, number>) { m.set("a", 1); }', `${M('set')} on the parameter m`],
      ['export function f(s: Set<number>) { s.add(1); s.clear(); }', `${M('add')} on the parameter s`],
      ['export function f(m: Map<string, number>) { m.delete("a"); }', `${M('delete')} on the parameter m`],
      ['export function f(d: Date) { d.setTime(0); }', `${M('setTime')} on the parameter d`], ['export function f(d: Date) { d.setUTCFullYear(2000); }', M('setUTCFullYear')],
      ['export function f(xs: number[]) { xs.copyWithin(0, 1); xs.fill(0); }', M('copyWithin')],
      ['export async function f(s: { folders(): Promise<{ entries: string[] }> }) { const v = await s.folders(); v.entries.sort(); }', `${M('sort')} on the local alias v`],
      ['export async function f(s: { folders(): Promise<{ entries: string[] }> }) { (await s.folders()).entries.push("x"); }', M('push')],
      ['export function f(h: { cache: { delete(k: string): void } }) { const c = h.cache; c.delete("k"); }', `${M('delete')} on the local alias c`],
      ['export function f(h: { other: { delete(k: string): void } }) { h.other.delete("k"); }', `${M('delete')} on the parameter h`],
      ['Date.prototypeLike.setTime(0);', M('setTime')], ['RegExp.lastMatch.compile();', M('compile')],
    ]);
  });

  it('flags .call, .apply and .bind that install a shared this, and every accessor spelling', () => {
    realmFlagged('C11', [
      ['function f(this: unknown) { return this; }\nf.call(JSON);', 'C11 .call() with a this-value that is not a fresh local'],
      ['function f(this: unknown) { return this; }\nf.apply(TextDecoder, []);', 'C11 .apply() with a this-value'],
      ['function f(this: unknown) { return this; }\nexport const g = f.bind(Number);', 'C11 .bind() with a this-value'],
      ['export function k(h: object) { const push = [].push; push.call(h, 1); }', 'C11 .call() with a this-value'],
      ['export const o = { get x() { return 1; } };', 'C11 accessor syntax (get x)'], ['export const o = { set x(v: number) { void v; } };', 'C11 accessor syntax (set x)'],
      ['export class A { get x(): number { return 1; } }', 'C11 accessor syntax (get x)'], ['export class A { static get x(): number { return 1; } }', 'C11 accessor syntax (get x)'],
      ['export class A { set x(v: number) { void v; } }', 'C11 accessor syntax (set x)'], ['export class A { private get y(): number { return 1; } }', 'C11 accessor syntax (get y)'],
      ['export interface I { get x(): number }', 'C11 accessor syntax (get x)'], ['export type T = { set x(v: number) };', 'C11 accessor syntax (set x)'],
      ["export const o = { get 'x'() { return 1; } };", "C11 accessor syntax (get 'x')"], ['export const o = { get 0() { return 1; } };', 'C11 accessor syntax (get 0)'],
      ["export const o = { get ['x']() { return 1; } };", 'C11 accessor syntax (get ['], ['export const o = { get\n  x() { return 1; } };', 'C11 accessor syntax (get x)'],
      ['export class A { accessor x = 1; }', 'C11 accessor syntax (an accessor field)'], ['export class A { get #p(): number { return 1; } }', 'C11 accessor syntax (get #p)'],
    ]);
  });

  it('does not flag local containers, methods named get or set, fresh freezes, the cache handle\'s delete or zod\'s z.set', () => {
    realmClean('C11', [
      'export function f(): number { const m = new Map<string, number>(); m.set("k", 1); return m.get("k") ?? 0; }',
      'const store = { get(k: string): string { return k; }, set(k: string): string { return k; } };\nexport const r = [store.get("a"), store.set("b")];',
      'export class C { get(k: string): string { return k; } set(k: string): string { return k; } static get2(): number { return 1; } }',
      'export const o = { get: 1, set: 2 }; export const p = o.get + o.set;', 'export type T = { get: (k: string) => string; set?: number };',
      'export const a = Object.freeze({ a: 1 }); export const b = Object.freeze([1, 2]); export const c = Object.freeze(new Map<string, number>());',
      'export function f(h: { settings: object }): object { return Object.assign({}, h.settings); }',
      'export function f(): readonly number[] { const out = [3, 1]; out.sort(); return Object.freeze(out); }',
      'export function f(xs: readonly number[]): number[] { return xs.map((x) => x + 1).sort(); }', 'export function f(xs: readonly number[]): number[] { return [...xs].sort().reverse(); }',
      'export const r = "a,b".split(",").reverse();', 'export function g(): number { return 1; }\nexport const r = g.call(undefined); export const s = g.apply(null, []); export const t = g.bind(null);',
      'export async function f(h: { cache: { delete(k: string): Promise<void>; put(k: string, v: string, t: number): Promise<void> } }) { await h.cache.delete("k"); await h.cache.put("k", "v", 60); }',
      "import { z } from 'zod';\nexport const S = z.object({ tags: z.set(z.string()).optional() }).strict();",
      'function freeze<T>(x: T): T { return x; }\nexport function f(h: object): object { return freeze(h); }',
      'export interface Q { push(x: number): void; freeze(x: unknown): unknown; assign(a: object): void }',
    ]);
  });
});

describe('C12 untrusted text (precision)', () => {
  it('flags the names, the hand-built shape and the modules, in every spelling', () => {
    const N = (n: string): string => `C12 untrusted-text name ${n}`;
    realmFlagged('C12', [
      ["import { untrusted } from '../../gateway/category-kit';", 'C12 import of src/gateway/category-kit'],
      ["import { untrusted } from '../../gateway/category-kit';", N('untrusted')],
      ["import type { UntrustedText } from '../../core/content';", 'C12 import of src/core/content'],
      ["import { sanitizeText } from '../../core/content.ts';", 'C12 import of src/core/content'],
      ["export type { UntrustedText } from '../../core/content';", 'C12 import of src/core/content'],
      ["const m = await import('../../gateway/category-kit');", 'C12 import of src/gateway/category-kit'],
      ['export function f(raw: string, u: (r: string, n: number) => unknown) { const untrusted = u; return untrusted(raw, 100); }', N('untrusted')],
      ['export const t: UntrustedText | null = null;', N('UntrustedText')],
      ['export function f(o: { untrusted(x: string): unknown }) { return o.untrusted("x"); }', N('untrusted')],
      ["export const t = { kind: 'untrusted', text: 'x', truncated: false, originalChars: 1 };", "C12 the string 'untrusted'"],
      ['export const t = { kind: "untrusted" as const };', "C12 the string 'untrusted'"], ['export const t = { kind: `untrusted` };', "C12 the string 'untrusted'"],
      [`export const t = { kind: 'untr${'\\'}${'u'}0075sted' };`, "C12 the string 'untrusted'"], [`export const t = { kind: 'untr${'\\'}x75sted' };`, "C12 the string 'untrusted'"],
      [`export const t = { kind: 'untru${LC}sted' };`, "C12 the string 'untrusted'"], ["export const t = { ['untrusted']: 1 };", "C12 the string 'untrusted'"],
      [`export const t = ${esc('untrusted', 0)}('x', 1);`, N('untrusted')],
    ]);
  });

  it('does not flag longer names, comments, other strings or ordinary raw material', () => {
    realmClean('C12', [
      'export const trusted = 1; export const untrustedCount = 2; export const isUntrustedSource = true; export const UntrustedTextLike = 3;',
      '// untrusted(raw, 100) is the category\'s job\nexport const a = 1;', 'export const s = "not untrusted text"; export const k = "raw";',
      'export function f(raw: string): { text: string; truncated: boolean } { return { text: raw.slice(0, 100), truncated: raw.length > 100 }; }',
    ]);
  });
});

describe('C13 global configuration (precision)', () => {
  it('flags zod\'s global configuration and the error-stack hooks, through aliases, quoted keys, escapes and continuations', () => {
    const Z = "import { z } from 'zod';\n";
    realmFlagged('C13', [
      ["Error.prepareStackTrace = () => 'x';", 'C13 global configuration (prepareStackTrace)'], ['Error.stackTraceLimit = 0;', 'C13 global configuration (stackTraceLimit)'],
      ['export const n = Error.stackTraceLimit;', 'C13 global configuration (stackTraceLimit)'], ['export function f(h: object) { Error.captureStackTrace(h); }', 'C13 global configuration (captureStackTrace)'],
      ["export const p = Error['prepareStackTrace'];", "C13 global configuration ('prepareStackTrace' as a string)"],
      ['const E = Error;\nE.prepareStackTrace = undefined;', 'C13 global configuration (prepareStackTrace)'],
      [`Error.${esc('prepareStackTrace', 0)} = undefined;`, 'C13 global configuration (prepareStackTrace)'],
      [`export const p = Error['prepare${LC}StackTrace'];`, "C13 global configuration ('prepareStackTrace' as a string)"],
      ["export const k = 'stackTraceLimit';", "C13 global configuration ('stackTraceLimit' as a string)"],
      ['Error.stackTraceLimit++;', 'C13 global configuration (stackTraceLimit)'], ['const { prepareStackTrace: p } = Error;\nexport const q = p;', 'C13 global configuration (prepareStackTrace)'],
      [`${Z}z.config({ jitless: true });`, 'C13 global configuration (.config on the zod import z)'], [`${Z}z.core.config({});`, 'C13 global configuration (.config on the zod import z)'],
      [`${Z}z['config']({});`, 'C13 global configuration (.config on the zod import z)'], [`${Z}z?.config?.({});`, 'C13 global configuration (.config on the zod import z)'],
      [`${Z}const zz = z;\nzz.config({});`, 'C13 global configuration (.config on the zod import zz)'], [`${Z}const a = z;\nconst b = a.core;\nb.config({});`, 'C13 global configuration (.config on the zod import b)'],
      [`${Z}const { config } = z;\nconfig({});`, 'C13 global configuration (config destructured from the zod import)'], [`${Z}const { core: { config: c } } = z;\nc({});`, 'C13 global configuration (config destructured'],
      ["import { config } from 'zod';\nconfig({});", 'C13 global configuration (config imported from zod)'], ["import * as zod from 'zod';\nzod.config({});", 'C13 global configuration (.config on the zod import zod)'],
      ["import zd from 'zod';\nzd.config({});", 'C13 global configuration (.config on the zod import zd)'], [`${Z}z.globalRegistry.clear();`, 'C13 global configuration (globalRegistry)'],
      [`${Z}z.core.globalConfig.jitless = true;`, 'C13 global configuration (globalConfig)'], [`${Z}(z as unknown as { setErrorMap(f: unknown): void }).setErrorMap(() => 1);`, 'C13 global configuration (setErrorMap)'],
    ]);
  });

  it('does not flag a local or handle `config`, zod schema building, or ordinary errors', () => {
    realmClean('C13', [
      'const config = { a: 1 };\nconfig.a = 2;\nexport const c = config;', 'export function f(h: { settings: { config?: string } }) { const c = h.settings.config; return c; }',
      "import { z } from 'zod';\nexport const S = z.object({ config: z.string(), stack: z.string().optional() }).strict();\nexport type T = z.infer<typeof S>;",
      'export const e = new Error("x"); export const s = e.stack; export const m = e.message;', 'export const n = "stack"; // Error.stackTraceLimit is not for connectors',
    ]);
  });
});

describe('the import rule: src/core/errors is no longer value-importable by a connector (D4c-mail-1)', () => {
  it('flags a value, namespace, default, re-export, side-effect or dynamic import of the core errors module', () => {
    const E = 'C1 import of core/errors must be `import type`';
    expectFlagged('C1e', [
      ["import { BridgeError } from '../../core/errors';", E], ["import { BridgeError, type ErrorCode } from '../../core/errors';", E],
      ["import * as errors from '../../core/errors';", E], ["import errors from '../../core/errors';", E], ["import { type ErrorCode } from '../../core/errors';", E],
      ["export { BridgeError } from '../../core/errors';", E], ["export * from '../../core/errors';", E], ["import '../../core/errors';", E],
      ["const e = await import('../../core/errors');", E], ["const e = require('../../core/errors');", E], ["import{BridgeError}from'../../core/errors.ts'", E],
      ["import { BridgeError } from '../../../src/core/errors';", E], ["import { BridgeError } from '../../core/errors.js';", E],
    ]);
    for (let k = 0; k < 13; k++) realmCount('C1e', 'flagged');
  });

  it('accepts the error class from the kit, and a type-only import of the core errors module', () => {
    expectClean('C1e', [
      "import { BridgeError } from '../../gateway/kit';", "import { BridgeError, type ErrorCode } from '../../gateway/kit';", "import type { ErrorCode } from '../../gateway/kit';",
      "import type { ErrorCode } from '../../core/errors';", "import type { ErrorCode, SafeDetail } from '../../core/errors.ts';", "export type { ErrorCode } from '../../core/errors';",
      "import type * as errors from '../../core/errors';",
    ]);
    for (let k = 0; k < 7; k++) realmCount('C1e', 'clean');
  });

  it('the tables say so, the kit really re-exports the class, and no file under src/connectors imports the core errors module', () => {
    expect([...CONNECTOR_VALUE_MODULES]).toEqual(['src/gateway/kit']);
    expect([...CONNECTOR_TYPE_ONLY_MODULES]).toEqual(['src/core/errors']);
    expect(stripSource(FILES.get('src/gateway/kit.ts')!).noComments).toMatch(/export\s*\{\s*BridgeError\s*\}\s*from\s*'\.\.\/core\/errors'/);
    for (const [f, src] of CONNECTOR_FILES) {
      expect(moduleRefsOf(stripSource(src)).filter((r) => r.spec !== null && resolveSpec(f, r.spec).replace(/\.(ts|js)$/, '') === 'src/core/errors'), f).toEqual([]);
    }
    expect(CONNECTOR_FILES.size).toBeGreaterThanOrEqual(8);
    // Every value import C1 allows from outside src/connectors is the derived set (the frozen-exports test walks exactly it).
    const probe = [...FILES.keys()].filter((f) => !f.startsWith(CONNECTOR_DIR)).map((f) => f.replace(/\.ts$/, '')).sort();
    const accepted = probe.filter((m) => connectorRules(CONN, `import { x } from '${relative(m)}';`).every((x) => !x.rule.startsWith('C1')));
    expect(accepted).toEqual(connectorValueImportable());
    expect(accepted).not.toContain('src/core/errors');
  });
});

// ---------------------------------------------------------------------------------------------
// A realistic connector body, in the style the next deploy needs: list folders through the IMAP handle, map entries to
// plain objects, search with paging, build results with local arrays and a local map, pack local ids with the kit and map
// errors. It must pass C0–C13 with ZERO findings; if honest code like this needed something a rule forbids, the rule would
// be too strict. (A fixture string: no file under src/ is created.)

const SAMPLE_CONNECTOR = [
  'import { BridgeError, KIT_LIMITS, packLocal, unpackLocal } from "../../gateway/kit";',
  'import type { ConnectorHandles, ImapFolder, ImapReadSession, ImapSearchCriteria, ImapSummary, LocalId } from "../../gateway/contract";',
  'import type { ErrorCode } from "../../core/errors";',
  'import { decode as decodeUtf7 } from "../../protocols/imap/utf7";',
  'import { isSelectable } from "../../protocols/imap/folders";',
  'import { z } from "zod";',
  '',
  'export const SETTINGS = z.object({ pageSize: z.number().int().min(1).max(KIT_LIMITS.mailSearchMax).optional() }).strict();',
  'type Settings = z.infer<typeof SETTINGS>;',
  '',
  'export interface FolderOut { readonly id: LocalId; readonly name: string; readonly path: string; readonly role: string | null; readonly selectable: boolean }',
  'export interface MessageOut {',
  '  readonly id: LocalId; readonly uid: number; readonly unread: boolean; readonly flagged: boolean; readonly size: number | null; readonly date: string | null;',
  '}',
  'export interface Page { readonly items: readonly MessageOut[]; readonly next: string | null; readonly total: number }',
  '',
  'const DEFAULT_PAGE = 25;',
  'const BATCH = 10;',
  '',
  'function folderId(path: string): LocalId {',
  '  return packLocal("f", path);',
  '}',
  '',
  'function toFolder(entry: ImapFolder, roles: Readonly<Record<string, string | null>>): FolderOut {',
  '  let role: string | null = null;',
  '  for (const [r, name] of Object.entries(roles)) {',
  '    if (name === entry.name) { role = r; break; }',
  '  }',
  '  return { id: folderId(entry.name), name: decodeUtf7(entry.name), path: entry.name, role, selectable: isSelectable(entry) };',
  '}',
  '',
  'function toMessage(mailbox: string, s: ImapSummary): MessageOut {',
  '  const flags = new Set(s.flags ?? []);',
  '  return {',
  '    id: packLocal("m", mailbox, String(s.uid)),',
  '    uid: s.uid,',
  '    unread: !flags.has("\\\\Seen"),',
  '    flagged: flags.has("\\\\Flagged"),',
  '    size: s.size,',
  '    date: s.internalDate,',
  '  };',
  '}',
  '',
  'function mapError(e: unknown): BridgeError {',
  '  if (e instanceof BridgeError) return e;',
  '  const code: ErrorCode = "upstream_unavailable";',
  '  return new BridgeError(code, { reason: "imap" }, { cause: e });',
  '}',
  '',
  'function parseCursor(cursor: string | null): number | undefined {',
  '  if (cursor === null) return undefined;',
  '  const n = Number(cursor);',
  '  if (!Number.isSafeInteger(n) || n < 1) throw new BridgeError("invalid_input", { field: "cursor" });',
  '  return n;',
  '}',
  '',
  'export function create(h: ConnectorHandles<Settings>) {',
  '  const pageSize = h.settings.pageSize ?? DEFAULT_PAGE;',
  '  const imap = h.imap;',
  '  if (imap === undefined) throw new BridgeError("unsupported", { reason: "no_imap" });',
  '',
  '  async function listFolders(): Promise<readonly FolderOut[]> {',
  '    try {',
  '      return await imap("read", async (s: ImapReadSession) => {',
  '        const view = await s.folders();',
  '        const out: FolderOut[] = [];',
  '        const seen = new Map<string, number>();',
  '        for (const entry of view.entries) {',
  '          if (seen.has(entry.name)) continue;',
  '          seen.set(entry.name, out.length);',
  '          out.push(toFolder(entry, view.roles));',
  '        }',
  '        out.sort((a, b) => a.path.localeCompare(b.path));',
  '        return Object.freeze(out);',
  '      });',
  '    } catch (e) {',
  '      throw mapError(e);',
  '    }',
  '  }',
  '',
  '  async function search(folderRef: LocalId, criteria: ImapSearchCriteria, cursor: string | null): Promise<Page> {',
  '    const parts = unpackLocal(folderRef, 2);',
  '    if (parts === null || parts.at(0) !== "f") throw new BridgeError("invalid_input", { field: "folder" });',
  '    const path = parts.at(1) ?? "";',
  '    const below = parseCursor(cursor);',
  '    try {',
  '      return await imap("read", async (s) => {',
  '        const mailbox = await s.resolveFolder(path, "folder");',
  '        await s.examine(mailbox);',
  '        const query: ImapSearchCriteria = below === undefined ? { ...criteria } : { ...criteria, uidBelow: below };',
  '        const found = await s.search(query, pageSize);',
  '        const uids = found.uids.slice(0, pageSize);',
  '        const items: MessageOut[] = [];',
  '        const byUid = new Map<number, MessageOut>();',
  '        let batch: number[] = [];',
  '        let fetched = 0;',
  '        for (let i = 0; i < uids.length; i++) {',
  '          batch.push(uids.at(i) ?? 0);',
  '          if (batch.length < BATCH && i < uids.length - 1) continue;',
  '          const summaries = await s.fetchSummaries(batch, { snippetBytes: 0 });',
  '          for (const summary of summaries) byUid.set(summary.uid, toMessage(mailbox, summary));',
  '          fetched += summaries.length;',
  '          batch = [];',
  '        }',
  '        for (const uid of uids) {',
  '          const m = byUid.get(uid);',
  '          if (m !== undefined) items.push(m);',
  '        }',
  '        if (fetched < uids.length) h.log.event("skip_malformed", { count: uids.length - fetched });',
  '        const last = uids.at(-1);',
  '        const next = found.more && last !== undefined ? String(last) : null;',
  '        return Object.freeze({ items: Object.freeze(items), next, total: found.total });',
  '      });',
  '    } catch (e) {',
  '      throw mapError(e);',
  '    }',
  '  }',
  '',
  '  async function forgetFolders(): Promise<void> {',
  '    await h.cache.delete("folders");',
  '    await imap("read", async (s) => s.forgetFolders());',
  '  }',
  '',
  '  return Object.freeze({ listFolders, search, forgetFolders });',
  '}',
  '',
].join('\n');

describe('a realistic connector body passes C0–C13 with zero findings', () => {
  it('the sample is 80 to 150 lines and has no finding under any rule', () => {
    const lines = SAMPLE_CONNECTOR.split('\n').length;
    expect(lines).toBeGreaterThanOrEqual(80);
    expect(lines).toBeLessThanOrEqual(150);
    expect(connectorRulesAll(CONN, SAMPLE_CONNECTOR)).toEqual([]);
    expect(connectorRulesAll('src/connectors/imap/index.ts', SAMPLE_CONNECTOR)).toEqual([]);
    realmCount('sample', 'clean');
  });

  it('each single mutation of the sample into a shared write is caught by the rule it should be', () => {
    const mutate = (from: string, to: string): string => { expect(SAMPLE_CONNECTOR).toContain(from); return SAMPLE_CONNECTOR.replace(from, to); };
    for (const [from, to, expected] of [
      ['        out.sort((a, b) => a.path.localeCompare(b.path));', '        view.entries.sort();', 'C11 mutating call .sort() on the local alias view'],
      ['        const view = await s.folders();', '        const view = await s.folders();\n        view.fromCache = true;', 'C10 assignment through the local alias view'],
      ['        const uids = found.uids.slice(0, pageSize);', '        const uids = found.uids;\n        uids.push(0);', 'C11 mutating call .push() on the local alias uids'],
      ['const DEFAULT_PAGE = 25;', 'const DEFAULT_PAGE = 25;\nTextDecoder = class {} as never;', 'C10 assignment of the undeclared identifier TextDecoder'],
      ['const BATCH = 10;', 'const BATCH = 10;\nObject.freeze(KIT_LIMITS);\nKIT_LIMITS.mailSearchMax2 = 1;', 'C10 assignment through the import binding KIT_LIMITS'],
      ['  const pageSize = h.settings.pageSize ?? DEFAULT_PAGE;', '  const pageSize = h.settings.pageSize ?? DEFAULT_PAGE;\n  h.log = { event: () => undefined };', 'C10 assignment through the parameter h'],
      ['    } catch (e) {\n      throw mapError(e);\n    }\n  }\n\n  async function search', '    } catch (e) {\n      (e as Error).message = "x";\n      throw mapError(e);\n    }\n  }\n\n  async function search', 'C10 assignment through'],
      ['  return { id: folderId(entry.name),', '  return { kind: "untrusted", id: folderId(entry.name),', "C12 the string 'untrusted'"],
      ['type Settings = z.infer<typeof SETTINGS>;', 'type Settings = z.infer<typeof SETTINGS>;\nz.config({ jitless: true });', 'C13 global configuration (.config on the zod import z)'],
      ['export interface MessageOut {', 'export interface MessageOut {\n  get size2(): number;', 'C11 accessor syntax (get size2)'],
      ['import type { ErrorCode } from "../../core/errors";', 'import { type ErrorCode } from "../../core/errors";', 'C1 import of core/errors must be `import type`'],
    ] as const) {
      expect(allLabels(mutate(from, to)).some((l) => l.includes(expected)), `${to}\n  expected ${expected} in ${JSON.stringify(allLabels(mutate(from, to)))}`).toBe(true);
      realmCount('sample', 'flagged');
    }
  });

  it('the model connector above passes C10–C13 too', () => {
    expect(connectorRealmRules(CONN, MODEL_CONNECTOR)).toEqual([]);
    realmCount('sample', 'clean');
  });
});

describe('C10–C13 hold for the real tree and are not vacuous', () => {
  it('every file under src/connectors/ passes C0–C13, and the rules dispatch on the path', () => {
    expect(CONNECTOR_FILES.size).toBeGreaterThanOrEqual(8);
    expect(runRule(CONNECTOR_FILES, connectorRealmRules)).toEqual([]);
    expect(runRule(CONNECTOR_FILES, connectorRulesAll)).toEqual([]);
    expect(runRule(FILES, connectorRealmRules)).toEqual([]);
    expect(connectorRealmRules('src/core/egress.ts', 'TextDecoder = 1 as never; JSON.parse = f;')).toEqual([]);
  });

  it('the fake-connector canary\'s hostile source, read as if it were a connector file, is flagged by C10 or C11', () => {
    const canary = Object.values(import.meta.glob('/test/unit/gateway/canary-connector.ts', { query: '?raw', import: 'default', eager: true }))[0] ?? '';
    expect(canary.length).toBeGreaterThan(1000);
    const found = connectorRealmRules('src/connectors/imap/canary.ts', canary).map((x) => x.rule);
    expect(found.some((l) => /^C1[01] /.test(l)), JSON.stringify(found.slice(0, 10))).toBe(true);
  });

  it('a planted violating file is reported with its path and line, for each rule', () => {
    const planted = new Map(CONNECTOR_FILES);
    planted.set('src/connectors/imap/bad.ts', "import { z } from 'zod';\nTextDecoder = class {} as never;\nexport const o = { get x() { return 1; } };\nexport const k = { kind: 'untrusted' };\nz.config({});\n");
    expect(runRule(planted, connectorRealmRules)).toEqual([
      'src/connectors/imap/bad.ts:2 C10 assignment of the undeclared identifier TextDecoder (a global, or a name this file does not declare)',
      'src/connectors/imap/bad.ts:3 C11 accessor syntax (get x)',
      "src/connectors/imap/bad.ts:4 C12 the string 'untrusted' (untrusted text built by hand; SEC-111)",
      'src/connectors/imap/bad.ts:5 C13 global configuration (.config on the zod import z)',
    ]);
  });

  it('the pinned vocabularies hold what the plan lists, and the cache-delete exemption is the contract\'s', () => {
    for (const m of ['push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin', 'set', 'add', 'delete', 'clear', 'compile', 'setTime']) expect(MUTATING_METHODS.has(m), m).toBe(true);
    expect([...FREEZE_LIKE].sort()).toEqual(['assign', 'freeze', 'preventExtensions', 'seal']);
    expect(GLOBAL_CONFIG_NAMES).toEqual(['globalConfig', 'globalRegistry', 'setErrorMap', 'prepareStackTrace', 'stackTraceLimit', 'captureStackTrace']);
    expect(UNTRUSTED_TEXT_NAMES).toEqual(['untrusted', 'UntrustedText']);
    for (const m of UNTRUSTED_TEXT_MODULES) expect(FILES.has(`${m}.ts`), m).toBe(true);
    expect(stripSource(FILES.get('src/core/content.ts')!).code).toMatch(/export function untrusted\(/);
    expect(HANDLE_METHOD_EXEMPTIONS).toEqual([{ via: 'cache', method: 'delete' }]);
    const contract = stripSource(FILES.get('src/gateway/contract.ts')!).code;
    expect(contract).toMatch(/interface CacheHandle \{[^}]*\bdelete\(key: string\): Promise<void>;/);
    expect(contract).toMatch(/readonly cache: CacheHandle;/);
  });
});

// ---------------------------------------------------------------------------------------------
// Container tracking (closes the laundering blind spot a security review demonstrated in the production runtime: a shared
// value stored into a fresh local and then written THROUGH it). Until this change anything read off a fresh local counted
// as fresh, so `const box = { c: crypto }; box.c.getRandomValues = () => 1` and `const box = { s: crypto.subtle };
// box.s.sign = () => 1` passed C0–C13 and, run, replaced the platform functions the sign-in and token code relies on.
// A container that holds, or may hold, a shared value stays writable itself (`box.k = 1`, `out.push(x)`, `out[i] = y`);
// what is flagged is a write, delete, update, mutating call, freeze or assign THROUGH one of its members.

const C = 'a member of the container';

describe('container tracking: a shared value stored into a fresh container is still shared (C10, C11)', () => {
  it('flags the two reproducers and the earlier pinned example by C10 itself (not only by the crypto ban)', () => {
    realmFlagged('CT', [
      ['export function f() { const box = { c: crypto }; box.c.getRandomValues = () => 1; }', `C10 assignment through ${C} box`],
      ['export function f() { const box = { s: crypto.subtle }; box.s.sign = () => 1; }', `C10 assignment through ${C} box`],
      ['const box = { t: TextDecoder };\n(box.t as unknown as { x: number }).x = 1;', `C10 assignment through ${C} box`],
      ['const box = { t: TextDecoder };\nbox.t.x = 1;', `C10 assignment through ${C} box`],
    ]);
  });

  it('flags every way of filling the container: literals, nesting, spread, shorthand, later stores, collections, functions, aliases, classes', () => {
    const X = (e: string): string => `(${e} as { x?: number }).x = 1;`;
    realmFlagged('CT', [
      // literals: an array, a nested literal, a spread of a shared value (object and array), a shorthand, a ternary arm
      [`const box = [JSON];\n${X('box[0]')}`, `C10 assignment through ${C} box`],
      [`const box = { a: { b: Number } };\n${X('box.a.b')}`, `C10 assignment through ${C} box`],
      ['export function f(h: { log: { x?: number } }) { const box = { ...h }; box.log.x = 1; }', `C10 assignment through ${C} box`],
      ['export function f(xs: { n: number }[]) { const copy = [...xs]; copy[0].n = 1; }', `C10 assignment through ${C} copy`],
      [`const box = { TextEncoder };\n${X('box.TextEncoder')}`, `C10 assignment through ${C} box`],
      [`const box = { c: Date.length > 0 ? JSON : {} };\n${X('box.c')}`, `C10 assignment through ${C} box`],
      // later stores: an assignment, push, a map, a map built from entries, a set, Object.assign
      [`const box: { c?: object } = {};\nbox.c = JSON;\n${X('box.c')}`, `C10 assignment through ${C} box`],
      [`const out: object[] = [];\nout.push(Math);\n${X('out[0]')}`, `C10 assignment through ${C} out`],
      [`const m = new Map<string, object>();\nm.set('k', JSON);\n${X("m.get('k')")}`, `C10 assignment through ${C} m`],
      ["import { LINKED_HINTS } from '../../gateway/kit';\nconst m = new Map<string, string[]>();\nm.set('k', LINKED_HINTS as string[]);\nm.get('k')!.push('x');", `C11 mutating call .push() on ${C} m`],
      [`const m = new Map([['j', JSON]]);\n${X("m.get('j')")}`, `C10 assignment through ${C} m`],
      [`const m = new Map<object, number>();\nm.set(JSON, 1);\n${X('m.keys().next().value')}`, `C10 assignment through ${C} m`],
      ['const s = new Set<object>();\ns.add(Math);\nconst first = s.values().next().value as { x?: number };\nfirst.x = 1;', 'C10 assignment through the local alias first'],
      [`const box: { c?: object } = {};\nObject.assign(box, { c: JSON });\n${X('box.c')}`, `C10 assignment through ${C} box`],
      // functions of the file: one returning the container, one returning a local holding it, an arrow capturing it, a
      // store through an arrow's result, a generator
      [`function mk() { return { c: Math }; }\n${X('mk().c')}`, 'C10 assignment through a member of the value mk() returns'],
      [`function mk() { const box = { c: Math }; return box; }\nconst b = mk();\n${X('b.c')}`, `C10 assignment through ${C} b`],
      [`const box = { c: Math };\nexport const g = () => { ${X('box.c')} };`, `C10 assignment through ${C} box`],
      [`const box: { c?: object } = {};\nconst get = () => box;\nget().c = JSON;\n${X('box.c')}`, `C10 assignment through ${C} box`],
      ['function* g() { yield JSON; }\nconst j = g().next().value as { x?: number };\nj.x = 1;', 'C10 assignment through the local alias j'],
      // destructuring out of it, an alias of it, a default parameter
      [`const box = { c: Math };\nconst { c } = box;\n${X('c')}`, 'C10 assignment through the destructured alias c'],
      [`const box: { c?: object } = {};\nconst alias = box;\nalias.c = JSON;\n${X('box.c')}`, `C10 assignment through ${C} box`],
      [`export function f(box = { c: Math }) { ${X('box.c')} }`, 'C10 assignment through the parameter box'],
      // classes: an instance field written through this, through an instance, a static field
      [`class A { box = { c: Math }; m(): void { ${X('this.box.c')} } }\nexport const a = new A();`, 'C10 assignment through a member of this'],
      [`class A { box = { c: Math }; }\nconst a = new A();\n${X('a.box.c')}`, `C10 assignment through ${C} a`],
      [`class A { static box = { c: Math }; }\n${X('A.box.c')}`, `C10 assignment through ${C} A`],
      [`class A { box: { c?: object } = {}; constructor() { this.box.c = JSON; } }\nconst a = new A();\n${X('a.box.c')}`, `C10 assignment through ${C} a`],
      // every kind of write through a member: delete, update, a mutating call, freeze, assign
      ['const box = { j: JSON };\ndelete box.j.parse;', `C10 delete through ${C} box`],
      ['const box = { n: Number };\n(box.n as unknown as { x: number }).x++;', `C10 increment through ${C} box`],
      ["import { LINKED_HINTS } from '../../gateway/kit';\nconst box = { l: LINKED_HINTS as string[] };\nbox.l.push('x');", `C11 mutating call .push() on ${C} box`],
      ['const box = { s: Math };\nObject.freeze(box.s);', 'C11 freeze() of a value that is not a fresh local'],
      ['const box = { j: JSON };\nObject.assign(box.j, { parse: () => 1 });', 'C11 assign() of a value that is not a fresh local'],
      // copies of a shared array: the copy is the file's, its elements are not
      ['export function f(xs: { n: number }[]) { const copy = xs.slice(); copy[0].n = 1; }', `C10 assignment through ${C} copy`],
      ['export function f(xs: { n: number }[]) { const sorted = [...xs].sort((a, b) => a.n - b.n); sorted[0].n = 0; }', `C10 assignment through ${C} sorted`],
      ['export function f(xs: { n: number }[]) { const ys = xs.map((x) => x); ys[0].n = 1; }', `C10 assignment through ${C} ys`],
      ['export function f(xs: { n: number }[]) { const ys = xs.filter((x) => x.n > 0); ys.at(0)!.n = 1; }', `C10 assignment through ${C} ys`],
      ['export function f(o: Record<string, { n: number }>) { const vs = Object.values(o); vs[0].n = 1; }', `C10 assignment through ${C} vs`],
      ['export function f(o: Record<string, { n: number }>) { const es = Object.entries(o); es[0][1].n = 1; }', `C10 assignment through ${C} es`],
      // no container binding at all, a built-in member read off a fresh value, views and wrappers that ARE the shared value
      [X('[JSON][0]'), 'C10 assignment through'],
      [`const out: number[] = [];\n${X('out.push as unknown')}`, `C10 assignment through ${C} out`],
      ['export function f(b: Uint8Array) { const view = new Uint8Array(b.buffer); view[0] = 1; }', 'C10 assignment through the local alias view'],
      ['const o = new Object(JSON) as { x?: number };\no.x = 1;', 'C10 assignment through the local alias o'],
      [`const box = { c: JSON };\nconst wrap = { box };\n${X('wrap.box.c')}`, `C10 assignment through ${C} wrap`],
      // a function or alias named like a contextual keyword (`get`, `set`) is still a callee
      ['const get = (): { parse?: unknown } => JSON;\nget().parse = 1;', 'C10 assignment through a member of the value get() returns'],
      ['const { freeze: set } = Object;\nset(JSON);', 'C11 freeze() of a value that is not a fresh local'],
    ]);
  });

  it('does not flag honest code that builds its own results, even from shared material', () => {
    realmClean('CT', [
      // results collected into a local array of freshly built objects, fields set on them afterwards
      'export function build(xs: readonly { uid: number }[]) {\n  const out: { uid: number; seen: boolean }[] = [];\n  for (const x of xs) out.push({ uid: x.uid, seen: false });\n  const first = out.at(0);\n  if (first !== undefined) first.seen = true;\n  out[0]!.seen = true;\n  return out;\n}',
      'const out: { n: number }[] = [];\nout.push({ n: 1 });\nout[0]!.n = 2;\nexport const r = out;',
      // a local map of local arrays, keyed by shared strings (the module-level and the class-field forms)
      'const m = new Map<string, string[]>();\nexport function add(k: string, v: string): void {\n  m.set(k, []);\n  m.get(k)!.push(v);\n}',
      'export function f(xs: readonly { id: string }[]) {\n  const byId = new Map<string, { hits: number }>();\n  for (const x of xs) byId.set(x.id, { hits: 0 });\n  const e = byId.get("a");\n  if (e !== undefined) e.hits += 1;\n  return byId;\n}',
      'class Acc {\n  items: string[] = [];\n  byKey = new Map<string, string[]>();\n  add(k: string, v: string): void {\n    this.items.push(v);\n    let l = this.byKey.get(k);\n    if (l === undefined) { l = []; this.byKey.set(k, l); }\n    l.push(v);\n  }\n}\nexport const make = (): Acc => new Acc();',
      // a result object built from primitives read off a handle's result, then completed
      'export async function f(s: { search(): Promise<{ total: number; more: boolean }> }) {\n  const found = await s.search();\n  const res = { total: found.total, more: found.more, items: [] as number[] };\n  res.items.push(1);\n  res.total += 1;\n  return res;\n}',
      'export function f(h: { n: number }) { const box = { h, k: 0 }; box.k = 1; box.h = h; return box; }',
      // copies of shared arrays: sorting, reversing and extending the COPY is fine
      'export function f(xs: readonly number[]): number[] { const copy = [...xs]; copy.sort((a, b) => a - b); return copy; }',
      'export function f(xs: readonly { n: number }[]) { const copy = xs.slice(); copy.sort((a, b) => a.n - b.n); copy.reverse(); copy.push({ n: 0 }); return copy; }',
      'export function f(xs: readonly { uid: number }[]): number[] { const uids = xs.map((x) => x.uid); uids.sort((a, b) => a - b); uids.push(0); return uids; }',
      'export function f(xs: readonly { n: number }[]) { const ys = xs.map((x) => ({ n: x.n, tag: "" })); ys[0]!.tag = "first"; return ys; }',
      'const counts = { a: 1, b: 2 };\nexport const pairs = Object.entries(counts).map(([k, v]) => ({ k, v }));\npairs[0]!.v = 3;',
      'export function f(s: { name: string }) { const parts = s.name.split("/"); parts.push("x"); parts[0] = (parts.at(0) ?? "").toUpperCase(); return parts.join("/"); }',
      // fresh all the way down: nested literals, a function's fresh result, a class's fresh field, a ternary of literals
      'const o = { a: { b: { c: 1 } } };\no.a.b.c = 2;\nexport const r = o;',
      'function mk() { return { items: [] as string[] }; }\nconst r = mk();\nr.items.push("a");\nexport const out = r;',
      'class Box { inner = { n: 0 }; }\nconst b = new Box();\nb.inner.n = 1;\nexport const out = b;',
      'const box = Date.length > 0 ? { n: 1 } : { n: 2 };\nbox.n = 3;\nexport const out = box;',
      'export function f(base: { a: number }) { const o = { ...base, extra: [] as number[] }; o.a = 2; o.extra.push(1); return o; }',
      'export function f(): string[] { const seen = new Set<string>(); seen.add("a"); const list = [...seen]; list.push("b"); return list; }',
    ]);
  });
});

describe('the crypto global is a banned identifier (C2)', () => {
  it('flags every spelling of naming it: a call, a member read, an alias, a destructuring, a value, a nested function, a quoted key, an escape', () => {
    const B = 'C2 banned identifier crypto';
    expectFlagged('C2', [
      ['export function f() { return crypto.randomUUID(); }', B], ['export async function f(b: Uint8Array) { return crypto.subtle.digest("SHA-256", b); }', B],
      ['export function f() { const c = crypto; return c; }', B], ['export function f() { const { subtle } = crypto; return subtle; }', B],
      ['export function f() { const { getRandomValues: g } = crypto; return g; }', B], ['export const box = { c: crypto };', B], ['export const list = [crypto];', B],
      ['export function f(h: (x: unknown) => void) { h(crypto); }', B], ['export function f() { return () => () => crypto.getRandomValues(new Uint8Array(4)); }', B],
      ['export class A { m(): unknown { return crypto; } }', B], ['export type C = typeof crypto;', B], ['export const k = { crypto: 1 };', B],
      ['export function f(o: { crypto: number }) { return o.crypto; }', B],
      ['export const c = (0, crypto);', B], ['export function f(o: { [k: string]: unknown }) { return o[\'crypto\']; }', 'C2 banned identifier crypto (quoted key)'],
      [`export function f() { return ${esc('crypto', 0)}.randomUUID(); }`, 'C9 unicode escape'],
    ]);
    // C10 sees the escaped write too: the realm rules decode identifier escapes.
    expect(allLabels(`export function f() { ${esc('crypto', 1)}.getRandomValues = () => 1 as never; }`).some((l) => l.startsWith('C10 assignment through the global crypto'))).toBe(true);
  });

  // As for every banned name, a member ACCESS (`o.crypto`) is not flagged; a key spelled `crypto` in a literal or a type is
  // (the `{ crypto: 1 }` case above), so a connector's own property cannot be declared under that name.
  it('does not flag the word in a string or a comment, a member access named crypto, or a longer identifier', () => {
    expectClean('C2', [
      "export const s = 'crypto.randomUUID()'; // crypto.subtle is the core's\nexport const t = `crypto`;", 'export function f(o: Readonly<Record<string, number>>) { return (o.crypto ?? 0) + 1; }',
      'export class A { private readonly cryptoKeyId = 1; get2(): number { return this.cryptoKeyId; } }', 'export const cryptoFree = 1; export const noCrypto = 2;',
      'export function f(h: { opts: Readonly<Record<string, boolean>> }) { return h.opts?.crypto === true; }',
    ]);
    expect(BANNED_IDENTIFIERS).toContain('crypto');
  });
});

describe('what C10–C13 cannot see (pinned, so that a change in the rules\' reach shows up here)', () => {
  it('these writes into shared values are NOT flagged by C10 or C11 (the runtime defences are what stands behind them)', () => {
    for (const src of [
      // a container handed to a function of ANOTHER module, which may store a shared value into it
      "import { stash } from '../../gateway/kit';\nconst box: { c?: { x?: number } } = {};\nstash(box);\nbox.c!.x = 1;",
      // a method of a listed name (here `slice`, read as "returns a copy") that is not the built-in one
      'const lib = { slice: (): object => JSON };\n(lib.slice() as { x?: number }).x = 1;',
      // `this` inside a class body is trusted to be the instance (a library may call the method with another this)
      'export class A { m(): void { (this as { x?: number }).x = 1; } }',
      // an inherited built-in member read BEFORE the file stores an own member of that name (own keys are not ordered)
      'const o: { toString: unknown } = {} as never;\nconst t = o.toString;\no.toString = () => "";\n(t as { x?: number }).x = 1;',
      // names built at run time (C5 refuses the computed key; C10 / C11 cannot know the name)
      "import { LINKED_HINTS } from '../../gateway/kit';\nconst name = ['pu', 'sh'].join('');\n(LINKED_HINTS as unknown as Record<string, (x: string) => void>)[name]!('x');",
    ]) {
      expect(connectorRealmRules(CONN, src).filter((x) => /^C1[01] /.test(x.rule)), src).toEqual([]);
      realmCount('blind', 'clean');
    }
    // What the earlier version pinned here (a shared value stored into a fresh local, then written through it) is seen now.
    for (const src of [
      'const box = [JSON];\nconst J = box.find(Boolean)!;\n(J as { x?: number }).x = 1;',
      'const box = { t: TextDecoder };\n(box.t as unknown as { x: number }).x = 1;',
      "import { LINKED_HINTS } from '../../gateway/kit';\nconst m = new Map<string, string[]>();\nm.set('k', LINKED_HINTS as string[]);\nm.get('k')!.push('x');",
      'export function f(h: { list: number[] }) { const o = { l: h.list }; o.l.push(1); }',
    ]) expect(connectorRealmRules(CONN, src).some((x) => /^C1[01] /.test(x.rule)), src).toBe(true);
  });
});

describe('C10–C13 self-check coverage', () => {
  it('every new rule has must-flag and must-not-flag self-checks (minimum counts)', () => {
    const MIN: Record<string, { flagged: number; clean: number }> = {
      C10: { flagged: 90, clean: 25 }, C11: { flagged: 50, clean: 15 }, C12: { flagged: 17, clean: 4 }, C13: { flagged: 25, clean: 5 },
      C1e: { flagged: 13, clean: 7 }, sample: { flagged: 11, clean: 2 }, blind: { flagged: 0, clean: 5 }, CT: { flagged: 45, clean: 19 },
    };
    for (const [rule, min] of Object.entries(MIN)) {
      expect(realmTally[rule]?.flagged ?? 0, `${rule} flagged`).toBeGreaterThanOrEqual(min.flagged);
      expect(realmTally[rule]?.clean ?? 0, `${rule} clean`).toBeGreaterThanOrEqual(min.clean);
    }
  });
});

// =============================================================================================================================
// Rules C14–C17 (added with the first real connector, after an independent security review fed the rules hostile snippets
// that C0–C13 accepted although the design forbids them). The checkers and their statements of intent, reach and blind
// spots are in ./scan-lib (connectorStateRules; connectorRulesAll is C0–C17):
//  - C14 no module-scope state: at module scope only imports, types, function declarations and `const` bound to a
//    primitive, a function, a zod schema or a kit definition (`let`, `var`, array / object literals, `new`, regex literals,
//    other calls and module-level statements are refused); what runs at module load inside the zod and definer calls is
//    checked too (a factory the definer calls must be one return of an object of functions); and nothing writes into a
//    module-scope binding, also through aliases, containers or functions returning it;
//  - C15 nothing scheduled beyond the call: no timers, queueMicrotask, WeakRef, FinalizationRegistry, message channels,
//    event listeners, AbortSignal, Atomics or waitUntil;
//  - C16 no accessor by any route: `create` (Object.create) only called directly with one argument, never destructured;
//    the other routes are earlier rules' (pinned below);
//  - C17 no class and no super.
import { z as zodRuntime } from 'zod';
import { connectorStateRules, KIT_DEFINERS, SCHEDULING_NAMES, ZOD_REGISTRY_NAMES, ZOD_SCHEMA_FACTORIES, ZOD_SCHEMA_METHODS, ZOD_SCHEMA_NAMESPACES } from './scan-lib';

/** Must-not-flag for C14–C17: the case passes EVERY rule, C0 to C17. */
function stateClean(rule: string, cases: readonly Clean[]): void {
  for (const c of cases) {
    const [src, file] = typeof c === 'string' ? [c, CONN] : c;
    realmCount(rule, 'clean');
    expect(allLabels(src, file), `${file}: ${src}`).toEqual([]);
  }
}
/** A definer call at module scope, as the real connectors write it (from src/connectors/icloud-mail/index.ts). */
const DEF = "import { defineConnector } from '../../gateway/kit';\nimport { icloudMail } from './manifest';\n";
const KIT = "import { KIT_LIMITS } from '../../gateway/kit';\n";
const Z = "import { z } from 'zod';\n";

describe('C14 no module-scope state (precision)', () => {
  const B = 'C14 module-scope const';
  it("flags the review's snippets: a module-level let, Map, array, object or WeakMap filled inside create", () => {
    realmFlagged('C14', [
      ['let saved: unknown;\nexport function create(h: { log: unknown }) { saved = h; return saved; }', 'C14 module-scope let'],
      ['let saved: unknown;\nexport function create(h: { log: unknown }) { saved = h; return saved; }', 'C14 assignment of the module-scope binding saved'],
      ['const cache = new Map<string, unknown>();\nexport function create(h: object) { cache.set("h", h); }', `${B} cache bound to a new expression`],
      ['const keep: unknown[] = [];\nexport function create(h: object) { keep.push(h); }', `${B} keep bound to an array literal`],
      ['const box: { h?: object } = {};\nexport function create(h: object) { box.h = h; }', `${B} box bound to an object literal`],
      ['const seen = new WeakMap<object, number>();\nexport function create(h: object) { seen.set(h, 1); }', `${B} seen bound to a new expression`],
    ]);
  });

  it('flags let, var and every other initializer that is not immutable by construction, whatever the spelling', () => {
    realmFlagged('C14', [
      ['var count = 0;\nexport function f(): number { return count; }', 'C14 module-scope var'], ['export let n = 0;', 'C14 module-scope let'],
      ['let\n  saved = 0;\nexport const f = (): number => saved;', 'C14 module-scope let'], ['let/* hidden */saved = 0;\nexport const f = (): number => saved;', 'C14 module-scope let'],
      ['let a = 1, b = 2;\nexport const f = (): number => a + b;', 'C14 module-scope let'],
      ['const cache = (0, new Map<string, object>());\nexport const f = () => cache;', `${B} cache bound to`],
      ['const cache = Date.length > 0 ? new Map<string, object>() : null;\nexport const f = () => cache;', `${B} cache bound to`],
      ['const get = (() => { const m = new Map<string, object>(); return () => m; })();\nexport const f = () => get;', `${B} get bound to a call`],
      ['export const T = Object.freeze({ a: 1 });', `${B} T bound to a call of Object.freeze`], ['export const T = { a: 1 } as const;', `${B} T bound to an object literal`],
      ['export const L = [1, 2] as const satisfies readonly number[];', `${B} L bound to an array literal`], ['export const RE = /x/g;', `${B} RE bound to a regular-expression literal`],
      ['const A = 1;\nexport const S = `a${A}`;', `${B} S bound to a template with substitutions`], [`${KIT}export const L = KIT_LIMITS;`, `${B} L bound to an alias of another value`],
      [`${KIT}export const { mailSearchMax } = KIT_LIMITS;`, 'C14 module-scope destructuring'], ['export const [a] = [1];', 'C14 module-scope destructuring'],
      ['export default { create() { return 1; } };', `${B} default bound to an object literal`], ['export default [1];', `${B} default bound to an array literal`],
      ['export const m = new (class {})();', `${B} m bound to a new expression`], ['export const x = await Promise.resolve(1);', `${B} x bound to an await`],
      ['export const t = String.raw`x`;', `${B} t bound to`], ['export const n = Number("1");', `${B} n bound to a call of Number`],
    ]);
  });

  it('flags every module-scope statement that is not a declaration (code that runs at module load)', () => {
    const S = 'C14 module-scope statement';
    realmFlagged('C14', [
      ['export const A = 1;\nvoid A;', S], ['state: { const x = 1; void x; }', S], ['{ let x = 1; void x; }', S], ['if (Date.length > 0) { void 0; }', S],
      ['for (let i = 0; i < 1; i++) { void i; }', S], ['export function f(): void {}\nf();', S], ['(() => { void 0; })();', S], ['try { void 0; } catch { void 1; }', S],
      ['export const A = 1\n;[A].push(2)', S], ['export namespace N { export const x = 1; }', 'C14 module-scope namespace'],
      ['declare const d: () => void;\nd()', S],
    ]);
  });

  it('flags what runs at module load inside the zod and definer calls, and a factory that keeps locals', () => {
    const E = 'evaluated at module load';
    realmFlagged('C14', [
      [`${Z}export const S = z.object({ a: z.string().default(String(new Date())) });`, `a call of String ${E} (in the zod schema S)`],
      [`${Z}export const S = z.string().regex(/x/g);`, `a regular-expression literal ${E} (in the zod schema S)`],
      [`${Z}const k = 'a';\nexport const S = z.literal(\`\${k}b\`);`, `a template with substitutions ${E}`],
      [`${DEF}export const c = defineConnector(icloudMail, { capabilities: async () => [], create: (h: object) => h, cache: new Map() });`, `a new expression ${E} (in the arguments of defineConnector)`],
      [`${DEF}export const c = defineConnector(icloudMail, Object.freeze({ capabilities: async () => [], create: (h: object) => h }));`, `a call of Object.freeze ${E}`],
      [`${DEF}function mk() {\n  const m = new Map<string, object>();\n  return { capabilities: async () => [], create: (h: object) => { m.set('h', h); return {}; } };\n}\nexport const c = defineConnector(icloudMail, mk());`, 'C14 mk() is called at module load and does more than return an object'],
      [`${DEF}function mk(m = new Map<string, object>()) {\n  return { capabilities: async () => [], create: (h: object) => { m.set('h', h); return {}; } };\n}\nexport const c = defineConnector(icloudMail, mk());`, 'C14 mk() is called at module load and has a parameter default'],
      [`${DEF}function mk() { return { capabilities: async () => [], create: (h: object) => h, keep: [] as object[] }; }\nexport const c = defineConnector(icloudMail, mk());`, 'returns an object with a member that is not a function'],
      [`${DEF}const mk = () => new Map<string, unknown>();\nexport const c = defineConnector(icloudMail, mk());`, 'C14 mk() is called at module load and does not return an object literal'],
      [`${DEF}function mk(x: unknown) { return { capabilities: async () => [], create: (h: object) => h, x }; }\nexport const c = defineConnector(icloudMail, mk(new Map()));`, `a new expression ${E} (in the arguments of mk)`],
      [`${DEF}let n = 0;\nexport const c = defineConnector(icloudMail, { capabilities: async () => [], create: (h: object) => { n += 1; return h; } });`, 'C14 compound assignment of the module-scope binding n'],
    ]);
  });

  it('flags every write into a module-scope function or constant: direct, aliased, in a container, returned, re-assigned', () => {
    const W = 'C14 write into module-scope state';
    const STORE = 'function store(): void {}\n';
    realmFlagged('C14', [
      [`${STORE}export function create(h: object) { (store as unknown as { saved: object }).saved = h; }`, W],
      [`${STORE}export function create(h: object) { const g = store as unknown as { saved?: object }; g.saved = h; }`, W],
      [`${STORE}export function create(h: object) { const g = (0, store) as unknown as { saved?: object }; g.saved = h; }`, W],
      [`${STORE}export function create(h: object) { ([store][0] as unknown as { saved?: object }).saved = h; }`, W],
      [`${STORE}function get(): unknown { return store; }\nexport function create(h: object) { (get() as { saved?: object }).saved = h; }`, W],
      [`${STORE}export function create(h: object) { const box = { s: store }; (box.s as unknown as { saved?: object }).saved = h; }`, W],
      [`${STORE}export function create(h: object) { Object.assign(store, { h }); }`, `${W} (assign() of a value that is not a fresh local)`],
      ['const helper = (): number => 1;\nexport function create(h: object) { Object.assign(helper, { h }); }', `${W} (assign() of a value`],
      [`${STORE}export function create(h: object) { delete (store as unknown as { saved?: object }).saved; void h; }`, W],
      [`${STORE}export function create(h: object) { (store as unknown as { m?: Map<string, object> }).m ??= new Map(); void h; }`, W],
      // through a default parameter: a parameter is shared, so C10 itself refuses the write
      [`${STORE}export function create(h: object) { const f = (s = store) => s; (f() as unknown as { saved?: object }).saved = h; }`, 'C10 assignment through a member of the value f() returns'],
      [`${STORE}export function create(): void { const f = function (this: unknown) { void this; }; f.call(store); }`, `${W} (.call() with a this-value`],
      ['function saved(): unknown { return null; }\nexport function create(h: object) { (saved as unknown) = () => h; }', 'C14 assignment of the module-scope binding saved'],
      ['enum E { A = 1 }\nexport function create(): void { (E as unknown as { A: number }).A = 2; }', W],
    ]);
  });

  it('does not flag what a connector needs: primitives, functions, schemas, definitions, factories, types, re-exports, locals', () => {
    stateClean('C14', [
      'export const MAX = 2 * 1024; export const NEG = -1; export const S = "x"; export const T = `plain`; export const B = true; export const N = null; export const BIG = 10n;',
      'const A = 1;\nexport const B = A + 1; export const C = A > 0 ? "a" : "b"; export const D = !A; export const E = typeof A; export const F = (A * 3) as number;',
      `${KIT}export const L = KIT_LIMITS.mailSearchMax * 2;`, 'export const u = undefined; export const nn = 5_000;',
      'export const f = (x: number): number => x + 1;\nexport const g = async function (): Promise<number> { return 1; };',
      'export function h(): Map<string, number> { let x = 1; x += 1; const m = new Map([["a", x]]); m.set("b", 2); return m; }',
      `${Z}export const S = z.object({ a: z.string().refine((v) => !/x/.test(v)), b: z.enum(["x", "y"]) }).strict();\nexport type T = z.infer<typeof S>;`,
      'export type T = { a: 1 }\nexport interface I { create(h: object): void }\ndeclare const D: number;\nexport declare function g(): void;\nenum E { A = 1, B = 2 }\nexport const e = (): number => E.A + D;',
      "export { icloudMail } from './manifest';\nexport type { MailConnector } from '../../categories/mail/dto';",
      `${DEF}function create(h: object): object { const m = new Map<string, object>(); m.set('h', h); return m; }\nfunction impl(base: readonly string[]) {\n  return { capabilities: async (): Promise<readonly string[]> => base.slice(), create };\n}\nexport const c = defineConnector(icloudMail, impl(icloudMail.baseCapabilities));`,
      `${DEF}const impl = () => ({ capabilities: async () => [], create: (h: object) => h, async m(): Promise<number> { return 1; } });\nexport const c = defineConnector(icloudMail, impl());`,
      `${DEF}import { imapMailImpl } from '../imap/index';\nexport const icloudMailConnector = defineConnector(icloudMail, imapMailImpl(icloudMail.baseCapabilities));`,
      "export const DOC = 'let saved = new Map(); keep.push(h); export default { x: [] }';",
      'export function f(xs: readonly object[]): boolean { const seen = new WeakSet<object>(); for (const x of xs) seen.add(x); return seen.has(xs); }',
      'function helper(n: number): { n: number } { return { n }; }\nexport function f(): number { const o = helper(1); o.n = 2; return o.n; }',
      'export const A = 1;;\n',
    ]);
  });
});

// C14 and zod. Module scope may hold only zod calls that BUILD A SCHEMA (ZOD_SCHEMA_FACTORIES, ZOD_SCHEMA_NAMESPACES and
// ZOD_SCHEMA_METHODS in ./scan-lib say which, and why each doubtful member is out); a zod registry, zod's global
// configuration and `.meta(data)` are refused anywhere in a connector file. Found by the final review of the mail
// connectors: `const R = z.registry();` at module scope followed by `S.register(R, { h })` in a method kept `h` from one
// call to the next, and no rule objected.
describe('C14 zod at module scope: only calls that build a schema; no registry, no metadata store (precision)', () => {
  const NB = 'bound to a zod call that does not build a schema';
  const REG = 'C14 zod registry: a registry holds what is put into it for the life of the process';
  const NS = 'C14 the zod namespace';
  const BQ = '`';

  it("flags the review's snippet in several spellings: a registry made at module scope, then filled inside a method", () => {
    realmFlagged('C14', [
      [`${Z}const R = z.registry<{ h: object }>();\nconst S = z.string();\nexport function create(h: object) { S.register(R, { h }); }`, `C14 module-scope const R ${NB}: the zod member registry`],
      [`${Z}const R = z.registry<{ h: object }>();\nconst S = z.string();\nexport function create(h: object) { S.register(R, { h }); }`, 'C11 mutating call .register() on the local alias S'],
      [`${Z}const R = z.registry<{ h: object }>();\nconst S = z.string();\nexport function create(h: object) { R.add(S, { h }); }`, 'C14 write into module-scope state (mutating call .add()'],
      [`${Z}const R = z.registry();\nexport function create() { R.clear(); }`, 'C11 mutating call .clear()'],
      [`${Z}const R = z.registry();\nexport function create(h: object) { R.remove(h as never); }`, `C14 module-scope const R ${NB}`],
      // the registry reached some other way
      [`${Z}const zz = z;\nexport function create() { return zz.registry(); }`, `${REG} (the name registry)`],
      [`${Z}const zz = z;\nexport function create() { return zz.registry(); }`, 'C14 module-scope const zz bound to an alias of another value'],
      [`${Z}const { registry: mk } = z;\nexport function create() { return mk(); }`, `${REG} (registry taken by destructuring)`],
      [`${Z}export function create() { const { registry } = z; return registry(); }`, `${REG} (registry taken by destructuring)`],
      [`${Z}export function create() { const mk = z.registry; return mk(); }`, `${REG} (the name registry)`],
      [`${Z}export const R = (0, z.registry)();`, `${REG} (the name registry)`],
      [`${Z}export const R = (0, z.registry)();`, 'C14 module-scope const R bound to a call'],
      [`${Z}export const R = Date.length > 0 ? z.registry() : z.string();`, 'C14 module-scope const R bound to an expression that is not immutable by construction'],
      [`${Z}export const R = Date.length > 0 ? z.registry() : z.string();`, `${REG} (the name registry)`],
      [`${Z}export function create() { return z['registry'](); }`, `${REG} (the member 'registry')`],
      [`${Z}export function create() { return z?.['registry']?.(); }`, `${REG} (the member 'registry')`],
      [`${Z}export function create() { return z[${BQ}registry${BQ}](); }`, `${REG} (the member ${BQ}registry${BQ})`],
      [`${Z}export const R = z['registry']();`, `C14 module-scope const R ${NB}: the zod member registry`],
      [`${Z}export function create() { return z['regis${LC}try'](); }`, `${REG} (the member 'registry')`],
      [`${Z}export function create() { return z.${esc('registry', 5)}(); }`, `${REG} (the name registry)`],
      ["import zod from 'zod';\nexport const R = zod.registry();", `C14 module-scope const R ${NB}: the zod member registry`],
      ["import * as zod from 'zod';\nexport const R = zod.registry();", `C14 module-scope const R ${NB}: the zod member registry`],
      ["import { registry } from 'zod';\nexport const R = registry();", `${REG} (registry imported by name)`],
      ["import { registry } from 'zod';\nexport const R = registry();", `C14 module-scope const R ${NB}: the zod member registry`],
      ["import { registry as mk } from 'zod';\nexport const R = mk();", `${REG} (registry imported by name)`],
      ["export { registry as mk } from 'zod';", `${REG} (the name registry)`],
      [`${Z}export function create() { return z.registry(); }`, `${REG} (the name registry)`],
      [`${Z}export function create(o: { registry?: object }) { return o; }`, `${REG} (the name registry)`],   // refused by name on purpose: no local is called registry
      // the stores a registry offers, and the global registry
      [`${Z}const S = z.string();\nexport function create(h: object) { S.register(z.globalRegistry, { h } as never); }`, 'C11 mutating call .register()'],
      [`${Z}const S = z.string();\nexport function create(h: object) { S.register(z.globalRegistry, { h } as never); }`, 'C13 global configuration (globalRegistry)'],
      [`${Z}export const R = z.globalRegistry;`, 'C13 global configuration (globalRegistry)'],
      [`${Z}export const S = z.string().register(R, {});\ndeclare const R: never;`, `C14 module-scope const S ${NB}: the schema method register`],
      [`${Z}export function create(h: object) { const box = { s: z.string() }; box.s.register(z.string() as never, h as never); }`, 'C11 mutating call .register()'],
    ]);
  });

  it('flags metadata that zod keeps for the life of the process: .meta(data), a description that is not a primitive', () => {
    realmFlagged('C14', [
      [`${Z}export const S = z.string().meta({ n: 0 });`, `C14 module-scope const S ${NB}: the schema method meta`],
      [`${Z}export const S = z.string().meta({ n: 0 });`, 'C14 zod metadata write'],
      [`${Z}export function f(h: object) { return z.string().meta({ id: 'k', h }); }`, 'C14 zod metadata write'],
      [`${Z}export function f(h: object) { return z.string()['meta']({ id: 'k', h }); }`, 'C14 zod metadata write'],
      [`${Z}export function f() { const { meta } = z; return meta({ id: 'k' }); }`, 'C14 zod metadata write'],
      ["import { meta } from 'zod';\nexport function f() { return meta({ id: 'k' }); }", 'C14 zod metadata write'],
      [`${Z}export const S = z.string().check(z.meta({ id: 'x' }));`, `C14 module-scope const S ${NB}: the schema method check`],
      [`${Z}export const S = z.string().meta();`, `C14 module-scope const S ${NB}: the schema method meta`],
      [`${Z}const S = z.string();\nexport const M = S.meta();`, 'C14 module-scope const M bound to a call of S.meta'],
      [`${Z}const S = z.string().describe('x');\nexport function f() { (S.meta() as { description: string }).description = 'y'; }`, 'C10 assignment through the local alias S'],
      [`${Z}const S = z.string();\nexport function f() { (S.meta() as { n: number }).n++; }`, 'C10 increment through the local alias S'],
      [`${Z}export const S = z.string().describe({ a: 1 } as never);`, 'a zod describe() with an argument that is not a primitive'],
      [`${Z}export const S = z.array(z.string().describe({ a: 1 } as never));`, 'a zod describe() with an argument that is not a primitive'],
      [`${Z}export const S = z.string()['describe']([] as never);`, 'a zod describe() with an argument that is not a primitive'],
    ]);
  });

  it("flags zod's global configuration and the namespaces that reach it (C13 holds the config names; C14 the module-scope calls)", () => {
    realmFlagged('C14', [
      [`${Z}z.config({ jitless: true });`, 'C13 global configuration (.config on the zod import z)'],
      [`${Z}export const T = z.config({ jitless: true });`, 'C13 global configuration (.config on the zod import z)'],
      [`${Z}export const T = z.config({ jitless: true });`, `C14 module-scope const T ${NB}: the zod member config`],
      [`${Z}z.config(z.locales.en());`, 'C14 module-scope statement'],
      [`${Z}export const L = z.locales.en();`, `C14 module-scope const L ${NB}: the zod member locales`],
      [`${Z}export const S = z.array(z.locales.en());`, 'a zod call that does not build a schema (the zod member locales'],
      [`${Z}export function f() { return z.core; }`, `${NS} core reaches zod's registry and global configuration`],
      [`${Z}export function f() { return z['locales']; }`, `${NS} locales reaches zod's registry and global configuration`],
      [`${Z}export function f() { return z.util; }`, `${NS} util reaches`],
      [`${Z}export function f() { return Object.values(z); }`, `${NS} z used as a value`],
      [`${Z}export function f(g: (x: unknown) => void) { g(z); }`, `${NS} z used as a value`],
      [`${Z}export const ZZ = z;`, `${NS} z used as a value`],
      ["import zod from 'zod';\nexport function f() { return Object.entries(zod); }", `${NS} zod used as a value`],
      ["import * as zod from 'zod';\nexport function f() { return [zod]; }", `${NS} zod used as a value`],
      [`${Z}export { z };`, `${NS} z used as a value`],
    ]);
  });

  it('flags every zod member that is not a schema builder, at module scope and as an argument of a schema', () => {
    const W = (m: string): string => `${NB}: the zod member ${m}`;
    realmFlagged('C14', [
      [`${Z}export const S = z.lazy(() => z.string());`, `C14 module-scope const S ${W('lazy')}`],
      [`${Z}export const S = z.lazy(() => { const m = new Map<string, object>(); return z.custom((v) => { m.set('a', v as object); return true; }); });`, `C14 module-scope const S ${W('lazy')}`],
      [`${Z}export const S = z.object({ next: z.lazy(() => z.string()) });`, 'a zod call that does not build a schema (the zod member lazy'],
      [`${Z}export const S = z.function();`, `C14 module-scope const S ${W('function')}`],
      [`${Z}export const S = z.instanceof(Map);`, `C14 module-scope const S ${W('instanceof')}`],
      [`${Z}export const S = z.codec(z.string(), z.number(), { decode: Number, encode: String });`, `C14 module-scope const S ${W('codec')}`],
      [`${Z}export const S = z.check(() => {});`, `C14 module-scope const S ${W('check')}`],
      [`${Z}export const S = z.describe('x');`, `C14 module-scope const S ${W('describe')}`],
      [`${Z}export const S = z.parse(z.string(), 'x');`, `C14 module-scope const S ${W('parse')}`],
      [`${Z}export const S = z.safeParse(z.string(), 'x');`, `C14 module-scope const S ${W('safeParse')}`],
      [`${Z}export const S = z.toJSONSchema(z.string());`, `C14 module-scope const S ${W('toJSONSchema')}`],
      [`${Z}export const S = z.clone(z.string());`, `C14 module-scope const S ${W('clone')}`],
      [`${Z}export const S = z.treeifyError(new z.ZodError([]));`, `C14 module-scope const S ${W('treeifyError')}`],
      [`${Z}export const S = z.iso.nothing();`, 'the zod member iso.nothing is not a schema builder'],
      [`${Z}export const S = z.coerce.symbol();`, 'the zod member coerce.symbol is not a schema builder'],
      [`${Z}export const S = z.string.call(null);`, 'read without being called'],
      [`${Z}export const S = z.string;`, 'a chain that does not end in a call'],
      [`${Z}export const S = z.string().max;`, 'a chain that does not end in a call'],
      [`${Z}export const S = z.object({ a: z.string() }).shape;`, 'the schema method shape does not return a schema'],
      [`${Z}export const S = z.object({ a: z.string() }).shape.a.max(3);`, 'the schema method shape does not return a schema'],
      [`${Z}export const S = z.object({ a: z.string() }).def;`, 'the schema method def does not return a schema'],
      [`${Z}export const S = z.object({ a: z.string() }).parse({ a: 'x' });`, 'the schema method parse does not return a schema'],
      [`${Z}export const S = z.string().safeParse('x');`, 'the schema method safeParse does not return a schema'],
      [`${Z}export const S = z.string().refine(() => true).toJSONSchema();`, 'the schema method toJSONSchema does not return a schema'],
      [`${Z}export const S = z.string().clone();`, 'the schema method clone does not return a schema'],
      [`${Z}export const S = z.string().apply((s) => s);`, 'the schema method apply does not return a schema'],
      [`${Z}export const S = z.string().with(z.string() as never);`, 'the schema method with does not return a schema'],
      [`${Z}export const S = z.array(z.string().parse('x') as never);`, 'a zod call that does not build a schema (the schema method parse'],
      [`${Z}export const S = z.union([z.string(), z.registry() as never]);`, 'a zod call that does not build a schema (the zod member registry'],
      [`${Z}export const S = z.string().default(z.string().parse('x'));`, 'a zod call that does not build a schema (the schema method parse'],
      ["import { string, lazy } from 'zod';\nexport const S = lazy(() => string());", `C14 module-scope const S ${W('lazy')}`],
      ["import { config } from 'zod';\nexport const S = config({});", `C14 module-scope const S ${W('config')}`],
      ["import { core } from 'zod';\nexport const S = core.registry();", `C14 module-scope const S ${W('core')}`],
      [`${Z}export const S = z['string']()['parse']('x');`, 'the schema method parse does not return a schema'],
      [`${Z}const k = 'string';\nexport const S = z[k]();`, 'a zod member the scan cannot read'],
      [`${Z}export const S = z();`, 'a call of the zod import itself'],
      [`${Z}export const S = (z.string() as unknown as { parse(x: string): object }).parse('x');`, 'C14 module-scope const S bound to a call'],
    ]);
  });

  it('flags a callback or a factory that carries state: a write into a module-scope binding, a wrapper that closes over a mutable local', () => {
    const HELPER = 'function seen(): void {}\n';
    const CAST = '(seen as unknown as { last?: string; n?: number })';
    const W = 'C14 write into module-scope state';
    realmFlagged('C14', [
      [`${Z}${HELPER}export const S = z.string().refine((v) => { ${CAST}.last = v; return true; });`, W],
      [`${Z}${HELPER}export const S = z.string().transform((v) => { ${CAST}.last = v; return v; });`, W],
      [`${Z}${HELPER}export const S = z.string().default(() => { ${CAST}.last = 'x'; return 'x'; });`, W],
      [`${Z}${HELPER}export const S = z.preprocess((v) => { ${CAST}.n = 1; return v; }, z.string());`, W],
      [`${Z}${HELPER}export const S = z.custom<string>((v) => { ${CAST}.last = String(v); return true; });`, W],
      [`${Z}${HELPER}export const S = z.string().superRefine((v, ctx) => { void ctx; ${CAST}.last = v; });`, W],
      [`${Z}${HELPER}export const S = z.string().refine((v) => { const g = seen as unknown as { last?: string }; g.last = v; return true; });`, W],
      [`${Z}${HELPER}export const S = z.object({ a: z.string().refine((v) => { Object.assign(seen, { v }); return true; }) });`, `${W} (assign() of a value`],
      [`${Z}${HELPER}export const S = z.string().refine((v) => { delete ${CAST}.last; return v.length > 0; });`, W],
      [`${Z}${HELPER}export const S = z.string().refine((v) => { ${CAST}.n ??= v.length; return true; });`, W],
      [`${Z}let n = 0;\nexport const S = z.string().refine((v) => { n++; return v.length > n; });`, 'C14 increment of the module-scope binding n'],
      [`${Z}let n = 0;\nexport const S = z.string().transform((v) => { n += v.length; return v; });`, 'C14 compound assignment of the module-scope binding n'],
      [`${Z}function saved(): void {}\nexport const S = z.string().refine((v) => { (saved as unknown) = v; return true; });`, 'C14 assignment of the module-scope binding saved'],
      // a wrapper called at module load, whose local the returned callback keeps
      [`${Z}export const S = z.string().refine((() => { let n = 0; return (v: string) => { n++; return v.length > n; }; })());`, 'a call evaluated at module load (in the zod schema S)'],
      [`${Z}export const S = z.string().refine((() => { const seen = new Set<string>(); return (v: string) => !seen.has(v) && !!seen.add(v); })());`, 'a call evaluated at module load (in the zod schema S)'],
      [`${Z}function mk() { let n = 0; return (v: string) => { n++; return v.length > n; }; }\nexport const S = z.string().refine(mk());`, 'a call of mk evaluated at module load (in the zod schema S)'],
      [`${Z}const mk = (): (() => string) => { let n = 0; return () => String(n++); };\nexport const S = z.string().default(mk());`, 'a call of mk evaluated at module load'],
      [`${Z}export const S = z.string().refine(((): ((v: string) => boolean) => { let n = 0; return (v) => { n += v.length; return n > 0; }; })());`, 'a call evaluated at module load'],
      [`${Z}export const S = z.string().default(new Map<string, string>() as never);`, 'a new expression evaluated at module load (in the zod schema S)'],
      [`${Z}export const S = z.string().regex(/x/g);`, 'a regular-expression literal evaluated at module load (in the zod schema S)'],
      [`${Z}export const S = z.string().regex(new RegExp('x', 'g'));`, 'a new expression evaluated at module load (in the zod schema S)'],
      // a default VALUE is kept by zod and shared, below its top level, by every parse: `.default({ a: [] })` then `parse(undefined).a.push(h)`
      [`${Z}export const S = z.object({ a: z.array(z.string()) }).default({ a: [] });`, 'a zod default() value that is not a primitive or a function'],
      [`${Z}export const S = z.object({ a: z.array(z.string()).default([]) });`, 'a zod default() value that is not a primitive or a function'],
      [`${Z}export const S = z.object({ a: z.array(z.string()).prefault([]) });`, 'a zod prefault() value that is not a primitive or a function'],
      [`${Z}export const S = z.object({ a: z.array(z.string()).catch([]) });`, 'a zod catch() value that is not a primitive or a function'],
      [`${Z}export const S = z.object({ a: z.array(z.string()).default([] as string[]) });`, 'a zod default() value that is not a primitive or a function'],
      [`${Z}export const S = z.object({ a: z.array(z.string())['default']([]) });`, 'a zod default() value that is not a primitive or a function'],
      [`${Z}const D: string[] = [];\nexport const S = z.array(z.string()).default(D);`, 'C14 module-scope const D bound to an array literal'],
      [`${Z}export const S = z.object({ a: z.record(z.string(), z.string()).default({}) });`, 'a zod default() value that is not a primitive or a function'],
      // inside a manifest's declaration, the same rules apply to the schema it carries
      [`${Z}import { defineConnectorDecl } from '../../gateway/kit';\nexport const d = defineConnectorDecl({ id: 'imap', settings: z.lazy(() => z.object({})) });`, 'a zod call that does not build a schema (the zod member lazy', 'src/connectors/imap/manifest.ts'],
      [`${Z}import { defineConnectorDecl } from '../../gateway/kit';\nexport const d = defineConnectorDecl({ id: 'imap', settings: z.object({ r: z.registry() }) });`, 'a zod call that does not build a schema (the zod member registry', 'src/connectors/imap/manifest.ts'],
    ]);
  });

  it('does not flag the schemas a connector builds: the forms the manifests use and the ones a future connector will need', () => {
    stateClean('C14', [
      // the forms the real manifests and the sample use
      `${Z}export const S = z.object({ root: z.string().max(2048), extraHosts: z.array(z.string().max(253)).max(8).optional(), writableShared: z.array(z.string().max(1500)).max(50).optional() });`,
      `${Z}export const S = z.object({}).strict();`,
      `${Z}export const S = z.object({ smtpPort: z.union([z.literal(465), z.literal(587)]).optional(), maxConnections: z.number().int().min(1).max(3).optional() });`,
      `${Z}export const S = z.object({ mailboxOverrides: z.partialRecord(z.enum(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']), z.string().min(1).max(200).refine((v) => !/[\\u0000-\\u001f\\u007f-\\u009f]/.test(v))).optional() }).strict();\nexport type T = z.infer<typeof S>;`,
      // objects, arrays, unions, enums, literals, optional, nullable, strict objects
      `${Z}export const S = z.object({ a: z.string(), b: z.number().nullable(), c: z.boolean().optional(), d: z.array(z.object({ x: z.string() }).strict()).max(10), e: z.enum(['a', 'b']), f: z.literal('k'), g: z.union([z.string(), z.number()]).nullish() }).strict();`,
      `${Z}export const S = z.discriminatedUnion('kind', [z.object({ kind: z.literal('a'), n: z.number() }), z.object({ kind: z.literal('b'), s: z.string() })]);`,
      `${Z}export const S = z.tuple([z.string(), z.number()]).or(z.record(z.string(), z.unknown()));`,
      `${Z}export const S = z.record(z.string().max(64), z.string().max(256)).default(() => ({}));`,
      `${Z}export const S = z.object({ a: z.string() }).extend({ b: z.number() }).pick({ a: true }).partial().catchall(z.string()).readonly();`,
      `${Z}export const S = z.object({ a: z.string(), b: z.string() }).omit({ b: true }).required().passthrough().strip().loose().keyof();`,
      // string forms, numbers, formats, coercion, iso
      `${Z}export const S = z.string().trim().toLowerCase().min(1).max(10).nonempty().startsWith('a').endsWith('b').includes('c').length(3).lowercase().uppercase().normalize().toUpperCase();`,
      `${Z}export const S = z.number().int().positive().negative().nonnegative().nonpositive().gt(1).gte(1).lt(9).lte(9).multipleOf(2).step(2).finite().safe();`,
      `${Z}export const S = z.object({ a: z.email(), b: z.uuid(), c: z.url(), d: z.int(), e: z.ipv4(), f: z.base64(), g: z.hostname(), h: z.jwt(), i: z.httpUrl(), j: z.e164(), k: z.int32(), l: z.cuid2() });`,
      `${Z}export const S = z.object({ a: z.coerce.number(), b: z.coerce.string(), c: z.iso.datetime(), d: z.iso.date(), e: z.coerce.boolean().or(z.coerce.date()) });`,
      `${Z}export const S = z.set(z.string()).size(3).or(z.map(z.string(), z.number())).or(z.date()).or(z.bigint()).or(z.any()).or(z.never()).or(z.void()).or(z.nan());`,
      `${Z}export const S = z.xor([z.string(), z.number()]).and(z.intersection(z.unknown(), z.unknown())).or(z.undefined()).or(z.null()).or(z.json()).or(z.stringbool());`,
      `${Z}export const S = z.templateLiteral(['a', z.number()]).or(z.nativeEnum({ A: 1 } as const)).or(z.strictObject({ a: z.string() })).or(z.looseObject({})).or(z.looseRecord(z.string(), z.string()));`,
      // wrappers, defaults, callbacks (refinements run per call), descriptions
      `${Z}export const S = z.string().optional().nullable().exactOptional().nonoptional().default('x').prefault('y').catch('z').array().readonly();`,
      `${Z}export const S = z.string().default(() => 'x').describe('a name').brand<'Name'>();`,
      `${Z}const PORT = 465;\nconst LABEL = 'imap';\nconst mk = (): string[] => [];\nexport const S = z.object({ p: z.number().default(PORT), l: z.string().prefault(LABEL), a: z.array(z.string()).default(mk), b: z.array(z.string()).default(() => []), c: z.number().catch((ctx) => ctx.value as number) });`,
      `${Z}export const S = z.object({ a: z.array(z.string()).default(() => []), r: z.record(z.string(), z.string()).default(() => ({})), n: z.number().default(-1), f: z.boolean().catch(false), s: z.string().default(${BQ}x${BQ}) });`,
      `${Z}export const S = z.string().refine((v) => /^[a-z]+$/.test(v), { error: 'letters only' }).transform((v) => v.trim()).pipe(z.string().min(1)).overwrite((v) => v.slice(0, 5));`,
      `${Z}export const S = z.string().superRefine((v, ctx) => { if (v.length > 3) ctx.addIssue({ code: 'custom', message: 'too long' }); });`,
      `${Z}export const S = z.preprocess((v) => (typeof v === 'string' ? v.trim() : v), z.string()).or(z.custom<string>((v) => typeof v === 'string'));`,
      `${Z}export const S = z.object({ a: z.string() }).strict().refine((o) => o.a.length > 0, { error: () => 'empty', path: ['a'] });`,
      // every spelling of the import
      "import { object, string, array } from 'zod';\nexport const S = object({ a: string(), b: array(string()).max(2) }).strict();",
      "import { z as zod } from 'zod';\nexport const S = zod.object({ a: zod.string() });",
      "import zod from 'zod';\nexport const S = zod.object({ a: zod.string() });",
      "import * as zod from 'zod';\nexport const S = zod.object({ a: zod['string']() });",
      `${Z}export const S = z['object']({ a: z[${BQ}string${BQ}]().max(3) });`,
      `${Z}export const S = z.string<string>().max(3);\nexport const T = z.array<z.ZodString>(z.string());`,
      `${Z}export const S = (z.string().max(3) as z.ZodString);\nexport const T = z.string().max(3)!;`,
      [`${Z}import { defineConnectorDecl } from '../../gateway/kit';\nexport const d = defineConnectorDecl({ id: 'imap', settings: z.object({ h: z.string().max(253), p: z.number().int().default(465) }).strict() });`, 'src/connectors/imap/manifest.ts'],
      // schemas used in a function, and the namespace in type positions
      `${Z}export const S = z.object({ a: z.string() });\nexport type T = z.infer<typeof S>;\nexport type U = typeof z.string;\nexport function parse(x: unknown): T { return S.parse(x); }\nexport function again(x: unknown) { return S.safeParse(x).success; }`,
      `${Z}export function check(x: unknown): boolean { return z.object({ a: z.string() }).safeParse(x).success; }`,
      // trigger text in strings, templates, comments and regular expressions is not code
      "// const R = z.registry(); S.register(R, { h }); z.config({}); Object.values(z); z.string().meta({ a: 1 })\nexport const DOC = 'z.registry() S.register(R, h) .meta({ a: 1 }) Object.values(z) z.lazy(f)';",
      `export const DOC = ${BQ}const R = z.registry(); z.config({}); .meta({ a: 1 }) registry${BQ};\n/* z.registry() Object.values(z) */\nexport const T = 'registry';`,
      `${Z}export const S = z.string().refine((v) => !/z\\.registry\\(\\)|\\.meta\\(\\{|Object\\.values\\(z\\)/.test(v));`,
      `${Z}export function f(): { kind: string; registered: boolean } { return { kind: 'registry', registered: false }; }`,
      // a description or metadata READ, a local function or property called meta or register, a registry-free use of zod in a method
      "export function f(h: { meta(): unknown; info: { meta: string } }) { return [h.meta(), h.info.meta]; }",
      "export function f() { function meta(x: string): string { return x; } return meta('a'); }",
      `${Z}export function f(v: unknown) { const S = z.object({ a: z.string().max(3) }).strict(); const r = S.safeParse(v); return r.success ? r.data.a : null; }`,
    ]);
  });

  it('is built on lists that match the installed zod: every allowed member exists and builds a schema; the refused ones exist and are out', () => {
    const zr = zodRuntime as unknown as Record<string, unknown>;
    for (const m of ZOD_SCHEMA_FACTORIES) expect(typeof zr[m], `z.${m}`).toBe('function');
    for (const [ns, members] of Object.entries(ZOD_SCHEMA_NAMESPACES)) {
      for (const m of members) expect(typeof (zr[ns] as Record<string, unknown>)[m], `z.${ns}.${m}`).toBe('function');
    }
    const str = zodRuntime.string();
    const num = zodRuntime.number();
    const obj = zodRuntime.object({ a: zodRuntime.string() });
    const arr = zodRuntime.array(zodRuntime.string());
    const set = zodRuntime.set(zodRuntime.string());
    // a call of each factory with a representative argument returns a schema (ZodType) and nothing else
    const made: unknown[] = [
      zodRuntime.string(), zodRuntime.number(), zodRuntime.boolean(), zodRuntime.bigint(), zodRuntime.date(), zodRuntime.undefined(), zodRuntime.null(), zodRuntime.any(),
      zodRuntime.unknown(), zodRuntime.never(), zodRuntime.void(), zodRuntime.nan(), zodRuntime.int(), zodRuntime.int32(), zodRuntime.uint32(), zodRuntime.float32(),
      zodRuntime.float64(), zodRuntime.int64(), zodRuntime.uint64(), zodRuntime.literal('a'), zodRuntime.enum(['a']), zodRuntime.nativeEnum({ A: 1 }), obj,
      zodRuntime.strictObject({}), zodRuntime.looseObject({}), arr, zodRuntime.tuple([str]), zodRuntime.union([str, num]), zodRuntime.xor([str, num]),
      zodRuntime.discriminatedUnion('k', [zodRuntime.object({ k: zodRuntime.literal('a') })]), zodRuntime.intersection(str, str), zodRuntime.record(str, str),
      zodRuntime.partialRecord(str, str), zodRuntime.looseRecord(str, str), zodRuntime.map(str, str), set, zodRuntime.optional(str), zodRuntime.exactOptional(str),
      zodRuntime.nullable(str), zodRuntime.nullish(str), zodRuntime.nonoptional(str), zodRuntime.prefault(str, 'a'), zodRuntime.catch(str, 'a'), zodRuntime.readonly(str),
      zodRuntime.pipe(str, str), zodRuntime.preprocess((v) => v, str), zodRuntime.custom(), zodRuntime.templateLiteral(['a']), zodRuntime.keyof(obj),
      zodRuntime.stringbool(), zodRuntime.json(), zodRuntime.email(), zodRuntime.guid(), zodRuntime.uuid(), zodRuntime.uuidv4(), zodRuntime.uuidv6(), zodRuntime.uuidv7(),
      zodRuntime.url(), zodRuntime.httpUrl(), zodRuntime.emoji(), zodRuntime.nanoid(), zodRuntime.cuid(), zodRuntime.cuid2(), zodRuntime.ulid(), zodRuntime.xid(),
      zodRuntime.ksuid(), zodRuntime.ipv4(), zodRuntime.ipv6(), zodRuntime.mac(), zodRuntime.cidrv4(), zodRuntime.cidrv6(), zodRuntime.base64(), zodRuntime.base64url(),
      zodRuntime.e164(), zodRuntime.jwt(), zodRuntime.hostname(), zodRuntime.hex(), zodRuntime.hash('sha256'), zodRuntime.creditCard(), zodRuntime.iban(), zodRuntime.currencyCode(),
      zodRuntime.iso.date(), zodRuntime.iso.time(), zodRuntime.iso.datetime(), zodRuntime.iso.duration(), zodRuntime.coerce.string(), zodRuntime.coerce.number(),
      zodRuntime.coerce.boolean(), zodRuntime.coerce.bigint(), zodRuntime.coerce.date(),
    ];
    expect(made.length, "one sample call per factory and namespace member").toBe(ZOD_SCHEMA_FACTORIES.length + Object.values(ZOD_SCHEMA_NAMESPACES).flat().length);
    for (const m of made) expect(m instanceof zodRuntime.ZodType, String(m)).toBe(true);
    // every allowed method exists on a schema it applies to, and returns a schema
    const calls: Record<string, [object, unknown[]]> = {
      optional: [str, []], exactOptional: [str, []], nonoptional: [str, []], nullable: [str, []], nullish: [str, []], default: [str, ['a']], prefault: [str, ['a']],
      catch: [str, ['a']], array: [str, []], or: [str, [num]], and: [str, [str]], pipe: [str, [str]], transform: [str, [(v: string) => v]], refine: [str, [() => true]],
      superRefine: [str, [() => undefined]], overwrite: [str, [(v: string) => v]], readonly: [str, []], brand: [str, []], describe: [str, ['x']],
      regex: [str, [/x/]], includes: [str, ['x']], startsWith: [str, ['x']], endsWith: [str, ['x']], min: [str, [1]], max: [str, [1]], length: [str, [1]],
      nonempty: [str, []], lowercase: [str, []], uppercase: [str, []], trim: [str, []], normalize: [str, []], toLowerCase: [str, []], toUpperCase: [str, []],
      slugify: [str, []], int: [num, []], positive: [num, []], negative: [num, []], nonnegative: [num, []], nonpositive: [num, []], gt: [num, [1]], gte: [num, [1]],
      lt: [num, [1]], lte: [num, [1]], multipleOf: [num, [2]], step: [num, [2]], finite: [num, []], safe: [num, []], size: [set, [1]], strict: [obj, []],
      strip: [obj, []], passthrough: [obj, []], loose: [obj, []], catchall: [obj, [str]], extend: [obj, [{}]], safeExtend: [obj, [{}]], pick: [obj, [{ a: true }]],
      omit: [obj, [{ a: true }]], partial: [obj, []], required: [obj, []], merge: [obj, [obj]], keyof: [obj, []],
    };
    expect(Object.keys(calls).sort()).toEqual([...ZOD_SCHEMA_METHODS].sort());
    for (const [m, [recv, args]] of Object.entries(calls)) {
      const fn = (recv as unknown as Record<string, unknown>)[m];
      expect(typeof fn, `schema.${m}`).toBe('function');
      expect((fn as (...a: unknown[]) => unknown).apply(recv, args) instanceof zodRuntime.ZodType, `schema.${m}() returns a schema`).toBe(true);
    }
    // the doubtful members exist (so the test cannot pass by naming something that is gone) and stay out of the lists
    const out = ['registry', 'globalRegistry', 'config', 'locales', 'core', 'util', 'lazy', 'function', 'instanceof', 'codec', 'invertCodec', 'check', 'meta', 'describe', 'clone', 'parse', 'safeParse',
      'parseAsync', 'encode', 'decode', 'toJSONSchema', 'fromJSONSchema', 'memoizer', 'compile', 'treeifyError', 'prettifyError', 'iso', 'coerce', 'ZodError', 'regexes', 'NEVER'];
    for (const m of out) {
      expect(m in zr, `z.${m} exists`).toBe(true);
      expect(ZOD_SCHEMA_FACTORIES as readonly string[], `z.${m} is not a factory`).not.toContain(m);
    }
    for (const m of ['meta', 'register', 'parse', 'safeParse', 'decode', 'encode', 'toJSONSchema', 'clone', 'check', 'with', 'apply', 'shape', 'def', 'spa', 'validate', 'isOptional']) {
      expect(ZOD_SCHEMA_METHODS as readonly string[], `schema.${m} is not an allowed method`).not.toContain(m);
    }
    for (const m of ['meta', 'register', 'clone', 'check', 'with']) expect(typeof (str as unknown as Record<string, unknown>)[m], `schema.${m} exists`).toBe('function');
    expect(typeof (zr.lazy as (f: () => unknown) => unknown), 'lazy').toBe('function');
    expect([...ZOD_REGISTRY_NAMES]).toEqual(['registry', 'meta']);
    // zod's lazy keeps the getter's result for good: the reason it is out
    let calls1 = 0;
    const lz = zodRuntime.lazy(() => { calls1++; return zodRuntime.string(); });
    lz.safeParse('a'); lz.safeParse('b');
    expect(calls1).toBe(1);
  });

  it('what remains open, pinned: these pass C14 (the handles refusing use after the call ends stand behind them)', () => {
    const NEW = /^C14 /;
    for (const src of [
      // `meta` aliased through a local and then called: only .meta(data) as a call is seen
      `${Z}export function f(h: object) { const m = z.string().meta; return m.call(z.string(), { id: 'k', h } as never); }`,
    ]) {
      expect(connectorStateRules(CONN, src).filter((x) => NEW.test(x.rule)), src).toEqual([]);
      realmCount('state-blind', 'clean');
    }
  });
});

describe('C15 nothing scheduled beyond the call (precision)', () => {
  it("flags the review's timers and every way of naming a scheduling or weak-reference facility", () => {
    const F = (n: string): string => `C15 ${n}`;
    realmFlagged('C15', [
      ["export function create(h: { log: { info(m: string): void } }) { setTimeout(() => h.log.info('late'), 0); }", F('setTimeout')],
      ['export function create(h: object) { queueMicrotask(() => void h); }', F('queueMicrotask')],
      ['export function f() { const later = setTimeout; return later; }', F('setTimeout')],
      ['export function f(o: { setTimeout: (g: () => void) => void }) { const { setTimeout: st } = o; st(() => undefined); }', F('setTimeout')],
      ['export function f(o: Record<string, unknown>) { return o[\'queueMicrotask\']; }', F('queueMicrotask (quoted key)')],
      ['export function f(g: () => void) { setTimeout /* later */ (g, 0); }', F('setTimeout')], [`export function f(g: () => void) { ${esc('setTimeout', 0)}(g, 0); }`, F('setTimeout')],
      ['export function f(g: () => void) { setTimeout\n    (g, 0); }', F('setTimeout')], ['export function f(t = setInterval) { return t; }', F('setInterval')],
      ['export function f(h: object) { return new WeakRef(h); }', F('WeakRef')], ['export function f(g: () => void) { return new FinalizationRegistry(g); }', F('FinalizationRegistry')],
      ['export function f(s: { addEventListener(t: string, g: () => void): void }, g: () => void) { s.addEventListener("abort", g); }', F('addEventListener')],
      ['export function f() { return AbortSignal.timeout(5); }', F('AbortSignal')], ['export function f(ctx: { waitUntil(p: Promise<void>): void }, p: Promise<void>) { ctx.waitUntil(p); }', F('waitUntil')],
      ['export function f(a: Int32Array) { return Atomics.waitAsync(a, 0, 0); }', F('Atomics')], ['export function f(g: () => void) { setImmediate(g); }', F('setImmediate')],
      ['export function f() { return new MessageChannel(); }', F('MessageChannel')], ['export type T = typeof setTimeout;', F('setTimeout')],
      ['export function f(h: { timers: { setTimeout(g: () => void): void } }) { h.timers.setTimeout(() => undefined); }', F('setTimeout')],
      ['export function f(id: number) { clearTimeout(id); }', F('clearTimeout')],
    ]);
  });

  it('does not flag look-alikes, literals, comments, or WeakMap / WeakSet / Promise.all inside a method', () => {
    stateClean('C15', [
      'export function f(h: { deadlineMs: number }): number { const timeoutMs = h.deadlineMs; const setTimeoutMs = 5; const weakRefCount = 0; return timeoutMs + setTimeoutMs + weakRefCount; }',
      "export const DOC = 'never setTimeout(f) or queueMicrotask(g)'; export const NAME = 'setTimeout';", 'export function f(a: string): string { return `setTimeout(${a}) WeakRef`; }',
      'export function f(s: string): boolean { return /setTimeout|WeakRef|queueMicrotask/.test(s); }', '// queueMicrotask(f); setTimeout(g)\nexport const A = 1;',
      'export function f(xs: readonly object[]): boolean { const m = new WeakMap<object, number>(); for (const x of xs) m.set(x, 1); return m.has(xs); }',
      'export async function f(h: { http(): Promise<number> }): Promise<number> { const [a, b] = await Promise.all([h.http(), h.http()]); return a + b; }',
      'export function f(o: { timeout: number }): number { return o.timeout; }',
    ]);
  });
});

describe('C16 no accessor by any route (precision)', () => {
  it("flags the review's descriptor map and every other way of reaching Object.create's second argument", () => {
    const M = 'C16 create called with a property-descriptor map';
    const R = 'C16 create read without a direct one-argument call';
    const D = 'C16 create taken by destructuring';
    realmFlagged('C16', [
      ['export function f() { return Object.create(null, { x: { get() { return 1; } } }); }', M],
      ['export function f(p: object, d: PropertyDescriptorMap) { return Object.create(p, d); }', M],
      ['export function f(d: PropertyDescriptorMap) { const O = Object; return O.create(null, d); }', M],
      ['export function f(d: PropertyDescriptorMap, O = Object) { return O.create(null, d); }', M],
      ['export function f(a: [object, PropertyDescriptorMap]) { return Object.create(...a); }', M],
      ["export function f(d: PropertyDescriptorMap) { return Object['create'](null, d); }", M], ['export function f(d: PropertyDescriptorMap) { return Object?.create?.(null, d); }', M],
      ['export function f(d: PropertyDescriptorMap) { return Object . /* x */ create\n  (null, d); }', M],
      ['export function f(d: PropertyDescriptorMap) { const { create } = Object; return create(null, d); }', D],
      ['export function f(d: PropertyDescriptorMap, { create: c } = Object) { return c(null, d); }', D],
      ['export function f(d: PropertyDescriptorMap) { let c: (p: null, d: PropertyDescriptorMap) => object; ({ create: c } = Object); return c(null, d); }', D],
      ['export function f(d: PropertyDescriptorMap) { const c = Object.create; return c(null, d); }', R],
      ['export function f(d: PropertyDescriptorMap) { return Object.create.call(null, null, d); }', R],
      ['export function f(d: PropertyDescriptorMap) { return [Object.create][0]!(null, d); }', R],
      ['export function f(g: (c: unknown) => void) { g(Object.create); }', R],
    ]);
  });

  it('the other accessor routes are refused by the earlier rules (pinned)', () => {
    realmFlagged('C16', [
      ["export function f(o: object) { Reflect.defineProperty(o, 'x', { get: () => 1 }); }", 'C2 banned identifier Reflect'],
      ["export function f(o: { __defineGetter__(k: string, g: () => number): void }) { o.__defineGetter__('x', () => 1); }", 'C4 prototype traversal (__defineGetter__)'],
      ['export function f(o: object) { Object.defineProperties(o, { x: { get: () => 1 } }); }', 'C4 prototype traversal (defineProperties)'],
      ["export function f(o: object) { Object.defineProperty(o, 'x', { get: () => 1 }); }", 'C4 prototype traversal (defineProperty)'],
      ['export function f(o: object) { return new Proxy(o, { get: () => 1 }); }', 'C2 banned identifier Proxy'],
      ['export function f() { return { get x() { return 1; } }; }', 'C11 accessor syntax (get x)'],
      ['export function f(o: object) { Error.captureStackTrace(o); }', 'C13 global configuration (captureStackTrace)'],
      ['export function f() { return class { get x() { return 1; } }; }', 'C17 class'],
    ]);
  });

  it('does not flag Object.create(proto), a key or a method named create, or the text in a literal', () => {
    stateClean('C16', [
      'export function f(p: object): object { return Object.create(p); }', 'export function f(): object { return Object.create(null); }',
      'export function f(p: object): object { return Object.create(p /* , descriptors */); }', 'export function f() { return { create: (h: object) => h }; }',
      'export interface I { create(h: object): void }', 'export function f(h: { creator: { createdAt: number } }): number { return h.creator.createdAt; }',
      "export const DOC = 'Object.create(null, { x: { get() {} } })';", 'export function g(): number { function create(a: number, b: number): number { return a + b; } return create(1, 2); }',
    ]);
  });
});

describe('C17 no class and no super (precision)', () => {
  it("flags the review's super write and every class or super spelling", () => {
    const S = 'C17 super';
    const K = 'C17 class';
    realmFlagged('C17', [
      ['export class A extends Array { m(): void { Object.assign(super.push, { x: 1 }); } }', S],
      ['export class A extends Array { m(): void { Object.assign(super.push, { x: 1 }); } }', K],
      ['export function f() { const o = { m() { return Object.assign(super.toString, { x: 1 }); } }; return o; }', S],
      ["export function f() { return { m() { return super ['toString']; } }; }", S], ['export function f() { return { m() { return super\n  .toString; } }; }', S],
      ['export function f() { return { m() { return super/* c */.toString; } }; }', S],
      ['export function f() { const A = class { static saved: unknown[] = []; }; return A; }', K], ['export default class {}', K], ['abstract class B {}\nexport const b = 1;', K],
      ['export function f() { return class extends Array {}; }', K], ['class S { static n = 0; static bump(): number { return ++this.n; } }\nexport const s = 1;', K],
    ]);
  });

  it('does not flag members, keys or type members named class or super, or the words in literals and comments', () => {
    stateClean('C17', [
      'export function f(o: { class: string; super?: number }): string { return o.class + String(o.super); }',
      "export function f() { return { class: 'read', superset: 1, subclass: 2, classify: 3 }; }", 'export type T = { class: string; super?: number };',
      "export const DOC = 'class A extends B { m() { super.m(); } }';", 'export function f(s: string): boolean { return /class|super/.test(s); }', '// class A {}; super.push\nexport const A = 1;',
    ]);
  });
});

describe('C14–C17 hold for the real tree and the samples, and are not vacuous', () => {
  it('every file under src/connectors/ passes C14–C17 (the four connectors and the eight manifests)', () => {
    expect(CONNECTOR_FILES.size).toBeGreaterThanOrEqual(10);
    expect(CONNECTOR_FILES.has('src/connectors/imap/index.ts') && CONNECTOR_FILES.has('src/connectors/icloud-mail/index.ts')).toBe(true);
    expect(runRule(CONNECTOR_FILES, connectorStateRules)).toEqual([]);
    expect(runRule(FILES, connectorStateRules)).toEqual([]);
    expect(connectorStateRules('src/core/egress.ts', 'let x = new Map(); setTimeout(f); class A {}')).toEqual([]);
    realmCount('state-tree', 'clean');
  });

  it('the realistic sample passes C14–C17; each mutation into state, scheduling, a descriptor map or a class is caught', () => {
    expect(connectorStateRules(CONN, SAMPLE_CONNECTOR)).toEqual([]);
    realmCount('sample', 'clean');
    const mutate = (from: string, to: string): string => { expect(SAMPLE_CONNECTOR).toContain(from); return SAMPLE_CONNECTOR.replace(from, to); };
    for (const [from, to, expected] of [
      ['const DEFAULT_PAGE = 25;', 'let DEFAULT_PAGE = 25;', 'C14 module-scope let'],
      ['const BATCH = 10;', 'const BATCH = 10;\nconst SEEN = new Map<string, number>();', 'C14 module-scope const SEEN bound to a new expression'],
      ['  const imap = h.imap;', '  const imap = h.imap;\n  (folderId as unknown as { h: unknown }).h = h;', 'C14 write into module-scope state'],
      ['  const imap = h.imap;', '  const imap = h.imap;\n  setTimeout(() => h.log.event("late", {}), 0);', 'C15 setTimeout'],
      ['        return Object.freeze(out);', '        return Object.freeze(Object.create(null, { out: { value: out } }));', 'C16 create called with a property-descriptor map'],
      ['function mapError(e: unknown): BridgeError {', 'function mapError(e: unknown): BridgeError {\n  void class {};', 'C17 class'],
    ] as const) {
      expect(allLabels(mutate(from, to)).some((l) => l.includes(expected)), `${to}\n  expected ${expected} in ${JSON.stringify(allLabels(mutate(from, to)))}`).toBe(true);
      realmCount('sample', 'flagged');
    }
  });

  it('the model connector (held to C0–C13 above) meets C14 only at its module-level object literal', () => {
    expect(connectorStateRules(CONN, MODEL_CONNECTOR).map((x) => x.rule)).toEqual([
      'C14 module-scope const FLAGS bound to an object literal: module scope keeps no state between calls (allowed: a primitive, a function, a zod schema or a kit definition)',
    ]);
  });

  it('a planted violating file is reported with its path and line, for each rule', () => {
    const planted = new Map(CONNECTOR_FILES);
    planted.set('src/connectors/imap/bad.ts', 'let saved: unknown;\nexport function f(g: () => void) { setTimeout(g, 0); }\nexport function o() { return Object.create(null, {}); }\nexport class A {}\n');
    expect(runRule(planted, connectorStateRules)).toEqual([
      'src/connectors/imap/bad.ts:1 C14 module-scope let: a binding that can change keeps state between calls (use const, bound to a primitive, a function, a zod schema or a kit definition)',
      "src/connectors/imap/bad.ts:2 C15 setTimeout (nothing a connector starts may run after its method returns)",
      'src/connectors/imap/bad.ts:3 C16 create called with a property-descriptor map or a spread argument (it can define accessors)',
      'src/connectors/imap/bad.ts:4 C17 class (connectors are functions and object literals: a class keeps static state and reaches shared prototypes)',
    ]);
  });

  it('the pinned vocabularies: the definers are the kit\'s, the scheduling names, and what C2 already bans', () => {
    expect(KIT_DEFINERS).toEqual(['defineConnector', 'defineConnectorDecl']);
    const kit = stripSource(FILES.get('src/gateway/kit.ts')!).code;
    for (const d of KIT_DEFINERS) expect(kit, d).toMatch(new RegExp(`export function ${d}\\b`));
    expect([...SCHEDULING_NAMES].sort()).toEqual([
      'AbortSignal', 'Atomics', 'FinalizationRegistry', 'MessageChannel', 'MessagePort', 'WeakRef', 'addEventListener', 'clearImmediate', 'clearInterval', 'clearTimeout',
      'queueMicrotask', 'removeEventListener', 'setImmediate', 'setInterval', 'setTimeout', 'waitUntil',
    ]);
    for (const name of ['scheduler', 'Reflect', 'Proxy']) expect(BANNED_IDENTIFIERS as readonly string[], name).toContain(name);
    for (const name of SCHEDULING_NAMES) expect(BANNED_IDENTIFIERS as readonly string[], name).not.toContain(name);
  });
});

describe('what C14–C17 cannot see (pinned, so that a change in the rules\' reach shows up here)', () => {
  it('these pass C14–C17; the handles refusing use after the call ends are what stands behind them', () => {
    const NEW = /^C1[4-7] /;
    for (const src of [
      // a floating promise: the method starts work it neither awaits nor returns
      "export async function create(h: { http(): Promise<number>; log: { info(m: string): void } }) { void h.http().then(() => h.log.info('late')); }",
      // a factory imported from another file (base or own directory): checked only where that file calls it at module load
      `${DEF}import { mkState } from '../imap/index';\nexport const c = defineConnector(icloudMail, mkState());`,
      `${DEF}import { mkState } from './helper';\nexport const c = defineConnector(icloudMail, mkState());`,
      // a scheduling name assembled at run time (C5 refuses the computed key; C15 cannot know the name)
      "export function f(o: Record<string, unknown>) { const k = ['set', 'Timeout'].join(''); return o[k]; }",
      // state handed to another module's function, which may keep it
      "import { stash } from '../../gateway/kit';\nexport function create(h: object) { stash(h); }",
    ]) {
      expect(connectorStateRules(CONN, src).filter((x) => NEW.test(x.rule)), src).toEqual([]);
      realmCount('state-blind', 'clean');
    }
  });
});

describe('C14–C17 self-check coverage', () => {
  it('every new rule has must-flag and must-not-flag self-checks (minimum counts)', () => {
    const MIN: Record<string, { flagged: number; clean: number }> = {
      C14: { flagged: 194, clean: 58 }, C15: { flagged: 20, clean: 8 }, C16: { flagged: 23, clean: 8 }, C17: { flagged: 11, clean: 6 },
      'state-tree': { flagged: 0, clean: 1 }, 'state-blind': { flagged: 0, clean: 6 }, sample: { flagged: 17, clean: 3 },
    };
    for (const [rule, min] of Object.entries(MIN)) {
      expect(realmTally[rule]?.flagged ?? 0, `${rule} flagged`).toBeGreaterThanOrEqual(min.flagged);
      expect(realmTally[rule]?.clean ?? 0, `${rule} clean`).toBeGreaterThanOrEqual(min.clean);
    }
  });
});


// ---------------------------------------------------------------------------------------------
// The exact import pins of the connector code files. C1 lets a connector value-import the kit and the pinned connector-safe
// protocol modules, but not WHICH of their names: a connector could still take a presentation helper of a shared protocol
// module (structuredAddress, plainSnippet, messageFromParsed of src/protocols/mailrest/common.ts build results for the
// client, which is the category's work). So each connector code file's imports are pinned exactly, name by name, value and
// type apart: any new import, or any new name from a module already imported, is a deliberate change of this pin.
// The statements are found by the scan library's lexer (tokenize) and must agree with its import readers (importsOf and
// moduleRefsOf: the same modules, in order, the same type-only flags); only the imported names are read here, from the
// tokens between each statement's keyword and its `from`.
import { tokenize } from './scan-lib';

/** `<value|type> <module from the repository root>` → the imported names, sorted (`a as b` for a renamed import). A name
 *  of an `import type` statement, or written `type X` inside a value import, is a type name; every other name a value. */
function importPinOf(file: string, src: string): Record<string, string[]> {
  const s = stripSource(src);
  const toks = tokenize(s);
  const found: { spec: string; typeOnly: boolean; names: { name: string; type: boolean }[] }[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    const prev = toks[i - 1];
    const atStatement = prev === undefined || (prev.k === 'p' && (prev.v === ';' || prev.v === '}')) || t.nl;
    if (t.k !== 'id' || (t.v !== 'import' && t.v !== 'export') || !atStatement) continue;
    let j = i + 1;
    while (j < toks.length && !(toks[j]!.k === 'id' && toks[j]!.v === 'from' && toks[j + 1]?.k === 'str') && !(toks[j]!.k === 'p' && toks[j]!.v === ';')) j++;
    if (j >= toks.length || toks[j]!.v !== 'from') continue;
    const clause = toks.slice(i + 1, j);
    const typeOnly = clause[0]?.v === 'type' && clause[1] !== undefined && clause[1].v !== ',';
    const names: { name: string; type: boolean }[] = [];
    let k = typeOnly ? 1 : 0;
    while (k < clause.length) {
      const c = clause[k]!;
      if (c.k === 'p') { k++; continue; }
      if (c.v === '*') { k++; continue; }
      const inlineType = c.v === 'type' && clause[k + 1]?.k === 'id' && clause[k + 1]!.v !== 'as';
      const first = inlineType ? k + 1 : k;
      const hasAlias = clause[first + 1]?.v === 'as' && clause[first + 2]?.k === 'id';
      names.push({ name: hasAlias ? `${clause[first]!.v} as ${clause[first + 2]!.v}` : clause[first]!.v, type: typeOnly || inlineType });
      k = hasAlias ? first + 3 : first + 1;
    }
    found.push({ spec: toks[j + 1]!.v, typeOnly, names });
  }
  // The statements are the scan library's own: same modules, same order, same type-only flags, only static imports.
  const lib = importsOf(s.noComments).map((r) => `${r.spec}|${r.typeOnly}`);
  expect(found.map((f) => `${f.spec}|${f.typeOnly}`), `${file}: the lexer's statements are importsOf's`).toEqual(lib);
  expect(moduleRefsOf(s).map((r) => `${r.form}|${r.spec}|${r.typeOnly}`), `${file}: only static imports`).toEqual(lib.map((x) => `import|${x}`));
  const out: Record<string, string[]> = {};
  for (const f of found) {
    for (const n of f.names) (out[`${n.type ? 'type' : 'value'} ${resolveSpec(file, f.spec)}`] ??= []).push(n.name);
  }
  for (const v of Object.values(out)) v.sort();
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

// Reviewed when pinned: every value name the two linked connectors take from src/protocols/mailrest/{graph,gmail,common}.ts
// and src/protocols/mime/parse.ts is a request-path builder, a provider-JSON reader, a validity predicate, a byte decoder,
// a header filter feeding the raw or rebuilt form, or mapLimit (today's fan-out); none builds a client result.
const IMPORT_PINS: Readonly<Record<string, Record<string, string[]>>> = {
  // P5a: the template's imports are the minimum a read-only REST mail connector needs: the kit's four values (BridgeError,
  // defineConnector, isLocalId, statusToError), its own manifest, and the contract and mail dto types. It is not registered.
  'src/connectors/_template/index.ts': {
    'type src/categories/mail/dto': [
      'MailConnector', 'MailContainerListDto', 'MailContainerRef', 'MailFetchOptions', 'MailFetchedDto', 'MailListOptions', 'MailPageRequest',
      'MailQuery', 'MailSearchPageDto',
    ],
    'type src/gateway/contract': ['ConnectorHandles', 'ConnectorImpl', 'HttpResponse', 'LocalId', 'MailCapability'],
    'value src/connectors/_template/manifest': ['templateManifest'],
    'value src/gateway/kit': ['BridgeError', 'defineConnector', 'isLocalId', 'statusToError'],
  },
  // D4c-calendar: the CalDAV connector's value names are request body and header builders, response and text readers, href
  // and path checks, and the home discovery with its cache key; none builds a client result (the calendar category does).
  'src/connectors/caldav/index.ts': {
    'type src/categories/calendar/dto': ['CalCreatedDto', 'CalPutDto', 'CalendarConnector', 'CalendarEntryDto', 'EventResourceDto'],
    'type src/gateway/contract': ['CalendarCapability', 'ConnectorHandles', 'ConnectorImpl', 'HttpResponse'],
    'type src/protocols/dav/caldav': ['CalendarEntry'],
    'type src/protocols/dav/connector-io': ['DavHome', 'DavPort', 'DavPreset'],
    'type src/protocols/dav/multistatus': ['DavResponse'],
    'value src/connectors/caldav/manifest': ['caldav'],
    'value src/gateway/kit': ['BridgeError', 'defineConnector'],
    'value src/protocols/dav/caldav': [
      // S5a: the generic connector's PROPFIND that also asks each calendar's owner, and the iCloud origin check it now shares
      // with the preset (both pure).
      'CALENDAR_CONTENT_TYPE', 'CALENDAR_OWNER_PROPFIND_BODY', 'CALENDAR_PROPFIND_BODY', 'GETETAG_BODY', 'calendarQueryBody', 'davText', 'etagFromHeader', 'ifMatchValue',
      'parentCollection', 'toCalendarEntry',
    ],
    'value src/protocols/dav/connector-io': ['DAV_HOME_TTL_SEC', 'davHomeCacheKey', 'discoverHomeVia', 'isIcloudDavOrigin', 'multistatusCounted', 'withHomeVia'],
    'value src/protocols/dav/href': ['isValidPath', 'pathFromHref', 'resolveResourcePath', 'splitAbsoluteHref'],
    'value src/protocols/dav/multistatus': ['getetagOf', 'propOk'],
  },
  // D4c-contacts: the CardDAV connector's value names are request body and header builders, response and text readers, href
  // and path checks, and the home discovery with its cache key (davText, etagFromHeader and ifMatchValue are the CalDAV
  // module's pure text helpers); none builds a client result (the contacts category does).
  'src/connectors/carddav/index.ts': {
    'type src/categories/contacts/dto': ['CardBatchDto', 'CardBookListDto', 'CardCreatedDto', 'CardEtagDto', 'CardListingDto', 'ContactsConnector'],
    'type src/gateway/contract': ['ConnectorHandles', 'ConnectorImpl', 'ContactsCapability', 'HttpResponse'],
    'type src/protocols/dav/connector-io': ['DavHome', 'DavPort', 'DavPreset'],
    'type src/protocols/dav/multistatus': ['DavResponse'],
    'value src/connectors/carddav/manifest': ['carddav'],
    'value src/gateway/kit': ['BridgeError', 'defineConnector'],
    'value src/protocols/dav/caldav': ['davText', 'etagFromHeader', 'ifMatchValue'],
    'value src/protocols/dav/carddav': ['ETAG_BODY', 'LISTING_BODY', 'VCARD_CONTENT_TYPE', 'isCardListed', 'multigetBody'],
    // S5a: the address books of the home (a listing through the port, as discovery) and the iCloud origin check.
    'value src/protocols/dav/connector-io': [
      'DAV_HOME_TTL_SEC', 'addressBooksVia', 'davHomeCacheKey', 'discoverHomeVia', 'isIcloudDavOrigin', 'multistatusCounted', 'withHomeVia',
    ],
    'value src/protocols/dav/href': ['isValidPath', 'pathFromHref', 'resolveResourcePath', 'splitAbsoluteHref'],
    'value src/protocols/dav/multistatus': ['getetagOf', 'propOk'],
  },
  'src/connectors/icloud-contacts/index.ts': { // D4c-contacts: the iCloud preset over the CardDAV implementation
    'type src/protocols/dav/connector-io': ['DavPreset'],
    'value src/connectors/carddav/index': ['carddavImpl'],
    'value src/connectors/icloud-contacts/manifest': ['icloudContacts'],
    'value src/gateway/kit': ['defineConnector'],
    'value src/protocols/dav/connector-io': ['isIcloudDavOrigin'],
  },
  'src/connectors/icloud-calendar/index.ts': { // D4c-calendar: the iCloud preset over the CalDAV implementation
    'type src/protocols/dav/connector-io': ['DavPreset'],
    'value src/connectors/caldav/index': ['caldavImpl'],
    'value src/connectors/icloud-calendar/manifest': ['icloudCalendar'],
    'value src/gateway/kit': ['defineConnector'],
    'value src/protocols/dav/connector-io': ['isIcloudDavOrigin'],
  },
  'src/connectors/gmail-mail/index.ts': {
    // S2: the writes (update, saveDraft, threadRef) add the append/change/update DTO types and ThreadRefDto, ComposedMessage, and the pure
    // request-body and path builders of the modify, trash, draft and thread routes (src/protocols/mailrest/gmail.ts); none sends a byte.
    'type src/categories/mail/dto': [
      'MailAppendOptions', 'MailAppendedDto', 'MailChange', 'MailConnector', 'MailContainerDto', 'MailContainerListDto', 'MailContainerRef',
      'MailDescribeDto', 'MailDescribeItemDto', 'MailDescribeOptions',
      'MailEnvelopeDto', 'MailFetchOptions', 'MailFetchedDto', 'MailListOptions', 'MailPageRequest', 'MailQuery', 'MailSearchPageDto',
      'MailUpdateOptions', 'MailUpdateOutcomeDto', 'MailUpdateResultDto', 'ThreadRefDto',
    ],
    'type src/gateway/contract': ['ComposedMessage', 'ConnectorHandles', 'ConnectorImpl', 'HttpResponse', 'LocalId', 'MailCapability'],
    'type src/protocols/mailrest/gmail': ['GmailLabel'],
    'value src/connectors/gmail-mail/manifest': ['gmailMail'],
    'value src/gateway/kit': ['BridgeError', 'KIT_LIMITS', 'asLocal', 'defineConnector', 'linkedStatusError'],
    'value src/protocols/mailrest/common': ['mapLimit'],
    'value src/protocols/mailrest/gmail': [
      'ALL_MAIL', 'GMAIL_DRAFTS_PATH', 'GMAIL_LABELS_PATH', 'decodeGmailB64', 'draftBody', 'draftMessageIdOf', 'flagsOf', 'gmailSearchTerms',
      'headerBlock', 'headerList', 'internalIso', 'internalIsoOrNull', 'isGmailId', 'isJsonObject', 'isLabelId', 'isListedSystem', 'isModifiableLabel',
      'isPageToken', 'keptRebuiltHeaders', 'labelCountsOf', 'labelIdsOf', 'labelPath', 'labelsOf', 'locationOf', 'messageIdsOf', 'messagePath',
      'messagesListPath', 'metadataPath', 'modifyBody', 'modifyPath', 'nextPageTokenOf', 'parseGmailJson', 'roleLabelOf', 'roleOfLabel',
      'sizeEstimate', 'stringOrNull', 'threadIdOf', 'threadPath', 'trashPath', 'walkParts',
    ],
    'value src/protocols/mime/parse': ['decodeCharset', 'isFullParse'],
  },
  'src/connectors/graph-mail/index.ts': {
    // S2: the writes (update, saveDraft) add the append/change/update DTO types, ComposedMessage and HttpMethod, and the pure request-body
    // and path builders of the draft-create, move and flags routes (src/protocols/mailrest/graph.ts); none sends a byte.
    // S2 fix pass (C-3): MailListOptions (the write's fresh listing asks for Outbox) and GRAPH_OUTBOX_WELL_KNOWN, the constant
    // well-known name it reads; neither sends a byte on its own.
    'type src/categories/mail/dto': [
      'MailAppendOptions', 'MailAppendedDto', 'MailChange', 'MailConnector', 'MailContainerDto', 'MailContainerListDto', 'MailContainerRef',
      'MailDescribeDto', 'MailDescribeItemDto', 'MailDescribeOptions',
      'MailEnvelopeDto', 'MailFetchOptions', 'MailFetchedDto', 'MailListOptions', 'MailPageRequest', 'MailQuery', 'MailRole', 'MailSearchPageDto',
      'MailUpdateOptions', 'MailUpdateOutcomeDto', 'MailUpdateResultDto',
    ],
    'type src/gateway/contract': ['ComposedMessage', 'ConnectorHandles', 'HttpMethod', 'HttpResponse', 'LocalId'],
    'type src/protocols/mailrest/graph': ['GraphFolder'],
    'value src/connectors/graph-mail/manifest': ['graphMail'],
    'value src/gateway/kit': ['BridgeError', 'KIT_LIMITS', 'asLocal', 'defineConnector', 'linkedStatusError'],
    'value src/protocols/mailrest/common': ['mapLimit'],
    'value src/protocols/mailrest/graph': [
      'FOLDERS_BASE', 'FOLDER_DEPTH_MAX', 'GRAPH_DRAFT_CREATE_PATH', 'GRAPH_FOLDERS_MAX', 'GRAPH_FOLDER_REQUESTS_MAX', 'GRAPH_OUTBOX_WELL_KNOWN', 'GRAPH_ROLES',
      'attachmentsPath', 'childFoldersBase', 'createdIdOf', 'draftMimeBody', 'flagsBody', 'flagsOf', 'folderGetPath', 'folderOf', 'folderPagePath',
      'folderUrlPart', 'headerListOf', 'isGraphId', 'isJsonObject', 'isSkip', 'isSkipToken', 'isoOrNull', 'keptHeaders', 'listedLocal',
      'messageDescribePath', 'messageFlagsPath', 'messageFullPath', 'messageMetaPath', 'messageMovePath', 'messageRawPath', 'moveBody', 'moveDestinationOf',
      'pageTokenOf', 'parseJsonObject', 'rawAddressOf', 'rawAddressesOf', 'rebuiltPagePath', 'roleKeyword', 'searchPath', 'sizeOf', 'strOrNull',
      'unsearchableTerm', 'wellKnownName', 'wellKnownPath',
    ],
    'value src/protocols/mime/parse': ['isFullParse'],
  },
  'src/connectors/icloud-mail/index.ts': {
    'value src/connectors/icloud-mail/manifest': ['icloudMail'],
    'value src/connectors/imap/index': ['imapMailImpl'],
    'value src/gateway/kit': ['defineConnector'],
  },
  'src/connectors/imap/index.ts': {
    'type src/categories/mail/dto': [
      'MailAppendOptions', 'MailAppendedDto', 'MailChange', 'MailConnector', 'MailContainerDto', 'MailContainerListDto', 'MailContainerRef',
      'MailDescribeDto', 'MailDescribeItemDto', 'MailDescribeOptions',
      'MailEnvelopeDto', 'MailErrorDto', 'MailFetchOptions', 'MailFetchedDto', 'MailListOptions', 'MailPageRequest', 'MailQuery', 'MailRole',
      'MailSearchPageDto', 'MailUpdateOptions', 'MailUpdateOutcomeDto', 'MailUpdateResultDto',
    ],
    'type src/gateway/contract': [
      'ComposedMessage', 'ConnectorHandles', 'ConnectorImpl', 'ImapAppendFlag', 'ImapAppended', 'ImapFolder', 'ImapFolderRole', 'ImapFolderView',
      'ImapHandle', 'ImapSelected', 'ImapStoreFlag', 'ImapSummary', 'LocalId', 'MailCapability',
    ],
    'type src/gateway/kit': ['ErrorCode'],
    'value src/connectors/imap/manifest': ['imap as imapDecl'],
    'value src/gateway/kit': ['BridgeError', 'KIT_LIMITS', 'asLocal', 'defineConnector'],
    'value src/protocols/imap/client': ['internalDateToIso', 'toMailFlags'],
    // S5a: the wider folder-name table of the generic connector and the flags that mark a combined folder (both pure).
    'value src/protocols/imap/folders': ['isInbox', 'isSelectable', 'isViewFlagged', 'roleOf', 'sameFolder', 'wideNameRole'],
    'value src/protocols/imap/local-id': [
      'packImapPosition', 'packMailboxLocal', 'packMessageLocal', 'unpackImapPosition', 'unpackMailboxLocal', 'unpackMessageLocal',
    ],
    'value src/protocols/mime/parse': ['isFullParse'],
  },
};

describe('the exact import pins of the connector code files', () => {
  it('each connector code file imports exactly its pinned names, value and type apart', () => {
    const code = [...CONNECTOR_FILES.keys()].filter((f) => !f.endsWith('/manifest.ts')).sort();
    expect(code).toEqual(Object.keys(IMPORT_PINS).sort());
    for (const f of code) expect(importPinOf(f, FILES.get(f)!), f).toEqual(IMPORT_PINS[f]);
  });

  it('the pin has teeth: a doctored import list of each connector is rejected', () => {
    const differs = (f: string, src: string): boolean => JSON.stringify(importPinOf(f, src)) !== JSON.stringify(IMPORT_PINS[f]);
    const doctor = (f: string, from: string, to: string): string => { const src = FILES.get(f)!; expect(src, f).toContain(from); return src.replace(from, to); };
    const kitLine = (f: string): string => /^import \{[^}]*\} from '\.\.\/\.\.\/gateway\/kit';\n/m.exec(FILES.get(f)!)![0];
    for (const f of Object.keys(IMPORT_PINS)) {
      expect(differs(f, FILES.get(f)!), f).toBe(false);
      // One extra value import from the shared mail-REST module: a presentation helper, as its own statement.
      expect(differs(f, doctor(f, kitLine(f), `${kitLine(f)}import { plainSnippet } from '../../protocols/mailrest/common';\n`)), `${f} + plainSnippet`).toBe(true);
      // One more name in a statement already there.
      expect(differs(f, doctor(f, 'defineConnector', 'defineConnector, untrusted')), `${f} + a name`).toBe(true);
    }
    // One type import turned into a value import (each connector that has one).
    for (const f of ['src/connectors/graph-mail/index.ts', 'src/connectors/gmail-mail/index.ts', 'src/connectors/imap/index.ts']) {
      for (const mod of ['categories/mail/dto', 'gateway/contract']) {
        const stmt = new RegExp(`^import type (\\{[^}]*\\} from '\\.\\./\\.\\./${mod}';)$`, 'm');
        const src = FILES.get(f)!;
        expect(stmt.test(src), `${f} ${mod}`).toBe(true);
        expect(differs(f, src.replace(stmt, 'import $1')), `${f} type → value (${mod})`).toBe(true);
      }
    }
    // An inline `type` name dropped (GraphFolder, GmailLabel, ErrorCode become value names).
    expect(differs('src/connectors/graph-mail/index.ts', doctor('src/connectors/graph-mail/index.ts', 'type GraphFolder', 'GraphFolder'))).toBe(true);
    expect(differs('src/connectors/gmail-mail/index.ts', doctor('src/connectors/gmail-mail/index.ts', 'type GmailLabel', 'GmailLabel'))).toBe(true);
    expect(differs('src/connectors/imap/index.ts', doctor('src/connectors/imap/index.ts', 'type ErrorCode', 'ErrorCode'))).toBe(true);
    // A statement the lexer reads differently from importsOf fails the cross-check rather than slipping past it.
    expect(() => importPinOf('src/connectors/x/index.ts', "import { a } from './a';\nconst m = await import('./b');\n")).toThrow();
  });
});
