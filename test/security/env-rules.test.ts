// Environment rules (GATEWAY-DESIGN §6.6, §6.9; SEC-99 P4b part). Only the secrets broker, src/core/secrets.ts, reads a
// secret or indexes the environment by a computed name. Built on the scanner library (./scan-lib): every rule runs on
// lexed source, so comments never match, and string-literal contents count only where a rule says so.
//
//  - R1: outside src/core/secrets.ts no code names a secret as an identifier (a property access `env.SETUP_TOKEN`, a
//    destructuring `{ SETUP_TOKEN }` or `{ SETUP_TOKEN: t }`, an object key) or reads one by a quoted key
//    (`x['SETUP_TOKEN']`, `x?.["…"]`, `{ ['SETUP_TOKEN']: t } = env`). String literals that merely name a secret
//    (config synthesis `secret: 'APPLE_APP_PASSWORD'`, page text, the broker's own arguments) stay allowed. The one
//    permanent exception: src/core/env.ts declares each secret as an optional property of `Env` (`NAME?: string`).
//  - R2: bracket-indexing the environment object (`env[…]`, `env?.[…]`), casting it (`env as …`, `<T>env`), or reading
//    it reflectively (`Reflect.*(env…)`, `Object.keys/values/entries/getOwnProperty*(env…)`) appears only in
//    src/core/secrets.ts, plus a COUNT-PINNED exemption for the sites that index non-secret variable names from
//    constant lists (parseConfig and configKey in core/config.ts, legacyLayer in config/load.ts) and the passkey
//    module's STATE-binding probe. A new cast or index anywhere, including a third one in core/config.ts, fails.
//    (Indexing goes through the cast: `Env` has no index signature, so a computed read needs one.)
//    Extended after the two independent reviews to COPIES AND ALIASES of the object: outside the broker, spreading it
//    (`...env`, `...deps.env`, `...this.env`), passing it whole to Object.assign / fromEntries / create, Object.keys /
//    values / entries, JSON.stringify, structuredClone or Array.from, `for … in`, rest-destructuring (`{ A, ...rest } = env`),
//    a bare alias with a loosened type (`const e: any = env`, `: Record<`, `: unknown`, `: object`), and a quoted key
//    (`deps['env']`, `Reflect.get(deps, 'env')`) are violations; so is every one of these, and every index or cast, on a
//    local name that holds the object (a parameter typed `Env`, `const e = env`, `{ env: e }`; see envAliases). Passing
//    the object as an ordinary typed argument (`createEgress(env, cfg)`) or storing it in a typed deps object is not
//    one. ONE exemption, count-pinned like the others: src/auth/front.ts copies the object for the OAuth library.
//  - R3: the identifier `process` appears nowhere under src/ (with `disallow_importable_env`, nothing populates it), and
//    the global object is reached only as `globalThis.name`: computed access on globalThis / self / global
//    (`globalThis['proc' + 'ess']`), their casts, and an alias or argument of globalThis are violations.
import { describe, expect, it } from 'vitest';
import { SECRET_NAMES } from '../../src/core/secrets';
import { lineOf, runRule, SRC_FILES, stripSource, type Violation } from './scan-lib';
import { enclosingOpen, topLevelArgs } from './scan-lib';

const FILES: ReadonlyMap<string, string> = SRC_FILES;
const BROKER = 'src/core/secrets.ts';
const ENV_TYPES = 'src/core/env.ts';

/** The fixed secret names R1 protects; pinned to the broker's closed set below. */
const SECRETS = ['APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY', 'M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET'] as const;
const NAMES = SECRETS.join('|');

const R1_IDENT = 'R1 secret named as an identifier outside secrets.ts';
const R1_KEY = 'R1 secret read by a quoted key outside secrets.ts';
const R2_INDEX = 'R2 env indexed outside secrets.ts';
const R2_CAST = 'R2 env cast outside secrets.ts';
const R2_REFLECT = 'R2 env read reflectively outside secrets.ts';
const R3 = 'R3 process under src/';
// Added after the two independent reviews: copies, aliases and enumerations of the environment object, and the global object.
const R2_SPREAD = 'R2 env spread outside secrets.ts';
const R2_COPY = 'R2 env copied or serialized outside secrets.ts';
const R2_FOR_IN = 'R2 env iterated with for…in outside secrets.ts';
const R2_REST = 'R2 env rest-destructured outside secrets.ts';
const R2_ALIAS = 'R2 env aliased with a loosened type outside secrets.ts';
const R2_QUOTED = 'R2 env reached by a quoted key outside secrets.ts';
const R3_COMPUTED = 'R3 computed access on the global object under src/';
const R3_GLOBAL = 'R3 global object used other than as `globalThis.name` under src/';

/**
 * R2 exemptions, pinned by count per file: each site indexes non-secret variable names from a constant list (or probes
 * a binding), never a secret. A new cast in one of these files changes its count and fails the pin.
 */
const R2_PINNED: ReadonlyMap<string, { count: number; rule: string; why: string }> = new Map([
  ['src/core/config.ts', { count: 2, rule: R2_CAST, why: 'parseConfig (FLAG_VARS, DAILY_CAP_SETTINGS) and configKey (CONFIG_VARS)' }],
  ['src/config/load.ts', { count: 1, rule: R2_CAST, why: 'legacyLayer (the legacy safety variables, DAILY_CAP_SETTINGS)' }],
  ['src/auth/passkey.ts', { count: 1, rule: R2_CAST, why: 'whether the STATE binding exists (a binding, not a secret)' }],
  // The ONE legitimate spread of the environment: perRequestEnv copies it for the OAuth library with one binding
  // (OAUTH_PROVIDER) cleared, so the library's per-request helper cache never outlives the request. A second spread
  // anywhere, or a second one in this file, fails.
  ['src/auth/front.ts', { count: 1, rule: R2_SPREAD, why: 'perRequestEnv: `{ ...env, OAUTH_PROVIDER: undefined }` for the OAuth provider' }],
]);

/**
 * TEMPORARY allow-list: sites other workstreams of P4b own. Each entry allows AT MOST `count` violations of `rule` in
 * `file` (at most, so the owning workstream can remove its site without waiting for this file); the integration step
 * (WG) deletes this list and the "at most" leniency once every entry is gone.
 */
const TEMPORARY: readonly { file: string; rule: string; count: number; removedBy: string }[] = [
  // (empty: WE moved the sealing to src/gateway/oauth/seal.ts, which asks the broker; src/linked/seal.ts is deleted)
];

// ---------------------------------------------------------------------------------------------
// The rules

/** Identifier tokens equal to `name` in lexed code (literal contents already blanked). */
const identRe = (name: string): RegExp => new RegExp(`(?<![\\w$])(?:${name})(?![\\w$])`, 'g');

export function r1(file: string, src: string): Violation[] {
  if (file === BROKER) return [];
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  for (const m of code.matchAll(identRe(NAMES))) {
    const at = m.index ?? 0;
    // env.ts: the `Env` declaration's optional property signatures (`NAME?: string`), and nothing else.
    if (file === ENV_TYPES && /^\s*\?\s*:/.test(code.slice(at + m[0].length))) continue;
    v.push({ file, line: lineOf(code, at), rule: R1_IDENT });
  }
  // A quoted secret name used as a key: a member access (after an expression end or `?.`), or a computed key
  // followed by `:` (a destructuring or an object literal).
  const quoted = `\\[\\s*(['"\`])(?:${NAMES})\\1\\s*\\]`;
  const member = new RegExp(`(?:[\\w$)\\]]\\s*|\\?\\.\\s*)${quoted}`, 'g');
  const computedKey = new RegExp(`(?<!(?:[\\w$)\\]]\\s*|\\?\\.\\s*))${quoted}\\s*:`, 'g');
  for (const re of [member, computedKey]) {
    for (const m of noComments.matchAll(re)) v.push({ file, line: lineOf(noComments, m.index ?? 0), rule: R1_KEY });
  }
  return v;
}

/** The environment object: `env`, or a property named `env` (`deps.env`, `this.env`). */
const ENV = '(?:[\\w$]+\\s*\\??\\.\\s*)*env(?![\\w$])';

const escapeName = (n: string): string => n.replace(/\$/g, '\\$');

/**
 * Local names that hold the environment object besides `env` itself, found in lexed code: a name declared with the type
 * `Env` (`e: Env`, `bindings?: Readonly<Env>`: a parameter, a property or a variable), a plain alias (`const e = env;`,
 * `const e: Env = deps.env;`) and a destructured rename (`const { env: e } = deps`). A cast alias (`const e = env as …`)
 * is not followed: the cast itself is the pinned or flagged site. Lowercase names only, so the type `Env` is never one.
 */
export function envAliases(code: string): string[] {
  const names = new Set<string>();
  for (const m of code.matchAll(/(?<![\w$.])([a-z_$][\w$]*)\s*\??\s*:\s*(?:(?:Readonly|Partial|Required)\s*<\s*)?Env(?![\w$])/g)) names.add(m[1]!);
  for (let pass = 0; pass < 4; pass++) {
    const known = ['env', ...names].map(escapeName).join('|');
    const plain = new RegExp(`(?<![\\w$])(?:const|let|var)\\s+([a-z_$][\\w$]*)\\s*(?::[^=;]*)?=(?![=>])\\s*\\(*\\s*(?:[\\w$]+\\s*\\??\\.\\s*)*(?:${known})(?![\\w$])(?=[ \\t]*\\)*[ \\t]*(?:[;,}]|\\r?\\n|$))`, 'g');
    for (const m of code.matchAll(plain)) names.add(m[1]!);
    for (const m of code.matchAll(new RegExp(`\\{[^{}]*?(?<![\\w$])env\\s*:\\s*([a-z_$][\\w$]*)`, 'g'))) names.add(m[1]!);
  }
  names.delete('env');
  return [...names].sort();
}

/** An environment reference: `env`, a property chain ending in `.env`, or one of the file's aliases (a local name). */
function envRef(aliases: readonly string[]): string {
  const alt = aliases.length === 0 ? '' : `|(?<![\\w$])(?<!(?<!\\.)\\.\\s*)(?:${aliases.map(escapeName).join('|')})`;
  return `(?<![\\w$])(?:(?:[\\w$]+\\s*\\??\\.\\s*)*env${alt})(?![\\w$])`;
}

/** Callees that copy, serialize or enumerate their argument. */
const ENUMERATING_CALL = /(?<![\w$])(?:Object\s*\.\s*(keys|values|entries|getOwnPropertyNames|getOwnPropertyDescriptors?|getOwnPropertySymbols|assign|fromEntries|create|groupBy)|(Reflect)\s*\.\s*\w+|JSON\s*\.\s*(stringify)|(structuredClone)|Array\s*\.\s*(from))\s*\(/g;
const LOOSE_TYPE = '(?:any|unknown|object|Object|Record\\s*<|(?:Readonly|Partial)\\s*<\\s*Record|\\{\\s*(?:\\[|\\}))';

export function r2(file: string, src: string): Violation[] {
  if (file === BROKER) return [];
  const { noComments, code } = stripSource(src);
  const REF = envRef(envAliases(code));
  // The object itself, not a property read from it (`env.PUBLIC_HOSTNAME`, `env['X']`).
  const WHOLE = `${REF}(?!\\s*(?:\\?\\.|\\.|\\[))`;
  const found = new Map<string, Violation>();
  const put = (text: string, at: number, rule: string): void => { found.set(`${rule}@${at}`, { file, line: lineOf(text, at), rule }); };
  const add = (re: RegExp, rule: string): void => { for (const m of code.matchAll(re)) put(code, m.index ?? 0, rule); };
  add(new RegExp(`${REF}\\s*(?:\\?\\.\\s*)?\\[`, 'g'), R2_INDEX);
  add(new RegExp(`${REF}\\s+as(?![\\w$])`, 'g'), R2_CAST);
  // `<T>env` (an angle-bracket cast); `=> env` (an arrow body) is not one.
  add(new RegExp(`(?<!=)>\\s*\\(?\\s*(?<![\\w$])${ENV}`, 'g'), R2_CAST);
  add(new RegExp(`\\bReflect\\s*\\.\\s*\\w+\\s*\\([^)]*?${REF}`, 'g'), R2_REFLECT);
  add(new RegExp(`\\bObject\\s*\\.\\s*(?:keys|values|entries|getOwnPropertyNames|getOwnPropertyDescriptors?|getOwnPropertySymbols)\\s*\\(\\s*${REF}`, 'g'), R2_REFLECT);
  // Copies and aliases: spreading it, passing it whole to a copying, serializing or enumerating call, `for … in`,
  // rest-destructuring it, and a bare alias with a loosened type. An ordinary typed argument (`createEgress(env, cfg)`)
  // or `{ env }` in a typed deps object is none of these.
  add(new RegExp(`\\.\\.\\.\\s*\\(*\\s*${WHOLE}`, 'g'), R2_SPREAD);
  add(new RegExp(`\\bfor\\s*\\(\\s*(?:(?:const|let|var)\\s+)?[\\w$]+\\s+in\\s+\\(*\\s*${WHOLE}`, 'g'), R2_FOR_IN);
  add(new RegExp(`(?<![\\w$])(?:const|let|var)\\s+[\\w$]+\\s*:\\s*${LOOSE_TYPE}[^=;]*=(?![=>])\\s*\\(*\\s*${WHOLE}(?!\\s*(?:\\(|\\?|\\|\\||&&|as(?![\\w$])))`, 'g'), R2_ALIAS);
  const wholeArg = new RegExp(`^\\(*\\s*(?:\\.\\.\\.\\s*)?${WHOLE}\\s*\\)*$`);
  for (const m of code.matchAll(ENUMERATING_CALL)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const reflective = m[2] !== undefined || (m[1] !== undefined && /^(?:keys|values|entries|getOwn\w+)$/.test(m[1]));
    if (topLevelArgs(code, open).some((a) => wholeArg.test(a))) put(code, m.index ?? 0, reflective ? R2_REFLECT : R2_COPY);
  }
  // Rest-destructuring: `const { A, ...rest } = env`, and a parameter `({ A, ...rest }: Env)`.
  for (const re of [new RegExp(`\\}\\s*(?::[^=;{}]*)?=(?![=>])\\s*\\(*\\s*${WHOLE}`, 'g'), /\}\s*:\s*(?:(?:Readonly|Partial|Required)\s*<\s*)?Env(?![\w$])/g]) {
    for (const m of code.matchAll(re)) {
      const close = m.index ?? 0;
      const open = enclosingOpen(code, close);
      if (open >= 0 && /\.\.\.\s*[\w$]/.test(code.slice(open, close))) put(code, open, R2_REST);
    }
  }
  // A quoted `env` key: `(deps as any)['env'][n]`, `{ ['env']: e } = deps`, `Reflect.get(deps, 'env')`, `Object.entries(x, 'env')`.
  const quoted = '\\[\\s*([\'"`])env\\1\\s*\\]';
  for (const m of noComments.matchAll(new RegExp(`(?:[\\w$)\\]]\\s*|\\?\\.\\s*)${quoted}`, 'g'))) put(noComments, m.index ?? 0, R2_QUOTED);
  for (const m of noComments.matchAll(new RegExp(`(?<!(?:[\\w$)\\]]\\s*|\\?\\.\\s*))${quoted}\\s*:`, 'g'))) put(noComments, m.index ?? 0, R2_QUOTED);
  for (const m of noComments.matchAll(/(?<![\w$])(?:Reflect|Object)\s*\.\s*\w+\s*\((?:[^()]|\([^()]*\))*?(['"`])env\1/g)) put(noComments, m.index ?? 0, R2_QUOTED);
  return [...found.values()].sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

export function r3(file: string, src: string): Violation[] {
  const { code } = stripSource(src);
  const v: Violation[] = [...code.matchAll(/(?<![\w$])process(?![\w$])/g)].map((m) => ({ file, line: lineOf(code, m.index ?? 0), rule: R3 }));
  const add = (re: RegExp, rule: string): void => { for (const m of code.matchAll(re)) v.push({ file, line: lineOf(code, m.index ?? 0), rule }); };
  // The global object is reached by name only as `globalThis.name`: no computed access (`globalThis['proc' + 'ess']`,
  // `self[k]`, `globalThis?.[k]`), no cast, and no alias or argument (`const g = globalThis`, `Object.getOwnPropertyDescriptor(globalThis, k)`,
  // `{ ...globalThis }`), none of which a text rule can follow. `self` and `global` are also ordinary names in this tree
  // (a Set parameter, the policy's global level), so for them only computed access and casts count (and `= self` as an alias).
  const NAMED = '(?<![\\w$])(?<!(?<!\\.)\\.\\s*)';   // not a member (`x.self`), but `...self` is a spread, so it still counts
  add(new RegExp(`${NAMED}(?:globalThis|self|global)\\s*(?:\\?\\.\\s*)?\\[`, 'g'), R3_COMPUTED);
  add(new RegExp(`${NAMED}(?:globalThis|self|global)\\s+as(?![\\w$])|<[^<>]*>\\s*${NAMED}(?:globalThis|self|global)(?![\\w$])`, 'g'), R3_COMPUTED);
  add(new RegExp(`${NAMED}(?<!declare\\s+)globalThis(?![\\w$])(?!\\s*(?:\\?\\.\\s*[A-Za-z_$]|\\.\\s*[A-Za-z_$]|(?:\\?\\.\\s*)?\\[|as(?![\\w$])))`, 'g'), R3_GLOBAL);
  add(/=(?![=>])\s*\(*\s*self(?![\w$.])(?!\s*\??\.)/g, R3_GLOBAL);
  return v;
}

/** `rule` over every file, minus the R2 pins (checked separately) and the temporary allow-list (at most its count). */
function outsideExemptions(rule: (file: string, src: string) => Violation[], files: ReadonlyMap<string, string> = FILES): string[] {
  const out: string[] = [];
  for (const [file, src] of files) {
    let vs = rule(file, src);
    const pin = R2_PINNED.get(file);
    if (pin !== undefined) vs = vs.filter((x) => x.rule !== pin.rule);
    for (const t of TEMPORARY) {
      if (t.file !== file) continue;
      const hit = vs.filter((x) => x.rule === t.rule);
      if (hit.length <= t.count) vs = vs.filter((x) => x.rule !== t.rule);
    }
    out.push(...vs.map((x) => `${x.file}:${x.line} ${x.rule}`));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------

describe('environment rules hold for src/ (P4b)', () => {
  it('R1 names exactly the broker\'s closed set of secrets, and src/core/env.ts declares each of them', () => {
    expect([...SECRET_NAMES].sort()).toEqual([...SECRETS].sort());
    const envTypes = stripSource(FILES.get(ENV_TYPES)!).code;
    for (const n of SECRETS) expect(envTypes, n).toMatch(new RegExp(`(?<![\\w$])${n}\\?:\\s*string;`));
  });

  it('R1: no secret is named as an identifier or read by a quoted key outside the broker (temporary list aside)', () => {
    expect(outsideExemptions(r1)).toEqual([]);
  });

  it('R2: env is indexed, cast or read reflectively only in the broker and at the pinned sites, with the pinned counts', () => {
    expect(outsideExemptions(r2)).toEqual([]);
    for (const [file, pin] of R2_PINNED) {
      const vs = r2(file, FILES.get(file)!);
      expect(vs.map((x) => x.rule), `${file}: ${pin.why}`).toEqual(Array<string>(pin.count).fill(pin.rule));
    }
  });

  it('R3: the identifier `process` appears nowhere under src/', () => {
    expect(runRule(FILES, r3)).toEqual([]);
  });

  it('the broker really is where env is indexed, and the temporary list names only sites that exist or have gone', () => {
    const broker = FILES.get(BROKER)!;
    expect(stripSource(broker).code).toMatch(/\benv\s+as\s+unknown\s+as\s+Record<string,\s*unknown>/);
    for (const t of TEMPORARY) {
      const src = FILES.get(t.file);
      if (src === undefined) continue;   // its owner removed the file: fine (WG deletes the entry)
      const rule = t.rule.startsWith('R1') ? r1 : t.rule.startsWith('R2') ? r2 : r3;
      expect(rule(t.file, src).filter((x) => x.rule === t.rule).length, t.file).toBeLessThanOrEqual(t.count);
    }
  });
});

describe('the environment rules themselves (precision)', () => {
  const hits = (fn: (file: string, src: string) => Violation[], src: string, file = 'src/mail/x.ts'): string[] => fn(file, src).map((x) => x.rule);

  it('R1 flags every way of reading a secret by its name', () => {
    for (const [src, rule] of [
      ['const pw = env.APPLE_APP_PASSWORD;', R1_IDENT],
      ['const t = deps.env.SETUP_TOKEN;', R1_IDENT],
      ['const t = deps.env?.LINKED_TOKEN_KEY;', R1_IDENT],
      ['const { M365_CLIENT_SECRET } = env;', R1_IDENT],
      ['const { GMAIL_CLIENT_SECRET: s } = env;', R1_IDENT],
      ['function f({ SETUP_TOKEN }: Env) { return SETUP_TOKEN; }', R1_IDENT],
      ['const e = { ...env }; use(e.APPLE_APP_PASSWORD);', R1_IDENT],
      ["const pw = env['APPLE_APP_PASSWORD'];", R1_KEY],
      ['const pw = env["SETUP_TOKEN"];', R1_KEY],
      ['const pw = env[`LINKED_TOKEN_KEY`];', R1_KEY],
      ["const pw = env?.['M365_CLIENT_SECRET'];", R1_KEY],
      ["const pw = (env as Env)[ 'GMAIL_CLIENT_SECRET' ];", R1_KEY],
      ["const { ['APPLE_APP_PASSWORD']: pw } = env;", R1_KEY],
    ] as const) {
      expect(hits(r1, src), src).toContain(rule);
    }
  });

  it('R1 allows string literals naming a secret, comments, longer identifiers, the broker and the Env declaration', () => {
    for (const src of [
      "auth: { kind: 'password', username: u, secret: 'APPLE_APP_PASSWORD' },",
      "oauthApps.m365 = { provider: 'microsoft', clientSecret: 'M365_CLIENT_SECRET' };",
      'const page = `<p>Enter the <code>SETUP_TOKEN</code> you set.</p>`;',
      "export const RESERVED_SECRET_NAMES = Object.freeze(['SETUP_TOKEN', 'LINKED_TOKEN_KEY'] as const);",
      "const one = ['SETUP_TOKEN'];",
      "if (secretPresent(env, 'M365_CLIENT_SECRET')) x();",
      "const msg = 'LINKED_TOKEN_KEY is missing or weak.';",
      '// reads env.APPLE_APP_PASSWORD\n/* const { SETUP_TOKEN } = env; */ const a = 1;',
      'const APPLE_APP_PASSWORD_HINT = 1; const x = y.SETUP_TOKEN_MIN;',
      "const k = 'GMAIL_CLIENT_SECRET' in env;",
    ]) {
      expect(hits(r1, src), src).toEqual([]);
    }
    expect(hits(r1, 'const pw = env.APPLE_APP_PASSWORD;', BROKER)).toEqual([]);
    expect(hits(r1, 'export interface Env {\n  APPLE_APP_PASSWORD?: string; SETUP_TOKEN?: string;\n}', ENV_TYPES)).toEqual([]);
    // In env.ts, only the declaration is exempt: a read there is still flagged.
    expect(hits(r1, 'export interface Env { SETUP_TOKEN?: string }\nconst t = env.SETUP_TOKEN;', ENV_TYPES)).toEqual([R1_IDENT]);
    expect(hits(r1, 'export interface Env { SETUP_TOKEN: string }', ENV_TYPES)).toEqual([R1_IDENT]);
  });

  it('R2 flags indexing, casting and reflective reads of env', () => {
    for (const [src, rule] of [
      ['const v = env[name];', R2_INDEX],
      ['const v = env?.[name];', R2_INDEX],
      ['const v = deps.env[k];', R2_INDEX],
      ['const e = env as unknown as Record<string, unknown>;', R2_CAST],
      ['const v = (env as unknown as Record<string, unknown>)[name];', R2_CAST],
      ['const b = (deps.env as { STATE?: unknown }).STATE;', R2_CAST],
      ['const v = (this.env as Record<string, string>)[k];', R2_CAST],
      ['const e = <Record<string, unknown>><unknown>env;', R2_CAST],
      ['const v = Reflect.get(env, name);', R2_REFLECT],
      ['const v = Reflect.get(deps.env, name);', R2_REFLECT],
      ['const ks = Reflect.ownKeys(env);', R2_REFLECT],
      ['for (const [k, v] of Object.entries(env)) use(k, v);', R2_REFLECT],
      ['const ks = Object.keys(deps.env);', R2_REFLECT],
      ['const d = Object.getOwnPropertyDescriptor(env, name);', R2_REFLECT],
    ] as const) {
      expect(hits(r2, src), src).toContain(rule);
    }
  });

  it('R2 allows ordinary property reads, other objects, comments, strings and the broker', () => {
    for (const src of [
      'const h = env.PUBLIC_HOSTNAME; const s = deps.env.STATE;',
      'const v = environment[k]; const w = envelope[k]; const x = myenv[k];',
      'const v = o[k] as string; const c = cfg as Config;',
      "// const v = env[name];\nconst s = 'env as unknown as Record';",
      'const e = Reflect.apply(fn, stub, args);',
      'const ks = Object.keys(cfg.limits);',
      'const f = (x: number) => env.A;',
      'if (a > b) f(env);',
      'createEgress(env, cfg); getConfig(deps.env);',
    ]) {
      expect(hits(r2, src), src).toEqual([]);
    }
    expect(hits(r2, 'return (env as unknown as Record<string, unknown>)[name];', BROKER)).toEqual([]);
  });

  it('R2 pins keep their counts: one more cast in a pinned file is visible', () => {
    const file = 'src/core/config.ts';
    const extra = `${FILES.get(file)!}\nexport const leak = (env: Env): unknown => (env as unknown as Record<string, unknown>)['X'];\n`;
    expect(r2(file, extra).length).toBe(R2_PINNED.get(file)!.count + 1);
  });

  it('R3 flags the identifier `process` in any form, and nothing else', () => {
    for (const src of ['const k = process.env.APPLE_APP_PASSWORD;', 'const p = globalThis.process;', "const p = globalThis['process'] ?? process;",
      'if (typeof process !== "undefined") x();', 'const { env } = process;']) {
      expect(hits(r3, src), src).toContain(R3);
    }
    for (const src of ['const o = { processEntities: false };', '// process.env', "const s = 'process.env';", 'preprocess(x); x.processed = 1;']) {
      expect(hits(r3, src), src).toEqual([]);
    }
  });

  // -------------------------------------------------------------------------------------------
  // R2 extended after the two reviews: copies, aliases and enumerations of the environment object.

  const R2_FLAGGED: readonly (readonly [src: string, rule: string])[] = [
    // loosened aliases, then an indexed read
    ["const e: any = env; const v = e['APPLE_' + 'APP_PASSWORD'];", R2_ALIAS],
    ['const e: any = (env); use(e);', R2_ALIAS],
    ['const e: unknown = deps.env;', R2_ALIAS],
    ['const e: Record<string, unknown> = env;', R2_ALIAS],
    ['let e: object = this.env;', R2_ALIAS],
    ['var e: Object = deps.env', R2_ALIAS],
    ['const e: { [k: string]: unknown } = env;', R2_ALIAS],
    ['const e: Partial<Record<string, string>> = env;', R2_ALIAS],
    ['const e: Readonly<Record<string, unknown>> = deps.env;', R2_ALIAS],
    ['const e = env as any;', R2_CAST],
    ['const e = env as unknown;', R2_CAST],
    ['const e = deps.env as Record<string, unknown>;', R2_CAST],
    ['const e = <any>env;', R2_CAST],
    // spread
    ['const c: Record<string, unknown> = { ...env }; const v = c[name];', R2_SPREAD],
    ['const vs = Object.values({ ...env });', R2_SPREAD],
    ['const c = { ...deps.env };', R2_SPREAD],
    ['const c = { ...this.env, OAUTH_PROVIDER: undefined };', R2_SPREAD],
    ['const c = { a: 1, ...(env) };', R2_SPREAD],
    ['const c = { ...deps?.env };', R2_SPREAD],
    ['const c = [...env];', R2_SPREAD],
    ['f(...env);', R2_SPREAD],
    ['const c = { ...\n  env };', R2_SPREAD],
    // copy, serialize, enumerate
    ['const c = Object.assign({}, env);', R2_COPY],
    ['const c = Object.assign(makeBase(), env);', R2_COPY],
    ['const c = Object.assign({}, a, deps.env, b);', R2_COPY],
    ['const c = Object.assign(env, patch);', R2_COPY],
    ['const c = Object.fromEntries(env);', R2_COPY],
    ['const c = Object.create(env);', R2_COPY],
    ['const s = JSON.stringify(env);', R2_COPY],
    ['const s = JSON.stringify(deps.env, null, 2);', R2_COPY],
    ['const s = JSON.stringify((this.env));', R2_COPY],
    ['const c = structuredClone(env);', R2_COPY],
    ['const c = structuredClone(this.env);', R2_COPY],
    ['const c = globalThis.structuredClone(env);', R2_COPY],
    ['const c = Array.from(env);', R2_COPY],
    ['const ks = Object.keys((env));', R2_REFLECT],
    ['const vs = Object.values(deps.env);', R2_REFLECT],
    ['const es = Object.entries(env, extra);', R2_REFLECT],
    ['const d = Object.getOwnPropertyDescriptors(this.env);', R2_REFLECT],
    ['const v = Reflect.get(deps.env, name);', R2_REFLECT],
    // iteration
    ['for (const k in env) use(k);', R2_FOR_IN],
    ['for (const k in deps.env) use(k);', R2_FOR_IN],
    ['for (var k in this.env) { use(k); }', R2_FOR_IN],
    ['for (k in env) use(k);', R2_FOR_IN],
    ['for (let k in (env)) use(k);', R2_FOR_IN],
    // rest-destructuring
    ['const { OAUTH_KV, ...rest } = env;', R2_REST],
    ['const { ...all } = deps.env;', R2_REST],
    ['const { A, B: { C }, ...rest } = this.env;', R2_REST],
    ['const { A, ...rest }: Env = env;', R2_REST],
    ['({ A, ...rest } = env);', R2_REST],
    ['function f({ A, ...rest }: Env) { return rest; }', R2_REST],
    ['const f = ({ A, ...rest }: Readonly<Env>): unknown => rest;', R2_REST],
    // aliases: a typed parameter, a plain alias, a renamed destructuring, then the same operations
    ['function pick(e: Env, k: keyof Env) { return e[k]; }', R2_INDEX],
    ['function pick(bindings?: Env, k: string) { return bindings?.[k]; }', R2_INDEX],
    ["function dump(e: Env) { return { ...e }; }", R2_SPREAD],
    ['function dump(e: Env) { return JSON.stringify(e); }', R2_COPY],
    ['function dump(e: Env) { return Object.entries(e); }', R2_REFLECT],
    ['function dump(e: Env) { for (const k in e) use(k); }', R2_FOR_IN],
    ['function dump(e: Env) { const { A, ...r } = e; return r; }', R2_REST],
    ['function dump(e: Env) { return e as unknown as Record<string, string>; }', R2_CAST],
    ['const e = env; const v = e[k];', R2_INDEX],
    ['const e: Env = deps.env; const c = { ...e };', R2_SPREAD],
    ['const e = this.env; const f = e as any;', R2_CAST],
    ['const { env: e } = deps; const v = e[k];', R2_INDEX],
    ['const e2 = env; const e3 = e2; const v = e3[k];', R2_INDEX],
    // a quoted `env` key
    ["const v = (deps as any)['env'][n];", R2_QUOTED],
    ['const e = deps["env"];', R2_QUOTED],
    ['const e = deps?.[`env`];', R2_QUOTED],
    ["const { ['env']: e } = deps;", R2_QUOTED],
    ["const e = Reflect.get(deps, 'env');", R2_QUOTED],
    ["const e = Object.getOwnPropertyDescriptor(deps, 'env')?.value;", R2_QUOTED],
  ];
  const R2_CLEAN: readonly string[] = [
    'createEgress(env, cfg); getConfig(deps.env); runIt(this.env);', 'const deps = { env, cfg }; const d: Deps = { env: this.env, state };', 'return { env, config, now: () => Date.now() };',
    'const e: Env = env; useEnv(e);', 'const e = env; useEnv(e); const f = e.PUBLIC_HOSTNAME;', 'function f(e: Env) { return g(e) + e.PUBLIC_HOSTNAME; }',
    'const { OAUTH_KV, STATE } = env;', 'const { A, ...rest } = other;', 'const { env: e } = deps; use(e.A, e);', 'function f({ env, ...rest }: Deps) { return rest; }',
    'const x = { ...cfg, a: 1 }; const y = [...list]; g(...args);', 'const l = [...env.PUBLIC_LIST]; const m = { ...deps.env.limits };',
    'const o = Object.assign({}, cfg, { env }); const p = Object.assign(env.cache, x);', 'JSON.stringify({ env: 1 }); JSON.stringify(cfg); structuredClone(cfg); Array.from(list);',
    'for (const k in cfg) use(k); for (const e of envs) use(e); for (const k in env.PUBLIC) use(k);', 'const t = env.PUBLIC_HOSTNAME; const u: any = env.PUBLIC_HOSTNAME;',
    'const e: any = envelope; const f: any = environment; const g: any = myenv;', 'const a: Record<string, unknown> = cfg; const b: object = deps;',
    'const e: Env = env; const f: Readonly<Env> = deps.env;', 'const e: { A?: string } = env;',
    'function f(e: Env): string { return String(e.PUBLIC_HOSTNAME); }', 'try { f(); } catch (e) { const v = e[0]; use(e); }',
    'const l = list[0]; const e = errors[1]; const p = props[k];', "const x = deps['envelope']; const y = deps['environment'];",
    '// const { ...r } = env;\nconst s = "Object.assign({}, env)";', "const s = 'for (const k in env) {}'; const t = `{ ...env }`;",
    'const v = Object.keys(cfg.limits); const w = Object.entries(parsed); const z = Reflect.apply(fn, stub, args);',
  ];

  it('R2 flags spreading, copying, serializing, enumerating, iterating, rest-destructuring and loosely aliasing the environment, and aliases of it', () => {
    expect(R2_FLAGGED.length).toBe(71);
    for (const [src, rule] of R2_FLAGGED) expect(hits(r2, src), src).toContain(rule);
  });

  it('R2 does not flag ordinary typed arguments, `{ env }` in a typed deps object, property reads, other objects, comments or strings', () => {
    expect(R2_CLEAN.length).toBe(27);
    for (const src of R2_CLEAN) expect(hits(r2, src), src).toEqual([]);
    expect(hits(r2, 'const c: any = { ...env }; const d = Object.assign({}, env); for (const k in env) use(k);', BROKER)).toEqual([]);
  });

  it('envAliases finds typed names, plain aliases and renames, and not cast aliases, the type Env, or property reads', () => {
    const names = (src: string): string[] => envAliases(stripSource(src).code);
    expect(names('function f(e: Env, bindings?: Readonly<Env>, _x: Partial<Env>) {}')).toEqual(['_x', 'bindings', 'e']);
    expect(names('const a = env; const b: Env = deps.env; const c = this.env;')).toEqual(['a', 'b', 'c']);
    expect(names('const { env: e } = deps; const f = ({ env: g }: Deps) => g;')).toEqual(['e', 'g']);
    expect(names('const a = env; const b = a; const c = (b);')).toEqual(['a', 'b', 'c']);
    expect(names('const a = env as unknown as Record<string, unknown>; const b = env.X; const c = env[k]; const d = env ? 1 : 2; const e = envelope;')).toEqual([]);
    expect(names('type K = keyof Env; interface D { env: Env }')).toEqual([]);
    expect(names('const x: Env | null = null;')).toEqual(['x']);   // an Env-typed variable is an alias
    expect(names("const s = 'e: Env'; // f: Env")).toEqual([]);
  });

  it('R2 pins: the one spread in src/auth/front.ts is pinned at count 1 for the spread rule only; a second spread there, or one anywhere else, fails', () => {
    expect(R2_PINNED.get('src/auth/front.ts')).toMatchObject({ count: 1, rule: R2_SPREAD });
    const file = 'src/auth/front.ts';
    const original = FILES.get(file)!;
    expect(r2(file, original).map((x) => x.rule)).toEqual([R2_SPREAD]);
    expect(r2(file, `${original}\nexport const leak = (env: Env): unknown => ({ ...env });\n`).length).toBe(2);
    expect(r2(file, `${original}\nexport const leak = (env: Env): unknown => Object.assign({}, env);\n`).map((x) => x.rule).sort()).toEqual([R2_COPY, R2_SPREAD].sort());
    // Any other file: the spread is flagged outright (the pin is per file).
    for (const other of ['src/auth/owner.ts', 'src/auth/setup.ts', 'src/core/config.ts', 'src/gateway/accounts.ts', 'src/app.ts']) {
      expect(outsideExemptions(r2, new Map([[other, 'const c = { ...env };']])), other).toEqual([`${other}:1 ${R2_SPREAD}`]);
    }
    // front.ts is exempt from the spread rule only (its count is checked above), not from any other R2 rule.
    expect(outsideExemptions(r2, new Map([[file, 'const c = { ...env }; const v = env[k];']]))).toEqual([`${file}:1 ${R2_INDEX}`]);
    expect(outsideExemptions(r2, new Map([[file, 'const c = Object.assign({}, env);']]))).toEqual([`${file}:1 ${R2_COPY}`]);
  });

  // -------------------------------------------------------------------------------------------
  // R3 extended: computed access on the global object.

  const R3_FLAGGED: readonly (readonly [src: string, rule: string])[] = [
    ["const p = globalThis['proc' + 'ess'];", R3_COMPUTED],
    ["const p = globalThis['process'];", R3_COMPUTED],
    ['const p = globalThis[name];', R3_COMPUTED],
    ['const p = globalThis?.[name];', R3_COMPUTED],
    ['const p = globalThis ?. [name];', R3_COMPUTED],
    ["const p = self['proc' + 'ess'];", R3_COMPUTED],
    ['const p = self[name];', R3_COMPUTED],
    ["const p = self?.['x'];", R3_COMPUTED],
    ["const p = (globalThis as any)['proc' + 'ess'];", R3_COMPUTED],
    ['const p = (globalThis as Record<string, unknown>)[k];', R3_COMPUTED],
    ['const p = (<any>self)[k];', R3_COMPUTED],
    ['const p = (self as any).process;', R3_COMPUTED],
    ['const p = global[name];', R3_COMPUTED],
    ['const p = (global as any)[name];', R3_COMPUTED],
    ["const { ['proc' + 'ess']: p } = globalThis;", R3_GLOBAL],
    ['const { [k]: p } = globalThis;', R3_GLOBAL],
    ['const g = globalThis; const p = g[k];', R3_GLOBAL],
    ['const g: any = globalThis;', R3_GLOBAL],
    ['const d = Object.getOwnPropertyDescriptor(globalThis, k);', R3_GLOBAL],
    ['const ks = Reflect.ownKeys(globalThis);', R3_GLOBAL],
    ['use(globalThis);', R3_GLOBAL],
    ['const g = { ...globalThis };', R3_GLOBAL],
    ['type G = typeof globalThis;', R3_GLOBAL],
    ['const g: any = self;', R3_GLOBAL],
    ['const g = (self);', R3_GLOBAL],
    ['let g;\ng = self;', R3_GLOBAL],
  ];
  const R3_CLEAN: readonly string[] = [
    'const s = globalThis.crypto.subtle; const c = globalThis.crypto; const r = globalThis?.structuredClone(x);', 'const u = globalThis . URL;',
    'function isSelfIn(self: ReadonlySet<string>, i: C) { return self.has(i.n); }', 'isSelfIn(self, c); const x = self.size;', 'const self = new Set<string>(); self.add(a);',
    'const o = { self, other }; use(self, 1);', 'const s = selfLink[0]; const g = globalSetting[k]; const t = selfie[i];', 'const x = obj.globalThis; const y = o.self[k]; const z = a.global[k];',
    'const globalThisArg = 1; const myglobalThis = 2; const w = selfAddresses[0];', 'resolvePolicy(global, legacy, tags); const o = { global: policy }; const t = global.tags;',
    'declare global { interface Foo { x: number } }', '// globalThis[k] and self[k]\nconst a = 1;', "const s = 'globalThis[k]'; const t = `self[${k}]`;",
    'const re = /globalThis\\[k\\]/;', 'const a = self2[0]; const b = global2[k];',
  ];

  it('R3 flags computed access on globalThis, self and global, casts of them, and aliases or arguments of globalThis', () => {
    expect(R3_FLAGGED.length).toBe(26);
    for (const [src, rule] of R3_FLAGGED) expect(hits(r3, src), src).toContain(rule);
    // The review's example, exactly: it reaches `process` without the identifier appearing.
    expect(hits(r3, "const p = globalThis['proc' + 'ess'];")).toEqual([R3_COMPUTED]);
  });

  it('R3 does not flag globalThis.name, a parameter or variable called self or global, other objects, comments or strings', () => {
    expect(R3_CLEAN.length).toBe(15);
    for (const src of R3_CLEAN) expect(hits(r3, src), src).toEqual([]);
  });

  it('the temporary allow-list is empty: the old sealing module path reading the linked-token key is flagged', () => {
    expect(TEMPORARY).toEqual([]);
    const once = 'const a = env.LINKED_TOKEN_KEY;';
    expect(outsideExemptions(r1, new Map([['src/linked/seal.ts', once]]))).toEqual([`src/linked/seal.ts:1 ${R1_IDENT}`]);
    expect(outsideExemptions(r1, new Map([['src/gateway/oauth/seal.ts', once]]))).toEqual([`src/gateway/oauth/seal.ts:1 ${R1_IDENT}`]);
    expect(outsideExemptions(r1, new Map([['src/linked/seal.ts', "const k = env['LINKED_TOKEN_KEY'];"]]))).toEqual([`src/linked/seal.ts:1 ${R1_KEY}`]);
    // A pinned R2 file is exempt only from its pinned rule (its count is checked separately).
    expect(outsideExemptions(r2, new Map([['src/core/config.ts', 'const v = env[k];']]))).toEqual([`src/core/config.ts:1 ${R2_INDEX}`]);
  });
});
