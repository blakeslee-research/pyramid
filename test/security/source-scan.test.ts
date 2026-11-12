// Source scan (DESIGN §10.3 as corrected by Appendix C-4/C-9; SEC-17, SEC-21, SEC-23, SEC-24, SEC-31).
// Every src/**/*.ts file is loaded raw and checked against the import and call rules. A small lexer removes comments
// and (for the call rules) the contents of string/template/regex literals, so a rule never fires on a comment, on
// inline browser JavaScript held in a string, or on property-form handlers (`{ fetch: async () => … }`); member calls
// (`handler.fetch(…)`) are excluded by the §10.3 regex itself.
import { describe, expect, it } from 'vitest';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW = import.meta.glob('/src/**/*.ts', { query: '?raw', import: 'default', eager: true });
const FILES: ReadonlyMap<string, string> = new Map(Object.entries(RAW).map(([k, v]) => [k.replace(/^\//, ''), v]));

// ---------------------------------------------------------------------------------------------
// Lexer

export interface Stripped {
  /** Comments blanked; string, template and regex literals kept verbatim. */
  noComments: string;
  /** Comments blanked and the contents of every literal blanked (delimiters and `${…}` code kept). */
  code: string;
}

const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await']);
const blank = (s: string): string => s.replace(/[^\n]/g, ' ');

export function stripSource(src: string): Stripped {
  let nc = '';
  let code = '';
  let i = 0;
  let depth = 0;
  const tplStack: number[] = [];
  let prevSig = '';
  let prevWord = '';
  const out = (s: string, inCode: string = s): void => { nc += s; code += inCode; };

  const readTemplate = (): void => {
    let raw = '';
    while (i < src.length) {
      const c = src[i]!;
      if (c === '\\') { raw += src.slice(i, i + 2); i += 2; continue; }
      if (c === '`') { out(`${raw}\``, `${blank(raw)}\``); i++; prevSig = '`'; prevWord = ''; return; }
      if (c === '$' && src[i + 1] === '{') {
        out(`${raw}\${`, `${blank(raw)}\${`);
        i += 2;
        tplStack.push(depth);
        depth++;
        prevSig = '{';
        prevWord = '';
        return;
      }
      raw += c;
      i++;
    }
    out(raw, blank(raw));
  };

  while (i < src.length) {
    const c = src[i]!;
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      const j = src.indexOf('\n', i);
      const end = j < 0 ? src.length : j;
      const s = blank(src.slice(i, end));
      out(s, s);
      i = end;
      continue;
    }
    if (c === '/' && d === '*') {
      const j = src.indexOf('*/', i + 2);
      const end = j < 0 ? src.length : j + 2;
      const s = blank(src.slice(i, end));
      out(s, s);
      i = end;
      continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      const lit = src.slice(i, j + 1);
      out(lit, `${c}${blank(lit.slice(1, -1))}${lit.length > 1 ? lit.slice(-1) : ''}`);
      i = j + 1;
      prevSig = c;
      prevWord = '';
      continue;
    }
    if (c === '`') {
      out('`');
      i++;
      readTemplate();
      continue;
    }
    if (c === '/' && (prevSig === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prevSig) || REGEX_KEYWORDS.has(prevWord))) {
      let j = i + 1;
      let inClass = false;
      while (j < src.length && src[j] !== '\n') {
        const ch = src[j]!;
        if (ch === '\\') { j += 2; continue; }
        if (ch === '[') inClass = true;
        else if (ch === ']') inClass = false;
        else if (ch === '/' && !inClass) break;
        j++;
      }
      j++;
      while (j < src.length && /[a-z]/.test(src[j]!)) j++;
      const lit = src.slice(i, j);
      out(lit, `/${blank(lit.slice(1))}`);
      i = j;
      prevSig = ')';
      prevWord = '';
      continue;
    }
    if (c === '{') depth++;
    if (c === '}') {
      depth--;
      if (tplStack.length > 0 && tplStack[tplStack.length - 1] === depth) {
        tplStack.pop();
        out('}');
        i++;
        readTemplate();
        continue;
      }
    }
    out(c);
    if (/[A-Za-z0-9_$]/.test(c)) {
      prevWord = /[A-Za-z0-9_$]/.test(src[i - 1] ?? '') ? prevWord + c : c;
      prevSig = c;
    } else if (!/\s/.test(c)) {
      prevWord = '';
      prevSig = c;
    }
    i++;
  }
  return { noComments: nc, code };
}

// ---------------------------------------------------------------------------------------------
// Imports

export interface ImportRef { spec: string; typeOnly: boolean; line: number }

export function importsOf(noComments: string): ImportRef[] {
  const refs: ImportRef[] = [];
  const lineAt = (idx: number): number => noComments.slice(0, idx).split('\n').length;
  const stat = /(?:^|[;\n}])\s*(import|export)\s+(type\s+)?([^'";]*?)\s*from\s*(['"])([^'"\n]+)\4/g;
  for (const m of noComments.matchAll(stat)) {
    const clause = m[3] ?? '';
    // `import { type A, type B } from` is not `import type`: the module may still be loaded.
    refs.push({ spec: m[5]!, typeOnly: m[2] !== undefined, line: lineAt(m.index ?? 0) });
    void clause;
  }
  for (const m of noComments.matchAll(/(?:^|[;\n}])\s*import\s*(['"])([^'"\n]+)\1/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  for (const m of noComments.matchAll(/(?<![\w.$])import\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  for (const m of noComments.matchAll(/(?<![\w.$])require\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  return refs;
}

/** Resolves a relative specifier against a file path ('src/a/b.ts' + '../c/d' → 'src/c/d'). */
export function resolveSpec(file: string, spec: string): string {
  if (!spec.startsWith('.')) return spec;
  const parts = file.split('/').slice(0, -1);
  for (const seg of spec.split('/')) {
    if (seg === '.' || seg === '') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return parts.join('/').replace(/\.(ts|js)$/, '');
}

// ---------------------------------------------------------------------------------------------
// Rules

export interface Violation { file: string; line: number; rule: string }

const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length;

function matchAll(file: string, text: string, re: RegExp, rule: string): Violation[] {
  return [...text.matchAll(re)].map((m) => ({ file, line: lineOf(text, m.index ?? 0), rule }));
}

const NO_CLOUDFLARE_DIRS = ['src/core/', 'src/dav/', 'src/mail/', 'src/calendar/', 'src/contacts/', 'src/linked/', 'src/config/', 'src/protocols/'];
/**
 * GATEWAY-DESIGN P4a: the protocol code moved to src/protocols/; each old path keeps a re-export shim (old file → the
 * module it re-exports) until the tool-surface phase. Tests import the shims; nothing under src/ may.
 */
export const SHIMS: ReadonlyMap<string, string> = new Map([
  ['src/mail/imap/client.ts', 'src/protocols/imap/client'], ['src/mail/imap/commands.ts', 'src/protocols/imap/commands'],
  ['src/mail/imap/folders.ts', 'src/protocols/imap/folders'], ['src/mail/imap/parser.ts', 'src/protocols/imap/parser'],
  ['src/mail/imap/utf7.ts', 'src/protocols/imap/utf7'], ['src/mail/smtp/client.ts', 'src/protocols/smtp/client'],
  ['src/mail/mime/compose.ts', 'src/protocols/mime/compose'], ['src/mail/mime/headers.ts', 'src/protocols/mime/headers'],
  ['src/mail/mime/parse.ts', 'src/protocols/mime/parse'], ['src/dav/client.ts', 'src/protocols/dav/client'],
  ['src/dav/discovery.ts', 'src/protocols/dav/discovery'], ['src/dav/href.ts', 'src/protocols/dav/href'],
  ['src/dav/multistatus.ts', 'src/protocols/dav/multistatus'], ['src/dav/xml.ts', 'src/protocols/dav/xml'],
  ['src/calendar/ical-map.ts', 'src/protocols/ical/ical-map'], ['src/calendar/recurrence.ts', 'src/protocols/ical/recurrence'],
  ['src/calendar/rrule-safety.ts', 'src/protocols/ical/rrule-safety'], ['src/calendar/vtimezone.ts', 'src/protocols/ical/vtimezone'],
  ['src/contacts/vcard.ts', 'src/protocols/vcard/vcard'], ['src/contacts/vcard-map.ts', 'src/protocols/vcard/vcard-map'],
  ['src/linked/common.ts', 'src/protocols/mailrest/common'],
]);
const SHIM_MODULES: ReadonlySet<string> = new Set([...SHIMS.keys()].map((f) => f.replace(/\.ts$/, '')));
/** The third-party packages protocol code uses (P4a: exactly what the moved files imported). */
const PROTOCOL_PACKAGES: ReadonlySet<string> = new Set(['ical.js', 'fast-xml-parser', 'postal-mime']);
/** Sources of the SEC-17 "mail code never reaches contacts code" rule (plus src/core/gate.ts). */
const MAIL_DIRS = ['src/mail/', 'src/protocols/imap/', 'src/protocols/smtp/', 'src/protocols/mime/', 'src/protocols/mailrest/'];
const NETWORK_MODULES = /^(node:)?(net|tls|http|https|http2|dgram|dns|child_process|undici)$/;
const GATE_IMPORTS = new Set(['src/core/config', 'src/core/address', 'src/core/errors', 'src/core/ids']);
/** What src/core/policy.ts may import with a value import (src/config/schema: `import type` only). */
const POLICY_IMPORTS = new Set(['src/core/address', 'src/core/errors']);

/**
 * SEC-99 (P0, in place of `disallow_importable_env`, deferred to P4b): the lines where a module takes `env` from
 * `cloudflare:workers`, meaning a named `env` (aliased or not), a namespace or default import, an `export *` re-export,
 * or a dynamic `import()`/`require()` of the module. Named imports of anything else (`DurableObject`,
 * `WorkerEntrypoint`) and `import type` are allowed.
 */
export function workersEnvImports(noComments: string): number[] {
  const lines: number[] = [];
  const lineAt = (idx: number): number => noComments.slice(0, idx).split('\n').length;
  // Quotes are allowed only inside the braces (`{ 'env' as e }`), so a match never runs across an earlier statement.
  const stat = /(?:^|[;\n}])\s*(import|export)\s*(type(?:\s+|(?=[{*]))\s*)?([^'";{}]*(?:\{[^{}]*\})?[^'";{}]*?)\s*from\s*(['"])cloudflare:workers\4/g;
  for (const m of noComments.matchAll(stat)) {
    if (m[2] !== undefined) continue;
    const clause = (m[3] ?? '').trim();
    const brace = clause.indexOf('{');
    // Anything before the braces (a default import, `* as ns`, `export *`) exposes the whole module.
    const exposesAll = brace < 0 ? clause.length > 0 : clause.slice(0, brace).replace(/,\s*$/, '').trim().length > 0;
    const named = brace < 0 ? [] : clause.slice(brace + 1, clause.lastIndexOf('}')).split(',');
    const takesEnv = named.some((s) => s.trim().replace(/^type\s+/, '').split(/\s+as\s+/)[0]!.trim().replace(/^(['"])(.*)\1$/, '$2') === 'env');
    if (exposesAll || takesEnv) lines.push(lineAt(m.index ?? 0));
  }
  const dyn = /(?<![\w.$])(?:import|require)\s*\(\s*(['"`])cloudflare:workers\1\s*\)/g;
  for (const m of noComments.matchAll(dyn)) lines.push(lineAt(m.index ?? 0));
  return lines;
}

export function scanFile(file: string, src: string): Violation[] {
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  const imports = importsOf(noComments);

  for (const imp of imports) {
    const resolved = resolveSpec(file, imp.spec);
    // SEC-23: cloudflare:sockets only in egress.ts.
    if (imp.spec === 'cloudflare:sockets' && file !== 'src/core/egress.ts') v.push({ file, line: imp.line, rule: 'cloudflare:sockets outside egress.ts' });
    // §5.1: no cloudflare:* in core/dav/mail/calendar/contacts, except egress.ts (sockets) and state.ts (types only).
    if (imp.spec.startsWith('cloudflare:') && NO_CLOUDFLARE_DIRS.some((d) => file.startsWith(d))) {
      const ok = (file === 'src/core/egress.ts' && imp.spec === 'cloudflare:sockets') || (file === 'src/core/state.ts' && imp.typeOnly);
      if (!ok) v.push({ file, line: imp.line, rule: `${imp.spec} import in a Node-loadable module` });
    }
    // SEC-23/24: no alternative network stack anywhere in src.
    if (NETWORK_MODULES.test(imp.spec)) v.push({ file, line: imp.line, rule: `network module ${imp.spec}` });
    // §5.1, C-9: src/dav/** and src/protocols/** (where the DAV client now lives) import egress.ts with `import type` only.
    if ((file.startsWith('src/dav/') || file.startsWith('src/protocols/')) && resolved === 'src/core/egress' && !imp.typeOnly) {
      v.push({ file, line: imp.line, rule: 'value import of core/egress in src/dav' });
    }
    // SEC-17: neither mail code (src/mail/**, the IMAP/SMTP/MIME/mail-REST protocol code) nor gate.ts imports contacts
    // code (src/contacts/** or src/protocols/vcard/**).
    if ((MAIL_DIRS.some((d) => file.startsWith(d)) || file === 'src/core/gate.ts') && (resolved.startsWith('src/contacts/') || resolved.startsWith('src/protocols/vcard/'))) {
      v.push({ file, line: imp.line, rule: 'imports src/contacts' });
    }
    // P4a: nothing under src/ imports a re-export shim, so the bundle never contains one.
    if (imp.spec.startsWith('.') && SHIM_MODULES.has(resolved)) v.push({ file, line: imp.line, rule: `imports the shim ${resolved}` });
    // P4a layering: protocol code imports only src/core/*, other protocol modules and its pinned packages.
    if (file.startsWith('src/protocols/')) {
      const ok = imp.spec.startsWith('.') ? resolved.startsWith('src/core/') || resolved.startsWith('src/protocols/') : PROTOCOL_PACKAGES.has(imp.spec);
      if (!ok) v.push({ file, line: imp.line, rule: `protocol code imports ${imp.spec}` });
    }
    // SEC-17: gate.ts imports only config, address, errors, ids.
    if (file === 'src/core/gate.ts' && !GATE_IMPORTS.has(resolved)) v.push({ file, line: imp.line, rule: `gate.ts imports ${imp.spec}` });
    // GATEWAY-DESIGN §7: the config literal is read only through the loader, and stays a pure literal over ./schema.
    if (resolved === 'src/config/pyramid.config' && file !== 'src/config/load.ts') v.push({ file, line: imp.line, rule: 'imports config/pyramid.config outside config/load.ts' });
    if (file === 'src/config/pyramid.config.ts' && resolved !== 'src/config/schema') v.push({ file, line: imp.line, rule: `pyramid.config.ts imports ${imp.spec}` });
    // GATEWAY-DESIGN §8.1 (P2): the policy resolver stays pure: address and errors, plus config schema types only.
    if (file === 'src/core/policy.ts' && !(POLICY_IMPORTS.has(resolved) || (resolved === 'src/config/schema' && imp.typeOnly))) {
      v.push({ file, line: imp.line, rule: `policy.ts imports ${imp.spec}` });
    }
    // GATEWAY-CONTRACTS C§2.4 (P2): the Durable Object's key validators import nothing.
    if (file === 'src/state/state-keys.ts') v.push({ file, line: imp.line, rule: `state-keys.ts imports ${imp.spec}` });
    // C§2.4: the Durable Object never imports config (or, through it, connector) code.
    if (file.startsWith('src/state/') && resolved.startsWith('src/config/')) v.push({ file, line: imp.line, rule: 'src/state imports src/config' });
  }

  if (file !== 'src/core/egress.ts') {
    // §10.3: the fetch call regex and globalThis.fetch (plus bracket and self forms) only in egress.ts.
    v.push(...matchAll(file, code, /(?<![\w.])fetch\s*\(/g, 'fetch( outside egress.ts'));
    v.push(...matchAll(file, code, /\bglobalThis\s*\.\s*fetch\b|\bself\s*\.\s*fetch\b/g, 'globalThis.fetch outside egress.ts'));
    v.push(...matchAll(file, noComments, /\[\s*(['"`])fetch\1\s*\]/g, "['fetch'] outside egress.ts"));
    // C-9 belt and braces: the socket API itself.
    v.push(...matchAll(file, code, /(?<![\w.$])connect\s*\(\s*\{\s*hostname/g, 'socket connect( outside egress.ts'));
  }
  // SEC-24: no other way to reach the network from the Worker.
  v.push(...matchAll(file, code, /\bXMLHttpRequest\b|\bnew\s+WebSocket\s*\(|\bEventSource\b|\bsendBeacon\b/g, 'alternative network API'));
  // §10.3: nothing calls createEgress( with a third argument (production code never passes impl).
  v.push(...matchAll(file, code, /createEgress\([^()]*,[^()]*,/g, 'createEgress( with a third argument'));
  // §10.3: console. only in log.ts.
  if (file !== 'src/core/log.ts') v.push(...matchAll(file, code, /(?<![\w.$])console\s*[.[]/g, 'console. outside log.ts'));
  // §10.3, SEC-21 (rule agreed with the IMAP worker): a match of /(?<!UID )EXPUNGE/ is allowed only in
  // src/protocols/imap/parser.ts, which must recognise the untagged `* n EXPUNGE` response; everything else may only say
  // `UID EXPUNGE` (emitted on the wire solely by the builder in src/protocols/imap/commands.ts). Comments are not code.
  // The P4a shim at src/mail/imap/parser.ts has no exemption.
  if (file !== 'src/protocols/imap/parser.ts') {
    v.push(...matchAll(file, noComments, /(?<!UID )EXPUNGE/g, 'EXPUNGE without UID outside imap/parser.ts'));
  }
  // §10.3: `remember:` never in src/auth/** (consent is never remembered).
  if (file.startsWith('src/auth/')) v.push(...matchAll(file, noComments, /(?<![\w$])remember['"`]?\s*:/g, 'remember: in src/auth'));
  // SEC-17: the allowlist is never written outside config.ts.
  if (file !== 'src/core/config.ts') v.push(...matchAll(file, code, /\ballowlist\b(?:[^;\n()]{0,60}\))?\s*\.\s*(add|delete|clear)\s*\(/g, 'allowlist mutated outside config.ts'));
  // SEC-99: `env` is never imported from cloudflare:workers; it reaches code only as the handler argument.
  for (const line of workersEnvImports(noComments)) v.push({ file, line, rule: 'env imported from cloudflare:workers' });
  return v;
}

/** The relative specifier from `file` to module `target` ('src/dav/client.ts' + 'src/protocols/dav/client' → '../protocols/dav/client'). */
export function relativeSpec(file: string, target: string): string {
  const from = file.split('/').slice(0, -1);
  const to = target.split('/');
  let i = 0;
  while (i < from.length && i < to.length - 1 && from[i] === to[i]) i++;
  const up = from.length - i;
  return `${up === 0 ? './' : '../'.repeat(up)}${to.slice(i).join('/')}`;
}

/** True when the source (comments already removed) is nothing but `export … from '…'` re-export statements. */
export function isReexportOnly(noComments: string): boolean {
  const re = /\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^{}]*\})\s*from\s*(['"])[^'"\n]+\1\s*;?/g;
  return re.test(noComments) && noComments.replace(re, '').trim() === '';
}

/**
 * P4a shim rule: every pinned shim is exactly `export * from '<relative path to its module>';` (comments aside) and its
 * module exists; no other file under src/ consists solely of re-exports, so an unregistered shim cannot appear.
 */
export function shimProblems(files: ReadonlyMap<string, string>): string[] {
  const out: string[] = [];
  for (const [shim, target] of SHIMS) {
    const src = files.get(shim);
    if (src === undefined) { out.push(`${shim}: missing`); continue; }
    if (stripSource(src).noComments.trim() !== `export * from '${relativeSpec(shim, target)}';`) out.push(`${shim}: not exactly a re-export of ${target}`);
    if (!files.has(`${target}.ts`)) out.push(`${shim}: target ${target}.ts missing`);
  }
  for (const [file, src] of files) if (!SHIMS.has(file) && isReexportOnly(stripSource(src).noComments)) out.push(`${file}: an unregistered re-export-only module`);
  return out;
}

// ---------------------------------------------------------------------------------------------

describe('the scanned file set', () => {
  it('covers src/**/*.ts including the pinned modules', () => {
    expect(FILES.size).toBeGreaterThanOrEqual(30);
    for (const f of ['src/core/egress.ts', 'src/core/log.ts', 'src/core/gate.ts', 'src/protocols/dav/client.ts', 'src/app.ts', 'src/index.ts',
      'src/config/schema.ts', 'src/config/connectors.ts', 'src/config/pyramid.config.ts', 'src/config/load.ts',
      'src/core/policy.ts', 'src/state/state-keys.ts',
      'src/protocols/imap/parser.ts', 'src/protocols/imap/commands.ts', 'src/protocols/ical/rrule-safety.ts']) expect(FILES.has(f), f).toBe(true);
    for (const f of FILES.keys()) expect(f).toMatch(/^src\/.+\.ts$/);
  });
});

describe('source rules hold for every file in src/', () => {
  it('has no violations', () => {
    const all: Violation[] = [];
    for (const [file, src] of FILES) all.push(...scanFile(file, src));
    expect(all.map((x) => `${x.file}:${x.line} ${x.rule}`)).toEqual([]);
  });

  it('egress.ts really is the one module with cloudflare:sockets and the fetch call', () => {
    const egress = stripSource(FILES.get('src/core/egress.ts')!);
    expect(importsOf(egress.noComments).some((x) => x.spec === 'cloudflare:sockets')).toBe(true);
    expect(/(?<![\w.])fetch\s*\(/.test(egress.code)).toBe(true);
    expect(/console\s*\./.test(stripSource(FILES.get('src/core/log.ts')!).code)).toBe(true);
  });

  it('src/protocols/dav/client.ts imports Egress only via `import type`', () => {
    const refs = importsOf(stripSource(FILES.get('src/protocols/dav/client.ts')!).noComments).filter((r) => resolveSpec('src/protocols/dav/client.ts', r.spec) === 'src/core/egress');
    expect(refs.length).toBeGreaterThan(0);
    expect(refs.every((r) => r.typeOnly)).toBe(true);
  });

  it('every pinned P4a shim is exactly `export * from` its module, and no other file is re-export-only', () => {
    expect(SHIMS.size).toBe(21);
    expect(shimProblems(FILES)).toEqual([]);
  });

  it('no file under src/ imports a shim, and protocol code imports only core, protocols and its pinned packages (P4a)', () => {
    const packages = new Set<string>();
    let shimImports = 0;
    for (const [file, src] of FILES) {
      for (const r of importsOf(stripSource(src).noComments)) {
        if (file.startsWith('src/protocols/') && !r.spec.startsWith('.')) packages.add(r.spec);
        if (r.spec.startsWith('.') && SHIM_MODULES.has(resolveSpec(file, r.spec))) shimImports++;
      }
    }
    expect(shimImports).toBe(0);
    // The package list is pinned to exactly what protocol code uses, so it cannot quietly grow or rot.
    expect([...packages].sort()).toEqual([...PROTOCOL_PACKAGES].sort());
  });

  it('gate.ts imports exactly from the four allowed modules', () => {
    const refs = importsOf(stripSource(FILES.get('src/core/gate.ts')!).noComments).map((r) => resolveSpec('src/core/gate.ts', r.spec));
    for (const r of refs) expect(GATE_IMPORTS.has(r), r).toBe(true);
  });
});

describe('the scanner itself (precision)', () => {
  const rules = (file: string, src: string): string[] => scanFile(file, src).map((x) => x.rule);

  it('lexes comments, strings, templates with nested expressions, and regex literals', () => {
    const s = stripSource([
      "const a = 'fetch(1) // not a comment'; // fetch(2)",
      '/* fetch(3) */ const b = `x ${f(`fetch(4)`)} y ${ {k: 1}.k } fetch(5)`;',
      "const r = /fetch\\(['\"`]/g; const q = a / 2 / fetch(6);",
      'return /[/]fetch(7)/.test(x);',
    ].join('\n'));
    expect(s.code).not.toMatch(/fetch\((1|2|3|4|5|7)\)/);
    expect(s.code).toContain('f(`');
    expect(s.code).toContain('fetch(6)');
    expect(s.noComments).toContain("'fetch(1) // not a comment'");
    expect(s.noComments).not.toContain('fetch(2)');
    expect(s.noComments).not.toContain('fetch(3)');
    expect(s.code.length).toBe(s.noComments.length);
  });

  it('flags real fetch calls and their disguises outside egress.ts', () => {
    for (const src of ['await fetch(url)', 'const r = fetch (u, {})', 'globalThis.fetch(u)', 'const f = globalThis.fetch;', "globalThis['fetch'](u)",
      'self.fetch(u)', 'async fetch(req) { return x; }', 'class X { fetch(r: Request) {} }']) {
      expect(rules('src/mail/x.ts', src), src).toContain(src.includes('[') ? "['fetch'] outside egress.ts" : src.includes('.fetch') ? 'globalThis.fetch outside egress.ts' : 'fetch( outside egress.ts');
    }
  });

  it('does not flag property-form handlers, member calls, comments or strings', () => {
    for (const src of [
      'export default { fetch: handleFetch };', 'const h = { fetch: async (req, env, ctx) => new Response() };',
      'type H = { fetch: (req: Request) => Promise<Response> };', 'await front.fetch(req, env, ctx);', 'await this.provider.fetch(req);',
      'x?.fetch(r);', '// we never call fetch(x) here', '/* fetch(x) */', "const JS = 'await fetch(\"/authorize/decision\", { method: \"POST\" })';",
      'const JS = `fetch(${JSON.stringify(u)})`;', 'const re = /fetch\\(/;', 'const prefetch = refetch(1);',
    ]) {
      expect(rules('src/auth/browser-js.ts', src), src).toEqual([]);
    }
  });

  it('flags cloudflare:sockets and value imports of egress where they are forbidden', () => {
    expect(rules('src/mail/session.ts', "import { connect } from 'cloudflare:sockets';")).toEqual(expect.arrayContaining(['cloudflare:sockets outside egress.ts']));
    expect(rules('src/mail/session.ts', "const s = await import('cloudflare:sockets');")).toContain('cloudflare:sockets outside egress.ts');
    expect(rules('src/core/egress.ts', "import { connect as c } from 'cloudflare:sockets';")).toEqual([]);
    expect(rules('src/dav/client.ts', "import { createEgress, type Egress } from '../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/dav/client.ts', "import { type Egress } from '../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/dav/client.ts', "import type { Egress, DavService } from '../core/egress';")).toEqual([]);
    expect(rules('src/dav/discovery.ts', "export { DAV_HOST_RE } from '../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/protocols/dav/client.ts', "import { createEgress, type Egress } from '../../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/protocols/dav/client.ts', "import { type Egress } from '../../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/protocols/mime/x.ts', "export { DAV_HOST_RE } from '../../core/egress';")).toContain('value import of core/egress in src/dav');
    expect(rules('src/protocols/dav/client.ts', "import type { Egress, DavService } from '../../core/egress';")).toEqual([]);
    expect(rules('src/protocols/imap/x.ts', "import { connect } from 'cloudflare:sockets';"))
      .toEqual(expect.arrayContaining(['cloudflare:sockets outside egress.ts', 'cloudflare:sockets import in a Node-loadable module']));
    expect(rules('src/protocols/ical/x.ts', "import { DurableObject } from 'cloudflare:workers';")).toContain('cloudflare:workers import in a Node-loadable module');
    expect(rules('src/core/state.ts', "import type { DurableObjectNamespace } from 'cloudflare:workers';")).toEqual([]);
    expect(rules('src/core/state.ts', "import { DurableObject } from 'cloudflare:workers';")).toContain('cloudflare:workers import in a Node-loadable module');
    expect(rules('src/calendar/x.ts', "import { env } from 'cloudflare:workers';")).toContain('cloudflare:workers import in a Node-loadable module');
    expect(rules('src/state/bridge-state.ts', "import { DurableObject } from 'cloudflare:workers';")).toEqual([]);
    expect(rules('src/auth/x.ts', "import net from 'node:net';")).toContain('network module node:net');
    expect(rules('src/auth/x.ts', "// import { connect } from 'cloudflare:sockets';")).toEqual([]);
  });

  it('flags createEgress with a third argument but not the definition or a two-argument call', () => {
    expect(rules('src/app.ts', 'createEgress(env, cfg, { fetch: f })')).toContain('createEgress( with a third argument');
    expect(rules('src/app.ts', 'createEgress(env, cfg, impl)')).toContain('createEgress( with a third argument');
    expect(rules('src/app.ts', 'egress: createEgress(env, cfg), now')).toEqual([]);
    expect(rules('src/core/egress.ts', 'export const createEgress: (env: Env, cfg: Config, impl?: EgressImpl) => Egress = buildEgress;')).toEqual([]);
  });

  it('console., EXPUNGE, remember: and allowlist writes', () => {
    expect(rules('src/mail/x.ts', 'console.log(secret)')).toContain('console. outside log.ts');
    expect(rules('src/mail/x.ts', "console['log'](x)")).toContain('console. outside log.ts');
    expect(rules('src/auth/browser-js.ts', "export const JS = 'console.log(1)';")).toEqual([]);
    expect(rules('src/core/log.ts', 'console.log(line)')).toEqual([]);
    const EXP = 'EXPUNGE without UID outside imap/parser.ts';
    expect(rules('src/protocols/imap/client.ts', "await this.cmd('EXPUNGE')")).toContain(EXP);
    expect(rules('src/protocols/imap/client.ts', "if (r.kind === 'EXPUNGE') n--;")).toContain(EXP);
    expect(rules('src/protocols/imap/commands.ts', 'const c = `EXPUNGE`;')).toContain(EXP);
    expect(rules('src/protocols/imap/commands.ts', 'const c = `${tag} EXPUNGE`;')).toContain(EXP);
    expect(rules('src/protocols/imap/commands.ts', "const c = 'UID  EXPUNGE';")).toContain(EXP);
    expect(rules('src/protocols/imap/commands.ts', 'export const uidExpunge = (set: string) => `UID EXPUNGE ${set}`;')).toEqual([]);
    expect(rules('src/protocols/imap/commands.ts', '// never send a bare EXPUNGE')).toEqual([]);
    expect(rules('src/protocols/imap/parser.ts', "type Kind = 'EXISTS' | 'EXPUNGE';")).toEqual([]);
    expect(rules('src/protocols/imap/parser.ts', "if (word === 'EXPUNGE') return { kind: 'EXPUNGE' };")).toEqual([]);
    // The P4a shim path lost the exemption.
    expect(rules('src/mail/imap/parser.ts', "type Kind = 'EXISTS' | 'EXPUNGE';")).toContain(EXP);
    expect(rules('src/mail/imap/client.ts', "await this.cmd('EXPUNGE')")).toContain(EXP);
    expect(rules('src/auth/authorize.ts', 'await approveConsent(req, h, { scope: ["mcp"], remember: true })')).toContain('remember: in src/auth');
    expect(rules('src/auth/authorize.ts', "approveConsent(req, h, { 'remember': true })")).toContain('remember: in src/auth');
    expect(rules('src/auth/authorize.ts', '// remember: never set')).toEqual([]);
    expect(rules('src/mcp/x.ts', 'remember: true')).toEqual([]);
    expect(rules('src/mail/x.ts', "(cfg.allowlist as Set<string>).add('evil@x.com')")).toContain('allowlist mutated outside config.ts');
    expect(rules('src/core/config.ts', 'allowlist.add(a)')).toEqual([]);
  });

  it('gate.ts and mail import rules', () => {
    expect(rules('src/core/gate.ts', "import { normalizeAddress } from './address';\nimport type { Config } from './config';")).toEqual([]);
    expect(rules('src/core/gate.ts', "import type { BridgeStateApi } from './state';")).toContain("gate.ts imports ./state");
    expect(rules('src/core/gate.ts', "import { x } from '../contacts/service';")).toEqual(expect.arrayContaining(['imports src/contacts']));
    expect(rules('src/mail/mime/compose.ts', "import { card } from '../../contacts/vcard';")).toContain('imports src/contacts');
    expect(rules('src/mail/service.ts', "import { createContactsService } from '../contacts/service';")).toContain('imports src/contacts');
    expect(rules('src/calendar/service.ts', "import { x } from '../contacts/service';")).toEqual([]);
    // P4a: the rule follows mail and contacts code into src/protocols/.
    expect(rules('src/protocols/mime/compose.ts', "import { VCardDoc } from '../vcard/vcard';")).toContain('imports src/contacts');
    expect(rules('src/protocols/imap/client.ts', "import { x } from '../vcard/vcard-map';")).toContain('imports src/contacts');
    expect(rules('src/protocols/smtp/client.ts', "import type { X } from '../../contacts/service';")).toContain('imports src/contacts');
    expect(rules('src/protocols/mailrest/common.ts', "import { readCard } from '../vcard/vcard-map';")).toContain('imports src/contacts');
    expect(rules('src/mail/service.ts', "import { readCard } from '../protocols/vcard/vcard-map';")).toContain('imports src/contacts');
    expect(rules('src/core/gate.ts', "import { VCardDoc } from '../protocols/vcard/vcard';")).toEqual(expect.arrayContaining(['imports src/contacts']));
    expect(rules('src/protocols/vcard/vcard-map.ts', "import { VCardDoc } from './vcard';")).toEqual([]);
    expect(rules('src/protocols/ical/ical-map.ts', "import { x } from '../vcard/vcard';")).toEqual([]);
  });

  it('flags any import of a P4a shim from src/ and accepts the new paths', () => {
    for (const [file, src] of [
      ['src/mail/service.ts', "import { composeMessage } from './mime/compose';"], ['src/calendar/service.ts', "import { parseIcs } from './recurrence';"],
      ['src/contacts/service.ts', "import type { VCardDoc } from './vcard';"], ['src/linked/gmail.ts', "export { toMessage } from './common';"],
      ['src/app.ts', "const d = await import('./dav/client');"], ['src/protocols/ical/x.ts', "import { x } from '../../calendar/vtimezone';"],
      ['src/mcp/x.ts', "import { ImapClient } from '../mail/imap/client.ts';"],
    ] as const) {
      expect(rules(file, src).some((r) => r.startsWith('imports the shim ')), `${file}: ${src}`).toBe(true);
    }
    expect(rules('src/mail/service.ts', "import { composeMessage } from '../protocols/mime/compose';")).toEqual([]);
    expect(rules('src/calendar/service.ts', "import { parseIcs } from '../protocols/ical/recurrence';")).toEqual([]);
    expect(rules('src/contacts/service.ts', "import { createContactsService } from './service';")).toEqual([]);
  });

  it('protocol layering: src/protocols/ imports only src/core/*, src/protocols/* and the pinned packages (P4a)', () => {
    for (const src of ["import { BridgeError } from '../../core/errors';", "import type { Egress } from '../../core/egress';",
      "import { parseXml } from '../dav/xml';", "import { encode } from './utf7';", "import ICAL from 'ical.js';",
      "import { XMLParser } from 'fast-xml-parser';", "import PostalMime from 'postal-mime';"]) {
      expect(rules('src/protocols/imap/x.ts', src), src).toEqual([]);
    }
    for (const src of ["import { createMailService } from '../../mail/service';", "import { getGatewayConfig } from '../../config/load';",
      "import type { X } from '../../state/bridge-state';", "import { x } from '../../auth/front';", "import { x } from '../../mcp/tools';",
      "import { x } from '../../services/registry';", "import { x } from '../../linked/access';", "import { z } from 'zod';",
      "import { convert } from 'html-to-text';", "const m = await import('../../app');", "export * from '../../calendar/service';"]) {
      expect(rules('src/protocols/mime/x.ts', src), src).toContain(`protocol code imports ${importsOf(src)[0]!.spec}`);
    }
    expect(rules('src/protocols/imap/x.ts', "import { connect } from 'cloudflare:sockets';")).toContain('protocol code imports cloudflare:sockets');
    expect(rules('src/mail/x.ts', "import { z } from 'zod';")).toEqual([]);
  });

  it('the shim rule rejects a shim that does anything else, a missing target, and an unregistered re-export module', () => {
    const base = new Map(FILES);
    expect(shimProblems(base)).toEqual([]);
    expect(relativeSpec('src/mail/imap/client.ts', 'src/protocols/imap/client')).toBe('../../protocols/imap/client');
    expect(relativeSpec('src/linked/common.ts', 'src/protocols/mailrest/common')).toBe('../protocols/mailrest/common');
    const withShim = (src: string): string[] => shimProblems(new Map([...base, ['src/dav/href.ts', src]]));
    expect(withShim("// P4a shim\nexport * from '../protocols/dav/href';\n")).toEqual([]);
    for (const src of ["export * from '../protocols/dav/xml';", "export * from '../protocols/dav/href';\nexport const x = 1;",
      "export { isValidPath } from '../protocols/dav/href';", "export * from '../protocols/dav/href'", "import '../protocols/dav/href';"]) {
      expect(withShim(src), src).toEqual(['src/dav/href.ts: not exactly a re-export of src/protocols/dav/href']);
    }
    const noTarget = new Map(base);
    noTarget.delete('src/protocols/dav/href.ts');
    expect(shimProblems(noTarget)).toEqual(['src/dav/href.ts: target src/protocols/dav/href.ts missing']);
    for (const src of ["export * from '../protocols/dav/href';", "export { a, type B } from './a';\nexport * as ns from './b'", "export type { T } from './t';"]) {
      expect(shimProblems(new Map([...base, ['src/mail/x.ts', src]])), src).toEqual(['src/mail/x.ts: an unregistered re-export-only module']);
    }
    for (const src of ["export { a } from './a';\nexport const b = 1;", "export {};", '']) {
      expect(isReexportOnly(stripSource(src).noComments), src).toBe(false);
    }
  });

  it('config rules: only config/load.ts imports pyramid.config, and pyramid.config.ts imports only ./schema', () => {
    const OUTSIDE = 'imports config/pyramid.config outside config/load.ts';
    expect(rules('src/config/load.ts', "import shippedConfig from './pyramid.config';")).toEqual([]);
    for (const [file, src] of [
      ['src/app.ts', "import cfg from './config/pyramid.config';"], ['src/config/schema.ts', "import cfg from './pyramid.config';"],
      ['src/core/gate.ts', "import type cfg from '../config/pyramid.config';"], ['src/mcp/x.ts', "const c = await import('../config/pyramid.config.ts');"],
      ['src/config/other.ts', "export { default } from './pyramid.config';"],
    ] as const) {
      expect(rules(file, src), `${file}: ${src}`).toContain(OUTSIDE);
    }
    expect(rules('src/app.ts', "import { getGatewayConfig } from './config/load';")).toEqual([]);
    expect(rules('src/app.ts', "// import cfg from './config/pyramid.config';")).toEqual([]);
    expect(rules('src/config/pyramid.config.ts', "import { defineConfig } from './schema';\nexport default defineConfig({ version: 1, tags: {}, accounts: [] });")).toEqual([]);
    expect(rules('src/config/pyramid.config.ts', "import { defineConfig } from './schema.ts';")).toEqual([]);
    for (const src of ["import { z } from 'zod';", "import { getConfig } from '../core/config';", "import { CONNECTOR_SPECS } from './connectors';",
      "import type { Env } from '../core/env';", "const x = require('./load');", "export * from './load';"]) {
      expect(rules('src/config/pyramid.config.ts', src), src).toEqual([`pyramid.config.ts imports ${importsOf(src)[0]!.spec}`]);
    }
    expect(rules('src/config/load.ts', "import { env } from 'cloudflare:workers';")).toContain('cloudflare:workers import in a Node-loadable module');
    expect(rules('src/config/load.ts', "import { DurableObject } from 'cloudflare:workers';")).toContain('cloudflare:workers import in a Node-loadable module');
  });

  it('policy.ts imports only address, errors and config schema types (P2)', () => {
    const P = 'src/core/policy.ts';
    expect(rules(P, "import { normalizeAddress } from './address';\nimport { BridgeError } from './errors';\nimport type { GatewayPolicy } from '../config/schema';")).toEqual([]);
    expect(rules(P, "import type { QuotaAction } from '../config/schema.ts';")).toEqual([]);
    for (const src of ["import { QUOTA_ACTIONS } from '../config/schema';", "import { getGatewayConfig } from '../config/load';",
      "import type { Config } from './config';", "import { isQuotaKey } from '../state/state-keys';", "import { z } from 'zod';",
      "const s = require('./state');", "export * from './gate';"]) {
      expect(rules(P, src), src).toEqual([`policy.ts imports ${importsOf(src)[0]!.spec}`]);
    }
    expect(scanFile(P, FILES.get(P)!)).toEqual([]);
  });

  it('state-keys.ts imports nothing (P2)', () => {
    const S = 'src/state/state-keys.ts';
    expect(rules(S, 'export const QUOTA_ACTIONS = [\'send\'] as const;')).toEqual([]);
    for (const src of ["import type { QuotaKey } from '../core/state';", "import { QUOTA_ACTIONS } from '../config/schema';", "import 'zod';",
      "const x = await import('./bridge-state');"]) {
      expect(rules(S, src), src).toContain(`state-keys.ts imports ${importsOf(src)[0]!.spec}`);
    }
    expect(scanFile(S, FILES.get(S)!)).toEqual([]);
  });

  it('nothing under src/state imports from src/config (P2)', () => {
    for (const src of ["import { QUOTA_ACTIONS } from '../config/schema';", "import type { GatewayConfig } from '../config/schema';",
      "import { getGatewayConfig } from '../config/load';", "export { x } from '../config/connectors';"]) {
      expect(rules('src/state/bridge-state.ts', src), src).toContain('src/state imports src/config');
    }
    expect(rules('src/state/bridge-state.ts', "import { isQuotaKey } from './state-keys';")).toEqual([]);
    expect(rules('src/state/bridge-state.ts', "import { LIMITS } from '../core/limits';")).toEqual([]);
    expect(rules('src/core/policy.ts', "import type { GatewayPolicy } from '../config/schema';")).not.toContain('src/state imports src/config');
    for (const [file, src] of FILES) if (file.startsWith('src/state/')) expect(scanFile(file, src), file).toEqual([]);
  });

  it('flags every way of taking env from cloudflare:workers, anywhere in src/, but not DurableObject or WorkerEntrypoint (SEC-99)', () => {
    const ENV = 'env imported from cloudflare:workers';
    for (const src of [
      "import { env } from 'cloudflare:workers';", "import { DurableObject, env } from 'cloudflare:workers';",
      "import { env as e } from 'cloudflare:workers';", "import {\n  WorkerEntrypoint,\n  env as workerEnv,\n} from \"cloudflare:workers\";",
      "import { 'env' as e } from 'cloudflare:workers';", "import * as cf from 'cloudflare:workers';", "import cf from 'cloudflare:workers';",
      "import cf, { DurableObject } from 'cloudflare:workers';", "import{env}from'cloudflare:workers'", "import*as cf from'cloudflare:workers'",
      "export{env}from\"cloudflare:workers\"", "export*from'cloudflare:workers'", "export { env } from 'cloudflare:workers';", "export * from 'cloudflare:workers';",
      "const { env } = await import('cloudflare:workers');", "const cf = require('cloudflare:workers');",
    ]) {
      expect(rules('src/state/bridge-state.ts', src), src).toContain(ENV);
      expect(rules('src/app.ts', src), src).toContain(ENV);
    }
    for (const src of [
      "import { DurableObject } from 'cloudflare:workers';", "import { WorkerEntrypoint, DurableObject as DO } from 'cloudflare:workers';",
      "import type { Env } from 'cloudflare:workers';", "import type{Env}from'cloudflare:workers'", "import{DurableObject}from'cloudflare:workers'", "import { environment } from 'cloudflare:workers';", "import { env } from './env';",
      "// import { env } from 'cloudflare:workers';", "const s = \"import { env } from 'cloudflare:workers'\";",
      "import env from './env'\nimport { DurableObject } from 'cloudflare:workers'",
    ]) {
      expect(rules('src/state/bridge-state.ts', src), src).not.toContain(ENV);
    }
    expect(scanFile('src/state/bridge-state.ts', FILES.get('src/state/bridge-state.ts')!)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// Module-scope work (added with the end-to-end suite; see test/e2e/README.md). workerd rejects random-number
// generation, timers and asynchronous I/O while a module is being evaluated ("Disallowed operation called within
// global scope"), and clocks read there are frozen, yet the vitest workers pool tolerates some of it — a startup crash
// of exactly this kind once passed every unit test. This rule flags such calls only where they are evaluated at module
// load: it classifies every bracket pair as deferred (function, method and arrow bodies and parameter lists, class
// bodies, statement blocks) or eager (object and array literals, call arguments, grouping) and every arrow expression
// body as deferred, and reports a call only when no deferred region encloses it. When unsure it does NOT report
// (a block after `else`/`try`, an IIFE, a class static initialiser): `pnpm run test:boot` is the backstop for those.

/** Calls the Workers runtime rejects (or answers wrongly) during module evaluation. */
const MODULE_SCOPE_CALLS: readonly { re: RegExp; what: string }[] = [
  { re: /(?<![\w$])crypto\s*\.\s*(?:getRandomValues|randomUUID)\s*\(/g, what: 'random values' },
  { re: /(?<![\w$])crypto\s*\.\s*subtle\s*\.\s*\w+\s*\(/g, what: 'crypto.subtle' },
  // Project helpers that draw random values or use crypto.subtle (src/core/crypto.ts, context.ts, http.ts, mime/headers.ts).
  { re: /(?<![\w$.])(?:randomToken|newNonce|newCorrelationId|createRequestScope|timingSafeEqualStr|sha256Hex|newMessageId|credentialFingerprint)\s*\(/g, what: 'a random/crypto helper' },
  { re: /(?<![\w$.])(?:setTimeout|setInterval|queueMicrotask)\s*\(|(?<![\w$])(?:AbortSignal\s*\.\s*timeout|scheduler\s*\.\s*wait)\s*\(/g, what: 'a timer' },
  { re: /(?<![\w$])(?:Date\s*\.\s*now|performance\s*\.\s*now)\s*\(|(?<![\w$])new\s+Date\s*\(\s*\)/g, what: 'a clock (frozen at module load)' },
];

// Not `<`/`>`: before a brace they end a type (`): Promise<T> {`, a function body) or start one (`Map<{…}>`).
const EAGER_BEFORE_BRACE = new Set(['=', '(', ',', ':', '[', '?', '!', '&', '|', '+', '-', '*', '%', '~', '^']);
const EAGER_WORDS_BEFORE_BRACE = new Set(['default', 'return', 'yield', 'await', 'typeof', 'void', 'in', 'of']);

/** Byte ranges of `code` that are NOT evaluated at module load (see above). */
export function deferredRanges(code: string): [number, number][] {
  const pairs: { open: number; close: number; ch: string }[] = [];
  const stack: { open: number; ch: string }[] = [];
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[' || c === '{') stack.push({ open: i, ch: c });
    else if (c === ')' || c === ']' || c === '}') {
      const top = stack.pop();
      if (top !== undefined) pairs.push({ open: top.open, close: i, ch: top.ch });
    }
  }
  const prevSig = (i: number): { ch: string; word: string } => {
    let j = i - 1;
    while (j >= 0 && /\s/.test(code[j]!)) j--;
    if (j < 0) return { ch: '', word: '' };
    let k = j;
    while (k >= 0 && /[\w$]/.test(code[k]!)) k--;
    return { ch: code[j]!, word: code.slice(k + 1, j + 1) };
  };
  const nextSig = (i: number): string => {
    let j = i + 1;
    while (j < code.length && /\s/.test(code[j]!)) j++;
    return code.slice(j, j + 2);
  };
  const out: [number, number][] = [];
  for (const p of pairs) {
    if (p.ch === '{') {
      const before = prevSig(p.open);
      const arrowBody = code.slice(0, p.open).trimEnd().endsWith('=>');
      // Object literals (after `=`, `(`, `,`, `:` … or `export default`) are evaluated eagerly; every other brace
      // (function/method/arrow/class bodies, statement blocks) is treated as deferred.
      const literal = !arrowBody && ((before.word === '' && EAGER_BEFORE_BRACE.has(before.ch)) || EAGER_WORDS_BEFORE_BRACE.has(before.word));
      if (!literal) out.push([p.open, p.close + 1]);
    } else if (p.ch === '(') {
      // A parameter list: `) {`, `) =>` or `): Type` follows (function, method, arrow); its defaults are deferred.
      const n = nextSig(p.close);
      if (n.startsWith('{') || n === '=>' || n.startsWith(':')) out.push([p.open, p.close + 1]);
    }
  }
  // Arrow expression bodies: from `=>` to the end of the enclosing group or the next `;` at the same depth.
  for (let i = code.indexOf('=>'); i >= 0; i = code.indexOf('=>', i + 2)) {
    if (nextSig(i + 1).startsWith('{')) continue;
    let depth = 0;
    let j = i + 2;
    for (; j < code.length; j++) {
      const c = code[j]!;
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') {
        if (depth === 0) break;
        depth--;
      } else if (c === ';' && depth === 0) break;
    }
    out.push([i, j]);
  }
  return out;
}

export function scanModuleScope(file: string, src: string): Violation[] {
  const { code } = stripSource(src);
  const ranges = deferredRanges(code);
  const deferred = (i: number): boolean => ranges.some(([a, b]) => i >= a && i < b);
  const v: Violation[] = [];
  for (const { re, what } of MODULE_SCOPE_CALLS) {
    for (const m of code.matchAll(re)) {
      const at = m.index ?? 0;
      if (deferred(at)) continue;
      const paren = at + m[0].length - 1;
      // A declaration, not a call: `function name(`, or a signature whose parameter list is deferred (`name() {`).
      if (/\bfunction\s*\*?\s*$/.test(code.slice(Math.max(0, at - 20), at))) continue;
      if (code[paren] === '(' && ranges.some(([a]) => a === paren)) continue;
      v.push({ file, line: lineOf(code, at), rule: `module-scope ${what}` });
    }
  }
  return v;
}

describe('no work the Workers runtime rejects at module load (module-scope rule)', () => {
  it('holds for every file in src/', () => {
    const all: Violation[] = [];
    let candidates = 0;
    for (const [file, src] of FILES) {
      all.push(...scanModuleScope(file, src));
      const { code } = stripSource(src);
      for (const { re } of MODULE_SCOPE_CALLS) candidates += [...code.matchAll(re)].length;
    }
    expect(all.map((x) => `${x.file}:${x.line} ${x.rule}`)).toEqual([]);
    // Not vacuous: the tree calls these APIs in many places, all of them inside functions.
    expect(candidates).toBeGreaterThan(20);
  });

  it('every helper the rule names still exists in src/ (the list cannot silently rot)', () => {
    const all = [...FILES.values()].join('\n');
    for (const h of ['randomToken', 'newNonce', 'newCorrelationId', 'createRequestScope', 'timingSafeEqualStr', 'sha256Hex', 'newMessageId', 'credentialFingerprint']) {
      expect(all, h).toMatch(new RegExp(`(?:function|const)\\s+${h}\\b`));
    }
  });
});

describe('the module-scope rule itself (precision)', () => {
  const hits = (src: string): string[] => scanModuleScope('src/x.ts', src).map((x) => x.rule);

  it('flags calls evaluated at module load, including inside top-level object and array literals and call arguments', () => {
    for (const [src, rule] of [
      ['const SEED = crypto.getRandomValues(new Uint8Array(8));', 'module-scope random values'],
      ['export const ID = crypto.randomUUID();', 'module-scope random values'],
      ['const k = crypto.subtle.importKey("raw", b, "HMAC", false, ["sign"]);', 'module-scope crypto.subtle'],
      ['const KEY = randomToken(32);', 'module-scope a random/crypto helper'],
      ['export const NONCE = newNonce();', 'module-scope a random/crypto helper'],
      ['const H = sha256Hex("x");', 'module-scope a random/crypto helper'],
      ['const cfg = { key: randomToken(), n: 1 };', 'module-scope a random/crypto helper'],
      ['const list = [randomToken()];', 'module-scope a random/crypto helper'],
      ['register(crypto.randomUUID());', 'module-scope random values'],
      ['export default { id: crypto.randomUUID(), fetch: handleFetch };', 'module-scope random values'],
      ['setInterval(tick, 1000);', 'module-scope a timer'],
      ['const t = setTimeout(() => undefined, 5);', 'module-scope a timer'],
      ['const s = AbortSignal.timeout(1000);', 'module-scope a timer'],
      ['const STARTED = Date.now();', 'module-scope a clock (frozen at module load)'],
      ['const BOOT = new Date();', 'module-scope a clock (frozen at module load)'],
      ['const a = 1;\nconst b = f(() => 2);\nconst c = randomToken();', 'module-scope a random/crypto helper'],
    ] as const) {
      expect(hits(src), src).toEqual([rule]);
    }
  });

  it('does not flag calls inside functions, methods, arrows (block or expression bodies), class bodies or defaults', () => {
    for (const src of [
      'export function randomToken(bytes = 32): string { const b = crypto.getRandomValues(new Uint8Array(bytes)); return enc(b); }',
      'function f() { return crypto.randomUUID(); }',
      'async function g(): Promise<string> { return sha256Hex(await crypto.subtle.digest("SHA-256", x)); }',
      'export const newNonce = (): string => randomToken(16);',
      'export const id = () => crypto.randomUUID().toUpperCase();',
      'const h = async (req: Request) => { const t = setTimeout(() => 1, 5); return Date.now() + t; };',
      'const o = { make() { return randomToken(); }, get id() { return crypto.randomUUID(); }, at: () => Date.now() };',
      'class S { private key = randomToken(); now = Date.now(); m(): void { setTimeout(f, 1); } static s(): string { return newNonce(); } }',
      'export default { fetch: (r: Request) => handle(r, randomToken()), scheduled: (c, e, ctx) => ctx.waitUntil(job(Date.now())) };',
      'function d(a: string = randomToken(), b = Date.now()) { return a + b; }',
      'const p = (n = crypto.randomUUID()): string => n;',
      'export function newCorrelationId(): string { return randomToken(9); }',
      'declare function randomToken(bytes?: number): string;',
      'type T = { randomToken(): string; now: () => number };',
      'const s = "crypto.randomUUID()"; // randomToken()\n/* Date.now() */',
      'const t = `${prefix}-randomToken()`;',
      'const x = obj.randomToken(); const y = this.newNonce();',
      'const m = new Map<string, () => string>([["a", () => randomToken()]]);',
      'export const LIMITS = { sessionTtlSec: 600, now: undefined } as const;',
      'const re = /crypto\\.randomUUID\\(\\)/g;',
    ]) {
      expect(hits(src), src).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Test seams stay inert (review 2026-11-11). Every test-only hook in src/ is guarded by the one test-mode check, so
// none can be activated in a deployed Worker: `isTestMode()`, defined in the same module with exactly the canonical
// body (`import.meta.env.MODE === 'test'`, which Vite/Vitest set and the wrangler bundle and plain Node leave unset).
//  - A test hook is an exported function, function-valued const or mutable `let` whose name starts with `__` (the
//    `__set…ForTest`, `__set…Override`, `__clear…ForTest` style); read-only data exported under such a name is not a
//    hook. Its body must open with `if (!isTestMode()) return` or assign `isTestMode() ? … : …`.
//  - Module-level state such a hook sets (a top-level `let` whose name contains ForTest or Override) may be assigned
//    only inside a guarded hook.
//  - A time seam (`this.clock(`, the Durable Object's replaceable clock) may be read only as `isTestMode() ? this.clock()`.
//  - `isTestMode` may be defined only in the canonical form, and a module that calls it must define it itself.
// Covered elsewhere, not here: createEgress's `impl` (the rule above forbids a third argument anywhere in src/), and
// plain parameters such as composeMessage's `uuid` (production callers pass them; nothing global changes).

const CANONICAL_TEST_MODE = /function\s+isTestMode\s*\(\s*\)\s*:\s*boolean\s*\{\s*return\s+\(\s*import\.meta\s+as\s+\{\s*env\?\s*:\s*\{\s*MODE\?\s*:\s*string\s*\}\s*\}\s*\)\s*\.\s*env\?\.\s*MODE\s*===\s*'test'\s*;?\s*\}/g;

/** Index of the bracket matching the one at `open` in `code` (literals already blanked), or -1. */
function matchingBracket(code: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '{': '}', '[': ']' };
  const close = pairs[code[open]!];
  if (close === undefined) return -1;
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const c = code[i]!;
    if (c === code[open]) depth++;
    else if (c === close && --depth === 0) return i;
  }
  return -1;
}

/** The test hooks of a module: name, and the [start, end) range of the code that implements it. */
export function testHooksOf(code: string): { name: string; at: number; body: [number, number] | null }[] {
  const hooks: { name: string; at: number; body: [number, number] | null }[] = [];
  for (const m of code.matchAll(/\bexport\s+(?:async\s+)?function\s*\*?\s*(__\w+)\s*(?:<[^>]*>)?\s*\(/g)) {
    const paren = (m.index ?? 0) + m[0].length - 1;
    const pend = matchingBracket(code, paren);
    const brace = pend < 0 ? -1 : code.indexOf('{', pend);
    const end = brace < 0 ? -1 : matchingBracket(code, brace);
    hooks.push({ name: m[1]!, at: m.index ?? 0, body: end < 0 ? null : [brace, end + 1] });
  }
  // A `__` const is a hook when it holds a function (arrow or function expression), or is mutable (`let`/`var`).
  // Read-only data exported for tests (e.g. `__DOW_NAMES_FOR_TEST`, a constant array) cannot change behaviour.
  for (const m of code.matchAll(/\bexport\s+(const|let|var)\s+(__\w+)\b/g)) {
    const at = m.index ?? 0;
    const semi = code.indexOf(';', at);
    const decl = code.slice(at, semi < 0 ? code.length : semi);
    const isFunction = /=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]*)?=>|\w+\s*=>)/.test(decl);
    if (m[1] !== 'const' || isFunction) hooks.push({ name: m[2]!, at, body: [at, semi < 0 ? code.length : semi] });
  }
  return hooks;
}

export function scanTestSeams(file: string, src: string): Violation[] {
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  // The test-mode check: canonical definitions only; no other way to define it; callers define it themselves.
  const canonical = [...noComments.matchAll(CANONICAL_TEST_MODE)].length;
  const definitions = [...code.matchAll(/\bfunction\s+isTestMode\b|\b(?:const|let|var)\s+isTestMode\b|(?<!\b(?:const|let|var)\s+)\bisTestMode\s*[:=](?!=)/g)];
  if (definitions.length !== canonical) v.push(...definitions.map((d) => ({ file, line: lineOf(code, d.index ?? 0), rule: 'isTestMode not in the canonical form' })));
  const calls = [...code.matchAll(/(?<![\w$.])isTestMode\s*\(\s*\)(?!\s*:\s*boolean)/g)];
  if (calls.length > 0 && canonical === 0) v.push({ file, line: lineOf(code, calls[0]!.index ?? 0), rule: 'isTestMode called but not defined canonically here' });
  // Hooks: guarded at the top (or assigning through the guard).
  const hooks = testHooksOf(code);
  const guarded: [number, number][] = [];
  for (const h of hooks) {
    const body = h.body === null ? '' : code.slice(h.body[0], h.body[1]);
    const ok = canonical > 0 && (/^\{\s*if\s*\(\s*!\s*isTestMode\s*\(\s*\)\s*\)\s*return\b/.test(body) || /\bisTestMode\s*\(\s*\)\s*\?/.test(body));
    if (ok && h.body !== null) guarded.push(h.body);
    else v.push({ file, line: lineOf(code, h.at), rule: `test hook ${h.name} not guarded by isTestMode()` });
  }
  // Seam state is written only inside a guarded hook.
  for (const m of code.matchAll(/^(?:let|var)\s+(\w*(?:ForTest|[Oo]verride)\w*)\b/gm)) {
    const name = m[1]!;
    const decl = m.index ?? 0;
    for (const a of code.matchAll(new RegExp(`(?<![\\w$.])${name}\\s*(?:=(?!=)|\\+=|-=|\\?\\?=|\\|\\|=)`, 'g'))) {
      const at = a.index ?? 0;
      if (at >= decl && at < decl + m[0].length + 2) continue;   // the declaration's own initialiser
      if (!guarded.some(([s, e]) => at >= s && at < e)) v.push({ file, line: lineOf(code, at), rule: `seam state ${name} assigned outside a guarded hook` });
    }
  }
  // The replaceable clock is read only under the guard.
  const clockReads = [...code.matchAll(/\bthis\s*\.\s*clock\s*\(/g)];
  for (const c of clockReads) {
    const before = code.slice(Math.max(0, (c.index ?? 0) - 40), c.index ?? 0);
    if (canonical === 0 || !/\bisTestMode\s*\(\s*\)\s*\?\s*$/.test(before)) v.push({ file, line: lineOf(code, c.index ?? 0), rule: 'time seam read outside isTestMode()' });
  }
  return v;
}

describe('test seams stay inert in a deployed Worker (test-seam rule)', () => {
  it('holds for every file in src/', () => {
    const all: Violation[] = [];
    for (const [file, src] of FILES) all.push(...scanTestSeams(file, src));
    expect(all.map((x) => `${x.file}:${x.line} ${x.rule}`)).toEqual([]);
  });

  it('is not vacuous: it finds every known hook and the Durable Object time seam', () => {
    const found: string[] = [];
    for (const [file, src] of FILES) for (const h of testHooksOf(stripSource(src).code)) found.push(`${file} ${h.name}`);
    expect(found.sort()).toEqual([
      'src/app.ts __setFrontFactoryForTest', 'src/app.ts __setServicesFactoryForTest',
      'src/calendar/service.ts __setIcsMutatorForTest',
      'src/config/load.ts __setGatewayConfigForTest',
      'src/protocols/ical/rrule-safety.ts __clearRuleCacheForTest',
      'src/services/registry.ts __setServicesOverride',
    ]);
    const ds = stripSource(FILES.get('src/state/bridge-state.ts')!).code;
    expect([...ds.matchAll(/\bthis\s*\.\s*clock\s*\(/g)]).toHaveLength(1);
    expect(ds).toMatch(/isTestMode\(\)\s*\?\s*this\.clock\(\)\s*:\s*Date\.now\(\)/);
  });
});

describe('the test-seam rule itself (precision)', () => {
  const hits = (src: string, file = 'src/x.ts'): string[] => scanTestSeams(file, src).map((x) => x.rule);
  const DEF = "function isTestMode(): boolean {\n  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';\n}\n";

  it('accepts guarded hooks, guarded seam state and the guarded clock', () => {
    for (const src of [
      `${DEF}let fooOverride: F | null = null;\nexport function __setFooForTest(f: F | null): void {\n  if (!isTestMode()) return;\n  fooOverride = f;\n}`,
      `${DEF}let mutatorForTest: ((s: string) => string) | null = null;\nexport function __setMutatorForTest(f: ((s: string) => string) | null): void {\n  mutatorForTest = isTestMode() ? f : null;\n}`,
      `${DEF}export function __clearCacheForTest(): void { if (!isTestMode()) return; cache.clear(); }`,
      `${DEF}class S { private clock: () => number = () => Date.now();\n  #now(): number { return isTestMode() ? this.clock() : Date.now(); } }`,
      'export function helper(): void {}\nconst x = { clock: 1 };\nfunction f() { return other.clock(); }',
      `${DEF}// export function __setXForTest(f) { override = f; }\nconst s = 'export function __y() {}';`,
      'export const __NAMES_FOR_TEST: readonly string[] = NAMES;',
    ]) {
      expect(hits(src), src).toEqual([]);
    }
  });

  it('flags unguarded hooks, guards that only look like one, and seam state written elsewhere', () => {
    expect(hits('let override: F | null = null;\nexport function __setOverride(f: F | null): void { override = f; }'))
      .toEqual(['test hook __setOverride not guarded by isTestMode()', 'seam state override assigned outside a guarded hook']);
    expect(hits(`${DEF}export function __setXForTest(f: F): void { x = f; if (!isTestMode()) return; }`)).toEqual(['test hook __setXForTest not guarded by isTestMode()']);
    expect(hits(`${DEF}export function __setXForTest(f: F): void { void isTestMode(); x = f; }`)).toEqual(['test hook __setXForTest not guarded by isTestMode()']);
    expect(hits(`${DEF}export const __setX = (f: F) => { x = f; };`)).toEqual(['test hook __setX not guarded by isTestMode()']);
    expect(hits(`${DEF}export const __setY = async function (f: F) { y = f; };`)).toEqual(['test hook __setY not guarded by isTestMode()']);
    expect(hits(`${DEF}export let __hookForTest: F | null = null;`)).toEqual(['test hook __hookForTest not guarded by isTestMode()']);
    expect(hits(`${DEF}let barForTest = null;\nexport function __setBarForTest(f: F): void { if (!isTestMode()) return; barForTest = f; }\nexport function reset(): void { barForTest = null; }`))
      .toEqual(['seam state barForTest assigned outside a guarded hook']);
  });

  it('flags a non-canonical or missing test-mode check', () => {
    expect(hits('function isTestMode(): boolean { return true; }\nexport function __a(): void { if (!isTestMode()) return; }'))
      .toEqual(expect.arrayContaining(['isTestMode not in the canonical form']));
    expect(hits("const isTestMode = () => (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';"))
      .toEqual(['isTestMode not in the canonical form']);
    expect(hits("function isTestMode(): boolean { return (import.meta as { env?: { MODE?: string } }).env?.MODE !== 'production'; }"))
      .toEqual(['isTestMode not in the canonical form']);
    expect(hits("import { isTestMode } from './flags';\nexport function __a(): void { if (!isTestMode()) return; }"))
      .toEqual(expect.arrayContaining(['isTestMode called but not defined canonically here', 'test hook __a not guarded by isTestMode()']));
  });

  it('flags a time seam read outside the guard', () => {
    expect(hits(`${DEF}class S { private clock = () => Date.now(); m(): number { return this.clock(); } }`)).toEqual(['time seam read outside isTestMode()']);
    expect(hits('class S { m(): number { return isTestMode() ? this.clock() : Date.now(); } }'))
      .toEqual(expect.arrayContaining(['time seam read outside isTestMode()']));
  });
});
