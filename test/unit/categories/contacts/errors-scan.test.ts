// Source scan: the closed vocabulary of errors a CardDAV connector raises ITSELF (CONTACTS_CONNECTOR_ERRORS,
// src/categories/contacts/dto.ts; GATEWAY-CONTRACTS C§24) is exactly what the connectors' own code can construct.
//
// The connector code is the value-import closure of the two connector files (src/connectors/carddav/index.ts and
// src/connectors/icloud-contacts/index.ts). The kit (src/gateway/kit.ts) is in that closure but is not followed: the
// connector files import from it only BridgeError (the class) and the module-load helpers defineConnector and
// defineConnectorDecl, which run when the manifest is built, never inside a connector call (checked below). Errors raised
// BELOW the connector (the handles, the DAV transport, the egress) reach the category by identity and are not the
// vocabulary's business; they come in through the handles the connector receives, not through an import.
//
// Every `new BridgeError(` of every scanned file is found and evaluated for every value its code and detail can take: a
// literal, a helper's parameter evaluated at the helper's call sites (discovery's `bad(reason)`), or the field of
// resolveResourcePath for the kinds the connector code passes it. The table derived from them (per code: the detail keys,
// reasons and fields found) must equal CONTACTS_CONNECTOR_ERRORS, and each error found must pass ContactsConnectorErrorDto
// unchanged. Every `throw` must throw a construction, a call of a helper declared once in the same file whose only body is
// `new BridgeError(…)` (an arrow, or a function returning it), or an identifier whose binding nearest before the throw is
// a `const`/`let` initialised with `new BridgeError(` or the parameter of a catch clause whose block holds the throw (a
// caught error thrown on). A construction this scan cannot evaluate, a throw of anything else (a parameter, an import, a
// helper declared elsewhere or doing more), or a new module in the closure fails here, so a connector change that raises
// something new cannot silently become the bare internal error. The binding rule is textual (the nearest declaration of
// the name before the throw, not a scope analysis): a shadowing declaration in a sibling block could mislead it, which
// fails closed only when that declaration is not itself a construction or a catch clause around the throw.
import { describe, expect, it } from 'vitest';
import { CONTACTS_CONNECTOR_ERRORS, CONTACTS_ERROR_FIELDS, ContactsConnectorErrorDto } from '../../../../src/categories/contacts/dto';
import { matchingBracket, moduleRefsOf, SRC_FILES, stripSource, valueImportClosure } from '../../../security/scan-lib';

const ENTRIES = ['src/connectors/carddav/index.ts', 'src/connectors/icloud-contacts/index.ts'] as const;
const KIT = 'src/gateway/kit.ts';
/** The closure as built (a module added to it is reviewed here: is it connector code, and what does it raise?). */
const CLOSURE = [
  'src/connectors/carddav/index.ts', 'src/connectors/carddav/manifest.ts', 'src/connectors/icloud-contacts/index.ts',
  'src/connectors/icloud-contacts/manifest.ts', 'src/core/errors.ts', 'src/core/etag.ts', 'src/gateway/kit.ts',
  'src/protocols/dav/caldav.ts', 'src/protocols/dav/carddav.ts', 'src/protocols/dav/connector-io.ts', 'src/protocols/dav/href.ts', 'src/protocols/dav/multistatus.ts',
  'src/protocols/dav/xml.ts',
] as const;
const PACKAGES = ['fast-xml-parser', 'zod'] as const;
/** What the connector files may take from the kit: the error class and the two module-load helpers. */
const ADDRESSBOOK = "if (at.collectionPath === null) throw new BridgeError('not_found', { reason: 'addressbook_missing' });";
const KIT_IMPORTS = ['BridgeError', 'defineConnector', 'defineConnectorDecl'] as const;
/** The calendar protocol module the CardDAV connector takes three pure helpers from. */
const CALDAV_HELPERS_FILE = 'src/protocols/dav/caldav.ts';
const CALDAV_HELPERS = ['davText', 'etagFromHeader', 'ifMatchValue'] as const;

type Files = ReadonlyMap<string, string>;
interface Found { readonly file: string; readonly line: number; readonly code: string; readonly detail: Readonly<Record<string, string>> }
interface Scan { readonly closure: readonly string[]; readonly packages: readonly string[]; readonly found: readonly Found[]; readonly problems: readonly string[] }

// ---------------------------------------------------------------------------------------------------------------------
// Evaluating an expression

const unescape = (s: string): string => s.replace(/\\(.)/g, '$1');
const QUOTED = String.raw`'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`;
type Values = Readonly<Record<string, readonly string[]>>;

/** A string literal, or an identifier the file's context binds; null when this scan cannot evaluate it. */
function valuesOf(expr: string, ctx: Values): readonly string[] | null {
  const e = expr.trim();
  if (new RegExp(`^(?:${QUOTED})$`).test(e)) return [unescape(e.slice(1, -1))];
  return ctx[e] ?? null;
}

const lineAt = (text: string, at: number): number => text.slice(0, at).split('\n').length;

/** The spans of the top-level comma-separated parts between the bracket at `open` and its match (lexed code). */
function partSpans(code: string, open: number): [number, number][] {
  const close = matchingBracket(code, open);
  if (close < 0) return [];
  const out: [number, number][] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      out.push([start, i]);
      start = i + 1;
    }
  }
  if (code.slice(start, close).trim() !== '') out.push([start, close]);
  return out;
}

/** The literal first arguments of every call of `name` in a file (its definition excluded). */
function callArgs(src: string, name: string): string[] | null {
  const s = stripSource(src);
  const out: string[] = [];
  for (const m of s.code.matchAll(new RegExp(`(?<![\\w$.])${name}\\s*\\(`, 'g'))) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const parts = partSpans(s.code, open);
    if (parts.length !== 1) return null;
    const v = valuesOf(s.noComments.slice(parts[0]![0], parts[0]![1]), {});
    if (v === null) return null;
    out.push(...v);
  }
  return out;
}

/** The kinds the connector code passes resolveResourcePath (each a literal, else a problem), mapped to href.ts's fields. */
function resolveFields(files: Files, scanned: readonly string[], problems: string[]): string[] {
  const kindField = /const KIND_FIELD = \{ calendar: 'calendarId', event: 'eventId', contact: 'id' \} as const;/;
  if (!kindField.test(files.get('src/protocols/dav/href.ts') ?? '')) problems.push('href.ts: KIND_FIELD is not the known table');
  const field: Readonly<Record<string, string>> = { calendar: 'calendarId', event: 'eventId', contact: 'id' };
  const out = new Set<string>();
  for (const file of scanned) {
    // caldav.ts is in the closure only for the three pure helpers the connector imports from it (pinned by the premise test
    // below); its own resolveResourcePath(…, 'calendar') call lives in a calendar-only function the connector never calls.
    if (file === CALDAV_HELPERS_FILE) continue;
    const s = stripSource(files.get(file) ?? '');
    for (const m of s.code.matchAll(/(?<![\w$.])resolveResourcePath\s*\(/g)) {
      const at = m.index ?? 0;
      if (/function\s+$/.test(s.code.slice(Math.max(0, at - 12), at))) continue;
      const parts = partSpans(s.code, at + m[0].length - 1);
      const kind = parts.length === 3 ? valuesOf(s.noComments.slice(parts[2]![0], parts[2]![1]), {}) : null;
      if (kind === null || kind.length !== 1 || field[kind[0]!] === undefined) {
        problems.push(`${file}:${lineAt(s.code, at)}: resolveResourcePath with a kind this scan cannot read`);
        continue;
      }
      out.add(field[kind[0]!]!);
    }
  }
  return [...out].sort();
}

/** Every (code, detail) one construction can build, or why this scan cannot tell. */
function evaluate(lexed: string, raw: string, ctx: Values): { readonly errors: readonly { code: string; detail: Record<string, string> }[] } | { readonly problem: string } {
  const open = lexed.indexOf('(');
  const parts = partSpans(lexed, open).map(([a, b]) => ({ lexed: lexed.slice(a, b), raw: raw.slice(a, b) }));
  if (parts.length < 1 || parts.length > 2) return { problem: `${parts.length} arguments` };
  const codes = valuesOf(parts[0]!.raw, {});
  if (codes === null || codes.length !== 1) return { problem: 'a code this scan cannot evaluate' };
  if (parts.length === 1) return { errors: [{ code: codes[0]!, detail: {} }] };
  const obj = parts[1]!;
  const brace = obj.lexed.indexOf('{');
  if (brace < 0 || obj.lexed.slice(0, brace).trim() !== '') return { problem: 'a detail that is not an object literal' };
  let details: Record<string, string>[] = [{}];
  for (const [a, b] of partSpans(obj.lexed, brace)) {
    const entryLexed = obj.lexed.slice(a, b);
    const entryRaw = obj.raw.slice(a, b);
    if (entryLexed.trim().startsWith('...')) return { problem: 'a spread in the detail' };
    const colon = entryLexed.indexOf(':');
    const key = (colon < 0 ? entryRaw : entryRaw.slice(0, colon)).trim();
    const vals = valuesOf(colon < 0 ? key : entryRaw.slice(colon + 1), ctx);
    if (vals === null) return { problem: `cannot evaluate the detail's ${key}` };
    details = details.flatMap((d) => vals.map((v) => ({ ...d, [key]: v })));
  }
  return { errors: details.map((detail) => ({ code: codes[0]!, detail })) };
}

// ---------------------------------------------------------------------------------------------------------------------
// What a throw throws (over the lexed code: comments and literal contents blanked)

const escapeRe = (s: string): string => s.replace(/[$]/g, '\\$');

/** True when `name` is declared exactly once in the file, as `const name = (…) => new BridgeError(…)` (an optional return
 *  type) or as `function name(…) { return new BridgeError(…); }`, and nothing else: the construction itself is evaluated
 *  by the scan like any other. */
function helperReturnsConstruction(code: string, name: string): boolean {
  const n = escapeRe(name);
  const declarations = [...code.matchAll(new RegExp(`(?<![\\w$.])(?:const|let|var|function)\\s+${n}(?![\\w$])`, 'g'))];
  if (declarations.length !== 1) return false;
  const from = declarations[0]!.index ?? 0;
  const arrow = new RegExp(`^const\\s+${n}\\s*=\\s*\\(`).exec(code.slice(from));
  if (arrow !== null) {
    const close = matchingBracket(code, from + arrow[0].length - 1);
    if (close < 0) return false;
    const after = code.slice(close + 1);
    const head = /^\s*(?::\s*[A-Za-z_$][\w$]*\s*)?=>\s*new\s+BridgeError\s*\(/.exec(after);
    if (head === null) return false;
    const end = matchingBracket(code, close + 1 + head[0].length - 1);
    return end > 0 && /^\s*;/.test(code.slice(end + 1));
  }
  const fn = new RegExp(`^function\\s+${n}\\s*\\(`).exec(code.slice(from));
  if (fn === null) return false;
  const close = matchingBracket(code, from + fn[0].length - 1);
  if (close < 0) return false;
  const body = /^\s*(?::\s*[A-Za-z_$][\w$]*\s*)?\{\s*return\s+new\s+BridgeError\s*\(/.exec(code.slice(close + 1));
  if (body === null) return false;
  const end = matchingBracket(code, close + body[0].length);
  return end > 0 && /^\s*;?\s*\}/.test(code.slice(end + 1));
}

/** True when the binding of `name` nearest before `at` is a `const` or `let` initialised with `new BridgeError(`, or the
 *  parameter of a catch clause whose block holds `at` (the caught error thrown on). A parameter, an import or no binding
 *  at all is false. */
function boundToConstructionOrCaught(code: string, name: string, at: number): boolean {
  const n = escapeRe(name);
  const bindings = [...code.slice(0, at).matchAll(new RegExp(`(?<![\\w$.])(?:(?:const|let|var)\\s+${n}\\s*=|catch\\s*\\(\\s*${n}\\s*\\))`, 'g'))];
  const last = bindings.at(-1);
  if (last === undefined) return false;
  const from = last.index ?? 0;
  if (last[0].startsWith('catch')) {
    const brace = code.indexOf('{', from + last[0].length);
    const end = brace < 0 ? -1 : matchingBracket(code, brace);
    return /^\s*$/.test(code.slice(from + last[0].length, brace)) && brace < at && at < end;
  }
  return /^\s*new\s+BridgeError\s*\(/.test(code.slice(from + last[0].length));
}

// ---------------------------------------------------------------------------------------------------------------------
// The scan

function scan(files: Files): Scan {
  const problems: string[] = [];
  const modules = new Set<string>();
  const packages = new Set<string>();
  for (const entry of ENTRIES) {
    const c = valueImportClosure(files, entry, (f) => f !== KIT);
    for (const m of c.modules.keys()) modules.add(m);
    for (const p of c.packages.keys()) packages.add(p);
    for (const [spec, from] of c.unresolved) problems.push(`${from}: an import this scan cannot follow (${spec})`);
  }
  const scanned = [...modules].filter((f) => f !== KIT).sort();
  // Each file's bindings: discovery's `bad(reason)` takes its call sites' reasons; resolveResourcePath's `field` the kinds
  // the connector code passes it.
  const badReasons = callArgs(files.get('src/protocols/dav/connector-io.ts') ?? '', 'bad');
  if (badReasons === null) problems.push('connector-io.ts: a call of bad() this scan cannot evaluate');
  const contexts: Readonly<Record<string, Values>> = {
    'src/protocols/dav/connector-io.ts': { reason: badReasons ?? [] },
    'src/protocols/dav/href.ts': { field: resolveFields(files, scanned, problems) },
  };
  const found: Found[] = [];
  for (const file of scanned) {
    const src = files.get(file) ?? '';
    const s = stripSource(src);
    for (const m of s.code.matchAll(/(?<![\w$.])new\s+BridgeError\s*\(/g)) {
      const at = m.index ?? 0;
      const close = matchingBracket(s.code, at + m[0].length - 1);
      const r = evaluate(s.code.slice(at, close + 1), s.noComments.slice(at, close + 1), contexts[file] ?? {});
      const line = lineAt(s.code, at);
      if ('problem' in r) problems.push(`${file}:${line}: ${r.problem}: ${s.noComments.slice(at, close + 1).replace(/\s+/g, ' ')}`);
      else for (const e of r.errors) found.push({ file, line, code: e.code, detail: e.detail });
    }
    // What is thrown: a construction, a call of a helper of this file that only returns a construction, or an identifier
    // bound to a construction or to the caught error of a catch block the throw is in.
    for (const m of s.code.matchAll(/(?<![\w$.])throw\s+/g)) {
      const at = (m.index ?? 0) + m[0].length;
      const rest = s.code.slice(at, at + 40);
      if (/^new\s+BridgeError\s*\(/.test(rest)) continue;
      const call = /^([A-Za-z_$][\w$]*)\s*\(/.exec(rest);
      if (call !== null && helperReturnsConstruction(s.code, call[1]!)) continue;
      const name = /^([A-Za-z_$][\w$]*)\s*;/.exec(rest);
      if (name !== null && boundToConstructionOrCaught(s.code, name[1]!, at)) continue;
      problems.push(`${file}:${lineAt(s.code, m.index ?? 0)}: a throw this scan does not know: throw ${rest.split('\n')[0]}`);
    }
  }
  return { closure: [...modules].sort(), packages: [...packages].sort(), found, problems };
}

/** The table the constructions found make: per code, the detail keys, reasons and fields seen. */
function derivedTable(found: readonly Found[]): Record<string, { keys: string[]; reasons: string[]; fields: string[] }> {
  const out: Record<string, { keys: Set<string>; reasons: Set<string>; fields: Set<string> }> = {};
  for (const f of found) {
    const row = (out[f.code] ??= { keys: new Set(), reasons: new Set(), fields: new Set() });
    for (const [k, v] of Object.entries(f.detail)) {
      row.keys.add(k);
      if (k === 'reason') row.reasons.add(v);
      if (k === 'field') row.fields.add(v);
    }
  }
  return Object.fromEntries(Object.entries(out).map(([code, r]) => [code, { keys: [...r.keys].sort(), reasons: [...r.reasons].sort(), fields: [...r.fields].sort() }]));
}

const tableAsSorted = (): Record<string, { keys: string[]; reasons: string[]; fields: string[] }> => Object.fromEntries(Object.entries(CONTACTS_CONNECTOR_ERRORS)
  .map(([code, row]) => [code, { keys: [...row!.keys].sort(), reasons: [...row!.reasons].sort(), fields: [...row!.fields].sort() }]));

// ---------------------------------------------------------------------------------------------------------------------

describe('the CardDAV connectors raise exactly the errors of CONTACTS_CONNECTOR_ERRORS', () => {
  const real = scan(SRC_FILES);

  it('the closure is the known one, and every construction and throw in it is evaluable', () => {
    expect(real.problems).toEqual([]);
    expect(real.closure).toEqual([...CLOSURE]);
    expect(real.packages).toEqual([...PACKAGES]);
  });

  it('the table is exactly what the constructions make', () => {
    expect(derivedTable(real.found)).toEqual(tableAsSorted());
  });

  it('each error found passes the connector error schema unchanged (what the checked connector rebuilds it from)', () => {
    for (const f of real.found) {
      const r = ContactsConnectorErrorDto.safeParse({ code: f.code, detail: { ...f.detail } });
      expect(r.success, `${f.file}:${f.line} ${f.code} ${JSON.stringify(f.detail)}`).toBe(true);
      if (r.success) expect(r.data).toEqual({ code: f.code, detail: f.detail });
    }
  });

  it('is not vacuous: the known constructions are among those found, in their files', () => {
    expect(real.found.length).toBeGreaterThanOrEqual(20);
    const has = (file: string, code: string, detail: Record<string, string>): boolean =>
      real.found.some((f) => f.file === file && f.code === code && JSON.stringify(f.detail) === JSON.stringify(detail));
    expect(has('src/connectors/carddav/index.ts', 'not_found', { reason: 'addressbook_missing' })).toBe(true);
    expect(has('src/connectors/carddav/index.ts', 'invalid_input', { field: 'id' })).toBe(true);
    expect(has('src/connectors/carddav/index.ts', 'internal', {})).toBe(true);
    expect(has('src/protocols/dav/href.ts', 'invalid_input', { field: 'id' })).toBe(true);
    expect(has('src/protocols/dav/href.ts', 'upstream_unavailable', { reason: 'href_foreign' })).toBe(true);
    expect(has('src/protocols/dav/multistatus.ts', 'upstream_unavailable', { reason: 'xml_unexpected' })).toBe(true);
    expect(has('src/protocols/dav/xml.ts', 'upstream_unavailable', { reason: 'xml_rejected' })).toBe(true);
    expect(has('src/protocols/dav/connector-io.ts', 'upstream_unavailable', { reason: 'principal_missing' })).toBe(true);
    expect(has('src/protocols/dav/connector-io.ts', 'not_found', { reason: 'addressbook_missing' })).toBe(true);
    // resolveResourcePath's only field is the contact's: the connector code passes only that kind.
    expect(real.found.filter((f) => f.detail.field !== undefined).every((f) => f.detail.field === 'id')).toBe(true);
    expect([...CONTACTS_ERROR_FIELDS]).toEqual(['id']);
  });

  it('the premise holds: the connector files take from the kit only the error class and the module-load helpers, used at module scope', () => {
    const connectorFiles = CLOSURE.filter((f) => f.startsWith('src/connectors/'));
    for (const file of connectorFiles) {
      const src = SRC_FILES.get(file)!;
      const s = stripSource(src);
      for (const ref of moduleRefsOf(s)) {
        if (ref.spec === null || !/gateway\/kit$/.test(ref.spec)) continue;
        expect(ref.typeOnly).toBe(false);
      }
      const named = /import\s*\{([^}]*)\}\s*from\s*'\.\.\/\.\.\/gateway\/kit';/.exec(s.noComments);
      if (named === null) continue;
      const names = named[1]!.split(',').map((x) => x.trim()).filter((x) => x !== '');
      for (const n of names) expect(KIT_IMPORTS, `${file} imports ${n} from the kit`).toContain(n);
      // the helpers are called only in a top-level `export const … = define…(` statement
      for (const m of s.code.matchAll(/(?<![\w$.])(defineConnector|defineConnectorDecl)\s*\(/g)) {
        const lineStart = s.code.lastIndexOf('\n', m.index ?? 0) + 1;
        expect(s.code.slice(lineStart, (m.index ?? 0)), `${file}: ${m[1]} outside a top-level declaration`).toMatch(/^export const [A-Za-z_$][\w$]* = (?:[\w$]+\s*\(\s*)?$/);
      }
    }
  });
});

describe('the calendar protocol module is in the closure for three pure helpers only', () => {
  it('the CardDAV connector takes exactly davText, etagFromHeader and ifMatchValue from it, and nothing else imports it', () => {
    const s = stripSource(SRC_FILES.get('src/connectors/carddav/index.ts')!);
    const named = /import\s*\{([^}]*)\}\s*from\s*'\.\.\/\.\.\/protocols\/dav\/caldav';/.exec(s.noComments);
    expect(named).not.toBeNull();
    expect(named![1]!.split(',').map((x) => x.trim()).filter((x) => x !== '').sort()).toEqual([...CALDAV_HELPERS]);
    const importers = [...SRC_FILES.keys()].filter((f) => !f.startsWith('src/connectors/caldav/') && !f.startsWith('src/categories/calendar/') && f !== CALDAV_HELPERS_FILE
      && moduleRefsOf(stripSource(SRC_FILES.get(f)!)).some((r) => r.spec !== null && /protocols\/dav\/caldav$|\.\/caldav$/.test(r.spec)));
    expect(importers.sort()).toEqual(['src/connectors/carddav/index.ts']);
  });
});

describe('the scan catches what it is for (scratch copies of the real files)', () => {
  const withEdit = (file: string, find: string, replace: string): Map<string, string> => {
    const src = SRC_FILES.get(file)!;
    expect(src).toContain(find);
    return new Map([...SRC_FILES, [file, src.replace(find, replace)]]);
  };

  it('a new reason raised by the connector is outside the table', () => {
    const files = withEdit('src/connectors/carddav/index.ts', ADDRESSBOOK,
      "if (at.collectionPath === null) throw new BridgeError('not_found', { reason: 'book_gone' });");
    const s = scan(files);
    expect(s.problems).toEqual([]);
    expect(derivedTable(s.found)).not.toEqual(tableAsSorted());
    expect(derivedTable(s.found).not_found!.reasons).toContain('book_gone');
  });

  it('a new reason passed to discovery\'s helper is found at its call site', () => {
    const files = withEdit('src/protocols/dav/connector-io.ts', "if (homeHref === null) throw bad('home_missing');", "if (homeHref === null) throw bad('home_gone');");
    expect(derivedTable(scan(files).found).upstream_unavailable!.reasons).toContain('home_gone');
  });

  it('a construction it cannot evaluate, a throw of another value and a new import are reported', () => {
    const opaque = withEdit('src/connectors/carddav/index.ts', ADDRESSBOOK,
      "if (at.collectionPath === null) throw new BridgeError('not_found', { reason: book });");
    expect(scan(opaque).problems).toEqual([expect.stringMatching(/cannot evaluate the detail's reason/)]);
    const thrown = withEdit('src/connectors/carddav/index.ts', ADDRESSBOOK, "if (at.collectionPath === null) throw { code: 'not_found' };");
    expect(scan(thrown).problems).toEqual([expect.stringMatching(/a throw this scan does not know/)]);
    const imported = withEdit('src/connectors/carddav/index.ts', "import { carddav } from './manifest';", "import { carddav } from './manifest';\nimport { LIMITS } from '../../core/limits';");
    expect(scan(imported).closure).toContain('src/core/limits.ts');
  });

  it('a thrown identifier is followed to its binding, and a thrown helper call to the helper', () => {
    const NOT_FOUND = ADDRESSBOOK;
    const viaOther = withEdit('src/connectors/carddav/index.ts', NOT_FOUND, "if (at.collectionPath === null) { const err = new RangeError('x'); throw err; }");
    expect(scan(viaOther).problems).toEqual([expect.stringMatching(/a throw this scan does not know: throw err;/)]);
    const viaConstruction = withEdit('src/connectors/carddav/index.ts', NOT_FOUND, "if (at.collectionPath === null) { const err = new BridgeError('not_found'); throw err; }");
    expect(scan(viaConstruction).problems).toEqual([]);
    const shadowedCaught = withEdit('src/protocols/dav/connector-io.ts', 'throw e;', "{ const e = new RangeError('x'); throw e; }");
    expect(scan(shadowedCaught).problems).toEqual([expect.stringMatching(/a throw this scan does not know: throw e;/)]);
    const helper = "const internal = (): BridgeError => new BridgeError('internal');";
    const otherHelper = withEdit('src/connectors/carddav/index.ts', helper, "const internal = (): Error => new RangeError('internal');");
    const problems = scan(otherHelper).problems;
    expect(problems.length).toBeGreaterThanOrEqual(5);
    for (const p of problems) expect(p).toMatch(/^src\/connectors\/carddav\/index\.ts:\d+: a throw this scan does not know: throw internal\(\)/);
    const doingMore = withEdit('src/connectors/carddav/index.ts', helper, "const internal = (): BridgeError => new BridgeError('internal') && new BridgeError('not_found', { reason: 'x' });");
    expect(scan(doingMore).problems.length).toBeGreaterThanOrEqual(5);
    const asFunction = withEdit('src/connectors/carddav/index.ts', helper, "function internal(): BridgeError { return new BridgeError('internal'); }");
    expect(scan(asFunction).problems).toEqual([]);
  });

  it('a kind of path the scan cannot read is reported', () => {
    const files = withEdit('src/connectors/carddav/index.ts', "resolveResourcePath(at, card, 'contact');\n    ok(await h.http({ route: 'card-get'",
      "resolveResourcePath(at, card, kindOf(card));\n    ok(await h.http({ route: 'card-get'");
    expect(scan(files).problems).toEqual([expect.stringMatching(/resolveResourcePath with a kind this scan cannot read/)]);
  });
});
