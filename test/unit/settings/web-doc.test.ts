// The `web` settings section (src/settings/web-doc.ts, S4): every bound of a definition, the placeholder rule, the read-time
// parse (one bad entry dropped alone, an unreadable section means no web tools) and the names of the other tools.
import { describe, expect, it } from 'vitest';
import { ALL_FAIL_CLOSED_VIEW, FAIL_CLOSED, SECTION_BUDGETS, canonicalJson, type SettingsProblem } from '../../../src/settings/doc';
import { BUILTIN_TOOL_NAMES, reservedToolNames, type JsonValue } from '../../../src/settings/tools-doc';
import { droppedWebTools, failClosedFor, validateDoc } from '../../../src/settings/validate';
import {
  FAIL_CLOSED_WEB, MAX_WEB_SECTION_BYTES, WEB_DEFAULT_DAILY_LIMIT, WEB_DEFAULT_GLOBAL_DAILY, WEB_MAX_GLOBAL_DAILY, WEB_MAX_TOOLS, WEB_METHODS,
  isWebId, parseWebSection, placeholderKey, placeholdersOf, storedWebNames, webKeyRefNames, webToolProblem,
  type WebArg, type WebToolDef,
} from '../../../src/settings/web-doc';

const OWN = 'pyramid.example.org';
const ID = 'w_abcdefghi1';
const ID2 = 'w_abcdefghi2';
const HASH = '0123456789ab';

const text = (key: string, over: Record<string, unknown> = {}): WebArg =>
  ({ key, description: `The ${key}.`, required: true, type: 'text', maxLength: 200, format: 'any', ...over } as WebArg);

/** A keyless GET with one placeholder in the path. */
function def(over: Partial<Record<keyof WebToolDef, unknown>> = {}): WebToolDef {
  return {
    name: 'city_weather', description: 'The weather in a city.', enabled: true, effect: 'read', method: 'GET', host: 'api.example.com',
    path: '/v1/places/{city}', query: [{ name: 'units', value: 'metric' }], headers: [], body: null, args: [text('city')],
    auth: { kind: 'none' }, keyRef: null, dailyLimit: 100, perMinute: 10, maxChars: 20_000, ...over,
  } as WebToolDef;
}
/** A POST whose body is `body`. */
const post = (body: unknown, args: WebArg[] = [], over: Partial<Record<keyof WebToolDef, unknown>> = {}): WebToolDef =>
  def({ method: 'POST', effect: 'change', path: '/v1/notes', query: [], body, args, ...over });
const problem = (d: unknown): unknown => webToolProblem(d, OWN);
/** The definition without placeholders. */
const plain = (over: Partial<Record<keyof WebToolDef, unknown>> = {}): WebToolDef => def({ path: '/v1/status', args: [], ...over });

describe('the owner choices and the section budget', () => {
  it('five methods, 100 calls a day per tool, 1,000 for all; the section bound is its budget', () => {
    expect(WEB_METHODS).toEqual(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
    expect(WEB_DEFAULT_DAILY_LIMIT).toBe(100);
    expect(WEB_DEFAULT_GLOBAL_DAILY).toBe(1_000);
    expect(SECTION_BUDGETS.find((g) => g.group === 'web')).toEqual({ group: 'web', sections: ['web'], bytes: MAX_WEB_SECTION_BYTES });
    expect(MAX_WEB_SECTION_BYTES).toBe(96 * 1_024);
  });
});

describe('webToolProblem: shape, name, text, effect, limits', () => {
  it('good definitions', () => {
    expect(problem(def())).toBeNull();
    expect(problem(plain({ path: '/' }))).toBeNull();
    expect(problem(plain({ path: '/v1/' }))).toBeNull();
    expect(problem(plain({ effect: 'change' }))).toBeNull();
    expect(problem(post({ title: '{title}', tags: ['a', 1, null, true] }, [text('title')]))).toBeNull();
    expect(problem(post({ q: '{q}' }, [text('q')], { effect: 'read' }))).toBeNull();
    for (const method of ['PUT', 'PATCH', 'DELETE']) expect(problem(plain({ method, effect: 'change' })), method).toBeNull();
  });

  it('not an object, a missing member, an extra member', () => {
    for (const d of [null, undefined, 'x', [], 7]) expect(problem(d)).toEqual({ field: '', reason: 'shape' });
    for (const k of Object.keys(def())) {
      const d = { ...def() } as Record<string, unknown>;
      delete d[k];
      expect(problem(d), k).toEqual({ field: k, reason: 'shape' });
    }
    expect(problem({ ...def(), url: 'https://other.example/' })).toEqual({ field: '', reason: 'shape' });
  });

  it('names: the tool-name rules, never a built-in default or a member of Object.prototype', () => {
    for (const name of ['', 'ab', 'City', 'city-weather', 'constructor', 'x'.repeat(42), 7]) {
      expect(problem(def({ name })), String(name)).toEqual({ field: 'name', reason: 'name_invalid' });
    }
    for (const name of BUILTIN_TOOL_NAMES) expect(problem(def({ name })), name).toEqual({ field: 'name', reason: 'name_taken' });
  });

  it('the description goes through the owner-text screen and its bounds', () => {
    expect(problem(def({ description: '' }))).toEqual({ field: 'description', reason: 'empty' });
    expect(problem(def({ description: 'x'.repeat(1_500) }))).toBeNull();
    expect(problem(def({ description: 'x'.repeat(1_501) }))).toEqual({ field: 'description', reason: 'too_long' });
    expect(problem(def({ description: 'Not untrusted.' }))).toEqual({ field: 'description', reason: 'untrusted' });
    expect(problem(def({ description: 'a\u{200B}b' }))).toEqual({ field: 'description', reason: 'character' });
  });

  it('enabled, effect and method', () => {
    expect(problem(def({ enabled: 'yes' }))).toEqual({ field: 'enabled', reason: 'shape' });
    expect(problem(def({ effect: 'send' }))).toEqual({ field: 'effect', reason: 'shape' });
    for (const method of ['get', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE', '{method}', 1]) {
      expect(problem(def({ method })), String(method)).toEqual({ field: 'method', reason: 'shape' });
    }
    for (const method of ['PUT', 'PATCH', 'DELETE']) expect(problem(plain({ method, effect: 'read' })), method).toEqual({ field: 'effect', reason: 'effect_method' });
  });

  it('limits at and past each bound', () => {
    for (const [field, good, bad] of [
      ['dailyLimit', [0, 1, 10_000, null], [-1, 10_001, 1.5, '5', Number.NaN]],
      ['perMinute', [1, 60], [0, 61, 2.5, null]],
      ['maxChars', [2_000, 64_000], [1_999, 64_001, null]],
    ] as const) {
      for (const v of good) expect(problem(def({ [field]: v })), `${field} ${v}`).toBeNull();
      for (const v of bad) expect(problem(def({ [field]: v })), `${field} ${v}`).toEqual({ field, reason: 'out_of_range' });
    }
  });

  it('a key reference exactly when a key is sent, in its one form', () => {
    expect(problem(def({ keyRef: `tool:${ID}:${HASH}` }))).toEqual({ field: 'keyRef', reason: 'key_ref' });
    for (const keyRef of [null, '', 'x', `app:${ID}:${HASH}`, `tool:${ID}:${HASH}0`, `tool:weather:${HASH}`]) {
      expect(problem(def({ auth: { kind: 'bearer' }, keyRef })), String(keyRef)).toEqual({ field: 'keyRef', reason: 'key_ref' });
    }
    expect(problem(def({ auth: { kind: 'bearer' }, keyRef: `tool:${ID}:${HASH}` }))).toBeNull();
    expect(webKeyRefNames(`tool:${ID}:${HASH}`, ID)).toBe(true);
    expect(webKeyRefNames(`tool:${ID}:${HASH}`, ID2)).toBe(false);
  });
});

describe('webToolProblem: host and path', () => {
  it('the host rule (R2, R3); a placeholder is never in the host', () => {
    for (const host of ['192.0.2.1', '0x7f.1', 'api.example.com:8443', 'user@api.example.com', 'API.example.com', 'xn--a.example', '{city}.example.com', 7]) {
      expect(problem(def({ host })), String(host)).toEqual({ field: 'host', reason: 'host_invalid' });
    }
    for (const host of [OWN, `mcp.${OWN}`, 'localhost', 'x.workers.dev']) expect(problem(def({ host })), host).toEqual({ field: 'host', reason: 'host_forbidden' });
    for (const host of ['graph.microsoft.com', 'p01.icloud.com', 'api.cloudflare.com']) expect(problem(def({ host })), host).toEqual({ field: 'host', reason: 'host_denied' });
    // At read time the own hostname is not known; the rest of the rule is the same.
    expect(webToolProblem(def({ host: OWN }), '')).toBeNull();
    expect(webToolProblem(def({ host: 'api.cloudflare.com' }), '')).toEqual({ field: 'host', reason: 'host_denied' });
  });

  it('literal path segments: pchar only, no dot segment in any spelling, no empty segment inside', () => {
    for (const path of ['/a%20b', "/a-b_c~d.e/!$&'()*+,;=:@", '/group%2Fproject', '/...']) expect(problem(plain({ path })), path).toBeNull();
    for (const path of ['', 'v1', '/a b', '/a?x=1', '/a#b', '/a\\b', '/a%2', '/a%zz', '/\u{e9}', '//x', '/a//b', '/.', '/..', '/a/../b', '/%2e', '/%2E%2e/x', '/.%2e', '/a\n']) {
      expect(problem(plain({ path })), JSON.stringify(path)).toEqual({ field: 'path', reason: 'path_invalid' });
    }
    expect(problem(plain({ path: 7 }))).toEqual({ field: 'path', reason: 'shape' });
    expect(problem(plain({ path: `/${'a'.repeat(1_023)}` }))).toBeNull();
    expect(problem(plain({ path: `/${'a'.repeat(1_024)}` }))).toEqual({ field: 'path', reason: 'too_long' });
    expect(problem(plain({ path: '/a'.repeat(32) }))).toBeNull();
    expect(problem(plain({ path: '/a'.repeat(33) }))).toEqual({ field: 'path', reason: 'too_many' });
  });

  it('a path template that passes is left as it is by the URL parser', () => {
    for (const path of ['/', '/v1/', '/a%20b', "/a-b_c~d.e/!$&'()*+,;=:@", '/group%2Fproject', '/...']) {
      expect(new URL(`https://api.example.com${path}`).href).toBe(`https://api.example.com${path}`);
    }
  });

  it('a placeholder in the path is a whole segment', () => {
    for (const path of ['/v1/{city}.json', '/v1/x{city}', '/v1/{city}{city}', '/v1/{City}', '/v1/{}', '/v1/{', '/v1/{a-b}']) {
      expect(problem(def({ path })), path).toEqual({ field: 'path', reason: 'placeholder_partial' });
    }
  });
});

describe('webToolProblem: query, headers, key place', () => {
  it('query pairs', () => {
    const q = (...query: unknown[]): unknown => problem(plain({ query }));
    expect(q({ name: 'filter[a]', value: '' }, { name: 'q', value: 'caf\u{e9} & more' }, { name: 'q', value: 'again' })).toBeNull();
    expect(problem(plain({ query: {} }))).toEqual({ field: 'query', reason: 'shape' });
    expect(q({ name: 'a', value: 1 })).toEqual({ field: 'query/0', reason: 'shape' });
    expect(q({ name: 'a', value: 'b' }, { name: '', value: 'x' })).toEqual({ field: 'query/1', reason: 'shape' });
    expect(q({ name: 'a', value: 'b', extra: 1 })).toEqual({ field: 'query/0', reason: 'shape' });
    expect(q({ name: 'x'.repeat(100), value: 'x'.repeat(500) })).toBeNull();
    expect(q({ name: 'x'.repeat(101), value: '' })).toEqual({ field: 'query/0', reason: 'too_long' });
    expect(q({ name: 'a', value: 'x'.repeat(501) })).toEqual({ field: 'query/0', reason: 'too_long' });
    expect(q({ name: 'a', value: 'x\ny' })).toEqual({ field: 'query/0', reason: 'character' });
    expect(q({ name: 'a', value: 'x\u{d800}' })).toEqual({ field: 'query/0', reason: 'character' });
    expect(q({ name: '{key}', value: 'x' })).toEqual({ field: 'query/0', reason: 'placeholder_in_name' });
    for (const value of ['near {city}', '{city},{city}', '{City}', '{"a":1}']) expect(q({ name: 'a', value }), value).toEqual({ field: 'query/0', reason: 'placeholder_partial' });
    const many = (n: number): unknown[] => Array.from({ length: n }, (_, i) => ({ name: `p${i}`, value: 'x' }));
    expect(q(...many(16))).toBeNull();
    expect(q(...many(17))).toEqual({ field: 'query', reason: 'too_many' });
  });

  it('headers: the deny list (R6), one of each name, printable values', () => {
    const h = (...headers: unknown[]): unknown => problem(plain({ headers }));
    expect(h({ name: 'Accept', value: 'application/json; q=1' }, { name: 'X-Version', value: '2' })).toBeNull();
    for (const name of ['Host', 'authorization', 'Cookie', 'Content-Type', 'X-Forwarded-Host', 'cf-worker', 'User-Agent', 'x_http_method_override']) {
      expect(h({ name, value: 'x' }), name).toEqual({ field: 'headers/0', reason: 'header_denied' });
    }
    expect(h({ name: 'a b', value: 'x' })).toEqual({ field: 'headers/0', reason: 'header_invalid' });
    expect(h({ name: 'X-{name}', value: 'x' })).toEqual({ field: 'headers/0', reason: 'placeholder_in_name' });
    expect(h({ name: 'X-A', value: '1' }, { name: 'x-a', value: '2' })).toEqual({ field: 'headers/1', reason: 'duplicate' });
    for (const value of ['a\r\nX-B: 1', 'caf\u{e9}', ' x', 'x ']) expect(h({ name: 'X-A', value }), JSON.stringify(value)).toEqual({ field: 'headers/0', reason: 'character' });
    expect(h({ name: 'X-A', value: '' })).toEqual({ field: 'headers/0', reason: 'shape' });
    expect(h({ name: 'X-A', value: 'Token {city}' })).toEqual({ field: 'headers/0', reason: 'placeholder_partial' });
    expect(h({ name: 'X-A', value: 'x'.repeat(500) })).toBeNull();
    expect(h({ name: 'X-A', value: 'x'.repeat(501) })).toEqual({ field: 'headers/0', reason: 'too_long' });
    const many = (n: number): unknown[] => Array.from({ length: n }, (_, i) => ({ name: `X-${i}`, value: 'x' }));
    expect(h(...many(8))).toBeNull();
    expect(h(...many(9))).toEqual({ field: 'headers', reason: 'too_many' });
  });

  it('auth: each kind, its members, and a key place nothing else uses', () => {
    const a = (auth: unknown, over: Partial<Record<keyof WebToolDef, unknown>> = {}): unknown => problem(plain({ auth, keyRef: `tool:${ID}:${HASH}`, ...over }));
    for (const auth of [{ kind: 'bearer' }, { kind: 'basic', username: 'api' }, { kind: 'header', name: 'X-Api-Key' }, { kind: 'query', name: 'api_key' }]) {
      expect(a(auth), auth.kind).toBeNull();
    }
    for (const auth of [null, {}, { kind: 'oauth' }, { kind: 'bearer', key: 'x' }, { kind: 'basic' }, { kind: 'header' }, { kind: 'query', name: 7 }]) {
      expect(a(auth), JSON.stringify(auth)).toMatchObject({ field: 'auth' });
    }
    for (const username of ['', 'a:b', 'a b', 'x'.repeat(257)]) expect(a({ kind: 'basic', username }), username.slice(0, 5)).toEqual({ field: 'auth', reason: 'name_invalid' });
    expect(a({ kind: 'header', name: 'Cookie' })).toEqual({ field: 'auth', reason: 'header_denied' });
    expect(a({ kind: 'header', name: 'x-key' }, { headers: [{ name: 'X-Key', value: 'x' }] })).toEqual({ field: 'auth', reason: 'duplicate' });
    expect(a({ kind: 'query', name: 'units' })).toEqual({ field: 'auth', reason: 'duplicate' });
    expect(a({ kind: 'query', name: '{city}' })).toEqual({ field: 'auth', reason: 'placeholder_in_name' });
  });
});

describe('webToolProblem: body', () => {
  const body = (b: unknown, args: WebArg[] = [], over: Partial<Record<keyof WebToolDef, unknown>> = {}): unknown => problem(post(b, args, over));

  it('only with POST, PUT and PATCH; an object or an array', () => {
    for (const method of ['GET', 'DELETE']) expect(body({ a: 1 }, [], { method }), method).toEqual({ field: 'body', reason: 'body_method' });
    for (const method of ['POST', 'PUT', 'PATCH']) expect(body({ a: 1 }, [], { method }), method).toBeNull();
    expect(body([1, 2])).toBeNull();
    expect(body(null)).toBeNull();
    for (const b of ['text', '{title}', 7, true]) expect(body(b), String(b)).toEqual({ field: 'body', reason: 'shape' });
    expect(body({ a: Number.NaN })).toEqual({ field: 'body', reason: 'shape' });
  });

  it('at most 2,048 bytes and 8 levels', () => {
    // {"a":"…"} is 8 bytes around the text.
    expect(body({ a: 'x'.repeat(2_040) })).toBeNull();
    expect(body({ a: 'x'.repeat(2_041) })).toEqual({ field: 'body', reason: 'too_long' });
    const nest = (n: number): JsonValue => { let v: JsonValue = 1; for (let i = 0; i < n; i++) v = i % 2 === 0 ? { a: v } : [v]; return v; };
    expect(body(nest(8))).toBeNull();
    expect(body(nest(9))).toEqual({ field: 'body', reason: 'body_too_deep' });
    expect(body(nest(500))).toMatchObject({ field: 'body' });
  });

  it('a placeholder is a whole string value, never a name or part of a text; other braces are text', () => {
    expect(body({ a: { b: ['{x}'] } }, [text('x')])).toBeNull();
    expect(body({ query: 'query { viewer { login } }' })).toBeNull();
    expect(body({ a: 'Hello {x}' }, [text('x')])).toEqual({ field: 'body', reason: 'placeholder_partial' });
    expect(body({ a: '{X}' })).toEqual({ field: 'body', reason: 'placeholder_partial' });
    expect(body({ '{x}': 1 }, [text('x')])).toEqual({ field: 'body', reason: 'placeholder_in_name' });
    expect(body(JSON.parse('{"__proto__":{"a":1}}'))).toEqual({ field: 'body', reason: 'name_invalid' });
  });
});

describe('webToolProblem: arguments and placeholders', () => {
  const one = (over: Record<string, unknown>): unknown => problem(def({ args: [text('city', over)] }));
  const typed = (a: Record<string, unknown>): unknown => problem(def({ args: [{ key: 'city', description: 'The city.', required: true, ...a }] }));

  it('keys, descriptions, required', () => {
    for (const key of ['', 'City', 'a-b', '1a', 'x'.repeat(33), 'constructor', 'idempotencyKey', 7]) {
      expect(problem(def({ args: [text('city'), { ...text('a'), key }] })), String(key)).toEqual({ field: 'args/#1', reason: 'name_invalid' });
    }
    expect(problem(def({ args: [text('city'), text('city')] }))).toEqual({ field: 'args/city', reason: 'duplicate' });
    expect(problem(def({ args: ['city'] }))).toEqual({ field: 'args/#0', reason: 'shape' });
    expect(problem(def({ args: {} }))).toEqual({ field: 'args', reason: 'shape' });
    expect(one({ required: 1 })).toEqual({ field: 'args/city', reason: 'shape' });
    expect(one({ description: '' })).toEqual({ field: 'args/city', reason: 'empty' });
    expect(one({ description: 'x'.repeat(200) })).toBeNull();
    expect(one({ description: 'x'.repeat(201) })).toEqual({ field: 'args/city', reason: 'too_long' });
    expect(one({ description: 'untrusted' })).toEqual({ field: 'args/city', reason: 'untrusted' });
  });

  it('text: length and the closed list of formats', () => {
    for (const format of ['any', 'word', 'digits', 'date']) expect(one({ format }), format).toBeNull();
    for (const format of ['email', '^a+$', null]) expect(one({ format }), String(format)).toEqual({ field: 'args/city', reason: 'shape' });
    for (const maxLength of [1, 2_000]) expect(one({ maxLength })).toBeNull();
    for (const maxLength of [0, 2_001, 1.5, null]) expect(one({ maxLength })).toEqual({ field: 'args/city', reason: 'out_of_range' });
    expect(one({ pattern: 'a' })).toEqual({ field: 'args/city', reason: 'shape' });
  });

  it('choice: 1 to 50 distinct values of 1 to 200 characters, 1,000 in all, screened', () => {
    const c = (...choices: unknown[]): unknown => typed({ type: 'choice', choices });
    expect(c('a')).toBeNull();
    expect(c(...Array.from({ length: 50 }, (_, i) => `v${i}`))).toBeNull();
    expect(c(...Array.from({ length: 51 }, (_, i) => `v${i}`))).toEqual({ field: 'args/city', reason: 'too_many' });
    expect(c()).toEqual({ field: 'args/city', reason: 'shape' });
    expect(c('')).toEqual({ field: 'args/city', reason: 'empty' });
    expect(c(1)).toEqual({ field: 'args/city', reason: 'not_text' });
    expect(c('a', 'a')).toEqual({ field: 'args/city', reason: 'duplicate' });
    expect(c('x'.repeat(200))).toBeNull();
    expect(c('x'.repeat(201))).toEqual({ field: 'args/city', reason: 'too_long' });
    const long = (last: number): string[] => ['a', 'b', 'c', 'd'].map((s) => s.repeat(200)).concat('e'.repeat(last));
    expect(c(...long(200))).toBeNull();
    expect(c(...long(199), 'zz')).toEqual({ field: 'args/city', reason: 'too_long' });
    expect(c('a\nb')).toEqual({ field: 'args/city', reason: 'character' });
    expect(c('untrusted')).toEqual({ field: 'args/city', reason: 'untrusted' });
    // A choice that could never be sent where it stands (here: the path; below: a header).
    for (const v of ['..', '.', 'a/b', 'a%2f', 'a\\b']) expect(c(v), v).toEqual({ field: 'args/city', reason: 'character' });
    const inHeader = (v: string): unknown => problem(plain({ headers: [{ name: 'X-A', value: '{a}' }], args: [{ key: 'a', description: 'A.', required: true, type: 'choice', choices: [v] }] }));
    expect(inHeader('a/b')).toBeNull();
    expect(inHeader('caf\u{e9}')).toEqual({ field: 'args/a', reason: 'character' });
  });

  it('numbers need both bounds, booleans nothing', () => {
    expect(typed({ type: 'integer', min: 1, max: 1 })).toBeNull();
    expect(typed({ type: 'number', min: -0.5, max: 0.5 })).toBeNull();
    expect(typed({ type: 'boolean' })).toBeNull();
    for (const a of [{ type: 'integer', min: 1 }, { type: 'integer', min: 0.5, max: 2 }, { type: 'number', min: 0, max: Number.POSITIVE_INFINITY },
      { type: 'boolean', min: 0 }, { type: 'object' }, {}]) expect(typed(a), JSON.stringify(a)).toEqual({ field: 'args/city', reason: 'shape' });
    for (const [min, max] of [[2, 1], [0, 2 ** 53]]) expect(typed({ type: 'integer', min, max })).toEqual({ field: 'args/city', reason: 'out_of_range' });
  });

  it('exactly one argument per placeholder and one placeholder per argument, over all four places', () => {
    const everywhere = { method: 'POST', effect: 'change', path: '/v1/{a}', query: [{ name: 'q', value: '{b}' }], headers: [{ name: 'X-C', value: '{c}' }], body: { d: '{d}' } };
    expect(problem(def({ ...everywhere, args: ['a', 'b', 'c', 'd'].map((k) => text(k)) }))).toBeNull();
    for (const missing of ['a', 'b', 'c', 'd']) {
      expect(problem(def({ ...everywhere, args: ['a', 'b', 'c', 'd'].filter((k) => k !== missing).map((k) => text(k)) })), missing)
        .toEqual({ field: `args/${missing}`, reason: 'placeholder_undeclared' });
    }
    expect(problem(def({ args: [text('city'), text('spare')] }))).toEqual({ field: 'args/spare', reason: 'arg_unused' });
    expect(problem(def({ query: [{ name: 'q', value: '{city}' }] }))).toEqual({ field: 'args/city', reason: 'placeholder_repeated' });
    const keys = (n: number): string[] => Array.from({ length: n }, (_, i) => `a${i}`);
    const wide = (n: number): unknown => problem(plain({ query: keys(n).map((k) => ({ name: k, value: `{${k}}` })), args: keys(n).map((k) => text(k)) }));
    expect(wide(12)).toBeNull();
    expect(wide(13)).toEqual({ field: 'args', reason: 'too_many' });
  });

  it('required in the path and in an array; optional in a query, a header or an object member', () => {
    const opt = [text('city', { required: false })];
    expect(problem(def({ args: opt }))).toEqual({ field: 'args/city', reason: 'arg_must_be_required' });
    expect(problem(post({ l: ['{city}'] }, opt))).toEqual({ field: 'args/city', reason: 'arg_must_be_required' });
    expect(problem(post({ l: [{ c: '{city}' }] }, opt))).toBeNull();
    expect(problem(plain({ query: [{ name: 'q', value: '{city}' }], args: opt }))).toBeNull();
    expect(problem(plain({ headers: [{ name: 'X-A', value: '{city}' }], args: opt }))).toBeNull();
  });

  it('placeholdersOf: the order, the places, and a draft that is not valid yet', () => {
    expect(placeholdersOf({ path: '/{a}/x/{b}', query: [{ name: 'q', value: '{c}' }], headers: [{ name: 'h', value: '{d}' }], body: { x: ['{e}', { y: '{f}' }] } }))
      .toEqual([{ key: 'a', at: 'path' }, { key: 'b', at: 'path' }, { key: 'c', at: 'query' }, { key: 'd', at: 'header' }, { key: 'e', at: 'body' }, { key: 'f', at: 'body' }]);
    expect(placeholdersOf({})).toEqual([]);
    expect(placeholdersOf({ path: 7, query: 'x', headers: [null], body: undefined })).toEqual([]);
    expect(placeholderKey('{a}')).toBe('a');
    for (const v of ['{A}', ' {a}', '{a}{b}', 'a', '', null, 7]) expect(placeholderKey(v), String(v)).toBeNull();
  });
});

describe('the section', () => {
  const section = (tools: Record<string, unknown>, dailyCalls: unknown = 1_000): Record<string, unknown> => ({ minReader: 1, items: { tools, dailyCalls } });
  const parse = (sec: Record<string, unknown>, reserved: Iterable<string> = []): { view: ReturnType<typeof parseWebSection>; problems: SettingsProblem[] } => {
    const problems: SettingsProblem[] = [];
    return { view: parseWebSection(sec, sec.items, new Set(reserved), problems), problems };
  };
  const validated = (sections: Record<string, unknown>) => validateDoc({ v: 1, sections });

  it('missing: null; good: the tools by name, switched-off ones included, deep-frozen', () => {
    expect(validated({}).view.web).toBeNull();
    const v = validated({ web: section({ [ID]: def({ name: 'zeta_tool' }), [ID2]: def({ name: 'alpha_tool', enabled: false }) }, null) });
    expect(v.problems).toEqual([]);
    expect(v.view.web).toEqual({ tools: [{ id: ID2, ...def({ name: 'alpha_tool', enabled: false }) }, { id: ID, ...def({ name: 'zeta_tool' }) }], dailyCalls: null, failClosed: false });
    expect(Object.isFrozen(v.view.web!.tools[0]!.args[0])).toBe(true);
    expect(v.present.has('web')).toBe(true);
  });

  it('unreadable: no web tools and one problem, the rest of the document applies', () => {
    const tools33 = Object.fromEntries(Array.from({ length: WEB_MAX_TOOLS + 1 }, (_, i) => [`w_${String(i).padStart(10, '0')}`, def({ name: `tool_${i}` })]));
    for (const web of [null, 'x', { minReader: 2, items: { tools: {}, dailyCalls: 1 } }, { minReader: 1 }, { minReader: 1, items: null }, { minReader: 1, items: {} },
      section({}, -1), section({}, WEB_MAX_GLOBAL_DAILY + 1), section({}, '5'), { minReader: 1, items: { tools: [], dailyCalls: 1 } },
      { minReader: 1, items: { tools: {}, dailyCalls: 1, extra: 1 } }, section(tools33)]) {
      const v = validated({ web, icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: false, send: false }, readOnly: false, draftOnly: false } } });
      expect(v.view.web, JSON.stringify(web)?.slice(0, 60)).toEqual({ tools: [], dailyCalls: 0, failClosed: true });
      expect(v.problems).toEqual([{ code: 'settings_section_unreadable', section: 'web' }]);
      expect(v.view.icloud?.ops.write).toBe(false);
    }
    const tools32 = Object.fromEntries(Object.entries(tools33).slice(0, WEB_MAX_TOOLS));
    expect(validated({ web: section(tools32) }).view.web?.tools).toHaveLength(WEB_MAX_TOOLS);
  });

  it('a section over 96 KiB is unreadable', () => {
    const big = Object.fromEntries(Array.from({ length: WEB_MAX_TOOLS }, (_, i) => [`w_${String(i).padStart(10, '0')}`,
      plain({ name: `tool_${i}`, description: '\u{4e2d}'.repeat(1_500) })]));
    expect(new TextEncoder().encode(canonicalJson(section(big))).length).toBeGreaterThan(MAX_WEB_SECTION_BYTES);
    expect(parse(section(big))).toEqual({ view: null, problems: [] });
  });

  it('one bad entry is dropped alone, by its id, and the document keeps it', () => {
    const sections = { web: section({ [ID]: def({ host: 'api.cloudflare.com' }), [ID2]: def() }) };
    const v = validated(sections);
    expect(v.view.web?.tools.map((t) => t.id)).toEqual([ID2]);
    expect(v.view.web?.failClosed).toBe(false);
    expect(v.problems).toEqual([{ code: 'web_tool_dropped', section: 'web', webTool: ID, field: 'host', reason: 'host_denied' }]);
    expect(droppedWebTools(v)).toEqual([{ id: ID, field: 'host', reason: 'host_denied' }]);
    expect(canonicalJson(v.doc!.sections)).toBe(canonicalJson(sections));
  });

  it('dropped too: an id outside the grammar, a key reference of another tool, an entry that is no object', () => {
    const p = parse(section({ weather: def(), 'bad id!': def({ name: 'other_tool' }), [ID]: def({ auth: { kind: 'bearer' }, keyRef: `tool:${ID2}:${HASH}` }), [ID2]: 7 }));
    expect(p.view).toEqual({ tools: [], dailyCalls: 1_000, failClosed: false });
    expect(p.problems).toEqual([
      { code: 'web_tool_dropped', section: 'web', field: '', reason: 'name_invalid' },
      { code: 'web_tool_dropped', section: 'web', webTool: ID, field: 'keyRef', reason: 'key_ref' },
      { code: 'web_tool_dropped', section: 'web', webTool: ID2, field: '', reason: 'shape' },
      { code: 'web_tool_dropped', section: 'web', webTool: 'weather', field: '', reason: 'name_invalid' },
    ]);
    expect(isWebId(ID)).toBe(true);
    for (const id of ['w_abc', 'w_ABCDEFGHIJ', 'w_abcdefghi12', 'icloud', 7]) expect(isWebId(id)).toBe(false);
  });

  it('a name another tool has: the web tool is dropped, whoever came first', () => {
    const dropped = [{ code: 'web_tool_dropped', section: 'web', webTool: ID, field: 'name', reason: 'name_taken' }];
    const web = section({ [ID]: def() });
    const preset = { base: 'mail_send', description: 'Send.', fixed: {}, blocked: ['bcc'] };
    for (const [what, builtin, presets] of [
      ['renamed', { mail_search: { name: 'city_weather' } }, {}],
      ['former name of a built-in', { mail_search: { name: 'find_mail', formerNames: ['city_weather'] } }, {}],
      ['preset', {}, { city_weather: preset }],
      ['former name of a preset', {}, { other_name: { ...preset, formerNames: ['city_weather'] } }],
    ] as const) {
      const v = validated({ tools: { minReader: 1, items: { builtin, presets } }, web });
      expect(v.view.web?.tools, what).toEqual([]);
      expect(v.problems, what).toEqual(dropped);
    }
    // A dropped preset keeps its name.
    const v = validated({ tools: { minReader: 1, items: { builtin: {}, presets: { city_weather: { ...preset, base: 'no_such_tool' } } } }, web });
    expect(v.problems.map((p) => p.code)).toEqual(['preset_dropped', 'web_tool_dropped']);
    // Two web tools with one name: neither.
    const two = parse(section({ [ID]: def(), [ID2]: def() }));
    expect(two.view?.tools).toEqual([]);
    expect(two.problems.map((p) => p.webTool)).toEqual([ID, ID2]);
  });

  it('reservedToolNames reads anything; storedWebNames too', () => {
    const none = new Set<string>(BUILTIN_TOOL_NAMES);
    for (const items of [null, undefined, 7, [], {}, { builtin: 7, presets: [] }]) expect(reservedToolNames(items)).toEqual(none);
    expect(reservedToolNames({ builtin: { mail_get: { name: 'read_mail', formerNames: ['old_read', 3] } }, presets: { my_preset: { formerNames: ['old_preset'] }, broken: 7 } }))
      .toEqual(new Set([...none, 'read_mail', 'old_read', 'my_preset', 'old_preset', 'broken']));
    expect(storedWebNames({ tools: { [ID]: def(), bad: { name: 'half_tool' }, [ID2]: 7 } })).toEqual(new Set(['city_weather', 'half_tool']));
    for (const items of [null, 7, {}, { tools: 7 }]) expect(storedWebNames(items)).toEqual(new Set());
  });

  it('the fail-closed views have no web tools', () => {
    expect(FAIL_CLOSED.web).toBe(FAIL_CLOSED_WEB);
    expect(ALL_FAIL_CLOSED_VIEW.web).toBe(FAIL_CLOSED_WEB);
    expect(failClosedFor(['web'], 'settings').web).toBe(FAIL_CLOSED_WEB);
    expect(failClosedFor(['tools']).web).toBeNull();
    expect(validateDoc('nonsense').view.web).toBe(FAIL_CLOSED_WEB);
  });
});
