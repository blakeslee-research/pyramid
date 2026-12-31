// The request builder of the web tools (S4): whatever the model passes, the request keeps the owner's template.
//  - each place (path, query, header, JSON body) with hostile values: refused, or present as data and nothing else;
//  - optional arguments left out take their pair, header or member with them;
//  - the strict schema built from the declared arguments;
//  - a seeded property run: host, segment count, query names, header names and JSON shape always equal the template's.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import { buildWebRequest, webEncode, webInputSchema } from '../../../../src/gateway/web-tools/request';
import type { BuiltWebRequest } from '../../../../src/gateway/web-tools/types';
import { forListing, parseToolInput } from '../../../../src/mcp/schemas';
import { webToolProblem, type WebArg, type WebTool } from '../../../../src/settings/web-doc';
import { webToolOf } from '../../../fakes/fake-web';

const text = (key: string, over: Partial<Extract<WebArg, { type: 'text' }>> = {}): WebArg =>
  ({ key, description: `The ${key}`, required: true, type: 'text', maxLength: 2_000, format: 'any', ...over });

/** One placeholder in every place, plus literals beside each. */
const EVERYWHERE: WebTool = webToolOf({
  effect: 'change', method: 'POST', path: '/v1/{seg}/items/fix%20ed/{num}',
  query: [{ name: 'units', value: 'met&ric=1' }, { name: 'q', value: '{q}' }, { name: 'a b', value: '{opt}' }],
  headers: [{ name: 'X-Version', value: '2' }, { name: 'X-Note', value: '{note}' }],
  body: { title: '{title}', fixed: { list: ['a', '{item}', 3, null], literal: 'say { hi } to {' }, flag: '{flag}' },
  args: [text('seg'), { key: 'num', description: 'n', required: true, type: 'integer', min: -10, max: 10 }, text('q'), text('opt', { required: false }),
    text('note', { required: false }), text('title'), text('item'), { key: 'flag', description: 'f', required: false, type: 'boolean' }],
});
const INPUT = { seg: 's', num: 7, q: 'q', title: 't', item: 'i' };

const build = (tool: WebTool, input: Record<string, unknown>): BuiltWebRequest => buildWebRequest(tool, input);
const urlOf = (tool: WebTool, r: BuiltWebRequest): URL => new URL(`https://${tool.host}${r.path}`);

function refusal(fn: () => unknown): { code: string; field?: string; reason?: string } {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    const b = e as BridgeError;
    return { code: b.code, ...(b.detail.field !== undefined ? { field: b.detail.field } : {}), ...(b.detail.reason !== undefined ? { reason: b.detail.reason } : {}) };
  }
  throw new Error('expected a refusal');
}

/** Text that tries to leave its place. */
const HOSTILE = [
  '../', '..', '.', '../../admin', '%2e%2e', '%2e%2e%2f', '..%2f', '%2F', '%00', '/', '//evil.example/x', '\\', '..\\', '?', '?admin=1', '#', '#frag', '&', '&units=x', '=', ';',
  '@evil.example', ':8443', 'https://evil.example/', 'a\r\nX-Evil: 1', '\n', '\u0000', '"', '","admin":true,"x":"', '\\"', '{', '{q}', '{"a":1}', '\'', '`', '<script>',
  '__proto__', 'constructor', ' ', '  x', '+', 'é', '😀', '\u202e', '\ud800', 'a\udc00b', '',
];

describe('the fixtures', () => {
  it('are definitions the settings accept', () => {
    const { id: _id, ...def } = EVERYWHERE;
    expect(webToolProblem(def, 'bridge.test')).toBeNull();
    const { id: _id2, ...small } = webToolOf();
    expect(webToolProblem(small, 'bridge.test')).toBeNull();
  });
});

describe('buildWebRequest', () => {
  it('puts each argument in its place and leaves the rest as written', () => {
    const r = build(EVERYWHERE, { ...INPUT, seg: 'são paulo', q: 'a&b=c', opt: 'x+y', note: 'hello', flag: false });
    expect(r.path).toBe('/v1/s%C3%A3o%20paulo/items/fix%20ed/7?units=met%26ric%3D1&q=a%26b%3Dc&a%20b=x%2By');
    expect(r.headers).toEqual({ 'X-Version': '2', 'X-Note': 'hello' });
    expect(JSON.parse(r.body!)).toEqual({ title: 't', fixed: { list: ['a', 'i', 3, null], literal: 'say { hi } to {' }, flag: false });
  });

  it('leaves out the pair, the header and the member of an optional argument left out', () => {
    const r = build(EVERYWHERE, INPUT);
    expect([...urlOf(EVERYWHERE, r).searchParams.keys()]).toEqual(['units', 'q']);
    expect(r.headers).toEqual({ 'X-Version': '2' });
    expect(JSON.parse(r.body!)).toEqual({ title: 't', fixed: { list: ['a', 'i', 3, null], literal: 'say { hi } to {' } });
  });

  it('a template without arguments, query or body', () => {
    expect(build(webToolOf({ path: '/', query: [], args: [] }), {})).toEqual({ path: '/', headers: {}, body: null });
    expect(build(webToolOf({ path: '/v1/', query: [], args: [] }), {}).path).toBe('/v1/');
  });

  it('path: refuses a value that is empty, a dot segment, or holds a separator, a percent sign or a control character', () => {
    for (const v of HOSTILE) {
      const bad = v === '' || v === '.' || v === '..' || /[/\\%\u0000-\u001f]/.test(v) || !v.isWellFormed();
      const run = (): BuiltWebRequest => build(EVERYWHERE, { ...INPUT, seg: v });
      if (bad) {
        expect(refusal(run), JSON.stringify(v)).toEqual({ code: 'invalid_input', field: 'seg', reason: 'characters' });
      } else {
        const segs = urlOf(EVERYWHERE, run()).pathname.split('/');
        expect(segs, JSON.stringify(v)).toHaveLength(6);
        expect(decodeURIComponent(segs[2]!)).toBe(v);
      }
    }
  });

  it('query: any well-formed text is one value of its own pair', () => {
    for (const v of HOSTILE) {
      const run = (): BuiltWebRequest => build(EVERYWHERE, { ...INPUT, q: v });
      if (!v.isWellFormed()) {
        expect(refusal(run)).toEqual({ code: 'invalid_input', field: 'q', reason: 'characters' });
        continue;
      }
      const u = urlOf(EVERYWHERE, run());
      expect([...u.searchParams], JSON.stringify(v)).toEqual([['units', 'met&ric=1'], ['q', v]]);
      expect(u.hash).toBe('');
    }
  });

  it('header: printable ASCII without outer spaces only', () => {
    for (const v of HOSTILE) {
      const good = /^[!-~]([ -~]*[!-~])?$/.test(v);
      const run = (): BuiltWebRequest => build(EVERYWHERE, { ...INPUT, note: v });
      if (good) expect(run().headers, JSON.stringify(v)).toEqual({ 'X-Version': '2', 'X-Note': v });
      else expect(refusal(run), JSON.stringify(v)).toEqual({ code: 'invalid_input', field: 'note', reason: 'characters' });
    }
  });

  it('body: text stays one string and numbers and booleans keep their type', () => {
    for (const v of HOSTILE.filter((x) => x.isWellFormed())) {
      expect(JSON.parse(build(EVERYWHERE, { ...INPUT, title: v, item: v }).body!), JSON.stringify(v))
        .toEqual({ title: v, fixed: { list: ['a', v, 3, null], literal: 'say { hi } to {' } });
    }
    const typed = webToolOf({ method: 'POST', effect: 'change', path: '/x', query: [], body: ['{n}', '{b}'],
      args: [{ key: 'n', description: 'n', required: true, type: 'number', min: 0, max: 9 }, { key: 'b', description: 'b', required: true, type: 'boolean' }] });
    expect(build(typed, { n: 1.5, b: true }).body).toBe('[1.5,true]');
  });

  it('a value is not read as a template again', () => {
    const r = build(EVERYWHERE, { ...INPUT, title: '{q}', q: '{title}' });
    expect((JSON.parse(r.body!) as { title: string }).title).toBe('{q}');
    expect(urlOf(EVERYWHERE, r).searchParams.get('q')).toBe('{title}');
  });

  it('refuses what is missing, inherited, of another type or too long as a whole', () => {
    const { seg: _s, ...rest } = INPUT;
    expect(refusal(() => build(EVERYWHERE, rest))).toEqual({ code: 'invalid_input', field: 'seg', reason: 'required' });
    expect(refusal(() => build(EVERYWHERE, Object.assign(Object.create({ seg: 'x' }) as object, rest) as Record<string, unknown>)))
      .toEqual({ code: 'invalid_input', field: 'seg', reason: 'required' });
    for (const v of [{ a: 1 }, ['x'], null, Number.NaN, Infinity]) expect(refusal(() => build(EVERYWHERE, { ...INPUT, title: v })).code).toBe('internal');
    expect(refusal(() => build(EVERYWHERE, { ...INPUT, q: 'é'.repeat(2_000) }))).toEqual({ code: 'invalid_input', field: 'arguments', reason: 'too_long' });
  });

  it('a template that would leave its host or path is a bare internal, never a request', () => {
    for (const over of [{ host: 'API.example.com' }, { host: 'a@b.example' }, { host: 'api.example.com:8443' }, { path: '/a/../b' }, { path: '/a/%2e%2e' }, { path: '/a#b' }, { path: '/{other}' }]) {
      expect(refusal(() => build(webToolOf({ path: '/v1', query: [], args: [], ...over }), {})), JSON.stringify(over)).toEqual({ code: 'internal' });
    }
  });

  it('webEncode leaves only the unreserved characters', () => {
    expect(webEncode('AZaz09-._~ !\'()*:/?#[]@$&+,;=%é')).toMatch(/^AZaz09-\._~(?:%[0-9A-F]{2})+$/);
  });
});

describe('webInputSchema', () => {
  const parse = (tool: WebTool, args: unknown): Record<string, unknown> => parseToolInput(webInputSchema(tool), args);
  const one = (a: WebArg, over: Partial<WebTool> = {}): WebTool => webToolOf({ args: [a], ...over });

  it('is strict and names the first bad argument', () => {
    expect(parse(EVERYWHERE, INPUT)).toEqual(INPUT);
    expect(refusal(() => parse(EVERYWHERE, { ...INPUT, host: 'evil.example' }))).toEqual({ code: 'invalid_input', field: 'host', reason: 'unknown_field' });
    expect(refusal(() => parse(EVERYWHERE, { ...INPUT, num: '7' }))).toEqual({ code: 'invalid_input', field: 'num' });
    expect(refusal(() => parse(webToolOf(), undefined))).toEqual({ code: 'invalid_input', field: 'city' });
  });

  it('applies the closed formats, choices and bounds', () => {
    const cases: [WebArg, unknown[], unknown[]][] = [
      [text('v', { maxLength: 5 }), ['', 'abc', 'a b\n', '😀'], ['abcdef', 5, null, 'a\u0000', '\ud800', '\u0085']],
      [text('v', { format: 'word', maxLength: 5 }), ['a_B-9'], ['', 'a b', 'é', 'abcdef', 'a\n']],
      [text('v', { format: 'digits', maxLength: 5 }), ['01234'], ['', '1.5', '-1', '123456', '٣', '1\n']],
      [text('v', { format: 'date', maxLength: 10 }), ['2026-12-31', '2028-02-29'], ['2026-02-29', '2026-13-01', '31.12.2026', '']],
      [{ key: 'v', description: 'v', required: true, type: 'choice', choices: ['low', 'high'] }, ['low'], ['LOW', '', 'lo']],
      [{ key: 'v', description: 'v', required: true, type: 'integer', min: 1, max: 3 }, [1, 3], [0, 4, 1.5, '1', Number.NaN]],
      [{ key: 'v', description: 'v', required: true, type: 'number', min: -1, max: 1 }, [0.5, -1], [1.01, Infinity]],
      [{ key: 'v', description: 'v', required: true, type: 'boolean' }, [true, false], ['true', 1]],
    ];
    for (const [arg, good, bad] of cases) {
      const tool = one(arg);
      for (const v of good) expect(parse(tool, { v }), `${arg.type} ${JSON.stringify(v)}`).toEqual({ v });
      for (const v of bad) expect(refusal(() => parse(tool, { v })), `${arg.type} ${JSON.stringify(v)}`).toEqual({ code: 'invalid_input', field: 'v' });
      expect(refusal(() => parse(tool, {})).field).toBe('v');
      expect(parse(one({ ...arg, required: false }), {})).toEqual({});
    }
  });

  it('only a tool that changes something takes an idempotencyKey', () => {
    const args = { city: 'x', idempotencyKey: 'abcdefgh-1' };
    expect(parse(webToolOf({ method: 'POST', effect: 'change' }), args)).toEqual(args);
    expect(refusal(() => parse(webToolOf(), args))).toEqual({ code: 'invalid_input', field: 'idempotencyKey', reason: 'unknown_field' });
    expect(refusal(() => parse(webToolOf({ method: 'POST', effect: 'change' }), { ...args, idempotencyKey: 'x y' })).field).toBe('idempotencyKey');
  });

  it('lists as JSON Schema: names, descriptions, required, no extra properties', () => {
    const json = forListing(webInputSchema(EVERYWHERE))['~standard'].jsonSchema.input({ target: 'draft-2020-12' }) as
      { properties: Record<string, { description?: string }>; required: string[]; additionalProperties: unknown };
    expect(Object.keys(json.properties)).toEqual([...EVERYWHERE.args.map((a) => a.key), 'idempotencyKey']);
    expect(json.required).toEqual(['seg', 'num', 'q', 'title', 'item']);
    expect(json.additionalProperties).toBe(false);
    expect(json.properties.seg!.description).toBe('The seg');
  });
});

describe('whatever the input, the request is the template\'s', () => {
  /** mulberry32: the same sequence in every run. */
  function random(seed: number): () => number {
    let a = seed;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) * 2 ** -32;
    };
  }

  const shape = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(shape);
    if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shape(x)]));
    return v === null ? 'null' : typeof v;
  };

  it('2,000 seeded inputs', () => {
    const next = random(20_261_231);
    const pick = <T>(l: readonly T[]): T => l[Math.floor(next() * l.length)]!;
    const value = (): string => Array.from({ length: 1 + Math.floor(next() * 4) },
      () => (next() < 0.6 ? pick(HOSTILE) : String.fromCharCode(0x20 + Math.floor(next() * 0x250)))).join('');
    let built = 0;
    let refused = 0;
    for (let i = 0; i < 2_000; i++) {
      const input: Record<string, unknown> = {
        seg: next() < 0.5 ? 'plain' : value(), num: Math.floor(next() * 21) - 10, q: value(), title: value(), item: value(),
        ...(next() < 0.5 ? { opt: value() } : {}), ...(next() < 0.3 ? { note: value() } : {}), ...(next() < 0.5 ? { flag: next() < 0.5 } : {}),
      };
      let r: BuiltWebRequest;
      try {
        r = build(EVERYWHERE, input);
      } catch (e) {
        expect((e as BridgeError).code, JSON.stringify(input)).toBe('invalid_input');
        refused += 1;
        continue;
      }
      built += 1;
      const u = urlOf(EVERYWHERE, r);
      const label = JSON.stringify(input);
      expect([u.href, u.protocol, u.host, u.username, u.password, u.hash], label).toEqual([`https://${EVERYWHERE.host}${r.path}`, 'https:', EVERYWHERE.host, '', '', '']);
      const segs = u.pathname.split('/').slice(1);
      expect([segs.length, segs[0], segs[2], segs[3]], label).toEqual([5, 'v1', 'items', 'fix%20ed']);
      expect([decodeURIComponent(segs[1]!), segs[4]], label).toEqual([input.seg, String(input.num)]);
      expect([...u.searchParams], label).toEqual([['units', 'met&ric=1'], ['q', input.q], ...('opt' in input ? [['a b', input.opt]] : [])]);
      expect(r.headers, label).toEqual({ 'X-Version': '2', ...('note' in input ? { 'X-Note': input.note } : {}) });
      const body = JSON.parse(r.body!) as Record<string, unknown>;
      expect(shape(body), label).toEqual({
        title: 'string', fixed: { list: ['string', 'string', 'number', 'null'], literal: 'string' }, ...('flag' in input ? { flag: 'boolean' } : {}),
      });
      expect(body.title, label).toBe(input.title);
    }
    expect(built).toBeGreaterThan(300);
    expect(refused).toBeGreaterThan(300);
  });
});
