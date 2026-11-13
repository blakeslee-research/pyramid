// SEC-98 / SEC-77 (GATEWAY-P4c plan §5(e), §7 W2): the pattern dialect of src/gateway/hosts.ts and its host matcher.
// Every allowed construct (accepted, and matching exactly what `new RegExp('^(?:' + src + ')$')` matches), every
// refused construct with its code, anchoring, a step-count bound for catastrophic shapes at the maximum path length,
// and the host matcher against an adversarial corpus. Synthetic inputs only.
import { afterAll, describe, expect, it } from 'vitest';
import { realmIntact } from '../../../src/core/intrinsics';
import {
  bindHostSet, compileHostDecl, compilePattern, type CompiledHost, type CompiledPattern, execPattern, HOST_PROBLEM_CODES,
  hostAcceptable, hostShapeOk, LABEL_ALPHABET, matchHost, MAX_EXTRA_HOSTS, MAX_PROGRAM, MAX_WEIGHT, PATH_ALPHABET, PATTERN_PROBLEM_CODES,
  type PatternDialect, type PatternProblemCode, patternMatches, patternsIntersect,
} from '../../../src/gateway/hosts';
import { MAX_PATHNAME } from '../../../src/gateway/routes';

const PUBLIC = 'pyramid.example.net';

function compiled(src: string, dialect: PatternDialect = 'path'): CompiledPattern {
  const r = compilePattern(src, dialect);
  if (!r.ok) throw new Error(`expected ${src} to compile, got ${r.code}`);
  return r.pattern;
}
function codeOf(src: unknown, dialect: PatternDialect = 'path'): PatternProblemCode | 'ok' {
  const r = compilePattern(src, dialect);
  return r.ok ? 'ok' : r.code;
}
/** The reference semantics: JavaScript's engine on the same source, anchored as the plan states. */
function reference(src: string, input: string): Record<string, string> | null {
  const m = new RegExp(`^(?:${src})$`).exec(input);
  if (m === null) return null;
  return { ...(m.groups ?? {}) };
}
function vm(p: CompiledPattern, input: string): Record<string, string> | null {
  const c = execPattern(p, input).captures;
  return c === null ? null : { ...c };
}

/** mulberry32: a small deterministic PRNG. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------------------------------------------------------------

describe('path dialect: allowed constructs', () => {
  const CASES: readonly [string, readonly string[], readonly string[]][] = [
    // [source, matching inputs, non-matching inputs]
    ['/', ['/'], ['', '//', '/a']],
    ['/v1\\.0/me/messages', ['/v1.0/me/messages'], ['/v1x0/me/messages', '/v1.0/me/messages/', '/v1.0/me/message']],
    ['/a\\$value/\\(x\\)\\*\\+\\-\\/', ['/a$value/(x)*+-/'], ['/a$value/(x)*+-']],
    ["/a-_~%!&',;=:@b", ["/a-_~%!&',;=:@b"], ['/a-_~%!&\',;=:@c']],
    ['/p\\d{1,3}', ['/p1', '/p123'], ['/p', '/p1234', '/pa']],
    ['/[a-z0-9_=-]+', ['/abc_=-9'], ['/', '/ABC', '/a/b']],
    ['/[^/]+\\.ics', ['/a.b.ics', '/%40x.ics', '/a.ics'], ['/.ics', '/a/b.ics', '/a.icsx']],
    ['/[.$()*+]{2}', ['/.$', '/()', '/*+'], ['/.', '/...']],
    ['/[a-]x', ['/ax', '/-x'], ['/bx']],
    ['/a?b*c+', ['/c', '/abbc', '/accc', '/bc'], ['/ab', '/aac']],
    ['/x{3}y{2,}z{0,2}', ['/xxxyy', '/xxxyyyyzz'], ['/xxyy', '/xxxy', '/xxxyyzzz']],
    ['/(?:inbox|drafts|sentitems)', ['/inbox', '/drafts', '/sentitems'], ['/inboxdrafts', '/', '/Inbox']],
    ['/(?:a|ab)(?:c|bcd)', ['/ac', '/abcd', '/abc'], ['/ab', '/abcdx']],
    ['/(?<owner>[0-9]+)/calendars/(?<cal>[^/]+)/', ['/123/calendars/home/'], ['/123/calendars/home', '/x/calendars/home/']],
    ['/m(?:/[a-z]+)?/x', ['/m/x', '/m/abc/x'], ['/m//x', '/m/A/x']],
    ['/(?:[a-z]+[0-9]*)+!', ['/a1b2!', '/abc!'], ['/1!', '/a1b2']],
    ['/(?<id>(?:[a-z]{2}|[0-9]{3})+)', ['/ab123cd'], ['/a', '/ab12']],
  ];
  for (const [src, yes, no] of CASES) {
    it(`accepts ${src} and agrees with the RegExp engine`, () => {
      const p = compiled(src);
      for (const s of yes) {
        expect(vm(p, s), s).not.toBeNull();
        expect(vm(p, s), s).toEqual(reference(src, s));
      }
      for (const s of no) {
        expect(vm(p, s), s).toBeNull();
        expect(reference(src, s), s).toBeNull();
      }
    });
  }

  it('extracts captures exactly as the RegExp engine (greedy, leftmost-first)', () => {
    const src = '/(?<owner>[0-9]+)/calendars/(?<cal>[^/]+)/(?<item>[^/]+\\.ics)';
    const p = compiled(src);
    expect(p.captures).toEqual(['owner', 'cal', 'item']);
    const s = '/42/calendars/home/a.b%40x.ics';
    expect(vm(p, s)).toEqual({ owner: '42', cal: 'home', item: 'a.b%40x.ics' });
    expect(vm(p, s)).toEqual(reference(src, s));
    const greedy = '/(?<a>[a-z]+)(?<b>[a-z]+)';
    expect(vm(compiled(greedy), '/abcd')).toEqual(reference(greedy, '/abcd'));
    expect(vm(compiled(greedy), '/abcd')).toEqual({ a: 'abc', b: 'd' });
  });

  it('a capture may span literal slashes (an owner given as a collection path)', () => {
    const src = '/(?<owner>[0-9]+/calendars/[^/]+/)(?<item>[^/]+\\.ics)';
    expect(vm(compiled(src), '/1/calendars/home/e.ics')).toEqual({ owner: '1/calendars/home/', item: 'e.ics' });
  });

  it('agrees with the RegExp engine on 4,000 seeded random dialect patterns and inputs', () => {
    const r = rng(0xc0ffee);
    const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
    const ATOMS = ['a', 'b', '-', '%', '[ab]', '[^/a]', '\\d', '[a-c0-9]', '\\.', '(?:a|b)', '(?:ab|a)', '(?:a|ab)', '(?:b[a-]|-)', '1'];
    const QUANTS = ['', '', '', '?', '*', '+', '{2}', '{1,3}', '{0,2}', '{2,}'];
    const INPUT_CHARS = ['a', 'b', '-', '%', '.', '1', '/', 'c'];
    let compiledCount = 0;
    for (let n = 0; n < 4000; n++) {
      const parts: string[] = ['/'];
      const named = r() < 0.5;
      const len = 1 + Math.floor(r() * 4);
      for (let i = 0; i < len; i++) parts.push(pick(ATOMS) + pick(QUANTS));
      if (r() < 0.3) parts.push('/', pick(ATOMS));
      let src = parts.join('');
      if (named) src = `/(?<g>${parts.slice(1).join('')})`;
      const c = compilePattern(src, 'path');
      if (!c.ok) continue;
      compiledCount++;
      for (let k = 0; k < 6; k++) {
        let input = '/';
        const ilen = Math.floor(r() * 9);
        for (let i = 0; i < ilen; i++) input += pick(INPUT_CHARS);
        expect(vm(c.pattern, input), `${src} on ${input}`).toEqual(reference(src, input));
      }
    }
    expect(compiledCount).toBeGreaterThan(2000);
  });
});

describe('path dialect: refused constructs', () => {
  const REFUSED: readonly [unknown, PatternProblemCode][] = [
    [42, 'pattern_not_string'],
    [null, 'pattern_not_string'],
    ['', 'pattern_empty'],
    [`/${'a'.repeat(600)}`, 'pattern_too_long'],
    ['a/b', 'path_not_rooted'],
    ['.*', 'path_not_rooted'],
    ['(?:/a)', 'path_not_rooted'],
    ['/a)', 'syntax'],
    ['/(?:a', 'syntax'],
    ['/[ab', 'syntax'],
    ['/a{2', 'syntax'],
    ['/a{,2}', 'syntax'],
    ['/a}', 'syntax'],
    ['/a]', 'syntax'],
    ['/[[a]]', 'syntax'],
    ['/a\\', 'syntax'],
    ['/a b', 'char_not_allowed'],
    ['/a#b', 'char_not_allowed'],
    ['/a"b', 'char_not_allowed'],
    ['/é', 'char_not_allowed'],
    ['/a\nb', 'char_not_allowed'],
    ['/[a#]', 'char_not_allowed'],
    ['/.*', 'wildcard_dot'],
    ['/a.b', 'wildcard_dot'],
    ['/(?:.)', 'wildcard_dot'],
    ['/^a', 'anchor'],
    ['/a$', 'anchor'],
    ['/a|/b', 'alternation_top_level'],
    ['/a|.*', 'alternation_top_level'],
    ['/(?:a|)', 'alternative_empty'],
    ['/(?:|a)', 'alternative_empty'],
    ['/(a)', 'group_unnamed'],
    ['/(?i:a)', 'group_syntax'],
    ['/(?<name', 'group_syntax'],
    ['/(?:)', 'group_empty'],
    ['/(?<x>)', 'group_empty'],
    ['/(?=a)a', 'lookaround'],
    ['/(?!a)b', 'lookaround'],
    ['/(?<=a)b', 'lookaround'],
    ['/(?<!a)b', 'lookaround'],
    ['/\\w+', 'escape_unsupported'],
    ['/\\s', 'escape_unsupported'],
    ['/\\S', 'escape_unsupported'],
    ['/\\D', 'escape_unsupported'],
    ['/\\W', 'escape_unsupported'],
    ['/\\b', 'escape_unsupported'],
    ['/(?<a>x)\\1', 'escape_unsupported'],
    ['/\\k<a>', 'escape_unsupported'],
    ['/\\u0041', 'escape_unsupported'],
    ['/\\x41', 'escape_unsupported'],
    ['/\\p{L}', 'escape_unsupported'],
    ['/\\?', 'escape_unsupported'],
    ['/\\n', 'escape_unsupported'],
    ['/[]', 'class_empty'],
    ['/[^]', 'class_empty'],
    ['/[z-a]', 'class_range'],
    ['/[a-Z]', 'class_range'],
    ['/[%-.]', 'class_range'],
    ['/[\\d-z]', 'class_range'],
    ['/[a/]', 'class_crosses_segment'],
    ['/[^x]+', 'class_crosses_segment'],
    ['/[^a-z]', 'class_crosses_segment'],
    ['/[\\/]', 'class_crosses_segment'],
    ['/*a', 'path_not_rooted'],
    ['/?a', 'path_not_rooted'],
    ['/{1,2}a', 'path_not_rooted'],
    ['/+', 'path_not_rooted'],
    ['/a(?:*b)', 'quantifier_nothing'],
    ['/(?:+)', 'quantifier_nothing'],
    ['/a{2049}', 'quantifier_bounds'],
    ['/[a-z]{0,99999}', 'quantifier_bounds'],
    ['/(?:ab){65}', 'quantifier_bounds'],
    ['/(?:ab){1,99}', 'quantifier_bounds'],
    ['/a{3,2}', 'quantifier_bounds'],
    ['/a{0}', 'quantifier_bounds'],
    ['/a{0,0}', 'quantifier_bounds'],
    ['/a{123456}', 'syntax'],
    ['/a*?', 'quantifier_lazy'],
    ['/a+?', 'quantifier_lazy'],
    ['/a??', 'quantifier_lazy'],
    ['/a{1,2}?', 'quantifier_lazy'],
    ['/a**', 'quantifier_stacked'],
    ['/a+{2}', 'quantifier_stacked'],
    ['/(?:a*)*', 'quantified_empty'],
    ['/(?:a?b?)+', 'quantified_empty'],
    ['/(?<1x>a)', 'capture_name_invalid'],
    ['/(?<a-b>a)', 'capture_name_invalid'],
    ['/(?<>a)', 'capture_name_invalid'],
    ['/(?<a>x)/(?<a>y)', 'capture_duplicate'],
    ['/(?:(?<a>x)|y)', 'capture_not_mandatory'],
    ['/(?<a>x)?', 'capture_not_mandatory'],
    ['/(?:(?<a>x))+', 'capture_not_mandatory'],
    ['/(?<a>x(?<b>y))', 'capture_nested'],
    ['/(?<a>x*)', 'capture_may_be_empty'],
    ['/(?<a>(?:x|y)?)', 'capture_may_be_empty'],
    ['/(?<a>x)(?<b>x)(?<c>x)(?<d>x)(?<e>x)(?<f>x)(?<g>x)(?<h>x)(?<i>x)', 'capture_too_many'],
    [`/${'[a-z]{0,2000}'.repeat(5)}`, 'pattern_too_large'],
    ['/(?:[a-z]{200}x){64}', 'pattern_too_large'],
  ];
  for (const [src, code] of REFUSED) {
    it(`refuses ${JSON.stringify(src)} with ${code}`, () => {
      expect(codeOf(src)).toBe(code);
    });
  }

  it('every path-dialect code except the label-only ones is exercised above', () => {
    const LABEL_ONLY: readonly PatternProblemCode[] = ['label_dot', 'class_negated', 'capture_in_label', 'label_may_be_empty'];
    const seen = new Set(REFUSED.map(([, c]) => c));
    for (const c of PATTERN_PROBLEM_CODES) if (!LABEL_ONLY.includes(c)) expect(seen.has(c), c).toBe(true);
  });

  it('a refusal is a closed code only: no part of the source is echoed', () => {
    const CANARY = 'cAnArYz';
    for (const src of [`/${CANARY}|x`, `/(?<${CANARY}>a`, `/${CANARY}.*`, `/(?=${CANARY})`, `/[${CANARY}/]`]) {
      const r = compilePattern(src, 'path');
      expect(r.ok).toBe(false);
      expect(JSON.stringify(r)).not.toContain(CANARY);
      expect(Object.keys(r).sort()).toEqual(['code', 'ok']);
    }
  });
});

describe('anchoring is added by the compiler', () => {
  it('matches the whole input only: no prefix, suffix or newline trick', () => {
    const p = compiled('/v1\\.0/me/messages');
    for (const s of ['/v1.0/me/messages/x', 'x/v1.0/me/messages', '/v1.0/me/messages\n', '\n/v1.0/me/messages',
      '/v1.0/me/messages\r\n', '/v1.0/me/messages\u2028', '/v1.0/me/messages/../../x', '/v1.0/me/messagesX', '']) {
      expect(patternMatches(p, s), JSON.stringify(s)).toBe(false);
    }
    expect(patternMatches(p, '/v1.0/me/messages')).toBe(true);
  });

  it('an alternation can only appear inside a group, so it never escapes the anchors', () => {
    expect(codeOf('/inbox|/anything')).toBe('alternation_top_level');
    const p = compiled('/(?:inbox|drafts)');
    expect(patternMatches(p, '/inbox')).toBe(true);
    expect(patternMatches(p, '/inboxx')).toBe(false);
    expect(patternMatches(p, 'x/drafts')).toBe(false);
  });

  it('a class never crosses a segment, so [^…] cannot reach a second segment', () => {
    const p = compiled('/a/[^/]+');
    expect(patternMatches(p, '/a/b')).toBe(true);
    expect(patternMatches(p, '/a/b/c')).toBe(false);
  });

  it('non-ASCII input never matches, even under a negated class', () => {
    const p = compiled('/[^/]+');
    expect(patternMatches(p, '/abc')).toBe(true);
    expect(patternMatches(p, '/abа')).toBe(false);
    expect(patternMatches(p, '/ab\u{1F600}')).toBe(false);
  });

  it('compiled patterns are frozen and unforgeable', () => {
    const p = compiled('/(?<a>[a-z]+)');
    expect(Object.isFrozen(p)).toBe(true);
    expect(Object.isFrozen(p.captures)).toBe(true);
    const forged = { dialect: 'path', captures: ['a'], weight: 3 } as CompiledPattern;
    expect(execPattern(forged, '/abc')).toEqual({ captures: null, steps: 0 });
  });
});

describe('linear time: a step bound at the maximum path length for every allowed construct', () => {
  // Shapes that make a backtracking engine exponential or quadratic; the VM's step count stays within
  // (n + 1) × 4 × program size, and the wall-clock time stays small.
  const SHAPES: readonly [string, (n: number) => string][] = [
    ['/(?:[a-z]+)+!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/(?:[a-z]+[a-z]*)+!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/(?:a|a)+!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/(?:a|ab|b)+!', (n) => `/${'ab'.repeat((n - 1) >> 1)}`],
    ['/(?:[a-z]{1,64})+!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/[a-z]*[a-z]*[a-z]*[a-z]*!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/a{0,64}a{0,64}a{0,64}!', (n) => `/${'a'.repeat(Math.min(n - 1, 192))}`],
    ['/[^/]+\\.ics', (n) => `/${'.'.repeat(n - 1)}`],
    ['/(?<a>[^/]+)/(?<b>[^/]+)/(?<c>[^/]+)!', (n) => `/${'a/'.repeat((n - 2) >> 1)}`],
    ['/(?:(?:a|b)(?:a|b)?)+c', (n) => `/${'ab'.repeat((n - 1) >> 1)}`],
    ['/\\d{1,3}(?:%[0-9A-F]{2}|[a-z])+!', (n) => `/1${'%41'.repeat((n - 2) / 3 | 0)}`],
    // Counted repetitions of one class (a counter, never expanded), as the DAV and Graph manifests write them.
    ['/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
      (n) => `/1/calendars/a/${'.ics'.repeat((n - 15) >> 2)}`],
    ["/v1\\.0/me/messages/(?<m>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})/\\$value", (n) => `/v1.0/me/messages/${'a'.repeat(n - 18)}`],
    ['/[a-z]{0,2047}[a-z]{0,2047}!', (n) => `/${'a'.repeat(n - 1)}`],
    ['/[a-z]{1,64}(?:[a-z]{1,64})+!', (n) => `/${'a'.repeat(n - 1)}`],
  ];
  for (const [src, mk] of SHAPES) {
    it(`${src.slice(0, 60)} on a ${MAX_PATHNAME}-character input`, () => {
      const p = compiled(src);
      expect(p.weight).toBeLessThanOrEqual(MAX_WEIGHT);
      const input = mk(MAX_PATHNAME).slice(0, MAX_PATHNAME);
      const t0 = Date.now();
      const run = execPattern(p, input);
      const ms = Date.now() - t0;
      expect(run.steps).toBeLessThanOrEqual((input.length + 1) * 4 * p.weight);
      expect(ms).toBeLessThan(3000);
    });
  }

  it('a counted repetition agrees with the RegExp engine at its bounds', () => {
    const src = '/(?<id>[a-z]{2,5})(?<rest>[a-z.]{1,3})?\\.x'.replace('(?<rest>', '(?:');
    const p = compiled(src);
    for (const s of ['/ab.x', '/abcde.x', '/abcdef.x', '/abcdefgh.x', '/abcdefghi.x', '/a.x', '/ab...x', '/abcde....x']) {
      expect(vm(p, s), s).toEqual(reference(src, s));
    }
    const big = compiled('/[0-9]{1,20}/x');
    expect(patternMatches(big, `/${'1'.repeat(20)}/x`)).toBe(true);
    expect(patternMatches(big, `/${'1'.repeat(21)}/x`)).toBe(false);
    const wide = compiled('/[a-z]{0,2047}');
    expect(patternMatches(wide, `/${'a'.repeat(2047)}`)).toBe(true);
    expect(patternMatches(wide, `/${'a'.repeat(2048)}`)).toBe(false);
  });

  it('steps grow linearly with the input length (doubling the input at most doubles the steps, plus slack)', () => {
    const p = compiled('/(?:[a-z]+[a-z]*)+!');
    const s1 = execPattern(p, `/${'a'.repeat(511)}`).steps;
    const s2 = execPattern(p, `/${'a'.repeat(1023)}`).steps;
    const s4 = execPattern(p, `/${'a'.repeat(2047)}`).steps;
    expect(s2 / s1).toBeLessThan(2.2);
    expect(s4 / s2).toBeLessThan(2.2);
  });

  it('a pattern near the weight limit on the longest path stays within the bound', () => {
    const src = `/${'[a-z]{0,2040}'.repeat(3)}!`;
    const p = compiled(src);
    expect(p.weight).toBeGreaterThan(6000);
    expect(p.weight).toBeLessThanOrEqual(MAX_WEIGHT);
    const input = `/${'a'.repeat(MAX_PATHNAME - 1)}`;
    const run = execPattern(p, input);
    expect(run.captures).toBeNull();
    expect(run.steps).toBeLessThanOrEqual((input.length + 1) * 4 * p.weight);
  });

  it('a group expansion is limited by MAX_PROGRAM instructions', () => {
    expect(codeOf(`/${'(?:a|b)'.repeat(MAX_PROGRAM)}`)).toBe('pattern_too_long');
    expect(codeOf('/(?:(?:a|b)(?:c|d)(?:e|f)(?:g|h)){64}')).toBe('pattern_too_large');
  });
});

describe('pattern intersection (used for the exactly-one-route rule)', () => {
  it('finds a common input when one exists, and none when the languages are disjoint', () => {
    const ev = compiled('/[0-9]+/calendars/(?<owner>[^/]+)/(?<item>[^/]+\\.ics)');
    expect(patternsIntersect(ev, compiled('/[0-9]+/calendars/[^/]+/[^/]+'))).toBe(true);
    expect(patternsIntersect(ev, compiled('/[0-9]+/calendars/[^/]+/'))).toBe(false);
    expect(patternsIntersect(compiled('/m/[a-z]+'), compiled('/m/(?:inbox|drafts)'))).toBe(true);
    expect(patternsIntersect(compiled('/m/[a-z]+'), compiled('/m/[0-9]+'))).toBe(false);
    expect(patternsIntersect(compiled('/m/[^/]+'), compiled('/m/[^/]+/\\$value'))).toBe(false);
    expect(patternsIntersect(compiled('/a(?:b)?'), compiled('/ab?'))).toBe(true);
  });
  it('returns null (undecided, treated as overlapping) when the budget is exhausted', () => {
    expect(patternsIntersect(compiled('/[a-z]{30}x'), compiled('/[a-z]{30}y'), PATH_ALPHABET, 10)).toBeNull();
    expect(patternsIntersect(compiled('/[a-z]{30}x'), compiled('/[a-z]{30}y'))).toBe(false);
  });
  it('counted repetitions: lower bounds are exact, upper bounds are over-approximated (fails closed)', () => {
    expect(patternsIntersect(compiled('/[a-z]{3}'), compiled('/[a-z]{1,2}'))).toBe(true);   // the upper bound is ignored
    expect(patternsIntersect(compiled('/[a-z]{3}/'), compiled('/[a-z]{1,2}x'))).toBe(false);
    const ev = '/[0-9]{1,20}/c/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])';
    expect(patternsIntersect(compiled(ev), compiled(ev))).toBe(true);
    expect(patternsIntersect(compiled(ev), compiled('/[0-9]{1,20}/c/[^/]+/'))).toBe(false);
  });
});

// =====================================================================================================================
// Hosts

const DAV_HOSTS: readonly CompiledHost[] = (() => {
  const a = compileHostDecl({ fixed: 'caldav.icloud.com' }, PUBLIC);
  const b = compileHostDecl({ labels: 'p[0-9]{1,3}-caldav', suffix: 'icloud.com' }, PUBLIC);
  if (!a.ok || !b.ok) throw new Error('fixture');
  return [a.host, b.host];
})();
function davSet() {
  const r = bindHostSet(DAV_HOSTS[0]!, [DAV_HOSTS[1]!], null, {}, PUBLIC);
  if (!r.ok) throw new Error('fixture');
  return r.set;
}

describe('host label patterns', () => {
  const REFUSED: readonly [string, PatternProblemCode][] = [
    ['.*', 'label_dot'],
    ['p[0-9]+.evil', 'label_dot'],
    ['p\\.x', 'label_dot'],
    ['[^x]+', 'class_negated'],
    ['[^.]+', 'class_negated'],
    ['a|evil\\.com', 'alternation_top_level'],
    ['p1|[a-z]+', 'alternation_top_level'],
    ['\\w+', 'escape_unsupported'],
    ['\\W', 'escape_unsupported'],
    ['\\S+', 'escape_unsupported'],
    ['\\s', 'escape_unsupported'],
    ['\\D+', 'escape_unsupported'],
    ['[a-z.]+', 'char_not_allowed'],
    ['[a-z_]+', 'char_not_allowed'],
    ['P[0-9]+', 'char_not_allowed'],
    ['[A-Z]+', 'char_not_allowed'],
    ['a/b', 'char_not_allowed'],
    ['a:443', 'char_not_allowed'],
    ['(?<x>a)', 'capture_in_label'],
    ['a*', 'label_may_be_empty'],
    ['(?:p[0-9])?', 'label_may_be_empty'],
    ['^p1', 'anchor'],
    [`${'a'.repeat(130)}`, 'pattern_too_long'],
  ];
  for (const [src, code] of REFUSED) {
    it(`refuses ${src} with ${code}`, () => {
      expect(codeOf(src, 'label')).toBe(code);
      const h = compileHostDecl({ labels: src, suffix: 'icloud.com' }, PUBLIC);
      expect(h).toEqual({ ok: false, code: 'host_label_pattern_invalid', pattern: code });
    });
  }

  it('accepts the CalDAV partition pattern and the label alphabet only', () => {
    expect(codeOf('p[0-9]{1,3}-caldav', 'label')).toBe('ok');
    expect(codeOf('p\\d{1,3}-(?:caldav|contacts)', 'label')).toBe('ok');
    expect(codeOf('[a-z0-9-]+', 'label')).toBe('ok');
    expect(LABEL_ALPHABET).toBe('abcdefghijklmnopqrstuvwxyz0123456789-');
  });
});

describe('host declarations', () => {
  const FIXED_REFUSED: readonly [unknown, string][] = [
    ['CalDAV.icloud.com', 'host_fixed_invalid'],
    ['caldav.icloud.com.', 'host_fixed_invalid'],
    ['caldav.icloud.com:443', 'host_fixed_invalid'],
    ['user@caldav.icloud.com', 'host_fixed_invalid'],
    ['127.0.0.1', 'host_fixed_invalid'],
    ['127.1', 'host_fixed_invalid'],
    ['0x7f.0x1', 'host_fixed_invalid'],
    ['127.0.0.0x1', 'host_fixed_invalid'],
    ['0x7f000001', 'host_fixed_invalid'],
    ['2130706433', 'host_fixed_invalid'],
    ['0177.0.0.1', 'host_fixed_invalid'],
    ['a.0x', 'host_fixed_invalid'],
    ['[::1]', 'host_fixed_invalid'],
    ['::1', 'host_fixed_invalid'],
    ['localhost', 'host_fixed_invalid'],
    ['com', 'host_fixed_invalid'],
    ['a..b.com', 'host_fixed_invalid'],
    ['-a.com', 'host_fixed_invalid'],
    [`${'a'.repeat(64)}.com`, 'host_fixed_invalid'],
    ['dav.іcloud.com', 'host_fixed_invalid'],
    ['dav.example.com/x', 'host_fixed_invalid'],
    [' dav.example.com', 'host_fixed_invalid'],
    ['', 'host_fixed_invalid'],
    [7, 'host_fixed_invalid'],
    ['x.localhost', 'host_fixed_forbidden'],
    ['nas.local', 'host_fixed_forbidden'],
    ['db.internal', 'host_fixed_forbidden'],
    ['1.0.0.127.in-addr.arpa', 'host_fixed_forbidden'],
    ['evil.workers.dev', 'host_fixed_forbidden'],
    [PUBLIC, 'host_fixed_forbidden'],
    [`api.${PUBLIC}`, 'host_fixed_forbidden'],
  ];
  for (const [host, code] of FIXED_REFUSED) {
    it(`refuses fixed host ${JSON.stringify(host)}`, () => {
      expect(compileHostDecl({ fixed: host }, PUBLIC)).toEqual({ ok: false, code });
    });
  }

  it('refuses malformed declarations, short or forbidden suffixes and bad setting names', () => {
    expect(compileHostDecl(null, PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    expect(compileHostDecl({ fixed: 'a.example.com', setting: 'root' }, PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    expect(compileHostDecl({ labels: 'p1' }, PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    expect(compileHostDecl({ fixed: 'a.example.com', extra: 1 }, PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    expect(compileHostDecl([], PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    expect(compileHostDecl({ labels: 'p1', suffix: 'com' }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_too_short' });
    expect(compileHostDecl({ labels: 'p1', suffix: 7 }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_invalid' });
    expect(compileHostDecl({ labels: 'p1', suffix: 'ICLOUD.com' }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_invalid' });
    expect(compileHostDecl({ labels: 'p1', suffix: 'icloud.com.' }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_invalid' });
    expect(compileHostDecl({ labels: 'p1', suffix: '10.0.0.1' }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_invalid' });
    expect(compileHostDecl({ labels: 'p1', suffix: 'workers.dev' }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_forbidden' });
    expect(compileHostDecl({ labels: 'p1', suffix: PUBLIC }, PUBLIC)).toEqual({ ok: false, code: 'host_suffix_forbidden' });
    expect(compileHostDecl({ setting: '1root' }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_name_invalid' });
    expect(compileHostDecl({ setting: '__proto__' }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_name_invalid' });
    expect(compileHostDecl({ fixed: 'caldav.icloud.com' }, PUBLIC)).toEqual({ ok: true, host: { kind: 'fixed', host: 'caldav.icloud.com' } });
    expect(compileHostDecl({ setting: 'root' }, PUBLIC)).toEqual({ ok: true, host: { kind: 'setting', setting: 'root' } });
  });

  it('accepts a valid punycode name as a fixed host (the URL parser leaves it unchanged)', () => {
    expect(compileHostDecl({ fixed: 'xn--bcher-kva.example' }, PUBLIC).ok).toBe(true);
  });

  it('host problems never echo the value', () => {
    const CANARY = 'canary-q7';
    for (const d of [{ fixed: `${CANARY}.localhost` }, { fixed: `${CANARY}..com` }, { labels: `${CANARY}.*`, suffix: 'icloud.com' },
      { labels: 'p1', suffix: `${CANARY}` }, { setting: `${CANARY}!` }]) {
      expect(JSON.stringify(compileHostDecl(d, PUBLIC))).not.toContain(CANARY);
    }
  });
});

describe('host matching: adversarial corpus', () => {
  const set = davSet();
  const ACCEPTED = ['caldav.icloud.com', 'p01-caldav.icloud.com', 'p1-caldav.icloud.com', 'p123-caldav.icloud.com'];
  const REFUSED: readonly [unknown, string][] = [
    ['CALDAV.icloud.com', 'host_malformed'],
    ['P01-caldav.icloud.com', 'host_malformed'],
    ['caldav.icloud.com.', 'host_malformed'],
    ['p01-caldav.icloud.com.', 'host_malformed'],
    ['p01-caldav.icloud.com:443', 'host_malformed'],
    ['user@p01-caldav.icloud.com', 'host_malformed'],
    ['user:pw@p01-caldav.icloud.com', 'host_malformed'],
    ['https://p01-caldav.icloud.com', 'host_malformed'],
    ['p01-caldav.icloud.com/', 'host_malformed'],
    ['p01-caldav.icloud.com#x', 'host_malformed'],
    ['p01-caldav.icloud.com?x', 'host_malformed'],
    ['p01-caldav..icloud.com', 'host_malformed'],
    ['.p01-caldav.icloud.com', 'host_malformed'],
    [' p01-caldav.icloud.com', 'host_malformed'],
    ['p01-caldav.icloud.com\n', 'host_malformed'],
    ['p01-caldav.icloud.com\u0000', 'host_malformed'],
    ['p01-caldav.іcloud.com', 'host_malformed'],
    ['p01-caldav.icloud.coм', 'host_malformed'],
    ['[::1]', 'host_malformed'],
    ['::1', 'host_malformed'],
    ['[::ffff:127.0.0.1]', 'host_malformed'],
    ['127.0.0.1', 'host_malformed'],
    ['127.1', 'host_malformed'],
    ['0177.0.0.1', 'host_malformed'],
    ['0x7f.0x1', 'host_malformed'],
    ['0x7f000001', 'host_malformed'],
    ['2130706433', 'host_malformed'],
    ['127.0.0.0x1', 'host_malformed'],
    ['p01-caldav.0x', 'host_malformed'],
    ['', 'host_malformed'],
    [null, 'host_malformed'],
    [['p01-caldav.icloud.com'], 'host_malformed'],
    [`${'a'.repeat(64)}.icloud.com`, 'host_malformed'],
    ['localhost', 'host_malformed'],
    ['p01-caldav.local', 'host_forbidden'],
    ['x.workers.dev', 'host_forbidden'],
    [`p01-caldav.${PUBLIC}`, 'host_forbidden'],
    ['icloud.com', 'host_not_declared'],
    ['p1234-caldav.icloud.com', 'host_not_declared'],
    ['p-caldav.icloud.com', 'host_not_declared'],
    ['p01-caldav.evil.com', 'host_not_declared'],
    ['p01-caldav.icloud.com.evil.com', 'host_not_declared'],
    ['x.p01-caldav.icloud.com', 'host_not_declared'],
    ['p01-caldav.x.icloud.com', 'host_not_declared'],
    ['p01-caldavicloud.com', 'host_not_declared'],
    ['evilicloud.com', 'host_not_declared'],
    ['p01-contacts.icloud.com', 'host_not_declared'],
    ['caldav.icloud.com.evil.com', 'host_not_declared'],
  ];
  it('refuses reserved-hyphen (punycode) labels from a pattern', () => {
    // Refused either by the owner-host rule (the URL parser rewrites or rejects it) or by the reserved-hyphen rule.
    expect(matchHost(set, 'xn--p01-caldav.icloud.com')).not.toBeNull();
    expect(matchHost(set, 'p0--caldav.icloud.com')).toBe('host_not_declared');
  });
  it('accepts the entry host and pattern matches', () => {
    for (const h of ACCEPTED) expect(matchHost(set, h), h).toBeNull();
  });
  for (const [h, rule] of REFUSED) {
    it(`refuses ${JSON.stringify(h)} (${rule})`, () => {
      expect(matchHost(set, h)).toBe(rule);
    });
  }

  it('a broad label pattern still matches exactly one label in front of its suffix', () => {
    const b = compileHostDecl({ labels: '[a-z0-9-]+', suffix: 'example.com' }, PUBLIC);
    const e = compileHostDecl({ fixed: 'api.example.org' }, PUBLIC);
    if (!b.ok || !e.ok) throw new Error('fixture');
    const r = bindHostSet(e.host, [b.host], null, {}, PUBLIC);
    if (!r.ok) throw new Error('fixture');
    expect(matchHost(r.set, 'abc.example.com')).toBeNull();
    expect(matchHost(r.set, 'a.b.example.com')).toBe('host_not_declared');
    expect(matchHost(r.set, 'example.com')).toBe('host_not_declared');
    expect(matchHost(r.set, '.example.com')).toBe('host_malformed');
    expect(matchHost(r.set, 'ab--c.example.com')).toBe('host_not_declared');
    expect(matchHost(r.set, 'xn--80ak6aa92e.example.com')).not.toBeNull();
    expect(matchHost(r.set, '1.example.com')).toBeNull();
    expect(matchHost(r.set, 'example.com.example.com')).toBe('host_not_declared');
  });

  it('the shape rule alone', () => {
    expect(hostShapeOk('a.b')).toBe(true);
    expect(hostShapeOk('a')).toBe(false);
    expect(hostShapeOk('A.b')).toBe(false);
    expect(hostShapeOk(`${'a.'.repeat(125)}ab`)).toBe(true);
    expect(hostShapeOk(`${'a.'.repeat(126)}ab`)).toBe(false);
    expect(hostAcceptable('1.2.3.4', PUBLIC)).toBe('host_malformed');
  });
});

describe('setting-derived and extra hosts', () => {
  const entry = compileHostDecl({ setting: 'root' }, PUBLIC);
  if (!entry.ok) throw new Error('fixture');
  it('resolves a setting to an exact host passing the owner-host rules', () => {
    const r = bindHostSet(entry.host, [], 'extraHosts', { root: 'dav.example.org', extraHosts: ['p2.example.org'] }, PUBLIC);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.set.entry).toBe('dav.example.org');
    expect(r.set.exact).toEqual(['dav.example.org', 'p2.example.org']);
    expect(matchHost(r.set, 'p2.example.org')).toBeNull();
    expect(matchHost(r.set, 'p3.example.org')).toBe('host_not_declared');
    expect(Object.isFrozen(r.set)).toBe(true);
  });
  const BAD: readonly [unknown, HostProblem][] = [
    [{}, 'host_setting_missing'],
    [Object.create({ root: 'dav.example.org' }), 'host_setting_missing'],
    [null, 'host_setting_missing'],
    [{ root: '127.0.0.1' }, 'host_setting_invalid'],
    [{ root: 'DAV.example.org' }, 'host_setting_invalid'],
    [{ root: 'dav.example.org:8443' }, 'host_setting_invalid'],
    [{ root: 'dav.example.org.' }, 'host_setting_invalid'],
    [{ root: 42 }, 'host_setting_invalid'],
    [{ root: 'x.workers.dev' }, 'host_setting_forbidden'],
    [{ root: PUBLIC }, 'host_setting_forbidden'],
    [{ root: 'dav.example.org', extraHosts: 'p2.example.org' }, 'host_extras_invalid'],
    [{ root: 'dav.example.org', extraHosts: ['P2.example.org'] }, 'host_extras_invalid'],
    [{ root: 'dav.example.org', extraHosts: ['10.0.0.1'] }, 'host_extras_invalid'],
    [{ root: 'dav.example.org', extraHosts: ['a.local'] }, 'host_setting_forbidden'],
    [{ root: 'dav.example.org', extraHosts: Array.from({ length: MAX_EXTRA_HOSTS + 1 }, (_, i) => `p${i}.example.org`) }, 'host_extras_too_many'],
  ];
  type HostProblem = (typeof HOST_PROBLEM_CODES)[number];
  for (const [settings, code] of BAD) {
    it(`fails closed with ${code}`, () => {
      const r = bindHostSet(entry.host, [], 'extraHosts', settings, PUBLIC);
      expect(r).toEqual({ ok: false, code });
    });
  }
  it('a bind problem never echoes the setting value', () => {
    const r = bindHostSet(entry.host, [], 'extraHosts', { root: 'canary-z9.localhost' }, PUBLIC);
    expect(JSON.stringify(r)).not.toContain('canary');
  });
});

describe('URL-valued host settings (a setting holds a bare hostname OR an https URL)', () => {
  const entry = compileHostDecl({ setting: 'root' }, PUBLIC);
  if (!entry.ok) throw new Error('fixture');
  const bind = (root: unknown): ReturnType<typeof bindHostSet> => bindHostSet(entry.host, [], 'extraHosts', { root }, PUBLIC);

  for (const [value, host] of [
    ['https://dav.example.org', 'dav.example.org'],
    ['https://dav.example.org/', 'dav.example.org'],
    ['https://dav.example.org/remote.php/dav/', 'dav.example.org'],
    ['https://a.b.example.org/x/y', 'a.b.example.org'],
  ] as const) {
    it(`takes the host from ${value}`, () => {
      const r = bind(value);
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(r.set.entry).toBe(host);
        expect(r.set.exact).toEqual([host]);
        expect(matchHost(r.set, host)).toBeNull();
        expect(matchHost(r.set, `x.${host}`)).toBe('host_not_declared');
      }
    });
  }

  const BAD: readonly [string, unknown, 'host_setting_invalid' | 'host_setting_forbidden'][] = [
    ['http scheme', 'http://dav.example.org/', 'host_setting_invalid'],
    ['upper-case scheme', 'HTTPS://dav.example.org/', 'host_setting_invalid'],
    ['scheme-relative', '//dav.example.org/', 'host_setting_invalid'],
    ['userinfo', 'https://user:pw@dav.example.org/', 'host_setting_invalid'],
    ['userinfo, user only', 'https://user@dav.example.org/', 'host_setting_invalid'],
    ['port 8443', 'https://dav.example.org:8443/', 'host_setting_invalid'],
    ['default port spelled out', 'https://dav.example.org:443/', 'host_setting_invalid'],
    ['empty port', 'https://dav.example.org:/', 'host_setting_invalid'],
    ['query', 'https://dav.example.org/?a=1', 'host_setting_invalid'],
    ['fragment', 'https://dav.example.org/#f', 'host_setting_invalid'],
    ['query without a path', 'https://dav.example.org?a=1', 'host_setting_invalid'],
    ['empty host', 'https:///x', 'host_setting_invalid'],
    ['scheme only', 'https://', 'host_setting_invalid'],
    ['IPv4 literal', 'https://127.0.0.1/', 'host_setting_invalid'],
    ['IPv4 hex spelling', 'https://0x7f.0x1/', 'host_setting_invalid'],
    ['IPv4 short spelling', 'https://127.1/', 'host_setting_invalid'],
    ['IPv6 literal', 'https://[::1]/', 'host_setting_invalid'],
    ['single label', 'https://intranet/', 'host_setting_invalid'],
    ['upper-case host', 'https://DAV.example.org/', 'host_setting_invalid'],
    ['trailing dot', 'https://dav.example.org./', 'host_setting_invalid'],
    ['space in the path', 'https://dav.example.org/a b', 'host_setting_invalid'],
    ['control character in the path', 'https://dav.example.org/a\u0001b', 'host_setting_invalid'],
    ['control character in the host', 'https://dav.example.org\u0000/', 'host_setting_invalid'],
    ['non-ASCII in the path', 'https://dav.example.org/café', 'host_setting_invalid'],
    ['oversized', `https://dav.example.org/${'a'.repeat(2048)}`, 'host_setting_invalid'],
    ['the worker’s own hostname', `https://${PUBLIC}/`, 'host_setting_forbidden'],
    ['a name under the worker’s hostname', `https://x.${PUBLIC}/`, 'host_setting_forbidden'],
    ['workers.dev', 'https://x.workers.dev/', 'host_setting_forbidden'],
    ['localhost', 'https://localhost/', 'host_setting_forbidden'],
    ['.local', 'https://printer.local/', 'host_setting_forbidden'],
    ['a URL in an array', ['https://dav.example.org/'], 'host_setting_invalid'],
  ];
  for (const [what, value, code] of BAD) {
    it(`refuses ${what} with ${code}`, () => {
      expect(bind(value)).toEqual({ ok: false, code });
    });
  }

  it('refuses a URL entry in the extras list', () => {
    const r = bindHostSet(entry.host, [], 'extraHosts', { root: 'https://dav.example.org/', extraHosts: ['https://p2.example.org/'] }, PUBLIC);
    expect(r).toEqual({ ok: false, code: 'host_extras_invalid' });
  });

  it('the bare-hostname form still works next to the URL form', () => {
    const r = bind('dav.example.org');
    expect(r.ok && r.set.entry).toBe('dav.example.org');
  });

  it('a refusal never echoes the value', () => {
    for (const v of ['https://canary-q7.example.org:8443/canary-q7', 'https://u:canary-q7@dav.example.org/', 'http://canary-q7.example.org/']) {
      expect(JSON.stringify(bind(v))).not.toContain('canary');
    }
  });
});

describe('IMAP and SMTP hosts bind as bare hostnames only (no URL form at bind time)', () => {
  const hosts = (): Promise<typeof import('../../../src/gateway/hosts')> => import('../../../src/gateway/hosts');
  const setting = compileHostDecl({ setting: 'imapHost' }, PUBLIC);
  if (!setting.ok) throw new Error('fixture');
  const fixed = compileHostDecl({ fixed: 'imap.mail.me.com' }, PUBLIC);
  if (!fixed.ok) throw new Error('fixture');

  it('a bare hostname setting binds to exactly that name, as the endpoint form does; a fixed host binds as declared', async () => {
    const { bindMailHost } = await hosts();
    expect(bindMailHost(setting.host, { imapHost: 'imap.example.org' }, PUBLIC)).toEqual({ ok: true, host: 'imap.example.org' });
    const viaSet = bindHostSet(setting.host, [], null, { imapHost: 'imap.example.org' }, PUBLIC);
    expect(viaSet.ok && viaSet.set.entry).toBe('imap.example.org');
    expect(bindMailHost(fixed.host, {}, PUBLIC)).toEqual({ ok: true, host: 'imap.mail.me.com' });
  });

  const URLS: readonly [string, string, 'host_setting_invalid'][] = [
    ['an https URL with a path', 'https://imap.example.org/', 'host_setting_invalid'],
    ['an https URL without a path', 'https://imap.example.org', 'host_setting_invalid'],
    ['an https URL with a deeper path', 'https://imap.example.org/a/b', 'host_setting_invalid'],
    ['an https URL of the worker hostname', `https://${PUBLIC}/`, 'host_setting_invalid'],
    ['an https URL of localhost', 'https://app.localhost/', 'host_setting_invalid'],
    ['an http URL', 'http://imap.example.org/', 'host_setting_invalid'],
    ['an imaps URL', 'imaps://imap.example.org:993', 'host_setting_invalid'],
    ['an upper-case scheme', 'HTTPS://imap.example.org/', 'host_setting_invalid'],
    ['a host with a port', 'imap.example.org:993', 'host_setting_invalid'],
    ['a host with userinfo', 'u@imap.example.org', 'host_setting_invalid'],
    ['a scheme-relative URL', '//imap.example.org', 'host_setting_invalid'],
  ];
  for (const [what, v, code] of URLS) {
    it(`refuses ${what} with ${code}`, async () => {
      const { bindMailHost } = await hosts();
      expect(bindMailHost(setting.host, { imapHost: v }, PUBLIC)).toEqual({ ok: false, code });
    });
  }

  it('the same https value still binds through the endpoint form (the URL form is only for endpoint settings)', () => {
    const r = bindHostSet(setting.host, [], null, { imapHost: 'https://imap.example.org/' }, PUBLIC);
    expect(r.ok && r.set.entry).toBe('imap.example.org');
  });

  it('keeps the bare-name rules: missing, forbidden and malformed settings, with closed codes only', async () => {
    const { bindMailHost } = await hosts();
    expect(bindMailHost(setting.host, {}, PUBLIC)).toEqual({ ok: false, code: 'host_setting_missing' });
    expect(bindMailHost(setting.host, { imapHost: PUBLIC }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_forbidden' });
    expect(bindMailHost(setting.host, { imapHost: 'db.internal' }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_forbidden' });
    expect(bindMailHost(setting.host, { imapHost: 'mailhost' }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_invalid' });
    expect(bindMailHost(setting.host, { imapHost: 993 }, PUBLIC)).toEqual({ ok: false, code: 'host_setting_invalid' });
    const pattern = compileHostDecl({ labels: 'p[0-9]{1,3}', suffix: 'example.org' }, PUBLIC);
    if (!pattern.ok) throw new Error('fixture');
    expect(bindMailHost(pattern.host, {}, PUBLIC)).toEqual({ ok: false, code: 'host_decl_invalid' });
    for (const [, v] of URLS) {
      const r = bindMailHost(setting.host, { imapHost: v }, PUBLIC);
      if (!r.ok) expect(HOST_PROBLEM_CODES).toContain(r.code);
    }
  });

  it('a refusal never echoes the value', async () => {
    const { bindMailHost } = await hosts();
    for (const v of ['https://canary-q9.example.org/', 'https://canary-q9.example.org/canary-q9', 'canary-q9.example.org:993', 'https://u:canary-q9@imap.example.org/']) {
      expect(JSON.stringify(bindMailHost(setting.host, { imapHost: v }, PUBLIC))).not.toContain('canary');
    }
  });
});

// =====================================================================================================================
// D4c-mail-1 "realm" (plan §2.9 item 3): the dialect compiler, the VM and the intersection decide with the built-ins
// captured at load (src/core/intrinsics.ts), never the live ones. Each case replaces a LIVE built-in synchronously, runs
// the matcher where the replacement would change the answer had it been looked up, restores it in a `finally` before any
// assertion, and checks a control showing the replacement was in effect. The file ends by asserting the realm is clean.

const pristineDefine = Object.defineProperty;
const pristineDescriptor = Object.getOwnPropertyDescriptor;
const pristineDelete = Reflect.deleteProperty;
function withLive<T>(holder: object, key: PropertyKey, value: unknown, during: () => T): T {
  const saved = pristineDescriptor(holder, key);
  if (saved !== undefined && saved.configurable !== true) throw new Error(`not replaceable: ${String(key)}`);
  try {
    pristineDefine(holder, key, saved !== undefined && 'value' in saved ? { ...saved, value }
      : { value, writable: true, enumerable: saved?.enumerable ?? false, configurable: true });
    return during();
  } finally {
    if (saved === undefined) pristineDelete(holder, key);
    else pristineDefine(holder, key, saved);
  }
}
const GLOBAL = globalThis as unknown as Record<string, unknown>;

describe('the matcher uses the captured built-ins, not the live ones (realm hardening)', () => {
  const SRC = '/a/(?<id>[a-z]{2,4})/(?:x|yy)+';
  const p = compiled(SRC);

  it('Set.prototype.has / add replaced: the VM and the intersection answer as before', () => {
    const want = vm(p, '/a/abc/xyyx');
    const r = withLive(Set.prototype, 'has', () => true, () => ({ control: new Set().has(1), run: vm(p, '/a/abc/xyyx'),
      meet: patternsIntersect(p, compiled('/a/[a-z]+/x')), apart: patternsIntersect(p, compiled('/b/[a-z]+')) }));
    expect(r.control).toBe(true);
    expect(r.run).toEqual(want);
    expect(want).toEqual({ id: 'abc' });
    expect(r.meet).toBe(true);
    expect(r.apart).toBe(false);
    const a = withLive(Set.prototype, 'add', function (this: Set<unknown>) { return this; }, () => ({ run: vm(p, '/a/abc/xyyx'), meet: patternsIntersect(p, compiled('/a/[a-z]+/x')) }));
    expect(a.run).toEqual(want);
    expect(a.meet).toBe(true);
  });

  it('WeakMap.prototype.get replaced: a compiled pattern is still known to the VM', () => {
    const r = withLive(WeakMap.prototype, 'get', () => undefined, () => ({ control: new WeakMap([[p, 1]]).get(p), run: vm(p, '/a/ab/x') }));
    expect(r.control).toBeUndefined();
    expect(r.run).toEqual({ id: 'ab' });
  });

  it('Map.prototype.get / set replaced: the intersection memo is unaffected', () => {
    const r = withLive(Map.prototype, 'get', () => [], () => ({ control: new Map().get(1), meet: patternsIntersect(compiled('/a/(?:b|c)+'), compiled('/a/cb')) }));
    expect(r.control).toEqual([]);
    expect(r.meet).toBe(true);
  });

  it('Math.min / Math.floor replaced: counted repetitions and the intersection are unaffected', () => {
    const q = compiled('/[a-z]{2,}/x');
    const r = withLive(Math, 'min', () => 0, () => ({ control: Math.min(3, 4), one: vm(q, '/a/x'), many: vm(q, '/abcdef/x') }));
    expect(r.control).toBe(0);
    expect(r.one).toBeNull();
    expect(r.many).toEqual({});
    const f = withLive(Math, 'floor', () => 0, () => ({ control: Math.floor(7.5), meet: patternsIntersect(p, compiled('/a/zz/yy')) }));
    expect(f.control).toBe(0);
    expect(f.meet).toBe(true);
  });

  it('Int32Array, Array, Number, Boolean and String.fromCharCode replaced: compile and match are unaffected', () => {
    const fake = function () { return { length: 0 }; };
    const r = withLive(GLOBAL, 'Int32Array', fake, () => withLive(GLOBAL, 'Array', fake, () => withLive(GLOBAL, 'Number', () => 99,
      () => withLive(GLOBAL, 'Boolean', () => true, () => withLive(String, 'fromCharCode', () => 'z', () => ({
        control: [Number('2'), String.fromCharCode(0x61), Boolean(0)],
        code: codeOf('/a{2,3}'), bounds: codeOf('/a{2049}'), counted: compiled('/[a-c]{2,3}'), unrooted: codeOf('/?a'),
        cls: codeOf('/[\\d-]'), dot: compiled('/[\\.a]'), run: vm(p, '/a/abcd/yy'),
      }))))));
    expect(r.control).toEqual([99, 'z', true]);
    expect(r.code).toBe('ok');
    expect(r.bounds).toBe('quantifier_bounds');
    expect(r.unrooted).toBe('path_not_rooted');
    expect(r.cls).toBe('ok');
    expect(vm(r.dot, '/.')).toEqual({});
    expect(vm(r.dot, '/z')).toBeNull();
    expect(r.run).toEqual({ id: 'abcd' });
    expect(vm(r.counted, '/ab')).toEqual({});
    expect(vm(r.counted, '/abcd')).toBeNull();
  });

  it('RegExp.prototype.exec replaced: capture names, quantifier bounds and host shapes are still parsed', () => {
    const r = withLive(RegExp.prototype, 'exec', () => null, () => ({
      control: /a/.test('a'), named: codeOf('/(?<id>a)'), badName: codeOf('/(?<1d>a)'), bounds: codeOf('/a{2,3}'),
      shape: hostShapeOk('caldav.example.com'), badShape: hostShapeOk('CalDAV.example.com'),
    }));
    expect(r.control).toBe(false);
    expect(r.named).toBe('ok');
    expect(r.badName).toBe('capture_name_invalid');
    expect(r.bounds).toBe('ok');
    expect(r.shape).toBe(true);
    expect(r.badShape).toBe(false);
  });

  it('Object.freeze replaced: compiled patterns and host results are still frozen', () => {
    const r = withLive(Object, 'freeze', <T,>(x: T): T => x, () => ({ c: compilePattern('/a', 'path'), h: compileHostDecl({ fixed: 'caldav.example.com' }, PUBLIC) }));
    expect(Object.isFrozen(r.c)).toBe(true);
    expect(r.c.ok && Object.isFrozen(r.c.pattern)).toBe(true);
    expect(Object.isFrozen(r.h)).toBe(true);
  });
});

afterAll(() => {
  expect(realmIntact()).toEqual({ intact: true });
});
