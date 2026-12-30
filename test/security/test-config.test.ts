// The vitest pools run on a DERIVED wrangler configuration (SEC-99, P4b): the real wrangler.jsonc minus the one flag the
// Cloudflare vitest plugin cannot run under, `disallow_importable_env`. These tests pin that the derivation changes nothing
// else, and that it refuses to run when the real file lacks the flag or lists it twice (so the tests cannot quietly run
// without the production flag being present in the real file).
import { describe, expect, it } from 'vitest';
import {
  DERIVED_CONFIG_RELATIVE_PATH, PRODUCTION_ONLY_FLAG, deriveWranglerTestConfig, parseJsonc,
} from '../tools/wrangler-test-config';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW: Record<string, string> = {
  ...import.meta.glob('/wrangler.jsonc', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/node_modules/.cache/pyramid-test/wrangler.test.jsonc', { query: '?raw', import: 'default', eager: true }),
};

type Cfg = Record<string, unknown> & { main: string; compatibility_flags: string[] };

const ROOT = '/repo/root';
const real = RAW['/wrangler.jsonc'];
if (real === undefined) throw new Error('could not load wrangler.jsonc');
const realParsed = parseJsonc(real) as Cfg;
const derive = (src: string): Cfg => parseJsonc(deriveWranglerTestConfig(src, ROOT)) as Cfg;

const FLAG = 'disallow_importable_env';
const minimal = (flags: unknown, main: unknown = 'src/index.ts'): string =>
  `// comment\n{ "name": "x", "main": ${JSON.stringify(main)}, "compatibility_flags": ${JSON.stringify(flags)}, "vars": { "A": "// not a comment" }, }`;

describe('derived wrangler configuration for the vitest pools (SEC-99)', () => {
  it('the flag name is the one the production file is pinned to', () => {
    expect(PRODUCTION_ONLY_FLAG).toBe(FLAG);
    expect(DERIVED_CONFIG_RELATIVE_PATH.startsWith('node_modules/')).toBe(true);
  });

  it('differs from the real wrangler.jsonc in exactly that flag, the dropped `ai` binding and the absolute main', () => {
    expect(realParsed.compatibility_flags.filter((f) => f === FLAG)).toHaveLength(1);
    const derived = derive(real);
    expect(derived.compatibility_flags).toEqual(realParsed.compatibility_flags.filter((f) => f !== FLAG));
    expect(derived.compatibility_flags).not.toContain(FLAG);
    expect(derived.main).toBe(`${ROOT}/${realParsed.main}`);
    // Workers AI has no local simulation (a call from a test pool would reach Cloudflare and be billed): the real file has
    // the binding and the derived copy has none.
    expect(realParsed.ai).toEqual({ binding: 'AI' });
    expect(derived).not.toHaveProperty('ai');
    // Everything else, key by key, is identical to the real file.
    const { compatibility_flags: _f1, main: _m1, ai: _ai, ...restReal } = realParsed;
    const { compatibility_flags: _f2, main: _m2, ...restDerived } = derived;
    expect(restDerived).toEqual(restReal);
    // The other flags, in order, are untouched.
    expect(derived.compatibility_flags).toEqual(['nodejs_compat', 'global_fetch_strictly_public', 'nodejs_compat_do_not_populate_process_env']);
  });

  it('leaves an already absolute main alone and does not mistake // inside strings for comments', () => {
    const d = derive(minimal([FLAG, 'nodejs_compat'], '/abs/index.ts'));
    expect(d.main).toBe('/abs/index.ts');
    expect(d.compatibility_flags).toEqual(['nodejs_compat']);
    expect((d.vars as Record<string, string>).A).toBe('// not a comment');
  });

  it('is deterministic and its output is itself valid JSONC without the flag', () => {
    const once = deriveWranglerTestConfig(real, ROOT);
    expect(deriveWranglerTestConfig(real, ROOT)).toBe(once);
    expect(() => parseJsonc(once)).not.toThrow();
  });

  it('throws when the flag is missing from the real file', () => {
    expect(() => deriveWranglerTestConfig(minimal(['nodejs_compat']), ROOT)).toThrow(/exactly once \(found 0\)/);
    expect(() => deriveWranglerTestConfig(minimal([]), ROOT)).toThrow(new RegExp(FLAG));
    // The opposite flag does not count.
    expect(() => deriveWranglerTestConfig(minimal(['allow_importable_env']), ROOT)).toThrow(/found 0/);
  });

  it('throws when the flag is listed twice', () => {
    expect(() => deriveWranglerTestConfig(minimal([FLAG, 'nodejs_compat', FLAG]), ROOT)).toThrow(/exactly once \(found 2\)/);
  });

  it('throws when compatibility_flags is absent or not an array, or the file is not an object', () => {
    expect(() => deriveWranglerTestConfig('{ "name": "x" }', ROOT)).toThrow(/compatibility_flags must be an array/);
    expect(() => deriveWranglerTestConfig('{ "compatibility_flags": "disallow_importable_env" }', ROOT)).toThrow(/must be an array/);
    expect(() => deriveWranglerTestConfig('[]', ROOT)).toThrow(/JSON object/);
  });

  it('the file the pools actually read (when present) is the derived one: no flag, absolute main, other flags intact', () => {
    const generated = RAW['/node_modules/.cache/pyramid-test/wrangler.test.jsonc'];
    if (generated === undefined) return; // not visible to the glob in this environment; the pure checks above still hold
    const g = parseJsonc(generated) as Cfg;
    expect(g).not.toHaveProperty('ai');
    expect(g.compatibility_flags).toEqual(realParsed.compatibility_flags.filter((f) => f !== FLAG));
    expect(g.main.startsWith('/')).toBe(true);
    expect(g.main.endsWith(`/${realParsed.main}`)).toBe(true);
  });
});
