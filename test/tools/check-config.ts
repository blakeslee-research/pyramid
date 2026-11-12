// `pnpm check:config` (GATEWAY-DESIGN §7.7): validates the committed src/config/pyramid.config.ts against the vars in
// wrangler.jsonc, with stand-ins for the bindings and for every secret the config names. Prints one summary line and
// the issue codes (never a value), and fails (non-zero exit) on any issue that is not informational. Runs in plain
// Node through vitest.check-config.ts, never inside the Workers runtime.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildGatewayConfig } from '../../src/config/load';
import shipped from '../../src/config/pyramid.config';
import { INFORMATIONAL_ISSUE_CODES, type ConfigIssue, type GatewayConfig } from '../../src/config/schema';
import { parseConfig } from '../../src/core/config';
import type { Env } from '../../src/core/env';

/** Strips // and /* *\/ comments outside JSON strings (JSONC), then parses. */
function parseJsonc(src: string): unknown {
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === '\\' ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (c === '/' && src[i + 1] === '*') {
      const j = src.indexOf('*/', i + 2);
      i = j < 0 ? src.length : j + 2;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out);
}

/** Every secret name the literal references, wherever a secret goes. */
function secretNames(v: unknown, key = ''): string[] {
  if (typeof v === 'string') return key === 'secret' || key === 'clientSecret' || key === '*secrets' ? [v] : [];
  if (typeof v !== 'object' || v === null) return [];
  return Object.entries(v).flatMap(([k, x]) => secretNames(x, key === 'secrets' ? '*secrets' : k));
}

const describeIssue = (i: ConfigIssue): string =>
  [i.code, i.account, i.category, i.tag === undefined ? undefined : `tag:${i.tag}`, i.variable].filter((x) => x !== undefined).join(' ');

export function summarize(m: GatewayConfig): string {
  const problems = m.issues.filter((i) => !INFORMATIONAL_ISSUE_CODES.has(i.code)).length;
  const info = m.issues.length - problems;
  const accounts = m.accounts.map((a) => `${a.id}{${Object.keys(a.services).join(',')}}`).join(' ') || '(no accounts)';
  return `${problems} problem${problems === 1 ? '' : 's'}${info > 0 ? `, ${info} informational` : ''}, ${m.mode}: ${accounts}`;
}

describe('pnpm check:config', () => {
  it('the committed config validates against wrangler.jsonc', () => {
    const wrangler = parseJsonc(readFileSync(new URL('../../wrangler.jsonc', import.meta.url), 'utf8')) as {
      vars?: Record<string, unknown>; kv_namespaces?: { binding: string }[]; durable_objects?: { bindings?: { name: string }[] };
      ratelimits?: { name: string }[];
    };
    const env: Record<string, unknown> = { ...(wrangler.vars ?? {}), APPLE_APP_PASSWORD: 'stand-in' };
    for (const k of wrangler.kv_namespaces ?? []) env[k.binding] = {};
    for (const b of wrangler.durable_objects?.bindings ?? []) env[b.name] = {};
    for (const r of wrangler.ratelimits ?? []) env[r.name] = {};
    for (const n of secretNames(shipped)) if (env[n] === undefined) env[n] = 'stand-in';
    const e = env as unknown as Env;
    const m = buildGatewayConfig(shipped, e, parseConfig(e));
    console.log(summarize(m));
    for (const i of m.issues) console.log(`  ${describeIssue(i)}`);
    if (m.legacy !== null && m.legacy.removable.length > 0) console.log(`  removable legacy variables: ${m.legacy.removable.join(', ')}`);
    expect(m.issues.filter((i) => !INFORMATIONAL_ISSUE_CODES.has(i.code)).map(describeIssue)).toEqual([]);
  });
});
