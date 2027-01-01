// Deployment and supply-chain configuration (DESIGN §4.3, §11, §13; SEC-31, SEC-37, SEC-40, SEC-58; U-10).
import { describe, expect, it } from 'vitest';
import { DAILY_CAP_SETTINGS, FAMILIES, parseBridgeDisabled, parseConfig, parsePanelSettings } from '../../src/core/config';
import type { Env } from '../../src/core/env';
import { decideRecipients } from '../../src/core/gate';
import { buildGatewayConfig, checkSecretName } from '../../src/config/load';
import shippedGatewayConfig from '../../src/config/pyramid.config';
import { CONFIG_VARS } from '../../src/core/config';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW: Record<string, string> = {
  ...import.meta.glob('/wrangler.jsonc', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/package.json', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/tsconfig.json', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/pnpm-workspace.yaml', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/pnpm-lock.yaml', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/.npmrc', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/.gitignore', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/node_modules/wrangler/package.json', { query: '?raw', import: 'default', eager: true }),
};

function file(name: string): string {
  const v = RAW[`/${name}`];
  if (v === undefined) throw new Error(`could not load ${name}`);
  return v;
}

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

interface Wrangler {
  name: string; main: string; compatibility_date: string; compatibility_flags: string[]; workers_dev?: boolean; preview_urls?: boolean;
  routes?: { pattern: string; custom_domain?: boolean; zone_name?: string }[]; route?: unknown;
  observability?: { enabled?: boolean; head_sampling_rate?: number; logs?: { enabled?: boolean; invocation_logs?: boolean } };
  kv_namespaces?: { binding: string; id: string }[];
  durable_objects?: { bindings: { name: string; class_name: string }[]; code_update_strategy?: { mode: string; max_delay?: number } };
  migrations?: { tag: string; new_sqlite_classes?: string[]; new_classes?: string[] }[];
  ratelimits?: { name: string; namespace_id: string; simple: { limit: number; period: number } }[];
  triggers?: { crons?: string[] }; vars?: Record<string, unknown>; secrets?: unknown; env?: unknown; limits?: { cpu_ms?: number };
  [k: string]: unknown;
}

const wrangler = parseJsonc(file('wrangler.jsonc')) as Wrangler;
const pkg = JSON.parse(file('package.json')) as {
  name: string; private?: boolean; packageManager?: string; engines?: Record<string, string>; scripts?: Record<string, string>;
  dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>; overrides?: unknown; pnpm?: unknown; resolutions?: unknown;
};

/** Every var name the Worker reads (§4.1); vars may contain nothing else. */
const KNOWN_VARS = new Set([
  'PUBLIC_HOSTNAME', 'MAIL_ADDRESS', 'IMAP_USERNAME', 'DAV_USERNAME', 'OWNER_TIMEZONE', 'OUTBOUND_ALLOWLIST', 'CALENDAR_WRITE_SHARED',
  'CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE',
  'OAUTH_CLIENT_MODE', 'OAUTH_EXTRA_REDIRECT_URI', 'IP_ALLOWLIST_MODE', 'IP_ALLOWLIST_EXTRA', 'LIMIT_SEND_PER_DAY', 'LIMIT_DRAFTS_PER_DAY',
  'LIMIT_MAIL_UPDATES_PER_DAY', 'LIMIT_MAIL_TRASH_PER_DAY', 'LIMIT_CALENDAR_WRITES_PER_DAY', 'LIMIT_CONTACT_WRITES_PER_DAY', 'LIMIT_DELETES_PER_DAY', 'IMAP_MAX_CONNECTIONS',
  'MAILBOX_OVERRIDES', 'BRIDGE_DISABLED',
  // Run 2 (S2): the break-glass switch. Google and Microsoft accounts and apps live in the panel's stored settings, so no
  // provider variable remains (and their client secrets are panel secrets, never vars or Worker secrets).
  'PANEL_SETTINGS',
]);
/** Public identifiers that may look like a token: allowed only in their exact documented format (none since Run 2 S2). */
const ID_VARS: Readonly<Record<string, RegExp>> = {};

describe('wrangler.jsonc (SEC-40, SEC-31, U-10)', () => {
  it('serves only from the custom domain: workers.dev and preview URLs disabled', () => {
    expect(wrangler.workers_dev).toBe(false);
    expect(wrangler.preview_urls).toBe(false);
    expect(wrangler.route).toBeUndefined();
    expect(Array.isArray(wrangler.routes) && wrangler.routes.length > 0).toBe(true);
    for (const r of wrangler.routes!) {
      expect(r.custom_domain).toBe(true);
      expect(r.pattern).not.toMatch(/workers\.dev|\*|\//);
    }
    expect(JSON.stringify(wrangler)).not.toMatch(/workers\.dev/);
  });

  it('has no environment overrides that could re-enable anything', () => {
    expect(wrangler.env).toBeUndefined();
  });

  it('disables invocation logs (no platform header logging) while keeping our structured logs', () => {
    expect(wrangler.observability?.logs?.invocation_logs).toBe(false);
    expect(wrangler.observability?.logs?.enabled).toBe(true);
    expect(wrangler.observability?.enabled).toBe(true);
  });

  it('pins a compatibility date no later than the bundled workerd, with the required flags', () => {
    expect(wrangler.compatibility_date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    let bundled = '2026-11-10';
    const wpkg = RAW['/node_modules/wrangler/package.json'];
    if (wpkg !== undefined) {
      const w = JSON.parse(wpkg) as { version: string; dependencies?: Record<string, string> };
      expect(w.version).toBe('4.160.0');
      const m = /^1\.(\d{4})(\d{2})(\d{2})\.\d+$/.exec(w.dependencies?.workerd ?? '');
      expect(m).not.toBeNull();
      bundled = `${m![1]}-${m![2]}-${m![3]}`;
    }
    expect(wrangler.compatibility_date <= bundled).toBe(true);
    expect(wrangler.compatibility_flags).toEqual(expect.arrayContaining([
      'nodejs_compat', 'global_fetch_strictly_public', 'nodejs_compat_do_not_populate_process_env', 'disallow_importable_env',
    ]));
    // SEC-99: secrets never reach process.env, and `env` is not made importable. The vitest pools run on a derived copy of
    // this file without disallow_importable_env (test/tools/wrangler-test-config.ts, because the plugin's runtime imports
    // `env`), so this pin on the REAL file is what keeps the flag in production; source-scan also bans the import under src/.
    expect(wrangler.compatibility_flags.filter((f) => f === 'disallow_importable_env')).toHaveLength(1);
    expect(wrangler.compatibility_flags).not.toContain('nodejs_compat_populate_process_env');
    expect(wrangler.compatibility_flags).not.toContain('allow_importable_env');
  });

  it('adopts Durable Object code immediately on deploy (SEC-105)', () => {
    expect(wrangler.durable_objects?.code_update_strategy).toEqual({ mode: 'immediate' });
  });

  it('declares the bindings the Worker needs, and the entry point', () => {
    expect(wrangler.main).toBe('src/index.ts');
    expect(wrangler.kv_namespaces?.map((k) => k.binding)).toEqual(['OAUTH_KV']);
    expect(wrangler.durable_objects?.bindings).toEqual([{ name: 'STATE', class_name: 'BridgeState' }]);
    expect(wrangler.migrations).toEqual([{ tag: 'v1', new_sqlite_classes: ['BridgeState'] }]);
    expect(wrangler.ratelimits?.map((r) => [r.name, r.simple.limit, r.simple.period])).toEqual([['RL_MCP', 120, 60], ['RL_AUTH', 30, 60]]);
    expect(new Set(wrangler.ratelimits?.map((r) => r.namespace_id)).size).toBe(2);
    expect(wrangler.triggers?.crons).toEqual(['17 3 * * *']);
  });

  it('declares the Workers AI binding as the one `ai` entry, named AI (F1, SEC-132)', () => {
    expect(wrangler.ai).toEqual({ binding: 'AI' });
    // Exactly one `ai` key in the whole file, comments aside (a second one would silently replace the first when parsed),
    // and no AI Gateway: mail text goes straight to Workers AI, so that no gateway log can hold it.
    const code = file('wrangler.jsonc').split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
    expect(code.match(/"ai"\s*:/g)).toHaveLength(1);
    expect(code.match(/"binding"\s*:\s*"AI"/g)).toHaveLength(1);
    expect(wrangler).not.toHaveProperty('ai_gateway');
    expect(JSON.stringify(wrangler)).not.toMatch(/gateway/i);
  });

  it('puts no secret in vars and lists no secrets.required (secrets come only from `wrangler secret put`)', () => {
    expect(wrangler.secrets).toBeUndefined();
    const vars = wrangler.vars ?? {};
    for (const [k, v] of Object.entries(vars)) {
      expect(KNOWN_VARS.has(k), `unknown var ${k}`).toBe(true);
      expect(k).not.toMatch(/PASSWORD|SECRET|TOKEN|PRIVATE|CREDENTIAL|API_?KEY/i);
      expect(typeof v, k).toBe('string');
      if (Object.prototype.hasOwnProperty.call(ID_VARS, k) && String(v) !== '') expect(String(v), k).toMatch(ID_VARS[k]!);
      else expect(String(v)).not.toMatch(/[A-Za-z0-9+/_-]{24,}={0,2}$/); // nothing that looks like a key or token
    }
    expect(vars).not.toHaveProperty('APPLE_APP_PASSWORD');
    expect(vars).not.toHaveProperty('SETUP_TOKEN');
  });

  it('ships fail-safe defaults for the security switches', () => {
    const vars = wrangler.vars ?? {};
    expect(vars.BRIDGE_DISABLED).toBe('false');
    // The kill switch fails closed (SEC-58): the shipped value must be one that keeps the bridge running.
    expect(parseBridgeDisabled(vars.BRIDGE_DISABLED)).toEqual({ disabled: false, invalid: false });
    expect(vars.IP_ALLOWLIST_MODE).toBe('enforce');
    expect(vars.OAUTH_CLIENT_MODE).toBe('own');
    expect(vars.OAUTH_EXTRA_REDIRECT_URI).toBe('');
    expect(vars.IP_ALLOWLIST_EXTRA).toBe('');
    // Run 2 (S2): the shared calendars and the allowlist are set on the panel; the variables are optional legacy ceilings,
    // not shipped (absent: no writable shared calendar, nobody mailed directly until the panel says otherwise).
    expect(vars).not.toHaveProperty('CALENDAR_WRITE_SHARED');
    expect(vars).not.toHaveProperty('OUTBOUND_ALLOWLIST');
    // The break-glass switch ships "on": the stored settings apply (and a typo would still apply them, never drop them).
    expect(vars.PANEL_SETTINGS).toBe('on');
    expect(parsePanelSettings(vars.PANEL_SETTINGS)).toEqual({ off: false, invalid: false });
    for (const gone of ['CAP_M365_MAIL_READ', 'CAP_GMAIL_MAIL_READ', 'M365_MAIL_ADDRESS', 'M365_TENANT_ID', 'M365_CLIENT_ID', 'GMAIL_ADDRESS', 'GMAIL_CLIENT_ID']) {
      expect(vars, gone).not.toHaveProperty(gone);
    }
  });

  it('ships NO daily action cap (owner decision): no LIMIT_*_PER_DAY var, and every per-day limit parses as null', () => {
    const vars = wrangler.vars ?? {};
    for (const k of Object.keys(vars)) expect(k, k).not.toMatch(/^LIMIT_.*_PER_DAY$/);
    for (const s of Object.values(DAILY_CAP_SETTINGS)) {
      expect(vars, s.variable).not.toHaveProperty(s.variable);
      expect(KNOWN_VARS.has(s.variable), s.variable).toBe(true);   // still a recognised optional var
    }
    const cfg = parseConfig({ ...vars, RL_MCP: {}, RL_AUTH: {} } as unknown as Env);
    for (const [k, v] of Object.entries(cfg.limits)) expect(v, k).toBeNull();
    expect(cfg.problems.filter((p) => p.startsWith('limit_'))).toEqual([]);
    // The comment that replaced them names every optional variable, so the owner can reinstate a cap.
    const text = file('wrangler.jsonc');
    for (const s of Object.values(DAILY_CAP_SETTINGS)) expect(text, s.variable).toContain(s.variable);
  });

  it('ships NO outbound allowlist variable, and absent means nobody: unedited, every email becomes a draft', () => {
    expect(wrangler.vars ?? {}).not.toHaveProperty('OUTBOUND_ALLOWLIST');
    const cfg = parseConfig({ ...(wrangler.vars ?? {}), MAIL_ADDRESS: 'someone@icloud.com', RL_MCP: {}, RL_AUTH: {} } as unknown as Env);
    expect([...cfg.allowlist]).toEqual([]);
    expect(cfg.legacyCeilings).toEqual({ outboundAllowlist: null, writableSharedCalendars: null });
    expect(cfg.panel).toBeNull();
  });

  it('ships every value the owner must replace as the obvious, non-validating placeholder REPLACE_ME', () => {
    const vars = wrangler.vars ?? {};
    expect(vars.PUBLIC_HOSTNAME).toBe('REPLACE_ME');
    expect(vars.MAIL_ADDRESS).toBe('REPLACE_ME');
    expect(vars.DAV_USERNAME).toBe('REPLACE_ME');
    expect(wrangler.routes).toEqual([{ pattern: 'REPLACE_ME', custom_domain: true }]);
    expect(wrangler.kv_namespaces).toEqual([{ binding: 'OAUTH_KV', id: 'REPLACE_ME' }]);
    // No real-looking address or hostname anywhere in the shipped configuration.
    const text = file('wrangler.jsonc').replace(/\/\/[^\n]*/g, '');
    expect(text).not.toMatch(/@/);
    expect(text).not.toMatch(/example\.(com|org|net)/);
  });

  it('ships the seven family switches on, as the design intends (§4.2: owner decision; the gates always apply)', () => {
    const vars = wrangler.vars ?? {};
    for (const k of ['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE']) {
      expect(vars[k], k).toBe('true');
    }
  });

  it('the shipped vars, unedited (even with the secrets set), fail closed: no family effective, problems reported, nothing throws', () => {
    const env = { ...(wrangler.vars ?? {}), APPLE_APP_PASSWORD: 'x', RL_MCP: {}, RL_AUTH: {} } as unknown as Env;
    const cfg = parseConfig(env);
    expect(cfg.problems).toEqual(expect.arrayContaining(['hostname_invalid', 'mail_address_invalid', 'dav_user_missing']));
    for (const f of FAMILIES) expect(cfg.effective[f], f).toBe(false);
    expect([...cfg.allowlist]).toEqual([]);
    expect(cfg.limits.mailTrashPerDay).toBeNull();
  });

  it('an owner who edits only the identity (hostname, address, Apple Account) still mails nobody directly', () => {
    const env = {
      ...(wrangler.vars ?? {}), PUBLIC_HOSTNAME: 'mcp.owner.test', MAIL_ADDRESS: 'someone@icloud.com', DAV_USERNAME: 'someone@icloud.com',
      APPLE_APP_PASSWORD: 'x', RL_MCP: {}, RL_AUTH: {},
    } as unknown as Env;
    const cfg = parseConfig(env);
    expect(cfg.problems).toEqual([]);
    // Every iCloud family; the Google, Microsoft and other-provider families stay off (only panel accounts turn them on,
    // withSettings).
    for (const f of FAMILIES) expect(cfg.effective[f], f).toBe(!f.startsWith('m365.') && !f.startsWith('gmail.') && !f.startsWith('other.'));
    expect([...cfg.allowlist]).toEqual([]);
    expect(decideRecipients(cfg, ['owner@icloud.com']).decision).toBe('draft');
    expect(decideRecipients(cfg, ['someone@icloud.com']).decision).toBe('draft');
  });

  it('keeps local secret files out of git', () => {
    const gi = file('.gitignore').split('\n').map((l) => l.trim());
    expect(gi).toEqual(expect.arrayContaining(['.dev.vars', '.env']));
    expect(gi.some((l) => /^\/?node_modules\/?$/.test(l))).toBe(true);
  });
});

describe('package.json and the lockfile (SEC-37)', () => {
  const EXPECTED: Record<string, string> = {
    '@modelcontextprotocol/server': '2.4.0', '@cloudflare/workers-oauth-provider': '1.2.4', '@simplewebauthn/server': '14.1.0', 'postal-mime': '4.2.1',
    'ical.js': '2.2.1', 'fast-xml-parser': '5.12.2', 'html-to-text': '10.0.1', zod: '4.6.7',
  };
  const EXPECTED_DEV: Record<string, string> = {
    wrangler: '4.160.0', vitest: '5.1.0', '@cloudflare/vitest-plugin': '1.7.0', typescript: '6.0.3', '@types/node': '22.20.5',
  };

  it('pins every dependency exactly (no ^, ~, ranges, tags, URLs, git, file or workspace specs)', () => {
    for (const group of [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies]) {
      for (const [name, spec] of Object.entries(group ?? {})) expect(spec, name).toMatch(/^\d+\.\d+\.\d+$/);
    }
  });

  it('matches the §13 pins exactly, with no extra dependencies', () => {
    expect(pkg.dependencies).toEqual(EXPECTED);
    expect(pkg.devDependencies).toEqual(EXPECTED_DEV);
    expect(pkg.optionalDependencies).toBeUndefined();
    expect(pkg.overrides).toBeUndefined();
    expect(pkg.resolutions).toBeUndefined();
  });

  it('pins the package manager and Node, and is private', () => {
    expect(pkg.packageManager).toBe('pnpm@10.34.9');
    expect(pkg.private).toBe(true);
    expect(pkg.engines?.node).toBe('>=22');
  });

  it('has no install-time lifecycle scripts and the documented scripts', () => {
    for (const k of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preprepare', 'postprepare']) expect(pkg.scripts?.[k], k).toBeUndefined();
    expect(pkg.scripts).toMatchObject({
      typecheck: 'tsc --noEmit', test: 'vitest run', 'test:e2e': 'vitest run -c vitest.e2e.config.ts',
      'test:integration': 'vitest run -c vitest.integration.config.ts', types: 'wrangler types --include-env=false', deploy: 'wrangler deploy',
    });
  });

  it('.npmrc saves exact versions', () => {
    expect(file('.npmrc').split('\n').map((l) => l.trim())).toContain('save-exact=true');
  });

  it('allows build scripts only for esbuild and workerd', () => {
    const ws = file('pnpm-workspace.yaml');
    const lines = ws.split('\n');
    const start = lines.findIndex((l) => /^onlyBuiltDependencies:\s*$/.test(l));
    expect(start).toBeGreaterThanOrEqual(0);
    const list: string[] = [];
    for (const l of lines.slice(start + 1)) {
      const m = /^\s+-\s+(\S+)\s*$/.exec(l);
      if (m === null) break;
      list.push(m[1]!);
    }
    expect(list.sort()).toEqual(['esbuild', 'workerd']);
    expect(ws).not.toMatch(/dangerouslyAllowAllBuilds|neverBuiltDependencies|ignoredBuiltDependencies:\s*\[\s*\]/);
  });

  it('forces a fixed version only for the two flawed packages that a parent still asks for, and the lockfile holds no other', () => {
    const block = /\noverrides:\n((?: {2}\S.*\n?)+)/;
    const wanted = '  htmlparser2@10.1.0>domutils: 4.1.2\n  miniflare>ws: 8.23.4\n';
    expect(block.exec(file('pnpm-workspace.yaml'))?.[1]).toBe(wanted);
    const lock = file('pnpm-lock.yaml');
    expect(block.exec(lock)?.[1]).toBe(wanted);
    for (const [name, version] of [['domutils', '4.1.2'], ['ws', '8.23.4']] as const) {
      expect([...lock.matchAll(new RegExp(`^ {2}${name}@([^:(]+)`, 'gm'))].map((m) => m[1]), name).toEqual([version, version]);
    }
  });

  it('the committed lockfile resolves every direct dependency to exactly its pinned version', () => {
    const lock = file('pnpm-lock.yaml');
    expect(lock).toMatch(/^lockfileVersion: '?\d+(\.\d+)?'?/m);
    const importer = /\nimporters:\s*\n\s+\.:\s*\n([\s\S]*?)\n(?:packages|snapshots):/.exec(lock)?.[1] ?? '';
    expect(importer).not.toBe('');
    for (const [name, version] of Object.entries({ ...EXPECTED, ...EXPECTED_DEV })) {
      const esc = name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
      const m = new RegExp(`\\n\\s+'?${esc}'?:\\s*\\n\\s+specifier: '?([^'\\n]+)'?\\s*\\n\\s+version: '?([^'\\n(]+)`).exec(importer);
      expect(m, name).not.toBeNull();
      expect(m![1], `${name} specifier`).toBe(version);
      expect(m![2], `${name} resolved`).toBe(version);
    }
  });
});

describe('the typed config file src/config/pyramid.config.ts (GATEWAY-DESIGN §7, §17.2; SEC-94)', () => {
  const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{2,63}$/;
  /** Every string in `v` that looks like a secret name, with the key path it sits at. */
  function secretLike(v: unknown, path: string[] = []): { path: string[]; name: string }[] {
    if (typeof v === 'string') return SECRET_NAME_RE.test(v) ? [{ path, name: v }] : [];
    if (typeof v !== 'object' || v === null) return [];
    return Object.entries(v).flatMap(([k, x]) => secretLike(x, [...path, k]));
  }
  /** A secret name may sit only under `secret`, `clientSecret`, or as a value of `secrets` (custom auth slots). */
  const inSecretPosition = (p: string[]): boolean => {
    const last = p[p.length - 1];
    return last === 'secret' || last === 'clientSecret' || p[p.length - 2] === 'secrets';
  };
  const bindingNames = [
    ...(wrangler.kv_namespaces ?? []).map((k) => k.binding), ...(wrangler.durable_objects?.bindings ?? []).map((b) => b.name),
    ...(wrangler.ratelimits ?? []).map((r) => r.name),
  ];
  const varNames = Object.keys(wrangler.vars ?? {});

  it('ships version 1 with NO accounts (pinned until the phase that declares them) and declares personal and work', () => {
    expect(shippedGatewayConfig.version).toBe(1);
    expect(shippedGatewayConfig.accounts).toEqual([]);
    expect(Object.keys(shippedGatewayConfig.tags)).toEqual(expect.arrayContaining(['personal', 'work']));
    expect((shippedGatewayConfig as { legacyEnv?: string }).legacyEnv).not.toBe('off');
  });

  it('holds secret names only in secret and client-secret positions (and the check itself is not vacuous)', () => {
    for (const s of secretLike(shippedGatewayConfig)) expect(inSecretPosition(s.path), s.path.join('.')).toBe(true);
    const probe = { oauthApps: { a: { clientSecret: 'APP_SECRET' } }, accounts: [{ label: 'LEAKED_NAME', auth: { secret: 'PW_SECRET' },
      services: { mail: { auth: { secret: 'MAIL_SECRET' } } } }, { auth: { secrets: { key: 'API_SECRET' } } }] };
    expect(secretLike(probe).filter((s) => !inSecretPosition(s.path)).map((s) => s.name)).toEqual(['LEAKED_NAME']);
  });

  it('every secret name it uses passes the secret-name rule against the bindings and vars of wrangler.jsonc', () => {
    expect(bindingNames).toEqual(['OAUTH_KV', 'STATE', 'RL_MCP', 'RL_AUTH']);
    const names = secretLike(shippedGatewayConfig).filter((s) => inSecretPosition(s.path)).map((s) => s.name);
    const env = Object.fromEntries(names.map((n) => [n, 'stand-in'])) as unknown as Env;
    for (const n of names) expect(checkSecretName(n, env, [...bindingNames, ...varNames]), n).toBeNull();
    // The rule refuses every binding and var actually present in wrangler.jsonc, even when set.
    for (const n of [...bindingNames, ...varNames]) expect(checkSecretName(n, { [n]: 'x' } as unknown as Env), n).toBe('secret_reserved');
  });

  it('the shipped vars (with stubbed bindings and the password) yield a model with zero issues', () => {
    const env = { ...(wrangler.vars ?? {}), APPLE_APP_PASSWORD: 'x', OAUTH_KV: {}, STATE: {}, RL_MCP: {}, RL_AUTH: {} } as unknown as Env;
    const m = buildGatewayConfig(shippedGatewayConfig, env, parseConfig(env));
    expect(m.issues).toEqual([]);
    expect(m.mode).toBe('synthesized');
  });

  it("this test's list of known vars is exactly CONFIG_VARS", () => {
    expect([...KNOWN_VARS].sort()).toEqual([...CONFIG_VARS].sort());
  });

  it('package.json has the check:config script, run by its own Node vitest config', () => {
    expect(pkg.scripts?.['check:config']).toBe('vitest run -c vitest.check-config.ts');
  });
});

describe('tsconfig.json (§5.1)', () => {
  it('is strict with noUncheckedIndexedAccess', () => {
    const ts = parseJsonc(file('tsconfig.json')) as { compilerOptions: Record<string, unknown> };
    expect(ts.compilerOptions.strict).toBe(true);
    expect(ts.compilerOptions.noUncheckedIndexedAccess).toBe(true);
  });
});
