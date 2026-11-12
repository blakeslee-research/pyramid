// Source scan (DESIGN §10.3 as corrected by Appendix C-4/C-9; SEC-17, SEC-21, SEC-23, SEC-24, SEC-31).
// Every src/**/*.ts file is loaded raw and checked against the import and call rules. A small lexer removes comments
// and (for the call rules) the contents of string/template/regex literals, so a rule never fires on a comment, on
// inline browser JavaScript held in a string, or on property-form handlers (`{ fetch: async () => … }`); member calls
// (`handler.fetch(…)`) are excluded by the §10.3 regex itself.
import { describe, expect, it } from 'vitest';
import {
  deferredRanges, importsOf, isReexportOnly, lineOf, matchAll, matchingBracket, relativeSpec, resolveSpec, runRule, SRC_FILES, stripSource,
  type Violation,
} from './scan-lib';

// The lexer, import resolution, file set and rule runner live in ./scan-lib (extracted in P4b, unchanged); they are
// re-exported here under their old names for anything that imported them from this file.
export { deferredRanges, importsOf, isReexportOnly, relativeSpec, resolveSpec, stripSource };
export type { ImportRef, Stripped, Violation } from './scan-lib';

const FILES: ReadonlyMap<string, string> = SRC_FILES;

// ---------------------------------------------------------------------------------------------
// Rules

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
const MAIL_DIRS = ['src/mail/', 'src/protocols/imap/', 'src/protocols/smtp/', 'src/protocols/mime/', 'src/protocols/mailrest/',
  // P4b (WC): the mail sessions and the smtp send recipe moved out of src/mail/; the rule follows them.
  'src/gateway/sessions/', 'src/gateway/send.ts'];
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
      'src/core/policy.ts', 'src/state/state-keys.ts', 'src/core/secrets.ts',
      'src/gateway/contract.ts', 'src/gateway/account-state.ts', 'src/gateway/accounts.ts',
      'src/gateway/oauth/seal.ts', 'src/gateway/oauth/providers.ts', 'src/gateway/oauth/access.ts',
      'src/protocols/imap/parser.ts', 'src/protocols/imap/commands.ts', 'src/protocols/ical/rrule-safety.ts']) expect(FILES.has(f), f).toBe(true);
    for (const f of FILES.keys()) expect(f).toMatch(/^src\/.+\.ts$/);
  });

  it('P4b vault: the old linked sealing and OAuth modules are gone, and only the sealing module asks the broker for the linked-token key', () => {
    for (const f of ['src/linked/seal.ts', 'src/linked/oauth.ts']) expect(FILES.has(f), f).toBe(false);
    const askers: string[] = [];
    for (const [file, src] of FILES) {
      if (file === 'src/core/secrets.ts') continue;
      if (/(?<![\w$])linkedTokenKey(?![\w$])/.test(stripSource(src).code)) askers.push(file);
    }
    expect(askers).toEqual(['src/gateway/oauth/seal.ts']);
    const ref = importsOf(stripSource(FILES.get('src/gateway/oauth/seal.ts')!).noComments)
      .find((r) => resolveSpec('src/gateway/oauth/seal.ts', r.spec) === 'src/core/secrets');
    expect(ref?.typeOnly).toBe(false);
  });

  it('P4b sessions (WC): the gateway session and send modules exist, only they build IMAP/SMTP clients, and the mail session module is a wrapper over them', () => {
    const SESSION_FILES = ['src/gateway/sessions/imap.ts', 'src/gateway/sessions/smtp.ts', 'src/gateway/send.ts'];
    for (const f of [...SESSION_FILES, 'src/mail/session.ts', 'src/mail/service.ts', 'src/protocols/imap/client.ts']) expect(FILES.has(f), f).toBe(true);
    const builders = (re: RegExp): string[] => [...FILES].filter(([, s]) => re.test(stripSource(s).code)).map(([f]) => f).sort();
    // Every IMAP client is created by the session, for the kind the session was asked for; no one else holds one.
    expect(builders(/(?<![\w$])new\s+ImapClient\b/)).toEqual(['src/gateway/sessions/imap.ts']);
    expect(builders(/(?<![\w$])new\s+SmtpClient\b/)).toEqual(['src/gateway/sessions/smtp.ts']);
    expect(stripSource(FILES.get('src/gateway/sessions/imap.ts')!).noComments).toMatch(/new ImapClient\(transport, \{ \.\.\.IMAP_DEFAULTS, kind, /);
    // The mail service reaches IMAP only through the typed handle (`s.imap.<method>`), never a raw client.
    const service = stripSource(FILES.get('src/mail/service.ts')!).code;
    expect(service).not.toMatch(/\.\s*client\b/);
    expect(service).not.toMatch(/(?<![\w$])ImapClient(?![\w$])/);
    expect(service).toMatch(/\bs\.imap\.select\(/);
    // The wrapper and the session modules make no Durable Object call of their own (only through account-state) and
    // never import the removed credentials module (the password and its fingerprint come from the secrets broker).
    for (const f of [...SESSION_FILES, 'src/mail/session.ts', 'src/mail/service.ts']) {
      const s = stripSource(FILES.get(f)!);
      const targets = importsOf(s.noComments).map((r) => resolveSpec(f, r.spec));
      expect(targets, f).not.toContain('src/core/credentials');
      if (f === 'src/mail/service.ts') continue;   // the service's own daily caps and claims call the DO directly, as today
      expect(s.code, f).not.toMatch(/\.\s*(checkCircuit|noteAppleAuth|checkCircuitFor|noteAuthFor|consumeQuota|acquireLease|releaseLease|cacheGet|cachePut|cacheDelete)\s*\(/);
    }
    for (const f of ['src/gateway/sessions/imap.ts', 'src/gateway/send.ts']) {
      expect(importsOf(stripSource(FILES.get(f)!).noComments).map((r) => resolveSpec(f, r.spec)), f).toContain('src/gateway/account-state');
    }
    expect(importsOf(stripSource(FILES.get('src/gateway/sessions/imap.ts')!).noComments).find((r) => resolveSpec('src/gateway/sessions/imap.ts', r.spec) === 'src/core/secrets')?.typeOnly).toBe(false);
    // The send recipe takes its circuit fingerprint from the broker as well (a value import, not a type).
    expect(importsOf(stripSource(FILES.get('src/gateway/send.ts')!).noComments).find((r) => resolveSpec('src/gateway/send.ts', r.spec) === 'src/core/secrets')?.typeOnly).toBe(false);
    const wrapper = stripSource(FILES.get('src/mail/session.ts')!).noComments;
    expect(wrapper.match(/icloudSessionAccount\(deps\.cfg\)/g)).toHaveLength(2);
    expect(isReexportOnly(wrapper)).toBe(false);
  });

  it('P4b (WG): src/core/credentials.ts does not exist, and no file under src/ imports it (the secrets broker is the only reader of the password)', () => {
    expect(FILES.has('src/core/credentials.ts')).toBe(false);
    expect(FILES.has('src/core/secrets.ts')).toBe(true);
    for (const [f, src] of FILES) {
      expect(importsOf(stripSource(src).noComments).map((r) => resolveSpec(f, r.spec)), f).not.toContain('src/core/credentials');
    }
  });

  it('P4b sessions (WC): the IMAP client\'s single write chokepoint refuses a read session before any byte is written (SEC-100)', () => {
    const F = 'src/protocols/imap/client.ts';
    const s = stripSource(FILES.get(F)!);
    // The client imports only core and protocol code (never gateway code), as every protocol module.
    expect(importsOf(s.noComments).map((r) => resolveSpec(F, r.spec)).filter((t) => t.startsWith('.') || t.startsWith('src/'))
      .filter((t) => !t.startsWith('src/core/') && !t.startsWith('src/protocols/'))).toEqual([]);
    // exec checks the kind first, before assertReady and renderCommand; select and every write method check it first too.
    expect(s.noComments).toMatch(/private async exec\(command: Command, o: ExecOptions = \{\}\): Promise<ImapResponse> \{\s*if \(o\.write === true\) this\.requireWriteSession\(\);[^\n]*\n\s*this\.assertReady\(\);\s*const tag = [^\n]*\n\s*const segments = renderCommand\(/);
    expect(s.noComments).toMatch(/private requireWriteSession\(\): void \{\s*if \(this\.kind !== 'write'\) throw readSession\(\);\s*\}/);
    expect(s.noComments).toMatch(/async select\([^)]*\)[^{]*\{\s*this\.requireWriteSession\(\);/);
    expect(s.noComments).toMatch(/private requireWritable\(\): void \{\s*this\.requireWriteSession\(\);/);
    expect(s.noComments).toMatch(/const readSession = \(\): BridgeError => new BridgeError\('internal', \{ reason: 'read_session' \}\);/);
    // A single chokepoint: every state-changing command is an exec(…, { write: true }) (STORE, MOVE, COPY, \Deleted, the
    // uid expunge, APPEND), and the transport is written only by exec's transact and by authenticate.
    const writes = [...s.noComments.matchAll(/write: true/g)].length;
    const viaExec = [...s.noComments.matchAll(/this\.exec\(build(?:UidStoreFlags|UidCopy|UidStoreDeleted|UidExpunge|Append)\([^;]*\{ write: true \}\)|this\.exec\(command, \{\s*write: true,/g)].length;
    expect(writes).toBe(6);
    expect(viaExec).toBe(writes);
    expect([...s.code.matchAll(/this\.writer\.write\(/g)].length).toBe(4);
    expect(s.noComments.indexOf('this.writer.write(')).toBeGreaterThan(s.noComments.indexOf('private async transact('));
    // The kind is required and frozen.
    expect(s.noComments).toMatch(/\n {2}kind: ImapClientKind;/);
    expect(s.noComments).toMatch(/Object\.defineProperty\(this, 'kind', \{ value: o\.kind, writable: false, configurable: false/);
  });

  it('P4b sessions (WC): the moved mail session code keeps the mail rules (no contacts import, no sockets, no cloudflare:*)', () => {
    const rules = (file: string, src: string): string[] => scanFile(file, src).map((x) => x.rule);
    for (const f of ['src/gateway/sessions/imap.ts', 'src/gateway/sessions/smtp.ts', 'src/gateway/send.ts']) {
      const depth = f.split('/').length - 2;
      const up = '../'.repeat(depth);
      expect(rules(f, `import { x } from '${up}contacts/service';`), f).toContain('imports src/contacts');
      expect(rules(f, `import { x } from '${up}protocols/vcard/vcard-map';`), f).toContain('imports src/contacts');
      expect(rules(f, "import { connect } from 'cloudflare:sockets';"), f).toContain('cloudflare:sockets outside egress.ts');
      expect(rules(f, 'const s = connect({ hostname: h, port: 993 });'), f).toContain('socket connect( outside egress.ts');
      expect(rules(f, `import { createEgress } from '${up}core/egress';`), f).toEqual([]);   // allowed by the generic rules; the next pin forbids it
    }
    for (const f of ['src/gateway/sessions/imap.ts', 'src/gateway/sessions/smtp.ts', 'src/gateway/send.ts', 'src/mail/session.ts']) {
      const refs = importsOf(stripSource(FILES.get(f)!).noComments).filter((r) => resolveSpec(f, r.spec) === 'src/core/egress');
      expect(refs.every((r) => r.typeOnly), f).toBe(true);   // the egress is injected (deps.egress), never imported as a value
    }
  });
});

describe('source rules hold for every file in src/', () => {
  it('has no violations', () => {
    expect(runRule(FILES, scanFile)).toEqual([]);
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

  it('P4b (WD): src/protocols/dav/client.ts takes its circuit as an injected port: no state, credentials, secrets, env or gateway import, no circuit or state call of its own', () => {
    const F = 'src/protocols/dav/client.ts';
    const s = stripSource(FILES.get(F)!);
    const targets = importsOf(s.noComments).map((r) => resolveSpec(F, r.spec));
    for (const banned of ['src/core/state', 'src/core/credentials', 'src/core/secrets', 'src/core/env']) expect(targets, banned).not.toContain(banned);
    expect(targets.filter((t) => !t.startsWith('src/core/') && !t.startsWith('src/protocols/'))).toEqual([]);
    expect(s.code).not.toMatch(/(?<![\w$])(checkCircuit|checkCircuitFor|noteAppleAuth|noteAuthFor|resetCircuit|resetCircuitFor|stateCall|getState)(?![\w$])/);
    expect(s.code).toMatch(/this\.o\.circuit\.check\(\)/);
    expect(s.code).toMatch(/this\.o\.circuit\.note\(outcome, fp\)/);
  });

  it('P4b (WD): only the calendar and contacts services build a DAV client, each for the legacy account through davCircuitPort; DAV, calendar and contacts code neither imports core/credentials nor calls the pre-P4b circuit or contact-index methods', () => {
    const builders = [...FILES].filter(([, src]) => /(?<![\w$])new\s+DavClient\s*\(/.test(stripSource(src).code)).map(([f]) => f).sort();
    expect(builders).toEqual(['src/calendar/service.ts', 'src/contacts/service.ts']);
    for (const f of builders) {
      expect(stripSource(FILES.get(f)!).noComments, f)
        .toMatch(/new DavClient\(\{[^}]*\bcircuit: davCircuitPort\(state, LEGACY_ACCOUNT, \(\) => secretFingerprint\(deps\.env, 'APPLE_APP_PASSWORD'\)\)/);
    }
    const dirs = ['src/protocols/dav/', 'src/dav/', 'src/calendar/', 'src/contacts/'];
    const scoped = [...FILES].filter(([f]) => dirs.some((d) => f.startsWith(d)));
    expect(scoped.length).toBeGreaterThan(10);
    for (const [f, src] of scoped) {
      const s = stripSource(src);
      expect(importsOf(s.noComments).map((r) => resolveSpec(f, r.spec)), f).not.toContain('src/core/credentials');
      expect(s.code, f).not.toMatch(/\.\s*(checkCircuit|noteAppleAuth|cardIndexGet|cardIndexApply)\s*\(/);
    }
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
  { re: /(?<![\w$.])(?:randomToken|newNonce|newCorrelationId|createRequestScope|timingSafeEqualStr|sha256Hex|newMessageId|secretFingerprint)\s*\(/g, what: 'a random/crypto helper' },
  { re: /(?<![\w$.])(?:setTimeout|setInterval|queueMicrotask)\s*\(|(?<![\w$])(?:AbortSignal\s*\.\s*timeout|scheduler\s*\.\s*wait)\s*\(/g, what: 'a timer' },
  { re: /(?<![\w$])(?:Date\s*\.\s*now|performance\s*\.\s*now)\s*\(|(?<![\w$])new\s+Date\s*\(\s*\)/g, what: 'a clock (frozen at module load)' },
];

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

// ---------------------------------------------------------------------------------------------
// Hardening after the two independent reviews of P4b: unicode-escaped identifiers, lexer tripwires, and the link-storage
// methods. Each rule is a separate function (scanFile above is unchanged) with its own precision self-checks.
import { decodeEscapes, lexerTripwires, unicodeEscapeOffsets } from './scan-lib';

const UNICODE_ESCAPE_RULE = 'unicode escape (\\u) in code: an escaped identifier';
const LEXER_TRIPWIRE_RULE = 'a division the lexer would read as a regex literal (hides code from every rule)';

/**
 * No unicode-escaped identifiers anywhere under src/. `export const go = (u: string) => \u0066etch(u);` typechecks and,
 * at runtime, the escaped identifier IS `fetch`, `globalThis` or `.constructor`; every rule above matches identifiers by
 * their spelling. The lexer blanks the contents of string, template and regex literals and of comments, so a `\u` that
 * remains in lexed code can only be an identifier escape: it is a violation, in the four-digit and the braced form.
 * Legitimate `\u` text lives in literals (regex classes such as /[\u0000-\u001f]/, strings, templates) and is blanked.
 */
export function scanUnicodeEscapes(file: string, src: string): Violation[] {
  const { code } = stripSource(src);
  return unicodeEscapeOffsets(code).map((at) => ({ file, line: lineOf(code, at), rule: UNICODE_ESCAPE_RULE }));
}

/**
 * The lexer reads a `/` after a postfix `++`/`--`, a non-null `!`, a keyword-named property or a variable `of` as the
 * start of a regex literal and blanks the code up to the next slash on the line: `a++ / 2; fetch(u); a++ / 2;` would
 * hide the call from every rule here (and from the connector rules). These spellings are refused instead.
 */
export function scanLexerTripwires(file: string, src: string): Violation[] {
  const { code } = stripSource(src);
  return lexerTripwires(code).map((x) => ({ file, line: lineOf(code, x.at), rule: `${LEXER_TRIPWIRE_RULE}: ${x.what}` }));
}

describe('no unicode-escaped identifiers and no lexer-confusing divisions under src/', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanUnicodeEscapes)).toEqual([]);
    expect(runRule(FILES, scanLexerTripwires)).toEqual([]);
  });

  it('is not vacuous: the tree has many `\\u` escapes, all of them inside regex literals, strings or templates', () => {
    let raw = 0;
    for (const src of FILES.values()) raw += [...src.matchAll(/\\u/g)].length;
    expect(raw).toBeGreaterThan(30);
  });
});

describe('the unicode-escape rule itself (precision)', () => {
  const hits = (src: string, file = 'src/mail/x.ts'): string[] => scanUnicodeEscapes(file, src).map((x) => x.rule);
  /** `name` with its first character written as an escape: four-digit and braced. */
  const escaped = (name: string): string[] => {
    const hex = name.charCodeAt(0).toString(16).padStart(4, '0');
    const mid = Math.floor(name.length / 2);
    return [`\\u${hex}${name.slice(1)}`, `\\u{${name.charCodeAt(0).toString(16)}}${name.slice(1)}`, `${name.slice(0, mid)}\\u${name.charCodeAt(mid).toString(16).padStart(4, '0')}${name.slice(mid + 1)}`];
  };

  it('flags an escaped fetch, globalThis, constructor, env and process, in both forms and at any position', () => {
    let n = 0;
    for (const name of ['fetch', 'globalThis', 'constructor', 'env', 'process']) {
      for (const id of escaped(name)) {
        for (const src of [`export const go = (u: string) => ${id}(u);`, `const x = ${id};`, `const x = obj.${id};`, `const { ${id}: f } = h;`, `const t = \`\${${id}}\`;`]) {
          expect(hits(src), src).toEqual([UNICODE_ESCAPE_RULE]);
          n++;
        }
      }
    }
    expect(n).toBe(75);
    // The exact evasion of the review: a file with one escaped call.
    expect(hits('export const go = (u: string) => \\u0066etch(u);')).toEqual([UNICODE_ESCAPE_RULE]);
    expect(scanUnicodeEscapes('src/mail/x.ts', 'const a = 1;\nconst b = \\u{66}etch(u);\n')[0]?.line).toBe(2);
    // Every file under src/ is subject to it, egress.ts and the broker included.
    expect(hits('const f = \\u0066etch(u);', 'src/core/egress.ts')).toEqual([UNICODE_ESCAPE_RULE]);
    expect(hits('const f = \\u0066etch(u);', 'src/core/secrets.ts')).toEqual([UNICODE_ESCAPE_RULE]);
    // After a division or inside an unclosed-looking construct the escape is still code.
    expect(hits('const q = a / \\u0066etch / b;')).toEqual([UNICODE_ESCAPE_RULE]);
    expect(hits('const x = cond ? \\u0065nv : null;')).toEqual([UNICODE_ESCAPE_RULE]);
  });

  it('does not flag the same sequences inside a string, a template, a regex literal or a comment', () => {
    for (const id of [...escaped('fetch'), ...escaped('globalThis'), ...escaped('constructor'), ...escaped('env'), ...escaped('process')]) {
      for (const src of [
        `const s = '${id}';`, `const s = "${id}";`, `const s = \`${id}\`;`, `const s = \`a \${b} ${id} \${c}\`;`,
        `const r = /${id}/g;`, `const r = /[${id}]+/u;`, `const t = x.test(/${id}/);`, `if (!/${id}/.test(v)) throw 1;`,
        `// ${id}\nconst a = 1;`, `/* ${id} */ const a = 1;`, `const a = 1; // call ${id}(u)`, `/**\n * ${id}\n */\nconst a = 1;`,
      ]) {
        expect(hits(src), src).toEqual([]);
      }
    }
    // The legitimate shapes of the real tree.
    for (const src of [
      'const RE = /[\\u0000-\\u001f\\u007f-\\u009f]/;', 'const bad = !/[\\u0000\\r\\n]/.test(f);', "return v.replace(/\\u301A/g, '[');", "const s = `${a}\\u001f${b}`;",
      "const esc = (cp: number): string => `\\\\u{${cp.toString(16)}}`;", "if (user.includes('\\u0000')) throw 1;", 'z.string().regex(/^[^\\u0000-\\u001f]*$/);',
      "const s = 'a \\\\u0066 b';", 'const r = [/\\u0041/, /\\u{42}/u];', '// \\u0066etch is blanked\nconst x = 1;',
    ]) {
      expect(hits(src), src).toEqual([]);
    }
  });

  it('a backslash-u in a literal does not hide a later escape in code on the same line', () => {
    expect(hits("const s = '\\u0066'; const f = \\u0066etch(u);")).toEqual([UNICODE_ESCAPE_RULE]);
    expect(hits('const r = /\\u0066/; const f = \\u0066etch(u);')).toEqual([UNICODE_ESCAPE_RULE]);
    expect(hits('const s = `\\u0066 ${\\u0066etch(u)}`;')).toEqual([UNICODE_ESCAPE_RULE]);
  });
});

describe('the lexer-tripwire rule itself (precision)', () => {
  const hits = (src: string): string[] => scanLexerTripwires('src/mail/x.ts', src).map((x) => x.rule.split(': ')[1]!);

  it('the evasion is real: after a postfix ++ the lexer swallows code up to the next slash', () => {
    const src = 'let a = 1;\na++ / 2; fetch(u); a++ / 2;\n';
    expect(stripSource(src).code).not.toContain('fetch(u)');
    expect(rulesFor(src)).toEqual([]);
    expect(hits(src).length).toBeGreaterThan(0);
  });

  it('flags a division after ++, --, a non-null assertion, a keyword-named property and a variable called of', () => {
    for (const [src, what] of [
      ['a++ / 2; fetch(u); a++ / 2;', 'a division after a postfix ++/--'],
      ['a-- / 2; fetch(u); a-- / 2;', 'a division after a postfix ++/--'],
      ['const x = i++/2; fetch(u); const y = j++/3;', 'a division after a postfix ++/--'],
      ['const x = m.get(k)! / 2; fetch(u); const y = m.get(j)! / 3;', 'a division after a non-null assertion'],
      ['const x = v! / 2; fetch(u); const y = w! / 3;', 'a division after a non-null assertion'],
      ['const x = o.in / 2; fetch(u); const y = o.of / 3;', 'a division after a property named like a keyword'],
      ['const x = o?.delete / 2; fetch(u); const y = o.new / 3;', 'a division after a property named like a keyword'],
      ['const x = o.return / 2; fetch(u); const y = o.typeof / 3;', 'a division after a property named like a keyword'],
      ['const of = 4; const x = of / 2; fetch(u); const y = of / 3;', 'a division after a variable called of'],
    ] as const) {
      expect(hits(src), src).toContain(what);
    }
  });

  it('does not flag ordinary divisions, regex literals after operators, comparisons and comments', () => {
    for (const src of [
      'const x = a / 2; const y = (a++) / 2; const z = (b--) / 3;', 'const x = (a + 1) / 2; const y = arr[i] / n; const z = f(x) / g(y);',
      'const ok = !/[a-z]/.test(v); const n = x != /re/ ? 1 : 2;', 'if (a !== b) /x/.test(c);', 'return /fetch/.test(x);', 'const r = x.replace(/a/g, "b");',
      'const t = a! + b!; const u = a!.b; const v = a![0]; const w = a! == b;', 'const i = j++; const k = --j; const l = j++ + 1;',
      'const x = o.index / 2; const y = o.offsetof / 3; const z = o.interval / 4; const s = a.of();', 'const of2 = 1; const f = x.of(1); const o = { of: 1, in: 2 };',
      '// a++ / 2\nconst a = 1;', "const s = 'a++ / 2 !/';", 'const x = a + 3;',
      'for (const x of items) { use(x); }', 'for (const k in obj) { use(k); }', 'const r = [/a/, /b/];', 'const w = a ? /x/ : /y/;',
    ]) {
      expect(hits(src), src).toEqual([]);
    }
  });
});

/** The rules of scanFile for one file, formatted (used to show an evasion passes the old rules). */
function rulesFor(src: string, file = 'src/mail/x.ts'): string[] {
  return scanFile(file, src).map((x) => x.rule);
}

// ---------------------------------------------------------------------------------------------
// No link creation, no retired linked-account methods outside the Durable Object module.

/** The storage method that CREATES a per-account link (src/state/bridge-state.ts `linkPut`; BridgeStateApi.linkPut). */
const LINK_CREATE_METHODS = ['linkPut'] as const;
/** The retired legacy linked-account table's methods: get, put, rotate, delete and list. Nothing calls them any more. */
const RETIRED_LINKED_METHODS = ['linkedGet', 'linkedPut', 'linkedRotate', 'linkedDelete', 'linkedList'] as const;
/** The Durable Object module that DEFINES the storage methods, and the state API interface that DECLARES them. */
const STATE_METHOD_FILES: ReadonlySet<string> = new Set(['src/state/bridge-state.ts', 'src/core/state.ts']);
/**
 * THE one place to allow link creation. Linking is not in the build today, so no file outside the two above may call
 * `linkPut`. The phase that reintroduces the link flow adds the path of the file that calls it here (and nowhere else);
 * the retired linked-account methods stay forbidden for everyone. The per-account link READ, ROTATE, DELETE and LIST
 * methods (linkGet, linkRotate, linkDelete, linkList) are not covered by this rule.
 */
export const LINK_CREATE_ALLOWED_FILES: readonly string[] = [];

/**
 * Any reference to a link-creating or retired linked-account storage method outside the allowed files: a call
 * (`state.linkPut(…)`, `state?.linkPut?.(…)`, `.call`/`.bind`), a bracket or quoted-name use (`state['linkPut']`,
 * `stateCall(stub, 'linkPut', …)`), a destructuring or alias (`const { linkPut } = state`), a type reference. The text
 * searched is the code plus string-literal contents with `\u`/`\x` escapes decoded, so `'link\x50ut'` is the name too;
 * comments are not searched. A name assembled at run time (`'link' + 'Put'`) is not seen: see the report on open evasions.
 */
export function scanLinkMethods(file: string, src: string, createAllowed: readonly string[] = LINK_CREATE_ALLOWED_FILES): Violation[] {
  if (STATE_METHOD_FILES.has(file)) return [];
  const text = decodeEscapes(stripSource(src).noComments);
  const names = [...LINK_CREATE_METHODS, ...RETIRED_LINKED_METHODS].filter((n) => !((LINK_CREATE_METHODS as readonly string[]).includes(n) && createAllowed.includes(file)));
  if (names.length === 0) return [];
  return matchAll(file, text, new RegExp(`(?<![\\w$])(?:${names.join('|')})(?![\\w$])`, 'g'), 'link-creating or retired linked-account storage method outside the Durable Object module');
}

describe('no link creation and no retired linked-account methods outside the Durable Object module', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanLinkMethods)).toEqual([]);
  });

  it('is not vacuous: the Durable Object module defines every method, the state interface declares every method, and the allow-list is empty', () => {
    expect(LINK_CREATE_ALLOWED_FILES).toEqual([]);
    for (const f of STATE_METHOD_FILES) {
      expect(FILES.has(f), f).toBe(true);
      const code = stripSource(FILES.get(f)!).code;
      for (const n of [...LINK_CREATE_METHODS, ...RETIRED_LINKED_METHODS, 'linkGet', 'linkRotate', 'linkDelete', 'linkList']) expect(code, `${f} ${n}`).toMatch(new RegExp(`(?<![\\w$])${n}\\(`));
    }
    // The per-account methods the rest of src/ really calls stay allowed.
    const callers = [...FILES].filter(([f, s]) => !STATE_METHOD_FILES.has(f) && /\.\s*link(?:Get|Rotate|Delete|List)\s*\(/.test(stripSource(s).code)).map(([f]) => f);
    expect(callers.length).toBeGreaterThan(0);
  });
});

describe('the link-method rule itself (precision)', () => {
  const hits = (src: string, file: string, allowed?: readonly string[]): number => scanLinkMethods(file, src, allowed).length;

  it('flags a call of linkPut or of any retired linked-account method in an auth, gateway, linked or maintenance file', () => {
    const files = ['src/auth/link-account.ts', 'src/auth/owner.ts', 'src/gateway/oauth/access.ts', 'src/gateway/accounts.ts', 'src/linked/gmail.ts', 'src/maintenance/prune.ts', 'src/mcp/tools/account.ts', 'src/app.ts'];
    let n = 0;
    for (const file of files) {
      for (const name of [...LINK_CREATE_METHODS, ...RETIRED_LINKED_METHODS]) {
        for (const src of [`await state.${name}(a, b, c);`, `const r = await h.state.${name}('m365');`]) {
          expect(hits(src, file), `${file}: ${src}`).toBe(1);
          n++;
        }
      }
    }
    expect(n).toBe(files.length * 6 * 2);
  });

  it('flags the other spellings: optional call, brackets, quoted name, stateCall, destructuring, alias, bind, type reference, escapes', () => {
    for (const src of [
      'await state?.linkPut?.(a, p, addr, sealed, scopes);', "await state['linkPut'](a, p, addr, s, sc);", 'await state[`linkPut`](a);', 'await state["linkedGet"]("m365");',
      "await stateCall(state, 'linkPut', a, p, addr, s, sc);", "await stateCall(stub, 'linkedList');", 'const { linkPut } = state; await linkPut(a);', 'const { linkPut: put } = state;',
      'const put = state.linkPut;', 'const put = state.linkPut.bind(state);', 'await state.linkPut.call(state, a);', 'await Reflect.apply(state.linkedPut, state, args);',
      "type P = BridgeStateApi['linkPut'];", "type P = Pick<BridgeStateApi, 'linkPut' | 'linkGet'>;", "await state['link\\x50ut'](a);", "await state['linked\\u0047et']('m365');",
      "await state['linked\\u{47}et']('m365');", 'const calls = [state.linkedRotate, state.linkedDelete];', 'x.linkedPut\n  (a, b);',
    ]) {
      expect(hits(src, 'src/auth/link-account.ts'), src).toBeGreaterThan(0);
    }
  });

  it('does not flag the definitions, the interface, the per-account read/rotate/delete/list methods, look-alikes, comments or strings that only contain the words', () => {
    const def = 'async linkPut(account: string): Promise<LinkInfo> { return x; }\nasync linkedGet(p: string) { return y; }\nlinkedPut(p: string): Promise<void>;';
    expect(hits(def, 'src/state/bridge-state.ts')).toBe(0);
    expect(hits('linkPut(account: string, provider: LinkProvider): Promise<LinkInfo>;\nlinkedList(): Promise<LinkedAccountInfo[]>;', 'src/core/state.ts')).toBe(0);
    for (const src of [
      'const l = await state.linkGet(account); await state.linkRotate(account, id, sealed); await state.linkDelete(account, id); const all = await state.linkList();',
      "await stateCall(state, 'linkGet', a); await stateCall(state, 'linkRotate', a, id, s); await stateCall(state, 'linkList');", 'const { linkGet, linkList } = state;',
      'const a = linkPutter(x); const b = x.linkPutAll; const c = relinkPut; const d = linkedGetter; const e = unlinkedPut(1); const f = linked_put;',
      '// await state.linkPut(a, b); state.linkedGet()\nconst a = 1;', '/* linkedRotate linkedDelete */ const a = 1;',
      "const msg = 'link put and linked get are gone'; const s = `link${'P'}ut`;", 'const linkedAt = 1; const link = state.link; const linkId = 2;',
    ]) {
      expect(hits(src, 'src/auth/link-account.ts'), src).toBe(0);
    }
    // The definitions and the interface are exempt ONLY in their own two files.
    expect(hits(def, 'src/state/other.ts')).toBeGreaterThan(0);
    expect(hits(def, 'src/auth/owner.ts')).toBeGreaterThan(0);
  });

  it('LINK_CREATE_ALLOWED_FILES is the one place to allow linkPut: it allows that call in that file only, never a retired method', () => {
    const allowed = ['src/auth/link-flow.ts'];
    expect(hits('await state.linkPut(a, p, addr, s, sc);', 'src/auth/link-flow.ts', allowed)).toBe(0);
    expect(hits('await state.linkPut(a, p, addr, s, sc);', 'src/auth/other.ts', allowed)).toBe(1);
    expect(hits('await state.linkPut(a, p, addr, s, sc);', 'src/auth/link-flow.ts')).toBe(1);
    expect(hits('await state.linkedPut(p, addr, s);', 'src/auth/link-flow.ts', allowed)).toBe(1);
    expect(hits('await state.linkedGet(p); await state.linkedList();', 'src/auth/link-flow.ts', allowed)).toBe(2);
  });
});

// ---------------------------------------------------------------------------------------------
// No server-initiated MCP messages.
//
// src/mcp/handler.ts creates the MCP handler with response mode 'auto': a reply is one JSON body unless the code
// serving the request emits a message tied to it before the result, which turns the reply into an event stream the
// connector and the design do not expect. The library never does that by itself (checked against its source for 2.4.0),
// so the only way to get there is code under src/ asking for it. This rule keeps that code out. LIFTING THIS RULE (or
// allowing a file) REQUIRES REVISITING THE RESPONSE MODE in src/mcp/handler.ts and docs/DESIGN.md first.

/** Names the library exposes only for server-initiated messages (notifications, requests to the client, event bus). */
export const SERVER_MESSAGE_NAMES = [
  'sendLoggingMessage', 'sendResourceUpdated', 'sendResourceListChanged', 'sendToolListChanged', 'sendPromptListChanged',
  'createElicitationCompletionNotifier', 'elicitInput', 'createMessage', 'requestSampling', 'listRoots',
  // `ctx.mcpReq` carries notify (progress and any other related notification), log, send, elicitInput, requestSampling.
  'mcpReq', 'onprogress', 'progressToken', 'InMemoryServerEventBus',
  // The related-request id is what ties a message to the in-flight request (the transport's send option and field).
  'relatedRequestId', '_requestId',
] as const;
/** Generic names that count only as members, brackets or destructured names: `x.notify`, `x['ping']`, `{ notify } = h`. */
const SERVER_MESSAGE_MEMBERS = ['notification', 'notify', 'ping', 'bus'] as const;
/**
 * Members banned only in files under src/mcp/: the MCP server object's `transport`, from which a message can be sent
 * straight to the client tied to the in-flight request. Scoped because protocol clients under src/protocols/ and
 * src/gateway/ legitimately own a byte transport with the same name (`this.transport`), while the MCP server object
 * is constructed, held and passed to tool code only under src/mcp/. RESIDUAL GAP: a transport bypass written outside
 * src/mcp/ that also avoids `relatedRequestId` and `_requestId` (banned everywhere above) is not flagged by this rule;
 * the differential test (test/unit/mcp/response-mode.test.ts) and its single-JSON-body assertion are the behavioural backstop.
 */
const SERVER_MESSAGE_MCP_ONLY_MEMBERS = ['transport'] as const;

/**
 * Any use of the library's server-initiated messaging in a file under src/: the unambiguous names anywhere
 * (SERVER_MESSAGE_NAMES), the generic ones as members or destructured (`handler.notify.toolListChanged()`,
 * `server.server.notification(…)`, `server.ping()`), `server.request(…)`, and the method strings `notifications/…`,
 * `sampling/…`, `elicitation/…`, `roots/…` and `'ping'`. The searched text is the code plus string contents with
 * `\u`/`\x` escapes decoded; comments are not searched. A name assembled at run time is not seen.
 */
export function scanServerMessages(file: string, src: string): Violation[] {
  const text = decodeEscapes(stripSource(src).noComments);
  const what = 'server-initiated MCP message (notification, progress, log, list-changed, elicitation, sampling or resource update)';
  const members = (file.startsWith('src/mcp/') ? [...SERVER_MESSAGE_MEMBERS, ...SERVER_MESSAGE_MCP_ONLY_MEMBERS] : [...SERVER_MESSAGE_MEMBERS]).join('|');
  return [
    ...matchAll(file, text, new RegExp(`(?<![\\w$])(?:${SERVER_MESSAGE_NAMES.join('|')})(?![\\w$])`, 'g'), what),
    ...matchAll(file, text, new RegExp(`(?:\\.|\\?\\.|\\[\\s*['"\`])\\s*(?:${members})(?![\\w$])`, 'g'), what),
    ...matchAll(file, text, new RegExp(`\\{[^{}]*(?<![\\w$.])(?:${members})(?![\\w$])[^{}]*\\}\\s*=(?!=)`, 'g'), what),
    ...matchAll(file, text, /(?<![\w$])server\s*(?:\?\.|\.)\s*request\s*\(/g, what),
    ...matchAll(file, text, /(['"`])(?:notifications|sampling|elicitation|roots)\/\w[\w/]*\1|(['"`])ping\2/g, what),
  ].sort((a, b) => a.line - b.line);
}

describe('no server-initiated MCP messages under src/ (keeps the MCP response mode safe)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanServerMessages)).toEqual([]);
  });

  it('is not vacuous: it scans the MCP files, and those files really use the library (so the rule sees real code)', () => {
    for (const f of ['src/mcp/handler.ts', 'src/mcp/server.ts', 'src/mcp/tools/account.ts', 'src/mcp/tools/mail.ts']) expect(FILES.has(f), f).toBe(true);
    expect(stripSource(FILES.get('src/mcp/handler.ts')!).code).toMatch(/createMcpHandler\(/);
    expect(stripSource(FILES.get('src/mcp/server.ts')!).code).toMatch(/server\.registerTool\(/);
    // The names are the ones in @modelcontextprotocol/server 2.4.0's types (Server, McpServer, ServerContext, handler.notify).
    expect(SERVER_MESSAGE_NAMES).toEqual(expect.arrayContaining(['sendLoggingMessage', 'sendToolListChanged', 'elicitInput', 'createMessage', 'mcpReq']));
  });
});

describe('the server-message rule itself (precision)', () => {
  const hits = (src: string, file = 'src/mcp/tools/mail.ts'): number => scanServerMessages(file, src).length;

  it('flags every unambiguous name, in any position', () => {
    for (const name of SERVER_MESSAGE_NAMES) {
      for (const src of [`await server.${name}(x);`, `const f = ${name};`, `x?.${name}?.(y)`, `x['${name}']()`, `type T = Pick<S, '${name}'>;`]) {
        expect(hits(src), `${name}: ${src}`).toBeGreaterThan(0);
      }
    }
  });

  it('flags progress, logging, list-changed, resource, elicitation and sampling calls as written in tool code', () => {
    for (const src of [
      'await ctx.mcpReq.notify({ method: "notifications/progress", params: { progressToken: t, progress: 1 } });',
      'await ctx.mcpReq.log("info", "x");', 'const { mcpReq } = ctx; await mcpReq.send(r);', 'server.server.sendLoggingMessage({ level: "info", data: 1 });',
      'server.sendToolListChanged();', 'await server.server.elicitInput(p);', 'await server.server.createMessage(p);', 'await server.server.listRoots();',
      'await server.server.sendResourceUpdated({ uri });', 'await ctx.mcpReq.requestSampling(p);',
      'const done = server.server.createElicitationCompletionNotifier(id);', 'await server.server.notification({ method: "x" });',
      'await server.server.ping();', 'await handler.notify.toolListChanged();', 'const { notify } = handler; notify.toolListChanged();',
      'const { bus, notify: n } = handler;', "await server['server']['notification'](n);", 'await server.request(r, schema);',
      "send('notifications/message');", 'const m = `notifications/tools/list_changed`;', "const m = 'sampling/createMessage';", "const m = 'elicitation/create';",
      "const m = 'roots/list';", "const m = 'ping';", "await h['notify']()", "await h[`notification`](x)", "await server['sendToolList\\x43hanged']();",
      'new InMemoryServerEventBus(onError);', 'handler.bus.publish(e);',
      // Straight to the transport with the in-flight request's id (the reviewer's bypass, and near variants).
      "const tr = (server.server as any).transport; await tr?.send({ jsonrpc: '2.0', method: `notifications/${'message'}`, params: {} }, { relatedRequestId: tr._requestId });",
      "const { transport: t } = server.server as any; await t.send({ jsonrpc: '2.0', method: 'notifications/message', params: {} }, { relatedRequestId: t._requestId });",
      "const { transport } = server.server as any; await transport.send({ jsonrpc: '2.0', method: 'no' + 'tifications/message' });",
      "const t = (server.server as any)['transport']; await t.send({ jsonrpc: '2.0', method: ['notifications', 'message'].join('/') });",
    ]) {
      expect(hits(src), src).toBeGreaterThan(0);
    }
  });

  describe('the transport member ban is scoped to src/mcp/', () => {
    const BYPASSES = [
      "const tr = (server.server as any).transport; await tr?.send({ jsonrpc: '2.0', method: `notifications/${'message'}`, params: {} }, { relatedRequestId: tr._requestId });",
      "const { transport: t } = server.server as any; await t.send({ jsonrpc: '2.0', method: 'notifications/message', params: {} }, { relatedRequestId: t._requestId });",
    ];
    const NAMELESS = [
      "const { transport } = server.server as any; await transport.send({ jsonrpc: '2.0', method: 'no' + 'tifications/message' });",
      "const t = (server.server as any)['transport']; await t.send({ jsonrpc: '2.0', method: ['notifications', 'message'].join('/') });",
    ];

    it('flags the bypass and all variants in an MCP file, the name-free ones through the transport member', () => {
      for (const src of [...BYPASSES, ...NAMELESS]) expect(hits(src, 'src/mcp/tools/mail.ts'), src).toBeGreaterThan(0);
      for (const src of NAMELESS) expect(hits(src, 'src/mcp/server.ts'), src).toBeGreaterThan(0);
    });

    it('does not flag a protocol client or gateway file owning a byte transport', () => {
      const own = 'this.transport = t; await this.transport.close(); const t2 = this.transport; const { transport } = this;';
      for (const f of ['src/protocols/smtp/client.ts', 'src/protocols/imap/client.ts', 'src/gateway/router.ts']) expect(hits(own, f), f).toBe(0);
    });

    it('still flags the related-request-id variants outside src/mcp/ by the name bans', () => {
      for (const f of ['src/protocols/smtp/client.ts', 'src/gateway/router.ts', 'src/core/x.ts']) {
        for (const src of BYPASSES) expect(hits(src, f), `${f}: ${src}`).toBeGreaterThan(0);
      }
    });

    it('documents the residual gap: a name-free transport bypass outside src/mcp/ is not flagged by this rule', () => {
      for (const src of NAMELESS) expect(hits(src, 'src/gateway/router.ts'), src).toBe(0);
    });
  });

  it('does not flag look-alikes, the same words in comments, or unrelated uses of generic words', () => {
    for (const src of [
      '// await ctx.mcpReq.notify(x); server.sendToolListChanged(); notifications/progress\nconst a = 1;', '/* elicitInput createMessage listRoots */ const a = 1;',
      'const sendLoggingMessages = 1; const mcpRequest = 2; const myprogressToken = 3; const elicitInputs = 4; const createMessages = 5;',
      'const notification = makeNotice(); const notify2 = 1; const pingTime = 2; const ping = 3; const bus = 4; const o = { notify: 1 };',
      "log.info('notify', { ping: 1 }); const x = notifications; const y = 'notificationsX'; const z = 'pings';",
      'const s = `ping ${x}`; const t = "roots"; const u = "sampling"; const v = "elicitation/";', 'await deps.state.notifyOwner(x); await fetchPing();',
      'if (a === b) { const { notifyAll } = c; }', 'const { a } = notificationCenter;', 'x.bus2 = 1; x.pingback(); x.notification2();',
      'await server.requestId; server.requested(r);', 'const response = await fetch(u); const req = new Request(u);',
    ]) {
      expect(hits(src), src).toBe(0);
    }
  });

  it('reports each use with its line and sorts by line', () => {
    const v = scanServerMessages('src/mcp/tools/x.ts', 'const a = 1;\nawait ctx.mcpReq.notify(x);\nconst b = 2;\nserver.sendToolListChanged();');
    expect(v.map((x) => x.line)).toEqual([...v.map((x) => x.line)].sort((a, b) => a - b));
    expect(new Set(v.map((x) => x.line))).toEqual(new Set([2, 4]));
  });
});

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
    for (const h of ['randomToken', 'newNonce', 'newCorrelationId', 'createRequestScope', 'timingSafeEqualStr', 'sha256Hex', 'newMessageId', 'secretFingerprint']) {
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
      ["const FP = secretFingerprint(env, 'APPLE_APP_PASSWORD');", 'module-scope a random/crypto helper'],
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
    expect(runRule(FILES, scanTestSeams)).toEqual([]);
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
