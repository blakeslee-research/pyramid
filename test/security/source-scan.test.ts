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
 * GATEWAY-DESIGN P4a: the protocol code moved to src/protocols/; each old path kept a re-export shim until the tool-surface
 * phase. D6c deleted all 21 (and the D6b facade shims); these are the module paths they had, kept ONLY so that an import of
 * one from src/ is still flagged (it could not resolve anyway; the rule stops a shim from being quietly re-created).
 */
const RETIRED_SHIM_MODULES: ReadonlySet<string> = new Set([
  'src/mail/imap/client', 'src/mail/imap/commands', 'src/mail/imap/folders', 'src/mail/imap/parser', 'src/mail/imap/utf7', 'src/mail/smtp/client',
  'src/mail/mime/compose', 'src/mail/mime/headers', 'src/mail/mime/parse', 'src/dav/client', 'src/dav/discovery', 'src/dav/href', 'src/dav/multistatus',
  'src/dav/xml', 'src/calendar/ical-map', 'src/calendar/recurrence', 'src/calendar/rrule-safety', 'src/calendar/vtimezone', 'src/contacts/vcard',
  'src/contacts/vcard-map', 'src/linked/common',
]);
/** The third-party packages protocol code uses (P4a: exactly what the moved files imported). */
const PROTOCOL_PACKAGES: ReadonlySet<string> = new Set(['ical.js', 'fast-xml-parser', 'postal-mime']);
/** Sources of the SEC-17 "mail code never reaches contacts code" rule (plus src/core/gate.ts). */
const MAIL_DIRS = ['src/mail/', 'src/protocols/imap/', 'src/protocols/smtp/', 'src/protocols/mime/', 'src/protocols/mailrest/',
  // P4b (WC): the mail sessions and the smtp send recipe moved out of src/mail/; the rule follows them.
  'src/gateway/sessions/', 'src/gateway/send.ts',
  // D6b stage 1: the mail service body (and the two linked facades') moved to the category entry; the rule follows it.
  'src/categories/mail/entry.ts'];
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
    if (imp.spec.startsWith('.') && RETIRED_SHIM_MODULES.has(resolved)) v.push({ file, line: imp.line, rule: `imports the shim ${resolved}` });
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
  // S4: the same for createWebEgress, whose third argument (`impl`) is the fake web service of the tests.
  v.push(...matchAll(file, code, /createWebEgress\([^()]*,[^()]*,/g, 'createWebEgress( with a third argument'));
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
 * P4a shim rule, as kept by D6c: no file under src/ consists solely of re-exports (the pinned shims and facade shims are gone, so
 * none is registered and any new one is reported).
 */
export function shimProblems(files: ReadonlyMap<string, string>): string[] {
  const out: string[] = [];
  for (const [file, src] of files) {
    if (isReexportOnly(stripSource(src).noComments)) out.push(`${file}: an unregistered re-export-only module`);
  }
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
    const CONNECTOR = 'src/connectors/imap/index.ts';
    const CALL_CONTEXT = 'src/gateway/call-context.ts';
    for (const f of [...SESSION_FILES, 'src/mail/session.ts', 'src/categories/mail/entry.ts', 'src/protocols/imap/client.ts', CONNECTOR, CALL_CONTEXT]) expect(FILES.has(f), f).toBe(true);
    const builders = (re: RegExp): string[] => [...FILES].filter(([, s]) => re.test(stripSource(s).code)).map(([f]) => f).sort();
    // Every IMAP client is created by the session, for the kind the session was asked for; no one else holds one.
    expect(builders(/(?<![\w$])new\s+ImapClient\b/)).toEqual(['src/gateway/sessions/imap.ts']);
    expect(builders(/(?<![\w$])new\s+SmtpClient\b/)).toEqual(['src/gateway/sessions/smtp.ts']);
    expect(stripSource(FILES.get('src/gateway/sessions/imap.ts')!).noComments).toMatch(/new ImapClient\(transport, \{ \.\.\.IMAP_DEFAULTS, kind, /);
    // The IMAP connector reaches IMAP only through the handle facade (`s.<method>` inside its `imap('read' | 'write',
    // async (s) => …)` callbacks), never a raw client; it selects a mailbox through a write facade.
    const connector = stripSource(FILES.get(CONNECTOR)!);
    expect(connector.code).not.toMatch(/\.\s*client\b/);
    expect(connector.code).not.toMatch(/(?<![\w$])(?:ImapClient|SmtpClient)(?![\w$])/);
    expect(connector.noComments).toMatch(/\bimap\('write', async \(s\) => \{/);
    expect(connector.code).toMatch(/\bs\.select\(/);
    // The mail service (a facade over the call context) has no IMAP session, client or SMTP use at all: no handle or
    // session member, no session opener, no SMTP submission, no client, and no import of a session, send or client module.
    const service = stripSource(FILES.get('src/categories/mail/entry.ts')!);
    expect(service.code).not.toMatch(/\.\s*client\b/);
    expect(service.code).not.toMatch(/(?<![\w$])(?:ImapClient|SmtpClient)(?![\w$])/);
    expect(service.code).not.toMatch(/(?<![\w$.])s\s*\.\s*[A-Za-z_$]/);
    expect(service.code).not.toMatch(/\.\s*(?:imap|select|examine|storeFlags|fetchSummaries|fetchBody|append)\s*[.(]/);
    expect(service.code).not.toMatch(/(?<![\w$])(?:withImapSession|withSmtpSession|imapSessionScope|createConnectorHandles|submitSmtp|sendViaSmtp)(?![\w$])/);
    expect(importsOf(service.noComments).map((r) => resolveSpec('src/categories/mail/entry.ts', r.spec)).filter((t) => [
      'src/mail/session', 'src/gateway/sessions/imap', 'src/gateway/sessions/smtp', 'src/gateway/send', 'src/gateway/handles', 'src/gateway/session-scope',
      'src/protocols/imap/client', 'src/protocols/smtp/client',
    ].includes(t))).toEqual([]);
    // The wrapper, the session modules, the facade and the call context make no Durable Object call of their own (only
    // through account-state) and never import the removed credentials module (the password and its fingerprint come from
    // the secrets broker). One exemption: the call context's daily caps and sent-copy claims call the DO directly, as the
    // service did before, for exactly countQuota, consumeQuota, claimOnce and releaseOnce; nothing else calls those.
    const DIRECT_DO = /\.\s*(checkCircuit|noteAppleAuth|checkCircuitFor|noteAuthFor|consumeQuota|acquireLease|releaseLease|cacheGet|cachePut|cacheDelete)\s*\(/;
    const QUOTA_AND_CLAIMS = /\.\s*(countQuota|consumeQuota|claimOnce|releaseOnce)\s*\(/;
    for (const f of [...SESSION_FILES, 'src/mail/session.ts', 'src/categories/mail/entry.ts', CALL_CONTEXT]) {
      const s = stripSource(FILES.get(f)!);
      const targets = importsOf(s.noComments).map((r) => resolveSpec(f, r.spec));
      expect(targets, f).not.toContain('src/core/credentials');
      if (f === CALL_CONTEXT) {
        expect(s.code.replace(new RegExp(QUOTA_AND_CLAIMS.source, 'g'), '.x('), f).not.toMatch(DIRECT_DO);
        // D6b: the daily caps moved to src/gateway/quotas.ts (chargeQuota, checked below); the claims stay here.
        expect([...s.code.matchAll(/(?<![\w$.])state\s*\.\s*(\w+)\s*\(/g)].map((m) => m[1]).sort(), f).toEqual(['claimOnce', 'releaseOnce']);
        continue;
      }
      expect(s.code, f).not.toMatch(DIRECT_DO);
      expect(s.code, f).not.toMatch(QUOTA_AND_CLAIMS);
    }
    // D6b: the daily caps' direct storage calls are in src/gateway/quotas.ts only (countQuota and consumeQuota, called
    // directly on the state as the services did; consumeQuotas through stateCall).
    const quotas = stripSource(FILES.get('src/gateway/quotas.ts')!);
    expect([...quotas.code.matchAll(/(?<![\w$.])state\s*\.\s*(\w+)\s*\(/g)].map((m) => m[1]).sort()).toEqual(['consumeQuota', 'countQuota']);
    // The facade's only state call is the removed-mail preference read (through stateCall, as before).
    expect([...service.code.matchAll(/(?<![\w$.])stateCall\s*\(/g)]).toHaveLength(1);
    // S2: the read sits in a helper that takes the deps (stateCall(deps.state, …)); still the one state call.
    expect(service.noComments).toMatch(/stateCall\(deps\.state, 'getMailRemoveDefault'\)/);
    expect(service.code).not.toMatch(/(?<![\w$.])state\s*\.\s*\w+\s*\(/);
    for (const f of ['src/gateway/sessions/imap.ts', 'src/gateway/send.ts']) {
      expect(importsOf(stripSource(FILES.get(f)!).noComments).map((r) => resolveSpec(f, r.spec)), f).toContain('src/gateway/account-state');
    }
    expect(importsOf(stripSource(FILES.get('src/gateway/sessions/imap.ts')!).noComments).find((r) => resolveSpec('src/gateway/sessions/imap.ts', r.spec) === 'src/core/secrets')?.typeOnly).toBe(false);
    // S5a: the send recipe reads no secret itself any more: it gets the fingerprint and the password from the session module's
    // openLogin, which takes them from the broker (the assertion above), so the two sessions cannot differ in which they use.
    const sendCode = stripSource(FILES.get('src/gateway/send.ts')!).noComments;
    expect(importsOf(sendCode).map((r) => resolveSpec('src/gateway/send.ts', r.spec))).not.toContain('src/core/secrets');
    expect(importsOf(sendCode).find((r) => resolveSpec('src/gateway/send.ts', r.spec) === 'src/gateway/sessions/imap')?.typeOnly).toBe(false);
    expect(sendCode).toMatch(/const opened = await openLogin\(deps, account\);\s*const fp = opened\.fingerprint;/);
    const wrapper = stripSource(FILES.get('src/mail/session.ts')!).noComments;
    expect(wrapper.match(/icloudSessionAccount\(deps\)/g)).toHaveLength(2);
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
  }, 60_000); // CPU-bound (~2 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default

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

  it('P4b (WD): only the calendar and contacts services build a DAV client, each for its own account through davCircuitPort; DAV, calendar and contacts code neither imports core/credentials nor calls the pre-P4b circuit or contact-index methods', () => {
    const builders = [...FILES].filter(([, src]) => /(?<![\w$])new\s+DavClient\s*\(/.test(stripSource(src).code)).map(([f]) => f).sort();
    expect(builders).toEqual(['src/categories/calendar/entry.ts', 'src/categories/contacts/entry.ts']); // D6b stage 1: the facade bodies moved to the category entries
    for (const f of builders) {
      // D6b stage 2: the circuit is the entry's account (the call's target binding), whose default is the legacy account.
      const src = stripSource(FILES.get(f)!).noComments;
      expect(src, f).toMatch(/new DavClient\(\{[^}]*\bcircuit: davCircuitPort\(state, account, fingerprint\), log, sctx, \.\.\.\(login !== undefined \? \{ login \} : \{\}\), \.\.\.\(icloudUser !== undefined \? \{ icloudUser \} : \{\}\) \}\)/);
      // S5b: the sign-in name the owner set on the panel, read from the same Config as the login (never from the call).
      expect(src, f).toMatch(/const icloudUser = icloudUserOf\(cfg\);/);
      // S5a: the login is the account's scoped Config's (never anything from the call); the breaker is fed the fingerprint of the
      // very password that login uses, and without a login it is the Worker secret's, as before.
      expect(src, f).toMatch(/const login = passwordLoginOf\(cfg\);\s*const fingerprint = async \(\): Promise<string> => \{\s*if \(login === undefined\) return secretFingerprint\(deps\.env, 'APPLE_APP_PASSWORD'\);\s*const fp = await accountFingerprint\(deps\.env, login\);\s*if \(fp === null\) throw new BridgeError\('disabled', \{ reason: 'account_password_missing' \}\);\s*return fp;\s*\};/);
      expect(src, f).toMatch(/export function create(?:Calendar|Contacts)Entry\(deps: AppDeps, sctx: ServiceContext, account: AccountId = 'icloud'\)/);
    }
    const dirs = ['src/protocols/dav/', 'src/dav/', 'src/calendar/', 'src/contacts/'];
    // D6b stage 1: the two entries (the moved facade bodies) are scoped like the services they were.
    const scoped = [...FILES].filter(([f]) => dirs.some((d) => f.startsWith(d)) || f === 'src/categories/calendar/entry.ts' || f === 'src/categories/contacts/entry.ts');
    expect(scoped.length).toBeGreaterThan(8); // D6c: the shims and protocols/dav/discovery.ts are gone: 7 files under protocols/dav + the 2 entries = 9 (was > 10)
    for (const [f, src] of scoped) {
      const s = stripSource(src);
      expect(importsOf(s.noComments).map((r) => resolveSpec(f, r.spec)), f).not.toContain('src/core/credentials');
      expect(s.code, f).not.toMatch(/\.\s*(checkCircuit|noteAppleAuth|cardIndexGet|cardIndexApply)\s*\(/);
    }
  });

  it('no file under src/ is re-export-only (D6c: the 21 P4a shims and the D6b facade shims are deleted, none is registered)', () => {
    expect(RETIRED_SHIM_MODULES.size).toBe(21);
    for (const m of RETIRED_SHIM_MODULES) expect(FILES.has(`${m}.ts`), m).toBe(false);
    for (const f of ['src/mail/service.ts', 'src/linked/graph.ts', 'src/linked/gmail.ts', 'src/calendar/service.ts', 'src/contacts/service.ts',
      'src/mcp/tools/mail.ts', 'src/mcp/tools/calendar.ts', 'src/mcp/tools/contacts.ts', 'src/protocols/dav/discovery.ts']) expect(FILES.has(f), f).toBe(false);
    expect(shimProblems(FILES)).toEqual([]);
  });

  it('no file under src/ imports a shim, and protocol code imports only core, protocols and its pinned packages (P4a)', () => {
    const packages = new Set<string>();
    let shimImports = 0;
    for (const [file, src] of FILES) {
      for (const r of importsOf(stripSource(src).noComments)) {
        if (file.startsWith('src/protocols/') && !r.spec.startsWith('.')) packages.add(r.spec);
        if (r.spec.startsWith('.') && RETIRED_SHIM_MODULES.has(resolveSpec(file, r.spec))) shimImports++;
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
    // S4: the web egress takes the same rule.
    expect(rules('src/app.ts', 'createWebEgress(env, cfg, { fetch: f })')).toContain('createWebEgress( with a third argument');
    expect(rules('src/app.ts', 'createWebEgress(env, cfg, impl)')).toContain('createWebEgress( with a third argument');
    expect(rules('src/app.ts', 'webEgress: createWebEgress(env, cfg), now')).toEqual([]);
    expect(rules('src/core/egress.ts', 'export const createWebEgress: (env: Env, cfg: Config, impl?: WebEgressImpl) => WebEgress = buildWebEgress;')).toEqual([]);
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

  it('the re-export rule reports any re-export-only module under src/ (D6c: no shim is registered any more)', () => {
    const base = new Map(FILES);
    expect(shimProblems(base)).toEqual([]);
    expect(relativeSpec('src/mail/imap/client.ts', 'src/protocols/imap/client')).toBe('../../protocols/imap/client');
    expect(relativeSpec('src/linked/common.ts', 'src/protocols/mailrest/common')).toBe('../protocols/mailrest/common');
    for (const src of ["export * from '../protocols/dav/href';", "// P4a shim\nexport * from '../protocols/dav/href';\n", "export { a, type B } from './a';\nexport * as ns from './b'",
      "export type { T } from './t';", "export { isValidPath } from '../protocols/dav/href';"]) {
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
 * THE one place to allow link creation. S2 (the panel sign-in flow) adds the one caller, src/auth/link-account.ts (its finish
 * step seals the refresh token and stores the link); no other file outside the two above may call `linkPut`. The retired
 * linked-account methods stay forbidden for everyone. The per-account link READ, DELETE and LIST methods (linkGet,
 * linkDelete, linkList) are not covered by this rule; linkRotate has its own caller list in the S2 rule below.
 */
export const LINK_CREATE_ALLOWED_FILES: readonly string[] = ['src/auth/link-account.ts'];

/**
 * Whole-word hits of each name in BOTH decodings of `noComments`: with line continuations stripped (a name split across
 * lines in an ordinary string) and with them kept (a raw template, where a backslash and line break survive, so stripping
 * them could join the name to its neighbour and hide it). A hit in either is flagged; per name, the decoding with more hits
 * is reported (so a name is not counted twice), in line order.
 */
function namesInEitherDecoding(file: string, noComments: string, names: readonly string[], rule: string): Violation[] {
  const decodings = [decodeEscapes(noComments), decodeEscapes(noComments, { keepContinuations: true })];
  const out: Violation[] = [];
  for (const n of names) {
    const [stripped, kept] = decodings.map((t) => matchAll(file, t, new RegExp(`(?<![\\w$])${n}(?![\\w$])`, 'g'), rule));
    out.push(...(kept!.length > stripped!.length ? kept! : stripped!));
  }
  return out.sort((a, b) => a.line - b.line);
}

/**
 * Any reference to a link-creating or retired linked-account storage method outside the allowed files: a call
 * (`state.linkPut(…)`, `state?.linkPut?.(…)`, `.call`/`.bind`), a bracket or quoted-name use (`state['linkPut']`,
 * `stateCall(stub, 'linkPut', …)`), a destructuring or alias (`const { linkPut } = state`), a type reference. The text
 * searched is the code plus string-literal contents with `\u`/`\x` escapes decoded, so `'link\x50ut'` is the name too;
 * comments are not searched. A name assembled at run time (`'link' + 'Put'`) is not seen: see the report on open evasions.
 */
export function scanLinkMethods(file: string, src: string, createAllowed: readonly string[] = LINK_CREATE_ALLOWED_FILES): Violation[] {
  if (STATE_METHOD_FILES.has(file)) return [];
  const names = [...LINK_CREATE_METHODS, ...RETIRED_LINKED_METHODS].filter((n) => !((LINK_CREATE_METHODS as readonly string[]).includes(n) && createAllowed.includes(file)));
  if (names.length === 0) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, names, 'link-creating or retired linked-account storage method outside the Durable Object module');
}

describe('no link creation and no retired linked-account methods outside the Durable Object module', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanLinkMethods)).toEqual([]);
  });

  it('is not vacuous: the Durable Object module defines every method, the state interface declares every method, and the allow-list is the sign-in flow alone', () => {
    expect(LINK_CREATE_ALLOWED_FILES).toEqual(['src/auth/link-account.ts']);
    // The allowed file really is the caller.
    expect(stripSource(FILES.get('src/auth/link-account.ts')!).code).toMatch(/\.\s*linkPut\s*\(/);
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
  // The precision cases below judge the rule with an EMPTY allow-list unless a case passes its own (the real list is asserted above).
  const hits = (src: string, file: string, allowed: readonly string[] = []): number => scanLinkMethods(file, src, allowed).length;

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
// The two definition files (the Durable Object module and the state interface) are exempt from the link-method rule and the
// removed-mail rule WHOLE, so a forwarding helper placed in one of them (`export const f = (s) => s.getMailRemoveDefault();`)
// and called from anywhere would not be flagged by either rule. This closes that gap: in each exempt file's code, comments
// stripped, each pinned method name appears EXACTLY as often as the file needs to define or declare it, and a new
// occurrence (a forwarder, an alias, a quoted name) is a red test. Adding a method to either file changes none of these pins
// (they name only the methods the two rules guard); a deliberate second occurrence must be pinned here, with a reason.

/** Occurrences of `name` as a whole word in a file's code with comments stripped, string contents (escapes decoded) included. */
export function nameCount(src: string, name: string): number {
  // Both decodings (continuations stripped, and kept as in a raw template), the larger count: see namesInEitherDecoding.
  const noComments = stripSource(src).noComments;
  return Math.max(...[decodeEscapes(noComments), decodeEscapes(noComments, { keepContinuations: true })]
    .map((text) => [...text.matchAll(new RegExp(`(?<![\\w$])${name}(?![\\w$])`, 'g'))].length));
}

type DefinitionCounts = Readonly<Record<string, Readonly<Record<string, number>>>>;

/**
 * What each pinned name is, today, in each exempt file (verified against the tree at D4c-0c; nothing is a forwarder):
 *  - src/state/bridge-state.ts: ONE occurrence per name, the `async name(...)` method definition of the Durable Object class;
 *  - src/core/state.ts: ONE occurrence per name, the member declaration in `BridgeStateApi`.
 * (The doc comments and header comments that also mention the removed-mail method names are comments, so they are not counted.)
 */
export const LINK_METHOD_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': { linkPut: 1, linkedGet: 1, linkedPut: 1, linkedRotate: 1, linkedDelete: 1, linkedList: 1 },
  'src/core/state.ts': { linkPut: 1, linkedGet: 1, linkedPut: 1, linkedRotate: 1, linkedDelete: 1, linkedList: 1 },
};
/** Same for the removed-mail rule's two methods (D4c-0b: the definition and the declaration, no caller). */
export const MAIL_REMOVE_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': { getMailRemoveDefault: 1, setMailRemoveDefault: 1 },
  'src/core/state.ts': { getMailRemoveDefault: 1, setMailRemoveDefault: 1 },
};

/** Every (file, name) whose count in `files` differs from the pin, as `file: name appears N times, pinned M` (also when the file is missing). */
export function definitionCountProblems(files: ReadonlyMap<string, string>, pins: DefinitionCounts): string[] {
  const out: string[] = [];
  for (const [file, names] of Object.entries(pins)) {
    const src = files.get(file);
    if (src === undefined) { out.push(`${file}: no such file`); continue; }
    for (const [name, pinned] of Object.entries(names)) {
      const n = nameCount(src, name);
      if (n !== pinned) out.push(`${file}: ${name} appears ${n} times in its code, pinned ${pinned}`);
    }
  }
  return out;
}

describe('the exempt definition files hold only the definitions: pinned occurrence counts', () => {
  it('the pins cover exactly the exempt files and exactly the names of each rule', () => {
    for (const pins of [LINK_METHOD_DEFINITION_COUNTS, MAIL_REMOVE_DEFINITION_COUNTS]) expect(Object.keys(pins).sort()).toEqual([...STATE_METHOD_FILES].sort());
    for (const f of STATE_METHOD_FILES) {
      expect(Object.keys(LINK_METHOD_DEFINITION_COUNTS[f]!).sort(), f).toEqual([...LINK_CREATE_METHODS, ...RETIRED_LINKED_METHODS].sort());
      expect(Object.keys(MAIL_REMOVE_DEFINITION_COUNTS[f]!).sort(), f).toEqual([MAIL_REMOVE_GET_METHOD, MAIL_REMOVE_SET_METHOD].sort());
    }
  });

  it('link rule: each of its six method names appears exactly once in the code of each exempt file (the definition, the declaration)', () => {
    expect(definitionCountProblems(FILES, LINK_METHOD_DEFINITION_COUNTS)).toEqual([]);
  });

  it('removed-mail rule: each of its two method names appears exactly once in the code of each exempt file (the definition, the declaration)', () => {
    expect(definitionCountProblems(FILES, MAIL_REMOVE_DEFINITION_COUNTS)).toEqual([]);
  });
});

describe('the definition-count assertion itself (a forwarder in an exempt file turns the rule red)', () => {
  const withAppended = (file: string, extra: string): Map<string, string> => new Map([...FILES].map(([f, s]) => [f, f === file ? `${s}\n${extra}\n` : s] as const));
  const forwarders: readonly (readonly [string, string, string])[] = [
    ['src/core/state.ts', 'getMailRemoveDefault', 'export const fwd = (s: BridgeStateApi) => s.getMailRemoveDefault();'],
    ['src/core/state.ts', 'setMailRemoveDefault', "export const fwd = (s: BridgeStateApi, to: MailRemoveTarget) => stateCall(s, 'setMailRemoveDefault', to);"],
    ['src/state/bridge-state.ts', 'getMailRemoveDefault', 'export async function fwd(s: BridgeState) { return s.getMailRemoveDefault(); }'],
    ['src/state/bridge-state.ts', 'setMailRemoveDefault', 'export const fwd = (s: BridgeState) => s["setMailRemoveDefault"].bind(s);'],
    ['src/state/bridge-state.ts', 'linkPut', 'export const fwd = (s: BridgeState) => s.linkPut;'],
    ['src/core/state.ts', 'linkPut', "export const fwd = (s: BridgeStateApi) => stateCall(s, 'link\\x50ut');"],
    ['src/core/state.ts', 'linkedPut', 'export const fwd = (s: BridgeStateApi) => s.linkedPut;'],
    ['src/state/bridge-state.ts', 'linkedList', 'export const fwd = async (s: BridgeState) => s.linkedList();'],
    ['src/state/bridge-state.ts', 'linkedGet', "export const fwd = (s: BridgeState) => s['linked\\\nGet'];"],
  ];

  it('is green on the unmodified tree and when only comments or look-alikes are added', () => {
    expect(definitionCountProblems(FILES, LINK_METHOD_DEFINITION_COUNTS)).toEqual([]);
    expect(definitionCountProblems(FILES, MAIL_REMOVE_DEFINITION_COUNTS)).toEqual([]);
    const harmless = '// getMailRemoveDefault setMailRemoveDefault linkPut linkedGet\n/* linkedPut linkedList */\nexport const a = getMailRemoveDefaults; export const b = relinkPut; export const c = linkPutter;';
    for (const f of STATE_METHOD_FILES) {
      expect(definitionCountProblems(withAppended(f, harmless), LINK_METHOD_DEFINITION_COUNTS), f).toEqual([]);
      expect(definitionCountProblems(withAppended(f, harmless), MAIL_REMOVE_DEFINITION_COUNTS), f).toEqual([]);
    }
  });

  it('a forwarding helper, alias or quoted name added to an exempt file is reported by file and name, for both rules', () => {
    for (const [file, name, extra] of forwarders) {
      const files = withAppended(file, extra);
      const pins = name.includes('MailRemove') ? MAIL_REMOVE_DEFINITION_COUNTS : LINK_METHOD_DEFINITION_COUNTS;
      expect(definitionCountProblems(files, pins), `${file}: ${extra}`).toEqual([`${file}: ${name} appears 2 times in its code, pinned 1`]);
      // The call-site rules alone stay quiet about the exempt file (that is the gap), and the caller elsewhere is not flagged by them either when allowed.
      expect(scanMailRemoveMethods(file, files.get(file)!)).toEqual([]);
      expect(scanLinkMethods(file, files.get(file)!)).toEqual([]);
    }
  });

  it('a definition that goes missing from an exempt file, or a missing file, is reported too', () => {
    const files = new Map(FILES);
    files.set('src/core/state.ts', FILES.get('src/core/state.ts')!.replace(/^\s*getMailRemoveDefault\(\).*$/m, ''));
    expect(definitionCountProblems(files, MAIL_REMOVE_DEFINITION_COUNTS)).toEqual(['src/core/state.ts: getMailRemoveDefault appears 0 times in its code, pinned 1']);
    files.delete('src/state/bridge-state.ts');
    expect(definitionCountProblems(files, LINK_METHOD_DEFINITION_COUNTS)).toEqual(['src/state/bridge-state.ts: no such file']);
  });
});

describe('a method name split across a line continuation inside a string literal is seen (decodeEscapes strips backslash + line terminator)', () => {
  const lf = '\\\n';
  const crlf = '\\\r\n';
  const cr = '\\\r';
  const ls = '\\\u2028';

  it('removed-mail rule: flagged in every spelling that can carry a continuation, for both methods and every terminator', () => {
    let n = 0;
    for (const t of [lf, crlf, cr, ls, `${lf}${lf}`]) {
      for (const src of [
        `await state['setMailRemove${t}Default']('trash');`, `await stateCall(state, 'get${t}MailRemoveDefault');`, `await stateCall(stub, "getMailRemoveDe${t}fault");`,
        `await state[\`setMail${t}RemoveDefault\`]('archive');`, `type G = BridgeStateApi['get${t}MailRemoveDefault'];`,
        `await state['set${t}MailRemove\\u0044efault']('x');`,
      ]) {
        expect(scanMailRemoveMethods('src/mcp/tools/mail.ts', src, [], []).length, JSON.stringify(src)).toBe(1);
        n++;
      }
    }
    expect(n).toBe(30);
    // Allowed where allowed (the continuation does not change which file may use the name), and a lone escaped backslash is not a continuation.
    expect(scanMailRemoveMethods('src/mail/service.ts', `await stateCall(state, 'get${lf}MailRemoveDefault');`, [], ['src/mail/service.ts'])).toEqual([]);
    expect(scanMailRemoveMethods('src/mail/service.ts', `await stateCall(state, 'set${lf}MailRemoveDefault', 'x');`, [], ['src/mail/service.ts']).length).toBe(1);
    expect(scanMailRemoveMethods('src/mcp/tools/mail.ts', "const s = 'get\\\\\nMailRemoveDefault';", [], [])).toEqual([]);
  });

  it('link rule (an older rule using the same decoder): flagged the same way', () => {
    let n = 0;
    for (const t of [lf, crlf, cr, ls]) {
      for (const src of [
        `await state['link${t}Put'](a);`, `await stateCall(state, 'linked${t}Get', a);`, `await state["linkedRot${t}ate"](p);`, `type P = BridgeStateApi['linked${t}List'];`,
      ]) {
        expect(scanLinkMethods('src/auth/owner.ts', src).length, JSON.stringify(src)).toBe(1);
        n++;
      }
    }
    expect(n).toBe(16);
  });

  it('the other decoder user checked here, the server-message rule, sees a continuation too', () => {
    expect(scanServerMessages('src/mcp/handler.ts', `await server['sendLogging${lf}Message']({});`).length).toBeGreaterThan(0);
    expect(scanServerMessages('src/mcp/handler.ts', `const m = 'notifications/${lf}progress';`).length).toBeGreaterThan(0);
  });
});

describe('a method name beside a line continuation inside a RAW template is seen (both decodings are scanned)', () => {
  // In String.raw (or any tagged template's raw strings) a backslash and line break survive at run time, so stripping them
  // would join the name to its neighbour (`xgetMailRemoveDefault`) and hide it; the storage-method rules also scan the
  // decoding that keeps them.
  const lf = '\\\n';
  const crlf = '\\\r\n';
  const ls = '\\\u2028';
  const raw = (body: string): string => 'const n = String.raw`' + body + '`.split(/\\\\\\s/)[1]; await stateCall(state, n as never);';
  const strippedOnly = (src: string, name: string): boolean => new RegExp(`(?<![\\w$])${name}(?![\\w$])`).test(decodeEscapes(stripSource(src).noComments));

  it('removed-mail rule: flagged once, for both methods, with the name after or before the continuation, for every terminator', () => {
    let n = 0;
    for (const t of [lf, crlf, ls]) {
      for (const [src, name] of [
        [raw(`x${t}getMailRemoveDefault`), 'getMailRemoveDefault'], [raw(`setMailRemoveDefault${t}x`), 'setMailRemoveDefault'],
        [raw(`a${t}getMailRemoveDefault${t}b`), 'getMailRemoveDefault'], ['const k = tag`x' + t + 'setMailRemove\\u0044efault`;', 'setMailRemoveDefault'],
      ] as const) {
        expect(scanMailRemoveMethods('src/mcp/tools/mail.ts', src, [], []).length, JSON.stringify(src)).toBe(1);
        // The gap this closes: the continuation-stripped decoding alone does not see the name.
        expect(strippedOnly(src, name), JSON.stringify(src)).toBe(false);
        n++;
      }
    }
    expect(n).toBe(12);
    // Allowed where allowed; a plain use is still counted once, not once per decoding.
    expect(scanMailRemoveMethods('src/mail/service.ts', raw(`x${lf}getMailRemoveDefault`), [], ['src/mail/service.ts'])).toEqual([]);
    expect(scanMailRemoveMethods('src/mcp/tools/mail.ts', `await stateCall(state, 'getMailRemoveDefault');\n${raw(`x${lf}setMailRemoveDefault`)}`, [], [])
      .map((v) => v.line)).toEqual([1, 3]);   // the raw name is on line 3, after the kept line break
    expect(scanMailRemoveMethods('src/mcp/tools/mail.ts', "await stateCall(state, 'getMailRemoveDefault');", [], []).length).toBe(1);
  });

  it('link rule: flagged once the same way', () => {
    let n = 0;
    for (const t of [lf, crlf, ls]) {
      for (const [src, name] of [[raw(`x${t}linkPut`), 'linkPut'], [raw(`linkedGet${t}x`), 'linkedGet'], [raw(`a${t}linkedList${t}b`), 'linkedList']] as const) {
        expect(scanLinkMethods('src/auth/owner.ts', src).length, JSON.stringify(src)).toBe(1);
        expect(strippedOnly(src, name), JSON.stringify(src)).toBe(false);
        n++;
      }
    }
    expect(n).toBe(9);
  });

  it('a raw-template forwarder added to an exempt definition file breaks its occurrence pin', () => {
    const files = new Map(FILES);
    files.set('src/core/state.ts', `${FILES.get('src/core/state.ts')!}\n${raw(`x${lf}getMailRemoveDefault`)}\n`);
    expect(definitionCountProblems(files, MAIL_REMOVE_DEFINITION_COUNTS)).toEqual(['src/core/state.ts: getMailRemoveDefault appears 2 times in its code, pinned 1']);
    files.set('src/state/bridge-state.ts', `${FILES.get('src/state/bridge-state.ts')!}\n${raw(`linkPut${lf}x`)}\n`);
    expect(definitionCountProblems(files, LINK_METHOD_DEFINITION_COUNTS)).toEqual(['src/state/bridge-state.ts: linkPut appears 2 times in its code, pinned 1']);
  });
});

// ---------------------------------------------------------------------------------------------
// The removed-mail preference (schema v5, deploy D4c-0b; first callers in D4c-0c; owner decisions 43-44): where its two
// storage methods may be used.

/** Sets where mail_update's `remove` sends mail (src/state/bridge-state.ts; BridgeStateApi.setMailRemoveDefault). */
const MAIL_REMOVE_SET_METHOD = 'setMailRemoveDefault';
/** Reads it (src/state/bridge-state.ts; BridgeStateApi.getMailRemoveDefault). */
const MAIL_REMOVE_GET_METHOD = 'getMailRemoveDefault';
/**
 * THE one place to allow the setter. D4c-0b shipped the method with no caller (this list was empty); D4c-0c adds the owner
 * page (`src/auth/owner.ts`), whose actions need an owner session, the same Origin, the CSRF token and a single-use action
 * token; no MCP or gateway path may ever change the setting, so every entry must stay under src/auth/ (checked below).
 */
export const MAIL_REMOVE_SET_ALLOWED_FILES: readonly string[] = ['src/auth/owner.ts'];
/**
 * THE one place to allow the getter: the owner page (`src/auth/owner.ts`, which displays the setting) and the mail service
 * (`src/mail/service.ts`, whose `remove` action reads it, and only when `remove` is given).
 */
export const MAIL_REMOVE_GET_ALLOWED_FILES: readonly string[] = ['src/auth/owner.ts', 'src/categories/mail/entry.ts']; // D6b stage 1: the mail service body moved from src/mail/service.ts

/**
 * Any reference to the removed-mail preference's storage methods outside their allowed files and the two definition
 * files (the Durable Object module and the state interface): a call (`state.getMailRemoveDefault()`, optional calls,
 * `.call`/`.bind`), a bracket or quoted-name use (`state['setMailRemoveDefault']`, `stateCall(stub, 'getMailRemoveDefault')`),
 * a destructuring or alias, a type reference. As in scanLinkMethods, the text searched is the code plus string-literal
 * contents with `\u`/`\x` escapes decoded; comments are not searched; a name assembled at run time is not seen.
 */
export function scanMailRemoveMethods(file: string, src: string, setAllowed: readonly string[] = MAIL_REMOVE_SET_ALLOWED_FILES,
  getAllowed: readonly string[] = MAIL_REMOVE_GET_ALLOWED_FILES): Violation[] {
  if (STATE_METHOD_FILES.has(file)) return [];
  const names = [
    ...(setAllowed.includes(file) ? [] : [MAIL_REMOVE_SET_METHOD]), ...(getAllowed.includes(file) ? [] : [MAIL_REMOVE_GET_METHOD]),
  ];
  if (names.length === 0) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, names, 'removed-mail preference storage method outside its allowed files');
}

describe('the removed-mail preference methods are used only where allowed (D4c-0c: the owner page and the mail service)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanMailRemoveMethods)).toEqual([]);
  });

  it('the allow-lists are exactly the D4c-0c callers', () => {
    expect([...MAIL_REMOVE_SET_ALLOWED_FILES]).toEqual(['src/auth/owner.ts']);
    expect([...MAIL_REMOVE_GET_ALLOWED_FILES]).toEqual(['src/auth/owner.ts', 'src/categories/mail/entry.ts']);
  });

  it('is not vacuous: both definition files define both methods, every allowed file exists and uses its method, and the setter stays on the owner page', () => {
    for (const f of STATE_METHOD_FILES) {
      expect(FILES.has(f), f).toBe(true);
      const code = stripSource(FILES.get(f)!).code;
      for (const n of [MAIL_REMOVE_SET_METHOD, MAIL_REMOVE_GET_METHOD]) expect(code, `${f} ${n}`).toMatch(new RegExp(`(?<![\\w$])${n}\\(`));
    }
    for (const [list, n] of [[MAIL_REMOVE_SET_ALLOWED_FILES, MAIL_REMOVE_SET_METHOD], [MAIL_REMOVE_GET_ALLOWED_FILES, MAIL_REMOVE_GET_METHOD]] as const) {
      for (const f of list) {
        expect(FILES.has(f), `${n} allowed in ${f}: no such file`).toBe(true);
        expect(STATE_METHOD_FILES.has(f), f).toBe(false);
        expect(decodeEscapes(stripSource(FILES.get(f)!).noComments), `${n} allowed in ${f}, which does not use it`).toMatch(new RegExp(`(?<![\\w$])${n}(?![\\w$])`));
      }
    }
    for (const f of MAIL_REMOVE_SET_ALLOWED_FILES) expect(f, `${MAIL_REMOVE_SET_METHOD} allowed outside src/auth/`).toMatch(/^src\/auth\//);
    // The rule really runs over the files that will call these methods in D4c-0c.
    for (const f of ['src/auth/owner.ts', 'src/categories/mail/entry.ts']) expect(FILES.has(f), f).toBe(true);
  });
});

describe('the removed-mail preference rule itself (precision)', () => {
  // The precision cases run with EMPTY allow-lists unless a case passes its own: they test the rule, not today's callers.
  const hits = (src: string, file: string, setAllowed: readonly string[] = [], getAllowed: readonly string[] = []): number =>
    scanMailRemoveMethods(file, src, setAllowed, getAllowed).length;

  it('flags a call of either method in an auth, mail, MCP, gateway, connector or other file', () => {
    const files = ['src/auth/owner.ts', 'src/auth/pages.ts', 'src/mail/service.ts', 'src/mcp/tools/mail.ts', 'src/mcp/audit.ts', 'src/gateway/accounts.ts',
      'src/connectors/icloud/mail.ts', 'src/app.ts', 'src/state/other.ts'];
    let n = 0;
    for (const file of files) {
      for (const src of ['await state.getMailRemoveDefault();', "await h.state.setMailRemoveDefault('trash');", 'const to = await this.state.getMailRemoveDefault();']) {
        expect(hits(src, file), `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(files.length * 3);
  });

  it('flags the other spellings: optional call, brackets, quoted name, stateCall, destructuring, alias, bind, type reference, escapes', () => {
    for (const src of [
      'await state?.getMailRemoveDefault?.();', "await state['setMailRemoveDefault']('trash');", 'await state[`getMailRemoveDefault`]();',
      'await state["setMailRemoveDefault"]("archive");', "await stateCall(state, 'getMailRemoveDefault');", "await stateCall(stub, 'setMailRemoveDefault', 'trash');",
      'await stateCall(stub, "getMailRemoveDefault");', 'await stateCall(stub, `setMailRemoveDefault`, to);',
      'const { getMailRemoveDefault } = state; await getMailRemoveDefault();', 'const { setMailRemoveDefault: set } = state;',
      'const get = state.getMailRemoveDefault;', 'const set = state.setMailRemoveDefault.bind(state);', "await state.setMailRemoveDefault.call(state, 'trash');",
      'await Reflect.apply(state.getMailRemoveDefault, state, []);', "type G = BridgeStateApi['getMailRemoveDefault'];",
      "type P = Pick<BridgeStateApi, 'setMailRemoveDefault' | 'getControl'>;", "await state['getMail\\x52emoveDefault']();",
      "await state['setMailRemove\\u0044efault']('trash');", "await stateCall(state, 'get\\u{4d}ailRemoveDefault');",
      'const fns = [state.getMailRemoveDefault, state.setMailRemoveDefault];', 'x.setMailRemoveDefault\n  (a);',
    ]) {
      expect(hits(src, 'src/mcp/tools/mail.ts'), src).toBeGreaterThan(0);
    }
  });

  it('does not flag the definitions, the interface, look-alikes, comments or strings that only contain the words', () => {
    const def = "async getMailRemoveDefault(): Promise<MailRemoveTarget> { return 'archive'; }\nasync setMailRemoveDefault(to: MailRemoveTarget): Promise<void> { void to; }";
    expect(hits(def, 'src/state/bridge-state.ts')).toBe(0);
    expect(hits('getMailRemoveDefault(): Promise<MailRemoveTarget>;\nsetMailRemoveDefault(to: MailRemoveTarget): Promise<void>;', 'src/core/state.ts')).toBe(0);
    for (const src of [
      'const a = getMailRemoveDefaults(x); const b = x.setMailRemoveDefaultTo; const c = resetMailRemoveDefault; const d = mailRemoveDefault;',
      'const e = getMailRemoveDefault_; const f = $getMailRemoveDefault; const g = MAIL_REMOVE_TARGETS; type T = MailRemoveTarget;',
      '// await state.getMailRemoveDefault(); state.setMailRemoveDefault()\nconst a = 1;', '/* setMailRemoveDefault getMailRemoveDefault */ const a = 1;',
      "const msg = 'get mail remove default'; const s = `get${'MailRemove'}Default`;", 'const removeTo = req.remove ? 1 : 0; const mailRemoveTo = 2;',
    ]) {
      expect(hits(src, 'src/mail/service.ts'), src).toBe(0);
    }
    // The definitions and the interface are exempt ONLY in their own two files.
    expect(hits(def, 'src/state/other.ts')).toBe(2);
    expect(hits(def, 'src/auth/owner.ts')).toBe(2);
  });

  it('the allow-lists are the one place to allow each method: in the listed file only, and only that method', () => {
    const get = 'const to = await stateCall(state, \'getMailRemoveDefault\');';
    const set = 'await stateCall(state, \'setMailRemoveDefault\', \'trash\');';
    expect(hits(get, 'src/mail/service.ts', [], ['src/mail/service.ts'])).toBe(0);
    expect(hits(set, 'src/mail/service.ts', [], ['src/mail/service.ts'])).toBe(1);
    expect(hits(get, 'src/mail/other.ts', [], ['src/mail/service.ts'])).toBe(1);
    expect(hits(`${get}\n${set}`, 'src/auth/owner.ts', ['src/auth/owner.ts'], ['src/auth/owner.ts'])).toBe(0);
    expect(hits(`${get}\n${set}`, 'src/auth/owner.ts', ['src/auth/owner.ts'], [])).toBe(1);
    expect(hits(`${get}\n${set}`, 'src/auth/owner.ts')).toBe(2);
    expect(scanMailRemoveMethods('src/auth/owner.ts', `const a = 1;\n${get}\n${set}`, [], []).map((v) => v.line)).toEqual([2, 3]);
    // The real allow-lists, applied to the real call sites' spelling: the setter only in the owner page, the getter in the owner page and the mail service.
    expect(scanMailRemoveMethods('src/auth/owner.ts', `${get}\n${set}`)).toEqual([]);
    // D6b stage 1: the mail service body (the getter's caller) moved to src/categories/mail/entry.ts; its old path is a shim, no longer allowed.
    expect(scanMailRemoveMethods('src/categories/mail/entry.ts', get)).toEqual([]);
    expect(scanMailRemoveMethods('src/categories/mail/entry.ts', set).length).toBe(1);
    expect(scanMailRemoveMethods('src/mail/service.ts', get).length).toBe(1);
    for (const f of ['src/mcp/tools/mail.ts', 'src/auth/pages.ts', 'src/gateway/accounts.ts', 'src/app.ts']) {
      expect(scanMailRemoveMethods(f, get).length, f).toBe(1);
      expect(scanMailRemoveMethods(f, set).length, f).toBe(1);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// The cursor storage methods (deploy D6a): shipped with NO caller, as the removed-mail methods were in D4c-0b. The
// Durable Object class defines them and the state API interface declares them; nothing else in src/ may name them until
// the tool-surface deploy (D6b) adds its callers and moves them into an allow-list here.

/** Stores a server-side cursor row and returns its handle (src/state/bridge-state.ts; BridgeStateApi.cursorPut). */
const CURSOR_PUT_METHOD = 'cursorPut';
/** Reads a cursor row back by handle (src/state/bridge-state.ts; BridgeStateApi.cursorTake). */
const CURSOR_TAKE_METHOD = 'cursorTake';
/** THE one place to allow callers. D6a shipped the methods with no caller; D6b's p2 cursors (src/gateway/cursors.ts) are
 *  the first and only caller. */
export const CURSOR_METHOD_ALLOWED_FILES: readonly string[] = ['src/gateway/cursors.ts'];

/** What each exempt file holds, as for the other two rules: ONE occurrence per name, the definition or the declaration. */
export const CURSOR_METHOD_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': { cursorPut: 1, cursorTake: 1 },
  'src/core/state.ts': { cursorPut: 1, cursorTake: 1 },
};

/**
 * Any reference to a cursor storage method outside the two definition files and the allowed files: a call, optional call,
 * `.call`/`.bind`, bracket or quoted-name use, `stateCall(stub, 'cursorPut', …)`, destructuring, alias or type reference.
 * Searched text and limits are as for scanLinkMethods.
 */
export function scanCursorMethods(file: string, src: string, allowed: readonly string[] = CURSOR_METHOD_ALLOWED_FILES): Violation[] {
  if (STATE_METHOD_FILES.has(file) || allowed.includes(file)) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, [CURSOR_PUT_METHOD, CURSOR_TAKE_METHOD], 'cursor storage method outside its allowed files (only src/gateway/cursors.ts, D6b)');
}

describe('the cursor storage methods are called only by src/gateway/cursors.ts (D6a shipped them; D6b is the caller)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanCursorMethods)).toEqual([]);
    expect([...CURSOR_METHOD_ALLOWED_FILES]).toEqual(['src/gateway/cursors.ts']);
    // The allowed file really is the caller (through stateCall, both methods).
    const code = stripSource(FILES.get('src/gateway/cursors.ts')!).noComments;
    expect(code).toMatch(/stateCall\(state, 'cursorPut'/);
    expect(code).toMatch(/stateCall\(state, 'cursorTake'/);
  });

  it('the pins cover exactly the two exempt files and the two names, and each name appears exactly once in each (the definition, the declaration)', () => {
    expect(Object.keys(CURSOR_METHOD_DEFINITION_COUNTS).sort()).toEqual([...STATE_METHOD_FILES].sort());
    for (const f of STATE_METHOD_FILES) expect(Object.keys(CURSOR_METHOD_DEFINITION_COUNTS[f]!).sort(), f).toEqual([CURSOR_PUT_METHOD, CURSOR_TAKE_METHOD].sort());
    expect(definitionCountProblems(FILES, CURSOR_METHOD_DEFINITION_COUNTS)).toEqual([]);
  });

  it('is not vacuous: both definition files define both methods', () => {
    for (const f of STATE_METHOD_FILES) {
      const code = stripSource(FILES.get(f)!).code;
      for (const n of [CURSOR_PUT_METHOD, CURSOR_TAKE_METHOD]) expect(code, `${f} ${n}`).toMatch(new RegExp(`(?<![\\w$])${n}\\(`));
    }
  });

  it('flags every spelling of a use outside the exempt files, in any file, and nothing that only looks alike', () => {
    const flagged = [
      'await state.cursorPut(g, t, h, s);', 'const c = await this.state.cursorTake(handle, g, t, h);', 'await state?.cursorPut?.(a);', "await state['cursorTake'](a);",
      "await stateCall(stub, 'cursorPut', a, b, c, d);", 'const { cursorTake } = state;', 'const put = state.cursorPut.bind(state);', "type P = BridgeStateApi['cursorPut'];",
      "await state['cursor\\x50ut'](a);", "await state['cursor\\\nTake'](a);",
    ];
    for (const file of ['src/mcp/tools/mail.ts', 'src/gateway/accounts.ts', 'src/auth/owner.ts', 'src/app.ts', 'src/state/other.ts']) {
      for (const src of flagged) expect(scanCursorMethods(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
    }
    for (const src of [
      '// await state.cursorPut(a)\nconst a = 1;', '/* cursorTake */ const a = 1;', "const m = 'cursor put and cursor take';", 'const a = cursorPutter(x); const b = x.cursorTakeAll; const c = recursorPut;',
      'const cursorTaken = 1; const cursor = state.cursor;',
    ]) expect(scanCursorMethods('src/mcp/tools/mail.ts', src), src).toEqual([]);
    // The exempt files are not flagged by the call rule (the definition counts guard them), and an allowed file is accepted.
    for (const f of STATE_METHOD_FILES) expect(scanCursorMethods(f, 'async cursorPut(a: string) { return a; }\ncursorTake(h: string): Promise<string | null>;')).toEqual([]);
    expect(scanCursorMethods('src/gateway/cursors.ts', 'await state.cursorPut(a, b, c, d);', ['src/gateway/cursors.ts'])).toEqual([]);
    expect(scanCursorMethods('src/gateway/other.ts', 'await state.cursorPut(a, b, c, d);', ['src/gateway/cursors.ts']).length).toBe(1);
  });

  it('a forwarding helper, alias or quoted name added to an exempt file breaks its occurrence pin; comments and look-alikes do not', () => {
    const withAppended = (file: string, extra: string): Map<string, string> => new Map([...FILES].map(([f, s]) => [f, f === file ? `${s}\n${extra}\n` : s] as const));
    const harmless = '// cursorPut cursorTake\n/* cursorPut */\nexport const a = cursorPutter; export const b = recursorTake;';
    for (const f of STATE_METHOD_FILES) {
      expect(definitionCountProblems(withAppended(f, harmless), CURSOR_METHOD_DEFINITION_COUNTS), f).toEqual([]);
      expect(definitionCountProblems(withAppended(f, 'export const fwd = (s: BridgeStateApi) => s.cursorPut;'), CURSOR_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: cursorPut appears 2 times in its code, pinned 1`]);
      expect(definitionCountProblems(withAppended(f, "export const fwd = (s: BridgeStateApi) => stateCall(s, 'cursor\\x54ake');"), CURSOR_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: cursorTake appears 2 times in its code, pinned 1`]);
    }
    const files = new Map(FILES);
    files.set('src/core/state.ts', FILES.get('src/core/state.ts')!.replace(/(?<![\w$])cursorTake(?![\w$])/g, 'renamed'));
    expect(definitionCountProblems(files, CURSOR_METHOD_DEFINITION_COUNTS)).toEqual(['src/core/state.ts: cursorTake appears 0 times in its code, pinned 1']);
  });
});

// ---------------------------------------------------------------------------------------------
// The grant-view storage methods (deploy D6b): shipped with NO caller, as the cursor methods were in D6a. The Durable
// Object class defines them and the state API interface declares them; nothing else in src/ may name them until D7a adds
// the first caller and moves it into the allow-list here.

const GRANT_VIEW_PUT_METHOD = 'grantViewPut';
const GRANT_VIEW_GET_METHOD = 'grantViewGet';
/** THE one place to allow callers. D6b ships the methods with no caller, so this list is empty. */
export const GRANT_VIEW_METHOD_ALLOWED_FILES: readonly string[] = [];

/** ONE occurrence per name in each exempt file: the definition, the declaration. */
export const GRANT_VIEW_METHOD_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': { grantViewGet: 1, grantViewPut: 1 },
  'src/core/state.ts': { grantViewGet: 1, grantViewPut: 1 },
};

/** Any reference to a grant-view method outside the two definition files and the allowed files (as scanCursorMethods). */
export function scanGrantViewMethods(file: string, src: string, allowed: readonly string[] = GRANT_VIEW_METHOD_ALLOWED_FILES): Violation[] {
  if (STATE_METHOD_FILES.has(file) || allowed.includes(file)) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, [GRANT_VIEW_GET_METHOD, GRANT_VIEW_PUT_METHOD], 'grant-view storage method outside its allowed files (no caller until D7a)');
}

describe('the grant-view storage methods have no caller (D6b)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanGrantViewMethods)).toEqual([]);
    expect([...GRANT_VIEW_METHOD_ALLOWED_FILES]).toEqual([]);
  });

  it('the pins cover exactly the two exempt files and the two names, and each name appears exactly once in each', () => {
    expect(Object.keys(GRANT_VIEW_METHOD_DEFINITION_COUNTS).sort()).toEqual([...STATE_METHOD_FILES].sort());
    for (const f of STATE_METHOD_FILES) expect(Object.keys(GRANT_VIEW_METHOD_DEFINITION_COUNTS[f]!).sort(), f).toEqual([GRANT_VIEW_GET_METHOD, GRANT_VIEW_PUT_METHOD].sort());
    expect(definitionCountProblems(FILES, GRANT_VIEW_METHOD_DEFINITION_COUNTS)).toEqual([]);
    for (const f of STATE_METHOD_FILES) {
      const code = stripSource(FILES.get(f)!).code;
      for (const n of [GRANT_VIEW_GET_METHOD, GRANT_VIEW_PUT_METHOD]) expect(code, `${f} ${n}`).toMatch(new RegExp(`(?<![\\w$])${n}\\(`));
    }
  });

  it('flags every spelling of a use outside the exempt files, and nothing that only looks alike; a forwarder in an exempt file breaks its pin', () => {
    for (const src of ["await state.grantViewGet(g, null);", "await stateCall(stub, 'grantViewPut', g, h, v);", "await state['grant\\x56iewGet'](g, h);",
      'const { grantViewPut } = state;']) {
      for (const file of ['src/gateway/tools.ts', 'src/auth/front.ts', 'src/mcp/tools/accounts.ts']) expect(scanGrantViewMethods(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
    }
    expect(scanGrantViewMethods('src/gateway/tools.ts', '// grantViewGet\nconst grantViews = 1; const x = grantViewGetter;')).toEqual([]);
    expect(scanGrantViewMethods('src/auth/front.ts', 'await state.grantViewGet(g, null);', ['src/auth/front.ts'])).toEqual([]);
    const withAppended = (file: string, extra: string): Map<string, string> => new Map([...FILES].map(([f, s]) => [f, f === file ? `${s}\n${extra}\n` : s] as const));
    for (const f of STATE_METHOD_FILES) {
      expect(definitionCountProblems(withAppended(f, 'export const fwd = (s: BridgeStateApi) => s.grantViewPut;'), GRANT_VIEW_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: grantViewPut appears 2 times in its code, pinned 1`]);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// WHO MAY CALL WHAT (Run 2, deploy S2). S1a shipped ten Durable Object methods (schema v6: the settings document, the sealed
// panel secrets, the per-account purge, the link scope update) with NO caller, and a rule that kept it so. S2 adds the callers,
// and this section REPLACES that rule: every method gets an allow-list of the files that may name it (plus linkRotate, which
// the sign-in vault now rotates through), each allowed file must really be a caller (a stale allowance is a red test), and the
// two definition files are held to their pinned occurrence counts as before. Around the methods sit the functions that carry
// them (who may seal, who may read a client secret, who may apply a change, who may open the REST vault), the import
// boundaries (the tool and connector layers never reach the settings store or its planner; the step-up module stays inside the
// panel) and one importer pin (src/gateway/rest-send.ts).
//
// An allow-list is the narrowest named list. A new caller is added HERE, in its own reviewed commit, with its reason; nothing
// below is widened to make room for new code.

/** The ten methods S1a adds (src/state/bridge-state.ts; BridgeStateApi), sorted. */
export const S1A_STATE_METHODS: readonly string[] = [
  'accountPurge', 'linkScopesSet', 'secretDelete', 'secretGet', 'secretList', 'secretPut', 'settingsApply', 'settingsGet', 'settingsHistory',
  'settingsRevision',
];
/** The methods this section guards: the ten, plus the per-account link rotation (S2: the REST vault is its one caller), sorted. */
export const STATE_METHOD_CALLER_PINNED: readonly string[] = [...S1A_STATE_METHODS, 'linkRotate'].sort();

/**
 * THE one place to allow callers of these methods (linkPut, the twelfth, has LINK_CREATE_ALLOWED_FILES above: src/auth/link-account.ts).
 * Why each caller:
 *  - settingsGet: loadSettings (src/settings/store.ts); the request boundary (src/mcp/handler.ts) and the panel call loadSettings, never the method.
 *  - settingsApply, secretPut, secretDelete: the settings store only: applyChange (the compare-and-set and the sealed secret writes
 *    after the passkey rule) and forgetUnusedSecrets. No other file can change what Claude may do.
 *  - settingsHistory: the panel's change log (src/auth/owner.ts). settingsRevision: the panel's diff and undo (owner.ts), and the
 *    store's undo plan (undoPrior). (The brief allowed the store to read the history too; it does not, so it is not allowed.)
 *  - secretList: names and dates only, never a value: the apps page and the account editor (owner.ts), the sign-in start, which
 *    checks that the account's app has a secret (link-account.ts), and the store's forget-unused-secrets (store.ts).
 *    S5a: the account status reads (gateway/accounts.ts), to say that an account's panel password is missing.
 *  - secretGet: the one method that returns a sealed secret: only the secrets broker (src/core/secrets.ts, appClientSecret).
 *  - accountPurge: removing an account on the panel (owner.ts).
 *  - linkRotate, linkScopesSet: the REST vault, after a refresh (src/gateway/oauth/access.ts).
 */
export const STATE_METHOD_CALLERS: Readonly<Record<string, readonly string[]>> = {
  accountPurge: ['src/auth/owner.ts'],
  linkRotate: ['src/gateway/oauth/access.ts'],
  linkScopesSet: ['src/gateway/oauth/access.ts'],
  secretDelete: ['src/settings/store.ts'],
  secretGet: ['src/core/secrets.ts'],
  secretList: ['src/auth/link-account.ts', 'src/auth/owner.ts', 'src/gateway/accounts.ts', 'src/settings/store.ts'],
  secretPut: ['src/settings/store.ts'],
  settingsApply: ['src/settings/store.ts'],
  settingsGet: ['src/settings/store.ts'],
  settingsHistory: ['src/auth/owner.ts'],
  settingsRevision: ['src/auth/owner.ts', 'src/settings/store.ts'],
};

/** ONE occurrence per name in each exempt file: the definition, the declaration. */
export const STATE_METHOD_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': Object.fromEntries(STATE_METHOD_CALLER_PINNED.map((n) => [n, 1])),
  'src/core/state.ts': Object.fromEntries(STATE_METHOD_CALLER_PINNED.map((n) => [n, 1])),
};

/**
 * Any reference to one of the guarded methods in a file that is not one of its allowed callers and not one of the two definition
 * files: a call, optional call, `.call`/`.bind`, bracket or quoted-name use, `stateCall(stub, 'secretGet', …)`, destructuring,
 * alias or type reference. Searched text and limits are as for scanLinkMethods.
 */
export function scanStateMethodCallers(file: string, src: string, callers: Readonly<Record<string, readonly string[]>> = STATE_METHOD_CALLERS): Violation[] {
  if (STATE_METHOD_FILES.has(file)) return [];
  const names = Object.keys(callers).filter((n) => !callers[n]!.includes(file));
  if (names.length === 0) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, names, 'storage method outside its allowed caller files (S2 caller allow-list)');
}

describe('the schema v6 storage methods are called only by their pinned files (S1a shipped them; S2 adds the callers)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanStateMethodCallers)).toEqual([]);
    expect([...S1A_STATE_METHODS]).toEqual([...S1A_STATE_METHODS].sort());
    expect(S1A_STATE_METHODS).toHaveLength(10);
    expect(STATE_METHOD_CALLER_PINNED).toHaveLength(11);
    expect(Object.keys(STATE_METHOD_CALLERS).sort()).toEqual([...STATE_METHOD_CALLER_PINNED]);
  });

  it('pins the exact allow-lists (a change here is a reviewed change)', () => {
    expect(STATE_METHOD_CALLERS).toEqual({
      accountPurge: ['src/auth/owner.ts'],
      linkRotate: ['src/gateway/oauth/access.ts'],
      linkScopesSet: ['src/gateway/oauth/access.ts'],
      secretDelete: ['src/settings/store.ts'],
      secretGet: ['src/core/secrets.ts'],
      secretList: ['src/auth/link-account.ts', 'src/auth/owner.ts', 'src/gateway/accounts.ts', 'src/settings/store.ts'],
      secretPut: ['src/settings/store.ts'],
      settingsApply: ['src/settings/store.ts'],
      settingsGet: ['src/settings/store.ts'],
      settingsHistory: ['src/auth/owner.ts'],
      settingsRevision: ['src/auth/owner.ts', 'src/settings/store.ts'],
    });
    // linkPut's one caller is pinned by the link-method rule above (as is its refusal for everyone else).
    expect([...LINK_CREATE_ALLOWED_FILES]).toEqual(['src/auth/link-account.ts']);
  });

  it('every allowed file really is a caller of its method (an allowance nothing uses is a hole: remove it)', () => {
    for (const [name, files] of Object.entries(STATE_METHOD_CALLERS)) {
      for (const f of files) {
        expect(FILES.has(f), `${name}: ${f} exists`).toBe(true);
        const code = stripSource(FILES.get(f)!).noComments;
        expect(namesInEitherDecoding(f, code, [name], 'x').length, `${name} is named in ${f}`).toBeGreaterThan(0);
      }
    }
    // The ways the callers reach the methods: always through stateCall, never a second implementation.
    expect(stripSource(FILES.get('src/core/secrets.ts')!).noComments).toMatch(/stateCall\(\s*getState\(env\),\s*'secretGet'/);
    expect(stripSource(FILES.get('src/settings/store.ts')!).noComments).toMatch(/stateCall\(deps\.state, 'settingsGet'/);
    expect(stripSource(FILES.get('src/settings/store.ts')!).noComments).toMatch(/stateCall\(deps\.state, 'settingsApply'/);
    expect(stripSource(FILES.get('src/gateway/oauth/access.ts')!).noComments).toMatch(/stateCall\(state, 'linkRotate'/);
  });

  it('the pins cover exactly the two exempt files and the eleven names, and each name appears exactly once in each (the definition, the declaration)', () => {
    expect(Object.keys(STATE_METHOD_DEFINITION_COUNTS).sort()).toEqual([...STATE_METHOD_FILES].sort());
    for (const f of STATE_METHOD_FILES) expect(Object.keys(STATE_METHOD_DEFINITION_COUNTS[f]!).sort(), f).toEqual([...STATE_METHOD_CALLER_PINNED]);
    expect(definitionCountProblems(FILES, STATE_METHOD_DEFINITION_COUNTS)).toEqual([]);
  });

  it('is not vacuous: both definition files define or declare all eleven', () => {
    for (const f of STATE_METHOD_FILES) {
      const code = stripSource(FILES.get(f)!).code;
      for (const n of STATE_METHOD_CALLER_PINNED) expect(code, `${f} ${n}`).toMatch(new RegExp(`(?<![\\w$])${n}\\(`));
    }
  });

  it('flags every spelling of a use of each method outside its allowed callers (including files allowed for ANOTHER method), and nothing that only looks alike', () => {
    const everyFile = ['src/auth/owner.ts', 'src/auth/link-account.ts', 'src/settings/store.ts', 'src/core/secrets.ts', 'src/gateway/oauth/access.ts', 'src/mcp/tools/account.ts', 'src/mcp/handler.ts', 'src/state/other.ts'];
    let n = 0;
    for (const name of STATE_METHOD_CALLER_PINNED) {
      const head = name.slice(0, 4);
      const tail = name.slice(5);
      const fifth = name.charCodeAt(4).toString(16).padStart(2, '0');
      for (const src of [
        `await state.${name}(a);`, `await state?.${name}?.(a);`, `await state['${name}'](a);`, `await stateCall(stub, '${name}', a);`, `const { ${name} } = state;`,
        `const f = state.${name}.bind(state);`, `type T = BridgeStateApi['${name}'];`, `await state['${head}\\x${fifth}${tail}'](a);`,
        `await state['${head}\\\n${name.slice(4)}'](a);`,
      ]) {
        for (const file of everyFile.filter((f) => !STATE_METHOD_CALLERS[name]!.includes(f))) {
          expect(scanStateMethodCallers(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
          n++;
        }
        for (const file of STATE_METHOD_CALLERS[name]!) expect(scanStateMethodCallers(file, src), `${file}: ${src}`).toEqual([]);
      }
    }
    expect(n).toBeGreaterThanOrEqual(11 * 9 * 3);
    for (const src of [
      '// await state.settingsApply(0, doc, s, null)\nconst a = 1;', '/* secretGet secretPut accountPurge linkRotate */ const a = 1;',
      "const m = 'settings get and secret put';", 'const a = settingsGetter; const b = x.secretListAll; const c = reaccountPurge; const d = linkScopesSetter; const e = linkRotated;',
      'const settingsRev = 1; const secret = state.secret; const settings = state.settings;',
    ]) expect(scanStateMethodCallers('src/mcp/tools/account.ts', src), src).toEqual([]);
    // The exempt files are not flagged by the call rule (the definition counts guard them).
    for (const f of STATE_METHOD_FILES) expect(scanStateMethodCallers(f, 'async secretGet(n: string) { return n; }\nsettingsGet(k: number): Promise<unknown>;\nlinkRotate(a: string): Promise<boolean>;')).toEqual([]);
    // The rule takes its list as an argument: the same call is accepted where listed and flagged elsewhere.
    expect(scanStateMethodCallers('src/core/secrets.ts', 'await state.secretGet(n);', { secretGet: ['src/core/secrets.ts'] })).toEqual([]);
    expect(scanStateMethodCallers('src/core/other.ts', 'await state.secretGet(n);', { secretGet: ['src/core/secrets.ts'] }).length).toBe(1);
  });

  it('a forwarding helper, alias or quoted name added to an exempt file breaks its occurrence pin; comments and look-alikes do not', () => {
    const withAppended = (file: string, extra: string): Map<string, string> => new Map([...FILES].map(([f, s]) => [f, f === file ? `${s}\n${extra}\n` : s] as const));
    const harmless = '// settingsApply secretGet accountPurge linkRotate\n/* linkScopesSet */\nexport const a = settingsGetter; export const b = resecretPut;';
    for (const f of STATE_METHOD_FILES) {
      expect(definitionCountProblems(withAppended(f, harmless), STATE_METHOD_DEFINITION_COUNTS), f).toEqual([]);
      expect(definitionCountProblems(withAppended(f, 'export const fwd = (s: BridgeStateApi) => s.secretGet;'), STATE_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: secretGet appears 2 times in its code, pinned 1`]);
      expect(definitionCountProblems(withAppended(f, "export const fwd = (s: BridgeStateApi) => stateCall(s, 'account\\x50urge', 'x');"), STATE_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: accountPurge appears 2 times in its code, pinned 1`]);
      expect(definitionCountProblems(withAppended(f, 'export const fwd = (s: BridgeStateApi) => s.linkRotate;'), STATE_METHOD_DEFINITION_COUNTS))
        .toEqual([`${f}: linkRotate appears 2 times in its code, pinned 1`]);
    }
    const files = new Map(FILES);
    files.set('src/core/state.ts', FILES.get('src/core/state.ts')!.replace(/(?<![\w$])settingsHistory(?![\w$])/g, 'renamed'));
    expect(definitionCountProblems(files, STATE_METHOD_DEFINITION_COUNTS)).toEqual(['src/core/state.ts: settingsHistory appears 0 times in its code, pinned 1']);
  });
});

// The functions that carry those methods. A name is searched as a whole word in every src/ file's code and string contents
// (escapes decoded), so a call, an import, an alias, a re-export or a type reference all count; the file that DEFINES it and
// the listed callers are the only files that may name it. (An alias created in a listed caller and used elsewhere would have to
// be imported from there: the reach rules and the importer pins catch that.)

export interface FunctionPin { readonly definedIn: string; readonly callers: readonly string[] }
/**
 * THE one place to allow callers of these functions.
 *  - appClientSecret: reads a panel app's client secret (the one caller of secretGet): the egress adds it to a token request, after
 *    its own checks of path, form keys and provider (src/core/egress.ts), and nowhere else.
 *  - sealPanelSecret: seals a panel-entered secret: only the settings store, inside applyChange.
 *  - applyChange, forgetUnusedSecrets: the settings writers: only the owner panel's routes (src/auth/owner.ts), which hold the
 *    session, CSRF and action-token checks. The store verifies the passkey step-up itself.
 *  - createWebEgress (S4): builds what sends the owner's web tools; only the composition root (src/app.ts).
 *  - webToolKey (S4): opens a web tool's key (inside the broker): only the web egress, which attaches it last.
 *  - runWebTool (S4): runs a web tool with its stored key: only the MCP registration (register.ts) and the panel's test button,
 *    which holds the session, CSRF and action-token checks.
 *    sealWebToolKey: seals a key typed on the panel: only the settings store, inside applyChange.
 *  - revokeStoredLink: signs an account out at the provider: only the panel's account removal.
 *  - openRestVault: opens a REST mail account's token vault for one call: only the call context's openRestMailVault, which resolves
 *    the binding and the app and computes the call's abilities first.
 *  - openRestMailVault: the call context's wrapper: only the mail entry (which never calls openRestVault itself).
 *    (Both pinned from the supervisor's answer; wave 2 had not landed when this was written, so the integrator re-checks them.)
 *  - sealAccountPassword (S5a): seals an account password typed on the panel: only the settings store, inside applyChange.
 *  - accountLogin (S5a): opens an account password for an IMAP or SMTP sign-in: only the session module's openLogin.
 *  - openLogin (S5a): hands that sign-in its password: only the send recipe (and the session module itself).
 *  - accountBasic (S5a): the DAV Authorization value of an account: only the egress, which attaches it last.
 *  - accountFingerprint (S5a): the password's breaker fingerprint and nothing else: only the two DAV category entries.
 *  - settingsFileMark (S5b): the mark of a settings file (an HMAC under a key derived for that purpose): only the panel's download
 *    and restore.
 */
export const FUNCTION_PINS: Readonly<Record<string, FunctionPin>> = {
  accountBasic: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
  accountFingerprint: { definedIn: 'src/core/secrets.ts', callers: ['src/categories/calendar/entry.ts', 'src/categories/contacts/entry.ts'] },
  accountLogin: { definedIn: 'src/core/secrets.ts', callers: ['src/gateway/sessions/imap.ts'] },
  appClientSecret: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
  applyChange: { definedIn: 'src/settings/store.ts', callers: ['src/auth/owner.ts'] },
  createWebEgress: { definedIn: 'src/core/egress.ts', callers: ['src/app.ts'] },
  forgetUnusedSecrets: { definedIn: 'src/settings/store.ts', callers: ['src/auth/owner.ts'] },
  openLogin: { definedIn: 'src/gateway/sessions/imap.ts', callers: ['src/gateway/send.ts'] },
  openRestMailVault: { definedIn: 'src/gateway/call-context.ts', callers: ['src/categories/mail/entry.ts'] },
  openRestVault: { definedIn: 'src/gateway/oauth/access.ts', callers: ['src/gateway/call-context.ts'] },
  revokeStoredLink: { definedIn: 'src/gateway/oauth/access.ts', callers: ['src/auth/owner.ts'] },
  runWebTool: { definedIn: 'src/gateway/web-tools/run.ts', callers: ['src/auth/web-tools-test.ts', 'src/gateway/web-tools/register.ts'] },
  sealAccountPassword: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
  sealPanelSecret: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
  sealWebToolKey: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
  settingsFileMark: { definedIn: 'src/core/secrets.ts', callers: ['src/auth/owner.ts'] },
  webToolKey: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
};

/** Whole-word references to a pinned function outside its defining file and its listed callers. */
export function scanFunctionCallers(file: string, src: string, pins: Readonly<Record<string, FunctionPin>> = FUNCTION_PINS): Violation[] {
  const names = Object.keys(pins).filter((n) => pins[n]!.definedIn !== file && !pins[n]!.callers.includes(file));
  if (names.length === 0) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, names, 'function named outside its defining file and its pinned callers');
}

describe('who may call the functions that seal, read, apply and revoke (S2)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanFunctionCallers)).toEqual([]);
  });

  it('pins the exact definers and callers, and each definer really defines the function', () => {
    expect(FUNCTION_PINS).toEqual({
      accountBasic: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
      accountFingerprint: { definedIn: 'src/core/secrets.ts', callers: ['src/categories/calendar/entry.ts', 'src/categories/contacts/entry.ts'] },
      accountLogin: { definedIn: 'src/core/secrets.ts', callers: ['src/gateway/sessions/imap.ts'] },
      appClientSecret: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
      applyChange: { definedIn: 'src/settings/store.ts', callers: ['src/auth/owner.ts'] },
      createWebEgress: { definedIn: 'src/core/egress.ts', callers: ['src/app.ts'] },
      forgetUnusedSecrets: { definedIn: 'src/settings/store.ts', callers: ['src/auth/owner.ts'] },
      openLogin: { definedIn: 'src/gateway/sessions/imap.ts', callers: ['src/gateway/send.ts'] },
      openRestMailVault: { definedIn: 'src/gateway/call-context.ts', callers: ['src/categories/mail/entry.ts'] },
      openRestVault: { definedIn: 'src/gateway/oauth/access.ts', callers: ['src/gateway/call-context.ts'] },
      revokeStoredLink: { definedIn: 'src/gateway/oauth/access.ts', callers: ['src/auth/owner.ts'] },
      runWebTool: { definedIn: 'src/gateway/web-tools/run.ts', callers: ['src/auth/web-tools-test.ts', 'src/gateway/web-tools/register.ts'] },
      sealAccountPassword: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
      sealPanelSecret: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
      sealWebToolKey: { definedIn: 'src/core/secrets.ts', callers: ['src/settings/store.ts'] },
      settingsFileMark: { definedIn: 'src/core/secrets.ts', callers: ['src/auth/owner.ts'] },
      webToolKey: { definedIn: 'src/core/secrets.ts', callers: ['src/core/egress.ts'] },
    });
    for (const [name, pin] of Object.entries(FUNCTION_PINS)) {
      const own = stripSource(FILES.get(pin.definedIn)!).code;
      expect(own, `${pin.definedIn} defines ${name}`).toMatch(new RegExp(`export\\s+(?:async\\s+function\\s+|function\\s+|const\\s+)${name}(?![\\w$])`));
      for (const c of pin.callers) {
        expect(FILES.has(c), `${name}: ${c} exists`).toBe(true);
        expect(namesInEitherDecoding(c, stripSource(FILES.get(c)!).noComments, [name], 'x').length, `${name} is named in ${c}`).toBeGreaterThan(0);
      }
      // A definer is never also listed as a caller.
      expect(pin.callers, name).not.toContain(pin.definedIn);
    }
  });

  it('flags every spelling of a use outside the definer and the callers, and nothing that only looks alike', () => {
    let n = 0;
    for (const name of Object.keys(FUNCTION_PINS)) {
      for (const src of [
        `await ${name}(a, b);`, `import { ${name} } from '../x';`, `const f = ${name};`, `export { ${name} } from './x';`, `x.${name}(a);`, `const m = await import('./x'); m['${name}'](a);`,
        `type F = typeof ${name};`, `const { ${name}: g } = mod;`,
      ]) {
        for (const file of ['src/mcp/tools/account.ts', 'src/categories/mail/ops/compose.ts', 'src/gateway/call-context.ts', 'src/auth/link-account.ts', 'src/connectors/graph-mail/index.ts']
          .filter((f) => !FUNCTION_PINS[name]!.callers.includes(f) && FUNCTION_PINS[name]!.definedIn !== f)) {
          expect(scanFunctionCallers(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
          n++;
        }
        expect(scanFunctionCallers(FUNCTION_PINS[name]!.definedIn, src), src).toEqual([]);
        for (const c of FUNCTION_PINS[name]!.callers) expect(scanFunctionCallers(c, src), `${c}: ${src}`).toEqual([]);
      }
    }
    expect(n).toBeGreaterThanOrEqual(6 * 8 * 4);
    for (const src of [
      '// await appClientSecret(env, app)\nconst a = 1;', '/* sealPanelSecret applyChange */ const a = 1;', "const m = 'forget unused secrets';",
      'const a = appClientSecrets; const b = x.applyChanges; const c = reforgetUnusedSecrets; const d = revokeStoredLinks; const e = openRestVaults; const f = preSealPanelSecret;',
      'const secret = 1; const change = 2; const vault = 3;',
    ]) expect(scanFunctionCallers('src/mcp/tools/account.ts', src), src).toEqual([]);
    // The rule takes its pins as an argument.
    const pins = { applyChange: { definedIn: 'src/settings/store.ts', callers: ['src/auth/owner.ts'] } };
    expect(scanFunctionCallers('src/auth/other.ts', 'await applyChange(d, p, null, s);', pins).length).toBe(1);
    expect(scanFunctionCallers('src/auth/owner.ts', 'await applyChange(d, p, null, s);', pins)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// Import boundaries (S2). A reference counts in every form `moduleRefsOf` knows (static, type-only, re-export, side-effect,
// dynamic, require), after specifier resolution, so a type-only import of a forbidden module is a flag as well: the rules keep
// the DEPENDENCY out, not only the evaluation.
//  1. The tool, category, connector and protocol layers never import the settings store or the settings planner. ONE named
//     exemption: src/mcp/handler.ts imports `loadSettings` from the store (and nothing else from it), because the request
//     boundary reads the stored document once per request. The planner is never exempt.
//  2. Nothing outside src/auth/** imports src/auth/stepup.ts. ONE named exemption: src/settings/store.ts imports `verifyStepUp`
//     (the passkey check, which applyChange runs for a widening change) and the type `StepUpProof` (applyChange's argument).
//  3. src/gateway/rest-send.ts (the core-built sends for REST providers) is imported only by src/gateway/call-context.ts.
//     S4: src/gateway/web-tools/run.ts (what sends a web tool's request) only by register.ts, the panel's test button and
//     src/auth/owner.ts, which reads today's counters; FUNCTION_PINS keeps runWebTool itself from owner.ts.

export const SETTINGS_STORE_FILE = 'src/settings/store.ts';
export const SETTINGS_PLAN_FILE = 'src/settings/plan.ts';
export const STEPUP_FILE = 'src/auth/stepup.ts';
export const REST_SEND_FILE = 'src/gateway/rest-send.ts';
/** The layers that must not depend on the settings store or planner. */
export const SETTINGS_FREE_DIRS: readonly string[] = ['src/mcp/', 'src/categories/', 'src/connectors/', 'src/protocols/'];
/** The one exemption of rule 1: this file may import exactly these (value) names from the store, and nothing from the planner. */
export const SETTINGS_IMPORT_EXEMPTION = { file: 'src/mcp/handler.ts', module: SETTINGS_STORE_FILE, names: ['loadSettings'] } as const;
/** The one exemption of rule 2: this file may import exactly these names from the step-up module (`verifyStepUp` a value, `StepUpProof` a type). */
export const STEPUP_IMPORT_EXEMPTION = { file: 'src/settings/store.ts', names: [{ name: 'StepUpProof', typeOnly: true }, { name: 'verifyStepUp', typeOnly: false }] } as const;
/** Importer pins (any import form): module → the only files that may import it. */
export const WEB_RUN_FILE = 'src/gateway/web-tools/run.ts';
export const IMPORTER_PINS: Readonly<Record<string, readonly string[]>> = {
  [REST_SEND_FILE]: ['src/gateway/call-context.ts'],
  [WEB_RUN_FILE]: ['src/auth/owner.ts', 'src/auth/web-tools-test.ts', 'src/gateway/web-tools/register.ts'],
};

/** Every module reference of `file` with its resolved target file (null for a package or an unresolvable specifier) and, for `from` forms, its names. */
function importFacts(files: ReadonlyMap<string, string>, file: string, src: string): { target: string | null; spec: string | null; line: number; typeOnly: boolean; form: string; names: readonly ImportedName[] | null }[] {
  const s = stripSource(src);
  const clauses = importClausesOf(s);
  return moduleRefsOf(s).map((r) => {
    const c = clauses.find((k) => k.line === r.line && k.spec === r.spec && (k.form === 'export-from') === (r.form === 'export-from'));
    return { target: r.spec === null ? null : resolveModuleFile(files, file, r.spec), spec: r.spec, line: r.line, typeOnly: r.typeOnly, form: r.form, names: c === undefined ? null : c.names };
  });
}

const namesKey = (ns: readonly ImportedName[]): string => ns.map((n) => `${n.typeOnly ? 'type ' : ''}${n.name}`).sort().join(',');

/** Rule 1: an import of the settings store or planner from a settings-free layer (the one exemption aside). */
export function scanSettingsImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!SETTINGS_FREE_DIRS.some((d) => file.startsWith(d))) return [];
  const v: Violation[] = [];
  for (const r of importFacts(files, file, src)) {
    if (r.target !== SETTINGS_STORE_FILE && r.target !== SETTINGS_PLAN_FILE) continue;
    // The exemption is an IMPORT only: a re-export (`export { loadSettings } from …`) would hand the store on to others.
    const exempt = file === SETTINGS_IMPORT_EXEMPTION.file && r.target === SETTINGS_IMPORT_EXEMPTION.module && r.form === 'import' && r.names !== null
      && namesKey(r.names) === namesKey(SETTINGS_IMPORT_EXEMPTION.names.map((name) => ({ name, typeOnly: false })));
    if (!exempt) v.push({ file, line: r.line, rule: `settings: ${r.target} imported from a layer that must not depend on it` });
  }
  return v;
}

/** Rule 2: an import of the step-up module from outside src/auth/** (the one exemption aside). */
export function scanStepUpImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (file.startsWith('src/auth/')) return [];
  const v: Violation[] = [];
  for (const r of importFacts(files, file, src)) {
    if (r.target !== STEPUP_FILE) continue;
    const exempt = file === STEPUP_IMPORT_EXEMPTION.file && r.form === 'import' && r.names !== null && namesKey(r.names) === namesKey(STEPUP_IMPORT_EXEMPTION.names);
    if (!exempt) v.push({ file, line: r.line, rule: 'stepup: src/auth/stepup.ts imported from outside src/auth/**' });
  }
  return v;
}

/** Rule 3: an import (any form) of a pinned module by a file that is not on its list. */
export function scanImporterPins(file: string, src: string, pins: Readonly<Record<string, readonly string[]>> = IMPORTER_PINS, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/')) return [];
  const v: Violation[] = [];
  for (const r of importFacts(files, file, src)) {
    if (r.target === null) continue;
    const allowed = pins[r.target];
    if (allowed !== undefined && !allowed.includes(file)) v.push({ file, line: r.line, rule: `importers: ${r.target} imported outside its pinned importers` });
  }
  return v;
}

describe('import boundaries of the settings store, the step-up module and the REST send recipes (S2)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, (f, s) => scanSettingsImports(f, s))).toEqual([]);
    expect(runRule(FILES, (f, s) => scanStepUpImports(f, s))).toEqual([]);
    expect(runRule(FILES, (f, s) => scanImporterPins(f, s))).toEqual([]);
  });

  it('pins the named exemptions and the importer list', () => {
    expect(SETTINGS_IMPORT_EXEMPTION).toEqual({ file: 'src/mcp/handler.ts', module: 'src/settings/store.ts', names: ['loadSettings'] });
    expect(STEPUP_IMPORT_EXEMPTION).toEqual({ file: 'src/settings/store.ts', names: [{ name: 'StepUpProof', typeOnly: true }, { name: 'verifyStepUp', typeOnly: false }] });
    expect(IMPORTER_PINS).toEqual({
      'src/gateway/rest-send.ts': ['src/gateway/call-context.ts'],
      'src/gateway/web-tools/run.ts': ['src/auth/owner.ts', 'src/auth/web-tools-test.ts', 'src/gateway/web-tools/register.ts'],
    });
    expect([...SETTINGS_FREE_DIRS]).toEqual(['src/mcp/', 'src/categories/', 'src/connectors/', 'src/protocols/']);
  });

  it('is not vacuous: the modules exist, the exemptions are really used, and the settings-free layers are not empty', () => {
    for (const f of [SETTINGS_STORE_FILE, SETTINGS_PLAN_FILE, STEPUP_FILE, REST_SEND_FILE, SETTINGS_IMPORT_EXEMPTION.file, STEPUP_IMPORT_EXEMPTION.file, 'src/gateway/call-context.ts']) expect(FILES.has(f), f).toBe(true);
    // Exactly the exempt import is present in handler.ts (its names are exactly [loadSettings]) and in store.ts.
    const handler = importFacts(FILES, 'src/mcp/handler.ts', FILES.get('src/mcp/handler.ts')!).filter((r) => r.target === SETTINGS_STORE_FILE);
    expect(handler).toHaveLength(1);
    expect(handler[0]!.names).toEqual([{ name: 'loadSettings', typeOnly: false }]);
    const store = importFacts(FILES, SETTINGS_STORE_FILE, FILES.get(SETTINGS_STORE_FILE)!).filter((r) => r.target === STEPUP_FILE);
    expect(store).toHaveLength(1);
    expect(namesKey(store[0]!.names!)).toBe(namesKey(STEPUP_IMPORT_EXEMPTION.names));
    for (const d of SETTINGS_FREE_DIRS) expect([...FILES.keys()].filter((f) => f.startsWith(d)).length, d).toBeGreaterThan(0);
    // The panel (inside src/auth/**) is the planner's and the store's importer, and that is allowed.
    expect([...FILES].filter(([f, s]) => importFacts(FILES, f, s).some((r) => r.target === SETTINGS_PLAN_FILE)).map(([f]) => f)).toContain('src/auth/owner.ts');
    // rest-send is imported by its one pinned importer (wave 2 of S2; the integrator confirms once it has landed).
    expect([...FILES].filter(([f, s]) => importFacts(FILES, f, s).some((r) => r.target === REST_SEND_FILE)).map(([f]) => f)).toEqual(['src/gateway/call-context.ts']);
  });

  it('rule 1 flags the store and the planner in every import form from each settings-free layer, and accepts the exemption only as pinned', () => {
    const forms = (mod: string): string[] => [
      `import { loadSettings } from '${mod}';`, `import type { SettingsSnapshot } from '${mod}';`, `import * as s from '${mod}';`, `import s from '${mod}';`, `export { applyChange } from '${mod}';`,
      `export * from '${mod}';`, `import '${mod}';`, `const m = await import('${mod}');`, `const m = require('${mod}');`, `import{loadSettings}from'${mod}';`,
      `import { type Foo, loadSettings } from '${mod}';`, `import { loadSettings, applyChange } from '${mod}';`,
    ];
    const cases: [string, string][] = [
      ['src/mcp/tools/account.ts', '../../settings/store'], ['src/mcp/tools/account.ts', '../../settings/plan'],
      ['src/categories/mail/entry.ts', '../../settings/store'], ['src/categories/mail/ops/compose.ts', '../../../settings/plan'],
      ['src/connectors/graph-mail/index.ts', '../../settings/store'], ['src/protocols/mailrest/graph.ts', '../../settings/plan'],
      ['src/mcp/handler.ts', '../settings/plan'],
    ];
    let n = 0;
    for (const [file, spec] of cases) {
      for (const src of forms(spec)) {
        expect(scanSettingsImports(file, src).length, `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(cases.length * 12);
    // The exemption, exactly as pinned: handler.ts, the store, and `loadSettings` alone (a value import).
    for (const src of ["import { loadSettings } from '../settings/store';", "import { loadSettings } from '../settings/store.ts';", "import{loadSettings}from'../settings/store';", "import { loadSettings as ls } from '../settings/store';"]) {
      expect(scanSettingsImports('src/mcp/handler.ts', src), src).toEqual([]);
    }
    for (const src of [
      "import { loadSettings, applyChange } from '../settings/store';", "import { loadSettings, type SettingsSnapshot } from '../settings/store';", "import { applyChange } from '../settings/store';",
      "import type { SettingsSnapshot } from '../settings/store';", "import * as store from '../settings/store';", "import { loadSettings } from '../settings/plan';",
      "import { loadSettings } from '../settings/store';\nimport { planChange } from '../settings/plan';", "export { loadSettings } from '../settings/store';",
      "import type { loadSettings } from '../settings/store';", "import { type loadSettings } from '../settings/store';",
    ]) expect(scanSettingsImports('src/mcp/handler.ts', src).length, src).toBeGreaterThan(0);
    // The exemption is for one file: the same import elsewhere in src/mcp/ is flagged.
    expect(scanSettingsImports('src/mcp/server.ts', "import { loadSettings } from '../settings/store';").length).toBe(1);
    // Other settings modules, other layers, comments and strings are not this rule's concern.
    for (const [file, src] of [
      ['src/mcp/handler.ts', "import { withSettings } from '../core/config';"], ['src/mcp/handler.ts', "import type { SettingsView } from '../settings/doc';"],
      ['src/categories/mail/entry.ts', "import type { PanelDoc } from '../../settings/doc';"], ['src/auth/owner.ts', "import { applyChange } from '../settings/store';"],
      ['src/core/config.ts', "import type { SettingsSnapshot } from '../settings/doc';"], ['src/mcp/tools/account.ts', "// import { applyChange } from '../../settings/store';\nconst s = \"import '../../settings/plan'\";"],
      ['src/mcp/tools/account.ts', "import { x } from './store';"], ['test/unit/x.test.ts', "import { applyChange } from '../../src/settings/store';"],
    ] as const) expect(scanSettingsImports(file, src), `${file}: ${src}`).toEqual([]);
  });

  it('rule 2 flags the step-up module from outside src/auth/** in every form, and accepts the one exemption only as pinned', () => {
    let n = 0;
    for (const [file, spec] of [['src/settings/plan.ts', '../auth/stepup'], ['src/mcp/handler.ts', '../auth/stepup'], ['src/gateway/call-context.ts', '../auth/stepup'], ['src/core/config.ts', '../auth/stepup']] as const) {
      for (const src of [
        `import { stepUpOptions } from '${spec}';`, `import type { StepUpProof } from '${spec}';`, `import * as s from '${spec}';`, `export { verifyStepUp } from '${spec}';`, `import '${spec}';`,
        `const m = await import('${spec}');`, `import { verifyStepUp, stepUpOptions } from '${spec}';`, `import{verifyStepUp}from'${spec}';`, `import { verifyStepUp, type StepUpProof } from '${spec}';`,
      ]) {
        expect(scanStepUpImports(file, src).length, `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(4 * 9);
    // store.ts: exactly verifyStepUp (value) and StepUpProof (type), in either order.
    for (const src of ["import { verifyStepUp, type StepUpProof } from '../auth/stepup';", "import { type StepUpProof, verifyStepUp } from '../auth/stepup';",
      "import { verifyStepUp, type StepUpProof } from '../auth/stepup.ts';"]) expect(scanStepUpImports('src/settings/store.ts', src), src).toEqual([]);
    for (const src of ["import { verifyStepUp } from '../auth/stepup';", "import { verifyStepUp, type StepUpProof, stepUpOptions } from '../auth/stepup';", "import { stepUpOptions, verifyStepUp, type StepUpProof } from '../auth/stepup';",
      "import { verifyStepUp, StepUpProof } from '../auth/stepup';", "import * as st from '../auth/stepup';", "import type { StepUpProof } from '../auth/stepup';", "import '../auth/stepup';"]) {
      expect(scanStepUpImports('src/settings/store.ts', src).length, src).toBeGreaterThan(0);
    }
    // Inside src/auth/** the module is free to use; comments and look-alikes are fine.
    expect(scanStepUpImports('src/auth/owner.ts', "import { stepUpOptions } from './stepup';")).toEqual([]);
    expect(scanStepUpImports('src/auth/pages/changes.ts', "import type { StepUpProof } from '../stepup';")).toEqual([]);
    expect(scanStepUpImports('src/settings/plan.ts', "// import { x } from '../auth/stepup';\nimport { y } from '../auth/stepup-like';")).toEqual([]);
  });

  it('rule 3 flags rest-send from any file but call-context, in every form (type-only included), and accepts the pinned importer', () => {
    // A scratch copy of the file set that holds the module, so the precision cases do not depend on the real file's presence.
    const files = new Map([...FILES, [REST_SEND_FILE, 'export const submitRest = 1;']]);
    let n = 0;
    for (const [file, spec] of [['src/gateway/accounts.ts', './rest-send'], ['src/categories/mail/ops/compose.ts', '../../../gateway/rest-send'], ['src/mcp/handler.ts', '../gateway/rest-send'],
      ['src/gateway/handles.ts', './rest-send.ts'], ['src/categories/mail/entry.ts', '../../gateway/rest-send']] as const) {
      for (const src of [`import { submitRest } from '${spec}';`, `import type { RestRecipe } from '${spec}';`, `export * from '${spec}';`, `import '${spec}';`, `const m = await import('${spec}');`]) {
        expect(scanImporterPins(file, src, IMPORTER_PINS, files).length, `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(25);
    expect(scanImporterPins('src/gateway/call-context.ts', "import { submitRest } from './rest-send';", IMPORTER_PINS, files)).toEqual([]);
    // Look-alikes, comments, and files outside src/ are not flagged; the pin list is an argument.
    expect(scanImporterPins('src/gateway/accounts.ts', "import { x } from './rest-send-like';\n// import { y } from './rest-send';", IMPORTER_PINS, files)).toEqual([]);
    expect(scanImporterPins('test/unit/gateway/rest-send.test.ts', "import { submitRest } from '../../../src/gateway/rest-send';", IMPORTER_PINS, files)).toEqual([]);
    expect(scanImporterPins('src/gateway/accounts.ts', "import { submitRest } from './rest-send';", { [REST_SEND_FILE]: ['src/gateway/accounts.ts'] }, files)).toEqual([]);
  });

  it('S4: the web tool runner is imported only by its pinned files, and owner.ts may not name runWebTool', () => {
    for (const [file, spec] of [['src/mcp/server.ts', '../gateway/web-tools/run'], ['src/gateway/tools.ts', './web-tools/run'], ['src/auth/front.ts', '../gateway/web-tools/run.ts']] as const) {
      for (const src of [`import { runWebTool } from '${spec}';`, `export * from '${spec}';`, `const m = await import('${spec}');`]) {
        expect(scanImporterPins(file, src).length, `${file}: ${src}`).toBe(1);
      }
    }
    expect(scanImporterPins('src/auth/owner.ts', "import { readWebUsage } from '../gateway/web-tools/run';")).toEqual([]);
    for (const src of ["import { runWebTool } from '../gateway/web-tools/run';", 'await runWebTool(tool, args, ctx);']) {
      expect(scanFunctionCallers('src/auth/owner.ts', src).length, src).toBeGreaterThan(0);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// S3 (Run 2, the tool surface settings). New rules only; no rule above changed and none was weakened.
//  1. `auditQuery` (the one Durable Object method S3 adds, no schema change) is named only by the owner panel (src/auth/owner.ts),
//     which calls it through stateCall so a still-older object answers internal{state_method_missing} and the page falls back to
//     listAudit; the two definition files hold it exactly once each.
//  2. The `web-calls` and `web-minute` quota keys (S3 ships their grammar so the Durable Object accepts them one deploy before S4
//     writes them, decision 108) are written by NOBODY in S3: the allow-list of files that may name them is EMPTY. The only
//     exemption is the two files that DEFINE the grammar (src/state/state-keys.ts, src/core/state.ts: the validator and the
//     key types); they hold no quota call. S4 adds the one writer: the web tool runner (src/gateway/web-tools/run.ts).
//  3. src/gateway/surface.ts (the pure tool-surface builder) imports no settings module but src/settings/tools-doc.ts, whose
//     types and pure helpers it uses; it never reaches the planner, the store, the validator or the document types.
//  4. Nothing outside src/auth/** imports src/auth/tools-form.ts (it turns the Tools page's forms into settings edits, so it
//     belongs to the panel alone), and nothing outside src/auth/** and src/settings/** imports the planner src/settings/plan.ts.
//     (Rule "settings" above, with its one named exemption for src/mcp/handler.ts, already keeps the planner and the store out
//     of src/mcp/**, src/categories/**, src/connectors/** and src/protocols/**.)

export const AUDIT_QUERY_METHOD = 'auditQuery';
/** THE one place to allow callers of auditQuery. Why: the Activity page's paged read (GET /owner/activity) in the owner panel. */
export const AUDIT_QUERY_CALLERS: readonly string[] = ['src/auth/owner.ts'];
/** ONE occurrence in each definition file: the `async auditQuery(` definition, the `auditQuery(` declaration in BridgeStateApi. */
export const AUDIT_QUERY_DEFINITION_COUNTS: DefinitionCounts = {
  'src/state/bridge-state.ts': { [AUDIT_QUERY_METHOD]: 1 },
  'src/core/state.ts': { [AUDIT_QUERY_METHOD]: 1 },
};

/** Any reference to `auditQuery` (a call, `stateCall(stub, 'auditQuery', …)`, alias, destructuring, type reference, escapes) outside its caller list and the two definition files. */
export function scanAuditQueryCallers(file: string, src: string, allowed: readonly string[] = AUDIT_QUERY_CALLERS): Violation[] {
  if (STATE_METHOD_FILES.has(file) || allowed.includes(file)) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, [AUDIT_QUERY_METHOD], 'auditQuery named outside the owner panel (its one caller)');
}

/**
 * THE allow-list of files that may name a web quota key. S3 shipped the grammar with no writer (the list was empty); S4, the web
 * tools, adds its one writer: the runner, which charges the limits before anything is sent and reads the counters for the panel.
 */
export const WEB_KEY_ALLOWED_FILES: readonly string[] = ['src/gateway/web-tools/run.ts'];
/** The only exemption: the two files that define the grammar (the key validator, and the key types of BridgeStateApi). */
export const WEB_KEY_DEFINITION_FILES: readonly string[] = ['src/state/state-keys.ts', 'src/core/state.ts'];
/**
 * The spellings of a web quota key in code or string contents (escapes decoded): the names `web-calls` and `web-minute` anywhere
 * (so `web-calls@g`, `web-calls@w:<id>` and `web-minute@w:<id>` built by literal, template or concatenation of the whole name), the
 * identifiers `WEB_CALLS` and `WEB_MINUTE` the validator exports, and a literal that is only the prefix `web-` (closed by its quote,
 * or continued by a template substitution), which a key could be built from.
 */
const WEB_KEY_SOURCE = "web-(?:calls|minute)|(?<![\\w$])(?:WEB_CALLS|WEB_MINUTE)(?![\\w$])|(['\"`])web-(?:\\1|\\$\\{)";

export function scanWebQuotaKeys(file: string, src: string, allowed: readonly string[] = WEB_KEY_ALLOWED_FILES,
  definitions: readonly string[] = WEB_KEY_DEFINITION_FILES): Violation[] {
  if (definitions.includes(file) || allowed.includes(file)) return [];
  const noComments = stripSource(src).noComments;
  const rule = 'web quota key (web-calls, web-minute) named outside its definition files and the web tool runner';
  const [stripped, kept] = [decodeEscapes(noComments), decodeEscapes(noComments, { keepContinuations: true })]
    .map((t) => matchAll(file, t, new RegExp(WEB_KEY_SOURCE, 'g'), rule));
  return kept!.length > stripped!.length ? kept! : stripped!;
}

/**
 * THE allow-list of files that may name an `mf-` (mail-filter) quota key. S3 shipped the key grammar with no writer (the list was
 * empty); F1, the mail filter, adds its one writer: the verdict module, which charges the model budget, counts withheld mail
 * and reads the counters for the panel (the test box and the page call its functions and name no key).
 */
export const MF_KEY_ALLOWED_FILES: readonly string[] = ['src/gateway/mail-filter/verdicts.ts'];
/** The only exemption: the two files that define the grammar (the key validator, and the key types of BridgeStateApi). */
export const MF_KEY_DEFINITION_FILES: readonly string[] = ['src/state/state-keys.ts', 'src/core/state.ts'];
/**
 * The spellings of an mf- quota key in code or string contents (escapes decoded): the names `mf-classify`, `mf-withheld` and
 * `mf-test` anywhere (so every key built by literal, template or concatenation of the whole name), the identifiers `MF_CLASSIFY`,
 * `MF_WITHHELD` and `MF_TEST` the validator exports, and a literal that is only the prefix `mf-` (closed by its quote, or continued
 * by a template substitution), which a key could be built from.
 */
const MF_KEY_SOURCE = "mf-(?:classify|withheld|unchecked|test)|(?<![\\w$])(?:MF_CLASSIFY|MF_WITHHELD|MF_UNCHECKED|MF_TEST)(?![\\w$])|(['\"`])mf-(?:\\1|\\$\\{)";

export function scanMailFilterQuotaKeys(file: string, src: string, allowed: readonly string[] = MF_KEY_ALLOWED_FILES,
  definitions: readonly string[] = MF_KEY_DEFINITION_FILES): Violation[] {
  if (definitions.includes(file) || allowed.includes(file)) return [];
  const noComments = stripSource(src).noComments;
  const rule = 'mail-filter quota key (mf-classify, mf-withheld, mf-test) named outside its definition files and the verdict module';
  const [stripped, kept] = [decodeEscapes(noComments), decodeEscapes(noComments, { keepContinuations: true })]
    .map((t) => matchAll(file, t, new RegExp(MF_KEY_SOURCE, 'g'), rule));
  return kept!.length > stripped!.length ? kept! : stripped!;
}

export const SURFACE_FILE = 'src/gateway/surface.ts';
export const TOOLS_DOC_FILE = 'src/settings/tools-doc.ts';
/** The one settings module the tool-surface builder may import (the `tools` section's types, names and pure helpers). */
export const SURFACE_SETTINGS_IMPORTS: readonly string[] = [TOOLS_DOC_FILE];

/** surface.ts: any import (every form) of a settings module other than the pinned one, of a settings path no file resolves, or with a computed specifier. */
export function scanSurfaceImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (file !== SURFACE_FILE) return [];
  const v: Violation[] = [];
  for (const r of importFacts(files, file, src)) {
    if (r.spec === null) { v.push({ file, line: r.line, rule: 'surface: a computed import in the pure tool-surface module' }); continue; }
    const settings = r.target !== null ? r.target.startsWith('src/settings/') : /(^|\/)settings(\/|$)/.test(r.spec);
    if (settings && !(r.target !== null && SURFACE_SETTINGS_IMPORTS.includes(r.target))) {
      v.push({ file, line: r.line, rule: `surface: ${r.target ?? r.spec} imported; the tool surface imports only ${SURFACE_SETTINGS_IMPORTS.join(', ')} from settings` });
    }
  }
  return v;
}

export const TOOLS_FORM_FILE = 'src/auth/tools-form.ts';

/** Any import (every form) of src/auth/tools-form.ts from outside src/auth/**. No exemption. */
export function scanToolsFormImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/') || file.startsWith('src/auth/')) return [];
  return importFacts(files, file, src).filter((r) => r.target === TOOLS_FORM_FILE)
    .map((r) => ({ file, line: r.line, rule: 'tools-form: src/auth/tools-form.ts imported from outside src/auth/**' }));
}

/** Any import (every form) of the planner src/settings/plan.ts from outside src/auth/** and src/settings/**. No exemption. */
export function scanPlannerImporters(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/') || file.startsWith('src/auth/') || file.startsWith('src/settings/')) return [];
  return importFacts(files, file, src).filter((r) => r.target === SETTINGS_PLAN_FILE)
    .map((r) => ({ file, line: r.line, rule: 'planner: src/settings/plan.ts imported from outside src/auth/** and src/settings/**' }));
}

describe('auditQuery is named only by the owner panel (S3)', () => {
  it('holds for every file in src/, and the pins are exact', () => {
    expect(runRule(FILES, (f, s) => scanAuditQueryCallers(f, s))).toEqual([]);
    expect(AUDIT_QUERY_CALLERS).toEqual(['src/auth/owner.ts']);
    expect(Object.keys(AUDIT_QUERY_DEFINITION_COUNTS).sort()).toEqual([...STATE_METHOD_FILES].sort());
    expect(definitionCountProblems(FILES, AUDIT_QUERY_DEFINITION_COUNTS)).toEqual([]);
  });

  it('is not vacuous: both definition files define or declare it, and the owner panel really calls it through stateCall (so an older object falls back)', () => {
    for (const f of STATE_METHOD_FILES) expect(stripSource(FILES.get(f)!).code, f).toMatch(/(?<![\w$])auditQuery\(/);
    expect(FILES.has('src/auth/owner.ts')).toBe(true);
    const owner = stripSource(FILES.get('src/auth/owner.ts')!).noComments;
    expect(namesInEitherDecoding('src/auth/owner.ts', owner, [AUDIT_QUERY_METHOD], 'x').length).toBeGreaterThan(0);
    expect(owner).toMatch(/stateCall\(\s*[\w$.]+,\s*'auditQuery'/);
    // The listAudit fallback is still there (the page reads S2's way while an object runs older code).
    expect(owner).toMatch(/(?<![\w$])listAudit(?![\w$])/);
  });

  it('flags every spelling of a use outside the owner panel, accepts the panel, and ignores comments and look-alikes', () => {
    let n = 0;
    for (const src of [
      'await state.auditQuery(f, null, 25);', 'await state?.auditQuery?.(f, b, 25);', "await state['auditQuery'](f, null, 25);", "await stateCall(stub, 'auditQuery', f, null, 25);",
      'const { auditQuery } = state;', 'const q = state.auditQuery.bind(state);', "type T = BridgeStateApi['auditQuery'];", "await state['audit\\x51uery'](f, null, 25);",
      "await state['audit\\\nQuery'](f, null, 25);", 'const q = Reflect.apply(state.auditQuery, state, args);',
    ]) {
      for (const file of ['src/auth/pages/activity.ts', 'src/auth/link-account.ts', 'src/settings/store.ts', 'src/mcp/handler.ts', 'src/gateway/tools.ts', 'src/state/other.ts', 'src/app.ts']) {
        expect(scanAuditQueryCallers(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
        n++;
      }
      expect(scanAuditQueryCallers('src/auth/owner.ts', src), src).toEqual([]);
    }
    expect(n).toBe(10 * 7);
    for (const src of ['// await state.auditQuery(f, null, 25)\nconst a = 1;', '/* auditQuery */ const a = 1;', 'const a = auditQueryRows; const b = x.auditQueryAll; const c = preauditQuery; const d = auditQueries;',
      "const m = 'audit query';"]) expect(scanAuditQueryCallers('src/auth/pages/activity.ts', src), src).toEqual([]);
    // The two definition files are exempt (their counts are pinned); the rule takes its list as an argument.
    for (const f of STATE_METHOD_FILES) expect(scanAuditQueryCallers(f, 'async auditQuery(a: F, b: number | null, c: number) { return x; }')).toEqual([]);
    expect(scanAuditQueryCallers('src/auth/pages/activity.ts', 'await state.auditQuery(f, null, 25);', ['src/auth/pages/activity.ts'])).toEqual([]);
    expect(scanAuditQueryCallers('src/auth/owner.ts', 'await state.auditQuery(f, null, 25);', [])).toHaveLength(1);
  });

  it('a forwarder, alias or quoted name added to a definition file breaks its occurrence pin; comments and look-alikes do not', () => {
    const withAppended = (file: string, extra: string): Map<string, string> => new Map([...FILES].map(([f, s]) => [f, f === file ? `${s}\n${extra}\n` : s] as const));
    for (const f of STATE_METHOD_FILES) {
      expect(definitionCountProblems(withAppended(f, '// auditQuery\n/* auditQuery */\nexport const a = auditQueryRows; export const b = preauditQuery;'), AUDIT_QUERY_DEFINITION_COUNTS), f).toEqual([]);
      expect(definitionCountProblems(withAppended(f, 'export const fwd = (s: BridgeStateApi) => s.auditQuery;'), AUDIT_QUERY_DEFINITION_COUNTS))
        .toEqual([`${f}: auditQuery appears 2 times in its code, pinned 1`]);
      expect(definitionCountProblems(withAppended(f, "export const fwd = (s: BridgeStateApi) => stateCall(s, 'audit\\x51uery', 1);"), AUDIT_QUERY_DEFINITION_COUNTS))
        .toEqual([`${f}: auditQuery appears 2 times in its code, pinned 1`]);
    }
  });
});

describe('only the web tool runner writes a web quota key (S4; S3 shipped the grammar with no writer, decision 108)', () => {
  it('holds for every file in src/, the one writer is the runner, and the only other exemption is the two definition files', () => {
    expect(runRule(FILES, (f, s) => scanWebQuotaKeys(f, s))).toEqual([]);
    expect(WEB_KEY_ALLOWED_FILES).toEqual(['src/gateway/web-tools/run.ts']);
    expect([...WEB_KEY_DEFINITION_FILES]).toEqual(['src/state/state-keys.ts', 'src/core/state.ts']);
  });

  it('is not vacuous: the definition files and the runner name the keys, and they are the ONLY files that name them (without the exemptions exactly they are flagged)', () => {
    for (const f of [...WEB_KEY_DEFINITION_FILES, ...WEB_KEY_ALLOWED_FILES]) expect(scanWebQuotaKeys(f, FILES.get(f)!, [], []).length, f).toBeGreaterThan(0);
    const naming = [...FILES].filter(([f, s]) => scanWebQuotaKeys(f, s, [], []).length > 0).map(([f]) => f).sort();
    expect(naming).toEqual([...WEB_KEY_DEFINITION_FILES, ...WEB_KEY_ALLOWED_FILES].sort());
    // The validator exports the names a writer would build the keys from; the Durable Object module reaches them only through isQuotaKey and isDailyQuotaKey.
    expect(stripSource(FILES.get('src/state/state-keys.ts')!).code).toMatch(/export const WEB_CALLS\b/);
    expect(stripSource(FILES.get('src/state/state-keys.ts')!).code).toMatch(/export const WEB_MINUTE\b/);
    // The validator is pure: it names no storage call at all (the other definition file only declares the interface).
    expect(stripSource(FILES.get('src/state/state-keys.ts')!).code).not.toMatch(/(?<![\w$])(?:consumeQuotas?|countQuota|stateCall)(?![\w$])/);
  });

  it('flags every spelling of a web key outside the definition files, and nothing that only looks alike', () => {
    let n = 0;
    for (const src of [
      "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');", 'const k = `web-calls@w:${id}`;', "await state.consumeQuota('web-minute@w:fetch', 1, 5, 'minute');",
      'const k = WEB_CALLS;', "import { WEB_MINUTE } from '../state/state-keys';", "const k = 'web-' + kind + '@g';", 'const k = "web-" + a;', 'const k = `web-${kind}`;',
      "const k = 'web\\x2dcalls@g';", "const k = 'web\\u002dminute@w:a1';", "const k = 'web-\\\ncalls@g';", "const k = 'web-minute';", "await stateCall(state, 'consumeQuotas', [{ key: 'web-calls@g', amount: 1, limit: null }]);",
    ]) {
      for (const file of ['src/gateway/quotas.ts', 'src/gateway/tools.ts', 'src/mcp/server.ts', 'src/auth/owner.ts', 'src/state/bridge-state.ts', 'src/settings/plan.ts', 'src/app.ts']) {
        expect(scanWebQuotaKeys(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
        n++;
      }
      for (const file of WEB_KEY_DEFINITION_FILES) expect(scanWebQuotaKeys(file, src), `${file}: ${src}`).toEqual([]);
    }
    expect(n).toBe(13 * 7);
    for (const src of [
      "// the key web-calls@g and WEB_CALLS\nconst a = 1;", '/* web-minute@w:x */ const a = 1;', 'const a = WEB_CALLSX; const b = myWEB_CALLS; const c = _WEB_MINUTE; const d = WEB_MINUTES;',
      "const a = 'web-search'; const b = 'web'; const c = 'web_calls'; const d = 'webcalls'; const e = 'web calls'; const f = 'mail-web-ok';", "const a = 'we' + 'b';",
      'const calls = 1; const minute = 2;',
    ]) expect(scanWebQuotaKeys('src/gateway/quotas.ts', src), src).toEqual([]);
    // The list is the one place to allow a writer: an allowed file is accepted, any other is still flagged.
    expect(scanWebQuotaKeys('src/gateway/web-quotas.ts', "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');", ['src/gateway/web-quotas.ts'])).toEqual([]);
    expect(scanWebQuotaKeys('src/gateway/other.ts', "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');", ['src/gateway/web-quotas.ts']).length).toBe(1);
    expect(scanWebQuotaKeys('src/gateway/web-quotas.ts', "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');").length).toBe(1);
    expect(scanWebQuotaKeys('src/gateway/web-tools/run.ts', "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');")).toEqual([]);
    for (const f of ['src/gateway/web-tools/register.ts', 'src/gateway/web-tools/request.ts', 'src/auth/web-tools-test.ts', 'src/core/egress.ts']) {
      expect(scanWebQuotaKeys(f, "await state.consumeQuota('web-calls@g', 1, 5, 'utc-day');").length, f).toBe(1);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// S4 (PLAN 3b, R12). What sends a web tool's request is a member of the dependencies of its own, `webEgress`, so no tool,
// connector or category can reach it by accident: only the composition root that builds it (src/app.ts), its declaration
// (src/core/context.ts) and the runner that uses it may name it. The builder createWebEgress and the functions that seal and
// open a tool's key are pinned with the other functions above (FUNCTION_PINS).

export const WEB_EGRESS_MEMBER_FILES: readonly string[] = ['src/app.ts', 'src/core/context.ts', 'src/gateway/web-tools/run.ts'];

export function scanWebEgressMember(file: string, src: string, allowed: readonly string[] = WEB_EGRESS_MEMBER_FILES): Violation[] {
  if (allowed.includes(file)) return [];
  return namesInEitherDecoding(file, stripSource(src).noComments, ['webEgress'], 'webEgress named outside the composition root and the web tool runner');
}

describe('only the web tool runner reaches the web egress (S4)', () => {
  it('holds for every file in src/, and the pin is exact and not vacuous', () => {
    expect(runRule(FILES, (f, s) => scanWebEgressMember(f, s))).toEqual([]);
    expect(WEB_EGRESS_MEMBER_FILES).toEqual(['src/app.ts', 'src/core/context.ts', 'src/gateway/web-tools/run.ts']);
    for (const f of WEB_EGRESS_MEMBER_FILES) expect(scanWebEgressMember(f, FILES.get(f)!, []).length, f).toBeGreaterThan(0);
  });

  it('flags every spelling of the member elsewhere, and nothing that only looks alike', () => {
    for (const src of [
      'await deps.webEgress.send(r);', 'await t.deps.webEgress!.send(r);', 'const { webEgress } = deps;', "await deps['webEgress'].send(r);",
      'const e = deps?.webEgress;', "const k = 'webEgress' in deps;", 'await deps.web\\u0045gress.send(r);',
    ]) {
      for (const file of ['src/mcp/server.ts', 'src/gateway/tools.ts', 'src/gateway/web-tools/register.ts', 'src/auth/web-tools-test.ts', 'src/connectors/graph-mail/index.ts']) {
        expect(scanWebEgressMember(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
      }
    }
    for (const src of ['// deps.webEgress\nconst a = 1;', "import { createWebEgress } from './core/egress';", "const m = 'web_egress_missing';", 'const webEgressImpl = 1;']) {
      expect(scanWebEgressMember('src/mcp/server.ts', src), src).toEqual([]);
    }
  });
});

describe('only the mail filter\'s verdict module writes an mf- quota key (F1; S3 shipped the grammar with no writer)', () => {
  it('holds for every file in src/: the allow-list is the verdict module alone, beside the two definition files', () => {
    expect(runRule(FILES, (f, s) => scanMailFilterQuotaKeys(f, s))).toEqual([]);
    expect(MF_KEY_ALLOWED_FILES).toEqual(['src/gateway/mail-filter/verdicts.ts']);
    expect([...MF_KEY_DEFINITION_FILES]).toEqual(['src/state/state-keys.ts', 'src/core/state.ts']);
  });

  it('is not vacuous: the definition files and the verdict module name the keys, and they are the ONLY files that name them', () => {
    for (const f of [...MF_KEY_DEFINITION_FILES, ...MF_KEY_ALLOWED_FILES]) expect(scanMailFilterQuotaKeys(f, FILES.get(f)!, [], []).length, f).toBeGreaterThan(0);
    const naming = [...FILES].filter(([f, s]) => scanMailFilterQuotaKeys(f, s, [], []).length > 0).map(([f]) => f).sort();
    expect(naming).toEqual([...MF_KEY_DEFINITION_FILES, ...MF_KEY_ALLOWED_FILES].sort());
    for (const name of ['MF_CLASSIFY', 'MF_WITHHELD', 'MF_UNCHECKED', 'MF_TEST']) expect(stripSource(FILES.get('src/state/state-keys.ts')!).code).toMatch(new RegExp(`export const ${name}\\b`));
    // The writer is accepted only through the list.
    expect(scanMailFilterQuotaKeys('src/gateway/mail-filter/verdicts.ts', "const k = 'mf-test@g';")).toEqual([]);
    expect(scanMailFilterQuotaKeys('src/gateway/mail-filter/enforce.ts', "const k = 'mf-test@g';")).toHaveLength(1);
  });

  it('flags every spelling of an mf- key outside the definition files, and nothing that only looks alike', () => {
    let n = 0;
    for (const src of [
      "await state.consumeQuota('mf-classify@g', 1, 5, 'utc-day');", 'const k = `mf-classify@m:${id}`;', "await state.countQuota('mf-withheld@m:icloud', 1);",
      "const k = 'mf-test@g';", 'const k = MF_CLASSIFY;', "import { MF_WITHHELD } from '../state/state-keys';", 'const k = MF_TEST + "@g";',
      "const k = 'mf-' + kind + '@g';", 'const k = "mf-" + a;', 'const k = `mf-${kind}`;',
      "const k = 'mf\\x2dclassify@g';", "const k = 'mf\\u002dtest@g';", "const k = 'mf-\\\nwithheld@m:a1';", "const k = 'mf-test';",
      "await stateCall(state, 'consumeQuotas', [{ key: 'mf-classify@g', amount: 1, limit: null }]);",
    ]) {
      for (const file of ['src/gateway/quotas.ts', 'src/gateway/tools.ts', 'src/mcp/server.ts', 'src/auth/owner.ts', 'src/state/bridge-state.ts', 'src/settings/plan.ts', 'src/app.ts']) {
        expect(scanMailFilterQuotaKeys(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
        n++;
      }
      for (const file of MF_KEY_DEFINITION_FILES) expect(scanMailFilterQuotaKeys(file, src), `${file}: ${src}`).toEqual([]);
    }
    expect(n).toBe(15 * 7);
    for (const src of [
      "// the key mf-classify@g and MF_CLASSIFY\nconst a = 1;", '/* mf-test@g */ const a = 1;', 'const a = MF_CLASSIFYX; const b = myMF_TEST; const c = _MF_WITHHELD; const d = MF_TESTS;',
      "const a = 'mf'; const b = 'mf_classify'; const c = 'mfclassify'; const d = 'mf classify'; const e = 'mail-mf-ok'; const f = 'IMF_FIXDATE';", "const a = 'm' + 'f';",
      'const classify = 1; const withheld = 2;',
    ]) expect(scanMailFilterQuotaKeys('src/gateway/quotas.ts', src), src).toEqual([]);
    // The list is the one place to allow a writer: an allowed file is accepted, any other is still flagged.
    expect(scanMailFilterQuotaKeys('src/gateway/mail-filter.ts', "await state.consumeQuota('mf-classify@g', 1, 5, 'utc-day');", ['src/gateway/mail-filter.ts'])).toEqual([]);
    expect(scanMailFilterQuotaKeys('src/gateway/other.ts', "await state.consumeQuota('mf-classify@g', 1, 5, 'utc-day');", ['src/gateway/mail-filter.ts']).length).toBe(1);
    expect(scanMailFilterQuotaKeys('src/gateway/mail-filter.ts', "await state.consumeQuota('mf-classify@g', 1, 5, 'utc-day');").length).toBe(1);
  });
});

describe('import boundaries of the tool surface, the tools form and the planner (S3)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, (f, s) => scanSurfaceImports(f, s))).toEqual([]);
    expect(runRule(FILES, (f, s) => scanToolsFormImports(f, s))).toEqual([]);
    expect(runRule(FILES, (f, s) => scanPlannerImporters(f, s))).toEqual([]);
    // The existing rule (settings-free layers, one exemption) still holds exactly as pinned, with S3's new importers of the settings types in place.
    expect(runRule(FILES, (f, s) => scanSettingsImports(f, s))).toEqual([]);
    expect(SETTINGS_IMPORT_EXEMPTION).toEqual({ file: 'src/mcp/handler.ts', module: 'src/settings/store.ts', names: ['loadSettings'] });
    expect([...SETTINGS_FREE_DIRS]).toEqual(['src/mcp/', 'src/categories/', 'src/connectors/', 'src/protocols/']);
  });

  it('pins the exact lists and is not vacuous: the modules exist, the surface really imports the tools-doc module, and the form is imported by the panel', () => {
    expect([...SURFACE_SETTINGS_IMPORTS]).toEqual(['src/settings/tools-doc.ts']);
    for (const f of [SURFACE_FILE, TOOLS_DOC_FILE, TOOLS_FORM_FILE, SETTINGS_PLAN_FILE, SETTINGS_STORE_FILE, 'src/auth/owner.ts']) expect(FILES.has(f), f).toBe(true);
    const surface = importFacts(FILES, SURFACE_FILE, FILES.get(SURFACE_FILE)!);
    expect(surface.filter((r) => r.target === TOOLS_DOC_FILE).length).toBeGreaterThan(0);
    expect(surface.filter((r) => r.spec === null)).toEqual([]);
    expect(surface.filter((r) => r.target !== null && r.target.startsWith('src/settings/')).map((r) => r.target)).toEqual(surface.filter((r) => r.target === TOOLS_DOC_FILE).map((r) => r.target));
    // The panel is the form's importer (and the planner's, with the settings store), and that is allowed.
    const importersOf = (m: string): string[] => [...FILES].filter(([f, s]) => importFacts(FILES, f, s).some((r) => r.target === m)).map(([f]) => f).sort();
    expect(importersOf(TOOLS_FORM_FILE).length).toBeGreaterThan(0);
    for (const f of importersOf(TOOLS_FORM_FILE)) expect(f.startsWith('src/auth/'), f).toBe(true);
    for (const f of importersOf(SETTINGS_PLAN_FILE)) expect(f.startsWith('src/auth/') || f.startsWith('src/settings/'), f).toBe(true);
    expect(importersOf(SETTINGS_PLAN_FILE)).toContain('src/auth/owner.ts');
  });

  it('the surface rule flags every other settings module in every import form, a computed import, and accepts the tools-doc module in every form', () => {
    const files = new Map([...FILES, [SURFACE_FILE, 'export const x = 1;'], [TOOLS_DOC_FILE, 'export const y = 1;']]);
    let n = 0;
    for (const spec of ['../settings/plan', '../settings/store', '../settings/validate', '../settings/doc', '../settings/canonical', '../settings/plan.ts', '../settings/nope']) {
      for (const src of [
        `import { x } from '${spec}';`, `import type { X } from '${spec}';`, `import * as s from '${spec}';`, `export { x } from '${spec}';`, `export * from '${spec}';`, `import '${spec}';`,
        `const m = await import('${spec}');`, `const m = require('${spec}');`, `import{x}from'${spec}';`, `import { type X, x } from '${spec}';`,
      ]) {
        expect(scanSurfaceImports(SURFACE_FILE, src, files).length, `${spec}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(7 * 10);
    expect(scanSurfaceImports(SURFACE_FILE, 'const m = await import(name);', files)).toEqual([
      { file: SURFACE_FILE, line: 1, rule: 'surface: a computed import in the pure tool-surface module' }]);
    for (const src of [
      "import { x } from '../settings/tools-doc';", "import type { ToolsView } from '../settings/tools-doc';", "import { type BuiltinToolName, isCategoryToolName } from '../settings/tools-doc';",
      "import * as t from '../settings/tools-doc';", "import { x } from '../settings/tools-doc.ts';", "export type { ToolsView } from '../settings/tools-doc';",
      "import { forListing } from '../mcp/schemas';", "import { categoryTool } from './tool-catalog';", "import type { Config } from '../core/config';", "import { z } from 'zod';",
      "// import { planChange } from '../settings/plan';\nconst s = \"import '../settings/store'\";",
    ]) expect(scanSurfaceImports(SURFACE_FILE, src, files), src).toEqual([]);
    // Other files are not this rule's scope (the settings-free layers have their own rule above).
    expect(scanSurfaceImports('src/gateway/tool-catalog.ts', "import { planChange } from '../settings/plan';", files)).toEqual([]);
    expect(scanSurfaceImports('src/gateway/tools.ts', "import { x } from '../settings/doc';", files)).toEqual([]);
  });

  it('the tools-form rule flags every import form from outside src/auth/**, and accepts the panel', () => {
    const files = new Map([...FILES, [TOOLS_FORM_FILE, 'export const x = 1;']]);
    let n = 0;
    for (const [file, spec] of [['src/settings/plan.ts', '../auth/tools-form'], ['src/mcp/handler.ts', '../auth/tools-form'], ['src/gateway/tools.ts', '../auth/tools-form'],
      ['src/core/config.ts', '../auth/tools-form'], ['src/categories/mail/entry.ts', '../../auth/tools-form'], ['src/app.ts', './auth/tools-form.ts']] as const) {
      for (const src of [
        `import { x } from '${spec}';`, `import type { X } from '${spec}';`, `import * as s from '${spec}';`, `export { x } from '${spec}';`, `export * from '${spec}';`, `import '${spec}';`,
        `const m = await import('${spec}');`, `import{x}from'${spec}';`,
      ]) {
        expect(scanToolsFormImports(file, src, files).length, `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(6 * 8);
    for (const [file, src] of [
      ['src/auth/owner.ts', "import { parseToolsForm } from './tools-form';"], ['src/auth/pages/tools.ts', "import type { ToolsFormView } from '../tools-form';"],
      ['src/auth/pages.ts', "import { x } from './tools-form';"], ['src/settings/plan.ts', "// import { x } from '../auth/tools-form';\nimport { y } from '../auth/tools-form-like';"],
      ['test/unit/auth/tools-form.test.ts', "import { x } from '../../../src/auth/tools-form';"],
    ] as const) expect(scanToolsFormImports(file, src, files), `${file}: ${src}`).toEqual([]);
  });

  it('the planner rule flags every import form from outside src/auth/** and src/settings/**, and the existing settings rule still flags the planner and the store in the layers it covers', () => {
    let n = 0;
    for (const [file, spec] of [['src/mcp/handler.ts', '../settings/plan'], ['src/mcp/server.ts', '../settings/plan'], ['src/gateway/surface.ts', '../settings/plan'], ['src/gateway/tools.ts', '../settings/plan'],
      ['src/core/config.ts', '../settings/plan'], ['src/categories/mail/entry.ts', '../../settings/plan'], ['src/app.ts', './settings/plan.ts']] as const) {
      for (const src of [`import { planChange } from '${spec}';`, `import type { SettingsEdit } from '${spec}';`, `export { planChange } from '${spec}';`, `import '${spec}';`, `const m = await import('${spec}');`]) {
        expect(scanPlannerImporters(file, src).length, `${file}: ${src}`).toBe(1);
        n++;
      }
    }
    expect(n).toBe(7 * 5);
    for (const [file, src] of [
      ['src/auth/owner.ts', "import { planChange } from '../settings/plan';"], ['src/auth/pages/changes.ts', "import type { PlannedChange } from '../../settings/plan';"],
      ['src/settings/store.ts', "import { planChange } from './plan';"], ['src/settings/validate.ts', "import type { SettingsEdit } from './plan';"],
      ['src/mcp/handler.ts', "import type { SettingsView } from '../settings/doc';"], ['src/mcp/handler.ts', "import { loadSettings } from '../settings/store';"],
      ['src/gateway/surface.ts', "import { isCategoryToolName } from '../settings/tools-doc';"], ['src/gateway/x.ts', "// import { planChange } from '../settings/plan';"],
    ] as const) expect(scanPlannerImporters(file, src), `${file}: ${src}`).toEqual([]);
    // S3 additions the existing rule must keep refusing in its settings-free layers (the one exemption is the handler's `loadSettings`, nothing else).
    for (const file of ['src/mcp/server.ts', 'src/mcp/tools/account.ts', 'src/mcp/audit.ts', 'src/categories/mail/tools.ts', 'src/connectors/gmail-mail/index.ts', 'src/protocols/mailrest/gmail.ts']) {
      const depth = file.split('/').length - 2;
      const up = '../'.repeat(depth);
      expect(scanSettingsImports(file, `import { planChange } from '${up}settings/plan';`).length, file).toBe(1);
      expect(scanSettingsImports(file, `import { applyChange } from '${up}settings/store';`).length, file).toBe(1);
      expect(scanSettingsImports(file, `import type { ToolsView } from '${up}settings/tools-doc';`), file).toEqual([]);
    }
    expect(scanSettingsImports('src/mcp/handler.ts', "import { loadSettings } from '../settings/store';")).toEqual([]);
    expect(scanSettingsImports('src/mcp/handler.ts', "import { planChange } from '../settings/plan';").length).toBe(1);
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
/** Generic names that count only as members, brackets or destructured names: `x.notification`, `x['ping']`, `{ bus } = h`. */
const SERVER_MESSAGE_MEMBERS = ['notification', 'ping', 'bus'] as const;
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
 * Members banned where an MCP object can be reached by construction: in files under src/mcp/, and in ANY file under
 * src/ whose code or strings name the MCP library (`@modelcontextprotocol/…`: a value, type or dynamic import), since
 * only such a file can build or type a handler or context itself. The library's only `notify` members are the HTTP
 * handler's (`handler.notify.…`, built by createMcpHandler in src/mcp/handler.ts) and the request context's
 * (`ctx.mcpReq.notify`, whose `mcpReq` is banned everywhere above). Elsewhere `notify` is an ordinary word: the connector
 * contract's outbound decision has a boolean `notify` (src/gateway/contract.ts `OutboundDecision`), read as a plain
 * property by the gateway. RESIDUAL GAP (the same as `transport`'s): a handler passed out of src/mcp/ as a value into a
 * file that never names the library, and used there as `h.notify…`, is not flagged; nothing passes one out today
 * (tool code receives only its arguments and ToolDeps), and test/unit/mcp/response-mode.test.ts is the behavioural
 * backstop.
 */
const SERVER_MESSAGE_MCP_REACH_MEMBERS = ['notify'] as const;
/** A file reaches the MCP library: its code or string contents name the package (comments are not searched). */
const MCP_LIBRARY_REF_RE = /@modelcontextprotocol\//;

/**
 * Any use of the library's server-initiated messaging in a file under src/: the unambiguous names anywhere
 * (SERVER_MESSAGE_NAMES), the generic ones as members or destructured (`server.server.notification(…)`, `server.ping()`;
 * `handler.notify.toolListChanged()` where an MCP object is reachable, see SERVER_MESSAGE_MCP_REACH_MEMBERS),
 * `server.request(…)`, and the method strings `notifications/…`,
 * `sampling/…`, `elicitation/…`, `roots/…` and `'ping'`. The searched text is the code plus string contents with
 * `\u`/`\x` escapes decoded; comments are not searched. A name assembled at run time is not seen.
 */
export function scanServerMessages(file: string, src: string): Violation[] {
  const text = decodeEscapes(stripSource(src).noComments);
  const what = 'server-initiated MCP message (notification, progress, log, list-changed, elicitation, sampling or resource update)';
  const inMcp = file.startsWith('src/mcp/');
  const members = [
    ...SERVER_MESSAGE_MEMBERS,
    ...(inMcp || MCP_LIBRARY_REF_RE.test(text) ? SERVER_MESSAGE_MCP_REACH_MEMBERS : []),
    ...(inMcp ? SERVER_MESSAGE_MCP_ONLY_MEMBERS : []),
  ].join('|');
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
    for (const f of ['src/mcp/handler.ts', 'src/mcp/server.ts', 'src/mcp/tools/account.ts', 'src/mcp/tools/accounts.ts']) expect(FILES.has(f), f).toBe(true); // D6c: src/mcp/tools/mail.ts is deleted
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

  describe('the notify member ban applies wherever an MCP object is reachable (src/mcp/, or a file naming the library)', () => {
    const SENDS = [
      'await handler.notify.toolListChanged();', 'const { notify } = handler; notify.toolListChanged();', 'const { bus, notify: n } = handler;',
      "await h['notify']();", 'await h?.notify?.resourceListChanged();', 'await h[`notify`].toolListChanged();',
      'const n = h.notify; await n.toolListChanged();', "const { 'notify': n } = handler;",
    ];
    const LIBRARY_REFS = [
      "import { createMcpHandler } from '@modelcontextprotocol/server';", "import type { McpHttpHandler } from '@modelcontextprotocol/server';",
      "const m = await import('@modelcontextprotocol/server');", 'export type { ServerContext } from "@modelcontextprotocol/server";',
      "import type { McpHttpHandler } from '\\x40modelcontextprotocol/server';",
    ];
    const OUTSIDE = ['src/gateway/x.ts', 'src/core/x.ts', 'src/mail/x.ts', 'src/categories/calendar/x.ts'];
    // The connector contract's boolean field, read as a plain property (src/gateway/contract.ts OutboundDecision).
    const CONTRACT_READS = [
      "const forced = outbound.notify ? 'all' : 'none';", 'if (decision.notify === true) x();', "return { sendUpdates: d?.notify ? 'all' : 'none' };",
      'const { notify } = outbound;', 'function f({ notify }: OutboundDecision): boolean { return notify; }', "const n = outbound['notify'];",
      "const o: OutboundDecision = { kind: 'attendees', notify: true };", 'readonly notify: boolean;',
    ];

    it('flags every notify spelling in every MCP file', () => {
      for (const f of ['src/mcp/tools/accounts.ts', 'src/mcp/server.ts', 'src/mcp/handler.ts', 'src/mcp/render.ts']) {
        for (const src of SENDS) expect(hits(src, f), `${f}: ${src}`).toBeGreaterThan(0);
      }
    });

    it('flags every notify spelling in a file outside src/mcp/ that names the library in any import form (escapes decoded)', () => {
      for (const f of OUTSIDE) {
        for (const ref of LIBRARY_REFS) for (const src of SENDS) expect(hits(`${ref}\n${src}`, f), `${f}: ${ref} ${src}`).toBeGreaterThan(0);
      }
    });

    it('a contract read is flagged in an MCP file and in a file naming the library (the stricter scope stays there)', () => {
      for (const src of CONTRACT_READS.filter((s) => /\.notify|\['notify'\]|\{ notify \} =/.test(s))) {
        expect(hits(src, 'src/mcp/tools/calendar.ts'), src).toBeGreaterThan(0);
        expect(hits(`${LIBRARY_REFS[1]!}\n${src}`, 'src/gateway/x.ts'), src).toBeGreaterThan(0);
      }
    });

    it('does not flag a plain read of the contract field outside src/mcp/ in a file that does not name the library', () => {
      for (const f of [...OUTSIDE, 'src/gateway/inspect.ts', 'src/gateway/handles.ts']) {
        for (const src of CONTRACT_READS) expect(hits(src, f), `${f}: ${src}`).toBe(0);
        // A comment naming the library does not widen the scope (comments are not searched).
        expect(hits(`// see @modelcontextprotocol/server\n${CONTRACT_READS[0]!}`, f)).toBe(0);
      }
    });

    it('still flags the context route and the related-request id everywhere, by the name bans', () => {
      for (const f of OUTSIDE) {
        for (const src of ['await ctx.mcpReq.notify({ method: "x" });', 'const { mcpReq } = ctx; await mcpReq.notify(n);', "await ctx['mcpReq'].notify(n);",
          'await t.send(m, { relatedRequestId: id });', "const s = 'notifications/progress';"]) expect(hits(src, f), `${f}: ${src}`).toBeGreaterThan(0);
      }
    });

    it('documents the residual gap: a handler passed out of src/mcp/ into a file that never names the library is not flagged by this member', () => {
      expect(hits(SENDS[0]!, 'src/gateway/router.ts')).toBe(0);
    });

    it('the scoping assumption holds in the real tree: only files under src/mcp/ name the MCP library', () => {
      const naming = [...FILES].filter(([, src]) => MCP_LIBRARY_REF_RE.test(decodeEscapes(stripSource(src).noComments))).map(([f]) => f);
      expect(naming.length).toBeGreaterThan(0);
      // D6b stage 1: src/gateway/tools.ts names the library for ONE type, `McpServer` (the parameter of registerCategoryTools);
      // it is a file the member bans of this rule apply to (a file naming the library), and it holds under them.
      // S4: src/gateway/web-tools/register.ts names it for the same one type, the parameter of registerWebTools.
      expect(naming.filter((f) => !f.startsWith('src/mcp/'))).toEqual(['src/gateway/tools.ts', 'src/gateway/web-tools/register.ts']);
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
      'src/app.ts __setCallDepsForTest', // D6b stage 1: the tool layer's deps seam (the e2e helpers' seam), forwarded to src/gateway/tools.ts
      'src/app.ts __setFrontFactoryForTest', // D6c: src/app.ts __setServicesFactoryForTest is gone (the fakes go through src/gateway/tools.ts __setEntriesForTest)
      'src/categories/calendar/entry.ts __setIcsMutatorForTest', // D6b stage 1: moved with the facade body
      'src/config/load.ts __setGatewayConfigForTest',
      'src/gateway/calendar-call.ts __setCalendarConnectorsForTest', // D4c-calendar: the calendar call entry's manifest overlay
      'src/gateway/call-context.ts __setMailConnectorsForTest',
      'src/gateway/contacts-call.ts __setContactsConnectorsForTest', // D4c-contacts: the contacts call entry's manifest overlay
      'src/gateway/mail-filter/classifier.ts __closeCircuitForTest', // F1: closes the isolate's model circuit between tests
      'src/gateway/tools.ts __setCallDepsForTest', 'src/gateway/tools.ts __setEntriesForTest', // D6c: the tool layer's seams (the second replaces __setServicesSeamForTest: the per-request entries, for the fakes)
      'src/protocols/ical/rrule-safety.ts __clearRuleCacheForTest',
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

// ---------------------------------------------------------------------------------------------
// P4c (W6a): where tools are registered, and where the gateway may touch the network.
import { importClausesOf, moduleRefsOf, resolveModuleFile, type ImportedName } from './scan-lib';

// RULE R-REG: tool registration happens in exactly the places the design allows (GATEWAY-DESIGN §5.2 and the closing
// list of rules in §17.2: "`gateway/tools.ts` and `mcp/tools/*` call `registerBridgeTool`; `registerBridgeTool`
// (src/mcp/server.ts) stays the only function that calls `server.registerTool`"). Every audited property of a tool call
// (family re-check, zod validation, the one audit path, idempotency, error rendering) lives in that function, so a
// connector or category module that registered a tool itself, or called `server.registerTool` / `setRequestHandler`
// directly, would be a tool outside the audited path.
//
// Scope: every file under src/.
//  - The identifier `registerBridgeTool` may appear only in REGISTER_DEFINITION_FILE (as its `export function`
//    definition) and in REGISTER_CALL_FILES. In a call file every occurrence must be a plain named import specifier of the
//    server module or a direct call `registerBridgeTool(` / `registerBridgeTool<…>(`; an alias (`as`), a member access, a
//    destructuring, a re-export, an optional call, a value reference (`.map(registerBridgeTool)`, `.call`, `typeof`) or a
//    local redefinition is a finding there too.
//  - `registerTool` and `setRequestHandler` (the library's own registration, raw and wrapped) appear nowhere but
//    src/mcp/server.ts, and `setRequestHandler` not even there.
//  - Only SERVER_MODULE_IMPORTERS may import src/mcp/server with a value import, and every such import is a static
//    named-only import (`import { a, b } from`): a namespace or default import, `export … from`, a side-effect import and a
//    dynamic `import()` / `require()` of it are findings, so the name cannot be reached through a computed key.
// The name is searched in code AND string contents with `\u`/`\x` escapes decoded (so `registerBridgeTool`,
// `m['registerBridgeTool']` and a quoted key are found); comments are not searched. A name assembled at run time
// (`'register' + 'BridgeTool'`) is not seen, which is why the import-shape rule above exists: without a namespace or
// default import of the server module there is no object to index. RESIDUAL: a tool file that is itself allowed may pass
// the function on only under the shapes above, nothing else.
//
// THE PIN: D6b stage 1 — the category tools (mail, calendar, contacts) are registered by src/gateway/tools.ts (registerCategoryTools),
// the account tool by src/mcp/tools/account.ts. src/mcp/tools/{mail,calendar,contacts}.ts register nothing any more. S4 adds the
// third call file: src/gateway/web-tools/register.ts, which registers the owner's web tools.

/** The one file that defines `registerBridgeTool` and calls the library's `server.registerTool`. */
export const REGISTER_DEFINITION_FILE = 'src/mcp/server.ts';
/** The files that call `registerBridgeTool` today (one per tool category). Why each: it registers that category's tools. */
export const REGISTER_CALL_FILES: readonly string[] = [
  'src/gateway/tools.ts', 'src/gateway/web-tools/register.ts', 'src/mcp/tools/account.ts',
];
/** Files that may import src/mcp/server with a value import: the call files, plus the handler that builds the server (`buildServer`). */
export const SERVER_MODULE_IMPORTERS: readonly string[] = [...REGISTER_CALL_FILES, 'src/mcp/handler.ts'];
const SERVER_MODULE = 'src/mcp/server';

const REG_CALL = /(?<![\w$.])registerBridgeTool\s*(?:<[^()]*>\s*)?\(/g;
const REG_DEFINITION = /(?<![\w$.])export\s+function\s+registerBridgeTool\s*[<(]/g;
const REG_SHADOW = /(?:\bfunction\s*\*?|\bconst|\blet|\bvar|\bclass|\bnew|\.\.\.)\s*$/;

export function scanToolRegistration(
  file: string, src: string,
  o: { definition?: string; callFiles?: readonly string[]; importers?: readonly string[] } = {},
): Violation[] {
  const definition = o.definition ?? REGISTER_DEFINITION_FILE;
  const callFiles = o.callFiles ?? REGISTER_CALL_FILES;
  const importers = o.importers ?? SERVER_MODULE_IMPORTERS;
  const s = stripSource(src);
  const text = decodeEscapes(s.noComments);
  const v: Violation[] = [];
  const rule = (at: number, what: string): void => { v.push({ file, line: lineOf(text, at), rule: what }); };

  // 1. The name.
  const NAME = 'registerBridgeTool';
  const names = [...text.matchAll(/(?<![\w$])registerBridgeTool(?![\w$])/g)].map((m) => m.index ?? 0);
  if (file === definition) {
    const defs = new Set([...text.matchAll(REG_DEFINITION)].map((m) => (m.index ?? 0) + m[0].indexOf(NAME)));
    for (const at of names) if (!defs.has(at)) rule(at, 'registerBridgeTool used in its own module other than by its definition');
  } else if (callFiles.includes(file)) {
    const calls = new Set([...text.matchAll(REG_CALL)].filter((m) => !REG_SHADOW.test(text.slice(Math.max(0, (m.index ?? 0) - 16), m.index ?? 0))).map((m) => m.index ?? 0));
    const specifiers = new Set<number>();
    for (const m of text.matchAll(/(?<![\w$.])import\s*(?:type\s*)?\{([^{}]*)\}\s*from\s*(['"])([^'"\n]+)\2/g)) {
      if (resolveSpec(file, m[3]!) !== SERVER_MODULE) continue;
      const base = (m.index ?? 0) + m[0].indexOf('{') + 1;
      for (const sp of m[1]!.matchAll(/(?<=^|,)\s*(?:type\s+)?(registerBridgeTool)\s*(?=,|$)/g)) specifiers.add(base + sp.index! + sp[0].indexOf(NAME));
    }
    for (const at of names) if (!calls.has(at) && !specifiers.has(at)) rule(at, 'registerBridgeTool referenced other than by a direct call or a named import (alias, member, re-export, value use or redefinition)');
  } else {
    for (const at of names) rule(at, 'registerBridgeTool outside the pinned registration files');
  }

  // 2. The library's own registration.
  for (const m of text.matchAll(/(?<![\w$])(?:registerTool|setRequestHandler)(?![\w$])/g)) {
    if (file === definition && m[0] === 'registerTool') continue;
    rule(m.index ?? 0, `${m[0]} outside src/mcp/server.ts (tools are registered only through registerBridgeTool)`);
  }

  // 3. Imports of the server module.
  if (file !== definition) {
    for (const ref of moduleRefsOf(s)) {
      if (ref.spec === null || resolveModuleFile(FILES, file, ref.spec) !== `${SERVER_MODULE}.ts`) continue;
      if (ref.typeOnly && ref.form === 'import') continue;
      if (!importers.includes(file)) { v.push({ file, line: ref.line, rule: 'value import of src/mcp/server outside the pinned importers' }); continue; }
      if (ref.form !== 'import') v.push({ file, line: ref.line, rule: `${ref.form} reference to src/mcp/server (only a static named import is allowed)` });
    }
    // A static import of the server module must be named-only: no namespace and no default import.
    for (const m of s.noComments.matchAll(/(?<![\w$.])import\b(?!\s*(?:type\b|\())\s*([^;'"`{}]*)(?:\{[^{}]*\})?([^;'"`{}]*?)\s*from\s*(['"])([^'"\n]+)\3/g)) {
      if (resolveSpec(file, m[4]!) !== SERVER_MODULE) continue;
      if (`${m[1]}${m[2]}`.replace(/[\s,]/g, '') !== '') v.push({ file, line: lineOf(s.noComments, m.index ?? 0), rule: 'namespace or default import of src/mcp/server (only a named import is allowed)' });
    }
  }
  return v.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

describe('tool registration happens only in the pinned places (R-REG)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanToolRegistration)).toEqual([]);
  });

  it('is not vacuous: the pinned files exist and each call file really calls registerBridgeTool, the definition file defines it, and nothing else does', () => {
    expect(REGISTER_CALL_FILES).toEqual(['src/gateway/tools.ts', 'src/gateway/web-tools/register.ts', 'src/mcp/tools/account.ts']);
    for (const f of [...REGISTER_CALL_FILES, REGISTER_DEFINITION_FILE, 'src/mcp/handler.ts']) expect(FILES.has(f), f).toBe(true);
    for (const f of REGISTER_CALL_FILES) {
      const code = stripSource(FILES.get(f)!).code;
      expect([...code.matchAll(REG_CALL)].length, f).toBeGreaterThan(0);
      expect(importsOf(stripSource(FILES.get(f)!).noComments).some((r) => resolveSpec(f, r.spec) === SERVER_MODULE), f).toBe(true);
    }
    const def = stripSource(FILES.get(REGISTER_DEFINITION_FILE)!).code;
    expect([...def.matchAll(REG_DEFINITION)]).toHaveLength(1);
    expect([...def.matchAll(/(?<![\w$])registerTool\s*\(/g)]).toHaveLength(1);   // the library's only registration call in src/
    const callers = [...FILES].filter(([f, src]) => f !== REGISTER_DEFINITION_FILE && /(?<![\w$.])registerBridgeTool\s*[(<]/.test(stripSource(src).code)).map(([f]) => f).sort();
    expect(callers).toEqual([...REGISTER_CALL_FILES]);
    const importers = [...FILES].filter(([f, src]) => importsOf(stripSource(src).noComments).some((r) => !r.typeOnly && resolveSpec(f, r.spec) === SERVER_MODULE)).map(([f]) => f).sort();
    expect(importers).toEqual([...SERVER_MODULE_IMPORTERS].sort());
  });
});

describe('the tool-registration rule itself (precision)', () => {
  const hits = (src: string, file: string): string[] => scanToolRegistration(file, src).map((x) => x.rule);
  const TOOL = 'src/mcp/tools/account.ts';
  const IMPORT = "import { familyAvailable, READ_ONLY, registerBridgeTool, requireService, type ToolDeps } from '../server';\n";
  let flagged = 0;
  let clean = 0;
  const mustFlag = (cases: readonly (readonly [src: string, file: string])[], expected: string): void => {
    for (const [src, file] of cases) { expect(hits(src, file).some((r) => r.includes(expected)), `${file}: ${src}\n  expected "${expected}" in ${JSON.stringify(hits(src, file))}`).toBe(true); flagged++; }
  };

  it('flags a connector, a category module, a service, the kit or any new file calling or referencing registerBridgeTool', () => {
    const SPELLINGS = [
      "import { registerBridgeTool } from '../../mcp/server';", 'registerBridgeTool(server, t, spec);', 'await registerBridgeTool(server, t, spec);',
      'const reg = registerBridgeTool;', "import { registerBridgeTool as reg } from '../../mcp/server'; reg(server, t, spec);", "export { registerBridgeTool } from '../../mcp/server';",
      "export { registerBridgeTool as add } from '../../mcp/server';", "import * as srv from '../../mcp/server'; srv.registerBridgeTool(server, t, spec);",
      "const m = await import('../../mcp/server'); m.registerBridgeTool(server, t, spec);", "const { registerBridgeTool: r } = await import('../../mcp/server');",
      "const { registerBridgeTool } = require('../../mcp/server');", "srv['registerBridgeTool'](server, t, spec);", 'srv[`registerBridgeTool`](server, t, spec);',
      'srv?.registerBridgeTool?.(server, t, spec);', 'specs.forEach(registerBridgeTool);', 'registerBridgeTool.call(null, server, t, spec);', 'Reflect.apply(registerBridgeTool, null, args);',
      'type R = typeof registerBridgeTool;', 'export const tools = { registerBridgeTool };', 'function registerBridgeTool() {}', 'registerBridgeTool<S>(server, t, spec);',
      // Unicode-escaped spellings (four-digit, braced, in the middle, and inside a quoted key).
      '\\u0072egisterBridgeTool(server, t, spec);', '\\u{72}egisterBridgeTool(server, t, spec);', 'registerBridge\\u0054ool(server, t, spec);',
      "srv['\\u0072egisterBridgeTool'](server, t, spec);", "srv['register\\x42ridgeTool'](server, t, spec);",
    ];
    for (const file of ['src/connectors/icloud-mail/index.ts', 'src/connectors/imap/manifest.ts', 'src/categories/mail/tools.ts', 'src/categories/mail/module.ts',
      'src/gateway/kit.ts', 'src/mcp/render.ts', 'src/mcp/tools/index.ts', 'src/mcp/tools/new-category.ts', 'src/app.ts']) {
      mustFlag(SPELLINGS.map((s) => [s, file] as const), 'registerBridgeTool');
    }
  });

  it('inside a pinned call file only a named import and a direct call are allowed; every other spelling is flagged', () => {
    for (const src of [
      `${IMPORT}const r = registerBridgeTool;`, `${IMPORT}export { registerBridgeTool };`, `${IMPORT}tools.push(registerBridgeTool);`, `${IMPORT}const a = [registerBridgeTool];`,
      `${IMPORT}srv.registerBridgeTool(server, t, spec);`, `${IMPORT}registerBridgeTool?.(server, t, spec);`, `${IMPORT}registerBridgeTool.bind(null)(server, t, spec);`,
      `${IMPORT}function registerBridgeTool() {}`, `${IMPORT}const { registerBridgeTool: r } = h;`, `${IMPORT}h['registerBridgeTool'](server, t, spec);`,
      "import { registerBridgeTool as r } from '../server';\nr(server, t, spec);", "import { x as registerBridgeTool } from '../x';\nregisterBridgeTool(server, t, spec);",
      "import { registerBridgeTool } from '../elsewhere';\nregisterBridgeTool(server, t, spec);", `${IMPORT}new registerBridgeTool(server);`,
      `${IMPORT}export { registerBridgeTool } from '../server';`,`${IMPORT}\\u0072egisterBridgeTool.call(null);`,
    ]) {
      expect(hits(src, TOOL).some((r) => r.includes('registerBridgeTool referenced other than')), src).toBe(true);
      flagged++;
    }
  });

  it('a namespace or default import, a re-export, a side-effect, dynamic or require reference of the server module is flagged, even where the module may be imported', () => {
    for (const file of [TOOL, 'src/mcp/handler.ts']) {
      const spec = file === TOOL ? '../server' : './server';
      mustFlag([
        [`import * as srv from '${spec}';`, file], [`import srv from '${spec}';`, file], [`import srv, { READ_ONLY } from '${spec}';`, file], [`import srv, * as ns from '${spec}';`, file],
        [`import {\n  READ_ONLY } from '${spec}';\nimport * as other from '${spec}';`, file],
      ], 'namespace or default import of src/mcp/server');
      mustFlag([
        [`export * from '${spec}';`, file], [`export { buildServer } from '${spec}';`, file], [`import '${spec}';`, file], [`const m = await import('${spec}');`, file],
        [`const m = require('${spec}');`, file], [`export * as ns from '${spec}';`, file],
      ], 'reference to src/mcp/server');
    }
  });

  it('flags a value import of the server module from any file outside the pinned importers, and a direct library registration anywhere but server.ts', () => {
    for (const file of ['src/gateway/kit.ts', 'src/mcp/tools/accounts.ts', 'src/connectors/imap/index.ts', 'src/categories/mail/tools.ts', 'src/mcp/render.ts', 'src/app.ts']) {
      const to = relativeSpec(file, SERVER_MODULE);
      mustFlag([[`import { buildServer } from '${to}';`, file], [`import { READ_ONLY } from '${to}.ts';`, file], [`const m = await import('${to}');`, file]],
        'value import of src/mcp/server outside the pinned importers');
    }
    for (const file of [TOOL, 'src/mcp/handler.ts', 'src/gateway/kit.ts', 'src/connectors/imap/index.ts', 'src/categories/mail/tools.ts']) {
      mustFlag([
        ['server.registerTool(name, cfg, h);', file], ['await server.server.setRequestHandler(schema, h);', file], ["server['registerTool'](name, cfg, h);", file],
        ['const { registerTool } = server;', file], ['const f = server.registerTool.bind(server);', file], ["server['regis\\u0074erTool'](name, cfg, h);", file], ['server.setRequestHandler(s, h);', 'src/mcp/server.ts'],
      ], 'outside src/mcp/server.ts');
    }
  });

  it('flags the definition module using the name any other way than its definition', () => {
    mustFlag([['export function registerBridgeTool<S>(a: A): void {}\nconst r = registerBridgeTool;', 'src/mcp/server.ts'], ['export function registerBridgeTool(a: A): void {}\nexport { registerBridgeTool as r };', 'src/mcp/server.ts'],
      ['const registerBridgeTool = () => 1;', 'src/mcp/server.ts'], ['export function registerBridgeTool(a: A): void { registerBridgeTool(a); }', 'src/mcp/server.ts']], 'its own module');
  });

  it('accepts the real shapes: a definition, named imports, direct and generic calls, type-only imports, comments and look-alike names', () => {
    const DEF = "export function registerBridgeTool<S extends z.ZodType>(server: McpServer, t: ToolDeps, spec: BridgeToolSpec<S>): void {\n  server.registerTool(spec.name, { description: 'd' }, handler);\n}\n";
    const ok: (readonly [string, string])[] = [
      [DEF, 'src/mcp/server.ts'], [`${DEF}export const READ_ONLY = {};\nexport function buildServer(): void {}`, 'src/mcp/server.ts'],
      [`${IMPORT}export function registerMail(server: McpServer, t: ToolDeps): void {\n  registerBridgeTool(server, t, { name: 'mail_search' });\n  registerBridgeTool<typeof S>(server, t, spec);\n  registerBridgeTool(\n    server, t, spec);\n}`, TOOL],
      ["import { registerBridgeTool, READ_ONLY } from '../server.ts';\nregisterBridgeTool(server, t, spec);", TOOL], ["import {\n  READ_ONLY,\n  registerBridgeTool,\n} from '../server';\nregisterBridgeTool(server, t, spec);", 'src/mcp/tools/account.ts'],
      ["import type { registerBridgeTool } from '../server';", TOOL], ["import { buildServer, type ToolDeps } from './server';", 'src/mcp/handler.ts'], ["import { buildServer } from './server.ts';", 'src/mcp/handler.ts'],
      ["import type { ToolDeps } from '../mcp/server';", 'src/gateway/kit.ts'], ["import type { ToolDeps } from '../../mcp/server';", 'src/connectors/imap/index.ts'],
      ["import type * as srv from '../mcp/server';", 'src/gateway/kit.ts'],
      ["// registerBridgeTool(server, t, spec) is the only way; server.registerTool( is not\nconst a = 1;", 'src/connectors/imap/index.ts'], ['/* registerBridgeTool setRequestHandler */ const a = 1;', 'src/gateway/kit.ts'],
      ['const registerBridgeToolSpec = 1; const myregisterBridgeTool = 2; const unregisterBridgeTool = 3; x.registerBridgeToolsFor(1); const registerBridgeTools = 4;', 'src/gateway/kit.ts'],
      ['const registerToolbar = 1; x.registerToolTip(); const setRequestHandlers = 2; const registerTools = (t) => t;', 'src/gateway/kit.ts'],
      ["import { z } from 'zod';", 'src/mcp/tools/mail.ts'], ["import { x } from '../mcp/schemas';", 'src/gateway/kit.ts'],
    ];
    for (const [src, file] of ok) { expect(hits(src, file), `${file}: ${src}`).toEqual([]); clean++; }
  });

  it('reports the line of each use, and the tally is high enough to mean something', () => {
    expect(scanToolRegistration('src/gateway/kit.ts', 'const a = 1;\nconst b = 2;\nregisterBridgeTool(s, t, c);\n').map((x) => x.line)).toEqual([3]);
    expect(scanToolRegistration('src/gateway/kit.ts', "const a = 1;\n\nserver.registerTool('x', c, h);").map((x) => x.line)).toEqual([3]);
    expect(flagged).toBeGreaterThanOrEqual(300);
    expect(clean).toBeGreaterThanOrEqual(15);
  });
});

// RULE R-NET: no file under src/gateway/ reaches the network by itself. The only module that calls the global `fetch` is
// src/core/egress.ts (the first rule of this file); the gateway's token vault (src/gateway/oauth/access.ts) and OAuth
// providers (src/gateway/oauth/providers.ts) already reach the network only through the injected egress
// (`deps.egress.linkedFetch(…)`), and so must everything added to the gateway: the connector handles
// (src/gateway/handles.ts) and the observe-mode / enforcing decorator (src/gateway/checked-egress.ts) take their network
// ONLY through injected egress functions (`davFetch`, `linkedFetch`), never through a global. A handle or decorator that
// called `fetch` itself would bypass the host pin, the header allowlist and the response caps that egress enforces.
//
// Scope: every file under src/gateway/ (subdirectories included) except GATEWAY_FETCH_ALLOWED_FILES. In the code of
// such a file (literals and comments blanked, `\u`/`\x` escapes decoded) the following are findings:
//  - the identifier `fetch` in any position (a call, `globalThis.fetch`, `self.fetch`, `x.fetch`, an alias, passing it as a
//    value, `typeof fetch`, a destructuring, an object key): the match is by token, so `davFetch`/`linkedFetch`/`prefetch` are
//    not hit;
//  - a string that is exactly `fetch` (`g['fetch']`, a quoted destructuring key, `Reflect.get(o, 'fetch')`);
//  - the global objects `globalThis`, `self`, `window` and `global` as free identifiers (they are how `g['fe' + 'tch']`,
//    `const g = globalThis; g.fetch(u)` or a computed or concatenated key would reach the network without writing the word),
//    except as a declared member name (`readonly self: …`, `{ window: 1 }`: the name followed by `:` after `{`, `,`, `;` or a
//    modifier);
//  - `eval` and `Function`, and `.constructor` followed by a call, another `.constructor` or an index (`x.constructor.constructor('…')`);
//    `x.constructor.name` (the error-class name in the log lines) is not one;
//  - the identifier `createEgress` (building an egress inside the gateway is a network capability, not an injected one).
// GATEWAY_FETCH_ALLOWED_FILES is the pin for files that may call the global `fetch` anyway. It is EMPTY: the plan expected
// the vault and the providers to be on it, but both go through `deps.egress.linkedFetch`. An entry must exist, lie under
// src/gateway/ and still contain a `fetch` call or reference (gatewayFetchPinProblems), so the pin cannot rot into a blanket
// allowance; adding one is a reviewed diff here.
// NOT DEFENDED (and why it does not matter): a function built from a string by a name this rule cannot see (`const C =
// e.constructor; new C('return fetch')`) - the Workers runtime refuses code generation from strings (`EvalError`), and the
// connector rules (C2, C4) ban the same names for connectors; a global reached through an imported package's export.
// Importing a network module or `cloudflare:sockets` is already refused for every file by the first rule of this file.

/** Gateway files that may call the global `fetch`. Empty today; see above. */
export const GATEWAY_FETCH_ALLOWED_FILES: readonly string[] = [];

const GATEWAY_DIR = 'src/gateway/';
const GLOBAL_OBJECTS = ['globalThis', 'self', 'window', 'global'] as const;

export function scanGatewayNetwork(file: string, src: string, pinned: readonly string[] = GATEWAY_FETCH_ALLOWED_FILES): Violation[] {
  if (!file.startsWith(GATEWAY_DIR) || pinned.includes(file)) return [];
  const s = stripSource(src);
  const code = decodeEscapes(s.code);
  const text = decodeEscapes(s.noComments);
  const v: Violation[] = [];
  const rule = (hay: string, at: number, what: string): void => { v.push({ file, line: lineOf(hay, at), rule: `gateway network: ${what}` }); };
  for (const m of code.matchAll(/(?<![\w$])fetch(?![\w$])/g)) rule(code, m.index ?? 0, 'the identifier fetch (the gateway reaches the network only through injected egress functions)');
  for (const m of text.matchAll(/(['"`])fetch\1/g)) rule(text, m.index ?? 0, "the string 'fetch' (a computed or quoted access to the global)");
  for (const m of code.matchAll(new RegExp(`(?<![\\w$.])(?:${GLOBAL_OBJECTS.join('|')})(?![\\w$])`, 'g'))) {
    const at = m.index ?? 0;
    const member = /^\s*\??\s*:(?!:)/.test(code.slice(at + m[0].length)) && /(?:[{;,]|\breadonly|\bpublic|\bprivate|\bprotected|\bstatic)\s*$/.test(code.slice(Math.max(0, at - 24), at));
    if (!member) rule(code, at, `the global object ${m[0]} (it reaches fetch under any spelling)`);
  }
  for (const m of code.matchAll(/(?<![\w$.])(?:eval|Function)(?![\w$])/g)) rule(code, m.index ?? 0, `${m[0]} (code built from a string)`);
  for (const m of code.matchAll(/\.\s*constructor\s*(?:\(|\.\s*constructor\b|\[)/g)) rule(code, m.index ?? 0, '.constructor called or traversed (reaches Function)');
  for (const m of text.matchAll(/\[\s*(['"`])constructor\1\s*\]/g)) rule(text, m.index ?? 0, "['constructor'] (reaches Function)");
  for (const m of code.matchAll(/(?<![\w$.])createEgress(?![\w$])/g)) rule(code, m.index ?? 0, 'createEgress (an egress is injected into the gateway, never built in it)');
  return v.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

/** Problems with a pin: each entry must be under src/gateway/, exist, and still contain a `fetch` call or reference. */
export function gatewayFetchPinProblems(files: ReadonlyMap<string, string>, pinned: readonly string[] = GATEWAY_FETCH_ALLOWED_FILES): string[] {
  const out: string[] = [];
  for (const f of pinned) {
    const src = files.get(f);
    if (!f.startsWith(GATEWAY_DIR)) out.push(`${f}: not under ${GATEWAY_DIR}`);
    else if (src === undefined) out.push(`${f}: missing (remove it from the pin)`);
    else if (!/(?<![\w$])fetch(?![\w$])/.test(decodeEscapes(stripSource(src).code))) out.push(`${f}: no longer uses fetch (remove it from the pin)`);
  }
  if (new Set(pinned).size !== pinned.length) out.push('the pin lists a file twice');
  return out;
}

describe('the gateway reaches the network only through injected egress functions (R-NET)', () => {
  it('holds for every file under src/gateway/ (the pin is empty, so for every one of them)', () => {
    expect(GATEWAY_FETCH_ALLOWED_FILES).toEqual([]);
    expect(runRule(FILES, scanGatewayNetwork)).toEqual([]);
    expect(gatewayFetchPinProblems(FILES)).toEqual([]);
  });

  it('is not vacuous: the gateway directory is scanned, the vault and providers reach the network through deps.egress, and src/core/egress.ts alone calls fetch', () => {
    const gw = [...FILES.keys()].filter((f) => f.startsWith(GATEWAY_DIR));
    expect(gw.length).toBeGreaterThanOrEqual(15);
    for (const f of ['src/gateway/oauth/access.ts', 'src/gateway/oauth/providers.ts']) {
      expect(gw, f).toContain(f);
      expect(stripSource(FILES.get(f)!).code, f).toMatch(/deps\.egress\.linkedFetch\(/);
    }
    expect([...FILES].filter(([, src]) => /(?<![\w.$])fetch\s*\(/.test(stripSource(src).code)).map(([f]) => f)).toEqual(['src/core/egress.ts']);
  });

  it('a pin must name an existing gateway file that still calls fetch', () => {
    const files = new Map<string, string>([['src/gateway/oauth/a.ts', 'const r = await fetch(u);'], ['src/gateway/b.ts', 'const r = await deps.egress.linkedFetch(q);'], ['src/core/egress.ts', 'fetch(u)']]);
    expect(gatewayFetchPinProblems(files, ['src/gateway/oauth/a.ts'])).toEqual([]);
    expect(gatewayFetchPinProblems(files, ['src/gateway/b.ts'])).toEqual(['src/gateway/b.ts: no longer uses fetch (remove it from the pin)']);
    expect(gatewayFetchPinProblems(files, ['src/gateway/gone.ts'])).toEqual(['src/gateway/gone.ts: missing (remove it from the pin)']);
    expect(gatewayFetchPinProblems(files, ['src/core/egress.ts'])).toEqual(['src/core/egress.ts: not under src/gateway/']);
    expect(gatewayFetchPinProblems(files, ['src/gateway/oauth/a.ts', 'src/gateway/oauth/a.ts'])).toEqual(['the pin lists a file twice']);
    expect(gatewayFetchPinProblems(files, [])).toEqual([]);
  });
});

describe('the gateway network rule itself (precision)', () => {
  const hits = (src: string, file = 'src/gateway/handles.ts', pinned?: readonly string[]): string[] => scanGatewayNetwork(file, src, pinned).map((x) => x.rule.replace('gateway network: ', ''));
  const CASES_FLAGGED: readonly string[] = [
    'await fetch(url)', 'const r = fetch (u, {})', 'globalThis.fetch(u)', 'globalThis?.fetch?.(u)', 'self.fetch(u)', 'window.fetch(u)', 'global.fetch(u)', '(globalThis as any).fetch(u)',
    "globalThis['fetch'](u)", 'globalThis[`fetch`](u)', 'globalThis["fe" + "tch"](u)', "globalThis['fe' + 'tch'](u)", "globalThis[['fe', 'tch'].join('')](u)",
    'const g = globalThis; await g.fetch(u);', 'const g = self; g[k](u);', 'const f = fetch;', 'const f = globalThis.fetch.bind(globalThis);', 'const { fetch } = globalThis;',
    'const { fetch: f } = globalThis; await f(u);', "const { 'fetch': f } = globalThis;", 'run(fetch);', 'Promise.resolve(u).then(fetch);', 'const f = cond ? fetch : other;',
    'type F = typeof fetch;', 'const send = (u: string) => fetch(u);', 'x.fetch(u);', 'await deps.fetch(u);', 'handle.fetch = fetch;', 'const o = { fetch };', 'const o = { fetch: realFetch };',
    "const f = Reflect.get(globalThis, 'fetch');", "Reflect.apply(Reflect.get(self, 'fetch'), self, [u]);", 'const t = `${fetch(u)}`;', 'if (ok) { await fetch(u); }',
    '\\u0066etch(u);', 'fet\\u0063h(u);', '\\u{66}etch(u);', 'const f = \\u0066etch;', 'globalThis.\\u0066etch(u);', '\\u0067lobalThis.fetch(u);', 'glob\\u0061lThis[k](u);',
    "const F = Function('return fetch')(); await F(u);", "eval('fetch(u)');", "new Function('u', 'return fetch(u)')(u);", "x.constructor.constructor('return fetch')()(u);",
    "(async () => {}).constructor('return fetch')();", "const F = x['constructor']; ", "x.constructor['constructor']('return 1')();",
    'const e = createEgress(env, cfg);', "import { createEgress } from '../core/egress';", 'const { createEgress: mk } = mod;',
  ];

  it('flags the global fetch in every spelling, the global objects that reach it, string-built code and createEgress, in any file under src/gateway/', () => {
    let n = 0;
    for (const file of ['src/gateway/handles.ts', 'src/gateway/checked-egress.ts', 'src/gateway/kit.ts', 'src/gateway/oauth/vault.ts', 'src/gateway/sessions/imap.ts', 'src/gateway/new/deep/file.ts']) {
      for (const src of CASES_FLAGGED) { expect(hits(src, file).length, `${file}: ${src}`).toBeGreaterThan(0); n++; }
    }
    expect(n).toBe(6 * CASES_FLAGGED.length);
    expect(n).toBeGreaterThanOrEqual(300);
  });

  it('names the right rule for the main spellings, and reports the line', () => {
    expect(hits('const a = 1;\n\nawait fetch(u);')).toEqual([expect.stringContaining('the identifier fetch')]);
    expect(scanGatewayNetwork('src/gateway/handles.ts', 'const a = 1;\n\nawait fetch(u);').map((x) => x.line)).toEqual([3]);
    expect(hits("g['fetch'](u)")).toEqual([expect.stringContaining("the string 'fetch'")]);
    expect(hits('const x = globalThis;')).toEqual([expect.stringContaining('the global object globalThis')]);
    expect(hits('const x = eval(s);')).toEqual([expect.stringContaining('eval')]);
    expect(hits('x.constructor.constructor("a")')).toEqual([expect.stringContaining('.constructor called or traversed')]);
    expect(hits('createEgress(env, cfg)')).toEqual([expect.stringContaining('createEgress')]);
  });

  it('does not flag the injected egress functions, look-alike names, member names, type-only imports, comments, strings or other directories', () => {
    let n = 0;
    for (const src of [
      'const r = await deps.egress.davFetch({ service: "caldav", method: "GET", url, headers: {}, timeoutMs: 1, maxResponseBytes: 2 });', 'await egress.linkedFetch({ target: "graph", path, bearer, timeoutMs, maxResponseBytes });',
      'const davFetch = deps.egress.davFetch; await davFetch(req);', 'const { davFetch, linkedFetch } = deps.egress;', 'const prefetch = refetch(1); const fetcher = 2; const fetchCount = 3; const FETCH_MS = 4;',
      'type Egress = { davFetch: (r: R) => Promise<Resp>; linkedFetch: (r: L) => Promise<Resp> };', 'await this.http.send(req);', 'const f = options.send ?? send;',
      'interface Account {\n  readonly self: ReadonlySet<string>;\n  readonly window: number;\n  global?: boolean;\n}', 'const o = { self: 1, window: 2, global: 3, globalThis: 4 };', 'const w = o.window + o.self + o.global + o.globalThis;',
      'const windowMs = 1; const selfAddresses = []; const globalId = 1; const globalThisIsNot = 2; const selfie = 3;', 'private static window: number;',
      "import type { Egress, LinkedHttpResponse } from '../core/egress';", "import type { Egress } from '../../core/egress';", 'const name = e instanceof Error ? e.constructor.name : typeof e;',
      "const n = (e as { constructor: { name: string } }).constructor.name;", 'class A { constructor(readonly code: number) {} }', 'const f = x.constructors; const g = constructorName;',
      '// we never call fetch(x) or globalThis.fetch here; createEgress, eval and Function are named in this comment\nconst a = 1;', '/* fetch(u) self window global */ const a = 1;',
      "const JS = 'await fetch(\"/authorize/decision\")'; const t = `fetch(${u})`; const s = \"globalThis.fetch\"; const r = 'eval(x)';", 'const re = /fetch\\(/; const re2 = /globalThis/;',
      'const msg = "fetching failed"; const t = `prefetch ${x}`;', "const key = 'fetcher'; const k2 = 'Fetch'; const k3 = ' fetch';",
      'const x = a?.self; const y = a.window?.size; const z = a?.global;',
    ]) { expect(hits(src), src).toEqual([]); n++; }
    // Other directories are not this rule's scope (the first rule of this file covers them).
    for (const file of ['src/auth/x.ts', 'src/core/egress.ts', 'src/mcp/server.ts', 'src/gatewayx/y.ts', 'src/connectors/imap/index.ts']) { expect(hits('await fetch(u); globalThis.fetch(u);', file), file).toEqual([]); n++; }
    expect(n).toBeGreaterThanOrEqual(30);
  });

  it('the pin exempts exactly its listed files and nothing else', () => {
    const pinned = ['src/gateway/oauth/vault.ts'];
    expect(hits('await fetch(u); globalThis.fetch(u);', 'src/gateway/oauth/vault.ts', pinned)).toEqual([]);
    expect(hits('await fetch(u);', 'src/gateway/oauth/other.ts', pinned).length).toBeGreaterThan(0);
    expect(hits('await fetch(u);', 'src/gateway/handles.ts', pinned).length).toBeGreaterThan(0);
    expect(hits('await fetch(u);', 'src/gateway/oauth/vault.ts').length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------
// D4c-mail-1 "realm" (plan §2.9 item 3): LOAD ORDER and REACH. New rules; no rule above changed.
//
// LOAD ORDER. ES modules evaluate their imports in order, depth first. src/core/intrinsics.ts captures the built-ins the
// gateway's security decisions use, so it must run before any other module, connector declarations included:
//  - the entry module's FIRST statement is a value import of src/core/intrinsics (nothing, not even another import,
//    comes before it; comments may);
//  - src/core/intrinsics.ts has no import, re-export, dynamic import or require at all (type-only included), so nothing
//    is evaluated before its body;
//  - in the observe decorator (src/gateway/checked-egress.ts) the route checker and the host matcher are value-imported
//    before the registry (which loads every connector declaration), and nothing imported ahead of them reaches the
//    registry or a connector module through its own value imports.
// REACH. Modules that only pinned files may use are listed in REACH_PINS with the files under src/ allowed to VALUE-import
// each (type-only imports are erased and allowed): the connector handles (only the call context and the calendar call
// entry build them), the inspectors (only the handles run them; the calendar call entry creates its call state there),
// and the category kit (it re-exports the untrusted-text constructor: the audit builder, the mail category module and the
// iCloud and Graph mail presenters use it; the calendar category module takes defineCategory from it; a connector never
// does; the Gmail presenter builds untrusted text only through the shared protocol helpers). A later step adds an
// importer to these lists only in its own reviewed commit. A test also pins the live bundle directly: the exact
// value-import closure of the entry module, which reaches the handles only through the call context and the calendar
// call entry and never holds the mail or calendar conformance cases.
import { valueImportClosure } from './scan-lib';

export const ENTRY_FILE = 'src/index.ts';
export const INTRINSICS_FILE = 'src/core/intrinsics.ts';
export const OBSERVE_DECORATOR_FILE = 'src/gateway/checked-egress.ts';
/** What the observe decorator must value-import before REGISTRY_MODULE: the route checker and the host matcher. */
export const CHECKER_MODULES: readonly string[] = ['src/gateway/routes.ts', 'src/gateway/hosts.ts'];
export const REGISTRY_MODULE = 'src/gateway/registry.ts';
/** Module (path without .ts) → the files under src/ that may value-import it. Why each: see the comment above. */
export const REACH_PINS: Readonly<Record<string, readonly string[]>> = {
  // D4c-calendar: the calendar call entry builds its handles and call state itself; the calendar module takes defineCategory.
  // D4c-contacts: the calendar and contacts call entries share the wiring in src/gateway/dav-call.ts, which is where the handles and the inspectors are reached.
  'src/gateway/handles': ['src/gateway/call-context.ts', 'src/gateway/dav-call.ts'],
  'src/gateway/inspect': ['src/gateway/handles.ts', 'src/gateway/dav-call.ts'],
  'src/gateway/category-kit': ['src/mcp/audit.ts', 'src/categories/mail/module.ts', 'src/categories/mail/present/icloud.ts', 'src/categories/mail/present/graph.ts', 'src/categories/calendar/module.ts', 'src/categories/contacts/module.ts'],
};

const valueTargets = (files: ReadonlyMap<string, string>, file: string, src: string): { target: string | null; spec: string | null; line: number; typeOnly: boolean }[] =>
  moduleRefsOf(stripSource(src)).map((r) => ({ target: r.spec === null ? null : resolveModuleFile(files, file, r.spec), spec: r.spec, line: r.line, typeOnly: r.typeOnly }));

/** Problems with the entry module: its first statement must be a value import of the intrinsics module. */
export function entryOrderProblems(src: string, files: ReadonlyMap<string, string> = FILES, file = ENTRY_FILE): string[] {
  const s = stripSource(src);
  const first = /\S/.exec(s.code);
  if (first === null || !/^import(?![\w$])/.test(s.code.slice(first.index))) return [`the first statement of ${file} is not an import`];
  const refs = valueTargets(files, file, src);
  const head = refs[0];
  if (head === undefined || head.line !== lineOf(s.code, first.index)) return [`the first statement of ${file} is not an import`];
  if (head.target !== INTRINSICS_FILE) return [`the first import of ${file} is ${head.spec ?? '<computed>'}, not the intrinsics module`];
  if (head.typeOnly) return [`the first import of ${file} is type-only (the intrinsics module would not be evaluated)`];
  return [];
}

/** Problems with the intrinsics module: any import or re-export, of any kind. */
export function intrinsicsImportProblems(src: string): string[] {
  return moduleRefsOf(stripSource(src)).map((r) => `${INTRINSICS_FILE}:${r.line} ${r.form}${r.typeOnly ? ' (type-only)' : ''} of ${r.spec ?? '<computed>'}: the intrinsics module imports nothing`);
}

/** Problems with the observe decorator's import order (see above). */
export function checkerOrderProblems(files: ReadonlyMap<string, string> = FILES, file = OBSERVE_DECORATOR_FILE): string[] {
  const src = files.get(file);
  if (src === undefined) return [`${file} is missing`];
  const refs = valueTargets(files, file, src).filter((r) => !r.typeOnly);
  const at = (m: string): number => refs.findIndex((r) => r.target === m);
  const out: string[] = [];
  const reg = at(REGISTRY_MODULE);
  if (reg < 0) out.push(`${file} no longer value-imports ${REGISTRY_MODULE} (update this rule)`);
  for (const m of CHECKER_MODULES) {
    const k = at(m);
    if (k < 0) out.push(`${file} does not value-import ${m}`);
    else if (reg >= 0 && k > reg) out.push(`${file} imports ${m} after ${REGISTRY_MODULE}`);
  }
  const lastChecker = Math.max(...CHECKER_MODULES.map(at));
  for (const r of refs.slice(0, Math.max(0, lastChecker))) {
    if (r.target === null || CHECKER_MODULES.includes(r.target)) continue;
    const reach = [...valueImportClosure(files, r.target).modules.keys()].filter((m) => m === REGISTRY_MODULE || m.startsWith('src/connectors/'));
    if (reach.length > 0) out.push(`${file}:${r.line} ${r.target} is imported before the checker and reaches ${reach.sort().join(', ')}`);
  }
  return out;
}

/** Value imports, from a file under src/, of a REACH_PINS module by a file that is not on its list. */
export function scanReach(file: string, src: string, pins: Readonly<Record<string, readonly string[]>> = REACH_PINS, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/')) return [];
  const v: Violation[] = [];
  for (const r of valueTargets(files, file, src)) {
    if (r.typeOnly || r.spec === null) continue;
    const mod = (r.target ?? `${resolveSpec(file, r.spec)}.ts`).replace(/\.ts$/, '').replace(/\/index$/, '');
    const allowed = pins[mod];
    if (allowed !== undefined && !allowed.includes(file)) v.push({ file, line: r.line, rule: `reach: value import of ${mod} outside its pinned importers` });
  }
  return v;
}

/** Problems with the pins themselves: every listed importer exists and really value-imports its module. */
export function reachPinProblems(files: ReadonlyMap<string, string> = FILES, pins: Readonly<Record<string, readonly string[]>> = REACH_PINS): string[] {
  const out: string[] = [];
  for (const [mod, importers] of Object.entries(pins)) {
    if (!files.has(`${mod}.ts`)) out.push(`${mod}: no such module`);
    for (const f of importers) {
      const src = files.get(f);
      if (src === undefined) out.push(`${mod}: pinned importer ${f} does not exist`);
      else if (!valueTargets(files, f, src).some((r) => !r.typeOnly && r.target === `${mod}.ts`)) out.push(`${mod}: pinned importer ${f} no longer imports it (remove it from the pin)`);
    }
  }
  return out;
}

describe('load order: the intrinsics module is evaluated first, and the checker before the connector declarations', () => {
  it('holds for the real tree', () => {
    expect(entryOrderProblems(FILES.get(ENTRY_FILE)!)).toEqual([]);
    expect(intrinsicsImportProblems(FILES.get(INTRINSICS_FILE)!)).toEqual([]);
    expect(checkerOrderProblems()).toEqual([]);
  });

  it('is not vacuous: the modules exist, the registry really loads the connector declarations, and the checker imports come first', () => {
    for (const f of [ENTRY_FILE, INTRINSICS_FILE, OBSERVE_DECORATOR_FILE, REGISTRY_MODULE, ...CHECKER_MODULES]) expect(FILES.has(f), f).toBe(true);
    expect([...valueImportClosure(FILES, REGISTRY_MODULE).modules.keys()].filter((m) => m.startsWith('src/connectors/')).length).toBeGreaterThanOrEqual(8);
    // The real entry module's first import is the side-effect import of the intrinsics module.
    expect(moduleRefsOf(stripSource(FILES.get(ENTRY_FILE)!))[0]).toMatchObject({ spec: './core/intrinsics', form: 'side-effect', typeOnly: false });
    // The intrinsics module is reached from the entry before anything else (the closure lists modules in import order).
    expect([...valueImportClosure(FILES, ENTRY_FILE).modules.keys()].slice(0, 2)).toEqual([ENTRY_FILE, INTRINSICS_FILE]);
  });

  it('the entry rule flags the intrinsics import in second place (a scratch copy of the real entry module), another first statement, and a type-only import', () => {
    const real = FILES.get(ENTRY_FILE)!;
    const lines = real.split('\n');
    const k = lines.findIndex((l) => l.startsWith("import './core/intrinsics';"));
    const next = lines.findIndex((l, i) => i > k && l.startsWith('import '));
    expect(k).toBeGreaterThanOrEqual(0);
    expect(next).toBeGreaterThan(k);
    const swapped = [...lines];
    [swapped[k], swapped[next]] = [lines[next]!, lines[k]!];
    expect(swapped.join('\n')).not.toBe(real);
    expect(entryOrderProblems(swapped.join('\n'))).toEqual(['the first import of src/index.ts is ./app, not the intrinsics module']);
    for (const [src, expected] of [
      ["const early = 1;\nimport './core/intrinsics';", 'is not an import'], ["import { handleFetch } from './app';\nimport './core/intrinsics';", 'not the intrinsics module'],
      ["import type { X } from './core/intrinsics';\nimport './app';", 'type-only'], ["export { x } from './app';\nimport './core/intrinsics';", 'is not an import'],
      ["import './core/egress';\nimport './core/intrinsics';", 'not the intrinsics module'], ['', 'is not an import'],
    ] as const) expect(entryOrderProblems(src).join(), src).toContain(expected);
    for (const src of ["// a comment first\n/* and another */\nimport './core/intrinsics';\nimport './app';", "import { INTRINSICS } from './core/intrinsics';\nexport const x = INTRINSICS;", "import './core/intrinsics.ts';"]) {
      expect(entryOrderProblems(src), src).toEqual([]);
    }
  });

  it('the intrinsics rule flags every kind of import or re-export, and accepts comments and strings that look like one', () => {
    for (const src of [
      "import { x } from './a';", "import type { X } from './a';", "import './a';", "export * from './a';", "export { a } from './a';", "export type { A } from './a';",
      "const m = await import('./a');", "const m = require('./a');", 'const m = await import(name);', "import{x}from'./a'",
    ]) expect(intrinsicsImportProblems(src).length, src).toBe(1);
    expect(intrinsicsImportProblems("// import { x } from './a';\nexport const s = \"import './a'\";\nexport const important = 1;")).toEqual([]);
  });

  it('the checker-order rule flags the registry first, a missing checker import, and an earlier import that reaches the registry', () => {
    const real = FILES.get(OBSERVE_DECORATOR_FILE)!;
    const regLine = "import { CONNECTOR_DECLS } from './registry';";
    expect(real).toContain(regLine);
    const firstImport = real.indexOf("import { HOST_PROBLEM_CODES");
    expect(firstImport).toBeGreaterThan(0);
    const registryFirst = real.slice(0, firstImport) + `${regLine}\n` + real.slice(firstImport).replace(`${regLine}\n`, '');
    expect(checkerOrderProblems(new Map([...FILES, [OBSERVE_DECORATOR_FILE, registryFirst]]))).toEqual([
      'src/gateway/checked-egress.ts imports src/gateway/routes.ts after src/gateway/registry.ts',
      'src/gateway/checked-egress.ts imports src/gateway/hosts.ts after src/gateway/registry.ts',
      expect.stringMatching(/^src\/gateway\/checked-egress\.ts:\d+ src\/gateway\/registry\.ts is imported before the checker and reaches src\/connectors\//),
    ]);
    const noHosts = real.replace(/import \{ HOST_PROBLEM_CODES, HOST_REFUSAL_RULES \} from '\.\/hosts';\n/, '');
    expect(noHosts).not.toBe(real);
    expect(checkerOrderProblems(new Map([...FILES, [OBSERVE_DECORATOR_FILE, noHosts]]))).toEqual(['src/gateway/checked-egress.ts does not value-import src/gateway/hosts.ts']);
    const sneaky = real.slice(0, firstImport) + "import { x } from './sneaky';\n" + real.slice(firstImport);
    expect(checkerOrderProblems(new Map([...FILES, [OBSERVE_DECORATOR_FILE, sneaky], ['src/gateway/sneaky.ts', "import { CONNECTOR_DECLS } from './registry';\nexport const x = CONNECTOR_DECLS;"]])))
      .toEqual([expect.stringContaining('src/gateway/sneaky.ts is imported before the checker and reaches src/connectors/')]);
    expect(checkerOrderProblems(new Map([...FILES, [OBSERVE_DECORATOR_FILE, real.replace(regLine, '')]]))).toEqual([expect.stringContaining('no longer value-imports src/gateway/registry.ts')]);
    // A type-only import of the registry before the checker is erased and does not count.
    expect(checkerOrderProblems(new Map([...FILES, [OBSERVE_DECORATOR_FILE, real.slice(0, firstImport) + "import type { X } from './registry';\n" + real.slice(firstImport)]]))).toEqual([]);
  });
});

describe('reach: the handles, the inspectors and the category kit have only their pinned importers, and the live bundle is pinned', () => {
  it('holds for every file in src/, and the pins are real', () => {
    expect(runRule(FILES, (f, s) => scanReach(f, s))).toEqual([]);
    expect(reachPinProblems()).toEqual([]);
    expect(REACH_PINS).toEqual({ // D4c-calendar: the calendar call entry (handles, inspect) and the calendar module (kit) joined; D4c-contacts: the shared DAV wiring (dav-call) replaces the calendar call entry as the importer, and the contacts module joined the kit's
      'src/gateway/handles': ['src/gateway/call-context.ts', 'src/gateway/dav-call.ts'], 'src/gateway/inspect': ['src/gateway/handles.ts', 'src/gateway/dav-call.ts'],
      'src/gateway/category-kit': ['src/mcp/audit.ts', 'src/categories/mail/module.ts', 'src/categories/mail/present/icloud.ts', 'src/categories/mail/present/graph.ts', 'src/categories/calendar/module.ts', 'src/categories/contacts/module.ts'],
    });
  });

  it('the live bundle (the value-import closure of the entry module) is exactly the pinned files: the handles only through the call context and the calendar call entry, the inspectors only through the handles and the calendar call entry, the category kit first through the audit builder, never the mail or calendar conformance cases', () => {
    const live = valueImportClosure(FILES, ENTRY_FILE).modules;
    // The call context is value-imported by exactly the three trusted mail facades (the iCloud mail service and the two
    // linked work-mail facades), never by connector, category or protocol code; the walk (breadth first, in import
    // order) happens to reach it first through the Gmail facade. Which facade comes first does not matter: all three are
    // trusted service code, and what matters is that nothing else imports it.
    // D6b stage 1: the three facades' bodies are ONE module now (src/categories/mail/entry.ts), which is the only file that imports it
    // besides the shared DAV wiring (D6c: the facade shims and the service registry are deleted).
    expect(live.get('src/gateway/call-context.ts')).toBe('src/categories/mail/entry.ts');
    expect([...FILES].filter(([f, s]) => valueTargets(FILES, f, s).some((r) => !r.typeOnly && r.target === 'src/gateway/call-context.ts')).map(([f]) => f).sort())
      .toEqual(['src/categories/mail/entry.ts', 'src/gateway/dav-call.ts']); // D4c-calendar: + the calendar call entry (its recorder and checked connector); D4c-contacts: the shared DAV wiring took that over
    // D4c-calendar: the calendar call entry is value-imported by the calendar facade alone; D4c-contacts: the contacts call
    // entry by the contacts facade alone, and the shared wiring (dav-call) by the two call entries alone.
    expect([...FILES].filter(([f, s]) => valueTargets(FILES, f, s).some((r) => !r.typeOnly && r.target === 'src/gateway/calendar-call.ts')).map(([f]) => f).sort())
      .toEqual(['src/categories/calendar/entry.ts']); // D6b stage 1: the moved facade body (D6c: the shim is deleted)
    expect([...FILES].filter(([f, s]) => valueTargets(FILES, f, s).some((r) => !r.typeOnly && r.target === 'src/gateway/contacts-call.ts')).map(([f]) => f).sort())
      .toEqual(['src/categories/contacts/entry.ts']); // D6b stage 1: the moved facade body (D6c: the shim is deleted)
    expect([...FILES].filter(([f, s]) => valueTargets(FILES, f, s).some((r) => !r.typeOnly && r.target === 'src/gateway/dav-call.ts')).map(([f]) => f).sort())
      .toEqual(['src/gateway/calendar-call.ts', 'src/gateway/contacts-call.ts']);
    // D4c-contacts: the shared DAV wiring (dav-call) is a pinned importer of both (REACH_PINS), but the breadth-first walk reaches
    // handles first through the call context, and inspect first through the shared wiring (the calendar call entry's wiring comes first).
    expect(live.get('src/gateway/handles.ts')).toBe('src/gateway/call-context.ts');
    expect(live.get('src/gateway/inspect.ts')).toBe('src/gateway/dav-call.ts');
    expect(live.get('src/gateway/dav-call.ts')).toBe('src/gateway/calendar-call.ts'); // reached through the call entries only (the calendar's first)
    expect(live.get('src/gateway/calendar-call.ts')).toBe('src/categories/calendar/entry.ts'); // D4c-calendar: reached through the facade only (D6b stage 1: its moved body)
    expect(live.get('src/gateway/contacts-call.ts')).toBe('src/categories/contacts/entry.ts'); // D4c-contacts: reached through the facade only (D6b stage 1: its moved body)
    // D6b stage 1: the walk reached src/gateway/tools.ts (and through it the mail entry) before src/mcp/audit.ts, which stays a pinned importer.
    // D6b stage 2: src/gateway/tools.ts value-imports src/mcp/audit.ts (auditRecord, the wrapper's step 10), so the audit builder is first again.
    expect(live.get('src/gateway/category-kit.ts')).toBe('src/mcp/audit.ts');
    expect(live.has('src/categories/mail/conformance.ts')).toBe(false);
    expect(live.has('src/categories/calendar/conformance.ts')).toBe(false); // D4c-calendar: the calendar cases stay test material, as mail's
    expect([...live.keys()].filter((f) => !f.startsWith('src/'))).toEqual([]);
    // S1a: +5 (the owner panel's page modules src/auth/pages/{accounts,activity,layout,overview,security}.ts, imported by src/auth/pages.ts).
    // D4c-calendar: +13 (the calendar call entry, category, connector and DAV protocol modules), -1 (src/calendar/caldav.ts: no longer imported, then deleted).
    // D4c-contacts: +13 (the contacts category: dto, hooks, index, inspect, module, ops/get, ops/search, ops/write; the carddav and
    // icloud-contacts connectors; the contacts and shared DAV call entries; protocols/dav/carddav), -3 (src/contacts/card-index.ts and
    // src/contacts/carddav.ts: moved into the category and the connector, then deleted; src/protocols/dav/discovery.ts: the old
    // CardDAV code was its last live importer, so it is no longer in the bundle)
    expect([...live.keys()].sort()).toEqual([
      'src/app.ts', 'src/auth/authorize.ts', 'src/auth/browser-js.ts', 'src/auth/edge.ts', 'src/auth/favicon.ts', 'src/auth/front.ts', 'src/auth/ip.ts',
      // F1: +12 (the mail filter: its settings section and planner src/settings/mail-filter-{doc,plan}.ts; the core
      // src/gateway/mail-filter/{categories,classifier,enforce,facts,missing,rules,verdicts}.ts (types.ts is type-only, so it
      // is not in the closure); the form, test box and page src/auth/{mail-filter-form,mail-filter-test}.ts and
      // src/auth/pages/mail-filter.ts). Written by the proof writer from the tree; the integrator confirms list and count.
      'src/auth/link-account.ts', 'src/auth/mail-filter-form.ts', 'src/auth/mail-filter-test.ts', 'src/auth/maintenance.ts', 'src/auth/owner.ts', 'src/auth/pages.ts', 'src/auth/pages/account-edit.ts', 'src/auth/pages/accounts.ts', 'src/auth/pages/activity.ts', 'src/auth/pages/apps.ts',
      'src/auth/pages/changes.ts', 'src/auth/pages/layout.ts', 'src/auth/pages/mail-filter.ts',
      'src/auth/pages/overview.ts', 'src/auth/pages/policy.ts', 'src/auth/pages/provider-account.ts', 'src/auth/pages/restore.ts', 'src/auth/pages/security.ts', 'src/auth/pages/settings.ts', 'src/auth/pages/tools.ts', 'src/auth/pages/web-tools.ts', 'src/auth/passkey.ts', 'src/auth/provider-form.ts', 'src/auth/provider.ts', 'src/auth/restore-view.ts',
      'src/auth/session.ts', 'src/auth/settings-form.ts', 'src/auth/setup.ts', 'src/auth/stepup.ts', 'src/auth/token-guard.ts', 'src/auth/tools-form.ts', 'src/auth/web-tools-form.ts', 'src/auth/web-tools-test.ts',
      'src/categories/calendar/dto.ts', 'src/categories/calendar/entry.ts', 'src/categories/calendar/hooks.ts', 'src/categories/calendar/inspect.ts', 'src/categories/calendar/module.ts',
      'src/categories/calendar/ops/get.ts', 'src/categories/calendar/ops/list.ts', 'src/categories/calendar/ops/write.ts',
      'src/categories/calendar/present/icloud.ts', 'src/categories/calendar/tools.ts',
      'src/categories/contacts/dto.ts', 'src/categories/contacts/entry.ts', 'src/categories/contacts/hooks.ts', 'src/categories/contacts/index.ts', 'src/categories/contacts/inspect.ts',
      'src/categories/contacts/module.ts', 'src/categories/contacts/ops/get.ts', 'src/categories/contacts/ops/search.ts', 'src/categories/contacts/ops/write.ts', 'src/categories/contacts/tools.ts',
      'src/categories/mail/dto.ts', 'src/categories/mail/entry.ts', 'src/categories/mail/hooks.ts', 'src/categories/mail/module.ts', 'src/categories/mail/ops/compose.ts',
      'src/categories/mail/ops/folders.ts', 'src/categories/mail/ops/linked-gmail.ts', 'src/categories/mail/ops/linked-graph.ts',
      'src/categories/mail/ops/read.ts', 'src/categories/mail/ops/remove.ts', 'src/categories/mail/ops/search.ts',
      'src/categories/mail/ops/update.ts', 'src/categories/mail/present/gmail.ts', 'src/categories/mail/present/graph.ts',
      'src/categories/mail/present/icloud.ts', 'src/categories/mail/tools.ts', 'src/config/binding-policy.ts', 'src/config/connectors.ts',
      'src/config/load.ts', 'src/config/pyramid.config.ts', 'src/config/schema.ts', 'src/connectors/caldav/index.ts', 'src/connectors/caldav/manifest.ts',
      'src/connectors/carddav/index.ts', 'src/connectors/carddav/manifest.ts', 'src/connectors/gmail-mail/index.ts', 'src/connectors/gmail-mail/manifest.ts',
      'src/connectors/graph-mail/index.ts', 'src/connectors/graph-mail/manifest.ts', 'src/connectors/icloud-calendar/index.ts', 'src/connectors/icloud-calendar/manifest.ts', 'src/connectors/icloud-contacts/index.ts', 'src/connectors/icloud-contacts/manifest.ts', 'src/connectors/icloud-mail/index.ts',
      'src/connectors/icloud-mail/manifest.ts', 'src/connectors/imap/index.ts', 'src/connectors/imap/manifest.ts',
      'src/core/address.ts', 'src/core/body-text.ts', 'src/core/config.ts', 'src/core/content.ts', 'src/core/context.ts',
      'src/core/crypto.ts', 'src/core/egress.ts', 'src/core/error-source.ts', 'src/core/errors.ts', 'src/core/etag.ts', 'src/core/gate.ts', 'src/core/http.ts',
      'src/core/idempotency.ts', 'src/core/ids.ts', 'src/core/intrinsics.ts', 'src/core/limits.ts', 'src/core/link-render.ts', 'src/core/list-unsubscribe.ts',
      'src/core/log.ts', 'src/core/owner-host.ts', 'src/core/policy.ts', 'src/core/provider-endpoints.ts',
      'src/core/retry.ts', 'src/core/secrets.ts', 'src/core/state.ts', 'src/core/transport.ts', 'src/gateway/account-state.ts',
      // D6b stage 2: +5 (src/gateway/{cursors,fanout,quotas,resolve}.ts, the tool core's cursor, fan-out, quota and selector
      // modules, and src/mcp/tools/accounts.ts, the accounts_list tool).
      'src/gateway/accounts.ts', 'src/gateway/calendar-call.ts', 'src/gateway/call-context.ts', 'src/gateway/category-kit.ts', 'src/gateway/checked-egress.ts', 'src/gateway/contacts-call.ts',
      'src/gateway/cursors.ts', 'src/gateway/dav-call.ts',
      'src/gateway/dto-common.ts', 'src/gateway/fanout.ts', 'src/gateway/handles.ts', 'src/gateway/hosts.ts', 'src/gateway/ids.ts', 'src/gateway/inspect.ts', 'src/gateway/inspectors/rest-mail.ts',
      'src/gateway/kit.ts', 'src/gateway/mail-filter/categories.ts', 'src/gateway/mail-filter/classifier.ts', 'src/gateway/mail-filter/enforce.ts', 'src/gateway/mail-filter/facts.ts',
      'src/gateway/mail-filter/missing.ts', 'src/gateway/mail-filter/rules.ts', 'src/gateway/mail-filter/verdicts.ts', 'src/gateway/oauth/access.ts','src/gateway/oauth/identity.ts', 'src/gateway/oauth/providers.ts', 'src/gateway/oauth/seal.ts', 'src/gateway/provider-check.ts', 'src/gateway/quotas.ts', 'src/gateway/registry.ts',
      'src/gateway/resolve.ts', 'src/gateway/rest-send.ts', 'src/gateway/routes.ts', 'src/gateway/send.ts', 'src/gateway/session-scope.ts', 'src/gateway/sessions/imap.ts', 'src/gateway/sessions/smtp.ts', 'src/gateway/surface.ts', 'src/gateway/tool-catalog.ts', 'src/gateway/tools.ts', 'src/gateway/web-tools/register.ts', 'src/gateway/web-tools/request.ts', 'src/gateway/web-tools/run.ts',
      'src/index.ts', 'src/mcp/audit.ts', 'src/mcp/compat.ts',
      'src/mcp/handler.ts', 'src/mcp/render.ts', 'src/mcp/schemas.ts', 'src/mcp/server.ts', 'src/mcp/tools/account.ts', 'src/mcp/tools/accounts.ts',
      'src/protocols/dav/caldav.ts', 'src/protocols/dav/carddav.ts', 'src/protocols/dav/client.ts',
      'src/protocols/dav/connector-io.ts',
      'src/protocols/dav/href.ts', 'src/protocols/dav/multistatus.ts', 'src/protocols/dav/xml.ts', 'src/protocols/ical/ical-map.ts',
      'src/protocols/ical/recurrence.ts', 'src/protocols/ical/rrule-safety.ts', 'src/protocols/ical/vtimezone.ts', 'src/protocols/imap/client.ts',
      'src/protocols/imap/commands.ts', 'src/protocols/imap/folders.ts', 'src/protocols/imap/local-id.ts', 'src/protocols/imap/parser.ts',
      'src/protocols/imap/utf7.ts', 'src/protocols/mailrest/common.ts', 'src/protocols/mailrest/gmail.ts', 'src/protocols/mailrest/graph.ts',
      'src/protocols/mime/compose.ts', 'src/protocols/mime/headers.ts',
      'src/protocols/mime/parse.ts', 'src/protocols/smtp/client.ts', 'src/protocols/vcard/vcard-map.ts', 'src/protocols/vcard/vcard.ts',
      // S2: +12 (the settings document, validator, planner and store src/settings/{doc,validate,plan,store}.ts; the identity pin
      // src/gateway/oauth/identity.ts; the REST mail inspectors src/gateway/inspectors/rest-mail.ts; the REST send recipes
      // src/gateway/rest-send.ts; the passkey step-up src/auth/stepup.ts; and the panel pages src/auth/pages/{apps,account-edit,policy,changes}.ts).
      // Written by the security-net writer before wave 2 of S2 landed; confirmed against the real closure by the integrator
      // (S2 part 2): exactly these, 177 modules.
      // S3: +6 (the tool surface settings: the `tools` section module src/settings/tools-doc.ts and the canonical-JSON helper it and the
      // planner share, src/settings/canonical.ts; the tool catalogue and the pure tool-surface builder src/gateway/{tool-catalog,surface}.ts;
      // the Tools page src/auth/pages/tools.ts and its form parser src/auth/tools-form.ts; each sits in its sorted place in this list). Written
      // by the security-net writer while the other S3 writers were still creating these files; confirmed against the real closure by the
      // integrator (S3 part 1, 2026-11-19): exactly these, 183 modules.
      'src/settings/basics-doc.ts', 'src/settings/basics-plan.ts', 'src/settings/canonical.ts', 'src/settings/doc.ts', 'src/settings/mail-filter-doc.ts', 'src/settings/mail-filter-plan.ts', 'src/settings/plan.ts', 'src/settings/provider-doc.ts', 'src/settings/provider-plan.ts', 'src/settings/store.ts', 'src/settings/tools-doc.ts', 'src/settings/transfer.ts', 'src/settings/validate.ts', 'src/settings/web-doc.ts', 'src/settings/web-plan.ts',
      'src/state/bridge-state.ts', 'src/state/state-keys.ts',
    ]);
    expect(live.size).toBe(219); // Merge of the 2026-12-31 review fixes: 218 + 1 (src/core/error-source.ts: which provider an error came from). S5b: 211 + 7 (the settings file and the Settings page: src/settings/{basics-doc,basics-plan,transfer}.ts, src/auth/{settings-form,restore-view}.ts, src/auth/pages/{settings,restore}.ts). S5a: 205 + 6 (accounts at other providers: src/core/provider-endpoints.ts, src/settings/provider-{doc,plan}.ts, src/gateway/provider-check.ts, src/auth/provider-form.ts, src/auth/pages/provider-account.ts). S4: 196 + 9 (the web tools: src/core/owner-host.ts, src/settings/web-{doc,plan}.ts, src/gateway/web-tools/{register,request,run}.ts, src/auth/web-tools-{form,test}.ts, src/auth/pages/web-tools.ts). F1: 184 + 12 (the mail filter, see the list). Before F1: + 1 (src/auth/favicon.ts: the site icon, merged from main). S3: 177 + 6 (see the list; confirmed against the real closure by the S3 integrator). S2: 165 + 12 (see the list). S1a: 160 + the five owner panel page modules src/auth/pages/*.ts. D6c (confirmed by the test run: 166 - the service registry - the five facade shims src/{mail/service,linked/graph,linked/gmail,calendar/service,contacts/service}.ts). Before D6c, D6b stage 2: + 5 (gateway/{cursors,fanout,quotas,resolve}.ts, mcp/tools/accounts.ts). D6b stage 1: 157 + 7 (gateway/tools and the entry and tools of the three categories) - 3 (src/mcp/tools/{mail,calendar,contacts}.ts: no longer imported by live code); the facade shims and the service registry were still in the bundle until D6c
  });

  it('flags a value import of a pinned module from any other file, in every form, and accepts type-only imports and listed importers', () => {
    const files = new Map([...FILES]);
    const hits = (file: string, src: string, pins?: Readonly<Record<string, readonly string[]>>): string[] => scanReach(file, src, pins, files).map((x) => x.rule);
    for (const [file, src, mod] of [
      ['src/mail/service.ts', "import { createConnectorHandles } from '../gateway/handles';", 'src/gateway/handles'],
      ['src/gateway/routes.ts', "import { INSPECTORS } from './inspect';", 'src/gateway/inspect'],
      ['src/gateway/checked-egress.ts', "export { INSPECTORS } from './inspect';", 'src/gateway/inspect'],
      ['src/gateway/inspect.ts', "import './handles';", 'src/gateway/handles'],
      ['src/app.ts', "const h = await import('./gateway/handles');", 'src/gateway/handles'],
      ['src/connectors/imap/index.ts', "import { untrusted } from '../../gateway/category-kit';", 'src/gateway/category-kit'],
      ['src/mcp/server.ts', "import * as ck from '../gateway/category-kit';", 'src/gateway/category-kit'],
      ['src/categories/mail/dto.ts', "import { defineCategory } from '../../gateway/category-kit';", 'src/gateway/category-kit'],
      ['src/categories/mail/present/gmail.ts', "import { untrusted } from '../../../gateway/category-kit';", 'src/gateway/category-kit'],
      ['src/connectors/graph-mail/index.ts', "import { untrusted } from '../../gateway/category-kit';", 'src/gateway/category-kit'],
      ['src/linked/graph.ts', "import { createConnectorHandles } from '../gateway/handles';", 'src/gateway/handles'],
    ] as const) expect(hits(file, src), `${file}: ${src}`).toEqual([`reach: value import of ${mod} outside its pinned importers`]);
    for (const [file, src] of [
      ['src/mail/service.ts', "import type { ConnectorHandlesDeps } from '../gateway/handles';"], ['src/gateway/handles.ts', "import { INSPECTORS } from './inspect';"],
      ['src/mcp/audit.ts', "import { accountArg } from '../gateway/category-kit';"], ['src/mail/x.ts', "// import { x } from '../gateway/handles';\nconst s = \"import '../gateway/handles'\";"],
      ['src/gateway/x.ts', "import { handlesLike } from './handles-like';"], ['test/unit/x.test.ts', "import { createConnectorHandles } from '../../src/gateway/handles';"],
      ['src/categories/mail/module.ts', "import { defineCategory } from '../../gateway/category-kit';"],
      ['src/categories/mail/present/icloud.ts', "import { untrusted } from '../../../gateway/category-kit';"],
      ['src/categories/mail/present/graph.ts', "import { untrusted } from '../../../gateway/category-kit';"],
      ['src/gateway/call-context.ts', "import { createConnectorHandles } from './handles';"], ['src/gateway/session-scope.ts', "import type { ImapOpener } from './handles';"],
    ] as const) expect(hits(file, src), `${file}: ${src}`).toEqual([]);
    // An importer is added only through the pin: listed, the same import is accepted; unlisted, it is flagged.
    expect(hits('src/gateway/session-scope.ts', "import { createConnectorHandles } from './handles';", { ...REACH_PINS, 'src/gateway/handles': ['src/gateway/session-scope.ts'] })).toEqual([]);
    expect(hits('src/gateway/session-scope.ts', "import { createConnectorHandles } from './handles';")).toHaveLength(1);
    expect(hits('src/gateway/call-context.ts', "import { createConnectorHandles } from './handles';", { ...REACH_PINS, 'src/gateway/handles': [] })).toHaveLength(1);
  });

  it('the pin validator reports a missing module, a missing importer and an importer that no longer imports', () => {
    expect(reachPinProblems(FILES, { 'src/gateway/nope': [] })).toEqual(['src/gateway/nope: no such module']);
    expect(reachPinProblems(FILES, { 'src/gateway/inspect': ['src/gateway/gone.ts'] })).toEqual(['src/gateway/inspect: pinned importer src/gateway/gone.ts does not exist']);
    expect(reachPinProblems(FILES, { 'src/gateway/category-kit': ['src/mcp/server.ts'] })).toEqual(['src/gateway/category-kit: pinned importer src/mcp/server.ts no longer imports it (remove it from the pin)']);
  });
});

// ---------------------------------------------------------------------------------------------
// THE MAIL FILTER (F1; SEC-129, SEC-132, SEC-134). One enforcement point, one caller of the model.

export const MAIL_FILTER_DIR = 'src/gateway/mail-filter/';
export const MAIL_FILTER_CLASSIFIER_FILE = 'src/gateway/mail-filter/classifier.ts';
export const MAIL_FILTER_ENFORCE_FILE = 'src/gateway/mail-filter/enforce.ts';
const CALL_CONTEXT = 'src/gateway/call-context.ts';

/**
 * The files, beside the classifier, that may NAME the Workers AI binding `AI`: its type in Env, the runtime builder of a /mcp
 * request and the owner panel (which shows whether it is connected and hands it to the test box). They only pass it on:
 * nobody but the classifier calls its `run`.
 */
export const AI_BINDING_FILES: readonly string[] = ['src/auth/owner.ts', 'src/core/env.ts', 'src/gateway/mail-filter/enforce.ts'];

/** The identifier or name `AI` outside its pinned files, and `run` reached on the binding (`AI`, or `ai`) outside the classifier. */
export function scanAiBinding(file: string, src: string, allowed: readonly string[] = AI_BINDING_FILES): Violation[] {
  if (!file.startsWith('src/') || file === MAIL_FILTER_CLASSIFIER_FILE) return [];
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  const flag = (text: string, source: string, rule: string): void => { v.push(...matchAll(file, text, new RegExp(source, 'g'), rule)); };
  const run = 'ai: the model is run outside src/gateway/mail-filter/classifier.ts';
  flag(code, '(?<![\\w$])(?:AI|ai)(?![\\w$])\\s*!?\\s*(?:\\?\\.|\\.)\\s*run(?![\\w$])', run);
  flag(code, '\\((?:[^()]|\\([^()]*\\))*(?<![\\w$])AI(?![\\w$])[^()]*\\)\\s*!?\\s*(?:\\?\\.|\\.)\\s*run(?![\\w$])', run);
  flag(code, '\\{[^{}]*(?<![\\w$])run(?![\\w$])[^{}]*\\}\\s*=\\s*[\\w$.?!]*(?<![\\w$])(?:AI|ai)(?![\\w$])', run);
  flag(decodeEscapes(noComments), '(?<![\\w$])(?:AI|ai)[\'"`]?\\s*\\]?\\s*!?\\s*(?:\\?\\.)?\\[\\s*[\'"`]run[\'"`]', run);
  if (!allowed.includes(file)) {
    const named = 'ai: the Workers AI binding `AI` named outside its pinned files';
    flag(code, '(?<![\\w$])AI(?![\\w$])', named);
    // The name as a string that reads the binding: `env['AI']`, `get(env, 'AI')`, `'AI' in env`. (A longer text that merely
    // quotes it, as the panel's "add this line to wrangler.jsonc" does, reads nothing.)
    flag(decodeEscapes(noComments), '[\\[(,]\\s*([\'"`])AI\\1|([\'"`])AI\\2\\s+in(?![\\w$])', named);
  }
  return v;
}

/**
 * call-context: every read of a checked connector (`.conn`) is the first argument of mailConnectorFor, so an operation can
 * only receive what that function answers; no other spelling of the read either.
 */
export function scanRawConnector(file: string, src: string): Violation[] {
  if (file !== CALL_CONTEXT) return [];
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  const rule = 'mail filter: the raw checked connector is used other than as mailConnectorFor\'s argument';
  for (const m of code.matchAll(/(?<![\w$])[\w$]+\s*(?:\?\.|\.)\s*conn(?![\w$])/g)) {
    if (!/(?<![\w$.])mailConnectorFor\s*\(\s*$/.test(code.slice(0, m.index ?? 0))) v.push({ file, line: lineOf(code, m.index ?? 0), rule });
  }
  v.push(...matchAll(file, noComments, /\[\s*(['"`])conn\1\s*\]/g, rule));
  v.push(...matchAll(file, code, /(?<![\w$])(?:const|let|var)\s*\{[^{}]*(?<![\w$])conn(?![\w$])[^{}]*\}/g, rule));
  return v;
}

/** The optional connector method `describe`: the filter's, and the conformance cases that check the connectors. */
export const DESCRIBE_CALLERS: readonly string[] = [MAIL_FILTER_ENFORCE_FILE, 'src/categories/mail/conformance.ts'];
/** The one file whose `.describe(…)` is zod's (a string or a constant holding one). */
const ZOD_DESCRIBE_FILE = 'src/mcp/schemas.ts';

export function scanDescribeCalls(file: string, src: string, callers: readonly string[] = DESCRIBE_CALLERS): Violation[] {
  if (!file.startsWith('src/') || callers.includes(file)) return [];
  const { noComments, code } = stripSource(src);
  const v: Violation[] = [];
  const rule = 'mail filter: the connector method `describe` reached outside src/gateway/mail-filter/enforce.ts';
  // `(?<!\.)\.` leaves a spread (`...describe`) alone.
  for (const m of code.matchAll(/(?:\?\.|(?<!\.)\.)\s*describe(?![\w$])/g)) {
    const after = noComments.slice((m.index ?? 0) + m[0].length);
    if (file === ZOD_DESCRIBE_FILE && /^\s*\(\s*(?:['"`]|[A-Z][A-Z0-9_]*\s*\))/.test(after)) continue;
    v.push({ file, line: lineOf(code, m.index ?? 0), rule });
  }
  v.push(...matchAll(file, decodeEscapes(noComments), /\[\s*(['"`])describe\1\s*\]/g, rule));
  v.push(...matchAll(file, code, /(?<![\w$])(?:const|let|var)\s*\{[^{}]*(?<![\w$])describe(?![\w$])[^{}]*\}\s*=/g, rule));
  return v;
}

/** Who may VALUE-import the enforcement module, and who may only take types from the filter. */
export const ENFORCE_IMPORTERS: readonly string[] = [CALL_CONTEXT, 'src/gateway/tools.ts', 'src/mcp/handler.ts'];

export function scanMailFilterImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/')) return [];
  const v: Violation[] = [];
  for (const r of importFacts(files, file, src)) {
    if (r.target === null || !r.target.startsWith(MAIL_FILTER_DIR)) continue;
    if (file.startsWith('src/categories/') && !r.typeOnly) v.push({ file, line: r.line, rule: 'mail filter: src/categories/** takes only types from the filter' });
    if (file.startsWith('src/connectors/') || file.startsWith('src/protocols/')) v.push({ file, line: r.line, rule: 'mail filter: a connector or protocol module imports the filter (a connector never decides visibility)' });
    if (r.target === MAIL_FILTER_ENFORCE_FILE && !r.typeOnly && !ENFORCE_IMPORTERS.includes(file)) v.push({ file, line: r.line, rule: 'mail filter: the enforcement module imported outside its pinned importers' });
  }
  return v;
}

export const MAIL_FILTER_PLAN_FILE = 'src/settings/mail-filter-plan.ts';

/** Any import (every form) of the filter's settings planner from outside src/auth/** and src/settings/**. No exemption. */
export function scanMailFilterPlanImports(file: string, src: string, files: ReadonlyMap<string, string> = FILES): Violation[] {
  if (!file.startsWith('src/') || file.startsWith('src/auth/') || file.startsWith('src/settings/')) return [];
  return importFacts(files, file, src).filter((r) => r.target === MAIL_FILTER_PLAN_FILE)
    .map((r) => ({ file, line: r.line, rule: 'planner: src/settings/mail-filter-plan.ts imported from outside src/auth/** and src/settings/**' }));
}

/** Inside the filter only enforce.ts writes a log line (the `mail_filter` line: counts and closed reasons), and nothing uses console. */
export function scanMailFilterLogging(file: string, src: string): Violation[] {
  if (!file.startsWith(MAIL_FILTER_DIR)) return [];
  const { code } = stripSource(src);
  const v = matchAll(file, code, /(?<![\w$])console(?![\w$])/g, 'mail filter: console used');
  if (file !== MAIL_FILTER_ENFORCE_FILE) {
    v.push(...matchAll(file, code, /(?<![\w$])(?:log|logger)\s*(?:\?\.|\.)\s*(?:info|warn|error)(?![\w$])/g, 'mail filter: a log line written outside enforce.ts'));
  }
  return v;
}

describe('the mail filter: one caller of the model (SEC-132)', () => {
  it('holds for every file in src/, and the pins are exact', () => {
    expect(runRule(FILES, (f, s) => scanAiBinding(f, s))).toEqual([]);
    expect(AI_BINDING_FILES).toEqual(['src/auth/owner.ts', 'src/core/env.ts', 'src/gateway/mail-filter/enforce.ts']);
  });

  it('is not vacuous: every pinned file names the binding, and the classifier runs it exactly once, rejecting when busy and naming no gateway', () => {
    for (const f of AI_BINDING_FILES) expect(scanAiBinding(f, FILES.get(f)!, []).length, f).toBeGreaterThan(0);
    const { code, noComments } = stripSource(FILES.get(MAIL_FILTER_CLASSIFIER_FILE)!);
    expect([...code.matchAll(/(?<![\w$])ai\s*\.\s*run\s*\(/g)]).toHaveLength(1);
    expect([...code.matchAll(/(?:\?\.|\.)\s*run\s*\(/g)]).toHaveLength(1);
    expect(code).toMatch(/rejectIfBusy:\s*true/);
    // Mail text goes straight to Workers AI: an AI Gateway option would log it.
    expect(noComments).not.toMatch(/gateway\s*:/i);
    expect(code).not.toMatch(/(?<![\w$])gateway(?![\w$])/i);
  });

  it('flags every way of running the model elsewhere and of naming the binding elsewhere, and accepts passing it on', () => {
    for (const src of [
      'await env.AI.run(id, body);', 'await env.AI?.run(id, body);', 'await deps.env.AI!.run(id);', 'await ai.run(id, body);',
      'await (env.AI as unknown as AiBinding).run(id);', 'const { run } = env.AI;', "await env['AI']['run'](id);", "await env.AI['run'](id);",
    ]) {
      for (const file of ['src/gateway/mail-filter/verdicts.ts', 'src/auth/mail-filter-test.ts', ...AI_BINDING_FILES]) {
        expect(scanAiBinding(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
      }
      expect(scanAiBinding(MAIL_FILTER_CLASSIFIER_FILE, src), src).toEqual([]);
    }
    for (const src of ['const a = env.AI;', "const b = 'AI' in env;", 'const { AI } = env;', "const c = env['A\\x49'];"]) {
      expect(scanAiBinding('src/gateway/tools.ts', src).length, src).toBeGreaterThan(0);
      expect(scanAiBinding('src/core/env.ts', src), src).toEqual([]);
    }
    for (const src of ['// env.AI.run(x)\nconst a = 1;', "const m = 'AI checking is on';", "const line = '\"ai\": { \"binding\": \"AI\" },';",'const a = o.ai.dailyCalls; const b = view.ai.model;', 'await spec.run(input); const x = MAIL_AI; const y = AIM;']) {
      expect(scanAiBinding('src/gateway/tools.ts', src), src).toEqual([]);
    }
  });
});

describe('the mail filter: one enforcement point (SEC-129)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, scanRawConnector)).toEqual([]);
    expect(runRule(FILES, (f, s) => scanDescribeCalls(f, s))).toEqual([]);
    expect(runRule(FILES, (f, s) => scanMailFilterImports(f, s))).toEqual([]);
  });

  it('is not vacuous: the two call sites hand out mailConnectorFor\'s answer, and nothing else names the functions that wrap', () => {
    const cc = stripSource(FILES.get(CALL_CONTEXT)!).code;
    expect([...cc.matchAll(/(?<![\w$.])mailConnectorFor\s*\(\s*[\w$]+\s*\.\s*conn(?![\w$])/g)]).toHaveLength(2);
    expect([...cc.matchAll(/(?<![\w$.])mailConnectorFor\s*\(/g)]).toHaveLength(2);
    const naming = (name: string): string[] => [...FILES].filter(([, s]) => new RegExp(`(?<![\\w$])${name}(?![\\w$])`).test(stripSource(s).code)).map(([f]) => f).sort();
    expect(naming('mailConnectorFor')).toEqual([CALL_CONTEXT, MAIL_FILTER_ENFORCE_FILE]);
    expect(naming('withMailFilter')).toEqual([MAIL_FILTER_ENFORCE_FILE]);
    // The checked connector is built by the mail call context and by the calendar and contacts wiring, which never uses the mail table.
    expect(naming('checkedMailConnector')).toEqual([CALL_CONTEXT, 'src/gateway/dav-call.ts']);
    expect(stripSource(FILES.get('src/gateway/dav-call.ts')!).code).not.toMatch(/CATEGORIES\s*\.\s*mail(?![\w$])|MAIL_CONNECTOR_METHODS/);
    for (const f of ENFORCE_IMPORTERS) {
      expect(importFacts(FILES, f, FILES.get(f)!).some((r) => r.target === MAIL_FILTER_ENFORCE_FILE && !r.typeOnly), f).toBe(true);
    }
    expect(scanDescribeCalls(MAIL_FILTER_ENFORCE_FILE, FILES.get(MAIL_FILTER_ENFORCE_FILE)!, []).length).toBeGreaterThan(0);
  });

  it('flags the raw connector handed to an operation in every spelling', () => {
    for (const src of [
      'return await a.fn(context.ctx, conn.conn);', 'return await fn(context.ctx, checked.conn, rest);', 'const raw = checked?.conn;', "const raw = conn['conn'];",
      'const { conn: raw } = checked;', 'const x = wrap(checked.conn);', 'const g = mailConnectorFor(other, checked.conn);',
    ]) expect(scanRawConnector(CALL_CONTEXT, src).length, src).toBeGreaterThan(0);
    for (const src of [
      'const given = mailConnectorFor(conn.conn, deps.mailFilter, ctx);', 'const given = mailConnectorFor(\n  checked.conn, deps.mailFilter, ctx);',
      'let conn: CheckedMailConnector | null = null; conn?.end();', '// a.fn(context.ctx, conn.conn)\nconst a = 1;',
    ]) expect(scanRawConnector(CALL_CONTEXT, src), src).toEqual([]);
  });

  it('flags a use of describe outside the filter and accepts zod\'s in the schema module', () => {
    for (const src of ['await c.describe(ids, o);', 'await conn.describe?.(ids, o);', 'const d = connector?.describe;', "await c['describe'](ids, o);", 'const { describe } = connector;']) {
      for (const file of ['src/categories/mail/ops/read.ts', 'src/gateway/tools.ts', 'src/gateway/call-context.ts', 'src/mcp/schemas.ts']) {
        expect(scanDescribeCalls(file, src).length, `${file}: ${src}`).toBeGreaterThan(0);
      }
      expect(scanDescribeCalls(MAIL_FILTER_ENFORCE_FILE, src), src).toEqual([]);
    }
    for (const src of ["const a = z.string().describe('text');", 'const b = z.boolean().optional().describe(MAIL_TEXT);']) {
      expect(scanDescribeCalls('src/mcp/schemas.ts', src), src).toEqual([]);
      expect(scanDescribeCalls('src/gateway/tools.ts', src).length, src).toBeGreaterThan(0);
    }
    for (const src of ['// c.describe(ids)\nconst a = 1;', "const s = 'x.describe(1)';", 'const x = [...describeAll]; function describe(a: string) { return describe(a); }', 'const o = { describe: true };']) {
      expect(scanDescribeCalls('src/connectors/imap/index.ts', src), src).toEqual([]);
    }
  });

  it('flags a value import of the filter from a category, any import from a connector or protocol module, and a new importer of enforce.ts', () => {
    const hits = (file: string, src: string): number => scanMailFilterImports(file, src).length;
    expect(hits('src/categories/mail/ops/read.ts', "import { decideFacts } from '../../../gateway/mail-filter/rules';")).toBe(1);
    expect(hits('src/categories/mail/ops/read.ts', "import type { Facts } from '../../../gateway/mail-filter/types';")).toBe(0);
    expect(hits('src/connectors/imap/index.ts', "import type { Facts } from '../../gateway/mail-filter/types';")).toBe(1);
    expect(hits('src/protocols/mailrest/graph.ts', "import { factsOf } from '../../gateway/mail-filter/facts';")).toBe(1);
    expect(hits('src/gateway/dav-call.ts', "import { mailConnectorFor } from './mail-filter/enforce';")).toBe(1);
    expect(hits('src/auth/owner.ts', "export { withMailFilter } from '../gateway/mail-filter/enforce';")).toBe(1);
    expect(hits('src/gateway/call-context.ts', "import { mailConnectorFor } from './mail-filter/enforce';")).toBe(0);
  });
});

describe('the mail filter: the settings planner and the log (SEC-133, SEC-134)', () => {
  it('holds for every file in src/', () => {
    expect(runRule(FILES, (f, s) => scanMailFilterPlanImports(f, s))).toEqual([]);
    expect(runRule(FILES, scanMailFilterLogging)).toEqual([]);
  });

  it('is not vacuous: the planner is imported by the settings planner, and enforce.ts writes the line', () => {
    expect(importFacts(FILES, SETTINGS_PLAN_FILE, FILES.get(SETTINGS_PLAN_FILE)!).some((r) => r.target === MAIL_FILTER_PLAN_FILE)).toBe(true);
    expect(stripSource(FILES.get(MAIL_FILTER_ENFORCE_FILE)!).noComments).toMatch(/log\.info\(\s*'mail_filter'/);
  });

  it('flags the planner imported from any other layer, and a log line elsewhere in the filter', () => {
    for (const src of ["import { mailFilterNarrower } from '../settings/mail-filter-plan';", "import type { MailFilterEdit } from '../settings/mail-filter-plan';", "const m = await import('../settings/mail-filter-plan');"]) {
      for (const file of ['src/gateway/tools.ts', 'src/mcp/handler.ts']) expect(scanMailFilterPlanImports(file, src).length, `${file}: ${src}`).toBe(1);
      expect(scanMailFilterPlanImports('src/auth/owner.ts', src), src).toEqual([]);
    }
    for (const src of ["log.info('mail_filter', {});", 'o.runtime.log?.warn(x);', 'console.log(subject);']) {
      expect(scanMailFilterLogging('src/gateway/mail-filter/verdicts.ts', src).length, src).toBeGreaterThan(0);
      expect(scanMailFilterLogging('src/gateway/tools.ts', src), src).toEqual([]);
    }
  });
});
