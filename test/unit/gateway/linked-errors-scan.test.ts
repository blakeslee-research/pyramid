// Source scan: every BridgeError constructed where an error raised BELOW a linked connector can come from (the token vault
// src/gateway/oauth/access.ts, the providers module src/gateway/oauth/providers.ts and the sealing module seal.ts, the
// egress's linked fetch in src/core/egress.ts, and the HTTP path of the connector handles src/gateway/handles.ts) is found,
// attributed to the function that constructs it, and classified: on the linked call path ('http': it can reach a linked
// connector, which rethrows it, and so the error sanitizer through the recorder of src/gateway/call-context.ts), a helper
// whose call sites are scanned instead ('helper'), or outside that path (with the reason). Every 'http' construction is
// evaluated for every value its reason and hint can take (the providers, the egress targets, the checker's refusal reasons)
// and run through the REAL recorder (httpCoreErrors) and the REAL checked-connector sanitizer with the linked detail rules:
// each must come out as the very object, with no log line. So an error added there later cannot silently become a bare
// internal error or lose its hint: a construction in a function this file does not know, a value it cannot evaluate, or a
// code, reason or hint the recorder-plus-sanitizer would alter fails here. The hints found are exactly VAULT_HINTS.
import { describe, expect, it } from 'vitest';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { LINKED_HOSTS, LINKED_TARGET_LABELS, type LinkedTarget } from '../../../src/core/egress';
import { BridgeError, type ErrorCode } from '../../../src/core/errors';
import { createLogger } from '../../../src/core/log';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { checkedMailConnector, httpCoreErrors, linkedCoreDetailRules, notLinkedHint, VAULT_HINTS } from '../../../src/gateway/call-context';
import type { ConnectorManifestDecl, MailCapability } from '../../../src/gateway/contract';
import { PROVIDER_NAMES, relinkHint, signInAgainHint } from '../../../src/gateway/oauth/providers';
import { createWriteGate } from '../../../src/gateway/session-scope';
import { matchingBracket, SRC_FILES, stripSource } from '../../security/scan-lib';

type P = 'm365' | 'gmail';
type Where = 'http' | 'helper' | { readonly outside: string };
const OUTSIDE = (why: string): Where => ({ outside: why });

/** The scanned files and, per file, every function that constructs a BridgeError (or calls a handle helper that does). */
const CLASSIFIED: Readonly<Record<string, Readonly<Record<string, Where>>>> = {
  'src/gateway/oauth/access.ts': {
    // S2: statusError is also writeStatusError's answer to a 403 that is neither a scope nor a domain refusal.
    statusError: 'http',
    writeStatusError: 'http',
    // insufficient_scope is constructed in `insufficient` only; openRestVault's `floor` throws what it returns.
    insufficient: 'http',
    openRestVault: OUTSIDE('the entry opens the vault (openRestMailVault) before runRestMailCall: its own refusals are passed on directly'),
    get: OUTSIDE('get only'),
    getJson: OUTSIDE('getJson only'),
    remainingMs: 'http',
    refresh: 'http',
    request: 'http',
    once: 'http',
  },
  'src/gateway/oauth/providers.ts': {
    grantFailure: 'http',
    grant: 'http',
  },
  'src/gateway/oauth/seal.ts': {},
  'src/core/egress.ts': {
    openTcp: OUTSIDE('IMAP and SMTP sockets'),
    // S5a: the Authorization value of an account's DAV login, asked by davFetch alone.
    loginBasic: OUTSIDE('DAV only'),
    readBodyCapped: OUTSIDE('DAV only'),
    davFetch: OUTSIDE('DAV only'),
    readBytesCapped: 'http',
    linkedApp: 'http',
    linkedForm: 'http',
    linkedFetch: 'http',
    // S4: the web egress (createWebEgress). Only the web tool runner holds it (AppDeps.webEgress, pinned by the source scan), so
    // no linked or mail call reaches these.
    checked: OUTSIDE('the web egress: the checks of a web tool request'),
    send: OUTSIDE('the web egress: sending a web tool request'),
  },
  'src/gateway/handles.ts': {
    internal: 'helper',
    closedError: 'helper',
    deadlineError: 'helper',
    refuseBytes: OUTSIDE('IMAP append bytes'),
    frozenCopy: OUTSIDE('the settings copy while the instance is built, before any handle exists'),
    ownData: OUTSIDE('IMAP argument copies; on the HTTP path only inside readOnce, whose throw http catches (request_unreadable)'),
    refuseArg: OUTSIDE('IMAP argument copies'),
    createConnectorHandles: OUTSIDE('the factory\'s own wiring checks, before any handle exists (thrown to the core caller)'),
    timer: 'http',
    http: 'http',
    prepare: 'http',
    acceptedFinalUrl: 'http',
    end: 'http',
    storeKey: OUTSIDE('the cache handle (the linked connectors never call it)'),
    cacheHandle: OUTSIDE('the cache handle (the linked connectors never call it)'),
    impl: OUTSIDE('the IMAP handle (a linked call has none)'),
    live: OUTSIDE('the IMAP facade (a linked call has none)'),
    now: OUTSIDE('the clock refuses only after the call ended'),
  },
};

/** The handle helpers that construct an error (their call sites are the constructions). */
const HANDLE_HELPERS: Readonly<Record<string, ((arg: string) => string) | null>> = { internal: (arg) => arg, closedError: null, deadlineError: null };

/** The egress targets a mail call reaches (the APIs, and the token endpoints of a refresh). */
const CALL_TARGETS: readonly LinkedTarget[] = ['graph', 'gmail', 'ms-token', 'google-token'];

const PROVIDER_CONTEXT = (p: P): Readonly<Record<string, readonly string[]>> => ({
  p: [p], name: [PROVIDER_NAMES[p]], 'PROVIDER_NAMES[p]': [PROVIDER_NAMES[p]], upstream: [p === 'm365' ? 'graph' : 'gmail'],
});
/** The values each expression of a construction can take, per scanned file (one record per case: a provider, say). */
const CONTEXTS: Readonly<Record<string, readonly { readonly provider: P | null; readonly values: Readonly<Record<string, readonly string[]>> }[]>> = {
  'src/gateway/oauth/access.ts': [{ provider: 'm365', values: PROVIDER_CONTEXT('m365') }, { provider: 'gmail', values: PROVIDER_CONTEXT('gmail') }],
  'src/gateway/oauth/providers.ts': [{ provider: 'm365', values: PROVIDER_CONTEXT('m365') }, { provider: 'gmail', values: PROVIDER_CONTEXT('gmail') }],
  'src/gateway/oauth/seal.ts': [{ provider: null, values: {} }],
  // readBytesCapped's `reason` is what linkedFetch passes it: `${LINKED_TARGET_LABELS[req.target]}_response` (checked below)
  // for every target a mail call reaches: the two APIs and the two token endpoints (a refresh). Google's revocation is the
  // panel's account removal, never inside a mail call.
  'src/core/egress.ts': [{
    provider: null,
    values: { reason: CALL_TARGETS.map((t) => `${LINKED_TARGET_LABELS[t]}_response`), 'req.target': CALL_TARGETS },
  }],
  // The checker's refusal reasons (routes.ts RouteRefusal['reason'], checked below).
  'src/gateway/handles.ts': [{ provider: null, values: { 'r.reason': ['route_refused', 'host_refused', 'gate_missing'] } }],
};

interface Site {
  readonly file: string;
  readonly line: number;
  readonly fn: string;
  /** The construction as written (whitespace collapsed), for messages. */
  readonly text: string;
  /** The same span of the lexed code (literal contents blanked) and of the source without comments: same offsets. */
  readonly lexed: string;
  readonly raw: string;
  readonly where: Where | undefined;
}

interface Evaluated {
  readonly site: Site;
  readonly provider: P | null;
  readonly code: string;
  readonly detail: Readonly<Record<string, string | number>>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Finding the constructions

interface Range { readonly name: string; readonly start: number; readonly end: number }

/**
 * Named function ranges (1-based lines, inclusive) from the lexed code (comments and literal contents blanked): every
 * `function NAME`, and every `const|let NAME =` whose initializer spans lines or is an arrow function. A range ends at the
 * first later non-blank line indented no deeper than its first line (included when it closes with `}`, `)` or `]`). The
 * repository's formatting makes this exact; a construction the scan cannot attribute fails as unclassified.
 */
function functionRanges(code: string): Range[] {
  const lines = code.split('\n');
  const out: Range[] = [];
  const indentOf = (s: string): number => s.length - s.trimStart().length;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    const fn = /^(\s*)(?:export\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/.exec(l);
    const bound = fn === null ? /^(\s*)(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\b[^=]*=(?!=)/.exec(l) : null;
    const m = fn ?? bound;
    if (m === null) continue;
    const singleLine = /;\s*$/.test(l) && !/[{([]\s*$/.test(l);
    if (fn === null && singleLine && !l.includes('=>')) continue;
    const indent = m[1]!.length;
    let end = i;
    if (!singleLine) {
      for (let j = i + 1; j < lines.length; j++) {
        const t = lines[j]!;
        if (t.trim() === '') continue;
        if (indentOf(t) <= indent) {
          end = /^\s*[}\])]/.test(t) ? j : j - 1;
          break;
        }
        end = j;
      }
    }
    out.push({ name: m[2]!, start: i + 1, end: end + 1 });
  }
  return out;
}

const lineAt = (text: string, at: number): number => text.slice(0, at).split('\n').length;

/** The spans of the top-level, comma-separated parts between the bracket at `open` and its match (lexed code). */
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

/** Every construction site of `file`: `new BridgeError(`, and in the handles the helper calls. */
function sitesOf(file: string, src: string): Site[] {
  const s = stripSource(src);
  const ranges = functionRanges(s.code);
  const known = CLASSIFIED[file] ?? {};
  const out: Site[] = [];
  const add = (at: number, open: number): void => {
    const close = matchingBracket(s.code, open);
    const line = lineAt(s.code, at);
    let fn = '<module>';
    let best = -1;
    for (const r of ranges) if (r.start <= line && line <= r.end && r.start > best) { fn = r.name; best = r.start; }
    const raw = s.noComments.slice(at, close + 1);
    out.push({ file, line, fn, text: raw.replace(/\s+/g, ' '), lexed: s.code.slice(at, close + 1), raw, where: known[fn] });
  };
  for (const m of s.code.matchAll(/(?<![\w$.])new\s+BridgeError\s*\(/g)) add(m.index ?? 0, (m.index ?? 0) + m[0].length - 1);
  if (file === 'src/gateway/handles.ts') {
    for (const m of s.code.matchAll(/(?<![\w$.])(internal|closedError|deadlineError)\s*\(/g)) add(m.index ?? 0, (m.index ?? 0) + m[0].length - 1);
  }
  return out.sort((a, b) => a.line - b.line);
}

// ---------------------------------------------------------------------------------------------------------------------
// Evaluating a construction (the values its code, reason and hint can take)

type Values = Readonly<Record<string, readonly string[]>>;
const unescape = (s: string): string => s.replace(/\\(.)/g, '$1');
const QUOTED = String.raw`'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`;

/** The values of an expression: a string literal, a template, a conditional between two literals, relinkHint(x), or an
 *  expression the case binds. Null: this scan cannot evaluate it (review the construction and teach the scan). */
function valuesOf(expr: string, ctx: Values): readonly string[] | null {
  const e = expr.trim();
  const lit = new RegExp(`^(?:${QUOTED})$`).exec(e);
  if (lit !== null) return [unescape(e.slice(1, -1))];
  if (e.length >= 2 && e.startsWith('`') && e.endsWith('`')) return templateValues(e.slice(1, -1), ctx);
  const cond = new RegExp(`^[^?'"\`]+\\?\\s*(${QUOTED})\\s*:\\s*(${QUOTED})$`).exec(e);
  if (cond !== null) return [unescape(cond[1]!.slice(1, -1)), unescape(cond[2]!.slice(1, -1))];
  // S2: a conditional whose branches are literals or templates (`send ? 'gmail_send_limit' : \`${p}_throttled\``).
  const branches = conditionalBranches(e);
  if (branches !== null) {
    const a = valuesOf(branches[0], ctx);
    const b = valuesOf(branches[1], ctx);
    return a === null || b === null ? null : [...a, ...b];
  }
  const call = /^(relinkHint|signInAgainHint)\(\s*([A-Za-z_$][\w$]*)\s*\)$/.exec(e);
  if (call !== null) {
    const ps = ctx[call[2]!];
    const f = call[1] === 'relinkHint' ? relinkHint : signInAgainHint;
    return ps === undefined ? null : ps.map((p) => f(p as P));
  }
  return ctx[e] ?? null;
}

/** `COND ? A : B` with a condition free of quotes and A, B each one literal or template: [A, B], else null. */
function conditionalBranches(e: string): [string, string] | null {
  const q = e.indexOf('?');
  if (q < 0 || /['"`]/.test(e.slice(0, q))) return null;
  const rest = e.slice(q + 1);
  let quote: string | null = null;
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i]!;
    if (quote !== null) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') quote = c;
    else if (c === ':') {
      const a = rest.slice(0, i).trim();
      const b = rest.slice(i + 1).trim();
      const single = (x: string): boolean => new RegExp(`^(?:${QUOTED})$`).test(x) || (x.startsWith('`') && x.endsWith('`') && x.indexOf('`', 1) === x.length - 1);
      return single(a) && single(b) ? [a, b] : null;
    }
  }
  return null;
}

/** The one spread a detail may hold: the vault's optional Retry-After (`...(r !== undefined ? { retryAfterSec: r } : {})`). */
const RETRY_SPREAD = /^\.\.\.\(\s*r\s*!==\s*undefined\s*\?\s*\{\s*retryAfterSec:\s*r\s*\}\s*:\s*\{\s*\}\s*\)$/;

function templateValues(body: string, ctx: Values): readonly string[] | null {
  let outs: string[] = [''];
  let i = 0;
  for (;;) {
    const at = body.indexOf('${', i);
    if (at < 0) {
      const tail = unescape(body.slice(i));
      outs = outs.map((o) => o + tail);
      return outs;
    }
    const lit = unescape(body.slice(i, at));
    const end = body.indexOf('}', at);
    if (end < 0) return null;
    const vals = valuesOf(body.slice(at + 2, end), ctx);
    if (vals === null) return null;
    outs = outs.flatMap((o) => vals.map((v) => o + lit + v));
    i = end + 1;
  }
}

type Built = { readonly errors: readonly { readonly code: string; readonly detail: Readonly<Record<string, string | number>> }[] } | { readonly problem: string };

/** Every (code, detail) a construction can build in one case, or why this scan cannot tell. */
function evaluate(site: Site, ctx: Values): Built {
  const open = site.lexed.indexOf('(');
  const parts = partSpans(site.lexed, open).map(([a, b]) => ({ lexed: site.lexed.slice(a, b), raw: site.raw.slice(a, b), at: a }));
  const helper = /^(internal|closedError|deadlineError)\s*\(/.exec(site.lexed);
  if (helper !== null) {
    if (helper[1] === 'closedError' && parts.length === 0) return { errors: [{ code: 'internal', detail: { reason: 'session_closed' } }] };
    if (helper[1] === 'deadlineError' && parts.length === 0) return { errors: [{ code: 'upstream_unavailable', detail: { reason: 'deadline' } }] };
    const reasons = parts.length === 1 && helper[1] === 'internal' ? valuesOf(parts[0]!.raw, ctx) : null;
    if (reasons === null) return { problem: `cannot evaluate ${site.text}` };
    return { errors: reasons.map((reason) => ({ code: 'internal', detail: { reason } })) };
  }
  if (parts.length < 1 || parts.length > 2) return { problem: `a construction with ${parts.length} arguments: ${site.text}` };
  const codes = valuesOf(parts[0]!.raw, {});
  if (codes === null || codes.length !== 1) return { problem: `a code this scan cannot evaluate: ${site.text}` };
  if (parts.length === 1) return { errors: [{ code: codes[0]!, detail: {} }] };
  const obj = parts[1]!;
  const brace = obj.lexed.indexOf('{');
  if (brace < 0 || obj.lexed.slice(0, brace).trim() !== '') return { problem: `a detail that is not an object literal: ${site.text}` };
  let details: Record<string, string | number>[] = [{}];
  for (const [a, b] of partSpans(obj.lexed, brace)) {
    const entryLexed = obj.lexed.slice(a, b);
    const entryRaw = obj.raw.slice(a, b);
    if (RETRY_SPREAD.test(entryRaw.trim())) {
      // Absent, or the clamped Retry-After (1..3600 seconds).
      details = details.flatMap((d) => [d, { ...d, retryAfterSec: 30 }, { ...d, retryAfterSec: 3600 }]);
      continue;
    }
    if (entryLexed.trim().startsWith('...')) return { problem: `a spread in the detail: ${site.text}` };
    let depth = 0;
    let colon = -1;
    for (let i = 0; i < entryLexed.length && colon < 0; i++) {
      const c = entryLexed[i]!;
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (c === ':' && depth === 0) colon = i;
    }
    const key = (colon < 0 ? entryRaw : entryRaw.slice(0, colon)).trim();
    const vals = valuesOf(colon < 0 ? key : entryRaw.slice(colon + 1), ctx);
    if (vals === null) return { problem: `cannot evaluate the detail's ${key}: ${site.text}` };
    details = details.flatMap((d) => vals.map((v) => ({ ...d, [key]: v })));
  }
  return { errors: details.map((detail) => ({ code: codes[0]!, detail })) };
}

interface Scan {
  readonly sites: readonly Site[];
  readonly evaluated: readonly Evaluated[];
  readonly problems: readonly string[];
}

function scan(files: ReadonlyMap<string, string>): Scan {
  const problems: string[] = [];
  const sites: Site[] = [];
  const evaluated: Evaluated[] = [];
  for (const file of Object.keys(CLASSIFIED)) {
    const src = files.get(file);
    if (src === undefined) {
      problems.push(`${file}: missing`);
      continue;
    }
    for (const site of sitesOf(file, src)) {
      sites.push(site);
      if (site.where === undefined) {
        problems.push(`${file}:${site.line} ${site.fn}: an unclassified construction: ${site.text}`);
        continue;
      }
      if (site.where !== 'http') continue;
      for (const c of CONTEXTS[file]!) {
        const r = evaluate(site, c.values);
        if ('problem' in r) {
          problems.push(`${file}:${site.line} ${site.fn}: ${r.problem}`);
          break;
        }
        for (const e of r.errors) evaluated.push({ site, provider: c.provider, code: e.code, detail: e.detail });
      }
    }
  }
  return { sites, evaluated, problems };
}

/** What the recorder and the sanitizer of a linked call make of an error raised below the connector: null when the very
 *  object comes out with no log line; otherwise what went wrong. */
async function altered(ev: Evaluated): Promise<string | null> {
  const decls: readonly ConnectorManifestDecl[] = ev.provider === 'gmail' ? [gmailMail] : ev.provider === 'm365' ? [graphMail] : [graphMail, gmailMail];
  for (const decl of decls) {
    const e = new BridgeError(ev.code as ErrorCode, { ...ev.detail });
    const lines: string[] = [];
    const rec = httpCoreErrors();
    rec.record(e);
    if (rec.coreError(e) !== e) return 'the recorder does not vouch for it';
    const thrower = async (): Promise<never> => { throw e; };
    const checked = checkedMailConnector({
      connector: { listContainers: thrower, resolveContainer: thrower, search: thrower, fetchMessage: thrower }, methods: MAIL_CONNECTOR_METHODS, decl,
      kind: 'read', baseCapabilities: decl.baseCapabilities.slice() as MailCapability[], log: createLogger((l) => lines.push(l)), correlationId: 'cid-scan',
      tool: 'mail_get', coreError: rec.coreError, writes: createWriteGate(), coreDetailRules: linkedCoreDetailRules,
    });
    let out: unknown = null;
    try {
      await checked.conn.listContainers();
    } catch (x) {
      out = x;
    }
    if (out !== e) return `${decl.id}: the client would get another error`;
    if (lines.length > 0) return `${decl.id}: ${lines.join(' ')}`;
  }
  return null;
}

async function alterations(s: Scan): Promise<string[]> {
  const out: string[] = [];
  for (const ev of s.evaluated) {
    const why = await altered(ev);
    if (why !== null) out.push(`${ev.site.file}:${ev.site.line} ${ev.site.fn} ${ev.code} ${JSON.stringify(ev.detail)}: ${why}`);
  }
  return out;
}

const has = (s: Scan, code: string, detail: Record<string, string>): boolean =>
  s.evaluated.some((e) => e.code === code && JSON.stringify(e.detail) === JSON.stringify(detail));

// ---------------------------------------------------------------------------------------------------------------------

describe('every error constructed below a linked connector passes the recorder and the sanitizer unchanged', () => {
  const real = scan(SRC_FILES);

  it('every construction in the scanned files is attributed, classified and (on the linked call path) evaluable', () => {
    expect(real.problems).toEqual([]);
    // No stale entry: every classified function still constructs an error.
    for (const [file, fns] of Object.entries(CLASSIFIED)) {
      for (const fn of Object.keys(fns)) expect(real.sites.some((x) => x.file === file && x.fn === fn), `${file} ${fn}`).toBe(true);
    }
    // The sealing module constructs none (its own failures are plain errors the vault catches or turns into its bare internal).
    expect(real.sites.filter((x) => x.file === 'src/gateway/oauth/seal.ts')).toEqual([]);
  });

  it('each one, for every provider and value, comes out of a linked call\'s recorder and sanitizer as the very object, with no log line', async () => {
    expect(real.evaluated.length).toBeGreaterThan(40);
    expect(await alterations(real)).toEqual([]);
  });

  it('the hints those errors carry are exactly VAULT_HINTS, but the not-linked one (raised when the vault opens, before the call)', () => {
    const hints = new Set(real.evaluated.map((e) => e.detail.hint).filter((h): h is string => typeof h === 'string'));
    const notLinked = [notLinkedHint('m365'), notLinkedHint('gmail')];
    expect([...hints].sort()).toEqual(VAULT_HINTS.filter((h) => !notLinked.includes(h)).sort());
    // The not-linked hint is the vault's own text (openRestVault builds it inline).
    const access = stripSource(SRC_FILES.get('src/gateway/oauth/access.ts')!).noComments;
    expect(access).toContain('hint: `The owner has not signed in to this ${name} account yet (owner page, Accounts).`');
  });

  it('is not vacuous: the table\'s errors are among them, per file', () => {
    const count = (file: string): number => real.sites.filter((x) => x.file === file && x.where === 'http').length;
    expect(count('src/gateway/oauth/access.ts')).toBeGreaterThanOrEqual(4);
    expect(count('src/gateway/oauth/providers.ts')).toBeGreaterThanOrEqual(5);
    expect(count('src/core/egress.ts')).toBeGreaterThanOrEqual(12);
    expect(count('src/gateway/handles.ts')).toBeGreaterThanOrEqual(20);
    for (const p of ['m365', 'gmail'] as const) {
      expect(has(real, 'disabled', { reason: 'relink_required', hint: relinkHint(p) })).toBe(true);
      expect(has(real, 'upstream_auth_failed', { reason: 'relink_required', hint: relinkHint(p) })).toBe(true);
      expect(has(real, 'upstream_auth_failed', { reason: 'token_refused', hint: relinkHint(p) })).toBe(true);
      expect(has(real, 'upstream_unavailable', { reason: 'linked_token', hint: `${PROVIDER_NAMES[p]} sign-in is temporarily unavailable; retry later.` })).toBe(true);
      // S2 fix pass B-2: the provider refused the app's client credentials (its own reason and hint, never relink).
      expect(has(real, 'upstream_auth_failed', {
        reason: 'app_credentials_rejected',
        hint: `${PROVIDER_NAMES[p]} refused this app's client id or secret. The owner must check the app on the owner page (Provider apps): the secret may have expired, or the wrong value was pasted.`,
      })).toBe(true);
      // S2: the write path.
      expect(has(real, 'upstream_auth_failed', { reason: 'consent_required', hint: relinkHint(p) })).toBe(true);
      expect(has(real, 'disabled', { reason: 'insufficient_scope', hint: signInAgainHint(p) })).toBe(true);
      expect(has(real, 'outcome_unknown', { reason: `${p}_write_unknown` })).toBe(true);
      expect(has(real, 'rate_limited', { reason: `${p}_throttled` })).toBe(true);
      expect(has(real, 'rate_limited', { reason: `${p}_throttled`, retryAfterSec: 30 } as never)).toBe(true);
      expect(real.evaluated.some((e) => e.code === 'upstream_auth_failed' && e.detail.reason === 'admin_blocked' && e.provider === p)).toBe(true);
    }
    expect(has(real, 'rate_limited', { reason: 'gmail_send_limit' })).toBe(true);
    for (const [code, detail] of [
      ['rate_limited', { reason: 'linked_token' }], ['upstream_unavailable', { reason: 'linked_token_malformed' }], ['upstream_unavailable', { reason: 'deadline' }],
      ['internal', {}], ['disabled', {}], ['upstream_unavailable', { reason: 'network' }], ['upstream_unavailable', { reason: 'timeout' }],
      ['upstream_unavailable', { reason: 'redirect_rejected' }], ['too_large', { reason: 'm365-token_response' }], ['too_large', { reason: 'google-token_response' }],
      ['too_large', { reason: 'graph_response' }], ['too_large', { reason: 'gmail_response' }], ['internal', { reason: 'route_refused' }],
      ['internal', { reason: 'host_refused' }], ['internal', { reason: 'gate_missing' }], ['internal', { reason: 'session_closed' }],
      ['disabled', { reason: 'read_only' }], ['too_large', {}],
      ['conflict', {}], ['internal', { reason: 'linked_ability' }], ['too_large', { reason: 'linked_request' }], ['not_found', {}],
    ] as const) expect(has(real, code, detail), `${code} ${JSON.stringify(detail)}`).toBe(true);
  });

  it('the scan\'s premises hold: what the egress passes as a too_large reason, the checker\'s refusal reasons, inspectors on write routes only and no snapshot on a REST route, and the only errors the handle refuses with that it does not construct', async () => {
    const egress = stripSource(SRC_FILES.get('src/core/egress.ts')!).noComments;
    expect(egress).toContain('readBytesCapped(res, req.maxResponseBytes, `${LINKED_TARGET_LABELS[req.target]}_response`)');
    expect(Object.keys(LINKED_HOSTS).sort()).toEqual(['gmail', 'google-revoke', 'google-token', 'graph', 'ms-token']);
    const routes = stripSource(SRC_FILES.get('src/gateway/routes.ts')!).noComments;
    const union = /readonly reason: Extract<InternalReason, ([^>]+)>;/.exec(routes);
    expect(union?.[1]?.split('|').map((x) => x.trim().replace(/'/g, '')).sort()).toEqual([...CONTEXTS['src/gateway/handles.ts']![0]!.values['r.reason']!].sort());
    for (const decl of [graphMail, gmailMail]) {
      for (const ep of decl.egress.http) {
        for (const r of ep.routes) {
          for (const k of ['snapshot', 'requiresSnapshot', 'overwrites']) expect(Object.prototype.hasOwnProperty.call(r, k), `${decl.id} ${r.name} ${k}`).toBe(false);
          if (Object.prototype.hasOwnProperty.call(r, 'inspect')) expect(r.class, `${decl.id} ${r.name}`).toBe('write');
        }
      }
    }
    // S2: an inspector's refusal reaches the sanitizer through the handle (`o.error`): the inspection framework's own
    // errors (src/gateway/inspect.ts runInspector), each through the recorder and the sanitizer, unchanged.
    const inspect = stripSource(SRC_FILES.get('src/gateway/inspect.ts')!).noComments;
    for (const reason of ['inspector_refused', 'gate_missing']) {
      expect(inspect).toContain(`new BridgeError('internal', { reason: '${reason}' })`);
      const site = real.sites[0]!;
      expect(await altered({ site, provider: null, code: 'internal', detail: { reason } })).toBeNull();
    }
    const handles = stripSource(SRC_FILES.get('src/gateway/handles.ts')!);
    const passed: string[] = [];
    for (const m of handles.code.matchAll(/(?<![\w$.])refuse\s*\(/g)) {
      const at = m.index ?? 0;
      if (/function\s+$/.test(handles.code.slice(Math.max(0, at - 12), at))) continue;
      const parts = partSpans(handles.code, at + m[0].length - 1);
      const second = parts[1] === undefined ? '' : handles.noComments.slice(parts[1][0], parts[1][1]).trim();
      if (!/^(?:new\s+BridgeError\s*\(|internal\s*\(|closedError\s*\(|deadlineError\s*\()/.test(second)) passed.push(second);
    }
    expect([...new Set(passed)].sort()).toEqual(['binding.error', 'e instanceof BridgeError ? e : closedError()', 'o.error']);
  });
});

describe('the scan catches what it is for (scratch copies of the real files)', () => {
  const withEdit = (file: string, find: string, replace: string): Map<string, string> => {
    const src = SRC_FILES.get(file)!;
    expect(src).toContain(find);
    return new Map([...SRC_FILES, [file, src.replace(find, replace)]]);
  };

  it('a new error with a hint outside the closed list on the linked path is reported as altered', async () => {
    const files = withEdit('src/gateway/oauth/providers.ts', "  if (res.status === 429) return new BridgeError('rate_limited', { reason: 'linked_token' });",
      "  if (res.status === 418) return new BridgeError('upstream_unavailable', { reason: 'linked_token', hint: 'Try another account.' });\n  if (res.status === 429) return new BridgeError('rate_limited', { reason: 'linked_token' });");
    const s = scan(files);
    expect(s.problems).toEqual([]);
    expect((await alterations(s)).join('\n')).toMatch(/grantFailure upstream_unavailable .*Try another account/);
  });

  it('a hyphenated reason other than the two token answers is reported as altered', async () => {
    const files = withEdit('src/core/egress.ts', "throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });\n      }\n      try {",
      "throw new BridgeError('too_large', { reason: 'graph-redirect' });\n      }\n      try {");
    expect((await alterations(scan(files))).join('\n')).toMatch(/linkedFetch too_large \{"reason":"graph-redirect"\}/);
  });

  it('a construction in a function the scan does not know, and one whose values it cannot evaluate, are reported', () => {
    const unknownFn = withEdit('src/gateway/oauth/access.ts', 'export function forgetAccessTokens(): void {',
      "function sideDoor(): never {\n  throw new BridgeError('upstream_unavailable', { reason: 'linked_token' });\n}\n\nexport function forgetAccessTokens(): void {");
    expect(scan(unknownFn).problems).toEqual([expect.stringMatching(/sideDoor: an unclassified construction/)]);
    const opaque = withEdit('src/gateway/oauth/access.ts', "      throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });\n    }\n    let g",
      "      throw new BridgeError('disabled', { reason: tokenUpstream, hint: relinkHint(p) });\n    }\n    let g");
    expect(scan(opaque).problems).toEqual([expect.stringMatching(/refresh: cannot evaluate the detail's reason/)]);
  });
});
