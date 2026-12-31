// The static connector registry and its declarations (GATEWAY-CONTRACTS C§2.4, C§3; GATEWAY-P4c plan §4, §5(e), §7 W3).
//  - The registry agrees with the provisional connector table (src/config/connectors.ts) on names, categories, auth kinds,
//    providers, settings and operations; the differences that exist on purpose in D4c-0 are pinned.
//  - Every map and declaration is frozen (each settings schema excepted); ids, endpoint and route names are unique.
//  - Route rules of C§3: every path compiles anchored, stays in the simple dialect the checker will accept, and names its
//    `item`/`owner` groups; snapshot, requiresSnapshot and overwrites are consistent; inspectors exist in the category.
//  - Limits equal today's enforced constants (each route's response limit is one of them; requestMs; IMAP limits).
//  - Request bodies today's code sends fit each route's maxBodyBytes.
//  - REPRESENTATIVE REQUESTS: for every route, real request shapes (from the equivalence recording and the DAV fixtures)
//    match a plain anchored RegExp built from its pattern, with query keys inside the allowed list; and at least three
//    near-miss strings per route (an extra segment, a traversal segment, a different collection) do not. These stand in
//    for the real checker (src/gateway/routes.ts) until the next round compiles every manifest with it.
//  - Every HTTP request in the equivalence recording is covered by a route of the manifest its host belongs to, with
//    the recorded response cap equal to the route's maxResponseBytes and the recorded header names in the route's list.
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { CONNECTOR_SPECS } from '../../../src/config/connectors';
import { LISTING_BODY, multigetBody } from '../../../src/protocols/dav/carddav';
import { LIMITS } from '../../../src/core/limits';
import type { ConnectorManifestDecl, HttpEndpoint, RouteSpec } from '../../../src/gateway/contract';
import { CONNECTOR_BASES, CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { requestedScopes, requiredScopes } from '../../../src/gateway/oauth/providers';
import { CALENDAR_PROPFIND_BODY, calendarQueryBody } from '../../../src/protocols/dav/caldav';
import { DISCOVERY_BODIES } from '../../oracle/dav-discovery-head'; // D6c: the discovery module is deleted; the frozen copy's bodies are byte-identical

const DECLS: readonly (readonly [string, ConnectorManifestDecl])[] = Object.entries(CONNECTOR_DECLS);
const decl = (id: string): ConnectorManifestDecl => DECLS.find(([k]) => k === id)![1];
const endpointsOf = (d: ConnectorManifestDecl): readonly HttpEndpoint[] => d.egress.http ?? [];
const routesOf = (d: ConnectorManifestDecl): readonly RouteSpec[] => endpointsOf(d).flatMap((e) => e.routes);
const route = (id: string, name: string): RouteSpec => {
  const r = routesOf(decl(id)).find((x) => x.name === name);
  expect(r, `${id} ${name}`).toBeDefined();
  return r!;
};
const anchored = (r: RouteSpec): RegExp => new RegExp(`^(?:${r.path})$`);
const SPECS = CONNECTOR_SPECS as unknown as Readonly<Record<string, {
  category: string; auth: string; provider?: string; ops: Readonly<Record<'read' | 'write' | 'send', boolean>>; settings: z.ZodType;
}>>;

/** Connectors of the provisional table with no declaration in D4c-0 (the calendar REST connectors arrive in P9). */
const NOT_YET_DECLARED = ['google-calendar', 'graph-calendar'];
/** Operations the table allows that the declarations do not provide yet. S2 declares the REST mail writes (routes of class write) and
 *  the core send recipes (`send`), so nothing is missing any more (linked mail was read-only until S2). */
const OPS_NOT_YET_DECLARED: Readonly<Record<string, readonly ('write' | 'send')[]>> = {};
/** The inspector ids each category provides (C§5), for `inspect` and `snapshot.parse`. */
const CATEGORY_INSPECTORS: Readonly<Record<string, readonly string[]>> = {
  mail: ['graph-flags-patch', 'graph-move', 'graph-draft-mime', 'gmail-modify', 'gmail-draft-create', 'gmail-empty-body', 'composed-mime'], calendar: ['ics-participants', 'google-event-json', 'graph-event-json'], contacts: ['vcard-contact'],
};
/** Today's enforced response caps, from src/core/limits.ts. */
const RESPONSE_CAPS = [LIMITS.davMaxResponseBytes, LIMITS.linkedJsonMaxBytes, LIMITS.fullParseMaxBytes, LIMITS.linkedRawMaxBytes];

// ---------------------------------------------------------------------------------------------------------------------

describe('CONNECTOR_DECLS and CONNECTOR_BASES', () => {
  it('holds the eight existing-provider connectors in the fixed C§2.4 order, each under its own id', () => {
    expect(Object.keys(CONNECTOR_DECLS)).toEqual(['icloud-mail', 'imap', 'graph-mail', 'gmail-mail', 'icloud-calendar', 'caldav', 'icloud-contacts', 'carddav']);
    for (const [id, d] of DECLS) {
      expect(d.id, id).toBe(id);
      expect(d.id).toMatch(/^[a-z][a-z0-9-]{1,30}$/);
      expect(d.contract).toBe(1);
      expect(d.label.length).toBeGreaterThan(0);
    }
    expect(CONNECTOR_BASES).toEqual({ 'icloud-mail': 'imap', 'icloud-calendar': 'caldav', 'icloud-contacts': 'carddav' });
    for (const [k, v] of Object.entries(CONNECTOR_BASES)) {
      expect(decl(k).category).toBe(decl(v!).category);
      expect(decl(k).auth.kind).toBe(decl(v!).auth.kind);
    }
  });

  it('every map and every declaration is frozen, all the way down (each settings schema excepted)', () => {
    expect(Object.isFrozen(CONNECTOR_DECLS)).toBe(true);
    expect(Object.isFrozen(CONNECTOR_BASES)).toBe(true);
    const walk = (v: unknown, path: string): void => {
      if (v === null || typeof v !== 'object') return;
      expect(Object.isFrozen(v), path).toBe(true);
      for (const [k, x] of Object.entries(v)) walk(x, `${path}.${k}`);
    };
    for (const [id, d] of DECLS) {
      expect(Object.isFrozen(d), id).toBe(true);
      for (const [k, v] of Object.entries(d)) if (k !== 'settings') walk(v, `${id}.${k}`);
      expect(() => { (d as { label: string }).label = 'x'; }).toThrow();
    }
  });

  it('endpoint names and route names are unique within each declaration', () => {
    for (const [id, d] of DECLS) {
      const eps = endpointsOf(d).map((e) => e.name);
      expect(new Set(eps).size, id).toBe(eps.length);
      const names = routesOf(d).map((r) => r.name);
      expect(new Set(names).size, id).toBe(names.length);
      for (const n of names) expect(n, id).toMatch(/^[a-z][a-z0-9-]{1,40}$/);
    }
  });

  it('the iCloud DAV presets differ from their base only in hosts, settings, labels and, since S5a, their narrower paths', () => {
    for (const [preset, base] of [['icloud-calendar', 'caldav'], ['icloud-contacts', 'carddav']] as const) {
      const p = decl(preset).egress.http![0]!;
      const b = decl(base).egress.http![0]!;
      expect(Object.isFrozen(p.routes)).toBe(true);
      // The generic base also asks /.well-known (S5a); every other route is the same but for its path.
      const strip = (e: HttpEndpoint): Record<string, unknown> => {
        const { host: _h, alsoHosts: _a, extraHostsSetting: _x, routes, ...rest } = e;
        return { ...rest, routes: routes.filter((r) => r.name !== 'well-known').map(({ path: _p, ...r }) => r) };
      };
      expect(strip(p)).toEqual(strip(b));
      expect(p.routes.map((r) => r.name)).not.toContain('well-known');
      expect(decl(preset).limits).toEqual(decl(base).limits);
      expect(decl(preset).auth).toEqual(decl(base).auth);
      expect(decl(preset).baseCapabilities).toEqual(decl(base).baseCapabilities);
    }
    // The IMAP preset has no routes; everything but the hosts, settings, id and label equals its base.
    const { id: _i, label: _l, settings: _s, egress: _e, ...im } = decl('imap');
    const { id: _i2, label: _l2, settings: _s2, egress: _e2, ...ic } = decl('icloud-mail');
    expect(ic).toEqual(im);
  });
});

describe('agreement with the provisional connector table (src/config/connectors.ts)', () => {
  it('every table entry has a declaration and the reverse, apart from the pinned not-yet-declared connectors', () => {
    const table = Object.keys(CONNECTOR_SPECS);
    expect(table.filter((k) => !(k in CONNECTOR_DECLS)).sort()).toEqual(NOT_YET_DECLARED);
    for (const id of Object.keys(CONNECTOR_DECLS)) expect(table, id).toContain(id);
  });

  it('categories, auth kinds and OAuth providers agree', () => {
    for (const [id, d] of DECLS) {
      const s = SPECS[id]!;
      expect(d.category, id).toBe(s.category);
      expect(d.auth.kind, id).toBe(s.auth);
      expect(d.auth.kind === 'oauth2' ? d.auth.provider : undefined, id).toBe(s.provider === undefined ? undefined : { microsoft: 'microsoft', google: 'google' }[s.provider]);
    }
  });

  it('OAuth scopes equal what the sign-in flow requests and what the vault requires, per class (S2: the read set, and the write and send scopes)', () => {
    // S2 (Run 2): the scopes are per class (plan 3.6). `read` is what a read-only sign-in requests, less the OIDC scopes `openid`
    // and `profile` (identity, not mail); `write` and `send` are the scopes any one of which the vault accepts for that class.
    for (const [id, p] of [['graph-mail', 'microsoft'], ['gmail-mail', 'google']] as const) {
      const a = decl(id).auth;
      expect(a.kind).toBe('oauth2');
      if (a.kind !== 'oauth2') continue;
      const readSignIn = requestedScopes(p, { read: true, write: false, send: false }, false).filter((s) => s !== 'openid' && s !== 'profile');
      expect([...a.scopes.read].sort(), id).toEqual([...readSignIn].sort());
      expect([...a.scopes.write].sort(), id).toEqual([...requiredScopes(p, 'write')].sort());
      expect([...(a.scopes.send ?? [])].sort(), id).toEqual([...requiredScopes(p, 'send')].sort());
    }
  });

  it('operations agree: what a declaration provides is what the table allows, minus the pinned P9 differences', () => {
    for (const [id, d] of DECLS) {
      const provided = {
        read: true,
        write: routesOf(d).some((r) => r.class === 'write') || d.egress.imap !== undefined,
        send: d.send !== undefined,
      };
      const missing = (['write', 'send'] as const).filter((op) => SPECS[id]!.ops[op] && !provided[op]);
      expect(missing, id).toEqual(OPS_NOT_YET_DECLARED[id] ?? []);
      for (const op of ['read', 'write', 'send'] as const) if (provided[op]) expect(SPECS[id]!.ops[op], `${id} ${op}`).toBe(true);
    }
  });

  it('settings schemas are equivalent: same JSON Schema, and the same verdict on a probe set', () => {
    const probes: readonly unknown[] = [
      {}, { maxConnections: 1 }, { maxConnections: 3 }, { maxConnections: 4 }, { maxConnections: 0 }, { maxConnections: 2.5 },
      { mailboxOverrides: { sent: 'Sent Messages' } }, { mailboxOverrides: { sent: '' } }, { mailboxOverrides: { sent: 'a\u0007b' } },
      { mailboxOverrides: { sent: 'a\u0085b' } }, { mailboxOverrides: { outbox: 'x' } }, { mailboxOverrides: { trash: 'x'.repeat(200) } },
      { mailboxOverrides: { trash: 'x'.repeat(201) } }, { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com' },
      { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com', smtpPort: 465 }, { imapHost: 'a', smtpHost: 'b', smtpPort: 25 },
      { imapHost: 'a' }, { root: 'https://dav.example/' }, { root: 'https://dav.example/', extraHosts: ['a.example'] },
      { root: 'x'.repeat(2049) }, { root: 'r', extraHosts: Array.from({ length: 9 }, () => 'h') }, { writableShared: ['k1.abc'] },
      { writableShared: Array.from({ length: 51 }, () => 'k') }, { root: 'r', writableShared: ['x'.repeat(1501)] }, { unknown: 1 }, null, [], 'x',
    ];
    for (const [id, d] of DECLS) {
      const config = SPECS[id]!.settings;
      const mine = d.settings as unknown as z.ZodType;
      expect(z.toJSONSchema(mine), id).toEqual(z.toJSONSchema(config));
      for (const p of probes) expect(mine.safeParse(p).success, `${id} ${JSON.stringify(p)}`).toBe(config.safeParse(p).success);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Route rules

/** Named groups of a pattern source. */
const groupsOf = (src: string): string[] => [...src.matchAll(/\(\?<([A-Za-z][A-Za-z0-9]*)>/g)].map((m) => m[1]!);

/** Problems with the pattern dialect the checker will compile: no look-around, back-references, wildcards, negated or
 *  shorthand classes, top-level alternation, or nested repetition. */
function dialectProblems(src: string): string[] {
  const out: string[] = [];
  if (/\(\?[=!]|\(\?<[=!]/.test(src)) out.push('look-around');
  if (/\\[1-9]|\\k</.test(src)) out.push('back-reference');
  if (/\[\^/.test(src)) out.push('negated class');
  if (/\\[dDsSwWbB]/.test(src)) out.push('shorthand class or boundary');
  if (!src.startsWith('/')) out.push('does not start with a literal /');
  // Walk: track classes, groups (does a group contain a quantifier?), top-level '|' and unescaped '.' outside classes.
  const stack: boolean[] = [];
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === '\\') { i++; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') { inClass = true; continue; }
    if (c === '.') out.push('wildcard .');
    if (c === '|' && stack.length === 0) out.push('top-level alternation');
    const quant = c === '*' || c === '+' || c === '?' || c === '{';
    if (quant && !(c === '?' && src[i - 1] === '(')) for (let k = 0; k < stack.length; k++) stack[k] = true;
    if (c === '(') stack.push(false);
    if (c === ')') {
      const had = stack.pop() ?? false;
      const n = src[i + 1];
      if (had && (n === '*' || n === '+' || n === '?' || n === '{')) out.push('nested repetition');
    }
  }
  return out;
}

describe('route specs (C§3 manifest rules; plan §5(e))', () => {
  it('every path compiles anchored, stays in the simple dialect, and names every item/owner group it declares', () => {
    // S5a: the two generic DAV connectors take any server's layout, so their paths repeat a whole `segment/`. The segment
    // class holds no '/', so each repetition ends at a delimiter and cannot be split two ways (and the real matcher runs in
    // linear time). Only these exact fragments, and only in these two declarations, are taken out before the dialect check.
    const SEG = '[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}';
    const WIDE = [`(?:${SEG}/){0,7}`, `(?:${SEG}/){0,8}`, `(?:${SEG}/?)?`];
    expect(new RegExp(`^(?:${SEG})$`).test('a/b')).toBe(false);
    const dialectSource = (id: string, path: string): string =>
      (id === 'caldav' || id === 'carddav' ? WIDE.reduce((p, f) => p.split(f).join(''), path) : path);
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) {
        const at = `${id} ${r.name}`;
        expect(() => anchored(r), at).not.toThrow();
        expect(dialectProblems(dialectSource(id, r.path)), at).toEqual([]);
        const groups = groupsOf(r.path);
        expect(new Set(groups).size, at).toBe(groups.length);
        if (r.item !== undefined) expect(groups, at).toContain(r.item);
        if (r.owner !== undefined) expect(groups, at).toContain(r.owner);
        // The anchored compile refuses a path with a trailing extra segment.
        expect(anchored(r).test(`${r.path.replace(/\\(.)/g, '$1')}/extra`), at).toBe(false);
      }
    }
    // The dialect check has teeth.
    for (const bad of ['/a/(?=x)', '/a/\\1', '/a/[^/]+', '/a/\\w+', '/a|/b', '/a/.*', '/(?:[a-z]+)+', '(?:/a)', '/a/(?<x>[a-z]{1,9}/)*', '/a/(?<!x)b']) {
      expect(dialectProblems(bad), bad).not.toEqual([]);
    }
    expect(dialectProblems('/v1\\.0/me/mailFolders/(?<f>inbox|drafts)')).toEqual([]);
  });

  it('snapshot, requiresSnapshot and overwrites are consistent, and every overwriting write requires a snapshot', () => {
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) {
        const at = `${id} ${r.name}`;
        if (r.overwrites === true) expect(r.requiresSnapshot, at).toBe(true);
        if (r.requiresSnapshot === true) {
          expect(r.item, at).toBeDefined();
          expect(r.owner, at).toBeDefined();
          expect(r.class, at).toBe('write');
        }
        if (r.snapshot !== undefined) {
          expect([r.method, r.class], at).toEqual(['GET', 'read']);
          expect(r.item, at).toBeDefined();
          if (r.snapshot.owner === 'path') expect(r.owner, at).toBeDefined();
        }
        // S2 (plan 3.9 compile rule): a write on a BEARER endpoint is a POST or PATCH with a fixed body kind and a
        // mandatory inspector, no caller header, and never snapshot-bound (nothing it does replaces or deletes an item).
        const bearer = endpointsOf(d).some((e) => e.auth === 'bearer' && e.routes.includes(r));
        if (r.class === 'write' && bearer) {
          expect(['POST', 'PATCH'], at).toContain(r.method);
          expect(r.inspect, at).toBeDefined();
          expect(r.bodyType, at).toBeDefined();
          expect(r.headers ?? [], at).toEqual([]);
          expect([r.requiresSnapshot ?? false, r.overwrites ?? false], at).toEqual([false, false]);
          continue;
        }
        // A DAV write that replaces or deletes an existing item (PUT If-Match, DELETE) is snapshot-bound and overwriting;
        // creation (PUT If-None-Match) is not.
        if (r.class === 'write') {
          const overwriting = r.method === 'DELETE' || (r.headers ?? []).includes('if-match');
          expect(r.requiresSnapshot === true && r.overwrites === true, at).toBe(overwriting);
          if (!overwriting) expect(r.headers, at).toContain('if-none-match');
        }
      }
      // Every DAV connector that writes has exactly one snapshot route per item kind, and the bound routes share its path.
      const snaps = routesOf(d).filter((r) => r.snapshot !== undefined);
      for (const r of routesOf(d).filter((x) => x.requiresSnapshot === true)) {
        expect(snaps.some((s) => s.path === r.path), `${id} ${r.name}`).toBe(true);
      }
    }
  });

  it('inspector and snapshot-parser ids exist in the category (C§5); mail routes carry none in P4c', () => {
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) {
        if (r.inspect !== undefined) expect(CATEGORY_INSPECTORS[d.category], `${id} ${r.name}`).toContain(r.inspect);
        if (r.snapshot?.parse !== undefined) expect(CATEGORY_INSPECTORS[d.category], `${id} ${r.name}`).toContain(r.snapshot.parse);
      }
    }
    expect(route('caldav', 'event-create').inspect).toBe('ics-participants');
    expect(route('caldav', 'event-put').inspect).toBe('ics-participants');
    expect(route('caldav', 'event-get').snapshot).toEqual({ owner: 'path', etag: 'header', parse: 'ics-participants' });
    expect(route('carddav', 'card-put').inspect).toBe('vcard-contact');
    expect(route('carddav', 'card-get').snapshot).toEqual({ owner: 'path', etag: 'header', parse: 'vcard-contact' });
  });

  it('header names are lowercase, never authorization/cookie/host, and only the DAV request headers today\'s egress admits', () => {
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) {
        for (const h of r.headers ?? []) {
          expect(h, `${id} ${r.name}`).toBe(h.toLowerCase());
          expect(['authorization', 'cookie', 'host'], `${id} ${r.name}`).not.toContain(h);
          // DAV_REQUEST_HEADERS in src/core/egress.ts; `prefer` is admitted there but no code sends it, so no route lists it.
          expect(['depth', 'content-type', 'if-match', 'if-none-match'], `${id} ${r.name}`).toContain(h);
        }
        if (d.auth.kind === 'oauth2') expect(r.headers ?? [], `${id} ${r.name}`).toEqual([]);
        if (r.query !== undefined) for (const k of r.query.allowed) expect(['sendUpdates', 'sendNotifications'], `${id} ${r.name}`).not.toContain(k);
        expect(r.query?.forced, `${id} ${r.name}`).toBeUndefined();
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Limits

describe('limits equal today\'s enforced constants', () => {
  it('every route\'s response limit is one of today\'s caps, set explicitly, and within the manifest\'s default', () => {
    for (const [id, d] of DECLS) {
      expect(d.limits.maxResponseBytes, id).toBeLessThanOrEqual(8 * 1024 * 1024);
      for (const r of routesOf(d)) {
        expect(RESPONSE_CAPS, `${id} ${r.name}`).toContain(r.maxResponseBytes);
        expect(r.maxResponseBytes!, `${id} ${r.name}`).toBeLessThanOrEqual(d.limits.maxResponseBytes);
      }
      const max = Math.max(0, ...routesOf(d).map((r) => r.maxResponseBytes!));
      if (routesOf(d).length > 0) expect(d.limits.maxResponseBytes, id).toBe(max);
    }
  });

  it('each route\'s cap is the exact value today\'s code passes for that request', () => {
    for (const id of ['caldav', 'icloud-calendar', 'carddav', 'icloud-contacts']) {
      for (const r of routesOf(decl(id))) expect(r.maxResponseBytes, `${id} ${r.name}`).toBe(LIMITS.davMaxResponseBytes);   // dav/client.ts
    }
    for (const r of routesOf(decl('graph-mail'))) {
      // graph.ts rawMessage; S2: the three write routes answer with the message's JSON, which for a draft carries its body (the 4 MiB ceiling).
      expect(r.maxResponseBytes, r.name).toBe(['message-raw', 'draft-create', 'message-move', 'message-flags'].includes(r.name) ? LIMITS.fullParseMaxBytes : LIMITS.linkedJsonMaxBytes);
    }
    for (const r of routesOf(decl('gmail-mail'))) {
      expect(r.maxResponseBytes, r.name).toBe(r.name === 'message-raw' ? LIMITS.linkedRawMaxBytes : LIMITS.linkedJsonMaxBytes);   // gmail.ts rawMessage, get
    }
  });

  it('request timeouts and the IMAP limits equal today\'s', () => {
    for (const id of ['caldav', 'icloud-calendar', 'carddav', 'icloud-contacts']) expect(decl(id).limits.requestMs, id).toBe(LIMITS.davRequestMs);
    for (const id of ['graph-mail', 'gmail-mail']) expect(decl(id).limits.requestMs, id).toBe(LIMITS.linkedRequestMs);
    for (const id of ['imap', 'icloud-mail']) {
      const l = decl(id).limits;
      expect(l.requestMs, id).toBe(LIMITS.imapCommandMs);
      expect(l.loginsPerMinute, id).toBe(LIMITS.imapLoginsPerMinute);
      expect(l.maxResponseBytes, id).toBe(LIMITS.imapMaxResponseBytes);
      expect(l.imapLeases, id).toBe(3);   // today's IMAP_MAX_CONNECTIONS accepts 1..3
      expect(decl(id).send, id).toBe('smtp');
      expect(decl(id).sentCopy, id).toBe('client');
    }
    for (const [id, d] of DECLS) {
      expect(d.limits.requestMs, id).toBeLessThanOrEqual(30_000);
      if (d.egress.imap === undefined) expect(d.limits.imapLeases, id).toBeUndefined();
    }
  });

  it('the request bodies today\'s code sends fit each route\'s maxBodyBytes; GET and DELETE carry none', () => {
    const bytes = (s: string): number => new TextEncoder().encode(s).byteLength;
    const fits = (id: string, name: string, body: string): void => {
      expect(bytes(body), `${id} ${name}`).toBeLessThanOrEqual(route(id, name).maxBodyBytes!);
    };
    for (const id of ['caldav', 'icloud-calendar']) {
      fits(id, 'principal', DISCOVERY_BODIES.principal);
      fits(id, 'home-set', DISCOVERY_BODIES.calendarHome);
      fits(id, 'home-list', CALENDAR_PROPFIND_BODY);
      fits(id, 'calendar-probe', CALENDAR_PROPFIND_BODY);
      fits(id, 'events-query', calendarQueryBody(-62_135_596_800_000, 253_402_300_799_000));
    }
    for (const id of ['carddav', 'icloud-contacts']) {
      fits(id, 'principal', DISCOVERY_BODIES.principal);
      fits(id, 'home-set', DISCOVERY_BODIES.addressbookHome);
      fits(id, 'home-list', DISCOVERY_BODIES.homeListing);
      fits(id, 'book-list', LISTING_BODY);
      // The largest multiget: a full batch of hrefs of the maximum length isValidPath admits (2048 characters).
      const prefix = '/123456789/carddavhome/card/';
      const longest = `${prefix}${'A'.repeat(2048 - prefix.length - 4)}.vcf`;
      expect(longest.length).toBe(2048);
      fits(id, 'multiget', multigetBody(Array.from({ length: LIMITS.cardMultigetBatch }, () => longest)));
    }
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) {
        expect(r.maxBodyBytes, `${id} ${r.name}`).toBeDefined();
        if (r.method === 'GET' || r.method === 'DELETE') expect(r.maxBodyBytes, `${id} ${r.name}`).toBe(0);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Representative requests and near misses

interface Case {
  /** Connectors whose route list is checked. */
  readonly ids: readonly string[];
  readonly route: string;
  /** Path-and-query strings of the shape today's code builds (recording / fixtures / tests). */
  readonly ok: readonly string[];
  /** At least three: an extra segment, a traversal segment, a different collection (and more where useful). */
  readonly miss: readonly string[];
  /** Expected captures of the first `ok` string. */
  readonly captures?: Readonly<Record<string, string>>;
}

const CAL = ['icloud-calendar'];
const CARD = ['icloud-contacts'];
const UUID = '0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D';
const SIZE_EXPAND = "$expand=singleValueExtendedProperties(%24filter%3Did%20eq%20%27Integer%200x0E08%27)";
const LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const GMAIL_META = 'format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=Message-ID&metadataHeaders=Content-Type';

const CASES: readonly Case[] = [
  // CalDAV (src/protocols/dav/discovery.ts, src/protocols/dav/caldav.ts; shapes from the equivalence recording and DESIGN §9.4)
  { ids: CAL, route: 'principal', ok: ['/'], miss: ['/x/', '/../', '/123/calendars/', '//'] },
  { ids: CAL, route: 'home-set', ok: ['/123/principal/', '/123456789/principal/'], miss: ['/123/principal/x/', '/123/../principal/', '/123/calendars/', '/abc/principal/', '/123/principal'] },
  { ids: CAL, route: 'home-list', ok: ['/123/calendars/', '/123456789/calendars/'], miss: ['/123/calendars/home/x/', '/123/calendars/../', '/123/carddavhome/', '/123/calendars'] },
  ...['calendar-probe', 'events-query'].map((name): Case => ({
    ids: CAL, route: name, ok: ['/123/calendars/home/', '/123/calendars/family/', '/123/calendars/holidays/', `/123/calendars/${UUID}/`],
    miss: ['/123/calendars/home/sub/', '/123/calendars/../', '/123/calendars/./', '/123/carddavhome/home/', '/123/calendars/home', '/123/calendars//', '/123/calendars/'],
    captures: { owner: 'home' },
  })),
  ...['event-get', 'event-etag', 'event-create', 'event-put', 'event-delete'].map((name): Case => ({
    ids: CAL, route: name,
    ok: ['/123/calendars/home/PLAIN-1.ics', `/123/calendars/home/${UUID}.ics`, '/123/calendars/home/INVITE-1.ics', '/123/calendars/work/abc%40example.com.ics', '/123/calendars/x/y%2Bz.ics', '/123/calendars/home/X.ICS'],
    miss: ['/123/calendars/home/sub/x.ics', '/123/calendars/../x.ics', '/123/calendars/home/../x.ics', '/123/carddavhome/card/x.ics', '/123/calendars/home/x.vcf',
      '/123/calendars/x.ics', '/123/calendars/home/.ics', '/123/calendars/home/x.ics/'],
    captures: { owner: 'home', item: 'PLAIN-1.ics' },
  })),
  // CardDAV (discovery.ts, protocols/dav/carddav.ts, connectors/carddav, categories/contacts/index.ts)
  { ids: CARD, route: 'principal', ok: ['/'], miss: ['/x/', '/../', '/123/carddavhome/'] },
  { ids: CARD, route: 'home-set', ok: ['/123/principal/', '/123456789/principal/'], miss: ['/123/principal/card/', '/123/../principal/', '/123/carddavhome/'] },
  { ids: CARD, route: 'home-list', ok: ['/123/carddavhome/', '/123456789/carddavhome/'], miss: ['/123/carddavhome/card/x/', '/123/carddavhome/../', '/123/calendars/', '/123/carddavhome'] },
  ...['book-list', 'multiget'].map((name): Case => ({
    ids: CARD, route: name, ok: ['/123/carddavhome/card/', '/123456789/carddavhome/card/', '/123456789/carddavhome/second/'],
    miss: ['/123/carddavhome/card/sub/', '/123/carddavhome/../', '/123/carddavhome/../../999/card/', '/123/calendars/card/', '/123/carddavhome/card', '/123/carddavhome/'],
    captures: { owner: 'card' },
  })),
  ...['card-get', 'card-etag', 'card-create', 'card-put', 'card-delete'].map((name): Case => ({
    ids: CARD, route: name,
    ok: ['/123/carddavhome/card/bridge.vcf', `/123/carddavhome/card/${UUID}.vcf`, '/123/carddavhome/card/apple.vcf', '/123/carddavhome/card/Abs%40olute.vcf', '/123/carddavhome/card/A1B2.vcf'],
    miss: ['/123/carddavhome/card/sub/nested.vcf', '/123/carddavhome/card/../../999/card/evil.vcf', '/123/carddavhome/../card/x.vcf', '/123/calendars/card/x.vcf',
      '/123/carddavhome/card/readme.txt', '/123/carddavhome/x.vcf', '/123/carddavhome/other/out.vcf/x'],
    captures: { owner: 'card', item: 'bridge.vcf' },
  })),
  // S5a: the generic DAV connectors, any server's layout (and iCloud's shapes are among them). A path is held to at most
  // 8 segments before an item's collection, to clean segments, and to the item's extension.
  ...(['caldav', 'carddav'] as const).flatMap((id): Case[] => {
    const cal = id === 'caldav';
    const ext = cal ? 'ics' : 'vcf';
    const other = cal ? 'vcf' : 'ics';
    const deep = '/a/b/c/d/e/f/g/h/i/';
    const root = ['/', '/remote.php/dav/', '/owner/', '/123/principal/', '/remote.php/dav/principals/users/owner/'];
    const rootMiss = [deep, '/../', '/a/./', '//', '/a//b/', '/.hidden/', '/.well-known/caldav'];
    const collections = ['/owner/work/', '/remote.php/dav/calendars/owner/work/', `/123/calendars/${UUID}/`];
    const collectionMiss = [deep, '/', '/owner/work', '/owner/../', '/owner/./', '/owner//', '/.hidden/'];
    const items = [`/owner/work/PLAIN-1.${ext}`, `/remote.php/dav/x/owner/work/abc%40example.com.${ext}`, `/c/X.${ext.toUpperCase()}`];
    const itemMiss = [`${deep}x.${ext}`, `/x.${ext}`, '/owner/work/.' + ext, `/owner/work/x.${other}`, `/owner/work/x.${ext}/`, `/owner/../x.${ext}`, `/owner/./x.${ext}`, `/owner//x.${ext}`];
    return [
      { ids: [id], route: 'principal', ok: root, miss: rootMiss },
      { ids: [id], route: 'home-set', ok: root, miss: rootMiss },
      { ids: [id], route: 'well-known', ok: [`/.well-known/${id}`], miss: [`/.well-known/${cal ? 'carddav' : 'caldav'}`, `/.well-known/${id}/`, `/.well-known/../${id}`, `/a/.well-known/${id}`] },
      { ids: [id], route: 'home-list', ok: ['/', '/123/calendars/', '/remote.php/dav/calendars/owner/'], miss: [deep, '/123/calendars', '/123/../', '/./', '//'] },
      ...(cal ? ['calendar-probe', 'events-query'] : ['book-list', 'multiget']).map((name): Case => ({
        ids: [id], route: name, ok: collections, miss: collectionMiss, captures: { owner: 'work' },
      })),
      ...(cal ? ['event-get', 'event-etag', 'event-create', 'event-put', 'event-delete'] : ['card-get', 'card-etag', 'card-create', 'card-put', 'card-delete']).map((name): Case => ({
        ids: [id], route: name, ok: items, miss: itemMiss, captures: { owner: 'work', item: `PLAIN-1.${ext}` },
      })),
    ];
  }),
  // Microsoft Graph (src/linked/graph.ts; the equivalence recording)
  {
    ids: ['graph-mail'], route: 'folders',
    ok: ['/v1.0/me/mailFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100',
      '/v1.0/me/mailFolders?%24select=id%2CdisplayName%2CtotalItemCount%2CunreadItemCount%2CchildFolderCount&%24top=100&%24skip=100'],
    miss: ['/v1.0/me/mailFolders/x/y', '/v1.0/me/../mailFolders', '/v1.0/users/abc/mailFolders', '/v1.0/me/mailFolders/', '/v1.0/me/contactFolders'],
  },
  {
    ids: ['graph-mail'], route: 'folder-children',
    ok: ['/v1.0/me/mailFolders/AQMkInboxFolderId/childFolders?$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount&$top=100',
      '/v1.0/me/mailFolders/AAMkAGI2%3D/childFolders?%24select=id&%24top=100&%24skiptoken=abc'],
    miss: ['/v1.0/me/mailFolders/AQMk/childFolders/x', '/v1.0/me/mailFolders/../childFolders', '/v1.0/me/contactFolders/AQMk/childFolders', '/v1.0/me/mailFolders/a/b/childFolders'],
    captures: { folder: 'AQMkInboxFolderId' },
  },
  {
    ids: ['graph-mail'], route: 'well-known',
    // S2 fix pass (C-3): outbox is now a well-known read (a write's fresh listing protects it by id), so it moved from the
    // near misses to the accepted names; recoverableitemsdeletions (a hidden well-known folder) is the near miss instead.
    ok: ['inbox', 'sentitems', 'drafts', 'deleteditems', 'junkemail', 'archive', 'outbox'].map((w) => `/v1.0/me/mailFolders/${w}?$select=id,displayName`),
    miss: ['/v1.0/me/mailFolders/inbox/x', '/v1.0/me/mailFolders/..', '/v1.0/me/calendars/inbox', '/v1.0/me/mailFolders/recoverableitemsdeletions', '/v1.0/me/mailFolders/inboxx'],
    captures: { folder: 'inbox' },
  },
  {
    ids: ['graph-mail'], route: 'folder-get',
    ok: ['/v1.0/me/mailFolders/AQMkInboxFolderId?$select=displayName', '/v1.0/me/mailFolders/AAMkAGI2THVSAAA%3D?$select=displayName'],
    miss: ['/v1.0/me/mailFolders/AQMk/messages', '/v1.0/me/mailFolders/..', '/v1.0/me/contactFolders/AQMk', '/v1.0/me/mailFolders/AQMk/x'],
    captures: { folder: 'AQMkInboxFolderId' },
  },
  {
    ids: ['graph-mail'], route: 'messages-list',
    ok: [
      `/v1.0/me/mailFolders/inbox/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=20&$filter=receivedDateTime%20ge%201900-01-01T00%3A00%3A00Z&$orderby=receivedDateTime%20desc`,
      `/v1.0/me/mailFolders/AAMkAGI2%3D/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=20&$search=%22from%3Aalice%20received%3E%3D2026-01-01%22&$skiptoken=X1Y2`,
      `/v1.0/me/mailFolders/sentitems/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=5&$filter=receivedDateTime%20ge%201900-01-01T00%3A00%3A00Z&$orderby=receivedDateTime%20desc&$skip=20`,
    ],
    miss: ['/v1.0/me/mailFolders/inbox/messages/x', '/v1.0/me/mailFolders/../messages', '/v1.0/me/calendars/inbox/messages', '/v1.0/me/mailFolders/inbox/messages/delta'],
    captures: { folder: 'inbox' },
  },
  {
    ids: ['graph-mail'], route: 'message-meta',
    ok: [`/v1.0/me/messages/AAMkAGI2THVSAAA%3D?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`,
      '/v1.0/me/messages/AAMkAGI2THVSAAA%3D?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body'],
    miss: ['/v1.0/me/messages/AAMk/x', '/v1.0/me/messages/..', '/v1.0/me/events/AAMk', '/v1.0/me/messages/AAMk/send', '/v1.0/me/messages/AAMk/move'],
    captures: { message: 'AAMkAGI2THVSAAA%3D' },
  },
  {
    ids: ['graph-mail'], route: 'message-raw',
    ok: ['/v1.0/me/messages/AAMkAGI2THVSAAA%3D/$value'],
    miss: ['/v1.0/me/messages/AAMk/$value/x', '/v1.0/me/messages/../$value', '/v1.0/me/events/AAMk/$value', '/v1.0/me/messages/AAMk/value'],
  },
  {
    ids: ['graph-mail'], route: 'attachments',
    ok: ['/v1.0/me/messages/AAMkAGI2THVSAAA%3D/attachments?$select=name,contentType,size,isInline&$top=100'],
    miss: ['/v1.0/me/messages/AAMk/attachments/abc', '/v1.0/me/messages/../attachments', '/v1.0/me/events/AAMk/attachments'],
  },
  // S2 Graph writes (src/connectors/graph-mail/index.ts; plan 3.9)
  {
    ids: ['graph-mail'], route: 'draft-create', ok: ['/v1.0/me/messages'],
    miss: ['/v1.0/me/messages/x', '/v1.0/me/../messages', '/v1.0/me/sendMail', '/v1.0/users/victim/messages', '/v1.0/me/messages/'],
  },
  {
    ids: ['graph-mail'], route: 'message-move', ok: ['/v1.0/me/messages/AAMkAGI2THVSAAA%3D/move'],
    miss: ['/v1.0/me/messages/AAMk/move/x', '/v1.0/me/messages/x/../move', '/v1.0/me/messages/AAMk/copy', '/v1.0/me/events/AAMk/move', '/v1.0/me/messages/AAMk/send'],
    captures: { message: 'AAMkAGI2THVSAAA%3D' },
  },
  {
    ids: ['graph-mail'], route: 'message-flags', ok: ['/v1.0/me/messages/AAMkAGI2THVSAAA%3D'],
    miss: ['/v1.0/me/messages/AAMk/x', '/v1.0/me/../messages/AAMk', '/v1.0/me/events/AAMk', '/v1.0/me/messages/AAMk/move'],
    captures: { message: 'AAMkAGI2THVSAAA%3D' },
  },
  // Gmail (src/linked/gmail.ts; the equivalence recording)
  { ids: ['gmail-mail'], route: 'labels', ok: ['/gmail/v1/users/me/labels'], miss: ['/gmail/v1/users/me/labels/x/y', '/gmail/v1/users/me/../labels', '/gmail/v1/users/other/labels', '/gmail/v1/users/me/settings/filters'] },
  {
    ids: ['gmail-mail'], route: 'label', ok: ['/gmail/v1/users/me/labels/INBOX', '/gmail/v1/users/me/labels/Label_7', '/gmail/v1/users/me/labels/SPAM'],
    miss: ['/gmail/v1/users/me/labels/INBOX/x', '/gmail/v1/users/me/labels/..', '/gmail/v1/users/me/threads/INBOX', '/gmail/v1/users/me/labels/a%2Fb'],
    captures: { label: 'INBOX' },
  },
  {
    ids: ['gmail-mail'], route: 'messages-list',
    ok: ['/gmail/v1/users/me/messages?maxResults=20&labelIds=INBOX', '/gmail/v1/users/me/messages?maxResults=20&q=from%3A%22alice%22%20is%3Aunread&pageToken=0123abc'],
    miss: ['/gmail/v1/users/me/messages/send', '/gmail/v1/users/me/../messages', '/gmail/v1/users/me/drafts', '/gmail/v1/users/me/messages/batchDelete'],
  },
  // S2 Gmail writes and the thread read (src/connectors/gmail-mail/index.ts; plan 3.9)
  {
    ids: ['gmail-mail'], route: 'message-modify', ok: ['/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify'],
    miss: ['/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify/x', '/gmail/v1/users/me/messages/../modify', '/gmail/v1/users/me/threads/18c2f0a1b2c3d4e5/modify',
      '/gmail/v1/users/me/messages/batchModify', '/gmail/v1/users/me/messages/18C2F0A1B2C3D4E5/modify'],
    captures: { message: '18c2f0a1b2c3d4e5' },
  },
  {
    ids: ['gmail-mail'], route: 'message-trash', ok: ['/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash'],
    miss: ['/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/untrash', '/gmail/v1/users/me/messages/../trash', '/gmail/v1/users/me/threads/18c2f0a1b2c3d4e5/trash',
      '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash/x'],
    captures: { message: '18c2f0a1b2c3d4e5' },
  },
  {
    ids: ['gmail-mail'], route: 'draft-create', ok: ['/gmail/v1/users/me/drafts'],
    miss: ['/gmail/v1/users/me/drafts/r123', '/gmail/v1/users/me/../drafts', '/gmail/v1/users/me/drafts/send', '/upload/gmail/v1/users/me/drafts', '/gmail/v1/users/victim/drafts'],
  },
  ...[['message', [`?${GMAIL_META}`, '?format=minimal']], ['message-raw', ['?format=raw', '?format=full']], ['message-thread', ['?format=minimal']]].map(([name, qs]): Case => ({
    ids: ['gmail-mail'], route: name as string, ok: (qs as string[]).map((q) => `/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5${q}`),
    miss: ['/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/trash', '/gmail/v1/users/me/messages/..', '/gmail/v1/users/me/threads/18c2f0a1b2c3d4e5',
      '/gmail/v1/users/me/messages/18C2F0A1B2C3D4E5', '/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/attachments/x'],
    captures: { message: '18c2f0a1b2c3d4e5' },
  })),
];

/** Split a request path into its pathname and its query keys (decoded, as the checker parses them). */
function splitRequest(p: string): { pathname: string; keys: string[] } {
  const q = p.indexOf('?');
  if (q < 0) return { pathname: p, keys: [] };
  return { pathname: p.slice(0, q), keys: [...new URLSearchParams(p.slice(q + 1)).keys()] };
}

/** Whether `p` would pass the plain-RegExp stand-in for the checker on route `r`: anchored path, query keys allowed. */
function plainMatch(r: RouteSpec, p: string): boolean {
  const { pathname, keys } = splitRequest(p);
  return anchored(r).test(pathname) && keys.every((k) => (r.query?.allowed ?? []).includes(k));
}

describe('representative requests (plain anchored RegExp stand-in for the route checker)', () => {
  it('every route of every declaration has a case, and every case names a real route', () => {
    for (const [id, d] of DECLS) {
      for (const r of routesOf(d)) expect(CASES.some((c) => c.ids.includes(id) && c.route === r.name), `${id} ${r.name}`).toBe(true);
    }
    for (const c of CASES) for (const id of c.ids) route(id, c.route);
  });

  it('each representative request matches its route, with its query keys allowed and the expected captures', () => {
    for (const c of CASES) {
      expect(c.ok.length, c.route).toBeGreaterThan(0);
      for (const id of c.ids) {
        const r = route(id, c.route);
        for (const p of c.ok) expect(plainMatch(r, p), `${id} ${c.route} ${p}`).toBe(true);
        if (c.captures !== undefined) {
          const g = anchored(r).exec(splitRequest(c.ok[0]!).pathname)?.groups ?? {};
          for (const [k, v] of Object.entries(c.captures)) expect(g[k], `${id} ${c.route} ${k}`).toBe(v);
        }
      }
    }
  });

  it('at least three near misses per route (extra segment, traversal segment, different collection) do not match', async () => {
    // D4c-mail-3: the Graph id classes admit a leading '.' (Graph ids may begin with one; C§21.4), and the pattern dialect has no
    // lookaround, so the declared PATTERN alone now admits a '..' id on the six id routes. For exactly those rows the
    // truth is asserted in two parts: the plain stand-in matches, and the REAL compiled checker refuses the request with
    // the dot-segment rule (its target rule runs before the route's pattern). Every other near miss still fails the
    // stand-in.
    const { bindSettings, checkRequest, compileManifest } = await import('../../../src/gateway/routes');
    const compiled = compileManifest(CONNECTOR_DECLS['graph-mail'], 'pyramid.example.net');
    if (!compiled.ok) throw new Error('graph-mail does not compile');
    const bound = bindSettings(compiled.manifest, {});
    if (!bound.ok) throw new Error('graph-mail does not bind');
    const DOT_ID_ROWS = [
      'graph-mail folder-children /v1.0/me/mailFolders/../childFolders', 'graph-mail folder-get /v1.0/me/mailFolders/..',
      'graph-mail messages-list /v1.0/me/mailFolders/../messages', 'graph-mail message-meta /v1.0/me/messages/..',
      'graph-mail message-raw /v1.0/me/messages/../$value', 'graph-mail attachments /v1.0/me/messages/../attachments',
    ];
    const dotRows: string[] = [];
    for (const c of CASES) {
      expect(c.miss.length, c.route).toBeGreaterThanOrEqual(3);
      expect(c.miss.some((m) => m.includes('/..') || m.includes('/./')), `${c.route}: a traversal near miss`).toBe(true);
      for (const id of c.ids) {
        const r = route(id, c.route);
        for (const m of c.miss) {
          const row = `${id} ${c.route} ${m}`;
          if (!DOT_ID_ROWS.includes(row)) {
            expect(plainMatch(r, m), row).toBe(false);
            continue;
          }
          dotRows.push(row);
          expect(plainMatch(r, m), row).toBe(true);
          expect(checkRequest(bound.checker, 'graph', { route: c.route, method: 'GET', path: m }), row)
            .toEqual({ ok: false, reason: 'route_refused', rule: 'path_dot_segment', route: c.route });
        }
      }
    }
    expect(dotRows).toEqual(DOT_ID_ROWS);
  });

  it('S5a: on the wide routes of the generic DAV connectors the REAL checker still refuses a dot segment or an encoded dot or slash', async () => {
    const { bindSettings, checkRequest, compileManifest } = await import('../../../src/gateway/routes');
    for (const [id, route, ext] of [['caldav', 'event-get', 'ics'], ['carddav', 'card-get', 'vcf']] as const) {
      const compiled = compileManifest(CONNECTOR_DECLS[id], 'pyramid.example.net');
      if (!compiled.ok) throw new Error(`${id} does not compile`);
      const bound = bindSettings(compiled.manifest, { root: 'https://dav.example.net/' });
      if (!bound.ok) throw new Error(`${id} does not bind`);
      const check = (path: string): unknown => checkRequest(bound.checker, id, { route, method: 'GET', path });
      expect(check(`/a/b/x.${ext}`), id).toMatchObject({ ok: true });
      for (const [path, rule] of [[`/a/../x.${ext}`, 'path_dot_segment'], [`/a/%2e%2e/x.${ext}`, 'path_encoded_dot'], [`/a/b%2Fc/x.${ext}`, 'path_encoded_separator'],
        [`/a/%252e/x.${ext}`, 'path_double_encoding'], [`/a//x.${ext}`, 'path_empty_segment']] as const) {
        expect(check(path), `${id} ${path}`).toMatchObject({ ok: false, reason: 'route_refused', rule });
      }
    }
  });

  it('query keys outside a route\'s list fail the stand-in (a smuggled key, or any key on a query-less route)', () => {
    expect(plainMatch(route('graph-mail', 'well-known'), '/v1.0/me/mailFolders/inbox?$select=id&$expand=x')).toBe(false);
    expect(plainMatch(route('gmail-mail', 'labels'), '/gmail/v1/users/me/labels?fields=x')).toBe(false);
    expect(plainMatch(route('gmail-mail', 'messages-list'), '/gmail/v1/users/me/messages?maxResults=20&sendNotifications=true')).toBe(false);
    expect(plainMatch(route('caldav', 'event-put'), '/123/calendars/home/x.ics?sendUpdates=all')).toBe(false);
    expect(plainMatch(route('graph-mail', 'message-raw'), '/v1.0/me/messages/AAMk/$value?$select=x')).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The equivalence recording's HTTP requests

// Every davFetch / linkedFetch API request of the recording, with the size of the body recorded right after it (the
// parser lives in ./recording.ts, shared with route-corpus.test.ts).
import { recordedRequests } from './recording';

describe('the equivalence recording replays against the declarations (plain-RegExp stand-in)', () => {
  const recorded = recordedRequests();

  it('the recording holds DAV and linked requests of every kind (the replay is not vacuous)', () => {
    expect(recorded.length).toBeGreaterThan(80);
    for (const id of ['icloud-calendar', 'icloud-contacts', 'graph-mail', 'gmail-mail']) expect(recorded.some((r) => r.decl === id), id).toBe(true);
    for (const m of ['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE']) expect(recorded.some((r) => r.method === m), m).toBe(true);
  });

  it('every recorded request has a route: same method, path and query keys, headers listed, response cap equal, body within the cap', () => {
    const covered = new Set<string>();
    for (const q of recorded) {
      const d = decl(q.decl);
      const e = d.egress.http![0]!;
      expect([e.host, ...(e.alsoHosts ?? [])].some((h) => (h.fixed !== undefined ? h.fixed === q.host
        : h.labels !== undefined && q.host.endsWith(`.${h.suffix}`) && new RegExp(`^(?:${h.labels})$`).test(q.host.slice(0, -(h.suffix.length + 1))))), `${q.decl} ${q.host}`).toBe(true);
      const hits = routesOf(d).filter((r) => r.method === q.method && plainMatch(r, q.path) && q.headers.every((h) => ((r.headers ?? []) as readonly string[]).includes(h))
        && r.maxResponseBytes === q.max && (q.body === null || q.body <= (r.maxBodyBytes ?? Infinity)));
      expect(hits.map((r) => r.name), `${q.decl} ${q.method} ${q.path} ${JSON.stringify(q.headers)} max=${q.max}`).not.toEqual([]);
      for (const r of hits) covered.add(`${q.decl} ${r.name}`);
    }
    // Routes the recording exercises; the rest are covered only by the representative cases above (the recording never
    // needs them): event-etag / card-etag (a PUT answered without an ETag), Graph's large-message attachment list,
    // Gmail's raw/full fetch of a large message is exercised (format=raw), child folders and folder-by-id are too.
    expect([...covered].sort()).toEqual(expect.arrayContaining([
      'gmail-mail label', 'gmail-mail labels', 'gmail-mail message', 'gmail-mail message-raw', 'gmail-mail messages-list',
      'graph-mail folder-children', 'graph-mail folder-get', 'graph-mail folders', 'graph-mail message-meta', 'graph-mail message-raw',
      'graph-mail messages-list', 'graph-mail well-known',
      'icloud-calendar calendar-probe', 'icloud-calendar event-create', 'icloud-calendar event-delete', 'icloud-calendar event-get', 'icloud-calendar event-put',
      'icloud-calendar events-query', 'icloud-calendar home-list', 'icloud-calendar home-set', 'icloud-calendar principal',
      'icloud-contacts book-list', 'icloud-contacts card-create', 'icloud-contacts card-delete', 'icloud-contacts card-get', 'icloud-contacts home-list',
      'icloud-contacts home-set', 'icloud-contacts multiget', 'icloud-contacts principal',
    ]));
  });
});

// =====================================================================================================================
// The category registry and the full connector map (C§2.4 `CATEGORIES`, `CONNECTORS`). These hold for every entry the
// map will ever have: it starts empty and the connector deploys add their entries.
import { mailModule } from '../../../src/categories/mail/module';
import { calendarModule } from '../../../src/categories/calendar/module';
import { contactsModule } from '../../../src/categories/contacts/module';
import type { MailConnector } from '../../../src/categories/mail/dto';
import { CATEGORIES, connectorManifest, CONNECTORS, type ConnectorTable } from '../../../src/gateway/registry';
import { defineConnector } from '../../../src/gateway/kit';
import { icloudMail as icloudMailDecl } from '../../../src/connectors/icloud-mail/manifest';
import { imap as imapDeclaration } from '../../../src/connectors/imap/manifest';

describe('CATEGORIES and CONNECTORS', () => {
  it('CATEGORIES holds the mail, calendar and contacts modules, the very module objects, and nothing else; it is frozen', () => {
    expect(Object.keys(CATEGORIES)).toEqual(['mail', 'calendar', 'contacts']); // D4c-calendar: the calendar category module joined; D4c-contacts: the contacts module
    expect(CATEGORIES.mail).toBe(mailModule);
    expect(CATEGORIES.calendar).toBe(calendarModule);
    expect(CATEGORIES.contacts).toBe(contactsModule);
    expect(Object.isFrozen(CATEGORIES)).toBe(true);
    expect(Object.isFrozen(CATEGORIES.mail)).toBe(true);
    expect(Object.isFrozen(CATEGORIES.calendar)).toBe(true);
    expect(Object.isFrozen(CATEGORIES.contacts)).toBe(true);
    expect(CATEGORIES.mail.id).toBe('mail');
    expect(CATEGORIES.calendar.id).toBe('calendar');
    expect(CATEGORIES.contacts.id).toBe('contacts');
  });

  it('CONNECTORS is frozen, keyed by connector id, and every entry is a frozen manifest over that id\'s very declaration', () => {
    expect(Object.isFrozen(CONNECTORS)).toBe(true);
    expect(Object.getOwnPropertySymbols(CONNECTORS)).toEqual([]);
    for (const [id, entry] of Object.entries(CONNECTORS as Record<string, unknown>)) {
      expect(Object.keys(CONNECTOR_DECLS), id).toContain(id);
      const m = entry as { decl: ConnectorManifestDecl; capabilities: unknown; create: unknown };
      expect(Object.isFrozen(m), id).toBe(true);
      expect(Object.keys(m).sort(), id).toEqual(['capabilities', 'create', 'decl']);
      expect(m.decl, id).toBe(decl(id));
      expect(m.decl.id, id).toBe(id);
      expect(typeof m.capabilities, id).toBe('function');
      expect(typeof m.create, id).toBe('function');
      // Its category has a module, and its base capabilities are in that category's vocabulary.
      const category = (CATEGORIES as Record<string, { capabilities: readonly string[] } | undefined>)[m.decl.category];
      expect(category, id).toBeDefined();
      for (const c of m.decl.baseCapabilities) expect(category!.capabilities, `${id} ${c}`).toContain(c);
    }
  });

  it('connectorManifest(id) answers own entries only: an unknown id, an id without code and every inherited key are undefined', () => {
    for (const [id, entry] of Object.entries(CONNECTORS as Record<string, unknown>)) expect(connectorManifest(id)).toBe(entry);
    for (const id of Object.keys(CONNECTOR_DECLS)) {
      if (!Object.prototype.hasOwnProperty.call(CONNECTORS, id)) expect(connectorManifest(id), id).toBeUndefined();
    }
    for (const id of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'nope', '', 'icloud-mail ']) {
      expect(connectorManifest(id), id).toBeUndefined();
    }
    expect(connectorManifest(42 as never)).toBeUndefined();
  });

  it('types: an entry is defineConnector over that id\'s own declaration implementing its category\'s interface (compile-time checks)', () => {
    const conn: MailConnector = {
      listContainers: async () => [], resolveContainer: async () => { throw new Error('unused'); },
      search: async () => ({ items: [], next: null }), fetchMessage: async () => { throw new Error('unused'); },
    };
    const good = defineConnector(icloudMailDecl, { capabilities: async () => [], create: () => conn });
    const table: ConnectorTable = { 'icloud-mail': good };
    expect(table['icloud-mail']!.decl).toBe(icloudMailDecl);
    const other = defineConnector(imapDeclaration, { capabilities: async () => [], create: () => conn });
    // @ts-expect-error an entry over another connector's declaration
    const wrongDecl: ConnectorTable = { 'icloud-mail': other };
    // @ts-expect-error a contacts connector has no category interface until its module exists (D4c-calendar: calendar now has one)
    const noModule: ConnectorTable = { carddav: { decl: CONNECTOR_DECLS.carddav, capabilities: async () => [], create: () => ({}) } };
    expect([wrongDecl, noModule]).toHaveLength(2);
  });
});
