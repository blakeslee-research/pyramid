// Every declaration in the registry, taken through the REAL route-spec compiler and binder (GATEWAY-P4c plan §4, §5(e),
// §7; SEC-76, SEC-77, SEC-98, SEC-108). The previous round wrote the manifests and the checker in parallel and each was
// tested alone; this file is where they meet:
//  - every declaration compiles with zero problems;
//  - the five connectors whose hosts are fixed (or a fixed pattern) bind with empty settings, and the generic `caldav`,
//    `carddav` and `imap` bind with representative VALID settings taken through the config model's own settings schemas
//    (src/config/connectors.ts), in the hostname form and, where the config model allows it, the URL form, and refuse a
//    set of invalid ones with a closed code that never echoes the value;
//  - once bound, the host check accepts exactly the declared host and refuses a sibling, a parent and a look-alike;
//  - the structural facts the manifests had only by convention: every overwriting route carries `conditional: 'match'`,
//    every create route that shares a path language with a replace route carries `conditional: 'create'`, and the iCloud
//    calendar and contacts declarations reuse the generic route lists unchanged.
// Synthetic hosts and values only.
import { describe, expect, it } from 'vitest';
import type { z } from 'zod';
import { CONNECTOR_SPECS, type ConnectorId } from '../../../src/config/connectors';
import { checkOwnerHost, checkOwnerUrl } from '../../../src/config/load';
import type { ConnectorManifestDecl, HttpEndpoint, RouteSpec } from '../../../src/gateway/contract';
import { compilePattern, patternsIntersect } from '../../../src/gateway/hosts';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, boundHosts, checkHost, compileManifest, type CompiledManifest } from '../../../src/gateway/routes';

const PUBLIC = 'pyramid.example.net';
const DECLS: readonly (readonly [string, ConnectorManifestDecl])[] = Object.entries(CONNECTOR_DECLS);
const decl = (id: string): ConnectorManifestDecl => DECLS.find(([k]) => k === id)![1];
const endpointsOf = (d: ConnectorManifestDecl): readonly HttpEndpoint[] => d.egress.http ?? [];
const SPECS = CONNECTOR_SPECS as unknown as Readonly<Record<ConnectorId, { settings: z.ZodType }>>;

function compiled(id: string): CompiledManifest {
  const r = compileManifest(decl(id), PUBLIC);
  if (!r.ok) throw new Error(`${id} did not compile: ${JSON.stringify(r.problems)}`);
  return r.manifest;
}
/** Settings as the config model would hand them on: parsed by the connector's own schema. */
function viaConfig(id: ConnectorId, raw: unknown): unknown {
  const r = SPECS[id].settings.safeParse(raw);
  if (!r.success) throw new Error(`${id} settings rejected by the config model`);
  return r.data;
}

// ---------------------------------------------------------------------------------------------------------------------

describe('every registry declaration compiles', () => {
  for (const [id, d] of DECLS) {
    it(`${id}: zero problems`, () => {
      const r = compileManifest(d, PUBLIC);
      expect(r.ok ? [] : r.problems).toEqual([]);
      expect(r.ok && r.manifest.id).toBe(id);
    });
  }
  it('the registry holds all eight declarations', () => {
    expect(DECLS.map(([id]) => id)).toEqual(['icloud-mail', 'imap', 'graph-mail', 'gmail-mail', 'icloud-calendar', 'caldav', 'icloud-contacts', 'carddav']);
  });
});

describe('the connectors with fixed hosts bind with empty settings', () => {
  for (const id of ['icloud-mail', 'graph-mail', 'gmail-mail', 'icloud-calendar', 'icloud-contacts'] as const) {
    it(`${id}`, () => {
      const r = bindSettings(compiled(id), viaConfig(id, {}));
      expect(r.ok).toBe(true);
    });
  }

  it('the iCloud calendar and contacts partitions are matched by pattern and nothing else under icloud.com is', () => {
    for (const [id, ep, entry, p] of [
      ['icloud-calendar', 'caldav', 'caldav.icloud.com', 'p12-caldav.icloud.com'],
      ['icloud-contacts', 'carddav', 'contacts.icloud.com', 'p7-contacts.icloud.com'],
    ] as const) {
      const b = bindSettings(compiled(id), {});
      if (!b.ok) throw new Error(id);
      expect(checkHost(b.checker, ep, entry)).toBeNull();
      expect(checkHost(b.checker, ep, p)).toBeNull();
      for (const bad of ['icloud.com', 'www.icloud.com', 'evil.test', `${p}.evil.test`, `x.${p}`, `evil-${p}`, 'p1234-caldav.icloud.com']) {
        expect(checkHost(b.checker, ep, bad), `${id} ${bad}`).not.toBeNull();
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The generic DAV connectors: the setting `root` holds a hostname or an https URL; `extraHosts` holds bare hostnames.

describe.each([
  { id: 'caldav', endpoint: 'caldav' },
  { id: 'carddav', endpoint: 'carddav' },
] as const)('generic $id: binding the `root` host setting', ({ id, endpoint }) => {
  const HOST = 'dav.example.org';
  const bind = (settings: unknown): ReturnType<typeof bindSettings> => bindSettings(compiled(id), settings);
  const problemCodes = (settings: unknown): string[] => {
    const r = bind(settings);
    return r.ok ? [] : r.problems.map((p) => p.code);
  };

  for (const [form, root] of [
    ['hostname', HOST],
    ['URL', `https://${HOST}`],
    ['URL with a trailing slash', `https://${HOST}/`],
    ['URL with a path', `https://${HOST}/remote.php/dav/`],
  ] as const) {
    it(`binds the ${form} form, after the config model's own schema and owner checks`, () => {
      const settings = viaConfig(id, { root });
      // The config model accepts the URL forms through its owner-URL rule and the bare form through its owner-host rule.
      expect(root.startsWith('https://') ? checkOwnerUrl(root, PUBLIC) : checkOwnerHost(root, PUBLIC)).toBeNull();
      const r = bind(settings);
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(boundHosts(r.checker)!.endpoints[endpoint]).toEqual({ entry: HOST, exact: [HOST], patterns: 0 });
    });
  }

  it('the bound host check accepts exactly the declared host and refuses a sibling, a parent and a look-alike', () => {
    for (const root of [HOST, `https://${HOST}/dav/`]) {
      const r = bind(viaConfig(id, { root }));
      if (!r.ok) throw new Error('bind');
      expect(checkHost(r.checker, endpoint, HOST)).toBeNull();
      const refused: readonly [string, string][] = [
        ['sibling subdomain', `other.example.org`],
        ['child subdomain', `x.${HOST}`],
        ['parent domain', 'example.org'],
        ['look-alike suffix', `${HOST}.evil.test`],
        ['look-alike prefix', `evil-${HOST}`],
        ['look-alike without the dot', `xdav.example.org`],
        ['look-alike with a swapped label', 'dav.example.com'],
      ];
      for (const [what, h] of refused) expect(checkHost(r.checker, endpoint, h), what).toBe('host_not_declared');
      for (const h of [`${HOST}.`, 'DAV.example.org', `${HOST}:443`, `user@${HOST}`, '127.0.0.1', '', 42, null]) {
        expect(checkHost(r.checker, endpoint, h), String(h)).not.toBeNull();
      }
    }
  });

  it('an extras list adds exactly its names (bare hostnames) next to the root host', () => {
    const r = bind(viaConfig(id, { root: `https://${HOST}/`, extraHosts: ['p2.example.org', 'p3.example.org'] }));
    if (!r.ok) throw new Error('bind');
    expect(boundHosts(r.checker)!.endpoints[endpoint]!.exact).toEqual([HOST, 'p2.example.org', 'p3.example.org']);
    expect(checkHost(r.checker, endpoint, 'p2.example.org')).toBeNull();
    expect(checkHost(r.checker, endpoint, 'p4.example.org')).toBe('host_not_declared');
  });

  it('an extras entry may not be a URL (the config model allows bare hostnames only)', () => {
    expect(checkOwnerHost('https://p2.example.org/', PUBLIC)).not.toBeNull();
    expect(problemCodes({ root: HOST, extraHosts: ['https://p2.example.org/'] })).toEqual(['host_extras_invalid']);
  });

  it('a missing root is host_setting_missing', () => {
    expect(problemCodes({})).toEqual(['host_setting_missing']);
    expect(problemCodes(null)).toEqual(['host_setting_missing']);
  });

  const BAD: readonly [string, unknown, 'host_setting_invalid' | 'host_setting_forbidden'][] = [
    ['an http URL', `http://${HOST}/`, 'host_setting_invalid'],
    ['a URL with userinfo', `https://user:secret@${HOST}/`, 'host_setting_invalid'],
    ['a URL with a user name only', `https://user@${HOST}/`, 'host_setting_invalid'],
    ['a URL with a fragment', `https://${HOST}/#frag`, 'host_setting_invalid'],
    ['a URL with a query', `https://${HOST}/?a=1`, 'host_setting_invalid'],
    ['a URL with a non-default port', `https://${HOST}:8443/`, 'host_setting_invalid'],
    ['a URL spelling the default port', `https://${HOST}:443/`, 'host_setting_invalid'],
    ['a bare hostname with a port', `${HOST}:8443`, 'host_setting_invalid'],
    ['a bare hostname with userinfo', `user@${HOST}`, 'host_setting_invalid'],
    ['an upper-case hostname', 'DAV.example.org', 'host_setting_invalid'],
    ['a trailing-dot hostname', `${HOST}.`, 'host_setting_invalid'],
    ['IPv4 dotted quad', '127.0.0.1', 'host_setting_invalid'],
    ['IPv4 dotted quad in a URL', 'https://127.0.0.1/', 'host_setting_invalid'],
    ['IPv4 short form', '127.1', 'host_setting_invalid'],
    ['IPv4 hex form', '0x7f.0x1', 'host_setting_invalid'],
    ['IPv4 hex form in a URL', 'https://0x7f.0x1/', 'host_setting_invalid'],
    ['IPv4 octal form', '0177.0.0.1', 'host_setting_invalid'],
    ['IPv4 single decimal number', '2130706433', 'host_setting_invalid'],
    ['IPv4 single decimal number in a URL', 'https://2130706433/', 'host_setting_invalid'],
    ['IPv4 with an upper-case hex digit', 'https://10.0.0.0XA/', 'host_setting_invalid'],
    ['IPv6 literal in a URL', 'https://[::1]/', 'host_setting_invalid'],
    ['IPv6 literal bare', '[::1]', 'host_setting_invalid'],
    ['IPv4-mapped IPv6 literal in a URL', 'https://[::ffff:127.0.0.1]/', 'host_setting_invalid'],
    ['a single-label host', 'intranet', 'host_setting_invalid'],
    ['a single-label host in a URL', 'https://intranet/', 'host_setting_invalid'],
    ['the worker’s own hostname', PUBLIC, 'host_setting_forbidden'],
    ['the worker’s own hostname in a URL', `https://${PUBLIC}/`, 'host_setting_forbidden'],
    ['a name under the worker’s hostname', `https://x.${PUBLIC}/`, 'host_setting_forbidden'],
    ['localhost in a URL', 'https://localhost/', 'host_setting_forbidden'],
    ['a .local host', 'printer.local', 'host_setting_forbidden'],
    ['a workers.dev host in a URL', 'https://x.workers.dev/', 'host_setting_forbidden'],
    ['a URL with an empty host', 'https:///x', 'host_setting_invalid'],
    ['the scheme alone', 'https://', 'host_setting_invalid'],
    ['an empty string', '', 'host_setting_invalid'],
    ['a number', 42, 'host_setting_invalid'],
    ['null', null, 'host_setting_invalid'],
    ['a boolean', true, 'host_setting_invalid'],
    ['an array', [`https://${HOST}/`], 'host_setting_invalid'],
    ['an object', { host: HOST }, 'host_setting_invalid'],
    ['an oversized hostname', `${'a'.repeat(64)}.example.org`, 'host_setting_invalid'],
    ['an oversized URL', `https://${HOST}/${'a'.repeat(2048)}`, 'host_setting_invalid'],
    ['a very long string', 'a.'.repeat(5000), 'host_setting_invalid'],
    ['a URL with a control character in the path', `https://${HOST}/a\u0001b`, 'host_setting_invalid'],
    ['a URL with a NUL after the host', `https://${HOST}\u0000/`, 'host_setting_invalid'],
    ['a URL with a newline', `https://${HOST}/\n`, 'host_setting_invalid'],
    ['a URL with a space', `https://${HOST}/a b`, 'host_setting_invalid'],
    ['a hostname with a tab', `${HOST}\t`, 'host_setting_invalid'],
    ['a DEL character', `https://${HOST}/\u007f`, 'host_setting_invalid'],
    ['non-ASCII in the host', 'https://däv.example.org/', 'host_setting_invalid'],
  ];
  for (const [what, root, code] of BAD) {
    it(`refuses ${what} with ${code}`, () => {
      expect(problemCodes({ root })).toEqual([code]);
    });
  }

  it('a refusal names the endpoint and a closed code, and never echoes the value', () => {
    for (const root of [
      'http://canary-k4.example.org/', 'https://canary-k4:secret@dav.example.org/', 'https://canary-k4.example.org/?q=canary-k4',
      'https://canary-k4.example.org:8443/', 'https://canary-k4.example.org/#canary-k4', 'canary-k4', `https://dav.example.org/canary-k4\u0001`,
      `https://${PUBLIC}/canary-k4`, 'https://canary-k4.workers.dev/',
    ]) {
      const r = bind({ root });
      expect(r.ok, root).toBe(false);
      expect(JSON.stringify(r), root).not.toContain('canary');
      if (!r.ok) {
        expect(r.problems).toHaveLength(1);
        expect(Object.keys(r.problems[0]!).sort()).toEqual(['code', 'endpoint']);
        expect(r.problems[0]!.endpoint).toBe(endpoint);
      }
    }
  });

  it('the config model’s own schema is looser than the bind step for a non-string or oversized root (the bind step is the second line)', () => {
    expect(SPECS[id].settings.safeParse({ root: 42 }).success).toBe(false);
    expect(SPECS[id].settings.safeParse({ root: `https://${HOST}/${'a'.repeat(2048)}` }).success).toBe(false);
    // …and a string with control characters passes the schema, so the bind step must be the one that refuses it.
    expect(SPECS[id].settings.safeParse({ root: `https://${HOST}/a\u0001b` }).success).toBe(true);
    expect(problemCodes({ root: `https://${HOST}/a\u0001b` })).toEqual(['host_setting_invalid']);
  });
});

describe('generic imap: imapHost and smtpHost', () => {
  const bind = (settings: unknown): ReturnType<typeof bindSettings> => bindSettings(compiled('imap'), settings);
  const OK = { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org' };

  it('binds valid hostnames taken through the config model', () => {
    for (const extra of [{}, { smtpPort: 587 }, { smtpPort: 465 }, { maxConnections: 2 }]) {
      const settings = viaConfig('imap', { ...OK, ...extra });
      expect(checkOwnerHost((settings as typeof OK).imapHost, PUBLIC)).toBeNull();
      const r = bind(settings);
      expect(r.ok).toBe(true);
      if (r.ok) expect(boundHosts(r.checker)).toMatchObject({ imap: 'imap.example.org', smtp: 'smtp.example.org', endpoints: {} });
    }
  });

  const BAD: readonly [string, unknown, 'host_setting_invalid' | 'host_setting_forbidden'][] = [
    ['a single-label host', 'mailhost', 'host_setting_invalid'],
    ['a hostname with a port', 'imap.example.org:993', 'host_setting_invalid'],
    ['a hostname with userinfo', 'u@imap.example.org', 'host_setting_invalid'],
    ['an http URL', 'http://imap.example.org/', 'host_setting_invalid'],
    ['an https URL (mail hosts are bare names only)', 'https://imap.example.org/', 'host_setting_invalid'],
    ['an https URL without a path', 'https://imap.example.org', 'host_setting_invalid'],
    ['an https URL of a forbidden host (still invalid, not forbidden: no URL form at all)', `https://${PUBLIC}/`, 'host_setting_invalid'],
    ['IPv4', '10.0.0.1', 'host_setting_invalid'],
    ['IPv4 hex', '0x0a.0x1', 'host_setting_invalid'],
    ['IPv4 short', '10.1', 'host_setting_invalid'],
    ['IPv4 decimal number', '167772161', 'host_setting_invalid'],
    ['IPv6', '[::1]', 'host_setting_invalid'],
    ['upper case', 'IMAP.example.org', 'host_setting_invalid'],
    ['a control character', 'imap.example.org\u0001', 'host_setting_invalid'],
    ['a non-string', 993, 'host_setting_invalid'],
    ['oversized', `${'a'.repeat(250)}.org`, 'host_setting_invalid'],
    ['the worker’s own hostname', PUBLIC, 'host_setting_forbidden'],
    ['a bare localhost (a single label)', 'localhost', 'host_setting_invalid'],
    ['a name under localhost', 'app.localhost', 'host_setting_forbidden'],
    ['an internal host', 'db.internal', 'host_setting_forbidden'],
  ];
  for (const [what, v, code] of BAD) {
    it(`refuses ${what} as imapHost and as smtpHost with ${code}`, () => {
      const a = bind({ ...OK, imapHost: v });
      const b = bind({ ...OK, smtpHost: v });
      expect(a).toEqual({ ok: false, problems: [{ code, host: 'imap' }] });
      expect(b).toEqual({ ok: false, problems: [{ code, host: 'smtp' }] });
    });
  }

  it('a missing host is host_setting_missing, and a refusal never echoes the value', () => {
    expect(bind({ smtpHost: OK.smtpHost })).toEqual({ ok: false, problems: [{ code: 'host_setting_missing', host: 'imap' }] });
    expect(JSON.stringify(bind({ ...OK, imapHost: 'canary-m3.localhost' }))).not.toContain('canary');
  });

  it('a URL is not a way to name an IMAP or SMTP host: the config model refuses it, and so does the bind step', () => {
    // The config loader's host rule for `imapHost`/`smtpHost` is the bare-hostname rule; the bind step binds a mail
    // host as a bare name only too (hosts.ts bindMailHost), so a URL that reached it would still fail closed.
    expect(checkOwnerHost('https://imap.example.org/', PUBLIC)).toBe('host_invalid');
    expect(CONNECTOR_SPECS.imap.hostSettings.hosts).toEqual(['imapHost', 'smtpHost']);
    expect('url' in CONNECTOR_SPECS.imap.hostSettings).toBe(false);
    for (const v of ['https://imap.example.org/', 'https://imap.example.org', 'https://imap.example.org/x']) {
      expect(bind({ ...OK, imapHost: v, smtpHost: v })).toEqual({ ok: false, problems: [{ code: 'host_setting_invalid', host: 'imap' }, { code: 'host_setting_invalid', host: 'smtp' }] });
    }
  });
});

describe('the config model and the manifests name the same host settings', () => {
  it('each generic connector’s config host settings are the keys its manifest declares', () => {
    for (const id of ['caldav', 'carddav'] as const) {
      const hs = CONNECTOR_SPECS[id].hostSettings;
      const ep = endpointsOf(decl(id))[0]!;
      expect(ep.host).toEqual({ setting: hs.url });
      expect(ep.extraHostsSetting).toBe(hs.hostList);
    }
    const imap = decl('imap');
    expect(imap.egress.imap!.host).toEqual({ setting: CONNECTOR_SPECS.imap.hostSettings.hosts[0] });
    expect(imap.egress.smtp!.host).toEqual({ setting: CONNECTOR_SPECS.imap.hostSettings.hosts[1] });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Structural facts

const hasHeader = (r: RouteSpec, h: string): boolean => (r.headers ?? []).includes(h as never);

describe('write routes declare their precondition', () => {
  const ALL = DECLS.flatMap(([id, d]) => endpointsOf(d).flatMap((e) => e.routes.map((r) => ({ id, ep: e.name, r }))));

  it('there are write routes to check', () => {
    expect(ALL.filter((x) => x.r.class === 'write').length).toBeGreaterThanOrEqual(12);
  });

  it('every overwriting route is a snapshot-bound `conditional: match` route listing if-match and not if-none-match', () => {
    for (const { id, ep, r } of ALL.filter((x) => x.r.overwrites === true)) {
      const at = `${id} ${ep} ${r.name}`;
      expect(r.conditional, at).toBe('match');
      expect(r.requiresSnapshot, at).toBe(true);
      expect(hasHeader(r, 'if-match'), at).toBe(true);
      expect(hasHeader(r, 'if-none-match'), at).toBe(false);
    }
  });

  it('every DAV write route that lists if-match or if-none-match declares the matching conditional', () => {
    for (const { id, ep, r } of ALL.filter((x) => x.r.class === 'write' && (hasHeader(x.r, 'if-match') || hasHeader(x.r, 'if-none-match')))) {
      const at = `${id} ${ep} ${r.name}`;
      expect(r.conditional, at).toBe(hasHeader(r, 'if-match') ? 'match' : 'create');
      expect(hasHeader(r, 'if-match') && hasHeader(r, 'if-none-match'), at).toBe(false);
      if (r.conditional === 'create') {
        expect(r.method, at).toBe('PUT');
        expect(r.requiresSnapshot ?? false, at).toBe(false);
        expect(r.overwrites ?? false, at).toBe(false);
      }
    }
  });

  // The D4c-0 review's compile rules (B-F1, B-N2, B-N3, B-F6), stated structurally over every real declaration: the
  // manifests comply by their own shape, not only because the compiler accepts them.
  it('every DELETE and PATCH route of a non-bearer endpoint is `conditional: match` + requiresSnapshot + overwrites', () => {
    // S2: the one bearer PATCH (graph-mail message-flags) is held to the reviewed bearer write rule instead (below).
    const BEARER = new Set(DECLS.flatMap(([id, d]) => endpointsOf(d).filter((e) => e.auth === 'bearer').map((e) => `${id} ${e.name}`)));
    const rs = ALL.filter((x) => (x.r.method === 'DELETE' || x.r.method === 'PATCH') && !BEARER.has(`${x.id} ${x.ep}`));
    expect(rs.length).toBeGreaterThanOrEqual(4);   // event-delete and card-delete, in the generic and the iCloud lists
    for (const { id, ep, r } of rs) {
      const at = `${id} ${ep} ${r.name}`;
      expect([r.conditional, r.requiresSnapshot, r.overwrites, r.class], at).toEqual(['match', true, true, 'write']);
    }
  });

  it('every PUT route is either create (no snapshot, no overwrite) or match (both)', () => {
    const puts = ALL.filter((x) => x.r.method === 'PUT');
    expect(puts.length).toBeGreaterThanOrEqual(8);
    for (const { id, ep, r } of puts) {
      const at = `${id} ${ep} ${r.name}`;
      const shape = [r.conditional, r.requiresSnapshot ?? false, r.overwrites ?? false];
      expect([['create', false, false], ['match', true, true]], at).toContainEqual(shape);
    }
  });

  it('every POST route is a write route (the S2 bearer write routes), and no route allows an alias of a core query key', () => {
    for (const { id, ep, r } of ALL.filter((x) => x.r.method === 'POST')) expect(r.class, `${id} ${ep} ${r.name}`).toBe('write');
    for (const { id, ep, r } of ALL) {
      for (const k of r.query?.allowed ?? []) expect(['sendupdates', 'sendnotifications'], `${id} ${ep} ${r.name} ${k}`).not.toContain(k.toLowerCase().replace(/[_-]/g, ''));
    }
  });

  // The D4c-mail-1 compile rules (plan §2.12), stated structurally over every real declaration, written out here
  // independently of routes.ts: no POST route off a bearer endpoint (S2: the reviewed bearer write rule admits POST and
  // PATCH there, below); no allowed or forced query key that is a method override in alias form; the caller headers of
  // each route within its endpoint's auth kind's allowlist (basic: the five DAV names; bearer, custom, none: none).
  it('D4c-mail-1: no real non-bearer route is a POST; no route allows or forces a method-override key or lists a header outside its auth kind\'s allowlist', () => {
    const OVERRIDES = ['method', 'httpmethod', 'xhttpmethod', 'xhttpmethodoverride', 'xmethodoverride'];
    const ALLOW: Readonly<Record<string, readonly string[]>> = { basic: ['depth', 'content-type', 'if-match', 'if-none-match', 'prefer'], bearer: [], custom: [], none: [] };
    let listed = 0;
    for (const [id, d] of DECLS) {
      for (const e of endpointsOf(d)) {
        expect(Object.keys(ALLOW), `${id} ${e.name}`).toContain(e.auth);
        for (const r of e.routes) {
          const at = `${id} ${e.name} ${r.name}`;
          if (e.auth !== 'bearer') expect(r.method, at).not.toBe('POST');
          for (const k of [...(r.query?.allowed ?? []), ...Object.keys(r.query?.forced ?? {})]) {
            expect(OVERRIDES, `${at} ${k}`).not.toContain(k.toLowerCase().replace(/[_-]/g, ''));
          }
          for (const h of r.headers ?? []) {
            expect(ALLOW[e.auth], `${at} ${h}`).toContain(h);
            listed++;
          }
          if (e.auth !== 'basic') expect(r.headers ?? [], at).toEqual([]);
        }
      }
    }
    expect(listed).toBeGreaterThanOrEqual(30);   // the DAV routes list depth, content-type and the preconditions
    // And they compile, so the compiler agrees (every declaration compiling is pinned above, route by route).
    for (const [id, d] of DECLS) expect(compileManifest(d, PUBLIC).ok, id).toBe(true);
  });

  it('S2: the bearer endpoints (Graph, Gmail) hold read GET routes and exactly the six reviewed write routes, none with a caller header', () => {
    const bearer = DECLS.flatMap(([id, d]) => endpointsOf(d).filter((e) => e.auth === 'bearer').map((e) => ({ id, e })));
    expect(bearer.map((x) => x.id).sort()).toEqual(['gmail-mail', 'graph-mail']);
    const writes: string[] = [];
    for (const { id, e } of bearer) {
      for (const r of e.routes) {
        const at = `${id} ${r.name}`;
        expect(r.headers ?? [], at).toEqual([]);
        expect(['PUT', 'DELETE', 'PROPFIND', 'REPORT'], at).not.toContain(r.method);
        if (r.method === 'GET') {
          expect([r.class, r.bodyType, r.inspect], at).toEqual(['read', undefined, undefined]);
          continue;
        }
        // The reviewed bearer write rule: class write, an inspector, a body kind; no snapshot binding or precondition.
        expect(r.class, at).toBe('write');
        expect(typeof r.inspect, at).toBe('string');
        expect(['json', 'mime-base64', 'empty'], at).toContain(r.bodyType);
        expect([r.conditional, r.requiresSnapshot, r.overwrites, r.snapshot], at).toEqual([undefined, undefined, undefined, undefined]);
        expect(r.query, at).toBeUndefined();
        if (r.bodyType === 'empty') expect(r.maxBodyBytes ?? 0, at).toBe(0);
        else expect(r.maxBodyBytes, at).toBeGreaterThan(0);
        writes.push(`${at} ${r.method} ${r.bodyType} ${r.inspect} ${r.maxBodyBytes ?? 0}`);
      }
    }
    expect(writes.sort()).toEqual([
      'gmail-mail draft-create POST json gmail-draft-create 6291456', 'gmail-mail message-modify POST json gmail-modify 1024',
      'gmail-mail message-trash POST empty gmail-empty-body 0', 'graph-mail draft-create POST mime-base64 graph-draft-mime 4000000',
      'graph-mail message-flags PATCH json graph-flags-patch 256', 'graph-mail message-move POST json graph-move 4096',
    ]);
  });

  it('S2: the write routes\' paths are exactly the plan\'s (no send, sendMail, upload, untrash, drafts id, batch or thread path)', () => {
    const paths = DECLS.flatMap(([id, d]) => endpointsOf(d).flatMap((e) => e.routes.filter((r) => r.class === 'write' && e.auth === 'bearer').map((r) => `${id} ${r.name} ${r.path}`)));
    expect(paths.sort()).toEqual([
      'gmail-mail draft-create /gmail/v1/users/me/drafts',
      'gmail-mail message-modify /gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})/modify',
      'gmail-mail message-trash /gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})/trash',
      'graph-mail draft-create /v1\\.0/me/messages',
      "graph-mail message-flags /v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})",
      "graph-mail message-move /v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})/move",
    ]);
  });

  it('S2: the two REST declarations name their send recipe and the server\'s sent copy, and their scopes per class', () => {
    expect([decl('graph-mail').send, decl('graph-mail').sentCopy]).toEqual(['graph-sendmail', 'server']);
    expect([decl('gmail-mail').send, decl('gmail-mail').sentCopy]).toEqual(['gmail-send', 'server']);
    expect(decl('graph-mail').auth).toEqual({ kind: 'oauth2', provider: 'microsoft', scopes: {
      read: ['offline_access', 'https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'],
      write: ['https://graph.microsoft.com/Mail.ReadWrite'], send: ['https://graph.microsoft.com/Mail.Send'],
    } });
    expect(decl('gmail-mail').auth).toEqual({ kind: 'oauth2', provider: 'google', scopes: {
      read: ['https://www.googleapis.com/auth/gmail.readonly'], write: ['https://www.googleapis.com/auth/gmail.modify'],
      send: ['https://www.googleapis.com/auth/gmail.modify'],
    } });
  });

  it('no connector id is a reserved id (the first segment of a legacy cache key)', () => {
    for (const [id] of DECLS) expect(['dav', 'mail'], id).not.toContain(id);
  });

  it('every real declaration is plain data outside `settings`: no accessor anywhere, so the compiler and the handles read the same values', () => {
    const walk = (v: unknown, at: string, seen: Set<object>): void => {
      if (v === null || typeof v !== 'object' || seen.has(v)) return;
      seen.add(v);
      expect([Object.prototype, Array.prototype, null], at).toContain(Object.getPrototypeOf(v));
      for (const k of Reflect.ownKeys(v)) {
        const d = Object.getOwnPropertyDescriptor(v, k)!;
        expect('value' in d, `${at}.${String(k)}`).toBe(true);
        walk(d.value, `${at}.${String(k)}`, seen);
      }
    };
    for (const [id, d] of DECLS) {
      for (const k of Object.keys(d).filter((x) => x !== 'settings')) walk((d as unknown as Record<string, unknown>)[k], `${id}.${k}`, new Set());
    }
  });

  it('a `conditional` appears only on write routes', () => {
    for (const { id, ep, r } of ALL.filter((x) => x.r.conditional !== undefined)) expect(r.class, `${id} ${ep} ${r.name}`).toBe('write');
  });

  it('every create route sharing a path language with a replace route is `conditional: create` (and the replace one `match`)', () => {
    let pairs = 0;
    for (const [id, d] of DECLS) {
      for (const e of endpointsOf(d)) {
        const puts = e.routes.filter((r) => r.method === 'PUT');
        for (let i = 0; i < puts.length; i++) {
          for (let j = i + 1; j < puts.length; j++) {
            const a = compilePattern(puts[i]!.path, 'path');
            const b = compilePattern(puts[j]!.path, 'path');
            if (!a.ok || !b.ok) throw new Error('pattern');
            if (patternsIntersect(a.pattern, b.pattern) === false) continue;
            pairs++;
            const kinds = [puts[i]!.conditional, puts[j]!.conditional].sort();
            expect(kinds, `${id} ${e.name} ${puts[i]!.name} / ${puts[j]!.name}`).toEqual(['create', 'match']);
          }
        }
      }
    }
    // caldav and carddav each have one create/replace pair, and the iCloud presets repeat them.
    expect(pairs).toBe(4);
  });

  for (const [id, create, put, del] of [
    ['caldav', 'event-create', 'event-put', 'event-delete'],
    ['carddav', 'card-create', 'card-put', 'card-delete'],
  ] as const) {
    it(`${id}: ${create} is create, ${put} and ${del} are match`, () => {
      const routes = endpointsOf(decl(id))[0]!.routes;
      const by = (n: string): RouteSpec => routes.find((r) => r.name === n)!;
      expect(by(create).conditional).toBe('create');
      expect(by(put).conditional).toBe('match');
      expect(by(del).conditional).toBe('match');
      // No other route carries one.
      expect(routes.filter((r) => r.conditional !== undefined).map((r) => r.name).sort()).toEqual([create, del, put].sort());
    });
  }
});

// S5a: the generic DAV declarations take any server's paths, so the iCloud presets declare their own narrow ones. What
// must still hold is that a preset asks for nothing its base does not: the same routes, differing in the path alone.
describe('the iCloud presets declare the generic routes with iCloud’s own, narrower paths', () => {
  for (const [preset, base] of [['icloud-calendar', 'caldav'], ['icloud-contacts', 'carddav']] as const) {
    it(`${preset} has ${base}’s routes but the well-known one, each the same except for its path`, () => {
      const a = endpointsOf(decl(preset));
      const b = endpointsOf(decl(base));
      expect(a).toHaveLength(1);
      expect(b).toHaveLength(1);
      expect(a[0]!.routes).not.toBe(b[0]!.routes);
      const shared = b[0]!.routes.filter((r) => r.name !== 'well-known');
      expect(b[0]!.routes.length).toBe(shared.length + 1);
      const noPath = ({ path: _p, ...rest }: RouteSpec): unknown => rest;
      expect(a[0]!.routes.map(noPath)).toEqual(shared.map(noPath));
      a[0]!.routes.forEach((r, i) => expect(r.path, r.name).not.toBe(shared[i]!.path));
      expect(a[0]!.name).toBe(b[0]!.name);
      expect(a[0]!.auth).toBe(b[0]!.auth);
      expect(decl(preset).errorFields).toEqual(decl(base).errorFields);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// D4c-mail-3 (amendment A-M15): the `encodedSlash` declaration over the real declarations.

describe('encodedSlash in the registry declarations', () => {
  const declared = (d: ConnectorManifestDecl): string[] =>
    endpointsOf(d).flatMap((e) => e.routes.filter((r) => r.encodedSlash !== undefined).map((r) => `${e.name} ${r.name} ${r.encodedSlash!.join(',')}`));

  it('only graph-mail declares it, on exactly its eight provider-id routes (the six reads and, from S2, the move and flags writes; never the well-known, folders or draft route)', () => {
    expect(DECLS.filter(([, d]) => declared(d).length > 0).map(([id]) => id)).toEqual(['graph-mail']);
    expect(declared(decl('graph-mail'))).toEqual([
      'graph folder-children folder', 'graph folder-get folder', 'graph messages-list folder',
      'graph message-meta message', 'graph message-raw message', 'graph attachments message',
      'graph message-move message', 'graph message-flags message',
    ]);
  });

  it('all eight declarations still compile and bind (the fixed-host ones with empty settings)', () => {
    for (const [id, d] of DECLS) {
      const r = compileManifest(d, PUBLIC);
      expect(r.ok ? [] : r.problems, id).toEqual([]);
    }
    for (const id of ['icloud-mail', 'graph-mail', 'gmail-mail', 'icloud-calendar', 'icloud-contacts'] as const) {
      expect(bindSettings(compiled(id), {}).ok, id).toBe(true);
    }
  });

  it('declared on any capture of a DAV declaration (basic auth), it does not compile: encoded_slash_not_bearer', () => {
    for (const id of ['caldav', 'carddav', 'icloud-calendar', 'icloud-contacts']) {
      const d = decl(id);
      for (const r of endpointsOf(d)[0]!.routes) {
        const pc = compilePattern(r.path, 'path');
        if (!pc.ok || pc.pattern.captures.length === 0) continue;
        const forged = { ...d, egress: { ...d.egress, http: [{ ...endpointsOf(d)[0]!, routes: [{ ...r, encodedSlash: [pc.pattern.captures[0]!] }] }] } };
        const res = compileManifest(forged, PUBLIC);
        expect(res.ok, `${id} ${r.name}`).toBe(false);
        if (!res.ok) expect(res.problems.map((p) => p.code), `${id} ${r.name}`).toContain('encoded_slash_not_bearer');
      }
    }
  });

  it('the Graph id captures meet the whole-segment rule; the well-known capture (an alternative) does not', () => {
    const g = decl('graph-mail');
    const ep = endpointsOf(g)[0]!;
    const withOnly = (name: string, cap: string): unknown => ({ ...g, egress: { ...g.egress, http: [{ ...ep, routes: ep.routes.filter((r) => r.name === name).map((r) => ({ ...r, encodedSlash: [cap] })) }] } });
    for (const [name, cap] of [['folder-children', 'folder'], ['folder-get', 'folder'], ['messages-list', 'folder'], ['message-meta', 'message'], ['message-raw', 'message'], ['attachments', 'message']]) {
      expect(compileManifest(withOnly(name!, cap!), PUBLIC).ok, name).toBe(true);
    }
    const wk = compileManifest(withOnly('well-known', 'folder'), PUBLIC);
    expect(wk.ok ? [] : wk.problems.map((p) => p.code)).toEqual(['encoded_slash_class']);
    // Gmail's ids are hex and its label ids `[A-Za-z0-9_-]`: no class admits '%', so neither could declare it.
    const gm = decl('gmail-mail');
    const gep = endpointsOf(gm)[0]!;
    const forged = { ...gm, egress: { ...gm.egress, http: [{ ...gep, routes: gep.routes.map((r) => (r.name === 'message' ? { ...r, encodedSlash: ['message'] } : r)) }] } };
    const res = compileManifest(forged, PUBLIC);
    expect(res.ok ? [] : res.problems.map((p) => p.code)).toEqual(['encoded_slash_class']);
  });
});

// =====================================================================================================================
// The per-call request ceiling (limits.requestsPerCall) in the registry declarations: set by the two REST mail
// declarations, each to the most one tool call can legitimately send, read and (S2) write, its derivation pinned from the
// connectors' own caps and the live limits (the frozen copies of the replaced read code are retired in S2; the read
// maxima they pinned, 66 and 52, stay as the read rows below), and since D4c-calendar by the two CalDAV and two CardDAV
// declarations, to the contract maximum 1,000 (C§23.7); absent from the other two.
import { LIMITS as CORE_LIMITS } from '../../../src/core/limits';
import { GRAPH_FOLDER_REQUESTS_MAX as GRAPH_WALK_CAP, GRAPH_ROLES as GRAPH_ROLE_LIST } from '../../../src/protocols/mailrest/graph';

describe('limits.requestsPerCall in the registry declarations', () => {
  it('the two REST declarations\' limits, exactly (the ceiling beside the fan-out, timeout and response cap)', () => {
    expect(decl('graph-mail').limits).toEqual({ concurrency: 7, requestMs: 20_000, maxResponseBytes: 4_194_304, requestsPerCall: 290 });
    expect(decl('gmail-mail').limits).toEqual({ concurrency: 5, requestMs: 20_000, maxResponseBytes: 6_291_456, requestsPerCall: 160 });
  });

  it('besides them only the two CalDAV and the two CardDAV declarations set it, to 1,000 (the iCloud mail and IMAP handles are unbounded by it, as before)', () => {
    // D4c-calendar: caldav and icloud-calendar set the contract maximum, 1,000 (C§23.7: below it a listing the old code served could be refused).
    // D4c-contacts: carddav and icloud-contacts set it too (a first sync of about 19,000 changed cards is the most one call sends).
    expect(DECLS.filter(([, d]) => d.limits.requestsPerCall !== undefined).map(([id]) => id).sort()).toEqual(['caldav', 'carddav', 'gmail-mail', 'graph-mail', 'icloud-calendar', 'icloud-contacts']);
    for (const id of ['caldav', 'icloud-calendar', 'carddav', 'icloud-contacts']) expect(decl(id).limits.requestsPerCall, id).toBe(1000);
    for (const id of ['icloud-mail', 'imap']) expect('requestsPerCall' in decl(id).limits, id).toBe(false);
  });

  // S2 review finding C-3: a write's fresh listing and a destination typed by path each read the well-known Outbox once more
  // (67 each, were 66), so the spare shrinks from 8 to 6. The mail filter adds one read per id before the first write
  // (describe, 50), so the ceiling is 290.
  it('graph-mail: 290 = a fresh listing with its role and Outbox reads (67) + a destination by path with the same (67) + the mail filter\'s read per id (50) + two requests per id (100) + 6 spare role reads', () => {
    expect(GRAPH_WALK_CAP).toBe(60);
    expect(GRAPH_ROLE_LIST).toHaveLength(6);
    expect(CORE_LIMITS.mailUpdateMaxIds).toBe(50);
    const walkAndRoles = GRAPH_WALK_CAP + GRAPH_ROLE_LIST.length;
    const outboxRead = 1;
    const perTool = {
      mail_list_folders: walkAndRoles,
      mail_search: GRAPH_WALK_CAP + 1,                    // the folder by path (the walk), then one page
      mail_get: 5,                                        // metadata, parent folder, raw (tried), structured form, attachment list
      mail_get_attachment: 3,                             // metadata, parent folder, raw
      // listing, destination, describe per id (the mail filter), PATCH + move per id, spare
      mail_update: (walkAndRoles + outboxRead) + (walkAndRoles + outboxRead) + CORE_LIMITS.mailUpdateMaxIds + 2 * CORE_LIMITS.mailUpdateMaxIds + 6,
      mail_draft: 3,                                      // the reply's original, the Drafts role read, the draft
    };
    expect(perTool).toEqual({ mail_list_folders: 66, mail_search: 61, mail_get: 5, mail_get_attachment: 3, mail_update: 290, mail_draft: 3 });
    expect(decl('graph-mail').limits.requestsPerCall).toBe(Math.max(...Object.values(perTool)));
  });

  it('gmail-mail: 160 = a listing with counts (51) + the label list (1) + two requests per id (100) + 8 spare', () => {
    expect(CORE_LIMITS.linkedFolderCountsMax).toBe(50);
    expect(CORE_LIMITS.mailSearchMax).toBe(50);
    const perTool = {
      mail_list_folders: 1 + CORE_LIMITS.linkedFolderCountsMax,     // the label listing and the capped label-count reads
      mail_search: 1 + 1 + CORE_LIMITS.mailSearchMax,                // the label listing, one page, one read per listed id
      mail_get: 3,                                                    // minimal, raw (tried), full
      mail_get_attachment: 2,                                         // minimal, raw
      mail_update: 1 + CORE_LIMITS.linkedFolderCountsMax + 1 + 2 * CORE_LIMITS.mailUpdateMaxIds + 8,   // listing, labels, modify + trash per id, spare
      mail_draft: 3,                                                  // the reply's original, its thread, the draft
    };
    expect(perTool).toEqual({ mail_list_folders: 51, mail_search: 52, mail_get: 3, mail_get_attachment: 2, mail_update: 160, mail_draft: 3 });
    expect(decl('gmail-mail').limits.requestsPerCall).toBe(Math.max(...Object.values(perTool)));
  });
});
