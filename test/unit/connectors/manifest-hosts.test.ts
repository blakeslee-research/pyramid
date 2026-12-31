// Manifest hosts against today's egress pins (GATEWAY-P4c plan §4 "Host pins without loosening anything", §9 item 3;
// SEC-77, SEC-98). The egress constants stay the outer pin in P4c; the manifests declare the same hosts, and this test
// keeps the two equal in both directions:
//  - every iCloud host and port a manifest declares or matches is one today's egress layer pins, per service;
//  - every host the egress pins for connector traffic is reachable from some manifest;
//  - Graph and Gmail declare exactly the API hosts the linked-mail code uses; the OAuth token hosts belong to the core;
//  - no manifest declares a host outside that set, except through a settings key the provisional config table names as
//    a host setting (checked by the owner-host rules at config load).
// Hosts and ports are compared with the constants imported from their modules, never with literals.
import { describe, expect, it } from 'vitest';
import { CONNECTOR_SPECS } from '../../../src/config/connectors';
import { DAV_HOST_RE, LINKED_API_PATH, LINKED_HOSTS, TCP_TARGETS } from '../../../src/core/egress';
import type { ConnectorManifestDecl, HostDecl } from '../../../src/gateway/contract';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { bindSettings, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { SRC_FILES } from '../../security/scan-lib';

const DECLS: readonly (readonly [string, ConnectorManifestDecl])[] = Object.entries(CONNECTOR_DECLS);
const decl = (id: string): ConnectorManifestDecl => DECLS.find(([k]) => k === id)![1];

/** The host declarations of one manifest, by where they appear. */
function hostDecls(d: ConnectorManifestDecl): { where: string; host: HostDecl }[] {
  const out: { where: string; host: HostDecl }[] = [];
  for (const e of d.egress.http ?? []) {
    out.push({ where: `http ${e.name}`, host: e.host });
    for (const h of e.alsoHosts ?? []) out.push({ where: `http ${e.name} alsoHosts`, host: h });
  }
  if (d.egress.imap !== undefined) out.push({ where: 'imap', host: d.egress.imap.host });
  if (d.egress.smtp !== undefined) out.push({ where: 'smtp', host: d.egress.smtp.host });
  return out;
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Whether a fixed or pattern host declaration admits `host` (a pattern: exactly one dot-free label L before `.suffix`,
 *  L matching ^(?:labels)$; the plan §5(e) row 6 rule). A setting admits nothing here (it is config data). */
function admits(h: HostDecl, host: string): boolean {
  if (h.fixed !== undefined) return host === h.fixed;
  if (h.labels !== undefined) {
    if (!host.endsWith(`.${h.suffix}`)) return false;
    const label = host.slice(0, -(h.suffix.length + 1));
    return !label.includes('.') && new RegExp(`^(?:${h.labels})$`).test(label);
  }
  return false;
}

/** Hosts near the iCloud DAV pin: partitions in and out of range, other services, spoofs, case and suffix tricks. */
const DAV_SERVICES = ['caldav', 'contacts'] as const;
const PREFIXES = ['', 'p0-', 'p1-', 'p7-', 'p42-', 'p43-', 'p99-', 'p100-', 'p999-', 'p1000-', 'p01-', 'p-', 'px-', 'P42-', 'q42-', 'p42', 'p42--', 'pp42-', 'x.p42-'];
const SUFFIXES = ['.icloud.com', '.icloud.com.evil.tld', '.icloud.co', '.ICLOUD.com', 'icloud.com', '.evil.com'];
const UNIVERSE: readonly string[] = [
  ...DAV_SERVICES.flatMap((s) => PREFIXES.flatMap((p) => SUFFIXES.map((x) => `${p}${s}${x}`))),
  'icloud.com', 'p42-caldav-contacts.icloud.com', 'caldav.icloud.com.', 'carddav.icloud.com', 'p42-carddav.icloud.com', 'xn--cldav-8ve.icloud.com',
  TCP_TARGETS.imap.hostname, TCP_TARGETS.smtp.hostname, ...Object.values(LINKED_HOSTS),
];

/** The root URL discovery uses for a service (ROOT_URL is module-private; D6c: src/protocols/dav/discovery.ts is deleted, so it is read from its frozen copy test/oracle/dav-discovery-head.ts, byte-identical in that line). */
const DISCOVERY_SRC = Object.values(import.meta.glob('/test/oracle/dav-discovery-head.ts', { query: '?raw', import: 'default', eager: true }))[0]! as string;
function discoveryRootHost(service: 'caldav' | 'carddav'): string {
  const src = DISCOVERY_SRC;
  const m = new RegExp(`ROOT_URL[^\\n]*${service}: 'https://([^/']+)/'`).exec(src);
  expect(m, `discovery.ts ROOT_URL for ${service}`).not.toBeNull();
  return m![1]!;
}

describe('iCloud hosts equal today\'s egress pins', () => {
  it('icloud-mail: the IMAP and SMTP hosts and ports are TCP_TARGETS', () => {
    const d = decl('icloud-mail');
    expect(d.egress.imap?.host).toEqual({ fixed: TCP_TARGETS.imap.hostname });
    expect(d.egress.smtp?.host).toEqual({ fixed: TCP_TARGETS.smtp.hostname });
    expect(d.egress.smtp?.ports).toEqual([TCP_TARGETS.smtp.port]);
    expect(d.egress.smtp?.portSetting).toBeUndefined();
    // EgressDecl.imap is always port 993 with implicit TLS (C§3); so is the pin. SMTP 587 is STARTTLS in both.
    expect([TCP_TARGETS.imap.port, TCP_TARGETS.imap.secureTransport]).toEqual([993, 'on']);
    expect(TCP_TARGETS.smtp.secureTransport).toBe('starttls');
    expect(d.egress.http).toBeUndefined();
  });

  it('icloud-calendar and icloud-contacts: entry host = discovery\'s root host; every declared or matched host passes the egress pin for its own service', () => {
    for (const [id, service, svcLabel] of [['icloud-calendar', 'caldav', 'caldav'], ['icloud-contacts', 'carddav', 'contacts']] as const) {
      const d = decl(id);
      const e = d.egress.http![0]!;
      expect(e.host).toEqual({ fixed: discoveryRootHost(service) });
      expect(DAV_HOST_RE.test(e.host.fixed!), id).toBe(true);
      const all = [e.host, ...(e.alsoHosts ?? [])];
      // Per service, over the universe: the manifest admits exactly the hosts the egress pin admits for that service
      // (the pin itself admits both services; dav/client.ts and discovery.ts narrow it per service with the same shape).
      for (const h of UNIVERSE) {
        const pinnedForService = DAV_HOST_RE.test(h) && (h === `${svcLabel}.icloud.com` || h.endsWith(`-${svcLabel}.icloud.com`));
        expect(all.some((x) => admits(x, h)), `${id} ${h}`).toBe(pinnedForService);
      }
      expect(e.extraHostsSetting).toBeUndefined();
    }
  });

  it('every host the DAV pin admits is reachable from exactly one iCloud DAV manifest, and the union is the pin', () => {
    const davHosts = ['icloud-calendar', 'icloud-contacts'].map((id) => ({ id, hosts: hostDecls(decl(id)).map((x) => x.host) }));
    for (const h of UNIVERSE) {
      const admitting = davHosts.filter((m) => m.hosts.some((x) => admits(x, h))).map((m) => m.id);
      expect(admitting.length, h).toBe(DAV_HOST_RE.test(h) ? 1 : 0);
    }
  });

  it('host patterns are anchored-safe: a dot-free labels source and a literal suffix of at least two labels (SEC-98)', () => {
    for (const [id, d] of DECLS) {
      for (const { where, host } of hostDecls(d)) {
        if (host.labels === undefined) continue;
        expect(host.labels, `${id} ${where}`).not.toMatch(/\.|\\\.|\[\^|\\[WSDs]|\|/);
        expect(host.suffix.split('.').length, `${id} ${where}`).toBeGreaterThanOrEqual(2);
        expect(host.suffix, `${id} ${where}`).toMatch(/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/);
        expect(new RegExp(`^(?:${host.labels})\\.${escapeRe(host.suffix)}$`).test(`a.b.${host.suffix}`), `${id} ${where}`).toBe(false);
      }
    }
  });
});

describe('Graph and Gmail hosts equal the linked-mail constants', () => {
  it('graph-mail and gmail-mail declare exactly LINKED_HOSTS.graph / LINKED_HOSTS.gmail, with every path under LINKED_API_PATH', () => {
    for (const [id, target] of [['graph-mail', 'graph'], ['gmail-mail', 'gmail']] as const) {
      const d = decl(id);
      expect(d.egress.http?.length, id).toBe(1);
      const e = d.egress.http![0]!;
      expect(e.host).toEqual({ fixed: LINKED_HOSTS[target] });
      expect(e.alsoHosts ?? [], id).toEqual([]);
      expect(e.extraHostsSetting, id).toBeUndefined();
      expect(d.egress.imap ?? d.egress.smtp, id).toBeUndefined();
      for (const r of e.routes) {
        // The literal prefix of the pattern (up to the first group), unescaped, is inside the API path pin.
        const prefix = r.path.split('(')[0]!.replace(/\\(.)/g, '$1');
        expect(LINKED_API_PATH[target].test(prefix), `${id} ${r.name} ${prefix}`).toBe(true);
      }
    }
  });

  it('no manifest names an OAuth token or revoke host: those requests belong to the core\'s OAuth machinery', () => {
    // S2: the Microsoft token target is `ms-token` (the token path carries the app's authority) and Google gains `google-revoke`
    // (sign-out at the provider, on the same host as the token endpoint). None of the three is a connector's.
    expect(Object.keys(LINKED_HOSTS).sort()).toEqual(['gmail', 'google-revoke', 'google-token', 'graph', 'ms-token']);
    expect(LINKED_HOSTS['ms-token']).toBe('login.microsoftonline.com');
    expect(LINKED_HOSTS['google-token']).toBe('oauth2.googleapis.com');
    expect(LINKED_HOSTS['google-revoke']).toBe('oauth2.googleapis.com');
    for (const [id, d] of DECLS) {
      for (const { host } of hostDecls(d)) {
        expect([LINKED_HOSTS['ms-token'], LINKED_HOSTS['google-token'], LINKED_HOSTS['google-revoke']], id).not.toContain(host.fixed);
      }
    }
  });
});

describe('no manifest declares a host outside the pinned set or the named host settings', () => {
  const PINNED_FIXED: ReadonlySet<string> = new Set([TCP_TARGETS.imap.hostname, TCP_TARGETS.smtp.hostname, LINKED_HOSTS.graph, LINKED_HOSTS.gmail]);

  it('every fixed host is pinned (TCP_TARGETS, LINKED_HOSTS api targets, or the DAV pin); every pattern matches only DAV-pinned hosts', () => {
    for (const [id, d] of DECLS) {
      for (const { where, host } of hostDecls(d)) {
        if (host.fixed !== undefined) expect(PINNED_FIXED.has(host.fixed) || DAV_HOST_RE.test(host.fixed), `${id} ${where} ${host.fixed}`).toBe(true);
        if (host.labels !== undefined) for (const h of UNIVERSE) if (admits(host, h)) expect(DAV_HOST_RE.test(h), `${id} ${where} admits ${h}`).toBe(true);
      }
    }
  });

  it('every pinned target is reachable from some manifest', () => {
    const fixed = new Set(DECLS.flatMap(([, d]) => hostDecls(d).map((x) => x.host.fixed)).filter((h): h is string => h !== undefined));
    for (const h of PINNED_FIXED) expect(fixed.has(h), h).toBe(true);
    for (const h of UNIVERSE.filter((x) => DAV_HOST_RE.test(x))) {
      expect(DECLS.some(([, d]) => hostDecls(d).some((x) => admits(x.host, h))), h).toBe(true);
    }
  });

  it('a host setting is exactly one the provisional config table names as a host setting, and exists in the settings schema', () => {
    for (const [id, d] of DECLS) {
      const spec = (CONNECTOR_SPECS as Readonly<Record<string, { hostSettings?: { hosts?: readonly string[]; url?: string; hostList?: string } }>>)[id]!;
      const hs = spec.hostSettings ?? {};
      const named = new Set([...(hs.hosts ?? []), ...(hs.url === undefined ? [] : [hs.url])]);
      const used = new Set<string>();
      const shape = (d.settings as unknown as { shape: Record<string, unknown> }).shape;
      for (const { where, host } of hostDecls(d)) {
        if (host.setting === undefined) continue;
        used.add(host.setting);
        expect(named.has(host.setting), `${id} ${where} ${host.setting}`).toBe(true);
        expect(Object.keys(shape), `${id} ${host.setting}`).toContain(host.setting);
      }
      expect([...used].sort(), id).toEqual([...named].sort());
      for (const e of d.egress.http ?? []) {
        expect(e.extraHostsSetting, `${id} ${e.name}`).toBe(hs.hostList);
        if (e.extraHostsSetting !== undefined) expect(Object.keys(shape)).toContain(e.extraHostsSetting);
      }
      if (d.egress.smtp?.portSetting !== undefined) expect(Object.keys(shape), id).toContain(d.egress.smtp.portSetting);
      // A connector with no host setting in the table declares only fixed or pattern hosts.
      if (named.size === 0) expect(hostDecls(d).every((x) => x.host.setting === undefined), id).toBe(true);
    }
  });

  it('the generic imap connector offers exactly the SMTP ports the contract allows, and the setting chooses one of them', () => {
    const d = decl('imap');
    expect(d.egress.smtp?.ports).toEqual([465, 587]);
    expect(d.egress.smtp?.portSetting).toBe('smtpPort');
    expect(d.egress.smtp?.ports).toContain(TCP_TARGETS.smtp.port);
  });
});

describe('S5a: the iCloud path shapes are the iCloud presets\' own; the generic DAV connectors take any server\'s', () => {
  const PAIRS = [['icloud-calendar', 'caldav', 'ics', 'calendars'], ['icloud-contacts', 'carddav', 'vcf', 'carddavhome']] as const;

  const bound = (id: string, settings: unknown) => {
    const compiled = compileManifest(decl(id), 'bridge.test');
    if (!compiled.ok) throw new Error(`${id} does not compile: ${JSON.stringify(compiled.problems)}`);
    const b = bindSettings(compiled.manifest, settings);
    if (!b.ok) throw new Error(`${id} does not bind: ${JSON.stringify(b.problems)}`);
    return b.checker;
  };

  it('every path of an iCloud preset is rooted at / or at /<digits>/; the generic declaration shares no route object with it', () => {
    for (const [icloud, generic] of PAIRS) {
      const mine = decl(icloud).egress.http![0]!.routes;
      for (const r of mine) expect(r.path === '/' || r.path.startsWith('/[0-9]{1,20}/'), `${icloud} ${r.name} ${r.path}`).toBe(true);
      expect(mine).not.toBe(decl(generic).egress.http![0]!.routes);
      expect(decl(generic).egress.http![0]!.routes.map((r) => r.name).filter((n) => n !== 'well-known')).toEqual(mine.map((r) => r.name));
    }
  });

  it('the wide routes admit the paths of other servers; the iCloud preset refuses them', () => {
    for (const [icloud, generic, ext, home] of PAIRS) {
      const endpoint = generic;
      const wide = bound(generic, { root: 'https://dav.example.net/' });
      const narrow = bound(icloud, {});
      const get = `${ext === 'ics' ? 'event' : 'card'}-get`;
      for (const path of [`/owner/work/a.${ext}`, `/remote.php/dav/${home}/owner/work/a.${ext}`, `/owner%40example.org/work/a.${ext}`]) {
        expect(checkRequest(wide, endpoint, { route: get, method: 'GET', path }).ok, `${generic} ${path}`).toBe(true);
        expect(checkRequest(narrow, endpoint, { route: get, method: 'GET', path }).ok, `${icloud} ${path}`).toBe(false);
      }
      for (const path of ['/', '/remote.php/dav/', '/principals/users/owner', `/${'d/'.repeat(8)}`]) {
        const headers = { depth: '0', 'content-type': 'application/xml; charset=utf-8' };
        expect(checkRequest(wide, endpoint, { route: 'home-set', method: 'PROPFIND', path, headers, body: '<x/>' }).ok, `${generic} ${path}`).toBe(true);
      }
      const known = checkRequest(wide, endpoint, {
        route: 'well-known', method: 'PROPFIND', path: `/.well-known/${generic}`, headers: { depth: '0', 'content-type': 'application/xml; charset=utf-8' }, body: '<x/>',
      });
      expect(known.ok, generic).toBe(true);
      // Still not anything: a segment starting with a dot, and more than eight segments, are outside the routes.
      for (const path of [`/.hidden/a.${ext}`, `/${'d/'.repeat(9)}a.${ext}`]) {
        expect(checkRequest(wide, endpoint, { route: get, method: 'GET', path }).ok, `${generic} ${path}`).toBe(false);
      }
    }
  });
});
