// SEC-78 / owner decision D6 (GATEWAY-P4c plan §5(g), §7 W4): the manifest-declared secret exception for `custom`-auth
// connectors. The core performs every login (IMAP/SMTP, HTTP Basic, OAuth bearer); a custom-auth connector may name only
// the secret SLOTS its manifest declares, and the core alone would attach them as the endpoint's declared secret headers.
// Connector code never reads a secret value. What this deploy (D4c-0) ships, and this test pins:
//  1. No registered connector uses the `custom` auth kind, a `custom` endpoint, or `secretHeaders` (so `accounts_list`
//     and the owner page have nothing to list yet), in the declarations AND in the config-side connector table.
//  2. No connector handle has a `secret` member, whatever its auth kind (C§4 lists `secret?(slot)`; the stricter reading
//     chosen here, per the owner decision as relayed, is that no handle ever returns a secret value).
//  3. A custom endpoint has NO transport in D4c-0: a request is refused before any egress, so the slots are unreachable
//     even indirectly; and a connector setting a declared secret header itself is refused (the header is the core's).
//  4. The compiler keeps secret headers to custom endpoints and away from authorization / cookie / host.
//  5. The static connector rules flag the ways around the handles: importing the secrets broker, naming `env`.
import { describe, expect, it } from 'vitest';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { CONNECTOR_SPECS } from '../../../src/config/connectors';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { compileManifest } from '../../../src/gateway/routes';
import { connectorRules } from '../../security/scan-lib';
import { CANARY_DAV, CANARY_REST, CANARY_SECRET, harness, PUBLIC_HOSTNAME, rejection } from '../gateway/canary-connector';

const Settings = { safeParse: (x: unknown) => ({ success: true as const, data: x }) };

/** A custom-auth declaration: one declared slot, one endpoint whose `x-api-key` header the core would fill. */
const CUSTOM = {
  id: 'canary-custom', category: 'contacts', label: 'Canary custom', contract: 1, settings: Settings, baseCapabilities: [],
  limits: { concurrency: 1, requestMs: 5_000, maxResponseBytes: 4096 },
  auth: { kind: 'custom', slots: ['api-key'] },
  egress: {
    http: [{
      name: 'api', host: { fixed: 'contacts-api.example.com' }, auth: 'custom', secretHeaders: ['x-api-key'],
      // Since D4c-mail-1 a custom endpoint may list no caller header (the allowlist per auth kind), so neither route lists
      // one; a route listing the secret header as caller-settable no longer compiles (section 3 pins both layers).
      routes: [
        { name: 'list', method: 'GET', path: '/v1/contacts', class: 'read' },
        { name: 'list-keyed', method: 'GET', path: '/v1/keyed', class: 'read' },
      ],
    }],
  },
} as const satisfies ConnectorManifestDecl;

describe('1. no registered connector is custom', () => {
  it('no declaration uses auth kind custom, a custom endpoint, or secretHeaders', () => {
    const custom: string[] = [];
    for (const [id, d] of Object.entries(CONNECTOR_DECLS) as [string, ConnectorManifestDecl][]) {
      if (d.auth.kind === 'custom') custom.push(`${id}: auth`);
      for (const ep of d.egress.http ?? []) {
        if (ep.auth === 'custom') custom.push(`${id}/${ep.name}: endpoint`);
        if (ep.secretHeaders !== undefined) custom.push(`${id}/${ep.name}: secretHeaders`);
      }
    }
    expect(custom).toEqual([]);
  });

  it('nor does the config-side connector table', () => {
    expect(Object.entries(CONNECTOR_SPECS).filter(([, s]) => (s.auth as string) === 'custom').map(([id]) => id)).toEqual([]);
  });
});

describe('2. no handle has a secret member', () => {
  it.each([['password', CANARY_DAV], ['oauth2', CANARY_REST], ['custom', CUSTOM]] as [string, ConnectorManifestDecl][])('%s', (_kind, decl) => {
    const { h } = harness({ decl, imap: null });
    expect('secret' in h).toBe(false);
    expect(Reflect.ownKeys(h)).not.toContain('secret');
    expect(Object.getPrototypeOf(h)).toBe(Object.prototype);
  });
});

describe('3. a custom endpoint reaches nothing in D4c-0', () => {
  it('a request on it is refused before any egress (no transport), with only the route and rule logged', async () => {
    const t = harness({ decl: CUSTOM, imap: null });
    const e = await rejection(t.h.http({ route: 'list', method: 'GET', path: '/v1/contacts' }));
    expect({ code: e.code, reason: e.detail.reason }).toEqual({ code: 'internal', reason: 'route_refused' });
    expect(t.egress.dav).toEqual([]);
    expect(t.egress.bearer).toEqual([]);
    expect(t.lines.map((l) => JSON.parse(l))).toEqual([{ level: 'warn', event: 'upstream', cid: 'cid-canary-0001', route: 'list', code: 'route_refused', reason: 'transport_unavailable' }]);
  });

  it('a connector setting a declared secret header itself is refused (the header is the core\'s alone)', async () => {
    // Since D4c-mail-1 (allowlist per auth kind: custom lists none) a route listing the secret header as caller-settable
    // does not compile, so no handle can be built over it ...
    const keyed = { ...CUSTOM, egress: { http: [{ ...CUSTOM.egress.http[0], routes: [{ name: 'list-keyed', method: 'GET', path: '/v1/keyed', class: 'read', headers: ['x-api-key'] }] }] } };
    const c = compileManifest(keyed, PUBLIC_HOSTNAME);
    expect(c.ok ? [] : c.problems.map((p) => p.code)).toEqual(['header_auth_disallowed']);
    expect(() => harness({ decl: keyed as unknown as ConnectorManifestDecl, imap: null })).toThrow(/does not compile/);
    // ... and on the declaration that compiles, a request carrying it is refused by the checker (not listed) before any
    // transport, with the value in no log line.
    const t = harness({ decl: CUSTOM, imap: null });
    const e = await rejection(t.h.http({ route: 'list-keyed', method: 'GET', path: '/v1/keyed', headers: { 'x-api-key': CANARY_SECRET } }));
    expect(e.detail.reason).toBe('route_refused');
    expect(t.lines.join('\n')).not.toContain(CANARY_SECRET);
    expect(JSON.parse(t.lines[0]!)).toMatchObject({ route: 'list-keyed', reason: 'header_not_listed' });
    expect(t.egress.calls).toBe(0);
  });
});

describe('4. the compiler keeps secret headers where they belong', () => {
  const withEndpoint = (ep: object, auth: object = CUSTOM.auth): unknown => ({ ...CUSTOM, auth, egress: { http: [{ ...CUSTOM.egress.http[0], ...ep }] } });
  const codes = (decl: unknown): string[] => {
    const r = compileManifest(decl, PUBLIC_HOSTNAME);
    return r.ok ? [] : r.problems.map((p) => p.code);
  };
  it('the custom declaration compiles', () => {
    expect(codes(CUSTOM)).toEqual([]);
  });
  it.each(['accept', 'x-api-key', 'depth', 'content-type'])('a custom route may list no caller header, %s included (D4c-mail-1)', (h) => {
    const listing = { ...CUSTOM, egress: { http: [{ ...CUSTOM.egress.http[0], routes: [{ name: 'list', method: 'GET', path: '/v1/contacts', class: 'read', headers: [h] }] }] } };
    expect(codes(listing)).toEqual(['header_auth_disallowed']);
  });
  it.each(['authorization', 'cookie', 'host'])('secretHeaders never contains %s', (h) => {
    expect(codes(withEndpoint({ secretHeaders: [h] }))).toContain('secret_header_forbidden');
  });
  it('secretHeaders only on a custom endpoint, and a custom endpoint only under auth kind custom', () => {
    expect(codes(withEndpoint({ auth: 'basic' }, { kind: 'password', protocols: ['http-basic'] }))).toContain('secret_headers_not_custom');
    expect(codes(withEndpoint({ secretHeaders: undefined }, { kind: 'password', protocols: ['http-basic'] }))).toContain('endpoint_auth_mismatch');
  });
});

describe('5. the static rules flag the ways around the handles', () => {
  const rules = (src: string): string => connectorRules('src/connectors/carddav/index.ts', src).map((v) => v.rule).join('\n');
  it('importing the secrets broker or the config is refused (C1)', () => {
    expect(rules("import { basicAuthorization } from '../../core/secrets';\nexport const x = basicAuthorization;")).toMatch(/C1/);
    expect(rules("import { getConfig } from '../../core/config';\nexport const x = getConfig;")).toMatch(/C1/);
  });
  it('naming env, process or globalThis is refused (C2)', () => {
    expect(rules('export const x = (o: { env: { APPLE_APP_PASSWORD: string } }) => o.env.APPLE_APP_PASSWORD;')).toMatch(/C2 banned identifier env/);
    expect(rules('export const x = () => env;')).toMatch(/C2 banned identifier env/);
    expect(rules('export const x = () => globalThis;')).toMatch(/C2 banned identifier globalThis/);
    expect(rules('export const x = () => process;')).toMatch(/C2 banned identifier process/);
  });
});
