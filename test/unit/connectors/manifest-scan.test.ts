// The manifest scan (GATEWAY-SECURITY SEC-109, SEC-75; GATEWAY-CONTRACTS C§3 manifest rules; GATEWAY-P4c plan §7 W3).
//  1. The connector rules' OWN checkers (C0–C9, the import-target and file-kind checks and the cloudflare:* ban, which live in
//     test/security/scan-lib.ts; connector-rules.test.ts holds their precision self-checks) run over the real manifest files
//     and find nothing. No test file imports another test file, so the suites of connector-rules.test.ts register once.
//  2. Each manifest file holds nothing but its imports and ONE `export const <name> = defineConnectorDecl({…});`, and imports
//     only zod, gateway/kit and (for an iCloud preset) its base connector's manifest.
//  3. SEC-109: no registered route reaches sending, permanent deletion, settings, rules, filters, forwarding, delegation,
//     send-as, sharing, ACLs or subscriptions; mail connectors have no DELETE route and (P4c) no write route at all; every
//     DAV DELETE is snapshot-bound and backed up. The scan has teeth (synthetic manifests are flagged).
//  4. CONNECTOR_CATEGORY / CONNECTOR_BASES of the connector rules agree with the registry (the tables live in
//     test/security/scan-lib.ts, which this file imports).
import { describe, expect, it } from 'vitest';
import { CONNECTOR_BASES, CONNECTOR_DECLS } from '../../../src/gateway/registry';
import type { ConnectorManifestDecl, RouteSpec } from '../../../src/gateway/contract';
import {
  CONNECTOR_BASES as RULES_BASES, CONNECTOR_CATEGORY as RULES_CATEGORY, cloudflareBan, connectorFilePathProblems, connectorImportTargets, connectorRules,
  matchingBracket, moduleRefsOf, runRule, SRC_FILES, stripSource,
} from '../../security/scan-lib';

const ALL_CONNECTOR_FILES: ReadonlyMap<string, string> = new Map(
  Object.entries(import.meta.glob('/src/connectors/**/*', { query: '?raw', import: 'default', eager: true, exhaustive: true } as never) as Record<string, string>)
    .map(([k, v]) => [k.replace(/^\//, ''), v]),
);
const DECLS: readonly (readonly [string, ConnectorManifestDecl])[] = Object.entries(CONNECTOR_DECLS);
const IDS = DECLS.map(([id]) => id);
/**
 * The connector code beside the manifests: exactly the two IMAP connectors', the two linked HTTP connectors' and the two
 * CalDAV connectors' `index.ts` (each held to the connector rules in connector-rules.test.ts). One exact file per
 * directory: anything else under src/connectors/ fails the first test below.
 */
const CONNECTOR_CODE_FILES: readonly string[] = [
  'src/connectors/caldav/index.ts', 'src/connectors/icloud-calendar/index.ts', // D4c-calendar: the two CalDAV connectors' code
  'src/connectors/carddav/index.ts', 'src/connectors/icloud-contacts/index.ts', // D4c-contacts: the two CardDAV connectors' code
  'src/connectors/gmail-mail/index.ts', 'src/connectors/graph-mail/index.ts', 'src/connectors/icloud-mail/index.ts', 'src/connectors/imap/index.ts',
];
/** The manifests: exactly one `manifest.ts` per registered connector. */
const MANIFEST_FILES: ReadonlyMap<string, string> = new Map([...SRC_FILES].filter(([f]) => IDS.some((id) => f === `src/connectors/${id}/manifest.ts`)));
const EXPORT_NAMES: Readonly<Record<string, string>> = {
  'icloud-mail': 'icloudMail', imap: 'imap', 'graph-mail': 'graphMail', 'gmail-mail': 'gmailMail',
  'icloud-calendar': 'icloudCalendar', caldav: 'caldav', 'icloud-contacts': 'icloudContacts', carddav: 'carddav',
};

const routesOf = (d: ConnectorManifestDecl): readonly RouteSpec[] => (d.egress.http ?? []).flatMap((e) => e.routes);

describe('the manifest files pass the connector rules as they stand', () => {
  it('src/connectors/ holds exactly one manifest.ts per registered connector, the index.ts of the two IMAP, the two linked HTTP, the two CalDAV and the two CardDAV connectors, and nothing else', () => {
    expect(IDS).toHaveLength(8);
    // The two files of src/connectors/_template/ (P5a) are on disk and deliberately unregistered: no declaration, no rules-table registry entry.
    const TEMPLATE_FILES = ['src/connectors/_template/index.ts', 'src/connectors/_template/manifest.ts'];
    expect([...ALL_CONNECTOR_FILES.keys()].sort()).toEqual([...IDS.map((id) => `src/connectors/${id}/manifest.ts`), ...CONNECTOR_CODE_FILES, ...TEMPLATE_FILES].sort());
    expect([...MANIFEST_FILES.keys()].sort()).toEqual(IDS.map((id) => `src/connectors/${id}/manifest.ts`).sort());
    // Every file there is a .ts file the source scan reads (so every source rule covers it).
    expect([...SRC_FILES.keys()].filter((f) => f.startsWith('src/connectors/')).sort()).toEqual([...ALL_CONNECTOR_FILES.keys()].sort());
    expect(connectorFilePathProblems(ALL_CONNECTOR_FILES.keys())).toEqual([]);
  });

  it('C0–C9 (connectorRules), the C1 import targets and the cloudflare:* ban find nothing in any manifest', () => {
    expect(MANIFEST_FILES.size).toBe(8);
    expect(runRule(MANIFEST_FILES, connectorRules)).toEqual([]);
    expect(runRule(MANIFEST_FILES, (f, s) => connectorImportTargets(f, s, SRC_FILES))).toEqual([]);
    expect(runRule(MANIFEST_FILES, cloudflareBan)).toEqual([]);
    // Not vacuous: the same checkers flag a manifest that reaches for the network or another connector.
    const [file, src] = [...MANIFEST_FILES].find(([f]) => f === 'src/connectors/graph-mail/manifest.ts')!;
    expect(runRule(new Map([[file, `${src}\nexport const leak = fetch;\n`]]), connectorRules).some((v) => v.includes('C2 banned identifier fetch'))).toBe(true);
    expect(runRule(new Map([[file, `import { imap } from '../imap/manifest';\n${src}`]]), connectorRules).some((v) => v.includes('C1 import of another connector'))).toBe(true);
  });

  it('each manifest file holds only its imports and one `export const <name> = defineConnectorDecl({…});`', () => {
    for (const [id] of DECLS) {
      const file = `src/connectors/${id}/manifest.ts`;
      const src = MANIFEST_FILES.get(file);
      expect(src, file).toBeDefined();
      const { code } = stripSource(src!);
      // Imports first (each one statement ending in ';').
      let rest = code;
      for (;;) {
        const m = /^\s*import\s[^;]*;/.exec(rest);
        if (m === null) break;
        rest = rest.slice(m[0].length);
      }
      const head = /^\s*export\s+const\s+([A-Za-z][A-Za-z0-9]*)\s*=\s*defineConnectorDecl\s*\(/.exec(rest);
      expect(head, `${file}: the first statement after the imports is the declaration`).not.toBeNull();
      expect(head![1], file).toBe(EXPORT_NAMES[id]);
      const open = head![0].length - 1;
      const close = matchingBracket(rest, open);
      expect(close, file).toBeGreaterThan(open);
      expect(rest.slice(close + 1), `${file}: nothing after the declaration`).toMatch(/^\s*;\s*$/);
      // The argument is one object literal.
      expect(rest.slice(open + 1, close).trim().startsWith('{'), file).toBe(true);
      expect(rest.slice(open + 1, close).trim().endsWith('}'), file).toBe(true);

      // Imports: zod, gateway/kit, and the base connector's manifest for a preset; nothing else, no type-only import needed.
      const specs = moduleRefsOf(stripSource(src!)).map((r) => r.spec);
      // Only the two DAV presets import their base (to share its route list); icloud-mail has no routes to share.
      const base = (CONNECTOR_BASES as Readonly<Record<string, string | undefined>>)[id];
      const sharesRoutes = id === 'icloud-calendar' || id === 'icloud-contacts';
      expect(specs, file).toEqual(sharesRoutes ? ['zod', '../../gateway/kit', `../${base!}/manifest`] : ['zod', '../../gateway/kit']);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// SEC-109

/** Path fragments that reach sending, permanent deletion, settings, rules, filters, forwarding, delegation, send-as,
 *  sharing, ACLs or subscriptions (D§6.2 list), matched case-insensitively against the route's path source. */
const FORBIDDEN_PATH: readonly RegExp[] = [
  /sendmail/i, /\/send(?![a-z])/i, /\/send\b/i, /permanentdelete/i, /mailboxsettings/i, /messagerules/i, /inboxrules/i, /\/settings/i, /\/acl/i,
  /subscription/i, /forward/i, /delegat/i, /sendas/i, /\/filters/i, /\/rules/i, /permission/i, /\/share/i, /sharing/i, /batchdelete/i,
  /\/delete(?![a-z])/i, /\/batch/i, /\/import/i, /\/watch/i, /\/stop/i,
  // S2: no untrash (trash is one-way through the gateway) and no upload endpoint (no attachments are composed).
  /untrash/i, /\/upload\//i, /createuploadsession/i,
];
const MAIL_DAV_METHODS = { mail: ['GET'], dav: ['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE'] } as const;

/** S2 (the reviewed bearer write rule): a mail write route is admitted only as a POST or PATCH of class write with an
 *  inspector and a body kind; a PATCH only with the flag-only inspector. */
function reviewedBearerWrite(r: RouteSpec): boolean {
  return (r.method === 'POST' || (r.method === 'PATCH' && r.inspect === 'graph-flags-patch')) && r.class === 'write'
    && typeof r.inspect === 'string' && r.bodyType !== undefined;
}

/** Every SEC-109 problem of one declaration (empty when it passes). */
function sec109Problems(id: string, d: ConnectorManifestDecl): string[] {
  const out: string[] = [];
  for (const r of routesOf(d)) {
    const src = r.path.replace(/\\/g, '');
    for (const re of FORBIDDEN_PATH) if (re.test(src)) out.push(`${id} ${r.name}: path reaches a forbidden endpoint (${re.source})`);
    if (d.category === 'mail' && r.method === 'DELETE') out.push(`${id} ${r.name}: a DELETE route on a mail connector`);
    if (d.category === 'mail' && r.method === 'PUT') out.push(`${id} ${r.name}: a PUT route on a mail connector`);
    if (d.category === 'mail' && r.class === 'write' && !reviewedBearerWrite(r)) out.push(`${id} ${r.name}: a mail write route outside the reviewed bearer write rule`);
    if (d.category === 'mail' && r.method !== 'GET' && !reviewedBearerWrite(r)) out.push(`${id} ${r.name}: a ${r.method} route on a mail connector`);
    if (r.method === 'DELETE' && !(r.requiresSnapshot === true && r.overwrites === true)) out.push(`${id} ${r.name}: a DELETE that is not snapshot-bound and backed up`);
    if (d.category !== 'mail' && !(MAIL_DAV_METHODS.dav as readonly string[]).includes(r.method)) out.push(`${id} ${r.name}: ${r.method} is not a method today's DAV egress sends`);
  }
  if (d.category !== 'mail' && (d.send !== undefined || d.sentCopy !== undefined)) out.push(`${id}: a send recipe on a non-mail connector`);
  return out;
}

describe('SEC-109: no registered manifest reaches sending, permanent deletion, settings, rules, forwarding, delegation, sharing or subscriptions', () => {
  it('every registered declaration passes', () => {
    for (const [id, d] of DECLS) expect(sec109Problems(id, d), id).toEqual([]);
    // Every route of a mail REST connector is a GET, or (S2) one of the reviewed bearer write routes.
    for (const id of ['graph-mail', 'gmail-mail']) {
      const d = DECLS.find(([k]) => k === id)![1];
      for (const r of routesOf(d)) expect((MAIL_DAV_METHODS.mail as readonly string[]).includes(r.method) || reviewedBearerWrite(r), `${id} ${r.name}`).toBe(true);
    }
    const writes = DECLS.flatMap(([id, d]) => routesOf(d).filter((r) => r.class === 'write' && d.category === 'mail').map((r) => `${id} ${r.name}`));
    expect(writes.sort()).toEqual([
      'gmail-mail draft-create', 'gmail-mail message-modify', 'gmail-mail message-trash', 'graph-mail draft-create', 'graph-mail message-flags',
      'graph-mail message-move',
    ]);
  });

  it('has teeth: each forbidden shape is flagged in a synthetic declaration', () => {
    const graph = DECLS.find(([k]) => k === 'graph-mail')![1];
    const caldavDecl = DECLS.find(([k]) => k === 'caldav')![1];
    const withRoute = (d: ConnectorManifestDecl, r: Partial<RouteSpec>): ConnectorManifestDecl => {
      const e = d.egress.http![0]!;
      return { ...d, egress: { ...d.egress, http: [{ ...e, routes: [...e.routes, { name: 'x', method: 'GET', path: '/x', class: 'read', ...r } as RouteSpec] }] } } as ConnectorManifestDecl;
    };
    const flagged: [ConnectorManifestDecl, Partial<RouteSpec>][] = [
      [graph, { path: '/v1\\.0/me/sendMail' }], [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/send' }],
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/permanentDelete' }], [graph, { path: '/v1\\.0/me/mailboxSettings' }],
      [graph, { path: '/v1\\.0/me/mailFolders/inbox/messageRules' }], [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/forward' }],
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})', method: 'DELETE' }], [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})', method: 'PATCH', class: 'write' }],
      [graph, { path: '/v1\\.0/subscriptions', method: 'POST' }],
      [graph, { path: '/gmail/v1/users/me/messages/send', method: 'POST' }], [graph, { path: '/gmail/v1/users/me/settings/filters' }],
      [graph, { path: '/gmail/v1/users/me/settings/forwardingAddresses' }], [graph, { path: '/gmail/v1/users/me/settings/delegates' }],
      [graph, { path: '/gmail/v1/users/me/messages/batchDelete', method: 'POST' }], [graph, { path: '/gmail/v1/users/me/messages/(?<m>[a-f0-9]{6,32})/delete' }],
      [caldavDecl, { path: '/calendar/v3/calendars/(?<c>[a-z]{1,9})/acl' }], [caldavDecl, { path: '/[0-9]{1,20}/calendars/x.ics', method: 'DELETE', class: 'write' }],
      [caldavDecl, { path: '/[0-9]{1,20}/calendars/', method: 'POST' }],
      // S2: a write that looks reviewed but reaches sending, untrash or an upload; an uninspected POST; a PUT; a PATCH with
      // an inspector that is not flag-only.
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/send', method: 'POST', class: 'write', inspect: 'graph-move', bodyType: 'empty' }],
      [graph, { path: '/gmail/v1/users/me/messages/(?<m>[a-f0-9]{6,32})/untrash', method: 'POST', class: 'write', inspect: 'gmail-empty-body', bodyType: 'empty' }],
      [graph, { path: '/upload/gmail/v1/users/me/messages/send', method: 'POST', class: 'write', inspect: 'gmail-draft-create', bodyType: 'json' }],
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/createUploadSession', method: 'POST', class: 'write', inspect: 'graph-move', bodyType: 'json' }],
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/copy', method: 'POST', class: 'write' }],
      [graph, { path: '/gmail/v1/users/me/drafts/(?<d>[a-z0-9]{1,9})', method: 'PUT', class: 'write', inspect: 'gmail-draft-create', bodyType: 'json' }],
      [graph, { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})', method: 'PATCH', class: 'write', inspect: 'gmail-modify', bodyType: 'json' }],
    ];
    for (const [d, r] of flagged) expect(sec109Problems('synthetic', withRoute(d, r)).length, JSON.stringify(r)).toBeGreaterThan(0);
    expect(sec109Problems('synthetic', { ...caldavDecl, send: 'smtp' } as ConnectorManifestDecl).length).toBeGreaterThan(0);
    // And clean shapes stay clean.
    for (const r of [
      { path: '/v1\\.0/me/mailFolders/(?<f>[a-z]{1,9})/messages' }, { path: '/gmail/v1/users/me/messages/(?<m>[a-f0-9]{6,32})' },
      { path: '/v1\\.0/me/messages/(?<m>[a-z]{1,9})/move', method: 'POST', class: 'write', inspect: 'graph-move', bodyType: 'json' },
    ] as const) {
      expect(sec109Problems('synthetic', withRoute(graph, r as Partial<RouteSpec>)), r.path).toEqual([]);
    }
  });
});

describe('the connector rules\' pinned tables agree with the registry (GATEWAY-P4c plan §7 W3)', () => {
  it('CONNECTOR_BASES equals the registry\'s', () => {
    expect(new Map(Object.entries(CONNECTOR_BASES))).toEqual(RULES_BASES);
  });

  it('every registered connector has a CONNECTOR_CATEGORY entry with its category; the only other entries are pinned', () => {
    for (const [id, d] of DECLS) expect(RULES_CATEGORY.get(id), id).toBe(d.category);
    // Directories the rules allow that have no registered declaration: the P5 template (since P5a a real directory,
    // src/connectors/_template/, deliberately left unregistered) and the two calendar REST connectors (P9, no directory yet).
    expect([...RULES_CATEGORY.keys()].filter((k) => !IDS.includes(k)).sort()).toEqual(['_template', 'google-calendar', 'graph-calendar']);
  });
});
