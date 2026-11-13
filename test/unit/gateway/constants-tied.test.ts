// Constants that are deliberately restated in two places (a module that must not import the other) are tied together
// here, so one cannot change without this test failing (D4c-0 review C-N2, B-F6, A-note):
//  - the DAV methods the handles' DAV adapter carries = the DAV methods the egress layer accepts;
//  - each DAV manifest's declared concurrency = today's in-flight constant (contacts MAX_IN_FLIGHT; calendar sequential);
//  - the logger's closed `upstream` list contains every endpoint name of the registry (else an observation line would
//    silently lose its `upstream` field);
//  - the connector-id rule restated in routes.ts, core/log.ts and config/schema.ts gives one verdict on a shared sample;
//  - the handles' legacy cache keys = the state layer's legacy keys = the keys today's code stores, and the checker's
//    reserved connector ids = their first segments;
//  - the checker's pathname cap is at least today's DAV href cap (no path today's DAV code can send is longer).
import { describe, expect, it } from 'vitest';
import { BindingZ } from '../../../src/config/schema';
import { createLogger, LOG_CONNECTOR_ID_RE } from '../../../src/core/log';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { LEGACY_CACHE_KEYS } from '../../../src/gateway/handles';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';
import { compileManifest, MAX_PATHNAME, parseTarget, RESERVED_CONNECTOR_IDS } from '../../../src/gateway/routes';
import { isValidPath, splitAbsoluteHref } from '../../../src/protocols/dav/href';
import { LEGACY_CACHE_KEYS as STATE_LEGACY_CACHE_KEYS } from '../../../src/state/state-keys';

const RAW: Record<string, string> = {
  ...import.meta.glob('/src/gateway/handles.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/core/egress.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/contacts/carddav.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/calendar/*.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/dav/discovery.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/gateway/sessions/imap.ts', { query: '?raw', import: 'default', eager: true }),
} as Record<string, string>;
const src = (path: string): string => {
  const s = RAW[path];
  if (typeof s !== 'string') throw new Error(`missing source ${path}`);
  return s;
};
const DECLS = Object.entries(CONNECTOR_DECLS) as [string, ConnectorManifestDecl][];

/** The quoted names inside `const <name>…= new Set…([ … ])` of a source file. */
function setLiteral(source: string, name: string): string[] {
  const m = new RegExp(`const ${name}\\b[^=]*=\\s*new Set(?:<[^>]*>)?\\(\\[([^\\]]*)\\]\\)`).exec(source);
  if (m === null) throw new Error(`no Set literal ${name}`);
  return [...m[1]!.matchAll(/'([^']*)'/g)].map((x) => x[1]!).sort();
}

describe('restated constants agree', () => {
  it('DAV_METHODS: the handles\' DAV adapter carries exactly the methods the egress layer accepts', () => {
    const handles = setLiteral(src('/src/gateway/handles.ts'), 'DAV_METHODS');
    const egress = setLiteral(src('/src/core/egress.ts'), 'DAV_METHODS');
    expect(handles).toEqual(egress);
    expect(egress).toEqual(['DELETE', 'GET', 'PROPFIND', 'PUT', 'REPORT']);
  });

  it('DAV concurrency: contacts declare today\'s MAX_IN_FLIGHT; calendar declares 1 and today\'s calendar code never fans out', () => {
    const m = /const MAX_IN_FLIGHT = (\d+);/.exec(src('/src/contacts/carddav.ts'));
    expect(m).not.toBeNull();
    const inFlight = Number(m![1]);
    for (const id of ['carddav', 'icloud-contacts']) expect(CONNECTOR_DECLS[id as 'carddav'].limits.concurrency, id).toBe(inFlight);
    for (const id of ['caldav', 'icloud-calendar']) expect(CONNECTOR_DECLS[id as 'caldav'].limits.concurrency, id).toBe(1);
    const calendar = Object.entries(RAW).filter(([p]) => p.startsWith('/src/calendar/'));
    expect(calendar.length).toBeGreaterThan(0);
    for (const [p, s] of calendar) expect(/Promise\.(?:all|allSettled|any|race)\b|IN_FLIGHT/.test(s), p).toBe(false);
  });

  it('the logger keeps the `upstream` field for every endpoint name of the registry', () => {
    const names = [...new Set(DECLS.flatMap(([, d]) => (d.egress.http ?? []).map((e) => e.name)))].sort();
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      const lines: string[] = [];
      createLogger((l) => lines.push(l)).warn('upstream', { upstream: name as never });
      expect((JSON.parse(lines[0]!) as Record<string, unknown>).upstream, name).toBe(name);
    }
  });

  it('the connector-id rule (routes.ts, core/log.ts, config/schema.ts) gives one verdict on a shared sample', () => {
    const sample = [
      'ab', 'a', 'a-', 'a0', 'icloud-mail', 'graph-mail', 'x'.repeat(31), 'x'.repeat(32), 'A', 'Ab', '1a', '-a', 'a_b', 'a.b', 'a b',
      '', 'é', 'ab\n', ' ab', 'ab-', 'a--b', 'dav-x', 'mail-a',
    ];
    const base = DECLS.find(([id]) => id === 'icloud-calendar')![1];
    for (const id of sample) {
      const viaRoutes = (() => {
        const r = compileManifest({ ...base, id }, 'pyramid.example.net');
        return r.ok || !r.problems.some((p) => p.code === 'connector_id_invalid');
      })();
      const viaLog = LOG_CONNECTOR_ID_RE.test(id);
      const viaConfig = BindingZ.safeParse({ connector: id }).success;
      expect([viaRoutes, viaLog, viaConfig], JSON.stringify(id)).toEqual([viaLog, viaLog, viaLog]);
    }
  });

  it('the legacy cache keys agree across the handles, the state layer and the code that stores them; the reserved ids are their first segments', () => {
    const handles = Object.values(LEGACY_CACHE_KEYS).flat().sort();
    expect(handles).toEqual([...STATE_LEGACY_CACHE_KEYS].sort());
    expect(src('/src/protocols/dav/discovery.ts')).toContain("{ caldav: 'dav:caldav', carddav: 'dav:carddav' }");
    expect(src('/src/gateway/sessions/imap.ts')).toContain("const FOLDER_CACHE_KEY = 'mail:folders';");
    const firstSegments = [...new Set(STATE_LEGACY_CACHE_KEYS.map((k) => k.split(':')[0]!))].sort();
    expect([...RESERVED_CONNECTOR_IDS].sort()).toEqual(firstSegments);
    // Each of them, as a connector id, is refused at compile time.
    const base = DECLS.find(([id]) => id === 'icloud-calendar')![1];
    for (const id of firstSegments) {
      const r = compileManifest({ ...base, id }, 'pyramid.example.net');
      expect(r.ok ? [] : r.problems.map((p) => p.code), id).toContain('connector_id_reserved');
    }
  });
});

describe('A-note: the checker\'s pathname cap is at least today\'s DAV cap', () => {
  it('today\'s longest DAV path (href.ts MAX_HREF_CHARS) is accepted by parseTarget; one longer is refused by both', () => {
    const longest = `/${'a'.repeat(2047)}`;
    expect(isValidPath(longest)).toBe(true);
    expect(isValidPath(`${longest}a`)).toBe(false);
    expect(MAX_PATHNAME).toBeGreaterThanOrEqual(longest.length);
    expect(parseTarget(longest).ok).toBe(true);
    // DavClient.checkUrl splits every request URL with splitAbsoluteHref, which refuses a URL longer than the same cap,
    // so a path sent today is shorter still.
    expect(splitAbsoluteHref(`https://p1-caldav.icloud.com${longest}`)).toBeNull();
    expect(splitAbsoluteHref(`https://p1-caldav.icloud.com/${'a'.repeat(2047 - 'https://p1-caldav.icloud.com'.length)}`)).not.toBeNull();
  });
});
