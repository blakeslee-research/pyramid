// D4c-0a: getetagOf, the one place a {DAV:}getetag value is read from a multistatus response (strong form, trimmed,
// empty → null, only from a 2xx propstat), plus a structural check that the CalDAV connector (with its protocol module)
// and the CardDAV connector (with its protocol module) do not extract getetag themselves (a future extraction must not bypass the normalization).
import { describe, expect, it } from 'vitest';
import { getetagOf, parseMultistatus, type DavResponse } from '../../../src/protocols/dav/multistatus';
import { captureLogger } from '../../fakes/test-deps';
import { stripSource } from '../../security/scan-lib';

const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:">${inner}</d:multistatus>`;
const ps = (status: string, props: string): string => `<d:propstat><d:prop>${props}</d:prop><d:status>${status}</d:status></d:propstat>`;
const one = (inner: string): DavResponse => {
  const rs = parseMultistatus(ms(`<d:response><d:href>/123/calendars/home/a.ics</d:href>${inner}</d:response>`), captureLogger().log);
  expect(rs).toHaveLength(1);
  return rs[0]!;
};
const tag = (text: string, status = 'HTTP/1.1 200 OK'): DavResponse => one(ps(status, `<d:getetag>${text}</d:getetag>`));

describe('getetagOf', () => {
  it.each([
    ['strong', '"e1"', '"e1"'],
    ['strong, entity-escaped quotes', '&quot;e1&quot;', '"e1"'],
    ['weak', 'W/"e1"', '"e1"'],
    ['weak, entity-escaped', 'W/&quot;e1&quot;', '"e1"'],
    ['weak with surrounding whitespace', '\n  W/"e1"  \n', '"e1"'],
    ['strong with surrounding whitespace', '  "e1" ', '"e1"'],
    ['empty quotes', '""', '""'],
    ['weak empty quotes', 'W/""', '""'],
    ['unquoted (verbatim)', 'e1', 'e1'],
    ['weak unquoted (verbatim)', 'W/e1', 'W/e1'],
    ['lowercase w/ (verbatim)', 'w/"e1"', 'w/"e1"'],
    ['a list (verbatim)', '"a", "b"', '"a", "b"'],
    ['Latin-1 (verbatim)', `"caf${String.fromCharCode(0xe9)}"`, `"caf${String.fromCharCode(0xe9)}"`],
  ])('%s: %j → %j', (_n, text, want) => {
    expect(getetagOf(tag(text))).toBe(want);
  });

  it.each([['empty', ''], ['whitespace only', '  \n\t ']])('%s text → null', (_n, text) => {
    expect(getetagOf(tag(text))).toBeNull();
  });

  it('a self-closing (empty) getetag → null', () => {
    expect(getetagOf(one(ps('HTTP/1.1 200 OK', '<d:getetag/>')))).toBeNull();
  });

  it('missing getetag → null', () => {
    expect(getetagOf(one(ps('HTTP/1.1 200 OK', '<d:displayname>x</d:displayname>')))).toBeNull();
    expect(getetagOf(one(''))).toBeNull();
  });

  it.each(['HTTP/1.1 404 Not Found', 'HTTP/1.1 403 Forbidden', 'HTTP/1.1 500 x', 'garbage'])('a getetag in a %s propstat → null', (status) => {
    expect(getetagOf(tag('W/"e1"', status))).toBeNull();
  });

  it('the 2xx propstat wins over a non-2xx one, whichever comes first', () => {
    expect(getetagOf(one(ps('HTTP/1.1 404 Not Found', '<d:getetag>"bad"</d:getetag>') + ps('HTTP/1.1 200 OK', '<d:getetag>W/"e2"</d:getetag>')))).toBe('"e2"');
  });
});

// ------------------------------------------------------------------------------------------------------------------

const RAW: Record<string, string> = {
  ...import.meta.glob('/src/connectors/caldav/index.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/dav/caldav.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/connectors/carddav/index.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/dav/carddav.ts', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob('/src/protocols/dav/multistatus.ts', { query: '?raw', import: 'default', eager: true }),
};
const src = (p: string): string => {
  const s = RAW[p];
  if (typeof s !== 'string' || s.length === 0) throw new Error(`could not read ${p}`);
  return s;
};

describe('structure: no getetag extraction outside getetagOf', () => {
  // The CalDAV connector reads the responses and its protocol module builds the request bodies: they are checked as one
  // text, comments blanked (both explain the getetag lookup in prose).
  const CALDAV_PAIR = 'the CalDAV connector with its protocol module';
  // D4c-contacts: the CardDAV code moved the same way (the connector reads the responses, its protocol module builds the bodies).
  const CARDDAV_PAIR = 'the CardDAV connector with its protocol module';
  it.each([CALDAV_PAIR, CARDDAV_PAIR])('%s mentions getetag only in request bodies', (p) => {
    const pair = (files: string[]): string => files.map((f) => stripSource(src(f)).noComments).join('\n');
    const s = pair(p === CALDAV_PAIR ? ['/src/connectors/caldav/index.ts', '/src/protocols/dav/caldav.ts'] : ['/src/connectors/carddav/index.ts', '/src/protocols/dav/carddav.ts']);
    const all = s.match(/getetag(?!Of\b)/g) ?? [];              // getetagOf calls are the sanctioned path
    const inRequestBodies = s.match(/el\(NS\.DAV, 'getetag'\)/g) ?? [];
    expect(all.length).toBeGreaterThan(0);
    expect(all.length).toBe(inRequestBodies.length);
    expect(s).not.toMatch(/D\(\s*['"`]getetag/);
    expect(s).not.toMatch(/propOk\([^)]*getetag/);
    expect(s).toMatch(/getetagOf\(/);
  });

  it('multistatus.ts reads getetag exactly once, inside getetagOf', () => {
    const s = src('/src/protocols/dav/multistatus.ts');
    expect((s.match(/D\('getetag'\)/g) ?? []).length).toBe(1);
    const fn = /export function getetagOf\([^]*?\n\}/.exec(s)?.[0] ?? '';
    expect(fn).toContain("D('getetag')");
    expect(fn).toContain('strongEtag(');
  });
});
