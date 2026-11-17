// Href and resource-path validation (DESIGN §6.11, C-10, C-11, SEC-29): traversal and encoding attacks, foreign
// origins, userinfo, wrong endings, paths outside the home or collection. Nothing is ever decoded.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { decodePathId, encodePathId } from '../../../src/core/ids';
import type { DavHome } from '../../../src/protocols/dav/connector-io';
import { isValidHref, isValidPath, pathFromHref, resolveResourcePath, splitAbsoluteHref } from '../../../src/protocols/dav/href';

const cal: DavHome = { origin: 'https://p42-caldav.icloud.com', principalPath: '/123/principal/', homePath: '/123/calendars/', collectionPath: null };
const card: DavHome = { origin: 'https://p42-contacts.icloud.com', principalPath: '/123/principal/', homePath: '/123/carddavhome/', collectionPath: '/123/carddavhome/card/' };

function err(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof BridgeError) return `${e.code}:${e.detail.field ?? e.detail.reason ?? ''}`;
    return `non-bridge:${String(e)}`;
  }
  return 'ok';
}

const TRAVERSAL: readonly string[] = [
  '/123/calendars/../999/', '/123/calendars/home/../../../etc/', '/123/calendars/./home/', '/123/calendars//home/', '//evil.tld/123/',
  '/123/calendars/home/..', '/123/calendars/home/.', '/..', '/.', '/123/calendars/%2e%2e/home/', '/123/calendars/%2E%2E/home/',
  '/123/calendars/.%2e/home/', '/123/calendars/%2e./home/', '/123/calendars/%2e/home/', '/123/calendars%2fhome/', '/123/calendars%2Fhome/',
  '/123/calendars%5chome/', '/123/calendars%5Chome/', '/123/calendars\\home/', '/123/calendars/home/?x=1', '/123/calendars/home/#f',
  '/123/calendars/home/%', '/123/calendars/home/%4', '/123/calendars/home/%zz', '/123/calendars/home/%g0', '/123/calendars/ho me/',
  '/123/calendars/home\t/', '/123/calendars/home\r\n/', '/123/calendars/home\u0000/', '/123/calendars/héme/', '/123/calendars/home;x/',
  '/123/calendars/home"/', "/123/calendars/home'/", '/123/calendars/<home>/', '/123/calendars/{x}/', '/123/calendars/home|/', '/123/calendars/home^/',
  '/123/calendars/home`/', '/123/calendars/home*/', '/123/calendars/home!/', '/123/calendars/home$/', '/123/calendars/home&/', '/123/calendars/(x)/',
  '/123/calendars/[x]/', '123/calendars/home/', '', 'x', `/${'a'.repeat(2048)}`,
];

describe('isValidPath', () => {
  it.each(['/', '/123/calendars/', '/123/calendars/home/', '/123/calendars/A-B_c.d~e/', '/1/a%20b%2Bc/', '/a@b+c=d,e:f/', '/x/.../y/',
    '/x/.hidden/', '/x/a..b/', '/x/%252e%252e/', `/${'a'.repeat(2047)}`])('accepts %j', (p) => {
    expect(isValidPath(p)).toBe(true);
  });

  it.each(TRAVERSAL.map((p) => [JSON.stringify(p).slice(0, 60), p]))('rejects %s', (_l, p) => {
    expect(isValidPath(p)).toBe(false);
  });

  it('rejects non-strings', () => {
    for (const v of [null, undefined, 1, ['/a/'], { toString: () => '/a/' }]) expect(isValidPath(v as unknown as string)).toBe(false);
  });
});

describe('splitAbsoluteHref', () => {
  it('normalizes the origin (lowercase host, default port removed) and returns the raw path', () => {
    expect(splitAbsoluteHref('https://P42-CalDAV.icloud.com:443/123/A%2Bb/')).toEqual({ origin: 'https://p42-caldav.icloud.com', path: '/123/A%2Bb/' });
    expect(splitAbsoluteHref('https://p42-caldav.icloud.com/x')).toEqual({ origin: 'https://p42-caldav.icloud.com', path: '/x' });
    expect(splitAbsoluteHref('https://p42-caldav.icloud.com:8443/x')).toEqual({ origin: 'https://p42-caldav.icloud.com:8443', path: '/x' });
  });

  it('never resolves dot segments (the raw path is returned for the path rules to reject)', () => {
    expect(splitAbsoluteHref('https://h.example/a/../b')).toEqual({ origin: 'https://h.example', path: '/a/../b' });
  });

  it.each([
    'http://p42-caldav.icloud.com/x', 'HTTPS://p42-caldav.icloud.com/x', 'https://user@p42-caldav.icloud.com/x', 'https://u:p@p42-caldav.icloud.com/x',
    'https://p42-caldav.icloud.com', 'https://p42-caldav.icloud.com?x', 'https://p42-caldav.icloud.com#x', 'https://p42-caldav.icloud.com./x',
    'https://.p42-caldav.icloud.com/x', 'https://a..b/x', 'https://[::1]/x', 'https://p42-caldav.icloud.com:0/x', 'https://p42-caldav.icloud.com:0443/x',
    'https://p42-caldav.icloud.com:65536/x', 'https://p42-caldav.icloud.com:/x', 'https://p42_caldav.icloud.com/x', 'https://hé.example/x',
    '//p42-caldav.icloud.com/x', 'https:/p42-caldav.icloud.com/x', 'https:\\\\evil.tld/x', ' https://p42-caldav.icloud.com/x',
    `https://p42-caldav.icloud.com/${'a'.repeat(2048)}`,
  ])('rejects %j', (h) => {
    expect(splitAbsoluteHref(h)).toBeNull();
  });
});

describe('isValidHref', () => {
  it('accepts valid paths and https URLs with valid paths', () => {
    expect(isValidHref('/123/calendars/home/')).toBe(true);
    expect(isValidHref('https://p42-caldav.icloud.com:443/123/calendars/')).toBe(true);
    expect(isValidHref('https://anything.example/x/')).toBe(true); // origin is checked later (pathFromHref)
  });

  it.each([...TRAVERSAL.filter((p) => p.startsWith('/')), 'mailto:owner@icloud.com', 'urn:uuid:1', 'https://p42-caldav.icloud.com/a/../b/',
    'https://u@p42-caldav.icloud.com/a/', 'http://p42-caldav.icloud.com/a/', 'https://p42-caldav.icloud.com/%2e%2e/'])('rejects %j', (h) => {
    expect(isValidHref(h)).toBe(false);
  });
});

describe('pathFromHref', () => {
  it('returns a valid path unchanged (never decoded)', () => {
    expect(pathFromHref(cal, '/123/calendars/a%40b/X%20Y.ics')).toBe('/123/calendars/a%40b/X%20Y.ics');
  });

  it('accepts an absolute URL on the home origin, with or without :443', () => {
    expect(pathFromHref(cal, 'https://p42-caldav.icloud.com/123/calendars/x/')).toBe('/123/calendars/x/');
    expect(pathFromHref(cal, 'https://P42-CALDAV.icloud.com:443/123/calendars/x/')).toBe('/123/calendars/x/');
  });

  it.each([
    'https://p43-caldav.icloud.com/123/calendars/x/', 'https://caldav.icloud.com/123/calendars/x/', 'https://p42-contacts.icloud.com/123/x/',
    'https://p42-caldav.icloud.com:8443/123/calendars/x/', 'https://evil.tld/123/calendars/x/', 'https://p42-caldav.icloud.com.evil.tld/123/',
  ])('refuses the foreign origin %j (href_foreign)', (h) => {
    expect(err(() => pathFromHref(cal, h))).toBe('upstream_unavailable:href_foreign');
  });

  it.each(['/123/calendars/../x/', 'https://p42-caldav.icloud.com/123/../x/', 'https://u@p42-caldav.icloud.com/x/', 'http://p42-caldav.icloud.com/x/',
    'x/', '', '//evil.tld/x/', '/a%2fb/', 'mailto:x@y.z'])('refuses the invalid href %j (href_invalid)', (h) => {
    expect(err(() => pathFromHref(cal, h))).toBe('upstream_unavailable:href_invalid');
  });

  it('refuses a non-string', () => {
    expect(err(() => pathFromHref(cal, undefined as unknown as string))).toBe('upstream_unavailable:href_invalid');
  });
});

describe('resolveResourcePath', () => {
  it('returns home.origin + path for valid calendars, events and contacts (raw, percent-encoded)', () => {
    expect(resolveResourcePath(cal, '/123/calendars/home/', 'calendar')).toBe('https://p42-caldav.icloud.com/123/calendars/home/');
    expect(resolveResourcePath(cal, '/123/calendars/home/A%20B.ics', 'event')).toBe('https://p42-caldav.icloud.com/123/calendars/home/A%20B.ics');
    expect(resolveResourcePath(cal, '/123/calendars/home/X.ICS', 'event')).toBe('https://p42-caldav.icloud.com/123/calendars/home/X.ICS');
    expect(resolveResourcePath(card, '/123/carddavhome/card/UID-1.vcf', 'contact')).toBe('https://p42-contacts.icloud.com/123/carddavhome/card/UID-1.vcf');
  });

  it.each(TRAVERSAL.map((p) => [JSON.stringify(p).slice(0, 60), p]))('rejects %s for every kind', (_l, p) => {
    expect(err(() => resolveResourcePath(cal, p, 'calendar'))).toBe('invalid_input:calendarId');
    expect(err(() => resolveResourcePath(cal, p, 'event'))).toBe('invalid_input:eventId');
    expect(err(() => resolveResourcePath(card, p, 'contact'))).toBe('invalid_input:id');
  });

  it.each([
    ['calendar', '/123/calendars/', 'the home itself'], ['calendar', '/124/calendars/home/', 'another account'], ['calendar', '/123/calendarsX/home/', 'a sibling prefix'],
    ['calendar', '/123/calendars/home', 'no trailing slash'], ['calendar', '/123/principal/', 'outside the home'], ['calendar', 'https://p42-caldav.icloud.com/123/calendars/home/', 'an absolute URL'],
    ['event', '/123/calendars/home/x.vcf', 'the wrong ending'], ['event', '/123/calendars/home/', 'a collection'], ['event', '/123/calendars/x.ics', 'directly in the home'],
    ['event', '/123/calendars/.ics', 'only an extension in the home'], ['event', '/999/calendars/home/x.ics', 'another account'], ['event', '/123/calendars/home/x.ics/', 'a trailing slash'],
    ['event', '/123/calendars/home/x.icsx', 'an extension suffix'],
  ] as const)('%s %j is rejected (%s)', (kind, p, _why) => {
    expect(err(() => resolveResourcePath(cal, p, kind)).startsWith('invalid_input:')).toBe(true);
  });

  it.each([
    ['/123/carddavhome/other/x.vcf', 'another collection'], ['/123/carddavhome/card/sub/x.vcf', 'a nested path'], ['/123/carddavhome/card/x.ics', 'the wrong ending'],
    ['/123/carddavhome/card/', 'the collection itself'], ['/123/carddavhome/card/.vcf', 'only an extension'], ['/123/carddavhome/x.vcf', 'the home'],
  ])('contact %j is rejected (%s)', (p) => {
    expect(err(() => resolveResourcePath(card, p, 'contact'))).toBe('invalid_input:id');
  });

  it('without a known collection, a contact must still be under the home', () => {
    const noColl = { ...card, collectionPath: null };
    expect(resolveResourcePath(noColl, '/123/carddavhome/card/x.vcf', 'contact')).toBe('https://p42-contacts.icloud.com/123/carddavhome/card/x.vcf');
    expect(err(() => resolveResourcePath(noColl, '/124/carddavhome/card/x.vcf', 'contact'))).toBe('invalid_input:id');
  });

  it('fails closed (internal) on a corrupt home', () => {
    expect(err(() => resolveResourcePath({ ...cal, homePath: '/123/calendars' }, '/123/calendars/x/', 'calendar'))).toBe('internal:');
    expect(err(() => resolveResourcePath({ ...cal, homePath: '/123/../' }, '/123/../x/', 'calendar')).startsWith('invalid_input')
      || err(() => resolveResourcePath({ ...cal, homePath: '/123/../' }, '/123/x/', 'calendar')) === 'internal:').toBe(true);
    expect(err(() => resolveResourcePath(cal, '/123/calendars/home/', 'bogus' as 'calendar'))).toBe('internal:');
  });

  it('an id forged from an arbitrary path decodes (shape only) but is refused here', () => {
    for (const forged of ['/123/calendars/../../999/calendars/home/', 'https://evil.tld/123/calendars/home/', '/123/calendars/home/%2e%2e/']) {
      const id = encodePathId('k1', forged);
      const path = decodePathId('k1', id);
      expect(path).toBe(forged);
      expect(err(() => resolveResourcePath(cal, path, 'calendar'))).toBe('invalid_input:calendarId');
    }
  });
});
