// 207 Multi-Status parsing (DESIGN §6.11, C-10, SEC-29): hrefs kept verbatim, invalid hrefs skipped and logged,
// status lines, propstats, and the helpers.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { hasResourceType, parseMultistatus, parseMultistatusDetailed, parseStatusLine, propHref, propOk } from '../../../src/protocols/dav/multistatus';
import { captureLogger } from '../../fakes/test-deps';

const D = (l: string): string => `{DAV:}${l}`;
const ms = (inner: string): string => `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/">${inner}</d:multistatus>`;
const resp = (href: string, inner = ''): string => `<d:response><d:href>${href}</d:href>${inner}</d:response>`;
const ps = (status: string, props: string): string => `<d:propstat><d:prop>${props}</d:prop><d:status>${status}</d:status></d:propstat>`;

describe('parseStatusLine', () => {
  it.each([
    ['HTTP/1.1 200 OK', 200], ['HTTP/1.1 404 Not Found', 404], [' HTTP/1.0 207', 207], ['HTTP/2 403 Forbidden', 403], ['\n HTTP/1.1 500 x\n', 500],
    ['HTTP/1.1 200', 200],
  ])('%j → %i', (s, n) => {
    expect(parseStatusLine(s)).toBe(n);
  });

  it.each(['', 'OK', '200', 'HTTP/1.1 20', 'HTTP/1.1 2000 x', 'HTTP/1.1 abc', 'HTTPS/1.1 200 OK', 'HTTP/11 200', 'HTTP/1.1200 OK'])('%j → null', (s) => {
    expect(parseStatusLine(s)).toBeNull();
  });
});

describe('parseMultistatus', () => {
  it('parses responses, statuses and propstats; keeps hrefs verbatim (trimmed, never decoded)', () => {
    const { log, records } = captureLogger();
    const rs = parseMultistatus(ms(
      resp(' /123/calendars/a%40b/ ', ps('HTTP/1.1 200 OK', '<d:displayname>A &amp; B</d:displayname><d:resourcetype><d:collection/><c:calendar/></d:resourcetype>')
        + ps('HTTP/1.1 404 Not Found', '<cs:getctag/>'))
      + resp('/123/calendars/x.ics', '<d:status>HTTP/1.1 404 Not Found</d:status>')
      + resp('https://p42-caldav.icloud.com:443/123/calendars/y%2Bz.ics', ps('HTTP/1.1 200 OK', '<d:getetag>"e1"</d:getetag>')),
    ), log);
    expect(rs.map((r) => [r.href, r.status, r.propstats.map((p) => p.status)])).toEqual([
      ['/123/calendars/a%40b/', null, [200, 404]],
      ['/123/calendars/x.ics', 404, []],
      ['https://p42-caldav.icloud.com:443/123/calendars/y%2Bz.ics', null, [200]],
    ]);
    expect(propOk(rs[0]!, D('displayname'))!.text).toBe('A & B');
    expect(propOk(rs[0]!, '{http://calendarserver.org/ns/}getctag')).toBeNull();
    expect(hasResourceType(rs[0]!, '{urn:ietf:params:xml:ns:caldav}calendar')).toBe(true);
    expect(hasResourceType(rs[0]!, '{http://calendarserver.org/ns/}shared')).toBe(false);
    expect(propOk(rs[2]!, D('getetag'))!.text).toBe('"e1"');
    expect(records()).toEqual([]);
  });

  it('skips (and logs once with a count) every response whose href is invalid; never fatal', () => {
    const { log, records, lines } = captureLogger();
    const bad = ['/123/calendars/../secret/', '/123/%2e%2e/x/', '//evil.tld/x/', 'https://u:p@evil.tld/x/', 'http://p42-caldav.icloud.com/x/',
      'mailto:owner@icloud.com', '', '/a b/', '/a?x', '/a\\b/', '/a/%2F/', 'x/y'];
    const rs = parseMultistatus(ms(bad.map((h) => resp(h)).join('') + resp('/ok/') + '<d:response><d:status>HTTP/1.1 200 OK</d:status></d:response>'), log);
    expect(rs.map((r) => r.href)).toEqual(['/ok/']);
    expect(records()).toEqual([{ level: 'warn', event: 'upstream', reason: 'href_skipped', count: bad.length + 1 }]);
    expect(lines.join('')).not.toMatch(/evil|secret|owner/);
  });

  it('uses the first href of a response', () => {
    const rs = parseMultistatus(ms('<d:response><d:href>/a/</d:href><d:href>/b/</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>'), captureLogger().log);
    expect(rs.map((r) => r.href)).toEqual(['/a/']);
  });

  it('a propstat without a parseable status counts as status 0 (never success)', () => {
    const rs = parseMultistatus(ms(resp('/a/', '<d:propstat><d:prop><d:displayname>x</d:displayname></d:prop></d:propstat>'
      + '<d:propstat><d:prop><d:getetag>e</d:getetag></d:prop><d:status>garbage</d:status></d:propstat>')), captureLogger().log);
    expect(rs[0]!.propstats.map((p) => p.status)).toEqual([0, 0]);
    expect(propOk(rs[0]!, D('displayname'))).toBeNull();
    expect(propOk(rs[0]!, D('getetag'))).toBeNull();
  });

  it('a prop reported in both a 404 and a 200 propstat resolves to the 200 one; duplicates keep the first', () => {
    const rs = parseMultistatus(ms(resp('/a/', ps('HTTP/1.1 404 Not Found', '<d:displayname>bad</d:displayname>')
      + ps('HTTP/1.1 200 OK', '<d:displayname>good</d:displayname><d:displayname>dup</d:displayname>'))), captureLogger().log);
    expect(propOk(rs[0]!, D('displayname'))!.text).toBe('good');
  });

  it('ignores a look-alike namespace (a prop that is not really DAV:)', () => {
    const rs = parseMultistatus('<d:multistatus xmlns:d="DAV:" xmlns:e="DAV:x"><d:response><d:href>/a/</d:href>'
      + '<d:propstat><d:prop><e:resourcetype><d:collection/></e:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>', captureLogger().log);
    expect(propOk(rs[0]!, D('resourcetype'))).toBeNull();
    expect(hasResourceType(rs[0]!, D('collection'))).toBe(false);
  });

  it('accepts the iCloud default-namespace style', () => {
    const rs = parseMultistatus('<multistatus xmlns="DAV:"><response><href>/123/principal/</href><propstat><prop><current-user-principal><href>/123/principal/</href>'
      + '</current-user-principal></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>', captureLogger().log);
    expect(propHref(propOk(rs[0]!, D('current-user-principal')))).toBe('/123/principal/');
  });

  it('an empty multistatus yields no responses', () => {
    expect(parseMultistatus('<d:multistatus xmlns:d="DAV:"/>', captureLogger().log)).toEqual([]);
  });

  it.each([
    ['a non-multistatus root', '<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>', 'xml_unexpected'],
    ['an un-namespaced multistatus', '<multistatus><response><href>/a/</href></response></multistatus>', 'xml_unexpected'],
    ['HTML', '<html><body>503</body></html>', 'xml_unexpected'],
    ['a DOCTYPE', '<!DOCTYPE x><d:multistatus xmlns:d="DAV:"/>', 'xml_rejected'],
    ['malformed XML', '<d:multistatus xmlns:d="DAV:">', 'xml_invalid'],
    ['an empty body', '', 'xml_invalid'],
  ])('rejects %s', (_l, body, why) => {
    let e: unknown;
    try { parseMultistatus(body, captureLogger().log); } catch (x) { e = x; }
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).code).toBe('upstream_unavailable');
    expect((e as BridgeError).detail.reason).toBe(why);
  });
});

describe('parseMultistatusDetailed (additive)', () => {
  it('returns the same responses as parseMultistatus plus the top-level sync-token', () => {
    const body = ms(`${resp('/a/', ps('HTTP/1.1 200 OK', '<d:getetag>"1"</d:getetag>'))}<d:sync-token> https://x.example/sync/7 </d:sync-token>`);
    const d = parseMultistatusDetailed(body, captureLogger().log);
    expect(d.syncToken).toBe('https://x.example/sync/7');
    expect(d.responses.map((r) => r.href)).toEqual(parseMultistatus(body, captureLogger().log).map((r) => r.href));
  });

  it('ignores a sync-token nested inside a response or in another namespace', () => {
    expect(parseMultistatusDetailed(ms(resp('/a/', ps('HTTP/1.1 200 OK', '<d:sync-token>inner</d:sync-token>'))), captureLogger().log).syncToken).toBeNull();
    expect(parseMultistatusDetailed('<d:multistatus xmlns:d="DAV:" xmlns:x="urn:x"><x:sync-token>t</x:sync-token></d:multistatus>', captureLogger().log).syncToken).toBeNull();
  });

  it('null for absent, empty, over-long or control-character tokens; the first token wins', () => {
    const tok = (t: string): string | null => parseMultistatusDetailed(ms(`<d:sync-token>${t}</d:sync-token>`), captureLogger().log).syncToken;
    expect(parseMultistatusDetailed(ms(''), captureLogger().log).syncToken).toBeNull();
    expect(tok('')).toBeNull();
    expect(tok('   ')).toBeNull();
    expect(tok('a&#9;b')).toBeNull();
    expect(tok('a&#127;b')).toBeNull();
    expect(tok('x'.repeat(4097))).toBeNull();
    expect(tok('x'.repeat(4096))).toBe('x'.repeat(4096));
    expect(parseMultistatusDetailed(ms('<d:sync-token>one</d:sync-token><d:sync-token>two</d:sync-token>'), captureLogger().log).syncToken).toBe('one');
  });

  it('rejects the same hostile bodies as parseMultistatus', () => {
    for (const body of ['<!DOCTYPE x><d:multistatus xmlns:d="DAV:"/>', '<d:error xmlns:d="DAV:"/>', '']) {
      expect(() => parseMultistatusDetailed(body, captureLogger().log)).toThrow(BridgeError);
    }
  });
});

describe('propHref', () => {
  it('returns the trimmed text of the first DAV:href child, else null', () => {
    const rs = parseMultistatus(ms(resp('/a/', ps('HTTP/1.1 200 OK', '<c:calendar-home-set><d:href> https://p42-caldav.icloud.com:443/1/calendars/ </d:href><d:href>/2/</d:href></c:calendar-home-set>'
      + '<d:current-user-principal><d:unauthenticated/></d:current-user-principal><d:owner><d:href>  </d:href></d:owner>'))), captureLogger().log);
    expect(propHref(propOk(rs[0]!, '{urn:ietf:params:xml:ns:caldav}calendar-home-set'))).toBe('https://p42-caldav.icloud.com:443/1/calendars/');
    expect(propHref(propOk(rs[0]!, D('current-user-principal')))).toBeNull();
    expect(propHref(propOk(rs[0]!, D('owner')))).toBeNull();
    expect(propHref(null)).toBeNull();
  });
});
