// The owner-host rules (src/core/owner-host.ts): checkOwnerHost and checkOwnerUrl are the functions src/config/load.ts
// always exported (their own tests are test/unit/config/load.test.ts), and the stricter rule of web tools (S4): R2 the host
// in every spelling, R3 the deny list, R6 the header names.
import { describe, expect, it } from 'vitest';
import * as load from '../../../src/config/load';
import {
  WEB_DENIED_HEADERS, WEB_DENIED_HEADER_PREFIXES, WEB_DENIED_HOSTS, checkOwnerHost, checkOwnerUrl, checkStoredWebHost, checkWebHost,
  webHeaderNameProblem,
} from '../../../src/core/owner-host';

const OWN = 'pyramid.example.org';

describe('the owner-host rule after the move', () => {
  it('src/config/load.ts exports the very same functions', () => {
    expect(load.checkOwnerHost).toBe(checkOwnerHost);
    expect(load.checkOwnerUrl).toBe(checkOwnerUrl);
  });

  it('checkOwnerUrl: https and a good host only', () => {
    expect(checkOwnerUrl('https://dav.example.com/path', OWN)).toBeNull();
    expect(checkOwnerUrl('http://dav.example.com/', OWN)).toBe('host_invalid');
    expect(checkOwnerUrl(`https://${OWN}/`, OWN)).toBe('host_forbidden');
  });
});

describe('checkWebHost', () => {
  it('ordinary names pass', () => {
    for (const h of ['api.example.com', 'example.org', 'a-b.example.net', 'xn.example.com', 'api2.v3.example.com']) {
      expect(checkWebHost(h, OWN), h).toBeNull();
      expect(checkStoredWebHost(h), h).toBeNull();
    }
  });

  it('no IP literal in any spelling, port, userinfo, scheme, path, upper case, trailing dot, single label or non-ASCII', () => {
    for (const h of ['192.0.2.1', '192.0.513', '3221225985', '0xc0.0x0.0x2.0x1', '0300.0.2.1', '192.0.2.0x1', '[2001:db8::1]', '2001:db8::1',
      'api.example.com:443', 'user@api.example.com', 'user:pw@api.example.com', 'https://api.example.com', 'api.example.com/v1',
      'API.example.com', 'api.example.com.', 'example', '', ' api.example.com', 'api..example.com', '-a.example.com', 'b\u{fc}cher.example',
      'api.example.com\n', 'api.example.com#x', 'api.example.com?x', 'api%2eexample.com', '{host}.example.com']) {
      expect(checkWebHost(h, OWN), JSON.stringify(h)).toBe('host_invalid');
      expect(checkStoredWebHost(h), JSON.stringify(h)).toBe('host_invalid');
    }
    for (const h of [undefined, null, 42, {}, ['api.example.com']]) expect(checkWebHost(h, OWN)).toBe('host_invalid');
  });

  it('local names and workers.dev', () => {
    for (const h of ['localhost', 'a.localhost', 'printer.local', 'db.internal', '1.0.0.127.in-addr.arpa', 'x.workers.dev', 'workers.dev']) {
      expect(checkWebHost(h, OWN), h).toBe('host_forbidden');
      expect(checkStoredWebHost(h), h).toBe('host_forbidden');
    }
  });

  it('the own hostname and names under it, at save time; the read-time variant leaves that part out', () => {
    for (const h of [OWN, `a.${OWN}`]) {
      expect(checkWebHost(h, OWN), h).toBe('host_forbidden');
      expect(checkStoredWebHost(h), h).toBeNull();
    }
    expect(checkWebHost(`not${OWN}`, OWN)).toBeNull();
    expect(checkWebHost('example.org', OWN)).toBeNull();
  });

  it('a punycode label anywhere', () => {
    for (const h of ['xn--bcher-kva.example', 'api.xn--bcher-kva.example', 'example.xn--p1ai']) expect(checkWebHost(h, OWN), h).toBe('host_invalid');
  });

  it('the deny list (R3), each name and everything under it, but not a name that only ends alike', () => {
    expect(WEB_DENIED_HOSTS).toEqual(['mail.me.com', 'icloud.com', 'apple.com', 'graph.microsoft.com', 'login.microsoftonline.com',
      'outlook.office.com', 'outlook.office365.com', 'graph.microsoft.us', 'login.microsoft.com', 'login.live.com', 'icloud.com.cn',
      'gmail.googleapis.com', 'www.googleapis.com', 'oauth2.googleapis.com', 'accounts.google.com', 'cloudflare.com']);
    for (const d of WEB_DENIED_HOSTS) {
      for (const h of [d, `api.${d}`, `a.b.${d}`]) {
        expect(checkWebHost(h, OWN), h).toBe('host_denied');
        expect(checkStoredWebHost(h), h).toBe('host_denied');
      }
      expect(checkWebHost(`not${d}`, OWN), d).toBeNull();
      expect(checkWebHost(`${d}.example.com`, OWN), d).toBeNull();
    }
    expect(checkWebHost('maps.googleapis.com', OWN)).toBeNull();
  });
});

describe('webHeaderNameProblem (R6)', () => {
  it('ordinary names pass', () => {
    for (const n of ['Accept', 'X-Api-Key', 'x_api_key', 'Api-Version', 'If-Match', 'X-Forwarded', 'Secret-Token']) expect(webHeaderNameProblem(n), n).toBeNull();
  });

  it('every denied name and prefix, in any case and with underscores', () => {
    for (const n of WEB_DENIED_HEADERS) {
      for (const v of [n, n.toUpperCase(), n.replace(/-/g, '_')]) expect(webHeaderNameProblem(v), v).toBe('header_denied');
    }
    for (const p of WEB_DENIED_HEADER_PREFIXES) {
      for (const v of [`${p}x`, `${p}X`.toUpperCase(), `${p}x`.replace(/-/g, '_')]) expect(webHeaderNameProblem(v), v).toBe('header_denied');
    }
    for (const n of ['Host', 'Cookie', 'Authorization', 'Content-Type', 'Content-Length', 'Transfer-Encoding', 'X-Forwarded-For', 'X-Real-IP',
      'Proxy-Authorization', 'Sec-Fetch-Mode', 'CF-Connecting-IP', 'Origin', 'Referer', 'User-Agent', 'X-HTTP-Method-Override']) {
      expect(webHeaderNameProblem(n), n).toBe('header_denied');
    }
  });

  it('anything that is not a plain name', () => {
    for (const n of ['', 'a b', 'a:b', 'a\r\nb', 'x-\u{e9}', '-x', '_x', '{name}', 'x'.repeat(65), 7, null, undefined]) {
      expect(webHeaderNameProblem(n), JSON.stringify(n)).toBe('header_invalid');
    }
    expect(webHeaderNameProblem('x'.repeat(64))).toBeNull();
  });
});
