// The owner-host rules (src/core/owner-host.ts): checkOwnerHost and checkOwnerUrl are the functions src/config/load.ts
// always exported (their own tests are test/unit/config/load.test.ts), and the stricter rule of web tools (S4): R2 the host
// in every spelling, R3 the deny list, R6 the header names.
import { describe, expect, it } from 'vitest';
import * as load from '../../../src/config/load';
import {
  WEB_DENIED_HEADERS, WEB_DENIED_HEADER_PREFIXES, WEB_DENIED_HOSTS, checkOwnerHost, checkOwnerUrl, checkProviderHost, checkProviderRoot, checkStoredWebHost, checkWebHost,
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

describe('checkProviderHost (S5a: the servers of an account at another provider)', () => {
  it('ordinary mail and DAV hosts pass', () => {
    for (const h of ['mail.example.org', 'imap.example.com', 'dav.example.net', 'a.b.c.example.org', 'imap-mail.example.com']) expect(checkProviderHost(h, OWN), h).toBeNull();
    // Only the API, sign-in and mail hosts of Google and Microsoft are refused: a name that only ends alike is not one.
    for (const h of ['imap.notgmail.com', 'example.googleapis.com', 'smtp.example-outlook.com', 'imap.gmail.com.example.org',
      'mail.office365.example.com']) expect(checkProviderHost(h, OWN), h).toBeNull();
  });

  it('Google\'s and Microsoft\'s mail servers are refused (IMAP and SMTP): one message can sit in several folders there', () => {
    for (const h of ['gmail.com', 'imap.gmail.com', 'smtp.gmail.com', 'googlemail.com', 'imap.googlemail.com', 'smtp.googlemail.com',
      'outlook.com', 'imap-mail.outlook.com', 'smtp-mail.outlook.com', 'office365.com', 'outlook.office365.com', 'smtp.office365.com']) {
      expect(checkProviderHost(h, OWN), h).toBe('host_denied');
    }
    // The web tools' list is its own and unchanged.
    for (const h of ['imap.gmail.com', 'smtp.office365.com', 'imap-mail.outlook.com']) expect(checkWebHost(h, OWN), h).toBeNull();
  });

  it('no IP literal in any spelling, no port, user name, scheme or path, no single label', () => {
    for (const h of ['127.0.0.1', '127.1', '0x7f.0x1', '017700000001', '2130706433', '10.0.0.0x1', '[::1]', '::1', 'mail.example.org:993', 'me@mail.example.org',
      'https://mail.example.org', 'mail.example.org/', 'mail.example.org.', 'Mail.Example.org', ' mail.example.org', 'mail', '', 'm\u{e4}il.example.org',
      'xn--mil-qla.example.org', 'mail.xn--p1ai', 7, null, undefined, {}]) {
      expect(checkProviderHost(h, OWN), JSON.stringify(h)).toBe('host_invalid');
    }
  });

  it('not the gateway itself, not a local name', () => {
    for (const h of [OWN, `imap.${OWN}`, 'localhost', 'mail.localhost', 'nas.local', 'mail.internal', '1.0.0.127.in-addr.arpa', 'x.workers.dev']) {
      expect(checkProviderHost(h, OWN), h).toBe('host_forbidden');
    }
    expect(checkProviderHost(OWN, '')).toBeNull();   // the read-time validation knows no own name
  });

  it('Apple\'s hosts are the iCloud choice\'s; the rest of the web tools\' list is denied, but for Cloudflare', () => {
    for (const h of ['imap.mail.me.com', 'mail.me.com', 'caldav.icloud.com', 'icloud.com', 'icloud.com.cn', 'appleid.apple.com']) expect(checkProviderHost(h, OWN), h).toBe('host_is_icloud');
    for (const d of WEB_DENIED_HOSTS) {
      const want = d === 'cloudflare.com' ? null : /(^|\.)(me\.com|icloud\.com|icloud\.com\.cn|apple\.com)$/.test(d) ? 'host_is_icloud' : 'host_denied';
      expect(checkProviderHost(d, OWN), d).toBe(want);
      expect(checkProviderHost(`x.${d}`, OWN), d).toBe(want);
    }
  });
});

describe('checkProviderRoot (S5a: the address of a DAV service)', () => {
  it('https, a good host and a clean path', () => {
    for (const u of ['https://dav.example.net/', 'https://dav.example.net/remote.php/dav', 'https://dav.example.net/a%20b/~me/', 'https://dav.example.net/user@example.org/']) {
      expect(checkProviderRoot(u, OWN), u).toBeNull();
    }
  });

  it('anything else is host_invalid', () => {
    for (const u of ['http://dav.example.net/', 'https://dav.example.net', 'dav.example.net', 'https://dav.example.net:443/', 'https://dav.example.net:8443/', 'https://me@dav.example.net/',
      'https://me:pw@dav.example.net/', 'https://dav.example.net/?x=1', 'https://dav.example.net/#x', 'https://dav.example.net/a/../b', 'https://dav.example.net/./a',
      'https://dav.example.net/%2e%2e/b', 'https://dav.example.net//a', 'https://dav.example.net/a%2Fb', 'https://dav.example.net/a%5cb', 'https://dav.example.net/a\\b',
      'https://dav.example.net/a%00', 'https://dav.example.net/a b', 'https://dav.example.net/\u{e4}', 'https://10.0.0.1/', 'https://[::1]/', 'HTTPS://dav.example.net/', '', null, 5]) {
      expect(checkProviderRoot(u, OWN), JSON.stringify(u)).toBe('host_invalid');
    }
  });

  it('the host rule\'s own answers come through', () => {
    expect(checkProviderRoot(`https://${OWN}/dav/`, OWN)).toBe('host_forbidden');
    expect(checkProviderRoot('https://caldav.icloud.com/', OWN)).toBe('host_is_icloud');
    expect(checkProviderRoot('https://www.googleapis.com/caldav/', OWN)).toBe('host_denied');
  });
});
