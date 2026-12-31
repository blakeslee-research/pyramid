// Where an account's password may go (Run 2, S5a; src/core/provider-endpoints.ts): the text a sealed password is bound to, the
// one socket per mail service, and the hosts of a DAV service.
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import { DAV_HOST_RE, TCP_TARGETS } from '../../../src/core/egress';
import {
  ICLOUD_PANEL_LOGIN, ICLOUD_SERVERS, davHostAllowed, endpointsHash, endpointsText, tcpTargetOf, type PasswordOwner, type ProviderEndpoints,
} from '../../../src/core/provider-endpoints';
import { canonicalJson } from '../../../src/settings/canonical';

const E: ProviderEndpoints = {
  kind: 'standard', user: 'me@example.org', smtpUser: null,
  mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465 },
  calendar: { root: 'https://dav.example.net/cal/', hosts: ['p2.example.net', 'p1.example.net'] },
  contacts: { root: 'https://cards.example.net/', hosts: [] },
};
const owner = (over: Partial<ProviderEndpoints> = {}): PasswordOwner => ({ account: 'box', endpoints: { ...E, ...over } });
const APPLE = owner({ kind: 'icloud', mail: ICLOUD_SERVERS.mail, calendar: ICLOUD_SERVERS.calendar, contacts: ICLOUD_SERVERS.contacts });

describe('endpointsText and endpointsHash', () => {
  it('is the canonical JSON of every host, port and user name (pinned: a change makes every stored password unopenable)', async () => {
    const text = '{"calendar":{"hosts":["p1.example.net","p2.example.net"],"root":"https://dav.example.net/cal/"},'
      + '"contacts":{"hosts":[],"root":"https://cards.example.net/"},"kind":"standard",'
      + '"mail":{"imapHost":"imap.example.org","smtpHost":"smtp.example.org","smtpPort":465},"smtpUser":null,"user":"me@example.org"}';
    expect(endpointsText(E)).toBe(text);
    expect(canonicalJson(JSON.parse(text))).toBe(text);
    expect(await endpointsHash(E)).toBe(await sha256Hex(text));
  });

  it('does not depend on the order or repeats of the extra hosts, nor on members it does not know', () => {
    const calendar = { root: 'https://dav.example.net/cal/', hosts: ['p1.example.net', 'p2.example.net', 'p1.example.net'], ops: { read: true } };
    expect(endpointsText({ ...E, calendar })).toBe(endpointsText(E));
    expect(endpointsText({ ...E, mail: { ...E.mail!, folders: {} } as never })).toBe(endpointsText(E));
  });

  it('changes with every single part', () => {
    const others: Partial<ProviderEndpoints>[] = [
      { kind: 'icloud' }, { user: 'other' }, { smtpUser: 'sender' }, { mail: null }, { calendar: null }, { contacts: null },
      { mail: { ...E.mail!, imapHost: 'imap2.example.org' } }, { mail: { ...E.mail!, smtpHost: 'smtp2.example.org' } }, { mail: { ...E.mail!, smtpPort: 587 } },
      { calendar: { ...E.calendar!, root: 'https://dav.example.net/' } }, { calendar: { ...E.calendar!, hosts: ['p1.example.net'] } },
      { contacts: { ...E.contacts!, hosts: ['p1.example.net'] } },
    ];
    expect(new Set([endpointsText(E), ...others.map((o) => endpointsText({ ...E, ...o }))]).size).toBe(others.length + 1);
  });
});

describe('tcpTargetOf', () => {
  it('IMAP is 993 with TLS from the start; SMTP 465 with TLS from the start or 587 with STARTTLS', () => {
    expect(tcpTargetOf(owner(), 'imap')).toEqual({ hostname: 'imap.example.org', port: 993, secureTransport: 'on' });
    expect(tcpTargetOf(owner(), 'smtp')).toEqual({ hostname: 'smtp.example.org', port: 465, secureTransport: 'on' });
    expect(tcpTargetOf(owner({ mail: { ...E.mail!, smtpPort: 587 } }), 'smtp')).toEqual({ hostname: 'smtp.example.org', port: 587, secureTransport: 'starttls' });
  });

  it('nothing without a mail service, for another port or for another service', () => {
    expect(tcpTargetOf(owner({ mail: null }), 'imap')).toBeNull();
    expect(tcpTargetOf(owner({ mail: { ...E.mail!, smtpPort: 25 as never } }), 'smtp')).toBeNull();
    expect(tcpTargetOf(owner(), 'pop3' as never)).toBeNull();
  });

  it('an Apple Account goes to Apple\'s servers whatever the object says, the same ones the egress has for iCloud', () => {
    for (const mail of [ICLOUD_SERVERS.mail, E.mail]) {
      expect(tcpTargetOf(owner({ kind: 'icloud', mail }), 'imap')).toEqual(TCP_TARGETS.imap);
      expect(tcpTargetOf(owner({ kind: 'icloud', mail }), 'smtp')).toEqual(TCP_TARGETS.smtp);
    }
    expect(tcpTargetOf(ICLOUD_PANEL_LOGIN, 'imap')).toEqual(TCP_TARGETS.imap);
  });
});

describe('davHostAllowed', () => {
  it('the root\'s host and the service\'s own extra hosts, exactly', () => {
    for (const h of ['dav.example.net', 'p1.example.net', 'p2.example.net']) expect(davHostAllowed(owner(), 'caldav', h), h).toBe(true);
    for (const h of ['cards.example.net', 'example.net', 'x.dav.example.net', 'DAV.example.net', 'dav.example.net:443', 'dav.example.net.', '', 'imap.example.org']) {
      expect(davHostAllowed(owner(), 'caldav', h), h).toBe(false);
    }
    // The other service's hosts are not this one's.
    expect(davHostAllowed(owner(), 'carddav', 'cards.example.net')).toBe(true);
    expect(davHostAllowed(owner(), 'carddav', 'p1.example.net')).toBe(false);
  });

  it('nothing for a service the account has not, or a root that is no https address', () => {
    expect(davHostAllowed(owner({ calendar: null }), 'caldav', 'dav.example.net')).toBe(false);
    expect(davHostAllowed(owner({ calendar: { root: 'http://dav.example.net/', hosts: [] } }), 'caldav', 'dav.example.net')).toBe(false);
    expect(davHostAllowed(owner({ calendar: { root: 'nonsense', hosts: [] } }), 'caldav', 'dav.example.net')).toBe(false);
  });

  it('an Apple Account: the entry host and the partitions of that service only', () => {
    for (const o of [APPLE, ICLOUD_PANEL_LOGIN]) {
      for (const h of ['caldav.icloud.com', 'p42-caldav.icloud.com']) {
        expect(davHostAllowed(o, 'caldav', h), h).toBe(true);
        expect(davHostAllowed(o, 'carddav', h), h).toBe(false);
        expect(DAV_HOST_RE.test(h)).toBe(true);
      }
      for (const h of ['contacts.icloud.com', 'p7-contacts.icloud.com']) {
        expect(davHostAllowed(o, 'carddav', h), h).toBe(true);
        expect(davHostAllowed(o, 'caldav', h), h).toBe(false);
      }
      for (const h of ['www.icloud.com', 'p1234-caldav.icloud.com', 'caldav.icloud.com.example.org', 'dav.example.net']) expect(davHostAllowed(o, 'caldav', h), h).toBe(false);
    }
  });
});

describe('the constants', () => {
  it('are frozen; iCloud\'s own login has no user name', () => {
    expect(ICLOUD_PANEL_LOGIN.account).toBe('icloud');
    expect(ICLOUD_PANEL_LOGIN.endpoints.user).toBe('');
    for (const o of [ICLOUD_PANEL_LOGIN, ICLOUD_PANEL_LOGIN.endpoints, ICLOUD_SERVERS, ICLOUD_SERVERS.mail, ICLOUD_SERVERS.calendar, ICLOUD_SERVERS.calendar.hosts]) {
      expect(Object.isFrozen(o)).toBe(true);
    }
  });
});
