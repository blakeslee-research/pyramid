// Connectivity test for the integration harness itself (DESIGN §10.4): proves node-transport.ts + test-egress.ts can reach
// the local Dovecot (implicit TLS), the submission server (STARTTLS + AUTH PLAIN) and Radicale (authenticated PROPFIND),
// using raw protocol lines and the shared src/dav client — not the product's IMAP/SMTP clients, which are tested in
// imap.itest.ts / smtp.itest.ts. Requires the servers to be running (test/integration/README.md).
import { readdirSync, readFileSync } from 'node:fs';
import net from 'node:net';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { discoverHome as discoverFrozen } from '../oracle/dav-discovery-head'; // D6c: the discovery module is deleted; its frozen copy serves this test
import { StreamReader, StreamWriter, type ByteTransport } from '../../src/core/transport';
import { createNodeConnect } from './node-transport';
import { createIntegrationContext, createTestEgress, loadEndpoints, type Endpoints, type IntegrationContext } from './test-egress';

const decoder = new TextDecoder();
const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64');
const plainAuth = (user: string, pw: string): string => b64(`\0${user}\0${pw}`);

/** A line-oriented text session over a ByteTransport (the same StreamReader/StreamWriter the product clients use). */
class Session {
  constructor(public t: ByteTransport, private r = new StreamReader(t.readable, { maxLineBytes: 65_536 }), private w = new StreamWriter(t.writable)) {}
  async line(): Promise<string> { return decoder.decode(await this.r.readLine(10_000)); }
  send(s: string): Promise<void> { return this.w.write(s + '\r\n'); }
  /** IMAP: sends `tag cmd`, returns every line up to and including the tagged completion. */
  async imap(tag: string, cmd: string): Promise<string[]> {
    await this.send(`${tag} ${cmd}`);
    const out: string[] = [];
    for (;;) {
      const l = await this.line();
      out.push(l);
      if (l.startsWith(`${tag} `)) return out;
    }
  }
  /** SMTP: one (possibly multi-line) reply; returns [code, lines]. */
  async reply(): Promise<{ code: number; lines: string[] }> {
    const lines: string[] = [];
    for (;;) {
      const l = await this.line();
      lines.push(l);
      if (/^\d{3} /.test(l) || /^\d{3}$/.test(l)) return { code: Number(l.slice(0, 3)), lines };
      if (!/^\d{3}-/.test(l)) throw new Error(`malformed SMTP reply line: ${l}`);
    }
  }
  /** STARTTLS hand-over: release both locks, upgrade, re-wrap (DESIGN §9.2). */
  upgrade(): Session {
    this.r.release();
    this.w.release();
    if (this.t.startTls === undefined) throw new Error('transport has no startTls');
    return new Session(this.t.startTls());
  }
  async close(): Promise<void> {
    try { this.r.release(); } catch { /* buffered data left over: just close */ }
    this.w.release();
    await this.t.close();
  }
}

let ep: Endpoints;
let ctx: IntegrationContext;

beforeAll(() => {
  ep = loadEndpoints();           // throws with instructions when the servers are not up
  ctx = createIntegrationContext({ endpoints: ep });
});

describe('IMAP over implicit TLS (Dovecot)', () => {
  it.each([['move'], ['nomove']] as const)('greeting, CAPABILITY, AUTHENTICATE PLAIN and LIST on the %s profile', async (profile) => {
    const egress = createTestEgress(ep, { imap: profile });
    const s = new Session(await egress.openTcp('imap', 10_000));
    try {
      expect(await s.line()).toMatch(/^\* OK /);                                   // greeting, over verified TLS
      const caps = await s.imap('a1', 'CAPABILITY');
      expect(caps.find((l) => l.startsWith('* CAPABILITY'))).toMatch(/IMAP4rev1.*AUTH=PLAIN|AUTH=PLAIN.*IMAP4rev1/);
      expect(caps.at(-1)).toMatch(/^a1 OK/);

      const { imap: cred } = ctx.credentials;
      const login = await s.imap('a2', `AUTHENTICATE PLAIN ${plainAuth(cred.user, cred.password)}`);
      expect(login.at(-1)).toMatch(/^a2 OK/);
      // Capabilities after login (the product reads `[CAPABILITY …]` from the OK, else asks again; Dovecot 2.4 takes the second path).
      const postCaps = [...login, ...(await s.imap('a2b', 'CAPABILITY'))].filter((l) => /^\* CAPABILITY|^a2 OK \[CAPABILITY/.test(l)).join('\n');
      expect(postCaps).toContain('UIDPLUS');
      if (profile === 'move') expect(postCaps).toMatch(/ MOVE( |\]|$)/m); else expect(postCaps).not.toMatch(/ MOVE( |\]|$)/m);

      const list = await s.imap('a3', 'LIST "" "*"');
      const names = list.filter((l) => l.startsWith('* LIST ')).map((l) => l.replace(/^\* LIST \([^)]*\) "[^"]*" /, '').replace(/^"|"$/g, ''));
      expect(names).toEqual(expect.arrayContaining(['INBOX', 'Sent Messages', 'Deleted Messages', 'Drafts', 'Junk', 'Archive']));

      const status = await s.imap('a4', 'STATUS "Sent Messages" (MESSAGES UIDVALIDITY)');
      expect(status.find((l) => l.startsWith('* STATUS'))).toMatch(/MESSAGES 1[ )]/);
      expect((await s.imap('a5', 'LOGOUT')).at(-1)).toMatch(/^a5 OK/);
    } finally {
      await s.close();
    }
  });

  it('rejects a wrong password with a tagged NO', async () => {
    const s = new Session(await ctx.egress.openTcp('imap', 10_000));
    try {
      await s.line();
      const res = await s.imap('b1', `AUTHENTICATE PLAIN ${plainAuth(ctx.credentials.imap.user, 'definitely-wrong')}`);
      expect(res.at(-1)).toMatch(/^b1 NO /);
    } finally {
      await s.close();
    }
  });

  it('verifies the server certificate: without the harness CA the TLS handshake fails', async () => {
    const connect = createNodeConnect({});   // system trust store only; the harness CA is not in it
    const t = connect({ hostname: '127.0.0.1', port: ep.imap.port }, { secureTransport: 'on', allowHalfOpen: false });
    await expect(t.opened).rejects.toThrow(/self[- ]signed|unable to (get|verify)|certificate/i);
    await t.close();
  });

  it('refuses to connect to a non-loopback host', () => {
    const connect = createNodeConnect({ caPath: ep.tls.caPath });
    expect(() => connect({ hostname: 'imap.mail.me.com', port: 993 }, { secureTransport: 'on', allowHalfOpen: false })).toThrow(/non-loopback/);
  });
});

describe('node-transport socket semantics (ephemeral local server, no harness servers needed)', () => {
  const plainOpen = { secureTransport: 'starttls', allowHalfOpen: false } as const;
  const listen = (handler: (c: net.Socket) => void): Promise<{ server: net.Server; port: number }> =>
    new Promise((resolve) => {
      const server = net.createServer({ allowHalfOpen: true }, handler);
      server.listen(0, '127.0.0.1', () => resolve({ server, port: (server.address() as net.AddressInfo).port }));
    });

  it('a refused connection rejects `opened` instead of hanging', async () => {
    const { server, port } = await listen(() => undefined);
    await new Promise<void>((r) => server.close(() => r()));   // the port is now closed
    const t = createNodeConnect({})({ hostname: '127.0.0.1', port }, plainOpen);
    await expect(t.opened).rejects.toThrow(/ECONNREFUSED/);
  });

  it('writable.close() half-closes (FIN) while the readable keeps delivering; close() settles `closed`', async () => {
    let received = '';
    const { server, port } = await listen((c) => {
      c.on('data', (d) => { received += d.toString(); });
      c.on('end', () => { c.end('bye'); });          // answer only after the client's FIN
    });
    try {
      const t = createNodeConnect({})({ hostname: '127.0.0.1', port }, plainOpen);
      await t.opened;
      const w = t.writable.getWriter();
      await w.write(new TextEncoder().encode('hello'));
      await w.close();
      const r = t.readable.getReader();
      let got = '';
      for (;;) {
        const { done, value } = await r.read();
        if (done) break;
        got += decoder.decode(value);
      }
      expect(got).toBe('bye');
      expect(received).toBe('hello');
      await t.closed;
      await t.close();
    } finally {
      server.close();
    }
  });

  it('an idle timeout surfaces as a stream error', async () => {
    const { server, port } = await listen(() => undefined);   // accepts and stays silent
    try {
      const t = createNodeConnect({ idleTimeoutMs: 200 })({ hostname: '127.0.0.1', port }, plainOpen);
      await t.opened;
      await expect(t.readable.getReader().read()).rejects.toThrow(/idle timeout/);
      await t.close();
    } finally {
      server.close();
    }
  });

  it('close() ends a live connection and `closed` resolves', async () => {
    const { server, port } = await listen(() => undefined);
    try {
      const t = createNodeConnect({})({ hostname: '127.0.0.1', port }, plainOpen);
      await t.opened;
      await t.close();
      await t.closed;
    } finally {
      server.close();
    }
  });
});

describe('SMTP submission (STARTTLS + AUTH PLAIN)', () => {
  it('greeting, EHLO, STARTTLS, EHLO with AUTH PLAIN, authenticated delivery to a local mailbox', async () => {
    const { smtp: cred } = ctx.credentials;
    let s = new Session(await ctx.egress.openTcp('smtp', 10_000));
    const messageId = `harness-${Date.now()}-${Math.random().toString(36).slice(2)}@itest.example`;
    try {
      const greeting = await s.reply();
      expect(greeting.code).toBe(220);

      await s.send('EHLO bridge.test');
      const ehlo1 = await s.reply();
      expect(ehlo1.code).toBe(250);
      expect(ehlo1.lines.join('\n')).toMatch(/STARTTLS/);
      expect(ehlo1.lines.join('\n')).not.toMatch(/AUTH/);                          // never offered in clear

      await s.send('STARTTLS');
      expect((await s.reply()).code).toBe(220);
      s = s.upgrade();

      await s.send('EHLO bridge.test');
      const ehlo2 = await s.reply();
      expect(ehlo2.code).toBe(250);
      expect(ehlo2.lines.join('\n')).toMatch(/AUTH[ =].*PLAIN/);
      expect(ehlo2.lines.join('\n')).toMatch(/SIZE 28319744/);

      await s.send('AUTH PLAIN ' + plainAuth(cred.user, 'wrong-password'));
      expect((await s.reply()).code).toBe(535);
      await s.send('AUTH PLAIN ' + plainAuth(cred.user, cred.password));
      expect((await s.reply()).code).toBe(235);

      const body =
        `From: ${ep.accounts.owner.address}\r\nTo: ${ep.accounts.friend.address}\r\nSubject: Harness delivery test\r\n` +
        `Message-ID: <${messageId}>\r\nDate: Wed, 11 Nov 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n` +
        'Sent by harness.itest.ts.\r\n..a line that starts with a dot (dot-stuffed on the wire)\r\n';
      await s.send(`MAIL FROM:<${ep.accounts.owner.address}>`);
      expect((await s.reply()).code).toBe(250);
      await s.send(`RCPT TO:<${ep.accounts.friend.address}>`);
      expect((await s.reply()).code).toBe(250);
      await s.send('DATA');
      expect((await s.reply()).code).toBe(354);
      await s.send(body + '.');
      expect((await s.reply()).code).toBe(250);
      await s.send('QUIT');
      expect((await s.reply()).code).toBe(221);
    } finally {
      await s.close();
    }

    // The sink captured it (outbox) ...
    const files = readdirSync(ep.smtp.outboxDir).filter((f) => f.endsWith('.json'));
    const metas = files.map((f) => JSON.parse(readFileSync(join(ep.smtp.outboxDir, f), 'utf8')) as { file: string; mailFrom: string; rcptTos: string[]; authUser: string | null; tls: boolean });
    const mine = metas.find((m) => readFileSync(join(ep.smtp.outboxDir, m.file), 'utf8').includes(messageId));
    expect(mine).toBeDefined();
    expect(mine).toMatchObject({ mailFrom: ep.accounts.owner.address, rcptTos: [ep.accounts.friend.address], authUser: cred.user, tls: true });

    // ... and delivered it into the friend's Dovecot INBOX, readable over IMAP.
    const friend = ep.accounts.friend;
    const imap = new Session(await ctx.egress.openTcp('imap', 10_000));
    try {
      await imap.line();
      expect((await imap.imap('c1', `AUTHENTICATE PLAIN ${plainAuth(friend.imapUser, friend.password)}`)).at(-1)).toMatch(/^c1 OK/);
      expect((await imap.imap('c2', 'EXAMINE INBOX')).at(-1)).toMatch(/^c2 OK/);
      const search = await imap.imap('c3', `UID SEARCH HEADER Message-ID "${messageId}"`);
      expect(search.find((l) => l.startsWith('* SEARCH'))).toMatch(/^\* SEARCH \d+/);
      await imap.imap('c4', 'LOGOUT');
    } finally {
      await imap.close();
    }
  });
});

describe('CalDAV / CardDAV over Node fetch (Radicale) through the pinned-host seam', () => {
  const principalBody =
    '<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>';
  const propfind = (egress: ReturnType<typeof createTestEgress>, service: 'caldav' | 'carddav', url: string) =>
    egress.davFetch({
      service, method: 'PROPFIND', url, headers: { Depth: '0', 'Content-Type': 'application/xml; charset=utf-8' },
      body: principalBody, timeoutMs: 15_000, maxResponseBytes: 1_000_000,
    });

  it('authenticated PROPFIND for current-user-principal returns 207 (both pretend iCloud hosts)', async () => {
    for (const [service, url] of [['caldav', 'https://caldav.icloud.com/'], ['carddav', 'https://contacts.icloud.com/']] as const) {
      const res = await propfind(ctx.egress, service, url);
      expect(res.status).toBe(207);
      expect(res.finalUrl).toBe(url);                                              // the client keeps seeing the pinned host
      expect(res.body).toContain('current-user-principal');
      expect(res.body).toContain(ep.dav.principalPath);
    }
  });

  it('wrong credentials → 401', async () => {
    const bad = createTestEgress(ep, { dav: { username: ep.dav.username, password: 'nope' } });
    expect((await propfind(bad, 'caldav', 'https://caldav.icloud.com/')).status).toBe(401);
  });

  it('keeps the production pin: non-iCloud hosts, http, ports and unknown headers are rejected before any I/O', async () => {
    const before = ctx.egress.calls.length;
    for (const url of ['https://evil.example/', 'http://caldav.icloud.com/', 'https://caldav.icloud.com:8443/', 'https://u:p@caldav.icloud.com/']) {
      await expect(propfind(ctx.egress, 'caldav', url)).rejects.toMatchObject({ code: 'internal' });
    }
    await expect(ctx.egress.davFetch({
      service: 'caldav', method: 'GET', url: 'https://caldav.icloud.com/', headers: { 'X-Evil': '1' }, timeoutMs: 1000, maxResponseBytes: 1000,
    })).rejects.toMatchObject({ code: 'internal' });
    expect(ctx.egress.calls.length).toBe(before + 5);   // recorded, but every one threw 'internal' before any network I/O
  });

  it('the shared src/dav client discovers the seeded calendar home and address book', async () => {
    const cal = await discoverFrozen(ctx.davClient('caldav') as unknown as Parameters<typeof discoverFrozen>[0], 'caldav', ctx.state);
    expect(cal.origin).toBe('https://caldav.icloud.com');
    expect(cal.principalPath).toBe(ep.dav.principalPath);
    expect(cal.homePath.startsWith('/owner%40example.com/')).toBe(true);

    const card = await discoverFrozen(ctx.davClient('carddav') as unknown as Parameters<typeof discoverFrozen>[0], 'carddav', ctx.state);
    expect(card.origin).toBe('https://contacts.icloud.com');
    expect(card.collectionPath).toBe(ep.dav.addressbookPath);
  });
});
