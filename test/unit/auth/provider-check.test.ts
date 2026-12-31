// The connection check (S5a, src/gateway/provider-check.ts) behind the real egress: it signs in to each service of one saved
// account and lists, and does nothing else (rule R10). The mail, SMTP and DAV servers are fakes.
import { describe, expect, it } from 'vitest';
import { checkProblemWords, runProviderCheck, type ServiceCheck } from '../../../src/gateway/provider-check';
import { FakeDav } from '../../fakes/fake-dav';
import {
  DAV_HOST, MAIL_HOST, PROVIDER_ADDRESS, PROVIDER_DAV, PROVIDER_PASSWORD, SMTP_HOST, createProviderWorld, type ProviderWorld,
} from '../../fakes/fake-providers';

const WRONG = 'fake-other-password-9';

function davServer(): FakeDav {
  const dav = FakeDav.generic('radicale', { calHost: DAV_HOST, cardHost: DAV_HOST, user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
  dav.addCalendar(`${dav.calendarHomePath}personal/`, { displayname: 'Personal' });
  return dav;
}

async function world(o: { serverPassword?: string; password?: string | null; dav?: FakeDav } = {}): Promise<ProviderWorld & { dav: FakeDav }> {
  const dav = o.dav ?? davServer();
  const w = await createProviderWorld({
    accounts: [{ id: 'fastmail', def: PROVIDER_DAV, ...(o.serverPassword !== undefined ? { serverPassword: o.serverPassword } : {}), ...(o.password !== undefined ? { password: o.password } : {}) }],
    dav: { [DAV_HOST]: dav.fetch },
  });
  return { ...w, dav };
}

const by = (list: readonly ServiceCheck[], service: ServiceCheck['service']): ServiceCheck => {
  const c = list.find((x) => x.service === service);
  if (c === undefined) throw new Error(`no ${service}`);
  return c;
};

describe('the connection check', () => {
  it('signs in to each service and lists folders with their roles, calendars and address books', async () => {
    const w = await world();
    const out = await runProviderCheck(w.deps, w.sctx, 'fastmail');
    expect(out.map((c) => [c.service, c.ok])).toEqual([['imap', true], ['smtp', true], ['caldav', true], ['carddav', true]]);
    const folders = by(out, 'imap').folders!;
    expect(folders.find((f) => f.name === 'Sent')?.role).toBe('sent');
    expect(folders.find((f) => f.name === 'Trash')?.role).toBe('trash');
    expect(folders.find((f) => f.name === 'All Mail')?.view).toBe(true);
    expect(by(out, 'caldav').calendars!.map((c) => c.name)).toContain('Personal');
    expect(by(out, 'carddav').books!.length).toBeGreaterThan(0);
    // Only the account's own servers.
    expect([...new Set(w.connects.map((c) => `${c.hostname}:${c.port}`))].sort()).toEqual([`${MAIL_HOST}:993`, `${SMTP_HOST}:465`]);
    expect([...new Set(w.fetches.map((f) => f.host))]).toEqual([DAV_HOST]);
  });

  it('reads no message, sends nothing and writes nothing', async () => {
    const w = await world();
    await runProviderCheck(w.deps, w.sctx, 'fastmail');
    const imap = w.at('fastmail').imap;
    for (const verb of ['SELECT', 'EXAMINE', 'FETCH', 'UID', 'SEARCH', 'APPEND', 'STORE', 'COPY', 'MOVE', 'EXPUNGE', 'CREATE', 'DELETE']) {
      expect(imap.sent(verb), verb).toHaveLength(0);
    }
    expect(w.at('fastmail').smtp.mails).toHaveLength(0);
    expect(w.at('fastmail').smtp.verbs.filter((v) => /^(MAIL|RCPT|DATA) /.test(v))).toEqual([]);
    expect([...new Set(w.fetches.map((f) => f.method))].every((m) => m === 'PROPFIND')).toBe(true);
  });

  it('starts fresh for calendars and contacts: a home cached before is looked up again', async () => {
    const w = await world();
    await runProviderCheck(w.deps, w.sctx, 'fastmail');
    const homes = ['c:fastmail:caldav:dav:caldav', 'c:fastmail:carddav:dav:carddav'] as const;
    for (const k of homes) expect(await w.state.cacheGet(k), k).not.toBeNull();
    // The second check asks the server for the principal and the homes again, although both homes are still cached: it sends
    // exactly as many requests as the first, which started with nothing.
    const first = w.fetches.map((f) => `${f.method} ${f.url}`);
    await runProviderCheck(w.deps, w.sctx, 'fastmail');
    expect(w.fetches.slice(first.length).map((f) => `${f.method} ${f.url}`)).toEqual(first);
  });

  it('says a refused password per service, stops at the breaker, and shows the password nowhere', async () => {
    const dav = FakeDav.generic('radicale', { calHost: DAV_HOST, cardHost: DAV_HOST, user: PROVIDER_ADDRESS, password: WRONG });
    const w = await world({ serverPassword: WRONG, dav });
    const out = await runProviderCheck(w.deps, w.sctx, 'fastmail');
    expect(by(out, 'imap').problem?.code).toBe('upstream_auth_failed');
    expect(out.every((c) => !c.ok)).toBe(true);
    for (const c of out) expect(['upstream_auth_failed', 'circuit_open']).toContain(c.problem?.code);
    // At most three refused passwords reach the provider: then the breaker is open and nothing more is tried.
    expect(out.filter((c) => c.problem?.code === 'upstream_auth_failed').length).toBeLessThanOrEqual(3);
    expect(by(out, 'carddav').problem?.code).toBe('circuit_open');
    expect(`${JSON.stringify(out)}\n${w.logs.join('\n')}`).not.toContain(PROVIDER_PASSWORD);
  });

  it('an account without a stored password is reported and no server is signed in to', async () => {
    const w = await world({ password: null });
    const out = await runProviderCheck(w.deps, w.sctx, 'fastmail');
    expect(out.every((c) => !c.ok)).toBe(true);
    expect(w.at('fastmail').smtp.logins).toHaveLength(0);
    expect(w.at('fastmail').imap.sent('AUTHENTICATE')).toHaveLength(0);
    expect(w.fetches).toHaveLength(0);
  });

  it('an unknown account is refused before anything is contacted', async () => {
    const w = await world();
    await expect(runProviderCheck(w.deps, w.sctx, 'nobody')).rejects.toMatchObject({ code: 'disabled' });
    expect(w.connects).toHaveLength(0);
    expect(w.fetches).toHaveLength(0);
  });

  it('puts failures in the owner’s words, without a code the owner cannot read', () => {
    expect(checkProblemWords('imap', 'upstream_auth_failed', null)).toContain('app password');
    expect(checkProblemWords('smtp', 'upstream_unavailable', 'starttls_missing')).toContain('465');
    expect(checkProblemWords('caldav', 'not_found', null)).toContain('calendar');
    expect(checkProblemWords('carddav', 'upstream_unavailable', 'redirect_rejected')).toContain('More');
    expect(checkProblemWords('imap', 'disabled', 'account_password_missing')).toContain('No password');
    expect(checkProblemWords('imap', 'upstream_unavailable', 'connect_failed')).toContain('certificate');
  });
});
