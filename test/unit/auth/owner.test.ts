// /owner* (DESIGN §3, §2.1, §2.5; SEC-9, SEC-45, SEC-48, SEC-55; P-2).
import { env as workerEnv } from 'cloudflare:workers';
import { afterEach, describe, expect, it } from 'vitest';
import { OWNER_ACTIONS } from '../../../src/auth/owner';
import { __setGatewayConfigForTest, getGatewayConfigFor } from '../../../src/config/load';
import { NOTICES, REMOVED_MAIL_NOTE, REMOVED_MAIL_TRASH_CONFIRM, REMOVED_MAIL_UNAVAILABLE_TEXT } from '../../../src/auth/pages';
import { oauthHelpers } from '../../../src/auth/provider';
import { htmlEscape } from '../../../src/core/http';
import { FakeState } from '../../fakes/fake-state';
import { createOwnerSession } from '../../../src/auth/session';
import {
  Browser, CLAUDE_CALLBACK, ORIGIN, OWNER_IP, STRANGER_IP, actionTokenFrom, approveFlow, callMcp, connectedOwner, createOAuthClient,
  csrfFrom, enrollOwner, exchangeCode, grantIdOf, harness, issueTokens, login, loginOptions, newAuthenticator, ownerAction, ownerHtml,
  refreshTokens, unescapeHtml, type Harness, type Tokens,
} from './helpers';

afterEach(() => __setGatewayConfigForTest(null));

const OWNER_SOURCE: string = (import.meta.glob('/src/auth/owner.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)['/src/auth/owner.ts'] ?? '';

/** The four owner pages (src/auth/pages/layout.ts OWNER_SECTIONS), by section. */
const PAGES = { overview: '/owner', accounts: '/owner/accounts', activity: '/owner/activity', security: '/owner/security' } as const;
const NEW_PAGES = [PAGES.accounts, PAGES.activity, PAGES.security] as const;

async function enrolled(h: Harness = harness()): Promise<{ h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator> }> {
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth };
}

describe('sign-in', () => {
  it('GET /owner without a session redirects to the login page', async () => {
    const h = harness();
    const res = await new Browser(h).get('/owner');
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/login`);
    const page = await new Browser(h).get('/owner/login');
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('data-page="login"');
  });
  it('every page of the panel, without a session, redirects to the login page exactly as /owner does, reading nothing', async () => {
    const h = harness();
    const reference = await new Browser(h).get('/owner');
    for (const path of NEW_PAGES) {
      for (const query of ['', '?notice=kill-on', '?tool=mail_send&offset=25']) {
        const res = await new Browser(h).get(path + query);
        expect(res.status, path + query).toBe(303);
        expect(res.headers.get('Location'), path + query).toBe(`${ORIGIN}/owner/login`);
        expect(await res.text()).toBe('');
        // The same response headers as /owner's redirect.
        const keep = (r: Response): [string, string][] => [...r.headers].filter(([k]) => k !== 'location' && k !== 'set-cookie').sort();
        expect(keep(res), path + query).toEqual(keep(reference));
      }
    }
    // A forged or expired cookie is no session either.
    const forged = new Browser(h);
    forged.cookies.set('__Host-owner', 'x'.repeat(43));
    for (const path of Object.values(PAGES)) expect((await forged.get(path)).status, path).toBe(303);
    // No page asked the state object for anything but the edge's control read and the session lookup.
    expect(h.state.calls.filter((c) => !['getSession', 'getControl'].includes(c.method as string))).toEqual([]);
  });
  it('a passkey login mints a session; its stateless challenge is claimed once used', async () => {
    const h = harness();
    const { auth } = await enrolled(h);
    const b = new Browser(h);
    const res = await login(b, auth);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ redirectTo: '/owner' });
    expect(b.cookies.get('__Host-owner')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await b.get('/owner')).status).toBe(200);
    expect(h.state.challenges.filter((c) => c.purpose === 'login')).toHaveLength(0);   // never stored (review R-3)
    expect(h.state.callCount('claimUse')).toBe(1);
  });
  it('login options look the same before and after enrollment, and list no credential ids (review R-7)', async () => {
    const h = harness();
    const shape = async (): Promise<[number, string[], unknown]> => {
      const res = await loginOptions(new Browser(h, STRANGER_IP));
      const { options } = (await res.json()) as { options: Record<string, unknown> };
      return [res.status, Object.keys(options).sort(), options.allowCredentials];
    };
    const before = await shape();
    await enrolled(h);
    expect(await shape()).toEqual(before);
    expect(before).toEqual([200, ['allowCredentials', 'challenge', 'rpId', 'timeout', 'userVerification'], []]);
  });
  it('a flood of login options stores nothing, so it cannot crowd out the owner’s sign-in (review R-3)', async () => {
    const { h, auth } = await enrolled();
    const owner = new Browser(h, OWNER_IP);
    const opts = (await (await loginOptions(owner)).json()) as { options: Parameters<typeof auth.assert>[0] };
    for (let i = 0; i < 50; i++) expect((await loginOptions(new Browser(h, `2001:db8:${i.toString(16)}::1`))).status).toBe(200);
    expect(h.state.challenges).toHaveLength(0);
    expect((await owner.postJson('/owner/login/verify', { response: await auth.assert(opts.options) })).status).toBe(200);
  });
  it('refuses assertions without UV, from another origin, or replayed', async () => {
    const { h, auth } = await enrolled();
    for (const opts of [{ userVerified: false }, { origin: 'https://evil.test' }, { tamperSignature: true }]) {
      const res = await login(new Browser(h), auth, opts);
      expect(res.status).toBe(403);
    }
    const b = new Browser(h);
    const o = (await (await loginOptions(b)).json()) as { options: Parameters<typeof auth.assert>[0] };
    const a = await auth.assert(o.options);
    expect((await b.postJson('/owner/login/verify', { response: a })).status).toBe(200);
    expect((await new Browser(h).postJson('/owner/login/verify', { response: a })).status).toBe(403);
  });
  it('a stranger hammering the login cannot lock the owner out (per-IP lockout, SEC-7)', async () => {
    const { h, auth } = await enrolled();
    const attacker = new Browser(h, STRANGER_IP);
    for (let i = 0; i < 5; i++) expect((await login(attacker, auth, { tamperSignature: true })).status).toBe(403);
    expect((await loginOptions(attacker)).status).toBe(429);
    const owner = new Browser(h, OWNER_IP);
    expect((await login(owner, auth)).status).toBe(200);
    h.clock.advance(15 * 60_000 + 1);
    expect((await login(attacker, auth)).status).toBe(200);
  });
  it('login endpoints require application/json and our Origin', async () => {
    const { h } = await enrolled();
    const b = new Browser(h);
    for (const path of ['/owner/login/options', '/owner/login/verify']) {
      expect((await b.postJson(path, {}, { contentType: 'text/plain' })).status).toBe(400);
      expect((await b.postJson(path, {}, { origin: 'https://evil.test' })).status).toBe(403);
      expect((await b.postJson(path, {}, { origin: null })).status).toBe(403);
    }
    expect(h.state.callCount('putChallenge')).toBe(1); // only the setup registration
  });
});

describe('the dashboard', () => {
  it('shows status, client, grants, passkeys, flags, allowlist, audit and backups read-only', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    await h.state.recordAudit({ cid: 'cid-audit-1', tool: 'mail_send', outcome: 'ok', targets: ['m1.abc.1.2'], decision: 'send' });
    await h.state.putBackup({ cid: 'cid-b', kind: 'event', target: 'e1.ZXZ0', op: 'update', body: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n' });
    const overview = await ownerHtml(owner.browser, PAGES.overview);
    const accounts = await ownerHtml(owner.browser, PAGES.accounts);
    const activity = await ownerHtml(owner.browser, PAGES.activity);
    const security = await ownerHtml(owner.browser, PAGES.security);
    // Security: the client, the grants, the passkeys, the IP allowlist.
    expect(security).toContain(owner.client.clientId);
    expect(security).toContain(tokens.access_token.split(':')[1]);
    expect(security).toContain('<code>160.79.104.0&#x2F;21</code>');
    expect(security).toContain('Only one passkey is enrolled');
    // Accounts: the capability families and the outbound allowlist.
    expect(accounts).toContain('iCloud mail: read <span class="muted mono">mail.read</span>');
    expect(accounts).toContain('<code>owner@icloud.com</code>');
    expect(accounts).toContain('<code>friend@example.org</code>');
    // Activity: the audit trail and the backups.
    expect(activity).toContain('mail_send');
    expect(activity).toContain('cid-audit-1');
    expect(activity).toContain('href="/owner/backup/1"');
    // Overview: the switches, the newest audit rows, and the one-passkey warning.
    expect(overview).toContain('mail_send');
    expect(overview).toContain('Only one passkey is enrolled');
    // Each page marks itself in the navigation and carries all four links.
    for (const [section, path] of Object.entries(PAGES)) {
      const html = await ownerHtml(owner.browser, path);
      expect(html, path).toContain(`data-section="${section}"`);
      for (const p of Object.values(PAGES)) expect(html, `${path} → ${p}`).toContain(`<a href="${p}"`);   // fixed paths, written literally
      expect(/<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(html)?.[1]?.match(/aria-current="page"/g), path).toHaveLength(1);   // (the style block names the attribute too)
    }
    // No form can change the allowlist, flags or limits, and every form posts to the one action endpoint with a known action.
    const all = [overview, accounts, activity, security].join('\n');
    const actions = [...all.matchAll(/name="action" value="([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(actions).size).toBeGreaterThan(5);
    for (const a of actions) expect((OWNER_ACTIONS as readonly string[]).includes(a ?? '')).toBe(true);
    for (const f of all.matchAll(/<form [^>]*method="post"[^>]*>/g)) expect(f[0]).toContain('action="/owner/action"');
  });
  it('the read-only limits show every unset daily cap as "no daily cap" and a configured one as its number', async () => {
    const { b } = await enrolled(harness({ env: { LIMIT_SEND_PER_DAY: '25' } }));
    const html = await ownerHtml(b, PAGES.accounts);
    expect(html).toContain('<dt>Sends per day <span class="muted mono">sendPerDay</span></dt><dd>25</dd>');
    const capLabels: Record<string, string> = {
      draftsPerDay: 'Drafts per day', mailUpdatesPerDay: 'Mail changes per day', mailTrashPerDay: 'Messages moved to Trash per day',
      calendarWritesPerDay: 'Calendar changes per day', contactWritesPerDay: 'Contact changes per day', deletesPerDay: 'Deletes per day',
    };
    for (const [k, label] of Object.entries(capLabels)) {
      expect(html, k).toContain(`<dt>${label} <span class="muted mono">${k}</span></dt><dd>no daily cap</dd>`);
    }
    expect(html).toContain('<dt>Mail connections at once <span class="muted mono">imapMaxConnections</span></dt><dd>2</dd>');
    // The capabilities table: a plain label first, the raw family code as secondary text.
    expect(html).toContain('<td>iCloud mail: read <span class="muted mono">mail.read</span></td>');
    expect(html).toContain('<td>Microsoft 365 mail: read <span class="muted mono">m365.mail.read</span></td>');
    expect(html).toContain('<td>Gmail mail: read <span class="muted mono">gmail.mail.read</span></td>');
    // The account card shows today's use against that limit.
    expect(html).toMatch(/data-usage="send">0 of 25 sends</);
  });
  it('renders only fixed notice texts, on every page', async () => {
    const { b } = await enrolled();
    for (const path of Object.values(PAGES)) {
      const known = await (await b.get(`${path}?notice=kill-on`)).text();
      expect(known, path).toContain('Kill switch is ON');
      const unknown = await (await b.get(`${path}?notice=%3Cscript%3Ealert(1)%3C%2Fscript%3E`)).text();
      expect(unknown, path).not.toContain('alert(1)');
      expect(unknown, path).not.toContain('id="notice"');
      // A prototype key is no notice either.
      expect(await (await b.get(`${path}?notice=toString`)).text(), path).not.toContain('id="notice"');
    }
  });
  it('escapes every stored string (audit rows, backup targets, passkey names, grant data)', async () => {
    const { h, b } = await enrolled();
    const evil = '<img src=x onerror=alert(1)>"\'`';
    await h.state.recordAudit({ cid: evil.slice(0, 60), tool: evil, outcome: 'ok', targets: [evil], decision: evil.slice(0, 60) });
    await h.state.putBackup({ cid: 'c', kind: 'contact', target: evil, op: 'delete', body: 'x' });
    h.state.credentials.push({ ...h.state.credentials[0]!, id: 'second-cred', name: evil.slice(0, 60) });
    const client = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: evil });
    await h.state.setOAuthClientId(client.clientId);
    const escaped = '&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&#96;';
    const pages: Record<string, string> = {};
    for (const [section, path] of Object.entries(PAGES)) {
      pages[section] = await ownerHtml(b, path);
      expect(pages[section], section).not.toContain('<img src=x');
    }
    expect(pages.overview).toContain(escaped);   // the newest audit row
    expect(pages.activity).toContain(escaped);   // the audit table, the filter choices and the backup target
    expect(pages.security).toContain(escaped);   // the second passkey's name
  });

  it('shows the redirect URIs REGISTERED on the active client, and warns when the configuration differs from them', async () => {
    const { h, b } = await enrolled();
    const dd = (html: string, label: string): string | undefined => new RegExp(`<dt>${label}</dt><dd>([\\s\\S]*?)</dd>`).exec(html)?.[1];
    // No client yet: the configured list, as what the new client will register.
    let html = await ownerHtml(b, PAGES.security);
    expect(dd(html, 'Redirect URIs')).toContain('(registered when the client is created)');
    // A client created through the owner page registers the configured list: no warning.
    await createOAuthClient(b);
    html = await ownerHtml(b, PAGES.security);
    expect(unescapeHtml(dd(html, 'Redirect URIs') ?? '')).toContain(CLAUDE_CALLBACK);
    expect(html).not.toContain('id="redirect-mismatch"');
    // A client registered with another list (e.g. before OAUTH_EXTRA_REDIRECT_URI changed): the page shows what the
    // client really has and asks for a rotation.
    const older = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Claude' });
    await h.state.setOAuthClientId(older.clientId);
    html = await ownerHtml(b, PAGES.security);
    expect(unescapeHtml(dd(html, 'Redirect URIs') ?? '')).toBe(`<code>${CLAUDE_CALLBACK}</code>`);
    expect(unescapeHtml(dd(html, 'Configured redirect URIs') ?? '')).toContain('https://claude.com/api/mcp/auth_callback');
    expect(html).toContain('id="redirect-mismatch"');
    // A pinned client that no longer exists.
    await oauthHelpers(h.deps).deleteClient(older.clientId);
    html = await ownerHtml(b, PAGES.security);
    expect(html).toContain('id="client-missing"');
    expect(html).not.toContain('id="redirect-mismatch"');
  });

  it('a configured extra redirect URI that the active client lacks is flagged (the setting only applies after a rotation)', async () => {
    const extra = 'https://claude.ai/api/mcp/auth_callback_v2';
    const kv = workerEnv.OAUTH_KV;
    const before = harness({ kv });
    const { b } = await enrolled(before);
    await createOAuthClient(b);
    // Same KV and state, new configuration (as after `wrangler deploy` with OAUTH_EXTRA_REDIRECT_URI set).
    const after = harness({ kv, state: before.state, clock: before.clock, env: { OAUTH_EXTRA_REDIRECT_URI: extra } });
    const same = new Browser(after);
    for (const [k, v] of b.cookies) same.cookies.set(k, v);
    const html = await ownerHtml(same, PAGES.security);
    expect(html).toContain('id="redirect-mismatch"');
    expect(unescapeHtml(html)).toContain(`<dt>Configured redirect URIs</dt><dd><code>https://claude.ai/api/mcp/auth_callback</code><br><code>https://claude.com/api/mcp/auth_callback</code><br><code>${extra}</code></dd>`);
  });

  it('shows the storage figures and the eventually-consistent grant-list note; a failing figure read does not break the page', async () => {
    const { h, b } = await enrolled();
    await h.state.recordAudit({ cid: 'c1', tool: 'mail_update', outcome: 'ok', targets: [], decision: null });
    await h.state.putBackup({ cid: 'c2', kind: 'contact', target: 'c1.abcd', op: 'delete', body: 'abcd' });
    let html = await ownerHtml(b, PAGES.activity);
    expect(html).toContain('Stored: 1 audit row.');
    expect(html).toContain('Stored: 1 backup, 4 bytes of at most 1,000,000,000.');
    expect(await ownerHtml(b, PAGES.security)).toContain('id="grants-lag"');
    h.state.failNext('storageStats');
    html = await ownerHtml(b, PAGES.activity);
    expect(html).toContain('Storage figures are unavailable right now.');
    // The rest of the Activity page is still there.
    expect(html).toContain('mail_update');
    expect(html).toContain('href="/owner/backup/1"');
  });
});

/** Every page of the panel renders (200) with the same response headers as /owner, and carries the page's own action token. */
describe('the panel pages (GET /owner, /owner/accounts, /owner/activity, /owner/security)', () => {
  it('each page needs a session, and with one answers 200 with the very headers /owner answers with', async () => {
    const { h, b } = await enrolled();
    const overview = await b.get('/owner');
    expect(overview.status).toBe(200);
    const header = (r: Response, name: string): string | null => r.headers.get(name);
    for (const name of ['Content-Type', 'Cache-Control', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy']) {
      expect(header(overview, name), name).not.toBeNull();
    }
    expect(overview.headers.get('Cache-Control')).toBe('no-store');
    expect(overview.headers.get('X-Frame-Options')).toBe('DENY');
    const csp = (r: Response): string => (r.headers.get('Content-Security-Policy') ?? '').replace(/'nonce-[^']+'/g, "'nonce-N'");
    expect(csp(overview)).toContain("'nonce-N'");
    const shape = (r: Response): string[] => [...r.headers].map(([k]) => k).sort();
    for (const path of NEW_PAGES) {
      const res = await b.get(path);
      expect(res.status, path).toBe(200);
      expect(shape(res), path).toEqual(shape(overview));
      for (const name of ['Content-Type', 'Cache-Control', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy']) {
        expect(res.headers.get(name), `${path} ${name}`).toBe(overview.headers.get(name));
      }
      expect(csp(res), path).toBe(csp(overview));
      // The CSP nonce is fresh per response and matches the one on the page's script and style blocks.
      const nonce = /'nonce-([A-Za-z0-9_-]+)'/.exec(res.headers.get('Content-Security-Policy') ?? '')?.[1] ?? '';
      expect(nonce, path).not.toBe('');
      const html = await res.text();
      expect(html, path).toContain(`nonce="${nonce}"`);
      expect(html, path).toContain('data-page="owner"');
      // Each rendered page carries its own CSRF token and a fresh single-use action token.
      expect(csrfFrom(html), path).toBe(csrfFrom(await ownerHtml(b)));
      expect(actionTokenFrom(html), path).not.toBe(actionTokenFrom(await ownerHtml(b, path)));
    }
    // Only GET (and nothing else) is routed.
    for (const path of NEW_PAGES) {
      for (const m of ['POST', 'PUT', 'DELETE', 'PATCH']) {
        const res = await h.send(new Request(ORIGIN + path, { method: m, headers: { Cookie: b.cookieHeader(), Origin: ORIGIN } }), { ip: OWNER_IP });
        expect(res.status, `${m} ${path}`).toBe(405);
        expect(res.headers.get('Allow'), `${m} ${path}`).toBe('GET');
      }
    }
  });

  it('with the kill switch on, the owner can still reach every page (as /owner today)', async () => {
    const { b } = await enrolled();
    await ownerAction(b, 'kill-on');
    for (const path of Object.values(PAGES)) expect((await b.get(path)).status, path).toBe(200);
  });

  it('pages only read: no state-changing method is called by any GET (the action token is a pure HMAC)', async () => {
    const { h, b } = await enrolled();
    h.state.calls.length = 0;
    for (const path of Object.values(PAGES)) expect((await b.get(path)).status).toBe(200);
    const allowed = new Set(['getSession', 'getControl', 'listCredentials', 'storageStats', 'listAudit', 'listBackups', 'healthFor', 'linkList',
      'consumeQuotas', 'getMailRemoveDefault']);
    expect([...new Set(h.state.calls.map((c) => c.method as string))].filter((m) => !allowed.has(m))).toEqual([]);
    // consumeQuotas is only ever asked to READ: amount 0, no limit.
    for (const c of h.state.calls.filter((x) => x.method === 'consumeQuotas')) {
      for (const it of c.args[0] as { amount: number; limit: number | null }[]) expect(it).toMatchObject({ amount: 0, limit: null });
    }
    expect(h.state.callCount('countQuota')).toBe(0);
    expect(h.state.callCount('consumeQuota')).toBe(0);
    expect([...h.state.quotas.keys()]).toEqual([]);
  });

  it('Durable Object calls per page stay within the documented bound', async () => {
    const { h, b } = await enrolled();
    const per = async (path: string): Promise<number> => {
      const before = h.state.calls.length;
      expect((await b.get(path)).status).toBe(200);
      return h.state.calls.length - before;
    };
    // Counted with the edge's control read and the session lookup (2): Overview 2 + 4 reads, Accounts 2 + 10, Activity 2 + 3, Security 2 + 1.
    expect(await per(PAGES.overview)).toBeLessThanOrEqual(6);
    expect(await per(PAGES.accounts)).toBeLessThanOrEqual(12);
    expect(await per(PAGES.activity)).toBeLessThanOrEqual(5);
    expect(await per(PAGES.security)).toBeLessThanOrEqual(3);
  });

  describe('Overview', () => {
    it('shows the switches, the sign-in health, the accounts at a glance and the newest audit rows', async () => {
      const { h, b } = await enrolled();
      for (let i = 0; i < 12; i++) await h.state.recordAudit({ cid: `cid-${String(i).padStart(2, '0')}`, tool: 'mail_update', outcome: 'ok', targets: [], decision: null });
      const html = await ownerHtml(b, PAGES.overview);
      expect(html).toContain('id="tile-kill"');
      expect(html).toContain('id="tile-accounts"');
      expect(html).toContain('1 account');
      expect(html).toContain('1 account:</div>');
      expect(html).toContain('1 working');
      expect(html).toContain('data-health="icloud"');
      // The newest ten rows only (the Activity page has the rest).
      expect(html.match(/<code>mail_update<\/code>/g)).toHaveLength(10);
      expect(h.state.calls.filter((c) => c.method === 'listAudit').map((c) => c.args)).toEqual([[10]]);
    });
    it('a failed read marks only its own part unavailable; the page is still 200', async () => {
      const { h, b } = await enrolled();
      h.state.failNext('listAudit');
      h.state.failNext('storageStats');
      h.state.failNext('healthFor');
      const res = await b.get('/owner');
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain('Recent activity is unavailable right now.');
      expect(html).toContain('Storage schema: unavailable');
      expect(html).toContain('Health is unavailable right now.');
      expect(html).toContain('id="tile-kill"');
      // The Overview does not read the link rows (only the Accounts page shows them), so linkList is not asked and stays armed.
      expect(html).toContain('1 account');
      expect(h.records().filter((r) => r.event === 'owner_action' && ['recent_audit_failed', 'storage_stats_failed', 'health_failed', 'linked_list_failed'].includes(String(r.reason))).length).toBeGreaterThanOrEqual(3);
    });
  });

  describe('Accounts', () => {
    it('one card per account: status, what Claude may do, rules, usage against the limit, health', async () => {
      const h = harness({ env: { LIMIT_SEND_PER_DAY: '25', CAP_MAIL_SEND: 'false' } });
      const { b } = await enrolled(h);
      await h.state.consumeQuota('send', 3, 100, 'utc-day');
      const html = await ownerHtml(b, PAGES.accounts);
      expect(html).toContain('data-account="icloud"');
      expect(html).toContain('data-category="mail"');
      expect(html).toContain('iCloud Mail');
      expect(html).toMatch(/data-usage="send">3 of 25 sends</);
      expect(html).toContain(`Usage counts the UTC day <code>${new Date(h.clock.now()).toISOString().slice(0, 10)}</code>`);
      expect(html).toContain('data-health="icloud"');
    });
    it('a usage count is read for the account (never consumed): reading the page twice shows the same number', async () => {
      const h = harness({ env: { LIMIT_SEND_PER_DAY: '25' } });
      const { b } = await enrolled(h);
      await h.state.consumeQuota('send', 2, 100, 'utc-day');
      const first = await ownerHtml(b, PAGES.accounts);
      const second = await ownerHtml(b, PAGES.accounts);
      expect(first).toMatch(/data-usage="send">2 of 25 sends</);
      expect(second).toMatch(/data-usage="send">2 of 25 sends</);
      expect(h.state.quotaUsed('send', 'utc-day')).toBe(2);
    });
    it('a failed read marks only its own part unavailable: usage, health, links and the removed-mail setting', async () => {
      const h = harness({ env: { LIMIT_SEND_PER_DAY: '25' } });
      const { b } = await enrolled(h);
      h.state.failNext('consumeQuotas');
      h.state.failNext('healthFor');
      h.state.failNext('linkList');
      h.state.failNext('getMailRemoveDefault');
      const res = await b.get(PAGES.accounts);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toMatch(/data-usage="send">sends: unavailable \(limit 25\)</);
      expect(html).toContain('data-health="icloud"');
      expect(html).toContain('unavailable');
      expect(h.records().filter((r) => r.event === 'owner_action' && r.reason === 'linked_list_failed')).toHaveLength(1);
      expect(html).toContain('data-account="icloud"');
      expect(html).toContain(htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT));
      expect(html).toContain('Rules for every account');
    }, 20_000);
    it('a model that cannot be built answers 200 with the account list unavailable, and the rest of the page', async () => {
      const { b } = await enrolled();
      __setGatewayConfigForTest(null, new TypeError('forced'));
      const res = await b.get(PAGES.accounts);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain('id="accounts-unavailable"');
      expect(html).toContain('Rules for every account');
      const overview = await (await b.get('/owner')).text();
      expect(overview).toContain('Accounts are unavailable right now.');
    });
    it('with up to 32 accounts the Durable Object is asked a bounded number of times, never once per counter', async () => {
      const accounts = Array.from({ length: 32 }, (_, i) => ({
        id: `acct-${String(i).padStart(2, '0')}`, label: `Account ${i}`, tags: ['personal'], address: `a${i}@example.org`,
        policy: { dailyCaps: { 'contact-writes': 10, deletes: 5 } },
        auth: { kind: 'password', username: `u${i}@example.org`, secret: 'APPLE_APP_PASSWORD' },
        services: { contacts: { connector: 'icloud-contacts', ops: { read: true, write: true } } },
      }));
      const h = harness();
      const { b } = await enrolled(h);
      __setGatewayConfigForTest({ version: 1, tags: { personal: {} }, accounts });
      const model = getGatewayConfigFor(h.deps.env, h.deps.cfg);
      expect(model.accounts).toHaveLength(32);
      await h.state.consumeQuota('contact-writes@a:acct-03', 4, 10, 'utc-day');
      h.state.calls.length = 0;
      const res = await b.get(PAGES.accounts);
      expect(res.status).toBe(200);
      const html = await res.text();
      for (const a of accounts) expect(html, a.id).toContain(`data-account="${a.id}"`);
      expect(html).toMatch(/data-account="acct-03"[\s\S]*?data-usage="contact-writes">4 of 10 contact changes</);
      const count = (m: string): number => h.state.callCount(m as Parameters<typeof h.state.callCount>[0]);
      expect(count('healthFor')).toBe(1);
      expect(count('linkList')).toBe(1);
      expect(count('getControl')).toBeLessThanOrEqual(2);   // the edge's read, and at most one for the statuses
      expect(count('consumeQuotas')).toBeLessThanOrEqual(2);   // 64 counters, 32 per call
      expect(count('countQuota')).toBe(0);
      expect(count('consumeQuota')).toBe(0);
      expect(h.state.calls.length).toBeLessThanOrEqual(12);
      const keys = h.state.calls.filter((c) => c.method === 'consumeQuotas').flatMap((c) => (c.args[0] as { key: string }[]).map((i) => i.key));
      expect(new Set(keys).size).toBe(keys.length);
      expect(keys).toHaveLength(64);
    }, 30_000);
  });

  describe('Security', () => {
    it('lists the passkeys, the client and the grants; a failed redirect lookup is marked, not fatal', async () => {
      const h = harness();
      const { owner, tokens } = await issueTokens(h);
      const html = await ownerHtml(owner.browser, PAGES.security);
      expect(html).toContain(owner.client.clientId);
      expect(html).toContain(tokens.access_token.split(':')[1]);
      expect(html).toContain('id="passkeys"');
      expect(html).toContain('id="add-passkey"');
      expect(html).not.toContain(owner.client.clientSecret);
      expect(h.state.callCount('listCredentials')).toBeGreaterThanOrEqual(1);
    });
  });
});

describe('the activity filter (GET /owner/activity)', () => {
  async function seeded(): Promise<{ h: Harness; b: Browser }> {
    const { h, b } = await enrolled();
    const rows: [string, string, 'ok' | 'daily_cap_reached' | 'gate_refused', string?][] = [
      ['mail_send', 'icloud', 'ok'], ['mail_send', 'icloud', 'gate_refused'], ['mail_update', 'icloud', 'ok'],
      ['calendar_update', 'work-cal', 'ok', 'work-cal'], ['calendar_update', 'work-cal', 'daily_cap_reached', 'work-cal'],
    ];
    let i = 0;
    for (const [tool, , outcome, account] of rows) {
      await h.state.recordAudit({ cid: `cid-row-${i++}`, tool, outcome, targets: [], decision: null, ...(account !== undefined ? { account } : {}) });
    }
    return { h, b };
  }
  const cids = (html: string): string[] => [...html.matchAll(/cid-row-\d+/g)].map((m) => m[0]);
  /** The rows of the audit table only (the filter form and the paging links hold no cid). */
  const rowsOf = (html: string): string[] => [...new Set(cids(html))];

  it('no filter lists every row newest first; each known field narrows it; nothing is written', async () => {
    const { h, b } = await seeded();
    const all = await ownerHtml(b, PAGES.activity);
    expect(rowsOf(all)).toEqual(['cid-row-4', 'cid-row-3', 'cid-row-2', 'cid-row-1', 'cid-row-0']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?tool=mail_send'))).toEqual(['cid-row-1', 'cid-row-0']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?account=work-cal'))).toEqual(['cid-row-4', 'cid-row-3']);
    // The legacy alias also matches rows that carry no account.
    expect(rowsOf(await ownerHtml(b, '/owner/activity?account=icloud'))).toEqual(['cid-row-2', 'cid-row-1', 'cid-row-0']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?outcome=ok'))).toEqual(['cid-row-3', 'cid-row-2', 'cid-row-0']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?outcome=failed'))).toEqual(['cid-row-4', 'cid-row-1']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?outcome=gate_refused'))).toEqual(['cid-row-1']);
    expect(rowsOf(await ownerHtml(b, '/owner/activity?tool=calendar_update&outcome=daily_cap_reached&account=work-cal'))).toEqual(['cid-row-4']);
    // Empty values mean "any" (what the filter form sends for its first option).
    expect(rowsOf(await ownerHtml(b, '/owner/activity?tool=&account=&outcome='))).toHaveLength(5);
    // No match: the empty state, still 200.
    expect(await ownerHtml(b, '/owner/activity?tool=mail_send&account=work-cal')).toContain('id="activity-empty"');
    // Unknown parameters are ignored, as on every owner page.
    expect(rowsOf(await ownerHtml(b, '/owner/activity?color=blue&tool=mail_update'))).toEqual(['cid-row-2']);
    // One read of the newest 500 rows per request, whatever the filter.
    expect(h.state.calls.filter((c) => c.method === 'listAudit').every((c) => c.args[0] === 500)).toBe(true);
    expect(h.state.callCount('recordAudit')).toBe(5);   // the seeding only
  });

  it('says how many of the stored calls the page looked at, and that the filter does not search older ones', async () => {
    const { h, b } = await enrolled();
    for (let i = 0; i < 505; i++) {
      await h.state.recordAudit({ cid: `cid-row-${i}`, tool: i === 0 ? 'mail_send' : 'mail_update', outcome: 'ok', targets: [], decision: null });
    }
    const scope = (html: string): string => /<p class="muted" id="activity-scope">([^<]*)<\/p>/.exec(html)?.[1] ?? '';
    expect(scope(await ownerHtml(b, PAGES.activity))).toBe('Showing the newest 500 of 505 stored calls. Older stored calls are not searched.');
    // The one `mail_send` call is the oldest row, outside the newest 500: the filter finds nothing, and the page says what it searched.
    const none = await ownerHtml(b, '/owner/activity?tool=mail_send');
    expect(none).toContain('id="activity-empty"');
    // The empty state still says what was searched, so "no match" is not mistaken for "never happened".
    expect(scope(none)).toBe('Showing matches among the newest 500 of 505 stored calls. Older stored calls are not searched.');
    const some = await ownerHtml(b, '/owner/activity?tool=mail_update');
    expect(scope(some)).toBe('Showing matches among the newest 500 of 505 stored calls. Older stored calls are not searched.');
    expect(some).not.toContain('keeps the newest 500');
    // When the figure cannot be read, only the rows read are named.
    h.state.failNext('storageStats');
    expect(scope(await ownerHtml(b, PAGES.activity))).toBe('Showing the newest 500 recorded calls.');
  });

  it('the Accounts page reads statuses through explicit reads, not a hand-made stand-in for the state object', () => {
    expect(OWNER_SOURCE).toContain('bindingStatusesWith(');
    expect(OWNER_SOURCE).not.toMatch(/as unknown as BridgeStateApi/);
    expect(OWNER_SOURCE).not.toMatch(/\bbindingStatuses\(/);
  });

  it('pages with offset in steps of the page size over the filtered rows, and says whether older rows exist', async () => {
    const { h, b } = await enrolled();
    for (let i = 0; i < 60; i++) await h.state.recordAudit({ cid: `cid-row-${i}`, tool: 'mail_update', outcome: 'ok', targets: [], decision: null });
    const first = await ownerHtml(b, PAGES.activity);
    expect(rowsOf(first)).toHaveLength(25);
    expect(rowsOf(first)[0]).toBe('cid-row-59');
    expect(first).toContain('id="activity-older"');
    expect(first).not.toContain('id="activity-newer"');
    const second = await ownerHtml(b, '/owner/activity?offset=25');
    expect(rowsOf(second)[0]).toBe('cid-row-34');
    expect(second).toContain('id="activity-newer"');
    expect(second).toContain('id="activity-older"');
    const third = await ownerHtml(b, '/owner/activity?offset=50');
    expect(rowsOf(third)).toHaveLength(10);
    expect(third).not.toContain('id="activity-older"');
    // A page past the end is empty, not an error.
    expect((await b.get('/owner/activity?offset=500')).status).toBe(200);
  });

  it('a failed audit read marks the log unavailable (200); the backups and the rest still render', async () => {
    const { h, b } = await seeded();
    await h.state.putBackup({ cid: 'cid-b', kind: 'contact', target: 'c1.abcd', op: 'update', body: 'x' });
    h.state.failNext('listAudit');
    const res = await b.get(PAGES.activity);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('id="activity-unavailable"');
    expect(html).toContain('href="/owner/backup/1"');
    h.state.failNext('listBackups');
    h.state.failNext('storageStats');
    const html2 = await ownerHtml(b, PAGES.activity);
    expect(html2).toContain('id="backups-unavailable"');
    expect(html2).toContain('Storage figures are unavailable right now.');
    expect(rowsOf(html2)).toHaveLength(5);
  });

  it('hostile, malformed and oversized parameters are refused (400) without reading anything, and are never reflected', async () => {
    const { h, b } = await seeded();
    h.state.calls.length = 0;
    const hostile = '<script>alert(1)</script>';
    const bad: string[] = [
      `tool=${encodeURIComponent(hostile)}`, `account=${encodeURIComponent(hostile)}`, `outcome=${encodeURIComponent(hostile)}`,
      'tool=Mail_Send', 'tool=mail send', 'tool=../../etc/passwd', 'tool=1abc', `tool=${'a'.repeat(42)}`, `tool=${'a'.repeat(5000)}`,
      'account=ICLOUD', 'account=a', `account=${'a'.repeat(32)}`, 'account=-x', 'account=work_cal',
      'outcome=OK', 'outcome=nope', 'outcome=toString', 'outcome=__proto__', 'outcome=constructor', 'outcome=ok%20', 'outcome=daily_cap_reached,ok',
      'offset=-1', 'offset=1', 'offset=24', 'offset=026', 'offset=25.0', 'offset=1e2', 'offset=0x19', 'offset=abc', 'offset=501', 'offset=525',
      'offset=99999999999999999999', 'offset=%2B25', 'offset=%2025',
      'tool=mail_send&tool=mail_update', 'account=icloud&account=icloud', 'outcome=ok&outcome=ok', 'offset=25&offset=25',
      `notice=kill-on&${'x=1&'.repeat(200)}tool=${'b'.repeat(40)}`,
      `x=${'y'.repeat(600)}`,
    ];
    for (const q of bad) {
      const res = await b.get(`/owner/activity?${q}`);
      expect(res.status, q.slice(0, 80)).toBe(400);
      const html = await res.text();
      expect(html, q.slice(0, 80)).toContain('That filter is not valid.');
      expect(html).not.toContain('alert(1)');
      expect(html).not.toContain('passwd');
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    }
    // Nothing was read for any of them but the edge's control read and the session lookup.
    expect(h.state.calls.filter((c) => !['getSession', 'getControl'].includes(c.method as string))).toEqual([]);
    // Valid edge values are accepted: the longest tool name, a 31-character account id, the largest offset.
    expect((await b.get(`/owner/activity?tool=a${'b'.repeat(40)}`)).status).toBe(200);
    expect((await b.get(`/owner/activity?account=a${'b'.repeat(30)}`)).status).toBe(200);
    expect((await b.get('/owner/activity?offset=500')).status).toBe(200);
    expect((await b.get('/owner/activity?offset=0')).status).toBe(200);
  });

  it('the filter choices are the values of the rows read, and the current selection is kept', async () => {
    const { b } = await seeded();
    const html = await ownerHtml(b, '/owner/activity?outcome=gate_refused');
    for (const t of ['mail_send', 'mail_update', 'calendar_update']) expect(html).toContain(`<option value="${t}">${t}</option>`);
    expect(html).toContain('<option value="gate_refused" selected>gate_refused</option>');
    expect(html).toContain('<option value="daily_cap_reached">daily_cap_reached</option>');
    expect(html).toContain('<option value="work-cal">work-cal</option>');
  });
});

describe('where an action returns to (the page its form lives on)', () => {
  const home = (res: Response): string => (res.headers.get('Location') ?? '').replace(ORIGIN, '');
  it('Overview actions stay on Overview', async () => {
    const { b } = await enrolled();
    expect(home(await ownerAction(b, 'kill-on'))).toBe('/owner?notice=kill-on');
    expect(home(await ownerAction(b, 'kill-off'))).toBe('/owner?notice=kill-off');
    expect(home(await ownerAction(b, 'circuit-reset'))).toBe('/owner?notice=circuit-reset');
    expect(home(await ownerAction(b, 'connect-arm'))).toBe('/owner?notice=armed');
    expect(home(await ownerAction(b, 'connect-disarm'))).toBe('/owner?notice=disarmed');
  });
  it('Accounts actions return to Accounts', async () => {
    const { b } = await enrolled();
    expect(home(await ownerAction(b, 'mail-remove-trash'))).toBe('/owner/accounts?notice=mail-remove-trash');
    expect(home(await ownerAction(b, 'mail-remove-archive'))).toBe('/owner/accounts?notice=mail-remove-archive');
    expect(home(await ownerAction(b, 'linked-unlink', { provider: 'm365' }))).toBe('/owner/accounts?notice=unlink-none');
    expect(home(await ownerAction(b, 'linked-unlink', { provider: 'nope' }))).toBe('/owner/accounts?notice=link-invalid');
  });
  it('Security actions return to Security', async () => {
    const { h, b } = await enrolled();
    expect(home(await ownerAction(b, 'grant-revoke', { grantId: '../../x' }))).toBe('/owner/security?notice=grant-invalid');
    expect(home(await ownerAction(b, 'grants-revoke-all'))).toBe('/owner/security?notice=grants-revoked');
    expect(home(await ownerAction(b, 'passkey-delete', { credentialId: 'nope' }))).toBe('/owner/security?notice=passkey-unknown');
    expect(home(await ownerAction(b, 'passkey-delete', { credentialId: h.state.credentials[0]?.id ?? '' }))).toBe('/owner/security?notice=passkey-last');
  });
  it('each landing page shows that notice, and the page it returns to is a 200', async () => {
    const { b } = await enrolled();
    for (const [action, path, text] of [
      ['kill-on', '/owner', NOTICES['kill-on']], ['mail-remove-trash', '/owner/accounts', NOTICES['mail-remove-trash']],
      ['passkey-delete', '/owner/security', NOTICES['passkey-unknown']],
    ] as const) {
      const res = await ownerAction(b, action, action === 'passkey-delete' ? { credentialId: 'nope' } : {});
      expect(res.status).toBe(303);
      const next = home(res);
      expect(next.startsWith(path), next).toBe(true);
      const page = await b.get(next);
      expect(page.status).toBe(200);
      expect(await page.text()).toContain(htmlEscape(text ?? ''));
    }
  });
  it('actions taken from a new page enforce the same session, Origin, CSRF and single-use action token', async () => {
    const { h, b } = await enrolled();
    for (const path of NEW_PAGES) {
      const html = await ownerHtml(b, path);
      const csrf = csrfFrom(html);
      const at = actionTokenFrom(html);
      const action = path === PAGES.accounts ? 'mail-remove-trash' : 'kill-on';
      const base = { action, csrf, at };
      expect((await new Browser(h).postForm('/owner/action', base)).status, path).toBe(303);
      expect((await b.postForm('/owner/action', { ...base, csrf: 'x'.repeat(43) })).status, path).toBe(403);
      expect((await b.postForm('/owner/action', base, { origin: 'https://evil.test' })).status, path).toBe(403);
      expect((await b.postForm('/owner/action', base, { origin: null })).status, path).toBe(403);
      expect((await b.postForm('/owner/action', base, { contentType: 'text/plain' })).status, path).toBe(400);
      expect((await b.postForm('/owner/action', { action, csrf })).status, path).toBe(409);
      expect((await b.postForm('/owner/action', { ...base, at: 'x' })).status, path).toBe(409);
      expect(h.state.killSwitch, path).toBe(false);
      // With everything right the action works exactly once and returns to the page it was started from.
      const ok = await b.postForm('/owner/action', base);
      expect(ok.status, path).toBe(303);
      expect(home(ok), path).toBe(`${action === 'mail-remove-trash' ? PAGES.accounts : PAGES.overview}?notice=${action}`);
      expect((await b.postForm('/owner/action', base)).status, path).toBe(409);
      if (action === 'kill-on') await ownerAction(b, 'kill-off');
    }
  });
});

describe('POST /owner/action enforcement (SEC-9, SEC-45)', () => {
  it('requires a session, our Origin, a form body and the session’s CSRF token; nothing changes otherwise', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b);
    const csrf = csrfFrom(html);
    const at = actionTokenFrom(html);
    const attempts: [Record<string, string>, { origin?: string | null; contentType?: string }, Browser, number][] = [
      [{ action: 'kill-on' }, {}, b, 403],
      [{ action: 'kill-on', csrf: 'x'.repeat(43) }, {}, b, 403],
      [{ action: 'kill-on', csrf }, { origin: 'https://evil.test' }, b, 403],
      [{ action: 'kill-on', csrf }, { origin: null }, b, 403],
      [{ action: 'kill-on', csrf }, { contentType: 'text/plain' }, b, 400],
      [{ action: 'kill-on', csrf }, { contentType: 'application/json' }, b, 400],
      [{ action: 'kill-on', csrf }, {}, new Browser(h), 303],
      [{ action: 'set-allowlist', csrf }, {}, b, 400],
    ];
    for (const [fields, opts, browser, status] of attempts) {
      const res = await browser.postForm('/owner/action', fields, opts);
      expect(res.status).toBe(status);
    }
    expect(h.state.killSwitch).toBe(false);
    expect(h.state.callCount('setKillSwitch')).toBe(0);
    // Another session's CSRF token is refused too.
    const other = await otherSessionCsrf(h);
    expect((await b.postForm('/owner/action', { action: 'kill-on', csrf: other, at })).status).toBe(403);
    // None of these refusals spent the page's action token.
    expect(h.state.calls.filter((c) => c.method === 'claimUse' && c.args[0] === 'owner-action')).toHaveLength(0);
    // With everything right it works.
    expect((await b.postForm('/owner/action', { action: 'kill-on', csrf, at })).status).toBe(303);
    expect(h.state.killSwitch).toBe(true);
  });
  it('arming the connection needs the session and CSRF (SEC-45)', async () => {
    const { h, b } = await enrolled();
    expect((await new Browser(h).postForm('/owner/action', { action: 'connect-arm' })).status).toBe(303);
    expect(h.state.connectArmedUntil).toBeNull();
    expect((await b.postForm('/owner/action', { action: 'connect-arm', csrf: 'nope' })).status).toBe(403);
    expect(h.state.connectArmedUntil).toBeNull();
  });
  // The same table for the removed-mail switch (owner decision 44), for BOTH of its actions. Every refused request
  // carries everything else right (including a fresh action token), so each row tests exactly one protection.
  for (const action of ['mail-remove-trash', 'mail-remove-archive'] as const) {
    it(`${action}: needs a session, our Origin, a bounded form body, the CSRF token and a fresh action token; nothing is stored otherwise`, async () => {
      const { h, b, auth } = await enrolled();
      const html = await ownerHtml(b);
      const csrf = csrfFrom(html);
      const at = actionTokenFrom(html);
      const other = await otherSessionCsrf(h);
      const attempts: [string, Record<string, string>, { origin?: string | null; contentType?: string }, Browser, number][] = [
        ['no CSRF token', { action, at }, {}, b, 403],
        ['a wrong CSRF token', { action, csrf: 'x'.repeat(43), at }, {}, b, 403],
        ['another session’s CSRF token', { action, csrf: other, at }, {}, b, 403],
        ['a foreign Origin', { action, csrf, at }, { origin: 'https://evil.test' }, b, 403],
        ['a null Origin', { action, csrf, at }, { origin: null }, b, 403],
        ['text/plain', { action, csrf, at }, { contentType: 'text/plain' }, b, 400],
        ['application/json', { action, csrf, at }, { contentType: 'application/json' }, b, 400],
        ['an oversized body', { action, csrf, at, pad: 'x'.repeat(4096) }, {}, b, 400],
        ['no session', { action, csrf, at }, {}, new Browser(h), 303],
      ];
      for (const [label, fields, opts, browser, status] of attempts) {
        const res = await browser.postForm('/owner/action', fields, opts);
        expect(res.status, label).toBe(status);
      }
      // A missing, empty, forged or other session's action token: 409, before the Durable Object is asked to claim it.
      const b2 = new Browser(h);
      expect((await login(b2, auth)).status).toBe(200);
      const otherAt = actionTokenFrom(await ownerHtml(b2));
      for (const bad of [undefined, '', 'x', `${'A'.repeat(22)}.${'B'.repeat(22)}`, otherAt]) {
        const res = await b.postForm('/owner/action', { action, csrf, ...(bad !== undefined ? { at: bad } : {}) });
        expect(res.status, String(bad)).toBe(409);
      }
      expect(h.state.callCount('setMailRemoveDefault')).toBe(0);
      expect(h.state.mailRemoveTo).toBe('archive');
      expect(h.state.calls.filter((c) => c.method === 'claimUse' && c.args[0] === 'owner-action')).toHaveLength(0);
      // With everything right it works once; the same form again (an already-used token) is 409 and stores nothing.
      const form = { action, csrf, at };
      expect((await b.postForm('/owner/action', form)).status).toBe(303);
      expect(h.state.callCount('setMailRemoveDefault')).toBe(1);
      const used = await b.postForm('/owner/action', form);
      expect(used.status).toBe(409);
      expect(await used.text()).toContain('This owner form was already submitted, so nothing was changed this time.');
      // So is the page's other removed-mail form (one token per page).
      const flip = action === 'mail-remove-trash' ? 'mail-remove-archive' : 'mail-remove-trash';
      expect((await b.postForm('/owner/action', { action: flip, csrf, at })).status).toBe(409);
      expect(h.state.callCount('setMailRemoveDefault')).toBe(1);
      expect(h.state.mailRemoveTo).toBe(action === 'mail-remove-trash' ? 'trash' : 'archive');
    });
  }
  it('any other removed-mail action name is an unknown action (400): nothing stored, the action token not spent', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b);
    const fields = { csrf: csrfFrom(html), at: actionTokenFrom(html) };
    for (const action of ['mail-remove-junk', 'mail-remove', 'mail-remove-Trash', 'mail-remove-trash ', 'MAIL-REMOVE-TRASH', 'mail-remove-to']) {
      const res = await b.postForm('/owner/action', { ...fields, action, to: 'trash' });
      expect(res.status, action).toBe(400);
      expect(await res.text()).toContain('Unknown action.');
    }
    expect(h.state.callCount('setMailRemoveDefault')).toBe(0);
    expect(h.state.mailRemoveTo).toBe('archive');
    expect(h.state.calls.filter((c) => c.method === 'claimUse' && c.args[0] === 'owner-action')).toHaveLength(0);
    // The value comes from the action name alone: a `to` (or any other) field in the body is ignored.
    expect((await b.postForm('/owner/action', { ...fields, action: 'mail-remove-archive', to: 'trash', value: 'trash' })).status).toBe(303);
    expect(h.state.calls.filter((c) => c.method === 'setMailRemoveDefault').map((c) => c.args)).toEqual([['archive']]);
    expect(h.state.mailRemoveTo).toBe('archive');
    expect((await ownerAction(b, 'mail-remove-trash', { to: 'archive', value: 'archive' })).status).toBe(303);
    expect(h.state.calls.filter((c) => c.method === 'setMailRemoveDefault').map((c) => c.args)).toEqual([['archive'], ['trash']]);
    expect(h.state.mailRemoveTo).toBe('trash');
  });
});

/** The CSRF token of another, independent owner session. */
async function otherSessionCsrf(h: Harness): Promise<string> {
  return (await createOwnerSession(h.deps)).csrf;
}

describe('owner forms are single use (resubmission protection)', () => {
  it('a reloaded result page (the browser resubmits the same form) changes nothing and says so', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    const html = await ownerHtml(owner.browser);
    const form = { csrf: csrfFrom(html), at: actionTokenFrom(html), action: 'client-rotate' };
    const first = await owner.browser.postForm('/owner/action', form);
    expect(first.status).toBe(200);
    const rotated = /<code id="client-secret">([^<]+)<\/code>/.exec(await first.text())?.[1];
    const rotatedId = h.state.oauthClientId;
    // "Reload" of the client page: the very same POST again.
    const again = await owner.browser.postForm('/owner/action', form);
    expect(again.status).toBe(409);
    const page = await again.text();
    expect(page).toContain('This owner form was already submitted, so nothing was changed this time.');
    expect(page).toContain('href="&#x2F;owner"');
    expect(page).not.toContain('client-secret');
    expect(h.state.oauthClientId).toBe(rotatedId);
    expect(rotated).toBeDefined();
    // The secret shown the first time is still the one that works.
    const newClient = { clientId: rotatedId ?? '', clientSecret: unescapeHtml(rotated ?? '') };
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const a = await approveFlow({ ...owner, client: newClient });
    expect((await exchangeCode(h, newClient, a)).status).toBe(200);
    expect((await callMcp(h, tokens.access_token)).status).toBe(401);
  });
  it('every action needs this session’s fresh token: missing, forged, or another session’s are refused (409), nothing changes', async () => {
    const { h, b, auth } = await enrolled();
    const html = await ownerHtml(b);
    const csrf = csrfFrom(html);
    const b2 = new Browser(h);
    expect((await login(b2, auth)).status).toBe(200);
    const otherAt = actionTokenFrom(await ownerHtml(b2));
    for (const at of [undefined, '', 'x', `${'A'.repeat(22)}.${'B'.repeat(22)}`, otherAt]) {
      const res = await b.postForm('/owner/action', { action: 'kill-on', csrf, ...(at !== undefined ? { at } : {}) });
      expect(res.status, String(at)).toBe(409);
    }
    expect(h.state.killSwitch).toBe(false);
    expect(h.state.callCount('setKillSwitch')).toBe(0);
    // Forged tokens never reach the Durable Object (the one claim so far is the second login's WebAuthn challenge).
    expect(h.state.calls.filter((c) => c.method === 'claimUse' && c.args[0] === 'owner-action')).toHaveLength(0);
    expect((await b.postForm('/owner/action', { action: 'kill-on', csrf, at: actionTokenFrom(html) })).status).toBe(303);
  });
  it('one page token works once: another form of the same page is stale after the first submit; a reloaded page works', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b);
    const fields = { csrf: csrfFrom(html), at: actionTokenFrom(html) };
    expect((await b.postForm('/owner/action', { ...fields, action: 'kill-on' })).status).toBe(303);
    expect((await b.postForm('/owner/action', { ...fields, action: 'kill-off' })).status).toBe(409);
    expect(h.state.killSwitch).toBe(true);
    expect((await ownerAction(b, 'kill-off')).status).toBe(303);
    expect(h.state.killSwitch).toBe(false);
  });
  it('of concurrent submissions of one form exactly one acts', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b);
    const form = { csrf: csrfFrom(html), at: actionTokenFrom(html), action: 'kill-on' };
    const results = await Promise.all(Array.from({ length: 6 }, () => b.postForm('/owner/action', form)));
    expect(results.filter((r) => r.status === 303)).toHaveLength(1);
    expect(results.filter((r) => r.status === 409)).toHaveLength(5);
    expect(h.state.callCount('setKillSwitch')).toBe(1);
  });
});

/** The real OAUTH_KV, except that `list` can be made to return nothing (a listing that lags behind recent writes). */
function laggingListKv(): { kv: KVNamespace; lag(on: boolean): void } {
  let lagging = false;
  const kv = new Proxy(workerEnv.OAUTH_KV, {
    get(target, prop, receiver) {
      if (prop === 'list' && lagging) return async () => ({ keys: [], list_complete: true, cacheStatus: null });
      const v = Reflect.get(target, prop, receiver) as unknown;
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
    },
  });
  return { kv, lag: (on) => { lagging = on; } };
}

describe('revocation does not depend on the KV listing (P-2)', () => {
  it('revoke-all invalidates a grant the eventually consistent listing missed: its tokens and refresh are refused at once', async () => {
    const l = laggingListKv();
    const h = harness({ kv: l.kv });
    const { owner, tokens } = await issueTokens(h);
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    l.lag(true);   // the listing does not see the new grant yet
    expect((await ownerAction(owner.browser, 'grants-revoke-all')).status).toBe(303);
    l.lag(false);
    // The grant and its tokens are still in KV (nothing was found to delete) ...
    expect((await oauthHelpers(h.deps).listUserGrants('owner')).items.some((g) => g.id === grantIdOf(tokens.access_token))).toBe(true);
    // ... but they no longer work anywhere.
    const res = await callMcp(h, tokens.access_token);
    expect(res.status).toBe(401);
    expect(res.headers.get('WWW-Authenticate')).toContain('error="invalid_token"');
    expect((await refreshTokens(h, owner.client, tokens.refresh_token)).status).toBe(400);
    // A normal re-authorization afterwards works: the new grant is newer than the epoch.
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const a = await approveFlow(owner);
    const fresh = (await (await exchangeCode(h, owner.client, a)).json()) as Tokens;
    expect((await callMcp(h, fresh.access_token)).status).toBe(200);
    expect((await refreshTokens(h, owner.client, fresh.refresh_token)).status).toBe(200);
  });
  it('client rotation advances the epoch too', async () => {
    const { h, b } = await enrolled();
    const before = h.state.grantsNotBefore;
    await createOAuthClient(b);
    expect(h.state.grantsNotBefore).toBeGreaterThan(before);
  });
  it('the soft kill switch does not: turning it off restores the existing grants', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    await ownerAction(owner.browser, 'kill-on');
    expect((await callMcp(h, tokens.access_token)).status).toBe(503);
    await ownerAction(owner.browser, 'kill-off');
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
  });
});

describe('each owner action', () => {
  it('kill-on / kill-off toggle /mcp and /token (SEC-14)', async () => {
    const { h, b } = await enrolled();
    expect((await ownerAction(b, 'kill-on')).headers.get('Location')).toBe(`${ORIGIN}/owner?notice=kill-on`);
    expect((await callMcp(h, null)).status).toBe(503);
    expect((await b.get('/owner')).status).toBe(200);
    await ownerAction(b, 'kill-off');
    expect(h.state.killSwitch).toBe(false);
    expect((await callMcp(h, null)).status).toBe(401);
  });
  it('circuit-reset closes the breaker', async () => {
    const { h, b } = await enrolled();
    for (let i = 0; i < 3; i++) await h.state.noteAppleAuth('imap', 'failed', 'fp');
    expect(h.state.circuit.open).toBe(true);
    expect(await ownerHtml(b)).toContain('OPEN');
    await ownerAction(b, 'circuit-reset');
    expect(h.state.circuit.open).toBe(false);
    // Through the per-account method (which delegates to today's breaker for icloud), never the old one.
    expect(h.state.calls.filter((c) => c.method === 'resetCircuitFor').map((c) => c.args)).toEqual([['icloud']]);
    expect(h.state.callCount('resetCircuit')).toBe(0);
  });
  it('the iCloud health line: no data yet, then the last successful sign-in and the last error from healthFor', async () => {
    const { h, b } = await enrolled();
    let html = await ownerHtml(b);
    expect(html).toContain('<dt>iCloud sign-in health</dt><dd data-health="icloud">no data yet</dd>');
    expect(h.state.calls.filter((c) => c.method === 'healthFor').map((c) => c.args)).toEqual([[['icloud']]]);
    await h.state.noteAuthFor('icloud', 'ok', 'fp');
    const okAt = h.clock.now();
    html = await ownerHtml(b);
    expect(html).toContain(`last successful sign-in ${new Date(okAt).toISOString().slice(0, 19).replace('T', ' ')} UTC`);
    expect(html).not.toContain('last error');
    h.clock.advance(60_000);
    await h.state.noteAuthFor('icloud', 'failed', 'fp');
    html = await ownerHtml(b);
    expect(html).toContain('last error <code>upstream_auth_failed</code> at ');
    expect(html).toContain('(since the last success)');
  });
  it('a healthFor failure shows "unavailable" and the page still renders', async () => {
    const { h, b } = await enrolled();
    h.state.failNext('healthFor');
    expect(await ownerHtml(b)).toContain('Health is unavailable right now.');
  });
  it('the linked-accounts area reads linkList (never the legacy list) and shows the interim note', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b, PAGES.accounts);
    expect(html).toContain('Linking returns in a later update.');
    expect(html).toContain('No work account is configured.');
    expect(html).not.toContain('/owner/link/start');
    expect(h.state.callCount('linkList')).toBe(1);
    expect(h.state.callCount('linkedList')).toBe(0);
  });
  it('connect-arm arms for exactly 10 minutes; connect-disarm clears it', async () => {
    const { h, b } = await enrolled();
    await ownerAction(b, 'connect-arm');
    expect(h.state.connectArmedUntil).toBe(h.clock.now() + 600_000);
    expect(await ownerHtml(b)).toContain('<div class="v">Armed</div>');
    await ownerAction(b, 'connect-disarm');
    expect(h.state.connectArmedUntil).toBeNull();
  });
  it('client-rotate creates the confidential client and shows its secret once; rotation kills the old client and its grants', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    expect(h.state.oauthClientId).toBe(owner.client.clientId);
    expect(owner.client.clientSecret).toMatch(/^[A-Za-z0-9_-]{32}$/);
    const info = await oauthHelpers(h.deps).lookupClient(owner.client.clientId);
    expect(info).toMatchObject({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK, 'https://claude.com/api/mcp/auth_callback'], grantTypes: ['authorization_code', 'refresh_token'], responseTypes: ['code'], tokenEndpointAuthMethod: 'client_secret_basic' });
    // The secret never appears on any page of the panel.
    for (const path of Object.values(PAGES)) expect(await ownerHtml(owner.browser, path), path).not.toContain(owner.client.clientSecret);
    const rotated = await createOAuthClient(owner.browser);
    expect(rotated.clientId).not.toBe(owner.client.clientId);
    expect(h.state.oauthClientId).toBe(rotated.clientId);
    expect(await oauthHelpers(h.deps).lookupClient(owner.client.clientId)).toBeNull();
    expect((await callMcp(h, tokens.access_token)).status).toBe(401);
    // The new client works end to end.
    await ownerAction(owner.browser, 'connect-arm');
    const a = await approveFlow({ ...owner, client: rotated });
    expect((await exchangeCode(h, rotated, a)).status).toBe(200);
  });
  it('grant-revoke and grants-revoke-all revoke grants', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    expect((await ownerAction(owner.browser, 'grant-revoke', { grantId: '../../x' })).headers.get('Location')).toContain('grant-invalid');
    await ownerAction(owner.browser, 'grant-revoke', { grantId: tokens.access_token.split(':')[1] ?? '' });
    expect((await callMcp(h, tokens.access_token)).status).toBe(401);
    await ownerAction(owner.browser, 'connect-arm');
    const a = await approveFlow(owner);
    const t2 = (await (await exchangeCode(h, owner.client, a)).json()) as Tokens;
    expect((await callMcp(h, t2.access_token)).status).toBe(200);
    await ownerAction(owner.browser, 'grants-revoke-all');
    expect((await callMcp(h, t2.access_token)).status).toBe(401);
    expect((await oauthHelpers(h.deps).listUserGrants('owner')).items).toHaveLength(0);
  });
  it('passkey-delete refuses the last passkey and unknown ids', async () => {
    const { h, b } = await enrolled();
    const only = h.state.credentials[0]?.id ?? '';
    expect((await ownerAction(b, 'passkey-delete', { credentialId: only })).headers.get('Location')).toContain('passkey-last');
    expect((await ownerAction(b, 'passkey-delete', { credentialId: 'nope' })).headers.get('Location')).toContain('passkey-unknown');
    expect(h.state.credentials).toHaveLength(1);
  });
  it('logout ends the session and clears the cookie', async () => {
    const { h, b } = await enrolled();
    const res = await ownerAction(b, 'logout');
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/login`);
    expect(res.headers.getSetCookie()).toContain('__Host-owner=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
    expect(h.state.sessions.size).toBe(0);
    expect((await b.get('/owner')).status).toBe(303);
  });
  it('an expired session cannot act', async () => {
    const { h, b } = await enrolled();
    const csrf = csrfFrom(await ownerHtml(b));
    h.clock.advance(600_001);
    const res = await b.postForm('/owner/action', { action: 'kill-on', csrf });
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/login?notice=session-expired`);
    expect(h.state.killSwitch).toBe(false);
  });
});

describe('the removed-mail switch (owner decision 44)', () => {
  /** The removed-mail paragraph and the action values of the forms in it. */
  const section = (html: string): { p: string; actions: string[] } => {
    const p = /<p id="mail-remove"[^>]*>[\s\S]*?<\/p>/.exec(html)?.[0] ?? '';
    return { p, actions: [...p.matchAll(/name="action" value="([^"]+)"/g)].map((m) => m[1] ?? '') };
  };

  it('the default page says Archive and offers one button, to Trash, which asks for confirmation; reading it changes nothing', async () => {
    const { h, b } = await enrolled();
    const html = await ownerHtml(b, PAGES.accounts);
    expect(html).toContain('<h2>Removed mail</h2>');
    const s = section(html);
    expect(s.p).toContain('<p id="mail-remove" data-mail-remove="archive">');
    expect(s.p).toContain('When you ask your AI client to remove or delete an email, it goes to <strong>Archive</strong>.');
    expect(s.actions).toEqual(['mail-remove-trash']);
    expect(s.p).toContain(`data-confirm="${htmlEscape(REMOVED_MAIL_TRASH_CONFIRM)}"`);
    expect(s.p).toContain('>Send to Trash instead</button>');
    expect(html).toContain(htmlEscape(REMOVED_MAIL_NOTE));
    // The section sits after the work sign-ins and before the rules for every account.
    const at = (x: string): number => html.indexOf(x);
    expect(at('<h2>Work sign-ins</h2>')).toBeLessThan(at('<h2>Removed mail</h2>'));
    expect(at('<h2>Removed mail</h2>')).toBeLessThan(at('<h2>Rules for every account</h2>'));
    // One read per page, through the getter; the page never writes.
    expect(h.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(h.state.callCount('setMailRemoveDefault')).toBe(0);
  });

  it('round trip: the Trash action stores trash and the page offers Archive (no confirmation); the Archive action switches back', async () => {
    const { h, b } = await enrolled();
    const toTrash = await ownerAction(b, 'mail-remove-trash');
    expect(toTrash.status).toBe(303);
    expect(toTrash.headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=mail-remove-trash`);
    expect(h.state.mailRemoveTo).toBe('trash');
    let html = await ownerHtml(b, '/owner/accounts?notice=mail-remove-trash');
    expect(html).toContain(`<p class="notice" id="notice" role="status">${htmlEscape(NOTICES['mail-remove-trash'] ?? '')}</p>`);
    expect(NOTICES['mail-remove-trash']).toBe('Removed mail now goes to Trash. iCloud deletes messages in Trash after about 30 days.');
    let s = section(html);
    expect(s.p).toContain('<p id="mail-remove" data-mail-remove="trash">');
    expect(s.p).toContain('it goes to <strong>Trash</strong> (iCloud deletes messages in Trash after about 30 days).');
    expect(s.actions).toEqual(['mail-remove-archive']);
    expect(s.p).toContain('>Send to Archive instead</button>');
    expect(s.p).not.toContain('data-confirm');
    // The other controls are untouched.
    expect(h.state.killSwitch).toBe(false);
    const toArchive = await ownerAction(b, 'mail-remove-archive');
    expect(toArchive.status).toBe(303);
    expect(toArchive.headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=mail-remove-archive`);
    expect(h.state.mailRemoveTo).toBe('archive');
    html = await ownerHtml(b, '/owner/accounts?notice=mail-remove-archive');
    expect(html).toContain(`<p class="notice" id="notice" role="status">${htmlEscape(NOTICES['mail-remove-archive'] ?? '')}</p>`);
    expect(NOTICES['mail-remove-archive']).toBe('Removed mail now goes to Archive.');
    s = section(html);
    expect(s.p).toContain('data-mail-remove="archive"');
    expect(s.actions).toEqual(['mail-remove-trash']);
    // Exactly two writes, each with its fixed value; the generic owner-action line names each.
    expect(h.state.calls.filter((c) => c.method === 'setMailRemoveDefault').map((c) => c.args)).toEqual([['trash'], ['archive']]);
    expect(h.records().filter((r) => r.event === 'owner_action' && typeof r.decision === 'string' && r.decision.startsWith('mail-remove'))
      .map((r) => r.decision)).toEqual(['mail-remove-trash', 'mail-remove-archive']);
  });

  it('a failed read still renders the page (200), says "unavailable" and offers no switch; a missing method is logged as such', async () => {
    const { h, b } = await enrolled();
    h.state.failNext('getMailRemoveDefault');
    let res = await b.get(PAGES.accounts);
    expect(res.status).toBe(200);
    let html = await res.text();
    expect(html).toContain('<h2>Removed mail</h2>');
    expect(html).toContain(`<p id="mail-remove">${htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`);
    expect(html).not.toContain('data-mail-remove');
    expect(html).not.toMatch(/value="mail-remove-/);
    expect(html).toContain('Rules for every account');   // the rest of the page is there
    expect(h.records().filter((r) => r.event === 'owner_action' && r.reason === 'mail_remove_read_failed')).toHaveLength(1);
    // Deploy skew: an object without the method (stateCall's state_method_missing).
    Object.defineProperty(h.state, 'getMailRemoveDefault', { value: undefined, configurable: true });
    res = await b.get(PAGES.accounts);
    expect(res.status).toBe(200);
    html = await res.text();
    expect(html).toContain(htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT));
    expect(html).not.toMatch(/value="mail-remove-/);
    expect(h.records().filter((r) => r.event === 'owner_action' && r.reason === 'state_method_missing')).toHaveLength(1);
    expect(h.records().filter((r) => r.event === 'owner_action' && r.reason === 'mail_remove_read_failed')).toHaveLength(1);
  });

  it('an unexpected stored value is shown as unavailable, with no switch', async () => {
    const { h, b } = await enrolled();
    Object.defineProperty(h.state, 'getMailRemoveDefault', { value: async () => '<b>junk</b>', configurable: true });
    const html = await ownerHtml(b, PAGES.accounts);
    expect(html).toContain(htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT));
    expect(html).not.toContain('junk');
    expect(html).not.toMatch(/value="mail-remove-/);
  });

  it('a failing setter does not report success: the error propagates (the app answers 500), no notice redirect, nothing stored', async () => {
    // The auth front lets it through, exactly as for a failing kill switch; src/app.ts turns it into its generic 500.
    const { h, b } = await enrolled();
    h.state.failNext('setMailRemoveDefault');
    await expect(ownerAction(b, 'mail-remove-trash')).rejects.toThrow('fake-state: injected setMailRemoveDefault failure');
    expect(h.state.mailRemoveTo).toBe('archive');
    // Deploy skew on the setter (an object without it): internal{state_method_missing}, never a fallback.
    Object.defineProperty(h.state, 'setMailRemoveDefault', { value: undefined, configurable: true });
    await expect(ownerAction(b, 'mail-remove-trash')).rejects.toMatchObject({ code: 'internal', detail: { reason: 'state_method_missing' } });
    expect(h.state.mailRemoveTo).toBe('archive');
    // A later click with a working setter goes through.
    Object.defineProperty(h.state, 'setMailRemoveDefault', { value: FakeState.prototype.setMailRemoveDefault, configurable: true });
    expect((await ownerAction(b, 'mail-remove-trash')).headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=mail-remove-trash`);
    expect(h.state.mailRemoveTo).toBe('trash');
  });
});

describe('adding a passkey', () => {
  async function addFlow(b: Browser, auth: ReturnType<typeof newAuthenticator>, csrf: string, name = 'Phone'): Promise<Response> {
    const o = await b.postJson('/owner/passkeys/options', { csrf });
    if (o.status !== 200) return o;
    const { options } = (await o.json()) as { options: Parameters<typeof auth.register>[0] };
    return b.postJson('/owner/passkeys/verify', { csrf, name, response: await auth.register(options) });
  }
  it('enrolls a second passkey with session + CSRF; it can then sign in; deleting one is allowed', async () => {
    const { h, b } = await enrolled();
    const csrf = csrfFrom(await ownerHtml(b));
    const phone = newAuthenticator();
    const res = await addFlow(b, phone, csrf);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ redirectTo: '/owner/security?notice=passkey-added' });
    expect(h.state.credentials.map((c) => c.name)).toEqual(['Laptop', 'Phone']);
    expect(await ownerHtml(b)).not.toContain('Only one passkey is enrolled');
    expect((await login(new Browser(h), phone)).status).toBe(200);
    const first = h.state.credentials[0]?.id ?? '';
    expect((await ownerAction(b, 'passkey-delete', { credentialId: first })).headers.get('Location')).toContain('passkey-deleted');
    expect(h.state.credentials.map((c) => c.name)).toEqual(['Phone']);
  });
  it('requires a session, CSRF, Origin and JSON', async () => {
    const { h, b } = await enrolled();
    const csrf = csrfFrom(await ownerHtml(b));
    expect((await new Browser(h).postJson('/owner/passkeys/options', { csrf })).status).toBe(401);
    expect((await b.postJson('/owner/passkeys/options', { csrf: 'x' })).status).toBe(403);
    expect((await b.postJson('/owner/passkeys/options', { csrf }, { origin: 'https://evil.test' })).status).toBe(403);
    expect((await b.postJson('/owner/passkeys/options', { csrf }, { contentType: 'text/plain' })).status).toBe(400);
    expect((await b.postJson('/owner/passkeys/verify', { csrf: 'x', response: {} })).status).toBe(403);
    expect((await b.postJson('/owner/passkeys/verify', { csrf, response: {} }, { origin: 'https://evil.test' })).status).toBe(403);
    expect((await b.postJson('/owner/passkeys/verify', { csrf, response: {} }, { origin: null })).status).toBe(403);
    expect((await b.postJson('/owner/passkeys/verify', { csrf, response: {} }, { contentType: 'text/plain' })).status).toBe(400);
    expect((await new Browser(h).postJson('/owner/passkeys/verify', { csrf, response: {} })).status).toBe(401);
    expect(h.state.challenges.filter((c) => c.purpose === 'add-passkey')).toHaveLength(0);
    expect(h.state.callCount('enrollCredential')).toBe(1); // only the setup enrollment
  });
  it('the registration challenge is bound to the session that requested it', async () => {
    const { h, b, auth } = await enrolled();
    const csrf = csrfFrom(await ownerHtml(b));
    const o = await b.postJson('/owner/passkeys/options', { csrf });
    const { options } = (await o.json()) as { options: Parameters<typeof auth.register>[0] };
    const reg = await newAuthenticator().register(options);
    // Same owner, another session (new login): the challenge does not transfer.
    const b2 = new Browser(h);
    expect((await login(b2, auth)).status).toBe(200);
    const csrf2 = csrfFrom(await ownerHtml(b2));
    expect((await b2.postJson('/owner/passkeys/verify', { csrf: csrf2, response: reg })).status).toBe(400);
    expect(h.state.credentials).toHaveLength(1);
  });
  it('refuses a duplicate credential', async () => {
    const { h, b, auth } = await enrolled();
    const csrf = csrfFrom(await ownerHtml(b));
    const o = await b.postJson('/owner/passkeys/options', { csrf });
    const { options } = (await o.json()) as { options: Parameters<typeof auth.register>[0] };
    // A credential with this id is already stored (as if registered earlier): the DO refuses the duplicate.
    const reg = await newAuthenticator().register(options);
    h.state.credentials.push({ ...h.state.credentials[0]!, id: reg.id, name: 'pre-existing' });
    const res = await b.postJson('/owner/passkeys/verify', { csrf, response: reg });
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: 'duplicate' });
    expect(h.state.credentials).toHaveLength(2);
  });
});

describe('backups (SEC-48)', () => {
  it('serve only to a session, as attachments with a sandboxing CSP', async () => {
    const { h, b } = await enrolled();
    const id = await h.state.putBackup({ cid: 'c', kind: 'event', target: 'e1.ZXZ0', op: 'delete', body: 'BEGIN:VCALENDAR\r\nX:<script>\r\nEND:VCALENDAR\r\n' });
    const cid = await h.state.putBackup({ cid: 'c', kind: 'contact', target: 'c1.Y2FyZA', op: 'update', body: 'BEGIN:VCARD\r\nEND:VCARD\r\n' });
    expect((await new Browser(h).get(`/owner/backup/${id}`)).status).toBe(303);
    const ev = await b.get(`/owner/backup/${id}`);
    expect(ev.status).toBe(200);
    expect(ev.headers.get('Content-Type')).toBe('text/calendar; charset=utf-8');
    expect(ev.headers.get('Content-Disposition')).toBe(`attachment; filename="backup-${id}.ics"`);
    expect(ev.headers.get('Content-Security-Policy')).toBe("default-src 'none'; sandbox");
    expect(ev.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(ev.headers.get('Cache-Control')).toBe('no-store');
    expect(await ev.text()).toContain('X:<script>');
    const card = await b.get(`/owner/backup/${cid}`);
    expect(card.headers.get('Content-Type')).toBe('text/vcard; charset=utf-8');
    expect(card.headers.get('Content-Disposition')).toBe(`attachment; filename="backup-${cid}.vcf"`);
    for (const path of ['/owner/backup/999', '/owner/backup/0', '/owner/backup/01', '/owner/backup/-1', '/owner/backup/1a', '/owner/backup/', '/owner/backup/99999999999999999']) {
      expect((await b.get(path)).status).toBe(404);
    }
    expect((await b.postForm(`/owner/backup/${id}`, {})).status).toBe(405);
  });
});

describe('routing', () => {
  it('unknown /owner paths are 404 and wrong methods 405', async () => {
    const { b } = await enrolled();
    expect((await b.get('/owner/')).status).toBe(404);
    expect((await b.get('/owner/nope')).status).toBe(404);
    expect((await b.get('/Owner')).status).toBe(404);
    expect((await b.postForm('/owner', {})).status).toBe(405);
    expect((await b.get('/owner/action')).status).toBe(405);
    expect((await b.get('/owner/login/verify')).status).toBe(405);
  });
  it('the new pages are exactly /owner/accounts, /owner/activity and /owner/security: near misses are 404', async () => {
    const { b } = await enrolled();
    for (const path of ['/owner/accounts/', '/owner/Accounts', '/owner/accounts/x', '/owner/accounts.html', '/owner/activity/', '/owner/ACTIVITY',
      '/owner/activity/1', '/owner/security/', '/owner/security/x', '/owner/settings']) {
      expect((await b.get(path)).status, path).toBe(404);
    }
  });
  it('the IP allowlist never applies to /owner (SEC-13)', async () => {
    const { h, auth } = await enrolled();
    const b = new Browser(h, STRANGER_IP);
    expect((await login(b, auth)).status).toBe(200);
    for (const path of Object.values(PAGES)) expect((await b.get(path)).status, path).toBe(200);
  });
  it('connected owners keep working after a re-login (the arming flow end to end)', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const b2 = new Browser(h);
    expect((await login(b2, owner.auth)).status).toBe(200);
    expect((await ownerAction(b2, 'connect-arm')).status).toBe(303);
  });
});
