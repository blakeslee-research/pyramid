// /owner* (DESIGN §3, §2.1, §2.5; SEC-9, SEC-45, SEC-48, SEC-55; P-2).
import { env as workerEnv } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { OWNER_ACTIONS } from '../../../src/auth/owner';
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
    const html = await ownerHtml(owner.browser);
    expect(html).toContain(owner.client.clientId);
    expect(html).toContain(tokens.access_token.split(':')[1]);
    expect(html).toContain('<code>mail.read</code>');
    expect(html).toContain('<code>owner@icloud.com</code>');
    expect(html).toContain('<code>friend@example.org</code>');
    expect(html).toContain('<code>160.79.104.0&#x2F;21</code>');
    expect(html).toContain('mail_send');
    expect(html).toContain('cid-audit-1');
    expect(html).toContain('href="/owner/backup/1"');
    expect(html).toContain('Only one passkey is enrolled');
    // No form can change the allowlist, flags or limits.
    const actions = [...html.matchAll(/name="action" value="([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(actions).size).toBeGreaterThan(5);
    for (const a of actions) expect((OWNER_ACTIONS as readonly string[]).includes(a ?? '')).toBe(true);
  });
  it('the read-only limits show every unset daily cap as "no daily cap" and a configured one as its number', async () => {
    const { b } = await enrolled(harness({ env: { LIMIT_SEND_PER_DAY: '25' } }));
    const html = await ownerHtml(b);
    expect(html).toContain('<dt>sendPerDay</dt><dd>25</dd>');
    for (const k of ['draftsPerDay', 'mailUpdatesPerDay', 'mailTrashPerDay', 'calendarWritesPerDay', 'contactWritesPerDay', 'deletesPerDay']) {
      expect(html, k).toContain(`<dt>${k}</dt><dd>no daily cap</dd>`);
    }
    expect(html).toContain('<dt>imapMaxConnections</dt><dd>2</dd>');
  });
  it('renders only fixed notice texts', async () => {
    const { b } = await enrolled();
    const known = await (await b.get('/owner?notice=kill-on')).text();
    expect(known).toContain('Kill switch is ON');
    const unknown = await (await b.get('/owner?notice=%3Cscript%3Ealert(1)%3C%2Fscript%3E')).text();
    expect(unknown).not.toContain('alert(1)');
    expect(unknown).not.toContain('id="notice"');
  });
  it('escapes every stored string (audit rows, backup targets, passkey names, grant data)', async () => {
    const { h, b } = await enrolled();
    const evil = '<img src=x onerror=alert(1)>"\'`';
    await h.state.recordAudit({ cid: evil.slice(0, 60), tool: evil, outcome: 'ok', targets: [evil], decision: evil.slice(0, 60) });
    await h.state.putBackup({ cid: 'c', kind: 'contact', target: evil, op: 'delete', body: 'x' });
    h.state.credentials.push({ ...h.state.credentials[0]!, id: 'second-cred', name: evil.slice(0, 60) });
    const client = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: evil });
    await h.state.setOAuthClientId(client.clientId);
    const html = await ownerHtml(b);
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&#96;');
  });

  it('shows the redirect URIs REGISTERED on the active client, and warns when the configuration differs from them', async () => {
    const { h, b } = await enrolled();
    const dd = (html: string, label: string): string | undefined => new RegExp(`<dt>${label}</dt><dd>([\\s\\S]*?)</dd>`).exec(html)?.[1];
    // No client yet: the configured list, as what the new client will register.
    let html = await ownerHtml(b);
    expect(dd(html, 'Redirect URIs')).toContain('(registered when the client is created)');
    // A client created through the owner page registers the configured list: no warning.
    await createOAuthClient(b);
    html = await ownerHtml(b);
    expect(unescapeHtml(dd(html, 'Redirect URIs') ?? '')).toContain(CLAUDE_CALLBACK);
    expect(html).not.toContain('id="redirect-mismatch"');
    // A client registered with another list (e.g. before OAUTH_EXTRA_REDIRECT_URI changed): the page shows what the
    // client really has and asks for a rotation.
    const older = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Claude' });
    await h.state.setOAuthClientId(older.clientId);
    html = await ownerHtml(b);
    expect(unescapeHtml(dd(html, 'Redirect URIs') ?? '')).toBe(`<code>${CLAUDE_CALLBACK}</code>`);
    expect(unescapeHtml(dd(html, 'Configured redirect URIs') ?? '')).toContain('https://claude.com/api/mcp/auth_callback');
    expect(html).toContain('id="redirect-mismatch"');
    // A pinned client that no longer exists.
    await oauthHelpers(h.deps).deleteClient(older.clientId);
    html = await ownerHtml(b);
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
    const html = await ownerHtml(same);
    expect(html).toContain('id="redirect-mismatch"');
    expect(unescapeHtml(html)).toContain(`<dt>Configured redirect URIs</dt><dd><code>https://claude.ai/api/mcp/auth_callback</code><br><code>https://claude.com/api/mcp/auth_callback</code><br><code>${extra}</code></dd>`);
  });

  it('shows the storage figures and the eventually-consistent grant-list note; a failing figure read does not break the page', async () => {
    const { h, b } = await enrolled();
    await h.state.recordAudit({ cid: 'c1', tool: 'mail_update', outcome: 'ok', targets: [], decision: null });
    await h.state.putBackup({ cid: 'c2', kind: 'contact', target: 'c1.abcd', op: 'delete', body: 'abcd' });
    let html = await ownerHtml(b);
    expect(html).toContain('Stored: 1 audit row.');
    expect(html).toContain('Stored: 1 backup, 4 bytes of at most 1,000,000,000.');
    expect(html).toContain('id="grants-lag"');
    h.state.failNext('storageStats');
    html = await ownerHtml(b);
    expect(html).toContain('Storage figures are unavailable right now.');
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
    const html = await ownerHtml(b);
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
    expect(await ownerHtml(b)).toContain('Armed until');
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
    // The secret never appears on the dashboard.
    expect(await ownerHtml(owner.browser)).not.toContain(owner.client.clientSecret);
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
    const html = await ownerHtml(b);
    expect(html).toContain('<h2>Removed mail</h2>');
    const s = section(html);
    expect(s.p).toContain('<p id="mail-remove" data-mail-remove="archive">');
    expect(s.p).toContain('When you ask your AI client to remove or delete an email, it goes to <strong>Archive</strong>.');
    expect(s.actions).toEqual(['mail-remove-trash']);
    expect(s.p).toContain(`data-confirm="${htmlEscape(REMOVED_MAIL_TRASH_CONFIRM)}"`);
    expect(s.p).toContain('>Send to Trash instead</button>');
    expect(html).toContain(htmlEscape(REMOVED_MAIL_NOTE));
    // The section sits between "Connect Claude" and "OAuth client".
    const at = (x: string): number => html.indexOf(x);
    expect(at('<h2>Connect Claude</h2>')).toBeLessThan(at('<h2>Removed mail</h2>'));
    expect(at('<h2>Removed mail</h2>')).toBeLessThan(at('<h2>OAuth client</h2>'));
    // One read per page, through the getter; the page never writes.
    expect(h.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(h.state.callCount('setMailRemoveDefault')).toBe(0);
  });

  it('round trip: the Trash action stores trash and the page offers Archive (no confirmation); the Archive action switches back', async () => {
    const { h, b } = await enrolled();
    const toTrash = await ownerAction(b, 'mail-remove-trash');
    expect(toTrash.status).toBe(303);
    expect(toTrash.headers.get('Location')).toBe(`${ORIGIN}/owner?notice=mail-remove-trash`);
    expect(h.state.mailRemoveTo).toBe('trash');
    let html = await ownerHtml(b, '/owner?notice=mail-remove-trash');
    expect(html).toContain(`<p class="notice" id="notice">${htmlEscape(NOTICES['mail-remove-trash'] ?? '')}</p>`);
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
    expect(toArchive.headers.get('Location')).toBe(`${ORIGIN}/owner?notice=mail-remove-archive`);
    expect(h.state.mailRemoveTo).toBe('archive');
    html = await ownerHtml(b, '/owner?notice=mail-remove-archive');
    expect(html).toContain(`<p class="notice" id="notice">${htmlEscape(NOTICES['mail-remove-archive'] ?? '')}</p>`);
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
    let res = await b.get('/owner');
    expect(res.status).toBe(200);
    let html = await res.text();
    expect(html).toContain('<h2>Removed mail</h2>');
    expect(html).toContain(`<p id="mail-remove">${htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`);
    expect(html).not.toContain('data-mail-remove');
    expect(html).not.toMatch(/value="mail-remove-/);
    expect(html).toContain('value="kill-on"');   // the rest of the page is there
    expect(h.records().filter((r) => r.event === 'owner_action' && r.reason === 'mail_remove_read_failed')).toHaveLength(1);
    // Deploy skew: an object without the method (stateCall's state_method_missing).
    Object.defineProperty(h.state, 'getMailRemoveDefault', { value: undefined, configurable: true });
    res = await b.get('/owner');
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
    const html = await ownerHtml(b);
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
    expect((await ownerAction(b, 'mail-remove-trash')).headers.get('Location')).toBe(`${ORIGIN}/owner?notice=mail-remove-trash`);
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
    expect(await res.json()).toEqual({ redirectTo: '/owner?notice=passkey-added' });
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
  it('the IP allowlist never applies to /owner (SEC-13)', async () => {
    const { h, auth } = await enrolled();
    const b = new Browser(h, STRANGER_IP);
    expect((await login(b, auth)).status).toBe(200);
    expect((await b.get('/owner')).status).toBe(200);
  });
  it('connected owners keep working after a re-login (the arming flow end to end)', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const b2 = new Browser(h);
    expect((await login(b2, owner.auth)).status).toBe(200);
    expect((await ownerAction(b2, 'connect-arm')).status).toBe(303);
  });
});
