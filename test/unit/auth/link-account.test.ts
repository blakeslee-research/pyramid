// Linking a work mail account from the owner page (DESIGN §14.3): start → provider sign-in → callback (no session:
// SameSite=Strict) → same-origin Finish form → code exchange with PKCE, read-only scope check, identity check, sealed
// storage. And unlinking.
import { describe, expect, it } from 'vitest';
import { b64urlEncode } from '../../../src/core/crypto';
import { openToken } from '../../../src/linked/seal';
import { FakeLinked, GMAIL_ADDRESS, GMAIL_SECRET, LINKED_ENV, M365_ADDRESS, M365_SECRET, M365_TENANT } from '../../fakes/fake-linked';
import { Browser, ORIGIN, enrollOwner, harness, login, newAuthenticator, ownerAction, ownerHtml, unescapeHtml, type Harness } from './helpers';

async function owner(env = {}): Promise<{ h: Harness; fake: FakeLinked; b: Browser; auth: ReturnType<typeof newAuthenticator> }> {
  const fake = new FakeLinked();
  const h = harness({ env: { ...LINKED_ENV, ...env }, fetch: fake.fetch });
  const auth = newAuthenticator();
  expect((await enrollOwner(new Browser(h), auth)).status).toBe(200);
  const b = new Browser(h);
  expect((await login(b, auth)).status).toBe(200);
  return { h, fake, b, auth };
}

/** Starts linking; returns the provider URL the browser was sent to. */
async function start(b: Browser, provider: 'm365' | 'gmail'): Promise<URL> {
  const res = await b.get(`/owner/link/start?provider=${provider}`);
  expect(res.status).toBe(303);
  return new URL(res.headers.get('Location')!);
}

/** The provider redirects back: a top-level cross-site navigation, so no session cookie (SameSite=Strict). */
async function callback(h: Harness, q: Record<string, string>): Promise<Response> {
  return new Browser(h).get(`/owner/link/callback?${new URLSearchParams(q).toString()}`);
}

function hidden(html: string, name: string): string {
  const m = new RegExp(`name="${name}" value="([^"]+)"`).exec(html);
  if (m === null) throw new Error(`no ${name} in page`);
  return unescapeHtml(m[1]!);
}

async function sha256b64url(s: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))));
}

describe('linking', () => {
  it('the whole flow links Microsoft 365 with a sealed refresh token, and PKCE ties the exchange to the start', async () => {
    const { h, fake, b } = await owner();
    const html = await ownerHtml(b);
    expect(html).toContain('Linked work accounts');
    expect(html).toContain('href="/owner/link/start?provider=m365"');
    const to = await start(b, 'm365');
    expect(to.origin + to.pathname).toBe(`https://login.microsoftonline.com/${M365_TENANT}/oauth2/v2.0/authorize`);
    expect(to.searchParams.get('redirect_uri')).toBe(`${ORIGIN}/owner/link/callback`);
    const state = to.searchParams.get('state')!;
    expect(state).toMatch(/^m365\./);

    const cb = await callback(h, { code: 'good-code', state });
    expect(cb.status).toBe(200);
    const page = await cb.text();
    expect(page).toContain('Finish linking Microsoft 365');
    expect(page).toContain('<meta name="referrer" content="same-origin">');   // so the POST carries Origin
    expect(fake.requests).toHaveLength(0);   // nothing is exchanged without the session

    const fin = await b.postForm('/owner/link/finish', { code: hidden(page, 'code'), state: hidden(page, 'state') });
    expect(fin.status).toBe(303);
    expect(fin.headers.get('Location')).toBe(`${ORIGIN}/owner?notice=linked-m365`);
    const tokenReq = fake.requests.find((r) => r.url.hostname === 'login.microsoftonline.com')!;
    const form = new URLSearchParams(tokenReq.body);
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(await sha256b64url(form.get('code_verifier')!)).toBe(to.searchParams.get('code_challenge'));
    const stored = await h.state.linkedGet('m365');
    expect(stored?.address).toBe(M365_ADDRESS);
    expect(await openToken(h.env, 'm365', M365_ADDRESS, stored!.sealed)).toBe(fake.tokens.m365.refresh);
    expect(await ownerHtml(b)).toContain(`linked as <code>${M365_ADDRESS}</code>`);
    // Nothing secret in any response.
    expect(h.seen.join('\n')).not.toMatch(new RegExp(`${M365_SECRET}|${GMAIL_SECRET}|m365-refresh|m365-access`));
  });

  it('links Gmail the same way (consent prompt, offline access)', async () => {
    const { h, fake, b } = await owner();
    const to = await start(b, 'gmail');
    expect(to.hostname).toBe('accounts.google.com');
    const page = await (await callback(h, { code: 'good-code', state: to.searchParams.get('state')!, scope: 'https://www.googleapis.com/auth/gmail.readonly' })).text();
    expect((await b.postForm('/owner/link/finish', { code: hidden(page, 'code'), state: hidden(page, 'state') })).headers.get('Location')).toBe(`${ORIGIN}/owner?notice=linked-gmail`);
    expect((await h.state.linkedGet('gmail'))?.address).toBe(GMAIL_ADDRESS);
    expect(fake.tokens.gmail.refreshes).toBe(0);
  });

  it('start needs a session and a linkable provider', async () => {
    const { h } = await owner({ GMAIL_CLIENT_SECRET: undefined });
    const anon = await new Browser(h).get('/owner/link/start?provider=m365');
    expect([anon.status, anon.headers.get('Location')]).toEqual([303, `${ORIGIN}/owner/login`]);
    const { b } = await owner({ GMAIL_CLIENT_SECRET: undefined });
    expect((await b.get('/owner/link/start?provider=gmail')).status).toBe(409);
    expect((await b.get('/owner/link/start?provider=icloud')).status).toBe(400);
  });

  it('finish requires the same session that started it, our Origin, and works once', async () => {
    const { h, fake, b, auth } = await owner();
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const fields = { code: 'good-code', state };
    expect((await b.postForm('/owner/link/finish', fields, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await b.postForm('/owner/link/finish', fields, { origin: null })).status).toBe(403);
    expect((await new Browser(h).postForm('/owner/link/finish', fields)).status).toBe(401);
    const other = new Browser(h);
    expect((await login(other, auth)).status).toBe(200);
    expect((await other.postForm('/owner/link/finish', fields)).status).toBe(403);   // another session: state MAC fails
    expect(fake.requests).toHaveLength(0);
    expect((await b.postForm('/owner/link/finish', fields)).status).toBe(303);
    expect((await b.postForm('/owner/link/finish', fields)).status).toBe(409);       // single use
    expect(fake.requests.filter((r) => r.url.hostname === 'login.microsoftonline.com')).toHaveLength(1);
  });

  it('a tampered or expired state is refused', async () => {
    const { h, b } = await owner();
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const tampered = state.replace(/^m365\./, 'gmail.');
    expect((await b.postForm('/owner/link/finish', { code: 'good-code', state: tampered })).status).toBe(403);
    expect((await callback(h, { code: 'good-code', state: 'nonsense' })).status).toBe(400);
    h.clock.advance(16 * 60_000);
    expect((await callback(h, { code: 'good-code', state })).status).toBe(400);
  });

  it('a provider error is reported without reflecting provider text, and nothing is exchanged', async () => {
    const { h, fake, b } = await owner();
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const res = await callback(h, { error: 'access_denied', error_description: '<script>alert(1)</script>', state });
    const page = await res.text();
    expect(res.status).toBe(400);
    expect(page).toContain('access_denied');
    expect(page).not.toContain('<script>alert');
    const weird = await (await callback(h, { error: '<b>x</b>', state })).text();
    expect(weird).not.toContain('<b>x</b>');
    expect(fake.requests).toHaveLength(0);
  });

  it('refuses another account than the configured address, and stores nothing', async () => {
    const { b, fake, h } = await owner();
    fake.identity.m365 = 'intruder@work.example';
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const res = await b.postForm('/owner/link/finish', { code: 'good-code', state });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(M365_ADDRESS);
    expect(await h.state.linkedGet('m365')).toBeNull();
  });

  it('refuses a token that could do more than read mail, and stores nothing', async () => {
    const { b, fake, h } = await owner();
    fake.tokens.m365.scope += ' https://graph.microsoft.com/Mail.Send';
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const res = await b.postForm('/owner/link/finish', { code: 'good-code', state });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('more than read-only');
    expect(await h.state.linkedGet('m365')).toBeNull();
  });

  it('a refused code reports failure without provider text', async () => {
    const { b, h } = await owner();
    const state = (await start(b, 'm365')).searchParams.get('state')!;
    const res = await b.postForm('/owner/link/finish', { code: 'bad-code-xyz', state });
    expect(res.status).toBe(502);
    expect(await res.text()).not.toContain('AADSTS');
    expect(await h.state.linkedGet('m365')).toBeNull();
  });
});

describe('unlinking', () => {
  it('deletes the stored token at once', async () => {
    const { h, b } = await owner();
    const state = (await start(b, 'gmail')).searchParams.get('state')!;
    await b.postForm('/owner/link/finish', { code: 'good-code', state });
    expect(await h.state.linkedGet('gmail')).not.toBeNull();
    const res = await ownerAction(b, 'linked-unlink', { provider: 'gmail' });
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner?notice=unlinked-gmail`);
    expect(await h.state.linkedGet('gmail')).toBeNull();
    expect((await ownerAction(b, 'linked-unlink', { provider: 'gmail' })).headers.get('Location')).toBe(`${ORIGIN}/owner?notice=unlink-none`);
    expect((await ownerAction(b, 'linked-unlink', { provider: 'icloud' })).headers.get('Location')).toBe(`${ORIGIN}/owner?notice=link-invalid`);
  });
});
