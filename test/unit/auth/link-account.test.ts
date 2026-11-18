// Linking a work mail account is SWITCHED OFF in the interim (GATEWAY-P4b plan §3, "Interim linking UI"): every route
// of the flow answers 409 "Linking a work account returns in a later update", contacts no provider and writes nothing,
// while the protections that still apply (owner session, Origin, the router's method checks; CSRF and the single-use
// action token on the owner page's Unlink) stay in force. Unlinking works on the per-account `links` table.
import { describe, expect, it } from 'vitest';
import { LINKING_PAUSED_STATUS, LINKING_PAUSED_TEXT } from '../../../src/auth/link-account';
import type { BridgeStateApi } from '../../../src/core/state';
import { FakeLinked, GMAIL_ADDRESS, LINKED_ENV, linkDirect, M365_ADDRESS } from '../../fakes/fake-linked';
import {
  Browser, ORIGIN, actionTokenFrom, csrfFrom, enrollOwner, harness, login, newAuthenticator, ownerAction, ownerHtml, unescapeHtml, type Harness,
} from './helpers';

/** Every Durable Object method that writes something a link flow could have touched. */
const WRITES: readonly (keyof BridgeStateApi)[] = [
  'linkPut', 'linkRotate', 'linkDelete', 'linkedPut', 'linkedRotate', 'linkedDelete', 'claimUse', 'claimOnce', 'putChallenge', 'recordFailure',
];

async function owner(env = {}): Promise<{ h: Harness; fake: FakeLinked; b: Browser; auth: ReturnType<typeof newAuthenticator> }> {
  const fake = new FakeLinked();
  const h = harness({ env: { ...LINKED_ENV, ...env }, fetch: fake.fetch });
  const auth = newAuthenticator();
  expect((await enrollOwner(new Browser(h), auth)).status).toBe(200);
  const b = new Browser(h);
  expect((await login(b, auth)).status).toBe(200);
  return { h, fake, b, auth };
}

/** Runs `fn` and returns the DO methods it called. */
async function callsDuring(h: Harness, fn: () => Promise<unknown>): Promise<string[]> {
  const before = h.state.calls.length;
  await fn();
  return h.state.calls.slice(before).map((c) => String(c.method));
}

async function expectPaused(res: Response): Promise<void> {
  expect(res.status).toBe(LINKING_PAUSED_STATUS);
  expect(unescapeHtml(await res.text())).toContain(LINKING_PAUSED_TEXT);
}

describe('the interim link flow (linking returns in a later update)', () => {
  it('the refusal is a 409 that says linking returns in a later update', () => {
    expect(LINKING_PAUSED_STATUS).toBe(409);
    expect(LINKING_PAUSED_TEXT).toBe('Linking a work account returns in a later update. Nothing was linked.');
  });

  it('start: no session → the login page; with the owner session → 409, no provider request, no write', async () => {
    const { h, fake, b } = await owner();
    const anon = await new Browser(h).get('/owner/link/start?provider=m365');
    expect([anon.status, anon.headers.get('Location')]).toEqual([303, `${ORIGIN}/owner/login`]);
    for (const q of ['?provider=m365', '?provider=gmail', '?provider=icloud', '']) {
      let res: Response | null = null;
      const calls = await callsDuring(h, async () => { res = await b.get(`/owner/link/start${q}`); });
      await expectPaused(res!);
      expect(calls.filter((m) => WRITES.includes(m as keyof BridgeStateApi)), q).toEqual([]);
      expect(res!.headers.get('Location')).toBeNull();
    }
    expect(fake.requests).toEqual([]);
    expect([h.state.links.size, h.state.linked.size]).toEqual([0, 0]);
  });

  it('callback: 409 whatever it carries, no state read or write, nothing exchanged', async () => {
    const { h, fake } = await owner();
    for (const q of ['code=good-code&state=m365.AAAAAAAAAAAAAAAAAAAAAA.1999999999.' + 'A'.repeat(43), 'error=access_denied&error_description=%3Cscript%3E', '']) {
      let res: Response | null = null;
      const calls = await callsDuring(h, async () => { res = await new Browser(h).get(`/owner/link/callback?${q}`); });
      await expectPaused(res!);
      expect(calls.filter((m) => m.startsWith('link') || WRITES.includes(m as keyof BridgeStateApi)), q).toEqual([]);
    }
    expect(fake.requests).toEqual([]);
  });

  it('finish: our Origin and the owner session are still required; then 409 and nothing is linked', async () => {
    const { h, fake, b } = await owner();
    const fields = { code: 'good-code', state: 'm365.AAAAAAAAAAAAAAAAAAAAAA.1999999999.' + 'A'.repeat(43) };
    expect((await b.postForm('/owner/link/finish', fields, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await b.postForm('/owner/link/finish', fields, { origin: null })).status).toBe(403);
    expect((await new Browser(h).postForm('/owner/link/finish', fields)).status).toBe(401);
    let res: Response | null = null;
    const calls = await callsDuring(h, async () => { res = await b.postForm('/owner/link/finish', fields); });
    await expectPaused(res!);
    expect(calls.filter((m) => WRITES.includes(m as keyof BridgeStateApi))).toEqual([]);
    expect(fake.requests).toEqual([]);
    expect([h.state.links.size, h.state.linked.size]).toEqual([0, 0]);
    expect(h.state.callCount('linkPut') + h.state.callCount('linkedPut')).toBe(0);
  });

  it('the method checks stay: GET-only start and callback, POST-only finish', async () => {
    const { b } = await owner();
    expect((await b.postForm('/owner/link/start', {})).status).toBe(405);
    expect((await b.postForm('/owner/link/callback', {})).status).toBe(405);
    expect((await b.get('/owner/link/finish')).status).toBe(405);
  });

  it('the owner page offers no Link button and says linking returns in a later update', async () => {
    const { b } = await owner();
    const html = await ownerHtml(b, '/owner/accounts');
    expect(html).toContain('Work sign-ins');
    expect(html).toContain('Linking returns in a later update.');
    expect(html).not.toContain('/owner/link/start');
    expect(html).toContain(`<code>${M365_ADDRESS}</code>`);
    expect(html).toContain(`<code>${GMAIL_ADDRESS}</code>`);
    expect((html.match(/not linked/g) ?? []).length).toBe(2);
  });
});

describe('unlinking (the per-account links table)', () => {
  it('deletes the link through linkDelete at once; unknown and absent accounts change nothing', async () => {
    const { h, fake, b } = await owner();
    await linkDirect(h.env, h.state, fake, 'gmail');
    expect(await ownerHtml(b, '/owner/accounts')).toContain(`linked as <code>${GMAIL_ADDRESS}</code>`);
    const res = await ownerAction(b, 'linked-unlink', { provider: 'gmail' });
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=unlinked-gmail`);
    expect(await h.state.linkGet('gmail')).toBeNull();
    expect(h.state.calls.filter((c) => c.method === 'linkDelete').map((c) => c.args[0])).toEqual(['gmail']);
    expect((await ownerAction(b, 'linked-unlink', { provider: 'gmail' })).headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=unlink-none`);
    expect((await ownerAction(b, 'linked-unlink', { provider: 'icloud' })).headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=link-invalid`);
    expect(h.state.callCount('linkedDelete')).toBe(0);
  });

  it('Unlink still needs the CSRF token, our Origin and an unused action token', async () => {
    const { h, fake, b } = await owner();
    await linkDirect(h.env, h.state, fake, 'm365');
    const html = await ownerHtml(b, '/owner/accounts');
    const form = { csrf: csrfFrom(html), at: actionTokenFrom(html), action: 'linked-unlink', provider: 'm365' };
    expect((await b.postForm('/owner/action', { ...form, csrf: 'wrong' })).status).toBe(403);
    expect((await b.postForm('/owner/action', form, { origin: 'https://evil.example' })).status).toBe(403);
    expect(await h.state.linkGet('m365')).not.toBeNull();
    expect((await b.postForm('/owner/action', form)).status).toBe(303);
    expect(await h.state.linkGet('m365')).toBeNull();
    expect((await b.postForm('/owner/action', form)).status).toBe(409);   // the action token is single use
  });
});
