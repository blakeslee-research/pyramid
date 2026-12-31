// The web tool pages through the real auth front: the list and the editor never show a key, what the owner typed is escaped,
// every change goes through the confirm page, which asks for the passkey exactly when the classifier says, and the test
// button runs the saved tool only.
import { beforeEach, describe, expect, it } from 'vitest';
import { KEY_UNSTORABLE_MESSAGE } from '../../../src/auth/owner';
import { SECRET_AGAIN_TEXT, webToolsPage } from '../../../src/auth/pages';
import { WEB_OWNER_TEST_TEXT } from '../../../src/auth/pages/activity';
import { KEY_AGAIN_TEXT } from '../../../src/auth/pages/changes';
import { WEB_ADDRESS_HINT } from '../../../src/auth/pages/web-tools';
import { createWebEgress } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { htmlEscape } from '../../../src/core/http';
import { runWebTool } from '../../../src/gateway/web-tools/run';
import { resetSettingsCache } from '../../../src/settings/store';
import { FAKE_WEB_KEY, FakeWeb, webText, webToolOf } from '../../fakes/fake-web';
import {
  Browser, ORIGIN, OWNER_IP, PANEL_TOKEN_KEY, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, harness, newAuthenticator, ownerHtml, planChange, unescapeHtml,
  type Harness, type PlanPage,
} from './helpers';

beforeEach(() => resetSettingsCache());

const LIST = '/owner/web-tools';
const NEW = '/owner/web-tool?new=1';
const TEST = '/owner/web-tools/test';

interface Owned { h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator> }

async function enrolled(): Promise<Owned> {
  const h = harness({ env: { LINKED_TOKEN_KEY: PANEL_TOKEN_KEY } });
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth };
}

const toolForm = (id: string, over: Record<string, string> = {}): Record<string, string> => ({
  edit: 'web-put', id, create: '1', name: 'place_info', description: 'Looks up a place.', method: 'GET', effect: '',
  url: 'https://api.example.com/v1/places/{city}', body: '', auth: 'none', dailyLimit: '100', perMinute: '10', maxChars: '20000',
  enabled: '1', 'arg.city.type': 'text', 'arg.city.required': '1', 'arg.city.description': 'The city', 'arg.city.format': 'any', ...over,
});

async function newId(t: Owned): Promise<string> {
  const id = /name="id" value="(w_[a-z0-9]{10})"/.exec(await ownerHtml(t.b, NEW))?.[1];
  if (id === undefined) throw new Error('the new-tool form has no id');
  return id;
}

async function apply(t: Owned, fields: Record<string, string>, o: { secret?: string; page?: string } = {}): Promise<{ plan: PlanPage; status: number }> {
  const plan = await planChange(t.b, o.page ?? LIST, fields);
  expect(plan.res.status, plan.html.slice(0, 800)).toBe(200);
  const res = await confirmChange(t.b, plan, {
    ...(plan.direction === 'widen' ? { auth: t.auth } : {}), ...(o.secret !== undefined ? { secret: o.secret } : {}),
  });
  return { plan, status: res.status };
}

async function withTool(over: Record<string, string> = {}, secret?: string): Promise<Owned & { id: string }> {
  const t = await enrolled();
  const id = await newId(t);
  const fields = toolForm(id, secret === undefined ? over : { ...over, secret });
  const done = await apply(t, fields, { page: NEW, ...(secret === undefined ? {} : { secret }) });
  expect(done.status).toBe(303);
  return { ...t, id };
}

describe('the web tool pages', () => {
  it('without a session redirect to the sign-in page', async () => {
    const h = harness();
    for (const path of [LIST, NEW, '/owner/web-tool?id=w_aaaaaaaaaa']) {
      const res = await new Browser(h).get(path);
      expect(res.status, path).toBe(303);
    }
  });

  it('a bad editor address is refused', async () => {
    const t = await enrolled();
    for (const path of ['/owner/web-tool', '/owner/web-tool?new=1&id=w_aaaaaaaaaa', '/owner/web-tool?id=nope']) {
      expect((await t.b.get(path)).status, path).toBe(400);
    }
  });

  it('the empty list offers a new tool and says what a web tool is', async () => {
    const t = await enrolled();
    const html = await ownerHtml(t.b, LIST);
    expect(html).toContain('id="web-empty"');
    expect(html).toContain('id="web-new"');
    expect(html).toContain('<a href="/owner/web-tools" aria-current="page">Web tools</a>');
    expect(html).toContain('Claude never sees the key');
  });

  it('creating asks for the passkey and shows where it is sent; the key is never shown again anywhere', async () => {
    const t = await enrolled();
    const id = await newId(t);
    const plan = await planChange(t.b, NEW, toolForm(id, { auth: 'bearer', secret: FAKE_WEB_KEY }));
    expect(plan.direction).toBe('widen');
    expect(plan.html).toContain('id="web-request"');
    expect(plan.html).toContain('data-web="host">api.example.com<');
    expect(plan.html).toContain('id="web-claude"');
    expect(plan.html).toContain('Claude can type free text into city');
    expect(plan.fields.secret).toBeUndefined();
    // The check page asks for the key under its own name, not as a provider app's client secret.
    expect(plan.html).toContain(htmlEscape(KEY_AGAIN_TEXT));
    expect(plan.html).toContain('<label>Key <input type="password" name="secret" value=""');
    expect(plan.html).not.toContain('Client secret');
    expect(plan.html).not.toContain(htmlEscape(SECRET_AGAIN_TEXT));
    expect((await confirmChange(t.b, plan, { auth: t.auth, secret: FAKE_WEB_KEY })).status).toBe(303);
    const list = await ownerHtml(t.b, LIST);
    expect(list).toContain('data-key="stored"');
    expect(list).toContain('of 100');
    await ownerHtml(t.b, `/owner/web-tool?id=${id}`);
    const changes = await ownerHtml(t.b, '/owner/changes');
    await ownerHtml(t.b, `/owner/changes?rev=${/rev=(\d+)/.exec(changes)?.[1] ?? '1'}`);
    expect(t.h.seen.join('\n')).not.toContain(FAKE_WEB_KEY);
    expect(t.h.logs.join('\n')).not.toContain(FAKE_WEB_KEY);
  });

  it('a key typed differently the second time saves nothing', async () => {
    const t = await enrolled();
    const id = await newId(t);
    const plan = await planChange(t.b, NEW, toolForm(id, { auth: 'bearer', secret: FAKE_WEB_KEY }));
    expect((await confirmChange(t.b, plan, { auth: t.auth, secret: `${FAKE_WEB_KEY}-other` })).status).toBe(409);
    expect(await ownerHtml(t.b, LIST)).toContain('id="web-empty"');
  });

  it('without the sealing secret a typed key is refused in words at both steps, and nothing is saved or kept', async () => {
    const t = await enrolled();
    const id = await newId(t);
    const fields = toolForm(id, { auth: 'bearer', secret: FAKE_WEB_KEY });
    // Checked while the secret was there, confirmed after it was gone.
    const plan = await planChange(t.b, NEW, fields);
    t.h.deps.cfg = { ...t.h.deps.cfg, linkedTokenKeyStrong: false };
    const confirmed = await confirmChange(t.b, plan, { auth: t.auth, secret: FAKE_WEB_KEY });
    const review = await planChange(t.b, NEW, fields);
    for (const [status, html] of [[confirmed.status, await confirmed.text()], [review.res.status, review.html]] as const) {
      expect(status).toBe(422);
      expect(html).toContain('id="edit-refused"');
      expect(html).toContain(htmlEscape(KEY_UNSTORABLE_MESSAGE));
      expect(html).not.toContain(FAKE_WEB_KEY);
    }
    expect(await t.h.state.settingsGet(-1)).toMatchObject({ rev: 0 });
    expect(t.h.state.calls.filter((c) => c.method === 'secretPut')).toHaveLength(0);
    expect(t.h.logs.join('\n')).not.toContain(FAKE_WEB_KEY);
  });

  it('a placeholder without a row brings the editor back with a row for it', async () => {
    const t = await enrolled();
    const id = await newId(t);
    const fields = toolForm(id);
    for (const k of Object.keys(fields)) if (k.startsWith('arg.')) delete fields[k];
    const plan = await planChange(t.b, NEW, fields);
    expect(plan.res.status).toBe(422);
    expect(plan.html).toContain('data-web-arg="city"');
    expect(plan.html).toContain('data-error="arg.city"');
    expect(plan.html).toContain('value="https:&#x2F;&#x2F;api.example.com&#x2F;v1&#x2F;places&#x2F;{city}"');
    expect(await t.h.state.settingsGet(-1)).toMatchObject({ rev: 0 });
  });

  it('the passkey is asked exactly when the change gives Claude more', async () => {
    const t = await withTool();
    const direction = async (fields: Record<string, string>): Promise<string | null> => (await apply(t, fields)).plan.direction;
    const edit = (over: Record<string, string>): Record<string, string> => toolForm(t.id, { create: '0', ...over });
    expect(await direction({ edit: 'web-switch', id: t.id, on: '0' })).toBe('narrow');
    expect(await direction({ edit: 'web-switch', id: t.id, on: '1' })).toBe('widen');
    expect(await direction(edit({ dailyLimit: '50' }))).toBe('narrow');
    expect(await direction(edit({ dailyLimit: '60' }))).toBe('widen');
    expect(await direction(edit({ dailyLimit: '60', description: 'Looks a place up.' }))).toBe('widen');
    expect(await direction({ edit: 'web-daily', dailyCalls: '500' })).toBe('narrow');
    expect(await direction({ edit: 'web-daily', dailyCalls: '' })).toBe('widen');
    expect(await direction({ edit: 'web-remove', id: t.id })).toBe('narrow');
    expect(await ownerHtml(t.b, LIST)).toContain('id="web-empty"');
  });

  it('switching off needs no passkey even from the list; the change log says it in words', async () => {
    const t = await withTool();
    const done = await apply(t, { edit: 'web-switch', id: t.id, on: '0' });
    expect(done.plan.stepUp).toBeNull();
    expect(done.status).toBe(303);
    const changes = await ownerHtml(t.b, '/owner/changes');
    expect(changes).toContain('switched off');
  });

  it('the editor of a saved tool warns about free text, and a changing tool about changes', async () => {
    const t = await withTool({ method: 'POST', url: 'https://api.example.com/v1/places/{city}' });
    const html = await ownerHtml(t.b, `/owner/web-tool?id=${t.id}`);
    expect(html).toContain('id="web-warn-text"');
    expect(html).toContain('id="web-warn-change"');
    expect(html).toContain('name="really"');
  });

  it('the test button runs the saved tool, whatever else is posted', async () => {
    const t = await withTool();
    const web = new FakeWeb();
    t.h.deps.webEgress = createWebEgress(t.h.env, t.h.cfg, { fetch: web.fetch });
    const page = await ownerHtml(t.b, `/owner/web-tool?id=${t.id}`);
    const res = await t.b.postForm(TEST, {
      csrf: csrfFrom(page), at: actionTokenFrom(page), id: t.id, 'test.city': 'Oslo', url: 'https://other.example.com/',
    });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('id="web-test-result"');
    expect(web.requests.map((r) => r.url.href)).toEqual(['https://api.example.com/v1/places/Oslo']);
  });

  it('the test button refuses a tool that is not saved', async () => {
    const t = await enrolled();
    const page = await ownerHtml(t.b, LIST);
    const res = await t.b.postForm(TEST, { csrf: csrfFrom(page), at: actionTokenFrom(page), id: 'w_aaaaaaaaaa' });
    expect(res.status).toBe(404);
  });

  it('escapes what the owner typed wherever it is shown', () => {
    const hostile = '<script>alert(1)</script>"\'';
    const html = webToolsPage({
      now: 0, csrf: 'c', actionToken: 'a', sessionExpiresAt: 0, hostname: 'bridge.test', notice: null, failClosed: false, problems: [],
      settingsOff: false, dropped: [{ id: hostile, name: hostile }], totalUsed: 0, totalLimit: null,
      tools: [{ id: hostile, name: hostile, description: hostile, host: hostile, method: 'GET', effect: 'read', enabled: true, used: 0, limit: null, key: 'none' }],
    }, 'n');
    expect(html).not.toContain('<script>alert(1)');
    expect(html).toContain(htmlEscape(hostile));
  });
});

/** The saved tool behind the test route, with a fake service: `press` posts the editor's test form. */
function behindTheRoute(t: Owned & { id: string }): { web: FakeWeb; fields: () => Promise<Record<string, string>>; press: (over?: Record<string, string>) => Promise<{ status: number; html: string }> } {
  const web = new FakeWeb();
  // The key is opened through env.STATE, which the harness does not point at its fake state by itself.
  const env = { ...t.h.env, STATE: { idFromName: () => ({}), get: () => t.h.state } as unknown as Env['STATE'] };
  t.h.deps.webEgress = createWebEgress(env, t.h.cfg, { fetch: web.fetch });
  const fields = async (): Promise<Record<string, string>> => {
    const page = await ownerHtml(t.b, `/owner/web-tool?id=${t.id}`);
    return { csrf: csrfFrom(page), at: actionTokenFrom(page), id: t.id, 'test.city': 'Oslo' };
  };
  return {
    web, fields,
    press: async (over = {}) => {
      const res = await t.b.postForm(TEST, { ...await fields(), ...over });
      return { status: res.status, html: await res.text() };
    },
  };
}

describe('the test route', () => {
  it('passes the checks of every owner form: a forged or repeated request sends nothing', async () => {
    const t = await withTool({ auth: 'bearer' }, FAKE_WEB_KEY);
    const { web, fields } = behindTheRoute(t);
    const good = await fields();
    expect((await t.b.postForm(TEST, good, { origin: 'https://evil.test' })).status).toBe(403);
    expect((await t.b.postForm(TEST, good, { origin: null })).status).toBe(403);
    expect((await t.b.postForm(TEST, { ...good, csrf: 'nope' })).status).toBe(403);
    expect((await t.b.postForm(TEST, good, { contentType: 'text/plain' })).status).toBe(400);
    expect((await t.b.get(TEST)).status).toBe(405);
    const stranger = await t.h.send(new Request(ORIGIN + TEST, {
      method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(good).toString(),
    }), { ip: OWNER_IP });
    expect(stranger.status).toBe(303);
    expect(web.requests).toHaveLength(0);
    expect((await t.b.postForm(TEST, good)).status).toBe(200);
    expect(web.requests).toHaveLength(1);
    expect((await t.b.postForm(TEST, good)).status).toBe(409);
    expect(web.requests).toHaveLength(1);
  });

  it('a tool that changes things sends nothing without the tick and exactly once with it', async () => {
    const t = await withTool({ method: 'POST' });
    const { web, press } = behindTheRoute(t);
    const without = await press();
    expect(without.status).toBe(422);
    expect(without.html).toContain('id="web-test-refused"');
    expect(web.requests).toHaveLength(0);
    expect((await press({ really: '1' })).status).toBe(200);
    expect(web.requests.map((r) => r.method)).toEqual(['POST']);
  });

  it('shows the answer of the service escaped', async () => {
    const t = await withTool();
    const { web, press } = behindTheRoute(t);
    web.reply(webText(200, '</pre><script>alert(1)</script>'));
    const { status, html } = await press();
    expect(status).toBe(200);
    expect(html).toContain('data-test="answer"');
    expect(html).toContain(htmlEscape('<script>alert(1)'));
    expect(html).not.toContain('<script>alert(1)');
  });

  it('shows no key that an HTML answer would give back once decoded', async () => {
    const key = 'FAKE+web/key=Zq81';
    const t = await withTool({ auth: 'bearer' }, key);
    const { web, press } = behindTheRoute(t);
    web.reply(webText(401, `Invalid key FAKE&#43;web&#x2F;key&#x3D;Zq81 or <span>${key.slice(0, 5)}</span><span>${key.slice(5)}</span>`, 'text/html'));
    const { html } = await press();
    expect(web.requests[0]!.headers.get('authorization')).toBe(`Bearer ${key}`);
    const shown = unescapeHtml(html);
    expect(shown).toContain('Invalid key [key removed] or [key removed]');
    expect(shown).not.toContain(key);
  });

  it('a run from here reads in Activity as the owner\'s own test, a call of Claude\'s does not', async () => {
    const t = await withTool();
    const { press } = behindTheRoute(t);
    await press();
    const own = async (): Promise<number> => (await ownerHtml(t.b, '/owner/activity')).split(htmlEscape(WEB_OWNER_TEST_TEXT)).length - 1;
    expect(await own()).toBe(1);
    await runWebTool(webToolOf({ id: t.id }), { city: 'Oslo' }, { deps: t.h.deps, cid: 'cid-mcp-00001', dailyCalls: null, source: 'mcp' });
    expect(await own()).toBe(1);
    const html = await ownerHtml(t.b, '/owner/activity');
    expect(html).toContain('cid-mcp-00001');
    expect(html).not.toContain('owner-test');
  });
});

describe('hostile and mistaken text on the web tool pages', () => {
  it('a tool description is escaped on the check page and on the editor', async () => {
    const t = await enrolled();
    const id = await newId(t);
    const hostile = 'Looks up a place. </textarea></pre><script>alert(1)</script>';
    const plan = await planChange(t.b, NEW, toolForm(id, { description: hostile }));
    expect(plan.res.status, plan.html.slice(0, 800)).toBe(200);
    expect(plan.html).toContain(htmlEscape('<script>alert(1)'));
    expect(plan.html).not.toContain('<script>alert(1)');
    expect((await confirmChange(t.b, plan, { auth: t.auth })).status).toBe(303);
    const editor = await ownerHtml(t.b, `/owner/web-tool?id=${id}`);
    expect(editor).toContain(htmlEscape('<script>alert(1)'));
    expect(editor).not.toContain('<script>alert(1)');
  });

  it('the address hint says that no key belongs in the address or a fixed header', async () => {
    const t = await enrolled();
    expect(await ownerHtml(t.b, NEW)).toContain(htmlEscape(WEB_ADDRESS_HINT));
    expect(WEB_ADDRESS_HINT).toContain('Do not put a key in the address or in a fixed header');
    expect(WEB_ADDRESS_HINT).toContain('A key goes in the key field below.');
  });
});
