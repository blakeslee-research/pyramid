// The owner routes of S5b: the Settings page, the settings download, the restore (upload, check page, confirm, undo), the
// basics forms and when they ask for the passkey, and the iCloud page with its connection check.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  BASICS_UNREADABLE_TEXT, CONFLICT_MESSAGE, FILE_VARIABLES, RESTORE_BODY_MAX, RESTORE_CHOOSE_REASON, RESTORE_FILE_CHANGED_MESSAGE, STEPUP_REQUIRED_MESSAGE,
} from '../../../src/auth/owner';
import { RESTORE_OTHER_TEXT, RESTORE_OWN_TEXT, TOOLS_FAIL_CLOSED_TEXT, WEB_TOOLS_FAIL_CLOSED_TEXT } from '../../../src/auth/pages';
import { CONFIG_VARS } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { htmlEscape } from '../../../src/core/http';
import { canonicalJson } from '../../../src/settings/doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { MAX_SETTINGS_FILE_BYTES } from '../../../src/settings/transfer';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { stateNamespace } from '../gateway/oauth/helpers';
import {
  Browser, ORIGIN, OWNER_IP, PANEL_TOKEN_KEY, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, formFieldsFor, harness,
  newAuthenticator, ownerHtml, planChange, unescapeHtml, type Harness, type PlanPage,
} from './helpers';

beforeEach(() => resetSettingsCache());
afterEach(() => resetSettingsCache());

const SETTINGS = '/owner/settings';
const ICLOUD = '/owner/account?id=icloud';
const DOWNLOAD = '/owner/settings/download';
const UPLOAD = '/owner/settings/restore';
const APPLY = '/owner/settings/restore/apply';
const CHECK = '/owner/provider-account/check';
const MARKER = 'HOSTILEMARKER';
const ICLOUD_PW = 'abcd-efgh-ijkl-mnop';

interface Panel { h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator>; state: FakeState }

async function panel(): Promise<Panel> {
  const clock = new FakeClock(Date.now());
  const state = new FakeState({ now: clock.now });
  const env: Partial<Env> = { STATE: stateNamespace(state), LINKED_TOKEN_KEY: PANEL_TOKEN_KEY };
  const h = harness({ env, state, clock });
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth, state };
}

const headRev = async (t: Panel): Promise<number> => (await t.state.settingsGet(-1)).rev;
async function headDoc(t: Panel): Promise<string> {
  const head = await t.state.settingsGet(-1);
  if ('unchanged' in head) throw new Error('no head');
  return canonicalJson(JSON.parse(head.doc));
}
const where = (r: Response): string => (r.headers.get('Location') ?? '').replace(ORIGIN, '');

/** Plans `fields` from `page` and confirms: a widening change with the passkey. */
async function apply(t: Panel, page: string, fields: Record<string, string>, secret?: string): Promise<{ plan: PlanPage; res: Response }> {
  const plan = await planChange(t.b, page, fields);
  expect(plan.res.status, plan.html.slice(0, 600)).toBe(200);
  const res = await confirmChange(t.b, plan, { ...(plan.direction === 'widen' ? { auth: t.auth } : {}), ...(secret !== undefined ? { secret } : {}) });
  expect(res.status === 303 || res.status === 200).toBe(true);
  return { plan, res };
}

interface PostOptions { origin?: string | null; browser?: Browser }

/** A multipart form as a browser posts it: text fields, and optionally a chosen file. */
async function postMultipart(t: Panel, path: string, fields: Record<string, string>, file?: string | Uint8Array,
  o: PostOptions = {}): Promise<Response> {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  if (file !== undefined) form.append('file', new Blob([file]), 'settings.json');
  const b = o.browser ?? t.b;
  const headers = new Headers();
  if (b.cookies.size > 0) headers.set('Cookie', b.cookieHeader());
  if (o.origin !== null) headers.set('Origin', o.origin ?? ORIGIN);
  const res = await t.h.send(new Request(ORIGIN + path, { method: 'POST', headers, body: form }), { ip: OWNER_IP });
  b.absorb(res);
  return res;
}

async function tokens(t: Panel): Promise<{ csrf: string; at: string }> {
  const html = await ownerHtml(t.b, SETTINGS);
  return { csrf: csrfFrom(html), at: actionTokenFrom(html) };
}

async function upload(t: Panel, content: string | Uint8Array): Promise<Response> {
  return postMultipart(t, UPLOAD, await tokens(t), content);
}

interface RestorePage { res: Response; html: string; fields: Record<string, string>; stepUp: PlanPage['stepUp'] }

async function readRestorePage(res: Response): Promise<RestorePage> {
  const html = await res.text();
  const form = /<form method="post" action="\/owner\/settings\/restore\/apply" enctype="multipart\/form-data" id="confirm-change"([^>]*)>([\s\S]*?)<\/form>/.exec(html);
  const fields: Record<string, string> = {};
  for (const m of (form?.[2] ?? '').matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) fields[unescapeHtml(m[1] ?? '')] = unescapeHtml(m[2] ?? '');
  const attr = /data-stepup="([^"]*)"/.exec(form?.[1] ?? '')?.[1];
  return { res, html, fields, stepUp: attr === undefined ? null : JSON.parse(unescapeHtml(attr)) as PlanPage['stepUp'] };
}

async function checkPage(t: Panel, content: string): Promise<RestorePage> {
  const page = await readRestorePage(await upload(t, content));
  expect(page.res.status, page.html.slice(0, 800)).toBe(200);
  return page;
}

/** The confirm form as the check page posts it: the file is a hidden field's text, not an upload. */
async function confirmRestore(t: Panel, p: RestorePage, o: { passkey?: boolean; file?: string } & PostOptions = {}): Promise<Response> {
  const fields: Record<string, string> = { ...p.fields, ...(o.file !== undefined ? { file: o.file } : {}) };
  if (o.passkey !== false && p.stepUp !== null) {
    fields.stepup = JSON.stringify({ challenge: p.stepUp.challenge, assertion: await t.auth.assert(p.stepUp) });
  }
  return postMultipart(t, APPLY, fields, undefined, o);
}

async function download(t: Panel): Promise<string> {
  const res = await t.b.get(DOWNLOAD);
  expect(res.status).toBe(200);
  return res.text();
}

/** A change of the time zone and the mail connections, so there is something to restore. */
async function settle(t: Panel, zone: string, connections: string): Promise<void> {
  await apply(t, SETTINGS, { edit: 'basics-timezone', timeZone: zone });
  await apply(t, ICLOUD, { edit: 'basics-connections', connections });
}

describe('the Settings page', () => {
  it('needs the session, and offers the download and the upload', async () => {
    const t = await panel();
    const stranger = await new Browser(t.h).get(SETTINGS);
    expect([stranger.status, where(stranger)]).toEqual([303, '/owner/login']);
    const html = await ownerHtml(t.b, SETTINGS);
    expect(html).toContain('id="global-switches"');
    expect(html).toContain('id="download-settings"');
    expect(html).toContain('enctype="multipart/form-data"');
    expect(html).toContain('id="download-not-in-file"');
    expect((await t.b.postForm(SETTINGS, {})).status).toBe(405);
  });
});

describe('the download', () => {
  it('is an attachment that is never rendered, holds no secret, and is logged without its content', async () => {
    const t = await panel();
    await apply(t, ICLOUD, { edit: 'icloud-password', secret: ICLOUD_PW }, ICLOUD_PW);
    await apply(t, SETTINGS, { edit: 'basics-timezone', timeZone: 'Europe/Berlin' });
    const res = await t.b.get(DOWNLOAD);
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Disposition')).toMatch(/^attachment; filename="pyramid-settings-\d{4}-\d{2}-\d{2}\.json"$/);
    expect(res.headers.get('Content-Type')).toBe('application/json; charset=utf-8');
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('Content-Security-Policy')).toBe("default-src 'none'; sandbox");
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    const text = await res.text();
    const file = JSON.parse(text) as { format: string; version: number; mark: string; sections: { providers: { icloudPassword: unknown } } };
    expect([file.format, file.version]).toEqual(['pyramid-settings', 1]);
    expect(file.mark).toMatch(/^[0-9a-f]{64}$/);
    expect(file.sections.providers.icloudPassword).toBe(true);
    for (const never of [ICLOUD_PW, TEST_PASSWORD, PANEL_TOKEN_KEY, 'secretRef', 'keyRef', 'passwordRef', 'acct:']) {
      expect(text, never).not.toContain(never);
    }
    expect(t.h.logs.join('\n')).toContain('settings-download');
    expect(t.h.logs.filter((l) => l.includes('settings-download')).join('\n')).not.toContain('Europe/Berlin');
  });

  it('is refused without a session and for a request from elsewhere', async () => {
    const t = await panel();
    const stranger = await new Browser(t.h).get(DOWNLOAD);
    expect([stranger.status, where(stranger)]).toEqual([303, '/owner/login']);
    const bad: Record<string, string>[] = [
      { Origin: 'https://evil.example.com' }, { Origin: 'null' }, { 'Sec-Fetch-Site': 'cross-site' }, { 'Sec-Fetch-Site': 'same-site' },
    ];
    for (const headers of bad) {
      const res = await t.b.get(DOWNLOAD, headers);
      expect(res.status, JSON.stringify(headers)).toBe(403);
      expect(res.headers.get('Content-Disposition')).toBeNull();
    }
    expect((await t.b.get(DOWNLOAD, { 'Sec-Fetch-Site': 'same-origin' })).status).toBe(200);
    expect((await t.b.postForm(DOWNLOAD, {})).status).toBe(405);
  });
});

describe('the restore routes pass the checks of every owner form first', () => {
  it('the upload', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = await download(t);
    await settle(t, 'Asia/Tokyo', '1');
    const rev = await headRev(t);
    const fields = await tokens(t);
    for (const origin of ['https://evil.example.com', 'null', null]) {
      expect((await postMultipart(t, UPLOAD, fields, file, { origin })).status, String(origin)).toBe(403);
    }
    expect((await postMultipart(t, UPLOAD, { ...fields, csrf: 'nonsense' }, file)).status).toBe(403);
    const stranger = await postMultipart(t, UPLOAD, fields, file, { browser: new Browser(t.h) });
    expect(stranger.status).toBe(303);
    expect((await t.b.postForm(UPLOAD, { ...fields, file })).status).toBe(400);
    expect((await t.b.get(UPLOAD)).status).toBe(405);
    expect(t.h.logs.join('\n')).not.toContain('settings-restore-check');
    // One use of the token: the second is refused.
    expect((await postMultipart(t, UPLOAD, fields, file)).status).toBe(200);
    expect((await postMultipart(t, UPLOAD, fields, file)).status).toBe(409);
    expect(await headRev(t)).toBe(rev);
  });

  it('the confirm', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = await download(t);
    await settle(t, 'Asia/Tokyo', '1');
    const rev = await headRev(t);
    const page = await checkPage(t, file);
    for (const origin of ['https://evil.example.com', 'null', null]) {
      expect((await confirmRestore(t, page, { origin })).status, String(origin)).toBe(403);
    }
    expect((await confirmRestore(t, { ...page, fields: { ...page.fields, csrf: 'nonsense' } })).status).toBe(403);
    expect((await confirmRestore(t, page, { browser: new Browser(t.h) })).status).toBe(303);
    expect((await t.b.postForm(APPLY, page.fields)).status).toBe(400);
    expect(await headRev(t)).toBe(rev);
    expect((await confirmRestore(t, page)).status).toBe(303);
    expect((await confirmRestore(t, page)).status).toBe(409);
    expect(await headRev(t)).toBe(rev + 1);
  });

  it('the ordinary settings routes take no restore', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = await download(t);
    await settle(t, 'Asia/Tokyo', '1');
    const rev = await headRev(t);
    const plan = await planChange(t.b, SETTINGS, { edit: 'restore', file: file.slice(0, 1000) });
    expect(plan.res.status).toBe(422);
    const html = await ownerHtml(t.b, SETTINGS);
    const res = await t.b.postForm('/owner/settings/apply', {
      csrf: csrfFrom(html), at: actionTokenFrom(html), edit: 'restore', file: file.slice(0, 1000), hash: '0'.repeat(64), base: String(rev),
    });
    expect(res.status).toBe(422);
    expect(await headRev(t)).toBe(rev);
  });
});

describe('a file that cannot be restored is refused in words, and nothing of it is repeated', () => {
  it('for each way it can be wrong', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const good = JSON.parse(await download(t)) as Record<string, unknown> & { covers: string[]; sections: Record<string, unknown> };
    const rev = await headRev(t);
    const marked = { ...good, about: MARKER };
    const json = (o: unknown): string => JSON.stringify(o);
    const cases: [string, string | Uint8Array, string][] = [
      ['larger than a file may be', json({ ...marked, about: MARKER.repeat(Math.ceil(MAX_SETTINGS_FILE_BYTES / MARKER.length) + 1) }).slice(0, MAX_SETTINGS_FILE_BYTES + 1000), 'larger than 1.5 MB'],
      ['not UTF-8', new Uint8Array([...new TextEncoder().encode(`{"about":"${MARKER}`), 0xff, 0xfe, 0x22, 0x7d]), 'not UTF-8'],
      ['not JSON', `{${MARKER}`, 'not JSON'],
      ['not a settings file', json({ [MARKER]: 1 }), 'not a Pyramid settings file'],
      ['a newer version', json({ ...marked, version: 2 }), 'newer version of Pyramid'],
      ['an unknown part', json({ ...marked, covers: [...good.covers, MARKER], sections: { ...good.sections, [MARKER]: {} } }), 'does not know'],
      ['prototype members', json(marked).replace('{', `{"__proto__":{"polluted":"${MARKER}"},`), 'does not have'],
      ['a secret’s name', json({ ...marked, sections: { ...good.sections, providers: { icloudPassword: false, accounts: { other: { passwordRef: `acct:other:${MARKER}` } } } } }), 'names a stored secret'],
    ];
    for (const [what, content, words] of cases) {
      const res = await upload(t, content);
      const html = await res.text();
      expect(res.status, what).toBe(422);
      expect(html, what).toContain('id="settings-refused"');
      expect(html, what).toContain(words);
      expect(html, what).not.toContain(MARKER);
    }
    expect((Object.prototype as unknown as Record<string, unknown>).polluted).toBeUndefined();
    expect(t.h.logs.join('\n')).not.toContain(MARKER);
    expect(await headRev(t)).toBe(rev);
  });

  it('a body over the limit is refused before it is read, and no file at all is asked for again', async () => {
    const t = await panel();
    const huge = await upload(t, 'x'.repeat(RESTORE_BODY_MAX + 1));
    expect(huge.status).toBe(400);
    expect(await huge.text()).toContain('too large');
    const none = await postMultipart(t, UPLOAD, await tokens(t));
    expect(none.status).toBe(422);
    expect(await none.text()).toContain(htmlEscape(RESTORE_CHOOSE_REASON));
    expect(await headRev(t)).toBe(0);
  });

  it('speaks about the file, never about what is stored, when a part of it cannot be used', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const good = await download(t);
    const rev = await headRev(t);
    const withPart = (name: string, items: unknown): string => {
      const file = JSON.parse(good) as { covers: string[]; sections: Record<string, unknown> };
      if (!file.covers.includes(name)) file.covers.push(name);
      file.sections[name] = items;
      return JSON.stringify(file);
    };
    const unreadable = 'A part of the settings cannot be read by this version of Pyramid, so this file cannot be restored as it is.';
    const cases: [string, string, string[]][] = [
      ['an unusable web tool', withPart('web', { tools: { w_aaaaaaaaaa: { name: MARKER } }, dailyCalls: null }),
        ['With this file, a web tool could not be used by this version of Pyramid. (Web tools) (web tool w_aaaaaaaaaa)']],
      ['an unreadable basics part', withPart('basics', { connections: MARKER }),
        [unreadable, '(iCloud addresses and folders, time zone, switches for every account)']],
      ['an unreadable tools part', withPart('tools', { builtin: MARKER }), [unreadable, '(Tools)']],
    ];
    for (const [what, content, words] of cases) {
      const res = await upload(t, content);
      const html = await res.text();
      expect(res.status, what).toBe(422);
      const refused = /id="settings-refused">([\s\S]*?)<\/div>/.exec(html)?.[1] ?? '';
      expect(refused, what).toContain('Nothing was changed.');
      for (const w of words) expect(refused, what).toContain(htmlEscape(w));
      for (const w of [BASICS_UNREADABLE_TEXT, TOOLS_FAIL_CLOSED_TEXT, WEB_TOOLS_FAIL_CLOSED_TEXT]) expect(html, what).not.toContain(htmlEscape(w));
      expect(refused, what).not.toMatch(/\bstored\b|no longer works|Claude/);
      expect(html, what).not.toContain(MARKER);
    }
    expect(await headRev(t)).toBe(rev);
  });

  it('a file that would change nothing', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const rev = await headRev(t);
    const res = await upload(t, await download(t));
    expect(res.status).toBe(422);
    expect(await res.text()).toContain('This would change nothing');
    expect(await headRev(t)).toBe(rev);
  });
});

describe('restoring', () => {
  it('shows the change, needs the passkey, restores exactly the file, and Undo brings back exactly what was', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = await download(t);
    const a = await headDoc(t);
    await settle(t, 'Asia/Tokyo', '1');
    const b = await headDoc(t);
    const rev = await headRev(t);

    const page = await checkPage(t, file);
    expect(page.html).toContain(htmlEscape(RESTORE_OWN_TEXT));
    expect(page.html).toContain('Confirm with passkey and restore');
    expect(page.html).toContain('data-part="basics"');
    expect(page.html).toContain('Europe&#x2F;Berlin');
    expect(page.stepUp).not.toBeNull();
    expect(await headRev(t)).toBe(rev);

    const without = await readRestorePage(await confirmRestore(t, page, { passkey: false }));
    expect(without.html).toContain(htmlEscape(STEPUP_REQUIRED_MESSAGE));
    expect(await headRev(t)).toBe(rev);

    const res = await confirmRestore(t, without);
    expect(res.status).toBe(303);
    expect(where(res).startsWith(`${SETTINGS}?notice=settings-applied`)).toBe(true);
    expect(await headDoc(t)).toBe(a);
    expect(await ownerHtml(t.b, '/owner/changes')).toContain('Restore settings from a file');

    await apply(t, '/owner/changes', { edit: 'undo', rev: String(rev + 1) });
    expect(await headDoc(t)).toBe(b);
  });

  it('the undo of a large restore cuts no line, and shows the removed filter rules first', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = JSON.parse(await download(t)) as { sections: Record<string, unknown> };
    const addresses = Array.from({ length: 150 }, (_, n) => `friend-${n}@example.org`);
    const domains = Array.from({ length: 100 }, (_, n) => `bank-${n}.example`);
    file.sections.policy = { outboundAllowlist: addresses, dailyCaps: {}, writableSharedCalendars: [] };
    file.sections.mailFilter = {
      defaults: { mode: 'block', rules: domains.map((value) => ({ kind: 'domain', value, effect: 'block', field: 'any' })), categories: [], ai: false },
      accounts: {}, ai: { model: 'clef-flash', dailyCalls: 10, threshold: 0.4 },
    };
    const uploaded = await readRestorePage(await upload(t, JSON.stringify(file)));
    expect(uploaded.res.status, /id="settings-refused">([\s\S]{0,600})/.exec(uploaded.html)?.[1]).toBe(200);
    expect((await confirmRestore(t, uploaded)).status).toBe(303);

    const undo = await planChange(t.b, '/owner/changes', { edit: 'undo', rev: String(await headRev(t)) });
    expect(undo.res.status).toBe(200);
    for (const a of [...addresses, ...domains]) expect(undo.html).toContain(htmlEscape(a));
    expect(undo.html).not.toMatch(/and \d+ more line/);
    expect(undo.html).not.toContain('id="plan-unlisted"');
    // The last removed rule still stands before the first of the other lines.
    const rule = undo.html.indexOf(htmlEscape(domains.at(-1)!));
    expect(rule).toBeGreaterThan(0);
    expect(rule).toBeLessThan(undo.html.indexOf(htmlEscape(addresses[0]!)));
  });

  it('refuses a file changed between check and confirm, and shows it for what it is', async () => {
    const t = await panel();
    await settle(t, 'Europe/Berlin', '3');
    const file = await download(t);
    await settle(t, 'Asia/Tokyo', '1');
    const rev = await headRev(t);
    const page = await checkPage(t, file);
    const other = page.fields.file!.replace('Europe/Berlin', 'Europe/London');
    expect(other).not.toBe(page.fields.file);
    const res = await readRestorePage(await confirmRestore(t, page, { file: other }));
    expect(res.res.status).toBe(200);
    expect(res.html).toContain(htmlEscape(RESTORE_FILE_CHANGED_MESSAGE));
    expect(res.html).not.toContain(htmlEscape(CONFLICT_MESSAGE));
    expect(res.html).toContain(htmlEscape(RESTORE_OTHER_TEXT));
    expect(await headRev(t)).toBe(rev);

    // The settings changed in between and the file did not: that is someone else's change, and is said so.
    const second = await checkPage(t, file);
    await settle(t, 'America/Chicago', '2');
    const stale = await readRestorePage(await confirmRestore(t, second));
    expect(stale.res.status).toBe(200);
    expect(stale.html).toContain(htmlEscape(CONFLICT_MESSAGE));
    expect(stale.html).not.toContain(htmlEscape(RESTORE_FILE_CHANGED_MESSAGE));
    expect(await headRev(t)).toBe(rev + 2);
  });
});

describe('when the passkey is asked', () => {
  it('for anything that can let Claude reach more; not for a switch off or the time zone', async () => {
    const t = await panel();
    const cases: [string, Record<string, string>, 'narrow' | 'widen'][] = [
      [SETTINGS, { edit: 'basics-copy' }, 'widen'],
      [SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '0' }, 'narrow'],
      [SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '1' }, 'widen'],
      [SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '0' }, 'narrow'],
      [SETTINGS, { edit: 'basics-file', part: 'mail.send' }, 'widen'],
      [SETTINGS, { edit: 'basics-timezone', timeZone: 'Asia/Tokyo' }, 'narrow'],
      [SETTINGS, { edit: 'basics-file', part: 'timeZone' }, 'narrow'],
      [ICLOUD, { edit: 'basics-icloud', address: 'other@icloud.com', mailUser: '', calendarUser: '', aliases: '' }, 'widen'],
      [ICLOUD, { edit: 'basics-folders', 'folder.sent': 'My Sent' }, 'widen'],
      [ICLOUD, { edit: 'basics-connections', connections: '1' }, 'widen'],
      [ICLOUD, { edit: 'basics-file', part: 'icloud' }, 'widen'],
    ];
    for (const [page, fields, direction] of cases) {
      const { plan } = await apply(t, page, fields);
      const label = JSON.stringify(fields);
      expect(plan.direction, label).toBe(direction);
      expect(plan.stepUp === null, label).toBe(direction === 'narrow');
    }
  });

  it('says on the check page which password a changed address will use', async () => {
    const t = await panel();
    const plan = await planChange(t.b, ICLOUD, { edit: 'basics-icloud', address: 'other@icloud.com', mailUser: '', calendarUser: '', aliases: '' });
    expect(plan.html).toContain('APPLE_APP_PASSWORD');
    expect(plan.html).toContain('other@icloud.com');
    expect(await headRev(t)).toBe(0);
  });
});

describe('the iCloud page', () => {
  it('shows where each value comes from, and keeps what was typed when a form is refused', async () => {
    const t = await panel();
    expect(await ownerHtml(t.b, ICLOUD)).toContain('data-source="file" id="source-connections"');
    await apply(t, ICLOUD, { edit: 'basics-connections', connections: '1' });
    expect(await ownerHtml(t.b, ICLOUD)).toContain('data-source="panel" id="source-connections"');
    const refused = await planChange(t.b, ICLOUD, { edit: 'basics-icloud', address: 'nobody', mailUser: '', calendarUser: '', aliases: '' });
    expect(refused.res.status).toBe(422);
    expect(refused.html).toContain('id="icloud-refused"');
    expect(refused.html).toContain('value="nobody"');
  });

  it('checks the connection only behind the owner-form checks', async () => {
    const t = await panel();
    const page = await ownerHtml(t.b, ICLOUD);
    const fields = formFieldsFor(page, CHECK);
    expect(fields.id).toBe('icloud');
    t.h.egressCalls.length = 0;
    for (const origin of ['https://evil.example.com', 'null', null]) {
      expect((await t.b.postForm(CHECK, fields, { origin })).status, String(origin)).toBe(403);
    }
    expect((await t.b.postForm(CHECK, { ...fields, csrf: 'nonsense' })).status).toBe(403);
    expect((await new Browser(t.h).postForm(CHECK, fields)).status).toBe(303);
    expect(t.h.egressCalls).toEqual([]);
    // No server answers in this test: every service is reported on the iCloud page itself, and nothing is saved.
    const res = await t.b.postForm(CHECK, fields);
    const html = await res.text();
    expect(res.status, html.slice(0, 600)).toBe(200);
    expect(html).toContain('data-check="imap" data-ok="0"');
    expect((await t.b.postForm(CHECK, fields)).status).toBe(409);
    expect(await headRev(t)).toBe(0);
  });
});

describe('the fate of every config file variable (R11, PLAN 5)', () => {
  const byFate = (fate: string): string[] => FILE_VARIABLES.filter((v) => v.fate === fate).map((v) => v.variable).sort();

  it('names every variable of the config file exactly once: a new one must be given a fate', () => {
    expect(FILE_VARIABLES.map((v) => v.variable).sort()).toEqual([...CONFIG_VARS].sort());
  });

  it('keeps the address, the doors and the break-glass variables out of the panel\'s reach', () => {
    expect(byFate('file')).toEqual(['BRIDGE_DISABLED', 'IP_ALLOWLIST_EXTRA', 'IP_ALLOWLIST_MODE', 'OAUTH_CLIENT_MODE', 'OAUTH_EXTRA_REDIRECT_URI',
      'PANEL_SETTINGS', 'PUBLIC_HOSTNAME']);
    expect(byFate('limit')).toEqual(['CALENDAR_WRITE_SHARED', 'LIMIT_CALENDAR_WRITES_PER_DAY', 'LIMIT_CONTACT_WRITES_PER_DAY', 'LIMIT_DELETES_PER_DAY',
      'LIMIT_DRAFTS_PER_DAY', 'LIMIT_MAIL_TRASH_PER_DAY', 'LIMIT_MAIL_UPDATES_PER_DAY', 'LIMIT_SEND_PER_DAY', 'OUTBOUND_ALLOWLIST']);
  });
});

describe('the Tools page after a switch for every account is off', () => {
  it('names the Settings page, not the config file, as where it was switched off', async () => {
    const t = await panel();
    await apply(t, SETTINGS, { edit: 'basics-switch', switch: 'mail.send', on: '0' });
    const html = unescapeHtml(await ownerHtml(t.b, '/owner/tools'));
    expect(html).toContain('Switched off for every account (Settings page), so no account can send mail.');
    expect(html).not.toContain('change the CAP_ setting in wrangler.jsonc');
  });
});
