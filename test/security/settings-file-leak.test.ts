// S5b, rules R1, R3, R5 and R15: the settings file. An app's client secret, a web tool's key, an account's password, the iCloud
// password set on the panel, a sign-in's token, the sealing key and the Worker's own password are in no downloaded file, no page
// of the restore, no log line, no response header, no audit row and no line of the change log, across a download, a restore, a
// refused restore and an undo; neither is the NAME of a stored secret in the file. And a downloaded file restored gives the same
// document. The real owner routes over the storage double; the secrets are sealed by the product's own code.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { canonicalJson } from '../../src/settings/doc';
import { resetSettingsCache } from '../../src/settings/store';
import { DAV_HOST, MAIL_HOST, PROVIDER_ADDRESS, SMTP_HOST } from '../fakes/fake-providers';
import { FakeClock, FakeState } from '../fakes/fake-state';
import { TEST_PASSWORD } from '../fakes/test-deps';
import {
  Browser, ORIGIN, PANEL_TOKEN_KEY, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, formFieldsFor, harness, newAuthenticator, ownerHtml,
  planChange, stepUpAnswer, unescapeHtml,
} from '../unit/auth/helpers';
import { G_APP, panelAccount, seedAppSecret, seedLink, seedSettings, stateNamespace } from '../unit/gateway/oauth/helpers';

const APP_SECRET = 'canary-app-secret-Kd73-do-not-log';
const WEB_KEY = 'canary-web-key-Pq58-do-not-log';
const PROVIDER_PW = 'canary-provider-pw-Zq81-do-not-log';
const ICLOUD_PW = 'qzjx-wvkp-nbtr-mfgh';
/** A secret typed into a file by hand: refused, and shown nowhere either. */
const FILE_SECRET = 'canary-in-the-file-Vt26-do-not-log';
const TOKEN = 'canary-refresh-token-Rb95-do-not-log';
const CANARIES = [TOKEN, APP_SECRET, WEB_KEY, PROVIDER_PW, ICLOUD_PW, FILE_SECRET, PANEL_TOKEN_KEY, TEST_PASSWORD];

const SETTINGS = '/owner/settings';
const DOWNLOAD = '/owner/settings/download';
const RESTORE = '/owner/settings/restore';
const RESTORE_APPLY = '/owner/settings/restore/apply';

/** A secret as itself and in the encodings a sign-in, a header or a form would carry it in. */
function forms(v: string): string[] {
  const std = btoa(v);
  const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const shifted = [1, 2].map((n) => btoa('x'.repeat(n) + v).slice(4).replace(/=+$/, '').slice(0, -2));
  return [...new Set([v, std, std.replace(/=+$/, ''), url, encodeURIComponent(v), ...shifted])];
}
function expectNoCanary(where: string, text: string, more: readonly string[] = []): void {
  for (const p of [...CANARIES, ...more]) for (const f of forms(p)) expect(text.includes(f), `${where} holds a form of "${p}"`).toBe(false);
}

const printed: string[] = [];
beforeEach(() => {
  resetSettingsCache();
  printed.length = 0;
  for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => { printed.push(a.map(String).join(' ')); });
  }
});
afterEach(() => {
  vi.restoreAllMocks();
  resetSettingsCache();
});

/** Posts a multipart form as the browser does: `file` as an upload (the check) or as a field's text (the confirm). */
async function postFile(b: Browser, path: string, fields: Record<string, string>, file: string, as: 'upload' | 'field'): Promise<Response> {
  const body = new FormData();
  for (const [k, v] of Object.entries(fields)) body.append(k, v);
  if (as === 'upload') body.append('file', new File([file], 'pyramid-settings.json', { type: 'application/json' }));
  else body.append('file', file);
  const res = await b.h.send(new Request(ORIGIN + path, { method: 'POST', headers: { Cookie: b.cookieHeader(), Origin: ORIGIN }, body }), { ip: b.ip });
  b.absorb(res);
  return res;
}
async function check(b: Browser, file: string): Promise<{ status: number; html: string }> {
  const page = await ownerHtml(b, SETTINGS);
  const res = await postFile(b, RESTORE, { csrf: csrfFrom(page), at: actionTokenFrom(page) }, file, 'upload');
  return { status: res.status, html: await res.text() };
}

describe('the settings file', () => {
  it('holds no secret, neither does anything the restore shows or writes; restoring a download gives the same document', async () => {
    const clock = new FakeClock(Date.now());
    const state = new FakeState({ now: clock.now });
    const h = harness({ env: { LINKED_TOKEN_KEY: PANEL_TOKEN_KEY, STATE: stateNamespace(state) }, state, clock });
    const b = new Browser(h);
    const auth = newAuthenticator();
    expect((await enrollOwner(b, auth)).status).toBe(200);

    // A Google app with its client secret and a signed-in account; then a web tool's key, an account's password and iCloud's.
    await seedSettings(state, [G_APP], [panelAccount('gmail', 'google')]);
    await seedAppSecret(h.env, state, G_APP, APP_SECRET);
    await seedLink(h.env, state, 'gmail', G_APP, { refreshToken: TOKEN });
    const save = async (page: string, fields: Record<string, string>, secret?: string): Promise<void> => {
      const p = await planChange(b, page, fields);
      expect((await confirmChange(b, p, { auth, ...(secret !== undefined ? { secret } : {}) })).status, fields.edit).toBe(303);
    };
    await save('/owner/provider-account?new=1&choice=other', {
      edit: 'provider-put', id: '', create: '1', part: '', choice: 'other', label: 'Work mail', tag: 'personal', address: PROVIDER_ADDRESS,
      user: '', secret: PROVIDER_PW, mail: '1', calendar: '1', contacts: '1', imapHost: MAIL_HOST, smtpHost: SMTP_HOST, smtpPort: '465',
      calendarRoot: DAV_HOST, contactsRoot: DAV_HOST,
    }, PROVIDER_PW);
    await save('/owner/web-tools', {
      edit: 'web-put', id: 'w_ab12cd34ef', create: '1', name: 'place_info', description: 'Looks up a place.', method: 'GET', effect: '',
      url: 'https://api.example.com/v1/places/{city}?units=metric', body: '', auth: 'bearer', secret: WEB_KEY, dailyLimit: '100', perMinute: '10',
      maxChars: '20000', enabled: '1', 'arg.city.type': 'text', 'arg.city.required': '1', 'arg.city.description': 'The city', 'arg.city.format': 'any',
    }, WEB_KEY);
    await save('/owner/account?id=icloud', { edit: 'icloud-password', secret: ICLOUD_PW }, ICLOUD_PW);
    await save(SETTINGS, { edit: 'basics-copy' });
    const names = [...state.sealedSecrets.keys()];
    expect(names.map((n) => n.split(':')[0]).sort()).toEqual(['acct', 'acct', 'app', 'tool']);

    const stored = async (): Promise<string> => {
      const head = await state.settingsGet(-1);
      if (!('doc' in head)) throw new Error('no document');
      return canonicalJson(JSON.parse(head.doc));
    };
    const before = await stored();
    const res = await b.get(DOWNLOAD);
    expect(res.status).toBe(200);
    const file = await res.text();
    expectNoCanary('the file', file, names);
    expect(file).not.toMatch(/secretRef|keyRef|passwordRef|s1\.[A-Za-z0-9_-]{16}\./);
    expect(JSON.parse(file)).toMatchObject({ format: 'pyramid-settings', mark: expect.stringMatching(/^[0-9a-f]{64}$/) as unknown });

    // Restoring it as it is changes nothing, and says so.
    const same = await check(b, file);
    expect(same.status).toBe(422);
    expect(await stored()).toBe(before);

    // Something is changed, then the file is restored: the document is the downloaded one again.
    await save('/owner/policy', { edit: 'caps-set', scope: 'global', 'cap-send': '5' });
    expect(await stored()).not.toBe(before);
    const checked = await check(b, file);
    expect(checked.status).toBe(200);
    expect(checked.html).toContain('id="restore-made" data-mark="own"');
    const fields = formFieldsFor(checked.html, RESTORE_APPLY);
    const text = fields.file ?? '';
    delete fields.file;
    const options = JSON.parse(unescapeHtml(/data-stepup="([^"]*)"/.exec(checked.html)![1]!)) as Parameters<typeof stepUpAnswer>[1];
    const applied = await postFile(b, RESTORE_APPLY, { ...fields, stepup: await stepUpAnswer(auth, options) }, text, 'field');
    expect(applied.status).toBe(303);
    expect(await stored()).toBe(before);
    // The stored secrets were not touched.
    expect([...state.sealedSecrets.keys()]).toEqual(names);

    // Refused files: a secret typed into an entry, a stored secret's name in one, and no settings file at all.
    const withMember = (section: string, path: readonly string[], key: string, value: string): string => {
      const o = JSON.parse(file) as Record<string, unknown>;
      let at = (o.sections as Record<string, unknown>)[section] as Record<string, unknown>;
      for (const k of path) at = at[k] as Record<string, unknown>;
      at[key] = value;
      return JSON.stringify(o);
    };
    const now = await stored();
    for (const f of [
      withMember('providers', ['accounts', 'work-mail'], 'password', FILE_SECRET),
      withMember('providers', ['accounts', 'work-mail'], 'passwordRef', names.find((n) => n.startsWith('acct:icloud:'))!),
      withMember('web', ['tools', 'w_ab12cd34ef'], 'key', FILE_SECRET),
      withMember('apps', ['google'], 'secret', FILE_SECRET),
      FILE_SECRET,
    ]) {
      const r = await check(b, f);
      expect(r.status).toBe(422);
      expectNoCanary('a refusal', r.html, names);
    }
    expect(await stored()).toBe(now);

    for (const path of ['/owner', SETTINGS, '/owner/accounts', '/owner/account?id=icloud', '/owner/changes', `/owner/changes?rev=${(await state.settingsGet(-1)).rev}`, '/owner/activity']) {
      await ownerHtml(b, path);
    }
    expectNoCanary('the log', h.logs.join('\n'), names);
    expectNoCanary('the console', printed.join('\n'), names);
    expectNoCanary('a response', h.seen.join('\n'));
    expectNoCanary('an audit row', JSON.stringify(await state.listAudit(100)), names);
    expectNoCanary('the change log', JSON.stringify(await state.settingsHistory(50, null)), names);
    // Not in their sealed form either.
    const seen = h.seen.join('\n');
    for (const row of [...state.sealedSecrets.values(), ...state.links.values()]) expect(seen).not.toContain(row.sealed);
    // No log line of the restore names an address, a host or a text of the file (R15).
    const lines = h.logs.filter((l) => l.includes('restore'));
    expect(lines.length).toBeGreaterThan(0);
    for (const l of lines) expect(l).not.toMatch(/example\.|icloud\.com|place_info|Work mail/);
  });
});
