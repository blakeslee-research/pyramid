// The Settings page, the iCloud page's addresses and folders, and the restore check page (S5b), as pure functions of their view
// models: every owner-typed and file-supplied string is escaped; the restore page shows removed mail filter rules first and in
// full, cuts no list and always asks for the passkey; the Settings page states the config-file and rollback rules; no page
// holds a password, key or secret reference.
import { describe, expect, it } from 'vitest';
import {
  HELD_TEXT, MOVE_TEXT, MOVED_ALL_TEXT, OWNER_SECTIONS, ROLLBACK_TEXT, RESTORE_NOTHING_LOOSER_TEXT, RESTORE_OTHER_TEXT,
  RESTORE_OWN_TEXT, RESTORE_UNKNOWN_TEXT, RESTORE_REPLACES_HEADING, accountEditPage, planPage, settingsPage,
} from '../../../src/auth/pages';
import type { AccountEditView, OwnerFrame, PlanView, RestorePlanView, SettingsPageView } from '../../../src/auth/pages';
import { configProblemSentence } from '../../../src/auth/pages/layout';
import { htmlEscape } from '../../../src/core/http';

const NONCE = 'n0nce';
const HOSTILE = '"><script>evil()</script><b a=\'';

const frame = (): OwnerFrame => ({
  now: 1_800_000_000_000, csrf: 'csrf-token', actionToken: 'action-token', sessionExpiresAt: 1_800_000_600_000,
  hostname: 'pyramid.example.com', notice: null,
});

const settingsView = (over: Partial<SettingsPageView> = {}): SettingsPageView => ({
  ...frame(), state: 'ok', problems: [],
  timeZone: { value: 'Europe/London', onPanel: false, file: 'Europe/London', choices: ['Europe/London', 'Europe/Berlin'] },
  switches: [
    { key: 'mail.read', label: 'Read mail', on: true, held: false, onPanel: null, file: 'on' },
    { key: 'mail.send', label: 'Send mail', on: false, held: true, onPanel: true, file: 'off' },
    { key: 'contacts.write', label: 'Change contacts', on: false, held: false, onPanel: false, file: 'on' },
  ],
  moved: 'none',
  fileRows: [
    { variable: 'MAIL_ADDRESS', what: 'Mail address', file: 'owner@example.com', panel: 'other@example.com', differs: true, fate: 'copy', why: 'The panel wins.' },
    { variable: 'PUBLIC_HOSTNAME', what: 'Address of Pyramid', file: 'pyramid.example.com', panel: null, differs: false, fate: 'file', why: 'Passkeys depend on it.' },
  ],
  needs: [], download: { notInFile: [], leftOut: [] },
  ...over,
});

const restoreView = (over: Partial<RestorePlanView> = {}): RestorePlanView => ({
  made: { at: 1_790_000_000_000, hostname: 'pyramid.example.com', revision: 12 }, mark: 'own',
  looser: [], tighter: [], needs: [], usesStored: [], kept: [], parts: [], ...over,
});

const planView = (restore: RestorePlanView | undefined, over: Partial<PlanView> = {}): PlanView => ({
  ...frame(), section: 'settings', summary: 'Restore settings from a file', direction: 'widen', hash: 'abc123', lines: [],
  fields: { edit: 'restore' }, secretAgain: false, stepUp: { challenge: 'c' }, message: null, back: '/owner/settings',
  ...(restore === undefined ? {} : { restore, file: '{"format":"pyramid-settings"}' }),
  ...over,
});

const icloudView = (over: Partial<NonNullable<AccountEditView['icloudBasics']>> = {}): AccountEditView => ({
  ...frame(), mode: 'icloud', account: null, apps: null, capActions: [],
  icloud: { switches: null, ceiling: { read: true, write: true, send: true } },
  icloudPassword: { source: 'deployment', stored: null, deploymentHasOne: true },
  icloudBasics: {
    identity: { value: { address: 'owner@example.com', mailUser: null, calendarUser: null, aliases: [] }, onPanel: false, file: null },
    folders: { value: {}, onPanel: false, file: {} },
    connections: { value: 2, onPanel: false, file: 2 },
    check: null, reasons: [], ...over,
  },
});

describe('the navigation', () => {
  it('has Settings between Mail filter and Changes, the eleventh page', () => {
    const ids = OWNER_SECTIONS.map((s) => s.id);
    expect(ids).toHaveLength(11);
    expect(ids.slice(ids.indexOf('mail-filter'), ids.indexOf('mail-filter') + 3)).toEqual(['mail-filter', 'settings', 'changes']);
    expect(settingsPage(settingsView(), NONCE)).toContain('<a href="/owner/settings" aria-current="page">Settings</a>');
  });
});

describe('the Settings page', () => {
  it('states the config-file rule, the rollback rule and what moving does', () => {
    const html = settingsPage(settingsView(), NONCE);
    for (const text of [HELD_TEXT, ROLLBACK_TEXT, MOVE_TEXT]) expect(html).toContain(htmlEscape(text));
  });

  it('gives a held switch no on or off button, and posts the other way round for the rest', () => {
    const html = settingsPage(settingsView(), NONCE);
    expect(html).toContain('Held off by the config file');
    expect(html).not.toMatch(/name="switch" value="mail\.send"><input type="hidden" name="on"/);
    expect(html).toContain('name="switch" value="mail.read"><input type="hidden" name="on" value="0">');
    expect(html).toContain('name="switch" value="contacts.write"><input type="hidden" name="on" value="1">');
  });

  it('offers the move until everything is on the panel', () => {
    expect(settingsPage(settingsView(), NONCE)).toContain('value="basics-copy"');
    const moved = settingsPage(settingsView({ moved: 'all' }), NONCE);
    expect(moved).not.toContain('value="basics-copy"');
    expect(moved).toContain(htmlEscape(MOVED_ALL_TEXT));
  });

  it('offers download and restore without script, and neither when off or unreadable', () => {
    const html = settingsPage(settingsView(), NONCE);
    expect(html).toContain('href="/owner/settings/download"');
    expect(html).toContain('action="/owner/settings/restore" enctype="multipart/form-data"');
    expect(html).toContain('type="file" name="file"');
    for (const state of ['off', 'unavailable'] as const) {
      const off = settingsPage(settingsView({ state }), NONCE);
      expect(off).not.toContain('id="download-settings"');
      expect(off).not.toContain('id="restore-form"');
      expect(off).not.toContain('action="/owner/settings/plan"');
      expect(off).toContain('id="config-rows"');
    }
  });

  it('does not let unreadable settings read as what Claude may do, and says what a download still holds', () => {
    expect(settingsPage(settingsView({ state: 'unavailable' }), NONCE)).toContain('Claude may be able to do nothing at all, whatever is shown here');
    expect(settingsPage(settingsView(), NONCE)).toContain(htmlEscape('instead of in its key field, IS in the file.'));
  });

  it('names both places that limit iCloud, and both places a missing password can be typed', () => {
    const icloud = accountEditPage(icloudView(), NONCE);
    expect(icloud).toContain(htmlEscape('only restrict what the config file and the Settings page allow for iCloud'));
    expect(icloud).toContain('<p id="icloud-ceiling">The config file and the Settings page allow: read ');
    expect(configProblemSentence('password_missing')).toContain('on the iCloud page (under Accounts), or save the secret with “wrangler secret put APPLE_APP_PASSWORD”');
  });

  it('lists what is still needed with links, and drops the part when nothing is', () => {
    expect(settingsPage(settingsView(), NONCE)).not.toContain('Still needed');
    const html = settingsPage(settingsView({ needs: [{ text: 'Key needed', href: '/owner/web-tool?id=w_aaaaaaaaaa' }] }), NONCE);
    expect(html).toContain('Still needed');
    expect(html).toContain(`<a href="${htmlEscape('/owner/web-tool?id=w_aaaaaaaaaa')}">Key needed</a>`);
  });

  it('marks a differing variable and escapes every string', () => {
    const html = settingsPage(settingsView({
      problems: [`p${HOSTILE}`], reasons: [`r${HOSTILE}`],
      timeZone: { value: HOSTILE, onPanel: true, file: `f${HOSTILE}`, choices: [HOSTILE] },
      switches: [{ key: HOSTILE, label: HOSTILE, on: true, held: false, onPanel: true, file: 'on' }],
      fileRows: [{ variable: HOSTILE, what: HOSTILE, file: HOSTILE, panel: HOSTILE, differs: true, fate: 'copy', why: HOSTILE }],
      needs: [{ text: HOSTILE, href: HOSTILE }], download: { notInFile: [HOSTILE], leftOut: [HOSTILE] },
    }), NONCE);
    expect(html).not.toContain('<script>evil');
    expect(html).not.toContain('<b a=');
    expect(html).toContain('Differs');
    expect(html).toContain('Nothing was changed.');
  });
});

describe('the restore check page', () => {
  const rules = Array.from({ length: 80 }, (_, i) => `All accounts: hide sender ${i} ${'x'.repeat(200)} ${HOSTILE}`);
  const long = `${'y'.repeat(6000)}END`;
  const full = (): RestorePlanView => restoreView({
    looser: [{ text: 'Mail filter rules that are removed:', items: rules }, { text: 'Web tools added:', items: [`tool ${HOSTILE}`] }],
    tighter: [{ text: 'Accounts removed:', items: [`acct ${HOSTILE}`] }],
    needs: [{ text: `Key needed for ${HOSTILE}`, href: '/owner/web-tools' }],
    usesStored: [`stored ${HOSTILE}`], kept: [`kept ${HOSTILE}`],
    parts: [{ name: 'mailFilter', title: `title ${HOSTILE}`, verdict: 'widen', lines: [{ what: `what ${HOSTILE}`, before: long, after: null }] }],
  });

  it('goes from who made it, to the replacement, the looser list, the rest and every line', () => {
    const html = planPage(planView(full()), NONCE);
    const order = ['id="restore-made"', RESTORE_REPLACES_HEADING, 'What gets looser', 'What is removed or tightened', 'What you must type again',
      'Every changed setting', 'id="confirm-change"'];
    const at = order.map((s) => html.indexOf(htmlEscape(s)) >= 0 ? html.indexOf(htmlEscape(s)) : html.indexOf(s));
    expect(at.every((n) => n >= 0), String(at)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
  });

  it('shows the removed filter rules first, each in full, and cuts or folds nothing', () => {
    const html = planPage(planView(full()), NONCE);
    for (const r of rules) expect(html).toContain(`<li>${htmlEscape(r)}</li>`);
    expect(html.indexOf(htmlEscape(rules[0] as string))).toBeLessThan(html.indexOf('Web tools added:'));
    expect(html).toContain(long);
    expect(html).not.toContain('<details');
  });

  it('escapes whatever came from the file', () => {
    const html = planPage(planView(full(), { summary: HOSTILE, file: HOSTILE }), NONCE);
    expect(html).not.toContain('<script>evil');
    expect(html).not.toContain('<b a=');
    expect(html).toContain(`name="file" value="${htmlEscape(HOSTILE)}"`);
    const claimed = planPage(planView(restoreView({ mark: 'other', made: { at: null, hostname: HOSTILE, revision: null } })), NONCE);
    expect(claimed).not.toContain('<script>evil');
  });

  it('always asks for the passkey and posts the file to the restore route', () => {
    for (const direction of ['widen', 'narrow'] as const) {
      const html = planPage(planView(restoreView(), { direction }), NONCE);
      expect(html).toContain('data-stepup=');
      expect(html).toContain('name="stepup"');
      expect(html).toContain('action="/owner/settings/restore/apply" enctype="multipart/form-data" id="confirm-change"');
      expect(html).toContain('Confirm with passkey and restore');
      expect(html.match(/name="file"/g)).toHaveLength(1);
    }
  });

  it('says who made the file', () => {
    const page = (mark: RestorePlanView['mark']): string => planPage(planView(restoreView({ mark })), NONCE);
    expect(page('own')).toContain(htmlEscape(RESTORE_OWN_TEXT));
    expect(page('own')).toContain(htmlEscape('at change #12'));
    expect(page('other')).toContain(htmlEscape(RESTORE_OTHER_TEXT));
    expect(page('unknown')).toContain(htmlEscape(RESTORE_UNKNOWN_TEXT));
  });

  it('says nothing gets looser only when no part is judged to widen', () => {
    const part = (verdict: 'widen' | 'narrow'): RestorePlanView => restoreView({ parts: [{ name: 'policy', title: 'Policy', verdict, lines: [] }] });
    expect(planPage(planView(part('narrow')), NONCE)).toContain(htmlEscape(RESTORE_NOTHING_LOOSER_TEXT));
    const widen = planPage(planView(part('widen')), NONCE);
    expect(widen).not.toContain(htmlEscape(RESTORE_NOTHING_LOOSER_TEXT));
    expect(widen).toContain('<ul id="restore-looser-parts"><li>Policy</li></ul>');
  });

  it('leaves the ordinary confirm page as it was', () => {
    const html = planPage(planView(undefined), NONCE);
    expect(html).toContain('<form method="post" action="/owner/settings/apply" id="confirm-change"');
    expect(html).not.toContain('enctype');
    expect(html).toContain('Exactly what changes');
  });
});

describe('the iCloud page', () => {
  it('has the three boxes and the connection check', () => {
    const html = accountEditPage(icloudView(), NONCE);
    for (const edit of ['basics-icloud', 'basics-folders', 'basics-connections']) expect(html).toContain(`value="${edit}"`);
    expect(html).toContain('name="id" value="icloud"');
    expect(html.indexOf('id="addresses"')).toBeLessThan(html.indexOf('App-specific password</h2>'));
    expect(html).not.toContain('value="basics-file"');
    const onPanel = accountEditPage(icloudView({ connections: { value: 3, onPanel: true, file: 2 } }), NONCE);
    expect(onPanel).toContain('name="part" value="connections"');
  });

  it('shows what was typed again after a refusal, escaped, and keeps an inbox name from the file', () => {
    const html = accountEditPage(icloudView({
      typed: { address: HOSTILE, aliases: HOSTILE, 'folder.sent': HOSTILE }, reasons: [HOSTILE],
      folders: { value: { inbox: `in${HOSTILE}` }, onPanel: false, file: {} },
      check: {
        reasons: [HOSTILE],
        services: [{ service: 'imap', ok: true, ms: 5, folders: [{ name: HOSTILE, role: null, view: false }], calendars: null, books: null, problem: null }],
      },
    }), NONCE);
    expect(html).not.toContain('<script>evil');
    expect(html).toContain(`name="address" value="${htmlEscape(HOSTILE)}"`);
    expect(html).toContain(`name="folder.inbox" value="${htmlEscape(`in${HOSTILE}`)}"`);
  });
});

describe('secrets', () => {
  it('are on none of these pages: no reference name, and no filled password box', () => {
    const pages = [
      settingsPage(settingsView(), NONCE), planPage(planView(restoreView()), NONCE), accountEditPage(icloudView(), NONCE),
    ];
    for (const html of pages) {
      expect(html).not.toMatch(/secretRef|keyRef|passwordRef/);
      for (const input of html.match(/<input [^>]*type="password"[^>]*>/g) ?? []) expect(input).toContain('value=""');
    }
  });
});
