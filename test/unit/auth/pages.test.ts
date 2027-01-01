// Server-rendered pages (DESIGN §5.1, SEC-10): escaping of every interpolation, nonce-only scripts and styles,
// the strict CSP from htmlResponse, and the inline WebAuthn script's hygiene.
import { describe, expect, it } from 'vitest';
import { NOT_ARMED_MESSAGE } from '../../../src/auth/authorize';
import { WEBAUTHN_HELPERS_JS } from '../../../src/auth/browser-js';
import {
  CLIENT_LOOKUP_FAILED_TEXT, CLIENT_MISSING_TEXT, GRANTS_LAG_TEXT, HEALTH_NO_DATA_TEXT, HEALTH_UNAVAILABLE_TEXT, LINKING_PAUSED_NOTE, NOTICES,
  REDIRECT_MISMATCH_TEXT, REMOVED_MAIL_NOTE, REMOVED_MAIL_TRASH_CONFIRM, REMOVED_MAIL_UNAVAILABLE_TEXT, STORAGE_UNAVAILABLE_TEXT,
  ACCOUNTS_LIST_UNAVAILABLE_TEXT, ACCOUNTS_UNAVAILABLE_TEXT, ACTIVITY_EMPTY_TEXT, ACTIVITY_NO_MATCH_TEXT, ACTIVITY_UNAVAILABLE_TEXT,
  BACKUPS_UNAVAILABLE_TEXT, NO_ACCOUNTS_TEXT, OWNER_SECTIONS, RECENT_UNAVAILABLE_TEXT, relTime,
  accountsPage, activityHref, activityPage, overviewPage, securityPage,
  clientCreatedPage, consentPage, errorPage, loginPage, setupPage, type AccountCardView, type AccountsView, type ActivityView,
  type ConsentView, type OverviewView, type SecurityView,
} from '../../../src/auth/pages';
import { cspFor, htmlEscape, htmlResponse, newNonce } from '../../../src/core/http';
import type { StorageStats } from '../../../src/core/state';
import { familyLabel } from '../../../src/auth/pages/accounts';
import {
  ALLOWS_MORE_TEXT, ALLOWLIST_EMPTY_TEXT, APPS_UNAVAILABLE_TEXT, CARRIES_WRITE_TEXT, CHANGES_EMPTY_TEXT, CHANGES_UNAVAILABLE_TEXT,
  DIFF_UNAVAILABLE_TEXT, MICROSOFT_WITHDRAW_TEXT, MISSING_SCOPE_TEXT, NARROW_TEXT, NEW_ACCOUNT_DRAFTS_TEXT, NO_APPS_TEXT, NOT_SIGNED_IN_TEXT,
  PANEL_OFF_TEXT, POLICY_UNMANAGED_TEXT, SECRET_AGAIN_TEXT, SIGN_IN_AGAIN_TEXT, WIDEN_TEXT, accountEditPage, appsPage, changesPage, planPage,
  planRefusedPage, policyPage, removeCleanupPage,
  type AccountEditView, type AccountsManageView, type AppsView, type ChangesView, type PanelAccountView, type PlanView, type PolicyView,
  type RemoveCleanupView, type SwitchesView,
} from '../../../src/auth/pages';
import { CEILING_KEPT_TEXT, CEILING_NARROW_TEXT, removalFollowsText, unlistedText } from '../../../src/auth/pages/changes';
import { LEFTOVERS_UNKNOWN_TEXT, hintMismatchText, signsInThrough } from '../../../src/auth/pages/accounts';
import { REVOKE_SHARED_TEXT } from '../../../src/auth/pages/account-edit';
import { TOKEN_KEY_MISSING_TEXT, configProblemSentence } from '../../../src/auth/pages/layout';
import {
  CALENDARS_CEILING_EMPTY_TEXT, CALENDARS_CEILING_TEXT, CEILING_OUTSIDE_TEXT, RECIPIENTS_CEILING_EMPTY_TEXT, RECIPIENTS_CEILING_TEXT,
} from '../../../src/auth/pages/policy';
import { unescapeHtml, withoutSiteIcon } from './helpers';

const XSS = `<script>alert(1)</script>"'\`<img src=x onerror=alert(2)>&amp;`;
const XSS_ESCAPED = '&lt;script&gt;alert(1)&lt;&#x2F;script&gt;&quot;&#39;&#96;&lt;img src=x onerror=alert(2)&gt;&amp;amp;';

function consentView(over: Partial<ConsentView> = {}): ConsentView {
  return {
    clientName: XSS, clientId: XSS, clientDomain: XSS, redirectHost: XSS, redirectIsLoopback: true, requestedScope: [XSS, 'mcp'],
    resource: XSS, handle: XSS, options: { challenge: XSS, rpId: 'bridge.test', allowCredentials: [{ id: XSS, type: 'public-key' }] },
    ...over,
  };
}

/** No raw markup from the payload survives, and the payload appears escaped. */
function expectEscaped(html: string): void {
  expect(html).not.toContain('<script>alert');
  expect(html).not.toContain('<img src=x');
  // No tag carries an inline event handler. Script bodies are code, not markup, and quoted attribute values are
  // data (every value is double-quoted and escaped, so the escaped payload's " onerror=" text inside one is inert).
  const markup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '<script></script>').replace(/"[^"]*"/g, '""');
  expect(markup).not.toMatch(/<[^>]*\son[a-z]+\s*=/i);
  expect(html).toContain(XSS_ESCAPED);
}

function expectNonceOnly(html: string, nonce: string): void {
  const scripts = [...html.matchAll(/<script\b([^>]*)>/g)].map((m) => m[1]);
  const styles = [...html.matchAll(/<style\b([^>]*)>/g)].map((m) => m[1]);
  for (const attrs of [...scripts, ...styles]) expect(attrs).toBe(` nonce="${nonce}"`);
  expect(html).not.toMatch(/javascript:/i);
}

describe('escaping (SEC-10)', () => {
  it('consentPage escapes every client-supplied value', () => {
    const nonce = newNonce();
    const html = consentPage(consentView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    // The options survive the attribute round trip as data.
    const attr = /data-options="([^"]*)"/.exec(html)?.[1] ?? '';
    expect(JSON.parse(unescapeHtml(attr))).toEqual(consentView().options);
    expect(unescapeHtml(/data-handle="([^"]*)"/.exec(html)?.[1] ?? '')).toBe(XSS);
    expect(html).toContain('This sends access to an app on a local computer');
    expect(html).toContain('Approve only if you started this connection from your own Claude a moment ago.');
    expect(html).toContain('or someone sent you this link, click Deny');
  });
  it('consentPage shows nothing about the connect arming (review R-5: no arming oracle on the consent page)', () => {
    // The inline script is the same constant on every page; only the page's own markup could carry state.
    const markup = consentPage(consentView(), newNonce()).replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '');
    expect(markup).not.toMatch(/armed/i);
    expect(markup).not.toContain('Connect Claude now');
  });
  it('errorPage, clientCreatedPage, loginPage and setupPage escape their inputs', () => {
    const nonce = newNonce();
    const err = errorPage(XSS, nonce);
    expectEscaped(err);
    expectNonceOnly(err, nonce);
    expect(err).not.toContain('<script nonce'); // no script needed on an error page
    const linked = errorPage('m', nonce, { href: XSS, text: XSS });
    expect(linked).toContain(`<a href="${htmlEscape(XSS)}">${htmlEscape(XSS)}</a>`);
    expect(linked).not.toContain('<script>alert');
    const created = clientCreatedPage({ clientId: XSS, clientSecret: XSS, rotated: true, oldClientRemovalFailed: true }, nonce);
    expectEscaped(created);
    expect(created).not.toContain('<script');
    for (const html of [loginPage(nonce, 'session-expired'), loginPage(nonce, XSS), setupPage(nonce)]) {
      expectNonceOnly(html, nonce);
      expect(html).not.toContain('<script>alert');
    }
  });
});

describe('document referrer policy', () => {
  // Real-browser regression (test/browser/owner-flows.mjs): under `no-referrer` Chromium sends `Origin: null` on the
  // owner page's form POSTs, so every /owner/action (sign out, kill switch, client, arming) was refused with 403.
  it('every owner page (same-origin POST forms) uses same-origin so the browser sends its real Origin', () => {
    const html = overviewPage(overviewView(), newNonce());
    expect(html).toContain('<form class="inline" method="post" action="/owner/action"');
    expect(html.match(/<meta name="referrer"[^>]*>/g)).toEqual(['<meta name="referrer" content="same-origin">']);
  });
  it('every other page keeps no-referrer', () => {
    const nonce = newNonce();
    const pages = [
      consentPage(consentView(), nonce), setupPage(nonce), loginPage(nonce), errorPage('x', nonce),
      clientCreatedPage({ clientId: 'c', clientSecret: 's', rotated: false, oldClientRemovalFailed: false }, nonce),
    ];
    for (const html of pages) {
      expect(html.match(/<meta name="referrer"[^>]*>/g)).toEqual(['<meta name="referrer" content="no-referrer">']);
      expect(html).not.toMatch(/<form\b[^>]*method="post"/i);
    }
  });
});

describe('htmlResponse with the pages', () => {
  it('sets the SEC-10 CSP for the page nonce, replaces a helper CSP and keeps every Set-Cookie', () => {
    const nonce = newNonce();
    const helper = new Headers({ 'Content-Security-Policy': "frame-ancestors 'none'", 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' });
    helper.append('Set-Cookie', '__Host-oauth-consent-0123456789abcdef=x; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600');
    helper.append('Set-Cookie', 'second=y; Path=/; Secure');
    const res = htmlResponse(consentPage(consentView(), nonce), nonce, { headers: helper });
    expect(res.headers.get('Content-Security-Policy')).toBe(cspFor(nonce));
    expect(res.headers.get('Content-Security-Policy')).toBe(
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    );
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    expect(res.headers.getSetCookie()).toHaveLength(2);
    expect(res.headers.get('Content-Type')).toBe('text/html; charset=utf-8');
  });
});

describe('the inline WebAuthn script', () => {
  it('uses only same-origin window.fetch, never markup sinks, eval or logging', () => {
    const js = WEBAUTHN_HELPERS_JS;
    expect(js).toContain('window.fetch(');
    expect(js).not.toMatch(/(?<![\w.])fetch\s*\(/);
    expect(js).not.toMatch(/\bconsole\b/);
    expect(js).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new Function/);
    expect(js).not.toMatch(/<\/script/i);
    expect(js).not.toContain('${');
    expect(js).toContain("credentials: 'same-origin'");
    expect(js).toContain("'Content-Type': 'application/json'");
    for (const path of ['/authorize/decision', '/setup/options', '/setup/verify', '/owner/login/options', '/owner/login/verify', '/owner/passkeys/options', '/owner/passkeys/verify']) {
      expect(js).toContain(`'${path}'`);
    }
  });
  it('carries no not-armed advice itself (it is on every consent page) but shows the decision’s message (review R-5)', () => {
    expect(WEBAUTHN_HELPERS_JS).not.toContain(NOT_ARMED_MESSAGE);
    expect(WEBAUTHN_HELPERS_JS).toContain("if (code === 'not_armed' && typeof r.body.message === 'string'");
    expect(NOT_ARMED_MESSAGE).toContain('start again from Claude itself');
    expect(NOT_ARMED_MESSAGE).toContain('do not reuse this page or any link someone sent you');
    expect(WEBAUTHN_HELPERS_JS).toContain('setup_locked:');
  });
});

// ---------------------------------------------------------------------------------------------
// The panel's pages (S1a): shared frame, Overview, Accounts, Activity, Security.

const NOW = Date.UTC(2026, 10, 18, 12);
const frame = (over: Record<string, unknown> = {}) => ({
  now: NOW, csrf: XSS, actionToken: XSS, sessionExpiresAt: NOW + 600_000, hostname: XSS, notice: 'kill-on' as string | null, ...over,
});
const none = { account: 'icloud', lastOkAt: null, lastErrorCode: null, lastErrorAt: null };
const control = (over: Partial<OverviewView['control']> = {}): OverviewView['control'] =>
  ({ killSwitch: false, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, oauthClientId: null, hasCredentials: true, connectArmedUntil: null, ...over });

function overviewView(over: Partial<OverviewView> = {}): OverviewView {
  return {
    ...frame(), control: control({ killSwitch: true, circuit: { open: true, consecutiveFailures: 3, openedAt: NOW }, connectArmedUntil: NOW + 60_000 }),
    problems: [XSS], passkeyCount: 2,
    health: [{ account: XSS, lastOkAt: NOW, lastErrorCode: XSS, lastErrorAt: NOW + 1000 }],
    storage: { auditRows: 1, auditMaxRows: 100, backups: 0, backupBytes: 0, backupMaxBytes: 10, schemaVersion: 6, minReader: 3, codeVersion: 6 },
    accountsSummary: { total: 3, ok: 1, attention: 1, off: 1 },
    recent: [{ at: NOW - 120_000, cid: XSS, tool: XSS, outcome: XSS as never, targets: [XSS], decision: XSS, account: XSS }],
    ...over,
  };
}

function card(over: Partial<AccountCardView> = {}): AccountCardView {
  return {
    id: XSS, label: XSS, tags: [XSS], address: XSS, status: { state: 'attention', reason: XSS },
    services: [{ category: 'mail', connector: XSS, ops: ['read', 'send'] }, { category: 'calendar', connector: 'iCloud Calendar', ops: [] }],
    readOnly: true, draftOnly: true,
    usage: [{ action: 'send', used: 12, limit: 50 }, { action: XSS, used: 1, limit: null }],
    health: { account: XSS, lastOkAt: NOW, lastErrorCode: XSS, lastErrorAt: NOW + 1000 },
    ...over,
  };
}

function accountsView(over: Partial<AccountsView> = {}): AccountsView {
  return {
    ...frame(), accounts: [card()], usageDay: '2026-11-18', problems: [XSS],
    linked: [{ provider: 'm365', name: 'Microsoft 365', address: XSS, linkable: true, enabled: true, link: { address: XSS, linkedAt: NOW, updatedAt: NOW } }],
    mailRemove: XSS as unknown as 'archive',
    families: [{ family: 'mail.read', flag: true, effective: false }], allowlist: [XSS], writableSharedCalendars: [XSS],
    limits: { [XSS]: 3, sendPerDay: null }, timeZone: XSS,
    ...over,
  };
}

function activityView(over: Partial<ActivityView> = {}): ActivityView {
  return {
    ...frame(),
    rows: [
      { at: NOW - 30_000, cid: XSS, tool: XSS, outcome: 'ok', targets: [XSS, XSS], decision: XSS, account: XSS },
      { at: NOW - 7_200_000, cid: 'c2', tool: 'mail_send', outcome: XSS as never, targets: [], decision: null },
    ],
    filter: { tool: XSS, account: XSS, outcome: XSS },
    choices: { tools: [XSS, 'mail_send'], accounts: [XSS, 'icloud'], outcomes: ['ok', XSS] },
    page: { offset: 25, size: 25, hasOlder: true }, examined: 500,
    backups: [{ id: 7, at: NOW, cid: XSS, kind: 'event', target: XSS, op: 'delete', bytes: 12, account: XSS }],
    storage: { auditRows: 90, auditMaxRows: 100, backups: 1, backupBytes: 12, backupMaxBytes: 1000 },
    ...over,
  };
}

function securityView(over: Partial<SecurityView> = {}): SecurityView {
  return {
    ...frame(),
    passkeys: [{ id: XSS, name: XSS, createdAt: NOW, lastUsedAt: null }, { id: 'p2', name: 'Phone', createdAt: NOW, lastUsedAt: NOW }],
    mode: 'own', oauthClientId: XSS, cimdClientIds: [XSS], redirectUris: [XSS], registeredRedirects: { state: 'registered', uris: [XSS] },
    grants: [{ id: XSS, clientId: XSS, scope: [XSS], createdAt: NOW, expiresAt: null }], grantsTruncated: true,
    ip: { enforce: false, cidrs: [XSS] },
    ...over,
  };
}

const forms = (html: string): string[] => [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)].map((m) => m[0]);
const postForms = (html: string): string[] => forms(html).filter((f) => /method="post"/.test(f));

describe('owner panel: the shared frame and navigation', () => {
  const pages: [string, string, (n: string) => string][] = [
    ['overview', '/owner', (n) => overviewPage(overviewView(), n)],
    ['accounts', '/owner/accounts', (n) => accountsPage(accountsView(), n)],
    ['activity', '/owner/activity', (n) => activityPage(activityView(), n)],
    ['security', '/owner/security', (n) => securityPage(securityView(), n)],
  ];

  it('offers Overview / Accounts / Provider apps / Policy / Tools / Web tools / Mail filter / Settings / Changes / Activity / Security, in that order, from one list', () => {
    expect(OWNER_SECTIONS.map((s) => s.id)).toEqual(['overview', 'accounts', 'apps', 'policy', 'tools', 'web-tools', 'mail-filter', 'settings', 'changes', 'activity', 'security']);
    expect(OWNER_SECTIONS.map((s) => s.href)).toEqual(['/owner', '/owner/accounts', '/owner/apps', '/owner/policy', '/owner/tools', '/owner/web-tools', '/owner/mail-filter', '/owner/settings', '/owner/changes', '/owner/activity', '/owner/security']);
    expect(OWNER_SECTIONS.map((s) => s.label)).toEqual(['Overview', 'Accounts', 'Provider apps', 'Policy', 'Tools', 'Web tools', 'Mail filter', 'Settings', 'Changes', 'Activity', 'Security']);
  });

  for (const [id, href, render] of pages) {
    it(`${id}: navigation lists all four pages and marks only this one`, () => {
      const html = render(newNonce());
      const nav = /<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(html)?.[1] ?? '';
      expect([...nav.matchAll(/<a href="([^"]*)"/g)].map((m) => m[1])).toEqual(OWNER_SECTIONS.map((s) => s.href));
      expect(nav.match(/aria-current="page"/g)).toHaveLength(1);   // (the style block names the attribute too)
      expect(nav).toContain(`<a href="${href}" aria-current="page">`);
      expect(html).toContain(`data-section="${id}"`);
      // The inline script's dispatch key stays 'owner' (confirm dialogs and the passkey button).
      expect(html).toContain('<body data-page="owner"');
    });

    it(`${id}: signed-in state and Sign out in the header, same-origin referrer, nonce-only, notice fixed text`, () => {
      const nonce = newNonce();
      const html = render(nonce);
      expect(html).toContain('Signed in · session ends 2026-11-18 12:10:00 UTC');
      expect(html).toContain('value="logout"');
      expect(html.match(/<meta name="referrer"[^>]*>/g)).toEqual(['<meta name="referrer" content="same-origin">']);
      expectNonceOnly(html, nonce);
      expect(html).toContain(`<p class="notice" id="notice" role="status">${htmlEscape(NOTICES['kill-on'] ?? '')}</p>`);
    });

    it(`${id}: every POST form carries the CSRF field and the single-use action token, and posts to /owner/action`, () => {
      const html = render(newNonce());
      const posts = postForms(html);
      expect(posts.length).toBeGreaterThan(0);
      for (const f of posts) {
        expect(f).toContain('action="/owner/action"');
        expect(f).toContain(`<input type="hidden" name="csrf" value="${XSS_ESCAPED}">`);
        expect(f).toContain(`<input type="hidden" name="at" value="${XSS_ESCAPED}">`);
        expect(f).toMatch(/name="action" value="[a-z-]+"/);
      }
    });

    it(`${id}: unknown notice codes render nothing, and no external resource or inline handler is introduced`, () => {
      const nonce = newNonce();
      const base = { notice: '<b>forged</b>' };
      const html = id === 'overview' ? overviewPage(overviewView(base), nonce) : id === 'accounts' ? accountsPage(accountsView(base), nonce)
        : id === 'activity' ? activityPage(activityView(base), nonce) : securityPage(securityView(base), nonce);
      expect(html).not.toContain('forged');
      expect(html).not.toContain('id="notice"');
      expect(withoutSiteIcon(html)).not.toMatch(/<(link|img|iframe|object|embed)\b/i);
      expect(html).not.toMatch(/\b(src|href)="https?:/i);
      expect(html).not.toMatch(/@import|url\(/);
    });
  }

  it('the nonce-only style block follows the light/dark setting of the browser', () => {
    const html = overviewPage(overviewView(), newNonce());
    expect(html).toContain('prefers-color-scheme:dark');
    expect(html).toContain('color-scheme:light dark');
    expect(html).toContain('name="viewport"');
  });
});

describe('overview page', () => {
  const page = (over: Partial<OverviewView> = {}, nonce = newNonce()): string => overviewPage(overviewView({ notice: null, csrf: 'csrf-token', actionToken: 'action-token', ...over }), nonce);

  it('escapes every stored and configured value', () => {
    const nonce = newNonce();
    const html = overviewPage(overviewView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
  });

  it('with data: kill switch, circuit breaker with reset, arming, accounts at a glance, health, problems, recent activity, schema line', () => {
    const html = page({ health: [{ ...none, lastOkAt: NOW }], problems: ['bad_thing'], recent: [{ at: NOW - 120_000, cid: 'c1', tool: 'mail_send', outcome: 'ok', targets: [], decision: null }] });
    expect(html).toContain('value="kill-off"');
    expect(html).not.toContain('value="kill-on"');
    expect(html).toContain('<span class="on">OPEN</span>');
    expect(html).toContain('value="circuit-reset"');
    expect(html).toContain('Armed');
    expect(html).toContain('value="connect-disarm"');
    expect(html).toContain('3 accounts');
    expect(html).toContain('3 accounts:</div>');
    expect(html).toContain('1 working');
    expect(html).not.toContain('1 ok');
    expect(html).toContain('1 needs attention');
    expect(html).toContain('1 off');
    expect(html).toContain('<dt>iCloud sign-in health</dt><dd data-health="icloud">last successful sign-in 2026-11-18 12:00:00 UTC</dd>');
    expect(html).toContain('<code>bad_thing</code>');
    expect(html).toContain('2 min ago');
    expect(html).toContain('<code>mail_send</code>');
    expect(html).toContain('href="/owner/activity"');
    expect(html).toContain('<p id="schema-version">Storage schema v6 (oldest compatible code: v3; this code: v6)</p>');
    expect(html).not.toContain('Only one passkey');
  });

  it('switches the other way round: kill switch off offers Turn ON behind a confirmation; not armed offers Connect Claude now', () => {
    const html = page({ control: control(), accountsSummary: { total: 1, ok: 1, attention: 0, off: 0 } });
    expect(html).toContain('value="kill-on"');
    expect(html).toMatch(/data-confirm="Turn the kill switch on\?[^"]*"/);
    expect(html).toContain('<span class="off">closed</span>');
    expect(html).toContain('Not armed');
    expect(html).toContain('<button type="submit">Connect Claude now</button>');
    expect(html).toContain('value="connect-arm"');
    expect(html).toContain('1 account:<');
    expect(html).toContain('1 working</div>');
    expect(html).not.toMatch(/needs? attention/);
    expect(html).not.toContain('1 off');
  });

  it('empty data: no accounts, nothing recorded, no data yet', () => {
    const html = page({ accountsSummary: { total: 0, ok: 0, attention: 0, off: 0 }, recent: [], health: [{ ...none }], problems: [], storage: undefined });
    expect(html).toContain('No accounts');
    expect(html).toContain('id="recent-empty"');
    expect(html).toContain(HEALTH_NO_DATA_TEXT);
    expect(html).toContain('<dt>Configuration problems</dt><dd>none</dd>');
    expect(html).not.toContain('id="schema-version"');
  });

  it('failed parts say unavailable for that part and the page still renders', () => {
    const html = page({ control: control(), health: null, storage: null, accountsSummary: null, recent: null });
    expect(html).toContain(htmlEscape(HEALTH_UNAVAILABLE_TEXT));
    expect(html).toContain('Storage schema: unavailable');
    expect(html).toContain(htmlEscape(ACCOUNTS_UNAVAILABLE_TEXT));
    expect(html).toContain(htmlEscape(RECENT_UNAVAILABLE_TEXT));
    expect(html).toContain('value="kill-on"');
  });

  it('parts that are not given are not shown', () => {
    const html = page({ health: undefined, storage: undefined, accountsSummary: undefined, recent: undefined });
    for (const s of ['sign-in health', 'schema-version', 'tile-accounts', 'Recent activity']) expect(html).not.toContain(s);
  });

  it('warns about a single passkey and points to Security', () => {
    const html = page({ passkeyCount: 1 });
    expect(html).toContain('Only one passkey is enrolled');
    expect(html).toContain('href="/owner/security"');
  });

  it('relTime: just now, minutes, hours, days; nothing for the future or a non-time', () => {
    expect(relTime(NOW, NOW - 10_000)).toBe('just now');
    expect(relTime(NOW, NOW - 5 * 60_000)).toBe('5 min ago');
    expect(relTime(NOW, NOW - 3 * 3_600_000)).toBe('3 h ago');
    expect(relTime(NOW, NOW - 86_400_000)).toBe('1 day ago');
    expect(relTime(NOW, NOW - 3 * 86_400_000)).toBe('3 days ago');
    expect(relTime(NOW, NOW + 10 * 60_000)).toBe('');
    expect(relTime(NOW, null)).toBe('');
    expect(relTime(NOW, Number.NaN)).toBe('');
  });
});

describe('accounts page', () => {
  const page = (over: Partial<AccountsView> = {}): string => accountsPage(accountsView({ notice: null, ...over }), newNonce());
  const clean = (over: Partial<AccountCardView> = {}): AccountCardView => ({
    id: 'icloud', label: 'iCloud', tags: ['personal'], address: 'me@icloud.example', status: { state: 'ok', reason: 'Signed in and working.' },
    services: [{ category: 'mail', connector: 'iCloud Mail', ops: ['read', 'write', 'send'] }, { category: 'contacts', connector: 'iCloud Contacts', ops: ['read'] }],
    readOnly: false, draftOnly: false, usage: [{ action: 'send', used: 12, limit: 50 }, { action: 'drafts', used: 3, limit: null }], ...over,
  });

  it('escapes every field of an account, the work sign-ins, the removed-mail value and the rules', () => {
    const nonce = newNonce();
    const html = accountsPage(accountsView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expect(html).toContain(`data-account="${XSS_ESCAPED}"`);
    expect(html).toContain(`data-mail-remove="${XSS_ESCAPED}"`);
    expect(html).toContain(`<dt>${XSS_ESCAPED}</dt><dd>3</dd>`);
  });

  it('one account (today): a single card with label, id, address, tags, services, abilities, rules and usage', () => {
    const html = page({ accounts: [clean()], problems: [], linked: undefined, mailRemove: undefined });
    expect(html.match(/<article class="card"/g)).toHaveLength(1);
    expect(html).toContain('<h3>iCloud</h3>');
    expect(html).toContain('<code>icloud</code> · me@icloud.example');
    expect(html).toContain('<span class="badge ok">OK</span>');
    expect(html).toContain('Signed in and working.');
    expect(html).toContain('<span class="chip">personal</span>');
    expect(html).toContain('<strong>Mail</strong> <span class="muted">· iCloud Mail</span><div class="chips"><span class="chip">read</span><span class="chip">write</span><span class="chip">send</span></div>');
    expect(html).toContain('<strong>Contacts</strong>');
    expect(html).toContain('no extra restriction');
    expect(html).toContain('<div class="num" data-usage="send">12 of 50 sends</div>');
    expect(html).toContain('<div class="num" data-usage="drafts">3 drafts · <span class="muted">no limit</span></div>');
    expect(html).toContain('<code>2026-11-18</code>');
    expect(html).not.toContain('id="config-problems"');
  });

  it('read-only and draft-only, a reached limit, a limit of 0 and singular units read in plain words', () => {
    const html = page({ accounts: [clean({ readOnly: true, draftOnly: true, status: { state: 'off', reason: 'Switched off.' },
      usage: [{ action: 'send', used: 50, limit: 50 }, { action: 'deletes', used: 0, limit: 0 }, { action: 'mail-trash', used: 1, limit: 1 }] })] });
    expect(html).toContain('Read-only: nothing can be changed.');
    expect(html).toContain('Draft-only: mail is saved as a draft, never sent.');
    expect(html).toContain('<span class="badge off">Off</span>');
    expect(html).toContain('<span class="on">50 of 50 sends</span>');
    expect(html).toContain('0 of 0 deletes (not allowed)');
    expect(html).toContain('1 of 1 message moved to Trash');
  });

  it('a service with no allowed operation says so; an account with no service or no counters says so', () => {
    const html = page({ accounts: [clean({ services: [{ category: 'calendar', connector: 'CalDAV', ops: [] }], usage: [] }), clean({ id: 'b', services: [] })] });
    expect(html).toContain('<span class="chip no">no access</span>');
    expect(html).toContain('<span class="muted">none</span>');
    expect(html).toContain('nothing is counted');
  });

  it('attention status shows its reason; an unreadable status, usage or health says unavailable for that part only', () => {
    const attention = page({ accounts: [clean({ status: { state: 'attention', reason: 'The password was refused.' } })] });
    expect(attention).toContain('<span class="badge attention">Needs attention</span>');
    expect(attention).toContain('<p class="reason">The password was refused.</p>');
    const html = page({ accounts: [clean({ status: null, usage: null, health: null }), clean({ id: 'x', usage: [{ action: 'send', used: null, limit: 50 }] })] });
    expect(html).toContain('<span class="badge unavailable">unavailable</span>');
    expect(html).toContain('The status could not be worked out just now.');
    expect(html).toContain('data-usage="unavailable">unavailable</span>');
    expect(html).toContain('<dd data-health="icloud"><span class="muted">unavailable</span></dd>');
    expect(html).toContain('sends: unavailable (limit 50)');
    expect(html.match(/<article class="card"/g)).toHaveLength(2);
  });

  it('ten accounts: ten cards in one grid, in the order given', () => {
    const ten = Array.from({ length: 10 }, (_, i) => clean({ id: `acct-${i}`, label: `Account ${i}` }));
    const html = page({ accounts: ten });
    expect(html.match(/<article class="card"/g)).toHaveLength(10);
    expect(html.match(/<div class="cards"/g)).toHaveLength(1);
    expect(html.indexOf('data-account="acct-0"')).toBeLessThan(html.indexOf('data-account="acct-9"'));
    expect(html).toContain('10 accounts');
  });

  it('empty and failed account lists', () => {
    expect(page({ accounts: [] })).toContain(`<div class="empty" id="accounts-empty">${htmlEscape(NO_ACCOUNTS_TEXT)}</div>`);
    const failed = page({ accounts: null });
    expect(failed).toContain(`<p class="warn" id="accounts-unavailable">${htmlEscape(ACCOUNTS_LIST_UNAVAILABLE_TEXT)}</p>`);
    expect(failed).not.toContain('<article');
    // The rules still render.
    expect(failed).toContain('Rules for every account');
  });

  it('keeps the work sign-ins (with Delete this sign-in), the removed-mail switch and the read-only rules', () => {
    const html = page({ accounts: [clean()], mailRemove: 'archive', csrf: 'c', actionToken: 'a', problems: ['p1'] });
    expect(html).toContain('<h2>Work sign-ins</h2>');
    expect(html).toContain('id="linking-paused"');
    expect(html).toContain('value="linked-unlink"');
    expect(html).toContain('<h2>Removed mail</h2>');
    expect(html).toContain('value="mail-remove-trash"');
    expect(html).toContain('<code>p1</code>');
    expect(html).toContain('<dt>Sends per day <span class="muted mono">sendPerDay</span></dt><dd>no daily cap</dd>');
    expect(html).toContain('<h3>Outbound allowlist</h3>');
    expect(html).not.toMatch(/name="action" value="(?!linked-unlink|mail-remove-trash|logout)/);
  });
});

describe('activity page', () => {
  const page = (over: Partial<ActivityView> = {}): string => activityPage(activityView({ notice: null, ...over }), newNonce());
  const rows = (): NonNullable<ActivityView['rows']> => [
    { at: NOW - 30_000, cid: 'cid-1', tool: 'mail_send', outcome: 'ok', targets: ['a@x.example', 'b@x.example'], decision: 'sent', account: 'work' },
    { at: NOW - 7_200_000, cid: 'cid-2', tool: 'calendar_delete', outcome: 'upstream_error' as never, targets: [], decision: null },
  ];
  const clean: Partial<ActivityView> = { filter: { tool: '', account: '', outcome: '' }, page: { offset: 0, size: 25, hasOlder: false }, rows: rows(), examined: 2, backups: undefined, storage: undefined,
    choices: { tools: ['mail_send', 'calendar_delete'], accounts: ['work', 'icloud'], outcomes: ['ok', 'upstream_error'] } };

  it('escapes every field of the rows, the filter, the choices and the backups', () => {
    const nonce = newNonce();
    const html = activityPage(activityView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expect(html).toContain('href="/owner/backup/7"');
    // The hostile filter value survives into the controls as an escaped, selected option.
    expect(html).toContain(`<option value="${XSS_ESCAPED}" selected>${XSS_ESCAPED}</option>`);
  });

  it('with data: time in UTC with a relative hint, tool, account (iCloud when none), outcome, decision, targets and correlation id', () => {
    const html = page(clean);
    expect(html).toContain('<th>Time (UTC)</th><th>Tool</th><th>Account</th><th>Outcome</th><th>Detail</th>');
    expect(html).toContain('<span class="num">2026-11-18 11:59:30 UTC</span><br><span class="muted">just now</span>');
    expect(html).toContain('2 h ago');
    expect(html).toContain('<code>mail_send</code>');
    expect(html).toContain('<td data-label="Account">work</td>');
    expect(html).toContain('<td data-label="Account">iCloud</td>');
    expect(html).toContain('<span class="badge ok">ok</span>');
    expect(html).toContain('<span class="badge attention">upstream_error</span>');
    // A known error code says in a sentence what it means; an unknown one stays the code alone.
    expect(html).not.toContain('<span class="badge attention">upstream_error</span><br>');
    const known = page({ ...clean, rows: [{ at: NOW - 30_000, cid: 'cid-3', tool: 'mail_send', outcome: 'daily_cap_reached' as never, targets: [], decision: null }] });
    expect(known).toContain('<span class="badge attention">daily_cap_reached</span><br><span class="muted">The daily limit for this action was reached.</span>');
    // A known decision reads as a sentence with the small code beside it; the outcome filter names a known code the same way.
    const decided = page({ ...clean, rows: [{ at: NOW - 30_000, cid: 'cid-4', tool: 'mail_send', outcome: 'ok', targets: [], decision: 'draft:not_allowlisted' }],
      choices: { tools: ['mail_send'], accounts: ['icloud'], outcomes: ['daily_cap_reached'] } });
    expect(decided).toContain('<div>Saved as a draft: a recipient is not on the send allowlist. <span class="muted mono">draft:not_allowlisted</span></div>');
    expect(decided).toContain('<option value="daily_cap_reached">The daily limit for this action was reached (daily_cap_reached)</option>');
    expect(html).toContain('<div>sent</div><div class="mono">a@x.example</div><div class="mono">b@x.example</div><div class="muted mono">cid-1</div>');
    expect(html).toContain('<p class="muted" id="activity-scope">Showing the newest 2 recorded calls.</p>');
    expect(html).not.toContain('Looked at');
    expect(html).not.toContain('offers at most 500');
    expect(html).not.toContain('keeps the newest 500');
    // No state-changing form on this page except the header's Sign out.
    expect(postForms(html)).toHaveLength(1);
  });

  it('the filter form is a GET form with the three fields the audit rows offer, no token and no action', () => {
    const html = page({ ...clean, filter: { tool: 'mail_send', account: 'work', outcome: 'failed' } });
    const f = /<form class="filters"[\s\S]*?<\/form>/.exec(html)?.[0] ?? '';
    expect(f).toContain('method="get" action="/owner/activity"');
    expect([...f.matchAll(/<select name="([^"]+)"/g)].map((m) => m[1])).toEqual(['tool', 'account', 'outcome']);
    expect(f).not.toMatch(/name="(csrf|at|action)"/);
    expect(f).toContain('<option value="mail_send" selected>mail_send</option>');
    expect(f).toContain('<option value="work" selected>work</option>');
    expect(f).toContain('<option value="failed" selected>Failed (any error)</option>');
    expect(f).toContain('<option value="">Any tool</option>');
    expect(f).toContain('<option value="upstream_error">upstream_error</option>');
    expect(f.match(/value="ok"/g)).toHaveLength(1);
    expect(f).toContain('<a href="/owner/activity">Clear</a>');
    expect(page(clean)).not.toContain('>Clear</a>');
  });

  it('paging: Older on the first page, Newer and Older in the middle, filters carried and encoded, none when there is only one page', () => {
    const first = page({ ...clean, page: { offset: 0, size: 25, hasOlder: true } });
    expect(first).toContain('id="activity-older" href="/owner/activity?offset=25"');
    expect(first).not.toContain('id="activity-newer"');
    const mid = page({ ...clean, filter: { tool: 'a b&c', account: '', outcome: 'ok' }, page: { offset: 50, size: 25, hasOlder: true } });
    expect(mid).toContain('id="activity-newer" href="/owner/activity?tool=a+b%26c&amp;outcome=ok&amp;offset=25"');
    expect(mid).toContain('id="activity-older" href="/owner/activity?tool=a+b%26c&amp;outcome=ok&amp;offset=75"');
    const second = page({ ...clean, page: { offset: 25, size: 25, hasOlder: false } });
    expect(second).toContain('id="activity-newer" href="/owner/activity"');
    expect(second).not.toContain('id="activity-older"');
    expect(page(clean)).not.toContain('class="pager"');
    expect(activityHref({ tool: '', account: '', outcome: '' }, 0)).toBe('/owner/activity');
    expect(activityHref({ tool: XSS, account: '', outcome: '' }, 50)).not.toMatch(/[<>"' ]/);
  });

  it('the scope line names how many of the stored calls were looked at, and never claims the filter searched the rest', () => {
    const stats = (auditRows: number): StorageStats => ({ auditRows, auditMaxRows: 100_000, backups: 0, backupBytes: 0, backupMaxBytes: 1000 });
    // More stored than read: "N of M stored calls", and with a filter the older ones are said not to be searched.
    const unfiltered = page({ ...clean, examined: 500, storage: stats(2_340) });
    expect(unfiltered).toContain('<p class="muted" id="activity-scope">Showing the newest 500 of 2,340 stored calls. Older stored calls are not searched.</p>');
    const filtered = page({ ...clean, examined: 500, storage: stats(2_340), filter: { tool: 'mail_send', account: '', outcome: '' } });
    expect(filtered).toContain('<p class="muted" id="activity-scope">Showing matches among the newest 500 of 2,340 stored calls. Older stored calls are not searched.</p>');
    expect(page({ ...clean, examined: 500, storage: stats(501) })).toContain('the newest 500 of 501 stored calls.');
    expect(page({ ...clean, examined: 500, storage: stats(501) })).toContain('Showing the newest 500 of 501 stored calls.');
    // Everything stored was read (or the figure is unavailable): only "the newest N recorded calls", no claim about the rest.
    for (const storage of [stats(2), stats(1), undefined, null]) {
      const html = page({ ...clean, storage });
      expect(html).toContain('<p class="muted" id="activity-scope">Showing the newest 2 recorded calls.</p>');
      expect(html).not.toContain('stored calls');
      expect(html).not.toContain('not searched');
    }
    expect(page({ ...clean, storage: null, filter: { tool: 'mail_send', account: '', outcome: '' } }))
      .toContain('<p class="muted" id="activity-scope">Showing matches among the newest 2 recorded calls.</p>');
    // The false "the log keeps the newest 500" claim is gone from every variant.
    for (const html of [unfiltered, filtered]) expect(html).not.toContain('keeps the newest 500');
  });

  it('empty: without filters the 30-day note, with filters the no-match note and a way back', () => {
    const empty = page({ ...clean, rows: [], examined: 0 });
    expect(empty).toContain(`<div class="empty" id="activity-empty">${htmlEscape(ACTIVITY_EMPTY_TEXT)}</div>`);
    expect(empty).not.toContain('<table');
    expect(empty).not.toContain('id="activity-scope"');
    expect(empty).not.toContain('Looked at');
    const filtered = page({ ...clean, rows: [], filter: { tool: 'nope', account: '', outcome: '' } });
    expect(filtered).toContain(htmlEscape(ACTIVITY_NO_MATCH_TEXT));
    expect(filtered).toContain('Clear the filters');
  });

  it('failed read: a fixed message instead of the table; the filter form and the rest still render', () => {
    const html = page({ ...clean, rows: null, examined: null, backups: null, storage: null });
    expect(html).toContain(`<p class="warn" id="activity-unavailable">${htmlEscape(ACTIVITY_UNAVAILABLE_TEXT)}</p>`);
    expect(html).not.toContain('<table');
    expect(html).toContain('id="activity-filter"');
    expect(html).toContain(`<p id="backups-unavailable">${htmlEscape(BACKUPS_UNAVAILABLE_TEXT)}</p>`);
    expect(html).toContain('<p id="audit-storage">Storage figures are unavailable right now.</p>');
    expect(html).not.toContain('id="activity-scope"');
  });

  it('backups: a table with Download links, an empty note, and the storage lines (highlighted at 90 %)', () => {
    const withBackups = page({ ...clean, backups: [{ id: 9, at: NOW, cid: 'c', kind: 'contact', target: 'card-1', op: 'update', bytes: 321 }],
      storage: { auditRows: 90, auditMaxRows: 100, backups: 1, backupBytes: 321, backupMaxBytes: 1000 } });
    expect(withBackups).toContain('<a href="/owner/backup/9">Download</a>');
    expect(withBackups).toContain('<p id="audit-storage" class="warn">Stored: 90 calls.');
    expect(withBackups).toContain('<p id="backups-storage">Stored: 1 backup, 321 bytes of at most 1,000.');
    expect(page({ ...clean, backups: [] })).toContain('No backups in the last 30 days.');
    expect(page(clean)).not.toContain('Backups (30 days)');
  });
});

describe('security page', () => {
  const page = (over: Partial<SecurityView> = {}): string => securityPage(securityView({ notice: null, csrf: 'csrf-token', actionToken: 'action-token', ...over }), newNonce());

  it('escapes passkeys, the client, redirect URIs, grants and the IP list', () => {
    const nonce = newNonce();
    const html = securityPage(securityView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expect(html).toContain('Only the first 100 grants are listed.');
    expect(html).toContain(`data-csrf="${XSS_ESCAPED}"`);
  });

  it('passkeys: delete offered only with two or more, with the credential id and a confirmation; add button; one-passkey warning', () => {
    const two = page();
    expect(postForms(two).filter((f) => f.includes('value="passkey-delete"'))).toHaveLength(2);
    expect(two).toContain('name="credentialId"');
    expect(two).toContain('data-confirm="Delete this passkey? Every other signed-in session ends too." data-passkey>');
    expect(two).toContain('<button id="add-passkey" type="button" data-csrf="csrf-token">Add a passkey</button>');
    expect(two).not.toContain('Only one passkey');
    const one = page({ passkeys: [{ id: 'p1', name: 'One', createdAt: 0, lastUsedAt: null }] });
    expect(one).not.toContain('value="passkey-delete"');
    expect(one).toContain('Only one passkey is enrolled');
  });

  it('OAuth client: rotate with its confirmation, create when none; registered vs configured redirect URIs warn on a difference', () => {
    const rotate = page({ oauthClientId: 'cid-1', redirectUris: ['https://a/cb'], registeredRedirects: { state: 'registered', uris: ['https://b/cb'] } });
    expect(rotate).toContain('<button type="submit">Rotate OAuth client</button>');
    expect(rotate).toContain('value="client-rotate"');
    expect(postForms(rotate).filter((f) => f.includes('data-passkey')).map((f) => /name="action" value="([^"]+)"/.exec(f)?.[1]))
      .toEqual(['passkey-delete', 'passkey-delete', 'client-rotate']);
    expect(rotate).toContain('id="redirect-mismatch"');
    expect(rotate).toContain('<dt>Active client ID</dt><dd><code>cid-1</code></dd>');
    expect(page({ oauthClientId: null, registeredRedirects: { state: 'no_client' } })).toContain('Create OAuth client');
    expect(page({ mode: 'cimd', registeredRedirects: null })).toContain('<dt>Mode</dt><dd><code>cimd</code></dd>');
    expect(page({ registeredRedirects: { state: 'lookup_failed' } })).toContain('id="client-lookup-failed"');
    expect(page({ registeredRedirects: { state: 'client_missing' } })).toContain('id="client-missing"');
  });

  it('grants: a revoke form each, revoke all, the KV lag note; empty list; IP allowlist state', () => {
    const html = page({ grants: [{ id: 'g1', clientId: 'c', scope: ['mcp'], createdAt: NOW, expiresAt: NOW + 1000 }], grantsTruncated: false });
    expect(html).toContain('<input type="hidden" name="grantId" value="g1">');
    expect(html).toContain('value="grants-revoke-all"');
    expect(html).toContain('id="grants-lag"');
    expect(html).not.toContain('Only the first 100');
    const empty = page({ grants: [], ip: { enforce: true, cidrs: [] } });
    expect(empty).toMatch(/<h2>Grants<\/h2>\s*<p>No grants\.<\/p>/);
    expect(empty).toContain('<p>Enforced</p>');
    expect(empty).toContain('None.');
  });
});

// ---------------------------------------------------------------------------------------------
// Assertions that described the former single owner page (ownerPage, removed with S1a), kept on the page where that content
// now lives: sign-in health and the schema line (Overview), the work sign-ins, the removed-mail switch and the limits
// (Accounts), the storage lines and Download links (Activity), the OAuth client's redirect URIs and the grant list (Security).

describe('overview page: the sign-in health line and the schema line (formerly on the single owner page)', () => {
  const page = (over: Partial<OverviewView> = {}): string => overviewPage(overviewView({ notice: null, ...over }), newNonce());
  const now = Date.UTC(2026, 10, 11, 12);
  const stats = { auditRows: 1, auditMaxRows: 100_000, backups: 2, backupBytes: 1_234_567, backupMaxBytes: 1_000_000_000,
    schemaVersion: 3, minReader: 3, codeVersion: 3 };
  const schemaUnavailable = `<p id="schema-version">${htmlEscape('Storage schema: unavailable')}</p>`;

  it('the health line: absent when not given, unavailable, no data yet, last success, last error (escaped)', () => {
    expect(page({ health: undefined })).not.toContain('sign-in health');
    expect(page({ health: null })).toContain(`<dt>Account health</dt><dd>${htmlEscape(HEALTH_UNAVAILABLE_TEXT)}</dd>`);
    expect(page({ health: [none] })).toContain(`<dt>iCloud sign-in health</dt><dd data-health="icloud">${HEALTH_NO_DATA_TEXT}</dd>`);
    expect(HEALTH_NO_DATA_TEXT).toBe('no data yet');
    const ok = page({ health: [{ ...none, lastOkAt: now }] });
    expect(ok).toContain('last successful sign-in 2026-11-11 12:00:00 UTC</dd>');
    const failedAfter = page({ health: [{ ...none, lastOkAt: now, lastErrorCode: 'upstream_auth_failed', lastErrorAt: now + 60_000 }] });
    expect(failedAfter).toContain('last error <code>upstream_auth_failed</code> at 2026-11-11 12:01:00 UTC (since the last success)');
    expect(failedAfter).toContain('the sign-in was refused');
    const recovered = page({ health: [{ ...none, lastOkAt: now + 120_000, lastErrorCode: 'upstream_auth_failed', lastErrorAt: now }] });
    expect(recovered).not.toContain('(since the last success)');
    expect(page({ health: [{ ...none, lastErrorCode: 'upstream_auth_failed', lastErrorAt: now }] })).toContain('last successful sign-in none recorded');
    const hostile = page({ health: [{ account: XSS, lastOkAt: null, lastErrorCode: XSS, lastErrorAt: now }] });
    expect(hostile).toContain(`<dt>${XSS_ESCAPED} sign-in health</dt><dd data-health="${XSS_ESCAPED}">`);
    expect(hostile).toContain(`last error <code>${XSS_ESCAPED}</code> at 2026-11-11 12:00:00 UTC`);
    expect(hostile).not.toContain('<script>alert');
  });

  it('shows the storage schema version, also when the object is newer than this code (GATEWAY-DESIGN §13.7)', () => {
    const html = page({ storage: stats });
    expect(html).toContain(`<p id="schema-version">${htmlEscape('Storage schema v3 (oldest compatible code: v3; this code: v3)')}</p>`);
    const newer = page({ storage: { ...stats, schemaVersion: 4, minReader: 3 } });
    expect(newer).toContain(`<p id="schema-version">${htmlEscape('Storage schema v4 (oldest compatible code: v3; this code: v3)')}</p>`);
    const d3 = page({ storage: { ...stats, schemaVersion: 4, minReader: 3, codeVersion: 4 } });
    expect(d3).toContain(`<p id="schema-version">${htmlEscape('Storage schema v4 (oldest compatible code: v3; this code: v4)')}</p>`);
  });

  it('says the schema is unavailable when the object omits the schema fields (Worker newer than the object) or the figures could not be read, and omits it when not shown', () => {
    const { schemaVersion: _s, minReader: _m, codeVersion: _c, ...older } = stats;
    expect(page({ storage: older })).toContain(schemaUnavailable);
    expect(page({ storage: { ...stats, minReader: undefined } })).toContain(schemaUnavailable);
    expect(page({ storage: null })).toContain(schemaUnavailable);
    expect(page({ storage: undefined })).not.toContain('id="schema-version"');
  });
});

describe('accounts page: the work sign-ins, the removed-mail switch and the limits (formerly on the single owner page)', () => {
  const now = Date.UTC(2026, 10, 11, 12);
  const page = (over: Partial<AccountsView> = {}): string => accountsPage(accountsView({ notice: null, csrf: 'csrf-token', actionToken: 'action-token', ...over }), newNonce());
  type Linked = NonNullable<AccountsView['linked']>[number];
  const work = (over: Partial<Linked> = {}): Linked => ({
    provider: 'm365', name: 'Microsoft 365', address: 'owner@work.example', linkable: true, enabled: true, link: null, linkStateUnavailable: false, ...over,
  });

  it('shows an unset daily cap as "no daily cap", and a set one (including 0) as its number', () => {
    const html = page({ limits: { sendPerDay: null, deletesPerDay: 10, mailTrashPerDay: 0, imapMaxConnections: 2 } });
    expect(html).toContain('<dt>Sends per day <span class="muted mono">sendPerDay</span></dt><dd>no daily cap</dd>');
    expect(html).toContain('<dt>Deletes per day <span class="muted mono">deletesPerDay</span></dt><dd>10</dd>');
    expect(html).toContain('<dt>Messages moved to Trash per day <span class="muted mono">mailTrashPerDay</span></dt><dd>0</dd>');
    expect(html).toContain('<dt>Mail connections at once <span class="muted mono">imapMaxConnections</span></dt><dd>2</dd>');
    expect(html).not.toContain('<dd>null</dd>');
  });

  it('gives every limit key the table can show a plain label, with the raw key as secondary text; an unknown key stays as written and escaped', () => {
    const labels: Record<string, string> = {
      sendPerDay: 'Sends per day', draftsPerDay: 'Drafts per day', mailUpdatesPerDay: 'Mail changes per day', mailTrashPerDay: 'Messages moved to Trash per day',
      calendarWritesPerDay: 'Calendar changes per day', contactWritesPerDay: 'Contact changes per day', deletesPerDay: 'Deletes per day', imapMaxConnections: 'Mail connections at once',
    };
    const html = page({ limits: { ...Object.fromEntries(Object.keys(labels).map((k) => [k, 1])), [XSS]: 3 } });
    for (const [k, label] of Object.entries(labels)) expect(html, k).toContain(`<dt>${label} <span class="muted mono">${k}</span></dt>`);
    expect(html).toContain(`<dt>${XSS_ESCAPED}</dt><dd>3</dd>`);
    expect(html).not.toContain('<script>alert');
  });

  it('labels each capability family in plain words with the code as secondary text, from the code\'s parts', () => {
    expect(familyLabel('mail.read')).toBe('iCloud mail: read');
    expect(familyLabel('mail.write')).toBe('iCloud mail: write');
    expect(familyLabel('mail.send')).toBe('iCloud mail: send');
    expect(familyLabel('calendar.write')).toBe('iCloud calendar: write');
    expect(familyLabel('contacts.read')).toBe('iCloud contacts: read');
    expect(familyLabel('m365.mail.read')).toBe('Microsoft 365 mail: read');
    expect(familyLabel('gmail.mail.read')).toBe('Gmail mail: read');
    expect(familyLabel('acme.calendar.write')).toBe('Acme calendar: write');
    expect(familyLabel('odd')).toBe('odd');
    const html = page({ families: [{ family: 'm365.mail.read', flag: false, effective: false }, { family: XSS as never, flag: true, effective: true }] });
    expect(html).toContain('<td>Microsoft 365 mail: read <span class="muted mono">m365.mail.read</span></td>');
    expect(html).toContain(`<td>${XSS_ESCAPED} <span class="muted mono">${XSS_ESCAPED}</span></td>`);
    expect(html).not.toContain('<script>alert');
  });

  it('says linking returns in a later update, offers no Link button, and lists configured accounts with their status', () => {
    const html = page({ linked: [work(), work({ provider: 'gmail', name: 'Gmail', address: null })] });
    expect(html).toContain(`<p class="notice" id="linking-paused">${htmlEscape(LINKING_PAUSED_NOTE)}</p>`);
    expect(LINKING_PAUSED_NOTE).toBe('Signing in these work accounts here returns in a later update.');
    expect(html).not.toContain('/owner/link/start');
    expect(html).toContain('<td>Microsoft 365</td><td><code>owner@work.example</code></td>');
    expect(html).toContain('not signed in yet');
    expect(html).not.toContain('<td>Gmail</td>');   // neither configured nor linked: not listed
    expect(page({ linked: [work({ address: null })] })).toContain('No work account is configured.');
    expect(page({ linked: [work({ linkStateUnavailable: true })] })).toContain('status unavailable');
  });

  it('a link shows its address and time and a Delete-this-sign-in form; an unconfigured account that still holds a link is listed', () => {
    const html = page({ linked: [work({ address: null, link: { address: XSS, linkedAt: now, updatedAt: now } })] });
    expect(html).toContain('<td>not configured</td>');
    expect(html).toContain(`signed in as <code>${XSS_ESCAPED}</code> since 2026-11-11 12:00:00 UTC`);
    expect(html).toContain('value="linked-unlink"');
    expect(html).toContain('<input type="hidden" name="provider" value="m365">');
    expect(html).not.toContain('<script>alert');
  });

  describe('the removed-mail switch (owner decision 44)', () => {
    const rm = (over: Partial<AccountsView>): string => page({ linked: undefined, ...over });
    const section = (html: string): string => /<h2>Removed mail<\/h2>[\s\S]*?<h2>Rules for every account<\/h2>/.exec(html)?.[0] ?? '';
    const actions = (html: string): string[] => [...section(html).matchAll(/name="action" value="([^"]+)"/g)].map((m) => m[1] ?? '');

    it('is absent when the view has no value', () => {
      const html = rm({ mailRemove: undefined });
      expect(html).not.toContain('Removed mail');
      expect(html).not.toContain('mail-remove');
    });

    it('Archive: says so and offers one button, to Trash, behind the fixed confirmation; then the note', () => {
      const html = rm({ mailRemove: 'archive' });
      const s = section(html);
      expect(s).toContain('<p id="mail-remove" data-mail-remove="archive">When you ask your AI client to remove or delete an email, it goes to <strong>Archive</strong>. <form class="inline" method="post" action="/owner/action"');
      expect(actions(html)).toEqual(['mail-remove-trash']);
      expect(s).toContain(`data-confirm="${htmlEscape(REMOVED_MAIL_TRASH_CONFIRM)}"`);
      expect(REMOVED_MAIL_TRASH_CONFIRM).toBe('Send removed mail to Trash from now on? iCloud deletes messages in Trash after about 30 days.');
      expect(s).toContain('<button type="submit">Send to Trash instead</button>');
      expect(s).toContain('<input type="hidden" name="csrf" value="csrf-token"><input type="hidden" name="at" value="action-token">');
      expect(s).toContain(`<p id="mail-remove-note">${htmlEscape(REMOVED_MAIL_NOTE)}</p>`);
      expect(REMOVED_MAIL_NOTE).toBe('Drafts always go to Trash. Mail you explicitly ask to put in Trash still goes there, and the bridge never '
        + 'deletes anything permanently. If Archive is chosen and the account has no Archive folder, removing is refused and nothing moves.');
    });

    it('Trash: says so with the 30-day note and offers one button, to Archive, with no confirmation', () => {
      const html = rm({ mailRemove: 'trash' });
      const s = section(html);
      expect(s).toContain('<p id="mail-remove" data-mail-remove="trash">When you ask your AI client to remove or delete an email, it goes to <strong>Trash</strong> (iCloud deletes messages in Trash after about 30 days). <form class="inline" method="post" action="/owner/action">');
      expect(actions(html)).toEqual(['mail-remove-archive']);
      expect(s).toContain('<button type="submit">Send to Archive instead</button>');
      expect(s).not.toContain('data-confirm');
      expect(s).toContain(htmlEscape(REMOVED_MAIL_NOTE));
    });

    it('unavailable (null): the fixed text, no switch, no value attribute', () => {
      const html = rm({ mailRemove: null });
      const s = section(html);
      expect(s).toContain(`<p id="mail-remove">${htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`);
      expect(REMOVED_MAIL_UNAVAILABLE_TEXT).toBe('Where removed mail goes is unavailable right now.');
      expect(actions(html)).toEqual([]);
      expect(s).not.toContain('<form');
      expect(s).not.toContain('data-mail-remove');
    });

    it('escapes the value and the form tokens, adds no script or inline handler, and keeps the page nonce-only', () => {
      const nonce = newNonce();
      const plain = accountsPage(accountsView(), nonce);
      const html = accountsPage(accountsView({ mailRemove: XSS as unknown as 'archive' }), nonce);
      expectEscaped(html);
      expectNonceOnly(html, nonce);
      const s = section(html);
      expect(s).toContain(`data-mail-remove="${XSS_ESCAPED}"`);
      expect(s).toContain(`<input type="hidden" name="csrf" value="${XSS_ESCAPED}">`);
      expect(s).not.toContain('<script');
      expect([...html.matchAll(/<script\b/g)]).toHaveLength([...plain.matchAll(/<script\b/g)].length);
      for (const v of ['archive', 'trash', null] as const) expectNonceOnly(accountsPage(accountsView({ mailRemove: v }), nonce), nonce);
    });

    it('the two notices are fixed texts', () => {
      expect(NOTICES['mail-remove-archive']).toBe('Removed mail now goes to Archive.');
      expect(NOTICES['mail-remove-trash']).toBe('Removed mail now goes to Trash. iCloud deletes messages in Trash after about 30 days.');
      expect(page({ notice: 'mail-remove-trash' })).toContain(`<p class="notice" id="notice" role="status">${htmlEscape(NOTICES['mail-remove-trash'] ?? '')}</p>`);
    });
  });
});

describe('activity page: the storage lines and the backups (formerly on the single owner page)', () => {
  const page = (over: Partial<ActivityView> = {}): string => activityPage(activityView({ notice: null, ...over }), newNonce());
  const stats = { auditRows: 1, auditMaxRows: 100_000, backups: 2, backupBytes: 1_234_567, backupMaxBytes: 1_000_000_000 };

  it('shows the audit and backup storage next to their views', () => {
    const html = page({ storage: stats, backups: [{ id: 7, at: NOW, cid: 'c', kind: 'event', target: 't', op: 'delete', bytes: 12 }] });
    expect(html).toContain('<p id="audit-storage">Stored: 1 call. At most 100,000 are kept, each for 30 days; beyond that the oldest are dropped.</p>');
    expect(html).toContain('<p id="backups-storage">Stored: 2 backups, 1,234,567 bytes of at most 1,000,000,000. Each is kept 30 days; '
      + 'while the total would exceed the bound, calendar and contact changes that need a backup are refused until older backups expire.</p>');
    expect(html).toContain('href="/owner/backup/7"');
    expect(html.indexOf('id="audit-storage"')).toBeLessThan(html.indexOf('<h2>Backups'));
    expect(html.indexOf('id="backups-storage"')).toBeGreaterThan(html.indexOf('<h2>Backups'));
  });

  it('highlights a store at 90 % of its bound, and says when the figures are unavailable', () => {
    const full = page({ storage: { ...stats, auditRows: 90_000, backupBytes: 900_000_000 }, backups: [] });
    expect(full).toContain('<p id="audit-storage" class="warn">');
    expect(full).toContain('<p id="backups-storage" class="warn">');
    const noneRead = page({ storage: null, backups: [] });
    expect(noneRead).toContain(`<p id="audit-storage">${htmlEscape(STORAGE_UNAVAILABLE_TEXT)}</p>`);
    expect(noneRead).toContain(`<p id="backups-storage">${htmlEscape(STORAGE_UNAVAILABLE_TEXT)}</p>`);
  });
});

describe('security page: the OAuth client\'s redirect URIs and the grant list (formerly on the single owner page)', () => {
  const CFG = ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback'];
  const EXTRA = 'https://claude.ai/api/mcp/auth_callback2';
  const dd = (html: string, label: string): string | undefined =>
    new RegExp(`<dt>${label}</dt><dd>([\\s\\S]*?)</dd>`).exec(html)?.[1];
  const page = (over: Partial<SecurityView>): string => securityPage(securityView({ notice: null, redirectUris: CFG, ...over }), newNonce());

  it('shows the registered list and no warning when it matches the configuration (in any order)', () => {
    const html = page({ registeredRedirects: { state: 'registered', uris: [...CFG].reverse() } });
    expect(dd(html, 'Redirect URIs')).toBe([...CFG].reverse().map((u) => `<code>${htmlEscape(u)}</code>`).join('<br>'));
    expect(html).not.toContain('Configured redirect URIs');
    expect(html).not.toContain('id="redirect-mismatch"');
  });

  it('shows the REGISTERED list, the configured one and a rotate warning when they differ', () => {
    const html = page({ redirectUris: [...CFG, EXTRA], registeredRedirects: { state: 'registered', uris: CFG } });
    expect(dd(html, 'Redirect URIs')).not.toContain(htmlEscape(EXTRA));
    expect(dd(html, 'Configured redirect URIs')).toContain(htmlEscape(EXTRA));
    expect(html).toContain(`<p class="warn" id="redirect-mismatch">${htmlEscape(REDIRECT_MISMATCH_TEXT)}</p>`);
    // The warning sits between the client details and the rotate form.
    expect(html.indexOf('id="redirect-mismatch"')).toBeLessThan(html.indexOf('value="client-rotate"'));
    expect(html.indexOf('id="redirect-mismatch"')).toBeGreaterThan(html.indexOf('<h2>OAuth client</h2>'));
  });

  it('escapes registered URIs (they come from storage)', () => {
    const html = page({ registeredRedirects: { state: 'registered', uris: [XSS] } });
    expectEscaped(html);
    expect(html).toContain('id="redirect-mismatch"');
  });

  it('no client yet: the configured list, marked as what the new client will register; no warning', () => {
    const html = page({ registeredRedirects: { state: 'no_client' } });
    expect(dd(html, 'Redirect URIs')).toContain('(registered when the client is created)');
    expect(html).not.toMatch(/id="(redirect-mismatch|client-missing|client-lookup-failed)"/);
  });

  it('a pinned client that is gone, or a failed lookup, says so with a fixed text', () => {
    const missing = page({ registeredRedirects: { state: 'client_missing' } });
    expect(missing).toContain(`<p class="warn" id="client-missing">${htmlEscape(CLIENT_MISSING_TEXT)}</p>`);
    expect(dd(missing, 'Redirect URIs')).toBe('unknown (client not found)');
    const failed = page({ registeredRedirects: { state: 'lookup_failed' } });
    expect(failed).toContain(`<p class="warn" id="client-lookup-failed">${htmlEscape(CLIENT_LOOKUP_FAILED_TEXT)}</p>`);
    expect(dd(failed, 'Redirect URIs')).toBe('unavailable');
  });

  it('CIMD mode shows the configured list (there is no client of ours to compare with)', () => {
    const html = page({ mode: 'cimd', registeredRedirects: { state: 'registered', uris: ['https://x.example/cb'] } });
    expect(dd(html, 'Redirect URIs')).toBe(CFG.map((u) => `<code>${htmlEscape(u)}</code>`).join('<br>'));
    expect(html).not.toContain('id="redirect-mismatch"');
  });

  it('notes that the grant list is eventually consistent, after the list and its revoke-all button (the "No grants." line stays first)', () => {
    const html = page({ grants: [] });
    expect(html).toContain(`<p id="grants-lag" class="muted">${htmlEscape(GRANTS_LAG_TEXT)}</p>`);
    expect(html).toMatch(/<h2>Grants<\/h2>\s*<p>No grants\.<\/p>/);
    expect(html.indexOf('id="grants-lag"')).toBeGreaterThan(html.indexOf('value="grants-revoke-all"'));
    expect(html.indexOf('id="grants-lag"')).toBeLessThan(html.indexOf('<h2>IP allowlist'));
  });
});

// ---------------------------------------------------------------------------------------------
// S2: the pages that manage settings (Provider apps, the account editor, Policy, Changes, the confirm page) and the
// management part of the Accounts page.

const sw = (over: Partial<SwitchesView> = {}): SwitchesView => ({ enabled: true, read: true, write: true, send: true, readOnly: false, draftOnly: false, ...over });

function panelAccount(over: Partial<PanelAccountView> = {}): PanelAccountView {
  return {
    id: XSS, label: XSS, app: XSS, appLabel: XSS, provider: 'google', switches: sw(), loginHint: XSS,
    signIn: { state: 'signed-in', address: XSS, kind: 'personal', since: NOW, updatedAt: NOW, allowsMore: true, missing: true, carriesWrite: true, broken: true },
    canSignIn: true, signInBlocked: XSS, allowlist: [XSS], caps: { send: 5, [XSS]: 1 },
    ...over,
  };
}

function manageView(over: Partial<AccountsManageView> = {}): AccountsManageView {
  return {
    panelAccounts: [panelAccount()], icloud: { switches: sw({ write: false }), ceiling: { read: true, write: true, send: false } }, hasApps: true,
    leftovers: [{ account: XSS, provider: 'google', address: XSS }], panelOff: false, signedIn: { account: XSS, kind: 'organisation', extra: true },
    ...over,
  };
}

function appsView(over: Partial<AppsView> = {}): AppsView {
  return {
    ...frame(),
    apps: [
      { id: XSS, provider: 'microsoft', label: XSS, clientId: XSS, authority: XSS, secret: { state: 'stored', at: NOW }, usedBy: [XSS] },
      { id: 'google', provider: 'google', label: 'Google', clientId: 'cid.apps.googleusercontent.com', authority: 'google', secret: { state: 'missing' }, usedBy: [] },
    ],
    redirectUri: XSS, unusedSecrets: 2, problems: [XSS],
    ...over,
  };
}

function editView(over: Partial<AccountEditView> = {}): AccountEditView {
  return {
    ...frame(), mode: 'edit', account: panelAccount(),
    apps: [{ id: XSS, label: XSS, provider: 'google', secretStored: false }, { id: 'ms', label: 'Work', provider: 'microsoft', secretStored: true }],
    icloud: { switches: null, ceiling: { read: true, write: false, send: false } },
    capActions: ['send', 'drafts', XSS],
    ...over,
  };
}

function policyView(over: Partial<PolicyView> = {}): PolicyView {
  return {
    ...frame(), managed: false, allowlist: [XSS, 'friend@example.org'], caps: { send: 10, [XSS]: 2 }, sharedCalendars: [XSS],
    accounts: [{ id: XSS, label: XSS, allowlist: [XSS], caps: { drafts: 3 } }, { id: 'plain', label: 'Plain', allowlist: null, caps: {} }],
    capActions: ['send', 'drafts', 'deletes'], deploymentCaps: { deletes: 10, send: null }, problems: [XSS],
    ...over,
  };
}

function changesView(over: Partial<ChangesView> = {}): ChangesView {
  return {
    ...frame(),
    rows: [
      { rev: 12, at: NOW - 60_000, summary: XSS, undoOf: null, canUndo: true, head: true },
      { rev: 11, at: NOW - 3_600_000, summary: 'Renamed an account', undoOf: 9, canUndo: true, head: false },
      { rev: 10, at: NOW - 7_200_000, summary: 'Oldest one', undoOf: null, canUndo: false, head: false },
    ],
    page: { before: null, size: 25, older: 10 },
    selected: { rev: 12, at: NOW, summary: XSS, lines: [{ what: XSS, before: XSS, after: null }, { what: 'Send allowlist', before: null, after: 'a@b.example' }] },
    ...over,
  };
}

function planView(over: Partial<PlanView> = {}): PlanView {
  return {
    ...frame(), section: 'policy', summary: XSS, direction: 'widen', hash: 'f'.repeat(64),
    lines: [{ what: XSS, before: null, after: XSS }], fields: { edit: 'allow-add', scope: 'global', addresses: XSS, base: '3' },
    secretAgain: false, stepUp: { challenge: XSS, rpId: 'bridge.test', allowCredentials: [{ id: XSS, type: 'public-key' }], userVerification: 'required' },
    message: XSS, back: '/owner/policy',
    ...over,
  };
}

function cleanupView(over: Partial<RemoveCleanupView> = {}): RemoveCleanupView {
  return { ...frame(), account: XSS, provider: 'microsoft', app: XSS, result: null, ...over };
}

/** Every POST form carries both tokens and posts to one of the owner's own endpoints. */
function expectOwnerForms(html: string): void {
  for (const f of postForms(html)) {
    expect(f).toMatch(/action="\/owner\/(action|settings\/plan|settings\/apply|account\/remove-cleanup)"/);
    expect(f).toContain(`<input type="hidden" name="csrf" value="${XSS_ESCAPED}">`);
    expect(f).toContain(`<input type="hidden" name="at" value="${XSS_ESCAPED}">`);
  }
}

/** No external resource, no external link, no inline handler, and every password input is empty. */
function expectSelfContained(html: string): void {
  expect(withoutSiteIcon(html)).not.toMatch(/<(link|img|iframe|object|embed)\b/i);
  expect(html).not.toMatch(/\b(src|href|action)="https?:/i);
  expect(html).not.toMatch(/@import|url\(/);
  for (const m of html.matchAll(/<input [^>]*type="password"[^>]*>/g)) expect(m[0]).toContain('value=""');
}

describe('S2 pages: the shared frame', () => {
  const pages: [string, string, (n: string) => string][] = [
    ['apps', 'Provider apps', (n) => appsPage(appsView(), n)],
    ['accounts', 'account editor', (n) => accountEditPage(editView(), n)],
    ['accounts', 'add an account', (n) => accountEditPage(editView({ mode: 'add', account: null }), n)],
    ['accounts', 'iCloud switches', (n) => accountEditPage(editView({ mode: 'icloud', account: null }), n)],
    ['accounts', 'clean-up', (n) => removeCleanupPage(cleanupView(), n)],
    ['policy', 'Policy', (n) => policyPage(policyView(), n)],
    ['changes', 'Changes', (n) => changesPage(changesView(), n)],
    ['policy', 'confirm page', (n) => planPage(planView(), n)],
    ['policy', 'refused change', (n) => planRefusedPage({ ...frame(), section: 'policy', reasons: [XSS], back: '/owner/policy' }, n)],
    ['accounts', 'Accounts with management', (n) => accountsPage(accountsView({ manage: manageView() }), n)],
  ];
  for (const [section, name, render] of pages) {
    it(`${name}: marks its section, nonce-only, every value escaped, forms carry both tokens, nothing external`, () => {
      const nonce = newNonce();
      const html = render(nonce);
      expect(html).toContain(`data-section="${section}"`);
      expect(html).toContain('<body data-page="owner"');
      const nav = /<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(html)?.[1] ?? '';
      expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
      expect(nav).toContain(`aria-current="page">${htmlEscape(OWNER_SECTIONS.find((s) => s.id === section)?.label ?? '')}</a>`);
      expectNonceOnly(html, nonce);
      expectEscaped(html);
      expectOwnerForms(html);
      expectSelfContained(html);
      expect(html.match(/<meta name="referrer"[^>]*>/g)).toEqual(['<meta name="referrer" content="same-origin">']);
    });
  }
});

describe('Provider apps page', () => {
  const page = (over: Partial<AppsView> = {}): string => appsPage(appsView({ csrf: 'c', actionToken: 'a', notice: null, ...over }), newNonce());

  it('with data: one card per app, the secret only as the time it was stored, who signs in, who uses it', () => {
    const html = page();
    expect(html.match(/<article class="card" data-app=/g)).toHaveLength(2);
    expect(html).toContain('<span data-secret="stored">Stored on 2026-11-18 12:00:00 UTC</span>');
    expect(html).toContain('data-secret="missing"');
    expect(html).toContain('<span class="badge attention">Secret missing</span>');
    expect(html).toContain(`Only the organisation ${XSS_ESCAPED}`);
    // An app in use cannot be removed; an unused one offers Remove through the confirm page.
    expect(html).toContain('To remove this app, first remove the accounts that use it.');
    expect(html).toMatch(/<form class="inline" method="post" action="\/owner\/settings\/plan">[^]*?name="edit" value="app-remove"[^]*?name="app" value="google"/);
  });
  it('the redirect address is shown exactly, with a Copy button, and appears in both how-tos', () => {
    const html = page({ redirectUri: 'https://bridge.test/owner/link/callback' });
    expect(html).toContain('<code id="redirect-uri">https:&#x2F;&#x2F;bridge.test&#x2F;owner&#x2F;link&#x2F;callback</code>');
    expect(html).toContain('<button type="button" data-copy="redirect-uri" data-status="copy-status">Copy</button>');
    for (const id of ['howto-google', 'howto-microsoft']) {
      const block = new RegExp(`<details id="${id}">([\\s\\S]*?)</details>`).exec(html)?.[1] ?? '';
      expect(block, id).toContain('bridge.test&#x2F;owner&#x2F;link&#x2F;callback');
    }
    expect(html).toContain('Publish app');
    expect(html).toContain('Any Entra ID Tenant + Personal Microsoft accounts');
  });
  it('add forms: Google and Microsoft, a write-only secret field, Microsoft asks who may sign in', () => {
    const html = page();
    const google = /<form[^>]*id="add-google-app"[\s\S]*?<\/form>/.exec(html)?.[0] ?? '';
    const microsoft = /<form[^>]*id="add-microsoft-app"[\s\S]*?<\/form>/.exec(html)?.[0] ?? '';
    for (const f of [google, microsoft]) {
      expect(f).toContain('action="/owner/settings/plan"');
      expect(f).toContain('name="edit" value="app-put"');
      expect(f).toContain('name="app" value=""');
      expect(f).toMatch(/<input type="password" name="secret" value=""[^>]*required/);
    }
    expect(google).toContain('name="provider" value="google"');
    expect(google).not.toContain('name="authority"');
    expect(microsoft).toContain('name="provider" value="microsoft"');
    expect(microsoft).toContain('<select name="authority">');
    expect(microsoft).toContain('name="tenant"');
    // A change form keeps the stored secret when left empty, and never shows it.
    expect(html).toContain('Leave empty to keep the stored secret.');
  });
  it('unused secrets: a Delete button behind a confirmation, only when there are some', () => {
    expect(page()).toMatch(/<form class="inline" method="post" action="\/owner\/action" data-confirm="[^"]+">[^]*?value="secrets-forget-unused"/);
    expect(page({ unusedSecrets: 0 })).not.toContain('secrets-forget-unused');
    expect(page({ unusedSecrets: null })).not.toContain('secrets-forget-unused');
  });
  it('empty: an empty state and both add forms; failed: unavailable, no add forms, the redirect address still shown', () => {
    const empty = page({ apps: [], problems: [] });
    expect(empty).toContain(`<div class="empty" id="apps-empty">${htmlEscape(NO_APPS_TEXT)}</div>`);
    expect(empty).toContain('id="add-google-app"');
    expect(empty).not.toContain('id="settings-problems"');
    const failed = page({ apps: null });
    expect(failed).toContain(`<p class="warn" id="apps-unavailable">${htmlEscape(APPS_UNAVAILABLE_TEXT)}</p>`);
    expect(failed).not.toContain('id="add-google-app"');
    expect(failed).toContain('id="redirect-uri"');
  });
  it('a missing or weak LINKED_TOKEN_KEY is said in a sentence with the command, on the apps and accounts pages, and nowhere else', () => {
    const html = page({ tokenKeyMissing: true });
    expect(html).toContain(`<p class="warn" id="token-key-missing">${htmlEscape(TOKEN_KEY_MISSING_TEXT)}</p>`);
    expect(TOKEN_KEY_MISSING_TEXT).toContain('wrangler secret put LINKED_TOKEN_KEY');
    expect(page()).not.toContain('token-key-missing');
    expect(page({ tokenKeyMissing: false })).not.toContain('token-key-missing');
    expect(accountsPage(accountsView({ notice: null, tokenKeyMissing: true }), newNonce())).toContain('id="token-key-missing"');
    expect(accountEditPage(editView({ csrf: 'c', actionToken: 'a', notice: null, mode: 'add', tokenKeyMissing: true }), newNonce())).toContain('id="token-key-missing"');
  });
  it('the how-tos say what the provider facts say: who can register, where the redirect goes, the secret Value, its lifetime, the Google limits', () => {
    const html = page();
    const ms = /<details id="howto-microsoft">([\s\S]*?)<\/details>/.exec(html)?.[1] ?? '';
    expect(ms).toContain('Default Directory');
    expect(ms).toContain('Authentication → Add a platform');
    expect(ms).toContain('no query string');
    expect(ms).toContain('not the Secret ID');
    expect(ms).toContain('at most 24 months');
    expect(ms).toContain('refused this app’s client id or secret');
    const g = /<details id="howto-google">([\s\S]*?)<\/details>/.exec(html)?.[1] ?? '';
    expect(g).toContain('In production');
    expect(g).toContain('7 days');
    expect(g).toContain('no logo');
    expect(g).toContain('unverified');
    expect(g).toContain('OAuth client');
    expect(g).toContain('at most 100 Google accounts');
    for (const block of [ms, g]) expect(block).toContain('docs/DEPLOY.md, section 29');
  });
});

describe('Accounts page: managing accounts (S2)', () => {
  const page = (m: Partial<AccountsManageView> = {}, over: Partial<AccountsView> = {}): string =>
    accountsPage(accountsView({ notice: null, csrf: 'c', actionToken: 'a', linked: undefined, accounts: [card({ id: 'work' }), card({ id: 'icloud' })],
      manage: manageView({ panelAccounts: [panelAccount({ id: 'work', label: 'Work' })], signedIn: null, leftovers: [], ...m }), ...over }), newNonce());

  it('a new account that has never signed in says so once, calmly, and points at the button', () => {
    const html = page({}, {
      accounts: [card({ id: 'work', status: { state: 'attention', reason: NOT_SIGNED_IN_TEXT } })],
      manage: manageView({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'none' } })], signedIn: null, leftovers: [] }),
    });
    expect(html.split(htmlEscape(NOT_SIGNED_IN_TEXT))).toHaveLength(2);
    expect(html).not.toContain('class="reason"');
    expect(html).toContain('<span class="badge attention">Not signed in yet</span>');
    expect(html).not.toContain('Needs attention');
    expect(NOT_SIGNED_IN_TEXT).toContain('normal for a new account');
    expect(NOT_SIGNED_IN_TEXT).toContain('Sign in button');
    expect(html).toContain('data-signin="full">Sign in</a>');
    // Without a manage block (panel off) the card keeps its own sentence.
    const bare = page({}, { accounts: [card({ id: 'work', status: { state: 'attention', reason: NOT_SIGNED_IN_TEXT } })], manage: undefined });
    expect(bare).toContain(`<p class="reason">${htmlEscape(NOT_SIGNED_IN_TEXT)}</p>`);
  });
  it('a blocked first sign-in does not point at a button that is not there', () => {
    const html = page({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'none' }, canSignIn: false, signInBlocked: 'Its provider app is missing.' })] });
    expect(html).toContain('signing in is not possible until this is fixed');
    expect(html).not.toContain(htmlEscape(NOT_SIGNED_IN_TEXT));
  });
  it('configuration problems are sentences with the raw code beside them; an unknown code stays a code', () => {
    const html = page({}, { problems: ['linked_token_key_missing', 'limit_send_per_day_invalid', 'something_new'] });
    expect(html).toContain(`<li>${htmlEscape(TOKEN_KEY_MISSING_TEXT)} <span class="muted mono">linked_token_key_missing</span></li>`);
    expect(html).toContain('LIMIT_SEND_PER_DAY');
    expect(html).toContain('<li><code>something_new</code></li>');
    expect(configProblemSentence('something_new')).toBeNull();
  });
  it('Add account, and per panel account: how it signs in, the switches in plain words, the sign-in state and its links', () => {
    const html = page();
    expect(html).toContain('<a class="button" href="/owner/account?new=1">Add an account</a>');
    const work = /<article class="card" data-account="work">([\s\S]*?)<\/article>/.exec(html)?.[1] ?? '';
    expect(work).toContain('data-manage="work"');
    expect(work).toContain('Claude may read, write, send.');
    expect(work).toContain(`Signed in as <strong>${XSS_ESCAPED}</strong> (personal account)`);
    expect(work).toContain(htmlEscape(SIGN_IN_AGAIN_TEXT));
    expect(work).toContain(htmlEscape(CARRIES_WRITE_TEXT));
    expect(work).toContain('href="&#x2F;owner&#x2F;link&#x2F;start?account=work&amp;mode=full"');
    expect(work).toContain('href="&#x2F;owner&#x2F;link&#x2F;start?account=work&amp;mode=readonly"');
    expect(work).toContain('Sign in again read-only');
    // One click switches it off, through the confirm page, keeping the other switches as they are.
    expect(work).toMatch(/action="\/owner\/settings\/plan">[^]*?name="edit" value="account-switches"[^]*?name="account" value="work"[^]*?name="enabled" value="0"[^]*?name="write" value="1"/);
    expect(work).toContain('href="/owner/account?id=work"');
    // iCloud: a link to its switches.
    expect(html).toContain('href="/owner/account?id=icloud"');
    // The rules now point to the Policy page.
    expect(html).toContain('id="rules-source"');
  });
  it('the sign-in states in plain words: none, missing permission, allows more, unavailable, blocked', () => {
    const none = page({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'none' } })] });
    expect(none).toContain(htmlEscape(NOT_SIGNED_IN_TEXT));
    expect(none).toContain('data-signin="full">Sign in</a>');
    expect(none).not.toContain('data-signin="readonly"');
    const missing = page({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'signed-in', address: 'w@x.example', kind: null, since: NOW, updatedAt: NOW, allowsMore: true, missing: true, carriesWrite: false, broken: false } })] });
    expect(missing).toContain(htmlEscape(MISSING_SCOPE_TEXT));
    expect(missing).toContain(htmlEscape(ALLOWS_MORE_TEXT));
    expect(missing).not.toContain('(personal account)');
    const unavailable = page({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'unavailable' } })] });
    expect(unavailable).toContain('data-signin-state="unavailable"');
    expect(unavailable).not.toContain('data-signin="full"');
    const blocked = page({ panelAccounts: [panelAccount({ id: 'work', signIn: { state: 'none' }, canSignIn: false, signInBlocked: 'Its provider app is missing.' })] });
    expect(blocked).toContain('Its provider app is missing.');
    expect(blocked).not.toContain('/owner/link/start');
  });
  it('writing switched off keeps the stored sign-in, says it still carries write permission, offers a read-only sign-in', () => {
    const html = page({ panelAccounts: [panelAccount({
      id: 'work', switches: sw({ write: false, send: false }),
      signIn: { state: 'signed-in', address: 'w@x.example', kind: 'organisation', since: NOW, updatedAt: NOW, allowsMore: true, missing: false, carriesWrite: true, broken: false },
    })] });
    expect(html).toContain('Claude may read.');
    expect(html).toContain('(work or school account)');
    expect(html).toContain(htmlEscape(CARRIES_WRITE_TEXT));
    expect(html).toContain('Sign in again read-only');
    // The account is not signed out: nothing on the page removes its sign-in.
    expect(html).not.toContain('linked-unlink');
    expect(html).not.toContain('remove-cleanup');
  });
  it('right after a sign-in: which account, the address and the kind, and an over-wide sign-in warning', () => {
    const html = page({ signedIn: { account: 'work', kind: 'organisation', extra: true } });
    expect(html).toMatch(/<p class="notice" id="signed-in" data-account="work">Work: signed in as [^<]*\. It is a work or school account\. /);
    expect(html).toContain(htmlEscape(ALLOWS_MORE_TEXT));
  });
  it('a panel account the configuration does not list still gets a card; leftovers of a removed account offer the clean-up', () => {
    const html = page({ panelAccounts: [panelAccount({ id: 'off-acct', label: 'Off', switches: sw({ enabled: false }) })], leftovers: [{ account: 'gone', provider: 'google', address: 'g@x.example' }] });
    expect(html).toContain('data-account="off-acct"');
    expect(html).toContain('Switched off: Claude cannot use this account.');
    expect(html).toContain('name="enabled" value="1"');
    expect(html).toMatch(/<li data-leftover="gone">[^]*?<form class="inline" method="post" action="\/owner\/account\/remove-cleanup">[^]*?name="account" value="gone"/);
  });
  it('right after a sign-in as another address than the hint: says so prominently (case-insensitive; only with a hint) (A-7)', () => {
    const signedIn = (address: string, loginHint: string | null): string => page({
      signedIn: { account: 'work', kind: null, extra: false },
      panelAccounts: [panelAccount({ id: 'work', label: 'Work', loginHint,
        signIn: { state: 'signed-in', address, kind: null, since: NOW, updatedAt: NOW, allowsMore: false, missing: false, carriesWrite: false, broken: false } })],
    });
    const other = signedIn('someone@else.example', 'me@work.example');
    expect(other).toContain('<p class="warn" id="signed-in-other" data-account="work"><strong>You signed in as someone@else.example, but this account was set up for me@work.example. If that is not the address you meant: open this account, choose “Remove this account”, run the clean-up it then offers (“Delete the stored sign-in and data”), and add the account again.</strong></p>');
    expect(signedIn('Me@Work.Example', 'me@work.example')).not.toContain('id="signed-in-other"');
    expect(signedIn('someone@else.example', null)).not.toContain('id="signed-in-other"');
    expect(signedIn(XSS, 'me@work.example')).toContain(XSS_ESCAPED);
    expect(signedIn(XSS, 'me@work.example')).not.toContain('<script>alert');
    expect(hintMismatchText(panelAccount({ loginHint: 'a@b.example', signIn: { state: 'none' } }))).toBeNull();
  });
  it('how an account signs in: the app’s label once when it is the provider’s name, else provider · label (A-10)', () => {
    expect(signsInThrough({ provider: 'google', appLabel: 'Google' })).toBe('Google');
    expect(signsInThrough({ provider: 'google', appLabel: 'google ' })).toBe('google ');
    expect(signsInThrough({ provider: 'microsoft', appLabel: 'Work tenant' })).toBe('Microsoft · Work tenant');
    expect(signsInThrough({ provider: 'google', appLabel: null })).toContain('its app is missing');
    const html = page({ panelAccounts: [panelAccount({ id: 'work', label: 'Work', provider: 'google', appLabel: 'Google' })] });
    expect(html).toContain('<p class="sub">Signs in through: Google</p>');
    expect(html).not.toContain('Google · Google');
  });
  it('settings that cannot be read for sure: no leftovers and no clean-up offered, and the page says why (A-2)', () => {
    const html = page({ leftovers: null, leftoversUnknown: true });
    expect(html).toContain(`<p class="warn" id="leftovers-unknown">${htmlEscape(LEFTOVERS_UNKNOWN_TEXT)}</p>`);
    expect(html).not.toContain('remove-cleanup');
    expect(page({ leftovers: [] })).not.toContain('id="leftovers-unknown"');
  });
  it('no app yet: points to Provider apps; settings unreadable: says so; panel off: nothing to manage', () => {
    expect(page({ hasApps: false })).toContain('id="add-account-hint"');
    expect(page({ hasApps: false })).not.toContain('href="/owner/account?new=1"');
    const failed = page({ panelAccounts: null, leftovers: null, hasApps: null });
    expect(failed).toContain('id="panel-accounts-unavailable"');
    expect(failed).toContain('Rules for every account');
    const off = page({ panelOff: true });
    expect(off).toContain(htmlEscape(PANEL_OFF_TEXT));
    expect(off).not.toContain('data-manage=');
    expect(off).not.toContain('/owner/settings/plan');
  });
});

describe('the account editor', () => {
  const page = (over: Partial<AccountEditView> = {}): string => accountEditPage(editView({ csrf: 'c', actionToken: 'a', notice: null, ...over }), newNonce());

  it('add: every switch on by default, a note that sends to others become drafts, the apps to choose from', () => {
    const html = page({ mode: 'add', account: null });
    const form = /<form[^>]*id="add-account-form"[\s\S]*?<\/form>/.exec(html)?.[0] ?? '';
    expect(form).toContain('action="/owner/settings/plan"');
    expect(form).toContain('name="edit" value="account-add"');
    for (const k of ['enabled', 'read', 'write', 'send']) expect(form, k).toContain(`name="${k}" value="1" checked>`);
    for (const k of ['readOnly', 'draftOnly']) expect(form, k).toMatch(new RegExp(`name="${k}" value="1">`));
    expect(form).toContain(htmlEscape(NEW_ACCOUNT_DRAFTS_TEXT));
    expect(form).toContain('(no client secret stored yet)');
    expect(form).toContain('<option value="ms">Work (Microsoft)</option>');
    expect(page({ mode: 'add', account: null, apps: [] })).toContain('id="no-apps"');
    expect(page({ mode: 'add', account: null, apps: null })).toContain('id="apps-unavailable"');
  });
  it('edit: rename, switches, hint, own allowlist, own limits and remove, each through the confirm page', () => {
    const html = page({ account: panelAccount({ id: 'work', allowlist: null }) });
    for (const edit of ['account-rename', 'account-switches', 'account-hint', 'allow-own', 'caps-set', 'account-remove']) {
      expect(html, edit).toContain(`name="edit" value="${edit}"`);
    }
    expect(html).toContain('This account uses the global send allowlist');
    expect(html).toContain('name="on" value="1"');
    expect(html).toContain('Turn writing and sending off');
    expect(html).toContain('name="cap-send" value="5"');
    expect(html).toContain('name="cap-drafts" value=""');
    expect(html).toContain('withdraws the sign-in at Google');
  });
  it('edit: the app’s label is shown once when it is the provider’s name (A-10)', () => {
    const html = page({ account: panelAccount({ id: 'work', provider: 'google', appLabel: 'Google' }) });
    expect(html).toContain('<code>work</code> · Google</p>');
    expect(html).not.toContain('Google · Google');
  });
  it('edit with its own list: each address with Remove, an add form, and the way back to the global list', () => {
    const html = page({ account: panelAccount({ id: 'work', allowlist: ['a@x.example', 'b@x.example'], provider: 'microsoft' }) });
    expect(html.match(/name="edit" value="allow-remove"/g)).toHaveLength(2);
    expect(html).toContain('name="scope" value="work"');
    expect(html).toContain('name="edit" value="allow-add"');
    expect(html).toContain('name="on" value="0"');
    expect(html).toContain(htmlEscape(MICROSOFT_WITHDRAW_TEXT));
    const empty = page({ account: panelAccount({ id: 'work', allowlist: [] }) });
    expect(empty).toContain('Empty: every email of this account is saved as a draft.');
  });
  it('iCloud: what the deployment allows, a capped switch says so, unmanaged says the deployment applies', () => {
    const html = page({ mode: 'icloud', account: null });
    expect(html).toContain('id="icloud-ceiling"');
    expect(html).toContain('The deployment does not allow this, so it stays off.');
    expect(html).toContain('id="icloud-unmanaged"');
    expect(html).toContain('name="edit" value="icloud-switches"');
    expect(page({ mode: 'icloud', account: null, icloud: null })).toContain('id="account-unavailable"');
  });
  it('an account that cannot be read says so and offers the way back', () => {
    const html = page({ account: null });
    expect(html).toContain('id="account-unavailable"');
    expect(html).not.toContain('/owner/settings/plan');
  });
});

describe('the clean-up after removing an account', () => {
  const page = (over: Partial<RemoveCleanupView> = {}): string => removeCleanupPage(cleanupView({ csrf: 'c', actionToken: 'a', ...over }), newNonce());
  it('before: one button that posts the account and its app; Microsoft says how to withdraw the app', () => {
    const html = page({ account: 'work', app: 'ms' });
    expect(html).toMatch(/<form method="post" action="\/owner\/account\/remove-cleanup" id="cleanup-form">[^]*?name="account" value="work"[^]*?name="app" value="ms"/);
    expect(html).toContain(htmlEscape(MICROSOFT_WITHDRAW_TEXT));
    expect(page({ app: null })).not.toContain('name="app"');
  });
  it('after: what was deleted in plain words, and whether Google withdrew the sign-in', () => {
    const counts = { links: 1, circuits: 0, index: 0, quotas: 3, cache: 2, idempotency: 1, secrets: 0 };
    const g = page({ account: 'work', provider: 'google', result: { counts, revoked: true } });
    expect(g).toContain('1 stored sign-in, 3 daily counters, 2 cached items, 1 remembered request');
    expect(g).toContain('id="revoked"');
    expect(page({ provider: 'google', result: { counts, revoked: false } })).toContain('id="revoke-failed"');
    expect(page({ provider: 'google', result: { counts: { links: 0 }, revoked: null } })).toContain('nothing (there was nothing stored)');
    expect(page({ result: { counts, revoked: null } })).toContain('id="microsoft-withdraw"');
  });
  it('after: a Google sign-in another account here shares is not withdrawn, and the page says why (A-8)', () => {
    const html = page({ account: 'work', provider: 'google', result: { counts: { links: 1 }, revoked: 'shared' } });
    expect(html).toContain(`<p class="notice" id="revoke-shared">${htmlEscape(REVOKE_SHARED_TEXT)}</p>`);
    expect(REVOKE_SHARED_TEXT).toBe('Not withdrawn at Google, because another account here uses the same Google sign-in.');
    expect(html).not.toContain('id="revoke-failed"');
    expect(html).not.toContain('id="revoked"');
    expect(html).toContain('1 stored sign-in');
  });
});

describe('Policy page', () => {
  const page = (over: Partial<PolicyView> = {}): string => policyPage(policyView({ csrf: 'c', actionToken: 'a', notice: null, ...over }), newNonce());
  it('unmanaged: says the deployment applies now; the allowlist with Remove each, add, limits, shared calendars', () => {
    const html = page();
    expect(html).toContain(htmlEscape(POLICY_UNMANAGED_TEXT));
    expect(html.match(/name="edit" value="allow-remove"/g)).toHaveLength(2);
    expect(html).toContain('name="scope" value="global"');
    expect(html).toContain('id="allowlist-add"');
    expect(html).toContain('name="cap-send" value="10"');
    expect(html).toContain('name="cap-deletes" value=""');
    expect(html).toContain('id="deployment-caps"');
    expect(html).toContain('Deletes per day: 10');
    expect(html).toContain('name="edit" value="calendar-remove"');
    expect(html).toContain('id="calendar-add"');
    expect(html).toContain('id="account-lists"');
    expect(html).toContain('href="/owner/account?id=');
    expect(page({ managed: true })).not.toContain('id="policy-unmanaged"');
  });
  it('empty lists read in plain words; failed parts say unavailable and the rest renders', () => {
    const empty = page({ allowlist: [], sharedCalendars: [], accounts: [], problems: [] });
    expect(empty).toContain(htmlEscape(ALLOWLIST_EMPTY_TEXT));
    expect(empty).toContain('None: Claude may change only your own calendars.');
    expect(empty).toContain('No account has its own list or limits.');
    const failed = page({ allowlist: null, caps: null, sharedCalendars: null, accounts: null });
    for (const id of ['allowlist-unavailable', 'caps-unavailable', 'calendars-unavailable', 'account-lists-unavailable']) expect(failed, id).toContain(`id="${id}"`);
    expect(failed).toContain('<h2>Daily limits</h2>');
  });
  it('a deployment ceiling over a list is said in plain words, with the listed entries it keeps out; no ceiling, no words', () => {
    const none = page({ managed: true, allowlist: ['boss@corp.example'], sharedCalendars: ['k1.L2NhbC9hLw'] });
    expect(none).not.toContain('id="allowlist-ceiling"');
    expect(none).not.toContain('id="calendars-ceiling"');
    expect(page({ managed: true, ceilings: { recipients: null, calendars: null } })).not.toContain('-ceiling"');
    // Present: the rule; the entries outside the ceiling are named as not in effect.
    const both = page({ managed: true, allowlist: ['boss@corp.example', 'friend@example.org'], sharedCalendars: ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw'],
      ceilings: { recipients: ['boss@corp.example'], calendars: ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw'] } });
    const recips = /<p class="warn" id="allowlist-ceiling">([\s\S]*?)<\/p>/.exec(both)?.[1] ?? '';
    expect(recips).toContain(htmlEscape(RECIPIENTS_CEILING_TEXT));
    expect(recips).toContain(`${htmlEscape(CEILING_OUTSIDE_TEXT)} <code>friend@example.org</code>`);
    expect(recips).not.toContain('boss@corp.example');
    expect(both).toContain(`<p class="muted" id="calendars-ceiling">${htmlEscape(CALENDARS_CEILING_TEXT)}</p>`);
    // Present and empty: nobody, whatever the list holds.
    const empty = page({ managed: true, ceilings: { recipients: [], calendars: [] } });
    expect(empty).toContain(`<p class="warn" id="allowlist-ceiling">${htmlEscape(RECIPIENTS_CEILING_EMPTY_TEXT)}</p>`);
    expect(empty).toContain(`<p class="warn" id="calendars-ceiling">${htmlEscape(CALENDARS_CEILING_EMPTY_TEXT)}</p>`);
    // Escaped like every value.
    expect(page({ allowlist: [XSS], ceilings: { recipients: ['a@b.example'], calendars: null } })).toContain(`<code>${XSS_ESCAPED}</code>`);
  });
});

describe('Changes page', () => {
  const page = (over: Partial<ChangesView> = {}): string => changesPage(changesView({ csrf: 'c', actionToken: 'a', notice: null, ...over }), newNonce());
  it('who-what-when, Undo where allowed (never for the oldest kept), details, and older changes', () => {
    const html = page();
    expect(html.match(/name="edit" value="undo"/g)).toHaveLength(2);
    expect(html).toMatch(/name="rev" value="12"><button type="submit">Undo<\/button>/);
    expect(html).toMatch(/name="rev" value="11"><button type="submit">Go back to before this change<\/button>/);
    expect(html).not.toContain('name="rev" value="10"');
    expect(html).toContain('(undid change 9)');
    expect(html).toContain('href="&#x2F;owner&#x2F;changes?rev=11"');
    expect(html).toContain('href="&#x2F;owner&#x2F;changes?before=10">Older changes</a>');
    expect(html).not.toContain('Newest changes');
    expect(page({ page: { before: 10, size: 25, older: null } })).toContain('<a href="/owner/changes">Newest changes</a>');
  });
  it('a readable diff of the selected change; a diff that cannot be worked out says so', () => {
    const html = page();
    expect(html).toContain('<h2 id="change-details">Change #12</h2>');
    expect(html).toContain('<table class="stack" id="diff">');
    expect(html).toContain('<span class="muted">(none)</span>');
    expect(html).toContain('a@b.example');
    expect(page({ selected: { rev: 3, at: NOW, summary: 's', lines: null } })).toContain(htmlEscape(DIFF_UNAVAILABLE_TEXT));
  });
  it('empty and failed', () => {
    expect(page({ rows: [], selected: null })).toContain(htmlEscape(CHANGES_EMPTY_TEXT));
    const failed = page({ rows: null, selected: null });
    expect(failed).toContain(htmlEscape(CHANGES_UNAVAILABLE_TEXT));
    expect(failed).not.toContain('class="pager"');
  });
});

describe('the confirm page of a change', () => {
  const page = (over: Partial<PlanView> = {}): string => planPage(planView({ csrf: 'c', actionToken: 'a', notice: null, ...over }), newNonce());
  const confirmForm = (html: string): string => /<form method="post" action="\/owner\/settings\/apply" id="confirm-change"[\s\S]*?<\/form>/.exec(html)?.[0] ?? '';

  it('a change that restricts: says no passkey is needed, posts the same edit with the hash, saves without a ceremony', () => {
    const html = page({ direction: 'narrow', stepUp: null, message: null });
    expect(html).toContain(htmlEscape(NARROW_TEXT));
    const f = confirmForm(html);
    expect(f).not.toContain('data-stepup');
    expect(f).not.toContain('name="stepup"');
    expect(f).toContain(`name="hash" value="${'f'.repeat(64)}"`);
    expect(f).toContain('name="edit" value="allow-add"');
    expect(f).toContain('name="base" value="3"');
    expect(f).toContain('<button type="submit">Save this change</button>');
    expect(html).toContain('<a href="&#x2F;owner&#x2F;policy">Cancel: change nothing</a>');
    expect(html).toContain('Nothing has been saved yet.');
  });
  it('a change that lets Claude do more: says so, carries the passkey options as data, and an empty stepup field', () => {
    const html = page();
    expect(html).toContain(htmlEscape(WIDEN_TEXT));
    const f = confirmForm(html);
    const attr = /data-stepup="([^"]*)"/.exec(f)?.[1] ?? '';
    expect(JSON.parse(unescapeHtml(attr))).toEqual(planView().stepUp);
    expect(f).toContain('<input type="hidden" name="stepup" value="">');
    expect(f).toContain('Confirm with passkey and save');
    expect(html).toContain('id="stepup-status"');
    expect(html).toContain(`<p class="warn" id="plan-message">${XSS_ESCAPED}</p>`);
  });
  it('a change that stores a client secret asks for it again in an empty password field; the page never holds it', () => {
    const html = page({ secretAgain: true, fields: { edit: 'app-put', app: 'google', provider: 'google', label: 'G', clientId: 'id', authority: 'google', tenant: '', secretSet: '1', base: '0' } });
    expect(html).toContain(htmlEscape(SECRET_AGAIN_TEXT));
    // S4: a provider app's secret keeps its own name; only a web tool's is asked as "Key".
    expect(confirmForm(html)).toContain('<label>Client secret <input');
    expect(confirmForm(html)).not.toContain('<label>Key <input');
    expect(confirmForm(html)).toMatch(/<input type="password" name="secret" value=""[^>]*required/);
    expect(confirmForm(html)).toContain('name="secretSet" value="1"');
  });
  it('narrow only because a deployment ceiling keeps out what it adds: says that (not "only restricts") and names the entries', () => {
    const html = page({ direction: 'narrow', stepUp: null, message: null, ceilingKept: ['friend@example.org', XSS] });
    expect(html).not.toContain(htmlEscape(NARROW_TEXT));
    expect(html).toContain(`<p class="warn" id="plan-direction" data-direction="narrow" data-reason="ceiling">${htmlEscape(CEILING_NARROW_TEXT)} <code>friend@example.org</code> <code>${XSS_ESCAPED}</code></p>`);
    expect(confirmForm(html)).not.toContain('data-stepup');
    // Nothing kept out: the plain restricting text.
    expect(page({ direction: 'narrow', stepUp: null, ceilingKept: [] })).toContain(htmlEscape(NARROW_TEXT));
    // A widening change that also adds something a ceiling keeps out: still the passkey text, plus a note naming it.
    const widen = page({ ceilingKept: ['friend@example.org'] });
    expect(widen).toContain(htmlEscape(WIDEN_TEXT));
    expect(widen).toContain(`<p class="muted" id="plan-ceiling">${htmlEscape(CEILING_KEPT_TEXT)} <code>friend@example.org</code></p>`);
    expect(page()).not.toContain('id="plan-ceiling"');
  });
  it('changes the lines do not show are said plainly above the confirm button; none, nothing said (A-6)', () => {
    const html = page({ unlisted: 3 });
    const at = html.indexOf('id="plan-unlisted"');
    expect(at).toBeGreaterThan(html.indexOf('id="plan-lines"'));
    expect(at).toBeLessThan(html.indexOf('id="confirm-change"'));
    expect(html).toContain(`<p class="warn" id="plan-unlisted" data-unlisted="3">${htmlEscape(unlistedText(3))}</p>`);
    expect(unlistedText(3)).toBe('This also changes 3 other settings that are not listed here. Saving saves them too. If you did not expect that, cancel.');
    expect(unlistedText(1)).toBe('This also changes 1 other setting that is not listed here. Saving saves it too. If you did not expect that, cancel.');
    for (const n of [undefined, 0, -1, Number.NaN]) expect(page({ unlisted: n }), String(n)).not.toContain('id="plan-unlisted"');
  });
  it('removing an account: the confirm page says a clean-up step follows and what it deletes (A-10)', () => {
    const g = page({ direction: 'narrow', stepUp: null, removal: { provider: 'google' } });
    expect(g).toContain(`<p id="plan-removal">${htmlEscape(removalFollowsText('google'))}</p>`);
    expect(removalFollowsText('google')).toBe('After you save, one more step follows: Pyramid deletes this account’s stored sign-in, its daily counters and the data it cached for it, and withdraws the sign-in at Google.');
    expect(removalFollowsText('microsoft')).not.toContain('Google');
    expect(page()).not.toContain('id="plan-removal"');
    expect(page({ removal: null })).not.toContain('id="plan-removal"');
  });
  it('the lines: what, before and after; no line says there is no visible difference', () => {
    expect(page()).toContain('<table class="stack" id="plan-lines">');
    expect(page({ lines: [] })).toContain('No visible difference.');
  });
  it('a refused change lists the reasons and goes back', () => {
    const html = planRefusedPage({ ...frame({ csrf: 'c', actionToken: 'a', notice: null }), section: 'apps', reasons: ['First reason', XSS], back: '/owner/apps' }, newNonce());
    expect(html).toContain('<h1>This change cannot be made</h1>');
    expect(html).toContain('<li>First reason</li>');
    expect(html).toContain('<a href="&#x2F;owner&#x2F;apps">Back</a>');
    expect(html).not.toContain('/owner/settings/apply');
  });
});

describe('the Account column of a web tool row (S4)', () => {
  const rows: OverviewView['recent'] = [
    { at: NOW - 1000, cid: 'c-web', tool: 'web/place_info', outcome: 'ok', targets: ['api.example.com'], decision: 'http_200' },
    { at: NOW - 2000, cid: 'c-mail', tool: 'mail_search', outcome: 'ok', targets: [], decision: null, account: 'work' },
  ];
  const accounts = (html: string): string[] => [...html.matchAll(/<td data-label="Account">([\s\S]*?)<\/td>/g)].map((m) => m[1] ?? '');

  it('is a dash on Activity and on Overview, and a mail row still shows its account', () => {
    expect(accounts(activityPage(activityView({ rows, backups: [] }), newNonce()))).toEqual(['—', 'work']);
    expect(accounts(overviewPage(overviewView({ recent: rows }), newNonce()))).toEqual(['—', 'work']);
  });
});

describe('the inline script: step-up and copy (S2)', () => {
  it('runs the passkey ceremony for a widening change and submits the answer as a normal form field, never as markup', () => {
    const js = WEBAUTHN_HELPERS_JS;
    expect(js).toContain("byId('confirm-change')");
    expect(js).toContain("readJsonAttr(form, 'data-stepup')");
    expect(js).toContain('field.value = JSON.stringify({ challenge: options.challenge, assertion: assertionJSON(cred) })');
    expect(js).toContain('form.submit()');
    expect(js).toContain('navigator.clipboard.writeText');
    expect(js).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  });
});
