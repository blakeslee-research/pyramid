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
import { unescapeHtml } from './helpers';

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

  it('offers Overview / Accounts / Activity / Security, in that order, from one list', () => {
    expect(OWNER_SECTIONS.map((s) => s.id)).toEqual(['overview', 'accounts', 'activity', 'security']);
    expect(OWNER_SECTIONS.map((s) => s.href)).toEqual(['/owner', '/owner/accounts', '/owner/activity', '/owner/security']);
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
      expect(html).not.toMatch(/<(link|img|iframe|object|embed)\b/i);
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

  it('keeps the work sign-ins (with Unlink), the removed-mail switch and the read-only rules', () => {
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
    expect(withBackups).toContain('<p id="audit-storage" class="warn">Stored: 90 audit rows.');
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
    expect(two).toContain('data-confirm="Delete this passkey?"');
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
    expect(LINKING_PAUSED_NOTE).toBe('Linking returns in a later update.');
    expect(html).not.toContain('/owner/link/start');
    expect(html).toContain('<td>Microsoft 365</td><td><code>owner@work.example</code></td>');
    expect(html).toContain('not linked');
    expect(html).not.toContain('<td>Gmail</td>');   // neither configured nor linked: not listed
    expect(page({ linked: [work({ address: null })] })).toContain('No work account is configured.');
    expect(page({ linked: [work({ linkStateUnavailable: true })] })).toContain('status unavailable');
  });

  it('a link shows its address and time and an Unlink form; an unconfigured account that still holds a link is listed', () => {
    const html = page({ linked: [work({ address: null, link: { address: XSS, linkedAt: now, updatedAt: now } })] });
    expect(html).toContain('<td>not configured</td>');
    expect(html).toContain(`linked as <code>${XSS_ESCAPED}</code> since 2026-11-11 12:00:00 UTC`);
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
        + 'deletes anything permanently. If Archive is chosen and your iCloud account has no Archive folder, removing is refused and nothing moves.');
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
    expect(html).toContain('<p id="audit-storage">Stored: 1 audit row. At most 100,000 are kept, each for 30 days; beyond that the oldest are dropped.</p>');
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
