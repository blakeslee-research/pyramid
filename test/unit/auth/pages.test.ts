// Server-rendered pages (DESIGN §5.1, SEC-10): escaping of every interpolation, nonce-only scripts and styles,
// the strict CSP from htmlResponse, and the inline WebAuthn script's hygiene.
import { describe, expect, it } from 'vitest';
import { NOT_ARMED_MESSAGE } from '../../../src/auth/authorize';
import { WEBAUTHN_HELPERS_JS } from '../../../src/auth/browser-js';
import {
  CLIENT_LOOKUP_FAILED_TEXT, CLIENT_MISSING_TEXT, GRANTS_LAG_TEXT, HEALTH_NO_DATA_TEXT, HEALTH_UNAVAILABLE_TEXT, LINKING_PAUSED_NOTE, NOTICES,
  REDIRECT_MISMATCH_TEXT, REMOVED_MAIL_NOTE, REMOVED_MAIL_TRASH_CONFIRM, REMOVED_MAIL_UNAVAILABLE_TEXT, STORAGE_UNAVAILABLE_TEXT,
  clientCreatedPage, consentPage, errorPage, loginPage, ownerPage, setupPage, type ConsentView, type OwnerView,
} from '../../../src/auth/pages';
import { cspFor, htmlEscape, htmlResponse, newNonce } from '../../../src/core/http';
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

function ownerView(over: Partial<OwnerView> = {}): OwnerView {
  const now = Date.UTC(2026, 10, 11, 12);
  return {
    now, csrf: XSS, actionToken: XSS, sessionExpiresAt: now + 600_000, hostname: XSS,
    control: { killSwitch: true, circuit: { open: true, consecutiveFailures: 3, openedAt: now }, oauthClientId: XSS, hasCredentials: true, connectArmedUntil: now + 60_000 },
    notice: 'kill-on', mode: 'own', cimdClientIds: [XSS], redirectUris: [XSS],
    grants: [{ id: XSS, clientId: XSS, scope: [XSS], createdAt: now, expiresAt: null }], grantsTruncated: true,
    passkeys: [{ id: XSS, name: XSS, createdAt: now, lastUsedAt: null }, { id: 'p2', name: 'Phone', createdAt: now, lastUsedAt: now }],
    families: [{ family: 'mail.read', flag: true, effective: false }], allowlist: [XSS], writableSharedCalendars: [XSS],
    ip: { enforce: false, cidrs: [XSS] }, limits: { [XSS]: 3 }, timeZone: XSS, problems: [XSS],
    audit: [{ at: now, cid: XSS, tool: XSS, outcome: 'ok', targets: [XSS, XSS], decision: XSS }],
    backups: [{ id: 7, at: now, cid: XSS, kind: 'event', target: XSS, op: 'delete', bytes: 12 }],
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
  it('ownerPage escapes every stored and configured value', () => {
    const nonce = newNonce();
    const html = ownerPage(ownerView(), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    expect(html).toContain(htmlEscape(NOTICES['kill-on'] ?? ''));
    expect(html).toContain('Only the first 100 grants are listed.');
    expect(html).toContain('href="/owner/backup/7"');
  });
  it('ownerPage shows an unset daily cap as "no daily cap", and a set one (including 0) as its number', () => {
    const html = ownerPage(ownerView({ limits: { sendPerDay: null, deletesPerDay: 10, mailTrashPerDay: 0, imapMaxConnections: 2 } }), newNonce());
    expect(html).toContain('<dt>sendPerDay</dt><dd>no daily cap</dd>');
    expect(html).toContain('<dt>deletesPerDay</dt><dd>10</dd>');
    expect(html).toContain('<dt>mailTrashPerDay</dt><dd>0</dd>');
    expect(html).toContain('<dt>imapMaxConnections</dt><dd>2</dd>');
    expect(html).not.toContain('<dd>null</dd>');
  });
  it('ownerPage renders unknown notices as nothing and offers deletion only with two passkeys', () => {
    const html = ownerPage(ownerView({ notice: '<b>forged</b>', passkeys: [{ id: 'p1', name: 'One', createdAt: 0, lastUsedAt: null }] }), newNonce());
    expect(html).not.toContain('forged');
    expect(html).not.toContain('value="passkey-delete"');
    expect(html).toContain('Only one passkey is enrolled');
  });
  it('ownerPage puts the CSRF token and the page’s single-use action token into every form', () => {
    const html = ownerPage(ownerView({ csrf: 'csrf-token', actionToken: 'action-token' }), newNonce());
    const forms = [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)].map((m) => m[1] ?? '');
    expect(forms.length).toBeGreaterThan(5);
    for (const f of forms) {
      expect(f).toContain('<input type="hidden" name="csrf" value="csrf-token">');
      expect(f).toContain('<input type="hidden" name="at" value="action-token">');
    }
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

describe('owner page: registered vs configured redirect URIs (own mode)', () => {
  const CFG = ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback'];
  const EXTRA = 'https://claude.ai/api/mcp/auth_callback2';
  const dd = (html: string, label: string): string | undefined =>
    new RegExp(`<dt>${label}</dt><dd>([\\s\\S]*?)</dd>`).exec(html)?.[1];
  const page = (over: Partial<OwnerView>): string => ownerPage(ownerView({ notice: null, redirectUris: CFG, ...over }), newNonce());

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
});

describe('owner page: storage figures and the grant-list note', () => {
  const stats = { auditRows: 1, auditMaxRows: 100_000, backups: 2, backupBytes: 1_234_567, backupMaxBytes: 1_000_000_000,
    schemaVersion: 3, minReader: 3, codeVersion: 3 };
  const schemaUnavailable = `<p id="schema-version">${htmlEscape('Storage schema: unavailable')}</p>`;

  it('shows the storage schema version after the backup storage line (GATEWAY-DESIGN §13.7)', () => {
    const html = ownerPage(ownerView({ storage: stats }), newNonce());
    expect(html).toContain(`<p id="schema-version">${htmlEscape('Storage schema v3 (oldest compatible code: v3; this code: v3)')}</p>`);
    expect(html.indexOf('id="schema-version"')).toBeGreaterThan(html.indexOf('id="backups-storage"'));
    const newer = ownerPage(ownerView({ storage: { ...stats, schemaVersion: 4, minReader: 3 } }), newNonce());
    expect(newer).toContain(`<p id="schema-version">${htmlEscape('Storage schema v4 (oldest compatible code: v3; this code: v3)')}</p>`);
  });

  it('shows the D3 schema line: schema v4, oldest compatible code v3, this code v4 (GATEWAY-DESIGN §13.7)', () => {
    const html = ownerPage(ownerView({ storage: { ...stats, schemaVersion: 4, minReader: 3, codeVersion: 4 } }), newNonce());
    expect(html).toContain(`<p id="schema-version">${htmlEscape('Storage schema v4 (oldest compatible code: v3; this code: v4)')}</p>`);
  });

  it('says the schema is unavailable when the object omits the schema fields (Worker newer than the object)', () => {
    const { schemaVersion: _s, minReader: _m, codeVersion: _c, ...older } = stats;
    const html = ownerPage(ownerView({ storage: older }), newNonce());
    expect(html).toContain(schemaUnavailable);
    expect(html).toContain('<p id="backups-storage">Stored: 2 backups');
    expect(ownerPage(ownerView({ storage: { ...stats, minReader: undefined } }), newNonce())).toContain(schemaUnavailable);
  });

  it('says the schema is unavailable when the storage figures could not be read, and omits it when not shown', () => {
    expect(ownerPage(ownerView({ storage: null }), newNonce())).toContain(schemaUnavailable);
    expect(ownerPage(ownerView({ storage: undefined }), newNonce())).not.toContain('id="schema-version"');
  });

  it('shows the audit and backup storage next to their views', () => {
    const html = ownerPage(ownerView({ storage: stats }), newNonce());
    const audit = '<p id="audit-storage">Stored: 1 audit row. At most 100,000 are kept, each for 30 days; beyond that the oldest are dropped.</p>';
    expect(html).toContain(audit);
    expect(html).toContain('<p id="backups-storage">Stored: 2 backups, 1,234,567 bytes of at most 1,000,000,000. Each is kept 30 days; '
      + 'while the total would exceed the bound, calendar and contact changes that need a backup are refused until older backups expire.</p>');
    expect(html.indexOf('id="audit-storage"')).toBeGreaterThan(html.indexOf('<h2>Audit'));
    expect(html.indexOf('id="audit-storage"')).toBeLessThan(html.indexOf('<h2>Backups'));
    expect(html.indexOf('id="backups-storage"')).toBeGreaterThan(html.indexOf('<h2>Backups'));
  });

  it('highlights a store at 90 % of its bound, and says when the figures are unavailable', () => {
    const full = ownerPage(ownerView({ storage: { ...stats, auditRows: 90_000, backupBytes: 900_000_000 } }), newNonce());
    expect(full).toContain('<p id="audit-storage" class="warn">');
    expect(full).toContain('<p id="backups-storage" class="warn">');
    const none = ownerPage(ownerView({ storage: null }), newNonce());
    expect(none).toContain(`<p id="audit-storage">${htmlEscape(STORAGE_UNAVAILABLE_TEXT)}</p>`);
    expect(none).toContain(`<p id="backups-storage">${htmlEscape(STORAGE_UNAVAILABLE_TEXT)}</p>`);
  });

  it('notes that the grant list is eventually consistent, after the list (the "No grants." line stays first)', () => {
    const html = ownerPage(ownerView({ grants: [] }), newNonce());
    expect(html).toContain(`<p id="grants-lag">${htmlEscape(GRANTS_LAG_TEXT)}</p>`);
    expect(html).toMatch(/<h2>Grants<\/h2>\s*<p>No grants\.<\/p>/);
    expect(html.indexOf('id="grants-lag"')).toBeGreaterThan(html.indexOf('value="grants-revoke-all"'));
    expect(html.indexOf('id="grants-lag"')).toBeLessThan(html.indexOf('<h2>Passkeys</h2>'));
  });
});

describe('document referrer policy', () => {
  // Real-browser regression (test/browser/owner-flows.mjs): under `no-referrer` Chromium sends `Origin: null` on the
  // owner page's form POSTs, so every /owner/action (sign out, kill switch, client, arming) was refused with 403.
  it('the owner page (same-origin POST forms) uses same-origin so the browser sends its real Origin', () => {
    const html = ownerPage(ownerView(), newNonce());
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

describe('owner page: the interim linking area and the health line (P4b)', () => {
  const now = Date.UTC(2026, 10, 11, 12);
  const page = (over: Partial<OwnerView>): string => ownerPage(ownerView({ notice: null, ...over }), newNonce());
  const work = (over: Partial<NonNullable<OwnerView['linked']>[number]> = {}): NonNullable<OwnerView['linked']>[number] => ({
    provider: 'm365', name: 'Microsoft 365', address: 'owner@work.example', linkable: true, enabled: true, link: null, linkStateUnavailable: false, ...over,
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

  it('the health line: absent when not given, unavailable, no data yet, last success, last error (escaped)', () => {
    expect(page({})).not.toContain('sign-in health');
    expect(page({ health: null })).toContain(`<dt>Account health</dt><dd>${htmlEscape(HEALTH_UNAVAILABLE_TEXT)}</dd>`);
    const none = { account: 'icloud', lastOkAt: null, lastErrorCode: null, lastErrorAt: null };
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
    expectEscaped(hostile);
    expect(hostile).toContain(`<dt>${XSS_ESCAPED} sign-in health</dt><dd data-health="${XSS_ESCAPED}">`);
    expect(hostile).toContain(`last error <code>${XSS_ESCAPED}</code> at 2026-11-11 12:00:00 UTC`);
  });
});

describe('owner page: the removed-mail switch (owner decision 44)', () => {
  const page = (over: Partial<OwnerView>): string => ownerPage(ownerView({ notice: null, csrf: 'csrf-token', actionToken: 'action-token', ...over }), newNonce());
  const section = (html: string): string => /<h2>Removed mail<\/h2>[\s\S]*?<h2>OAuth client<\/h2>/.exec(html)?.[0] ?? '';
  const actions = (html: string): string[] => [...section(html).matchAll(/name="action" value="([^"]+)"/g)].map((m) => m[1] ?? '');

  it('is absent when the view has no value', () => {
    const html = page({});
    expect(html).not.toContain('Removed mail');
    expect(html).not.toContain('mail-remove');
  });

  it('Archive: says so and offers one button, to Trash, behind the fixed confirmation; then the note', () => {
    const html = page({ mailRemove: 'archive' });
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
    const html = page({ mailRemove: 'trash' });
    const s = section(html);
    expect(s).toContain('<p id="mail-remove" data-mail-remove="trash">When you ask your AI client to remove or delete an email, it goes to <strong>Trash</strong> (iCloud deletes messages in Trash after about 30 days). <form class="inline" method="post" action="/owner/action">');
    expect(actions(html)).toEqual(['mail-remove-archive']);
    expect(s).toContain('<button type="submit">Send to Archive instead</button>');
    expect(s).not.toContain('data-confirm');
    expect(s).toContain(htmlEscape(REMOVED_MAIL_NOTE));
  });

  it('unavailable (null): the fixed text, no switch, no value attribute', () => {
    const html = page({ mailRemove: null });
    const s = section(html);
    expect(s).toContain(`<p id="mail-remove">${htmlEscape(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`);
    expect(REMOVED_MAIL_UNAVAILABLE_TEXT).toBe('Where removed mail goes is unavailable right now.');
    expect(actions(html)).toEqual([]);
    expect(s).not.toContain('<form');
    expect(s).not.toContain('data-mail-remove');
  });

  it('escapes the value and the form tokens, adds no script or inline handler, and keeps the page nonce-only', () => {
    const nonce = newNonce();
    const plain = ownerPage(ownerView(), nonce);
    const html = ownerPage(ownerView({ mailRemove: XSS as unknown as 'archive' }), nonce);
    expectEscaped(html);
    expectNonceOnly(html, nonce);
    const s = /<h2>Removed mail<\/h2>[\s\S]*?<h2>OAuth client<\/h2>/.exec(html)?.[0] ?? '';
    expect(s).toContain(`data-mail-remove="${XSS_ESCAPED}"`);
    expect(s).toContain(`<input type="hidden" name="csrf" value="${XSS_ESCAPED}">`);
    expect(s).not.toContain('<script');
    expect([...html.matchAll(/<script\b/g)]).toHaveLength([...plain.matchAll(/<script\b/g)].length);
    for (const v of ['archive', 'trash', null] as const) expectNonceOnly(ownerPage(ownerView({ mailRemove: v }), nonce), nonce);
  });

  it('the two notices are fixed texts', () => {
    expect(NOTICES['mail-remove-archive']).toBe('Removed mail now goes to Archive.');
    expect(NOTICES['mail-remove-trash']).toBe('Removed mail now goes to Trash. iCloud deletes messages in Trash after about 30 days.');
    expect(page({ notice: 'mail-remove-trash' })).toContain(`<p class="notice" id="notice">${htmlEscape(NOTICES['mail-remove-trash'] ?? '')}</p>`);
  });
});
