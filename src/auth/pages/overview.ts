// Overview (GET /owner): is everything working, and the few switches the owner reaches for. Holds the kill switch, the
// circuit breaker and its reset, "Connect Claude now", sign-in health, configuration problems, the accounts at a glance,
// the latest few audit rows and the storage schema line. Pure function of its view model; every value is escaped.
import type { StorageStats } from '../../core/state';
import { outcomeBadge, accountCell } from './activity';
import { actionForm, configProblemItems, esc, fmtTime, mailFilterLine, onOff, ownerShell, relTime, table, accountLabel } from './layout';
import type { AccountHealthView, OverviewView } from './types';

/** The health line when nothing has been recorded for an account yet. */
export const HEALTH_NO_DATA_TEXT = 'no data yet';
/** The health line when the health could not be read. */
export const HEALTH_UNAVAILABLE_TEXT = 'Health is unavailable right now.';
/** Shown when the latest audit rows could not be read. */
export const RECENT_UNAVAILABLE_TEXT = 'Recent activity is unavailable right now.';
/** Shown when the accounts could not be counted. */
export const ACCOUNTS_UNAVAILABLE_TEXT = 'Accounts are unavailable right now.';

/** What the two error codes a sign-in health line can carry mean, in plain words (an unknown code is shown as the code alone). */
const HEALTH_ERROR_WORDS: Readonly<Record<string, string>> = Object.freeze({
  upstream_auth_failed: 'the sign-in was refused',
  app_credentials_rejected: 'the provider refused the app’s client id or secret',
});

/** The health sentence (markup, every value escaped): last successful sign-in, last error and when; "no data yet" before anything is recorded. */
export function healthText(h: AccountHealthView): string {
  if (h.lastOkAt === null && h.lastErrorAt === null) return esc(HEALTH_NO_DATA_TEXT);
  let text = `last successful sign-in ${h.lastOkAt === null ? 'none recorded' : esc(fmtTime(h.lastOkAt))}`;
  if (h.lastErrorAt !== null) {
    const current = h.lastOkAt === null || h.lastErrorAt > h.lastOkAt;
    text += ` · last error <code>${esc(h.lastErrorCode ?? 'unknown')}</code> at ${esc(fmtTime(h.lastErrorAt))}${current ? ' (since the last success)' : ''}`;
    const words = h.lastErrorCode !== null && Object.prototype.hasOwnProperty.call(HEALTH_ERROR_WORDS, h.lastErrorCode) ? HEALTH_ERROR_WORDS[h.lastErrorCode] : undefined;
    if (words !== undefined) text += ` — ${esc(words)}`;
  }
  return text;
}

/** One `<dt>/<dd>` per account with its health sentence. */
export function healthRows(health: readonly AccountHealthView[] | null): string {
  if (health === null) return `<dt>Account health</dt><dd>${esc(HEALTH_UNAVAILABLE_TEXT)}</dd>`;
  return health.map((h) => `<dt>${esc(accountLabel(h.account))} sign-in health</dt><dd data-health="${esc(h.account)}">${healthText(h)}</dd>`).join('\n');
}

/** The state object's schema line (GATEWAY-DESIGN §13.7). 'unavailable' when the figures could not be read or the object
 *  runs older code that does not report them. */
export function schemaLine(s: StorageStats | null | undefined): string {
  if (s === undefined) return '';
  const ok = (n: number | undefined): n is number => typeof n === 'number' && Number.isSafeInteger(n);
  const text = s !== null && ok(s.schemaVersion) && ok(s.minReader) && ok(s.codeVersion)
    ? `Storage schema v${s.schemaVersion} (oldest compatible code: v${s.minReader}; this code: v${s.codeVersion})`
    : 'Storage schema: unavailable';
  return `<p id="schema-version">${esc(text)}</p>`;
}

function accountsTile(v: OverviewView): string {
  const s = v.accountsSummary;
  if (s === undefined) return '';
  let value: string;
  let detail: string;
  if (s === null) {
    value = '<span class="muted">unavailable</span>';
    detail = esc(ACCOUNTS_UNAVAILABLE_TEXT);
  } else if (s.total === 0) {
    value = 'No accounts';
    detail = 'None is configured.';
  } else {
    value = `${esc(String(s.total))} account${s.total === 1 ? '' : 's'}:`;
    const parts = [esc(`${s.ok} working`)];
    if (s.attention > 0) parts.push(`<span class="on">${esc(`${s.attention} need${s.attention === 1 ? 's' : ''} attention`)}</span>`);
    if (s.off > 0) parts.push(esc(`${s.off} off`));
    detail = parts.join(' · ');
  }
  return `<div class="tile" id="tile-accounts"><div class="k">Accounts</div>\n<div class="v">${value}</div>\n<div class="muted">${detail}</div>\n<p><a href="/owner/accounts">See accounts</a></p></div>`;
}

function recentSection(v: OverviewView): string {
  if (v.recent === undefined) return '';
  const link = '<p><a href="/owner/activity">See all activity</a></p>';
  if (v.recent === null) return `<h2>Recent activity</h2>\n<p id="recent-unavailable">${esc(RECENT_UNAVAILABLE_TEXT)}</p>\n${link}`;
  if (v.recent.length === 0) return `<h2>Recent activity</h2>\n<div class="empty" id="recent-empty">Nothing has been recorded in the last 30 days.</div>\n${link}`;
  const rows = v.recent.map((a) => [
    `${esc(relTime(v.now, a.at) || fmtTime(a.at))}<br><span class="muted mono">${esc(fmtTime(a.at))}</span>`,
    `<code>${esc(a.tool)}</code>`,
    accountCell(a.account, a.tool),
    outcomeBadge(a.outcome),
  ]);
  return `<h2>Recent activity</h2>\n${table(['When', 'Tool', 'Account', 'Outcome'], rows, { id: 'recent' })}\n${link}`;
}

/** Per mail account, whether the mail filter applies, with a link to it. */
function mailFilterSection(v: OverviewView): string {
  if (v.mailFilter === undefined) return '';
  if (v.mailFilter === null) return '<h2>Mail filter</h2>\n<p id="filter-overview-unavailable">The mail filter’s state is unavailable right now. <a href="/owner/mail-filter">Mail filter</a></p>';
  if (v.mailFilter.length === 0) return '';
  const items = v.mailFilter.map((a) => `<li data-filter="${esc(a.id)}">${esc(a.label)}: ${mailFilterLine(a.id, a.state)}</li>`).join('');
  return `<h2>Mail filter</h2>\n<ul id="filter-overview">${items}</ul>`;
}

export function overviewPage(v: OverviewView, nonce: string): string {
  const c = v.control;
  const armed = c.connectArmedUntil !== null && c.connectArmedUntil > v.now;

  const kill = `<div class="tile" id="tile-kill"><div class="k">Kill switch</div>
<div class="v">${onOff(c.killSwitch, 'ON', 'off')}</div>
<div class="muted">${c.killSwitch ? '/mcp and /token answer 503.' : 'Claude can reach this bridge.'}</div>
${c.killSwitch ? actionForm(v, 'kill-off', 'Turn off', { passkey: true }) : actionForm(v, 'kill-on', 'Turn ON', { confirm: 'Turn the kill switch on? /mcp and /token will answer 503.' })}</div>`;

  const circuit = `<div class="tile" id="tile-circuit"><div class="k">iCloud circuit breaker</div>
<div class="v">${c.circuit.open ? '<span class="on">OPEN</span>' : '<span class="off">closed</span>'}</div>
<div class="muted">${c.circuit.open ? `since ${esc(fmtTime(c.circuit.openedAt))}; ` : ''}consecutive failures: ${esc(String(c.circuit.consecutiveFailures))}</div>
${actionForm(v, 'circuit-reset', 'Reset')}</div>`;

  const connect = `<div class="tile" id="tile-connect"><div class="k">Connect Claude</div>
<div class="v">${armed ? 'Armed' : 'Not armed'}</div>
<div class="muted">${armed ? `until ${esc(fmtTime(c.connectArmedUntil))}` : 'No connection is being accepted.'}</div>
${armed ? actionForm(v, 'connect-disarm', 'Disarm') : actionForm(v, 'connect-arm', 'Connect Claude now')}</div>`;

  const status = [
    v.health !== undefined ? healthRows(v.health) : '',
    `<dt>Configuration problems</dt><dd>${v.problems.length === 0 ? 'none' : configProblemItems(v.problems).join('<br>')}</dd>`,
  ].filter((x) => x !== '').join('\n');

  const body = `${v.passkeyCount < 2 ? '<p class="danger" id="one-passkey"><strong>Only one passkey is enrolled.</strong> Add a second passkey on another device under <a href="/owner/security">Security</a>; losing the only passkey means recovery through a new SETUP_TOKEN.</p>\n' : ''}<div class="tiles">
${kill}
${circuit}
${connect}
${accountsTile(v)}
</div>

<h2>Status</h2>
<div class="panel"><dl>
${status}
</dl></div>

<h2>Connect Claude</h2>
<p>A connection (or reconnection) is accepted only within 10 minutes of clicking <strong>Connect Claude now</strong>, and only with your passkey. Start it from your own Claude; never approve a consent page that someone else sent you.</p>

${mailFilterSection(v)}
${recentSection(v)}
${schemaLine(v.storage)}`;
  return ownerShell('overview', 'Overview', 'Whether the bridge is working, and the switches you may need.', v, nonce, body);
}
