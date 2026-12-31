// Activity (GET /owner/activity): the audit trail as a table, a GET filter form (no state change), "older" paging, and the
// backups of what was changed. The columns are exactly what an audit row carries (time, tool, account, outcome, decision,
// targets, correlation id); the filter fields are the ones those rows offer (tool, account, outcome). Pure function of its
// view model; every value is escaped, and the paging links are built from encoded parameters.
//
// S3: the page searches ALL stored calls, a stretch at a time (the view's `paged`): "searched back to <date>" and an "Older"
// link that carries the call number to continue below. While the storage object still runs older code the view has no
// `paged` and the page reads exactly as in S2 (the newest 500 calls, offsets).
import type { StorageStats } from '../../core/state';
import { accountLabel, badge, esc, fmtInt, fmtTime, ownerShell, plural, relTime, table } from './layout';
import type { ActivityFilter, ActivityToolInfo, ActivityView } from './types';

/** Owner page: shown when the state object's storage figures could not be read. */
export const STORAGE_UNAVAILABLE_TEXT = 'Storage figures are unavailable right now.';
/** Shown instead of the table when the audit rows could not be read. */
export const ACTIVITY_UNAVAILABLE_TEXT = 'The activity log could not be read just now. Reload the page to try again.';
/** Shown instead of the backups table when the backups could not be read. */
export const BACKUPS_UNAVAILABLE_TEXT = 'Backups could not be read just now. Reload the page to try again.';
/** Empty states. */
export const ACTIVITY_EMPTY_TEXT = 'No write calls recorded in the last 30 days.';
export const ACTIVITY_NO_MATCH_TEXT = 'No recorded calls match these filters.';
/** S3: a stretch of calls was searched and held no match, but older calls may. */
export const ACTIVITY_NO_MATCH_HERE_TEXT = 'No call in the stretch searched matches these filters, but older calls may.';
/** S3: the page below a call number came back empty and nothing older is stored. */
export const ACTIVITY_NO_OLDER_TEXT = 'No older call matches these filters.';
/** How many stored calls one search looks through at most (src/state/bridge-state.ts auditQuery). */
export const ACTIVITY_SCAN_ROWS = 5000;

/** The storage lines under the audit and backup views; a store at ≥ 90 % of its bound is highlighted. */
export function storageLine(s: StorageStats | null | undefined, which: 'audit' | 'backups'): string {
  if (s === undefined) return '';
  if (s === null) return `<p id="${which}-storage">${esc(STORAGE_UNAVAILABLE_TEXT)}</p>`;
  if (which === 'audit') {
    const text = `Stored: ${plural(s.auditRows, 'call')}. At most ${fmtInt(s.auditMaxRows)} are kept, each for 30 days; beyond that the oldest are dropped.`;
    return `<p id="audit-storage"${s.auditRows * 10 >= s.auditMaxRows * 9 ? ' class="warn"' : ''}>${esc(text)}</p>`;
  }
  const text = `Stored: ${plural(s.backups, 'backup')}, ${fmtInt(s.backupBytes)} bytes of at most ${fmtInt(s.backupMaxBytes)}. Each is kept `
    + '30 days; while the total would exceed the bound, calendar and contact changes that need a backup are refused until older backups expire.';
  return `<p id="backups-storage"${s.backupBytes * 10 >= s.backupMaxBytes * 9 ? ' class="warn"' : ''}>${esc(text)}</p>`;
}

/** The outcome of an audit row: 'ok' as a calm pill, any error code as an attention pill that says the code. */
export function outcomeBadge(outcome: string): string {
  return outcome === 'ok' ? badge('ok', 'ok') : badge('attention', outcome);
}

/** What each error code of a failed call means, in a sentence that is true for every provider (the code itself stays in the pill). */
const OUTCOME_WORDS: Readonly<Record<string, string>> = Object.freeze({
  invalid_input: 'The request was not valid.',
  not_found: 'The item no longer exists.',
  stale_id: 'The mailbox changed after Claude was given that id.',
  conflict: 'The item changed after Claude read it.',
  gate_refused: 'Refused by Pyramid’s safety rules.',
  readonly_calendar: 'That calendar is read-only.',
  daily_cap_reached: 'The daily limit for this action was reached.',
  busy: 'The mailbox was busy.',
  rate_limited: 'There were too many requests.',
  too_large: 'The result or the item was too large.',
  unsupported: 'The server does not support this operation.',
  upstream_unavailable: 'The provider was temporarily unavailable.',
  upstream_auth_failed: 'The provider refused the sign-in.',
  circuit_open: 'iCloud access is paused after repeated sign-in failures.',
  disabled: 'This ability was switched off.',
  outcome_unknown: 'The change may or may not have been made.',
  in_progress: 'The same request was still being processed.',
  internal: 'Something went wrong inside Pyramid.',
});

/** What a failed call's error code means, as a sentence ('' for 'ok' and for a code this page does not know). */
export function outcomeExplanation(outcome: string): string {
  return outcome !== 'ok' && Object.hasOwn(OUTCOME_WORDS, outcome) ? (OUTCOME_WORDS[outcome] as string) : '';
}

/** What the decision a call recorded means (src/mcp/audit.ts decisionOf), in a sentence; the code stays beside it. */
const DECISION_WORDS: Readonly<Record<string, string>> = Object.freeze({
  send: 'Sent.',
  draft: 'Saved as a draft, not sent.',
  'draft:not_allowlisted': 'Saved as a draft: a recipient is not on the send allowlist.',
  'draft:allowlist_invalid': 'Saved as a draft: the send allowlist setting is not valid.',
  'draft:draft_only': 'Saved as a draft: the account is set to drafts only.',
  'draft:daily_send_cap': 'Saved as a draft: the daily limit for sending was reached.',
  'remove:archive': 'Removed mail went to Archive.',
  'remove:trash': 'Removed mail went to Trash.',
  none: 'No other people were involved.',
  allow: 'Everyone involved is on the send allowlist.',
  stripped: 'Guests were left out: not on the send allowlist, or the account is set to drafts only.',
  refused: 'Refused by the rules about other people in an event.',
  'refused:participants_not_allowlisted': 'Refused: someone in the event is not on the send allowlist.',
  'refused:organizer_not_allowlisted': 'Refused: the organizer is not on the send allowlist.',
  'refused:draft_only': 'Refused: the account is set to drafts only.',
  'refused:shared_calendar': 'Refused: Claude may not change that shared calendar.',
  'refused:participant_mismatch': 'Refused: the people in the event did not match what was checked.',
});

/** The decision line of a row's detail: the sentence and the small raw code, or the code alone when it is not one of these. */
function decisionLine(decision: string): string {
  return Object.hasOwn(DECISION_WORDS, decision)
    ? `<div>${esc(DECISION_WORDS[decision] as string)} <span class="muted mono">${esc(decision)}</span></div>`
    : `<div>${esc(decision)}</div>`;
}

/** The label of an error code in the outcome filter: the sentence (without its full stop) and the code. */
function outcomeOptionLabel(code: string): string {
  const words = outcomeExplanation(code);
  return words === '' ? code : `${words.replace(/\.$/, '')} (${code})`;
}

/** The account of an audit row; rows of the legacy alias carry none and read as iCloud. A web tool takes no account (S4). */
export function accountCell(account: string | undefined, tool = ''): string {
  if (account === undefined && tool.startsWith(`${WEB_BASE}/`)) return '—';
  return esc(accountLabel(account ?? 'icloud'));
}

/** `<base>/<called>`: two tool names (anything else in the column is shown as it is, escaped). */
const CALLED_TOOL_RE = /^([a-z][a-z0-9_]{0,40})\/([a-z][a-z0-9_]{2,40})$/;

/**
 * The tool of an audit row in the owner's words. A row's tool is `<base>` or `<base>/<called>` (a call made under another name
 * than the built-in one): a current preset reads "send_to_accountant (preset of mail_send)", a renamed built-in
 * "search_mail (mail_search, renamed)", any other called name "old_name (used for mail_send)". Without `info` every called
 * name is read as a preset. A called name that is now a preset of a DIFFERENT built-in (`info.presetBases`) is not read as a
 * preset of the row's tool: the row proves only the name it was called under and the tool it ran.
 */
export function toolCell(tool: string, info?: ActivityToolInfo): string {
  const m = CALLED_TOOL_RE.exec(tool);
  if (m === null) return `<code>${esc(tool)}</code>`;
  const base = m[1] as string;
  const called = m[2] as string;
  // S4: `web/<name>` is a call of one of the owner's web tools; `web` is not a built-in tool.
  if (base === WEB_BASE) return `<code>${esc(called)}</code> <span class="muted">(web tool)</span>`;
  let how: string;
  const presetBase = info?.presetBases !== undefined && Object.hasOwn(info.presetBases, called) ? info.presetBases[called] : undefined;
  if (info !== undefined && info.presets.includes(called) && presetBase !== undefined && presetBase !== base) how = `called under this name; the tool was ${base}`;
  else if (info === undefined || info.presets.includes(called)) how = `preset of ${base}`;
  else if (Object.hasOwn(info.renamed, base) && info.renamed[base] === called) how = `${base}, renamed`;
  else how = `used for ${base}`;
  return `<code>${esc(called)}</code> <span class="muted">(${esc(how)})</span>`;
}

/** S4: the base of every web tool call's row (src/mcp/audit.ts webAuditRecord); as a filter it matches all of them. */
const WEB_BASE = 'web';
const WEB_DECISION_RE = /^http_([1-5][0-9]{2})$/;
/** An argument of a web tool call as its row holds it: the name, and for a text or a number how long the value was. */
const WEB_ARG_TARGET_RE = /^([a-z][a-zA-Z0-9_]{0,31})(?::([0-9]{1,6}))?$/;

/** S4: the entry of a web tool row's targets for a run from the panel's test button (src/mcp/audit.ts webAuditRecord). */
const WEB_PANEL_MARK = 'owner-test';
export const WEB_OWNER_TEST_TEXT = 'Your own test from the Web tools page, not a call by Claude.';

/** S4: the detail of a web tool call: who ran it, the status, the service and what was passed (names and lengths, never a value). */
function webDetail(decision: string | null, targets: readonly string[]): string {
  const status = decision === null ? null : WEB_DECISION_RE.exec(decision);
  const answered = status === null ? (decision !== null && decision !== '' ? decisionLine(decision) : '')
    : `<div>The service answered with status ${esc(status[1] as string)}. <span class="muted mono">${esc(decision ?? '')}</span></div>`;
  const own = targets.includes(WEB_PANEL_MARK) ? `<div data-web-test>${esc(WEB_OWNER_TEST_TEXT)}</div>` : '';
  const [host, ...args] = targets.filter((t) => t !== WEB_PANEL_MARK);
  const to = host === undefined ? '' : `<div>Service: <span class="mono">${esc(host)}</span></div>`;
  const passed = args.map((t) => {
    const a = WEB_ARG_TARGET_RE.exec(t);
    if (a === null) return `<div class="mono">${esc(t)}</div>`;
    const length = a[2] === undefined ? '' : ` (${a[2] === '1' ? '1 character' : `${a[2]} characters`})`;
    return `<div class="muted">Passed <span class="mono">${esc(a[1] as string)}</span>${esc(length)}</div>`;
  }).join('');
  return `${own}${answered}${to}${passed}`;
}

/** The label of a tool in the filter's drop-down: a preset says so. */
function toolOptionLabel(tool: string, info?: ActivityToolInfo): string {
  if (tool === WEB_BASE) return 'All web tools';
  return info !== undefined && info.presets.includes(tool) ? `${tool} (preset)` : tool;
}

/** `/owner/activity?…` for a filter, an offset (the S2 read) and a `before` call number (empty fields, offset 0 and null are left out). */
export function activityHref(f: ActivityFilter, offset: number, before: number | null = null): string {
  const q = new URLSearchParams();
  if (f.tool !== '') q.set('tool', f.tool);
  if (f.account !== '') q.set('account', f.account);
  if (f.outcome !== '') q.set('outcome', f.outcome);
  if (before !== null && Number.isSafeInteger(before) && before > 0) q.set('before', String(before));
  if (Number.isSafeInteger(offset) && offset > 0) q.set('offset', String(offset));
  const s = q.toString();
  return s === '' ? '/owner/activity' : `/owner/activity?${s}`;
}

/** An activityHref as an attribute value: the path is ours and stays literal; the query part (built from request data) is escaped. */
function hrefAttr(href: string): string {
  const i = href.indexOf('?');
  return i < 0 ? href : `${href.slice(0, i)}?${esc(href.slice(i + 1))}`;
}

function option(value: string, label: string, selected: string): string {
  return `<option value="${esc(value)}"${value === selected ? ' selected' : ''}>${esc(label)}</option>`;
}

/** The distinct values, sorted, with the current selection kept in the list even when the rows no longer offer it. */
function withCurrent(values: readonly string[], current: string): string[] {
  const set = new Set(values);
  if (current !== '') set.add(current);
  return [...set].sort();
}

function filterForm(v: ActivityView): string {
  const f = v.filter;
  const tools = withCurrent(v.choices.tools, f.tool).map((t) => option(t, toolOptionLabel(t, v.toolInfo), f.tool)).join('');
  const accounts = withCurrent(v.choices.accounts, f.account).map((a) => option(a, accountLabel(a), f.account)).join('');
  const codes = withCurrent(v.choices.outcomes.filter((o) => o !== 'ok'), f.outcome === 'ok' || f.outcome === 'failed' ? '' : f.outcome)
    .map((o) => option(o, outcomeOptionLabel(o), f.outcome)).join('');
  const active = f.tool !== '' || f.account !== '' || f.outcome !== '';
  return `<form class="filters" id="activity-filter" method="get" action="/owner/activity">
<label>Tool<select name="tool">${option('', 'Any tool', f.tool)}${tools}</select></label>
<label>Account<select name="account">${option('', 'Any account', f.account)}${accounts}</select></label>
<label>Outcome<select name="outcome">${option('', 'Any outcome', f.outcome)}${option('ok', 'Succeeded', f.outcome)}${option('failed', 'Failed (any error)', f.outcome)}${codes}</select></label>
<span><button type="submit">Filter</button>${active ? ' <a href="/owner/activity">Clear</a>' : ''}</span>
</form>`;
}

function auditTable(v: ActivityView, rows: NonNullable<ActivityView['rows']>): string {
  const cells = rows.map((a) => {
    const rel = relTime(v.now, a.at);
    const what = a.tool.startsWith(`${WEB_BASE}/`) ? webDetail(a.decision, a.targets) : [
      a.decision !== null && a.decision !== '' ? decisionLine(a.decision) : '',
      ...a.targets.map((t) => `<div class="mono">${esc(t)}</div>`),
    ].join('');
    const detail = `${what}<div class="muted mono">${esc(a.cid)}</div>`;
    return [
      `<span class="num">${esc(fmtTime(a.at))}</span>${rel !== '' ? `<br><span class="muted">${esc(rel)}</span>` : ''}`,
      toolCell(a.tool, v.toolInfo),
      accountCell(a.account, a.tool),
      `${outcomeBadge(a.outcome)}${outcomeExplanation(a.outcome) === '' ? '' : `<br><span class="muted">${esc(outcomeExplanation(a.outcome))}</span>`}`,
      detail,
    ];
  });
  return table(['Time (UTC)', 'Tool', 'Account', 'Outcome', 'Detail'], cells, { id: 'activity' });
}

function pager(v: ActivityView): string {
  if (v.paged !== undefined) return pagedPager(v, v.paged);
  const { offset, size, hasOlder } = v.page;
  const newer = offset > 0 ? `<a id="activity-newer" href="${hrefAttr(activityHref(v.filter, Math.max(0, offset - size)))}">← Newer</a>` : '<span></span>';
  const older = hasOlder ? `<a id="activity-older" href="${hrefAttr(activityHref(v.filter, offset + size))}">Older →</a>` : '<span></span>';
  return offset > 0 || hasOlder ? `<div class="pager">${newer}${older}</div>` : '';
}

/** S3: "Back to the newest" when the page starts below a call number, and "Older" while older calls remain to be searched. */
function pagedPager(v: ActivityView, p: NonNullable<ActivityView['paged']>): string {
  const newest = p.before !== null ? `<a id="activity-newest" href="${hrefAttr(activityHref(v.filter, 0))}">← Back to the newest</a>` : '<span></span>';
  const older = p.older !== null ? `<a id="activity-older" href="${hrefAttr(activityHref(v.filter, 0, p.older))}">Older →</a>` : '<span></span>';
  return p.before !== null || p.older !== null ? `<div class="pager">${newest}${older}</div>` : '';
}

/** S3: what the search looked through, in one sentence (never claims more than it searched). */
export function pagedScopeText(p: NonNullable<ActivityView['paged']>, active: boolean): string {
  const what = active ? 'Matches among the calls searched. ' : '';
  if (p.searchedBackTo !== null) {
    const tail = p.reachedStart ? ' That is as far back as the log goes.' : p.older !== null ? ' Older calls are one click away.' : '';
    return `${what}Searched back to ${fmtTime(p.searchedBackTo)}.${tail}`;
  }
  if (p.reachedStart) {
    return p.before !== null ? `${what}Searched everything older than the page above, back to the oldest call kept.` : `${what}Searched the whole log, back to the oldest call kept.`;
  }
  return `${what}Searched a stretch of up to ${fmtInt(ACTIVITY_SCAN_ROWS)} calls and stopped there. Older calls may still match: use “Older”.`;
}

function backupsSection(v: ActivityView): string {
  if (v.backups === undefined) return '';
  const intro = '<p class="muted">Before a calendar event or contact is changed or deleted, its previous version is kept here for 30 days.</p>';
  let body: string;
  if (v.backups === null) body = `<p id="backups-unavailable">${esc(BACKUPS_UNAVAILABLE_TEXT)}</p>`;
  else if (v.backups.length === 0) body = '<p>No backups in the last 30 days.</p>';
  else {
    body = table(['Time (UTC)', 'Kind', 'Operation', 'Target', 'Bytes', ''], v.backups.map((b) => [
      esc(fmtTime(b.at)), esc(b.kind), esc(b.op), `<span class="mono">${esc(b.target)}</span>`, esc(String(b.bytes)),
      `<a href="/owner/backup/${esc(String(b.id))}">Download</a>`,
    ]), { id: 'backups' });
  }
  return `<h2>Backups (30 days)</h2>\n${intro}\n${body}\n${storageLine(v.storage, 'backups')}`;
}

export function activityPage(v: ActivityView, nonce: string): string {
  const active = v.filter.tool !== '' || v.filter.account !== '' || v.filter.outcome !== '';
  let list: string;
  if (v.rows === null) {
    list = `<p class="warn" id="activity-unavailable">${esc(ACTIVITY_UNAVAILABLE_TEXT)}</p>`;
  } else if (v.rows.length === 0) {
    const paged = v.paged;
    const text = paged === undefined ? (active ? ACTIVITY_NO_MATCH_TEXT : ACTIVITY_EMPTY_TEXT)
      : paged.older !== null ? ACTIVITY_NO_MATCH_HERE_TEXT
        : paged.before !== null ? ACTIVITY_NO_OLDER_TEXT : (active ? ACTIVITY_NO_MATCH_TEXT : ACTIVITY_EMPTY_TEXT);
    list = `<div class="empty" id="activity-empty">${esc(text)}${active ? ' <a href="/owner/activity">Clear the filters</a>' : ''}</div>${paged === undefined ? '' : `\n${pager(v)}`}`;
  } else {
    list = `${auditTable(v, v.rows)}\n${pager(v)}`;
  }
  // What was looked at. S3 (`paged`): how far back the search went. S2 (the fallback): the newest `examined` calls, of `stored` in
  // the log when that figure could be read. The log keeps far more than that page reads, so the filter never claims to have
  // searched what it did not (older calls are listed as not searched).
  const stored = v.storage?.auditRows;
  const older = v.examined !== null && stored !== undefined && stored > v.examined;
  const looked = older
    ? `the newest ${esc(fmtInt(v.examined ?? 0))} of ${esc(plural(stored, 'stored call'))}`
    : `the newest ${esc(plural(v.examined ?? 0, 'recorded call'))}`;
  let examined = '';
  if (v.rows !== null && v.paged !== undefined) {
    examined = `<p class="muted" id="activity-scope">${esc(pagedScopeText(v.paged, active))}</p>`;
  } else if (v.examined !== null && v.examined > 0 && v.rows !== null) {
    examined = `<p class="muted" id="activity-scope">${active ? 'Showing matches among' : 'Showing'} ${looked}.${older ? ' Older stored calls are not searched.' : ''}</p>`;
  }
  const body = `${filterForm(v)}
${list}
${examined}
${storageLine(v.storage, 'audit')}
${backupsSection(v)}`;
  return ownerShell('activity', 'Activity', 'What Claude changed through the bridge, newest first. Calls that change something are recorded for 30 days, and so is every call of a web tool, without what was passed or answered.', v, nonce, body);
}
