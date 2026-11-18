// Activity (GET /owner/activity): the audit trail as a table, a GET filter form (no state change), "older" paging, and the
// backups of what was changed. The columns are exactly what an audit row carries (time, tool, account, outcome, decision,
// targets, correlation id); the filter fields are the ones those rows offer (tool, account, outcome). Pure function of its
// view model; every value is escaped, and the paging links are built from encoded parameters.
import type { StorageStats } from '../../core/state';
import { accountLabel, badge, esc, fmtInt, fmtTime, ownerShell, plural, relTime, table } from './layout';
import type { ActivityFilter, ActivityView } from './types';

/** Owner page: shown when the state object's storage figures could not be read. */
export const STORAGE_UNAVAILABLE_TEXT = 'Storage figures are unavailable right now.';
/** Shown instead of the table when the audit rows could not be read. */
export const ACTIVITY_UNAVAILABLE_TEXT = 'The activity log could not be read just now. Reload the page to try again.';
/** Shown instead of the backups table when the backups could not be read. */
export const BACKUPS_UNAVAILABLE_TEXT = 'Backups could not be read just now. Reload the page to try again.';
/** Empty states. */
export const ACTIVITY_EMPTY_TEXT = 'No write calls recorded in the last 30 days.';
export const ACTIVITY_NO_MATCH_TEXT = 'No recorded calls match these filters.';

/** The storage lines under the audit and backup views; a store at ≥ 90 % of its bound is highlighted. */
export function storageLine(s: StorageStats | null | undefined, which: 'audit' | 'backups'): string {
  if (s === undefined) return '';
  if (s === null) return `<p id="${which}-storage">${esc(STORAGE_UNAVAILABLE_TEXT)}</p>`;
  if (which === 'audit') {
    const text = `Stored: ${plural(s.auditRows, 'audit row')}. At most ${fmtInt(s.auditMaxRows)} are kept, each for 30 days; beyond that the oldest are dropped.`;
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

/** The account of an audit row; rows of the legacy alias carry none and read as iCloud. */
export function accountCell(account: string | undefined): string {
  return esc(accountLabel(account ?? 'icloud'));
}

/** `/owner/activity?…` for a filter and an offset (empty filter fields and offset 0 are left out). */
export function activityHref(f: ActivityFilter, offset: number): string {
  const q = new URLSearchParams();
  if (f.tool !== '') q.set('tool', f.tool);
  if (f.account !== '') q.set('account', f.account);
  if (f.outcome !== '') q.set('outcome', f.outcome);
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
  const tools = withCurrent(v.choices.tools, f.tool).map((t) => option(t, t, f.tool)).join('');
  const accounts = withCurrent(v.choices.accounts, f.account).map((a) => option(a, accountLabel(a), f.account)).join('');
  const codes = withCurrent(v.choices.outcomes.filter((o) => o !== 'ok'), f.outcome === 'ok' || f.outcome === 'failed' ? '' : f.outcome)
    .map((o) => option(o, o, f.outcome)).join('');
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
    const detail = [
      a.decision !== null && a.decision !== '' ? `<div>${esc(a.decision)}</div>` : '',
      ...a.targets.map((t) => `<div class="mono">${esc(t)}</div>`),
      `<div class="muted mono">${esc(a.cid)}</div>`,
    ].join('');
    return [
      `<span class="num">${esc(fmtTime(a.at))}</span>${rel !== '' ? `<br><span class="muted">${esc(rel)}</span>` : ''}`,
      `<code>${esc(a.tool)}</code>`,
      accountCell(a.account),
      outcomeBadge(a.outcome),
      detail,
    ];
  });
  return table(['Time (UTC)', 'Tool', 'Account', 'Outcome', 'Detail'], cells, { id: 'activity' });
}

function pager(v: ActivityView): string {
  const { offset, size, hasOlder } = v.page;
  const newer = offset > 0 ? `<a id="activity-newer" href="${hrefAttr(activityHref(v.filter, Math.max(0, offset - size)))}">← Newer</a>` : '<span></span>';
  const older = hasOlder ? `<a id="activity-older" href="${hrefAttr(activityHref(v.filter, offset + size))}">Older →</a>` : '<span></span>';
  return offset > 0 || hasOlder ? `<div class="pager">${newer}${older}</div>` : '';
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
    list = `<div class="empty" id="activity-empty">${esc(active ? ACTIVITY_NO_MATCH_TEXT : ACTIVITY_EMPTY_TEXT)}${active ? ' <a href="/owner/activity">Clear the filters</a>' : ''}</div>`;
  } else {
    list = `${auditTable(v, v.rows)}\n${pager(v)}`;
  }
  // What was looked at: the newest `examined` calls, of `stored` in the log when that figure could be read. The log keeps far more
  // than the page reads, so the filter never claims to have searched what it did not (older calls are listed as not searched).
  const stored = v.storage?.auditRows;
  const older = v.examined !== null && stored !== undefined && stored > v.examined;
  const looked = older
    ? `the newest ${esc(fmtInt(v.examined ?? 0))} of ${esc(plural(stored, 'stored call'))}`
    : `the newest ${esc(plural(v.examined ?? 0, 'recorded call'))}`;
  const examined = v.examined !== null && v.examined > 0 && v.rows !== null
    ? `<p class="muted" id="activity-scope">${active ? 'Showing matches among' : 'Showing'} ${looked}.${older ? ' Older stored calls are not searched.' : ''}</p>`
    : '';
  const body = `${filterForm(v)}
${list}
${examined}
${storageLine(v.storage, 'audit')}
${backupsSection(v)}`;
  return ownerShell('activity', 'Activity', 'What Claude changed through the bridge, newest first. Calls that change something are recorded for 30 days.', v, nonce, body);
}
