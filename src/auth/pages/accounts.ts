// Accounts (GET /owner/accounts): one card per account from the gateway configuration (label, id, tags, the connector per
// category, status in plain words, what Claude may do, today's usage against each daily limit), then the work sign-ins,
// the removed-mail setting and the rules that apply to every account. Read-only apart from Unlink and the removed-mail
// switch that already existed. Any part whose data could not be read says "unavailable" for that part. Pure function of
// its view model; every value is escaped.
import { actionForm, badge, codeList, esc, fmtTime, onOff, ownerShell, type FormTokens } from './layout';
import { healthText } from './overview';
import type { AccountCardView, AccountCategory, AccountOp, AccountsView, AccountUsageView, LinkedAccountView } from './types';

/** The linking area while linking is switched off (GATEWAY-P4b plan §3). */
export const LINKING_PAUSED_NOTE = 'Linking returns in a later update.';
/** Owner page, "Removed mail": under the current setting, whatever it is. */
export const REMOVED_MAIL_NOTE = 'Drafts always go to Trash. Mail you explicitly ask to put in Trash still goes there, and the bridge never '
  + 'deletes anything permanently. If Archive is chosen and your iCloud account has no Archive folder, removing is refused and nothing moves.';
/** Owner page, "Removed mail": the setting could not be read (no switch is offered). */
export const REMOVED_MAIL_UNAVAILABLE_TEXT = 'Where removed mail goes is unavailable right now.';
/** Owner page, "Removed mail": the confirmation before switching to Trash (switching back to Archive asks nothing). */
export const REMOVED_MAIL_TRASH_CONFIRM = 'Send removed mail to Trash from now on? iCloud deletes messages in Trash after about 30 days.';
/** Shown instead of the cards when the account configuration could not be read. */
export const ACCOUNTS_LIST_UNAVAILABLE_TEXT = 'The account configuration could not be read just now. Reload the page to try again.';
/** Shown when no account is configured. */
export const NO_ACCOUNTS_TEXT = 'No account is configured.';

/** The "Removed mail" section (owner decision 44): the current setting and one button to switch to the other value. */
export function removedMailSection(v: FormTokens & { mailRemove?: 'archive' | 'trash' | null }): string {
  if (v.mailRemove === undefined) return '';
  const lead = 'When you ask your AI client to remove or delete an email, it goes to';
  const current = v.mailRemove === null
    ? `<p id="mail-remove">${esc(REMOVED_MAIL_UNAVAILABLE_TEXT)}</p>`
    : `<p id="mail-remove" data-mail-remove="${esc(v.mailRemove)}">${v.mailRemove === 'trash'
      ? `${esc(lead)} <strong>Trash</strong> (iCloud deletes messages in Trash after about 30 days). ${actionForm(v, 'mail-remove-archive', 'Send to Archive instead')}`
      : `${esc(lead)} <strong>Archive</strong>. ${actionForm(v, 'mail-remove-trash', 'Send to Trash instead', { confirm: REMOVED_MAIL_TRASH_CONFIRM })}`}</p>`;
  return `<h2>Removed mail</h2>
${current}
<p id="mail-remove-note">${esc(REMOVED_MAIL_NOTE)}</p>
`;
}

/**
 * The linking area while linking is switched off: the interim note, then each configured work account (and any account
 * still holding a link) with its link status. There is no Link button; Unlink stays for an existing link.
 */
export function linkedSection(v: { linked?: readonly LinkedAccountView[] }, t: FormTokens): string {
  const shown = (v.linked ?? []).filter((a) => a.address !== null || a.link !== null);
  const rows = shown.map((a) => {
    let status: string;
    let actions = '';
    if (a.linkStateUnavailable === true) status = 'status unavailable';
    else if (a.link === null) status = 'not linked';
    else status = `linked as <code>${esc(a.link.address)}</code> since ${esc(fmtTime(a.link.linkedAt))}`;
    if (a.link !== null) actions += actionForm(t, 'linked-unlink', 'Unlink', { fields: { provider: a.provider }, confirm: `Unlink ${a.name}? Agents lose access to it at once.` });
    return `<tr><td>${esc(a.name)}</td><td>${a.address === null ? 'not configured' : `<code>${esc(a.address)}</code>`}</td><td>${onOff(a.enabled, 'on', 'off')}</td><td>${status}</td><td>${actions}</td></tr>`;
  }).join('');
  const table = shown.length === 0
    ? '<p>No work account is configured.</p>'
    : `<div class="tw"><table><thead><tr><th>Account</th><th>Configured address</th><th>Agent access</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  return `<p class="notice" id="linking-paused">${esc(LINKING_PAUSED_NOTE)}</p>
${table}
<p>Read-only: agents can list folders, search and read mail of a linked account, never change, send or delete. The bridge keeps only a sealed refresh token. Agent access also needs the account's <code>CAP_*_MAIL_READ</code> switch.</p>`;
}

const CATEGORY_LABEL: Readonly<Record<AccountCategory, string>> = Object.freeze({ mail: 'Mail', calendar: 'Calendar', contacts: 'Contacts' });
const OP_LABEL: Readonly<Record<AccountOp, string>> = Object.freeze({ read: 'read', write: 'write', send: 'send' });
/** [singular, plural] of what each daily limit counts. An unknown action is shown as its own text. */
const UNIT: Readonly<Record<string, readonly [string, string]>> = {
  send: ['send', 'sends'], drafts: ['draft', 'drafts'], 'mail-updates': ['mail change', 'mail changes'],
  'mail-trash': ['message moved to Trash', 'messages moved to Trash'], 'calendar-writes': ['calendar change', 'calendar changes'],
  'contact-writes': ['contact change', 'contact changes'], deletes: ['delete', 'deletes'],
};

function unit(action: string, n: number): string {
  const u = Object.prototype.hasOwnProperty.call(UNIT, action) ? UNIT[action] : undefined;
  if (u === undefined) return action;
  return n === 1 ? u[0] : u[1];
}

/** "12 of 50 sends", "3 sends today · no limit", "unavailable (limit 50)". */
function usageLine(u: AccountUsageView): string {
  const data = `data-usage="${esc(u.action)}"`;
  if (u.used === null) {
    return `<div class="num" ${data}>${esc(unit(u.action, 2))}: unavailable${u.limit === null ? '' : ` (limit ${u.limit})`}</div>`;
  }
  if (u.limit === null) return `<div class="num" ${data}>${esc(`${u.used} ${unit(u.action, u.used)}`)} · <span class="muted">no limit</span></div>`;
  const reached = u.used >= u.limit;
  const text = `${u.used} of ${u.limit} ${unit(u.action, u.limit)}${u.limit === 0 ? ' (not allowed)' : ''}`;
  return `<div class="num" ${data}>${reached ? `<span class="on">${esc(text)}</span>` : esc(text)}</div>`;
}

function statusBadge(s: AccountCardView['status']): string {
  if (s === null) return badge('unavailable', 'unavailable');
  if (s.state === 'ok') return badge('ok', 'OK');
  if (s.state === 'attention') return badge('attention', 'Needs attention');
  return badge('off', 'Off');
}

function servicesCell(a: AccountCardView): string {
  if (a.services.length === 0) return '<span class="muted">none</span>';
  return a.services.map((s) => {
    const ops = s.ops.length === 0
      ? '<span class="chip no">no access</span>'
      : s.ops.map((o) => `<span class="chip">${esc(Object.prototype.hasOwnProperty.call(OP_LABEL, o) ? OP_LABEL[o] : String(o))}</span>`).join('');
    const cat = Object.prototype.hasOwnProperty.call(CATEGORY_LABEL, s.category) ? CATEGORY_LABEL[s.category] : String(s.category);
    return `<div data-category="${esc(s.category)}"><strong>${esc(cat)}</strong> <span class="muted">· ${esc(s.connector)}</span><div class="chips">${ops}</div></div>`;
  }).join('');
}

function rulesCell(a: AccountCardView): string {
  const lines: string[] = [];
  if (a.readOnly) lines.push('<div data-rule="read-only">Read-only: nothing can be changed.</div>');
  if (a.draftOnly) lines.push('<div data-rule="draft-only">Draft-only: mail is saved as a draft, never sent.</div>');
  return lines.length === 0 ? '<span class="muted">no extra restriction</span>' : lines.join('');
}

function usageCell(a: AccountCardView): string {
  if (a.usage === null) return '<span class="muted" data-usage="unavailable">unavailable</span>';
  if (a.usage.length === 0) return '<span class="muted">nothing is counted</span>';
  return a.usage.map(usageLine).join('');
}

function card(a: AccountCardView): string {
  const tags = a.tags.length === 0 ? '' : `<div class="chips">${a.tags.map((t) => `<span class="chip">${esc(t)}</span>`).join('')}</div>`;
  const reason = a.status === null ? '<p class="muted">The status could not be worked out just now.</p>' : `<p class="reason">${esc(a.status.reason)}</p>`;
  const health = a.health === undefined ? ''
    : `<dt>Sign-in</dt><dd data-health="${esc(a.id)}">${a.health === null ? '<span class="muted">unavailable</span>' : healthText(a.health)}</dd>`;
  return `<article class="card" data-account="${esc(a.id)}">
<div class="head"><div><h3>${esc(a.label)}</h3><div class="sub"><code>${esc(a.id)}</code>${a.address !== null ? ` · ${esc(a.address)}` : ''}</div></div>${statusBadge(a.status)}</div>
${reason}${tags}
<dl>
<dt>Claude may</dt><dd>${servicesCell(a)}</dd>
<dt>Rules</dt><dd>${rulesCell(a)}</dd>
<dt>Used today</dt><dd>${usageCell(a)}</dd>
${health}</dl>
</article>`;
}

/** What each limit key in the Limits list means, in the owner's words. An unknown key is shown as its own text. */
const LIMIT_LABEL: Readonly<Record<string, string>> = Object.freeze({
  sendPerDay: 'Sends per day', draftsPerDay: 'Drafts per day', mailUpdatesPerDay: 'Mail changes per day',
  mailTrashPerDay: 'Messages moved to Trash per day', calendarWritesPerDay: 'Calendar changes per day',
  contactWritesPerDay: 'Contact changes per day', deletesPerDay: 'Deletes per day', imapMaxConnections: 'Mail connections at once',
});
const FAMILY_PROVIDER: Readonly<Record<string, string>> = Object.freeze({ icloud: 'iCloud', m365: 'Microsoft 365', gmail: 'Gmail' });

/**
 * A plain label for a capability family code from its parts: `mail.read` -> "iCloud mail: read" (no provider part means
 * iCloud), `m365.mail.read` -> "Microsoft 365 mail: read". A provider it does not know is shown capitalised and a category
 * as written, so a family added later still reads sensibly; a code with fewer than two parts is returned unchanged.
 */
export function familyLabel(code: string): string {
  const parts = code.split('.');
  if (parts.length < 2 || parts.some((p) => p === '')) return code;
  const op = parts[parts.length - 1] as string;
  const hasProvider = parts.length >= 3;
  const first = parts[0] as string;
  const provider = !hasProvider ? 'iCloud'
    : Object.prototype.hasOwnProperty.call(FAMILY_PROVIDER, first) ? (FAMILY_PROVIDER[first] as string) : first.charAt(0).toUpperCase() + first.slice(1);
  const category = parts.slice(hasProvider ? 1 : 0, -1).join(' ');
  return `${provider} ${category}: ${op}`;
}

function rulesSection(v: AccountsView): string {
  const families = `<div class="tw"><table><thead><tr><th>Family</th><th>Switch</th><th>Effective</th></tr></thead><tbody>${v.families.map((f) => `<tr><td>${esc(familyLabel(f.family))} <span class="muted mono">${esc(f.family)}</span></td><td>${onOff(f.flag, 'on', 'off')}</td><td>${onOff(f.effective, 'on', 'off')}</td></tr>`).join('')}</tbody></table></div>`;
  const limits = Object.entries(v.limits).map(([k, n]) => `<dt>${Object.prototype.hasOwnProperty.call(LIMIT_LABEL, k) ? `${esc(LIMIT_LABEL[k] as string)} <span class="muted mono">${esc(k)}</span>` : esc(k)}</dt><dd>${n === null ? 'no daily cap' : esc(String(n))}</dd>`).join('');
  return `<h2>Rules for every account</h2>
<p class="muted">Read-only here: these come from the deployment's configuration.</p>
<h3>Capabilities</h3>
${families}
<h3>Outbound allowlist</h3>
${codeList(v.allowlist, 'Empty: every email becomes a draft.')}
<h3>Writable shared calendars</h3>
${codeList(v.writableSharedCalendars, 'None.')}
<h3>Limits</h3>
<div class="panel"><dl>${limits}<dt>Owner time zone</dt><dd><code>${esc(v.timeZone)}</code></dd></dl></div>`;
}

export function accountsPage(v: AccountsView, nonce: string): string {
  let list: string;
  if (v.accounts === null) list = `<p class="warn" id="accounts-unavailable">${esc(ACCOUNTS_LIST_UNAVAILABLE_TEXT)}</p>`;
  else if (v.accounts.length === 0) list = `<div class="empty" id="accounts-empty">${esc(NO_ACCOUNTS_TEXT)}</div>`;
  else list = `<div class="cards" id="accounts">${v.accounts.map(card).join('\n')}</div>
<p class="muted">Usage counts the UTC day <code>${esc(v.usageDay)}</code>; a daily limit starts again at 00:00 UTC.</p>`;
  const problems = v.problems.length === 0 ? ''
    : `<p class="warn" id="config-problems"><strong>Configuration problems:</strong> ${v.problems.map((p) => `<code>${esc(p)}</code>`).join(' ')}</p>\n`;
  const lead = v.accounts === null ? 'The accounts Claude can use.'
    : `${v.accounts.length === 1 ? '1 account' : `${v.accounts.length} accounts`}: what each one is, whether it works, and what Claude may do there.`;
  const body = `${problems}${list}
${v.linked !== undefined ? `<h2>Work sign-ins</h2>\n${linkedSection(v, v)}\n` : ''}
${removedMailSection(v)}${rulesSection(v)}`;
  return ownerShell('accounts', 'Accounts', lead, v, nonce, body);
}
