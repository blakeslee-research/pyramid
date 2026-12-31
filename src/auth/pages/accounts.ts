// Accounts (GET /owner/accounts): one card per account from the gateway configuration (label, id, tags, the connector per
// category, status in plain words, what Claude may do, today's usage against each daily limit), then the work sign-ins,
// the removed-mail setting and the rules that apply to every account. Read-only apart from Unlink and the removed-mail
// switch that already existed. Any part whose data could not be read says "unavailable" for that part. Pure function of
// its view model; every value is escaped.
//
// S2: with `manage` in the view the page also manages accounts: Add account, and per account the sign-in state in plain
// words (signed in as …, sign in again needed, a sign-in that allows more than the switches), Sign in / Sign in again /
// Sign in again read-only, a one-click on/off switch and a link to the account editor (rename, switches, remove). Every
// change goes through the confirm page (settingsForm); sign-in starts with a plain link to /owner/link/start.
import {
  actionForm, badge, codeList, configProblemItems, esc, fmtTime, hiddenFields, mailFilterLine, onOff, ownerShell, providerName, settingsButton, tokenKeyBanner,
  type FormTokens,
} from './layout';
import { healthText } from './overview';
import { passwordStateLine, providerSwitchFields, providerSwitchesSummary } from './provider-account';
import type {
  AccountCardView, AccountCategory, AccountOp, AccountsManageView, AccountsView, AccountUsageView, LinkedAccountView, PanelAccountView,
  ProviderAccountSummaryView, ProviderManageView, SignInView, SwitchesView,
} from './types';

/** Where a sign-in starts (src/auth/link-account.ts): a GET with the session, never a form. */
export function signInHref(account: string, mode: 'full' | 'readonly'): string {
  return `/owner/link/start?account=${encodeURIComponent(account)}&mode=${mode}`;
}

/** Shown on an account whose writing is off while the stored sign-in still carries write permission (owner decision). */
export const CARRIES_WRITE_TEXT = 'Writing is switched off, so Pyramid does not write. The stored sign-in still carries permission to write; use “Sign in again read-only” if you want to drop that permission too.';
export const ALLOWS_MORE_TEXT = 'The stored sign-in carries more permission than the switches use. Pyramid only uses what the switches allow, so nothing extra happens; “Sign in again read-only” drops the extra permission if you want that.';
export const SIGN_IN_AGAIN_TEXT = 'The provider no longer accepts the stored sign-in. Use “Sign in again”.';
export const MISSING_SCOPE_TEXT = 'The stored sign-in does not allow everything the switches allow. Use “Sign in again” and approve every permission it asks for.';
/** A new account has never signed in: that is the normal first state, not a fault. One sentence, here and on the card. */
export const NOT_SIGNED_IN_TEXT = 'Not signed in yet: this is normal for a new account. Use the Sign in button to give Claude access.';
export const LEFTOVERS_UNKNOWN_TEXT = 'The stored settings could not be read, so Pyramid cannot tell which stored sign-ins belong to removed accounts. Nothing is offered for deletion until they can be read.';
export const PANEL_OFF_TEXT ='Panel settings are switched off for this deployment (PANEL_SETTINGS=off): accounts cannot be added or changed here, and accounts added on the panel are not available to Claude.';

/** The six switches in plain words, as the card and the editor show them. */
export function switchesSummary(s: SwitchesView): string {
  if (!s.enabled) return 'Switched off: Claude cannot use this account.';
  const ops = [s.read ? 'read' : null, s.write && !s.readOnly ? 'write' : null, s.send && !s.readOnly ? (s.draftOnly ? 'save emails as drafts' : 'send') : null]
    .filter((x): x is string => x !== null);
  const can = ops.length === 0 ? 'Claude may do nothing here.' : `Claude may ${ops.join(', ')}.`;
  const extra = [s.readOnly ? 'Read-only.' : null, s.draftOnly && !s.readOnly ? 'Draft-only: emails are saved as drafts, never sent.' : null].filter((x) => x !== null);
  return [can, ...extra].join(' ');
}

/** The sign-in state of a panel account as plain sentences, and the sign-in links that fit it. */
export function signInBlock(a: PanelAccountView): string {
  const lines: string[] = [];
  const links: string[] = [];
  const link = (mode: 'full' | 'readonly', text: string): string => `<a class="button" href="${esc(signInHref(a.id, mode))}" data-signin="${mode}">${esc(text)}</a>`;
  const s: SignInView = a.signIn;
  if (s.state === 'unavailable') {
    lines.push('<p class="muted" data-signin-state="unavailable">The sign-in state is unavailable right now.</p>');
  } else if (s.state === 'none') {
    // While something blocks signing in, the button is not offered, so the sentence must not point at it (the blocked line follows).
    lines.push(`<p data-signin-state="none">${esc(a.canSignIn ? NOT_SIGNED_IN_TEXT : 'Not signed in yet: this is normal for a new account, but signing in is not possible until this is fixed.')}</p>`);
    if (a.canSignIn) links.push(link('full', 'Sign in'));
  } else {
    const kind = s.kind === null ? '' : s.kind === 'personal' ? ' (personal account)' : ' (work or school account)';
    lines.push(`<p data-signin-state="signed-in">Signed in as <strong>${esc(s.address)}</strong>${esc(kind)} since ${esc(fmtTime(s.since))}.</p>`);
    if (s.broken) lines.push(`<p class="warn" data-signin-warning="broken">${esc(SIGN_IN_AGAIN_TEXT)}</p>`);
    else if (s.missing) lines.push(`<p class="warn" data-signin-warning="missing">${esc(MISSING_SCOPE_TEXT)}</p>`);
    if (s.carriesWrite) lines.push(`<p class="warn" data-signin-warning="carries-write">${esc(CARRIES_WRITE_TEXT)}</p>`);
    else if (s.allowsMore) lines.push(`<p class="warn" data-signin-warning="allows-more">${esc(ALLOWS_MORE_TEXT)}</p>`);
    if (a.canSignIn) {
      links.push(link('full', 'Sign in again'));
      if (s.carriesWrite || s.allowsMore) links.push(link('readonly', 'Sign in again read-only'));
    }
  }
  if (!a.canSignIn && a.signInBlocked !== null && s.state !== 'unavailable') lines.push(`<p class="muted" data-signin-blocked>${esc(a.signInBlocked)}</p>`);
  return `${lines.join('')}${links.length === 0 ? '' : `<div class="actions">${links.join(' ')}</div>`}`;
}

/** The hidden switch fields of a one-click on/off form: the account's current switches with `enabled` set to `on`. */
function switchFields(s: SwitchesView, on: boolean): Record<string, string> {
  const b = (x: boolean): string => (x ? '1' : '0');
  return { enabled: b(on), read: b(s.read), write: b(s.write), send: b(s.send), readOnly: b(s.readOnly), draftOnly: b(s.draftOnly) };
}

/**
 * What a panel account signs in through (HTML): "Google · Work app", or the label alone when it is the provider's name
 * ("Google", not "Google · Google"); a missing app says so.
 */
export function signsInThrough(a: Pick<PanelAccountView, 'appLabel' | 'provider'>): string {
  if (a.appLabel === null) return '<span class="on">its app is missing</span>';
  const provider = providerName(a.provider);
  return a.appLabel.trim().toLowerCase() === provider.trim().toLowerCase() ? esc(a.appLabel) : `${esc(provider)} · ${esc(a.appLabel)}`;
}

/**
 * The address the provider reported differs from the account's sign-in address hint (case-insensitively): the sentence
 * to show, or null (no hint, not signed in, or the same address).
 */
export function hintMismatchText(a: Pick<PanelAccountView, 'loginHint' | 'signIn'>): string | null {
  const hint = a.loginHint;
  if (hint === null || hint.trim() === '' || a.signIn.state !== 'signed-in') return null;
  const got = a.signIn.address;
  if (got.trim().toLowerCase() === hint.trim().toLowerCase()) return null;
  return `You signed in as ${got}, but this account was set up for ${hint}. If that is not the address you meant: open this account, choose “Remove this account”, run the clean-up it then offers (“Delete the stored sign-in and data”), and add the account again.`;
}

/** The management part of a panel account's card. */
function manageBlock(t: FormTokens, a: PanelAccountView): string {
  const app = signsInThrough(a);
  const toggle = a.switches.enabled
    ? settingsButton(t, 'account-switches', { account: a.id, ...switchFields(a.switches, false) }, 'Switch off')
    : settingsButton(t, 'account-switches', { account: a.id, ...switchFields(a.switches, true) }, 'Switch on');
  return `<div class="manage" data-manage="${esc(a.id)}">
<p class="sub">Signs in through: ${app}</p>
<p data-switches>${esc(switchesSummary(a.switches))}</p>
${signInBlock(a)}
<div class="actions">${toggle} <a href="/owner/account?id=${esc(encodeURIComponent(a.id))}">Change name, switches, lists or remove</a></div>
</div>`;
}

/** The iCloud card's link to its switches. */
function iCloudManage(m: AccountsManageView): string {
  if (m.icloud === null) return '';
  const note = m.icloud.switches === null ? 'Its switches are set by the deployment. You can restrict them here.' : switchesSummary(m.icloud.switches);
  return `<div class="manage" data-manage="icloud"><p data-switches>${esc(note)}</p><div class="actions"><a href="/owner/account?id=icloud">Change what Claude may do here</a></div></div>`;
}

/** A card for a panel account that the gateway configuration does not list (switched off, or its app is missing). */
function panelOnlyCard(t: FormTokens, a: PanelAccountView): string {
  const state = a.switches.enabled ? badge('attention', 'Not available') : badge('off', 'Off');
  return `<article class="card" data-account="${esc(a.id)}">
<div class="head"><div><h3>${esc(a.label)}</h3><div class="sub"><code>${esc(a.id)}</code></div></div>${state}</div>
${manageBlock(t, a)}
</article>`;
}

/** S5a: said where a card is for an account at another provider that is switched off (or cannot be used). */
export const PASSWORD_LEFTOVERS_TEXT = 'These accounts were removed from the settings, but their stored password was not deleted yet. Claude cannot use them.';
export const PROVIDER_DROPPED_TEXT = 'This stored account cannot be used by this version of Pyramid, so Claude does not see it.';

/** The management part of the card of an account at another provider. */
function providerBlock(t: FormTokens, a: ProviderAccountSummaryView): string {
  const toggle = settingsButton(t, 'account-switches', { account: a.id, ...providerSwitchFields(a.switches, !a.switches.enabled) },
    a.switches.enabled ? 'Switch off' : 'Switch on');
  return `<div class="manage" data-manage="${esc(a.id)}">
<p class="sub">${a.kind === 'icloud' ? 'Another Apple Account' : 'Another provider'}, signs in with a password</p>
<p data-switches>${esc(providerSwitchesSummary(a.switches))}</p>
<p>${passwordStateLine(a.password)}</p>
<div class="actions">${toggle} <a href="/owner/provider-account?id=${esc(encodeURIComponent(a.id))}">Check the connection, change or remove</a></div>
</div>`;
}

/** A card for an account at another provider that the gateway configuration does not list (switched off, say). */
function providerOnlyCard(t: FormTokens, a: ProviderAccountSummaryView): string {
  const state = a.switches.enabled ? badge('attention', 'Not available') : badge('off', 'Off');
  return `<article class="card" data-account="${esc(a.id)}">
<div class="head"><div><h3>${esc(a.label)}</h3><div class="sub"><code>${esc(a.id)}</code></div></div>${state}</div>
${providerBlock(t, a)}
</article>`;
}

/** The accounts at other providers: the way to add one, the cards the configuration does not list, and what is left over. */
function providerSection(v: AccountsView, p: ProviderManageView | undefined): { top: string; extraCards: string; bottom: string } {
  if (p === undefined) return { top: '', extraCards: '', bottom: '' };
  if (p.accounts === null) {
    return { top: '<p class="warn" id="provider-accounts-unavailable">The accounts at other providers could not be read just now. Reload the page to try again.</p>', extraCards: '', bottom: '' };
  }
  const listed = new Set((v.accounts ?? []).map((c) => c.id));
  const extraCards = p.accounts.filter((a) => !listed.has(a.id)).map((a) => providerOnlyCard(v, a)).join('\n');
  const problems = p.problems.length === 0 ? ''
    : `<div class="warn" id="provider-problems"><strong>Accounts at other providers:</strong><ul>${p.problems.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>\n`;
  const top = `${problems}<p id="add-provider-account"><a class="button" href="/owner/provider-account?new=1">Add an account at another provider</a></p>`;
  let bottom = '';
  if (p.dropped.length > 0) {
    bottom += `<h2>Stored accounts that cannot be used</h2>
<ul id="provider-dropped">${p.dropped.map((id) => `<li data-dropped="${esc(id)}"><code>${esc(id)}</code>: ${esc(PROVIDER_DROPPED_TEXT)} ${settingsButton(v, 'provider-remove', { account: id }, 'Remove')}</li>`).join('')}</ul>\n`;
  }
  if (p.passwordLeftovers !== null && p.passwordLeftovers.length > 0) {
    bottom += `<h2>Passwords left from removed accounts</h2>
<p>${esc(PASSWORD_LEFTOVERS_TEXT)}</p>
<ul id="password-leftovers">${p.passwordLeftovers.map((id) => `<li data-leftover="${esc(id)}"><code>${esc(id)}</code> <form class="inline" method="post" action="/owner/account/remove-cleanup">${hiddenFields(v, { account: id })}<button type="submit">Delete this password</button></form></li>`).join('')}</ul>`;
  }
  return { top, extraCards, bottom };
}

/** Add account, the panel-only cards, and the leftovers of unfinished removals. */
function manageSection(v: AccountsView, m: AccountsManageView): { top: string; extraCards: string; bottom: string } {
  if (m.panelOff) return { top: `<p class="warn" id="panel-off">${esc(PANEL_OFF_TEXT)}</p>`, extraCards: '', bottom: '' };
  const add = m.hasApps === false
    ? '<p id="add-account-hint">To add a Google or Microsoft account, first add its app on the <a href="/owner/apps">Provider apps</a> page.</p>'
    : m.panelAccounts === null ? '' : '<p id="add-account"><a class="button" href="/owner/account?new=1">Add an account</a></p>';
  const listed = new Set((v.accounts ?? []).map((c) => c.id));
  const extra = (m.panelAccounts ?? []).filter((a) => !listed.has(a.id)).map((a) => panelOnlyCard(v, a)).join('\n');
  const unavailable = m.panelAccounts === null ? '<p class="warn" id="panel-accounts-unavailable">The accounts managed on this panel could not be read just now. Reload the page to try again.</p>' : '';
  let signedIn = '';
  if (m.signedIn !== undefined && m.signedIn !== null) {
    const s = m.signedIn;
    const p = (m.panelAccounts ?? []).find((a) => a.id === s.account);
    const who = p !== undefined && p.signIn.state === 'signed-in' ? ` as ${p.signIn.address}` : '';
    const kind = s.kind === 'personal' ? ' It is a personal account.' : s.kind === 'organisation' ? ' It is a work or school account.' : '';
    signedIn = `<p class="notice" id="signed-in" data-account="${esc(s.account)}">${esc(`${p?.label ?? s.account}: signed in${who}.${kind}`)}${s.extra ? ` ${esc(ALLOWS_MORE_TEXT)}` : ''}</p>`;
    // The provider reported another address than the one the account was set up for: say so where it cannot be missed.
    const mismatch = p === undefined ? null : hintMismatchText(p);
    if (mismatch !== null) signedIn += `<p class="warn" id="signed-in-other" data-account="${esc(s.account)}"><strong>${esc(mismatch)}</strong></p>`;
  }
  let bottom = '';
  if (m.leftoversUnknown === true) {
    bottom = `<p class="warn" id="leftovers-unknown">${esc(LEFTOVERS_UNKNOWN_TEXT)}</p>`;
  } else if (m.leftovers === null) bottom = '';
  else if (m.leftovers.length > 0) {
    const rows = m.leftovers.map((l) => `<li data-leftover="${esc(l.account)}"><code>${esc(l.account)}</code> · ${esc(providerName(l.provider))} · ${esc(l.address)} <form class="inline" method="post" action="/owner/account/remove-cleanup">${hiddenFields(v, { account: l.account })}<button type="submit">Delete this sign-in</button></form></li>`).join('');
    bottom = `<h2>Sign-ins left from removed accounts</h2>
<p>These accounts were removed from the settings, but their stored sign-in was not deleted yet. Claude cannot use them.</p>
<ul id="leftovers">${rows}</ul>`;
  }
  const other = providerSection(v, m.providers);
  return {
    top: `${signedIn}${unavailable}${add}${other.top}`, extraCards: [extra, other.extraCards].filter((x) => x !== '').join('\n'),
    bottom: [bottom, other.bottom].filter((x) => x !== '').join('\n'),
  };
}

/** The linking area while linking is switched off (GATEWAY-P4b plan §3). */
export const LINKING_PAUSED_NOTE = 'Signing in these work accounts here returns in a later update.';
/** Owner page, "Removed mail": under the current setting, whatever it is. */
export const REMOVED_MAIL_NOTE = 'Drafts always go to Trash. Mail you explicitly ask to put in Trash still goes there, and the bridge never '
  + 'deletes anything permanently. If Archive is chosen and the account has no Archive folder, removing is refused and nothing moves.';
/** Owner page, "Removed mail": the setting could not be read (no switch is offered). */
export const REMOVED_MAIL_UNAVAILABLE_TEXT = 'Where removed mail goes is unavailable right now.';
/** Owner page, "Removed mail": the confirmation before switching to Trash (switching back to Archive asks nothing). */
export const REMOVED_MAIL_TRASH_CONFIRM = 'Send removed mail to Trash from now on? iCloud deletes messages in Trash after about 30 days.';
/** Shown instead of the cards when the account configuration could not be read. */
export const ACCOUNTS_LIST_UNAVAILABLE_TEXT = 'The account configuration could not be read just now. Reload the page to try again.';
/** S5a: under the cards when there is more than one account: a limit for all accounts is counted once. */
export const SHARED_LIMITS_TEXT = 'A limit set for all accounts on the Policy page is one total for all of them together, so each account shows the same count for it. A limit set on one account counts that account only.';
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
    else if (a.link === null) status = 'not signed in yet';
    else status = `signed in as <code>${esc(a.link.address)}</code> since ${esc(fmtTime(a.link.linkedAt))}`;
    if (a.link !== null) actions += actionForm(t, 'linked-unlink', 'Delete this sign-in', { fields: { provider: a.provider }, confirm: `Delete the stored sign-in of ${a.name}? Agents lose access to it at once.` });
    return `<tr><td>${esc(a.name)}</td><td>${a.address === null ? 'not configured' : `<code>${esc(a.address)}</code>`}</td><td>${onOff(a.enabled, 'on', 'off')}</td><td>${status}</td><td>${actions}</td></tr>`;
  }).join('');
  const table = shown.length === 0
    ? '<p>No work account is configured.</p>'
    : `<div class="tw"><table><thead><tr><th>Account</th><th>Configured address</th><th>Agent access</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  return `<p class="notice" id="linking-paused">${esc(LINKING_PAUSED_NOTE)}</p>
${table}
<p>Read-only: agents can list folders, search and read mail of an account that is signed in, never change, send or delete. The bridge keeps only a sealed refresh token. Agent access also needs the account's <code>CAP_*_MAIL_READ</code> switch (a deployment setting).</p>`;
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
  if (s.state === 'attention') return s.reason === NOT_SIGNED_IN_TEXT ? badge('attention', 'Not signed in yet') : badge('attention', 'Needs attention');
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

function card(a: AccountCardView, extra = ''): string {
  const tags = a.tags.length === 0 ? '' : `<div class="chips">${a.tags.map((t) => `<span class="chip">${esc(t)}</span>`).join('')}</div>`;
  // The account's own sign-in lines (extra) already say the same thing for a panel account: say it once.
  const said = a.status !== null && (extra.includes(esc(a.status.reason)) || (a.status.reason === NOT_SIGNED_IN_TEXT && extra.includes('data-signin-state="none"')));
  const reason = a.status === null ? '<p class="muted">The status could not be worked out just now.</p>' : said ? '' : `<p class="reason">${esc(a.status.reason)}</p>`;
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
${a.mailFilter === undefined ? '' : `<p data-filter="${esc(a.id)}">${mailFilterLine(a.id, a.mailFilter)}</p>\n`}${extra}</article>`;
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
  const source = v.manage !== undefined && !v.manage.panelOff
    ? '<p class="muted" id="rules-source">What applies now. Change the send allowlist, the daily limits and the shared calendars on the <a href="/owner/policy">Policy</a> page, and the switches below and the time zone on the <a href="/owner/settings">Settings</a> page.</p>'
    : '<p class="muted">Read-only here: these come from the deployment\'s configuration.</p>';
  return `<h2>Rules for every account</h2>
${source}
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
  const m = v.manage;
  const managed = m === undefined ? null : manageSection(v, m);
  const panelOf = new Map((m?.panelAccounts ?? []).map((a) => [a.id, a]));
  const providerOf = new Map((m?.providers?.accounts ?? []).map((a) => [a.id, a]));
  const extraFor = (a: AccountCardView): string => {
    if (m === undefined || m.panelOff) return '';
    if (a.id === 'icloud') return iCloudManage(m);
    const p = panelOf.get(a.id);
    if (p !== undefined) return manageBlock(v, p);
    const other = providerOf.get(a.id);
    return other === undefined ? '' : providerBlock(v, other);
  };
  let list: string;
  if (v.accounts === null) list = `<p class="warn" id="accounts-unavailable">${esc(ACCOUNTS_LIST_UNAVAILABLE_TEXT)}</p>`;
  else if (v.accounts.length === 0 && (managed === null || managed.extraCards === '')) list = `<div class="empty" id="accounts-empty">${esc(NO_ACCOUNTS_TEXT)}</div>`;
  else list = `<div class="cards" id="accounts">${v.accounts.map((a) => card(a, extraFor(a))).join('\n')}${managed?.extraCards ?? ''}</div>
<p class="muted">Usage counts the UTC day <code>${esc(v.usageDay)}</code>; a daily limit starts again at 00:00 UTC.</p>${v.accounts.length > 1 ? `\n<p class="muted" id="shared-limits">${esc(SHARED_LIMITS_TEXT)}</p>` : ''}`;
  if (managed !== null) list = `${managed.top}\n${list}\n${managed.bottom}`;
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="config-problems"><strong>Configuration problems:</strong><ul>${configProblemItems(v.problems).map((p) => `<li>${p}</li>`).join('')}</ul></div>\n`;
  const lead = v.accounts === null ? 'The accounts Claude can use.'
    : `${v.accounts.length === 1 ? '1 account' : `${v.accounts.length} accounts`}: what each one is, whether it works, and what Claude may do there.`;
  const body = `${tokenKeyBanner(v.tokenKeyMissing)}${problems}${list}
${v.linked !== undefined ? `<h2>Work sign-ins</h2>\n${linkedSection(v, v)}\n` : ''}
${removedMailSection(v)}${rulesSection(v)}`;
  return ownerShell('accounts', 'Accounts', lead, v, nonce, body);
}
