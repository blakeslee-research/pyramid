// Accounts at other providers (GET /owner/provider-account): the ready-made choices (?new=1), the form of a new account
// (?new=1&choice=<key>) and the page of one stored account (?id=<account>): the connection check and what it found, the
// switches, the servers and the password, folders, shared calendars, address book, send list, limits and removal. Also the
// part of the confirm page that says which servers get the password, what Claude may do there and which mail filter applies.
//
// Every change goes through the confirm page first (settingsForm, settingsButton); this page never decides whether a change
// needs the passkey. Pure functions of their view models; EVERY value is escaped, and whatever a mail or calendar server
// answered (folder, calendar and address book names) is untrusted. A stored password is in no view, and a password field is
// never filled in.
import { FOLDER_ROLES, PROVIDER_CHOICES, PROVIDER_CHECK_PATH, providerChoice } from '../provider-form';
import { allowlistSection, capInputs } from './account-edit';
import {
  capLabel, checkField, esc, fmtTime, hiddenFields, mailFilterLine, ownerShell, selectField, settingsButton, settingsForm, table,
  textField, tokenKeyBanner, type FormTokens,
} from './layout';
import type {
  ProviderAccountView, ProviderFormView, ProviderPageView, ProviderPlanPreview, ProviderServerView, ProviderServiceCheckView,
  ProviderServiceName, ProviderSwitchesView, SecretStateView,
} from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const PROVIDER_LEAD = 'An account at another provider: mail, calendars and contacts of a service that offers the standard ways in (IMAP and SMTP, CalDAV, CardDAV) with a password, or a further Apple Account. Pyramid sends the password only to the servers you see here, stores it encrypted and never shows it again. Claude never sees the password or the servers.';
export const PROVIDER_PORTS_TEXT = 'Only the standard secure ports work (993 for incoming mail, 465 or 587 for outgoing mail, 443 for calendars and contacts), with a certificate from a public authority.';
export const PROVIDER_UNAVAILABLE_TEXT = 'This account could not be read just now, or it does not exist. Go back to the Accounts page and try again.';
export const PROVIDER_OFF_TEXT = 'Panel settings are switched off for this deployment (PANEL_SETTINGS=off): accounts at other providers cannot be added or changed, and Claude cannot use them.';
export const PROVIDER_REFUSED_TEXT = 'Nothing was saved. What you typed is still in the form below, except the password, which you have to type again.';
export const PASSWORD_KEEP_HINT = 'Leave empty to keep the stored password. If you change a server or the user name, type it again.';
export const CHECK_LEAD = 'Signs in to each service of this account with the stored password and lists the folders, calendars and address books it finds. It reads no mail, event or contact, and sends and changes nothing. A switched-off account can be checked too.';
export const CHECK_NO_PASSWORD_TEXT = 'No password is stored for this account, so it cannot be checked and Claude cannot use it. Type the password under “Servers and password” below and save it.';
export const COMBINED_FOLDER_TEXT = 'At some providers a combined folder such as “All mail” is not marked as such. A message that the mail filter hides because of its folder can then still be seen there. Rules for a sender or for words in the subject, and the categories, are not affected. Where the provider uses labels (Fastmail’s labels mode), a message can be in several folders. A folder rule hides it only in the folder you named; use a sender or subject rule as well.';
export const REMOVE_PROVIDER_TEXT = 'Claude loses access at once. A second step, which this page offers right after, deletes the stored password and the data Pyramid kept for the account. Nothing at the provider is changed or deleted; you may want to delete the app password there.';

export const SERVICE_LABEL: Readonly<Record<ProviderServiceName, string>> = Object.freeze({
  imap: 'Incoming mail (IMAP)', smtp: 'Outgoing mail (SMTP)', caldav: 'Calendars (CalDAV)', carddav: 'Contacts (CardDAV)',
});
const ROLE_LABEL: Readonly<Record<string, string>> = Object.freeze({
  inbox: 'Inbox', sent: 'Sent mail', drafts: 'Drafts', trash: 'Trash', junk: 'Junk', archive: 'Archive',
});
const roleLabel = (r: string): string => (Object.prototype.hasOwnProperty.call(ROLE_LABEL, r) ? (ROLE_LABEL[r] as string) : r);

// ---------------------------------------------------------------------------------------------
// Words about switches and passwords (also used by the Accounts page)

/** What the switches allow, in one line. */
export function providerSwitchesSummary(s: ProviderSwitchesView): string {
  if (!s.enabled) return 'Switched off: Claude cannot use this account.';
  const change = !s.readOnly;
  const can: string[] = [];
  if (s.mail !== null) {
    const m = [s.mail.read ? 'read' : null, s.mail.write && change ? 'write' : null, s.mail.send && change ? (s.draftOnly ? 'save emails as drafts' : 'send') : null]
      .filter((x): x is string => x !== null);
    if (m.length > 0) can.push(`mail: ${m.join(', ')}`);
  }
  for (const [what, o] of [['calendars', s.calendar], ['contacts', s.contacts]] as const) {
    if (o === null) continue;
    const ops = [o.read ? 'read' : null, o.write && change ? 'change' : null].filter((x): x is string => x !== null);
    if (ops.length > 0) can.push(`${what}: ${ops.join(', ')}`);
  }
  const main = can.length === 0 ? 'Claude may do nothing here.' : `Claude may use ${can.join('; ')}.`;
  const extra = [s.readOnly ? 'Read-only.' : null, s.draftOnly && change && s.mail !== null ? 'Draft-only: emails are saved as drafts, never sent.' : null]
    .filter((x): x is string => x !== null);
  return [main, ...extra].join(' ');
}

/** The hidden fields of an account-switches form for this account as it is, with `enabled` set to `on`. */
export function providerSwitchFields(s: ProviderSwitchesView, on: boolean): Record<string, string> {
  const b = (x: boolean): string => (x ? '1' : '');
  return {
    enabled: b(on), readOnly: b(s.readOnly), draftOnly: b(s.draftOnly),
    ...(s.mail === null ? {} : { mailRead: b(s.mail.read), mailWrite: b(s.mail.write), mailSend: b(s.mail.send) }),
    ...(s.calendar === null ? {} : { calendarRead: b(s.calendar.read), calendarWrite: b(s.calendar.write) }),
    ...(s.contacts === null ? {} : { contactsRead: b(s.contacts.read), contactsWrite: b(s.contacts.write) }),
  };
}

export function passwordStateLine(p: SecretStateView): string {
  if (p.state === 'stored') return `<span data-password="stored">Password stored on ${esc(fmtTime(p.at))}</span>`;
  if (p.state === 'missing') return '<span data-password="missing" class="on">No password stored: Claude cannot use this account.</span>';
  return '<span data-password="unavailable" class="muted">The password’s state is unavailable right now.</span>';
}

function serverList(servers: readonly ProviderServerView[], attr: string): string {
  return `<ul ${attr}>${servers.map((s) => `<li>${esc(s.what)}: <code>${esc(s.host)}</code></li>`).join('')}</ul>`;
}

// ---------------------------------------------------------------------------------------------
// The first step

function chooser(): string {
  return `<div class="cards" id="provider-choices">${PROVIDER_CHOICES.map((c) => `<article class="card" data-choice="${esc(c.key)}">
<h3><a href="/owner/provider-account?new=1&amp;choice=${esc(c.key)}">${esc(c.name)}</a></h3>
<p>${esc(c.about)}</p>
</article>`).join('\n')}</div>
<p class="muted">${esc(PROVIDER_PORTS_TEXT)}</p>`;
}

// ---------------------------------------------------------------------------------------------
// The account form

/** The inputs of the account form. */
function accountInputs(f: ProviderFormView): string {
  const choice = providerChoice(f.choice);
  // Yahoo is offered for mail only; an account that already has another service keeps its fields.
  const mailOnly = f.choice === 'yahoo' && !f.calendar && !f.contacts;
  const icloud = f.kind === 'icloud';
  const identity = textField('label', 'Name (shown on this panel and to Claude)', f.label, { maxlength: 60, required: true, placeholder: 'Second mail' })
    + selectField('tag', 'Kind of account', [{ value: 'personal', text: 'Personal' }, { value: 'work', text: 'Work' }], f.tag)
    + textField('address', 'Email address', f.address, { type: 'email', maxlength: 254, hint: 'Needed for mail.' })
    + textField('user', 'User name (only if it is not the email address)', f.user, { maxlength: 254 })
    + textField('secret', icloud ? 'App-specific password' : 'Password (use an app password)', '', {
      type: 'password', maxlength: 256, required: f.isNew,
      hint: f.isNew ? (choice?.passwordHint ?? 'Use an app password if your provider offers one.') : `${PASSWORD_KEEP_HINT} ${choice?.passwordHint ?? ''}`,
    });
  const services = `<fieldset class="switches"><legend>What this account has</legend>${checkField('mail', 'Mail', f.mail)}${
    mailOnly ? '' : `${checkField('calendar', 'Calendar', f.calendar)}${checkField('contacts', 'Contacts', f.contacts)}`}</fieldset>`;
  if (icloud) {
    return `${identity}${services}
<p class="muted" id="icloud-servers">The servers are Apple’s own and cannot be changed.</p>
<details><summary>More</summary>
${textField('aliases', 'Further addresses of your own', f.aliases, { maxlength: 1200, hint: 'Separate with spaces. Only used to recognise you in calendar invitations.' })}
</details>`;
  }
  const mailServers = `<h3>Mail servers</h3>
${textField('imapHost', 'Incoming mail server (IMAP, port 993)', f.imapHost, { maxlength: 253, placeholder: 'imap.example.org' })}
${textField('smtpHost', 'Outgoing mail server (SMTP)', f.smtpHost, { maxlength: 253, placeholder: 'smtp.example.org' })}
${selectField('smtpPort', 'Port of the outgoing server', [{ value: '465', text: '465 (encrypted from the start)' }, { value: '587', text: '587 (STARTTLS)' }], f.smtpPort)}`;
  const davServers = mailOnly ? '' : `<h3>Calendar and contacts servers</h3>
${textField('calendarRoot', 'Calendar server (CalDAV)', f.calendarRoot, { maxlength: 1024, hint: 'A server name or an https address, such as dav.example.org.' })}
${textField('contactsRoot', 'Contacts server (CardDAV)', f.contactsRoot, { maxlength: 1024, hint: 'A server name or an https address.' })}`;
  const more = `<details><summary>More (rarely needed)</summary>
${textField('aliases', 'Further addresses of your own', f.aliases, { maxlength: 1200, hint: 'Separate with spaces. Only used to recognise you in calendar invitations.' })}
${textField('smtpUser', 'User name for sending, if different', f.smtpUser, { maxlength: 254 })}
${checkField('serverSavesSent', 'The server itself saves a copy of sent mail', f.serverSavesSent, 'Tick only if you see two copies of each email in Sent.')}
${mailOnly ? '' : `${textField('calendarHosts', 'Further calendar server names', f.calendarHosts, { maxlength: 1100, hint: 'Only if the connection check says the server points elsewhere. Up to 4, separated with spaces.' })}
${textField('contactsHosts', 'Further contacts server names', f.contactsHosts, { maxlength: 1100, hint: 'Up to 4, separated with spaces.' })}`}
</details>`;
  return `${identity}${services}
${mailServers}
${davServers}
<p class="muted">${esc(PROVIDER_PORTS_TEXT)} Fields of a service you did not tick are ignored.</p>
${more}`;
}

function accountForm(t: FormTokens, f: ProviderFormView): string {
  return settingsForm(t, 'provider-put', { id: f.id, create: f.isNew ? '1' : '0', part: '', choice: f.choice }, accountInputs(f),
    f.isNew ? 'Review the new account' : 'Review the changes', { id: 'provider-form' });
}

// ---------------------------------------------------------------------------------------------
// The connection check

function folderBlock(t: FormTokens, a: ProviderAccountView, s: ProviderServiceCheckView): string {
  const folders = s.folders ?? [];
  const list = folders.length === 0 ? '<p class="muted">The server listed no folder.</p>'
    : table(['Folder', 'Used as'], folders.map((f) => [
      `<span data-folder>${esc(f.name)}</span>`, f.role === null ? '<span class="muted">an ordinary folder</span>' : esc(roleLabel(f.role)),
    ]), { id: 'check-folders' });
  if (folders.length === 0) return list;
  const missing = FOLDER_ROLES.filter((r) => !folders.some((f) => f.role === r));
  const note = missing.length === 0 ? ''
    : `<p class="warn" id="roles-missing">No folder was found for: ${esc(missing.map(roleLabel).join(', '))}. Choose one below; until then, what needs it is refused.</p>`;
  const selects = FOLDER_ROLES.map((role) => {
    const chosen = Object.prototype.hasOwnProperty.call(a.folders, role) ? a.folders[role] ?? '' : '';
    const found = folders.find((f) => f.role === role)?.name;
    const names = folders.map((f) => f.name);
    if (chosen !== '' && !names.includes(chosen)) names.push(chosen);
    const automatic = chosen !== '' ? 'Let Pyramid find it' : found === undefined ? 'None found' : `Found by itself: ${found}`;
    return `<input type="hidden" name="has.${esc(role)}" value="1">${selectField(`folder.${role}`, roleLabel(role),
      [{ value: '', text: automatic }, ...names.map((n) => ({ value: n, text: n }))], chosen)}`;
  }).join('');
  return `${list}${note}
<h4>Folder for each purpose</h4>
${settingsForm(t, 'provider-put', { id: a.id, create: '0', part: 'folders' }, selects, 'Review the folders', { id: 'folders-form' })}`;
}

function calendarBlock(t: FormTokens, a: ProviderAccountView, s: ProviderServiceCheckView): string {
  const calendars = s.calendars ?? [];
  if (calendars.length === 0) return '<p class="muted">No calendar was found.</p>';
  return table(['Calendar', 'Owner', 'Claude may'], calendars.map((c) => {
    let may: string;
    if (c.readOnly) may = 'only read it (the server allows no changes)';
    else if (!c.shared) may = 'do what the switches above allow';
    else if (a.shared.includes(c.id)) may = `change it ${settingsButton(t, 'provider-shared', { account: a.id, calendar: c.id, on: '0' }, 'Protect it again')}`;
    else may = `only read it ${settingsButton(t, 'provider-shared', { account: a.id, calendar: c.id, on: '1' }, 'Let Claude change it')}`;
    return [`<span data-calendar>${esc(c.name)}</span>`, c.shared ? 'shared by someone else' : 'yours', may];
  }), { id: 'check-calendars' });
}

function bookBlock(t: FormTokens, a: ProviderAccountView, s: ProviderServiceCheckView): string {
  const books = s.books ?? [];
  if (books.length === 0) return '<p class="muted">No address book was found.</p>';
  const items = `<ul id="check-books">${books.map((b) => `<li><span data-book>${esc(b.name)}</span> <code>${esc(b.path)}</code>${b.chosen ? ' <strong>(in use)</strong>' : ''}</li>`).join('')}</ul>`;
  if (books.length === 1 && a.book === null) return items;
  const options = [{ value: '', text: 'Let Pyramid choose the main one' }, ...books.map((b) => ({ value: b.path, text: `${b.name} (${b.path})` }))];
  if (a.book !== null && !books.some((b) => b.path === a.book)) options.push({ value: a.book, text: a.book });
  return `${items}
${settingsForm(t, 'provider-put', { id: a.id, create: '0', part: 'book' }, selectField('book', 'Address book Claude uses', options, a.book ?? ''), 'Review the address book', { id: 'book-form' })}`;
}

function checkResult(t: FormTokens, a: ProviderAccountView, s: ProviderServiceCheckView): string {
  const head = `<h3>${esc(SERVICE_LABEL[s.service] ?? s.service)}</h3>`;
  if (!s.ok) {
    return `<div data-check="${esc(s.service)}" data-ok="0">${head}<p class="danger">${esc(s.problem ?? 'It did not work.')}</p></div>`;
  }
  const what = s.service === 'imap' ? folderBlock(t, a, s) : s.service === 'caldav' ? calendarBlock(t, a, s)
    : s.service === 'carddav' ? bookBlock(t, a, s) : '';
  return `<div data-check="${esc(s.service)}" data-ok="1">${head}<p class="notice">Signed in (${esc(String(Math.max(0, Math.round(s.ms))))} ms).</p>
${what}</div>`;
}

function checkSection(v: ProviderPageView, a: ProviderAccountView): string {
  const button = a.password.state === 'missing' ? `<p class="warn" id="check-no-password">${esc(CHECK_NO_PASSWORD_TEXT)}</p>`
    : `<form method="post" action="${PROVIDER_CHECK_PATH}" id="check-form">${hiddenFields(v, { id: a.id })}<button type="submit">Check the connection</button></form>`;
  let result = '';
  if (v.check !== null) {
    const reasons = v.check.reasons.length === 0 ? ''
      : `<div class="warn" id="check-refused"><ul>${v.check.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`;
    result = `<div id="check-results">${reasons}${v.check.services.map((s) => checkResult(v, a, s)).join('\n')}</div>`;
  }
  return `<h2 id="check">Check the connection</h2>
<p>${esc(CHECK_LEAD)}</p>
${button}
${result}`;
}

// ---------------------------------------------------------------------------------------------
// The stored account

function switchesForm(t: FormTokens, a: ProviderAccountView): string {
  const s = a.switches;
  const groups: string[] = [
    `<fieldset class="switches"><legend>The account</legend>${checkField('enabled', 'On', s.enabled, 'Claude can use this account at all.')}${
      checkField('readOnly', 'Read-only', s.readOnly, 'Nothing can be changed or sent, whatever the boxes below say.')}${
      s.mail === null ? '' : checkField('draftOnly', 'Draft-only', s.draftOnly, 'Emails are always saved as drafts, never sent.')}</fieldset>`,
  ];
  if (s.mail !== null) {
    groups.push(`<fieldset class="switches"><legend>Mail</legend>${checkField('mailRead', 'Read', s.mail.read, 'List folders, search and read mail.')}${
      checkField('mailWrite', 'Write', s.mail.write, 'Save drafts, move, flag, mark read, and move mail to Trash.')}${
      checkField('mailSend', 'Send', s.mail.send, 'Send email. Emails to people not on the send allowlist are saved as drafts instead.')}</fieldset>`);
  }
  if (s.calendar !== null) {
    groups.push(`<fieldset class="switches"><legend>Calendars</legend>${checkField('calendarRead', 'Read', s.calendar.read)}${
      checkField('calendarWrite', 'Change', s.calendar.write)}</fieldset>`);
  }
  if (s.contacts !== null) {
    groups.push(`<fieldset class="switches"><legend>Contacts</legend>${checkField('contactsRead', 'Read', s.contacts.read)}${
      checkField('contactsWrite', 'Change', s.contacts.write)}</fieldset>`);
  }
  return settingsForm(t, 'account-switches', { account: a.id }, groups.join(''), 'Review the switches', { id: 'provider-switches-form' });
}

function choicesSection(t: FormTokens, a: ProviderAccountView): string {
  const parts: string[] = [];
  const folders = Object.entries(a.folders);
  if (folders.length > 0) {
    parts.push(`<h2>Folders you chose</h2>
<ul id="chosen-folders">${folders.map(([role, name]) => `<li>${esc(roleLabel(role))}: <code>${esc(name)}</code> ${
      settingsForm(t, 'provider-put', { id: a.id, create: '0', part: 'folders', [`has.${role}`]: '1', [`folder.${role}`]: '' }, '', 'Let Pyramid find it', { inline: true })}</li>`).join('')}</ul>`);
  }
  if (a.book !== null) {
    parts.push(`<h2>Address book you chose</h2>
<p id="chosen-book"><code>${esc(a.book)}</code> ${settingsForm(t, 'provider-put', { id: a.id, create: '0', part: 'book', book: '' }, '', 'Let Pyramid choose', { inline: true })}</p>`);
  }
  if (a.switches.calendar !== null) {
    const shared = a.shared.length === 0 ? '<p class="muted" id="shared-calendars">None: calendars that others share with this account can only be read.</p>'
      : `<ul id="shared-calendars">${a.shared.map((c) => `<li><code>${esc(c)}</code> ${settingsButton(t, 'provider-shared', { account: a.id, calendar: c, on: '0' }, 'Remove')}</li>`).join('')}</ul>`;
    parts.push(`<h2>Shared calendars Claude may change</h2>
${shared}
<p class="muted">To add one, check the connection above: each shared calendar has a button there.</p>`);
  }
  return parts.join('\n');
}

function accountBody(v: ProviderPageView, a: ProviderAccountView, f: ProviderFormView): string {
  const limits = `<h2>Daily limits of this account</h2>
${settingsForm(v, 'caps-set', { scope: a.id }, capInputs(a.caps, v.capActions, 'Empty: no limit of its own (the global limits still apply).'), 'Review the limits')}`;
  const own = a.caps;
  const ownCaps = Object.keys(own).length === 0 ? ''
    : `<p class="muted" id="own-caps">Its own limits now: ${Object.entries(own).map(([k, n]) => `${esc(capLabel(k))}: ${esc(String(n))}`).join(', ')}.</p>`;
  const toggle = a.switches.enabled
    ? settingsButton(v, 'account-switches', { account: a.id, ...providerSwitchFields(a.switches, false) }, 'Switch off')
    : settingsButton(v, 'account-switches', { account: a.id, ...providerSwitchFields(a.switches, true) }, 'Switch on');
  return `<div class="panel" id="account-summary">
<p class="sub"><code>${esc(a.id)}</code> · ${a.kind === 'icloud' ? 'another Apple Account' : 'another provider'}</p>
<p data-switches>${esc(providerSwitchesSummary(a.switches))}</p>
<p>${passwordStateLine(a.password)}</p>
<p>The password is sent only to:</p>
${serverList(a.servers, 'id="account-servers"')}
${a.mailFilter === null ? '' : `<p data-filter="${esc(a.id)}">${mailFilterLine(a.id, a.mailFilter)}</p>`}
<div class="actions">${toggle}</div>
</div>
${checkSection(v, a)}
<h2>What Claude may do</h2>
${switchesForm(v, a)}
<h2>Servers and password</h2>
${accountForm(v, f)}
${choicesSection(v, a)}
${a.switches.mail === null ? '' : `${allowlistSection(v, a)}
<p class="muted">${esc(COMBINED_FOLDER_TEXT)}</p>`}
${limits}
${ownCaps}
<h2>Remove this account</h2>
<p>${esc(REMOVE_PROVIDER_TEXT)}</p>
${settingsButton(v, 'provider-remove', { account: a.id }, 'Remove this account')}`;
}

export function providerAccountPage(v: ProviderPageView, nonce: string): string {
  const back = '<p><a href="/owner/accounts">Back to the accounts</a></p>';
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${v.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>\n`;
  const banners = `${tokenKeyBanner(v.tokenKeyMissing)}${v.settingsOff ? `<p class="warn" id="provider-off">${esc(PROVIDER_OFF_TEXT)}</p>\n` : ''}${problems}`;
  const refused = v.reasons.length === 0 ? ''
    : `<div class="warn" id="provider-refused"><p><strong>${esc(PROVIDER_REFUSED_TEXT)}</strong></p><ul>${v.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>\n`;
  if (v.mode === 'choose') {
    return ownerShell('accounts', 'Add an account at another provider', PROVIDER_LEAD, v, nonce, `${banners}${v.settingsOff ? '' : chooser()}\n${back}`);
  }
  if (v.mode === 'new') {
    const name = v.form === null ? '' : providerChoice(v.form.choice)?.name ?? '';
    const body = v.form === null || v.settingsOff ? ''
      : `${accountForm(v, v.form)}
<p class="muted">Next you check where the password goes and what Claude may do, type the password once more and confirm with your passkey. A new account starts with everything you ticked switched on; emails to people who are not on the send allowlist (Policy page) are saved as drafts.</p>`;
    return ownerShell('accounts', `Add an account: ${name}`, PROVIDER_LEAD, v, nonce,
      `${banners}${refused}${body}\n<p><a href="/owner/provider-account?new=1">Choose another provider</a></p>\n${back}`);
  }
  if (v.account === null || v.form === null) {
    return ownerShell('accounts', 'Account', '', v, nonce, `${banners}<p class="warn" id="account-unavailable">${esc(PROVIDER_UNAVAILABLE_TEXT)}</p>\n${back}`);
  }
  return ownerShell('accounts', v.account.label, 'Change this account. Each change is shown to you before it is saved.', v, nonce,
    `${banners}${refused}${accountBody(v, v.account, v.form)}\n${back}`);
}

// ---------------------------------------------------------------------------------------------
// The confirm page's part

const FILTER_WORDS: Readonly<Record<'on' | 'off' | 'unreadable' | 'unavailable', string>> = Object.freeze({
  on: 'The mail filter applies to this account: Claude does not see the mail it catches.',
  off: 'No mail filter applies to this account: Claude will see all the mail it may read there. To filter it, open the Mail filter page and tick a category or add a rule, for all accounts or for this one.',
  unreadable: 'The mail filter’s settings cannot be read, so Claude reads no mail of this account until that is undone.',
  unavailable: 'Which mail filter applies cannot be worked out just now.',
});

export function providerPlanSection(p: ProviderPlanPreview | null | undefined): string {
  if (p === undefined || p === null) return '';
  const servers = p.servers === null ? '' : `<p class="big" id="plan-servers-lead">${esc(p.serversLead)}</p>
${serverList(p.servers, 'id="plan-servers"')}`;
  const may = p.may.length === 0 ? '' : `<h3>What Claude may do with it</h3>
<ul id="plan-may">${p.may.map((m) => `<li>${esc(m)}</li>`).join('')}</ul>`;
  const which = p.filter === 'on' ? (p.filterOwn === true ? ' These are this account’s own filter settings.' : ' These are the filter settings for all accounts.') : '';
  const filter = p.filter === null ? ''
    : `<p class="${p.filter === 'on' ? 'notice' : 'warn'}" id="plan-filter" data-filter-state="${esc(p.filter)}">${esc(FILTER_WORDS[p.filter])}${esc(which)}</p>`;
  return `<h2>${esc(p.heading)}</h2>
<p id="plan-provider-note">${esc(p.note)}</p>
${servers}
${may}
${filter}
${p.warnings.map((w) => `<p class="warn" data-provider-warning>${esc(w)}</p>`).join('\n')}
`;
}
