// Policy (GET /owner/policy): the rules for every account. The global send allowlist (an email to anyone else is saved as a
// draft), the accounts with their own narrower lists, the daily limits, and the shared calendars Claude may change. Adding
// to a list or raising a limit lets Claude do more, so the confirm page asks for the passkey; removing or lowering does not
// (the settings code decides which, never this page). Pure function of its view model; every value is escaped.
import { capLabel, esc, ownerShell, settingsButton, settingsForm, table, textField, type FormTokens } from './layout';
import type { PolicyView } from './types';

export const POLICY_UNMANAGED_TEXT = 'These rules come from the deployment today. Your first change here copies them into the panel; from then on the panel manages them.';
export const ALLOWLIST_EMPTY_TEXT = 'Empty: every email Claude writes is saved as a draft.';
export const UNAVAILABLE_PART_TEXT = 'unavailable right now';

export const RECIPIENTS_CEILING_TEXT = 'The deployment variable OUTBOUND_ALLOWLIST (set in wrangler.jsonc) also limits who Claude may send to: an address counts only if it is on this list and on that one. To drop that limit, delete OUTBOUND_ALLOWLIST from wrangler.jsonc and redeploy.';
export const RECIPIENTS_CEILING_EMPTY_TEXT = 'The deployment variable OUTBOUND_ALLOWLIST (set in wrangler.jsonc) is set and empty, so Claude may send to no one, whatever this list holds: every email is saved as a draft. To let this list decide, delete OUTBOUND_ALLOWLIST from wrangler.jsonc and redeploy; until you do, that limit stays in force.';
export const CALENDARS_CEILING_TEXT = 'The deployment variable CALENDAR_WRITE_SHARED (set in wrangler.jsonc) also limits the shared calendars Claude may change: a calendar counts only if it is on this list and on that one. To drop that limit, delete CALENDAR_WRITE_SHARED from wrangler.jsonc and redeploy.';
export const CALENDARS_CEILING_EMPTY_TEXT = 'The deployment variable CALENDAR_WRITE_SHARED (set in wrangler.jsonc) is set and empty, so Claude may change no shared calendar, whatever this list holds. To let this list decide, delete CALENDAR_WRITE_SHARED from wrangler.jsonc and redeploy; until you do, that limit stays in force.';
export const CEILING_OUTSIDE_TEXT = 'Not in effect while that variable stands:';

function unavailable(id: string): string {
  return `<p class="muted" id="${esc(id)}">${esc(UNAVAILABLE_PART_TEXT)}</p>`;
}

function allowlistPart(t: FormTokens, list: readonly string[] | null): string {
  if (list === null) return unavailable('allowlist-unavailable');
  const items = list.length === 0 ? `<p class="muted" id="allowlist">${esc(ALLOWLIST_EMPTY_TEXT)}</p>`
    : `<ul id="allowlist">${list.map((a) => `<li><code>${esc(a)}</code> ${settingsButton(t, 'allow-remove', { scope: 'global', address: a }, 'Remove')}</li>`).join('')}</ul>`;
  return `${items}
${settingsForm(t, 'allow-add', { scope: 'global' }, textField('addresses', 'Add addresses', '', { maxlength: 1200, hint: 'Separate several with spaces or commas. Adding lets Claude send to more people, so it asks for your passkey.' }), 'Review the addition', { id: 'allowlist-add' })}`;
}

function accountListsPart(v: PolicyView): string {
  if (v.accounts === null) return unavailable('account-lists-unavailable');
  const own = v.accounts.filter((a) => a.allowlist !== null || Object.keys(a.caps).length > 0);
  if (own.length === 0) return '<p class="muted" id="account-lists">No account has its own list or limits.</p>';
  return table(['Account', 'Its own send list', 'Its own daily limits', ''], own.map((a) => [
    `${esc(a.label)} <span class="muted mono">${esc(a.id)}</span>`,
    a.allowlist === null ? '<span class="muted">uses the global list</span>' : a.allowlist.length === 0 ? 'empty (drafts only)' : a.allowlist.map((x) => `<code>${esc(x)}</code>`).join(' '),
    Object.keys(a.caps).length === 0 ? '<span class="muted">none of its own</span>' : Object.entries(a.caps).map(([k, n]) => `${esc(capLabel(k))}: ${esc(String(n))}`).join('<br>'),
    `<a href="/owner/account?id=${esc(encodeURIComponent(a.id))}">Change</a>`,
  ]), { id: 'account-lists' });
}

function capsPart(v: PolicyView): string {
  if (v.caps === null) return unavailable('caps-unavailable');
  const caps = v.caps;
  const inputs = v.capActions.map((a) => textField(`cap-${a}`, capLabel(a), Object.prototype.hasOwnProperty.call(caps, a) ? String(caps[a]) : '', {
    type: 'number', min: 0, max: 5000, hint: 'Empty: no limit. 0: not allowed at all.',
  })).join('');
  const deployment = Object.entries(v.deploymentCaps).filter(([, n]) => n !== null);
  const fromDeployment = deployment.length === 0 ? ''
    : `<p class="muted" id="deployment-caps">The deployment also limits: ${deployment.map(([k, n]) => `${esc(capLabel(k))}: ${esc(String(n))}`).join(', ')}. The lower limit always wins.</p>`;
  return `${settingsForm(v, 'caps-set', { scope: 'global' }, inputs, 'Review the limits', { id: 'caps-form' })}
${fromDeployment}`;
}

function calendarsPart(t: FormTokens, list: readonly string[] | null): string {
  if (list === null) return unavailable('calendars-unavailable');
  const items = list.length === 0 ? '<p class="muted" id="calendars">None: Claude may change only your own calendars.</p>'
    : `<ul id="calendars">${list.map((c) => `<li><code>${esc(c)}</code> ${settingsButton(t, 'calendar-remove', { calendar: c }, 'Remove')}</li>`).join('')}</ul>`;
  return `${items}
${settingsForm(t, 'calendar-add', {}, textField('calendar', 'Add a shared calendar', '', { maxlength: 1500, hint: 'The calendar’s id as Claude reports it (it starts with k1.).' }), 'Review the addition', { id: 'calendar-add' })}`;
}

/**
 * What a deployment ceiling does to a panel list, in plain words, so that a list entry never silently has no effect:
 * nothing when the variable is not set; else the rule, and the listed entries the ceiling keeps out.
 */
function ceilingPart(id: string, ceiling: readonly string[] | null | undefined, list: readonly string[] | null, text: string, emptyText: string): string {
  if (ceiling === null || ceiling === undefined) return '';
  if (ceiling.length === 0) return `<p class="warn" id="${esc(id)}">${esc(emptyText)}</p>`;
  const outside = (list ?? []).filter((x) => !ceiling.includes(x));
  const tail = outside.length === 0 ? '' : ` ${esc(CEILING_OUTSIDE_TEXT)} ${outside.map((x) => `<code>${esc(x)}</code>`).join(' ')}`;
  return `<p class="${outside.length === 0 ? 'muted' : 'warn'}" id="${esc(id)}">${esc(text)}${tail}</p>`;
}

export function policyPage(v: PolicyView, nonce: string): string {
  const problems = v.problems.length === 0 ? ''
    : `<div class="warn" id="settings-problems"><strong>Settings problems:</strong><ul>${v.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul></div>\n`;
  const body = `${problems}${v.managed ? '' : `<p class="notice" id="policy-unmanaged">${esc(POLICY_UNMANAGED_TEXT)}</p>\n`}<h2>Who Claude may send email to</h2>
<p>Claude sends an email only when every recipient is on this list. Otherwise the email is saved as a draft for you to check and send yourself.</p>
${allowlistPart(v, v.allowlist)}
${ceilingPart('allowlist-ceiling', v.ceilings?.recipients, v.allowlist, RECIPIENTS_CEILING_TEXT, RECIPIENTS_CEILING_EMPTY_TEXT)}
<h3>Accounts with their own rules</h3>
${accountListsPart(v)}
<h2>Daily limits</h2>
<p>How much Claude may do per day, counted per UTC day across all accounts. A limit here is one total for all of them together; an account can also have its own limit on its page.</p>
${capsPart(v)}
<h2>Shared calendars Claude may change</h2>
<p class="muted">This list is for your iCloud account’s calendars. An account at another provider has its own list on its page.</p>
${calendarsPart(v, v.sharedCalendars)}
${ceilingPart('calendars-ceiling', v.ceilings?.calendars, v.sharedCalendars, CALENDARS_CEILING_TEXT, CALENDARS_CEILING_EMPTY_TEXT)}`;
  return ownerShell('policy', 'Policy', 'The rules for every account: who Claude may email, how much it may do per day, and which shared calendars it may change.', v, nonce, body);
}
