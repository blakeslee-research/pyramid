// Changes (GET /owner/changes): the change log of the panel settings, newest first and 25 at a time (who-what-when in plain
// words; only the owner can change settings, so "who" is always you), a readable diff of one change, and undo. Undo is never
// offered for the oldest kept revision (the state object keeps the newest 200). Also the confirm page every settings change
// goes through (planPage: exactly what will change, whether it lets Claude do more, the change code; a change that lets
// Claude do more is confirmed with the passkey) and the page of a change that cannot be made. Pure functions of their view
// models; every value is escaped; the passkey request options travel in an escaped data-* attribute.
import { RESTORE_APPLY_PATH } from '../settings-form';
import { esc, fmtTime, hiddenFields, json, ownerShell, relTime, settingsButton, SETTINGS_APPLY_PATH, table, textField } from './layout';
import { providerPlanSection } from './provider-account';
import { RESTORE_PASSKEY_TEXT, restoreSections } from './restore';
import { previewBlock } from './tools';
import { webPlanSection } from './web-tools';
import type { ChangeLineView, ChangesView, PlanRefusedView, PlanView, ToolPlanPreview } from './types';

export const CHANGES_UNAVAILABLE_TEXT = 'The change log could not be read just now. Reload the page to try again.';
export const CHANGES_EMPTY_TEXT = 'No change has been made on the panel yet.';
export const DIFF_UNAVAILABLE_TEXT = 'The details of this change could not be worked out (the revision before it is no longer kept, or could not be read).';
export const WIDEN_TEXT = 'This change lets Claude do more. Confirm it with your passkey.';
export const NARROW_TEXT = 'This change only restricts what Claude may do, so no passkey is needed.';
export const CEILING_NARROW_TEXT = 'This change has no effect on what Claude may do while a deployment variable in wrangler.jsonc (OUTBOUND_ALLOWLIST for recipients, CALENDAR_WRITE_SHARED for shared calendars) leaves out what it adds, so no passkey is needed. If that variable is later widened or deleted, these entries take effect:';
export const CEILING_KEPT_TEXT = 'Not in effect while a deployment variable in wrangler.jsonc (OUTBOUND_ALLOWLIST or CALENDAR_WRITE_SHARED) leaves them out:';
/** On the confirm page of a tool or preset change when the planned tool list could not be worked out: no preview is shown. */
export const PREVIEW_UNAVAILABLE_TEXT = 'The preview cannot be shown just now, so what Claude will see is not listed here. The lines above still show exactly what changes.';
export const SECRET_AGAIN_TEXT ='For your safety Pyramid never shows a secret back to you. Paste the client secret once more to confirm it.';

/** S4: the same, for a web tool's key. */
export const KEY_AGAIN_TEXT = 'For your safety Pyramid never shows a key back to you. Paste the key once more to confirm it.';

/** S5a: the same, for an account's password and iCloud's app-specific password. */
export const PASSWORD_AGAIN_TEXT = 'For your safety Pyramid never shows a password back to you. Type the password once more to confirm it.';

/** Above the confirm button when the lines do not show everything the change does (PlanView.unlisted). */
export function unlistedText(n: number): string {
  const one = n === 1;
  return `This also changes ${n} other ${one ? 'setting' : 'settings'} that ${one ? 'is' : 'are'} not listed here. Saving saves ${one ? 'it' : 'them'} too. If you did not expect that, cancel.`;
}
/** S5a: the same, for an account that signs in with a password. */
export const PASSWORD_REMOVAL_TEXT = 'After you save, one more step follows: Pyramid deletes this account’s stored password, its daily counters and the data it cached for it.';

/** On the confirm page of an account's removal (PlanView.removal). */
export function removalFollowsText(provider: 'google' | 'microsoft' | null): string {
  return `After you save, one more step follows: Pyramid deletes this account’s stored sign-in, its daily counters and the data it cached for it${provider === 'google' ? ', and withdraws the sign-in at Google' : ''}.`;
}

/** "Before → after" lines as a table; an empty list says there is no visible difference. */
export function linesTable(lines: readonly ChangeLineView[], id: string): string {
  if (lines.length === 0) return `<p class="muted" id="${esc(id)}">No visible difference.</p>`;
  const cell = (s: string | null, cls: string): string => (s === null ? '<span class="muted">(none)</span>' : `<span class="${cls}">${esc(s)}</span>`);
  return `<div class="tw diff"><table class="stack" id="${esc(id)}"><thead><tr><th>What</th><th>Before</th><th>After</th></tr></thead><tbody>${lines.map((l) => `<tr><td data-label="What">${esc(l.what)}</td><td data-label="Before" class="before">${cell(l.before, 'before')}</td><td data-label="After" class="after">${cell(l.after, 'after')}</td></tr>`).join('')}</tbody></table></div>`;
}

function changesHref(before: number | null, rev: number | null): string {
  const q = new URLSearchParams();
  if (before !== null) q.set('before', String(before));
  if (rev !== null) q.set('rev', String(rev));
  const s = q.toString();
  return s === '' ? '/owner/changes' : `/owner/changes?${s}`;
}

export function changesPage(v: ChangesView, nonce: string): string {
  let list: string;
  if (v.rows === null) list = `<p class="warn" id="changes-unavailable">${esc(CHANGES_UNAVAILABLE_TEXT)}</p>`;
  else if (v.rows.length === 0) list = `<div class="empty" id="changes-empty">${esc(CHANGES_EMPTY_TEXT)}</div>`;
  else {
    list = table(['When', 'What changed', ''], v.rows.map((r) => {
      const when = `${esc(fmtTime(r.at))}${relTime(v.now, r.at) !== '' ? ` <span class="muted">(${esc(relTime(v.now, r.at))})</span>` : ''}`;
      const what = `${esc(r.summary)}${r.undoOf !== null ? ` <span class="muted">(undid change ${esc(String(r.undoOf))})</span>` : ''} <span class="muted mono">#${esc(String(r.rev))}</span>`;
      const details = `<a href="${esc(changesHref(v.page.before, r.rev))}">Details</a>`;
      const undo = r.canUndo ? settingsButton(v, 'undo', { rev: String(r.rev) }, r.head ? 'Undo' : 'Go back to before this change') : '';
      return [when, what, `${details} ${undo}`];
    }), { id: 'changes' });
  }
  const pager = v.rows === null ? '' : `<div class="pager">${v.page.before !== null ? '<a href="/owner/changes">Newest changes</a>' : '<span></span>'}${v.page.older !== null ? `<a href="${esc(changesHref(v.page.older, null))}">Older changes</a>` : '<span></span>'}</div>`;
  let selected = '';
  if (v.selected !== null) {
    const s = v.selected;
    selected = `<h2 id="change-details">Change #${esc(String(s.rev))}</h2>
<p>${esc(fmtTime(s.at))}: ${esc(s.summary)}</p>
${s.lines === null ? `<p class="muted" id="diff-unavailable">${esc(DIFF_UNAVAILABLE_TEXT)}</p>` : linesTable(s.lines, 'diff')}`;
  }
  const lead = 'Every change made on this panel, newest first. Each takes effect from Claude’s next request. “Undo” shows you what it will change before anything is saved. On an older change the button goes back to how things were before that change, which also takes back every change made after it.';
  const body = `${list}
${pager}
${selected}
<p class="muted">Pyramid keeps the newest 200 changes. The oldest kept change cannot be undone.</p>`;
  return ownerShell('changes', 'Changes', lead, v, nonce, body);
}

/** S3: what Claude will see once a tool or preset change is saved: the planned name, title, description and input schema. */
function toolPreviewSection(p: ToolPlanPreview | null | undefined): string {
  if (p === undefined || p === null) return '';
  return `<h2>After this change</h2>
<p id="plan-preview-note">${esc(p.heading)}: ${esc(p.note)}</p>
${p.after === null ? '' : previewBlock(p.after, 'plan-preview')}
`;
}

/** The confirm page of a change: what will change, whether it lets Claude do more, and the form that saves it. */
export function planPage(v: PlanView, nonce: string): string {
  // S5b: a restore is always confirmed with the passkey, and has its own check page (./restore) above the same form.
  const restore = v.restore;
  const widen = restore !== undefined || v.direction === 'widen';
  const message = v.message === null ? '' : `<p class="warn" id="plan-message">${esc(v.message)}</p>\n`;
  // Since the S2 fix pass (A-1) an addition a deployment ceiling keeps out is 'widen' (the classifier lifts every ceiling),
  // so it shows the passkey text plus the plain note below; the narrow-with-kept-entries wording stays only as a defence.
  const kept = v.ceilingKept ?? [];
  const keptCodes = kept.map((x) => `<code>${esc(x)}</code>`).join(' ');
  const direction = widen
    ? `<p class="warn" id="plan-direction" data-direction="widen">${esc(v.widenText ?? WIDEN_TEXT)}</p>${kept.length === 0 ? '' : `\n<p class="muted" id="plan-ceiling">${esc(CEILING_KEPT_TEXT)} ${keptCodes}</p>`}`
    : kept.length === 0 ? `<p class="notice" id="plan-direction" data-direction="narrow">${esc(NARROW_TEXT)}</p>`
      : `<p class="warn" id="plan-direction" data-direction="narrow" data-reason="ceiling">${esc(CEILING_NARROW_TEXT)} ${keptCodes}</p>`;
  // S4: a web tool's key is asked under its own name, and may be longer than a client secret.
  // S5a: a password is asked under its own name too.
  const isPassword = v.provider !== undefined && v.provider !== null;
  const isKey = !isPassword && v.secretLabel !== undefined;
  const again = isPassword ? PASSWORD_AGAIN_TEXT : isKey ? KEY_AGAIN_TEXT : SECRET_AGAIN_TEXT;
  const secret = v.secretAgain ? `<p>${esc(again)}</p>${textField('secret', v.secretLabel ?? 'Client secret', '', { type: 'password', maxlength: isPassword ? 256 : isKey ? 2048 : 512, required: true })}` : '';
  const unlistedCount = typeof v.unlisted === 'number' && Number.isSafeInteger(v.unlisted) && v.unlisted > 0 ? v.unlisted : 0;
  const unlisted = unlistedCount === 0 ? '' : `<p class="warn" id="plan-unlisted" data-unlisted="${esc(String(unlistedCount))}">${esc(unlistedText(unlistedCount))}</p>\n`;
  const removal = v.removal === undefined || v.removal === null ? ''
    : `<p id="plan-removal">${esc(v.removal.password === true ? PASSWORD_REMOVAL_TEXT : removalFollowsText(v.removal.provider))}</p>\n`;
  const stepUpAttr = widen ? ` data-stepup="${esc(json(v.stepUp))}"` : '';
  const stepUpField = widen ? '<input type="hidden" name="stepup" value="">' : '';
  // S5b: a restore's file travels with the confirm form (multipart, no script) to its own route.
  const upload = v.file;
  const posted: Record<string, string> = { ...v.fields, hash: v.hash };
  if (upload !== undefined) delete posted.file;
  const target = upload === undefined ? `action="${SETTINGS_APPLY_PATH}"` : `action="${RESTORE_APPLY_PATH}" enctype="multipart/form-data"`;
  const fileField = upload === undefined ? '' : `<input type="hidden" name="file" value="${esc(upload)}">`;
  const button = restore !== undefined ? 'Confirm with passkey and restore' : widen ? 'Confirm with passkey and save' : 'Save this change';
  const form = `<form method="post" ${target} id="confirm-change"${stepUpAttr}>${hiddenFields(v, posted)}${stepUpField}${fileField}${secret}<button type="submit">${button}</button></form>
<p id="stepup-status" class="status" role="status" aria-live="polite"></p>`;
  const warnings = (v.warnings ?? []).map((w) => `<div class="warn" data-plan-warning><p>${esc(w.text)}</p>${w.items === undefined || w.items.length === 0 ? '' : `<ul>${w.items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>`}</div>\n`).join('');
  const what = restore === undefined
    ? `<p class="big" id="plan-summary">${esc(v.summary)}</p>
${direction}
${warnings}<h2>Exactly what changes</h2>
${linesTable(v.lines, 'plan-lines')}`
    : `${restoreSections(restore, v.summary, v.lines, linesTable)}
${warnings}${kept.length === 0 ? '' : `<p class="muted" id="plan-ceiling">${esc(CEILING_KEPT_TEXT)} ${keptCodes}</p>\n`}<p class="warn" id="plan-direction" data-direction="widen">${esc(RESTORE_PASSKEY_TEXT)}</p>`;
  const body = `${message}${what}
${toolPreviewSection(v.preview)}${webPlanSection(v.web)}${providerPlanSection(v.provider)}${unlisted}${removal}${form}
<p><a href="${esc(v.back)}">Cancel: change nothing</a></p>
<p class="muted">Change code <code id="plan-hash">${esc(v.hash)}</code>. ${widen ? 'Your passkey confirms exactly this change: if anything else changes in the meantime, you are asked again.' : 'If someone else changes the settings in the meantime, you are shown the new difference first.'}</p>`;
  return ownerShell(v.section, 'Check this change', 'Nothing has been saved yet.', v, nonce, body);
}

/** A change that cannot be made: the reasons, and the way back. */
export function planRefusedPage(v: PlanRefusedView, nonce: string): string {
  const body = `<div class="warn" id="plan-refused"><p><strong>Nothing was changed.</strong></p><ul>${v.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>
<p><a href="${esc(v.back)}">Back</a></p>`;
  return ownerShell(v.section, 'This change cannot be made', '', v, nonce, body);
}
