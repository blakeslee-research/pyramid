// The check page of a restore (POST /owner/settings/restore): the part of the confirm page (./changes planPage) that a settings
// file has instead of the ordinary "what changes" table. Top to bottom: who made the file, that it replaces all settings, what
// gets looser (red; in the order given, the removed mail filter rules first), what is removed or tightened, what has to be
// typed again, and every changed line. A restore is always confirmed with the passkey.
//
// Nothing is cut, shortened or folded away: a change must have no place to hide. Names, addresses and rules come from the
// uploaded file and are untrusted: EVERY value is escaped. The page holds no link that would lead away from it before the
// owner has decided. Pure function of its view model.
import { badge, esc, fmtTime } from './layout';
import type { ChangeLineView, PlanWarning, RestorePlanView } from './types';

// ---------------------------------------------------------------------------------------------
// Fixed texts

export const RESTORE_OWN_TEXT = 'Made by this Pyramid, and not changed since.';
export const RESTORE_OTHER_TEXT = 'This file was not made by this Pyramid, or was changed since. Check every line below before you confirm.';
export const RESTORE_UNKNOWN_TEXT = 'Pyramid cannot tell whether this file was made here and left unchanged, because the deployment secret LINKED_TOKEN_KEY is missing. Check every line below before you confirm.';
export const RESTORE_REPLACES_HEADING = 'This replaces all your settings';
export const RESTORE_REPLACES_TEXT = 'What you have now is replaced by what the file holds. Nothing has been saved yet, and after saving you can undo the restore on the Changes page.';
export const RESTORE_KEPT_TEXT = 'The file says nothing about these, so they stay as they are:';
export const RESTORE_LOOSER_HEADING = 'What gets looser';
export const RESTORE_NOTHING_LOOSER_TEXT = 'Nothing in this file lets Claude do more than it may now.';
export const RESTORE_LOOSER_UNNAMED_TEXT = 'The passkey check counts these parts as letting Claude do more. Read their lines under “Every changed setting”:';
export const RESTORE_TIGHTER_HEADING = 'What is removed or tightened';
export const RESTORE_TIGHTER_NONE_TEXT = 'Nothing is removed or tightened.';
export const RESTORE_NEEDS_HEADING = 'What you must type again';
export const RESTORE_NEEDS_TEXT = 'A settings file never holds a password, key or sign-in. These will not work until you type it or sign in; after restoring, the Settings page lists them under “Still needed”, each with a link:';
export const RESTORE_NEEDS_NONE_TEXT = 'Nothing has to be typed again.';
export const RESTORE_STORED_TEXT = 'These will use a password, key or sign-in that is already stored here:';
export const RESTORE_LINES_HEADING = 'Every changed setting';
export const RESTORE_PASSKEY_TEXT = 'A restore is always confirmed with your passkey.';

// ---------------------------------------------------------------------------------------------

function list(id: string, items: readonly string[]): string {
  return `<ul id="${esc(id)}">${items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>`;
}

/** The sentences of one of the two lists, each with every one of its items. */
function warnings(all: readonly PlanWarning[]): string {
  return all.map((w) => `<div data-restore-warning><p>${esc(w.text)}</p>${
    w.items === undefined || w.items.length === 0 ? '' : `<ul>${w.items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>`}</div>`).join('\n');
}

/** What the file says about itself; for a file that is not this Pyramid's own it is a claim, and worded as one. */
function madeSection(r: RestorePlanView): string {
  const m = r.made;
  const facts = [
    m.at === null ? null : `on ${fmtTime(m.at)}`,
    m.hostname === null ? null : `at ${m.hostname}`,
    m.revision === null ? null : `at change #${m.revision}`,
  ].filter((x): x is string => x !== null).join(', ');
  if (r.mark === 'own') {
    return `<p class="notice" id="restore-made" data-mark="own">${esc(RESTORE_OWN_TEXT)}${facts === '' ? '' : ` <span data-made>It was made ${esc(facts)}.</span>`}</p>`;
  }
  const text = r.mark === 'other' ? RESTORE_OTHER_TEXT : RESTORE_UNKNOWN_TEXT;
  return `<p class="warn" id="restore-made" data-mark="${r.mark === 'other' ? 'other' : 'unknown'}"><strong>${esc(text)}</strong>${
    facts === '' ? '' : ` <span data-made>The file says it was made ${esc(facts)}.</span>`}</p>`;
}

function looserSection(r: RestorePlanView): string {
  let body: string;
  if (r.looser.length > 0) body = `<div class="danger" id="restore-looser">${warnings(r.looser)}</div>`;
  else {
    // "Nothing" is said only when the classifier agrees for every part.
    const widened = r.parts.filter((p) => p.verdict === 'widen').map((p) => p.title);
    body = widened.length === 0 ? `<p class="notice" id="restore-looser">${esc(RESTORE_NOTHING_LOOSER_TEXT)}</p>`
      : `<div class="danger" id="restore-looser"><p>${esc(RESTORE_LOOSER_UNNAMED_TEXT)}</p>${list('restore-looser-parts', widened)}</div>`;
  }
  return `<h2>${esc(RESTORE_LOOSER_HEADING)}</h2>\n${body}`;
}

function tighterSection(r: RestorePlanView): string {
  const body = r.tighter.length === 0 ? `<p class="muted" id="restore-tighter">${esc(RESTORE_TIGHTER_NONE_TEXT)}</p>`
    : `<div id="restore-tighter">${warnings(r.tighter)}</div>`;
  return `<h2>${esc(RESTORE_TIGHTER_HEADING)}</h2>\n${body}`;
}

function needsSection(r: RestorePlanView): string {
  // Text only: a link here would leave the check page.
  const needs = r.needs.length === 0 ? `<p class="muted" id="restore-needs">${esc(RESTORE_NEEDS_NONE_TEXT)}</p>`
    : `<p>${esc(RESTORE_NEEDS_TEXT)}</p>\n${list('restore-needs', r.needs.map((n) => n.text))}`;
  const stored = r.usesStored.length === 0 ? '' : `\n<p>${esc(RESTORE_STORED_TEXT)}</p>\n${list('restore-stored', r.usesStored)}`;
  return `<h2>${esc(RESTORE_NEEDS_HEADING)}</h2>\n${needs}${stored}`;
}

type LinesTable = (lines: readonly ChangeLineView[], id: string) => string;

/** `all`: the plan's own lines, shown when the view has no parts, so that the page never lists nothing by mistake. */
function linesSection(r: RestorePlanView, all: readonly ChangeLineView[], linesTable: LinesTable): string {
  const parts = r.parts.length === 0 ? linesTable(all, 'plan-lines') : r.parts.map((p) => {
    const verdict = p.verdict === 'widen' ? badge('attention', 'Lets Claude do more') : badge('ok', 'Does not let Claude do more');
    return `<h3 data-part="${esc(p.name)}" data-verdict="${p.verdict === 'widen' ? 'widen' : 'narrow'}">${esc(p.title)} ${verdict}</h3>
${linesTable(p.lines, `restore-lines-${p.name}`)}`;
  }).join('\n');
  return `<h2>${esc(RESTORE_LINES_HEADING)}</h2>\n${parts}`;
}

/** Everything between the top of the check page and its confirm form. */
export function restoreSections(r: RestorePlanView, summary: string, all: readonly ChangeLineView[], linesTable: LinesTable): string {
  const kept = r.kept.length === 0 ? '' : `\n<p>${esc(RESTORE_KEPT_TEXT)}</p>\n${list('restore-kept', r.kept)}`;
  return `${madeSection(r)}
<h2>${esc(RESTORE_REPLACES_HEADING)}</h2>
<p class="big" id="plan-summary">${esc(summary)}</p>
<p>${esc(RESTORE_REPLACES_TEXT)}</p>${kept}
${looserSection(r)}
${tighterSection(r)}
${needsSection(r)}
${linesSection(r, all, linesTable)}`;
}
