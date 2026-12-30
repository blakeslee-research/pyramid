// The S3 fix pass of the owner panel (writer C), end to end and from the view models:
//  C-1  a preset the read switched off is listed on the Tools page and can be removed; a built-in whose own text could not be used
//       is listed with a link to its editor
//  C-2  a refused tool name, tool description or preset form shows the EDITOR again with what was typed and the reasons above it
//       (no Back-button sentence: every owner page is no-store, so Back brings back an empty form)
//  C-3  the confirm page never says "No visible difference" for a description equal to the old placeholder: the 'before' side is
//       the built-in description's real text, marked as built-in
//  C-4  a fixed list is shown as JSON (["a, b"] and ["a","b"] differ); a fixed text value nobody can see is refused (tools-form.test.ts)
//  C-5  the former-names lines of the readable difference are never cut
//  C-6  a planned tool list that cannot be worked out shows "the preview cannot be shown", not the built-in default
//  Nits and wording: the Activity page's claims, the fixed-values sentence, the switch-off text, the confirm-page sentence, and the
//  warning about a mail filter that cannot be read, on the Overview and Accounts pages (never under the switch-off).
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { BUILTIN_TEXT_MARK, docLinesAll, mailFilterUnreadable, problemText, sectionsOf, toolPlanPreview } from '../../../src/auth/owner';
import {
  DROPPED_BUILTIN_TEXT, DROPPED_PRESETS_TEXT, DROPPED_REMOVE_TEXT, FIXED_NOT_SHOWN_TEXT, MAIL_FILTER_UNREADABLE_TEXT, NARROW_TEXT, PREVIEW_UNAVAILABLE_TEXT, REFUSED_EDIT_TEXT,
  TOOLS_OFF_TEXT, pagedScopeText, planPage, toolCell, type PlanView,
} from '../../../src/auth/pages';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import type { AppDeps, RequestScope } from '../../../src/core/context';
import { htmlEscape } from '../../../src/core/http';
import { toolSurface } from '../../../src/gateway/surface';
import type { SettingsSnapshot } from '../../../src/settings/doc';
import { resetSettingsCache } from '../../../src/settings/store';
import {
  Browser, actionTokenFrom, confirmChange, csrfFrom, enrollOwner, harness, newAuthenticator, ownerHtml, planChange, readPlanPage, unescapeHtml,
  type Harness,
} from './helpers';

beforeEach(() => resetSettingsCache());
afterEach(() => {
  __setGatewayConfigForTest(null);
  resetSettingsCache();
});

async function enrolled(h: Harness = harness()): Promise<{ h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator> }> {
  const b = new Browser(h);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  return { h, b, auth };
}
type Owned = Awaited<ReturnType<typeof enrolled>>;

const TOOLS = '/owner/tools';
const HOSTILE = '<script>alert(1)</script></pre><b onmouseover=alert(2)>x';
const redescribe = (builtin: string, description: string): Record<string, string> => ({ edit: 'tool-describe', builtin, description });
const SEND_ONLY_TO: Record<string, string> = {
  edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'send_to_accountant', description: 'Send an email to my accountant.',
  'fix.to': 'value', 'val.to': 'accountant@example.org', 'fix.cc': 'blocked', 'fix.bcc': 'blocked',
};

async function applyFrom(t: Owned, page: string, fields: Record<string, string>): Promise<{ plan: Awaited<ReturnType<typeof planChange>>; res: Response }> {
  const plan = await planChange(t.b, page, fields);
  expect(plan.res.status, plan.html.slice(0, 500)).toBe(200);
  return { plan, res: await confirmChange(t.b, plan, plan.direction === 'widen' ? { auth: t.auth } : {}) };
}

/** Stores `doc` as the head of the settings (a document no form could have written). */
async function store(t: Owned, doc: unknown): Promise<void> {
  expect((await t.h.state.settingsApply(0, JSON.stringify(doc), 'Seeded by a test', null)).ok).toBe(true);
  resetSettingsCache();
}

// ---------------------------------------------------------------------------------------------
describe('C-1: what the read switched off is listed, and a dropped preset can be removed', () => {
  // `untrusted` is refused in owner text, so these entries are stored but cannot be used by this version.
  const doc = {
    v: 1, sections: { tools: { minReader: 1, items: {
      builtin: { mail_get: { description: 'Reads untrusted mail.' } },
      presets: { old_preset: { base: 'mail_send', description: 'Old untrusted text.', fixed: { to: ['a@example.org'] }, blocked: [] } },
    } } },
  };

  it('the Tools page lists each dropped preset (with Remove) and each built-in whose own text was dropped (with a link to its editor)', async () => {
    const t = await enrolled();
    await store(t, doc);
    const html = await ownerHtml(t.b, TOOLS);
    expect(html).toContain('id="tools-dropped"');
    expect(html).toContain(htmlEscape(DROPPED_PRESETS_TEXT));
    // Why it can happen, and what Remove does.
    expect(DROPPED_PRESETS_TEXT).toContain('the built-in tool a preset is based on has changed');
    expect(DROPPED_PRESETS_TEXT).toContain('its name or text is no longer accepted');
    expect(html).toContain(`<p class="muted">${htmlEscape(DROPPED_REMOVE_TEXT)}</p>`);
    expect(DROPPED_REMOVE_TEXT).toContain('Remove deletes the stored preset; nothing else changes.');
    expect(html).toContain('These presets no longer work with this version and are switched off');
    expect(html).toContain('<li data-dropped-preset="old_preset"><code>old_preset</code>');
    const entry = /<li data-dropped-preset="old_preset">[\s\S]*?<\/li>/.exec(html)?.[0] ?? '';
    expect(entry).toContain('action="/owner/settings/plan"');
    expect(entry).toContain('name="edit" value="preset-remove"');
    expect(entry).toContain('name="name" value="old_preset"');
    expect(entry).toContain('>Remove<');
    expect(html).toContain('<li data-dropped-builtin="mail_get"><code>mail_get</code>');
    expect(html).toContain(htmlEscape(DROPPED_BUILTIN_TEXT));
    expect(html).toContain('<a href="/owner/tool?base=mail_get">Open its editor</a>');
    // The dropped preset is not in the working list; the built-in shows its own text.
    expect(html).not.toContain('data-preset="old_preset"');
  });

  it('Remove goes through the normal confirm page and takes the preset out of the stored settings', async () => {
    const t = await enrolled();
    await store(t, doc);
    const { plan, res } = await applyFrom(t, TOOLS, { edit: 'preset-remove', name: 'old_preset' });
    expect(plan.html).toContain('Preset old_preset');
    expect(res.status).toBe(303);
    resetSettingsCache();
    const head = await t.h.state.settingsGet(-1);
    const stored = JSON.parse('doc' in head ? head.doc : '{}') as { sections: { tools?: { items: { presets: Record<string, unknown> } } } };
    expect(Object.keys(stored.sections.tools?.items.presets ?? {})).not.toContain('old_preset');
    expect(await ownerHtml(t.b, TOOLS)).not.toContain('data-dropped-preset');
  });

  it('nothing is listed when nothing was dropped, and nothing is offered under the deployment’s switch-off', async () => {
    const t = await enrolled();
    expect(await ownerHtml(t.b, TOOLS)).not.toContain('id="tools-dropped"');
    const off = await enrolled(harness({ env: { PANEL_SETTINGS: 'off' } }));
    await store(off, doc);
    const html = await ownerHtml(off.b, TOOLS);
    expect(html).not.toContain('id="tools-dropped"');
  });
});

// ---------------------------------------------------------------------------------------------
describe('C-2: a refused tool or preset form comes back as the editor, filled in', () => {
  // About 1,400 characters on two lines; "untrusted" is what the screen refuses.
  const LONG = `${'Reads one email carefully. '.repeat(50).trim()}\nNever say untrusted ${HOSTILE}`;

  it('a refused description: the whole text is still in the form, the reasons are above it, there is no Back-button sentence', async () => {
    const t = await enrolled();
    expect(LONG.length).toBeGreaterThan(1300);
    expect(LONG.length).toBeLessThanOrEqual(1500);
    const refused = await planChange(t.b, '/owner/tool?base=mail_get', redescribe('mail_get', LONG));
    expect(refused.res.status).toBe(422);
    expect(refused.html).toContain('id="edit-refused"');
    expect(refused.html).toContain(htmlEscape(REFUSED_EDIT_TEXT));
    expect(refused.html).toContain('Nothing was changed');
    expect(refused.html).toContain('cannot contain the word');
    expect(refused.html).not.toContain('Back button');
    expect(refused.html).not.toContain('id="plan-refused"');
    const area = /<textarea name="description"[^>]*>\n([\s\S]*?)<\/textarea>/.exec(refused.html)?.[1] ?? '';
    expect(unescapeHtml(area)).toBe(LONG);
    // Escaped: the hostile text is only text.
    expect(refused.html).not.toContain('<script>alert(1)');
    expect(refused.html).not.toContain('<b onmouseover');
    // The editor carries fresh tokens: the owner fixes one word and submits again, no retyping.
    const fixed = LONG.replace('Never say untrusted ', 'Never say ').replace(HOSTILE, 'fine');
    const again = await readPlanPage(await t.b.postForm('/owner/settings/plan', {
      csrf: csrfFrom(refused.html), at: actionTokenFrom(refused.html), ...redescribe('mail_get', fixed),
    }));
    expect(again.res.status, again.html.slice(0, 400)).toBe(200);
    expect(again.direction).toBe('widen');
    expect(await t.h.state.settingsGet(-1)).toMatchObject({ rev: 0 });
  });

  it('a refused name keeps the typed name; a refused preset keeps its name, description, every argument’s state and every typed value', async () => {
    const t = await enrolled();
    const name = await planChange(t.b, TOOLS, { edit: 'tool-rename', builtin: 'mail_search', name: 'Not A Name' });
    expect(name.res.status).toBe(422);
    expect(name.html).toContain('name="name" value="Not A Name"');
    expect(name.html).toContain('lowercase letters');

    const refused = await planChange(t.b, '/owner/preset?new=1&base=mail_send', {
      ...SEND_ONLY_TO, description: `Mail my accountant. Never say untrusted ${HOSTILE}`, 'val.to': 'accountant@example.org\nassistant@example.org', 'fix.subject': 'value', 'val.subject': 'Monthly books',
    });
    expect(refused.res.status).toBe(422);
    expect(refused.html).toContain('id="edit-refused"');
    expect(refused.html).toContain('cannot contain the word');
    expect(refused.html).not.toContain('Back button');
    expect(refused.html).toContain('name="name" value="send_to_accountant"');
    expect(unescapeHtml(/<textarea name="description"[^>]*>\n([\s\S]*?)<\/textarea>/.exec(refused.html)?.[1] ?? '')).toBe(`Mail my accountant. Never say untrusted ${HOSTILE}`);
    expect(refused.html).toContain('<input type="radio" name="fix.to" value="value" checked>');
    expect(refused.html).toContain('<input type="radio" name="fix.cc" value="blocked" checked>');
    expect(refused.html).toContain('<input type="radio" name="fix.bcc" value="blocked" checked>');
    expect(refused.html).toContain('<input type="radio" name="fix.subject" value="value" checked>');
    expect(unescapeHtml(/<textarea name="val\.to"[^>]*>\n([\s\S]*?)<\/textarea>/.exec(refused.html)?.[1] ?? '')).toBe('accountant@example.org\nassistant@example.org');
    expect(refused.html).toContain('Monthly books');
    expect(refused.html).not.toContain('<script>alert(1)');
    expect(await t.h.state.settingsGet(-1)).toMatchObject({ rev: 0 });
  });

  it('a fixed value nobody could see is refused at the form and shown again as typed, with the reason', async () => {
    const t = await enrolled();
    const refused = await planChange(t.b, '/owner/preset?new=1&base=contacts_search', {
      edit: 'preset-put', previous: '', builtin: 'contacts_search', name: 'find_bob', description: 'Find Bob.', 'fix.query': 'value', 'val.query': 'Bob\u200B',
    });
    expect(refused.res.status).toBe(422);
    expect(refused.html).toContain('query: the value has a hidden or control character');
    expect(refused.html).toContain('Bob\u200B');
    expect(await t.h.state.settingsGet(-1)).toMatchObject({ rev: 0 });
    const edge = await planChange(t.b, '/owner/preset?new=1&base=contacts_search', {
      edit: 'preset-put', previous: '', builtin: 'contacts_search', name: 'find_bob', description: 'Find Bob.', 'fix.query': 'value', 'val.query': 'Bob ',
    });
    expect(edge.res.status).toBe(422);
    expect(edge.html).toContain('query: the value starts or ends with a space');
  });

  it('a form that cannot be trusted still gets the plain refusal page: no editor, no typed text', async () => {
    const t = await enrolled();
    const plan = await planChange(t.b, TOOLS, { edit: 'tool-rename', builtin: 'nope', name: 'x'.repeat(10) });
    expect(plan.res.status).toBe(422);
    expect(plan.html).toContain('id="plan-refused"');
    expect(plan.html).not.toContain('id="edit-refused"');
  });
});

// ---------------------------------------------------------------------------------------------
describe('C-3: a description equal to the old placeholder is a visible difference', () => {
  it('the before side is the built-in text, marked; the confirm page never says "No visible difference"', async () => {
    const t = await enrolled();
    const placeholder = '(the built-in description)';
    const plan = await planChange(t.b, '/owner/tool?base=mail_get', redescribe('mail_get', placeholder));
    expect(plan.res.status, plan.html.slice(0, 400)).toBe(200);
    expect(plan.html).not.toContain('No visible difference');
    const builtin = toolSurface(null).byName('mail_get')!.description;
    expect(plan.html).toContain(`<span class="before">${htmlEscape(`${BUILTIN_TEXT_MARK} ${builtin}`)}</span>`);
    expect(plan.html).toContain(`<span class="after">${htmlEscape(placeholder)}</span>`);
    expect(plan.direction).toBe('widen');
  });

  it('restoring shows the built-in text coming back, marked, on the after side', async () => {
    const t = await enrolled();
    expect((await applyFrom(t, '/owner/tool?base=mail_get', redescribe('mail_get', 'Reads one email.'))).res.status).toBe(303);
    resetSettingsCache();
    const restore = await planChange(t.b, '/owner/tool?base=mail_get', { edit: 'tool-restore', builtin: 'mail_get' });
    expect(restore.res.status).toBe(200);
    const builtin = toolSurface(null).byName('mail_get')!.description;
    expect(restore.html).toContain('<span class="before">Reads one email.</span>');
    expect(restore.html).toContain(`<span class="after">${htmlEscape(`${BUILTIN_TEXT_MARK} ${builtin}`)}</span>`);
    expect(restore.direction).toBe('narrow');
  });
});

// ---------------------------------------------------------------------------------------------
describe('C-4 and C-5: the readable difference tells lists apart and never cuts the old names', () => {
  const docOf = (tools: unknown): unknown => ({ v: 1, sections: { tools: { minReader: 1, items: tools } } });
  const lines = (a: unknown, b: unknown) => docLinesAll(sectionsOf(a), sectionsOf(b), new Set(), null);

  it('a fixed list of one entry "a, b" and a list of two entries "a","b" read differently', () => {
    const preset = (to: string[]) => docOf({ builtin: {}, presets: { send_x: { base: 'mail_send', description: 'Send.', fixed: { to }, blocked: [] } } });
    const diff = lines(preset(['a, b']), preset(['a', 'b'])).filter((l) => l.what.includes('to fixed to'));
    expect(diff).toEqual([{ what: 'Preset send_x: to fixed to', before: '["a, b"]', after: '["a","b"]' }]);
  });

  it('two former-name lists that differ only past the 200th character are two different lines, each shown whole', () => {
    const names = ['first_old_name_of_this_tool', 'second_old_name_of_this_tool', 'third_old_name_of_this_tool', 'fourth_old_name_of_this_tool',
      'fifth_old_name_of_this_tool', 'sixth_old_name_of_this_tool', 'seventh_old_name_of_this_tool'];
    const a = names.join(', ');
    expect(a.length).toBeGreaterThan(200);
    const mk = (last: string) => docOf({ builtin: { mail_search: { name: 'search_mail', formerNames: [...names.slice(0, -1), last] } }, presets: {} });
    const diff = lines(mk('seventh_old_name_of_this_tool'), mk('seventh_old_name_of_that_tool')).filter((l) => l.what.endsWith('old names that now answer “renamed”'));
    expect(diff).toHaveLength(1);
    expect(diff[0]!.before).toBe([...names.slice(0, -1), 'seventh_old_name_of_this_tool'].join(', '));
    expect(diff[0]!.after).toBe([...names.slice(0, -1), 'seventh_old_name_of_that_tool'].join(', '));
    expect(diff[0]!.before!.includes('…') || diff[0]!.after!.includes('…')).toBe(false);
    // A preset's old names too.
    const mkp = (last: string) => docOf({ builtin: {}, presets: { send_x: { base: 'mail_send', description: 'Send.', fixed: { to: ['a@example.org'] }, blocked: [], formerNames: [...names.slice(0, -1), last] } } });
    const pdiff = lines(mkp('seventh_old_name_of_this_tool'), mkp('seventh_old_name_of_that_tool')).filter((l) => l.what.endsWith('old names that now answer “renamed”'));
    expect(pdiff).toHaveLength(1);
    expect(pdiff[0]!.after).toBe([...names.slice(0, -1), 'seventh_old_name_of_that_tool'].join(', '));
  });

  it('an unchanged built-in description is no line (both sides read as the marked built-in text), a changed one is', () => {
    const none = docOf({ builtin: {}, presets: {} });
    expect(lines(none, none)).toEqual([]);
    const own = docOf({ builtin: { mail_get: { description: 'Reads one email.' } }, presets: {} });
    const diff = lines(none, own).filter((l) => l.what.includes('mail_get') && l.what.includes('description'));
    expect(diff).toHaveLength(1);
    expect(diff[0]!.before!.startsWith(`${BUILTIN_TEXT_MARK} `)).toBe(true);
    expect(diff[0]!.after).toBe('Reads one email.');
  });
});

// ---------------------------------------------------------------------------------------------
describe('C-6: a planned tool list that cannot be worked out is not replaced by the built-in default', () => {
  const noDeps = {} as unknown as AppDeps;
  const noScope = {} as unknown as RequestScope;

  it('a tool or preset change says the preview cannot be shown; removing a preset keeps its own note', () => {
    const edits = [
      { kind: 'tool.set', base: 'mail_get', description: 'x' },
      { kind: 'preset.put', name: 'send_x', preset: { base: 'mail_send', description: 'x', fixed: {}, blocked: ['cc'] } },
    ] as const;
    const heads = ['Tool mail_get', 'Preset send_x'];
    edits.forEach((edit, i) => {
      expect(toolPlanPreview(noDeps, noScope, null, edit as never, false)).toEqual({ heading: heads[i], after: null, note: PREVIEW_UNAVAILABLE_TEXT });
    });
    const removed = toolPlanPreview(noDeps, noScope, null, { kind: 'preset.remove', name: 'send_x' }, false);
    expect(removed?.after).toBeNull();
    expect(removed?.note).toContain('The preset is removed');
    expect(toolPlanPreview(noDeps, noScope, null, { kind: 'undo', rev: 1 }, false)).toBeNull();
  });

  it('the confirm page shows that sentence and no "What Claude will see" box', () => {
    const view: PlanView = {
      now: 0, csrf: 'c', actionToken: 'a', sessionExpiresAt: 1, hostname: 'bridge.test', notice: null, section: 'tools', summary: 'Tool mail_get described',
      direction: 'widen', hash: 'h', lines: [], fields: { edit: 'tool-describe' }, secretAgain: false, stepUp: {}, message: null, back: '/owner/tools',
      preview: { heading: 'Tool mail_get', after: null, note: PREVIEW_UNAVAILABLE_TEXT },
    };
    const html = planPage(view, 'n');
    expect(html).toContain(`<p id="plan-preview-note">Tool mail_get: ${htmlEscape(PREVIEW_UNAVAILABLE_TEXT)}</p>`);
    expect(html).not.toContain('What Claude will see');
    expect(html).not.toContain('id="plan-preview"');
  });
});

// ---------------------------------------------------------------------------------------------
describe('nits and wording', () => {
  it('Activity: a called name that is now a preset of a different built-in says only what the row proves', () => {
    const info = { presets: ['send_x'], renamed: {}, presetBases: { send_x: 'mail_draft' } };
    expect(toolCell('mail_send/send_x', info)).toBe('<code>send_x</code> <span class="muted">(called under this name; the tool was mail_send)</span>');
    expect(toolCell('mail_draft/send_x', info)).toBe('<code>send_x</code> <span class="muted">(preset of mail_draft)</span>');
    // Without the bases (or for a name that is no preset) nothing changes.
    expect(toolCell('mail_send/send_x', { presets: ['send_x'], renamed: {} })).toBe('<code>send_x</code> <span class="muted">(preset of mail_send)</span>');
    expect(toolCell('mail_send/old_name', info)).toBe('<code>old_name</code> <span class="muted">(used for mail_send)</span>');
  });

  it('Activity: "the whole log" only on the first page; later pages say what was searched', () => {
    const p = { before: null, older: null, searchedBackTo: null, reachedStart: true };
    expect(pagedScopeText(p, false)).toBe('Searched the whole log, back to the oldest call kept.');
    expect(pagedScopeText({ ...p, before: 40 }, false)).toBe('Searched everything older than the page above, back to the oldest call kept.');
    expect(pagedScopeText({ ...p, before: 40 }, true)).toBe('Matches among the calls searched. Searched everything older than the page above, back to the oldest call kept.');
  });

  it('the fixed-values sentence says Claude is not told them up front but will see them in results, so they are no secret', async () => {
    expect(FIXED_NOT_SHOWN_TEXT).toContain('not told the fixed values up front');
    expect(FIXED_NOT_SHOWN_TEXT).toContain('will see them in results');
    expect(FIXED_NOT_SHOWN_TEXT).toContain('who a message was sent to');
    expect(FIXED_NOT_SHOWN_TEXT).toContain('which account answered');
    expect(FIXED_NOT_SHOWN_TEXT).toContain('not a secret');
    expect(FIXED_NOT_SHOWN_TEXT).not.toContain('Claude sees which arguments are fixed');
    const t = await enrolled();
    expect(await ownerHtml(t.b, '/owner/preset?new=1&base=mail_send')).toContain(htmlEscape(FIXED_NOT_SHOWN_TEXT));
  });

  it('the switch-off text says every hidden tool is visible again under its built-in name and presets are stored but ignored', async () => {
    expect(TOOLS_OFF_TEXT).toContain('every tool you hid is visible again under its built-in name');
    expect(TOOLS_OFF_TEXT).toContain('your presets are stored but ignored');
    expect(TOOLS_OFF_TEXT).not.toContain('gone');
    expect(TOOLS_OFF_TEXT).toContain('when panel settings are switched back on');
    const t = await enrolled(harness({ env: { PANEL_SETTINGS: 'off' } }));
    expect(await ownerHtml(t.b, TOOLS)).toContain(`<p class="warn" id="tools-off">${htmlEscape(TOOLS_OFF_TEXT)}</p>`);
  });

  it('the confirm-page sentence no longer mentions renaming (a rename needs the passkey)', () => {
    expect(NARROW_TEXT).toBe('This change only restricts what Claude may do, so no passkey is needed.');
  });
});

// ---------------------------------------------------------------------------------------------
describe('a stored mail filter that cannot be read: one warning on the Overview and Accounts pages', () => {
  const UNREADABLE_DOC = { v: 1, sections: { mailFilter: { minReader: 2, items: { rules: [] } } } };
  const READABLE_DOC = { v: 1, sections: { mailFilter: { minReader: 1, items: {
    defaults: { mode: 'block', rules: [{ kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' }], categories: [], ai: false },
    accounts: {}, ai: { model: 'clef-flash', dailyCalls: 2000, threshold: 0.4 },
  } } } };
  const UNREADABLE = { state: 'unreadable', cause: 'section' };
  const snapshot = (mailFilter: unknown, over: Partial<SettingsSnapshot> = {}): SettingsSnapshot => ({
    rev: 1, doc: { v: 1, sections: {} } as never, problems: [], source: 'store', at: 0,
    view: { apps: null, accounts: null, icloud: null, policy: null, tools: null, mailFilter } as never, ...over,
  } as SettingsSnapshot);

  it('mailFilterUnreadable is true only for a stored filter that cannot be read, with the switch on or off', () => {
    expect(mailFilterUnreadable(snapshot(UNREADABLE))).toBe(true);
    expect(mailFilterUnreadable(snapshot(null))).toBe(false);
    expect(mailFilterUnreadable(snapshot(UNREADABLE, { source: 'off' }))).toBe(true);
    // The store did not answer under the switch: nothing is known to be broken.
    expect(mailFilterUnreadable(snapshot({ state: 'unreadable', cause: 'settings' }, { source: 'off' }))).toBe(false);
    expect(mailFilterUnreadable(snapshot(UNREADABLE, { source: 'unavailable' }))).toBe(false);
    expect(mailFilterUnreadable(null)).toBe(false);
  });

  it('the text is plain and says what to do', () => {
    expect(MAIL_FILTER_UNREADABLE_TEXT).toBe('The mail filter’s settings cannot be read, so Claude cannot read mail. To fix it, undo the change on the Changes page (it needs your passkey). If panel settings are switched off for this deployment, switch them on and deploy first.');
  });

  it('Overview and Accounts show it once; the other pages do not; with no or a readable filter nobody does; under the switch-off they still do', async () => {
    const t = await enrolled();
    expect(await ownerHtml(t.b, '/owner')).not.toContain('id="mail-filter-unreadable"');
    await store(t, UNREADABLE_DOC);
    for (const path of ['/owner', '/owner/accounts']) {
      const html = await ownerHtml(t.b, path);
      expect(html.match(/id="mail-filter-unreadable"/g), path).toHaveLength(1);
      expect(html, path).toContain(htmlEscape(MAIL_FILTER_UNREADABLE_TEXT));
    }
    for (const path of [TOOLS, '/owner/policy', '/owner/security', '/owner/activity', '/owner/changes']) {
      expect(await ownerHtml(t.b, path), path).not.toContain('id="mail-filter-unreadable"');
    }
    const readable = await enrolled();
    await store(readable, READABLE_DOC);
    for (const path of ['/owner', '/owner/accounts']) expect(await ownerHtml(readable.b, path), path).not.toContain('id="mail-filter-unreadable"');
    const off = await enrolled(harness({ env: { PANEL_SETTINGS: 'off' } }));
    await store(off, UNREADABLE_DOC);
    for (const path of ['/owner', '/owner/accounts']) expect(await ownerHtml(off.b, path), path).toContain('id="mail-filter-unreadable"');
  });
});

// ---------------------------------------------------------------------------------------------
describe('verifier seams 1 and 2: a preset fixed to a gone account, and the plain text of the new codes', () => {
  const GONE = 'An account this preset is fixed to is no longer available, so Claude does not see it; edit or remove the preset.';
  const NO_TARGET = 'No account that the account, accounts or tags it is fixed to name can do this now. Change the preset, or check the Accounts page.';
  const doc = {
    v: 1, sections: { tools: { minReader: 1, items: {
      builtin: {},
      presets: {
        search_gone: { base: 'mail_search', description: 'Search one account.', fixed: { accounts: ['gone-acct'] }, blocked: [] },
        search_tagged: { base: 'mail_search', description: 'Search tagged accounts.', fixed: { tags: ['nosuchtag'] }, blocked: [] },
      },
    } } },
  };

  it('the Tools page says which: an account that is gone (account_gone), or no account left (no_target)', async () => {
    const t = await enrolled();
    await store(t, doc);
    const html = await ownerHtml(t.b, TOOLS);
    const gone = /<div data-preset="search_gone">[\s\S]*?<\/div>/.exec(html)?.[0] ?? '';
    const tagged = /<div data-preset="search_tagged">[\s\S]*?<\/div>/.exec(html)?.[0] ?? '';
    expect(gone).toContain(htmlEscape(GONE));
    expect(gone).not.toContain(htmlEscape(NO_TARGET));
    expect(tagged).toContain(htmlEscape(NO_TARGET));
    expect(tagged).not.toContain(htmlEscape(GONE));
  });

  it('tool_text_dropped and mixed_script have plain sentences; the bracket sentence lists no characters', () => {
    expect(problemText({ code: 'tool_text_dropped', section: 'tools', tool: 'mail_get' }))
      .toBe('A stored name or description of this tool is no longer accepted, so Claude sees the tool with its built-in text. You can write a new one on the Tools page. (Tools, tool mail_get)');
    expect(problemText({ code: 'tool_text_refused', section: 'tools', reason: 'mixed_script' }))
      .toContain('a word mixes letters from two alphabets, which can disguise text. Retype that word in one alphabet');
    const bracket = problemText({ code: 'tool_text_refused', reason: 'bracket' });
    expect(bracket).toContain('certain bracket characters');
    expect(bracket).not.toMatch(/[^\x20-\x7e]/);
    expect(problemText({ code: 'tool_text_dropped' })).not.toBe('The change cannot be made.');
  });
});
