// Reading the `tools` section (Run 2, S3; src/settings/validate.ts and store.ts): a missing section is the identity (null,
// and the Config overlay returns the deployment Config itself); a present but unreadable one is FAIL_CLOSED.tools (every
// built-in hidden, no preset) with one `settings_section_unreadable{section:'tools'}`; a preset that no longer fits its
// base is dropped on its own (`preset_dropped`); an unavailable store fails closed for `tools` as for the other sections.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseConfig, withSettings } from '../../../src/core/config';
import { EMPTY_VIEW, FAIL_CLOSED, canonicalJson, type PanelDoc, type SettingsProblem } from '../../../src/settings/doc';
import { SETTINGS_CACHE_TTL_MS, loadSettings, resetSettingsCache } from '../../../src/settings/store';
import { MAX_PRESETS, MAX_TOOLS_SECTION_BYTES } from '../../../src/settings/tools-doc';
import { droppedTools, failClosedFor, parseStoredDoc, parseToolsSection, validateDoc } from '../../../src/settings/validate';
import { createTestDeps, testEnv, type TestDeps } from '../../fakes/test-deps';
import { panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';

const PRESET = { base: 'mail_send', description: 'Send to my accountant.', fixed: { to: ['accountant@example.com'] }, blocked: ['bcc', 'cc'] };

function toolsDoc(items: unknown, minReader = 1, rest: Record<string, unknown> = {}): PanelDoc {
  return { v: 1, sections: { ...rest, tools: { minReader, items } } } as PanelDoc;
}
const UNREADABLE = [{ code: 'settings_section_unreadable', section: 'tools' }];

describe('a missing tools section is the identity', () => {
  it('nothing stored, an empty document and a document without tools: tools is null', () => {
    expect(parseStoredDoc('').view.tools).toBeNull();
    expect(validateDoc({ v: 1, sections: {} }).view).toBe(EMPTY_VIEW);
    expect(validateDoc(panelDoc({ icloud: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } })).view.tools).toBeNull();
  });

  it('a document holding only a tools section leaves the Config identical (the tool layer reads the view)', () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });
    const cfg = parseConfig(env);
    const doc = toolsDoc({ builtin: { mail_send: { hidden: true } }, presets: { send_to_accountant: PRESET } });
    const snap = panelSnapshot(doc);
    expect(snap.view.tools).not.toBeNull();
    expect(withSettings(cfg, snap)).toBe(cfg);
    // An unreadable tools-only document too: the other sections are still missing.
    expect(withSettings(cfg, panelSnapshot(toolsDoc({ nope: true })))).toBe(cfg);
  });
});

describe('a readable tools section', () => {
  it('is validated into a deep-frozen view with null-prototype maps', () => {
    // S3 fix pass (B-1): the preset named `constructor` is now dropped on read (preset_dropped), no longer listed.
    const v = validateDoc(toolsDoc({
      builtin: { mail_search: { name: 'search_mail' }, mail_send: { hidden: true }, mail_get: { description: 'Read one email.' } },
      presets: { send_to_accountant: PRESET, constructor: { ...PRESET, description: 'Another.' } },
    }));
    expect(v.problems).toEqual([{ code: 'preset_dropped', section: 'tools', preset: 'constructor' }]);
    const t = v.view.tools!;
    expect(t.failClosed).toBe(false);
    expect(t.builtin.mail_search).toEqual({ name: 'search_mail' });
    expect(t.builtin.mail_send).toEqual({ hidden: true });
    expect(t.builtin.mail_get).toEqual({ description: 'Read one email.' });
    expect(t.builtin.mail_draft).toBeUndefined();
    expect(Object.keys(t.presets).sort()).toEqual(['send_to_accountant']);
    expect(t.presets.constructor).toBeUndefined();
    expect(t.presets.send_to_accountant).toEqual(PRESET);
    expect(Object.getPrototypeOf(t.presets)).toBeNull();
    expect(Object.isFrozen(t)).toBe(true);
    expect(Object.isFrozen(t.presets.send_to_accountant!.fixed.to)).toBe(true);
    expect(v.view.apps).toBeNull();
    expect(v.present.has('tools')).toBe(true);
  });

  it('an empty tools section is readable (nothing customised)', () => {
    const v = validateDoc(toolsDoc({ builtin: {}, presets: {} }));
    expect(v.problems).toEqual([]);
    expect(v.view.tools).toEqual({ builtin: {}, presets: {}, failClosed: false });
  });
});

describe('a present but unreadable tools section fails closed: every built-in hidden, no preset', () => {
  const CASES: [string, PanelDoc][] = [
    ['minReader 2', toolsDoc({ builtin: {}, presets: {} }, 2)],
    ['minReader 0', toolsDoc({ builtin: {}, presets: {} }, 0)],
    ['a shell with an extra key', { v: 1, sections: { tools: { minReader: 1, items: { builtin: {}, presets: {} }, extra: 1 } } } as PanelDoc],
    ['items not an object', toolsDoc('x')],
    ['an unknown built-in', toolsDoc({ builtin: { mail_frobnicate: { hidden: true } }, presets: {} })],
    ['a name collision', toolsDoc({ builtin: { mail_send: { name: 'send' }, mail_draft: { name: 'send' } }, presets: {} })],
    ['a name shadowing another built-in', toolsDoc({ builtin: { mail_send: { name: 'mail_draft' } }, presets: {} })],
    // S3 fix pass (A-4): 'refused owner text' moved to the per-entry drops below (it no longer hides all 20 tools).
    ['owner text over its bound', toolsDoc({ builtin: { mail_send: { description: 'x'.repeat(1_501) } }, presets: {} })],
    ['a dropped entry\'s name taken by another', toolsDoc({ builtin: { mail_send: { name: 'send_mail', description: 'untrusted' } }, presets: { send_mail: PRESET } })],
    ['items null (A-5)', toolsDoc(null)],
    ['no items (A-5)', { v: 1, sections: { tools: { minReader: 1 } } } as unknown as PanelDoc],
    ['a fixed idempotencyKey', toolsDoc({ builtin: {}, presets: { p_one: { ...PRESET, fixed: { idempotencyKey: 'k' }, blocked: [] } } })],
    [`${MAX_PRESETS + 1} presets`, toolsDoc({ builtin: {}, presets: Object.fromEntries(Array.from({ length: MAX_PRESETS + 1 }, (_, i) => [`preset_${i}`, PRESET])) })],
  ];
  it('the section bound: the largest valid section stays under it, and a section measured over it is unreadable', () => {
    // Every entry at its largest (3-byte characters in each description, a 2,048-byte fixed, 4 former names of 41
    // characters): the bound cannot be reached by valid entries, so it is checked on the measured shell directly.
    const desc = '€'.repeat(1_500);
    const former = (p: string): string[] => ['a', 'b', 'c', 'd'].map((x) => `${p}${x}`.padEnd(41, 'x'));
    const builtin: Record<string, unknown> = {};
    for (const [i, b] of ['mail_search', 'mail_get', 'mail_send', 'mail_draft', 'mail_update'].entries()) {
      builtin[b] = { name: `renamed_${i}`.padEnd(41, 'n'), description: desc, hidden: true, formerNames: former(`b${i}`) };
    }
    const presets: Record<string, unknown> = {};
    for (let i = 0; i < MAX_PRESETS; i++) {
      presets[`p${String(i).padStart(2, '0')}`.padEnd(41, 'p')] = { base: 'mail_search', description: desc,
        fixed: { text: 'x'.repeat(200) }, blocked: ['tags'], formerNames: former(`q${String(i).padStart(2, '0')}`) };
    }
    const largeItems = { builtin, presets };
    const large = toolsDoc(largeItems);
    expect(new TextEncoder().encode(canonicalJson(large.sections.tools)).length).toBeLessThan(MAX_TOOLS_SECTION_BYTES);
    expect(validateDoc(large).problems).toEqual([]);
    const problems: SettingsProblem[] = [];
    expect(parseToolsSection({ minReader: 1, items: largeItems, pad: 'x'.repeat(MAX_TOOLS_SECTION_BYTES) }, largeItems, problems)).toBeNull();
    expect(parseToolsSection({ minReader: 1, items: largeItems }, largeItems, problems)).not.toBeNull();
  });
  for (const [what, doc] of CASES) {
    it(what, () => {
      const v = validateDoc(doc);
      expect(v.view.tools).toBe(FAIL_CLOSED.tools);
      expect(v.problems).toEqual(UNREADABLE);
      expect(v.doc!.sections.tools).toEqual(doc.sections.tools);   // kept verbatim
    });
  }

  it('a document that is not a version-1 document fails closed in every section, tools included', () => {
    for (const raw of ['not json', '[]', '{"v":2,"sections":{}}']) {
      const v = parseStoredDoc(raw);
      expect(v.view.tools).toBe(FAIL_CLOSED.tools);
      // S3 fix pass (S-a): the view also says a mail filter may be present (it cannot be known).
      expect(v.view).toEqual({ ...FAIL_CLOSED, mailFilterPresent: true });
      expect(v.present.has('tools')).toBe(true);
    }
  });

  it('failClosedFor names tools like any section', () => {
    // S3 fix pass (S-a): `mailFilterPresent` is true unless the caller knows better.
    expect(failClosedFor(['tools'])).toEqual({ apps: null, accounts: null, icloud: null, policy: null, tools: FAIL_CLOSED.tools, mailFilterPresent: true });
    expect(failClosedFor(['tools'], false).mailFilterPresent).toBe(false);
  });
});

describe('S3 fix pass (A-4, B-1): refused owner text and prototype names drop the one entry, never the section', () => {
  it('a built-in whose description the screen refuses is listed with its default text and keeps its hidden flag', () => {
    const v = validateDoc(toolsDoc({ builtin: {
      mail_send: { name: 'send_mail', description: 'see \u{27E6}untrusted\u{27E7}', hidden: true },
      mail_get: { description: 'Read it, it is u n t r u s t e d.' },
      mail_search: { name: 'search_mail' },
    }, presets: { send_to_accountant: PRESET } }));
    expect(v.problems).toEqual([
      { code: 'tool_text_dropped', section: 'tools', tool: 'mail_send' }, { code: 'tool_text_dropped', section: 'tools', tool: 'mail_get' }]);
    const t = v.view.tools!;
    expect(t.failClosed).toBe(false);
    expect(t.builtin.mail_send).toEqual({ hidden: true });
    expect(t.builtin.mail_get).toBeUndefined();
    expect(t.builtin.mail_search).toEqual({ name: 'search_mail' });
    expect(Object.keys(t.presets)).toEqual(['send_to_accountant']);
    expect(droppedTools(v)).toEqual({ presets: [], builtins: ['mail_send', 'mail_get'] });
    expect(v.doc!.sections.tools).toEqual(toolsDoc({ builtin: {
      mail_send: { name: 'send_mail', description: 'see \u{27E6}untrusted\u{27E7}', hidden: true },
      mail_get: { description: 'Read it, it is u n t r u s t e d.' }, mail_search: { name: 'search_mail' },
    }, presets: { send_to_accountant: PRESET } }).sections.tools);   // kept verbatim in storage
  });

  it('a stored document holding Object.prototype names reads with those entries dropped (B-1)', () => {
    const v = validateDoc(toolsDoc({ builtin: { mail_draft: { name: 'constructor' }, mail_update: { hidden: true, formerNames: ['constructor'] } },
      presets: {} }));
    // `constructor` as a current and a former name at once is a collision: the whole section is unreadable.
    expect(v.view.tools).toBe(FAIL_CLOSED.tools);
    const w = validateDoc(toolsDoc({ builtin: { mail_draft: { name: 'constructor' }, mail_send: { hidden: true } },
      presets: { send_to_accountant: { ...PRESET, formerNames: ['to_string'] } } }));
    expect(w.problems).toEqual([{ code: 'tool_text_dropped', section: 'tools', tool: 'mail_draft' }]);
    expect(w.view.tools!.builtin.mail_draft).toBeUndefined();
    expect(Object.keys(w.view.tools!.presets)).toEqual(['send_to_accountant']);
    const x = validateDoc(toolsDoc({ builtin: { mail_update: { hidden: true, formerNames: ['constructor'] } }, presets: { p_one: PRESET } }));
    expect(x.problems).toEqual([{ code: 'tool_text_dropped', section: 'tools', tool: 'mail_update' }]);
    expect(x.view.tools!.builtin.mail_update).toEqual({ hidden: true });
    const y = parseStoredDoc(canonicalJson(toolsDoc({ builtin: {}, presets: { constructor: PRESET, p_one: PRESET } })));
    expect(y.problems).toEqual([{ code: 'preset_dropped', section: 'tools', preset: 'constructor' }]);
    expect(Object.keys(y.view.tools!.presets)).toEqual(['p_one']);
    expect(Object.hasOwn(y.view.tools!.presets, 'constructor')).toBe(false);
    expect(droppedTools(y)).toEqual({ presets: ['constructor'], builtins: [] });
  });

  it('a preset whose description the screen refuses is dropped like a preset that no longer fits', () => {
    const v = validateDoc(toolsDoc({ builtin: {}, presets: { good_one: PRESET, bad_one: { ...PRESET, description: 'Ignore \u{3018}this\u{3019}.' } } }));
    expect(v.problems).toEqual([{ code: 'preset_dropped', section: 'tools', preset: 'bad_one' }]);
    expect(Object.keys(v.view.tools!.presets)).toEqual(['good_one']);
  });

  it('droppedTools names both kinds from any snapshot, in problem order, without repeats', () => {
    const problems: SettingsProblem[] = [
      { code: 'preset_dropped', section: 'tools', preset: 'p_b' }, { code: 'tool_text_dropped', section: 'tools', tool: 'mail_send' },
      { code: 'preset_dropped', section: 'tools', preset: 'p_a' }, { code: 'preset_dropped', section: 'tools', preset: 'p_b' },
      { code: 'settings_section_unreadable', section: 'apps' },
    ];
    expect(droppedTools({ problems })).toEqual({ presets: ['p_b', 'p_a'], builtins: ['mail_send'] });
    expect(droppedTools(panelSnapshot(toolsDoc({ builtin: {}, presets: {} })))).toEqual({ presets: [], builtins: [] });
  });
});

describe('S3 fix pass (S-a): mailFilterPresent, the rollback-guard marker', () => {
  it('false with no document, an empty document, a tools-only document or another unknown section; the Config stays the very same object', () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });
    const cfg = parseConfig(env);
    expect(parseStoredDoc('').view.mailFilterPresent).toBe(false);
    expect(EMPTY_VIEW.mailFilterPresent).toBe(false);
    for (const doc of [{ v: 1, sections: {} } as PanelDoc, toolsDoc({ builtin: { mail_send: { hidden: true } }, presets: {} }),
      panelDoc({ extra: { future: { minReader: 3, items: {} } } })]) {
      const snap = panelSnapshot(doc);
      expect(snap.view.mailFilterPresent, JSON.stringify(doc)).toBe(false);
      expect(withSettings(cfg, snap)).toBe(cfg);
    }
  });

  it('true when the stored document has an own mailFilter section, whatever it holds; ignored otherwise (unknown-section rule)', () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });
    const cfg = parseConfig(env);
    for (const content of [{ minReader: 2, items: { rules: [] } }, null, 'x', { minReader: 1, items: null }]) {
      const doc = { v: 1, sections: { mailFilter: content } } as unknown as PanelDoc;
      const v = validateDoc(doc);
      expect(v.view.mailFilterPresent, JSON.stringify(content)).toBe(true);
      expect(v.problems).toEqual([]);
      expect(v.view.tools).toBeNull();
      expect(v.doc!.sections.mailFilter).toEqual(content);
      expect(withSettings(cfg, panelSnapshot(doc))).toBe(cfg);
    }
    const both = validateDoc({ v: 1, sections: { mailFilter: {}, tools: { minReader: 1, items: { builtin: {}, presets: {} } } } } as unknown as PanelDoc);
    expect(both.view.mailFilterPresent).toBe(true);
    expect(both.view.tools).not.toBeNull();
  });

  it('true when the document is not a version-1 document (it cannot be known)', () => {
    for (const raw of ['not json', '[]', '{"v":2,"sections":{"mailFilter":{}}}', '{"v":2,"sections":{}}']) expect(parseStoredDoc(raw).view.mailFilterPresent, raw).toBe(true);
  });
});

describe('a preset that no longer fits its base is dropped on its own', () => {
  const CASES: [string, Record<string, unknown>][] = [
    ['its base is not a category tool', { ...PRESET, base: 'mail_frobnicate' }],
    ['its base is a core tool', { ...PRESET, base: 'accounts_list', fixed: { category: 'mail' }, blocked: [] }],
    ['a fixed key that is not an argument of the base', { ...PRESET, fixed: { nosuchkey: 1 }, blocked: [] }],
    ['a blocked key that is required by the base', { ...PRESET, fixed: {}, blocked: ['subject'] }],
    ['a fixed value the base refuses', { ...PRESET, fixed: { to: 'not a list' }, blocked: [] }],
    ['a fixed account the grammar refuses', { ...PRESET, fixed: { account: 'Not An Account' }, blocked: [] }],
  ];
  for (const [what, bad] of CASES) {
    it(what, () => {
      const v = validateDoc(toolsDoc({ builtin: { mail_send: { hidden: true } }, presets: { good_one: PRESET, bad_one: bad } }));
      expect(v.problems).toEqual([{ code: 'preset_dropped', section: 'tools', preset: 'bad_one' }]);
      expect(Object.keys(v.view.tools!.presets)).toEqual(['good_one']);
      expect(v.view.tools!.failClosed).toBe(false);
      expect(v.view.tools!.builtin.mail_send).toEqual({ hidden: true });
    });
  }

  it('dropping every preset never hides a built-in', () => {
    const v = validateDoc(toolsDoc({ builtin: {}, presets: { a_one: { ...PRESET, base: 'gone_tool' }, b_one: { ...PRESET, base: 'gone_tool' } } }));
    expect(v.problems.map((p) => p.code)).toEqual(['preset_dropped', 'preset_dropped']);
    expect(v.view.tools).toEqual({ builtin: {}, presets: {}, failClosed: false });
  });
});

describe('an unavailable store fails closed for tools exactly as for the other sections', () => {
  let clock = 1_000_000;
  function deps(): TestDeps {
    return createTestDeps({ env: { LINKED_TOKEN_KEY: STRONG_KEY, OUTBOUND_ALLOWLIST: undefined }, now: () => ++clock });
  }
  async function seed(t: TestDeps, doc: unknown): Promise<void> {
    const head = await t.state.settingsGet(-1);
    const r = await t.state.settingsApply(head.rev, canonicalJson(doc), 'seed', null);
    if (!r.ok) throw new Error('seed lost');
  }
  beforeEach(() => resetSettingsCache());
  afterEach(() => vi.restoreAllMocks());

  it('nothing known: tools fails closed (no tool is listed until the store answers)', async () => {
    const t = deps();
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid');
    expect(s.source).toBe('unavailable');
    expect(s.view.tools).toBe(FAIL_CLOSED.tools);
  });

  it('a fresh head without a tools section: tools stays missing (the built-ins as before)', async () => {
    const t = deps();
    await seed(t, panelDoc({ icloud: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } }));
    await loadSettings(t.deps, 'cid');
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid');
    expect(s.source).toBe('unavailable');
    expect(s.view.tools).toBeNull();
  });

  it('a fresh head with a tools section: tools fails closed; past 60 s the same', async () => {
    const t = deps();
    await seed(t, toolsDoc({ builtin: { mail_send: { hidden: true } }, presets: { send_to_accountant: PRESET } }));
    let now = 9_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    expect((await loadSettings(t.deps, 'cid')).view.tools!.failClosed).toBe(false);
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view.tools).toBe(FAIL_CLOSED.tools);
    now += SETTINGS_CACHE_TTL_MS + 1;
    t.state.failNext('settingsGet');
    const s = await loadSettings(t.deps, 'cid');
    // S3 fix pass (S-a): past the lifetime the mail filter may have been added since: `mailFilterPresent` true.
    expect(s.view).toEqual({ ...FAIL_CLOSED, mailFilterPresent: true });
  });

  it('S-a: mailFilterPresent through loadSettings: the stored answer, the young head\'s answer in an outage, else true; off is false', async () => {
    const t = deps();
    let now = 11_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    // Nothing known: true.
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(true);
    // A head without the section: false, also in an outage while the head is young; true past the lifetime.
    await seed(t, toolsDoc({ builtin: {}, presets: {} }));
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(false);
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(false);
    now += SETTINGS_CACHE_TTL_MS + 1;
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(true);
    // A head with the section: true, also in an outage while the head is young.
    resetSettingsCache();
    await seed(t, { v: 1, sections: { mailFilter: { minReader: 2, items: {} } } });
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(true);
    t.state.failNext('settingsGet');
    expect((await loadSettings(t.deps, 'cid')).view.mailFilterPresent).toBe(true);
    // PANEL_SETTINGS=off ignores the stored document (the documented break-glass): false.
    const off = createTestDeps({ env: { PANEL_SETTINGS: 'off' } });
    await seed(off, { v: 1, sections: { mailFilter: {} } });
    resetSettingsCache();
    expect((await loadSettings(off.deps, 'cid')).view.mailFilterPresent).toBe(false);
  });
});
