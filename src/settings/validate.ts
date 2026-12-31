// Validation of the stored settings document (Run 2, S2). Turns stored JSON text, or a parsed document, into the
// per-section view the code applies (src/settings/doc.ts SettingsView) plus problems, under the section rule:
//  - a missing section is null (the deployment values apply);
//  - a present section whose `minReader` is above CODE_SETTINGS_VERSION, or whose wrapper or items fail their schema, gets
//    its fail-closed default and one `settings_section_unreadable` problem naming the section;
//  - a document that is not a version-1 document at all fails closed in every section (`settings_doc_invalid`), `tools`
//    (S3) and `mailFilter` included.
// Inside a readable `accounts` section, an account naming an app the `apps` view does not hold is dropped on its own
// (`account_app_unknown`): it could not sign in or call anything anyway, and dropping it only narrows.
// NEVER THROWS: any internal failure is the all-fail-closed result. Problems carry codes and identifiers, never values.
//
// S3, the `tools` section (src/settings/tools-doc.ts): missing is null (the built-in tools as before); a shell or items
// that fail the structural parse, a bound (the whole section over MAX_TOOLS_SECTION_BYTES included), a name collision or
// `minReader` > 1 make it unreadable: FAIL_CLOSED.tools (every built-in hidden, no preset) and one
// `settings_section_unreadable{section:'tools'}`. A preset whose base is not a category tool of this code, or whose fixed
// and blocked keys do not fit that base (presetProblem, src/gateway/tool-catalog.ts), is dropped on its own
// (`preset_dropped{preset}`): dropping only narrows, and a code change can never hide everything.
// S3 fix pass (A-4, B-1): owner text the screen refuses, and a name that is a member of Object.prototype, drop the one
// entry at read time (parseToolsItems with `drops`): a built-in loses its text and keeps its hidden flag
// (`tool_text_dropped{tool}`), a preset is dropped (`preset_dropped{preset}`). The panel lists both (droppedTools).
// S3 fix pass (A-5): a section whose shell is valid but whose `items` is null or absent is unreadable like any other (one
// `settings_section_unreadable`), never silently fail-closed without a problem, nor read as missing.
// The `mailFilter` section (src/settings/mail-filter-doc.ts): missing is null (no filter); anything that fails its strict
// parse, a bound or `minReader` > 1 makes the WHOLE section unreadable, `{state:'unreadable', cause:'section'}` with one
// `settings_section_unreadable{section:'mailFilter'}`. No entry is ever dropped on its own: a dropped block rule would show
// mail the owner hid. A document that is not a version-1 document counts as holding an unreadable filter.
// S4, the `web` section (src/settings/web-doc.ts): missing is null (no web tools); a shell, a bound of the section or its daily
// limit that fails makes it unreadable: FAIL_CLOSED.web (no web tools) and one `settings_section_unreadable{section:'web'}`. One
// bad entry, or one whose name another tool has (built-in, renamed, preset, dropped preset, a former name, another web tool),
// is dropped on its own (`web_tool_dropped{webTool, field, reason}`): the other tool keeps the name.
// S5a, the `providers` section (src/settings/provider-doc.ts): missing is null (no such account; iCloud uses the Worker secret); a
// shell or a bound of the section that fails makes it unreadable: FAIL_CLOSED.providers and one
// `settings_section_unreadable{section:'providers'}`. One bad account, one whose id a stored sign-in account has (a dropped one
// included), or two at one mailbox are dropped on their own (`provider_account_dropped{account, field, reason}`).
// S5b, the `basics` section (src/settings/basics-doc.ts): missing is null (the config file's values); a shell, a member, a bound or
// `minReader` > 1 that fails makes the WHOLE section unreadable: FAIL_CLOSED.basics (all seven switches off for every account)
// and one `settings_section_unreadable{section:'basics'}`. Only a time zone this runtime does not know is dropped on its own
// (`basics_dropped{field:'timeZone'}`): the file's zone applies.
// The only gateway module this file imports is src/gateway/tool-catalog.ts, and only its function presetProblem, called
// at validation time, never at load (the catalogue reads the tool specs lazily).
import { presetProblem } from '../gateway/tool-catalog';
import { parseBasicsSection } from './basics-doc';
import { canonicalJson, utf8Bytes } from './canonical';
import {
  ALL_FAIL_CLOSED_VIEW, ALL_SECTION_NAMES, AccountSwitchesZ, AppIdZ, CODE_SETTINGS_VERSION, EMPTY_VIEW, FAIL_CLOSED, MAX_ACCOUNTS, MAX_APPS,
  PanelAccountZ, PanelAppZ, PanelPolicyZ, SectionShellZ, secretRefNames,
  type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy, type SectionName,
  type SettingsProblem, type SettingsView,
} from './doc';
import { UNREADABLE_SETTINGS, parseMailFilterSection } from './mail-filter-doc';
import { parseProvidersSection } from './provider-doc';
import {
  isCategoryToolName, MAX_TOOLS_SECTION_BYTES, parseToolsItems, reservedToolNames, toolsViewOf, type ToolsDrops, type ToolsItems,
  type ToolsView,
} from './tools-doc';
import { parseWebSection } from './web-doc';

export interface ValidatedDoc {
  /** The document as stored (deep-frozen), or null when nothing is stored or it is not a version-1 document. */
  readonly doc: PanelDoc | null;
  readonly view: SettingsView;
  readonly problems: readonly SettingsProblem[];
  /** The sections present in the stored document (readable or not). */
  readonly present: ReadonlySet<SectionName>;
}

/** A JSON-like object: prototype Object.prototype or null. */
export function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function deepFreeze<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const x of Object.values(v as Record<string, unknown>)) deepFreeze(x);
  }
  return v;
}

const ALL_SECTIONS: ReadonlySet<SectionName> = new Set(ALL_SECTION_NAMES);

function invalidDoc(): ValidatedDoc {
  return { doc: null, view: ALL_FAIL_CLOSED_VIEW, problems: Object.freeze([{ code: 'settings_doc_invalid' } as const]), present: ALL_SECTIONS };
}

/**
 * The view with each section in `present` at its fail-closed default and the others missing. `cause` is why the mail filter,
 * when it is one of them, cannot be applied: 'section' (the default), or 'settings' when the store did not answer.
 */
export function failClosedFor(present: Iterable<SectionName>, cause: 'section' | 'settings' = 'section'): SettingsView {
  const p = new Set(present);
  return Object.freeze({
    apps: p.has('apps') ? FAIL_CLOSED.apps : null,
    accounts: p.has('accounts') ? FAIL_CLOSED.accounts : null,
    icloud: p.has('icloud') ? FAIL_CLOSED.icloud : null,
    policy: p.has('policy') ? FAIL_CLOSED.policy : null,
    tools: p.has('tools') ? FAIL_CLOSED.tools : null,
    mailFilter: p.has('mailFilter') ? (cause === 'settings' ? UNREADABLE_SETTINGS : FAIL_CLOSED.mailFilter) : null,
    web: p.has('web') ? FAIL_CLOSED.web : null,
    providers: p.has('providers') ? FAIL_CLOSED.providers : null,
    basics: p.has('basics') ? FAIL_CLOSED.basics : null,
  });
}

/**
 * The tool entries the read-time parse dropped in `snapshot` (a SettingsSnapshot or a ValidatedDoc), named from its
 * problems, for the panel: `presets` from `preset_dropped` (a preset that no longer fits its base, whose text the screen
 * refuses, or whose name is a member of Object.prototype; still stored, removable with preset.remove), `builtins` from
 * `tool_text_dropped` (a built-in listed with its default text because its stored text is refused; by its default name).
 * Each list in problem order, without repeats.
 */
export function droppedTools(snapshot: { readonly problems: readonly SettingsProblem[] }): { presets: string[]; builtins: string[] } {
  const presets: string[] = [];
  const builtins: string[] = [];
  for (const p of snapshot?.problems ?? []) {
    if (p.code === 'preset_dropped' && typeof p.preset === 'string' && !presets.includes(p.preset)) presets.push(p.preset);
    if (p.code === 'tool_text_dropped' && typeof p.tool === 'string' && !builtins.includes(p.tool)) builtins.push(p.tool);
  }
  return { presets, builtins };
}

/**
 * The stored web tools the read-time parse dropped in `snapshot`, for the panel (S4): still stored, removable with web.remove.
 * `field` and `reason` as in `web_tool_dropped`. In problem order.
 */
export function droppedWebTools(snapshot: { readonly problems: readonly SettingsProblem[] }): { id: string; field: string; reason: string }[] {
  const out: { id: string; field: string; reason: string }[] = [];
  for (const p of snapshot?.problems ?? []) {
    if (p.code !== 'web_tool_dropped' || typeof p.webTool !== 'string') continue;
    out.push({ id: p.webTool, field: p.field ?? '', reason: p.reason ?? 'shape' });
  }
  return out;
}

/**
 * The stored provider accounts the read-time parse dropped in `snapshot`, for the panel (S5a): still stored, changeable with
 * provider.put and removable with provider.remove. `field` and `reason` as in `provider_account_dropped`. In problem order.
 */
export function droppedProviderAccounts(snapshot: { readonly problems: readonly SettingsProblem[] }): { id: string; field: string; reason: string }[] {
  const out: { id: string; field: string; reason: string }[] = [];
  for (const p of snapshot?.problems ?? []) {
    if (p.code !== 'provider_account_dropped' || typeof p.account !== 'string') continue;
    out.push({ id: p.account, field: p.field ?? '', reason: p.reason ?? 'shape' });
  }
  return out;
}

/** Every id the stored `accounts` section `sec` holds, read leniently (dropped accounts and an unreadable section included): the
 *  ids no provider account may have. */
export function storedSignInIds(sec: unknown): Set<string> {
  const out = new Set<string>();
  const items: unknown = isPlainObject(sec) ? sec.items : null;
  if (!Array.isArray(items)) return out;
  for (const a of Array.from(items as unknown[])) if (isPlainObject(a) && typeof a.id === 'string') out.add(a.id);
  return out;
}

/** One app map's items, or null when any entry fails (the whole section then fails closed). */
export function parseApps(items: unknown): Record<string, PanelApp> | null {
  if (!isPlainObject(items)) return null;
  const entries = Object.entries(items);
  if (entries.length > MAX_APPS) return null;
  const out: Record<string, PanelApp> = {};
  for (const [id, raw] of entries) {
    if (!AppIdZ.safeParse(id).success) return null;
    const r = PanelAppZ.safeParse(raw);
    if (!r.success || !secretRefNames(r.data.secretRef, id)) return null;
    out[id] = { ...r.data, secretRef: r.data.secretRef as PanelApp['secretRef'] };
  }
  return out;
}

/** One account list, or null when it is not an array, too long, has a failing entry or a duplicate id. */
export function parseAccounts(items: unknown): PanelAccount[] | null {
  if (!Array.isArray(items) || items.length > MAX_ACCOUNTS) return null;
  const out: PanelAccount[] = [];
  const ids = new Set<string>();
  for (const raw of Array.from(items as unknown[])) {
    const r = PanelAccountZ.safeParse(raw);
    if (!r.success || ids.has(r.data.id)) return null;
    ids.add(r.data.id);
    out.push(r.data as PanelAccount);
  }
  return out;
}

export function parseSwitches(items: unknown): AccountSwitches | null {
  const r = AccountSwitchesZ.safeParse(items);
  return r.success ? r.data : null;
}

export function parsePolicy(items: unknown): PanelPolicy | null {
  const r = PanelPolicyZ.safeParse(items);
  return r.success ? (r.data as PanelPolicy) : null;
}

/**
 * Whether the preset fits this code's tools: its base is a category tool and presetProblem finds nothing wrong with its
 * fixed and blocked keys. Any failure is "does not fit".
 */
export function presetFits(p: { base: unknown; fixed: unknown; blocked: unknown }): boolean {
  try {
    if (!isCategoryToolName(p.base)) return false;
    return presetProblem(p.base, p.fixed as Record<string, unknown>, p.blocked as readonly string[]) === null;
  } catch {
    return false;
  }
}

/**
 * A stored `tools` section (the whole shell `sec`, already known to have a readable shell, and its `items`): the view, or
 * null when unreadable. Entries the read-time parse drops (owner text the screen refuses, a name that is a member of
 * Object.prototype) are left out with one `tool_text_dropped{tool}` per built-in and one `preset_dropped{preset}` per
 * preset; presets that do not fit (presetFits) are left out, each with one `preset_dropped` problem. Problems are pushed
 * only when the section is readable.
 */
export function parseToolsSection(sec: unknown, items: unknown, problems: SettingsProblem[]): ToolsView | null {
  const drops: ToolsDrops = { builtins: [], presets: [] };
  const parsed: ToolsItems | null = parseToolsItems(items, drops);
  if (parsed === null) return null;
  if (utf8Bytes(canonicalJson(sec)) > MAX_TOOLS_SECTION_BYTES) return null;
  for (const tool of drops.builtins) problems.push({ code: 'tool_text_dropped', section: 'tools', tool });
  for (const preset of drops.presets) problems.push({ code: 'preset_dropped', section: 'tools', preset });
  for (const name of Object.keys(parsed.presets)) {
    if (presetFits(parsed.presets[name]!)) continue;
    delete parsed.presets[name];
    problems.push({ code: 'preset_dropped', section: 'tools', preset: name });
  }
  return toolsViewOf(parsed);
}

/**
 * Validates a parsed document. `raw` is what JSON.parse gave for the stored text (or a document built by planChange).
 * Never throws.
 */
export function validateDoc(raw: unknown): ValidatedDoc {
  try {
    if (!isPlainObject(raw) || raw.v !== 1 || !isPlainObject(raw.sections)) return invalidDoc();
    const sections = raw.sections;
    const problems: SettingsProblem[] = [];
    const present = new Set<SectionName>();
    const unreadable = (section: SectionName): void => { problems.push({ code: 'settings_section_unreadable', section }); };

    // The section wrapper and minReader; `items` when the section is present and this code may read it, `undefined` when
    // missing, null when present but unreadable (problem raised). S3 fix pass (A-5): a valid shell whose `items` is null
    // or absent is unreadable too, with its problem (it used to fail closed silently, or be read as missing).
    const itemsOf = (section: SectionName): unknown => {
      if (!Object.hasOwn(sections, section)) return undefined;
      present.add(section);
      const shell = SectionShellZ.safeParse(sections[section]);
      if (!shell.success || shell.data.minReader > CODE_SETTINGS_VERSION || shell.data.items === null || shell.data.items === undefined) {
        unreadable(section);
        return null;
      }
      return shell.data.items;
    };

    let apps: SettingsView['apps'] = null;
    const appItems = itemsOf('apps');
    if (appItems !== undefined) {
      const parsed = appItems === null ? null : parseApps(appItems);
      if (parsed === null && appItems !== null) unreadable('apps');
      apps = parsed ?? FAIL_CLOSED.apps;
    }

    let accounts: SettingsView['accounts'] = null;
    const accountItems = itemsOf('accounts');
    if (accountItems !== undefined) {
      const parsed = accountItems === null ? null : parseAccounts(accountItems);
      if (parsed === null && accountItems !== null) unreadable('accounts');
      if (parsed === null) {
        accounts = FAIL_CLOSED.accounts;
      } else {
        const known = apps ?? {};
        accounts = parsed.filter((a) => {
          if (Object.hasOwn(known, a.app)) return true;
          problems.push({ code: 'account_app_unknown', section: 'accounts', account: a.id, app: a.app });
          return false;
        });
      }
    }

    let icloud: SettingsView['icloud'] = null;
    const icloudItems = itemsOf('icloud');
    if (icloudItems !== undefined) {
      const parsed = icloudItems === null ? null : parseSwitches(icloudItems);
      if (parsed === null && icloudItems !== null) unreadable('icloud');
      icloud = parsed ?? FAIL_CLOSED.icloud;
    }

    let policy: SettingsView['policy'] = null;
    const policyItems = itemsOf('policy');
    if (policyItems !== undefined) {
      const parsed = policyItems === null ? null : parsePolicy(policyItems);
      if (parsed === null && policyItems !== null) unreadable('policy');
      policy = parsed ?? FAIL_CLOSED.policy;
    }

    let tools: SettingsView['tools'] = null;
    const toolItems = itemsOf('tools');
    if (toolItems !== undefined) {
      const parsed = toolItems === null ? null : parseToolsSection(sections.tools, toolItems, problems);
      if (parsed === null && toolItems !== null) unreadable('tools');
      tools = parsed ?? FAIL_CLOSED.tools;
    }

    let mailFilter: SettingsView['mailFilter'] = null;
    const filterItems = itemsOf('mailFilter');
    if (filterItems !== undefined) {
      const parsed = filterItems === null ? null : parseMailFilterSection(sections.mailFilter, filterItems);
      if (parsed === null && filterItems !== null) unreadable('mailFilter');
      mailFilter = parsed ?? FAIL_CLOSED.mailFilter;
    }

    let web: SettingsView['web'] = null;
    const webItems = itemsOf('web');
    if (webItems !== undefined) {
      // The names of the stored tools section, its dropped presets and an unreadable one included.
      const reserved = reservedToolNames(isPlainObject(sections.tools) ? sections.tools.items : null);
      const parsed = webItems === null ? null : parseWebSection(sections.web, webItems, reserved, problems);
      if (parsed === null && webItems !== null) unreadable('web');
      web = parsed ?? FAIL_CLOSED.web;
    }

    let providers: SettingsView['providers'] = null;
    const providerItems = itemsOf('providers');
    if (providerItems !== undefined) {
      const parsed = providerItems === null ? null
        : parseProvidersSection(sections.providers, providerItems, storedSignInIds(sections.accounts), problems);
      if (parsed === null && providerItems !== null) unreadable('providers');
      providers = parsed ?? FAIL_CLOSED.providers;
    }

    let basics: SettingsView['basics'] = null;
    const basicsItems = itemsOf('basics');
    if (basicsItems !== undefined) {
      const parsed = basicsItems === null ? null : parseBasicsSection(sections.basics, basicsItems, problems);
      if (parsed === null && basicsItems !== null) unreadable('basics');
      basics = parsed ?? FAIL_CLOSED.basics;
    }

    const view: SettingsView = apps === null && accounts === null && icloud === null && policy === null && tools === null && mailFilter === null
      && web === null && providers === null && basics === null
      ? EMPTY_VIEW : deepFreeze({ apps, accounts, icloud, policy, tools, mailFilter, web, providers, basics });
    return { doc: deepFreeze(raw as unknown as PanelDoc), view, problems: Object.freeze(problems), present };
  } catch {
    return invalidDoc();
  }
}

/**
 * Validates the stored text (settingsGet's `doc`): '' (nothing ever written) is the empty result (every section missing,
 * no problem); text that does not parse is the all-fail-closed result. Never throws.
 */
export function parseStoredDoc(text: string): ValidatedDoc {
  if (typeof text !== 'string') return invalidDoc();
  if (text === '') return { doc: null, view: EMPTY_VIEW, problems: Object.freeze([]), present: new Set() };
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return invalidDoc();
  }
  return validateDoc(raw);
}
