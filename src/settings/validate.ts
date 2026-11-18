// Validation of the stored settings document (Run 2, S2). Turns stored JSON text, or a parsed document, into the
// per-section view the code applies (src/settings/doc.ts SettingsView) plus problems, under the section rule:
//  - a missing section is null (the deployment values apply);
//  - a present section whose `minReader` is above CODE_SETTINGS_VERSION, or whose wrapper or items fail their schema, gets
//    its fail-closed default and one `settings_section_unreadable` problem naming the section;
//  - a document that is not a version-1 document at all fails closed in all four sections (`settings_doc_invalid`).
// Inside a readable `accounts` section, an account naming an app the `apps` view does not hold is dropped on its own
// (`account_app_unknown`): it could not sign in or call anything anyway, and dropping it only narrows.
// NEVER THROWS: any internal failure is the all-fail-closed result. Problems carry codes and identifiers, never values.
import {
  ALL_FAIL_CLOSED_VIEW, AccountSwitchesZ, AppIdZ, CODE_SETTINGS_VERSION, EMPTY_VIEW, FAIL_CLOSED, MAX_ACCOUNTS, MAX_APPS,
  PanelAccountZ, PanelAppZ, PanelPolicyZ, SECTION_NAMES, SectionShellZ, secretRefNames,
  type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy, type SectionName,
  type SettingsProblem, type SettingsView,
} from './doc';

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

const ALL_SECTIONS: ReadonlySet<SectionName> = new Set(SECTION_NAMES);

function invalidDoc(): ValidatedDoc {
  return { doc: null, view: ALL_FAIL_CLOSED_VIEW, problems: Object.freeze([{ code: 'settings_doc_invalid' } as const]), present: ALL_SECTIONS };
}

/** The view with each section in `present` at its fail-closed default and the others missing. */
export function failClosedFor(present: Iterable<SectionName>): SettingsView {
  const p = new Set(present);
  return Object.freeze({
    apps: p.has('apps') ? FAIL_CLOSED.apps : null,
    accounts: p.has('accounts') ? FAIL_CLOSED.accounts : null,
    icloud: p.has('icloud') ? FAIL_CLOSED.icloud : null,
    policy: p.has('policy') ? FAIL_CLOSED.policy : null,
  });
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
    // missing, null when present but unreadable (problem raised).
    const itemsOf = (section: SectionName): unknown => {
      if (!Object.hasOwn(sections, section)) return undefined;
      present.add(section);
      const shell = SectionShellZ.safeParse(sections[section]);
      if (!shell.success || shell.data.minReader > CODE_SETTINGS_VERSION) { unreadable(section); return null; }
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

    const view: SettingsView = apps === null && accounts === null && icloud === null && policy === null
      ? EMPTY_VIEW : deepFreeze({ apps, accounts, icloud, policy });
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
