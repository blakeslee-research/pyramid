// The restore check page's view (S5b, R7): what restoring a settings file would change, built so that it is COMPLETE. Every
// setting the planned change touches (changedPathsOf) lies in a part; each part carries the passkey classifier's own verdict on
// that part alone (partVerdicts) and every line of the readable difference, uncut; a setting the lines cannot put into words is
// either counted on the page (when it disappears) or the restore is refused (when it would arrive). The red list is built from
// the VALIDATED views, never from text of the file, and every part the classifier calls 'widen' is named in it.
// Pure: no I/O, no clock. A view that cannot be built completely throws RestoreViewError.
import { applyBasics, baseConfigOf, type Config } from '../core/config';
import type { LinkInfo } from '../core/state';
import { capLabel } from './pages/layout';
import { ruleSentence } from './pages/mail-filter';
import type { ChangeLineView, NeedView, PlanWarning, RestorePartView, RestorePlanView } from './pages/types';
import {
  ALL_SECTION_NAMES, canonicalJson, emptyDoc,
  type AccountSwitches, type PanelDoc, type PanelPolicy, type SectionName, type SettingsView,
} from '../settings/doc';
import { CATEGORY_IDS, DEFAULT_FILTER_AI, newFilterPolicy, policyFor, type FilterRule, type FrozenFilterPolicy, type ReadyMailFilter } from '../settings/mail-filter-doc';
import { changedPathsOf, flattenDoc } from '../settings/plan';
import type { SettingsFile, SettingsNeed } from '../settings/transfer';
import type { ValidatedDoc } from '../settings/validate';
import { WEB_DEFAULT_GLOBAL_DAILY, type WebTool } from '../settings/web-doc';
import { CATEGORIES } from '../gateway/mail-filter/categories';
import { ICLOUD_PAGE_PATH, providerAccountPath } from './provider-form';
import { WEB_TOOL_PATH, addressOf } from './web-tools-form';

export class RestoreViewError extends Error {
  constructor(reason: 'secrets_unknown' | 'links_unknown' | 'unknown_part' | 'no_verdict' | 'not_shown') {
    super(reason);
    this.name = 'RestoreViewError';
  }
}

/** What a missing iCloud or policy section means (the deployment's values). */
export interface RestoreFallback { icloud: Readonly<AccountSwitches>; policy: Readonly<PanelPolicy> }

export interface RestoreViewInput {
  file: Pick<SettingsFile, 'exportedAt' | 'from' | 'covers'>;
  mark: 'own' | 'other' | 'unknown';
  cur: ValidatedDoc;
  next: ValidatedDoc;
  verdicts: Readonly<Partial<Record<SectionName, 'same' | 'narrow' | 'widen'>>>;
  /** needsOf(next.view). */
  needs: readonly SettingsNeed[];
  /** The names of the stored secrets; null: they could not be read (the view is then refused). */
  stored: ReadonlySet<string> | null;
  links: readonly LinkInfo[] | null;
  /** EVERY line of the readable difference from the current document to `doc`, no value cut. */
  linesOf: (doc: PanelDoc) => ChangeLineView[];
  /** Whether the readable difference shows the setting at this flattenDoc path. */
  shownPath: (path: string) => boolean;
  /** The deployment Config: what "as the config file says" means for the switches and iCloud's names. */
  cfg: Config;
  fallback: RestoreFallback;
}

export const PART_TITLES: Readonly<Record<SectionName, string>> = Object.freeze({
  mailFilter: 'Mail filter', web: 'Web tools', apps: 'Provider apps', accounts: 'Accounts', providers: 'Accounts at other providers',
  policy: 'Policy (send list, limits, shared calendars)', icloud: 'iCloud switches',
  basics: 'iCloud addresses and folders, time zone, switches for every account', tools: 'Tools',
});
/** The order of the parts on the page. */
const PART_ORDER: readonly SectionName[] = ['mailFilter', 'web', 'apps', 'accounts', 'providers', 'policy', 'icloud', 'basics', 'tools'];

const FAMILY_WORDS: Readonly<Record<string, string>> = Object.freeze({
  'mail.read': 'read mail', 'mail.write': 'change mail', 'mail.send': 'send mail', 'calendar.read': 'read calendars',
  'calendar.write': 'change calendars', 'contacts.read': 'read contacts', 'contacts.write': 'change contacts',
});

const named = (s: string): string => `“${s}”`;
/** An account or app by its label AND its id: labels need not be unique, and two may look the same. */
const namedId = (label: string, id: string): string => `${named(label)} (${id})`;

/** Characters that change how a text reads without being seen (controls but the line feed, format and bidirectional
 *  characters, line and paragraph separators), written out as \u{…}: on this page a value must read as what it is. */
const HIDDEN_RE = /(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const visible = (s: string): string => s.replace(HIDDEN_RE, (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`);
const visibleWarning = (w: PlanWarning): PlanWarning => ({ text: visible(w.text), ...(w.items === undefined ? {} : { items: w.items.map(visible) }) });
const visibleLine = (l: ChangeLineView): ChangeLineView => ({
  what: visible(l.what), before: l.before === null ? null : visible(l.before), after: l.after === null ? null : visible(l.after),
});

// ----- what needs typing again -----

function needText(n: SettingsNeed, who: string): string {
  switch (n.kind) {
    case 'app-secret': return `Client secret needed for the provider app ${who}`;
    case 'web-key': return `Key needed for the web tool ${who}`;
    case 'account-password': return `Password needed for the account ${who}`;
    case 'icloud-password': return 'The iCloud app-specific password is needed: iCloud is refused until it is typed';
    default: return `Not signed in: ${who}`;
  }
}

function needHref(n: SettingsNeed): string {
  switch (n.kind) {
    case 'app-secret': return '/owner/apps';
    case 'web-key': return `${WEB_TOOL_PATH}?id=${encodeURIComponent(n.id)}`;
    case 'account-password': return providerAccountPath(n.id);
    case 'icloud-password': return ICLOUD_PAGE_PATH;
    default: return `/owner/account?id=${encodeURIComponent(n.id)}`;
  }
}

/**
 * Splits what the entries of `view` need into what has to be typed (or signed in) again and what a stored secret or sign-in
 * already answers. A secret is there when its name is stored (the name is computed from the destination); a sign-in when the
 * account has a stored one of its app's provider. null: the stored names or sign-ins that decide it could not be read.
 * `restore` (the restore check page): accounts and apps are named with their ids, and a stored client secret whose app has
 * another provider in the current settings has to be typed again (its seal names the provider; its stored name does not).
 */
export function splitNeeds(view: SettingsView, needs: readonly SettingsNeed[], stored: ReadonlySet<string> | null,
  links: readonly LinkInfo[] | null, restore?: { cur: SettingsView }): { needs: NeedView[]; usesStored: string[] } | null {
  const missing: NeedView[] = [];
  const usesStored: string[] = [];
  for (const n of needs) {
    const who = restore === undefined || n.kind === 'web-key' || n.kind === 'icloud-password' ? named(n.label) : namedId(n.label, n.id);
    if (n.kind === 'sign-in') {
      if (links === null) return null;
      const account = (view.accounts ?? []).find((a) => a.id === n.id);
      const app = account === undefined || view.apps === null || !Object.hasOwn(view.apps, account.app) ? undefined : view.apps[account.app];
      const row = links.find((l) => l.account === n.id && (app === undefined || l.provider === app.provider));
      if (row === undefined) missing.push({ text: needText(n, who), href: needHref(n) });
      else usesStored.push(`The account ${who} will use the stored sign-in of ${row.address}, if its app’s client ID is the one that sign-in was made with.`);
      continue;
    }
    if (stored === null) return null;
    const curApps = restore?.cur.apps ?? null;
    const otherProvider = n.kind === 'app-secret' && curApps !== null && view.apps !== null && Object.hasOwn(curApps, n.id)
      && Object.hasOwn(view.apps, n.id) && curApps[n.id]?.provider !== view.apps[n.id]?.provider;
    if (n.ref === null || !stored.has(n.ref)) missing.push({ text: needText(n, who), href: needHref(n) });
    else if (otherProvider) {
      missing.push({
        text: `${needText(n, who)}: its provider changes, so the stored one cannot be used. Type it on the Provider apps page (“Still needed” does not list it).`,
        href: needHref(n),
      });
    } else {
      usesStored.push(n.kind === 'app-secret' ? `The stored client secret of the provider app ${who}`
        : n.kind === 'web-key' ? `The stored key of the web tool ${who}`
          : n.kind === 'account-password' ? `The stored password of the account ${who}`
            : 'The iCloud password stored on this panel');
    }
  }
  return { needs: missing, usesStored };
}

// ----- what gets looser, what is removed or tightened -----

export interface LooserContext {
  cfg: Config;
  fallback: RestoreFallback;
  stored: ReadonlySet<string> | null;
}

/** The groups, in the order the page shows them. */
const GROUPS = [
  'filterRules', 'filter', 'web', 'apps', 'accounts', 'servers', 'details', 'sendLists', 'calendars', 'limits', 'switches', 'tools', 'texts',
  'names',
] as const;
type Group = (typeof GROUPS)[number];
const LOOSER_HEADINGS: Readonly<Record<Group, string>> = Object.freeze({
  filterRules: 'Mail filter rules that are removed, so the mail they hid can reach Claude again:',
  filter: 'The mail filter hides less:',
  web: 'Web tools added, changed or switched on:',
  apps: 'Provider apps added or changed:',
  accounts: 'Accounts added:',
  servers: 'Servers, sign-in names or passwords of accounts changed:',
  details: 'Folder names, connections, address books and other details of accounts changed:',
  sendLists: 'Claude may send to more addresses:',
  calendars: 'Claude may change more shared calendars:',
  limits: 'Daily limits raised or removed:',
  switches: 'Switched on:',
  tools: 'Hidden tools shown again:',
  texts: 'New or changed tool names, descriptions and presets, which Claude reads:',
  names: 'Your own iCloud addresses and sign-in names change:',
});
const TIGHTER_HEADINGS: Readonly<Record<Group, string>> = Object.freeze({
  filterRules: 'Mail filter rules added or removed that show Claude less:',
  filter: 'The mail filter hides more:',
  web: 'Web tools removed or switched off:',
  apps: 'Provider apps removed:',
  accounts: 'Accounts removed (their stored sign-ins, passwords and data stay until you clean them up):',
  servers: 'Servers and sign-in names:',
  details: 'Details of accounts:',
  sendLists: 'Claude may send to fewer addresses:',
  calendars: 'Claude may change fewer shared calendars:',
  limits: 'Daily limits added or lowered:',
  switches: 'Switched off:',
  tools: 'Tools hidden:',
  texts: 'Tool names and descriptions:',
  names: 'Your own addresses:',
});

class Bag {
  private readonly items = new Map<Group, string[]>();
  add(group: Group, item: string): void {
    const list = this.items.get(group);
    if (list === undefined) this.items.set(group, [item]);
    else list.push(item);
  }
  warnings(headings: Readonly<Record<Group, string>>): PlanWarning[] {
    return GROUPS.flatMap((g) => {
      const items = this.items.get(g);
      return items === undefined ? [] : [{ text: headings[g], items }];
    });
  }
}

interface Bags { looser: Bag; tighter: Bag }

const NO_FILTER: ReadyMailFilter = Object.freeze({ state: 'ready' as const, defaults: newFilterPolicy(), accounts: {}, ai: { ...DEFAULT_FILTER_AI } });
const categoryName = (id: string): string => (Object.hasOwn(CATEGORIES, id) ? CATEGORIES[id as keyof typeof CATEGORIES].label : id);
const sentence = (r: Readonly<FilterRule>): string => ruleSentence({ ...r, field: r.kind === 'address' || r.kind === 'domain' ? r.field : null });

function mailFilterDifferences(cur: SettingsView, next: SettingsView, bags: Bags): void {
  const { looser, tighter } = bags;
  const x0 = cur.mailFilter;
  const y0 = next.mailFilter;
  if (y0?.state === 'unreadable') {
    if (x0?.state !== 'unreadable') tighter.add('filter', 'The mail filter cannot be read afterwards, so Claude reads no mail.');
    return;
  }
  if (x0?.state === 'unreadable') {
    looser.add('filter', 'The mail filter cannot be read now, so Claude reads no mail. After the restore Claude reads mail again'
      + `${y0 === null ? ', with no filter at all' : ''}.`);
  }
  const a = x0 === null || x0.state === 'unreadable' ? NO_FILTER : x0;
  const b = y0 ?? NO_FILTER;
  const ids = [...new Set([...Object.keys(a.accounts), ...Object.keys(b.accounts)])].sort();
  for (const id of [null, ...ids]) {
    const who = id === null ? 'All accounts without their own settings' : `Account ${id}`;
    const x: FrozenFilterPolicy = id === null ? a.defaults : policyFor(a, id);
    const y: FrozenFilterPolicy = id === null ? b.defaults : policyFor(b, id);
    const had = new Set(x.rules.map((r) => canonicalJson(r)));
    const has = new Set(y.rules.map((r) => canonicalJson(r)));
    for (const r of x.rules) {
      if (has.has(canonicalJson(r))) continue;
      if (r.effect === 'block') looser.add('filterRules', `${who}: ${sentence(r)}`);
      else tighter.add('filterRules', `${who}, removed: ${sentence(r)}`);
    }
    for (const r of y.rules) {
      if (had.has(canonicalJson(r))) continue;
      if (r.effect === 'block') tighter.add('filterRules', `${who}, added: ${sentence(r)}`);
      else looser.add('filter', `${who}, a rule that lets mail through is added: ${sentence(r)}`);
    }
    if (x.mode !== y.mode) {
      if (y.mode === 'block') looser.add('filter', `${who}: Claude sees everything except what the filter catches, not only what you allow`);
      else tighter.add('filter', `${who}: Claude sees only what you allow`);
    }
    for (const c of CATEGORY_IDS) {
      const was = x.categories.includes(c);
      if (was === y.categories.includes(c)) continue;
      if (was) looser.add('filter', `${who}: ${categoryName(c)} mail is no longer hidden`);
      else tighter.add('filter', `${who}: ${categoryName(c)} mail is hidden`);
    }
    if (x.ai !== y.ai) (y.ai ? tighter : looser).add('filter', `${who}: the AI check is switched ${y.ai ? 'on' : 'off'}`);
    const capX = x.aiDailyCalls ?? Number.POSITIVE_INFINITY;
    const capY = y.aiDailyCalls ?? Number.POSITIVE_INFINITY;
    if (capX !== capY) (capY < capX ? looser : tighter).add('filter', `${who}: ${capY < capX ? 'fewer' : 'more'} AI checks a day`);
  }
  if (a.ai.model !== b.ai.model) looser.add('filter', `Another AI model judges the mail: ${a.ai.model} → ${b.ai.model}`);
  if (a.ai.dailyCalls !== b.ai.dailyCalls) {
    (b.ai.dailyCalls < a.ai.dailyCalls ? looser : tighter).add('filter', `AI checks a day for all accounts: ${a.ai.dailyCalls} → ${b.ai.dailyCalls}`);
  }
  if (a.ai.threshold !== b.ai.threshold) {
    (b.ai.threshold > a.ai.threshold ? looser : tighter).add('filter', `How sure the AI must be before a message is hidden: ${a.ai.threshold} → ${b.ai.threshold}`);
  }
}

/** Lower is tighter; a missing limit is none. */
function limit(bags: Bags, what: string, x: number | null | undefined, y: number | null | undefined): void {
  const a = x ?? Number.POSITIVE_INFINITY;
  const b = y ?? Number.POSITIVE_INFINITY;
  if (a === b) return;
  const word = (n: number): string => (n === Number.POSITIVE_INFINITY ? 'no limit' : String(n));
  (b > a ? bags.looser : bags.tighter).add('limits', `${what}: ${word(a)} → ${word(b)}`);
}

function caps(bags: Bags, who: string, x: Readonly<Record<string, number>> | undefined, y: Readonly<Record<string, number>> | undefined): void {
  for (const action of [...new Set([...Object.keys(x ?? {}), ...Object.keys(y ?? {})])].sort()) {
    limit(bags, `${who}${capLabel(action)}`, x?.[action], y?.[action]);
  }
}

/** Entries added (into `more`) and removed (into `fewer`). */
function lists(more: Bag, fewer: Bag, group: Group, who: string, x: readonly string[], y: readonly string[]): void {
  for (const v of y) if (!x.includes(v)) more.add(group, `${who}${v}`);
  for (const v of x) if (!y.includes(v)) fewer.add(group, `${who}${v}`);
}

/** An account's own send list: none means the global list alone applies. */
function ownList(bags: Bags, who: string, x: readonly string[] | undefined, y: readonly string[] | undefined): void {
  if (x === undefined && y === undefined) return;
  if (x === undefined) {
    bags.tighter.add('sendLists', `${who}: gets a send list of its own (${(y ?? []).join(', ') || 'nobody'})`);
  } else if (y === undefined) {
    bags.looser.add('sendLists', `${who}: no longer has its own send list, so the global list applies`);
  } else lists(bags.looser, bags.tighter, 'sendLists', `${who}: `, x, y);
}

/** A switch that shows Claude more when it goes on (`restricts`: when it goes off, as read-only and draft-only do). */
function flip(bags: Bags, what: string, x: boolean, y: boolean, restricts = false): void {
  if (x === y) return;
  const more = restricts ? !y : y;
  (more ? bags.looser : bags.tighter).add('switches', `${what}: ${y ? 'on' : 'off'}`);
}

function accountSwitches(bags: Bags, who: string, x: Readonly<AccountSwitches>, y: Readonly<AccountSwitches>): void {
  flip(bags, `${who}, switched on`, x.enabled, y.enabled);
  for (const op of ['read', 'write', 'send'] as const) flip(bags, `${who}, ${op}`, x.ops[op], y.ops[op]);
  flip(bags, `${who}, read-only`, x.readOnly, y.readOnly, true);
  flip(bags, `${who}, draft-only`, x.draftOnly, y.draftOnly, true);
}

function webLine(t: Readonly<WebTool>, stored: ReadonlySet<string> | null): string {
  const key = t.keyRef === null ? 'no key' : stored !== null && stored.has(t.keyRef) ? 'the stored key will be used' : 'a key must be typed';
  return `${named(t.name)}: ${t.method} ${addressOf({ host: t.host, path: t.path, query: t.query })}, `
    + `${t.effect === 'read' ? 'only reads' : 'changes things'}, ${key}, switched ${t.enabled ? 'on' : 'off'}`;
}

function webDifferences(cur: SettingsView, next: SettingsView, ctx: LooserContext, bags: Bags): void {
  const before = new Map((cur.web?.tools ?? []).map((t) => [t.id, t]));
  const after = new Map((next.web?.tools ?? []).map((t) => [t.id, t]));
  for (const [id, t] of after) {
    const old = before.get(id);
    if (old === undefined) {
      bags.looser.add('web', `Added ${webLine(t, ctx.stored)}`);
      continue;
    }
    if (canonicalJson(old) === canonicalJson(t)) continue;
    const onlySwitch = canonicalJson({ ...old, enabled: t.enabled }) === canonicalJson(t);
    if (onlySwitch && !t.enabled) bags.tighter.add('web', `Switched off ${named(t.name)}`);
    else bags.looser.add('web', `${onlySwitch ? 'Switched on' : 'Changed'} ${webLine(t, ctx.stored)}`);
    limit(bags, `${named(t.name)}, calls a day`, old.dailyLimit, t.dailyLimit);
    limit(bags, `${named(t.name)}, calls a minute`, old.perMinute, t.perMinute);
  }
  for (const [id, t] of before) if (!after.has(id)) bags.tighter.add('web', `Removed ${named(t.name)}`);
  const daily = (v: SettingsView): number | null => (v.web === null ? WEB_DEFAULT_GLOBAL_DAILY : v.web.dailyCalls);
  limit(bags, 'Web tools, calls a day all together', daily(cur), daily(next));
}

type Provider = NonNullable<SettingsView['providers']>['accounts'][number];

function providerWords(a: Provider): string {
  const parts = [
    a.mail === null ? null : `mail at ${a.mail.imapHost} and ${a.mail.smtpHost}:${a.mail.smtpPort}`,
    a.calendar === null ? null : `calendars at ${[a.calendar.root, ...a.calendar.hosts].join(', ')}`,
    a.contacts === null ? null : `contacts at ${[a.contacts.root, ...a.contacts.hosts].join(', ')}`,
    `user name ${a.user}`,
    a.smtpUser === null ? null : `user name for sending ${a.smtpUser}`,
    a.address === null ? null : `address ${a.address}`,
    a.aliases.length === 0 ? null : `further addresses ${a.aliases.join(', ')}`,
    a.outboundAllowlist === undefined ? null : `may send to ${a.outboundAllowlist.join(', ') || 'nobody'}`,
  ];
  return parts.filter((x): x is string => x !== null).join('; ');
}

/** Where an account's password goes and as whom, and which addresses are the owner's. */
const destination = (a: Provider): string => canonicalJson([
  a.kind, a.user, a.smtpUser, a.address, [...a.aliases], a.mail === null ? null : [a.mail.imapHost, a.mail.smtpHost, a.mail.smtpPort],
  a.calendar === null ? null : [a.calendar.root, [...a.calendar.hosts]], a.contacts === null ? null : [a.contacts.root, [...a.contacts.hosts]],
]);

/** What a change of an account at another provider changes beside its servers, names, switches and lists. */
function providerDetails(bags: Bags, who: string, a: Provider, b: Provider): void {
  const note = (text: string): void => bags.looser.add('details', `${who}${text}`);
  if (a.kind !== b.kind) note(b.kind === 'icloud' ? ': is now another Apple Account' : ': is now an account at another provider');
  if (a.tag !== b.tag) note(`: personal or work: ${a.tag} → ${b.tag}`);
  if (a.mail !== null && b.mail !== null) {
    const x: Readonly<Record<string, string | undefined>> = a.mail.folders;
    const y: Readonly<Record<string, string | undefined>> = b.mail.folders;
    for (const role of [...new Set([...Object.keys(x), ...Object.keys(y)])].sort()) {
      if (x[role] !== y[role]) note(`: folder for ${role}: ${x[role] ?? 'found by itself'} → ${y[role] ?? 'found by itself'}`);
    }
    if (a.mail.serverSavesSent !== b.mail.serverSavesSent) note(`: the server saves sent mail itself: ${b.mail.serverSavesSent ? 'on' : 'off'}`);
  }
  if (a.contacts !== null && b.contacts !== null && a.contacts.book !== b.contacts.book) {
    note(`: address book: ${a.contacts.book ?? 'found by itself'} → ${b.contacts.book ?? 'found by itself'}`);
  }
}

function providerDifferences(cur: SettingsView, next: SettingsView, ctx: LooserContext, bags: Bags): void {
  const before = new Map((cur.providers?.accounts ?? []).map((a) => [a.id, a]));
  const after = new Map((next.providers?.accounts ?? []).map((a) => [a.id, a]));
  for (const [id, b] of after) {
    const a = before.get(id);
    const who = namedId(b.label, id);
    if (a === undefined) {
      bags.looser.add('accounts', `${who}: ${providerWords(b)}`);
      continue;
    }
    if (destination(a) !== destination(b)) bags.looser.add('servers', `${who}: ${providerWords(b)}`);
    providerDetails(bags, who, a, b);
    flip(bags, `${who}, switched on`, a.enabled, b.enabled);
    flip(bags, `${who}, read-only`, a.readOnly, b.readOnly, true);
    flip(bags, `${who}, draft-only`, a.draftOnly, b.draftOnly, true);
    for (const service of ['mail', 'calendar', 'contacts'] as const) {
      const x = a[service]?.ops as Readonly<Record<string, boolean>> | undefined;
      const y = b[service]?.ops as Readonly<Record<string, boolean>> | undefined;
      for (const op of ['read', 'write', 'send']) {
        if (x?.[op] === undefined && y?.[op] === undefined) continue;
        flip(bags, `${who}, ${service} ${op}`, x?.[op] === true, y?.[op] === true);
      }
    }
    ownList(bags, who, a.outboundAllowlist, b.outboundAllowlist);
    lists(bags.looser, bags.tighter, 'calendars', `${who}: `, a.calendar?.shared ?? [], b.calendar?.shared ?? []);
    caps(bags, `${who}: `, a.dailyCaps, b.dailyCaps);
  }
  for (const [id, a] of before) if (!after.has(id)) bags.tighter.add('accounts', namedId(a.label, id));
  const had = cur.providers?.icloudPassword === true;
  const has = next.providers?.icloudPassword === true;
  if (had !== has) {
    bags.looser.add('servers', has ? 'iCloud signs in with the password stored on this panel'
      : baseConfigOf(ctx.cfg).hasApplePassword ? 'iCloud signs in with the deployment’s secret APPLE_APP_PASSWORD again'
        : 'iCloud stops working: the password stored on this panel is no longer used, and the deployment has no secret APPLE_APP_PASSWORD');
  }
}

function accountDifferences(cur: SettingsView, next: SettingsView, bags: Bags): void {
  const appsA = cur.apps ?? {};
  const appsB = next.apps ?? {};
  for (const [id, b] of Object.entries(appsB)) {
    const a = Object.hasOwn(appsA, id) ? appsA[id] : undefined;
    if (a !== undefined && a.provider === b.provider && a.clientId === b.clientId && a.authority === b.authority) continue;
    bags.looser.add('apps', `${namedId(b.label, id)}: ${b.provider === 'google' ? 'Google' : 'Microsoft'}, client ID ${b.clientId}`
      + `${b.provider === 'google' ? '' : `, who may sign in: ${b.authority}`}`);
  }
  for (const [id, a] of Object.entries(appsA)) if (!Object.hasOwn(appsB, id)) bags.tighter.add('apps', namedId(a.label, id));
  const before = new Map((cur.accounts ?? []).map((a) => [a.id, a]));
  const after = new Map((next.accounts ?? []).map((a) => [a.id, a]));
  for (const [id, b] of after) {
    const a = before.get(id);
    const app = Object.hasOwn(appsB, b.app) ? appsB[b.app] : undefined;
    const through = `signs in through ${app === undefined ? named(b.app) : namedId(app.label, b.app)}`;
    const who = namedId(b.label, id);
    if (a === undefined) {
      bags.looser.add('accounts', `${who}: ${through}`
        + `${b.outboundAllowlist === undefined ? '' : `, may send to ${b.outboundAllowlist.join(', ') || 'nobody'}`}`);
      continue;
    }
    if (a.app !== b.app) bags.looser.add('servers', `${who}: ${through}`);
    if (a.loginHint !== b.loginHint) bags.looser.add('details', `${who}: sign-in address hint: ${a.loginHint ?? 'none'} → ${b.loginHint ?? 'none'}`);
    accountSwitches(bags, who, a, b);
    ownList(bags, who, a.outboundAllowlist, b.outboundAllowlist);
    caps(bags, `${who}: `, a.dailyCaps, b.dailyCaps);
  }
  for (const [id, a] of before) if (!after.has(id)) bags.tighter.add('accounts', namedId(a.label, id));
}

function ruleDifferences(cur: SettingsView, next: SettingsView, ctx: LooserContext, bags: Bags): void {
  const a = cur.policy ?? ctx.fallback.policy;
  const b = next.policy ?? ctx.fallback.policy;
  lists(bags.looser, bags.tighter, 'sendLists', 'Every account: ', a.outboundAllowlist, b.outboundAllowlist);
  lists(bags.looser, bags.tighter, 'calendars', '', a.writableSharedCalendars, b.writableSharedCalendars);
  caps(bags, 'All accounts: ', a.dailyCaps, b.dailyCaps);
  accountSwitches(bags, 'iCloud', cur.icloud ?? ctx.fallback.icloud, next.icloud ?? ctx.fallback.icloud);
}

function basicsDifferences(cur: SettingsView, next: SettingsView, ctx: LooserContext, bags: Bags): void {
  const a = applyBasics(ctx.cfg, cur.basics);
  const b = applyBasics(ctx.cfg, next.basics);
  for (const [f, words] of Object.entries(FAMILY_WORDS)) {
    const family = f as keyof typeof a.flags;
    flip(bags, `Every account, ${words}`, a.flags[family] === true, b.flags[family] === true);
  }
  const names: [string, string, string][] = [
    ['The address Claude sends from', a.mail?.address ?? 'none', b.mail?.address ?? 'none'],
    ['The sign-in name for mail', a.mail?.imapUser ?? 'none', b.mail?.imapUser ?? 'none'],
    ['The sign-in name for calendars and contacts', a.dav?.user ?? 'none', b.dav?.user ?? 'none'],
    ['Your further own addresses', (cur.basics?.icloud?.aliases ?? []).join(', ') || 'none', (next.basics?.icloud?.aliases ?? []).join(', ') || 'none'],
  ];
  for (const [what, x, y] of names) if (x !== y) bags.looser.add('names', `${what}: ${x} → ${y}`);
  const x: Readonly<Record<string, string | undefined>> = a.mailboxOverrides;
  const y: Readonly<Record<string, string | undefined>> = b.mailboxOverrides;
  for (const role of [...new Set([...Object.keys(x), ...Object.keys(y)])].sort()) {
    if (x[role] !== y[role]) bags.looser.add('details', `iCloud folder for ${role}: ${x[role] ?? 'found by itself'} → ${y[role] ?? 'found by itself'}`);
  }
  if (a.imapMaxConnections !== b.imapMaxConnections) {
    bags.looser.add('details', `iCloud mail connections at once: ${a.imapMaxConnections} → ${b.imapMaxConnections}`);
  }
}

/** What Claude reads that the owner wrote: a new name or description of a built-in tool, a new or changed preset. */
function toolTexts(cur: SettingsView, next: SettingsView, bags: Bags): void {
  const before = new Map(Object.entries(cur.tools?.builtin ?? {}));
  for (const [tool, o] of Object.entries(next.tools?.builtin ?? {})) {
    const old = before.get(tool);
    const name = o?.name ?? tool;
    if (name !== tool && name !== (old?.name ?? tool)) bags.looser.add('texts', `Tool ${tool}: Claude sees it under the new name ${name}`);
    if (o?.description !== undefined && o.description !== old?.description) bags.looser.add('texts', `Tool ${tool}: a new description`);
  }
  const presets = new Map(Object.entries(cur.tools?.presets ?? {}));
  for (const [name, p] of Object.entries(next.tools?.presets ?? {})) {
    const old = presets.get(name);
    const core = (v: typeof p): string => canonicalJson({ base: v.base, description: v.description, fixed: v.fixed, blocked: v.blocked });
    if (old === undefined) bags.looser.add('texts', `New preset ${name} (of ${p.base})`);
    else if (core(old) !== core(p)) bags.looser.add('texts', `Changed preset ${name} (of ${p.base})`);
  }
}

function toolDifferences(cur: SettingsView, next: SettingsView, bags: Bags): void {
  toolTexts(cur, next, bags);
  const hidden = (v: SettingsView): string[] => Object.entries(v.tools?.builtin ?? {}).filter(([, o]) => o?.hidden === true).map(([n]) => n);
  // Shown again is looser, hidden is tighter.
  lists(bags.tighter, bags.looser, 'tools', '', hidden(cur), hidden(next));
}

function differences(cur: ValidatedDoc, next: ValidatedDoc, ctx: LooserContext): Bags {
  const bags: Bags = { looser: new Bag(), tighter: new Bag() };
  mailFilterDifferences(cur.view, next.view, bags);
  webDifferences(cur.view, next.view, ctx, bags);
  accountDifferences(cur.view, next.view, bags);
  providerDifferences(cur.view, next.view, ctx, bags);
  ruleDifferences(cur.view, next.view, ctx, bags);
  basicsDifferences(cur.view, next.view, ctx, bags);
  toolDifferences(cur.view, next.view, bags);
  return bags;
}

/** "What gets looser": the mail filter's removed rules first and in full, then web tools, accounts, servers, send lists,
 *  shared calendars, limits, switches, shown tools and own names. */
export function looserList(cur: ValidatedDoc, next: ValidatedDoc, ctx: LooserContext): PlanWarning[] {
  return differences(cur, next, ctx).looser.warnings(LOOSER_HEADINGS);
}

// ----- the view -----

const sectionOfPath = (p: string): string => p.split('/', 1)[0] ?? '';

/** `base` with only `name` taken from `from` (or removed when `from` has none). */
function withPart(base: PanelDoc, from: PanelDoc, name: SectionName): PanelDoc {
  const sections = { ...(base.sections as Record<string, unknown>) };
  if (Object.hasOwn(from.sections, name)) sections[name] = (from.sections as Record<string, unknown>)[name];
  else delete sections[name];
  return { ...base, sections: sections as PanelDoc['sections'] };
}

function partsOf(input: RestoreViewInput): RestorePartView[] {
  const curDoc = input.cur.doc ?? emptyDoc();
  const nextDoc = input.next.doc ?? emptyDoc();
  const a = flattenDoc(curDoc);
  const b = flattenDoc(nextDoc);
  const changed = changedPathsOf(a, b);
  // A change outside the known sections has no part to appear in.
  if (changed.some((p) => !(ALL_SECTION_NAMES as readonly string[]).includes(sectionOfPath(p)))) throw new RestoreViewError('unknown_part');
  const parts: RestorePartView[] = [];
  for (const name of PART_ORDER) {
    const paths = changed.filter((p) => sectionOfPath(p) === name);
    if (paths.length === 0) continue;
    const verdict = input.verdicts[name];
    if (verdict === undefined) throw new RestoreViewError('no_verdict');
    const lines = input.linesOf(withPart(curDoc, nextDoc, name));
    let gone = 0;
    for (const p of paths) {
      if (p === `${name}/minReader`) {
        // Added or removed with its part, this is shown through the part's lines; changed on its own it gets a line.
        if (a.has(p) && b.has(p)) lines.push({ what: `${PART_TITLES[name]}: format of the stored settings`, before: a.get(p) ?? null, after: b.get(p) ?? null });
        continue;
      }
      if (input.shownPath(p)) continue;
      // A setting the page cannot put into words: never one that would arrive.
      if (b.has(p)) throw new RestoreViewError('not_shown');
      gone++;
    }
    if (gone > 0) {
      lines.push({ what: `${PART_TITLES[name]}: ${gone} stored setting${gone === 1 ? '' : 's'} this version cannot show ${gone === 1 ? 'is' : 'are'} replaced`, before: null, after: null });
    }
    if (lines.length === 0) {
      // Stored explicitly now what applied anyway (or the other way round).
      lines.push({ what: `${PART_TITLES[name]}: ${paths.length} stored setting${paths.length === 1 ? '' : 's'} saved differently, with no line that differs`, before: null, after: null });
    }
    parts.push({ name, title: PART_TITLES[name], verdict: verdict === 'widen' ? 'widen' : 'narrow', lines });
  }
  return parts;
}

/** As the file says it, and only what has the expected form. */
function madeOf(file: RestoreViewInput['file']): RestorePlanView['made'] {
  const at = Date.parse(file.exportedAt);
  const { hostname, revision } = file.from;
  return {
    at: Number.isFinite(at) ? at : null,
    hostname: typeof hostname === 'string' && /^[a-z0-9.-]{1,253}$/.test(hostname) ? hostname : null,
    revision: Number.isSafeInteger(revision) && revision >= 0 ? revision : null,
  };
}

/** The check page's view of a planned restore. Throws RestoreViewError when it cannot be complete. */
export function restoreView(input: RestoreViewInput): RestorePlanView {
  if (input.stored === null) throw new RestoreViewError('secrets_unknown');
  const split = splitNeeds(input.next.view, input.needs, input.stored, input.links, { cur: input.cur.view });
  if (split === null) throw new RestoreViewError('links_unknown');
  // Going back from the panel's iCloud password without a deployment secret leaves iCloud with none.
  if (input.cur.view.providers?.icloudPassword === true && input.next.view.providers?.icloudPassword !== true
    && !baseConfigOf(input.cfg).hasApplePassword) {
    split.needs.unshift({ text: 'iCloud needs its app-specific password', href: ICLOUD_PAGE_PATH });
  }
  const parts = partsOf(input);
  const bags = differences(input.cur, input.next, { cfg: input.cfg, fallback: input.fallback, stored: input.stored });
  const looser = bags.looser.warnings(LOOSER_HEADINGS);
  // The classifier's verdict is the last word: EVERY part it calls looser is pointed at, whatever is named above, since one
  // named item must not stand for the part's other loosenings.
  const widened = parts.filter((p) => p.verdict === 'widen').map((p) => p.title);
  if (widened.length > 0) looser.push({ text: 'These parts let Claude do more. Read all their changed lines below:', items: widened });
  return {
    made: madeOf(input.file), mark: input.mark, looser: looser.map(visibleWarning),
    tighter: bags.tighter.warnings(TIGHTER_HEADINGS).map(visibleWarning),
    needs: split.needs.map((n) => ({ text: visible(n.text), href: n.href })), usesStored: split.usesStored.map(visible),
    kept: PART_ORDER.filter((n) => !input.file.covers.includes(n)).map((n) => PART_TITLES[n]),
    parts: parts.map((p) => ({ ...p, lines: p.lines.map(visibleLine) })),
  };
}
