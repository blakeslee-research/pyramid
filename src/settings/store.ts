// The settings store (Run 2, S2): the only module that writes the settings document (settingsApply) and the sealed panel
// secrets (secretPut, secretDelete), and that seals a panel-entered secret (sealPanelSecret, for a web tool's key
// sealWebToolKey, and for the password of a provider account or of iCloud sealAccountPassword).
//
// loadSettings, once per /mcp request (src/mcp/handler.ts) and on the owner pages:
//  - PANEL_SETTINGS=off → {rev: -1, doc: null, source: 'off'}: deployment values only, no panel accounts (break-glass).
//    THE MAIL FILTER IS THE ONE EXCEPTION: the switch must not show mail the owner hid, so the store is read as below and the
//    view keeps `mailFilter` (and only that): enforced when readable, `{state:'unreadable'}` when the stored section cannot
//    be read or the read fails, null when no filter is stored. Every other stored section is ignored.
//  - Every case: ONE settingsGet(knownRev). The isolate keeps the last parsed head {rev, parsed}; while it is younger than 60 s
//    its rev is passed as knownRev and an `unchanged` answer reuses it (the same view object, so the Config overlay and the
//    gateway model memos hit). Past 60 s the head is read in full again, because a restored store could reissue a revision
//    number with another document.
//  - A failed read → source 'unavailable': every section present in the last known head (every section when nothing is
//    known, or when that head is older than 60 s) gets its fail-closed default, and one `config` error line (reason
//    settings_unavailable, the error's constructor name). S3: the same holds for `tools`, whose default hides every
//    built-in tool and has no preset: with a fresh head that had no tools section the built-ins stay as they are. And for
//    `mailFilter`, whose default refuses every call that reads or names stored mail (cause 'settings').
//
// applyChange, in order: (1) re-plan the edit from a fresh loadSettings, a different hash or base is a conflict; (2) a
// widening change needs the passkey step-up bound to that hash (verifyStepUp); (3) each secret: sealPanelSecret (a web tool's
// key: sealWebToolKey, bound to the tool's id and host; an account's password: sealAccountPassword, bound to the account and all
// its servers and user names) then secretPut; (4) settingsApply (compare-and-set on the base
// revision); (5) one owner log line with the revision, the direction, the number of changed paths and the first LOG_PATHS_MAX of
// them (never a value). secretPut has no compare-and-set and is not atomic with settingsApply:
// a lost compare-and-set after (3) answers `conflict`. The secret then sits under its name: the same name is the secret the
// owner just confirmed with the passkey, now in use (the conflict then says `secretWritten: true`, and the panel says so);
// a new name is an orphan, removed only by the explicit panel action (forgetUnusedSecrets), so an undo can still restore
// an app.
import type { OwnerSession } from '../auth/session';
import { verifyStepUp, type StepUpProof } from '../auth/stepup';
import { baseConfigOf, parsePanelSettings } from '../core/config';
import type { AppDeps } from '../core/context';
import { BridgeError } from '../core/errors';
import { ICLOUD_PANEL_LOGIN, type PasswordOwner } from '../core/provider-endpoints';
import { accountPasswordRefOf, appSecretAad, sealAccountPassword, sealPanelSecret, sealWebToolKey } from '../core/secrets';
import { stateCall, type SealedSecretInfo, type SettingsRevision } from '../core/state';
import { ALL_SECTION_NAMES, EMPTY_VIEW, canonicalJson, type PanelDoc, type SettingsProblem, type SettingsSnapshot } from './doc';
import { planChange, type PlannedChange } from './plan';
import { PROVIDERS_MIN_READER, providerItemsShape, providerOwner, providerProblem, type ProviderAccountDef } from './provider-doc';
import { failClosedFor, isPlainObject, parseApps, parseStoredDoc, type ValidatedDoc } from './validate';
import { WEB_MIN_READER, webItemsShape } from './web-doc';

export type { SettingsSnapshot } from './doc';

/** How long a cached head may be revalidated by revision before it is read in full again. */
export const SETTINGS_CACHE_TTL_MS = 60_000;
/** The page size the owner's change log should ask settingsHistory for (it reads every document to size it, C§28). */
export const SETTINGS_HISTORY_PAGE = 25;

/** The changed paths one log line is given at most (a restore can change thousands); `count` is how many there were. */
const LOG_PATHS_MAX = 50;

interface CacheEntry {
  rev: number;
  at: number;
  fetchedAt: number;
  parsed: ValidatedDoc;
  snap: SettingsSnapshot;
  unavailable: SettingsSnapshot | null;
}

let cache: CacheEntry | null = null;

/** Forgets the isolate's cached head (tests; and after every apply). */
export function resetSettingsCache(): void {
  cache = null;
}

const OFF: SettingsSnapshot = Object.freeze({
  rev: -1, doc: null, problems: Object.freeze([]) as readonly SettingsProblem[], source: 'off' as const, view: EMPTY_VIEW, at: 0,
});

let unavailableNothingKnown: SettingsSnapshot | null = null;

/**
 * The snapshot of a failed read. A cached head younger than SETTINGS_CACHE_TTL_MS keeps its missing sections missing (the
 * deployment's values) and fails closed in the ones it has; with no head, or one older than that (the stored document may
 * have gained sections since, so a deployment value could be wider than what is stored now), every section fails closed
 * (S3: `tools` included, so no tool is listed until the store answers). The mail filter follows the same rule: null when the
 * young head had no `mailFilter` section; `{state:'unreadable', cause:'settings'}` when it had one (readable or not: it may
 * have been tightened since), and with no head or an old one (the stored document may have gained one since).
 */
function unavailableSnapshot(now: number): SettingsSnapshot {
  const problem: SettingsProblem = { code: 'settings_unavailable' };
  if (cache === null || now < cache.fetchedAt || now - cache.fetchedAt >= SETTINGS_CACHE_TTL_MS) {
    unavailableNothingKnown ??= Object.freeze({
      rev: -1, doc: null, problems: Object.freeze([problem]), source: 'unavailable' as const,
      view: failClosedFor(ALL_SECTION_NAMES, 'settings'), at: 0,
    });
    return unavailableNothingKnown;
  }
  cache.unavailable ??= Object.freeze({
    rev: cache.rev, doc: cache.parsed.doc, problems: Object.freeze([...cache.parsed.problems, problem]), source: 'unavailable' as const,
    view: failClosedFor(cache.parsed.present, 'settings'), at: cache.at,
  });
  return cache.unavailable;
}

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

function isHead(r: unknown): r is { rev: number; at: number; doc: string } {
  if (typeof r !== 'object' || r === null) return false;
  const h = r as { rev?: unknown; at?: unknown; doc?: unknown };
  return typeof h.rev === 'number' && Number.isInteger(h.rev) && h.rev >= 0 && typeof h.doc === 'string'
    && (h.at === undefined || typeof h.at === 'number');
}

const SWITCHED_OFF = new WeakMap<SettingsSnapshot, SettingsSnapshot>();

/**
 * `snap` as it applies under PANEL_SETTINGS=off: nothing but the mail filter (see the header). OFF itself when there is no
 * filter; else one snapshot per read head, so the filter's view object is the same from request to request.
 */
function switchedOff(snap: SettingsSnapshot): SettingsSnapshot {
  const mailFilter = snap.view.mailFilter;
  if (mailFilter === null) return OFF;
  let off = SWITCHED_OFF.get(snap);
  if (off === undefined) {
    // Only the problems that say something about the filter: whether it, or the settings at all, could be read.
    const problems = snap.problems.filter((p) => p.code === 'settings_unavailable' || p.code === 'settings_doc_invalid' || p.section === 'mailFilter');
    off = Object.freeze({ ...OFF, problems: Object.freeze(problems), view: Object.freeze({ ...EMPTY_VIEW, mailFilter }) });
    SWITCHED_OFF.set(snap, off);
  }
  return off;
}

/**
 * The settings for one request (see the header). Never throws. `cid` is the request's correlation id (log lines only).
 */
export async function loadSettings(deps: Pick<AppDeps, 'state' | 'env' | 'log'>, cid: string): Promise<SettingsSnapshot> {
  const snap = await readHead(deps, cid);
  return parsePanelSettings(deps.env.PANEL_SETTINGS).off ? switchedOff(snap) : snap;
}

/** The stored head's snapshot, whatever the switch says (loadSettings applies it). Never throws. */
async function readHead(deps: Pick<AppDeps, 'state' | 'log'>, cid: string): Promise<SettingsSnapshot> {
  const now = Date.now();
  const fresh = cache !== null && now >= cache.fetchedAt && now - cache.fetchedAt < SETTINGS_CACHE_TTL_MS ? cache : null;
  try {
    let r: unknown = await stateCall(deps.state, 'settingsGet', fresh === null ? -1 : fresh.rev);
    if (isPlainObject(r) && r.unchanged === true) {
      if (fresh !== null && r.rev === fresh.rev) return fresh.snap;
      r = await stateCall(deps.state, 'settingsGet', -1);
    }
    if (!isHead(r)) throw new BridgeError('internal', { reason: 'settings_head_invalid' });
    const parsed = parseStoredDoc(r.doc);
    const at = typeof r.at === 'number' ? r.at : 0;
    const snap: SettingsSnapshot = Object.freeze({
      rev: r.rev, doc: parsed.doc, problems: parsed.problems, source: 'store' as const, view: parsed.view, at,
    });
    cache = { rev: r.rev, at, fetchedAt: now, parsed, snap, unavailable: null };
    return snap;
  } catch (e) {
    deps.log.error('config', { cid, reason: 'settings_unavailable', errName: errName(e) });
    return unavailableSnapshot(now);
  }
}

/**
 * The revision an undo of `rev` restores (rev - 1), or undefined when it is no longer kept (then the undo is refused:
 * never an undo of the oldest kept revision). For rev 1 it is the empty document (revision 0 is never stored).
 */
export async function undoPrior(deps: Pick<AppDeps, 'state'>, rev: number): Promise<SettingsRevision | undefined> {
  if (!Number.isInteger(rev) || rev < 1) return undefined;
  if (rev === 1) return { rev: 0, at: 0, doc: '', summary: '', undoOf: null };
  const r = await stateCall(deps.state, 'settingsRevision', rev - 1);
  return r === null || r.rev !== rev - 1 ? undefined : r;
}

/** Whether an undo of `rev` may be offered: rev 1 always (its predecessor is the empty document), else rev - 1 is kept. */
export function isUndoable(rev: number, keptRevs: ReadonlySet<number>): boolean {
  return Number.isInteger(rev) && rev >= 1 && (rev === 1 || keptRevs.has(rev - 1));
}

/** The app of `next` whose secret ref is `name`, for the seal's additional data. */
function appOfSecret(next: PanelDoc, name: string): { id: string; provider: 'google' | 'microsoft'; clientId: string } | null {
  const sec = next.sections.apps;
  const apps = isPlainObject(sec) ? parseApps((sec as { items?: unknown }).items) : null;
  if (apps === null) return null;
  for (const [id, app] of Object.entries(apps)) if (app.secretRef === name) return { id, provider: app.provider, clientId: app.clientId };
  return null;
}

/**
 * Every key reference the stored web tools of `doc` hold (dropped entries included, read as stored), with its owner for the
 * seal's additional data; empty when there is no web section, null when it cannot be read.
 */
function webKeyOwners(doc: PanelDoc | null): Map<string, { id: string; host: string }> | null {
  const out = new Map<string, { id: string; host: string }>();
  if (doc === null || !Object.hasOwn(doc.sections, 'web')) return out;
  const sec: unknown = doc.sections.web;
  const items = isPlainObject(sec) && sec.minReader === WEB_MIN_READER ? webItemsShape(sec.items) : null;
  if (items === null) return null;
  for (const id of Object.keys(items.tools)) {
    const e = items.tools[id];
    if (!isPlainObject(e) || typeof e.keyRef !== 'string') continue;
    // The tool the reference names wins over a bad entry that holds the same one.
    if (out.has(e.keyRef) && !e.keyRef.startsWith(`tool:${id}:`)) continue;
    out.set(e.keyRef, { id, host: typeof e.host === 'string' ? e.host : '' });
  }
  return out;
}

/**
 * Every password reference the stored provider accounts of `doc` hold, dropped accounts included, and iCloud's, each with the
 * login object it belongs to (null for an account that is not valid: its password is kept, and nothing can be sealed for it);
 * empty when there is no providers section, null when it cannot be read.
 */
function passwordOwners(doc: PanelDoc | null): Map<string, PasswordOwner | null> | null {
  const out = new Map<string, PasswordOwner | null>();
  if (doc === null || !Object.hasOwn(doc.sections, 'providers')) return out;
  const sec: unknown = doc.sections.providers;
  const items = isPlainObject(sec) && sec.minReader === PROVIDERS_MIN_READER ? providerItemsShape(sec.items) : null;
  if (items === null) return null;
  for (const id of Object.keys(items.accounts)) {
    const e = items.accounts[id];
    if (!isPlainObject(e) || typeof e.passwordRef !== 'string') continue;
    // The account the reference names wins over a bad entry that holds the same one.
    if (out.has(e.passwordRef) && !e.passwordRef.startsWith(`acct:${id}:`)) continue;
    out.set(e.passwordRef, providerProblem(e, '') === null ? providerOwner(id, e as unknown as ProviderAccountDef) : null);
  }
  if (items.icloudPassword !== null) out.set(items.icloudPassword.ref, ICLOUD_PANEL_LOGIN);
  return out;
}

/** Seals one secret of a planned change for its owner in `next`: a web tool's key (`tool:`), the password of a provider account
 *  or of iCloud (`acct:`) or an app's client secret. */
async function sealFor(deps: AppDeps, next: PanelDoc, s: { name: string; plain: string }): Promise<string> {
  if (s.name.startsWith('tool:')) {
    const tool = webKeyOwners(next)?.get(s.name);
    if (tool === undefined) throw new BridgeError('internal', { reason: 'settings_secret_tool_missing' });
    return sealWebToolKey(deps.env, s.plain, tool);
  }
  if (s.name.startsWith('acct:')) {
    const owner = passwordOwners(next)?.get(s.name) ?? null;
    // The name is computed again from the servers it is sealed for, so a password is never stored under another account's name.
    if (owner === null || (await accountPasswordRefOf(owner)) !== s.name) throw new BridgeError('internal', { reason: 'settings_secret_account_missing' });
    return sealAccountPassword(deps.env, s.plain, owner);
  }
  const app = appOfSecret(next, s.name);
  if (app === null) throw new BridgeError('internal', { reason: 'settings_secret_app_missing' });
  return sealPanelSecret(deps.env, s.plain, appSecretAad(app));
}

/**
 * Applies a planned change (see the header). `p` is what the owner confirmed; it is re-planned from fresh state and must
 * hash the same. Throws only for a sealing or state failure before anything is applied (a secret may then be orphaned).
 * A conflict after a secretPut that REPLACED a secret an app, a web tool or an account of the current head uses (the same name: a new
 * client secret for an unchanged client id, a new key for an unchanged host, a new password for unchanged servers) carries `secretWritten: true`: that new secret
 * is stored and in use, although the rest of the change was not saved.
 */
export async function applyChange(deps: AppDeps, p: PlannedChange, proof: StepUpProof | null, session: OwnerSession):
  Promise<{ rev: number } | { conflict: number; secretWritten?: true } | { refused: 'stepup_required' | 'stepup_invalid' }> {
  const cid = 'owner-settings';
  const fresh = await loadSettings(deps, cid);
  if (fresh.source !== 'store') return { conflict: fresh.rev };
  const prior = p.edit.kind === 'undo' ? await undoPrior(deps, p.edit.rev) : undefined;
  const again = await planChange(fresh, p.edit, deps.env, baseConfigOf(deps.cfg), prior);
  if ('refused' in again || again.hash !== p.hash || again.base !== p.base) return { conflict: fresh.rev };

  if (again.direction !== 'narrow') {
    if (proof === null || proof === undefined) return { refused: 'stepup_required' };
    if (!(await verifyStepUp(deps, session, again.hash, proof))) return { refused: 'stepup_invalid' };
  }

  // The secret names an app, a web tool or an account of the current head already uses: a put under one of them replaces a live
  // secret.
  const live = new Set([...Object.values(fresh.view.apps ?? {}).map((a) => a.secretRef as string), ...(webKeyOwners(fresh.doc)?.keys() ?? []),
    ...(passwordOwners(fresh.doc)?.keys() ?? [])]);
  let liveReplaced = false;
  for (const s of again.secretPuts) {
    const sealed = await sealFor(deps, again.next, s);
    await stateCall(deps.state, 'secretPut', s.name, sealed);
    if (live.has(s.name)) liveReplaced = true;
  }
  const conflict = (rev: number): { conflict: number; secretWritten?: true } => (liveReplaced ? { conflict: rev, secretWritten: true } : { conflict: rev });

  let r: { ok: true; rev: number; at: number } | { ok: false; rev: number };
  try {
    r = await stateCall(deps.state, 'settingsApply', again.base, canonicalJson(again.next), again.summary, again.undoOf);
  } catch (e) {
    // An argument the object refuses (an undo target pruned meanwhile) or a state failure: the document was not written.
    resetSettingsCache();
    deps.log.error('config', { cid, reason: 'settings_apply_failed', errName: errName(e) });
    return conflict(fresh.rev);
  }
  resetSettingsCache();
  if (!r.ok) return conflict(r.rev);
  deps.log.info('owner_settings', { cid, rev: r.rev, direction: again.direction, count: again.changedPaths.length,
    paths: again.changedPaths.slice(0, LOG_PATHS_MAX) });
  return { rev: r.rev };
}

/**
 * The `app:` secrets no app of `doc` references, the `tool:` keys no stored web tool does and the `acct:` passwords no stored
 * provider account (nor iCloud's panel password) does, dropped entries included (the
 * panel shows them; forgetUnusedSecrets deletes them). Conservative: no `tool:` key when the web section cannot be read, no
 * `acct:` password when the providers section cannot be read, and
 * none when `doc` is null or its apps section cannot be read, so a secret that might be in use is never listed.
 */
export function unusedSecretNames(secrets: readonly SealedSecretInfo[], doc: PanelDoc | null): string[] {
  if (doc === null || !isPlainObject(doc) || !isPlainObject(doc.sections)) return [];
  const used = new Set<string>();
  if (Object.hasOwn(doc.sections, 'apps')) {
    const sec = doc.sections.apps as unknown;
    if (!isPlainObject(sec) || sec.minReader !== 1) return [];
    const apps = parseApps(sec.items);
    if (apps === null) return [];
    for (const app of Object.values(apps)) used.add(app.secretRef);
  }
  const keys = webKeyOwners(doc);
  const passwords = passwordOwners(doc);
  const unused = (name: string): boolean =>
    (name.startsWith('app:') ? !used.has(name)
      : name.startsWith('tool:') ? keys !== null && !keys.has(name)
        : name.startsWith('acct:') && passwords !== null && !passwords.has(name));
  return secrets.filter((s) => typeof s.name === 'string' && unused(s.name)).map((s) => s.name);
}

/**
 * The panel's "forget unused secrets": deletes each `app:`, `tool:` or `acct:` secret the head document does not reference and that was put
 * before the head was written (a secret put after it may belong to an apply still in flight). Returns how many.
 */
export async function forgetUnusedSecrets(deps: AppDeps): Promise<{ deleted: number }> {
  const snap = await loadSettings(deps, 'owner-settings');
  if (snap.source !== 'store' || snap.doc === null) return { deleted: 0 };
  const list = await stateCall(deps.state, 'secretList');
  const unused = new Set(unusedSecretNames(list, snap.doc));
  let deleted = 0;
  for (const s of list) {
    if (!unused.has(s.name) || !(s.at < snap.at)) continue;
    if (await stateCall(deps.state, 'secretDelete', s.name)) deleted++;
  }
  deps.log.info('owner_action', { reason: 'secrets_forget_unused', count: deleted });
  return { deleted };
}
