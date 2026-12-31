// account_info (DESIGN §7 tool 1; D6b plan §2 row 1, owner decision 1) and the registration of accounts_list
// (src/mcp/tools/accounts.ts). Always listed; account_info calls no provider (configuration and Durable Object reads
// only) and is not enveloped. Everything per account is limited to the accounts the grant sees (SEC-103); global-scope
// limits and usage appear only for a grant that sees everything (tags '*', every grant in D6b).
//
// Run 2 S2: a Google or Microsoft account's row also carries `hint` (a plain sentence when its status is not ok:
// not_linked, app_credentials_rejected, relink_required, insufficient_scope, config_problem), `signedInAs` (the display
// address recorded at sign-in,
// or null), `provider` ('google' | 'microsoft') and, when the stored sign-in allows more than the account's switches,
// `signInAllowsMore: true` (owner decision: allowed and reported; every call is still held to the switches). Its usage is
// the `account:<id>` scope (counters `<action>@a:<id>`), as for every account. Never a scope string, an id or a secret.
// An iCloud row is unchanged. Any mail account's row ends with `mailFilter: true` when the owner's mail filter applies to it
// (without a stored filter no row changes): that a filter exists, never what it catches.
import type { McpServer } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import { LEGACY_ACCOUNT } from '../../config/binding-policy';
import { getGatewayConfigFor } from '../../config/load';
import type { GatewayConfig } from '../../config/schema';
import { policyForBinding, type CapScope } from '../../core/policy';
import type { AccountHealth, DailyQuotaKey, ScopedDailyQuotaKey } from '../../core/state';
import {
  bindingDetailsWith, isProviderBinding, restKindOfConnector, stateStatusReads, visibleBindings, type BindingDetail, type GrantView,
  type StatusReads, type VisibleBinding,
} from '../../gateway/accounts';
import type { AccountId } from '../../gateway/contract';
import { encodeGlobalId } from '../../gateway/ids';
import { toolSurface, type SurfaceEntry } from '../../gateway/surface';
import { accountFilter } from '../../settings/mail-filter-doc';
import { quotaKeyFor, type StateQuotaAction } from '../../state/state-keys';
import { AccountsListInput, EmptyInput } from '../schemas';
import { READ_ONLY, registerBridgeTool, SERVER_INSTRUCTIONS, type BridgeAnnotations, type ToolDeps } from '../server';
import { ACCOUNTS_LIST_DESCRIPTION, ACCOUNTS_LIST_TITLE, accountsList } from './accounts';

/** Each per-day action: its quota action, its usageToday field, and its limits field. */
const USAGE: readonly { action: StateQuotaAction; field: string; limit: string }[] = [
  { action: 'send', field: 'send', limit: 'sendPerDay' },
  { action: 'drafts', field: 'drafts', limit: 'draftsPerDay' },
  { action: 'mail-updates', field: 'mailUpdates', limit: 'mailUpdatesPerDay' },
  { action: 'mail-trash', field: 'mailTrash', limit: 'mailTrashPerDay' },
  { action: 'calendar-writes', field: 'calendarWrites', limit: 'calendarWritesPerDay' },
  { action: 'contact-writes', field: 'contactWrites', limit: 'contactWritesPerDay' },
  { action: 'deletes', field: 'deletes', limit: 'deletesPerDay' },
];

/** The grant view of a request without ToolDeps.grant (tests only): every v1 grant sees everything in D6b (D7a narrows). */
const ALL: GrantView = { tags: '*' };

const pad = (n: number, w = 2): string => String(n).padStart(w, '0');

/** `YYYY-MM-DDTHH:MM:SS±HH:MM` for `ms` in `timeZone` (falls back to UTC on any failure). */
export function localIso(ms: number, timeZone: string): string {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    }).formatToParts(new Date(ms));
    const get = (type: string): number => Number(parts.find((p) => p.type === type)?.value);
    const y = get('year'); const mo = get('month'); const d = get('day'); const h = get('hour'); const mi = get('minute'); const s = get('second');
    if ([y, mo, d, h, mi, s].some((n) => !Number.isFinite(n))) throw new RangeError('parts');
    const asUtc = Date.UTC(y, mo - 1, d, h, mi, s);
    const offMin = Math.round((asUtc - Math.floor(ms / 1000) * 1000) / 60_000);
    const sign = offMin < 0 ? '-' : '+';
    const abs = Math.abs(offMin);
    return `${pad(y, 4)}-${pad(mo)}-${pad(d)}T${pad(h)}:${pad(mi)}:${pad(s)}${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
  } catch {
    return new Date(ms).toISOString().replace(/\.\d{3}Z$/, '+00:00');
  }
}

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** A fresh limits row of one scope: every field null (no limit set). */
function emptyLimits(): Record<string, number | null> {
  const row: Record<string, number | null> = {};
  for (const u of USAGE) row[u.limit] = null;
  return row;
}

/**
 * The daily limits per scope: "account:<id>" for every account, and "global" / "tag:<t>" where a policy caps an action
 * there (S5a: even when it is the only cap, since a shared cap is counted once for all accounts, src/gateway/quotas.ts
 * chargeQuota). In synthesized mode that is today's LIMIT_*_PER_DAY values under "account:icloud". Global scopes are
 * dropped for a grant that does not see everything (SEC-103).
 */
function limitsByScope(model: GatewayConfig | null, accounts: readonly AccountId[], bindings: readonly VisibleBinding[],
  grant: GrantView): Record<string, Record<string, number | null>> {
  const out: Record<string, Record<string, number | null>> = {};
  for (const a of accounts) out[`account:${a}`] = emptyLimits();
  if (model === null) return out;
  const setMin = (scope: string, field: string, limit: number): void => {
    if (scope === 'global' && grant.tags !== '*') return;
    const row = out[scope] ?? (out[scope] = emptyLimits());
    const prev = row[field];
    row[field] = prev === null || prev === undefined ? limit : Math.min(prev, limit);
  };
  for (const a of accounts) {
    const caps = bindings.filter((b) => b.account === a).flatMap((b) => {
      try {
        return [...(policyForBinding(model, a, b.category)?.caps ?? [])];
      } catch {
        return [];
      }
    });
    for (const u of USAGE) {
      for (const c of caps) if (c.action === u.action) setMin(c.scope, u.limit, c.limit);
    }
  }
  return out;
}

/** The counter key of `action` on `scope` (bare for account:icloud, exactly today's keys). */
function usageKey(scope: string, action: StateQuotaAction): DailyQuotaKey | ScopedDailyQuotaKey {
  return quotaKeyFor(scope as CapScope, action) as DailyQuotaKey | ScopedDailyQuotaKey;
}

/** Whether a stored mail filter applies to the account (one this code cannot read applies to every account). Settings that
 *  could not be read say nothing of a filter. */
function mailFiltered(t: ToolDeps, account: AccountId): boolean {
  const f = accountFilter(t.deps.mailFilter?.view ?? null, account);
  return f.state === 'on' || (f.state === 'unreadable' && f.cause === 'section');
}

async function accountInfo(t: ToolDeps, grant: GrantView): Promise<unknown> {
  const { cfg, state, log } = t.deps;
  const cid = t.scope.correlationId;
  const now = t.deps.now();

  const bindings = visibleBindings(t.deps, grant);
  const accounts: AccountId[] = [];
  for (const b of bindings) if (!accounts.includes(b.account)) accounts.push(b.account);

  let model: GatewayConfig | null = null;
  try {
    model = getGatewayConfigFor(t.deps.env, cfg);
  } catch {
    model = null;
  }
  const limits = limitsByScope(model, accounts, bindings, grant);

  // Today's usage, a read of the counter (null = it failed). An account's own counters are written by every call, capped
  // or not. A shared scope's counter is written only for the actions capped there (S5a: the others are null, not 0).
  const usageToday: Record<string, Record<string, number | null>> = {};
  const reads: Promise<void>[] = [];
  for (const scope of Object.keys(limits)) {
    const row: Record<string, number | null> = {};
    for (const u of USAGE) row[u.field] = null;
    usageToday[scope] = row;
    for (const u of USAGE) {
      if (!scope.startsWith('account:') && limits[scope]![u.limit] === null) continue;
      reads.push((async () => {
        try {
          row[u.field] = (await state.countQuota(usageKey(scope, u.action), 0)).used;
        } catch (e) {
          row[u.field] = null;
          log.warn('quota', { cid, tool: 'account_info', errName: errName(e) });
        }
      })());
    }
  }

  // Per-account health (one Durable Object read for every account shown; null fields when it failed). The status of a Google
  // or Microsoft account reads the same answer (no second healthFor).
  type Health = { circuitOpen: boolean | null; lastOkAt: string | null; lastErrorCode: string | null };
  const health = new Map<AccountId, Health>();
  const healthAccounts = accounts.slice(0, 32);
  let healthCall: Promise<readonly AccountHealth[]> | null = null;
  const healthRead = (async () => {
    if (accounts.length === 0) return;
    try {
      healthCall = state.healthFor(healthAccounts);
      const rows = await healthCall;
      for (const h of rows) {
        health.set(h.account, {
          circuitOpen: h.circuit.open,
          lastOkAt: h.lastOkAt === null ? null : new Date(h.lastOkAt).toISOString(),
          lastErrorCode: h.lastErrorCode,
        });
      }
    } catch (e) {
      log.warn('audit', { cid, tool: 'account_info', reason: 'health', errName: errName(e) });
    }
  })();

  // Per-account status: the first binding status that is not ok, in category order (null when it could not be read).
  // The Durable Object is read once per kind for every binding (one linkList per call, as before D6b; health shared above).
  const base = stateStatusReads(t.deps);
  const statusReads: StatusReads = {
    circuitOpen: () => base.circuitOpen(),
    links: () => base.links(),
    // S5a: whether the stored passwords are there (names only; asked only for an account that has one).
    secretNames: async () => (await base.secretNames?.()) ?? new Set<string>(),
    health: async (list) => {
      const shared = healthCall;
      if (shared !== null && list.every((a) => healthAccounts.includes(a))) return (await shared).filter((h) => list.includes(h.account));
      return base.health(list);
    },
  };
  const statusRead = bindingDetailsWith(t.deps, bindings, statusReads).then((all) => accounts.map((a) => {
    const mine = all.filter((_, i) => bindings[i]!.account === a);
    if (mine.some((d) => d === null)) return null;
    const details = mine as BindingDetail[];
    return details.find((d) => d.status !== 'ok') ?? details[0] ?? null;
  }));

  await Promise.all([...reads, healthRead]);
  const details = await statusRead;

  const accountRows = accounts.map((a, i) => {
    const mine = bindings.filter((b) => b.account === a);
    const d = details[i] ?? null;
    const row: Record<string, unknown> = {
      account: a,
      label: mine[0]?.label ?? a,
      address: mine.find((b) => b.address !== null)?.address ?? null,
      status: d === null ? null : d.status,
      health: health.get(a) ?? { circuitOpen: null, lastOkAt: null, lastErrorCode: null },
    };
    // S5a: a password account whose status has something to say (a password to type again, or one that was refused; an
    // iCloud row has a hint only for the password stored on the owner page).
    if (!mine.some((b) => restKindOfConnector(b.binding.connector) !== null) && d !== null && d.hint !== null) row.hint = d.hint;
    // Google and Microsoft accounts only (an iCloud row is unchanged).
    if (mine.some((b) => restKindOfConnector(b.binding.connector) !== null)) {
      const rest = d === null ? null : d;
      if (rest !== null && rest.hint !== null) row.hint = rest.hint;
      row.signedInAs = rest === null ? null : rest.signedInAs;
      row.provider = rest === null ? null : rest.provider;
      if (rest !== null && rest.overScoped) row.signInAllowsMore = true;
    }
    if (mailFiltered(t, a) && mine.some((b) => b.category === 'mail')) row.mailFilter = true;
    return row;
  });

  // The shared calendars writes may change (owner settings), as second-format calendar ids: iCloud's, only when the grant
  // sees the iCloud calendar, and (S5a) those of each account at another provider whose calendar it sees.
  const sharedVisible = bindings.some((b) => b.account === LEGACY_ACCOUNT && b.category === 'calendar');
  const writableSharedCalendars: string[] = [];
  if (sharedVisible) {
    for (const id of cfg.calendarWriteShared) {
      try {
        writableSharedCalendars.push(encodeGlobalId('calendar', LEGACY_ACCOUNT, id));
      } catch {
        // an id the encoder cannot map is left out (config validated it as a calendar id)
      }
    }
  }
  // S5a: a provider account's list is its calendar binding's `writableShared` setting, already second-format ids.
  for (const b of bindings) {
    if (b.category !== 'calendar' || !isProviderBinding(b)) continue;
    const shared = (b.binding.settings as { readonly writableShared?: unknown }).writableShared;
    if (!Array.isArray(shared)) continue;
    for (const id of shared) if (typeof id === 'string') writableSharedCalendars.push(id);
  }
  writableSharedCalendars.sort();

  return {
    now: new Date(now).toISOString(),
    ownerTimeZone: cfg.timeZone,
    nowLocal: localIso(now, cfg.timeZone),
    accounts: accountRows,
    outboundAllowlist: [...cfg.allowlist].sort(),
    writableSharedCalendars,
    // Per scope, each optional daily cap as its number (0 = none allowed) or null: no limit configured for that action.
    limits,
    usageToday,
    configProblems: [...cfg.problems],
  };
}

export const ACCOUNT_INFO_DESCRIPTION = 'Current date and time and the owner\'s time zone; the accounts you can use (accounts: account, '
  + 'label, address, status and health); the outbound allowlist (read-only); the shared calendars writes may change '
  + '(writableSharedCalendars); and, per scope (for example "account:" followed by an account id), today\'s usage of each write '
  + 'action (usageToday) and its daily limit (limits; null means the owner has set no limit). Calls no mail, calendar or '
  + 'contacts provider. Call accounts_list for each account\'s categories, tags and access.';

export const ACCOUNT_INFO_TITLE = 'Account and bridge status';

/** One core tool as the tool catalogue reads it. */
export interface CoreToolDef {
  readonly title: string;
  readonly description: string;
  readonly annotations: BridgeAnnotations;
  readonly input: z.ZodType;
}

/**
 * S3: the two core tools' texts, annotations and schemas, and the server instructions, for the tool catalogue
 * (src/gateway/tool-catalog.ts). A function, read when the catalogue is first built (never at module load, so module
 * order never matters); it lives here because this module is a pinned importer of the server module and the catalogue is
 * not. Every value is the very one registered in S2.
 */
export function coreToolDefs(): { readonly accountInfo: CoreToolDef; readonly accountsList: CoreToolDef; readonly instructions: string } {
  return {
    accountInfo: { title: ACCOUNT_INFO_TITLE, description: ACCOUNT_INFO_DESCRIPTION, annotations: READ_ONLY, input: EmptyInput },
    accountsList: { title: ACCOUNTS_LIST_TITLE, description: ACCOUNTS_LIST_DESCRIPTION, annotations: READ_ONLY, input: AccountsListInput },
    instructions: SERVER_INSTRUCTIONS,
  };
}

/**
 * account_info, then accounts_list: the two tools listed for every configuration and grant, before the category tools.
 * S3: through the request's tool surface (ToolDeps.surface; absent → the identity surface, these very texts): the owner may
 * rename, re-describe or hide either (a hidden one is not registered). No preset is based on them.
 */
export function registerAccountTools(server: McpServer, t: ToolDeps): void {
  const surface = t.surface ?? toolSurface(null);
  const entryOf = (base: 'account_info' | 'accounts_list'): SurfaceEntry | undefined =>
    surface.entries.find((e) => e.kind === 'builtin' && e.base === base);
  const info = entryOf('account_info');
  if (info !== undefined && !info.hidden) {
    registerBridgeTool(server, t, {
      name: info.published,
      base: 'account_info',
      title: info.title,
      description: info.description,
      family: 'always',
      annotations: info.annotations,
      input: EmptyInput,
      listing: info.listing(),
      run: () => accountInfo(t, t.grant ?? ALL),
    });
  }
  const list = entryOf('accounts_list');
  if (list !== undefined && !list.hidden) {
    registerBridgeTool(server, t, {
      name: list.published,
      base: 'accounts_list',
      title: list.title,
      description: list.description,
      family: 'always',
      annotations: list.annotations,
      input: AccountsListInput,
      listing: list.listing(),
      run: (i) => accountsList(t, t.grant ?? ALL, i.category),
    });
  }
}
