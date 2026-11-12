// account_info (DESIGN §7 tool 1). Always listed; makes no iCloud calls (Durable Object reads only).
import type { McpServer } from '@modelcontextprotocol/server';
import { FAMILIES, LINKED_FAMILY, LINKED_PROVIDERS, type Config, type Family } from '../../core/config';
import type { DailyQuotaKey } from '../../core/state';
import { EmptyInput } from '../schemas';
import { READ_ONLY, registerBridgeTool, type ToolDeps } from '../server';

/** Each per-day action: its counter, its usageToday field, and the `limits` field holding its optional cap. */
const USAGE: readonly { key: DailyQuotaKey; field: string; limit: keyof Config['limits'] }[] = [
  { key: 'send', field: 'send', limit: 'sendPerDay' },
  { key: 'drafts', field: 'drafts', limit: 'draftsPerDay' },
  { key: 'mail-updates', field: 'mailUpdates', limit: 'mailUpdatesPerDay' },
  { key: 'mail-trash', field: 'mailTrash', limit: 'mailTrashPerDay' },
  { key: 'calendar-writes', field: 'calendarWrites', limit: 'calendarWritesPerDay' },
  { key: 'contact-writes', field: 'contactWrites', limit: 'contactWritesPerDay' },
  { key: 'deletes', field: 'deletes', limit: 'deletesPerDay' },
];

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

async function accountInfo(t: ToolDeps): Promise<unknown> {
  const { cfg, state, log } = t.deps;
  const cid = t.scope.correlationId;
  const now = t.deps.now();

  // Today's usage of every per-day action, capped or not (a read of the counter; null = the read failed).
  const usageToday: Record<string, number | null> = {};
  await Promise.all(USAGE.map(async (u) => {
    try {
      usageToday[u.field] = (await state.countQuota(u.key, 0)).used;
    } catch (e) {
      usageToday[u.field] = null;
      log.warn('quota', { cid, tool: 'account_info', errName: e instanceof Error ? e.constructor.name : typeof e });
    }
  }));

  let circuitOpen: boolean | null = t.scope.control?.circuit.open ?? null;
  if (circuitOpen === null) {
    try {
      circuitOpen = (await state.getControl()).circuit.open;
    } catch {
      circuitOpen = null;
    }
  }

  const capabilities = {} as Record<Family, boolean>;
  for (const f of FAMILIES) capabilities[f] = cfg.effective[f] === true;

  // The mail accounts the mail read tools can reach (§14). Linked accounts: whether the owner has linked them (a DO
  // read of the per-account `links` table, where the account id of kind p is p; null when it failed). Nothing here
  // contacts a provider.
  let links: { account: string; linkedAt: number }[] | null = null;
  if (LINKED_PROVIDERS.some((p) => cfg.effective[LINKED_FAMILY[p]])) {
    try {
      links = await state.linkList();
    } catch (e) {
      log.warn('audit', { cid, tool: 'account_info', reason: 'linked_list', errName: e instanceof Error ? e.constructor.name : typeof e });
    }
  }
  const mailAccounts: Record<string, unknown>[] = [];
  if (cfg.effective['mail.read'] || cfg.effective['mail.write'] || cfg.effective['mail.send']) {
    mailAccounts.push({ account: 'icloud', address: cfg.mail?.address ?? null, access: cfg.effective['mail.read'] ? 'read-write' : 'write-only' });
  }
  for (const p of LINKED_PROVIDERS) {
    if (!cfg.effective[LINKED_FAMILY[p]]) continue;
    const link = links?.find((l) => l.account === p);
    mailAccounts.push({
      account: p, address: cfg.linked[p]?.address ?? null, access: 'read-only',
      linked: links === null ? null : link !== undefined,
      linkedAt: link === undefined ? null : new Date(link.linkedAt).toISOString(),
    });
  }

  return {
    now: new Date(now).toISOString(),
    ownerTimeZone: cfg.timeZone,
    nowLocal: localIso(now, cfg.timeZone),
    mailAddress: cfg.mail?.address ?? null,
    mailAccounts,
    capabilities,
    outboundAllowlist: [...cfg.allowlist].sort(),
    writableSharedCalendars: [...cfg.calendarWriteShared].sort(),
    // Each optional daily cap as its number (0 = none allowed) or null: no limit configured for that action.
    limits: { ...cfg.limits },
    usageToday,
    health: { circuitOpen, configProblems: [...cfg.problems] },
  };
}

export function registerAccountTools(server: McpServer, t: ToolDeps): void {
  registerBridgeTool(server, t, {
    name: 'account_info',
    title: 'Account and bridge status',
    description: 'Current date and time, the owner\'s time zone, the mail accounts (mailAccounts: iCloud and any linked, read-only work accounts), enabled capabilities, the outbound allowlist (read-only), '
      + 'today\'s usage of each write action (usageToday) and its daily limit (limits; null means the owner has set no limit). '
      + 'Makes no iCloud calls.',
    family: 'always',
    annotations: READ_ONLY,
    input: EmptyInput,
    write: false,
    run: () => accountInfo(t),
  });
}
