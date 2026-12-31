// account_info (DESIGN §7 tool 1; D6b plan §2 row 1, owner decision 1): time and zone; the accounts the grant sees (account,
// label, address, status, health); the outbound allowlist and the writable shared calendars (k2 ids) at the top level;
// limits and usage per scope ("account:icloud" holds today's LIMIT_*_PER_DAY values and counters); config problems.
// Removed: mailAddress, mailAccounts, capabilities and the top-level health. Not enveloped. No provider call.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { withSettings } from '../../../src/core/config';
import { b64urlEncode } from '../../../src/core/crypto';
import { encodePathId } from '../../../src/core/ids';
import { buildServer } from '../../../src/mcp/server';
import { localIso } from '../../../src/mcp/tools/account';
import type { ProviderAccountDef } from '../../../src/settings/provider-doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { callTool, errorOf, expectNoCanary, harness, listTools, readRpc, resetSeam, textOf } from './helpers';

afterEach(resetSeam);

const NOW = Date.UTC(2026, 10, 11, 9, 30, 15);   // 2026-11-11T09:30:15Z
const LIMIT_FIELDS = ['sendPerDay', 'draftsPerDay', 'mailUpdatesPerDay', 'mailTrashPerDay', 'calendarWritesPerDay', 'contactWritesPerDay', 'deletesPerDay'];
const USAGE_FIELDS = ['send', 'drafts', 'mailUpdates', 'mailTrash', 'calendarWrites', 'contactWrites', 'deletes'];

function plain(r: Awaited<ReturnType<typeof callTool>>): any {
  expect(r.isError).not.toBe(true);
  const doc = JSON.parse(textOf(r));
  expect(Object.keys(doc)).toEqual(['result']);   // no envelope: bridge data only
  return doc.result;
}

describe('account_info', () => {
  it('reports time, zone, the visible accounts, allowlist, limits and usage per scope, without any provider call', async () => {
    const h = harness({ now: () => NOW, env: { OWNER_TIMEZONE: 'Europe/Berlin', LIMIT_SEND_PER_DAY: '25', LIMIT_DELETES_PER_DAY: '10' } });
    await h.state.consumeQuota('send', 3, 25, 'utc-day');
    await h.state.consumeQuota('deletes', 1, 10, 'utc-day');
    await h.state.countQuota('mail-trash', 700);
    const setupCalls = h.state.calls.length;
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.keys(r)).toEqual(['now', 'ownerTimeZone', 'nowLocal', 'accounts', 'outboundAllowlist', 'writableSharedCalendars', 'limits', 'usageToday', 'configProblems']);
    expect(r.now).toBe('2026-11-11T09:30:15.000Z');
    expect(r.ownerTimeZone).toBe('Europe/Berlin');
    expect(r.nowLocal).toBe('2026-11-11T10:30:15+01:00');
    expect(r.accounts).toHaveLength(1);
    expect(Object.keys(r.accounts[0])).toEqual(['account', 'label', 'address', 'status', 'health']);
    expect(r.accounts[0]).toMatchObject({ account: 'icloud', address: 'owner@icloud.com', status: 'ok' });
    expect(typeof r.accounts[0].label).toBe('string');
    expect(r.accounts[0].health).toEqual({ circuitOpen: false, lastOkAt: null, lastErrorCode: null });
    expect(r.outboundAllowlist).toEqual(['friend@example.org', 'owner@icloud.com']);
    expect(r.writableSharedCalendars).toEqual([]);
    // Configured caps as numbers; every unset cap as null (no limit), under the account's scope only.
    expect(r.limits).toEqual({ 'account:icloud': {
      sendPerDay: 25, draftsPerDay: null, mailUpdatesPerDay: null, mailTrashPerDay: null, calendarWritesPerDay: null, contactWritesPerDay: null, deletesPerDay: 10,
    } });
    expect(r.usageToday).toEqual({ 'account:icloud': { send: 3, drafts: 0, mailUpdates: 0, mailTrash: 700, calendarWrites: 0, contactWrites: 0, deletes: 1 } });
    expect(Object.keys(r.usageToday['account:icloud'])).toEqual(USAGE_FIELDS);
    expect(r.configProblems).toEqual([]);
    for (const gone of ['mailAddress', 'mailAccounts', 'capabilities', 'health']) expect(Object.hasOwn(r, gone)).toBe(false);
    expect(h.fake.calls).toHaveLength(0);
    expect(h.egressCalls).toHaveLength(0);
    // Reading usage consumes nothing, and reads today's bare counters for icloud.
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(3);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(700);
    const keys = h.state.calls.slice(setupCalls).filter((c) => c.method === 'countQuota').map((c) => c.args[0]).sort();
    expect(keys).toEqual([...['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes']].sort());
    expectNoCanary(h);
    expect(JSON.stringify(r)).not.toContain(TEST_PASSWORD);
  });

  it('with no daily cap configured, every limit is null and usage is still reported', async () => {
    const h = harness();
    await h.state.countQuota('send', 40);
    await h.state.countQuota('calendar-writes', 2);
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.keys(r.limits['account:icloud'])).toEqual(LIMIT_FIELDS);
    expect(Object.values(r.limits['account:icloud']).every((v) => v === null)).toBe(true);
    expect(r.usageToday['account:icloud']).toEqual({ send: 40, drafts: 0, mailUpdates: 0, mailTrash: 0, calendarWrites: 2, contactWrites: 0, deletes: 0 });
  });

  it('an invalid daily cap shows as 0 with its configuration problem', async () => {
    const h = harness({ env: { LIMIT_DRAFTS_PER_DAY: 'many' } });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.limits['account:icloud'].draftsPerDay).toBe(0);
    expect(r.limits['account:icloud'].sendPerDay).toBeNull();
    expect(r.configProblems).toContain('limit_drafts_per_day_invalid');
  });

  it('writable shared calendars are second-format calendar ids (k2.icloud.<the k1 payload>), sorted', async () => {
    const a = encodePathId('k1', '/123/calendars/shared-b/');
    const b = encodePathId('k1', '/123/calendars/shared-a/');
    const h = harness({ env: { CALENDAR_WRITE_SHARED: `${a},${b}` } as never });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.writableSharedCalendars).toEqual([`k2.icloud.${a.slice(3)}`, `k2.icloud.${b.slice(3)}`].sort());
    expect(r.writableSharedCalendars.every((x: string) => x.startsWith('k2.icloud.'))).toBe(true);
    expect(`k2.icloud.${b64urlEncode('/123/calendars/shared-a/')}`).toBe(`k2.icloud.${b.slice(3)}`);
  });

  it('the description names no account and says a null limit means none is set', async () => {
    const h = harness();
    const d = (await listTools(h)).find((x) => x.name === 'account_info')!.description!;
    expect(d).toMatch(/null means the owner has set no limit/);
    expect(d).toMatch(/accounts_list/);
    expect(d).not.toMatch(/(?<![A-Za-z])icloud(?![A-Za-z])|m365|gmail|iCloud/);
  });

  it('config problems and the owner time zone fallback', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false', OWNER_TIMEZONE: 'Not/AZone', DAV_USERNAME: undefined } });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.ownerTimeZone).toBe('UTC');
    expect(r.configProblems).toEqual(expect.arrayContaining(['timezone_invalid', 'dav_user_missing']));
  });

  it('works with every family off', async () => {
    const off = { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', CAP_CALENDAR_READ: 'false', CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_READ: 'false', CAP_CONTACTS_WRITE: 'false' };
    const h = harness({ env: off });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(typeof r.now).toBe('string');
    expect(Array.isArray(r.accounts)).toBe(true);
  });

  it('reads the circuit state of each account from the Durable Object', async () => {
    const h = harness({ presetControl: false });
    h.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.accounts[0].health.circuitOpen).toBe(true);
  });

  it('a Durable Object failure degrades to null usage, not an error', async () => {
    const h = harness();
    h.state.failNext('countQuota', 7);
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.values(r.usageToday['account:icloud'])).toEqual([null, null, null, null, null, null, null]);
    expect(h.logs.join('\n')).not.toContain('injected');
  });

  it('a grant that sees no binding sees no account, no limits and no shared calendars (SEC-103)', async () => {
    const h = harness();
    const handler = createMcpHandler(() => buildServer({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', grant: { tags: [] } }), { legacy: 'stateless', responseMode: 'json' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'account_info', arguments: {} } }),
    }));
    const msg = await readRpc(null, res) as unknown as { result: { content: { text: string }[] } };
    const r = JSON.parse(msg.result.content[0]!.text).result;
    expect(r.accounts).toEqual([]);
    expect(r.limits).toEqual({});
    expect(r.usageToday).toEqual({});
    expect(r.writableSharedCalendars).toEqual([]);
  });

  it('rejects unknown arguments', async () => {
    const h = harness();
    expect(errorOf(await callTool(h, 'account_info', { verbose: true }))).toMatchObject({ code: 'invalid_input', field: 'verbose' });
  });
});

describe('account_info with an account at another provider (S5a)', () => {
  const server = { root: 'https://dav.example.net/', hosts: [] };
  const account = (over: Partial<ProviderAccountDef> = {}): ProviderAccountDef => ({
    label: 'Example', kind: 'standard', tag: 'work', address: 'me@example.org', aliases: [], user: 'me', smtpUser: null, enabled: true,
    readOnly: false, draftOnly: false, mail: null, calendar: { ...server, ops: { read: true, write: true }, shared: ['k1.L293bmVyL3RlYW0v'] },
    contacts: null, passwordRef: 'acct:work:0123456789ab', ...over,
  });
  // The request boundary reads the STORED document on every call (and replaces deps.cfg from it), so the account is seeded
  // into the store, as linkedHarness does; the config is derived too, for what reads deps.cfg before a request.
  const bed = async (def: ProviderAccountDef, policy?: Parameters<typeof panelDoc>[0]) => {
    const h = harness({ env: { LINKED_TOKEN_KEY: STRONG_KEY }, now: () => NOW });
    const providers = { minReader: 1, items: { accounts: { work: def }, icloudPassword: null } };
    const doc = panelDoc({ ...policy, extra: { providers } });
    const head = await h.state.settingsGet(-1);
    await h.state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
    resetSettingsCache();
    h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(doc));
    return h;
  };

  it('its row, its status while no password is stored, its limits and its shared calendars', async () => {
    const h = await bed(account({ dailyCaps: { 'calendar-writes': 3 } }));
    await h.state.countQuota('calendar-writes@a:work', 2);
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.accounts.map((a: { account: string }) => a.account)).toEqual(['icloud', 'work']);
    expect(r.accounts[1]).toMatchObject({ account: 'work', label: 'Example', address: 'me@example.org', status: 'password_missing' });
    expect(typeof r.accounts[1].hint).toBe('string');
    expect(Object.hasOwn(r.accounts[0], 'hint')).toBe(false);
    expect(r.limits['account:work'].calendarWritesPerDay).toBe(3);
    expect(r.usageToday['account:work'].calendarWrites).toBe(2);
    expect(r.writableSharedCalendars).toEqual(['k2.work.L293bmVyL3RlYW0v']);
    expect(JSON.stringify(r)).not.toContain('dav.example.net');
    expect(h.egressCalls).toHaveLength(0);
  });

  it('a lone shared cap is shown under global with the shared counter, not under each account', async () => {
    const h = await bed(account(), { policy: { outboundAllowlist: [], dailyCaps: { 'calendar-writes': 5 }, writableSharedCalendars: [] } });
    await h.state.consumeQuota('calendar-writes@g', 4, 5, 'utc-day');
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.limits.global.calendarWritesPerDay).toBe(5);
    expect(r.limits['account:work'].calendarWritesPerDay).toBeNull();
    expect(r.limits['account:icloud'].calendarWritesPerDay).toBeNull();
    expect(r.usageToday.global.calendarWrites).toBe(4);
    // A shared counter is only written for the actions capped there: the others are null, not 0.
    expect(r.usageToday.global.send).toBeNull();
  });
});

describe('localIso', () => {
  it('formats with the zone offset across DST', () => {
    expect(localIso(Date.UTC(2026, 6, 1, 12, 0, 0), 'Europe/Berlin')).toBe('2026-07-01T14:00:00+02:00');
    expect(localIso(Date.UTC(2026, 0, 1, 0, 0, 0), 'America/New_York')).toBe('2025-12-31T19:00:00-05:00');
    expect(localIso(Date.UTC(2026, 0, 1, 0, 0, 0), 'Asia/Kolkata')).toBe('2026-01-01T05:30:00+05:30');
    expect(localIso(Date.UTC(2026, 0, 1, 0, 0, 0), 'UTC')).toBe('2026-01-01T00:00:00+00:00');
  });

  it('falls back to UTC for an unusable zone', () => {
    expect(localIso(Date.UTC(2026, 0, 1, 0, 0, 0), 'Bad/Zone')).toBe('2026-01-01T00:00:00+00:00');
  });
});
