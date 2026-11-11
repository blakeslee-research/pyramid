// account_info (DESIGN §7 tool 1).
import { afterEach, describe, expect, it } from 'vitest';
import { localIso } from '../../../src/mcp/tools/account';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { callTool, errorOf, expectNoCanary, harness, listTools, resetSeam, textOf } from './helpers';

afterEach(resetSeam);

const NOW = Date.UTC(2026, 10, 11, 9, 30, 15);   // 2026-11-11T09:30:15Z

function plain(r: Awaited<ReturnType<typeof callTool>>): any {
  expect(r.isError).not.toBe(true);
  const doc = JSON.parse(textOf(r));
  expect(Object.keys(doc)).toEqual(['result']);   // no envelope: bridge data only
  return doc.result;
}

describe('account_info', () => {
  it('reports time, zone, capabilities, allowlist, limits, usage and health without any iCloud call', async () => {
    const h = harness({ now: () => NOW, env: { OWNER_TIMEZONE: 'Europe/Berlin', LIMIT_SEND_PER_DAY: '25', LIMIT_DELETES_PER_DAY: '10' } });
    await h.state.consumeQuota('send', 3, 25, 'utc-day');
    await h.state.consumeQuota('deletes', 1, 10, 'utc-day');
    await h.state.countQuota('mail-trash', 700);   // an uncapped family, far past its old default of 50
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.now).toBe('2026-11-11T09:30:15.000Z');
    expect(r.ownerTimeZone).toBe('Europe/Berlin');
    expect(r.nowLocal).toBe('2026-11-11T10:30:15+01:00');
    expect(r.mailAddress).toBe('owner@icloud.com');
    expect(Object.values(r.capabilities)).toEqual([true, true, true, true, true, true, true, false, false]);
    expect(r.outboundAllowlist).toEqual(['friend@example.org', 'owner@icloud.com']);
    expect(r.writableSharedCalendars).toEqual([]);
    // Configured caps as numbers; every unset cap as null (no limit). The shape is the same either way.
    expect(r.limits).toEqual({ sendPerDay: 25, draftsPerDay: null, mailUpdatesPerDay: null, mailTrashPerDay: null, calendarWritesPerDay: null, contactWritesPerDay: null, deletesPerDay: 10 });
    expect(r.usageToday).toEqual({ send: 3, drafts: 0, mailUpdates: 0, mailTrash: 700, calendarWrites: 0, contactWrites: 0, deletes: 1 });
    expect(r.health).toEqual({ circuitOpen: false, configProblems: [] });
    expect(h.fake.calls).toHaveLength(0);
    expect(h.egressCalls).toHaveLength(0);
    // Reading usage consumes nothing.
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(3);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(700);
    expectNoCanary(h);
    expect(JSON.stringify(r)).not.toContain(TEST_PASSWORD);
  });

  it('with no daily cap configured, every limit is null and usage is still reported', async () => {
    const h = harness();
    await h.state.countQuota('send', 40);
    await h.state.countQuota('calendar-writes', 2);
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.keys(r.limits)).toEqual(['sendPerDay', 'draftsPerDay', 'mailUpdatesPerDay', 'mailTrashPerDay', 'calendarWritesPerDay', 'contactWritesPerDay', 'deletesPerDay']);
    expect(Object.values(r.limits).every((v) => v === null)).toBe(true);
    expect(r.usageToday).toEqual({ send: 40, drafts: 0, mailUpdates: 0, mailTrash: 0, calendarWrites: 2, contactWrites: 0, deletes: 0 });
    expect(h.state.quotaUsed('send', 'utc-day')).toBe(40);
  });

  it('an invalid daily cap shows as 0 with its configuration problem', async () => {
    const h = harness({ env: { LIMIT_DRAFTS_PER_DAY: 'many' } });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.limits.draftsPerDay).toBe(0);
    expect(r.limits.sendPerDay).toBeNull();
    expect(r.health.configProblems).toContain('limit_drafts_per_day_invalid');
  });

  it('the description says a null limit means none is set', async () => {
    const h = harness();
    const tools = await listTools(h);
    expect(tools.find((x) => x.name === 'account_info')!.description).toMatch(/null means the owner has set no limit/);
  });

  it('reflects effective capabilities and config problems', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false', OWNER_TIMEZONE: 'Not/AZone', DAV_USERNAME: undefined } });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.capabilities['mail.send']).toBe(false);
    expect(r.capabilities['calendar.read']).toBe(false);
    expect(r.capabilities['mail.read']).toBe(true);
    expect(r.ownerTimeZone).toBe('UTC');
    expect(r.health.configProblems).toEqual(expect.arrayContaining(['timezone_invalid', 'dav_user_missing']));
  });

  it('works with every family off', async () => {
    const off = { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', CAP_CALENDAR_READ: 'false', CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_READ: 'false', CAP_CONTACTS_WRITE: 'false' };
    const h = harness({ env: off });
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.values(r.capabilities).every((v) => v === false)).toBe(true);
  });

  it('reads the circuit state from the DO when the edge did not store control', async () => {
    const h = harness({ presetControl: false });
    h.state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    const r = plain(await callTool(h, 'account_info', {}));
    expect(r.health.circuitOpen).toBe(true);
  });

  it('a Durable Object failure degrades to null usage, not an error', async () => {
    const h = harness();
    h.state.failNext('countQuota', 7);
    const r = plain(await callTool(h, 'account_info', {}));
    expect(Object.values(r.usageToday)).toEqual([null, null, null, null, null, null, null]);
    expect(h.logs.join('\n')).not.toContain('injected');
  });

  it('rejects unknown arguments', async () => {
    const h = harness();
    expect(errorOf(await callTool(h, 'account_info', { verbose: true }))).toMatchObject({ code: 'invalid_input', field: 'verbose' });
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
