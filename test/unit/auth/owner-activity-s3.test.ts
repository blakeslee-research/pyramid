// The Activity page since S3 (GET /owner/activity): it searches ALL stored calls, a stretch at a time, through the storage object's
// paged read (auditQuery): 25 rows a page, "searched back to <date>", an "Older" link carrying the call number to continue below,
// the filter offering the catalogue names, the current presets, the configured accounts and the fixed outcomes, and a row's tool
// read as "send_to_accountant (preset of mail_send)". While the storage object still runs older code (it answers
// state_method_missing) the page reads the newest 500 calls as in S2; any other failure shows "unavailable".
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  ACTIVITY_EMPTY_TEXT, ACTIVITY_NO_MATCH_HERE_TEXT, ACTIVITY_NO_MATCH_TEXT, ACTIVITY_NO_OLDER_TEXT, ACTIVITY_SCAN_ROWS, ACTIVITY_UNAVAILABLE_TEXT,
  activityHref, activityPage, pagedScopeText, toolCell, type ActivityView,
} from '../../../src/auth/pages';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { htmlEscape, newNonce } from '../../../src/core/http';
import { resetSettingsCache } from '../../../src/settings/store';
import {
  Browser, confirmChange, enrollOwner, harness, newAuthenticator, ownerHtml, planChange, unescapeHtml, type Harness,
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

const ACTIVITY = '/owner/activity';
const cids = (html: string): string[] => [...new Set([...html.matchAll(/cid-row-\d+/g)].map((m) => m[0]))];
const scopeOf = (html: string): string => unescapeHtml(/<p class="muted" id="activity-scope">([^<]*)<\/p>/.exec(html)?.[1] ?? '');
const olderOf = (html: string): string => unescapeHtml(/id="activity-older" href="([^"]*)"/.exec(html)?.[1] ?? '');

type Row = { tool: string; outcome?: 'ok' | 'gate_refused' | 'daily_cap_reached'; account?: string; decision?: string | null };
async function seed(h: Harness, rows: Row[]): Promise<void> {
  let i = 0;
  for (const r of rows) {
    await h.state.recordAudit({
      cid: `cid-row-${i++}`, tool: r.tool, outcome: r.outcome ?? 'ok', targets: [], decision: r.decision ?? null, ...(r.account !== undefined ? { account: r.account } : {}),
    });
  }
}

describe('all stored calls are searched, a page at a time', () => {
  it('700 calls: the "Older" link walks them all, newest first, each exactly once, far past the old limit of 500', async () => {
    const t = await enrolled();
    await seed(t.h, Array.from({ length: 700 }, () => ({ tool: 'mail_update' })));
    const seen: string[] = [];
    let path = ACTIVITY;
    let pages = 0;
    while (path !== '' && pages < 40) {
      const html = await ownerHtml(t.b, path);
      const here = cids(html);
      expect(here.length, path).toBeLessThanOrEqual(25);
      seen.push(...here);
      path = olderOf(html);
      pages++;
    }
    expect(pages).toBe(28);
    expect(seen).toHaveLength(700);
    expect(new Set(seen).size).toBe(700);
    expect(seen[0]).toBe('cid-row-699');
    expect(seen[699]).toBe('cid-row-0');
    expect(seen).toEqual(Array.from({ length: 700 }, (_, i) => `cid-row-${699 - i}`));
    // Every page is one paged read of 25; the newest-500 read is not used.
    expect(t.h.state.calls.filter((c) => c.method === 'auditQuery').every((c) => c.args[2] === 25)).toBe(true);
    expect(t.h.state.callCount('auditQuery')).toBe(28);
    expect(t.h.state.callCount('listAudit')).toBe(0);
  });

  it('says how far back it looked: a date while there is more, the whole log at the end; "Back to the newest" from page two on', async () => {
    const t = await enrolled();
    await seed(t.h, Array.from({ length: 60 }, () => ({ tool: 'mail_update' })));
    const first = await ownerHtml(t.b, ACTIVITY);
    expect(scopeOf(first)).toMatch(/^Searched back to \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\. Older calls are one click away\.$/);
    expect(first).not.toContain('id="activity-newest"');
    expect(olderOf(first)).toBe('/owner/activity?before=36');
    const second = await ownerHtml(t.b, olderOf(first));
    expect(second).toContain('id="activity-newest" href="/owner/activity"');
    expect(cids(second)[0]).toBe('cid-row-34');
    const third = await ownerHtml(t.b, olderOf(second));
    // Fix pass (nit): on a page below the first, "the whole log" would claim more than this page searched.
    expect(scopeOf(third)).toBe('Searched everything older than the page above, back to the oldest call kept.');
    expect(third).not.toContain('id="activity-older"');
    // The old, false claims are gone.
    for (const html of [first, second, third]) {
      expect(html).not.toContain('keeps the newest 500');
      expect(html).not.toContain('not searched');
      expect(html).not.toContain('recorded call');
    }
  });

  it('a stretch of 5,000 calls with no match says so and offers "Older"; the match further back is found there', async () => {
    const t = await enrolled();
    await seed(t.h, [{ tool: 'contacts_delete' }, ...Array.from({ length: 5100 }, () => ({ tool: 'mail_update' }))]);
    const first = await ownerHtml(t.b, `${ACTIVITY}?tool=contacts_delete`);
    expect(first).toContain('id="activity-empty"');
    expect(first).toContain(htmlEscape(ACTIVITY_NO_MATCH_HERE_TEXT));
    // S3 supervisor decision: auditQuery reports the time of the lowest row examined (scannedToAt), so even a stretch with no
    // match says how far back it searched.
    expect(scopeOf(first)).toMatch(/^Matches among the calls searched\. Searched back to \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\. Older calls are one click away\.$/);
    expect(ACTIVITY_SCAN_ROWS).toBe(5000);
    expect(first).toContain('id="activity-older"');
    // The filter travels with the link.
    expect(olderOf(first)).toMatch(/^\/owner\/activity\?tool=contacts_delete&before=\d+$/);
    const next = await ownerHtml(t.b, olderOf(first));
    expect(cids(next)).toEqual(['cid-row-0']);
    expect(scopeOf(next)).toBe('Matches among the calls searched. Searched everything older than the page above, back to the oldest call kept.');
    expect(next).not.toContain('id="activity-older"');
  });

  it('past the oldest call the page is empty, not an error; and it says so', async () => {
    const t = await enrolled();
    await seed(t.h, [{ tool: 'mail_update' }]);
    const html = await ownerHtml(t.b, `${ACTIVITY}?before=1`);
    expect(html).toContain('id="activity-empty"');
    expect(html).toContain(htmlEscape(ACTIVITY_NO_OLDER_TEXT));
    expect(html).toContain('id="activity-newest"');
    expect(html).not.toContain('id="activity-older"');
    // An empty log reads as before.
    const t2 = await enrolled();
    expect(await ownerHtml(t2.b, ACTIVITY)).toContain(htmlEscape(ACTIVITY_EMPTY_TEXT));
  });
});

describe('the filter', () => {
  const rows: Row[] = [
    { tool: 'mail_send' },                                                                 // 0
    { tool: 'mail_send/send_to_accountant' },                                              // 1
    { tool: 'mail_send/send_to_boss', outcome: 'gate_refused', account: 'work-cal' },      // 2
    { tool: 'mail_send_x' },                                                               // 3: not mail_send
    { tool: 'mail_search/search_mail' },                                                   // 4
    { tool: 'calendar_delete_event', outcome: 'daily_cap_reached', account: 'work-cal' },  // 5
  ];
  const find = async (t: Awaited<ReturnType<typeof enrolled>>, q: string): Promise<string[]> => cids(await ownerHtml(t.b, `${ACTIVITY}?${q}`));

  it('a tool matches the whole stored value, its built-in (before the slash) or the name called (after it), exactly', async () => {
    const t = await enrolled();
    await seed(t.h, rows);
    expect(await find(t, 'tool=mail_send')).toEqual(['cid-row-2', 'cid-row-1', 'cid-row-0']);
    expect(await find(t, 'tool=send_to_accountant')).toEqual(['cid-row-1']);
    expect(await find(t, 'tool=send_to_boss')).toEqual(['cid-row-2']);
    expect(await find(t, 'tool=mail_send_x')).toEqual(['cid-row-3']);
    expect(await find(t, 'tool=mail_search')).toEqual(['cid-row-4']);
    expect(await find(t, 'tool=search_mail')).toEqual(['cid-row-4']);
    expect(await find(t, 'tool=send_to')).toEqual([]);
    expect(await find(t, 'tool=mail_sen')).toEqual([]);
    expect(await find(t, 'tool=accountant')).toEqual([]);
  });

  it('account, outcome and every combination; a miss says so in words and offers to clear the filter', async () => {
    const t = await enrolled();
    await seed(t.h, rows);
    expect(await find(t, 'account=work-cal')).toEqual(['cid-row-5', 'cid-row-2']);
    expect(await find(t, 'account=icloud')).toEqual(['cid-row-4', 'cid-row-3', 'cid-row-1', 'cid-row-0']);
    expect(await find(t, 'outcome=failed')).toEqual(['cid-row-5', 'cid-row-2']);
    expect(await find(t, 'outcome=ok')).toEqual(['cid-row-4', 'cid-row-3', 'cid-row-1', 'cid-row-0']);
    expect(await find(t, 'outcome=gate_refused')).toEqual(['cid-row-2']);
    expect(await find(t, 'tool=mail_send&account=work-cal&outcome=gate_refused')).toEqual(['cid-row-2']);
    expect(await find(t, 'tool=mail_send&account=work-cal&outcome=daily_cap_reached')).toEqual([]);
    const none = await ownerHtml(t.b, `${ACTIVITY}?tool=contacts_get`);
    expect(none).toContain(htmlEscape(ACTIVITY_NO_MATCH_TEXT));
    expect(none).toContain('Clear the filters');
    // The read is one paged read with exactly the filter asked for.
    const last = t.h.state.calls.filter((c) => c.method === 'auditQuery').at(-1);
    expect(last?.args).toEqual([{ tool: 'contacts_get', account: null, outcome: null }, null, 25]);
  });

  it('the filter travels with the "Older" link, and a page of filtered calls pages like any other', async () => {
    const t = await enrolled();
    await seed(t.h, Array.from({ length: 70 }, (_, i) => ({ tool: i % 2 === 0 ? 'mail_update' : 'mail_draft' })));
    const first = await ownerHtml(t.b, `${ACTIVITY}?tool=mail_update`);
    expect(cids(first)).toHaveLength(25);
    expect(olderOf(first)).toMatch(/^\/owner\/activity\?tool=mail_update&before=\d+$/);
    const second = await ownerHtml(t.b, olderOf(first));
    expect(cids(second)).toHaveLength(10);   // 35 matches in all
    expect(second).toContain('id="activity-newest" href="/owner/activity?tool=mail_update"');
    expect(cids(first).every((c) => Number(c.slice(8)) % 2 === 0)).toBe(true);
    expect(cids(second).every((c) => Number(c.slice(8)) % 2 === 0)).toBe(true);
  });

  it('the drop-downs offer the catalogue names, the current presets and renamed tools, the configured accounts and the fixed outcomes', async () => {
    const t = await enrolled();
    const make = async (page: string, fields: Record<string, string>): Promise<void> => {
      const p = await planChange(t.b, page, fields);
      expect(p.res.status, p.html.slice(0, 300)).toBe(200);
      expect((await confirmChange(t.b, p, p.direction === 'widen' ? { auth: t.auth } : {})).status).toBe(303);
    };
    await make('/owner/preset?new=1&base=mail_send', {
      edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'send_to_accountant', description: 'Send to my accountant.', 'fix.to': 'value', 'val.to': 'accountant@example.org',
    });
    await make('/owner/tools', { edit: 'tool-rename', builtin: 'mail_search', name: 'search_mail' });
    const html = await ownerHtml(t.b, ACTIVITY);
    const select = (name: string): string => new RegExp(`<select name="${name}">[\\s\\S]*?</select>`).exec(html)?.[0] ?? '';
    const tools = select('tool');
    for (const name of ['mail_send', 'mail_search', 'account_info', 'accounts_list', 'calendar_respond', 'contacts_delete']) expect(tools, name).toContain(`<option value="${name}">${name}</option>`);
    expect((tools.match(/<option /g) ?? []).length).toBe(1 + 20 + 2);   // any, every built-in, the preset and the new name
    expect(tools).toContain('<option value="send_to_accountant">send_to_accountant (preset)</option>');
    expect(tools).toContain('<option value="search_mail">search_mail</option>');
    expect(select('account')).toContain('<option value="icloud">iCloud</option>');
    const outcome = select('outcome');
    for (const [code, words] of [['gate_refused', 'Refused by Pyramid’s safety rules'], ['daily_cap_reached', 'The daily limit for this action was reached'], ['invalid_input', 'The request was not valid']]) expect(outcome, code).toContain(`<option value="${code}">${words} (${code})</option>`);
    expect(outcome).toContain('<option value="failed">Failed (any error)</option>');
    expect(outcome.match(/value="ok"/g)).toHaveLength(1);
    // A selection that is not on offer (an account no longer configured) is kept.
    expect(await ownerHtml(t.b, `${ACTIVITY}?account=gone-account`)).toContain('<option value="gone-account" selected>gone-account</option>');
  });

  it('a row’s tool in words: a preset, a renamed built-in, another name that was used; plain ones as they are; hostile ones inert', async () => {
    const t = await enrolled();
    const make = async (page: string, fields: Record<string, string>): Promise<void> => {
      const p = await planChange(t.b, page, fields);
      expect((await confirmChange(t.b, p, p.direction === 'widen' ? { auth: t.auth } : {})).status).toBe(303);
    };
    await make('/owner/preset?new=1&base=mail_send', {
      edit: 'preset-put', previous: '', builtin: 'mail_send', name: 'send_to_accountant', description: 'Send to my accountant.', 'fix.to': 'value', 'val.to': 'accountant@example.org',
    });
    await make('/owner/tools', { edit: 'tool-rename', builtin: 'mail_search', name: 'search_mail' });
    await seed(t.h, [
      { tool: 'mail_send' }, { tool: 'mail_send/send_to_accountant' }, { tool: 'mail_search/search_mail' }, { tool: 'mail_get/old_reader' },
      { tool: 'mail_send/<script>alert(1)</script>' },
    ]);
    const html = await ownerHtml(t.b, ACTIVITY);
    expect(html).toContain('<code>mail_send</code>');
    expect(html).toContain('<code>send_to_accountant</code> <span class="muted">(preset of mail_send)</span>');
    expect(html).toContain('<code>search_mail</code> <span class="muted">(mail_search, renamed)</span>');
    expect(html).toContain('<code>old_reader</code> <span class="muted">(used for mail_get)</span>');
    expect(html).toContain('<code>mail_send&#x2F;&lt;script&gt;alert(1)&lt;&#x2F;script&gt;</code>');
    expect(html).not.toContain('<script>alert(1)');
  });
});

describe('while the storage object still runs older code', () => {
  it('the page reads the newest 500 calls with S2’s wording and offsets; the "Older" link pages by offset', async () => {
    const t = await enrolled();
    await seed(t.h, Array.from({ length: 505 }, (_, i) => ({ tool: i === 0 ? 'mail_send' : 'mail_update' })));
    t.h.state.failNext('auditQuery', 1, () => new TypeError('The RPC receiver does not implement "auditQuery".'));
    const html = await ownerHtml(t.b, ACTIVITY);
    expect(html).not.toContain('id="activity-unavailable"');
    expect(scopeOf(html)).toBe('Showing the newest 500 of 505 stored calls. Older stored calls are not searched.');
    expect(cids(html)).toHaveLength(25);
    expect(cids(html)[0]).toBe('cid-row-504');
    expect(html).toContain('id="activity-older" href="/owner/activity?offset=25"');
    expect(html).not.toContain('id="activity-newest"');
    expect(t.h.state.calls.filter((c) => c.method === 'listAudit').map((c) => c.args)).toEqual([[500]]);
    // The skew is logged under its own reason, and nothing else breaks: backups, storage and the choices still render.
    expect(t.h.records().some((r) => r.event === 'owner_action' && r.reason === 'state_method_missing')).toBe(true);
    expect(html).toContain('id="activity-filter"');
    expect(html).toContain('Stored: 505 calls');
    // A filtered read is the S2 read too: the one `mail_send` call is the oldest, outside the newest 500.
    t.h.state.failNext('auditQuery', 1, () => new TypeError('The RPC receiver does not implement "auditQuery".'));
    const none = await ownerHtml(t.b, `${ACTIVITY}?tool=mail_send`);
    expect(none).toContain('id="activity-empty"');
    expect(scopeOf(none)).toBe('Showing matches among the newest 500 of 505 stored calls. Older stored calls are not searched.');
  });

  it('with the method absent altogether (a plain object without it), every request falls back, and the offsets work', async () => {
    const t = await enrolled();
    await seed(t.h, Array.from({ length: 60 }, () => ({ tool: 'mail_update' })));
    (t.h.state as unknown as Record<string, unknown>).auditQuery = undefined;
    const first = await ownerHtml(t.b, ACTIVITY);
    expect(cids(first)[0]).toBe('cid-row-59');
    expect(olderOf(first)).toBe('/owner/activity?offset=25');
    const third = await ownerHtml(t.b, '/owner/activity?offset=50');
    expect(cids(third)).toHaveLength(10);
    expect(third).not.toContain('id="activity-older"');
    // `before` belongs to the paged read: the fallback reads from the newest and ignores it.
    expect(cids(await ownerHtml(t.b, `${ACTIVITY}?before=3`))[0]).toBe('cid-row-59');
  });

  it('the S2 read understands a preset’s name in the filter the way the paged read does', async () => {
    const t = await enrolled();
    await seed(t.h, [{ tool: 'mail_send' }, { tool: 'mail_send/send_to_accountant' }, { tool: 'mail_update' }]);
    (t.h.state as unknown as Record<string, unknown>).auditQuery = undefined;
    expect(cids(await ownerHtml(t.b, `${ACTIVITY}?tool=mail_send`))).toEqual(['cid-row-1', 'cid-row-0']);
    expect(cids(await ownerHtml(t.b, `${ACTIVITY}?tool=send_to_accountant`))).toEqual(['cid-row-1']);
  });
});

describe('any other failure of the read shows "unavailable"', () => {
  it('an ordinary error, or a TypeError that is not about this method, is "unavailable": no fallback, nothing guessed', async () => {
    const t = await enrolled();
    await seed(t.h, [{ tool: 'mail_update' }]);
    for (const make of [
      () => new Error('storage is down'),
      () => new TypeError('The RPC receiver does not implement "listBackups".'),
      () => new RangeError('boom'),
    ]) {
      t.h.state.failNext('auditQuery', 1, make);
      const res = await t.b.get(ACTIVITY);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain(`id="activity-unavailable">${htmlEscape(ACTIVITY_UNAVAILABLE_TEXT)}`);
      expect(html).not.toContain('<table class="stack" id="activity"');
      expect(html).not.toContain('id="activity-scope"');
      expect(html).toContain('id="activity-filter"');
    }
    expect(t.h.state.callCount('listAudit')).toBe(0);
    expect(t.h.records().some((r) => r.event === 'owner_action' && r.reason === 'audit_failed')).toBe(true);
    // And the page is fine again right after.
    expect(cids(await ownerHtml(t.b, ACTIVITY))).toEqual(['cid-row-0']);
  });
});

describe('the query string, strictly', () => {
  it('`before` is a call number, at most once; everything else about it is 400 and reads nothing', async () => {
    const t = await enrolled();
    t.h.state.calls.length = 0;
    for (const q of ['before=0', 'before=-1', 'before=1.5', 'before=abc', 'before=01', 'before=1e3', 'before=0x10', 'before=%20', 'before=%2B5',
      `before=${'9'.repeat(16)}`, 'before=1&before=2', `before=${encodeURIComponent('<script>alert(1)</script>')}`]) {
      const res = await t.b.get(`${ACTIVITY}?${q}`);
      expect(res.status, q).toBe(400);
      const html = await res.text();
      expect(html, q).toContain('That filter is not valid.');
      expect(html, q).not.toContain('alert(1)');
    }
    expect(t.h.state.calls.filter((c) => !['getSession', 'getControl'].includes(c.method as string))).toEqual([]);
    for (const q of ['before=1', 'before=', 'before=999999999999999', 'before=5&tool=mail_update&account=icloud&outcome=ok']) {
      expect((await t.b.get(`${ACTIVITY}?${q}`)).status, q).toBe(200);
    }
  });

  it('an empty before means from the newest', async () => {
    const t = await enrolled();
    await seed(t.h, [{ tool: 'mail_update' }, { tool: 'mail_update' }]);
    expect(cids(await ownerHtml(t.b, `${ACTIVITY}?before=`))).toEqual(['cid-row-1', 'cid-row-0']);
  });
});

// ---------------------------------------------------------------------------------------------
// The page as a function of its view model

const NOW = Date.UTC(2026, 10, 18, 12);
const XSS = `<script>alert(1)</script>"'\`<img src=x onerror=alert(2)>&amp;`;
const XSS_ESCAPED = '&lt;script&gt;alert(1)&lt;&#x2F;script&gt;&quot;&#39;&#96;&lt;img src=x onerror=alert(2)&gt;&amp;amp;';

function view(over: Partial<ActivityView> = {}): ActivityView {
  return {
    now: NOW, csrf: 'c', actionToken: 'a', sessionExpiresAt: NOW + 600_000, hostname: 'bridge.test', notice: null,
    rows: [
      { at: NOW - 60_000, cid: 'cid-1', tool: 'mail_send/send_to_accountant', outcome: 'ok', targets: [], decision: 'sent' },
      { at: NOW - 3_600_000, cid: 'cid-2', tool: 'mail_send', outcome: 'ok', targets: [], decision: null, account: 'work' },
    ],
    filter: { tool: '', account: '', outcome: '' },
    choices: { tools: ['mail_send', 'send_to_accountant'], accounts: ['icloud', 'work'], outcomes: ['gate_refused'] },
    page: { offset: 0, size: 25, hasOlder: false }, examined: 2,
    paged: { before: null, older: 77, searchedBackTo: NOW - 7_200_000, reachedStart: false },
    toolInfo: { presets: ['send_to_accountant'], renamed: {} },
    ...over,
  };
}
const render = (over: Partial<ActivityView> = {}): string => activityPage(view(over), newNonce());

describe('the Activity page, from its view model', () => {
  it('says how far the search went, in one sentence each way; never claims more than it searched', () => {
    const p = view().paged!;
    expect(pagedScopeText(p, false)).toBe('Searched back to 2026-11-18 10:00:00 UTC. Older calls are one click away.');
    expect(pagedScopeText(p, true)).toBe('Matches among the calls searched. Searched back to 2026-11-18 10:00:00 UTC. Older calls are one click away.');
    expect(pagedScopeText({ ...p, older: null, reachedStart: true }, false)).toBe('Searched back to 2026-11-18 10:00:00 UTC. That is as far back as the log goes.');
    expect(pagedScopeText({ ...p, older: null, reachedStart: true, searchedBackTo: null }, false)).toBe('Searched the whole log, back to the oldest call kept.');
    expect(pagedScopeText({ ...p, searchedBackTo: null }, false)).toBe('Searched a stretch of up to 5,000 calls and stopped there. Older calls may still match: use “Older”.');
    expect(render()).toContain('<p class="muted" id="activity-scope">Searched back to 2026-11-18 10:00:00 UTC. Older calls are one click away.</p>');
    for (const html of [render(), render({ paged: { before: 9, older: null, searchedBackTo: null, reachedStart: true } })]) {
      expect(html).not.toContain('newest 500');
      expect(html).not.toContain('recorded call');
    }
  });

  it('paging: "Older" carries the call number and the filter, "Back to the newest" appears below the first page, none when there is one page', () => {
    const f = { tool: 'a b&c', account: '', outcome: 'ok' };
    const first = render({ filter: f });
    expect(first).toContain('id="activity-older" href="/owner/activity?tool=a+b%26c&amp;outcome=ok&amp;before=77">Older →</a>');
    expect(first).not.toContain('id="activity-newest"');
    const mid = render({ filter: f, paged: { before: 77, older: 40, searchedBackTo: NOW, reachedStart: false } });
    expect(mid).toContain('id="activity-newest" href="/owner/activity?tool=a+b%26c&amp;outcome=ok">← Back to the newest</a>');
    expect(mid).toContain('before=40');
    const last = render({ paged: { before: 40, older: null, searchedBackTo: null, reachedStart: true } });
    expect(last).toContain('id="activity-newest"');
    expect(last).not.toContain('id="activity-older"');
    expect(render({ paged: { before: null, older: null, searchedBackTo: null, reachedStart: true } })).not.toContain('class="pager"');
    expect(activityHref({ tool: '', account: '', outcome: '' }, 0, 12)).toBe('/owner/activity?before=12');
    expect(activityHref({ tool: '', account: '', outcome: '' }, 0, null)).toBe('/owner/activity');
    expect(activityHref({ tool: XSS, account: '', outcome: '' }, 0, 5)).not.toMatch(/[<>"' ]/);
    // The S2 offsets are still what a view without `paged` pages by.
    expect(activityHref({ tool: '', account: '', outcome: '' }, 50)).toBe('/owner/activity?offset=50');
  });

  it('empty and failed: a stretch with no match offers "Older"; nothing older says so; plain empty and filtered empty read as before; unavailable has no scope line', () => {
    const empty = render({ rows: [], examined: 0 });
    expect(empty).toContain(`<div class="empty" id="activity-empty">${htmlEscape(ACTIVITY_NO_MATCH_HERE_TEXT)}</div>`);
    expect(empty).toContain('id="activity-older"');
    const nothingOlder = render({ rows: [], examined: 0, paged: { before: 9, older: null, searchedBackTo: null, reachedStart: true } });
    expect(nothingOlder).toContain(htmlEscape(ACTIVITY_NO_OLDER_TEXT));
    expect(nothingOlder).toContain('id="activity-newest"');
    const none = render({ rows: [], examined: 0, paged: { before: null, older: null, searchedBackTo: null, reachedStart: true } });
    expect(none).toContain(htmlEscape(ACTIVITY_EMPTY_TEXT));
    expect(render({ rows: [], examined: 0, filter: { tool: 'x_y_z', account: '', outcome: '' }, paged: { before: null, older: null, searchedBackTo: null, reachedStart: true } }))
      .toContain(htmlEscape(ACTIVITY_NO_MATCH_TEXT));
    const failed = render({ rows: null, examined: null, paged: undefined });
    expect(failed).toContain(`id="activity-unavailable">${htmlEscape(ACTIVITY_UNAVAILABLE_TEXT)}`);
    expect(failed).not.toContain('id="activity-scope"');
    expect(failed).toContain('id="activity-filter"');
  });

  it('toolCell reads a called name in words; anything that is not two tool names is shown as it is, escaped', () => {
    const info = { presets: ['send_to_accountant'], renamed: { mail_search: 'search_mail' } };
    expect(toolCell('mail_send')).toBe('<code>mail_send</code>');
    expect(toolCell('mail_send/send_to_accountant', info)).toBe('<code>send_to_accountant</code> <span class="muted">(preset of mail_send)</span>');
    expect(toolCell('mail_search/search_mail', info)).toBe('<code>search_mail</code> <span class="muted">(mail_search, renamed)</span>');
    expect(toolCell('mail_get/old_reader', info)).toBe('<code>old_reader</code> <span class="muted">(used for mail_get)</span>');
    // Without information every called name is read as a preset.
    expect(toolCell('mail_send/anything')).toBe('<code>anything</code> <span class="muted">(preset of mail_send)</span>');
    for (const odd of [XSS, 'mail_send/', '/send', 'Mail_Send/x_y_z', 'mail_send/ab', 'a/b/c', 'mail_send/send to', `mail_send/${XSS}`]) {
      const cell = toolCell(odd, info);
      expect(cell).toBe(`<code>${htmlEscape(odd)}</code>`);
      expect(cell).not.toContain('<script>');
    }
    // The page uses it for every row, and the drop-down marks the presets.
    const html = render();
    expect(html).toContain('<code>send_to_accountant</code> <span class="muted">(preset of mail_send)</span>');
    expect(html).toContain('<option value="send_to_accountant">send_to_accountant (preset)</option>');
    expect(html).toContain('<option value="mail_send">mail_send</option>');
  });

  it('every value is escaped: hostile rows, filter and choices, a hostile tool or account in the links', () => {
    const html = render({
      rows: [{ at: NOW, cid: XSS, tool: XSS, outcome: XSS as never, targets: [XSS], decision: XSS, account: XSS }],
      filter: { tool: XSS, account: XSS, outcome: XSS }, choices: { tools: [XSS], accounts: [XSS], outcomes: [XSS] },
      toolInfo: { presets: [XSS], renamed: { [XSS]: XSS } },
    });
    expect(html).not.toContain('<script>alert');
    expect(html).not.toContain('<img src=x');
    expect(html).toContain(XSS_ESCAPED);
    expect(html).toContain(`<option value="${XSS_ESCAPED}" selected>${XSS_ESCAPED} (preset)</option>`);
    const markup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '<script></script>').replace(/"[^"]*"/g, '""');
    expect(markup).not.toMatch(/<[^>]*\son[a-z]+\s*=/i);
  });
});
