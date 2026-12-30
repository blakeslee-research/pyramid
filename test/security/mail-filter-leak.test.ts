// Nothing of a message the owner's mail filter keeps back leaves the gateway (F1; SEC-129, SEC-130, SEC-132, SEC-134). The
// real Worker entry, owner panel, settings store, BridgeState Durable Object, MCP handler, tool layer and connectors run
// over the kit's scripted IMAP server and the scripted Microsoft and Google, with the fake Workers AI. Every message the
// filter hides, or cannot judge, carries planted words in its sender, subject, body, attachment name and folder; the rules
// carry planted values. Then EVERYTHING the system emits or keeps is searched, each plant in its raw, base64, base64url and
// percent-encoded forms:
//   tool answers (results, error details and hints)   no plant of a message, no rule value
//   log lines                                         the same, no message id; a `mail_filter` line holds counts and closed reasons only
//   audit rows and every other Durable Object row     no message text; rule values only in the stored settings; the folder name only
//                                                     there and in the IMAP folder cache; the verdict cache holds fingerprints only
//   the model's requests                              mail text only inside `state`; the questions and options fixed; nothing of a
//                                                     message the rules or categories already decided
//   the panel                                         rule values only where the owner manages them (the Mail filter page, the
//                                                     confirm pages, the change log); no mail text anywhere; log paths carry indexes
import { runInDurableObject } from 'cloudflare:test';
import { env as workerEnv } from 'cloudflare:workers';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { Env } from '../../src/core/env';
import { STATE_OBJECT_NAME } from '../../src/core/state';
import { __closeCircuitForTest, clefRequest } from '../../src/gateway/mail-filter/classifier';
import { forgetAccessTokens } from '../../src/gateway/oauth/access';
import type { BridgeState } from '../../src/state/bridge-state';
import { mimeMessage } from '../e2e/providers/token-server';
import {
  addPanelAccount, captureConsole, connect, E2E_LINK_KEY, enterApp, fanout, FRIEND, G_APP_CLIENT, G_APP_SECRET, IDENTITIES, installSeam, McpClient,
  MS_APP_CLIENT, MS_APP_SECRET, msgId, ProviderWorld, removeSeam, signInAccount, World, type ConsoleCapture, type ToolResult,
} from '../e2e/helpers';
import { FakeAi } from '../fakes/fake-ai';
import type { ScriptedConnector } from '../fakes/scripted-transport';
import { ICLOUD_CAPABILITIES, scriptedImapServer } from '../kit/scripted-imap-server';
import { confirmChange, ownerHtml, planChange, unescapeHtml, type Owner } from '../unit/auth/helpers';

let quiet: ConsoleCapture | null = null;
beforeAll(() => { installSeam(); });
afterAll(() => { removeSeam(); });
afterEach(() => {
  quiet?.restore();
  quiet = null;
  forgetAccessTokens();
  __closeCircuitForTest();
});

// ---------------------------------------------------------------------------------------------------------------------
// The plants (invented words; no real name, address or account)

/** The parts of one kept-back message. `tag` makes each unique. */
const planted = (tag: string) => ({
  name: `Plantname${tag}`, local: `plantlocal${tag}`, subject: `Plantsubject${tag}`, body: `Plantbody${tag}`, file: `Plantfile${tag}`,
});
type Plant = ReturnType<typeof planted>;

const P = {
  domain: planted('Qa1'), phrase: planted('Qb2'), folder: planted('Qc3'), model: planted('Qd4'), category: planted('Qe5'), failing: planted('Qf6'),
  msBank: planted('Qg7'), gBank: planted('Qh8'),
} as const;
const ALL_MESSAGE_PLANTS: readonly string[] = Object.values(P).flatMap((p) => Object.values(p));

const RULE_DOMAIN = 'plantrule-bank.example';
const RULE_PHRASE = 'plantrulephrase';
const RULE_FOLDER = 'PlantruleFolder';
const RULE_VALUES: readonly string[] = [RULE_DOMAIN, RULE_PHRASE, RULE_FOLDER];

/** The raw value and its base64 (padded and not), base64url and percent-encoded forms, and base64 of it at each byte offset. */
function forms(v: string): string[] {
  const std = btoa(v);
  const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const shifted = [1, 2].map((n) => btoa('x'.repeat(n) + v).slice(4).replace(/=+$/, '').slice(0, -2));
  return [...new Set([v, std, std.replace(/=+$/, ''), url, encodeURIComponent(v), ...shifted])];
}

function expectNoPlant(where: string, text: string, plants: readonly string[]): void {
  const lower = text.toLowerCase();
  for (const p of plants) {
    expect(lower.includes(p.toLowerCase()), `${where} holds the planted "${p}"`).toBe(false);
    for (const f of forms(p).slice(1)) expect(text.includes(f), `${where} holds an encoded form of "${p}"`).toBe(false);
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The mail

function raw(n: number, p: Plant, o: { domain?: string; subject?: string; attach?: boolean } = {}): string {
  const head = [
    `From: ${p.name} <${p.local}@${o.domain ?? 'sender.example'}>`, 'To: Owner <owner@icloud.com>', `Subject: ${o.subject ?? p.subject}`,
    `Date: Tue, 10 Nov 2026 09:0${n}:00 +0000`, `Message-ID: <leak-${n}@mail.example>`,
  ];
  if (o.attach !== true) return [...head, 'Content-Type: text/plain; charset=utf-8', '', p.body, ''].join('\r\n');
  return [
    ...head, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain; charset=utf-8', '', p.body,
    '--b1', 'Content-Type: text/plain; charset=utf-8', `Content-Disposition: attachment; filename="${p.file}.txt"`, '', 'x', '--b1--', '',
  ].join('\r\n');
}
const VISIBLE_RAW = [
  'From: Ann Friend <ann@friends.example>', 'To: Owner <owner@icloud.com>', 'Subject: Lunch on Friday?', 'Date: Tue, 10 Nov 2026 09:09:00 +0000',
  'Message-ID: <leak-9@mail.example>', 'Content-Type: text/plain; charset=utf-8', '', 'See you there.', '',
].join('\r\n');

const stored = (uid: number, text: string) => ({ uid, flags: [] as string[], internalDate: `10-Nov-2026 09:0${uid}:00 +0000`, raw: text, size: null });
const box = (name: string, uidValidity: number, messages: ReturnType<typeof stored>[] = []) => ({
  name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity, listed: true, messages,
});

const icloudSeed = () => scriptedImapServer({
  capabilities: ICLOUD_CAPABILITIES,
  canaries: [],
  mailboxes: [
    box('INBOX', 2001, [
      stored(1, raw(1, P.domain, { domain: RULE_DOMAIN, attach: true })),
      stored(2, raw(2, P.phrase, { subject: `${RULE_PHRASE} ${P.phrase.subject}` })),
      stored(3, raw(3, P.model, { subject: `zebra ${P.model.subject}` })),
      stored(4, raw(4, P.category, { subject: `bank statement ${P.category.subject}` })),
      stored(5, raw(5, P.failing, { subject: `stumble ${P.failing.subject}` })),
      stored(6, VISIBLE_RAW),
    ]),
    box('Sent Messages', 2002), box('Drafts', 2003), box('Deleted Messages', 2004), box('Junk', 2005), box('Archive', 2006),
    box(RULE_FOLDER, 2007, [stored(1, raw(7, P.folder, { attach: true }))]),
  ],
});

const HIDDEN_IDS: readonly string[] = [
  msgId(1, 'INBOX', 2001), msgId(2, 'INBOX', 2001), msgId(3, 'INBOX', 2001), msgId(4, 'INBOX', 2001), msgId(1, RULE_FOLDER, 2007),
];
const UNDECIDED_ID = msgId(5, 'INBOX', 2001);

// ---------------------------------------------------------------------------------------------------------------------
// The world

interface Ctx { w: World; owner: Owner; mcp: McpClient; ai: FakeAi; providers: ProviderWorld; confirmPages: string[] }

const stubOf = (w: World): DurableObjectStub<BridgeState> =>
  w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;

async function call(c: Ctx, name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
  c.w.activate();
  await runInDurableObject(stubOf(c.w), (_instance, state) => { state.storage.sql.exec("DELETE FROM quotas WHERE key LIKE 'imap-logins%'"); });
  return c.mcp.call(name, args);
}

async function change(c: Ctx, fields: Record<string, string>): Promise<void> {
  const plan = await planChange(c.owner.browser, '/owner/mail-filter?account=*', fields);
  expect(plan.res.status, plan.html.slice(0, 300)).toBe(200);
  c.confirmPages.push(plan.html);
  const res = await confirmChange(c.owner.browser, plan, { auth: c.owner.auth });
  expect(res.status).toBe(303);
}

async function setup(): Promise<Ctx> {
  quiet = captureConsole();
  // The message that cannot be judged gets a malformed answer each time it is read: that must not stop the model for the rest.
  __closeCircuitForTest({ malformedLimit: Infinity });
  // zebra: hidden by the model. stumble: the model's answer is not a number, so the message cannot be judged.
  const ai = new FakeAi({ score: (id, s) => (/stumble/i.test(s.subject) ? Number.NaN : id !== 'instruction_like' && /zebra/i.test(s.subject) ? 0.95 : 0.01) });
  const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY, AI: ai as unknown as NonNullable<Env['AI']> } });
  w.connector = icloudSeed() as unknown as ScriptedConnector;
  await w.state().cacheDelete('mail:folders');
  const providers = new ProviderWorld();
  w.linked = providers;
  const c = await connect(w);
  return { w, owner: c.owner, mcp: new McpClient(w, c.tokens.access_token), ai, providers, confirmPages: [] };
}

async function linked(c: Ctx, who: 'msWork' | 'gWork'): Promise<string> {
  const identity = IDENTITIES[who];
  const app = await enterApp(c.owner, identity.provider === 'microsoft'
    ? { provider: 'microsoft', label: 'Microsoft', clientId: MS_APP_CLIENT, secret: MS_APP_SECRET }
    : { provider: 'google', label: 'Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET });
  const account = await addPanelAccount(c.owner, { label: identity.displayName, app });
  expect((await signInAccount(c.w, c.owner, c.providers, account, { identity: identity.key }, 'full')).finish?.status).toBe(303);
  return account;
}

/** Every row of every table of the world's Durable Object, table by table. */
async function tables(w: World): Promise<Map<string, Record<string, unknown>[]>> {
  return runInDurableObject(stubOf(w), (_instance, state) => {
    const names = [...state.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")]
      .map((r) => String(r.name));
    return new Map(names.map((n) => [n, [...state.storage.sql.exec(`SELECT * FROM "${n}"`)] as Record<string, unknown>[]]));
  });
}

const LOG_KEYS = new Set(['level', 'event', 'cid', 'tool', 'account', 'examined', 'hidden', 'undecided', 'ai', 'rawPages', 'reason']);
const LOG_REASONS = new Set(['timeout', 'busy', 'quota', 'model', 'malformed', 'binding_missing', 'budget', 'circuit', 'describe_missing', 'section_unreadable', 'cache_read_failed', 'cache_write_failed']);

const records = (lines: readonly string[]): Record<string, unknown>[] => lines.flatMap((l) => {
  const at = l.indexOf('{');
  if (at < 0) return [];
  try {
    return [JSON.parse(l.slice(at)) as Record<string, unknown>];
  } catch {
    return [];
  }
});

// ---------------------------------------------------------------------------------------------------------------------

describe('nothing of a message the filter keeps back leaves the gateway', () => {
  it('tool answers, errors, logs, audit and storage rows, the model requests and the panel', async () => {
    const c = await setup();
    const ms = await linked(c, 'msWork');
    const g = await linked(c, 'gWork');
    const msBox = c.providers.graph.mailbox(IDENTITIES.msWork.key);
    const gBox = c.providers.gmail.mailbox(IDENTITIES.gWork.key);
    const remote = (to: string, p: Plant): string => mimeMessage({
      from: `${p.name} <${p.local}@${RULE_DOMAIN}>`, to: [to], subject: p.subject, date: 'Mon, 02 Nov 2026 09:00:00 +0000', messageId: `<${p.local}@mail.example>`, body: p.body,
    });
    msBox.add({ raw: remote(msBox.identity.address, P.msBank), received: '2026-11-02T09:00:00Z' });
    gBox.add({ raw: remote(gBox.identity.address, P.gBank), labels: ['INBOX'], internalDate: Date.parse('2026-11-02T09:00:00Z') });

    // The ids of the linked messages, as a search shows them before there is a filter; this first search is not scanned.
    const before = fanout(await call(c, 'mail_search', { accounts: [ms, g], folder: 'inbox' })).items as { id: string; account: string }[];
    expect(before).toHaveLength(2);
    const linkedHidden = before.map((m) => ({ account: m.account, id: m.id }));

    await change(c, { edit: 'mf-rule-add', account: '*', kind: 'domain', value: RULE_DOMAIN, effect: 'block', field: '' });
    await change(c, { edit: 'mf-rule-add', account: '*', kind: 'subject', value: RULE_PHRASE, effect: 'block', field: '' });
    await change(c, { edit: 'mf-rule-add', account: '*', kind: 'folder', value: RULE_FOLDER, effect: 'block', field: '' });
    await change(c, { edit: 'mf-category', account: '*', category: 'financial', on: '1' });
    await change(c, { edit: 'mf-ai', account: '*', on: '1' });

    // From here on everything is scanned.
    const firstExchange = c.w.exchanges.length;
    const firstLine = quiet!.lines.length;
    const results: ToolResult[] = [];
    const run = async (name: string, args: Record<string, unknown> = {}): Promise<ToolResult> => {
      const r = await call(c, name, args);
      results.push(r);
      return r;
    };
    await run('account_info');
    await run('accounts_list');
    await run('mail_list_folders');
    const found = fanout(await run('mail_search', { folder: 'inbox' }));
    expect(found.items.map((m: { subject: { text: string } }) => m.subject.text)).toEqual(['Lunch on Friday?']);
    expect(found.partial).toBe(true);   // the message the model could not judge
    await run('mail_search', { accounts: ['icloud'], folder: 'inbox', text: P.model.body });
    await run('mail_search', { accounts: ['icloud'], folder: RULE_FOLDER });
    await run('mail_search', { accounts: [ms, g], folder: 'inbox' });
    for (const id of [...HIDDEN_IDS, UNDECIDED_ID]) {
      await run('mail_get', { id });
      await run('mail_get_attachment', { id, index: 0 });
    }
    await run('mail_update', { account: 'icloud', ids: HIDDEN_IDS.slice(0, 4), markRead: true });
    await run('mail_update', { account: 'icloud', ids: [UNDECIDED_ID], trash: true });
    for (const field of ['replyToId', 'forwardId'] as const) {
      for (const id of [HIDDEN_IDS[0]!, HIDDEN_IDS[2]!, UNDECIDED_ID]) {
        await run('mail_draft', { account: 'icloud', to: [FRIEND], subject: 'About it', body: 'Hi.', [field]: id });
      }
    }
    for (const { account, id } of linkedHidden) {
      await run('mail_get', { id });
      await run('mail_update', { account, ids: [id], trash: true });
      await run('mail_send', { account, to: [FRIEND], subject: 'About it', body: 'Hi.', forwardId: id });
    }
    await run('mail_draft', { account: 'icloud', to: [FRIEND], subject: 'Plan', body: 'Draft body.' });

    // 1. Tool answers, errors and hints (and the raw HTTP answers that carried them).
    const answers = results.map((r) => JSON.stringify(r)).join('\n');
    const http = c.w.exchanges.slice(firstExchange).filter((e) => e.url.endsWith('/mcp')).map((e) => e.body).join('\n');
    // Nothing the agent typed itself (a text it searched for, a folder it named) comes back either.
    for (const [where, text] of [['a tool answer', answers], ['an HTTP answer', http]] as const) {
      expectNoPlant(where, text, [...ALL_MESSAGE_PLANTS, ...RULE_VALUES]);
    }

    // 2. Log lines.
    const lines = quiet!.lines.slice(firstLine);
    const log = lines.join('\n');
    expectNoPlant('a log line', log, [...ALL_MESSAGE_PLANTS, ...RULE_VALUES]);
    for (const id of [...HIDDEN_IDS, UNDECIDED_ID, ...linkedHidden.map((x) => x.id)]) expect(log.includes(id), 'a message id in a log line').toBe(false);
    const filterLines = records(lines).filter((r) => r.event === 'mail_filter');
    expect(filterLines.length).toBeGreaterThan(10);
    for (const r of filterLines) {
      for (const [k, v] of Object.entries(r)) {
        expect(LOG_KEYS.has(k), `mail_filter line member ${k}`).toBe(true);
        if (['examined', 'hidden', 'undecided', 'rawPages'].includes(k)) expect(typeof v).toBe('number');
      }
      if (r.ai !== undefined) {
        for (const [k, v] of Object.entries(r.ai as Record<string, unknown>)) {
          expect(['asked', 'cached', 'failed']).toContain(k);
          expect(typeof v).toBe('number');
        }
      }
      if (r.reason !== undefined) expect(LOG_REASONS.has(String(r.reason)), `reason ${String(r.reason)}`).toBe(true);
    }
    expect(filterLines.some((r) => (r.hidden as number) > 0)).toBe(true);
    expect(filterLines.some((r) => (r.undecided as number) > 0)).toBe(true);
    // Settings changes are logged by path, with indexes, never values (the changes above, before the first scanned line).
    const paths = records(quiet!.lines).filter((r) => r.event === 'owner_settings').map((r) => String(r.paths ?? '')).join(',');
    expect(paths).toMatch(/mailFilter\/defaults\/rules\/\d+/);
    expectNoPlant('a settings log path', paths, RULE_VALUES);

    // 3. The Durable Object's rows and the OAuth KV.
    const rows = await tables(c.w);
    expect(rows.get('audit')!.length).toBeGreaterThan(0);
    let verdictRows = 0;
    for (const [table, list] of rows) {
      for (const row of list) {
        const text = JSON.stringify(row);
        const key = typeof row.key === 'string' ? row.key : '';
        const isFolderCache = table === 'cache' && key.endsWith('mail:folders');
        const isSettings = table === 'settings_revs';
        expectNoPlant(`a ${table} row`, text, ALL_MESSAGE_PLANTS);
        if (!isSettings) expectNoPlant(`a ${table} row`, text, RULE_VALUES.filter((v) => !(isFolderCache && v === RULE_FOLDER)));
        if (table === 'cache' && key.includes('mail-filter')) {
          verdictRows += 1;
          const value = JSON.parse(String(row.value)) as { v: number; e: [string, number, number[]][] };
          expect(value.v).toBe(1);
          for (const [fingerprint, day, scores] of value.e) {
            expect(fingerprint).toMatch(/^[0-9a-f]{24}$/);
            expect(Number.isInteger(day)).toBe(true);
            // Seven numbers in thousandths (the six categories and instruction_like), and nothing else.
            expect(scores).toHaveLength(7);
            expect(scores.every((s) => Number.isInteger(s) && s >= 0 && s <= 1_000)).toBe(true);
          }
        }
      }
    }
    expect(verdictRows).toBeGreaterThan(0);
    for (const key of (await workerEnv.OAUTH_KV.list()).keys) expectNoPlant('an OAuth KV value', (await workerEnv.OAUTH_KV.get(key.name)) ?? '', [...ALL_MESSAGE_PLANTS, ...RULE_VALUES]);

    // 4. The model's requests.
    expect(c.ai.calls.length).toBeGreaterThan(0);
    const fixed = clefRequest({ from: '', subject: '', preview: '', categories: ['financial'] }, 'clef-flash').questions;
    for (const x of c.ai.calls) {
      expect(x.model).toBe('@cf/cloudflare/clef-flash');
      expect(x.options).toEqual({ rejectIfBusy: true });
      expect(Object.keys(x.input).sort()).toEqual(['model', 'questions', 'state']);
      expect(x.input.questions).toEqual(fixed);
      expect(Object.keys(x.input.state).sort()).toEqual(['from', 'preview', 'subject']);
      // What the rules and categories decided is never sent.
      expectNoPlant('a model request', JSON.stringify(x.input), [P.domain, P.phrase, P.folder, P.category, P.msBank, P.gBank].flatMap((p) => Object.values(p)));
      expectNoPlant('a model request outside state', JSON.stringify({ ...x.input, state: null }), ALL_MESSAGE_PLANTS);
    }
    expect(c.ai.calls.some((x) => x.input.state.subject.includes(P.model.subject))).toBe(true);

    // 5. The panel: rule values only where the owner manages them; no mail text anywhere.
    const page = async (path: string): Promise<string> => unescapeHtml(await ownerHtml(c.owner.browser, path));
    for (const path of ['/owner', '/owner/accounts', '/owner/activity', '/owner/security', '/owner/policy', '/owner/tools', '/owner/apps']) {
      const html = await page(path);
      expectNoPlant(path, html, RULE_VALUES);
      expectNoPlant(path, html, ALL_MESSAGE_PLANTS);
    }
    const managed = await page('/owner/mail-filter?account=*');
    for (const v of RULE_VALUES) expect(managed).toContain(v);
    expectNoPlant('the Mail filter page', managed, ALL_MESSAGE_PLANTS);
    const changes = await page('/owner/changes');
    expectNoPlant('the Changes page', changes, ALL_MESSAGE_PLANTS);
    expect(c.confirmPages.map(unescapeHtml).join('\n')).toContain(RULE_DOMAIN);   // the owner sees what they approve
    c.providers.assertClean();
  });
});
