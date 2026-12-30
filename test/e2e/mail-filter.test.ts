// The mail filter end to end (F1; PLAN 5): the real Worker entry, OAuth front, owner panel, settings store, BridgeState
// Durable Object, MCP handler, tool layer, mail connectors and egress. Only the providers are scripted: the stateful IMAP
// server of the test kit (iCloud) and the scripted Microsoft and Google of test/e2e/providers, and Workers AI is the fake
// binding (test/fakes/fake-ai.ts). No test calls a real model.
//
// What is proved here: the owner's changes and when they need the passkey (adding a block rule, ticking a category and
// turning AI on do not; removing a rule and undoing do); a caught message is not there for any mail tool, and answers by id
// exactly what a missing one answers; an allow-only account shows only the allowed folder; what the agent sees when the
// filter cannot decide (model failing, budget 0, settings unreadable); and that the deployment's panel switch does not lift
// the filter: under PANEL_SETTINGS=off every other stored setting is ignored, and what the filter hides stays hidden.
//
// Each tool call may open IMAP connections and a world allows 20 logins a minute, so `call` first clears that counter in the
// world's own Durable Object (the counters of the filter itself are never touched).
import { runInDurableObject } from 'cloudflare:test';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { Env } from '../../src/core/env';
import { STATE_OBJECT_NAME } from '../../src/core/state';
import { __closeCircuitForTest } from '../../src/gateway/mail-filter/classifier';
import { forgetAccessTokens } from '../../src/gateway/oauth/access';
import { ruleDigest, type FilterRule } from '../../src/settings/mail-filter-doc';
import type { BridgeState } from '../../src/state/bridge-state';
import { FakeAi } from '../fakes/fake-ai';
import type { ScriptedConnector } from '../fakes/scripted-transport';
import { ICLOUD_CAPABILITIES, scriptedImapServer, type ScriptedImapServer } from '../kit/scripted-imap-server';
import { actionTokenFrom, confirmChange, csrfFrom, ownerHtml, planChange, type Owner, type PlanPage } from '../unit/auth/helpers';
import { mimeMessage } from './providers/token-server';
import {
  addPanelAccount, captureConsole, connect, E2E_LINK_KEY, enterApp, enveloped, errorOf, fanout, FRIEND, G_APP_CLIENT, G_APP_SECRET, IDENTITIES,
  installSeam, McpClient, MS_APP_CLIENT, MS_APP_SECRET, msgId, pageText, plainResult, ProviderWorld, removeSeam, signInAccount, World,
  type ConsoleCapture, type ToolResult,
} from './helpers';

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
// The iCloud mailbox

const UV = { inbox: 1001, sent: 1002, drafts: 1003, finance: 1004, projects: 1005 } as const;

function mail(o: { from: string; subject: string; body?: string; attachment?: string; n: number }): string {
  const head = [
    `From: ${o.from}`, 'To: Owner <owner@icloud.com>', `Subject: ${o.subject}`, `Date: Tue, 10 Nov 2026 09:${String(o.n).padStart(2, '0')}:00 +0000`,
    `Message-ID: <e2e-filter-${o.n}@mail.example>`,
  ];
  const body = o.body ?? 'See you there.';
  if (o.attachment === undefined) return [...head, 'Content-Type: text/plain; charset=utf-8', '', body, ''].join('\r\n');
  return [
    ...head, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain; charset=utf-8', '', body,
    '--b1', 'Content-Type: text/plain; charset=utf-8', `Content-Disposition: attachment; filename="${o.attachment}"`, '', 'attached text', '--b1--', '',
  ].join('\r\n');
}

const seedMessage = (uid: number, raw: string) => ({ uid, flags: [] as string[], internalDate: `10-Nov-2026 09:${String(uid).padStart(2, '0')}:00 +0000`, raw, size: null });
const seedBox = (name: string, uidValidity: number, messages: ReturnType<typeof seedMessage>[] = []) => ({
  name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity, listed: true, messages,
});

/** INBOX: 1 visible, 2 caught by a sender rule, 3 only the model catches, 4 visible with an attachment, 5 the bank's, with an attachment. */
function icloudServer(): ScriptedImapServer {
  return scriptedImapServer({
    capabilities: ICLOUD_CAPABILITIES,
    canaries: [],
    mailboxes: [
      seedBox('INBOX', UV.inbox, [
        seedMessage(1, mail({ n: 1, from: 'Ann Friend <ann@friends.example>', subject: 'Lunch on Friday?' })),
        seedMessage(2, mail({ n: 2, from: 'Teller <teller@bank.example>', subject: 'Your quarterly letter', body: 'The vault code is in the letter.' })),
        seedMessage(3, mail({ n: 3, from: 'Zed <zed@sender.example>', subject: 'Zebra crossing photos' })),
        seedMessage(4, mail({ n: 4, from: 'Ann Friend <ann@friends.example>', subject: 'Picnic list', attachment: 'picnic.txt' })),
        seedMessage(5, mail({ n: 5, from: 'Teller <teller@bank.example>', subject: 'Enclosed papers', attachment: 'papers.txt' })),
      ]),
      seedBox('Sent Messages', UV.sent),
      seedBox('Drafts', UV.drafts),
      seedBox('Deleted Messages', 1006),
      seedBox('Junk', 1007),
      seedBox('Archive', 1008),
      seedBox('Finance', UV.finance, [seedMessage(1, mail({ n: 6, from: 'Ann Friend <ann@friends.example>', subject: 'Household sums' }))]),
      { ...seedBox('FINANCE', UV.finance, [seedMessage(1, mail({ n: 6, from: 'Ann Friend <ann@friends.example>', subject: 'Household sums' }))]), listed: false },
      seedBox('Projects', UV.projects, [seedMessage(1, mail({ n: 7, from: 'Pat <pat@friends.example>', subject: 'Roof drawing' }))]),
    ],
  });
}

const M = {
  lunch: msgId(1, 'INBOX', UV.inbox), bank: msgId(2, 'INBOX', UV.inbox), zebra: msgId(3, 'INBOX', UV.inbox), picnic: msgId(4, 'INBOX', UV.inbox),
  papers: msgId(5, 'INBOX', UV.inbox), finance: msgId(1, 'Finance', UV.finance), absent: msgId(999, 'INBOX', UV.inbox),
} as const;

// ---------------------------------------------------------------------------------------------------------------------
// The world

interface Ctx { w: World; owner: Owner; mcp: McpClient; imap: ScriptedImapServer; ai: FakeAi }

async function setup(o: { ai?: boolean } = {}): Promise<Ctx> {
  quiet = captureConsole();
  const ai = new FakeAi({ score: (id, s) => (id !== 'instruction_like' && /zebra/i.test(s.subject) ? 0.95 : 0.01) });
  const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY, ...(o.ai === false ? {} : { AI: ai as unknown as NonNullable<Env['AI']> }) } });
  const imap = icloudServer();
  w.connector = imap as unknown as ScriptedConnector;
  await w.state().cacheDelete('mail:folders');   // the server's own LIST, not the harness's primed folder names
  const c = await connect(w);
  return { w, owner: c.owner, mcp: new McpClient(w, c.tokens.access_token), imap, ai };
}

const stubOf = (w: World): DurableObjectStub<BridgeState> =>
  w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;

async function call(c: Ctx, name: string, args: Record<string, unknown> = {}, o: { env?: Partial<Env> } = {}): Promise<ToolResult> {
  c.w.activate();
  await runInDurableObject(stubOf(c.w), (_instance, state) => { state.storage.sql.exec("DELETE FROM quotas WHERE key LIKE 'imap-logins%'"); });
  return c.mcp.call(name, args, o);
}

// ---------------------------------------------------------------------------------------------------------------------
// The panel

const page = (target: string): string => `/owner/mail-filter?account=${target}`;

/** One change on the Mail filter page: the plan, checked for its direction, then the confirm form (with the passkey when asked). */
async function change(c: Ctx, target: string, fields: Record<string, string>, expected: 'narrow' | 'widen'): Promise<PlanPage> {
  const plan = await planChange(c.owner.browser, page(target), fields);
  expect(plan.res.status, plan.html.slice(0, 400)).toBe(200);
  expect(plan.direction, `${fields.edit}`).toBe(expected);
  expect(plan.stepUp === null, `${fields.edit}: a passkey is asked exactly when it could show more`).toBe(expected === 'narrow');
  const res = await confirmChange(c.owner.browser, plan, { auth: c.owner.auth });
  expect(res.status, (await res.clone().text()).slice(0, 400)).toBe(303);
  expect(res.headers.get('Location') ?? '').toContain('notice=settings-applied');
  return plan;
}

const addRule = (c: Ctx, target: string, r: { kind: string; value: string; effect: 'block' | 'allow' }, expected: 'narrow' | 'widen' = 'narrow') =>
  change(c, target, { edit: 'mf-rule-add', account: target, kind: r.kind, value: r.value, effect: r.effect, field: '' }, expected);
const tick = (c: Ctx, target: string, category: string) => change(c, target, { edit: 'mf-category', account: target, category, on: '1' }, 'narrow');
const aiOn = (c: Ctx, target: string) => change(c, target, { edit: 'mf-ai', account: target, on: '1' }, 'narrow');

const headRev = async (c: Ctx): Promise<number> => (await c.w.state().settingsGet(-1)).rev;

async function testBox(c: Ctx, from: string, subject: string, text = ''): Promise<string> {
  const html = await ownerHtml(c.owner.browser, page('*'));
  const res = await c.owner.browser.postForm('/owner/mail-filter/test', { csrf: csrfFrom(html), at: actionTokenFrom(html), account: 'icloud', from, subject, text });
  expect(res.status).toBe(200);
  return res.text();
}

const testResult = (html: string): string => /<div class="(?:notice|warn)" id="test-result"[^>]*><p><strong>([^<]*)<\/strong>/.exec(html)?.[1] ?? '';

/** The filter most tests use: the bank's mail, the Finance folder, and the model for the Financial category. */
async function fullFilter(c: Ctx): Promise<void> {
  await addRule(c, '*', { kind: 'domain', value: 'bank.example', effect: 'block' });
  await addRule(c, '*', { kind: 'folder', value: 'Finance', effect: 'block' });
  await tick(c, '*', 'financial');
  await aiOn(c, '*');
}

// ---------------------------------------------------------------------------------------------------------------------
// What the agent sees

const subjects = (r: ToolResult): string[] => fanout(r).items.map((m: { subject: { text: string } }) => m.subject.text).sort();

/** The error without its per-request id: what two requests that must not be told apart are compared by. */
function shape(r: ToolResult): Record<string, unknown> {
  const { correlationId: _cid, ...rest } = errorOf(r);
  return rest;
}

const HIDDEN_WORDS = ['bank.example', 'teller', 'quarterly letter', 'vault code', 'Zebra', 'sender.example', 'Household sums', 'Enclosed papers', 'papers.txt'];
function expectNothingHidden(results: readonly ToolResult[]): void {
  const all = results.map((r) => JSON.stringify(r)).join('\n');
  for (const word of HIDDEN_WORDS) expect(all.toLowerCase().includes(word.toLowerCase()), `an answer holds "${word}"`).toBe(false);
}

// ---------------------------------------------------------------------------------------------------------------------

describe('the owner\'s changes on the Mail filter page', () => {
  it('a block rule, a category and AI need no passkey; removing the rule and undoing need it; the test box judges with the same recognisers', async () => {
    const c = await setup();
    expect(await pageText(c.owner, '/owner/mail-filter')).toContain('No mail filter is set up');

    await addRule(c, '*', { kind: 'domain', value: 'bank.example', effect: 'block' });
    const listed = await pageText(c.owner, page('*'));
    expect(listed).toContain('<code>bank.example</code>');
    expect(testResult(await testBox(c, 'Teller <teller@bank.example>', 'Hello'))).toMatch(/^Would be hidden: rule 1 \(domain bank\.example\)/);
    expect(testResult(await testBox(c, 'ann@friends.example', 'Lunch on Friday?'))).toBe('Would be shown');

    // Removing the rule would show more: the confirm page asks for the passkey and refuses without it.
    const rule: FilterRule = { kind: 'domain', value: 'bank.example', effect: 'block', field: 'any' };
    const remove = { edit: 'mf-rule-remove', account: '*', index: '0', digest: await ruleDigest(rule) };
    const plan = await planChange(c.owner.browser, page('*'), remove);
    expect(plan.direction).toBe('widen');
    expect(plan.stepUp).not.toBeNull();
    const before = await headRev(c);
    const refused = await confirmChange(c.owner.browser, plan, {});
    expect(refused.status).not.toBe(303);
    expect(await headRev(c)).toBe(before);
    await change(c, '*', remove, 'widen');
    expect(await pageText(c.owner, page('*'))).toContain('No rules.');

    await tick(c, '*', 'financial');
    await aiOn(c, '*');
    expect(testResult(await testBox(c, 'news@shop.example', 'Zebra crossing photos'))).toMatch(/^Would be hidden: AI: Financial \(score 0\.95\)/);
    expect(testResult(await testBox(c, 'ann@friends.example', 'Lunch on Friday?'))).toBe('Would be shown');
    const withAi = await pageText(c.owner, page('*'));
    expect(withAi).toContain('With AI checking on, Pyramid sends mail text to Cloudflare Workers AI');
    expect(withAi).not.toContain('Workers AI is not connected');

    // Undo of "AI on" lets the agent see more, so it needs the passkey too.
    const rev = await headRev(c);
    const undo = await planChange(c.owner.browser, '/owner/changes', { edit: 'undo', rev: String(rev) });
    expect(undo.direction).toBe('widen');
    expect(undo.stepUp).not.toBeNull();
    expect((await confirmChange(c.owner.browser, undo, { auth: c.owner.auth })).status).toBe(303);
    expect(await pageText(c.owner, page('*'))).toContain('AI checking is <strong>off</strong>');
  });

  it('without the Workers AI binding the page says so, and mail the model would judge stays hidden', async () => {
    const c = await setup({ ai: false });
    await tick(c, '*', 'financial');
    await aiOn(c, '*');
    const text = await pageText(c.owner, page('*'));
    expect(text).toContain('Workers AI is not connected');
    expect(text).toContain('"ai": { "binding": "AI" },');
    const found = fanout(await call(c, 'mail_search', { folder: 'inbox' }));
    expect(found.items).toEqual([]);
    expect(found.partial).toBe(true);
    expect(found.sources[0]).toMatchObject({ account: 'icloud', status: 'truncated', reason: 'mail_filter_unavailable' });
    expect(shape(await call(c, 'mail_get', { id: M.lunch }))).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable' });
  });
});

describe('a caught message does not exist for any mail tool (iCloud over the scripted IMAP server)', () => {
  it('folders, search, get, attachment, update, draft, reply and forward', async () => {
    const c = await setup();
    // Without a filter: everything is there (and the ids the rest of the test uses are the server's own).
    const before = fanout(await call(c, 'mail_search', { folder: 'inbox' }));
    expect(before.items.map((m: { id: string }) => m.id).sort()).toEqual([M.lunch, M.bank, M.zebra, M.picnic, M.papers].sort());
    expect(c.ai.calls).toEqual([]);
    expect(plainResult(await call(c, 'account_info')).accounts.find((a: { account: string }) => a.account === 'icloud')).not.toHaveProperty('mailFilter');

    await fullFilter(c);
    const results: ToolResult[] = [];
    const seen = async (name: string, args: Record<string, unknown> = {}): Promise<ToolResult> => {
      const r = await call(c, name, args);
      results.push(r);
      return r;
    };

    const folders = fanout(await seen('mail_list_folders')).items as { name: string; messages: number | null; unseen: number | null }[];
    expect(folders.map((f) => f.name)).toContain('Projects');
    expect(folders.map((f) => f.name)).not.toContain('Finance');
    expect(folders.every((f) => f.messages === null && f.unseen === null)).toBe(true);

    const found = await seen('mail_search', { folder: 'inbox' });
    expect(subjects(found)).toEqual(['Lunch on Friday?', 'Picnic list']);
    expect(fanout(found).partial).toBe(false);
    expect(fanout(found).sources[0]).toMatchObject({ status: 'ok', returned: 2 });
    expect(fanout(await seen('mail_search', { folder: 'inbox', text: 'vault' })).items).toEqual([]);
    expect(shape(await seen('mail_search', { folder: 'Finance' }))).toEqual(shape(await seen('mail_search', { folder: 'Nowhere' })));

    expect(enveloped(await seen('mail_get', { id: M.lunch })).result.body.text).toContain('See you there.');
    const absent = shape(await seen('mail_get', { id: M.absent }));
    for (const id of [M.bank, M.zebra, M.papers]) expect(shape(await seen('mail_get', { id })), id).toEqual(absent);
    expect(shape(await seen('mail_get', { id: M.finance }))).toEqual(shape(await seen('mail_get', { id: msgId(1, 'Nowhere', 7) })));
    // Another spelling of the folder, which this server opens and does not list, is no way in, to read or to move.
    const other = msgId(1, 'FINANCE', UV.finance);
    expect(shape(await seen('mail_get', { id: other }))).toEqual(shape(await seen('mail_get', { id: msgId(1, 'Nowhere', 7) })));
    expect(enveloped(await seen('mail_update', { account: 'icloud', ids: [other], moveTo: 'Projects' })).result.results).toMatchObject([{ ok: false, error: 'not_found' }]);
    expect(c.imap.messages('FINANCE')).toHaveLength(1);

    expect((await seen('mail_get_attachment', { id: M.picnic, index: 0 })).isError).not.toBe(true);
    expect(shape(await seen('mail_get_attachment', { id: M.papers, index: 0 }))).toEqual(shape(await seen('mail_get_attachment', { id: M.absent, index: 0 })));

    const updated = enveloped(await seen('mail_update', { account: 'icloud', ids: [M.lunch, M.bank, M.zebra, M.absent], markRead: true })).result;
    expect(updated.results.map((x: { ok: boolean; error: string | null }) => [x.ok, x.error])).toEqual([[true, null], [false, 'not_found'], [false, 'not_found'], [false, 'not_found']]);
    const flags = (uid: number): readonly string[] => c.imap.messages('INBOX')!.find((m) => m.uid === uid)!.flags;
    expect(flags(1)).toContain('\\Seen');
    expect(flags(2)).not.toContain('\\Seen');
    expect(flags(3)).not.toContain('\\Seen');
    // Trash and remove neither move nor copy a caught message.
    for (const what of [{ trash: true }, { remove: true }, { moveTo: 'Projects' }, { flagged: true }]) {
      const r = enveloped(await seen('mail_update', { account: 'icloud', ids: [M.bank], ...what })).result;
      expect(r.results, JSON.stringify(what)).toMatchObject([{ ok: false, error: 'not_found' }]);
    }
    expect(c.imap.messages('INBOX')!.map((m) => m.uid)).toEqual([1, 2, 3, 4, 5]);

    for (const field of ['replyToId', 'forwardId'] as const) {
      for (const tool of ['mail_draft', 'mail_send'] as const) {
        const args = { account: 'icloud', to: [FRIEND], subject: 'About it', body: 'Hello.' };
        const caught = shape(await seen(tool, { ...args, [field]: M.bank }));
        expect(caught, `${tool} ${field}`).toEqual(shape(await seen(tool, { ...args, [field]: M.absent })));
        expect(caught).toMatchObject({ code: 'not_found', field });
      }
    }
    expect(c.imap.messages('Drafts')).toEqual([]);
    // A draft that names no stored message still works.
    expect(enveloped(await seen('mail_draft', { account: 'icloud', to: [FRIEND], subject: 'Plan', body: 'Draft body.' })).result).toMatchObject({ account: 'icloud' });
    expect(c.imap.messages('Drafts')).toHaveLength(1);

    expectNothingHidden(results);
    expect(plainResult(await call(c, 'account_info')).accounts.find((a: { account: string }) => a.account === 'icloud').mailFilter).toBe(true);
    // The model read the two messages the rules and categories did not decide, plus nothing of the caught ones.
    expect(c.ai.calls.every((x) => !/teller|bank\.example|Enclosed papers/i.test(JSON.stringify(x.input.state)))).toBe(true);
  });

  it('allow-only: once the mode and one folder rule are set, only that folder exists', async () => {
    const c = await setup();
    // Block to allow hides everything (narrow); the allow rule then shows something again (the passkey).
    await change(c, '*', { edit: 'mf-mode', account: '*', mode: 'allow' }, 'narrow');
    expect(fanout(await call(c, 'mail_list_folders')).items).toEqual([]);
    await addRule(c, '*', { kind: 'folder', value: 'Projects', effect: 'allow' }, 'widen');

    expect(fanout(await call(c, 'mail_list_folders')).items.map((f: { name: string }) => f.name)).toEqual(['Projects']);
    expect(subjects(await call(c, 'mail_search', { folder: 'Projects' }))).toEqual(['Roof drawing']);
    expect(shape(await call(c, 'mail_search', { folder: 'inbox' }))).toMatchObject({ code: 'unsupported', reason: 'folder_role_missing' });
    expect(shape(await call(c, 'mail_get', { id: M.lunch }))).toEqual(shape(await call(c, 'mail_get', { id: M.absent })));
    expect(c.ai.calls).toEqual([]);
  });
});

describe('when the filter cannot decide, mail is hidden and the agent is told that something could not be checked', () => {
  it('the model failing: the search is partial, a by-id read of an undecided message says unavailable, and it recovers', async () => {
    const c = await setup();
    await fullFilter(c);
    c.ai.failAlways('unknown');
    const found = fanout(await call(c, 'mail_search', { folder: 'inbox' }));
    expect(found.items).toEqual([]);
    expect(found.partial).toBe(true);
    expect(found.sources[0]).toMatchObject({ account: 'icloud', status: 'truncated', code: 'upstream_unavailable', reason: 'mail_filter_unavailable', more: true });
    expect(shape(await call(c, 'mail_get', { id: M.lunch }))).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable' });
    // While the model is known to be down, a message that does not exist is not told apart.
    expect(shape(await call(c, 'mail_get', { id: M.absent }))).toEqual(shape(await call(c, 'mail_get', { id: M.lunch })));

    c.ai.failAlways(null);
    __closeCircuitForTest();
    expect(subjects(await call(c, 'mail_search', { folder: 'inbox' }))).toEqual(['Lunch on Friday?', 'Picnic list']);
  });

  it('a daily budget of 0: nothing the model would judge is shown, and the rules still answer', async () => {
    const c = await setup();
    await fullFilter(c);
    await change(c, '*', { edit: 'mf-global', model: 'clef-flash', dailyCalls: '0', threshold: '0.40' }, 'narrow');
    const found = fanout(await call(c, 'mail_search', { folder: 'inbox' }));
    expect(found.items).toEqual([]);
    expect(found.partial).toBe(true);
    expect(found.sources[0]).toMatchObject({ reason: 'mail_filter_unavailable' });
    expect(shape(await call(c, 'mail_get', { id: M.lunch }))).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable' });
    expect(shape(await call(c, 'mail_get', { id: M.absent }))).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable' });
    // The marks and the end of a search do not tell how many unchecked messages hold its words: none, one, several.
    const marks = async (text: string): Promise<unknown> => {
      const f = fanout(await call(c, 'mail_search', { folder: 'inbox', text, limit: 1 }));
      return { items: f.items, partial: f.partial, nextCursor: f.nextCursor, sources: f.sources };
    };
    const none = await marks('nosuchwordhere');
    expect(none).toMatchObject({ items: [], partial: true, nextCursor: null });
    for (const text of ['Zebra', 'See you there']) expect(await marks(text), text).toEqual(none);
    expect(c.ai.calls).toEqual([]);
  });

  it('a stored section this code cannot read: every mail read is refused; a draft that names no message is still saved', async () => {
    const c = await setup();
    await addRule(c, '*', { kind: 'domain', value: 'bank.example', effect: 'block' });
    const head = await c.w.state().settingsGet(-1) as { rev: number; doc: string };
    const doc = JSON.parse(head.doc) as { sections: Record<string, unknown> };
    doc.sections.mailFilter = { minReader: 2, items: {} };
    await c.w.state().settingsApply(head.rev, JSON.stringify(doc), 'Test: a newer section', null);

    for (const [name, args] of [
      ['mail_list_folders', {}], ['mail_search', { folder: 'inbox' }], ['mail_get', { id: M.lunch }], ['mail_get_attachment', { id: M.picnic, index: 0 }],
      ['mail_update', { account: 'icloud', ids: [M.lunch], markRead: true }], ['mail_draft', { account: 'icloud', to: [FRIEND], subject: 'x', body: 'y', replyToId: M.lunch }],
    ] as const) {
      expect(shape(await call(c, name, { ...args })), name).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable' });
    }
    expect((await call(c, 'mail_draft', { account: 'icloud', to: [FRIEND], subject: 'Plan', body: 'Draft body.' })).isError).not.toBe(true);
    expect(await pageText(c.owner, '/owner/mail-filter')).toContain('cannot be read by this version of Pyramid');
  });

  it('PANEL_SETTINGS=off keeps the filter: what it hides stays hidden, from a search and by id', async () => {
    const c = await setup();
    await fullFilter(c);
    expect(subjects(await call(c, 'mail_search', { folder: 'inbox' }))).toEqual(['Lunch on Friday?', 'Picnic list']);
    const off = { env: { PANEL_SETTINGS: 'off' } } as const;
    const found = await call(c, 'mail_search', { folder: 'inbox' }, off);
    expect(subjects(found)).toEqual(['Lunch on Friday?', 'Picnic list']);
    const absent = await call(c, 'mail_get', { id: M.absent }, off);
    expect(absent.isError).toBe(true);
    for (const id of [M.bank, M.zebra, M.papers]) expect(shape(await call(c, 'mail_get', { id }, off)), id).toEqual(shape(absent));
    expect((await call(c, 'mail_get', { id: M.lunch }, off)).isError).not.toBe(true);
    // Back on: the stored filter applies again.
    expect(shape(await call(c, 'mail_get', { id: M.bank }))).toEqual(shape(await call(c, 'mail_get', { id: M.absent })));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Microsoft and Google

async function linkedAccount(c: Ctx, providers: ProviderWorld, who: 'msWork' | 'gWork'): Promise<string> {
  const identity = IDENTITIES[who];
  const app = await enterApp(c.owner, identity.provider === 'microsoft'
    ? { provider: 'microsoft', label: 'Microsoft', clientId: MS_APP_CLIENT, secret: MS_APP_SECRET }
    : { provider: 'google', label: 'Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET });
  const account = await addPanelAccount(c.owner, { label: identity.displayName, app });
  const r = await signInAccount(c.w, c.owner, providers, account, { identity: identity.key }, 'full');
  expect(r.finish?.status).toBe(303);
  return account;
}

const remote = (to: string, i: number, from: string, subject: string): string => mimeMessage({
  from, to: [to], subject, date: `Mon, 0${i} Nov 2026 09:00:00 +0000`, messageId: `<l${i}@client.example>`, body: 'See you there.',
});

describe('a caught message does not exist on Microsoft and Google accounts either', () => {
  it('search across the accounts, open, move to Trash, reply and forward', async () => {
    const c = await setup();
    const providers = new ProviderWorld();
    c.w.linked = providers;
    const ms = await linkedAccount(c, providers, 'msWork');
    const g = await linkedAccount(c, providers, 'gWork');
    const msBox = providers.graph.mailbox(IDENTITIES.msWork.key);
    const gBox = providers.gmail.mailbox(IDENTITIES.gWork.key);
    const clean = 'Carla Client <carla@client.example>';
    const bank = 'Teller <teller@bank.example>';
    const msClean = msBox.add({ raw: remote(msBox.identity.address, 1, clean, 'Site visit'), received: '2026-11-01T09:00:00Z' });
    msBox.add({ raw: remote(msBox.identity.address, 2, bank, 'Your quarterly letter'), received: '2026-11-02T09:00:00Z' });
    const gClean = gBox.add({ raw: remote(gBox.identity.address, 1, clean, 'Menu draft'), labels: ['INBOX'], internalDate: Date.parse('2026-11-01T09:00:00Z') });
    const gBank = gBox.add({ raw: remote(gBox.identity.address, 2, bank, 'Your quarterly letter'), labels: ['INBOX'], internalDate: Date.parse('2026-11-02T09:00:00Z') });

    type Item = { id: string; account: string; subject: { text: string } };
    const open = fanout(await call(c, 'mail_search', { accounts: [ms, g], folder: 'inbox' })).items as Item[];
    expect(open).toHaveLength(4);
    const idOf = (account: string, subject: string): string => open.find((m) => m.account === account && m.subject.text === subject)!.id;
    const msHidden = idOf(ms, 'Your quarterly letter');
    const gHidden = idOf(g, 'Your quarterly letter');

    await addRule(c, '*', { kind: 'domain', value: 'bank.example', effect: 'block' });
    const results: ToolResult[] = [];
    const seen = async (name: string, args: Record<string, unknown> = {}): Promise<ToolResult> => {
      const r = await call(c, name, args);
      results.push(r);
      return r;
    };
    expect(subjects(await seen('mail_search', { folder: 'inbox' }))).toEqual(['Lunch on Friday?', 'Menu draft', 'Picnic list', 'Site visit', 'Zebra crossing photos']);

    for (const [account, visible, hidden, providerId, box] of [
      [ms, idOf(ms, 'Site visit'), msHidden, msClean, msBox], [g, idOf(g, 'Menu draft'), gHidden, gClean, gBox],
    ] as const) {
      expect((await seen('mail_get', { id: visible })).isError, account).not.toBe(true);
      const caught = shape(await seen('mail_get', { id: hidden }));
      expect(caught, account).toMatchObject({ code: 'not_found' });
      const moved = enveloped(await seen('mail_update', { account, ids: [hidden], trash: true })).result;
      expect(moved.results, account).toMatchObject([{ ok: false, error: 'not_found' }]);
      for (const field of ['replyToId', 'forwardId'] as const) {
        const refused = shape(await seen('mail_send', { account, to: [FRIEND], subject: 'About it', body: 'Hi.', [field]: hidden }));
        expect(refused, `${account} ${field}`).toMatchObject({ code: 'not_found', field });
      }
      expect(box.sent, account).toHaveLength(0);
      expect(box.message(providerId), account).not.toBeNull();
    }
    expect(gBox.message(gBank)!.labels.has('TRASH')).toBe(false);
    // Nothing of the bank's messages, on any account. (The model is off here, so the message only it would catch is visible.)
    const answers = results.map((r) => JSON.stringify(r)).join('\n').toLowerCase();
    for (const word of ['bank.example', 'teller', 'quarterly letter', 'enclosed papers', 'papers.txt']) expect(answers.includes(word), word).toBe(false);
    expect(c.ai.calls).toEqual([]);
    providers.assertClean();
  });
});
