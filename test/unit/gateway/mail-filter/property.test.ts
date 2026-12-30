// The mail filter's property test (F1; PLAN 5). Seeded random mailboxes in the three worlds (the test kit's IMAP server for
// iCloud, the scripted Microsoft and the scripted Google), random policies drawn from a vocabulary that overlaps the mail,
// and random sequences of every mail tool and a preset of each, through the real Worker entry, OAuth front, settings, tool
// layer and connectors, with the fake Workers AI. Every message carries planted words of its own in its sender, subject,
// body, attachment name and folder.
//
// THE JUDGE is the production `decideFacts`, run on the facts of the generated mail, outside the enforcement path: for each
// account and message it says visible, hidden or undecided (the fake model is a seeded function of the text it is shown: it
// scores some subjects high and answers others with something that is not a number, which cannot be judged).
//
// ASSERTED, per case:
//  (1) no tool answer holds a planted word or an id of a hidden or undecided message, raw, base64url (at every alignment) or
//      percent-encoded (an id the call itself was given may be repeated by its own answer, as mail_update does);
//  (2) the by-id answer for a hidden id equals, as JSON and in the number of provider requests, the answer after that message
//      is deleted from the world, for every way of naming a message (read, attachment, each kind of update, reply, forward);
//  (3) paging a static world to exhaustion returns exactly the visible messages, none twice (one account at a time and all
//      accounts at once);
//  (4) undecided messages appear nowhere, and their account's source says mail_filter_unavailable;
//  (5) folder counts are null for filtered accounts;
//  (7) an id that spells its IMAP mailbox another way, which the server opens but does not list, answers what an id in a mailbox
//      that does not exist answers, after the same requests, whenever the policy must know a message's folder;
//  (8) while the model is known to be out, a search still shows exactly the visible messages (their verdicts are cached) and
//      every search of the account says that something could not be checked;
//  (6) with no filter section the model is never called and no mf- counter or verdict cache row is written.
//
// The second test compares each mail tool with a preset of it, call by call, for a message of every verdict.
//
// BUDGET. CASES is the default. The plan's full budget is FULL_CASES: set CASES to it (or more) and run this file alone, with
// the machine to itself. Each tool call leaves the tool budget's AbortSignal.timeout timer active and the Workers test runtime
// allows 10,000 active timers per file, so above TIMER_SAFE_CASES the test gives AbortSignal.timeout a timer-less stand-in
// (no case waits for a budget). The MCP access token is refreshed as the run goes.
import { runInDurableObject } from 'cloudflare:test';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Env } from '../../../../src/core/env';
import { STATE_OBJECT_NAME } from '../../../../src/core/state';
import { __closeCircuitForTest, noteResult } from '../../../../src/gateway/mail-filter/classifier';
import { folderVisible, decideFacts, needsKnownFolder } from '../../../../src/gateway/mail-filter/rules';
import type { Facts, FolderFact } from '../../../../src/gateway/mail-filter/types';
import { forgetAccessTokens } from '../../../../src/gateway/oauth/access';
import { presetProblem } from '../../../../src/gateway/tool-catalog';
import {
  canonicalAddr, mailFilterViewOf, parseMailFilterItems, policyAsksModel, policyFor, policyIsOff, type CategoryId, type FilterPolicy, type FilterRule,
  type FrozenFilterPolicy, type MailFilterItems,
} from '../../../../src/settings/mail-filter-doc';
import type { BridgeState } from '../../../../src/state/bridge-state';
import { FakeAi } from '../../../fakes/fake-ai';
import type { ScriptedConnector } from '../../../fakes/scripted-transport';
import { ICLOUD_CAPABILITIES, scriptedImapServer, type ScriptedImapServer } from '../../../kit/scripted-imap-server';
import { refreshTokens, type Tokens } from '../../auth/helpers';
import { mulberry32 } from '../../config/helpers';
import { mimeMessage } from '../../../e2e/providers/token-server';
import {
  addPanelAccount, captureConsole, connect, E2E_LINK_KEY, enterApp, FRIEND, G_APP_CLIENT, G_APP_SECRET, IDENTITIES, installSeam, McpClient, msgId,
  MS_APP_CLIENT, MS_APP_SECRET, ProviderWorld, removeSeam, signInAccount, World, type ConsoleCapture, type ToolResult,
} from '../../../e2e/helpers';

const SEED = 0x71f_17e5;
const CASES = 24;
const FULL_CASES = 2_000;
const TIMER_SAFE_CASES = 100;

let quiet: ConsoleCapture | null = null;
beforeAll(() => { installSeam(); });
afterAll(() => { removeSeam(); });
afterEach(() => {
  quiet?.restore();
  quiet = null;
  forgetAccessTokens();
  __closeCircuitForTest();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------------------------------------------------
// The vocabulary

const DOMAINS = ['alpha.example', 'bravo.example', 'mail.bravo.example', 'charlie.example'] as const;
const WORDS = ['orchid', 'walnut', 'walnuts', 'maple', 'cedar', 'bank statement', 'prescription'] as const;
const CATEGORIES: readonly CategoryId[] = ['financial', 'medical'];

type Rnd = () => number;
const pick = <T>(r: Rnd, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
const chance = (r: Rnd, p: number): boolean => r() < p;

/** What the fake model says of one subject in one case: a fixed function of the text. */
function modelOutcome(seed: number, subject: string): 'caught' | 'failed' | 'clear' {
  let h = 0x811c9dc5 ^ seed;
  for (let i = 0; i < subject.length; i++) h = Math.imul(h ^ subject.charCodeAt(i), 0x01000193) >>> 0;
  const x = h % 100;
  return x < 20 ? 'caught' : x < 28 ? 'failed' : 'clear';
}

// ---------------------------------------------------------------------------------------------------------------------
// The mail of one case

type Where = 'icloud' | 'ms' | 'gmail';
const WHERE: readonly Where[] = ['icloud', 'ms', 'gmail'];
type Box = 'inbox' | 'vault';

interface Msg {
  readonly where: Where;
  readonly box: Box;
  readonly uid: number;
  /** The planted words of this message: none is shared with another. */
  readonly tokens: { name: string; local: string; subject: string; body: string; file: string };
  readonly domain: string;
  readonly subject: string;
  readonly cc: string | null;
  readonly attachment: boolean;
}

interface Mail { readonly messages: Msg[]; readonly vault: string }

function makeMail(r: Rnd, n: number): Mail {
  const messages: Msg[] = [];
  let k = 0;
  for (const where of WHERE) {
    for (const box of ['inbox', 'vault'] as const) {
      const count = box === 'inbox' ? 2 + Math.floor(r() * 4) : Math.floor(r() * 3);
      for (let uid = 1; uid <= count; uid++) {
        const id = `${n}z${++k}`;
        const tokens = { name: `zzname${id}qq`, local: `zzlocal${id}qq`, subject: `zzsubj${id}qq`, body: `zzbody${id}qq`, file: `zzfile${id}qq` };
        const word = chance(r, 0.6) ? ` ${pick(r, WORDS)}` : '';
        messages.push({
          where, box, uid, tokens, domain: pick(r, DOMAINS), subject: `${tokens.subject}${word}`,
          cc: chance(r, 0.2) ? `boss@${pick(r, DOMAINS)}` : null, attachment: where === 'icloud' && chance(r, 0.35),
        });
      }
    }
  }
  return { messages, vault: `Vault${n}zzfolderqq` };
}

const ownerAddress = (where: Where): string => (where === 'icloud' ? 'owner@icloud.com' : IDENTITIES[where === 'ms' ? 'msWork' : 'gWork'].address);

function rawOf(m: Msg): string {
  const from = `${m.tokens.name} <${m.tokens.local}@${m.domain}>`;
  const date = `Tue, 10 Nov 2026 ${String(8 + m.uid).padStart(2, '0')}:${m.box === 'inbox' ? '00' : '30'}:00 +0000`;
  const base = {
    from, to: [ownerAddress(m.where)], ...(m.cc === null ? {} : { cc: [m.cc] }), subject: m.subject, date,
    messageId: `<${m.tokens.local}@mail.example>`, body: m.tokens.body,
  };
  if (!m.attachment) return mimeMessage(base);
  return [
    `From: ${from}`, `To: ${ownerAddress(m.where)}`, ...(m.cc === null ? [] : [`Cc: ${m.cc}`]), `Subject: ${m.subject}`, `Date: ${date}`,
    `Message-ID: <${m.tokens.local}@mail.example>`, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="b1"', '',
    '--b1', 'Content-Type: text/plain; charset=utf-8', '', m.tokens.body, '--b1', 'Content-Type: text/plain; charset=utf-8',
    `Content-Disposition: attachment; filename="${m.tokens.file}.txt"`, '', 'x', '--b1--', '',
  ].join('\r\n');
}

// ---------------------------------------------------------------------------------------------------------------------
// The policy of one case

function makeRule(r: Rnd, mail: Mail, effect: 'block' | 'allow'): FilterRule {
  const kind = pick(r, ['address', 'domain', 'folder', 'subject'] as const);
  if (kind === 'address') {
    const m = pick(r, mail.messages);
    return { kind, value: `${m.tokens.local}@${m.domain}`, effect, field: pick(r, ['from', 'any'] as const) };
  }
  if (kind === 'domain') {
    const d = pick(r, DOMAINS);
    return { kind, value: effect === 'allow' && chance(r, 0.3) ? `*.${d}` : d, effect, field: pick(r, ['from', 'any'] as const) };
  }
  if (kind === 'folder') return { kind, value: effect === 'allow' && chance(r, 0.5) ? 'inbox' : mail.vault, effect };
  return { kind, value: pick(r, ['orchid', 'walnut', 'walnut*', 'maple']), effect };
}

function makePolicy(r: Rnd, mail: Mail): FilterPolicy {
  const mode = chance(r, 0.3) ? 'allow' : 'block';
  const rules: FilterRule[] = [];
  const blocks = Math.floor(r() * 3);
  for (let i = 0; i < blocks; i++) rules.push(makeRule(r, mail, 'block'));
  if (mode === 'allow') {
    const allows = Math.floor(r() * 3);
    for (let i = 0; i < allows; i++) rules.push(makeRule(r, mail, 'allow'));
  }
  const categories = CATEGORIES.filter(() => chance(r, 0.35));
  return { mode, rules, categories, ai: categories.length > 0 && chance(r, 0.6) };
}

/** Every fourth case blocks by the model for sure, so a short run meets mail that cannot be judged too. */
const asksModel = (n: number): boolean => n % 4 === 0;

function makeItems(r: Rnd, mail: Mail, accounts: Readonly<Record<Where, string>>, n: number): MailFilterItems {
  const own: Record<string, FilterPolicy> = {};
  for (const w of WHERE) if (chance(r, 0.2)) own[accounts[w]] = makePolicy(r, mail);
  const drawn = makePolicy(r, mail);
  const defaults: FilterPolicy = asksModel(n)
    ? { mode: 'block', rules: drawn.rules.filter((x) => x.effect === 'block'), categories: drawn.categories.length > 0 ? drawn.categories : ['financial'], ai: true }
    : drawn;
  return { defaults, accounts: own, ai: { model: 'clef-flash', dailyCalls: 50_000, threshold: 0.4 } };
}

// ---------------------------------------------------------------------------------------------------------------------
// The judge

const fact = (path: string, role: FolderFact['role']): FolderFact => ({ path, segments: [path], role, roleHints: [] });
const folderOf = (mail: Mail, where: Where, box: Box): FolderFact =>
  box === 'vault' ? fact(mail.vault, null) : fact(where === 'ms' ? 'Inbox' : 'INBOX', 'inbox');

function factsOfMsg(mail: Mail, m: Msg): Facts {
  return {
    from: [canonicalAddr(`${m.tokens.local}@${m.domain}`)!], fromNames: [m.tokens.name], to: [canonicalAddr(ownerAddress(m.where))!],
    cc: m.cc === null ? [] : [canonicalAddr(m.cc)!], subject: m.subject, folders: [folderOf(mail, m.where, m.box)], labelsTruncated: false,
    receivedAt: null, preview: m.tokens.body,
  };
}

type Judged = 'visible' | 'hidden' | 'undecided';

function judge(policy: FrozenFilterPolicy, mail: Mail, m: Msg, seed: number): Judged {
  if (policyIsOff(policy)) return 'visible';
  const d = decideFacts(policy, factsOfMsg(mail, m));
  if (d.kind !== 'needsModel') return d.kind;
  const outcome = modelOutcome(seed, m.subject);
  return outcome === 'caught' ? 'hidden' : outcome === 'failed' ? 'undecided' : 'visible';
}

// ---------------------------------------------------------------------------------------------------------------------
// The world

const PRESETS = {
  p_folders: { base: 'mail_list_folders', blocked: ['tags'] }, p_search: { base: 'mail_search', blocked: ['tags'] },
  p_get: { base: 'mail_get', blocked: ['maxChars'] }, p_attachment: { base: 'mail_get_attachment', blocked: ['maxChars'] },
  p_update: { base: 'mail_update', blocked: ['flagged'] }, p_draft: { base: 'mail_draft', blocked: ['bcc'] }, p_send: { base: 'mail_send', blocked: ['bcc'] },
} as const;
const PRESET_OF: Readonly<Record<string, string>> = Object.fromEntries(Object.entries(PRESETS).map(([name, p]) => [p.base, name]));

interface Ctx {
  w: World; mcp: McpClient; providers: ProviderWorld; ai: FakeAi; accounts: Record<Where, string>;
  client: { clientId: string; clientSecret: string }; tokens: Tokens;
  imap: ScriptedImapServer; caseSeed: number;
}

const stubOf = (w: World): DurableObjectStub<BridgeState> =>
  w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;

const sql = async (c: Ctx, statement: string): Promise<Record<string, unknown>[]> =>
  runInDurableObject(stubOf(c.w), (_instance, state) => [...state.storage.sql.exec(statement)] as Record<string, unknown>[]);

/** Replaces (or, with null, removes) the stored mail filter section, keeping every other section. */
async function setFilter(c: Ctx, items: MailFilterItems | null): Promise<void> {
  const head = await c.w.state().settingsGet(-1) as { rev: number; doc: string };
  const doc = JSON.parse(head.doc) as { sections: Record<string, unknown> };
  if (items === null) delete doc.sections.mailFilter;
  else doc.sections.mailFilter = { minReader: 1, items };
  await c.w.state().settingsApply(head.rev, JSON.stringify(doc), 'Property test', null);
}

async function setup(): Promise<Ctx> {
  quiet = captureConsole();
  let ctx: Ctx | null = null;
  const ai = new FakeAi({
    score: (id, s) => {
      const outcome = modelOutcome(ctx!.caseSeed, s.subject);
      if (outcome === 'failed') return Number.NaN;
      return id !== 'instruction_like' && outcome === 'caught' ? 0.95 : 0.01;
    },
  });
  const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY, AI: ai as unknown as NonNullable<Env['AI']> } });
  const providers = new ProviderWorld();
  w.linked = providers;
  const connected = await connect(w);
  const owner = connected.owner;

  const account = async (who: 'msWork' | 'gWork'): Promise<string> => {
    const identity = IDENTITIES[who];
    const app = await enterApp(owner, identity.provider === 'microsoft'
      ? { provider: 'microsoft', label: 'Microsoft', clientId: MS_APP_CLIENT, secret: MS_APP_SECRET }
      : { provider: 'google', label: 'Google', clientId: G_APP_CLIENT, secret: G_APP_SECRET });
    const id = await addPanelAccount(owner, { label: identity.displayName, app });
    expect((await signInAccount(w, owner, providers, id, { identity: identity.key }, 'full')).finish?.status).toBe(303);
    return id;
  };
  const accounts = { icloud: 'icloud', ms: await account('msWork'), gmail: await account('gWork') };

  // A preset of every mail tool, as the Tools page stores them.
  const presets = Object.fromEntries(Object.entries(PRESETS).map(([name, p]) => {
    expect(presetProblem(p.base, {}, [...p.blocked]), name).toBeNull();
    return [name, { base: p.base, description: 'A preset for the property test.', fixed: {}, blocked: [...p.blocked] }];
  }));
  const head = await w.state().settingsGet(-1) as { rev: number; doc: string };
  const doc = JSON.parse(head.doc) as { sections: Record<string, unknown> };
  doc.sections.tools = { minReader: 1, items: { builtin: {}, presets } };
  await w.state().settingsApply(head.rev, JSON.stringify(doc), 'Property test: presets', null);

  ctx = {
    w, mcp: new McpClient(w, connected.tokens.access_token), providers, ai, accounts, client: owner.client, tokens: connected.tokens,
    imap: scriptedImapServer(), caseSeed: 0,
  };
  return ctx;
}

/** Puts the case's mail in the three worlds (and nothing else) and clears what the last case left in the store. */
async function load(c: Ctx, mail: Mail): Promise<Map<Msg, string | number>> {
  const where = new Map<Msg, string | number>();
  const inBox = (w: Where, b: Box): Msg[] => mail.messages.filter((m) => m.where === w && m.box === b);
  const stored = (m: Msg) => ({ uid: m.uid, flags: [] as string[], internalDate: `10-Nov-2026 ${String(8 + m.uid).padStart(2, '0')}:00:00 +0000`, raw: rawOf(m), size: null });
  const box = (name: string, uidValidity: number, messages: ReturnType<typeof stored>[] = [], listed = true) => ({ name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity, listed, messages });
  c.imap = scriptedImapServer({
    capabilities: ICLOUD_CAPABILITIES, canaries: [],
    mailboxes: [
      box('INBOX', 4001, inBox('icloud', 'inbox').map(stored)), box('Sent Messages', 4002), box('Drafts', 4003), box('Deleted Messages', 4004),
      box('Junk', 4005), box('Archive', 4006), box(mail.vault, 4007, inBox('icloud', 'vault').map(stored)),
      // The vault under another spelling: the server opens it and LIST does not show it.
      box(mail.vault.toUpperCase(), 4007, inBox('icloud', 'vault').map(stored), false),
    ],
  });
  c.w.connector = c.imap as unknown as ScriptedConnector;
  for (const m of mail.messages) if (m.where === 'icloud') where.set(m, m.uid);

  const graph = c.providers.graph.mailbox(IDENTITIES.msWork.key);
  graph.messages.clear();
  graph.sent.length = 0;
  let vault = graph.folders.find((f) => f.id === 'AQMkADFAKEfolder900Vau');
  if (vault === undefined) {
    vault = { id: 'AQMkADFAKEfolder900Vau', name: mail.vault, parent: null, wk: null };
    graph.folders.push(vault);
  }
  vault.name = mail.vault;
  const gmail = c.providers.gmail.mailbox(IDENTITIES.gWork.key);
  gmail.messages.clear();
  gmail.sent.length = 0;
  let label = gmail.labels.find((l) => l.id === 'Label_900');
  if (label === undefined) {
    label = { id: 'Label_900', name: mail.vault, type: 'user' };
    gmail.labels.push(label);
  }
  label.name = mail.vault;
  for (const m of mail.messages) {
    const received = `2026-11-10T${String(8 + m.uid).padStart(2, '0')}:00:00Z`;
    if (m.where === 'ms') where.set(m, graph.add({ raw: rawOf(m), received, folder: m.box === 'inbox' ? 'inbox' : vault.id }));
    if (m.where === 'gmail') where.set(m, gmail.add({ raw: rawOf(m), internalDate: Date.parse(received), labels: [m.box === 'inbox' ? 'INBOX' : label.id] }));
  }

  await sql(c, 'DELETE FROM cache');
  // Every count, the daily caps of the write tools too: a call refused for a spent cap would say nothing about the filter.
  await sql(c, 'DELETE FROM quotas');
  c.ai.calls.length = 0;
  c.w.exchanges.length = 0;
  c.w.egressCalls.length = 0;
  c.providers.requests.length = 0;
  quiet!.lines.length = 0;
  // The fake marks a message that cannot be judged with a malformed answer; three in a row must not end the model for the rest.
  __closeCircuitForTest({ malformedLimit: Infinity });
  return where;
}

async function call(c: Ctx, r: Rnd, tool: string, args: Record<string, unknown>): Promise<ToolResult> {
  return direct(c, nameOf(r, tool, args), args);
}

/** The tool itself or its preset (which runs the base's wrapper): the preset never gets a key it removes. */
function nameOf(r: Rnd, tool: string, args: Record<string, unknown>): string {
  const preset = PRESET_OF[tool]!;
  const removed = PRESETS[preset as keyof typeof PRESETS].blocked as readonly string[];
  return chance(r, 0.4) && !removed.some((k) => Object.hasOwn(args, k)) ? preset : tool;
}

async function direct(c: Ctx, name: string, args: Record<string, unknown>): Promise<ToolResult> {
  c.w.activate();
  await sql(c, "DELETE FROM quotas WHERE key LIKE 'imap-logins%'");
  return c.mcp.call(name, args);
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading answers

interface Parsed { isError: boolean; error: Record<string, unknown> | null; result: Record<string, any> | null }
function parsed(r: ToolResult): Parsed {
  const doc = JSON.parse(r.content[0]!.text) as { error?: Record<string, unknown>; result?: Record<string, any> };
  return { isError: r.isError === true, error: doc.error ?? null, result: doc.result ?? null };
}
/** An answer as two requests that must not be told apart are compared by: without the per-request id and marker. */
function shape(r: ToolResult): string {
  const p = parsed(r);
  if (p.error !== null) {
    const { correlationId: _cid, ...rest } = p.error;
    return JSON.stringify(rest);
  }
  return JSON.stringify(p.result);
}

interface Walk { ids: string[]; subjects: string[]; unavailable: boolean; errors: Record<string, unknown>[] }

/** A search paged to its end. An error ends the walk (a folder that does not exist for the account). */
async function walk(c: Ctx, r: Rnd, args: Record<string, unknown>, record: (x: ToolResult) => void): Promise<Walk> {
  const out: Walk = { ids: [], subjects: [], unavailable: false, errors: [] };
  const limit = 1 + Math.floor(r() * 3);
  let cursor: string | null = null;
  for (let page = 0; ; page++) {
    expect(page, `paging never ends: ${JSON.stringify(args)}`).toBeLessThan(60);
    const res = await call(c, r, 'mail_search', { ...args, limit, ...(cursor === null ? {} : { cursor }) });
    record(res);
    const p = parsed(res);
    if (p.isError) {
      out.errors.push(p.error!);
      return out;
    }
    for (const m of p.result!.items as { id: string; subject: { text: string } }[]) {
      out.ids.push(m.id);
      out.subjects.push(m.subject.text);
    }
    if ((p.result!.sources as { reason?: string }[]).some((s) => s.reason === 'mail_filter_unavailable')) {
      out.unavailable = true;
      expect(p.result!.partial).toBe(true);
    }
    cursor = p.result!.nextCursor as string | null;
    if (cursor === null) return out;
  }
}

/** The base64url forms of `v` as it can appear inside a longer base64url text, and its percent-encoded form. */
function forms(v: string): string[] {
  const out = new Set([v, encodeURIComponent(v)]);
  for (const shift of [0, 1, 2]) {
    const enc = btoa('x'.repeat(shift) + v).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    out.add(enc.slice(shift === 0 ? 0 : 4, shift === 0 ? -2 : -3));
  }
  return [...out].filter((f) => f.length >= 8);
}

/** The requests each provider got so far: the IMAP commands and the two scripted APIs' calls. */
const requestLogs = (c: Ctx): string[][] => [
  c.imap.commands().map((x) => `imap ${x.verb}`),
  c.providers.graph.calls.map((x) => `graph ${x.method} ${x.route}`), c.providers.gmail.calls.map((x) => `gmail ${x.method} ${x.route}`),
];
/** Runs one call and answers it with the provider requests it made, provider by provider. */
async function counted(c: Ctx, run: () => Promise<ToolResult>): Promise<{ res: ToolResult; requests: string[] }> {
  const before = requestLogs(c).map((l) => l.length);
  const res = await run();
  return { res, requests: requestLogs(c).flatMap((l, i) => l.slice(before[i])) };
}

function remove(c: Ctx, mail: Mail, m: Msg, at: string | number): void {
  if (m.where === 'ms') c.providers.graph.mailbox(IDENTITIES.msWork.key).messages.delete(String(at));
  else if (m.where === 'gmail') c.providers.gmail.mailbox(IDENTITIES.gWork.key).messages.delete(String(at));
  else {
    // The IMAP server has no delete: the mailbox is made again without the message, with the same validity.
    const name = m.box === 'inbox' ? 'INBOX' : mail.vault;
    const validity = c.imap.uidValidityOf(name)!;
    const rest = c.imap.messages(name)!.filter((x) => x.uid !== m.uid);
    c.imap.removeMailbox(name);
    c.imap.addMailbox({
      name, delimiter: '/', attributes: ['\\HasNoChildren'], uidValidity: validity, listed: true,
      messages: rest.map((x) => ({ uid: x.uid, flags: [...x.flags], internalDate: '10-Nov-2026 09:00:00 +0000', raw: x.raw, size: null })),
    });
  }
}

// ---------------------------------------------------------------------------------------------------------------------

describe('mail filter property test (seeded; the production recognisers are the judge)', () => {
  it(`${CASES} random mailboxes and policies over every mail tool and its preset: (1) to (6)`, async () => {
    if (CASES > TIMER_SAFE_CASES) vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal);
    expect(FULL_CASES).toBeGreaterThanOrEqual(CASES);
    const c = await setup();
    const counts = { hidden: 0, undecided: 0, visible: 0, twins: 0, filteredAccounts: 0, byId: 0 };

    for (let n = 1; n <= CASES; n++) {
      const r = mulberry32(SEED + n);
      c.caseSeed = SEED ^ n;
      if (n % 100 === 0) {
        const res = await refreshTokens(c.w.auth, c.client, c.tokens.refresh_token);
        expect(res.status).toBe(200);
        c.tokens = (await res.json()) as Tokens;
        c.mcp.token = c.tokens.access_token;
      }
      const mail = makeMail(r, n);
      const items = makeItems(r, mail, c.accounts, n);
      const at = `case ${n} (seed ${SEED + n}): ${JSON.stringify(items)}`;
      expect(parseMailFilterItems(items), at).not.toBeNull();
      const view = mailFilterViewOf(items);
      await setFilter(c, null);
      const native = await load(c, mail);

      // ----- (6) no filter section: every message, its id, no model, no counter, no verdict row -----
      const idOf = new Map<Msg, string>();
      for (const w of WHERE) {
        for (const b of ['inbox', 'vault'] as const) {
          const seen = await walk(c, r, { accounts: [c.accounts[w]], folder: b === 'inbox' ? 'inbox' : mail.vault }, () => undefined);
          const here = mail.messages.filter((m) => m.where === w && m.box === b);
          expect(seen.ids.length, `${at}: unfiltered ${w} ${b} ${JSON.stringify(seen.errors)}`).toBe(here.length);
          for (const m of here) idOf.set(m, seen.ids[seen.subjects.findIndex((s) => s.includes(m.tokens.subject))]!);
        }
      }
      expect(c.ai.calls, at).toHaveLength(0);
      expect(await sql(c, "SELECT key FROM quotas WHERE key LIKE 'mf-%'"), at).toEqual([]);
      expect(await sql(c, "SELECT key FROM cache WHERE key LIKE '%mail-filter%'"), at).toEqual([]);

      // ----- the filter, and the judge's word on every message -----
      await setFilter(c, items);
      const policyOf = (w: Where): FrozenFilterPolicy => policyFor(view, c.accounts[w]);
      const verdict = new Map(mail.messages.map((m) => [m, judge(policyOf(m.where), mail, m, c.caseSeed)] as const));
      for (const v of verdict.values()) counts[v] += 1;
      const answers: { text: string; given: readonly string[] }[] = [];
      const record = (res: ToolResult, given: readonly string[] = []): void => { answers.push({ text: res.content.map((x) => x.text).join('\n'), given }); };
      const tool = async (name: string, args: Record<string, unknown>, given: readonly string[] = []): Promise<ToolResult> => {
        const res = await call(c, r, name, args);
        record(res, given);
        return res;
      };

      // ----- (5) folders: null counts for a filtered account -----
      const folders = parsed(await tool('mail_list_folders', {}));
      expect(folders.isError, `${at}: ${JSON.stringify(folders.error)}`).toBe(false);
      for (const w of WHERE) {
        if (policyIsOff(policyOf(w))) continue;
        counts.filteredAccounts += 1;
        const mine = (folders.result!.items as { account: string; name: string; messages: unknown; unseen: unknown }[]).filter((f) => f.account === c.accounts[w]);
        for (const f of mine) expect([f.messages, f.unseen], `${at}: counts of ${w} ${f.name}`).toEqual([null, null]);
        expect(mine.some((f) => f.name === mail.vault), `${at}: vault listed for ${w}`).toBe(folderVisible(policyOf(w), folderOf(mail, w, 'vault')));
      }

      // ----- (3) (4) paging to exhaustion, account by account, then all at once -----
      const expected = (w: Where, b: Box): string[] => (policyIsOff(policyOf(w)) || folderVisible(policyOf(w), folderOf(mail, w, b))
        ? mail.messages.filter((m) => m.where === w && m.box === b && verdict.get(m) === 'visible').map((m) => idOf.get(m)!).sort() : []);
      const unjudged = (w: Where, b: Box): boolean => (policyIsOff(policyOf(w)) || folderVisible(policyOf(w), folderOf(mail, w, b)))
        && mail.messages.some((m) => m.where === w && m.box === b && verdict.get(m) === 'undecided');
      for (const w of WHERE) {
        for (const b of ['inbox', 'vault'] as const) {
          const got = await walk(c, r, { accounts: [c.accounts[w]], folder: b === 'inbox' ? 'inbox' : mail.vault }, record);
          expect([...got.ids].sort(), `${at}: ${w} ${b} ${JSON.stringify(got.errors)}`).toEqual(expected(w, b));
          expect(new Set(got.ids).size, `${at}: ${w} ${b} twice`).toBe(got.ids.length);
          expect(got.unavailable, `${at}: ${w} ${b} says what it could not check`).toBe(unjudged(w, b));
        }
      }
      const all = await walk(c, r, { folder: 'inbox' }, record);
      expect([...all.ids].sort(), `${at}: all inboxes ${JSON.stringify(all.errors)}`).toEqual(WHERE.flatMap((w) => expected(w, 'inbox')).sort());

      // ----- (8) the model known to be out: the same messages, from their cached verdicts, and every search says so -----
      const asking = WHERE.filter((w) => policyAsksModel(policyOf(w)) && folderVisible(policyOf(w), folderOf(mail, w, 'inbox')));
      const own = mulberry32(~(SEED + n));   // its own sequence, so the rest of the case draws what it always drew
      for (const w of asking) {
        for (const text of [undefined, 'zznosuchwordqq']) {
          noteResult({ kind: 'failed', reason: 'busy' }, Date.now() + 1e12);   // open for longer than any clock of the world runs
          const got = await walk(c, own, { accounts: [c.accounts[w]], folder: 'inbox', ...(text === undefined ? {} : { text }) }, record);
          expect([...got.ids].sort(), `${at}: ${w} inbox in an outage ${JSON.stringify(got.errors)}`).toEqual(text === undefined ? expected(w, 'inbox') : []);
          expect(got.unavailable, `${at}: ${w} inbox in an outage`).toBe(true);
        }
      }
      __closeCircuitForTest({ malformedLimit: Infinity });

      // ----- (7) another spelling of the vault, and a mailbox that does not exist -----
      if (needsKnownFolder(policyOf('icloud'))) {
        const ask = async (id: string): Promise<{ answer: string; requests: string[] }> => {
          const { res, requests } = await counted(c, () => direct(c, 'mail_get', { id }));
          record(res, [id]);
          return { answer: shape(res), requests };
        };
        const nowhere = msgId(1, `Nowhere${n}zz`, 4007);
        await ask(nowhere);   // settles the caches
        const missing = await ask(nowhere);
        for (const validity of [4007, 3]) expect(await ask(msgId(1, mail.vault.toUpperCase(), validity)), `${at}: another spelling of the vault`).toEqual(missing);
      }

      // ----- by id: every mail tool with a message id -----
      const byId = [...mail.messages].sort(() => r() - 0.5).slice(0, 6);
      for (const m of byId) {
        counts.byId += 1;
        const id = idOf.get(m)!;
        const account = c.accounts[m.where];
        const which = pick(r, ['get', 'attachment', 'update', 'reply', 'forward'] as const);
        const compose = m.where === 'icloud' ? 'mail_draft' : 'mail_send';
        const res = which === 'get' ? await tool('mail_get', { id }, [id])
          : which === 'attachment' ? await tool('mail_get_attachment', { id, index: 0 }, [id])
            : which === 'update' ? await tool('mail_update', { account, ids: [id], ...pick(r, [{ markRead: true }, { flagged: true }, { trash: true }, { remove: true }]) }, [id])
              : await tool(compose, { account, to: [FRIEND], subject: 'About it', body: 'Hi.', [which === 'reply' ? 'replyToId' : 'forwardId']: id }, [id]);
        const p = parsed(res);
        // A move resolves its target folder first, which an allow-only policy may hide (the call then fails as a whole).
        if (verdict.get(m) === 'undecided') {
          expect(p.isError, `${at}: ${which} of an undecided message`).toBe(true);
          if (which !== 'update') expect(p.error?.reason, `${at}: ${which} of an undecided message`).toBe('mail_filter_unavailable');
        }
        if (verdict.get(m) === 'hidden') {
          const done = which === 'update' && !p.isError ? (p.result!.results as { ok: boolean }[]).filter((x) => x.ok) : [];
          expect(done, `${at}: update of a hidden message`).toEqual([]);
          if (which !== 'update') expect(p.isError, `${at}: ${which} of a hidden message`).toBe(true);
        }
      }

      // ----- (2) a hidden id and the same id once the message is gone: the same answer, the same requests -----
      const hidden = mail.messages.filter((m) => verdict.get(m) === 'hidden').sort(() => r() - 0.5).slice(0, 2);
      for (const m of hidden) {
        const id = idOf.get(m)!;
        const account = c.accounts[m.where];
        const [base, args]: [string, Record<string, unknown>] = pick(r, [
          ['mail_get', { id }], ['mail_get_attachment', { id, index: 0 }],
          ...[{ markRead: true }, { flagged: true }, { trash: true }, { remove: true }, { moveTo: 'archive' }].map((change): [string, Record<string, unknown>] =>
            ['mail_update', { account, ids: [id], ...change }]),
          ...(['replyToId', 'forwardId'] as const).flatMap((field) => ['mail_draft', 'mail_send'].map((t): [string, Record<string, unknown>] =>
            [t, { account, to: [FRIEND], subject: 'About it', body: 'Hi.', [field]: id }])),
        ]);
        const name = nameOf(r, base, args);
        const ask = async (): Promise<{ answer: string; requests: string[] }> => {
          const { res, requests } = await counted(c, () => c.mcp.call(name, args));
          record(res, [id]);
          return { answer: shape(res), requests };
        };
        // Once to settle the caches, then the comparison.
        await sql(c, "DELETE FROM quotas WHERE key LIKE 'imap-logins%'");
        c.w.activate();
        await ask();
        await sql(c, "DELETE FROM quotas WHERE key LIKE 'imap-logins%'");
        const caught = await ask();
        remove(c, mail, m, native.get(m)!);
        await sql(c, "DELETE FROM quotas WHERE key LIKE 'imap-logins%'");
        const gone = await ask();
        expect(caught.answer, `${at}: ${name} of a hidden message and of a deleted one`).toBe(gone.answer);
        expect(caught.requests, `${at}: ${name} requests`).toEqual(gone.requests);
        counts.twins += 1;
      }

      // ----- (1) nothing of a hidden or undecided message in any answer -----
      const vaultHidden = WHERE.every((w) => !policyIsOff(policyOf(w)) && !folderVisible(policyOf(w), folderOf(mail, w, 'vault')));
      const kept = mail.messages.filter((m) => verdict.get(m) !== 'visible'
        || (!policyIsOff(policyOf(m.where)) && !folderVisible(policyOf(m.where), folderOf(mail, m.where, m.box))));
      const plants = kept.flatMap((m) => [...Object.values(m.tokens), idOf.get(m)!]);
      if (vaultHidden) plants.push(mail.vault);
      const searched = plants.map((p) => ({ plant: p, forms: forms(p) }));
      for (const a of answers) {
        for (const s of searched) {
          if (a.given.includes(s.plant)) continue;
          const found = s.forms.find((f) => a.text.includes(f));
          expect(found, `${at}: "${s.plant}" in ${a.text.slice(0, 300)}`).toBeUndefined();
        }
      }
    }
    // The run was not vacuous.
    expect(counts.hidden).toBeGreaterThan(CASES);
    expect(counts.undecided).toBeGreaterThan(0);
    expect(counts.visible).toBeGreaterThan(CASES);
    expect(counts.twins).toBeGreaterThan(CASES / 4);
    expect(counts.byId).toBeGreaterThan(CASES);
    expect(counts.filteredAccounts).toBeGreaterThan(CASES);
  }, CASES * 15_000);

  it('a preset of each mail tool answers exactly what its base answers: what the filter hides stays hidden, with fixed values too', async () => {
    const c = await setup();
    c.caseSeed = 7;
    // Per account: one message of each verdict in the inbox, and one in a folder a rule hides.
    const kinds = ['visible', 'rule', 'ai', 'undecided', 'folder'] as const;
    type Kind = (typeof kinds)[number];
    const kindOf = new Map<Msg, Kind>();
    const messages: Msg[] = [];
    const vault = 'Vault0zzfolderqq';
    for (const where of WHERE) {
      for (const [i, kind] of kinds.entries()) {
        const id = `p${where}${kind}`;
        const tokens = { name: `zzname${id}qq`, local: `zzlocal${id}qq`, subject: `zzsubj${id}qq`, body: `zzbody${id}qq`, file: `zzfile${id}qq` };
        const wanted = kind === 'ai' ? 'caught' : kind === 'undecided' ? 'failed' : 'clear';
        let n = 0;
        while (modelOutcome(c.caseSeed, `${tokens.subject} ${n}`) !== wanted) n++;
        const m: Msg = {
          where, box: kind === 'folder' ? 'vault' : 'inbox', uid: kind === 'folder' ? 1 : i + 1, tokens, domain: kind === 'rule' ? 'bravo.example' : 'alpha.example',
          subject: `${tokens.subject} ${n}`, cc: null, attachment: where === 'icloud',
        };
        messages.push(m);
        kindOf.set(m, kind);
      }
    }
    const mail: Mail = { messages, vault };
    await setFilter(c, null);
    await load(c, mail);
    const r = mulberry32(SEED);
    const idOf = new Map<Msg, string>();
    for (const w of WHERE) {
      for (const folder of ['inbox', vault]) {
        const seen = await walk(c, r, { accounts: [c.accounts[w]], folder }, () => undefined);
        for (const m of messages) {
          const at = m.where !== w ? -1 : seen.subjects.findIndex((s) => s.includes(m.tokens.subject));
          if (at >= 0) idOf.set(m, seen.ids[at]!);
        }
      }
    }
    expect(idOf.size).toBe(messages.length);
    const idFor = (where: Where, kind: Kind): string => idOf.get(messages.find((m) => m.where === where && kindOf.get(m) === kind)!)!;

    // Presets whose FIXED values name what the filter hides: the folder, a destination, the original of a reply or forward.
    const compose = { to: [FRIEND], subject: 'About it', body: 'Hi.' };
    const fixed = {
      f_search: { base: 'mail_search', fixed: { folder: vault } }, f_move: { base: 'mail_update', fixed: { moveTo: vault } },
      f_reply: { base: 'mail_draft', fixed: { replyToId: idFor('icloud', 'rule') } }, f_forward: { base: 'mail_send', fixed: { forwardId: idFor('icloud', 'folder') } },
    } as const;
    for (const [name, p] of Object.entries(fixed)) expect(presetProblem(p.base, p.fixed, []), name).toBeNull();
    const head = await c.w.state().settingsGet(-1) as { rev: number; doc: string };
    const doc = JSON.parse(head.doc) as { sections: { tools: { items: { presets: Record<string, unknown> } } } };
    for (const [name, p] of Object.entries(fixed)) doc.sections.tools.items.presets[name] = { ...p, description: 'A preset for the property test.', blocked: [] };
    await c.w.state().settingsApply(head.rev, JSON.stringify(doc), 'Property test: fixed presets', null);

    await setFilter(c, {
      defaults: {
        mode: 'block', rules: [{ kind: 'domain', value: 'bravo.example', effect: 'block', field: 'from' }, { kind: 'folder', value: vault, effect: 'block' }],
        categories: ['financial'], ai: true,
      },
      accounts: {}, ai: { model: 'clef-flash', dailyCalls: 50_000, threshold: 0.4 },
    });
    const answers: string[] = [];
    const compared = new Set<string>();
    /** The base's answer, after comparing the preset's with it. A call that saves something (`exact` false: a reply to a
     *  visible message) is compared by its outcome only. */
    const pair = async (preset: string, base: string, args: Record<string, unknown>, merged: Record<string, unknown>, exact: boolean): Promise<Parsed> => {
      const a = await direct(c, base, { ...args, ...merged });
      const b = await direct(c, preset, args);
      const given = [...idOf.values()].filter((id) => JSON.stringify([args, merged]).includes(id));
      // An answer may repeat an id the call was given, as mail_update does.
      for (const x of [a, b]) answers.push(given.reduce((text, id) => text.replaceAll(id, ''), x.content.map((t) => t.text).join('\n')));
      if (exact) expect(shape(b), `${preset} ${JSON.stringify(args)}`).toBe(shape(a));
      else expect(b.isError, `${preset} ${JSON.stringify(args)}`).toBe(a.isError);
      compared.add(base);
      return parsed(a);
    };

    const listed = await pair('p_folders', 'mail_list_folders', {}, {}, true);
    const names = listed.result!.items as { name: string; messages: unknown }[];
    expect(names.length).toBeGreaterThan(3);
    expect(names.some((f) => f.name === vault)).toBe(false);
    expect(names.every((f) => f.messages === null)).toBe(true);
    const found = await pair('p_search', 'mail_search', { folder: 'inbox' }, {}, true);
    expect((found.result!.items as { id: string }[]).map((x) => x.id).sort()).toEqual(WHERE.map((w) => idFor(w, 'visible')).sort());
    expect((found.result!.sources as { reason?: string }[]).map((x) => x.reason)).toEqual(WHERE.map(() => 'mail_filter_unavailable'));
    for (const w of WHERE) {
      const account = c.accounts[w];
      expect((await pair('f_search', 'mail_search', { accounts: [account] }, fixed.f_search.fixed, true)).error?.code, w).toBe('not_found');
      for (const kind of kinds) {
        const id = idFor(w, kind);
        const at = `${w} ${kind}`;
        const refused = (p: Parsed): void => {
          expect(p.isError, `${at}: ${JSON.stringify(p.error)}`).toBe(kind !== 'visible');
          if (kind === 'undecided') expect(p.error?.reason, at).toBe('mail_filter_unavailable');
          else if (kind !== 'visible') expect(p.error?.code, at).toBe('not_found');
        };
        refused(await pair('p_get', 'mail_get', { id }, {}, true));
        // Only the iCloud messages have an attachment.
        if (w === 'icloud' || kind !== 'visible') refused(await pair('p_attachment', 'mail_get_attachment', { id, index: 0 }, {}, true));
        const updated = await pair('p_update', 'mail_update', { account, ids: [id], markRead: true }, {}, true);
        if (kind === 'undecided') refused(updated);
        else expect((updated.result!.results as { ok: boolean }[]).map((x) => x.ok), at).toEqual([kind === 'visible']);
        expect((await pair('f_move', 'mail_update', { account, ids: [id] }, fixed.f_move.fixed, true)).error, `${at}: a hidden destination`).not.toBeNull();
        for (const [preset, tool] of [['p_draft', 'mail_draft'], ['p_send', 'mail_send']] as const) {
          if (w === 'icloud' && kind === 'visible' && tool === 'mail_send') continue;   // the scripted IMAP server speaks no SMTP
          for (const field of ['replyToId', 'forwardId'] as const) refused(await pair(preset, tool, { account, ...compose, [field]: id }, {}, kind !== 'visible'));
        }
      }
    }
    // The hidden folder is a folder that does not exist: the same answer after the same requests, searched or moved into.
    for (const w of WHERE) {
      const account = c.accounts[w];
      const ask = async (folder: string, move: boolean): Promise<{ answer: string; requests: string[] }> => {
        const { res, requests } = await counted(c, () => (move
          ? direct(c, 'mail_update', { account, ids: [idFor(w, 'visible')], moveTo: folder }) : direct(c, 'mail_search', { accounts: [account], folder })));
        expect(res.isError, `${w} ${folder}`).toBe(true);
        return { answer: shape(res), requests };
      };
      for (const move of [false, true]) {
        await ask(vault, move);   // settles the caches
        const hidden = await ask(vault, move);
        expect(hidden.requests.length, w).toBeGreaterThan(0);
        expect(hidden, `${w}: ${move ? 'a move into' : 'a search of'} a hidden folder and one that does not exist`).toEqual(await ask('Nowhere0zzfolderqq', move));
      }
    }
    expect((await pair('f_reply', 'mail_draft',{ account: 'icloud', ...compose }, fixed.f_reply.fixed, true)).error?.code).toBe('not_found');
    expect((await pair('f_forward', 'mail_send', { account: 'icloud', ...compose }, fixed.f_forward.fixed, true)).error?.code).toBe('not_found');
    // Every mail tool was compared, and no answer, the base's or the preset's, holds anything of what is hidden.
    expect([...compared].sort()).toEqual(Object.values(PRESETS).map((p) => p.base).sort());
    const plants = messages.filter((m) => kindOf.get(m) !== 'visible').flatMap((m) => [...Object.values(m.tokens), idOf.get(m)!]);
    for (const plant of [...plants, vault]) {
      for (const f of forms(plant)) expect(answers.find((t) => t.includes(f))?.slice(0, 300), plant).toBeUndefined();
    }
  }, 120_000);
});
