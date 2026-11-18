// The Run 2 S2 scope matrix (plan 5.2): Google and Microsoft mail accounts declared through STORED SETTINGS, over
//   documents {empty; one account per provider; two per provider}
//   × switches {read, write, send} (all eight combinations) × readOnly × draftOnly
//   × granted scopes {read set, write set, write+send set, extras (more than the switches need)}
//   × the 7 mail tools.
// It asserts, each against an independent statement of the rule (never the product's own predicate):
//  - LISTING: a mail tool is listed iff some account the grant sees has its op: read = the read switch; write = the write
//    switch and not read-only; send = the send switch and not read-only (draft-only keeps send: the send becomes a draft).
//    iCloud's mail is switched off by the panel's iCloud section, so only the REST accounts decide;
//  - CALLABILITY: each tool, aimed at each account, reaches THAT account's entry exactly when its op is on, and is otherwise
//    refused with disabled{read_only} (a non-read op of a read-only account) or disabled{op_disabled}, reaching nothing;
//  - ABILITIES handed to the egress (plan 3.9, computed by the core from the call): a read tool {write:false, send:false};
//    mail_update and mail_draft {write: write ∧ ¬readOnly, send:false}; mail_send {write: send ∧ ¬readOnly,
//    send: send ∧ ¬readOnly ∧ ¬draftOnly}; then the vault drops `send` when the stored scopes cannot submit;
//  - STRUCTURAL draft-only at Microsoft (the sign-in requests no Mail.Send, so the token itself cannot send) and GATEWAY
//    draft-only at Google (gmail.modify can send; the abilities pin and the send path hold it);
//  - INSUFFICIENT_SCOPE: an enabled op the stored scopes do not allow is refused before any token or request, and reported
//    by the account's status; an over-scoped sign-in is allowed, reported, and held to the switches;
//  - a READ never reaches a write path: over a real vault and egress, every request of a read tool is a GET with no
//    abilities, whatever the switches and the token allow.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MAIL_TOOLS } from '../../../src/categories/mail/tools';
import { parseConfig, withSettings } from '../../../src/core/config';
import { b64urlEncode } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import type { LinkedHttpRequest } from '../../../src/core/egress';
import { bindingStatus, visibleBindings, type VisibleBinding } from '../../../src/gateway/accounts';
import { restCallAbilities, type RestMailTool } from '../../../src/gateway/call-context';
import { forgetAccessTokens, openRestVault, type VaultAbilities } from '../../../src/gateway/oauth/access';
import { requestedScopes, type OAuthApp } from '../../../src/gateway/oauth/providers';
import { runToolCore } from '../../../src/gateway/tools';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import type { AccountSwitches, PanelAccount, PanelDoc } from '../../../src/settings/doc';
import { fakeEnvelope } from '../../fakes/fake-entries';
import { FakeLinked, json } from '../../fakes/fake-linked';
import { FakeState } from '../../fakes/fake-state';
import { testEnv } from '../../fakes/test-deps';
import { linkRest, restAccount, restDeps, restEntry } from '../categories/mail/linked-fakes';
import { panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { harness, readRpc, resetSeam, type Harness } from '../mcp/helpers';
import { linkedDeps, seedAppSecret, seedLink } from './oauth/helpers';

afterEach(resetSeam);
beforeEach(() => forgetAccessTokens());

// ---------------------------------------------------------------------------------------------------------------------
// The dimensions

type Op = 'read' | 'write' | 'send';
interface Combo { readonly ops: Readonly<Record<Op, boolean>>; readonly readOnly: boolean; readonly draftOnly: boolean }

const OPS: readonly Op[] = ['read', 'write', 'send'];
const SWITCHES: readonly Readonly<Record<Op, boolean>>[] = [0, 1, 2, 3, 4, 5, 6, 7].map((n) => ({ read: (n & 1) !== 0, write: (n & 2) !== 0, send: (n & 4) !== 0 }));
const COMBOS: readonly Combo[] = SWITCHES.flatMap((ops) => [false, true].flatMap((readOnly) => [false, true].map((draftOnly) => ({ ops, readOnly, draftOnly }))));
const label = (c: Combo): string => `${OPS.filter((o) => c.ops[o]).join('+') || 'none'}${c.readOnly ? ' read-only' : ''}${c.draftOnly ? ' draft-only' : ''}`;

type Docs = 'empty' | 'one per provider' | 'two per provider';
const DOCS: readonly Docs[] = ['empty', 'one per provider', 'two per provider'];

/** The accounts under test of a document (the second account of each provider keeps fixed read-only switches). */
function accountsOf(d: Docs): readonly { id: string; app: 'ms' | 'google'; varies: boolean }[] {
  if (d === 'empty') return [];
  const one = [{ id: 'work', app: 'ms' as const, varies: true }, { id: 'home', app: 'google' as const, varies: true }];
  return d === 'one per provider' ? one : [...one, { id: 'lab', app: 'ms' as const, varies: false }, { id: 'school', app: 'google' as const, varies: false }];
}

const FIXED: Combo = { ops: { read: true, write: false, send: false }, readOnly: false, draftOnly: false };
const comboOf = (a: { varies: boolean }, c: Combo): Combo => (a.varies ? c : FIXED);

/** iCloud's mail switched off by the panel (a meet: it only restricts), so the REST accounts alone decide the listing. */
const ICLOUD_OFF: AccountSwitches = { enabled: false, ops: { read: false, write: false, send: false }, readOnly: true, draftOnly: false };

async function docOf(d: Docs, c: Combo): Promise<PanelDoc> {
  const accounts: PanelAccount[] = accountsOf(d).map((a) => {
    const k = comboOf(a, c);
    return restAccount(a.id, a.app, { ops: { ...k.ops }, readOnly: k.readOnly, draftOnly: k.draftOnly });
  });
  return d === 'empty' ? panelDoc({}) : panelDoc({ apps: await panelApps(), accounts, icloud: ICLOUD_OFF });
}

// ----- the independent statement of the rules -----

/** The op an account's switches give (plan 3.9): read the switch; write and send also need ¬readOnly. */
function opOf(c: Combo, op: Op): boolean {
  return op === 'read' ? c.ops.read : c.ops[op] && !c.readOnly;
}

/** The abilities the core hands the egress for `tool` (plan 3.9), before the vault's scope check. */
function abilitiesOf(c: Combo, tool: string): VaultAbilities {
  if (tool === 'mail_update' || tool === 'mail_draft') return { write: c.ops.write && !c.readOnly, send: false };
  if (tool === 'mail_send') return { write: c.ops.send && !c.readOnly, send: c.ops.send && !c.readOnly && !c.draftOnly };
  return { write: false, send: false };
}

const TOOL_OP: Readonly<Record<string, Op>> = {
  mail_list_folders: 'read', mail_search: 'read', mail_get: 'read', mail_get_attachment: 'read', mail_update: 'write', mail_draft: 'write', mail_send: 'send',
};
const TOOLS = Object.keys(TOOL_OP);

// ----- the world -----

/**
 * A harness whose Config is overlaid with the document; one fake entry per REST account, whose results carry ids of the
 * account's KIND (a Graph or Gmail first-format id), as a real entry's would.
 */
async function world(d: Docs, c: Combo, env: Partial<Env> = {}): Promise<Harness> {
  const h = harness({ env: { LINKED_TOKEN_KEY: STRONG_KEY, ...env } as Partial<Env> });
  h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(await docOf(d, c)));
  for (const a of accountsOf(d)) {
    const f = h.fake.restAccount(a.app === 'ms' ? 'graph' : 'gmail', a.id);
    f.impl.search = async () => ({ items: [fakeEnvelope({ id: legacyOf(a) })], nextCursor: null });
    f.impl.saveDraft = async () => ({ draftId: legacyOf(a), messageIdHeader: '<draft@example.org>' });
  }
  return h;
}

const tdOf = (h: Harness): ToolDeps => ({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH' });

async function listed(h: Harness): Promise<string[]> {
  const handler = createMcpHandler(() => buildServer(tdOf(h)), { legacy: 'stateless', responseMode: 'json' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  }));
  const msg = await readRpc(null, res);
  return ((msg.result as { tools: { name: string }[] }).tools).map((t) => t.name).filter((n) => n.startsWith('mail_'));
}

const GRAPH_ID = 'AAMkAGI2THVSAAA=';
const GMAIL_ID = '18c2f0a1b2c3d4e5';
/** A message id of `account` in the second format (the grammar of plan §1, restated: the kind is the account's app's). */
const msgOf = (a: { id: string; app: 'ms' | 'google' }): string => (a.app === 'ms'
  ? `m2.${a.id}.${encodeM365MessageId(GRAPH_ID).slice(4)}`
  : `m2.${a.id}.${b64urlEncode(GMAIL_ID)}`);
const legacyOf = (a: { app: 'ms' | 'google' }): string => (a.app === 'ms' ? encodeM365MessageId(GRAPH_ID) : encodeGmailMessageId(GMAIL_ID));

/** One call of `tool` aimed at account `a`. */
function argsFor(tool: string, a: { id: string; app: 'ms' | 'google' }): Record<string, unknown> {
  const compose = { to: ['friend@example.org'], subject: 's', body: 'b' };
  switch (tool) {
    case 'mail_list_folders': return { accounts: [a.id] };
    case 'mail_search': return { accounts: [a.id] };
    case 'mail_get': return { id: msgOf(a) };
    case 'mail_get_attachment': return { id: msgOf(a), index: 0 };
    case 'mail_update': return { account: a.id, ids: [msgOf(a)], markRead: true };
    default: return { account: a.id, ...compose };
  }
}
const FAKE_METHOD: Readonly<Record<string, string>> = {
  mail_list_folders: 'listFolders', mail_search: 'search', mail_get: 'get', mail_get_attachment: 'getAttachment', mail_update: 'update', mail_draft: 'saveDraft', mail_send: 'send',
};

async function outcome(p: Promise<unknown>): Promise<{ ok: true } | { code: string; reason?: unknown }> {
  try {
    await p;
    return { ok: true };
  } catch (e) {
    if (!(e instanceof BridgeError)) throw e;
    return { code: e.code, ...(e.detail.reason !== undefined ? { reason: e.detail.reason } : {}) };
  }
}

// =====================================================================================================================

describe('S2 scope matrix: listing and callability over documents × switches × readOnly × draftOnly × the 7 mail tools', () => {
  it('the empty document: exactly the iCloud listing, no REST binding (byte-identical surface is equivalence.test\'s)', async () => {
    const h = await world('empty', FIXED);
    expect(visibleBindings(h.deps, { tags: '*' }, 'mail').map((b) => b.binding.connector)).toEqual(['icloud-mail']);
    expect(await listed(h)).toEqual(MAIL_TOOLS.map((s) => s.name));
    expect(h.deps.cfg.panel).toBeNull();
  });

  for (const d of DOCS.filter((x) => x !== 'empty')) {
    it(`${d}: every switch combination lists exactly the tools some account enables, and each call reaches only its own account's entry when allowed`, async () => {
      let reached = 0;
      let refused = 0;
      for (const c of COMBOS) {
        const h = await world(d, c);
        const where = `${d} / ${label(c)}`;
        const accts = accountsOf(d);
        // Listing.
        const any = (op: Op): boolean => accts.some((a) => opOf(comboOf(a, c), op));
        const wantListed = TOOLS.filter((t) => any(TOOL_OP[t]!));
        expect(await listed(h), where).toEqual(wantListed);
        // The bindings carry the independent statement's ops.
        for (const a of accts) {
          const vb = visibleBindings(h.deps, { tags: '*' }, 'mail').find((b) => b.account === a.id)!;
          expect(vb.ops, `${where} ${a.id}`).toEqual({ read: opOf(comboOf(a, c), 'read'), write: opOf(comboOf(a, c), 'write'), send: opOf(comboOf(a, c), 'send') });
        }
        // Callability, per account and tool.
        for (const a of accts) {
          const k = comboOf(a, c);
          const group = a.app === 'ms' ? 'm365' : 'gmail';
          for (const tool of TOOLS) {
            const op = TOOL_OP[tool]!;
            const before = h.fake.callsTo(group, FAKE_METHOD[tool]!, a.id).length;
            const got = await outcome(runToolCore(tool, argsFor(tool, a), tdOf(h)));
            const after = h.fake.callsTo(group, FAKE_METHOD[tool]!, a.id).length;
            const at = `${where} ${a.id} ${tool}`;
            if (opOf(k, op)) {
              expect(got, at).toEqual({ ok: true });
              expect(after - before, at).toBe(1);
              reached++;
              continue;
            }
            expect(after, at).toBe(before);
            refused++;
            if (!any(op)) {
              // The tool is not available at all: step 1 answers for the category (every visible mail binding read-only, iCloud's
              // included → read_only; else op_disabled).
              const all = visibleBindings(h.deps, { tags: '*' }, 'mail');
              expect(got, at).toEqual({ code: 'disabled', reason: op !== 'read' && all.every((b) => b.readOnly) ? 'read_only' : 'op_disabled' });
            } else {
              expect(got, at).toEqual({ code: 'disabled', reason: op !== 'read' && k.readOnly ? 'read_only' : 'op_disabled' });
            }
          }
        }
        // Each REST call reached only REST entries: iCloud's entry was never called.
        expect(h.fake.calls.filter((x) => x.group === 'mail'), where).toEqual([]);
        resetSeam();
      }
      expect(reached).toBeGreaterThan(100);
      expect(refused).toBeGreaterThan(100);
    });
  }

  it('the deployment\'s CAP_MAIL_WRITE and CAP_MAIL_SEND stay ceilings: with them off no REST write or send is listed or callable', async () => {
    const all: Combo = { ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
    const h = await world('two per provider', all, { CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' } as Partial<Env>);
    expect(await listed(h)).toEqual(['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment']);
    const work = accountsOf('two per provider')[0]!;
    expect(await outcome(runToolCore('mail_update', argsFor('mail_update', work), tdOf(h)))).toMatchObject({ code: 'disabled' });
    expect(h.fake.callsTo('m365', 'update')).toEqual([]);
  });

  it('a Gmail id in a Microsoft account\'s write, or another Microsoft account\'s id, is cross_account_reference (two per provider)', async () => {
    const all: Combo = { ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
    const h = await world('two per provider', all);
    const [work, home, lab] = accountsOf('two per provider');
    for (const foreign of [msgOf(home!), msgOf(lab!)]) {
      expect(await outcome(runToolCore('mail_update', { account: work!.id, ids: [foreign], markRead: true }, tdOf(h)))).toEqual({ code: 'invalid_input', reason: 'cross_account_reference' });
    }
    // Each account's own id reaches its own entry with the legacy id of ITS kind.
    await runToolCore('mail_get', { id: msgOf(lab!) }, tdOf(h));
    expect(h.fake.callsTo('m365', 'get', 'lab').map((x) => x.args[0])).toEqual([legacyOf(lab!)]);
    expect(h.fake.callsTo('m365', 'get', 'work')).toEqual([]);
  });
});

// =====================================================================================================================

describe('S2 scope matrix: the abilities the core hands the egress (plan 3.9), every combination × tool', () => {
  it('restCallAbilities equals the independent statement for every switch combination and tool, per account', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>);
    const base = parseConfig(env);
    let n = 0;
    for (const d of DOCS.filter((x) => x !== 'empty')) {
      for (const c of COMBOS) {
        const cfg = withSettings(base, panelSnapshot(await docOf(d, c)));
        for (const a of accountsOf(d)) {
          for (const tool of TOOLS) {
            expect(restCallAbilities({ env, cfg }, tool as RestMailTool, a.id), `${d} ${label(c)} ${a.id} ${tool}`).toEqual(abilitiesOf(comboOf(a, c), tool));
            n++;
          }
        }
      }
    }
    expect(n).toBe(COMBOS.length * TOOLS.length * (2 + 4));
  });
});

// =====================================================================================================================

const GRAPH = 'https://graph.microsoft.com/';
const GSC = 'https://www.googleapis.com/auth/';
type Grant = 'read set' | 'write set' | 'write+send set' | 'extras';
const GRANTED: Readonly<Record<'ms' | 'google', Readonly<Record<Grant, readonly string[]>>>> = {
  ms: {
    'read set': ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.Read`],
    'write set': ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.ReadWrite`],
    'write+send set': ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.ReadWrite`, `${GRAPH}Mail.Send`],
    // Known extras beyond any switch (an earlier consent re-reported): accepted, held to the switches.
    extras: ['openid', 'profile', 'email', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.Read`, `${GRAPH}Mail.ReadWrite`, `${GRAPH}Mail.Send`],
  },
  google: {
    'read set': ['openid', `${GSC}gmail.readonly`],
    'write set': ['openid', `${GSC}gmail.modify`],
    'write+send set': ['openid', `${GSC}gmail.modify`],
    extras: ['openid', 'email', 'profile', `${GSC}gmail.readonly`, `${GSC}gmail.modify`],
  },
};
const GRANTS: readonly Grant[] = ['read set', 'write set', 'write+send set', 'extras'];

/** What a granted set allows (the independent statement): read, write (drafts, moves, flags, trash), submit. */
function allows(app: 'ms' | 'google', g: Grant): { read: boolean; write: boolean; send: boolean } {
  if (app === 'google') return { read: true, write: g !== 'read set', send: g !== 'read set' };
  return { read: true, write: g !== 'read set', send: g === 'write+send set' || g === 'extras' };
}

const APP_OF: Readonly<Record<'ms' | 'google', OAuthApp>> = { ms: { id: 'ms', provider: 'microsoft', clientId: '11111111-1111-1111-1111-111111111111', authority: 'common' }, google: { id: 'google', provider: 'google', clientId: '1234567890-abc.apps.googleusercontent.com', authority: 'google' } };

describe('S2 scope matrix: granted scopes × switches × tools at the vault (insufficient_scope, draft-only, over-scoped)', () => {
  it('the vault opens with the call\'s abilities when the scopes reach its floor, drops send the scopes cannot submit, else insufficient_scope before any token', async () => {
    let opened = 0;
    let floor = 0;
    // Every (switches, tool) pair hands the vault one of a few ability values: each distinct value is opened once per grant.
    const wants = new Map<string, { c: Combo; tool: string }>();
    for (const c of COMBOS) for (const tool of TOOLS) wants.set(JSON.stringify(abilitiesOf(c, tool)), { c, tool });
    expect([...wants.keys()].sort()).toEqual(['{"write":false,"send":false}', '{"write":true,"send":false}', '{"write":true,"send":true}']);
    for (const app of ['ms', 'google'] as const) {
      for (const g of GRANTS) {
        for (const { c, tool } of wants.values()) {
          {
            const t = linkedDeps();
            await seedAppSecret(t.env, t.state, APP_OF[app]);
            await seedLink(t.env, t.state, 'acct', APP_OF[app], { scopes: [...GRANTED[app][g]] });
            const want = abilitiesOf(c, tool);
            const has = allows(app, g);
            const at = `${app} ${g} ${label(c)} ${tool}`;
            try {
              const v = await openRestVault(t.deps, t.sctx, { account: 'acct', app: APP_OF[app] }, want);
              expect(!want.write || has.write, at).toBe(true);
              // Structural draft-only at Microsoft: without Mail.Send the call's send ability is dropped (the send becomes a draft).
              expect(v.abilities, at).toEqual({ write: want.write, send: want.send && has.send });
              opened++;
            } catch (e) {
              expect(e, at).toBeInstanceOf(BridgeError);
              expect([(e as BridgeError).code, (e as BridgeError).detail.reason], at).toEqual(['disabled', 'insufficient_scope']);
              expect(want.write && !has.write, at).toBe(true);
              floor++;
            }
            // Nothing left the Worker: the floor and the abilities are decided before any token request.
            expect(t.providers.requests, at).toEqual([]);
          }
        }
      }
    }
    expect(opened).toBeGreaterThan(0);
    expect(floor).toBeGreaterThan(0);
  });

  it('draft-only: structural at Microsoft (no Mail.Send requested), gateway-enforced at Google (gmail.modify, send ability off)', () => {
    const sendDraft = { read: true, write: false, send: true };
    expect(requestedScopes('microsoft', sendDraft, true)).not.toContain(`${GRAPH}Mail.Send`);
    expect(requestedScopes('microsoft', sendDraft, false)).toContain(`${GRAPH}Mail.Send`);
    expect(requestedScopes('google', sendDraft, true)).toEqual(['openid', `${GSC}gmail.modify`]);
    // The gateway half: whatever the token, draft-only takes send away from the call.
    const c: Combo = { ops: { read: true, write: false, send: true }, readOnly: false, draftOnly: true };
    expect(abilitiesOf(c, 'mail_send')).toEqual({ write: true, send: false });
  });

  it('the account\'s status: insufficient_scope exactly when an enabled op exceeds the grant; an over-scoped sign-in is ok', async () => {
    const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>);
    const base = parseConfig(env);
    const apps = await panelApps();
    for (const app of ['ms', 'google'] as const) {
      for (const g of GRANTS) {
        for (const c of COMBOS) {
          const doc = panelDoc({ apps, accounts: [restAccount('acct', app, { ops: { ...c.ops }, readOnly: c.readOnly, draftOnly: c.draftOnly })] });
          const cfg = withSettings(base, panelSnapshot(doc));
          const vb = visibleBindings({ env, cfg }, { tags: '*' }, 'mail').find((b) => b.account === 'acct') as VisibleBinding;
          const state = new FakeState();
          await state.linkPut('acct', app === 'ms' ? 'microsoft' : 'google', 'me@example.org', `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`, [...GRANTED[app][g]]);
          const has = allows(app, g);
          const read = opOf(c, 'read');
          const write = opOf(c, 'write');
          const send = opOf(c, 'send');
          const short = (read && !has.read) || ((write || send) && !has.write) || (send && !c.draftOnly && !has.send);
          expect(await bindingStatus({ env, cfg, state }, vb), `${app} ${g} ${label(c)}`).toBe(short ? 'insufficient_scope' : 'ok');
        }
      }
    }
  });
});

// =====================================================================================================================

describe('S2 scope matrix: a read never reaches a write path (real vault and egress, every switch on, every scope granted)', () => {
  function mailbox(fake: FakeLinked): void {
    const wk: Record<string, [string, string]> = {
      inbox: ['AQMkInbox', 'Inbox'], sentitems: ['AQMkSent', 'Sent Items'], drafts: ['AQMkDrafts', 'Drafts'],
      deleteditems: ['AQMkDeleted', 'Deleted Items'], junkemail: ['AQMkJunk', 'Junk Email'], archive: ['AQMkArchive', 'Archive'],
    };
    fake
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/(inbox|sentitems|drafts|deleteditems|junkemail|archive)$/, (r) => {
        const [id, displayName] = wk[r.url.pathname.split('/').pop()!]!;
        return json(200, { id, displayName });
      })
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [{ id: 'AQMkInbox', displayName: 'Inbox', totalItemCount: 1, unreadItemCount: 0, childFolderCount: 0 }] }))
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [{ id: 'INBOX', name: 'INBOX', type: 'system' }] }))
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels\/[^/]+$/, () => json(200, { id: 'INBOX', messagesTotal: 1, messagesUnread: 0 }));
  }

  for (const [p, account] of [['m365', 'm365'], ['gmail', 'gmail']] as const) {
    it(`${p}: mail_list_folders with read, write and send switches on and a write+send sign-in sends only GETs with no abilities`, async () => {
      const fake = new FakeLinked();
      mailbox(fake);
      fake.tokens[p].scope = (p === 'm365' ? GRANTED.ms['write+send set'] : GRANTED.google['write+send set']).join(' ');
      const t = await restDeps({ fetch: fake.fetch, accounts: [restAccount('m365', 'ms'), restAccount('gmail', 'google')] });
      await linkRest(t, fake, p);
      const seen: LinkedHttpRequest[] = [];
      const inner = t.deps.egress;
      t.deps.egress = { ...inner, linkedFetch: (req) => { seen.push(req); return inner.linkedFetch(req); } };
      await restEntry(t, account).listFolders();
      const api = seen.filter((r) => r.target === 'graph' || r.target === 'gmail');
      expect(api.length).toBeGreaterThan(0);
      for (const r of api) {
        expect(r.method ?? 'GET').toBe('GET');
        expect(r.body).toBeUndefined();
        expect(r.abilities ?? { write: false, send: false }).toEqual({ write: false, send: false });
      }
      for (const r of fake.apiRequests(p === 'm365' ? 'graph.microsoft.com' : 'gmail.googleapis.com')) expect(r.method).toBe('GET');
    });
  }

  it('a write switch on with a read-only sign-in: the write is insufficient_scope before any token request; reads still work', async () => {
    const fake = new FakeLinked();
    mailbox(fake);
    const t = await restDeps({ fetch: fake.fetch, accounts: [restAccount('m365', 'ms'), restAccount('gmail', 'google')] });
    await linkRest(t, fake, 'm365');   // the fake's default grant: Mail.Read, User.Read
    const n = t.egressCalls.length;
    const e = await outcome(restEntry(t, 'm365').update({ ids: [encodeM365MessageId(GRAPH_ID)], markRead: true }));
    expect(e).toEqual({ code: 'disabled', reason: 'insufficient_scope' });
    expect(t.egressCalls.length).toBe(n);
    await restEntry(t, 'm365').listFolders();
    expect(t.egressCalls.length).toBeGreaterThan(n);
  });
});
