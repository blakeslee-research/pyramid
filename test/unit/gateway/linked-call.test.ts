// The REST mail call entry point (src/gateway/call-context.ts, section "REST mail calls": restCallAbilities,
// openRestMailVault, runRestMailCall; the recorder of errors raised below the connector httpCoreErrors; the detail rules
// of the errors it vouches for). S2 replaced runLinkedMailCall (read-only linked accounts) with runRestMailCall (reads
// and writes of panel accounts signed in with Microsoft or Google).
//
// The calls run through the REAL token vault (src/gateway/oauth/access.ts openRestVault), the REAL egress (its
// method-and-path table with the per-call abilities) over scripted providers (test/unit/gateway/oauth/helpers.ts
// ScriptedProviders as the egress fetch), the REAL handles, route checker and write inspectors, the REAL call context
// and, where a test says so, the REAL graph-mail and gmail-mail connectors and the REAL mail operations. Accounts come
// from stored panel settings (seedSettings, loadSettings, withSettings), as on /mcp.
import { afterEach, describe, expect, it } from 'vitest';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { gmailMailConnector } from '../../../src/connectors/gmail-mail/index';
import { graphMailConnector } from '../../../src/connectors/graph-mail/index';
import { parseConfig, withSettings, type Config } from '../../../src/core/config';
import type { ServiceContext } from '../../../src/core/context';
import type { Egress, LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError, toToolError } from '../../../src/core/errors';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import { createLogger } from '../../../src/core/log';
import type { MailConnector } from '../../../src/categories/mail/dto';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { mailDraft, mailSend, type MailComposeArgs } from '../../../src/categories/mail/ops/compose';
import { runMailUpdate } from '../../../src/categories/mail/ops/update';
import {
  __setMailConnectorsForTest, checkedMailConnector, httpCoreErrors, linkedCoreDetailRules, notLinkedHint, openRestMailVault,
  REST_MAIL_CONNECTORS, REST_READ_TOOLS, REST_WRITE_ROUTES, REST_WRITE_TOOLS, restCallAbilities, restWriteRoutes, type RestMailOperation, type RestMailTool,
  runRestMailCall, VAULT_HINTS, withinLinkedDetailRules,
} from '../../../src/gateway/call-context';
import type { AnyConnectorManifest, CallPolicy, ConnectorHandles, ConnectorManifestDecl } from '../../../src/gateway/contract';
import { defineConnector, LINKED_HINTS } from '../../../src/gateway/kit';
import { forgetAccessTokens, type RestVault, writeStatusError } from '../../../src/gateway/oauth/access';
import { PROVIDER_NAMES, relinkHint, signInAgainHint } from '../../../src/gateway/oauth/providers';
import { graphSendUnknownHint } from '../../../src/gateway/rest-send';
import { createWriteGate } from '../../../src/gateway/session-scope';
import { draftMimeBody } from '../../../src/protocols/mailrest/graph';
import { draftBody } from '../../../src/protocols/mailrest/gmail';
import { loadSettings } from '../../../src/settings/store';
import type { PanelAccount } from '../../../src/settings/doc';
import { testEnv } from '../../fakes/test-deps';
import { panelApps, panelDoc, panelSnapshot, STRONG_KEY, panelAccount as configAccount } from '../config/helpers';
import {
  G_APP, G_ADDRESS, json, linkedDeps, type LinkedTestDeps, MS_ADDRESS, MS_APP, MS_READ_SCOPES, MS_WRITE_SCOPES,
  panelAccount, seedAppSecret, seedLink, seedSettings,
} from './oauth/helpers';

afterEach(() => __setMailConnectorsForTest(null));

// =====================================================================================================================
// Fixtures

const CID = 'cid-rest-0001';
type P = 'm365' | 'gmail';
const PROVIDERS: readonly P[] = ['m365', 'gmail'];
const ACCOUNT: Readonly<Record<P, string>> = { m365: 'work', gmail: 'home' };
const APP = { m365: MS_APP, gmail: G_APP } as const;
const CONNECTOR: Readonly<Record<P, 'graph-mail' | 'gmail-mail'>> = { m365: 'graph-mail', gmail: 'gmail-mail' };
const GID = 'AAMkAGI2THVSAAA';
const HEX = '18c2f0a1b2c3d4e5';
const THREAD = '18c2f0a1b2c3d4ff';
/** In OUTBOUND_ALLOWLIST of the test environment (test/fakes/test-deps.ts TEST_VARS). */
const ALLOWED = 'friend@example.org';
const STRANGER = 'stranger@example.net';

interface BedOptions {
  readonly m365?: Partial<PanelAccount>;
  readonly gmail?: Partial<PanelAccount>;
  readonly scopes?: Partial<Record<P, string[]>>;
  /** Accounts left without a stored sign-in. */
  readonly unlinked?: readonly P[];
}

/** Two panel accounts (`work` Microsoft, `home` Google), their apps' secrets and sign-ins stored, the request's Config overlaid. */
async function bed(o: BedOptions = {}): Promise<LinkedTestDeps> {
  forgetAccessTokens();
  const t = linkedDeps({ env: { PANEL_SETTINGS: 'on' } });
  for (const p of PROVIDERS) await seedAppSecret(t.env, t.state, APP[p]);
  await seedSettings(t.state, [MS_APP, G_APP], [panelAccount('work', 'ms', o.m365), panelAccount('home', 'google', o.gmail)]);
  for (const p of PROVIDERS) {
    if (o.unlinked?.includes(p) === true) continue;
    const scopes = o.scopes?.[p];
    await seedLink(t.env, t.state, ACCOUNT[p], APP[p], scopes !== undefined ? { scopes } : {});
  }
  t.deps.cfg = withSettings(t.deps.cfg, await loadSettings(t.deps, CID));
  return t;
}

/** A service context made right before it is used. */
function sctxOf(t: LinkedTestDeps, budgetMs = 120_000): ServiceContext {
  return { correlationId: CID, deadlineAt: Date.now() + budgetMs, signal: new AbortController().signal, log: t.log };
}

interface Seen { readonly target: string; readonly method: string; readonly path: string; readonly abilities: { write: boolean; send: boolean } | null }

/** Records every egress linkedFetch (target, method, path and the abilities it carried) before handing it on. */
function spyEgress(t: LinkedTestDeps): Seen[] {
  const seen: Seen[] = [];
  const inner = t.deps.egress;
  const spied: Egress = {
    openTcp: (s, ms) => inner.openTcp(s, ms),
    davFetch: (r) => inner.davFetch(r),
    linkedFetch: (r: LinkedHttpRequest) => {
      seen.push({ target: r.target, method: r.method ?? 'GET', path: r.path, abilities: r.abilities === undefined ? null : { ...r.abilities } });
      return inner.linkedFetch(r);
    },
  };
  t.deps.egress = spied;
  return seen;
}

const apiOnly = (seen: readonly Seen[]): Seen[] => seen.filter((s) => s.target === 'graph' || s.target === 'gmail');

async function failure(run: () => unknown): Promise<unknown> {
  try {
    await run();
  } catch (e) {
    return e;
  }
  throw new Error('expected a failure');
}

function policyOf(t: LinkedTestDeps, p: P): CallPolicy {
  return requireBindingPolicy(t.deps, 'mail', ACCOUNT[p]) as unknown as CallPolicy;
}

/** A policy that permits sending to ALLOWED (for refusal tests that must not depend on the binding's own policy). */
const OPEN_POLICY: CallPolicy = Object.freeze({
  readOnly: false, draftOnly: false, allowlist: Object.freeze({ set: new Set([ALLOWED]), invalid: false }), caps: Object.freeze([]),
});

/** One call: the vault opened for (tool, account), then runRestMailCall. */
async function call<T>(t: LinkedTestDeps, p: P, tool: RestMailTool, fn: RestMailOperation<T>, policy?: CallPolicy): Promise<T> {
  const sctx = sctxOf(t);
  const api = await openRestMailVault(t.deps, sctx, tool, ACCOUNT[p]);
  const write = REST_WRITE_TOOLS.includes(tool);
  return runRestMailCall(t.deps, sctx, { tool, account: ACCOUNT[p], api, ...(write ? { policy: policy ?? policyOf(t, p) } : {}) }, fn);
}

type H = ConnectorHandles<unknown>;
const ALL_METHODS = ['listContainers', 'resolveContainer', 'search', 'fetchMessage', 'update', 'saveDraft', 'threadRef'] as const;
type StubImpl = Partial<Record<(typeof ALL_METHODS)[number], (h: H, ...args: unknown[]) => unknown>>;

/** A stub connector over the REAL declaration of `p`, installed through the gated test hook. */
function install(p: P, impl: StubImpl): void {
  const create = (h: H): MailConnector => {
    const conn: Record<string, unknown> = {};
    for (const m of ALL_METHODS) {
      const f = impl[m];
      if (f !== undefined) conn[m] = (...args: unknown[]) => f(h, ...args);
      else if (m === 'listContainers' || m === 'resolveContainer' || m === 'search' || m === 'fetchMessage') conn[m] = async () => { throw new Error(`stub: ${m}`); };
    }
    return conn as unknown as MailConnector;
  };
  const manifest = p === 'm365'
    ? defineConnector(graphMail, { capabilities: async () => graphMail.baseCapabilities.slice(), create: (h) => create(h as H) })
    : defineConnector(gmailMail, { capabilities: async () => gmailMail.baseCapabilities.slice(), create: (h) => create(h as H) });
  __setMailConnectorsForTest({ [CONNECTOR[p]]: manifest as AnyConnectorManifest });
}

/** The real connectors, explicitly (as the registry serves them). */
function real(): void {
  __setMailConnectorsForTest({ 'graph-mail': graphMailConnector as AnyConnectorManifest, 'gmail-mail': gmailMailConnector as AnyConnectorManifest });
}

const records = (lines: readonly string[]): Record<string, unknown>[] => lines.map((l) => JSON.parse(l) as Record<string, unknown>);

// =====================================================================================================================
// The abilities

describe('restCallAbilities: computed from the call and the binding, on every call', () => {
  const envOf = (over: Record<string, string> = {}) => testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, PANEL_SETTINGS: 'on', ...over });
  async function deps(account: PanelAccount, over: Record<string, string> = {}): Promise<{ env: ReturnType<typeof testEnv>; cfg: Config }> {
    const env = envOf(over);
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(), accounts: [account] })));
    return { env, cfg };
  }

  it('a read tool never has any ability, whatever the switches', async () => {
    const d = await deps(configAccount('work', 'ms'));
    for (const tool of REST_READ_TOOLS) expect(restCallAbilities(d, tool, 'work')).toEqual({ write: false, send: false });
  });

  it('per tool and per switch combination: update/draft {write: ops.write ∧ ¬readOnly}, send {write: ops.send ∧ ¬readOnly, send: … ∧ ¬draftOnly}', async () => {
    const bools = [false, true] as const;
    for (const write of bools) for (const send of bools) for (const readOnly of bools) for (const draftOnly of bools) {
      for (const app of ['ms', 'google'] as const) {
        const d = await deps(configAccount('work', app, { ops: { read: true, write, send }, readOnly, draftOnly }));
        const label = JSON.stringify({ app, write, send, readOnly, draftOnly });
        expect(restCallAbilities(d, 'mail_update', 'work'), label).toEqual({ write: write && !readOnly, send: false });
        expect(restCallAbilities(d, 'mail_draft', 'work'), label).toEqual({ write: write && !readOnly, send: false });
        expect(restCallAbilities(d, 'mail_send', 'work'), label).toEqual({ write: send && !readOnly, send: send && !readOnly && !draftOnly });
      }
    }
  });

  it('the deployment\'s CAP_MAIL_WRITE and CAP_MAIL_SEND stay ceilings for a panel account', async () => {
    const off = await deps(configAccount('work', 'ms'), { CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' });
    expect(restCallAbilities(off, 'mail_update', 'work')).toEqual({ write: false, send: false });
    expect(restCallAbilities(off, 'mail_send', 'work')).toEqual({ write: false, send: false });
  });

  it('no ability for an unknown tool, an unknown account, iCloud, or an account switched off', async () => {
    const d = await deps(configAccount('work', 'ms'));
    expect(restCallAbilities(d, 'mail_nope' as RestMailTool, 'work')).toEqual({ write: false, send: false });
    expect(restCallAbilities(d, 'mail_update', 'other')).toEqual({ write: false, send: false });
    expect(restCallAbilities(d, 'mail_update', 'icloud')).toEqual({ write: false, send: false });
    const disabled = await deps(configAccount('work', 'ms', { enabled: false }));
    expect(restCallAbilities(disabled, 'mail_update', 'work')).toEqual({ write: false, send: false });
  });

  it('writing switched off takes effect on the very next call (the binding is read again, never cached)', async () => {
    const on = await deps(configAccount('work', 'ms'));
    const off = await deps(configAccount('work', 'ms', { ops: { read: true, write: false, send: true } }));
    expect(restCallAbilities(on, 'mail_update', 'work').write).toBe(true);
    expect(restCallAbilities(off, 'mail_update', 'work').write).toBe(false);
    expect(restCallAbilities(on, 'mail_update', 'work').write).toBe(true);
  });

  it('the REST connectors table: two connectors, their provider, kind, upstream and recipe', () => {
    expect(Object.isFrozen(REST_MAIL_CONNECTORS)).toBe(true);
    expect(REST_MAIL_CONNECTORS).toEqual({
      'graph-mail': { provider: 'microsoft', kind: 'm365', upstream: 'graph', recipe: 'graph-sendmail' },
      'gmail-mail': { provider: 'google', kind: 'gmail', upstream: 'gmail', recipe: 'gmail-send' },
    });
    expect(graphMail.send).toBe('graph-sendmail');
    expect(gmailMail.send).toBe('gmail-send');
    expect([graphMail.sentCopy, gmailMail.sentCopy]).toEqual(['server', 'server']);
  });
});

describe('openRestMailVault: the vault opened with exactly the computed abilities', () => {
  it('per tool, the vault\'s abilities equal restCallAbilities (send-capable sign-ins)', async () => {
    const t = await bed({ m365: { draftOnly: false }, gmail: { draftOnly: false } });
    for (const p of PROVIDERS) {
      for (const tool of [...REST_READ_TOOLS, ...REST_WRITE_TOOLS]) {
        const api = await openRestMailVault(t.deps, sctxOf(t), tool, ACCOUNT[p]);
        expect(api.abilities, `${p} ${tool}`).toEqual(restCallAbilities(t.deps, tool, ACCOUNT[p]));
        expect(api.account).toBe(ACCOUNT[p]);
      }
    }
  });

  it('Microsoft without Mail.Send: the send ability is dropped by the vault (the send becomes a draft)', async () => {
    const t = await bed({ scopes: { m365: MS_WRITE_SCOPES } });
    const api = await openRestMailVault(t.deps, sctxOf(t), 'mail_send', 'work');
    expect(api.abilities).toEqual({ write: true, send: false });
    expect(restCallAbilities(t.deps, 'mail_send', 'work')).toEqual({ write: true, send: true });
  });

  it('refusals: an account without a REST binding is disabled; no sign-in is account_not_linked with its hint; a write below the floor is insufficient_scope', async () => {
    const t = await bed({ unlinked: ['gmail'], scopes: { m365: MS_READ_SCOPES } });
    expect((await failure(() => openRestMailVault(t.deps, sctxOf(t), 'mail_get', 'nobody')) as BridgeError).code).toBe('disabled');
    expect((await failure(() => openRestMailVault(t.deps, sctxOf(t), 'mail_get', 'icloud')) as BridgeError).code).toBe('disabled');
    const nl = await failure(() => openRestMailVault(t.deps, sctxOf(t), 'mail_get', 'home')) as BridgeError;
    expect([nl.code, nl.detail]).toEqual(['disabled', { reason: 'account_not_linked', hint: notLinkedHint('gmail') }]);
    expect(VAULT_HINTS).toContain(nl.detail.hint);
    const scope = await failure(() => openRestMailVault(t.deps, sctxOf(t), 'mail_update', 'work')) as BridgeError;
    expect([scope.code, scope.detail]).toEqual(['disabled', { reason: 'insufficient_scope', hint: signInAgainHint('m365') }]);
    // A read of the same read-only sign-in opens.
    await expect(openRestMailVault(t.deps, sctxOf(t), 'mail_get', 'work')).resolves.toBeDefined();
  });
});

// =====================================================================================================================
// The call: spec and wiring

describe('runRestMailCall: the spec and the wiring fail closed', () => {
  it('a malformed spec or operation is the bare internal error, with no line and no request', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const api = await openRestMailVault(t.deps, sctxOf(t), 'mail_get', 'work');
    const op = async (): Promise<string> => 'unreached';
    const bad: unknown[] = [
      null, 'spec', { tool: 'mail_nope', account: 'work', api }, { tool: 'mail_get', account: 'Work!', api }, { tool: 'mail_get', account: 'work', api: null },
      { tool: 'mail_get', account: 'work', api: { ...api, request: 'x' } },
    ];
    for (const spec of bad) {
      const e = await failure(() => runRestMailCall(t.deps, sctxOf(t), spec as never, op)) as BridgeError;
      expect(e.code).toBe('internal');
    }
    expect(((await failure(() => runRestMailCall(t.deps, sctxOf(t), { tool: 'mail_get', account: 'work', api }, 'x' as never))) as BridgeError).code).toBe('internal');
    // A write tool without a policy.
    const w = await openRestMailVault(t.deps, sctxOf(t), 'mail_update', 'work');
    const np = await failure(() => runRestMailCall(t.deps, sctxOf(t), { tool: 'mail_update', account: 'work', api: w }, op)) as BridgeError;
    expect([np.code, np.detail]).toEqual(['internal', { reason: 'policy_unavailable' }]);
    expect(apiOnly(seen)).toEqual([]);
  });

  it('a read-only binding\'s write is refused before any request (disabled{read_only}), even with a permissive policy handed in', async () => {
    const t = await bed({ m365: { readOnly: true }, gmail: { readOnly: true } });
    for (const p of PROVIDERS) {
      const seen = spyEgress(t);
      const sctx = sctxOf(t);
      const api = await openRestMailVault(t.deps, sctx, 'mail_update', ACCOUNT[p]);
      expect(api.abilities.write).toBe(false);
      let ran = false;
      const e = await failure(() => runRestMailCall(t.deps, sctx, { tool: 'mail_update', account: ACCOUNT[p], api, policy: OPEN_POLICY }, async () => { ran = true; })) as BridgeError;
      expect([e.code, e.detail]).toEqual(['disabled', { reason: 'read_only' }]);
      expect(ran).toBe(false);
      expect(seen).toEqual([]);
      expect(t.providers.tokenRequests()).toEqual([]);
    }
  });

  it('writing switched off: mail_update and mail_draft are the bare disabled error before any request; reads still work', async () => {
    const t = await bed({ m365: { ops: { read: true, write: false, send: true } } });
    const seen = spyEgress(t);
    for (const tool of ['mail_update', 'mail_draft'] as const) {
      const sctx = sctxOf(t);
      const api = await openRestMailVault(t.deps, sctx, tool, 'work');
      const e = await failure(() => runRestMailCall(t.deps, sctx, { tool, account: 'work', api, policy: OPEN_POLICY }, async () => 'unreached')) as BridgeError;
      expect([e.code, e.detail]).toEqual(['disabled', {}]);
    }
    expect(seen).toEqual([]);
    install('m365', { listContainers: async () => [] });
    await expect(call(t, 'm365', 'mail_list_folders', (_ctx, conn) => conn.listContainers())).resolves.toEqual([]);
  });

  it('a vault opened for a read tool is never used for a write call; nor one of another account; nor one with abilities beyond the binding\'s', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const sctx = sctxOf(t);
    const reason = (): unknown => records(t.logs).filter((l) => l.event === 'internal_error').map((l) => l.reason).pop();
    const readVault = await openRestMailVault(t.deps, sctx, 'mail_get', 'work');
    const a = await failure(() => runRestMailCall(t.deps, sctx, { tool: 'mail_update', account: 'work', api: readVault, policy: OPEN_POLICY }, async () => 'unreached')) as BridgeError;
    expect([a.code, a.detail, reason()]).toEqual(['internal', {}, 'abilities_mismatch']);
    const homeVault = await openRestMailVault(t.deps, sctx, 'mail_update', 'home');
    const b = await failure(() => runRestMailCall(t.deps, sctx, { tool: 'mail_update', account: 'work', api: homeVault, policy: OPEN_POLICY }, async () => 'unreached')) as BridgeError;
    expect([b.code, reason()]).toEqual(['internal', 'vault_mismatch']);
    const wide: RestVault = { ...readVault, abilities: { write: true, send: true } } as RestVault;
    const c = await failure(() => runRestMailCall(t.deps, sctx, { tool: 'mail_get', account: 'work', api: wide }, async () => 'unreached')) as BridgeError;
    expect([c.code, reason()]).toEqual(['internal', 'abilities_exceeded']);
    expect(seen).toEqual([]);
  });
});

// =====================================================================================================================
// Reads

describe('runRestMailCall: a read call', () => {
  for (const p of PROVIDERS) {
    it(`${p}: a write method is refused (read_session); a write route is refused in the handle before any request; the abilities sent are none`, async () => {
      const t = await bed();
      const seen = spyEgress(t);
      const writeRoute = p === 'm365'
        ? { route: 'message-flags', method: 'PATCH' as const, path: `/v1.0/me/messages/${GID}`, body: '{"isRead":true}' }
        : { route: 'message-modify', method: 'POST' as const, path: `/gmail/v1/users/me/messages/${HEX}/modify`, body: '{"removeLabelIds":["UNREAD"]}' };
      install(p, {
        listContainers: async (h) => {
          await h.http(writeRoute);
          return [];
        },
        update: async () => ({ results: [], firstFatal: null }),
      });
      const routed = await failure(() => call(t, p, 'mail_list_folders', (_ctx, conn) => conn.listContainers())) as BridgeError;
      expect([routed.code, routed.detail.reason]).toEqual(['internal', 'route_refused']);
      const method = await failure(() => call(t, p, 'mail_get', (_ctx, conn) => conn.update!([], { markRead: true }))) as BridgeError;
      expect([method.code, method.detail]).toEqual(['internal', { reason: 'read_session' }]);
      // A read call's context writes nothing.
      const ctxRefused = await failure(() => call(t, p, 'mail_get', (ctx) => ctx.quota('drafts', 1))) as BridgeError;
      expect([ctxRefused.code, ctxRefused.detail]).toEqual(['internal', { reason: 'read_session' }]);
      expect(apiOnly(seen)).toEqual([]);
    });
  }

  it('the abilities reach the egress with every API request of a read call: none', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }));
    real();
    await call(t, 'm365', 'mail_search', (_ctx, conn) => conn.resolveContainer({ role: 'drafts' }));
    const api = apiOnly(seen);
    expect(api.length).toBeGreaterThan(0);
    for (const s of api) expect(s.abilities).toEqual({ write: false, send: false });
  });
});

// =====================================================================================================================
// Writes: drafts and the call state

describe('drafts: the call state feeds the draft inspectors', () => {
  const draftReq: MailComposeArgs = { to: [STRANGER], subject: 'Quarterly numbers', body: 'Please review.' };

  it('Graph mail_draft through the real connector and operation: the composed draft is POSTed as base64 MIME with the write ability', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    let posted = '';
    t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }))
      .route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, (r) => {
        posted = r.body;
        return json(201, { id: GID });
      }, 'POST');
    real();
    const r = await call(t, 'm365', 'mail_draft', (ctx, conn, rest) => mailDraft(ctx, conn, draftReq, rest));
    expect(r.draftId).toBe(encodeM365MessageId(GID));
    const decoded = new TextDecoder().decode(Uint8Array.from(atob(posted), (c) => c.charCodeAt(0)));
    expect(decoded).toContain('Subject: Quarterly numbers');
    expect(decoded).toContain(`Message-ID: ${r.messageIdHeader}`);
    const post = apiOnly(seen).filter((s) => s.method === 'POST');
    expect(post).toEqual([{ target: 'graph', method: 'POST', path: '/v1.0/me/messages', abilities: { write: true, send: false } }]);
    expect(apiOnly(seen).some((s) => s.path.endsWith('/send'))).toBe(false);
  });

  it('a draft body that is not a draft composed in this call is refused before any request (Graph and Gmail)', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const foreign = new TextEncoder().encode('From: a@b.c\r\nSubject: planted\r\n\r\nx\r\n');
    install('m365', { saveDraft: async (h) => h.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: draftMimeBody(foreign) }) });
    const g = await failure(() => call(t, 'm365', 'mail_draft', (_ctx, conn) => conn.saveDraft!({ mode: 'draft', bytes: foreign, messageIdHeader: '<x@y>', from: MS_ADDRESS, envelopeRecipients: [] } as never, { container: { local: 'wk:drafts' as never } }))) as BridgeError;
    expect(g.code).toBe('internal');
    install('gmail', { saveDraft: async (h) => h.http({ route: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', body: draftBody(foreign, null) }) });
    const m = await failure(() => call(t, 'gmail', 'mail_draft', (_ctx, conn) => conn.saveDraft!({ mode: 'draft', bytes: foreign, messageIdHeader: '<x@y>', from: G_ADDRESS, envelopeRecipients: [] } as never, { container: { local: 'DRAFT' as never } }))) as BridgeError;
    expect(m.code).toBe('internal');
    expect(apiOnly(seen).filter((s) => s.method !== 'GET')).toEqual([]);
  });

  it('Gmail: a threadId the checked connector\'s threadRef returned in this call is accepted; any other is refused before any request', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/drafts$/, () => json(200, { id: 'r-1', message: { id: HEX } }), 'POST');
    const stub = (threadId: string): StubImpl => ({
      threadRef: async () => THREAD,
      saveDraft: async (h, m) => {
        const res = await h.http({ route: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', body: draftBody((m as { bytes: Uint8Array }).bytes, threadId) });
        return { local: res.status === 200 ? HEX : null };
      },
    });
    const run = (threadId: string) => {
      install('gmail', stub(threadId));
      return call(t, 'gmail', 'mail_draft', async (ctx, conn) => {
        const thread = await conn.threadRef!(HEX as never);
        const draft = ctx.compose('draft', { to: [STRANGER], subject: 'Re: hi', body: 'ok' });
        return conn.saveDraft!(draft, { container: { local: 'DRAFT' as never }, threadRef: thread });
      });
    };
    await expect(run(THREAD)).resolves.toEqual({ local: HEX });
    const posts = (): number => apiOnly(seen).filter((s) => s.method === 'POST').length;
    expect(posts()).toBe(1);
    const refused = await failure(() => run('aaaaaaaaaaaaaaaa')) as BridgeError;
    expect(refused.code).toBe('internal');
    expect(posts()).toBe(1);
  });

  it('Gmail mail_draft reply through the real connector and operation: the original\'s thread joins the draft', async () => {
    const t = await bed();
    let body: Record<string, unknown> = {};
    const raw = 'From: boss@corp.example\r\nTo: owner@corp.example\r\nSubject: hi\r\nMessage-ID: <orig@corp.example>\r\n\r\nhello\r\n';
    t.providers
      .route('gmail.googleapis.com', new RegExp(`^/gmail/v1/users/me/messages/${HEX}$`), (r) => (r.url.searchParams.get('format') === 'minimal'
        ? json(200, { id: HEX, threadId: THREAD, labelIds: ['INBOX'] })
        : json(200, { id: HEX, threadId: THREAD, raw: btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), sizeEstimate: raw.length })))
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/drafts$/, (r) => {
        body = JSON.parse(r.body) as Record<string, unknown>;
        return json(200, { id: 'r-1', message: { id: 'abcdef0123' } });
      }, 'POST');
    real();
    const r = await call(t, 'gmail', 'mail_draft', (ctx, conn, rest) => mailDraft(ctx, conn, { to: [], subject: 'Re: hi', body: 'thanks', reply: { id: encodeGmailMessageId(HEX) } }, rest));
    expect(r.draftId).toBe(encodeGmailMessageId('abcdef0123'));
    expect((body.message as Record<string, unknown>).threadId).toBe(THREAD);
  });
});

// =====================================================================================================================
// Sends

describe('sends: the core recipes after every check, and the draft for a recipient outside the allowlist', () => {
  const to = (addr: string): MailComposeArgs => ({ to: [addr], subject: 'Hello', body: 'Hi there.' });

  function graphMailbox(t: LinkedTestDeps, sendStatus = 202): { sends: () => number } {
    let sends = 0;
    t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }))
      .route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => json(201, { id: GID }), 'POST')
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/send$`), () => {
        sends++;
        return new Response(null, { status: sendStatus });
      }, 'POST');
    return { sends: () => sends };
  }

  it('graph-sendmail: draft then send, both with the call\'s abilities; sent, sentCopySaved null, the `sent` line names graph', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const mb = graphMailbox(t);
    real();
    const r = await call(t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(ALLOWED), rest));
    expect(r).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [ALLOWED] }, draftId: null, sentCopySaved: null });
    expect(mb.sends()).toBe(1);
    const writes = apiOnly(seen).filter((s) => s.method === 'POST');
    expect(writes.map((s) => s.path)).toEqual(['/v1.0/me/messages', `/v1.0/me/messages/${GID}/send`]);
    for (const s of writes) expect(s.abilities).toEqual({ write: true, send: true });
    expect(records(t.logs)).toContainEqual(expect.objectContaining({ event: 'upstream', upstream: 'graph', reason: 'sent', count: 1 }));
    // No folder listing first and no Sent copy appended (the provider files it).
    expect(apiOnly(seen).some((s) => s.path.startsWith('/v1.0/me/mailFolders?') || s.path === '/v1.0/me/mailFolders')).toBe(false);
  });

  it('gmail-send: one messages/send; sent, sentCopySaved true, the `sent` line names gmail', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/send$/, () => json(200, { id: 'abcdef0123', threadId: THREAD }), 'POST');
    real();
    const r = await call(t, 'gmail', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(ALLOWED), rest));
    expect(r).toMatchObject({ disposition: 'sent', draftId: null, sentCopySaved: true });
    const writes = apiOnly(seen).filter((s) => s.method === 'POST');
    expect(writes).toEqual([{ target: 'gmail', method: 'POST', path: '/gmail/v1/users/me/messages/send', abilities: { write: true, send: true } }]);
    expect(records(t.logs)).toContainEqual(expect.objectContaining({ event: 'upstream', upstream: 'gmail', reason: 'sent', count: 1 }));
  });

  it('a recipient outside the allowlist becomes a draft, for both providers; nothing reaches a send endpoint', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const mb = graphMailbox(t);
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/drafts$/, () => json(200, { id: 'r-1', message: { id: 'abcdef0123' } }), 'POST');
    real();
    const g = await call(t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(STRANGER), rest));
    expect(g).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted' }, draftId: encodeM365MessageId(GID), sentCopySaved: null });
    const m = await call(t, 'gmail', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(STRANGER), rest));
    expect(m).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted' }, draftId: encodeGmailMessageId('abcdef0123') });
    expect(mb.sends()).toBe(0);
    expect(apiOnly(seen).some((s) => s.path.endsWith('/send'))).toBe(false);
  });

  it('Microsoft without Mail.Send: the send switch on still drafts (draft-only for the call); no send request', async () => {
    const t = await bed({ scopes: { m365: MS_WRITE_SCOPES } });
    const seen = spyEgress(t);
    const mb = graphMailbox(t);
    real();
    const r = await call(t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(ALLOWED), rest));
    expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'draft_only' } });
    expect(mb.sends()).toBe(0);
    for (const s of apiOnly(seen).filter((x) => x.method === 'POST')) expect(s.abilities).toEqual({ write: true, send: false });
  });

  it('draft-only switched on: the send ability is off and the send drafts', async () => {
    const t = await bed({ gmail: { draftOnly: true } });
    const seen = spyEgress(t);
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/drafts$/, () => json(200, { id: 'r-1', message: { id: 'abcdef0123' } }), 'POST');
    real();
    expect(restCallAbilities(t.deps, 'mail_send', 'home')).toEqual({ write: true, send: false });
    const r = await call(t, 'gmail', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(ALLOWED), rest));
    expect(r.disposition).toBe('draft');
    expect(apiOnly(seen).some((s) => s.path.endsWith('/messages/send'))).toBe(false);
  });

  it('graph-sendmail step 2 failing with a 5xx: outcome_unknown with the Drafts hint, the send POSTed once (never retried)', async () => {
    const t = await bed();
    const mb = graphMailbox(t, 503);
    real();
    const e = await failure(() => call(t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, to(ALLOWED), rest))) as BridgeError;
    expect(e.code).toBe('outcome_unknown');
    expect(e.detail.reason).toBe('m365_write_unknown');
    // The recipe's own hint (not the iCloud Sent-copy hint), naming the message's Message-ID.
    const mid = /<[^>]+>/.exec(e.detail.hint ?? '')?.[0] ?? '';
    expect(mid).not.toBe('');
    expect(e.detail.hint).toBe(graphSendUnknownHint(mid));
    expect(mb.sends()).toBe(1);
  });

  it('ctx.send keeps every iCloud check: outside the send tool, without the quota asked, or for bytes not composed in this call → gate_mismatch, nothing sent', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    install('m365', {});
    const gate = async (run: RestMailOperation<unknown>, tool: RestMailTool = 'mail_send'): Promise<void> => {
      const e = await failure(() => call(t, 'm365', tool, run, OPEN_POLICY)) as BridgeError;
      expect([e.code, e.detail]).toEqual(['internal', { reason: 'gate_mismatch' }]);
    };
    // Not the send tool.
    await gate(async (ctx) => ctx.send({ message: ctx.compose('draft', { to: [ALLOWED], subject: 's', body: 'b' }) }), 'mail_draft');
    // The quota never asked.
    await gate(async (ctx) => {
      const m = ctx.compose('send', { to: [ALLOWED], subject: 's', body: 'b' });
      ctx.outbound({ kind: 'email', recipients: [ALLOWED] });
      return ctx.send({ message: m });
    });
    // Bytes not composed in this call.
    await gate(async (ctx) => {
      ctx.compose('send', { to: [ALLOWED], subject: 's', body: 'b' });
      await ctx.quotaAllows('send', 1);
      ctx.outbound({ kind: 'email', recipients: [ALLOWED] });
      return ctx.send({ message: { mode: 'send', bytes: new TextEncoder().encode('forged'), messageIdHeader: '<f@x>', from: MS_ADDRESS, envelopeRecipients: [ALLOWED] } });
    });
    // A thread reference on the Graph recipe (Graph never records one).
    await gate(async (ctx) => {
      const m = ctx.compose('send', { to: [ALLOWED], subject: 's', body: 'b' });
      await ctx.quotaAllows('send', 1);
      ctx.outbound({ kind: 'email', recipients: [ALLOWED] });
      return ctx.send({ message: m, threadRef: THREAD });
    });
    expect(apiOnly(seen)).toEqual([]);
  });
});

// =====================================================================================================================
// Update with moveTo through the real connectors

describe('mail_update over REST: moveTo, newLocal and the legacy ids', () => {
  it('Graph: flags PATCH then the move, the moved id from the answer; Gmail: one modify, the id itself', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    const MOVED = 'AAMkMOVEDAAA';
    t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/inbox$/, () => json(200, { id: 'AQMkInbox', displayName: 'Inbox' }))
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}$`), () => json(200, { id: GID }), 'PATCH')
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/move$`), () => json(201, { id: MOVED }), 'POST')
      .route('gmail.googleapis.com', new RegExp(`^/gmail/v1/users/me/messages/${HEX}/modify$`), () => json(200, { id: HEX, labelIds: ['INBOX'] }), 'POST');
    real();
    const g = await call(t, 'm365', 'mail_update', (ctx, conn, rest) => runMailUpdate(ctx, conn, {
      refs: [{ id: encodeM365MessageId(GID) }], markRead: true, moveTo: 'inbox', trash: false, remove: false,
    }, rest));
    expect(g.results).toEqual([{ id: encodeM365MessageId(GID), ok: true, newId: encodeM365MessageId(MOVED), error: null }]);
    const m = await call(t, 'gmail', 'mail_update', (ctx, conn, rest) => runMailUpdate(ctx, conn, {
      refs: [{ id: encodeGmailMessageId(HEX) }], flagged: true, trash: false, remove: false,
    }, rest));
    expect(m.results).toEqual([{ id: encodeGmailMessageId(HEX), ok: true, newId: encodeGmailMessageId(HEX), error: null }]);
    for (const s of apiOnly(seen).filter((x) => x.method !== 'GET')) expect(s.abilities).toEqual({ write: true, send: false });
  });
});

// =====================================================================================================================
// S2 review fixes C-1, C-2 and C-4, through the REAL runRestMailCall, vault, egress, handles and inspectors

/** In OUTBOUND_ALLOWLIST of the test environment, as ALLOWED is: a Bcc recipient the gate sends to. */
const BCC = 'owner@icloud.com';
const HEX_OTHER = '18c2f0a1b2c3d4e6';
const GID_OTHER = 'AAMkOTHERMESSAGE';
const b64ToText = (s: string): string => new TextDecoder().decode(Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0)));
const b64urlToText = (s: string): string => b64ToText(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
/** The closed rules of the handles' refusal lines in a call's log. */
const refusalRules = (lines: readonly string[]): unknown[] => records(lines).filter((l) => l.event === 'upstream' && l.code !== undefined).map((l) => l.reason);
const nonGet = (seen: readonly Seen[]): Seen[] => apiOnly(seen).filter((s) => s.method !== 'GET');

describe('C-1: a Bcc recipient the gate approved is a recipient of a REST send (both recipes take the recipients from the headers)', () => {
  const req: MailComposeArgs = { to: [ALLOWED], bcc: [BCC], subject: 'Blind', body: 'Copy for you.' };

  it('graph-sendmail: the MIME of step 1 carries Bcc with exactly the Bcc part of the gate\'s recipients, and is no draft form', async () => {
    const t = await bed();
    let posted = '';
    t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, (r) => { posted = r.body; return json(201, { id: GID }); }, 'POST')
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/send$`), () => new Response(null, { status: 202 }), 'POST');
    real();
    const r = await call(t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, req, rest));
    expect(r.disposition).toBe('sent');
    expect([...(r.gate as { recipients: string[] }).recipients].sort()).toEqual([ALLOWED, BCC].sort());
    const mime = b64ToText(posted);
    expect(mime).toMatch(/^To: friend@example\.org\r$/m);
    expect(mime).toMatch(/^Bcc: owner@icloud\.com\r$/m);
    expect(mime).not.toContain('X-Generated-By');
  });

  it('gmail-send: the raw message sent carries Bcc with exactly the Bcc part of the gate\'s recipients', async () => {
    const t = await bed();
    let raw = '';
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/send$/, (r) => {
      raw = (JSON.parse(r.body) as { raw: string }).raw;
      return json(200, { id: 'abcdef0123', threadId: THREAD });
    }, 'POST');
    real();
    const r = await call(t, 'gmail', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, req, rest));
    expect(r.disposition).toBe('sent');
    expect([...(r.gate as { recipients: string[] }).recipients].sort()).toEqual([ALLOWED, BCC].sort());
    const mime = b64urlToText(raw);
    expect(mime).toMatch(/^Bcc: owner@icloud\.com\r$/m);
    expect(mime).not.toContain('X-Generated-By');
  });

  it('the send form with its Bcc never passes as a draft: a connector that posts it on the draft route is refused before any request', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    install('m365', { saveDraft: async (h, m) => h.http({ route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: draftMimeBody((m as { bytes: Uint8Array }).bytes) }) });
    const e = await failure(() => call(t, 'm365', 'mail_send', async (ctx, conn) => {
      const sendForm = ctx.compose('send', { to: req.to, bcc: req.bcc, subject: req.subject, body: req.body });
      expect(new TextDecoder().decode(sendForm.bytes)).toContain('Bcc: owner@icloud.com');
      return conn.saveDraft!(sendForm, { container: { local: 'wk:drafts' as never } });
    })) as BridgeError;
    expect(e.code).toBe('internal');
    expect(refusalRules(t.logs)).toContain('body_mismatch');
    expect(nonGet(seen)).toEqual([]);
  });
});

describe('C-2: inside a write call, a write route only from update or saveDraft, and only the tool\'s own routes', () => {
  /** A hostile write each provider's connector could attempt: a move to Trash (Graph), an archive (Gmail). */
  const UPDATE_ROUTE: Readonly<Record<P, { route: string; method: 'POST'; path: string; body: string }>> = {
    m365: { route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${GID}/move`, body: '{"destinationId":"deleteditems"}' },
    gmail: { route: 'message-modify', method: 'POST', path: `/gmail/v1/users/me/messages/${HEX}/modify`, body: '{"removeLabelIds":["INBOX"]}' },
  };
  const FLAG_ROUTE: Readonly<Record<P, { route: string; method: 'POST' | 'PATCH'; path: string; body?: string }>> = {
    m365: { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${GID}`, body: '{"isRead":true}' },
    gmail: { route: 'message-trash', method: 'POST', path: `/gmail/v1/users/me/messages/${HEX}/trash` },
  };
  const DRAFT_ROUTE = (p: P): { route: string; method: 'POST'; path: string; body: string } => (p === 'm365'
    ? { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: draftMimeBody(new TextEncoder().encode('Subject: x\r\n\r\nx\r\n')) }
    : { route: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', body: draftBody(new TextEncoder().encode('Subject: x\r\n\r\nx\r\n'), null) });
  const id = (p: P): never => (p === 'm365' ? GID : HEX) as never;
  const READ_METHODS = ['fetchMessage', 'threadRef', 'resolveContainer'] as const;
  const invoke = (p: P, m: (typeof READ_METHODS)[number]): RestMailOperation<unknown> => async (_ctx, conn) => {
    if (m === 'fetchMessage') return conn.fetchMessage(id(p), { mode: 'get' });
    if (m === 'threadRef') return conn.threadRef!(id(p));
    return conn.resolveContainer({ role: 'trash' });
  };

  for (const p of PROVIDERS) {
    it(`${p}: a read method (fetchMessage, threadRef, resolveContainer) that writes is refused in every write tool (write_gate_closed), no request made`, async () => {
      const t = await bed();
      const seen = spyEgress(t);
      for (const tool of REST_WRITE_TOOLS) {
        // The write route the tool itself may use, so the refusal is the gate's, not the route set's.
        const write = tool === 'mail_update' ? UPDATE_ROUTE[p] : DRAFT_ROUTE(p);
        for (const m of READ_METHODS) {
          install(p, { [m]: async (h: H) => h.http(write) } as StubImpl);
          const before = t.logs.length;
          const e = await failure(() => call(t, p, tool, invoke(p, m), OPEN_POLICY)) as BridgeError;
          expect([e.code, e.detail.reason], `${tool} ${m}`).toEqual(['internal', 'route_refused']);
          expect(refusalRules(t.logs.slice(before)), `${tool} ${m}`).toEqual(['write_gate_closed']);
        }
      }
      expect(nonGet(seen)).toEqual([]);
    });

    it(`${p}: mail_send and mail_draft cannot reach the flag, move, modify or trash routes, even from saveDraft (write_route_not_allowed)`, async () => {
      const t = await bed();
      const seen = spyEgress(t);
      for (const tool of ['mail_send', 'mail_draft'] as const) {
        for (const write of [UPDATE_ROUTE[p], FLAG_ROUTE[p]]) {
          install(p, { saveDraft: async (h: H) => h.http(write) });
          const before = t.logs.length;
          const e = await failure(() => call(t, p, tool, async (ctx, conn) => conn.saveDraft!(ctx.compose('draft', { to: [ALLOWED], subject: 's', body: 'b' }), { container: { local: 'wk:drafts' as never } }), OPEN_POLICY)) as BridgeError;
          expect([e.code, e.detail.reason], `${tool} ${write.route}`).toEqual(['internal', 'route_refused']);
          expect(refusalRules(t.logs.slice(before)), `${tool} ${write.route}`).toEqual(['write_route_not_allowed']);
        }
      }
      expect(nonGet(seen)).toEqual([]);
    });

    it(`${p}: mail_update cannot reach draft-create, even from update (write_route_not_allowed)`, async () => {
      const t = await bed();
      const seen = spyEgress(t);
      install(p, { update: async (h: H) => h.http(DRAFT_ROUTE(p)) });
      const before = t.logs.length;
      const e = await failure(() => call(t, p, 'mail_update', async (_ctx, conn) => conn.update!([id(p)], { markRead: true }), OPEN_POLICY)) as BridgeError;
      expect([e.code, e.detail.reason]).toEqual(['internal', 'route_refused']);
      expect(refusalRules(t.logs.slice(before))).toEqual(['write_route_not_allowed']);
      expect(nonGet(seen)).toEqual([]);
    });
  }

  it('the per-tool sets name only write routes of the declarations, and every write route belongs to exactly one tool family', () => {
    for (const [id2, decl] of [['graph-mail', graphMail as ConnectorManifestDecl], ['gmail-mail', gmailMail as ConnectorManifestDecl]] as const) {
      const writes = (decl.egress.http ?? []).flatMap((e) => e.routes).filter((r) => r.class === 'write').map((r) => r.name).sort();
      const sets = REST_WRITE_ROUTES[id2];
      expect([...sets.mail_update, ...sets.mail_draft].sort(), id2).toEqual(writes);
      expect(sets.mail_send, id2).toEqual(sets.mail_draft);
      expect(sets.mail_draft, id2).toEqual(['draft-create']);
      for (const tool of REST_WRITE_TOOLS) expect(restWriteRoutes(id2, tool), `${id2} ${tool}`).toEqual(sets[tool as 'mail_update']);
      for (const tool of REST_READ_TOOLS) expect(restWriteRoutes(id2, tool), `${id2} ${tool}`).toEqual([]);
      expect(Object.isFrozen(sets)).toBe(true);
    }
    expect(restWriteRoutes('icloud-mail', 'mail_update')).toEqual([]);
  });
});

describe('C-4: the update inspectors accept only the messages and the destination the category recorded for this call', () => {
  const folder = (local: string, name: string, kind: 'folder' | 'label'): Record<string, unknown> => ({
    local, name, fullName: name, path: [name], kind, role: null, roleHints: [], selectable: true, messages: null, unseen: null,
  });
  const PROJECTS = 'AQMkProjects01';
  const HIDDEN = 'AQMkRecoverableItemsDeletions01';
  const moveOf = (gid: string, dest: string) => ({ route: 'message-move', method: 'POST' as const, path: `/v1.0/me/messages/${gid}/move`, body: JSON.stringify({ destinationId: dest }) });
  const done = (local: string) => ({ results: [{ local, ok: true, newLocal: local, error: null }], firstFatal: null });

  it('Graph: a move of the recorded message into the recorded folder passes; into a hidden folder, Outbox by id, or of another message is refused', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/move$`), () => json(201, { id: GID }), 'POST');
    const run = async (write: ReturnType<typeof moveOf>, change: Record<string, unknown> = { moveTo: 'Projects' }): Promise<unknown> => {
      install('m365', {
        resolveContainer: async () => folder(`id:${PROJECTS}`, 'Projects', 'folder'),
        update: async (h: H) => { await h.http(write); return done(GID); },
      });
      return call(t, 'm365', 'mail_update', (ctx, conn, rest) => runMailUpdate(ctx, conn, { refs: [{ id: encodeM365MessageId(GID) }], trash: false, remove: false, ...change }, rest), OPEN_POLICY);
    };
    await expect(run(moveOf(GID, PROJECTS))).resolves.toMatchObject({ results: [{ ok: true }] });
    expect(nonGet(seen)).toHaveLength(1);
    for (const [label, write, rule] of [
      ['a hidden folder by id', moveOf(GID, HIDDEN), 'forbidden_destination'],
      ['Outbox by id', moveOf(GID, 'AQMkOutboxFolder02'), 'forbidden_destination'],
      ['a well-known name the category did not resolve', moveOf(GID, 'junkemail'), 'forbidden_destination'],
      ['another message', moveOf(GID_OTHER, PROJECTS), 'forbidden_field'],
    ] as const) {
      const before = t.logs.length;
      const e = await failure(() => run(write)) as BridgeError;
      expect(e.code, label).toBe('internal');
      expect(refusalRules(t.logs.slice(before)), label).toEqual([rule]);
    }
    // A flag change records the message and no destination: the connector cannot move it anywhere.
    const before = t.logs.length;
    const e = await failure(() => run(moveOf(GID, 'deleteditems'), { flagged: true })) as BridgeError;
    expect(e.code).toBe('internal');
    expect(refusalRules(t.logs.slice(before))).toEqual(['forbidden_destination']);
    expect(nonGet(seen)).toHaveLength(1);
  });

  it('Gmail: the recorded label and message pass; another label, a trash the category did not resolve, or another message are refused', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('gmail.googleapis.com', new RegExp(`^/gmail/v1/users/me/messages/${HEX}/modify$`), () => json(200, { id: HEX, labelIds: ['Label_7'] }), 'POST');
    const modify = (hex: string, add: string[]) => ({ route: 'message-modify', method: 'POST' as const, path: `/gmail/v1/users/me/messages/${hex}/modify`, body: JSON.stringify({ addLabelIds: add, removeLabelIds: ['INBOX'] }) });
    const run = async (write: { route: string; method: 'POST'; path: string; body?: string }): Promise<unknown> => {
      install('gmail', {
        resolveContainer: async () => folder('Label_7', 'Clients', 'label'),
        update: async (h: H) => { await h.http(write); return done(HEX); },
      });
      return call(t, 'gmail', 'mail_update', (ctx, conn, rest) => runMailUpdate(ctx, conn, { refs: [{ id: encodeGmailMessageId(HEX) }], moveTo: 'Clients', trash: false, remove: false }, rest), OPEN_POLICY);
    };
    await expect(run(modify(HEX, ['Label_7']))).resolves.toMatchObject({ results: [{ ok: true }] });
    for (const [label, write, rule] of [
      ['another label', modify(HEX, ['Label_9']), 'forbidden_destination'],
      ['a trash the category did not resolve', { route: 'message-trash', method: 'POST' as const, path: `/gmail/v1/users/me/messages/${HEX}/trash` }, 'forbidden_destination'],
      ['another message', modify(HEX_OTHER, ['Label_7']), 'forbidden_field'],
    ] as const) {
      const before = t.logs.length;
      const e = await failure(() => run(write)) as BridgeError;
      expect(e.code, label).toBe('internal');
      expect(refusalRules(t.logs.slice(before)), label).toEqual([rule]);
    }
    expect(nonGet(seen)).toHaveLength(1);
  });

  it('ruling 1, fail closed: a REST write call whose category recorded NO targets is refused at the inspector, nothing is sent', async () => {
    const t = await bed();
    const seen = spyEgress(t);
    t.providers.route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}$`), () => json(200, { id: GID }), 'PATCH');
    t.providers.route('gmail.googleapis.com', new RegExp(`^/gmail/v1/users/me/messages/${HEX}/trash$`), () => json(200, { id: HEX }), 'POST');
    const writes = [
      ['m365', { route: 'message-flags', method: 'PATCH' as const, path: `/v1.0/me/messages/${GID}`, body: '{"isRead":true}' }, GID],
      ['m365', moveOf(GID, PROJECTS), GID],
      ['gmail', { route: 'message-modify', method: 'POST' as const, path: `/gmail/v1/users/me/messages/${HEX}/modify`, body: '{"removeLabelIds":["UNREAD"]}' }, HEX],
      ['gmail', { route: 'message-trash', method: 'POST' as const, path: `/gmail/v1/users/me/messages/${HEX}/trash` }, HEX],
    ] as const;
    for (const [account, write, id] of writes) {
      install(account, { update: async (h: H) => { await h.http(write); return done(id); } });
      const before = t.logs.length;
      // The category step is skipped: the checked connector's update is called directly, so ctx.recordWriteTargets never ran.
      const e = await failure(() => call(t, account, 'mail_update', async (_ctx, conn) => conn.update!([id as never], { markRead: true }), OPEN_POLICY)) as BridgeError;
      expect([e.code, e.detail.reason], write.route).toEqual(['internal', 'inspector_refused']);
      expect(refusalRules(t.logs.slice(before)), write.route).toEqual(['forbidden_field']);
    }
    expect(nonGet(seen)).toEqual([]);
  });

  it('ctx.recordWriteTargets: a write call only; malformed or oversized input is internal{gate_mismatch}', async () => {
    const t = await bed();
    install('m365', {});
    const read = await failure(() => call(t, 'm365', 'mail_get', async (ctx) => ctx.recordWriteTargets!({ messages: [GID], destination: null }))) as BridgeError;
    expect([read.code, read.detail]).toEqual(['internal', { reason: 'read_session' }]);
    for (const bad of [null, { messages: 'x', destination: null }, { messages: [GID] }, { messages: [GID], destination: 7 }, { messages: Array(51).fill(GID), destination: null }]) {
      const e = await failure(() => call(t, 'm365', 'mail_update', async (ctx) => ctx.recordWriteTargets!(bad as never), OPEN_POLICY)) as BridgeError;
      expect([e.code, e.detail], JSON.stringify(bad)).toEqual(['internal', { reason: 'gate_mismatch' }]);
    }
    await expect(call(t, 'm365', 'mail_update', async (ctx) => ctx.recordWriteTargets!({ messages: [GID], destination: 'wk:inbox' }), OPEN_POLICY)).resolves.toBeUndefined();
  });
});

// =====================================================================================================================
// The recorder

describe('httpCoreErrors: the recorder', () => {
  const SIGN_IN = `${PROVIDER_NAMES.m365} sign-in is temporarily unavailable; retry later.`;

  it('wrap: a BridgeError the function rejects with (or throws) is frozen, recorded by identity and rethrown as the same object; a result passes unchanged', async () => {
    const rec = httpCoreErrors();
    const e = new BridgeError('upstream_unavailable', { reason: 'linked_token', hint: SIGN_IN });
    const f = rec.wrap(async (x: number): Promise<number> => { if (x === 0) throw e; return x * 2; });
    expect(await f(21)).toBe(42);
    expect(await failure(() => f(0))).toBe(e);
    expect(Object.isFrozen(e)).toBe(true);
    expect(Object.isFrozen(e.detail)).toBe(true);
    expect(rec.coreError(e)).toBe(e);
    const sync = new BridgeError('internal');
    const g = rec.wrap((() => { throw sync; }) as () => Promise<never>);
    expect(await failure(() => g())).toBe(sync);
    expect(rec.coreError(sync)).toBe(sync);
    expect(() => rec.wrap('x' as never)).toThrow(BridgeError);
  });

  it('refuses to vouch for anything but a BridgeError with an own ErrorCode and a plain detail of strings and finite numbers (left unfrozen)', async () => {
    class Sub extends BridgeError {}
    const withIds = new BridgeError('outcome_unknown', { ids: ['a'] });
    const accessorDetail = new BridgeError('internal');
    Object.defineProperty(accessorDetail, 'detail', { get: () => ({}), configurable: true });
    const getterInDetail = new BridgeError('internal', {});
    Object.defineProperty(getterInDetail.detail, 'reason', { get: () => 'x', enumerable: true });
    const symbolKey = new BridgeError('internal', {});
    (symbolKey.detail as Record<symbol, unknown>)[Symbol('k')] = 1;
    const classDetail = new BridgeError('internal', new (class D {})() as never);
    const notACode = new BridgeError('bogus' as never);
    const nan = new BridgeError('too_large', { limit: Number.NaN });
    const forged = Object.create(BridgeError.prototype) as object;
    for (const x of [new TypeError('t'), new Sub('internal'), withIds, accessorDetail, getterInDetail, symbolKey, classDetail, notACode, nan, forged, 'string', 42, null]) {
      const rec = httpCoreErrors();
      rec.record(x as BridgeError);
      await failure(() => rec.wrap(async () => { throw x; })());
      expect(rec.coreError(x)).toBeUndefined();
      if (typeof x === 'object' && x !== null) expect(Object.isFrozen(x)).toBe(false);
    }
  });

  it('coreError vouches by identity, never by structure; another recorder never vouches for this one\'s errors; end() stops recording', () => {
    const rec = httpCoreErrors();
    const e = new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint: relinkHint('gmail') });
    rec.record(e);
    expect(rec.coreError(e)).toBe(e);
    expect(rec.coreError(new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint: relinkHint('gmail') }))).toBeUndefined();
    expect(httpCoreErrors().coreError(e)).toBeUndefined();
    rec.end();
    const after = new BridgeError('internal', { reason: 'session_closed' });
    rec.record(after);
    expect(rec.coreError(after)).toBeUndefined();
    expect(rec.coreError(e)).toBe(e);
  });
});

// =====================================================================================================================
// The detail rules of vouched errors

describe('the detail rules of vouched errors (VAULT_HINTS, withinLinkedDetailRules, linkedCoreDetailRules)', () => {
  it('VAULT_HINTS is closed: per provider the relink, sign-in unavailable, sign in again and not-linked hints and every write-status hint, each once', () => {
    expect(Object.isFrozen(VAULT_HINTS)).toBe(true);
    expect(new Set(VAULT_HINTS).size).toBe(VAULT_HINTS.length);
    const expected = new Set<string>();
    for (const p of PROVIDERS) {
      expected.add(relinkHint(p));
      expected.add(`${PROVIDER_NAMES[p]} sign-in is temporarily unavailable; retry later.`);
      expected.add(signInAgainHint(p));
      expected.add(notLinkedHint(p));
      // S2 fix pass B-2: the app-credentials hint (providers.ts appCredentialsHint; tied in test/unit/gateway/oauth/providers.test.ts).
      expected.add(`${PROVIDER_NAMES[p]} refused this app's client id or secret. The owner must check the app on the owner page (Provider apps): the secret may have expired, or the wrong value was pasted.`);
      const res = (s: number, body = '') => ({ status: s, headers: new Headers(), bytes: new TextEncoder().encode(body) });
      for (const [s, body] of [[400, ''], [401, ''], [403, '{"error":{"code":"ErrorAccessDenied"}}'], [403, '{"error":{"errors":[{"reason":"domainPolicy"}]}}'], [403, ''], [500, '']] as const) {
        const hint = writeStatusError(p, s === 500 ? 'PATCH' : 'POST', '/', res(s, body)).detail.hint;
        if (hint !== undefined) expected.add(hint);
      }
    }
    expect([...VAULT_HINTS].sort()).toEqual([...expected].sort());
  });

  it('keep a hint only when it is one of the list given, and the two token-answer reasons only for too_large; otherwise the iCloud rules', () => {
    for (const hint of VAULT_HINTS) {
      expect(withinLinkedDetailRules(new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint }), VAULT_HINTS)).toBe(true);
      expect(linkedCoreDetailRules(new BridgeError('upstream_unavailable', { reason: 'linked_token', hint }))).toBe(true);
      expect(withinLinkedDetailRules(new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint }), [])).toBe(false);
    }
    for (const hint of [...LINKED_HINTS.filter((h) => !VAULT_HINTS.includes(h)), '', 'The owner must link the account again.', `${VAULT_HINTS[0]} `]) {
      expect(linkedCoreDetailRules(new BridgeError('upstream_unavailable', { reason: 'linked_token', hint }))).toBe(false);
    }
    for (const reason of ['m365-token_response', 'google-token_response']) {
      expect(linkedCoreDetailRules(new BridgeError('too_large', { reason }))).toBe(true);
      expect(linkedCoreDetailRules(new BridgeError('upstream_unavailable', { reason }))).toBe(false);
    }
    for (const reason of ['graph-token_response', 'ms-token_response', 'evil-reason']) expect(linkedCoreDetailRules(new BridgeError('too_large', { reason }))).toBe(false);
    // The write-path reasons the vault and egress raise are plain snake_case reasons.
    for (const reason of ['m365_write_unknown', 'gmail_write_unknown', 'gmail_send_limit', 'admin_blocked', 'insufficient_scope', 'consent_required', 'linked_ability', 'linked_request']) {
      expect(linkedCoreDetailRules(new BridgeError('internal', { reason }))).toBe(true);
    }
    expect(linkedCoreDetailRules(new BridgeError('outcome_unknown', { ids: ['x'] }))).toBe(false);
    expect(linkedCoreDetailRules(new TypeError('not a bridge error'))).toBe(true);
  });

  it('the factory\'s optional input: without it a vouched hint is dropped (core_error_detail_dropped); with linkedCoreDetailRules the very object passes', async () => {
    const lines: string[] = [];
    const log = createLogger((l) => lines.push(l));
    const rec = httpCoreErrors();
    const e = new BridgeError('disabled', { reason: 'insufficient_scope', hint: signInAgainHint('m365') });
    rec.record(e);
    const connector = {
      listContainers: async () => { throw e; }, resolveContainer: async () => { throw e; }, search: async () => { throw e; }, fetchMessage: async () => { throw e; },
    };
    const build = (rules?: (x: unknown) => boolean) => checkedMailConnector({
      connector, methods: MAIL_CONNECTOR_METHODS, decl: graphMail, kind: 'read', baseCapabilities: graphMail.baseCapabilities.slice(), log,
      correlationId: CID, tool: 'mail_list_folders', coreError: rec.coreError, writes: createWriteGate(), ...(rules !== undefined ? { coreDetailRules: rules } : {}),
    });
    const dropped = await failure(() => build().conn.listContainers());
    expect(dropped).not.toBe(e);
    expect(toToolError(dropped, CID).error).toMatchObject({ reason: 'insufficient_scope', code: 'disabled' });
    lines.length = 0;
    expect(await failure(() => build(linkedCoreDetailRules).conn.listContainers())).toBe(e);
    expect(lines).toEqual([]);
  });
});
