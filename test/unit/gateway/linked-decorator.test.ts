// The observe-mode decorator (src/gateway/checked-egress.ts) writes nothing for REST mail requests made through the
// enforcing path. In production the tool layer hands every entry a view of `deps` whose egress is the decorator around
// the real egress; the REST entry passes those deps to openRestMailVault and runRestMailCall, so every Graph and Gmail
// request still passes the decorator, AFTER the enforcing handle has checked it against the same declaration. Over
// scripted providers (test/unit/gateway/oauth/helpers.ts), with the real egress, vault, handles and connectors:
//  - every read request reaches the decorator and produces no observation line;
//  - every write request (S2: a connector's POST or PATCH, the core's send recipe) reaches the decorator, passes through
//    untouched and produces no line (the decorator ignores bearer writes);
//  - a request the checker refuses never reaches the decorator at all, and the call fails internal{route_refused};
//  - the decorator in this wiring is live (the checks above are not vacuous): a GET no declared route accepts, handed to
//    the very decorator the call used, is observed (route_unmatched).
import { afterEach, describe, expect, it } from 'vitest';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { gmailMailConnector } from '../../../src/connectors/gmail-mail/index';
import { graphMailConnector } from '../../../src/connectors/graph-mail/index';
import { withSettings } from '../../../src/core/config';
import type { ServiceContext } from '../../../src/core/context';
import type { Egress, LinkedHttpRequest } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import type { MailConnector } from '../../../src/categories/mail/dto';
import { mailDraft, mailSend } from '../../../src/categories/mail/ops/compose';
import {
  __setMailConnectorsForTest, openRestMailVault, REST_WRITE_TOOLS, type RestMailOperation, type RestMailTool, runRestMailCall,
} from '../../../src/gateway/call-context';
import { checkedEgress, OBSERVATION_CODES } from '../../../src/gateway/checked-egress';
import type { AnyConnectorManifest, CallPolicy, ConnectorHandles } from '../../../src/gateway/contract';
import { defineConnector } from '../../../src/gateway/kit';
import { forgetAccessTokens } from '../../../src/gateway/oauth/access';
import { loadSettings } from '../../../src/settings/store';
import { G_APP, json, linkedDeps, type LinkedTestDeps, MS_APP, panelAccount, seedAppSecret, seedLink, seedSettings } from './oauth/helpers';

afterEach(() => __setMailConnectorsForTest(null));

const CID = 'cid-decorator-0001';
type P = 'm365' | 'gmail';
const ACCOUNT: Readonly<Record<P, string>> = { m365: 'work', gmail: 'home' };
const GID = 'AAMkAGI2THVSAAA';

interface Bed { readonly t: LinkedTestDeps; readonly reached: string[]; readonly decorator: Egress }

/** Two panel accounts signed in; the request's deps get the decorator around the real egress, behind a spy noting what
 *  reaches the decorator ('<method> <target> <path>'). */
async function bed(): Promise<Bed> {
  forgetAccessTokens();
  const t = linkedDeps({ env: { PANEL_SETTINGS: 'on' } });
  await seedAppSecret(t.env, t.state, MS_APP);
  await seedAppSecret(t.env, t.state, G_APP);
  await seedSettings(t.state, [MS_APP, G_APP], [panelAccount('work', 'ms'), panelAccount('home', 'google')]);
  await seedLink(t.env, t.state, 'work', MS_APP);
  await seedLink(t.env, t.state, 'home', G_APP);
  t.deps.cfg = withSettings(t.deps.cfg, await loadSettings(t.deps, CID));
  const decorator = checkedEgress(t.deps.egress, { log: t.log, publicHostname: t.cfg.hostname });
  const reached: string[] = [];
  t.deps.egress = {
    openTcp: (s, ms) => decorator.openTcp(s, ms),
    davFetch: (r) => decorator.davFetch(r),
    linkedFetch: (r: LinkedHttpRequest) => {
      reached.push(`${r.method ?? 'GET'} ${r.target} ${r.path}`);
      return decorator.linkedFetch(r);
    },
  };
  return { t, reached, decorator };
}

function sctxOf(t: LinkedTestDeps): ServiceContext {
  return { correlationId: CID, deadlineAt: Date.now() + 120_000, signal: new AbortController().signal, log: t.log };
}

async function call<T>(t: LinkedTestDeps, p: P, tool: RestMailTool, fn: RestMailOperation<T>): Promise<T> {
  const sctx = sctxOf(t);
  const api = await openRestMailVault(t.deps, sctx, tool, ACCOUNT[p]);
  const policy = REST_WRITE_TOOLS.includes(tool) ? requireBindingPolicy(t.deps, 'mail', ACCOUNT[p]) as unknown as CallPolicy : undefined;
  return runRestMailCall(t.deps, sctx, { tool, account: ACCOUNT[p], api, ...(policy !== undefined ? { policy } : {}) }, fn);
}

const observations = (t: LinkedTestDeps): Record<string, unknown>[] => t.logs
  .map((l) => JSON.parse(l) as Record<string, unknown>)
  .filter((r) => typeof r.reason === 'string' && (OBSERVATION_CODES as readonly string[]).includes(r.reason));

function realConnectors(): void {
  __setMailConnectorsForTest({ 'graph-mail': graphMailConnector as AnyConnectorManifest, 'gmail-mail': gmailMailConnector as AnyConnectorManifest });
}

describe('the observe-mode decorator over the REST call path', () => {
  it('reads: every request reaches the decorator and none is observed', async () => {
    const b = await bed();
    b.t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }))
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [{ id: 'INBOX', name: 'INBOX', type: 'system' }] }));
    realConnectors();
    await call(b.t, 'm365', 'mail_search', (_ctx, conn) => conn.resolveContainer({ role: 'drafts' }));
    await call(b.t, 'gmail', 'mail_search', (_ctx, conn) => conn.resolveContainer({ ref: 'INBOX', field: 'folder' }));
    const api = b.reached.filter((r) => / (graph|gmail) /.test(r));
    expect(api.some((r) => r.startsWith('GET graph /v1.0/me/mailFolders/drafts'))).toBe(true);
    expect(observations(b.t)).toEqual([]);
  });

  it('writes: a connector\'s draft POST and the core\'s send recipe reach the decorator, pass through, and are never observed', async () => {
    const b = await bed();
    let sent = 0;
    b.t.providers
      .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }))
      .route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => json(201, { id: GID }), 'POST')
      .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/send$`), () => { sent++; return new Response(null, { status: 202 }); }, 'POST')
      .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/send$/, () => json(200, { id: 'abcdef0123' }), 'POST');
    realConnectors();
    const draft = await call(b.t, 'm365', 'mail_draft', (ctx, conn, rest) => mailDraft(ctx, conn, { to: ['stranger@example.net'], subject: 'S', body: 'B' }, rest));
    expect(draft.draftId).not.toBeNull();
    const g = await call(b.t, 'm365', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, { to: ['friend@example.org'], subject: 'S', body: 'B' }, rest));
    expect(g.disposition).toBe('sent');
    expect(sent).toBe(1);
    const m = await call(b.t, 'gmail', 'mail_send', (ctx, conn, rest) => mailSend(ctx, conn, { to: ['friend@example.org'], subject: 'S', body: 'B' }, rest));
    expect(m.disposition).toBe('sent');
    expect(b.reached).toEqual(expect.arrayContaining([
      'POST graph /v1.0/me/messages', `POST graph /v1.0/me/messages/${GID}/send`, 'POST gmail /gmail/v1/users/me/messages/send',
    ]));
    expect(observations(b.t)).toEqual([]);
  });

  it('a request the checker refuses never reaches the decorator; the call fails internal{route_refused}', async () => {
    const b = await bed();
    type H = ConnectorHandles<unknown>;
    const create = (h: H): MailConnector => ({
      listContainers: async () => {
        await h.http({ route: 'folders', method: 'GET', path: '/v1.0/me/contacts' });
        return [];
      },
      resolveContainer: async () => { throw new Error('unused'); },
      search: async () => { throw new Error('unused'); },
      fetchMessage: async () => { throw new Error('unused'); },
    }) as unknown as MailConnector;
    __setMailConnectorsForTest({ 'graph-mail': defineConnector(graphMail, { capabilities: async () => graphMail.baseCapabilities.slice(), create: (h) => create(h as H) }) as AnyConnectorManifest });
    const e = await call(b.t, 'm365', 'mail_list_folders', (_ctx, conn) => conn.listContainers()).then(() => null, (x: unknown) => x);
    expect(e).toBeInstanceOf(BridgeError);
    expect([(e as BridgeError).code, (e as BridgeError).detail.reason]).toEqual(['internal', 'route_refused']);
    expect(b.reached).toEqual([]);
    expect(observations(b.t)).toEqual([]);
    expect(gmailMail.id).toBe('gmail-mail');
  });

  it('the decorator in this wiring is live: a GET no declared route accepts, handed to it, is observed', async () => {
    const b = await bed();
    void b.decorator.linkedFetch({ target: 'graph', path: '/v1.0/me/contacts', bearer: 'tok-0123456789', timeoutMs: 1, maxResponseBytes: 65_536 }).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 0));
    expect(observations(b.t)).toEqual([expect.objectContaining({ connector: 'graph-mail', reason: 'route_unmatched', method: 'GET' })]);
  });
});
