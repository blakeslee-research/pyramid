// The S3 scope matrix slice (plan proof item 5): mail_send {shown, hidden} × preset {none, fixed `to`, fixed `to` with `cc`
// and `bcc` removed, fixed `account`} × switches {send on, send off, draft-only} × allowlist {the recipient on it, not on it},
// over one Microsoft and one Google account through the scripted providers (the REAL vault, egress, connectors and
// recipes), and over iCloud through the entry seam. Each against an independent statement of the rule:
//  - LISTING: mail_send is listed iff not hidden and the account's send op is on (draft-only keeps it); a preset is listed iff
//    the account's send op is on (the base's hidden flag ignored) and a fixed account is that account;
//  - CALLABILITY: an unlisted name is the library's unknown tool and nothing leaves the Worker;
//  - OUTCOME: sent exactly when every recipient is on the allowlist and the account is not draft-only; else a draft;
//  - ABILITIES: the per-call abilities the egress receives for a preset call equal those of the base called directly with
//    the merged input, and restCallAbilities' (the base's), request for request.
// Tests that store settings in a fresh fake state call resetSettingsCache (the store's head cache is keyed by revision).
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { withSettings } from '../../../src/core/config';
import type { Egress, LinkedHttpRequest } from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { secretRefOf } from '../../../src/core/secrets';
import { restCallAbilities } from '../../../src/gateway/call-context';
import { forgetAccessTokens, type VaultAbilities } from '../../../src/gateway/oauth/access';
import { toolSurface } from '../../../src/gateway/surface';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import type { AccountSwitches, PanelAccount } from '../../../src/settings/doc';
import { loadSettings, resetSettingsCache } from '../../../src/settings/store';
import { parseToolsItems, toolsViewOf, type BuiltinOverride, type BuiltinToolName, type PresetDef, type ToolsView } from '../../../src/settings/tools-doc';
import { harness, readRpc, resetSeam, type ToolResult } from '../mcp/helpers';
import { G_APP, json, linkedDeps, MS_APP, panelAccount, seedAppSecret, seedLink, type LinkedTestDeps } from './oauth/helpers';

afterEach(() => resetSeam());
beforeEach(() => forgetAccessTokens());

// ----- the dimensions -----

type Sw = 'send on' | 'send off' | 'draft-only';
type PresetKind = 'none' | 'fixed to' | 'fixed to, cc and bcc removed' | 'fixed account';
const SWITCHES: readonly Sw[] = ['send on', 'send off', 'draft-only'];
const PRESET_KINDS: readonly PresetKind[] = ['none', 'fixed to', 'fixed to, cc and bcc removed', 'fixed account'];
/** In OUTBOUND_ALLOWLIST of the test environment (test/fakes/test-deps.ts). */
const ALLOWED = 'friend@example.org';
const STRANGER = 'stranger@example.net';
const PRESET = 'send_preset';

type P = 'm365' | 'gmail';
const ACCOUNT: Readonly<Record<P, string>> = { m365: 'work', gmail: 'home' };
const GID = 'AAMkAGI2THVSAAA';

function switchesOf(sw: Sw): Partial<PanelAccount> {
  if (sw === 'send off') return { ops: { read: true, write: true, send: false } };
  return { ops: { read: true, write: true, send: true }, draftOnly: sw === 'draft-only' };
}
const READ_ONLY: Partial<PanelAccount> = { ops: { read: true, write: false, send: false }, readOnly: true };
const ICLOUD_OFF: AccountSwitches = { enabled: false, ops: { read: false, write: false, send: false }, readOnly: true, draftOnly: false };

function presetOf(kind: PresetKind, account: string, to: string): PresetDef | null {
  switch (kind) {
    case 'none': return null;
    case 'fixed to': return { base: 'mail_send', description: 'Send to one person.', fixed: { to: [to] }, blocked: [] };
    case 'fixed to, cc and bcc removed': return { base: 'mail_send', description: 'Send only to one person.', fixed: { to: [to] }, blocked: ['cc', 'bcc'] };
    case 'fixed account': return { base: 'mail_send', description: 'Send from one account.', fixed: { account }, blocked: [] };
  }
}

function viewOf(hidden: boolean, preset: PresetDef | null): ToolsView {
  const builtin: Partial<Record<BuiltinToolName, BuiltinOverride>> = hidden ? { mail_send: { hidden: true } } : {};
  const parsed = parseToolsItems({ builtin, presets: preset === null ? {} : { [PRESET]: preset } });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

// ----- the world: two REST accounts in stored settings, iCloud mail off; the account under test varies -----

interface Seen { readonly method: string; readonly path: string; readonly abilities: VaultAbilities | null }

async function bed(p: P, sw: Sw): Promise<{ t: LinkedTestDeps; seen: Seen[]; sends: () => number }> {
  forgetAccessTokens();
  resetSeam();   // no entry seam: the real REST entries
  const t = linkedDeps({ env: { PANEL_SETTINGS: 'on' } });
  for (const app of [MS_APP, G_APP]) await seedAppSecret(t.env, t.state, app);
  const apps: Record<string, unknown> = {};
  for (const a of [MS_APP, G_APP]) apps[a.id] = { provider: a.provider, label: a.id, clientId: a.clientId, authority: a.authority, secretRef: await secretRefOf(a) };
  const accounts = [
    panelAccount('work', 'ms', p === 'm365' ? switchesOf(sw) : READ_ONLY),
    panelAccount('home', 'google', p === 'gmail' ? switchesOf(sw) : READ_ONLY),
  ];
  const doc = { v: 1, sections: { apps: { minReader: 1, items: apps }, accounts: { minReader: 1, items: accounts }, icloud: { minReader: 1, items: ICLOUD_OFF } } };
  const head = await t.state.settingsGet(-1);
  await t.state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
  resetSettingsCache();
  await seedLink(t.env, t.state, 'work', MS_APP);
  await seedLink(t.env, t.state, 'home', G_APP);
  t.deps.cfg = withSettings(t.deps.cfg, await loadSettings(t.deps, 'cid-s3-matrix'));
  // The mailboxes: Graph draft then send; Gmail send, or a draft.
  let sends = 0;
  t.providers
    .route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/drafts$/, () => json(200, { id: 'AQMkDrafts', displayName: 'Drafts' }))
    .route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => json(201, { id: GID }), 'POST')
    .route('graph.microsoft.com', new RegExp(`^/v1\\.0/me/messages/${GID}/send$`), () => { sends++; return new Response(null, { status: 202 }); }, 'POST')
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/messages\/send$/, () => { sends++; return json(200, { id: 'abcdef0123', threadId: '18c2f0a1b2c3d4ff' }); }, 'POST')
    .route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/drafts$/, () => json(200, { id: 'r-1', message: { id: 'abcdef0123' } }), 'POST');
  // Every API request the egress receives, with the abilities it carried.
  const seen: Seen[] = [];
  const inner = t.deps.egress;
  const spied: Egress = {
    openTcp: (s, ms) => inner.openTcp(s, ms),
    davFetch: (r) => inner.davFetch(r),
    linkedFetch: (r: LinkedHttpRequest) => {
      if (r.target === 'graph' || r.target === 'gmail') seen.push({ method: r.method ?? 'GET', path: r.path, abilities: r.abilities === undefined ? null : { ...r.abilities } });
      return inner.linkedFetch(r);
    },
  };
  t.deps.egress = spied;
  return { t, seen, sends: () => sends };
}

async function rpc(td: ToolDeps, method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  return readRpc(null, res);
}

const tdOf = (t: { deps: LinkedTestDeps['deps']; scope: LinkedTestDeps['scope'] }, view: ToolsView, calledName?: string): ToolDeps => ({
  deps: t.deps, scope: t.scope, nonce: 'abcdEFGH', surface: toolSurface(view), ...(calledName !== undefined ? { calledName } : {}),
});

async function listed(t: LinkedTestDeps, view: ToolsView): Promise<string[]> {
  return ((await rpc(tdOf(t, view), 'tools/list', {})).result as { tools: { name: string }[] }).tools.map((x) => x.name);
}

function unknownTool(m: Record<string, unknown>): boolean {
  if (m.error !== undefined) return (m.error as { code: number }).code === -32602;
  const r = m.result as ToolResult | undefined;
  return r?.isError === true && /not found/i.test(r.content[0]?.text ?? '');
}

/** The arguments the model gives: what the preset leaves to it. */
function argsFor(kind: PresetKind, account: string, to: string): Record<string, unknown> {
  const base = { subject: 'Hello', body: 'Hi there.' };
  if (kind === 'fixed account') return { ...base, to: [to] };
  if (kind === 'none') return { ...base, to: [to], account };
  return { ...base, account };
}

// ----- the independent statement -----

const sendOp = (sw: Sw): boolean => sw !== 'send off';
const outcomeOf = (sw: Sw, to: string): 'sent' | 'draft' => (to === ALLOWED && sw !== 'draft-only' ? 'sent' : 'draft');

// =====================================================================================================================

describe('S3 scope matrix: mail_send shown or hidden × preset × switches × allowlist, Microsoft and Google through the scripted providers', () => {
  for (const p of ['m365', 'gmail'] as const) {
    it(`${p}: listing, callability, outcome and abilities equal the base's`, async () => {
      const account = ACCOUNT[p];
      let compared = 0;
      for (const hidden of [false, true]) {
        for (const kind of PRESET_KINDS) {
          for (const sw of SWITCHES) {
            for (const to of [ALLOWED, STRANGER]) {
              const at = `${p} ${hidden ? 'hidden' : 'shown'} / ${kind} / ${sw} / ${to}`;
              const preset = presetOf(kind, account, to);
              const view = viewOf(hidden, preset);
              const { t, seen, sends } = await bed(p, sw);
              // LISTING.
              const names = await listed(t, view);
              expect(names.includes('mail_send'), at).toBe(!hidden && sendOp(sw));
              if (preset !== null) expect(names.includes(PRESET), at).toBe(sendOp(sw));
              // CALLABILITY of the name the model would use.
              const name = preset === null ? 'mail_send' : PRESET;
              const args = argsFor(kind, account, to);
              const m = await rpc(tdOf(t, view, name), 'tools/call', { name, arguments: args });
              if (!names.includes(name)) {
                expect(unknownTool(m), at).toBe(true);
                expect(seen.filter((s) => s.method !== 'GET'), at).toEqual([]);
                expect(sends(), at).toBe(0);
                continue;
              }
              const r = m.result as ToolResult;
              expect(r.isError, `${at}: ${r.content[0]?.text}`).not.toBe(true);
              const result = JSON.parse(r.content[0]!.text).result as { disposition: string; gate: { decision: string } };
              // OUTCOME.
              expect(result.disposition, at).toBe(outcomeOf(sw, to));
              expect(sends(), at).toBe(outcomeOf(sw, to) === 'sent' ? 1 : 0);
              // ABILITIES: every write request carries the base's per-call abilities (restCallAbilities of mail_send).
              const writes = seen.filter((s) => s.method !== 'GET');
              expect(writes.length, at).toBeGreaterThan(0);
              const base = restCallAbilities(t.deps, 'mail_send', account);
              for (const s of writes) expect(s.abilities, at).toEqual(base);
              expect(base, at).toEqual({ write: true, send: sw === 'send on' });
              // The same send by the base itself, in a fresh world: the same requests with the same abilities, the same outcome.
              if (preset !== null) {
                const twin = await bed(p, sw);
                const merged = { ...args, ...preset.fixed };
                const d = await rpc(tdOf(twin.t, viewOf(false, null), 'mail_send'), 'tools/call', { name: 'mail_send', arguments: merged });
                const dr = JSON.parse((d.result as ToolResult).content[0]!.text).result as { disposition: string };
                expect(dr.disposition, at).toBe(result.disposition);
                expect(twin.seen.filter((s) => s.method !== 'GET'), at).toEqual(writes);
                expect(twin.sends(), at).toBe(sends());
                compared++;
              }
            }
          }
        }
      }
      expect(compared).toBeGreaterThan(10);
    });
  }

  it('a fixed account that is not the account under test leaves no target: the preset is not listed', async () => {
    const { t } = await bed('m365', 'send on');
    const view = viewOf(true, presetOf('fixed account', 'home', ALLOWED));   // home is read-only here
    expect(await listed(t, view)).not.toContain(PRESET);
  });
});

// =====================================================================================================================

describe('S3 scope matrix: iCloud through the entry seam (listing, callability, what reaches the entry)', () => {
  for (const hidden of [false, true]) {
    for (const kind of PRESET_KINDS) {
      for (const sendOn of [true, false]) {
        it(`iCloud ${hidden ? 'hidden' : 'shown'} / ${kind} / send ${sendOn ? 'on' : 'off'}`, async () => {
          const h = harness({ env: sendOn ? {} : ({ CAP_MAIL_SEND: 'false' } as Partial<Env>) });
          const preset = presetOf(kind, 'icloud', ALLOWED);
          const view = viewOf(hidden, preset);
          const names = ((await rpc(tdOf(h, view), 'tools/list', {})).result as { tools: { name: string }[] }).tools.map((x) => x.name);
          expect(names.includes('mail_send')).toBe(!hidden && sendOn);
          if (preset !== null) expect(names.includes(PRESET)).toBe(sendOn);
          const name = preset === null ? 'mail_send' : PRESET;
          const args = argsFor(kind, 'icloud', ALLOWED);
          const m = await rpc(tdOf(h, view, name), 'tools/call', { name, arguments: args });
          if (!names.includes(name)) {
            expect(unknownTool(m)).toBe(true);
            expect(h.fake.calls).toEqual([]);
            return;
          }
          expect((m.result as ToolResult).isError).not.toBe(true);
          const sent = h.fake.callsTo('mail', 'send');
          expect(sent).toHaveLength(1);
          expect((sent[0]!.args[0] as { to: string[] }).to).toEqual([ALLOWED]);
          // The base called directly with the merged input sends the same request.
          const req = JSON.stringify(sent[0]!.args);
          resetSeam();
          const b = harness({ env: sendOn ? {} : ({ CAP_MAIL_SEND: 'false' } as Partial<Env>) });
          await rpc(tdOf(b, viewOf(false, null), 'mail_send'), 'tools/call', { name: 'mail_send', arguments: { ...args, ...(preset?.fixed ?? {}) } });
          expect(JSON.stringify(b.fake.callsTo('mail', 'send')[0]!.args)).toBe(req);
        });
      }
    }
  }
});
