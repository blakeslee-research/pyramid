// FakeLinked: a fake of the two mail providers' HTTP endpoints (DESIGN §14), plugged in as egress `impl.fetch` so the REAL
// linkedFetch (host pin, method-and-path table, abilities, credential attachment) runs on every request.
//
// S2: rebuilt on the helper shapes of test/unit/gateway/oauth/helpers.ts (ScriptedProviders: token, revoke and identity
// endpoints for both providers, scripted scope strings, rotation, refusals, unsigned id_tokens, PKCE against the start
// challenge, API routes per method), so there is ONE way to script a provider, not two. What remains here is the LEGACY
// SURFACE the older linked tests were written against (`tokens.m365`, `identity`, `route`, `linkDirect`, `LINKED_ENV`), kept
// where it is honest and mapped onto ScriptedProviders:
//   - `FakeLinked.tokens[p]` is a view of the provider's script (refresh, rotate, scope, refreshes, refuse, issued, counter);
//   - `FakeLinked.identity[p]` is the address Graph's /me and Gmail's profile report;
//   - `linkDirect(env, state, fake, p)` links `p` the way S2 stores a link: the app's client secret sealed under its ref, the
//     app and the account DECLARED in the stored settings document (the old M365_*/GMAIL_* variables and Config.linked are
//     gone, so an account exists only there), and the refresh token sealed in the link3 form with the identity pin;
//   - `LINKED_ENV` is now only the strong LINKED_TOKEN_KEY (nothing else configures an account).
// A test that builds its configuration from `env` alone (no stored settings read at the request boundary) must overlay the
// settings itself: `linkedSnapshot(state)` returns the snapshot `withSettings` takes.
//
// Defaults reproduce the pre-S2 fake: the account ids are `m365` and `gmail`, the apps `ms` (authority = the old tenant, so
// the token path is the one the recorded answers carry) and `google`, the switches read-only, the scopes the read set, the
// refresh tokens `m365-refresh-0001` and `gmail-refresh-0001`. `linkDirect(…, { write: true })` signs in with the write (and
// send) scopes and all switches on, for the tests of writes.
import type { LinkedProvider } from '../../src/core/config';
import type { Env } from '../../src/core/env';
import { appSecretAad, sealPanelSecret, secretRefOf } from '../../src/core/secrets';
import type { BridgeStateApi } from '../../src/core/state';
import { LINK_PROVIDER_OF } from '../../src/gateway/oauth/providers';
import type { OAuthApp } from '../../src/gateway/oauth/providers';
import { linkBindingFor, sealLink } from '../../src/gateway/oauth/seal';
import type { PanelAccount, PanelDoc } from '../../src/settings/doc';
import { resetSettingsCache } from '../../src/settings/store';
import {
  G_APP, G_CLIENT, G_READ_SCOPES, G_SECRET, G_SUB, G_WRITE_SCOPES, GRAPH, LINK_KEY as KEY, MS_ADDRESS, G_ADDRESS, MS_CLIENT, MS_OID, MS_READ_SCOPES,
  MS_SECRET, MS_SEND_SCOPES, MS_TENANT, ScriptedProviders, json as scriptedJson, stateNamespace, type ProviderScript, type Recorded as ScriptedRecorded,
  type Route as ScriptedRoute,
} from '../unit/gateway/oauth/helpers';
import type { FakeState } from './fake-state';

export const M365_ADDRESS = MS_ADDRESS;
export const GMAIL_ADDRESS = G_ADDRESS;
export const M365_TENANT = MS_TENANT;
export const M365_CLIENT = MS_CLIENT;
export const GMAIL_CLIENT = G_CLIENT;
/** Canary secrets: they must never appear in any log line, tool result or page. */
export const M365_SECRET = MS_SECRET;
export const GMAIL_SECRET = G_SECRET;
export const LINK_KEY = KEY;
/** The Microsoft app's authority: the old tenant, so token paths equal the recorded ones (change here to test `common`). */
export const M365_AUTHORITY = M365_TENANT;

/** The two apps linkDirect declares (ids `ms` and `google`). */
export const M365_APP: OAuthApp = Object.freeze({ id: 'ms', provider: 'microsoft', clientId: M365_CLIENT, authority: M365_AUTHORITY });
export const GMAIL_APP: OAuthApp = G_APP;
/** The linked accounts' panel ids and display labels. */
export const LINKED_ACCOUNTS: Readonly<Record<LinkedProvider, { id: string; label: string; app: OAuthApp }>> = Object.freeze({
  m365: { id: 'm365', label: 'Microsoft 365', app: M365_APP },
  gmail: { id: 'gmail', label: 'Gmail', app: GMAIL_APP },
});

/** Nothing but the sealing key configures anything now: accounts and apps come from the stored settings (linkDirect). */
export const LINKED_ENV: Readonly<Partial<Env>> = Object.freeze({ LINKED_TOKEN_KEY: LINK_KEY });

export type Recorded = ScriptedRecorded;
export type Route = ScriptedRoute;
export const json = scriptedJson;

/** The legacy view of one provider's token script. */
export interface TokenView {
  refresh: string; rotate: boolean; scope: string; readonly refreshes: number; refuse: boolean; readonly issued: Set<string>; readonly counter: number;
}

function view(s: ProviderScript): TokenView {
  return {
    get refresh() { return s.refresh; }, set refresh(v: string) { s.refresh = v; },
    get rotate() { return s.rotate; }, set rotate(v: boolean) { s.rotate = v; },
    get scope() { return s.codeScope ?? ''; }, set scope(v: string) { s.codeScope = v; s.refreshScope = v; },
    get refreshes() { return s.refreshes; },
    get refuse() { return s.refuse !== null; }, set refuse(v: boolean) { s.refuse = v ? 'invalid_grant' : null; },
    get issued() { return s.issued; },
    get counter() { return s.counter; },
  };
}

export class FakeLinked {
  /** The scripted providers underneath (the shapes of test/unit/gateway/oauth/helpers.ts). */
  readonly providers = new ScriptedProviders();
  readonly tokens: Record<LinkedProvider, TokenView>;
  /** The address the identity endpoints report (assigning one updates Graph's /me and Gmail's profile). */
  readonly identity: Record<LinkedProvider, string>;

  constructor() {
    const p = this.providers;
    p.msAuthority = M365_AUTHORITY;
    p.ms.codeScope = MS_READ_SCOPES.join(' ');
    p.ms.refreshScope = MS_READ_SCOPES.join(' ');
    p.g.codeScope = G_READ_SCOPES.join(' ');
    p.g.refreshScope = G_READ_SCOPES.join(' ');
    p.ms.refresh = 'm365-refresh-0001';
    p.g.refresh = 'gmail-refresh-0001';
    this.tokens = { m365: view(p.ms), gmail: view(p.g) };
    const me = (): Record<string, unknown> => p.me;
    const profile = (): Record<string, unknown> => p.profile;
    this.identity = new Proxy({ m365: M365_ADDRESS, gmail: GMAIL_ADDRESS } as Record<LinkedProvider, string>, {
      set: (t, k, v: string) => {
        (t as Record<string | symbol, unknown>)[k] = v;
        if (k === 'm365') { me().mail = v; me().userPrincipalName = v; }
        if (k === 'gmail') profile().emailAddress = v;
        return true;
      },
    });
  }

  get requests(): Recorded[] { return this.providers.requests; }
  get routes(): ScriptedProviders['routes'] { return this.providers.routes; }

  route(host: 'graph.microsoft.com' | 'gmail.googleapis.com', path: RegExp, fn: Route, method = 'GET'): this {
    this.providers.route(host, path, fn, method);
    return this;
  }

  /** Revokes every issued access token (the next API call answers 401). */
  revokeAccess(p: LinkedProvider): void {
    this.providers.revokeAccess(p === 'm365' ? 'ms' : 'g');
  }

  apiRequests(host: string): Recorded[] {
    return this.providers.apiRequests(host);
  }

  readonly fetch: typeof fetch = (input, init) => this.providers.fetch(input, init);
}

/** What linkDirect needs from a state object (the Durable Object stub or the FakeState). */
type LinkState = Pick<BridgeStateApi, 'settingsGet' | 'settingsApply' | 'secretPut' | 'linkPut'>;

export interface LinkDirectOptions {
  /** Sign in with the write (and, for Microsoft, send) scopes and switch every operation on (default: read-only). */
  write?: boolean;
  /** The account's panel switches, over the default for `write`. */
  account?: Partial<PanelAccount>;
}

/**
 * Declares the app and the account `p` in the stored settings document (merged with what is there), stores the app's client
 * secret sealed, and links `p` with the fake's current refresh token sealed in the link3 form (identity pin: the scripted
 * claims' `ms:<tid>:<oid>` or `g:<sub>`) and the scopes the fake grants. Linking itself runs through the panel's sign-in
 * (src/auth/link-account.ts); tests that only need a linked account seed it here.
 */
export async function linkDirect(env: Env, state: LinkState, fake: FakeLinked, p: LinkedProvider, o: LinkDirectOptions = {}): Promise<void> {
  const { id, label, app } = LINKED_ACCOUNTS[p];
  const write = o.write === true;
  // The app's client secret, sealed under its ref (what the panel's apply stores).
  const secret = p === 'm365' ? M365_SECRET : GMAIL_SECRET;
  const ref = await secretRefOf(app);
  await state.secretPut(ref, await sealPanelSecret(env, secret, appSecretAad(app)));
  // The settings document: this app and account added to what is stored.
  const head = await state.settingsGet(-1);
  if (!('doc' in head)) throw new Error('linkDirect: settingsGet answered no document');
  const doc: PanelDoc = head.doc === '' ? { v: 1, sections: {} } : (JSON.parse(head.doc) as PanelDoc);
  const apps = { ...(doc.sections.apps?.items ?? {}) } as Record<string, unknown>;
  apps[app.id] = { provider: app.provider, label: app.id, clientId: app.clientId, authority: app.authority, secretRef: ref };
  const accounts = [...(doc.sections.accounts?.items ?? [])].filter((a) => a.id !== id);
  accounts.push({
    id, label, app: app.id, enabled: true, ops: { read: true, write, send: write }, readOnly: !write, draftOnly: false, ...(o.account ?? {}),
  });
  const next: PanelDoc = {
    ...doc, v: 1,
    sections: {
      ...doc.sections,
      apps: { minReader: 1, items: apps as NonNullable<PanelDoc['sections']['apps']>['items'] },
      accounts: { minReader: 1, items: accounts },
    },
  };
  const applied = await state.settingsApply(head.rev, JSON.stringify(next), `seed ${id}`, null);
  if (!applied.ok) throw new Error('linkDirect: the settings head moved');
  // The store's per-isolate head cache is keyed by revision only (a fresh FakeState starts at revision 1 again).
  resetSettingsCache();
  // The scopes and the token script the fake grants for this sign-in.
  const script = p === 'm365' ? fake.providers.ms : fake.providers.g;
  const scopes = p === 'm365' ? (write ? MS_SEND_SCOPES : MS_READ_SCOPES) : write ? G_WRITE_SCOPES : G_READ_SCOPES;
  if (write) {
    script.codeScope = scopes.join(' ');
    script.refreshScope = scopes.join(' ');
  }
  const pin = p === 'm365' ? `ms:${M365_TENANT}:${MS_OID}` : `g:${G_SUB}`;
  const sealed = await sealLink(env, await linkBindingFor(id, app), { pin, refreshToken: script.refresh });
  await state.linkPut(id, LINK_PROVIDER_OF[p], p === 'm365' ? fake.identity.m365 : fake.identity.gmail, sealed, [...scopes]);
}

/**
 * `LINKED_ENV` with `STATE` pointing at `state` (a FakeState), so getState(env) (the secrets broker's secretGet, the
 * panel's reads) reaches the same state object the test seeds with linkDirect.
 */
export function linkedEnvFor(state: FakeState): Partial<Env> {
  return { ...LINKED_ENV, STATE: stateNamespace(state) };
}

/** The parsed settings (rev and document) a state object holds now, as `withSettings` takes them (see the header). */
export async function linkedSnapshot(state: Pick<BridgeStateApi, 'settingsGet'>): Promise<{ rev: number; doc: PanelDoc | null }> {
  const head = await state.settingsGet(-1);
  return 'doc' in head && head.doc !== '' ? { rev: head.rev, doc: JSON.parse(head.doc) as PanelDoc } : { rev: head.rev, doc: null };
}

/** RFC 822 bytes of a small message, as both providers deliver raw. */
export function rawMessage(o: { subject?: string; from?: string; body?: string; html?: string; attachment?: { name: string; type: string; text: string } } = {}): string {
  const head = [
    `From: ${o.from ?? 'Boss <boss@work.example>'}`, 'To: owner@work.example', `Subject: ${o.subject ?? 'Quarterly numbers'}`,
    'Date: Tue, 10 Nov 2026 09:30:00 +0000', 'Message-ID: <q4@work.example>', 'MIME-Version: 1.0',
  ];
  if (o.attachment === undefined) {
    const type = o.html !== undefined ? 'text/html' : 'text/plain';
    return [...head, `Content-Type: ${type}; charset=utf-8`, '', o.html ?? o.body ?? 'Please review the attached numbers.', ''].join('\r\n');
  }
  return [
    ...head, 'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/plain; charset=utf-8', '',
    o.body ?? 'See attachment.', '--b1', `Content-Type: ${o.attachment.type}; name="${o.attachment.name}"`,
    `Content-Disposition: attachment; filename="${o.attachment.name}"`, '', o.attachment.text, '--b1--', '',
  ].join('\r\n');
}

/** Gmail's base64url (unpadded here; Gmail sometimes pads, and both are accepted). */
export function gmailB64(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
}

void GRAPH;
