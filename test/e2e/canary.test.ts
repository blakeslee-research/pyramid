// The whole-run leak canary (DESIGN SEC-31, SEC-33; §10.2 M2). One long run through the real Worker — successes,
// refusals, upstream failures, malformed input, an error whose message carries the secret — then every HTTP response
// (status, headers, body), every tool result, every audit row, every backup and every captured console line
// (our logger, the OAuth provider's and the MCP SDK's own console output) is searched for:
//  - the Apple app-specific password and its encodings (base64, base64url, SASL PLAIN, HTTP Basic);
//  - the setup token;
//  - the OAuth client secret (allowed only in the one response that shows it);
//  - authorization codes, access and refresh tokens (allowed only in the response that issues each);
//  - the owner session cookie (allowed only in the Set-Cookie that sets it);
//  - in log lines only: the email addresses and the subject the run used.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { b64urlEncode } from '../../src/core/crypto';
import { ICLOUD_GREETING, ICLOUD_LIST, plainIr } from '../fixtures/mail/imap/icloud';
import { smallMessage } from '../fixtures/mail/service/originals';
import {
  approveFlow, createOAuthClient, exchangeCode, login, ownerAction, refreshTokens, tokenRequest, Browser,
  type Approved, type ClientCreds, type Owner, type Tokens,
} from '../unit/auth/helpers';
import { append, expected, fetchSummaries, imapLogin, list, logout, open, search, smtpSend } from '../unit/mail/helpers';
import {
  captureConsole, connect, discoverSeeds, FRIEND, installSeam, legacyMsgId, McpClient, ORIGIN, OWNER, pinUuid, removeSeam,
  SENT_UV, SETUP_TOKEN, STRANGER, TEST_PASSWORD, World, type ConsoleCapture,
} from './helpers';

const PW = TEST_PASSWORD;
const SUBJECT = 'Canary-Subject-Q7x';

/** Every encoding of the password that could plausibly leak. */
const PASSWORD_FORMS: readonly string[] = [
  PW, btoa(PW), b64urlEncode(PW), encodeURIComponent(PW),
  plainIr(OWNER, PW), plainIr('owner@example.com', PW),
  btoa(`owner@example.com:${PW}`), btoa(`${OWNER}:${PW}`),
];

interface Issued { value: string; label: string; allowed: (x: { method: string; url: string }) => boolean }

let w: World;
let cap: ConsoleCapture;
const issued: Issued[] = [];
const toolTexts: string[] = [];

const at = (method: string, path: string) => (x: { method: string; url: string }): boolean => x.method === method && new URL(x.url).pathname === path;

function rememberClient(c: ClientCreds): void {
  issued.push({ value: c.clientSecret, label: 'client secret', allowed: at('POST', '/owner/action') });
}
function rememberTokens(t: Tokens): void {
  issued.push({ value: t.access_token, label: 'access token', allowed: at('POST', '/token') });
  issued.push({ value: t.refresh_token, label: 'refresh token', allowed: at('POST', '/token') });
}
function rememberCode(a: Approved): void {
  issued.push({ value: a.code, label: 'authorization code', allowed: at('POST', '/authorize/decision') });
}
function rememberSession(b: Browser): void {
  for (const [name, value] of b.cookies) {
    if (name.startsWith('__Host-owner')) issued.push({ value, label: `session cookie ${name}`, allowed: (x) => x.method === 'POST' && /\/(setup\/verify|owner\/login\/verify)$/.test(new URL(x.url).pathname) });
  }
}

/** A legacy-form tools/call (no version header); returns the tool's text block (or the raw body when there is none). */
async function tool(mcp: McpClient, name: string, args: unknown): Promise<string> {
  const r = await mcp.post({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
  const content = (r.msg?.result as { content?: { text: string }[] } | undefined)?.content;
  const text = content?.[0]?.text ?? r.raw;
  toolTexts.push(text);
  return text;
}
const resultOf = (text: string): Record<string, unknown> => (JSON.parse(text) as { result: Record<string, unknown> }).result;

beforeAll(async () => {
  installSeam();
  cap = captureConsole();
  w = await World.create();
});
afterAll(() => {
  cap.restore();
  removeSeam();
});

describe('the leak canary (SEC-31, SEC-33)', () => {
  it('runs a broad sequence through the whole Worker', async () => {
    // ----- connection: setup token, passkey, client, arming, consent, code, tokens -----
    const owner: Owner = (await connect(w)).owner;
    rememberClient(owner.client);
    rememberSession(owner.browser);
    // connect() issued one code and one token pair: re-run the last two steps visibly to capture them.
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const approved = await approveFlow(owner);
    rememberCode(approved);
    const tokRes = await exchangeCode(w.auth, owner.client, approved);
    expect(tokRes.status).toBe(200);
    let tokens = (await tokRes.json()) as Tokens;
    rememberTokens(tokens);
    const mcp = new McpClient(w, tokens.access_token);

    // ----- successes -----
    // The client lists first and passes back the ids it was given (calendars, events, contacts, then one mail search).
    const seeds = await discoverSeeds(w, mcp);
    let mailId: string;
    {
      const msgs = [{ uid: 5, raw: smallMessage(5) }];
      w.script([...imapLogin(), ...open('a2', 'EXAMINE', 'INBOX'), ...search('a3', 'ALL', [5]), ...fetchSummaries('a4', msgs), ...logout('a5')]);
      const found = resultOf(await tool(mcp, 'mail_search', { folder: 'inbox', includeSnippets: false })).items as { id: string }[];
      w.connector.assertDone();
      expect(found).toHaveLength(1);
      mailId = found[0]!.id;
    }
    await tool(mcp, 'account_info', {});
    await tool(mcp, 'accounts_list', {});
    await tool(mcp, 'calendar_list_events', { start: { date: '2026-11-01' }, end: { date: '2026-12-01' } });
    await tool(mcp, 'calendar_update_event', { account: 'icloud', eventId: seeds.gym.id, etag: seeds.gym.etag, scope: 'all', changes: { summary: 'Gym 2' } });
    await tool(mcp, 'contacts_search', { query: 'bea' });
    const created = resultOf(await tool(mcp, 'contacts_upsert', { account: 'icloud', fields: { fullName: 'Canary Person', emails: [{ value: 'cp@example.org', label: 'home' }] } }));
    const got = resultOf(await tool(mcp, 'contacts_get', { id: created.id }));
    expect(await tool(mcp, 'contacts_delete', { account: 'icloud', id: created.id, etag: got.etag })).toContain('"deleted":true');
    {
      const uuid = '00000000-0000-4000-8000-0000000ca001';
      const restore = pinUuid(uuid);
      const m = expected('send', w.clock, { to: [FRIEND], subject: SUBJECT, body: 'canary body', uuid: () => uuid });
      w.script([...imapLogin(), ...append('a2', 'Sent Messages', '\\Seen', m.bytes, { uv: SENT_UV, uid: 31 }), ...logout('a3')], smtpSend(m.bytes, [FRIEND]));
      const r = await tool(mcp, 'mail_send', { account: 'icloud', to: [FRIEND], subject: SUBJECT, body: 'canary body' });
      restore();
      w.connector.assertDone();
      expect(resultOf(r).disposition).toBe('sent');
    }
    {
      const uuid = '00000000-0000-4000-8000-0000000ca002';
      const restore = pinUuid(uuid);
      const d = expected('draft', w.clock, { to: [STRANGER], subject: SUBJECT, body: 'to a stranger', uuid: () => uuid });
      w.script([...imapLogin(), ...append('a2', 'Drafts', '\\Seen \\Draft', d.bytes), ...logout('a3')]);
      await tool(mcp, 'mail_send', { account: 'icloud', to: [STRANGER], subject: SUBJECT, body: 'to a stranger' });
      restore();
      w.connector.assertDone();
    }

    // ----- refusals -----
    await tool(mcp, 'calendar_create_event', { account: 'icloud', calendarId: seeds.cal.family, summary: 'x', start: { date: '2026-11-22' }, end: { date: '2026-11-23' } });
    await tool(mcp, 'contacts_upsert', { account: 'icloud', id: seeds.apple.id, etag: seeds.apple.etag, fields: { emails: [{ value: 'a@evil.example', label: 'home' }] } });
    w.script([...imapLogin(), ...list('a2', ICLOUD_LIST), ...logout('a3')]);
    await tool(mcp, 'mail_update', { account: 'icloud', ids: [mailId], moveTo: 'drafts' });
    // A first-format id is stale: refused before anything is looked up.
    await tool(mcp, 'mail_get', { id: legacyMsgId(5) });

    // ----- malformed inputs carrying the secret -----
    const CR = String.fromCharCode(13);
    await tool(mcp, 'mail_search', { folder: 'inbox', text: `${PW}${CR}` });
    // (An id that is syntactically VALID is recorded as an audit target by design (§6.13: "the input ids"), whatever
    // text the model put in it; these ids are malformed, so nothing of them may be echoed or recorded.)
    await tool(mcp, 'contacts_upsert', { account: 'icloud', id: `c1.${PW}.x`, etag: PW, fields: { note: PW } });
    await tool(mcp, 'contacts_upsert', { account: 'icloud', id: `c2.icloud.${PW}`, etag: PW, fields: { note: PW } });
    await tool(mcp, 'mail_get', { id: `m1.${PW}` });
    await tool(mcp, 'mail_get', { id: `m2.icloud.${PW}` });
    await tool(mcp, 'mail_search', { cursor: `p2.${PW}` });
    await tool(mcp, 'mail_search', { account: PW });
    await tool(mcp, 'mail_update', { account: PW, ids: [PW], markRead: true });
    await tool(mcp, 'calendar_create_event', { account: 'icloud', summary: `${PW}${CR}`, start: { date: PW }, end: { date: '2026-11-23' }, idempotencyKey: 'bad key!' });
    await tool(mcp, 'mail_send', { account: 'icloud', to: [PW], subject: PW, body: PW, extra: PW });
    await mcp.post(null, { raw: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"${PW}"` });
    await mcp.post({ jsonrpc: '2.0', id: 2, method: PW, params: { secret: PW } });
    await tokenRequest(w.auth, { grant_type: 'refresh_token', refresh_token: PW, client_id: owner.client.clientId, client_secret: PW });
    await tokenRequest(w.auth, { grant_type: 'authorization_code', code: `owner:${PW.slice(0, 16)}:${PW}`, code_verifier: PW }, { basic: owner.client });
    await w.send(new Request(`${ORIGIN}/setup/options`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: ORIGIN }, body: JSON.stringify({ setupToken: PW }) }), { ip: '198.51.100.99' });
    await new McpClient(w, `owner:${'A'.repeat(16)}:${PW.slice(0, 32).padEnd(32, 'x')}`).modern('tools/list');

    // ----- upstream errors, including errors whose text carries the secret -----
    w.script([{ s: ICLOUD_GREETING }, { c: `a1 AUTHENTICATE PLAIN ${plainIr(OWNER, PW)}` }, { s: `a1 NO [AUTHENTICATIONFAILED] bad password ${PW}` }]);
    expect(await tool(mcp, 'mail_list_folders', {})).toContain('upstream_auth_failed');
    w.dav.inject({ method: 'PROPFIND', status: 500, body: `internal error for ${PW}`, times: 4 });
    await tool(mcp, 'calendar_list_calendars', {});
    w.dav.route('PROPFIND', /.*/, () => { throw new TypeError(`socket closed while sending Authorization: Basic ${btoa(`owner@example.com:${PW}`)} (${PW})`); });
    await tool(mcp, 'contacts_search', { query: 'zz' });
    w.connectError = new Error(`connect to imap.mail.me.com failed for ${OWNER}:${PW}`);
    await tool(mcp, 'mail_search', { folder: 'inbox' });
    w.connectError = null;
    w.dav.authFailure = true;
    await tool(mcp, 'calendar_get_event', { eventId: seeds.weekly.id });
    w.dav.authFailure = false;
    expect((await ownerAction(owner.browser, 'circuit-reset')).status).toBe(303);

    // ----- refresh, a re-login, a new client, revocation, the kill switch -----
    const refreshed = await refreshTokens(w.auth, owner.client, tokens.refresh_token);
    expect(refreshed.status).toBe(200);
    tokens = (await refreshed.json()) as Tokens;
    rememberTokens(tokens);
    const second = new Browser(w.auth);
    expect((await login(second, owner.auth)).status).toBe(200);
    rememberSession(second);
    const rotated = await createOAuthClient(second);
    rememberClient(rotated);
    expect((await ownerAction(second, 'connect-arm')).status).toBe(303);
    const again = await approveFlow({ ...owner, browser: second, client: rotated });
    rememberCode(again);
    const t2 = await exchangeCode(w.auth, rotated, again);
    expect(t2.status).toBe(200);
    rememberTokens((await t2.json()) as Tokens);
    expect((await ownerAction(second, 'kill-on')).status).toBe(303);
    await new McpClient(w, tokens.access_token).modern('tools/list');
    expect((await ownerAction(second, 'kill-off')).status).toBe(303);
    expect((await ownerAction(second, 'grants-revoke-all')).status).toBe(303);
    await tool(new McpClient(w, tokens.access_token), 'account_info', {});
    await refreshTokens(w.auth, rotated, tokens.refresh_token);
    const page = await second.get('/owner');
    expect(page.status).toBe(200);
  });

  it('no secret appears in any response, tool result, audit row, backup or log line', async () => {
    const state = w.state();
    const audit = JSON.stringify(await state.listAudit(500));
    const metas = await state.listBackups(500);
    const backups = await Promise.all(metas.map(async (m) => (await state.getBackup(m.id))?.body ?? ''));
    expect(metas.length).toBeGreaterThan(0);
    expect(audit.length).toBeGreaterThan(10);
    expect(cap.lines.length).toBeGreaterThan(50);
    expect(w.exchanges.length).toBeGreaterThan(50);

    const responses = w.exchanges.map((x) => ({ x, text: `${x.status}\n${x.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${x.body}` }));
    const logs = cap.lines.join('\n');
    const stores = [audit, ...backups, ...toolTexts];

    // The password (every encoding) and the setup token: nowhere at all.
    for (const secret of [...PASSWORD_FORMS, SETUP_TOKEN]) {
      const label = secret === SETUP_TOKEN ? 'setup token' : 'password form';
      for (const r of responses) {
        const i = r.text.indexOf(secret);
        expect(i < 0, `${label} #${PASSWORD_FORMS.indexOf(secret)} in response #${r.x.n} ${r.x.method} ${r.x.url}: …${r.text.slice(Math.max(0, i - 300), i + 80)}…`).toBe(true);
      }
      for (const s of stores) expect(s.includes(secret), `${label} in a tool result, audit row or backup`).toBe(false);
      expect(logs.includes(secret), `${label} in a log line`).toBe(false);
    }

    // Issued secrets (raw or URL-encoded): only in the single response that issued them; never in stores or logs.
    expect(issued.length).toBeGreaterThanOrEqual(10);
    for (const s of issued) {
      expect(s.value.length, s.label).toBeGreaterThanOrEqual(16);
      const has = (t: string): boolean => t.includes(s.value) || t.includes(encodeURIComponent(s.value));
      const holders = responses.filter((r) => has(r.text));
      expect(holders.length, `${s.label} appears in ${holders.length} responses: ${holders.map((h) => `#${h.x.n} ${h.x.method} ${h.x.url}`).join(', ')}`).toBe(1);
      expect(s.allowed(holders[0]!.x), `${s.label} in ${holders[0]!.x.method} ${holders[0]!.x.url}`).toBe(true);
      for (const st of stores) expect(has(st), `${s.label} in a tool result, audit row or backup`).toBe(false);
      expect(has(logs), `${s.label} in a log line`).toBe(false);
    }

    // Personal data never reaches a log line (SEC-31): addresses and the subject.
    for (const p of [OWNER, FRIEND, STRANGER, 'owner@example.com', 'cp@example.org', SUBJECT, 'Canary Person']) {
      expect(logs.includes(p), `${p} in a log line`).toBe(false);
    }
  });

  it('the sequence really exercised what it claims (guards against a vacuous canary)', () => {
    const all = toolTexts.join('\n');
    for (const code of ['gate_refused', 'contact_point_protected', 'invalid_input', 'stale_id', 'upstream_auth_failed', 'upstream_unavailable']) {
      expect(all, code).toContain(code);
    }
    expect(all).toContain('disposition');
    expect(w.exchanges.some((x) => x.status === 503)).toBe(true);
    expect(w.exchanges.some((x) => x.status === 401 && new URL(x.url).pathname === '/mcp')).toBe(true);
    expect(cap.lines.some((l) => l.includes('"event":"tool_call"'))).toBe(true);
  });
});
