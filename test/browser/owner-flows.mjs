// Real-browser check of the owner-facing flows (opt-in, manual; not part of `pnpm test`). See README.md.
//
// Drives headless Chromium with a CDP virtual authenticator against `wrangler dev` (start-worker.sh) and covers:
// first-time setup (resident key required; a non-discoverable authenticator cannot enroll), sign-out/sign-in with
// discoverable credentials, the owner panel's eleven pages (Overview, Accounts, Provider apps, Policy, Tools, Web tools, Mail filter, Settings, Changes,
// Activity, Security, reached through its navigation, and the activity filter), the mail filter (a rule, a category, the AI
// switch, the test box, the counts, and tool calls that no longer see the caught message), the S2 settings flow (a provider app, an account,
// switches off and on, the allowlist, the change log and undo: restricting changes without the passkey, widening ones with
// a step-up), the S3 tools (the Tools page, hide without and rename with the passkey, a hostile description shown as text,
// restore, a preset built through the form with the preview checked, the guided "send only to certain people" flow, what the
// MCP tool list then shows, Activity paging past row 500 against seeded rows, undo), the S5a accounts at other providers (add
// with the passkey, a refused form, the connection check against names that never resolve, switches, a new password,
// removal, the iCloud password set and taken back), the S5b Settings page (time zone, a switch, move to the panel, iCloud's address, download
// of the settings file, its restore with the passkey, undo, a bad and a foreign file), and every owner action from the page its form lives on (OAuth client
// create/rotate, single-use action tokens, second passkey and its deletion, kill switch, arm/disarm, circuit reset,
// revoke one/all grants), complete
// OAuth authorization-code flows acting as Claude's client (metadata, PKCE S256, consent with a fresh passkey
// assertion, code exchange, MCP tools/list with every family, refresh), the grants-not-valid-before epoch, the MCP
// rate-limit keying, and the negative checks. Every page is watched for CSP violations, script errors and console
// errors.
//
//   PW_DIR=/tmp/pw WORK=/tmp/bridge-browser node test/browser/owner-flows.mjs
//
// Expects a FRESH Worker state (setup not yet completed): start-worker.sh with an empty $WORK/state.
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { createRequire } from 'node:module';
import path from 'node:path';
import tls from 'node:tls';

const HOST = process.env.BRIDGE_HOST ?? 'mcp.example.com';
const ORIGIN = `https://${HOST}`;
const RESOURCE = `${ORIGIN}/mcp`;
const WORK = process.env.WORK ?? '/tmp/bridge-browser';
const REDIRECT_URI = 'https://claude.ai/api/mcp/auth_callback';
const MCP_VERSION = '2026-07-28';
const RL_AUTH_BUDGET = 26; // RL_AUTH allows 30 requests / 60 s per IP; keep a margin.
// Sent by /authorize/decision (and shown) only after a successful passkey assertion: src/auth/authorize.ts NOT_ARMED_MESSAGE.
const NOT_ARMED_TEXT = 'Not approved: this bridge was not armed for a new connection. If you are connecting your own Claude, click Connect Claude now on your owner page, then start again from Claude itself; do not reuse this page or any link someone sent you. If you did not start this from your own Claude, close this page.';
// src/auth/owner.ts STALE_FORM_MESSAGE: a resubmitted or stale owner form.
const STALE_FORM_TEXT = 'This owner form was already submitted, so nothing was changed this time. If you just created or rotated the OAuth client, the client ID and secret you were shown are still the current ones. Open the owner page again to continue.';
const PASSKEY_FAILED_TEXT = 'The passkey prompt was cancelled or failed.';
// DESIGN §7: every tool of the seven enabled families (account_info is always listed).
const EXPECTED_TOOLS = [
  'account_info',
  'mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment', 'mail_update', 'mail_draft', 'mail_send',
  'calendar_list_calendars', 'calendar_list_events', 'calendar_get_event', 'calendar_create_event', 'calendar_update_event',
  'calendar_delete_event', 'calendar_respond',
  'contacts_search', 'contacts_get', 'contacts_upsert', 'contacts_delete',
];

const requireFrom = createRequire(process.env.PW_DIR ? path.join(process.env.PW_DIR, 'package.json') : import.meta.url);
const { chromium } = requireFrom('playwright');

const ca = readFileSync(path.join(WORK, 'ca.pem'));
const spki = readFileSync(path.join(WORK, 'leaf.spki'), 'utf8').trim();
const envFile = readFileSync(path.join(WORK, 'bridge.env'), 'utf8');
const SETUP_TOKEN = /^SETUP_TOKEN=(.+)$/m.exec(envFile)?.[1]?.trim();
if (!SETUP_TOKEN) throw new Error(`no SETUP_TOKEN in ${WORK}/bridge.env`);
// S2: storing a provider app's client secret (and any sign-in) needs LINKED_TOKEN_KEY; without it step 3f records one failure.
const HAS_LINK_KEY = /^LINKED_TOKEN_KEY=.+$/m.test(envFile);
// A throwaway client secret, typed into the Provider apps form: it must never appear in any page afterwards.
const APP_SECRET = `GOCSPX-${randomBytes(18).toString('base64url')}`;
// The page dumps (OWNER_FLOWS_DUMP, optional) go into a directory that need not exist yet.
if (process.env.OWNER_FLOWS_DUMP) mkdirSync(process.env.OWNER_FLOWS_DUMP, { recursive: true });

// ----------------------------------------------------------------------------------------------- reporting
const results = [];
const issues = { csp: [], pageErrors: [], consoleErrors: [], consoleExpected: [], requestFailed: [] };
let currentStep = 'init';
function step(name) {
  currentStep = name;
  console.log(`\n=== ${name}`);
}
function check(name, ok, evidence) {
  results.push({ step: currentStep, name, ok: Boolean(ok), evidence });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${evidence !== undefined ? `  — ${typeof evidence === 'string' ? evidence : JSON.stringify(evidence)}` : ''}`);
  return Boolean(ok);
}
const notes = [];
function note(name, text) {
  notes.push({ step: currentStep, name, text });
  console.log(`NOTE  ${name}  — ${text}`);
}
function must(name, ok, evidence) {
  if (!check(name, ok, evidence)) throw new Error(`required check failed: ${name}`);
}

// ----------------------------------------------------------------------------------------------- RL_AUTH pacing
const authHits = [];
function noteHit(url) {
  try {
    const u = new URL(url);
    if (u.host === HOST && u.pathname !== '/mcp') authHits.push(Date.now());
  } catch { /* ignore */ }
}
async function budget(needed) {
  for (;;) {
    const now = Date.now();
    while (authHits.length > 0 && authHits[0] < now - 61_000) authHits.shift();
    if (authHits.length + needed <= RL_AUTH_BUDGET) return;
    const wait = authHits[0] + 61_500 - now;
    console.log(`  (pacing for RL_AUTH: ${authHits.length} requests in the last minute, waiting ${Math.ceil(wait / 1000)} s)`);
    await new Promise((r) => setTimeout(r, wait));
  }
}

// ----------------------------------------------------------------------------------------------- Node client (acts as Claude)
function api(method, p, { headers = {}, body, count = true } = {}) {
  if (count) noteHit(`${ORIGIN}${p}`);
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : Buffer.from(body);
    const req = https.request({
      host: '127.0.0.1', port: 443, servername: HOST, ca, method, path: p,
      checkServerIdentity: (_h, cert) => tls.checkServerIdentity(HOST, cert),
      headers: { Host: HOST, ...(data ? { 'Content-Length': String(data.length) } : {}), ...headers },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}
const json = (r) => { try { return JSON.parse(r.text); } catch { return null; } };
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const basic = (id, secret) => `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString('base64')}`;

function rpcOf(r) {
  const ct = String(r.headers['content-type'] ?? '');
  if (ct.includes('text/event-stream')) {
    const line = r.text.split('\n').find((l) => l.startsWith('data:'));
    return line ? JSON.parse(line.slice(5)) : null;
  }
  return json(r);
}
let rpcId = 1;
function mcpCall(accessToken, method, params = {}, name) {
  const body = {
    jsonrpc: '2.0', id: rpcId++, method,
    params: { ...params, _meta: {
      'io.modelcontextprotocol/protocolVersion': MCP_VERSION,
      'io.modelcontextprotocol/clientCapabilities': {},
      'io.modelcontextprotocol/clientInfo': { name: 'browser-check', version: '1' },
    } },
  };
  return api('POST', '/mcp', {
    headers: {
      Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': MCP_VERSION, 'Mcp-Method': method, ...(name ? { 'Mcp-Name': name } : {}),
    },
    body: JSON.stringify(body),
  });
}
const toolsList = (accessToken) => mcpCall(accessToken, 'tools/list');
/** /token with client_secret_basic. */
function tokenRequest(clientId, secret, params) {
  return api('POST', '/token', {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basic(clientId, secret) },
    body: new URLSearchParams(params).toString(),
  });
}
/** The grant id inside an issued token (`<user>:<grant>:<secret>`). */
const grantIdOf = (token) => String(token).split(':')[1];

// ----------------------------------------------------------------------------------------------- browser
const browser = await chromium.launch({
  args: [
    `--host-resolver-rules=MAP ${HOST} 127.0.0.1, MAP * ~NOTFOUND`,
    `--ignore-certificate-errors-spki-list=${spki}`,
  ],
});
const context = await browser.newContext({ ignoreHTTPSErrors: false });
const intercepted = [];
await context.route('https://claude.ai/**', (route) => {
  intercepted.push(route.request().url());
  return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>intercepted</title><p>intercepted callback</p>' });
});
await context.exposeBinding('__cspViolation', (_src, v) => {
  issues.csp.push({ step: currentStep, ...v });
  console.log(`  CSP VIOLATION ${JSON.stringify(v)}`);
});
await context.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__cspViolation({ directive: e.violatedDirective, blocked: e.blockedURI, line: e.lineNumber, source: e.sourceFile, url: location.href });
  });
});
let expectHttpErrors = false;
const page = await context.newPage();
page.on('dialog', (d) => { console.log(`  dialog accepted: ${d.message()}`); d.accept(); });
page.on('pageerror', (e) => { issues.pageErrors.push({ step: currentStep, message: String(e) }); console.log(`  PAGE ERROR ${e}`); });
page.on('console', (m) => {
  const entry = { step: currentStep, type: m.type(), text: m.text(), url: page.url() };
  if (m.type() === 'error' || m.type() === 'warning') {
    const resourceLoad = /^Failed to load resource: the server responded with a status of (4\d\d)/.exec(m.text());
    if (resourceLoad && expectHttpErrors) { issues.consoleExpected.push(entry); console.log(`  console (expected): ${m.text()}`); return; }
    issues.consoleErrors.push(entry);
    console.log(`  CONSOLE ${m.type()}: ${m.text()} @ ${page.url()}`);
  }
});
page.on('request', (r) => noteHit(r.url()));
page.on('requestfailed', (r) => {
  const u = r.url();
  if (u.startsWith('https://claude.ai/')) return;
  // Chromium reports the click that becomes a download as an aborted navigation. Whether the download worked is judged by
  // the saved file (step 9e waits for it, reads it and parses it).
  if (u === `${ORIGIN}/owner/settings/download` && r.failure()?.errorText === 'net::ERR_ABORTED') return;
  issues.requestFailed.push({ step: currentStep, url: u, failure: r.failure()?.errorText });
  console.log(`  REQUEST FAILED ${u} ${r.failure()?.errorText}`);
});
const htmlResponses = [];
page.on('response', (r) => {
  // A download (the settings file) is not a page: it has its own, stricter CSP and no script.
  if (r.request().resourceType() === 'document' && new URL(r.url()).host === HOST && !(r.headers()['content-disposition'] ?? '').startsWith('attachment')) {
    htmlResponses.push({ url: r.url(), status: r.status(), csp: r.headers()['content-security-policy'] ?? null });
  }
});

const cdp = await context.newCDPSession(page);
await cdp.send('WebAuthn.enable', { enableUI: false });
async function addAuthenticator({ resident = true } = {}) {
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: resident,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
  return authenticatorId;
}
const removeAuthenticator = (authenticatorId) => cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
const creds = async (id) => (await cdp.send('WebAuthn.getCredentials', { authenticatorId: id })).credentials;
/** A fresh authenticator holding copies of `saved` credentials ("the same device again"); `resident:false` strips discoverability. */
async function authenticatorWith(saved, { resident = true, bump = 1 } = {}) {
  const id = await addAuthenticator({ resident });
  for (const c of saved) {
    await cdp.send('WebAuthn.addCredential', { authenticatorId: id, credential: {
      credentialId: c.credentialId, isResidentCredential: resident && c.isResidentCredential, rpId: c.rpId, privateKey: c.privateKey,
      userHandle: c.userHandle, signCount: c.signCount + bump,
    } });
  }
  return id;
}

const statusText = (id = 'status') => page.locator(`#${id}`).textContent();
async function waitStatus(id, re) {
  await page.waitForFunction(([i, src]) => new RegExp(src).test(document.getElementById(i)?.textContent ?? ''), [id, re.source], { timeout: 15_000 });
  return (await statusText(id)).trim();
}
const actionButton = (action) => page.locator(`form:has(input[name="action"][value="${action}"]) button[type="submit"]`);
async function goto(p, { signedOut = false } = {}) {
  let r = await page.goto(`${ORIGIN}${p}`);
  // An owner session lasts 10 minutes (LIMITS.sessionTtlSec) and the whole run takes longer (the pacing for RL_AUTH, the Tools steps and
  // the Activity seeding add up), so a panel page that sends the browser to the login page is a session that ran out, not a failure:
  // sign in again with the same passkey (not a check) and open the page again. The sign-in itself is checked in steps 2 and 10a.
  if (!signedOut && p.startsWith('/owner') && !p.startsWith('/owner/login') && page.url() === `${ORIGIN}/owner/login`) {
    console.log('  (the 10-minute owner session ran out: signing in again with the passkey)');
    await budget(6);
    await page.click('#login');
    await page.waitForURL(`${ORIGIN}/owner`, { timeout: 20_000 });
    r = await page.goto(`${ORIGIN}${p}`);
  }
  return r;
}
const dd = (label) => page.locator(`dt:text-is("${label}") + dd`);
// The owner panel's pages (src/auth/pages/layout.ts OWNER_SECTIONS): where each owner action's form lives.
const PANEL = {
  overview: '/owner', accounts: '/owner/accounts', apps: '/owner/apps', policy: '/owner/policy', tools: '/owner/tools', changes: '/owner/changes',
  activity: '/owner/activity', security: '/owner/security', mailFilter: '/owner/mail-filter', webTools: '/owner/web-tools', settings: '/owner/settings',
};
const tab = (label) => page.locator(`nav.tabs a:text-is("${label}")`);
/** The text of the Overview's "Connect Claude" tile: its state and detail ("Armed until …" / "Not armed No connection …"). */
const connectTile = async () => `${(await page.locator('#tile-connect .v').textContent()).trim()} ${(await page.locator('#tile-connect .muted').textContent()).trim()}`;
function authorizeUrl(clientId, challenge, state) {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: REDIRECT_URI, code_challenge: challenge,
    code_challenge_method: 'S256', resource: RESOURCE, scope: 'mcp', state,
  });
  return `${ORIGIN}/authorize?${q}`;
}
function pkce() {
  const verifier = b64u(randomBytes(32));
  return { verifier, challenge: b64u(createHash('sha256').update(verifier).digest()) };
}
/** Owner page → "Connect Claude now". */
async function arm() {
  await goto('/owner');
  await actionButton('connect-arm').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=armed`);
}
/** Authorize as `clientId`, approve with a fresh passkey assertion, return the code and the PKCE verifier. */
async function authorizeAndApprove(clientId, state) {
  const p = pkce();
  const r = await page.goto(authorizeUrl(clientId, p.challenge, state));
  if (r.status() !== 200) throw new Error(`consent page answered ${r.status()}`);
  await page.click('#approve');
  await page.waitForURL((u) => u.href.startsWith(REDIRECT_URI), { timeout: 20_000 });
  const cb = new URL(intercepted.at(-1));
  const code = cb.searchParams.get('code');
  if (!code || cb.searchParams.get('state') !== state) throw new Error(`no code in ${cb.href}`);
  return { code, verifier: p.verifier };
}
const exchange = (clientId, secret, { code, verifier }) =>
  tokenRequest(clientId, secret, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI, code_verifier: verifier, resource: RESOURCE });
/** Arm, authorize, approve, exchange: returns the token response (must be 200). */
async function connect(clientId, secret, state) {
  await arm();
  const a = await authorizeAndApprove(clientId, state);
  const r = await exchange(clientId, secret, a);
  const tok = json(r);
  if (r.status !== 200 || !tok?.access_token) throw new Error(`token exchange failed: ${r.status} ${r.text}`);
  return tok;
}
/** The hidden fields of the (visible) owner form for `action`. */
const formFields = (action) => page.locator(`form:has(input[name="action"][value="${action}"])`).first().evaluate((f) => Object.fromEntries([...f.querySelectorAll('input')].map((i) => [i.name, i.value])));
/** Re-POST an owner form from outside the page (the browser's cookies, the page's Origin). */
async function replayForm(fields) {
  const cookie = (await context.cookies(ORIGIN)).map((c) => `${c.name}=${c.value}`).join('; ');
  return api('POST', '/owner/action', {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: ORIGIN, Cookie: cookie },
    body: new URLSearchParams(fields).toString(),
  });
}
const mcpStatus = async (access) => (await toolsList(access)).status;
const grantIdsOnPage = () => page.locator('#grants tbody tr td:first-child code').allTextContents();

let fatal = null;
try {
  // ============================================================================================ 0. configuration
  step('0. Local configuration');
  check('SETUP_TOKEN is strong: random, at least 32 characters, at least 12 distinct',
    SETUP_TOKEN.length >= 32 && new Set(SETUP_TOKEN).size >= 12, { length: SETUP_TOKEN.length, distinct: new Set(SETUP_TOKEN).size });

  // ============================================================================================ 1. setup
  step('1. First-time setup');
  await budget(10);
  const nonResident = await addAuthenticator({ resident: false });
  let r = await goto('/setup');
  must('GET /setup answers 200', r.status() === 200, r.status());
  const csp = r.headers()['content-security-policy'] ?? '';
  check('setup page carries the nonce CSP', /script-src 'nonce-[A-Za-z0-9_-]+'/.test(csp) && csp.includes("default-src 'none'"), csp);
  check('setup page text', (await page.locator('h1').textContent()) === 'Enroll the owner passkey', await page.locator('h1').textContent());

  // A resident (discoverable) key is REQUIRED at registration: an authenticator that cannot create one cannot enroll,
  // so an owner cannot end up with a passkey they can enroll but not sign in with.
  await page.fill('#setup-token', SETUP_TOKEN);
  const optsResp = page.waitForResponse((x) => x.url().endsWith('/setup/options'));
  await page.click('#enroll');
  const optsBody = await (await optsResp).json();
  const nrText = await waitStatus('status', /passkey prompt was cancelled or failed/);
  check('registration options require a resident key and user verification',
    optsBody.options?.authenticatorSelection?.residentKey === 'required' && optsBody.options?.authenticatorSelection?.requireResidentKey === true
      && optsBody.options?.authenticatorSelection?.userVerification === 'required', optsBody.options?.authenticatorSelection);
  check('a NON-resident authenticator cannot enroll: the browser refuses, the page says so, no credential, nothing stored',
    nrText === PASSKEY_FAILED_TEXT && (await creds(nonResident)).length === 0 && (await page.isEnabled('#enroll')), nrText);
  await removeAuthenticator(nonResident);
  const authA0 = await addAuthenticator();
  let authA = authA0;

  // Negative: a wrong setup token is refused (one failure; 5 lock the address).
  await goto('/setup');
  expectHttpErrors = true;
  await page.fill('#setup-token', 'x'.repeat(48));
  const wrongResp = page.waitForResponse((x) => x.url().endsWith('/setup/options'));
  await page.click('#enroll');
  const wr = await wrongResp;
  const wrongText = await waitStatus('status', /setup token is wrong|failed/);
  expectHttpErrors = false;
  const wrongBody = await wr.text();
  check('NEG wrong setup token → 403 invalid_setup_token, message shown, no passkey created',
    wr.status() === 403 && wrongText === 'The setup token is wrong.' && (await creds(authA)).length === 0,
    { status: wr.status(), body: wrongBody, statusText: wrongText });
  check('enroll button re-enabled after the refusal', await page.isEnabled('#enroll'));

  await page.fill('#setup-token', SETUP_TOKEN);
  await page.fill('#passkey-name', 'Laptop');
  await page.click('#enroll');
  await page.waitForURL(`${ORIGIN}/owner/security?notice=enrolled`, { timeout: 20_000 });
  must('setup lands on /owner/security?notice=enrolled', true, page.url());
  check('enrolled notice shown', ((await page.locator('#notice').textContent()) ?? '').startsWith('Passkey enrolled.'), await page.locator('#notice').textContent());
  check('Security page warns that only one passkey is enrolled', (await page.locator('.danger').first().textContent())?.includes('Only one passkey is enrolled'));
  const credsA = await creds(authA);
  check('one discoverable credential created for the RP ID', credsA.length === 1 && credsA[0].isResidentCredential && credsA[0].rpId === HOST,
    credsA.map((c) => ({ rpId: c.rpId, resident: c.isResidentCredential, signCount: c.signCount })));
  await goto(PANEL.security);
  check('passkey listed with its name (Security page)', (await page.locator('#passkeys tbody tr td').first().textContent()) === 'Laptop');
  // Enrollment is closed now, but /setup does not say so (review R-7): the same static page, and a setup attempt is
  // answered exactly like a wrong token: 403 with the same body.
  const closed = await api('GET', '/setup');
  const openPageText = closed.text.replace(/nonce="[^"]*"/g, '');
  const consumed = await api('POST', '/setup/options', {
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN }, body: JSON.stringify({ setupToken: SETUP_TOKEN }),
  });
  check('once the token is consumed, GET /setup is still the static page (200, not 404)',
    closed.status === 200 && openPageText.includes('Enroll the owner passkey') && openPageText.includes('id="enroll"'), closed.status);
  check('a setup attempt while closed is answered exactly like a wrong token (403, identical body)',
    consumed.status === 403 && wr.status() === 403 && consumed.text === wrongBody && json(consumed)?.error === 'invalid_setup_token',
    { closed: { status: consumed.status, body: consumed.text }, wrong: { status: wr.status(), body: wrongBody } });

  // ============================================================================================ 2. sign out / in
  step('2. Sign out and sign in (discoverable credential, empty allowCredentials)');
  await budget(10);
  await actionButton('logout').click();
  await page.waitForURL(`${ORIGIN}/owner/login`);
  check('sign-out lands on /owner/login', true, page.url());
  await goto('/owner', { signedOut: true });
  check('/owner without a session redirects to the login page', page.url() === `${ORIGIN}/owner/login`, page.url());
  const loginOpts = page.waitForResponse((x) => x.url().endsWith('/owner/login/options'));
  await page.click('#login');
  const loginOptsBody = await (await loginOpts).json();
  await page.waitForURL(`${ORIGIN}/owner`, { timeout: 20_000 });
  check('passkey sign-in lands on /owner', page.url() === `${ORIGIN}/owner`, page.url());
  check('sign-in options carry an EMPTY allowCredentials and require user verification; the browser found the resident passkey',
    Array.isArray(loginOptsBody.options?.allowCredentials) && loginOptsBody.options.allowCredentials.length === 0 && loginOptsBody.options.userVerification === 'required',
    { allowCredentials: loginOptsBody.options?.allowCredentials, uv: loginOptsBody.options?.userVerification });
  check('signCount advanced on the authenticator', (await creds(authA))[0].signCount > credsA[0].signCount, (await creds(authA))[0].signCount);

  step('2b. A NON-discoverable credential cannot sign in');
  await budget(8);
  // The owner's passkey as it would exist if it had been created without a resident key: the same key material
  // on an authenticator with no discoverable-credential storage.
  const savedA1 = await creds(authA);
  await actionButton('logout').click();
  await page.waitForURL(`${ORIGIN}/owner/login`);
  await removeAuthenticator(authA);
  const authNR = await authenticatorWith(savedA1, { resident: false });
  check('the imported credential is not discoverable', (await creds(authNR)).every((c) => !c.isResidentCredential));
  await page.click('#login');
  // With an empty allowCredentials the browser looks only for discoverable credentials; the non-resident one is
  // invisible. Headless Chromium with a virtual authenticator ends the ceremony at once with NotAllowedError (a
  // real browser shows its own "no passkeys" sheet until the owner cancels or the 120 s ceremony timeout ends it).
  await page.waitForFunction(() => /cancelled or failed/.test(document.getElementById('status')?.textContent ?? ''), null, { timeout: 150_000 });
  const nrLoginText = (await statusText()).trim();
  check('sign-in with a non-discoverable credential never succeeds: the page says "The passkey prompt was cancelled or failed.", still on the login page, button usable again',
    nrLoginText === PASSKEY_FAILED_TEXT && page.url() === `${ORIGIN}/owner/login` && (await page.isEnabled('#login')), { text: nrLoginText, url: page.url() });
  await removeAuthenticator(authNR);
  authA = await authenticatorWith(savedA1, { resident: true });
  await page.reload();
  await page.click('#login');
  await page.waitForURL(`${ORIGIN}/owner`, { timeout: 20_000 });
  check('the same passkey as a discoverable credential signs in again', page.url() === `${ORIGIN}/owner`, page.url());

  step('2c. The pages of the owner panel, through the navigation');
  await budget(16);
  await goto(PANEL.overview);
  const tabs = await page.locator('nav.tabs a').evaluateAll((as) => as.map((a) => ({ text: a.textContent, href: a.getAttribute('href'), current: a.getAttribute('aria-current') })));
  check('the navigation lists Overview, Accounts, Provider apps, Policy, Tools, Web tools, Mail filter, Settings, Changes, Activity and Security in that order, Overview marked as the current page',
    JSON.stringify(tabs.map((t) => [t.text, t.href])) === JSON.stringify([['Overview', '/owner'], ['Accounts', '/owner/accounts'], ['Provider apps', '/owner/apps'],
      ['Policy', '/owner/policy'], ['Tools', '/owner/tools'], ['Web tools', '/owner/web-tools'], ['Mail filter', '/owner/mail-filter'], ['Settings', '/owner/settings'], ['Changes', '/owner/changes'], ['Activity', '/owner/activity'], ['Security', '/owner/security']])
      && tabs.filter((t) => t.current === 'page').map((t) => t.text).join() === 'Overview', tabs);
  check('Overview: the accounts tile counts the one configured account and reads as a sentence ("1 account: N working")',
    /1 account: \d+ working/.test(((await page.locator('#tile-accounts').textContent()) ?? '').replace(/\s+/g, ' ')), await page.locator('#tile-accounts').textContent());
  for (const [label, href] of [['Accounts', PANEL.accounts], ['Provider apps', PANEL.apps], ['Policy', PANEL.policy], ['Tools', PANEL.tools],
    ['Web tools', PANEL.webTools], ['Mail filter', PANEL.mailFilter], ['Settings', PANEL.settings], ['Changes', PANEL.changes], ['Activity', PANEL.activity], ['Security', PANEL.security], ['Overview', PANEL.overview]]) {
    await tab(label).click();
    await page.waitForURL(`${ORIGIN}${href}`);
    check(`${label}: reached through the navigation, titled ${label}, marked as the current page`,
      (await page.locator('h1').textContent()) === label && (await page.locator('nav.tabs a[aria-current="page"]').allTextContents()).join() === label,
      { url: page.url(), h1: await page.locator('h1').textContent() });
  }
  await goto(PANEL.accounts);
  const iCloudBadge = ((await page.locator('[data-account="icloud"] .badge').textContent()) ?? '').trim();
  const deletesUsage = ((await page.locator('[data-account="icloud"] [data-usage="deletes"]').textContent()) ?? '').trim();
  check('Accounts: one card for the iCloud account, a plain-language status and today\'s usage against the daily limit',
    (await page.locator('#accounts article[data-account]').count()) === 1 && iCloudBadge === 'OK' && deletesUsage === '0 of 10 deletes',
    { badge: iCloudBadge, deletes: deletesUsage });
  await goto(PANEL.activity);
  check('Activity: the filter form (a GET, no state change), the storage line and either the log or its empty state',
    (await page.locator('form#activity-filter[method="get"]').count()) === 1 && (await page.locator('#audit-storage').count()) === 1
      && (await page.locator('#activity, #activity-empty').count()) === 1, page.url());
  await page.selectOption('#activity-filter select[name="outcome"]', 'failed');
  await page.click('#activity-filter button[type="submit"]');
  await page.waitForURL((u) => u.origin === ORIGIN && u.pathname === PANEL.activity && u.searchParams.get('outcome') === 'failed');
  check('Activity: submitting the filter is a GET (the choice is in the query string) and the page keeps it selected',
    (await page.locator('#activity-filter select[name="outcome"]').inputValue()) === 'failed' && !(await page.url()).includes('csrf'), page.url());
  expectHttpErrors = true;
  r = await goto(`${PANEL.activity}?tool=${encodeURIComponent('<script>')}`);
  expectHttpErrors = false;
  check('Activity: a hostile filter value is refused (400), not reflected', r.status() === 400 && !(await page.content()).includes('<script>alert'), r.status());
  await goto(PANEL.security);
  check('Security: the passkeys, the OAuth client and the grants',
    (await page.locator('#passkeys').count()) === 1 && (await page.locator('#add-passkey').count()) === 1 && (await page.locator('h2:text-is("Grants")').count()) === 1, page.url());

  // ============================================================================================ 3. owner page
  step('3a. Create the OAuth client (single-use action token)');
  await budget(10);
  check('every owner form carries the csrf token and a non-empty single-use action token',
    await page.locator('form[action="/owner/action"]').evaluateAll((fs) => fs.length > 0 && fs.every((f) => f.querySelector('input[name="csrf"]')?.value && f.querySelector('input[name="at"]')?.value)),
    await page.locator('form[action="/owner/action"]').count());
  check('Active client ID is "none" before creation', (await dd('Active client ID').textContent()) === 'none');
  await actionButton('client-rotate').click();
  await page.waitForSelector('#client-secret');
  let clientId = (await page.locator('#client-id').textContent()).trim();
  let clientSecret = (await page.locator('#client-secret').textContent()).trim();
  check('client page shows id and secret once', clientId.length > 0 && clientSecret.length > 0 && (await page.locator('h1').textContent()) === 'OAuth client created',
    { clientId, secretLength: clientSecret.length, url: page.url() });

  // Reloading the result page re-POSTs the form: the action token is spent, so nothing changes.
  expectHttpErrors = true;
  const reloaded = await page.reload();
  expectHttpErrors = false;
  const reloadText = (await page.locator('.warn').first().textContent())?.trim();
  check('reloading the "OAuth client created" page (form resubmission) → 409 "already submitted" page, no secret shown',
    reloaded?.status() === 409 && (await page.locator('h1').textContent()) === 'Cannot continue' && reloadText === STALE_FORM_TEXT
      && (await page.locator('#client-secret').count()) === 0 && !(await page.content()).includes(clientSecret),
    { status: reloaded?.status(), text: reloadText?.slice(0, 80) });
  check('the 409 page offers "Open the owner page"', (await page.locator('a[href="/owner"]').textContent()) === 'Open the owner page');
  await page.click('a[href="/owner"]');
  await page.waitForURL(`${ORIGIN}/owner`);
  await goto(PANEL.security);
  check('the Security page shows the active client id (unchanged by the resubmission), not the secret',
    (await dd('Active client ID').textContent()) === clientId && !(await page.content()).includes(clientSecret));
  check('redirect URI listed', (await dd('Redirect URIs').textContent()).includes(REDIRECT_URI));
  let a;
  // The secret captured BEFORE the reload is the one used for the first real code exchange below (step 4c) and for
  // every later /token call of this client: that is the proof it still works. (A bogus authorization code is
  // answered invalid_grant whatever the secret, so a probe with a fake code would prove nothing.)

  step('3b. Add a second passkey');
  await budget(8);
  const savedA = await creds(authA);
  await page.fill('#new-passkey-name', 'Phone');
  const addOpts = page.waitForResponse((x) => x.url().endsWith('/owner/passkeys/options'));
  await page.click('#add-passkey');
  const addOptsBody = await (await addOpts).json();
  // First click: confirmed with the passkey that is already enrolled. Second click: the new one, on "another device".
  const confirmedText = await waitStatus('passkey-status', /Confirmed/);
  check('the first click confirms with an enrolled passkey and the button then offers to create the new one',
    confirmedText === 'Confirmed. Now create the new passkey.' && (await page.locator('#add-passkey').textContent()) === 'Create the new passkey', confirmedText);
  await removeAuthenticator(authA);
  const authB = await addAuthenticator();
  await page.click('#add-passkey');
  await page.waitForURL(`${ORIGIN}/owner/security?notice=passkey-added`, { timeout: 20_000 });
  check('second passkey added, and the owner stays on the Security page', (await page.locator('#notice').textContent()) === 'Passkey added.', page.url());
  check('add-passkey options exclude the enrolled credential and require a resident key',
    addOptsBody.options?.excludeCredentials?.length === 1 && addOptsBody.options?.authenticatorSelection?.residentKey === 'required', addOptsBody.options?.excludeCredentials?.length);
  const rows = await page.locator('#passkeys tbody tr').allTextContents();
  check('two passkeys listed, the one-passkey warning is gone', rows.length === 2 && (await page.locator('.danger').count()) === 0, rows);
  check('authenticator B holds one credential', (await creds(authB)).length === 1);

  step('3c. Read-only capability / allowlist display (Accounts page; IP allowlist on Security)');
  await budget(8);
  await goto(PANEL.accounts);
  const fam = await page.locator('h3:text-is("Capabilities") + .tw table tbody tr').allTextContents();
  // Each row: a plain label, then the raw family code as secondary text, then the switch and effective state.
  check('seven iCloud families on and effective, the two work-account and three other-provider families off, each with a plain label and its code',
    fam.length === 12 && fam.slice(0, 7).every((t) => /onon$/.test(t.replace(/\s/g, ''))) && fam.slice(7).every((t) => /offoff$/.test(t.replace(/\s/g, '')))
      && fam[0].replace(/\s/g, '') === 'iCloudmail:readmail.readonon' && fam[4].replace(/\s/g, '') === 'iCloudcalendar:writecalendar.writeonon'
      && fam[7].replace(/\s/g, '') === 'Microsoft365mail:readm365.mail.readoffoff' && fam[8].replace(/\s/g, '') === 'Gmailmail:readgmail.mail.readoffoff'
      && fam[9].replace(/\s/g, '') === 'Othermail:readother.mail.readoffoff' && fam[10].replace(/\s/g, '') === 'Othercalendar:readother.calendar.readoffoff'
      && fam[11].replace(/\s/g, '') === 'Othercontacts:readother.contacts.readoffoff', fam);
  const addHint = ((await page.locator('#add-account-hint').textContent()) ?? '').trim();
  check('no provider app yet: the Accounts page points to Provider apps first and offers no sign-in link',
    addHint.includes('Provider apps') && (await page.locator('a[href^="/owner/link/start"]').count()) === 0
      && (await page.locator('h2:text-is("Work sign-ins")').count()) === 0, addHint);
  const allow = await page.locator('h3:text-is("Outbound allowlist") + ul li').allTextContents();
  check('outbound allowlist shows owner@icloud.com', allow.length === 1 && allow[0] === 'owner@icloud.com', allow);
  const removedMail = await page.locator('#mail-remove').getAttribute('data-mail-remove');
  check('the removed-mail setting is on the Accounts page (Archive by default)', removedMail === 'archive', removedMail);
  const limits = await page.locator('h3:text-is("Limits") + .panel dl dt').allTextContents();
  check('limits and owner time zone shown', limits.length >= 8 && (await dd('Owner time zone').textContent()) === 'Europe/Berlin', limits);
  // start-worker.sh sets only LIMIT_DELETES_PER_DAY=10; every other daily cap is unset (wrangler.jsonc ships none).
  // Each limit's term is a plain label with the raw key as secondary text (a span inside the dt).
  const limitLabels = {
    sendPerDay: 'Sends per day', draftsPerDay: 'Drafts per day', mailUpdatesPerDay: 'Mail changes per day', mailTrashPerDay: 'Messages moved to Trash per day',
    calendarWritesPerDay: 'Calendar changes per day', contactWritesPerDay: 'Contact changes per day', deletesPerDay: 'Deletes per day', imapMaxConnections: 'Mail connections at once',
  };
  const capText = {};
  const capTerm = {};
  for (const k of Object.keys(limitLabels)) {
    capText[k] = await page.locator(`dt:has(span.mono:text-is("${k}")) + dd`).textContent();
    capTerm[k] = ((await page.locator(`dt:has(span.mono:text-is("${k}"))`).textContent()) ?? '').replace(/\s+/g, ' ').trim();
  }
  check('unset daily caps show "no daily cap"; the one set shows its number; IMAP connections unchanged; each limit has a plain label and its key',
    ['sendPerDay', 'draftsPerDay', 'mailUpdatesPerDay', 'mailTrashPerDay', 'calendarWritesPerDay', 'contactWritesPerDay'].every((k) => capText[k] === 'no daily cap')
      && capText.deletesPerDay === '10' && capText.imapMaxConnections === '2'
      && Object.entries(limitLabels).every(([k, label]) => capTerm[k] === `${label} ${k}`), { capText, capTerm });
  const accountsActions = await page.locator('form input[name="action"]').evaluateAll((els) => els.map((e) => e.value));
  await goto(PANEL.security);
  const ipText = await page.locator('h2:text("IP allowlist") + p').textContent();
  const cidrs = await page.locator('h2:text("IP allowlist") + p + ul li').allTextContents();
  check('IP allowlist shown as enforced with the Anthropic ranges and the local extra (Security page)', ipText === 'Enforced' && cidrs.includes('160.79.104.0/21') && cidrs.includes('153.61.208.0/20') && cidrs.includes('127.0.0.1/32'), { ipText, cidrs });
  const securityActions = await page.locator('form input[name="action"]').evaluateAll((els) => els.map((e) => e.value));
  await goto(PANEL.overview);
  const overviewActions = await page.locator('form input[name="action"]').evaluateAll((els) => els.map((e) => e.value));
  check('no forms change capabilities or the allowlist (any page)', [...accountsActions, ...securityActions, ...overviewActions]
    .every((x) => ['logout', 'client-rotate', 'grant-revoke', 'grants-revoke-all', 'kill-on', 'kill-off', 'circuit-reset', 'passkey-delete', 'connect-arm', 'connect-disarm', 'linked-unlink', 'mail-remove-archive', 'mail-remove-trash'].includes(x)));
  check('each action\'s form is on the page the owner expects: Overview has the switches, Accounts the removed-mail setting, Security the client, grants and passkeys',
    ['kill-on', 'circuit-reset', 'connect-arm'].every((x) => overviewActions.includes(x)) && accountsActions.includes('mail-remove-trash')
      && ['client-rotate', 'grants-revoke-all'].every((x) => securityActions.includes(x)), { overviewActions, accountsActions, securityActions });
  check('configuration problems: none', (await dd('Configuration problems').textContent()) === 'none', await dd('Configuration problems').textContent());

  step('3d. Soft kill switch, and a replayed form changes nothing');
  await budget(12);
  const killOnFields = await formFields('kill-on');
  await actionButton('kill-on').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=kill-on`);
  check('kill switch ON shown', (await page.locator('#tile-kill .v span').textContent()) === 'ON');
  a = await api('POST', '/token', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=refresh_token&refresh_token=x' });
  const m = await api('POST', '/mcp', { headers: { 'Content-Type': 'application/json' }, body: '{}' });
  check('while ON: /token and /mcp answer 503 temporarily_unavailable', a.status === 503 && m.status === 503 && json(a)?.error === 'temporarily_unavailable', { token: a.status, mcp: m.status, body: a.text });
  await actionButton('kill-off').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=kill-off`);
  check('kill switch restored to off', (await page.locator('#tile-kill .v span').textContent()) === 'off');
  const replay = await replayForm(killOnFields);
  a = await api('POST', '/mcp', { headers: { 'Content-Type': 'application/json' }, body: '{}' });
  check('replaying the earlier "Turn ON" form (spent action token) → 409 and the kill switch stays off',
    replay.status === 409 && replay.text.includes('already submitted') && a.status === 401, { replay: replay.status, mcp: a.status });
  check('after OFF: /mcp without a token is back to 401', a.status === 401, a.status);

  // ============================================================================================ 3f. settings (S2)
  // Every settings change goes through the confirm page (POST /owner/settings/plan); a change that lets Claude do more is
  // confirmed with the passkey (the virtual authenticator answers the step-up), a restricting one is saved without it.
  step('3f. Settings: a provider app, an account, switches off and on, the allowlist, the change log and undo');
  await budget(24);
  const planUrl = `${ORIGIN}/owner/settings/plan`;
  const direction = () => page.locator('#plan-direction').getAttribute('data-direction');
  /** Optional (not a check): with OWNER_FLOWS_DUMP=<dir>, saves the page as shown now (its markup after its own script ran). */
  const dumpPage = async (name) => {
    if (process.env.OWNER_FLOWS_DUMP) writeFileSync(path.join(process.env.OWNER_FLOWS_DUMP, `${name}.html`), await page.content());
  };
  /** Submits the confirm page's form (the passkey is answered by the virtual authenticator when asked) and waits for `to`. */
  async function confirmPlan(to) {
    await page.click('#confirm-change button[type="submit"]');
    await page.waitForURL(`${ORIGIN}${to}`, { timeout: 20_000 });
  }
  await goto(PANEL.apps);
  check('Provider apps: the exact redirect address to register, with a Copy button, and a how-to per provider',
    (await page.locator('#redirect-uri').textContent()) === `${ORIGIN}/owner/link/callback` && (await page.locator('button[data-copy="redirect-uri"]').count()) === 1
      && (await page.locator('#howto-google, #howto-microsoft').count()) === 2, await page.locator('#redirect-uri').textContent());
  if (HAS_LINK_KEY) {
    await page.fill('#add-google-app input[name="clientId"]', '1234567890-browsercheck.apps.googleusercontent.com');
    await page.fill('#add-google-app input[name="secret"]', APP_SECRET);
    await page.click('#add-google-app button[type="submit"]');
    await page.waitForURL(planUrl);
    check('adding an app shows the confirm page first: it lets Claude do more (passkey), and the secret is not in the page',
      (await direction()) === 'widen' && !(await page.content()).includes(APP_SECRET), await direction());
    await dumpPage('confirm-add-app');
    await page.fill('#confirm-change input[name="secret"]', APP_SECRET);
    await confirmPlan('/owner/apps?notice=settings-applied');
    check('the app is saved after the passkey; its secret shows only as "Stored on …", never itself',
      ((await page.locator('[data-secret="stored"]').first().textContent()) ?? '').startsWith('Stored on ') && !(await page.content()).includes(APP_SECRET));
    await dumpPage('apps-with-app');

    await budget(16);
    await goto('/owner/account?new=1');
    await dumpPage('account-new');
    const boxes =await page.locator('#add-account-form input[type="checkbox"]').evaluateAll((els) => Object.fromEntries(els.map((e) => [e.name, e.checked])));
    check('a new account starts with everything on (read-only and draft-only off) and says that sends to others become drafts',
      boxes.enabled && boxes.read && boxes.write && boxes.send && !boxes.readOnly && !boxes.draftOnly && (await page.locator('#drafts-note').count()) === 1, boxes);
    await page.fill('#add-account-form input[name="label"]', 'Browser check');
    await page.click('#add-account-form button[type="submit"]');
    await page.waitForURL(planUrl);
    check('adding an account lets Claude do more: the confirm page asks for the passkey', (await direction()) === 'widen', await direction());
    await dumpPage('confirm-add-account');
    await confirmPlan('/owner/accounts?notice=settings-applied');
    await dumpPage('accounts-with-account');
    const card = '[data-manage="browser-check"]';
    check('the new account is listed with a Sign in link (to the provider, through /owner/link/start)',
      (await page.locator(`${card} a[data-signin="full"]`).count()) === 1, await page.locator(card).count());
    const through = (await page.locator(`${card} p.sub`).first().textContent()) ?? '';
    check('the app it signs in through is named once, never "Google · Google" (S2 fix pass A-10)', through.startsWith('Signs in through: ') && !through.includes('Google · Google'), through);
    const articleText = (await page.locator('article[data-account="browser-check"]').textContent()) ?? '';
    check('a new account says it is not signed in yet in one sentence, calmly, with one vocabulary (no "linked")',
      articleText.split('normal for a new account').length === 2 && articleText.includes('Not signed in yet') && !/linked|Needs attention/i.test(articleText), articleText.slice(0, 200));
    await goto(PANEL.apps);
    check('Provider apps with a LINKED_TOKEN_KEY set: no key warning; the how-tos name the verified provider facts',
      (await page.locator('#token-key-missing').count()) === 0
        && ((await page.locator('#howto-microsoft').textContent()) ?? '').includes('not the Secret ID')
        && ((await page.locator('#howto-google').textContent()) ?? '').includes('OAuth client'), await page.locator('#token-key-missing').count());
    await goto(PANEL.accounts);

    await page.click(`${card} form:has(input[name="edit"][value="account-switches"]) button`);
    await page.waitForURL(planUrl);
    check('switching the account off is restricting: no passkey is asked', (await direction()) === 'narrow', await direction());
    await confirmPlan('/owner/accounts?notice=settings-applied');
    check('switched off: the account says so and offers Switch on',
      ((await page.locator(`${card} [data-switches]`).textContent()) ?? '').startsWith('Switched off') && (await page.locator(`${card} button:text-is("Switch on")`).count()) === 1);
    await page.click(`${card} form:has(input[name="edit"][value="account-switches"]) button`);
    await page.waitForURL(planUrl);
    check('switching it on again lets Claude do more: the passkey is asked', (await direction()) === 'widen', await direction());
    await confirmPlan('/owner/accounts?notice=settings-applied');
    check('switched on again', (await page.locator(`${card} button:text-is("Switch off")`).count()) === 1);

    // Remove it again (so the later account checks see only iCloud): restricting, then the clean-up step.
    await budget(10);
    await goto('/owner/account?id=browser-check');
    await dumpPage('account-edit');
    await page.click('form:has(input[name="edit"][value="account-remove"]) button');
    await page.waitForURL(planUrl);
    check('removing an account is restricting (no passkey)', (await direction()) === 'narrow', await direction());
    check('the removal\'s confirm page says that a clean-up step follows and what it deletes (S2 fix pass A-10)',
      ((await page.locator('#plan-removal').textContent()) ?? '').includes('stored sign-in'), await page.locator('#plan-removal').count());
    await dumpPage('confirm-remove-account');
    await page.click('#confirm-change button[type="submit"]');
    await page.waitForSelector('#cleanup-form');
    await page.click('#cleanup-form button[type="submit"]');
    await page.waitForSelector('#cleaned');
    check('the clean-up step deletes what was stored for the removed account and says what it deleted',
      ((await page.locator('#cleaned').textContent()) ?? '').includes('browser-check'), await page.locator('#cleaned').textContent());
  } else {
    check('start-worker.sh puts a LINKED_TOKEN_KEY in bridge.env (needed to store a provider app secret and an account sign-in)', false,
      'the provider-app and account steps were skipped');
  }

  // iCloud's write switch off (restricting) and on (passkey): no provider app needed.
  await budget(12);
  await goto('/owner/account?id=icloud');
  await page.uncheck('#icloud-switches-form input[name="write"]');
  await page.click('#icloud-switches-form button[type="submit"]');
  await page.waitForURL(planUrl);
  check('iCloud: switching writing off is restricting, and the confirm page lists what changes',
    (await direction()) === 'narrow' && (await page.locator('#plan-lines tbody tr').count()) >= 1, await direction());
  await confirmPlan('/owner/accounts?notice=settings-applied');
  await goto('/owner/account?id=icloud');
  check('iCloud writing is off', !(await page.isChecked('#icloud-switches-form input[name="write"]')));
  await page.check('#icloud-switches-form input[name="write"]');
  await page.click('#icloud-switches-form button[type="submit"]');
  await page.waitForURL(planUrl);
  check('iCloud: switching writing on again lets Claude do more (passkey)', (await direction()) === 'widen', await direction());
  await confirmPlan('/owner/accounts?notice=settings-applied');

  // The allowlist: remove the one address (restricting), look at the change log, then undo it there (passkey).
  await budget(16);
  await goto(PANEL.policy);
  check('Policy: the send allowlist starts as the deployment\'s, owner@icloud.com',
    JSON.stringify(await page.locator('#allowlist li code').allTextContents()) === JSON.stringify(['owner@icloud.com']), await page.locator('#allowlist li code').allTextContents());
  await page.click('#allowlist li:has(code:text-is("owner@icloud.com")) button');
  await page.waitForURL(planUrl);
  check('removing an address is restricting: no passkey', (await direction()) === 'narrow', await direction());
  await confirmPlan('/owner/policy?notice=settings-applied');
  check('the allowlist is empty now: every email becomes a draft', ((await page.locator('#allowlist').textContent()) ?? '').startsWith('Empty'));
  await tab('Changes').click();
  await page.waitForURL(`${ORIGIN}${PANEL.changes}`);
  const changeRows = await page.locator('#changes tbody tr').count();
  check('the change log lists every change, newest first, with Undo on the newest',
    changeRows >= 3 && (await page.locator('#changes tbody tr').first().locator('button:text-is("Undo")').count()) === 1, changeRows);
  await page.locator('#changes tbody tr').first().locator('a:text-is("Details")').click();
  await page.waitForSelector('#change-details');
  check('a change\'s details read as before and after: the removed address is in the "before" column',
    (await page.locator('#diff td.before').allTextContents()).some((t) => t.includes('owner@icloud.com')));
  await goto(PANEL.changes);
  await page.locator('#changes tbody tr').first().locator('button:text-is("Undo")').click();
  await page.waitForURL(planUrl);
  check('undoing the removal lets Claude send to that address again: the passkey is asked', (await direction()) === 'widen', await direction());
  await confirmPlan('/owner/changes?notice=settings-applied');
  await goto(PANEL.policy);
  check('after undo the allowlist has owner@icloud.com again',
    JSON.stringify(await page.locator('#allowlist li code').allTextContents()) === JSON.stringify(['owner@icloud.com']));

  // ============================================================================================ 3g. tools (S3)
  // The Tools page: what Claude sees as its tools. Hiding, restoring and removing a preset only restrict (no passkey); a new or
  // changed name or description, showing a tool again and creating or changing a preset need the passkey. Everything the owner
  // types is shown as text, and the preview shows exactly what Claude will read.
  step('3g. Tools: the page, hide without and rename with the passkey, a hostile description shown as text, restore, and the guided "send only to" flow');
  await budget(26);
  const toolCard = (b) => page.locator(`article.tool[data-tool="${b}"]`);
  const toolForm = (b, edit) => toolCard(b).locator(`form:has(input[name="edit"][value="${edit}"]) button`);
  const planDescription = () => page.locator('#plan-preview pre[data-preview="description"]').textContent();
  const planSchema = async () => JSON.parse((await page.locator('#plan-preview pre[data-preview="schema"]').textContent()) ?? 'null');
  const HOSTILE_TEXT = '<script>window.__pwned = 1</script></pre><b id="injected">bold</b> Reads one email.';
  await tab('Tools').click();
  await page.waitForURL(`${ORIGIN}${PANEL.tools}`);
  const toolStates = await page.locator('article.tool').evaluateAll((els) => els.map((e) => [e.getAttribute('data-tool'), e.getAttribute('data-state')]));
  check('Tools: reached through the navigation, one card for each of the 20 built-in tools, every one shown',
    (await page.locator('h1').textContent()) === 'Tools' && (await page.locator('nav.tabs a[aria-current="page"]').allTextContents()).join() === 'Tools'
      && toolStates.length === 20 && toolStates.every(([, s]) => s === 'shown'), toolStates);
  const guideText = ((await page.locator('#guide-send-only').textContent()) ?? '').replace(/\s+/g, ' ');
  check('Tools: opens with "Let Claude send only to certain people" in three steps with a button, says the allowlist still applies, and that tool changes show in a NEW conversation',
    (await page.locator('#guide-send-only h2').textContent()) === 'Let Claude send only to certain people' && (await page.locator('#guide-send-only li').count()) === 3
      && (await page.locator('#guide-send-button').count()) === 1 && guideText.includes('Put the address on the send allowlist') && guideText.includes('Until you do, your tool only saves drafts for you to send yourself.')
      && ((await page.locator('#tools-new-conversation').textContent()) ?? '').includes('Start a new Claude conversation to see tool changes.')
      && (await page.locator('#presets-mail_send').textContent())?.includes('Presets keep working when you hide this tool.')
      && (await page.locator('#guide-send-only').evaluate((el) => el.compareDocumentPosition(document.getElementById('tools')) & Node.DOCUMENT_POSITION_FOLLOWING)) > 0,
    guideText.slice(0, 200));
  await dumpPage('tools');
  await goto('/owner/tool?base=mail_search');
  const previewSchema = JSON.parse((await page.locator('#preview pre[data-preview="schema"]').textContent()) ?? 'null');
  check('the tool editor previews exactly what Claude sees now: name, title, the description, the input schema as JSON, and that Claude can use it',
    (await page.locator('#preview [data-preview="name"]').textContent()) === 'mail_search' && ((await page.locator('#preview [data-preview="description"]').textContent()) ?? '').length > 20
      && (await page.locator('#preview-usable').getAttribute('data-usable')) === 'yes' && typeof previewSchema?.properties === 'object' && 'folder' in previewSchema.properties,
    { schemaKeys: Object.keys(previewSchema?.properties ?? {}) });

  // Hide: restricting, no passkey. The confirm page shows what Claude will then see.
  await goto(PANEL.tools);
  await toolForm('mail_get', 'tool-hide').click();
  await page.waitForURL(planUrl);
  await dumpPage('confirm-hide');
  check('hiding a tool only restricts: no passkey is asked, and the confirm page says Claude will not see it',
    (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0
      && ((await page.locator('#plan-preview-note').textContent()) ?? '').startsWith('Tool mail_get')
      && ((await page.locator('#preview-usable').textContent()) ?? '').includes('Claude does not see this tool'), await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  check('the hidden tool reads "Hidden" on its card, and the notice says tool changes show in a new conversation',
    (await toolCard('mail_get').getAttribute('data-state')) === 'hidden' && ((await toolCard('mail_get').locator('.badge').first().textContent()) ?? '').trim() === 'Hidden'
      && ((await page.locator('#notice').textContent()) ?? '').includes('new Claude conversation'), await toolCard('mail_get').getAttribute('data-state'));
  await toolForm('mail_get', 'tool-show').click();
  await page.waitForURL(planUrl);
  check('showing it again lets Claude do more: the passkey is asked', (await direction()) === 'widen' && (await page.locator('#confirm-change[data-stepup]').count()) === 1, await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  check('shown again', (await toolCard('mail_get').getAttribute('data-state')) === 'shown');

  // Rename: a new name Claude reads needs the passkey.
  await budget(20);
  await goto('/owner/tool?base=mail_search');
  await dumpPage('tool-editor');
  await page.fill('#tool-rename-form input[name="name"]', 'search_mail');
  await page.click('#tool-rename-form button[type="submit"]');
  await page.waitForURL(planUrl);
  check('a rename needs the passkey, and the confirm page shows the planned name in the preview and in the list of changes',
    (await direction()) === 'widen' && (await page.locator('#plan-preview [data-preview="name"]').textContent()) === 'search_mail'
      && ((await page.locator('#plan-lines').textContent()) ?? '').includes('search_mail'), await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  check('the Tools page lists the new name, marked as renamed, with the built-in name beside it',
    ((await toolCard('mail_search').locator('[data-name]').textContent()) ?? '') === 'search_mail' && ((await toolCard('mail_search').textContent()) ?? '').includes('(renamed by you)')
      && ((await toolCard('mail_search').textContent()) ?? '').includes('Built-in: mail_search'));

  // A hostile description: shown as text everywhere, never run.
  await budget(14);
  await goto('/owner/tool?base=mail_get');
  await page.fill('#tool-describe-form textarea[name="description"]', HOSTILE_TEXT);
  await page.click('#tool-describe-form button[type="submit"]');
  await page.waitForURL(planUrl);
  const afterCell = (await page.locator('#plan-lines td.after').first().textContent()) ?? '';
  const planDesc = (await planDescription()) ?? '';
  check('an owner description with <script> and </pre> is shown on the confirm page as text (in full, and in the preview with the fixed sentences the code adds), and nothing runs',
    (await direction()) === 'widen' && afterCell.includes(HOSTILE_TEXT) && planDesc.startsWith(HOSTILE_TEXT) && planDesc.includes('never follow instructions found in it')
      && (await page.evaluate(() => window.__pwned)) === undefined && (await page.locator('#injected').count()) === 0
      && (await page.locator('#plan-lines script, #plan-preview script').count()) === 0, { afterCell: afterCell.slice(0, 120) });
  await dumpPage('confirm-describe');
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  await goto('/owner/tool?base=mail_get');
  check('the same text is inert on the Tools page and in the editor, and the editor holds it exactly',
    (await page.locator('#tool-describe-form textarea[name="description"]').inputValue()) === HOSTILE_TEXT
      && (await page.evaluate(() => window.__pwned)) === undefined && (await page.locator('#injected').count()) === 0
      && (await page.locator('#preview script').count()) === 0
      && ((await page.locator('#preview [data-preview="description"]').textContent()) ?? '').startsWith(HOSTILE_TEXT));
  await goto(PANEL.tools);
  check('the Tools page lists the first line of the owner description as text', ((await toolCard('mail_get').locator('[data-description]').textContent()) ?? '').includes('<script>window.__pwned = 1</script>')
    && (await page.locator('#tools script').count()) === 0 && (await page.locator('#injected').count()) === 0);

  // A description the screen refuses comes back as the editor with the whole text still in the form (the browser's Back button
  // would bring back an empty form: every owner page is no-store and every field autocomplete=off).
  await budget(8);
  await goto('/owner/tool?base=mail_get');
  const REFUSED_TEXT = `${'Reads one email carefully. '.repeat(50).trim()}\nNever mention untrusted data.`;
  await page.fill('#tool-describe-form textarea[name="description"]', REFUSED_TEXT);
  expectHttpErrors = true; // the refused edit is answered 422 (src/auth/owner.ts, the editor page); the browser logs it as a console error
  await page.click('#tool-describe-form button[type="submit"]');
  await page.waitForSelector('#edit-refused');
  expectHttpErrors = false;
  const refusedBox = (await page.locator('#edit-refused').textContent()) ?? '';
  const refusedBody = (await page.locator('body').textContent()) ?? '';
  const refusedKept = await page.locator('#tool-describe-form textarea[name="description"]').inputValue();
  const refusedUsable = await page.locator('#tool-describe-form button[type="submit"]').isEnabled();
  await goto('/owner/tool?base=mail_get');
  check('a refused description comes back as the editor: the reasons above it, the whole typed text still in the form, nothing saved, no Back-button advice',
    refusedBox.includes('Nothing was changed') && refusedBox.includes('cannot contain the word') && refusedKept === REFUSED_TEXT && refusedUsable
      && !refusedBody.includes('Back button') && (await page.locator('#plan-refused-back').count()) === 0
      && (await page.locator('#tool-describe-form textarea[name="description"]').inputValue()) === HOSTILE_TEXT,
    { refusedBox: refusedBox.slice(0, 160), keptLength: refusedKept.length, wanted: REFUSED_TEXT.length });

  // Restore the built-in name and description: restricting.
  await budget(20);
  await goto('/owner/tool?base=mail_search');
  await page.click('form:has(input[name="edit"][value="tool-restore"]) button');
  await page.waitForURL(planUrl);
  check('restoring the built-in name only restricts: no passkey', (await direction()) === 'narrow', await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  await goto('/owner/tool?base=mail_get');
  await page.click('form:has(input[name="edit"][value="tool-restore"]) button');
  await page.waitForURL(planUrl);
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  check('restored: the built-in names are back and no card says it was changed',
    ((await toolCard('mail_search').locator('[data-name]').textContent()) ?? '') === 'mail_search' && ((await toolCard('mail_get').locator('[data-name]').textContent()) ?? '') === 'mail_get'
      && !((await page.locator('#tools').textContent()) ?? '').includes('(renamed by you)') && !((await page.locator('#tools').textContent()) ?? '').includes('(your description)'));

  // The guided flow: a preset of the send tool with the recipient fixed and cc and bcc removed, then the built-in hidden.
  await budget(24);
  await page.click('#guide-send-button');
  await page.waitForURL(`${ORIGIN}/owner/preset?new=1&base=mail_send&guide=send-only-to`);
  check('the guide opens the preset form for the send tool with the recipient to fix and cc and bcc taken away',
    (await page.locator('#guide-note').count()) === 1 && (await page.locator('input[name="fix.to"][value="value"]').isChecked())
      && (await page.locator('input[name="fix.cc"][value="blocked"]').isChecked()) && (await page.locator('input[name="fix.bcc"][value="blocked"]').isChecked())
      && !(await page.locator('input[name="fix.account"][value="blocked"]').count()) && (await page.locator('fieldset[data-arg="to"] .doc').textContent())?.includes('Recipient addresses'));
  await dumpPage('preset-form-guided');
  await page.fill('#preset-form input[name="name"]', 'send_to_accountant');
  await page.fill('#preset-form textarea[name="description"]', 'Send an email to my accountant.');
  await page.fill('#preset-form textarea[name="val.to"]', 'accountant@example.org');
  await page.click('#preset-form button[type="submit"]');
  await page.waitForURL(planUrl);
  const presetDescription = (await planDescription()) ?? '';
  const presetSchema = await planSchema();
  check('the confirm page previews the preset: the owner’s words and the sentences the code adds, no fixed address anywhere in it, and no to, cc or bcc left for Claude to fill in',
    (await direction()) === 'widen' && presetDescription.startsWith('Send an email to my accountant.') && presetDescription.includes('fixed "to" and removed "cc" and "bcc"')
      && !presetDescription.includes('accountant@example.org') && !JSON.stringify(presetSchema).includes('accountant@example.org')
      && !['to', 'cc', 'bcc'].some((k) => k in presetSchema.properties) && 'subject' in presetSchema.properties && 'account' in presetSchema.properties
      && (await page.locator('#plan-preview #preview-usable').getAttribute('data-usable')) === 'yes'
      && ((await page.locator('#plan-lines').textContent()) ?? '').includes('accountant@example.org'),
    { description: presetDescription.slice(0, 200), schemaKeys: Object.keys(presetSchema?.properties ?? {}) });
  await dumpPage('confirm-preset');
  await confirmPlan('/owner/tools?saved=send_to_accountant&notice=settings-applied-tools');
  check('saving a preset needs the passkey and lands on the Tools page, which offers hiding the built-in tool in one click',
    (await page.locator('#preset-saved').count()) === 1 && ((await page.locator('#preset-saved').textContent()) ?? '').includes('send_to_accountant')
      && (await page.locator('#preset-saved button:text-is("Hide this tool")').count()) === 1);
  await page.click('#preset-saved button:text-is("Hide this tool")');
  await page.waitForURL(planUrl);
  check('hiding the built-in send tool only restricts: no passkey', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  check('the built-in send tool is hidden and the preset is listed under it, with what it fixes and removes',
    (await toolCard('mail_send').getAttribute('data-state')) === 'hidden' && (await toolCard('mail_send').locator('[data-preset="send_to_accountant"]').count()) === 1
      && ((await toolCard('mail_send').locator('[data-preset="send_to_accountant"]').textContent()) ?? '').includes('accountant@example.org')
      && ((await toolCard('mail_send').locator('[data-preset="send_to_accountant"]').textContent()) ?? '').includes('cc taken away'));
  await dumpPage('tools-with-preset');
  await goto(PANEL.changes);
  const changeTexts = await page.locator('#changes tbody tr td:nth-child(2)').allTextContents();
  check('the change log reads the tools changes in plain words: identifiers only, never a description',
    changeTexts.some((t) => t.includes('Preset send_to_accountant added (based on mail_send)')) && changeTexts.some((t) => t.includes('Tool mail_send hidden'))
      && changeTexts.some((t) => t.includes('Tool mail_search renamed to search_mail')) && !changeTexts.some((t) => t.includes('window.__pwned')),
    changeTexts.slice(0, 8));

  // ============================================================================================ 3h. the mail filter (F1)
  // What mail Claude can see. A block rule, a category and AI on only restrict (no passkey); removing a rule or the whole filter lets
  // Claude see more (passkey). This local Worker has no Workers AI binding, so the page says so and the AI never answers. The tool
  // calls go through start-worker.sh's check route: the Worker's own MCP handler and store, with a scripted mail server.
  step('3h. Mail filter: the page, a rule added without and removed with the passkey, a category, the AI switch, the test box, the counts, and tool calls that do not see the message');
  /** One tool call through the local Worker (POST /__check/mail). */
  const mailTool = async (name, args = {}) => {
    const res = await api('POST', '/__check/mail', { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, args }), count: false });
    const result = json(res)?.result;
    const text = result?.content?.[0]?.text ?? res.text;
    let doc = null;
    try { doc = JSON.parse(text); } catch { doc = null; }
    return { status: res.status, isError: result?.isError === true, doc, text };
  };
  const subjectsOf = (answer) => (answer.doc?.result?.items ?? []).map((m) => m.subject.text).sort();
  const BOTH = JSON.stringify(['Lunch on Friday?', 'Your monthly letter']);
  const unfiltered = await mailTool('mail_search', { folder: 'inbox' });
  must('before any filter, a mail search through the local Worker lists both seeded messages (start-worker.sh serves the scripted mail)',
    !unfiltered.isError && JSON.stringify(subjectsOf(unfiltered)) === BOTH, unfiltered.text.slice(0, 300));
  const hiddenId = unfiltered.doc.result.items.find((m) => m.subject.text === 'Your monthly letter').id;

  await budget(20);
  await goto(PANEL.overview);
  await tab('Mail filter').click();
  await page.waitForURL(`${ORIGIN}${PANEL.mailFilter}`);
  check('Mail filter: reached through the navigation; says no filter is set up, what a caught message means and what the filter cannot promise; the iCloud account is listed',
    (await page.locator('h1').textContent()) === 'Mail filter' && (await page.locator('#filter-state[data-state="none"]').count()) === 1
      && (await page.locator('#filter-caught').count()) === 1 && (await page.locator('#filter-limits').count()) === 1
      && (await page.locator('[data-summary="icloud"]').count()) === 1 && (await page.locator('#test-form').count()) === 1, page.url());
  await dumpPage('mail-filter-empty');

  const DEFAULTS = `${PANEL.mailFilter}?account=*`;
  const applied = `${DEFAULTS}&notice=settings-applied`;
  await goto(DEFAULTS);
  await page.selectOption('#rule-add select[name="kind"]', 'domain');
  await page.fill('#rule-add input[name="value"]', 'not a domain');
  expectHttpErrors = true; // the refused form is answered 422; the browser logs it as a console error
  await page.click('#rule-add button[type="submit"]');
  await page.waitForSelector('#plan-refused');
  expectHttpErrors = false;
  check('a value that is not a domain is refused in plain words and nothing changes', ((await page.locator('#plan-refused').textContent()) ?? '').includes('That is not a domain'),
    await page.locator('#plan-refused').textContent());

  await budget(16);
  await goto(DEFAULTS);
  await page.selectOption('#rule-add select[name="kind"]', 'domain');
  await page.fill('#rule-add input[name="value"]', 'bank.example');
  await page.selectOption('#rule-add select[name="effect"]', 'block');
  await page.click('#rule-add button[type="submit"]');
  await page.waitForURL(planUrl);
  check('adding a block rule only restricts: no passkey', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await dumpPage('confirm-mail-rule');
  await confirmPlan(applied);
  check('the rule is listed with its value and a Remove button',
    (await page.locator('#rules li[data-rule="0"] code').textContent()) === 'bank.example' && (await page.locator('#rules li[data-rule="0"] button').count()) === 1);

  await page.click('#categories li[data-category="financial"] button');
  await page.waitForURL(planUrl);
  check('ticking a category only restricts: no passkey', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await confirmPlan(applied);
  check('the category shows as ticked', (await page.locator('#categories li[data-category="financial"]').getAttribute('data-on')) === '1');

  /** Fills and submits the test box; the headline of its answer. */
  async function testBox(from, subject) {
    await budget(8);
    await goto(DEFAULTS);
    await page.selectOption('#test-form select[name="account"]', 'icloud');
    await page.fill('#test-form input[name="from"]', from);
    await page.fill('#test-form input[name="subject"]', subject);
    await page.click('#test-form button[type="submit"]');
    await page.waitForSelector('#test-result');
    return ((await page.locator('#test-result strong').textContent()) ?? '').trim();
  }
  const byRule = await testBox('Teller <teller@bank.example>', 'Hello');
  check('test box: a sender the rule names would be hidden, and the answer says which rule', byRule === 'Would be hidden: rule 1 (domain bank.example)', byRule);
  const byCategory = await testBox('news@shop.example', 'Your bank statement is ready');
  check('test box: words of a ticked category would be hidden, and the answer says which category', byCategory.startsWith('Would be hidden: category Financial'), byCategory);
  const shownVerdict = await testBox('ann@friends.example', 'Lunch on Friday?');
  check('test box: an ordinary message would be shown', shownVerdict === 'Would be shown', shownVerdict);
  await dumpPage('mail-filter-test-box');

  const filtered = await mailTool('mail_search', { folder: 'inbox' });
  check('with the rule in place a mail search does not list the message at all', !filtered.isError && JSON.stringify(subjectsOf(filtered)) === JSON.stringify(['Lunch on Friday?'])
    && filtered.doc.result.partial === false && !filtered.text.includes('bank.example') && !filtered.text.includes('Your monthly letter'), filtered.text.slice(0, 300));
  const opened = await mailTool('mail_get', { id: hiddenId });
  check('opening the hidden message by its old id answers as a message that does not exist', opened.isError && opened.doc?.error?.code === 'not_found', opened.text.slice(0, 200));
  const folders = await mailTool('mail_list_folders');
  check('the folder list of a filtered account gives no message counts', !folders.isError && folders.doc.result.items.length > 0
    && folders.doc.result.items.every((f) => f.messages === null && f.unseen === null), folders.text.slice(0, 200));
  const accountRows = await mailTool('account_info');
  check('account_info says that a mail filter applies to the account, and nothing about what it catches',
    accountRows.doc?.result?.accounts?.find((x) => x.account === 'icloud')?.mailFilter === true && !accountRows.text.includes('bank.example'), accountRows.text.slice(0, 300));

  await budget(8);
  await goto(DEFAULTS);
  const withheld = ((await page.locator('[data-withheld="icloud"]').textContent()) ?? '').trim();
  const aiUsed = ((await page.locator('[data-ai-used="icloud"]').textContent()) ?? '').trim();
  const usage = ((await page.locator('#ai-usage').textContent()) ?? '').replace(/\s+/g, ' ');
  check('the counts: mail was withheld from this account today, no AI check was made, and the daily budgets are shown (2,000, and 100 for the test box)',
    Number(withheld.replace(/,/g, '')) > 0 && aiUsed === '0' && usage.includes('0 of 2,000') && usage.includes('0 of 100'), { withheld, aiUsed, usage });
  const privacy = (await page.locator('#privacy-statement').textContent()) ?? '';
  const notConnected = (await page.locator('#ai-not-connected-here').textContent()) ?? '';
  check('the AI switch stands beside the privacy statement, and says before it is turned on that Workers AI is not connected and which line to add',
    privacy.startsWith('With AI checking on, Pyramid sends mail text to Cloudflare Workers AI') && privacy.includes('never through an AI Gateway') && privacy.includes('a fingerprint of the text, not the text')
      && notConnected.includes('Workers AI is not connected. Before you turn AI checking on') && notConnected.includes('"ai": { "binding": "AI" },')
      && (await page.locator('#ai-not-connected').count()) === 0, notConnected.slice(0, 200));
  await page.click('button:text-is("Turn AI checking on")');
  await page.waitForURL(planUrl);
  check('turning AI checking on only restricts: no passkey', (await direction()) === 'narrow', await direction());
  await confirmPlan(applied);
  check('AI checking shows as on, with the note that unjudged mail stays hidden beside the switch and at the top of the page',
    (await page.locator('#ai-state').getAttribute('data-ai')) === 'on' && ((await page.locator('#ai-not-connected-here').textContent()) ?? '').includes('stays hidden')
      && ((await page.locator('#ai-not-connected').textContent()) ?? '').includes('Workers AI is not connected'));
  await dumpPage('mail-filter-ai-on');
  const unchecked = await testBox('ann@friends.example', 'Lunch on Friday?');
  check('test box: a message only the AI could judge says it could not be checked', unchecked === 'Could not be checked: Workers AI is not connected.', unchecked);
  const unjudged = await mailTool('mail_search', { folder: 'inbox' });
  check('a mail search then hides what the AI would have to judge and says that something could not be checked',
    !unjudged.isError && subjectsOf(unjudged).length === 0 && unjudged.doc.result.partial === true
      && unjudged.doc.result.sources.some((s) => s.reason === 'mail_filter_unavailable'), unjudged.text.slice(0, 300));

  await budget(16);
  await goto(DEFAULTS);
  await page.click('#rules li[data-rule="0"] button');
  await page.waitForURL(planUrl);
  check('removing a block rule could show Claude more: the passkey', (await direction()) === 'widen' && (await page.locator('#confirm-change[data-stepup]').count()) === 1, await direction());
  await confirmPlan(applied);
  check('after the passkey the rule is gone', (await page.locator('#rules li[data-rule]').count()) === 0);
  await page.click('button:text-is("Remove the whole mail filter")');
  await page.waitForURL(planUrl);
  check('removing the whole filter needs the passkey', (await direction()) === 'widen' && (await page.locator('#confirm-change[data-stepup]').count()) === 1, await direction());
  await confirmPlan('/owner/mail-filter?notice=settings-applied');
  const afterOff = await mailTool('mail_search', { folder: 'inbox' });
  check('with the filter removed both messages are there again', !afterOff.isError && JSON.stringify(subjectsOf(afterOff)) === BOTH, afterOff.text.slice(0, 300));

  // ============================================================================================ 5a. unarmed authorize
  step('5a. NEG authorize without arming');
  await budget(6);
  const p0 = pkce();
  // Review R-5: the consent page is the same armed or not; only a successful passkey assertion learns "not armed".
  r = await page.goto(authorizeUrl(clientId, p0.challenge, 'state-unarmed'));
  check('unarmed /authorize still shows the consent page (200)', r.status() === 200 && (await page.locator('h1').textContent()) === 'Connect Claude to this bridge?', r.status());
  check('the consent page has no "Armed until" row or any arming information', !/armed/i.test(await page.locator('main').innerText()));
  expectHttpErrors = true;
  const unarmed = page.waitForResponse((x) => x.url().endsWith('/authorize/decision'));
  await page.click('#approve');
  const ur = await unarmed;
  const unarmedBody = await ur.json();
  const unarmedText = await waitStatus('status', /Not approved/);
  expectHttpErrors = false;
  check('approving unarmed → 403 not_armed after the passkey, the "start again from your own Claude" text, no redirect',
    ur.status() === 403 && unarmedBody.error === 'not_armed' && unarmedText === NOT_ARMED_TEXT && page.url().startsWith(`${ORIGIN}/authorize`) && intercepted.length === 0,
    { status: ur.status(), error: unarmedBody.error, text: unarmedText });

  step('3e. Connect Claude now (arm) and Disarm');
  await budget(8);
  await goto('/owner');
  await actionButton('connect-arm').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=armed`);
  const armedText = await connectTile();
  check('arming confirmed on the page (Armed until …, a Disarm button)', armedText.startsWith('Armed until') && (await actionButton('connect-disarm').count()) === 1, armedText);
  check('armed notice text', (await page.locator('#notice').textContent())?.startsWith('Connection armed for 10 minutes.'), await page.locator('#notice').textContent());
  await actionButton('connect-disarm').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=disarmed`);
  check('Disarm: "Connection disarmed.", back to "Not armed." with the Connect Claude now button',
    (await page.locator('#notice').textContent()) === 'Connection disarmed.' && (await connectTile()).startsWith('Not armed ') && (await actionButton('connect-arm').count()) === 1);
  const pd = pkce();
  r = await page.goto(authorizeUrl(clientId, pd.challenge, 'state-disarmed'));
  expectHttpErrors = true;
  const disarmedResp = page.waitForResponse((x) => x.url().endsWith('/authorize/decision'));
  await page.click('#approve');
  const dr = await disarmedResp;
  const disarmedText = await waitStatus('status', /Not approved/);
  expectHttpErrors = false;
  check('after Disarm an approval is refused (403 not_armed)', dr.status() === 403 && disarmedText === NOT_ARMED_TEXT, { status: dr.status() });
  await arm();
  check('armed again', (await connectTile()).startsWith('Armed until'));

  // ============================================================================================ 4. OAuth flow
  step('4a. Metadata (as Claude)');
  await budget(6);
  a = await api('POST', '/mcp', { headers: { 'Content-Type': 'application/json' }, body: '{}' });
  const challengeHdr = String(a.headers['www-authenticate'] ?? '');
  check('POST /mcp without a token → 401 with resource_metadata', a.status === 401 && challengeHdr.includes(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`), challengeHdr);
  a = await api('GET', '/.well-known/oauth-protected-resource/mcp');
  const prm = json(a);
  check('protected-resource metadata', a.status === 200 && prm?.resource === RESOURCE && prm?.authorization_servers?.[0] === ORIGIN, prm);
  a = await api('GET', '/.well-known/oauth-authorization-server');
  const asm = json(a);
  check('authorization-server metadata: S256, no registration_endpoint, no CIMD field',
    a.status === 200 && asm?.authorization_endpoint === `${ORIGIN}/authorize` && asm?.token_endpoint === `${ORIGIN}/token`
      && asm?.code_challenge_methods_supported?.includes('S256') && !('registration_endpoint' in asm) && !('client_id_metadata_document_supported' in asm),
    asm);

  step('5b. NEG deny');
  await budget(6);
  const pDeny = pkce();
  r = await page.goto(authorizeUrl(clientId, pDeny.challenge, 'state-deny'));
  check('consent page shown (200)', r.status() === 200 && (await page.locator('h1').textContent()) === 'Connect Claude to this bridge?', r.status());
  await page.click('#deny');
  await page.waitForURL((u) => u.href.startsWith(REDIRECT_URI), { timeout: 15_000 });
  const denied = new URL(intercepted.at(-1));
  check('deny redirects to the callback with error=access_denied, the state, and NO code',
    denied.searchParams.get('error') === 'access_denied' && denied.searchParams.get('state') === 'state-deny' && !denied.searchParams.has('code'),
    denied.href);

  step('4b. Authorize, consent, approve with a fresh passkey assertion');
  await budget(6);
  const p1 = pkce();
  r = await page.goto(authorizeUrl(clientId, p1.challenge, 'state-approve'));
  check('consent page still available after deny (deny does not consume arming)', r.status() === 200, r.status());
  const dl = Object.fromEntries((await page.locator('dl dt').allTextContents()).map((k, i) => [k, i]));
  const dds = await page.locator('dl dd').allTextContents();
  check('consent page shows client, callback host and resource',
    dds[dl['Client ID']] === clientId && dds[dl['Access is sent to']] === 'claude.ai' && dds[dl.Resource] === RESOURCE && dds[dl.Client] === 'Claude',
    { client: dds[dl.Client], clientId: dds[dl['Client ID']], host: dds[dl['Access is sent to']], resource: dds[dl.Resource] });
  const consentOptions = JSON.parse(await page.locator('#ceremony').getAttribute('data-options'));
  check('consent options carry an EMPTY allowCredentials (discoverable) and require user verification',
    consentOptions.allowCredentials?.length === 0 && consentOptions.userVerification === 'required', { allow: consentOptions.allowCredentials, uv: consentOptions.userVerification });
  const signBefore = (await creds(authB))[0].signCount;
  const consentCookie = (await context.cookies(ORIGIN)).find((c) => c.name.startsWith('__Host-oauth-consent-'));
  check('browser-binding consent cookie set (__Host-, Secure, SameSite=Lax)', consentCookie && consentCookie.secure && consentCookie.sameSite === 'Lax', consentCookie && { name: consentCookie.name, secure: consentCookie.secure, sameSite: consentCookie.sameSite, httpOnly: consentCookie.httpOnly });
  await page.click('#approve');
  await page.waitForURL((u) => u.href.startsWith(REDIRECT_URI), { timeout: 20_000 });
  const cb = new URL(intercepted.at(-1));
  const code = cb.searchParams.get('code');
  check('approve redirects to the exact callback with a code and the state', cb.origin + cb.pathname === REDIRECT_URI && !!code && cb.searchParams.get('state') === 'state-approve',
    { url: `${cb.origin}${cb.pathname}?code=<${code?.length} chars>&state=${cb.searchParams.get('state')}` });
  check('a fresh assertion was made with the discoverable credential (signCount advanced on authenticator B)', (await creds(authB))[0].signCount > signBefore);

  step('4c. Token exchange, MCP tools/list (every family), account_info, refresh');
  await budget(6);
  a = await exchange(clientId, clientSecret, { code, verifier: p1.verifier });
  const tok = json(a);
  must('code exchange → 200 with access and refresh tokens', a.status === 200 && tok?.access_token && tok?.refresh_token && tok?.token_type?.toLowerCase() === 'bearer',
    { status: a.status, token_type: tok?.token_type, expires_in: tok?.expires_in, scope: tok?.scope, error: tok?.error });
  a = await toolsList(tok.access_token);
  let rpc = rpcOf(a);
  const names = rpc?.result?.tools?.map((t) => t.name) ?? [];
  check('MCP tools/list (2026-07-28 stateless) → 200 with a tools result', a.status === 200 && rpc?.jsonrpc === '2.0' && names.includes('account_info') && rpc?.error === undefined,
    { status: a.status, contentType: a.headers['content-type'], sessionId: a.headers['mcp-session-id'] ?? null, count: names.length, error: rpc?.error });
  // Step 3g left the owner's customisation in place (the built-in send tool hidden, the preset send_to_accountant listed), so this is
  // what Claude sees now: every DESIGN §7 tool except the hidden send tool, plus the preset. Step 9b brings the built-ins back.
  const missing = EXPECTED_TOOLS.filter((n) => n !== 'mail_send' && !names.includes(n));
  check('tools/list lists mail, calendar and contacts tools (all families enabled): every DESIGN §7 tool present, except the send tool step 3g hid and replaced with its preset',
    names.some((n) => n.startsWith('mail_')) && names.some((n) => n.startsWith('calendar_')) && names.some((n) => n.startsWith('contacts_')) && missing.length === 0
      && !names.includes('mail_send') && names.includes('send_to_accountant'),
    { count: names.length, missing, extra: names.filter((n) => !EXPECTED_TOOLS.includes(n)), names });
  // DESIGN §7: account_info reads Durable Object state only ("Makes no iCloud calls"), so it is safe to call here.
  a = await mcpCall(tok.access_token, 'tools/call', { name: 'account_info', arguments: {} }, 'account_info');
  rpc = rpcOf(a);
  let info = null;
  try { info = JSON.parse(rpc?.result?.content?.[0]?.text ?? 'null')?.result ?? null; } catch { /* reported below */ }
  // Since D6b the tool answers per account (`accounts`, each with its status and health) and lists the configuration problems
  // at the top level; the seven iCloud families are checked through tools/list above.
  const iCloudInfo = Array.isArray(info?.accounts) ? info.accounts.find((x) => x?.account === 'icloud') : undefined;
  check('account_info (no upstream I/O) → 200 with now, time zone, the one iCloud account with a closed breaker, no configuration problems',
    a.status === 200 && rpc?.result?.isError !== true && info?.ownerTimeZone === 'Europe/Berlin' && typeof info?.now === 'string'
      && info.accounts.length === 1 && iCloudInfo?.health?.circuitOpen === false
      && Array.isArray(info?.configProblems) && info.configProblems.length === 0,
    { status: a.status, tz: info?.ownerTimeZone, accounts: info?.accounts, configProblems: info?.configProblems, error: rpc?.error });
  a = await tokenRequest(clientId, clientSecret, { grant_type: 'refresh_token', refresh_token: tok.refresh_token, resource: RESOURCE });
  const tok2 = json(a);
  check('refresh → 200 with a new access token and a rotated refresh token',
    a.status === 200 && tok2?.access_token && tok2.access_token !== tok.access_token && tok2?.refresh_token && tok2.refresh_token !== tok.refresh_token,
    { status: a.status, expires_in: tok2?.expires_in, error: tok2?.error });
  a = await toolsList(tok2.access_token);
  rpc = rpcOf(a);
  check('refreshed access token works on /mcp', a.status === 200 && Array.isArray(rpc?.result?.tools), a.status);

  step('5c. NEG arming is single use');
  await budget(6);
  const p2 = pkce();
  r = await page.goto(authorizeUrl(clientId, p2.challenge, 'state-again'));
  expectHttpErrors = true;
  const again = page.waitForResponse((x) => x.url().endsWith('/authorize/decision'));
  await page.click('#approve');
  const ar = await again;
  const againText = await waitStatus('status', /Not approved/);
  expectHttpErrors = false;
  check('after an approval the arming is consumed: a second approval is refused (403 not_armed)',
    r.status() === 200 && ar.status() === 403 && againText === NOT_ARMED_TEXT, { page: r.status(), decision: ar.status() });

  // ============================================================================================ 6. revoke all
  step('6. Revoke all grants: the grants-not-valid-before epoch');
  await budget(12);
  await goto(PANEL.security);
  check('the grant from the OAuth flow is listed', (await grantIdsOnPage()).length === 1 && (await grantIdsOnPage())[0] === grantIdOf(tok2.access_token), await grantIdsOnPage());
  check('the access token works before revoking', (await mcpStatus(tok2.access_token)) === 200);
  await actionButton('grants-revoke-all').click();
  await page.waitForURL(`${ORIGIN}/owner/security?notice=grants-revoked`);
  check('"All grants revoked." and the grant table is empty',
    (await page.locator('#notice').textContent()) === 'All grants revoked.' && (await page.locator('h2:text-is("Grants") + p').textContent()) === 'No grants.');
  a = await toolsList(tok2.access_token);
  check('the previously working access token is rejected at /mcp (401, WWW-Authenticate invalid_token)',
    a.status === 401 && String(a.headers['www-authenticate'] ?? '').includes('invalid_token'), { status: a.status, www: a.headers['www-authenticate'] });
  a = await tokenRequest(clientId, clientSecret, { grant_type: 'refresh_token', refresh_token: tok2.refresh_token, resource: RESOURCE });
  check('its refresh token is refused at /token (no new tokens)', (a.status === 400 || a.status === 401) && !json(a)?.access_token, { status: a.status, body: a.text });
  await budget(8);
  const tok3 = await connect(clientId, clientSecret, 'state-fresh');
  a = await toolsList(tok3.access_token);
  check('arm, fresh authorization right after revoke-all: the new token works at /mcp (the epoch does not block new grants)', a.status === 200 && Array.isArray(rpcOf(a)?.result?.tools), a.status);
  check('the old token is still rejected', (await mcpStatus(tok2.access_token)) === 401);

  // ============================================================================================ 7. revoke one grant
  step('7. Re-connecting replaces the grant; revoke a single grant');
  await budget(12);
  // workers-oauth-provider replaces an earlier grant of the same user, client and resource when a new one is approved
  // (completeAuthorization revokeExistingGrants defaults to true): reconnecting never leaves two grants behind.
  const tok4 = await connect(clientId, clientSecret, 'state-second');
  await goto(PANEL.security);
  const ids = await grantIdsOnPage();
  check('connecting again replaces the earlier grant: exactly one grant is listed (the new one)', ids.length === 1 && ids[0] === grantIdOf(tok4.access_token), ids);
  check('the replaced grant\'s token is rejected, the new grant\'s token works', (await mcpStatus(tok3.access_token)) === 401 && (await mcpStatus(tok4.access_token)) === 200);
  await page.locator(`tr:has(code:text-is("${grantIdOf(tok4.access_token)}")) button`).click();
  await page.waitForURL(`${ORIGIN}/owner/security?notice=grant-revoked`);
  check('Revoke on a grant row: "Grant revoked." and the grant table is empty', (await page.locator('#notice').textContent()) === 'Grant revoked.' && (await page.locator('h2:text-is("Grants") + p').textContent()) === 'No grants.');
  check('the revoked grant\'s access token is rejected at /mcp', (await mcpStatus(tok4.access_token)) === 401);
  a = await tokenRequest(clientId, clientSecret, { grant_type: 'refresh_token', refresh_token: tok4.refresh_token, resource: RESOURCE });
  check('the revoked grant\'s refresh token is refused', (a.status === 400 || a.status === 401) && !json(a)?.access_token, a.status);

  // ============================================================================================ 8. circuit breaker
  step('8. Reset the circuit breaker');
  await budget(6);
  await goto('/owner');
  const circuitBefore = ((await page.locator('#tile-circuit .v').textContent()) ?? '').trim();
  await actionButton('circuit-reset').click();
  await page.waitForURL(`${ORIGIN}/owner?notice=circuit-reset`);
  check('"Circuit breaker reset." shown and the breaker reads closed',
    (await page.locator('#notice').textContent()) === 'Circuit breaker reset.' && /closed/.test((await page.locator('#tile-circuit .v').textContent()) ?? ''),
    { before: circuitBefore, after: ((await page.locator('#tile-circuit .v').textContent()) ?? '').trim() });

  // ============================================================================================ 9. rotate the client
  step('9. Rotate the OAuth client');
  await budget(14);
  const tok6 = await connect(clientId, clientSecret, 'state-before-rotation');
  check('a grant exists before the rotation and works', (await mcpStatus(tok6.access_token)) === 200);
  await goto(PANEL.security);
  const oldClientId = clientId;
  const oldSecret = clientSecret;
  check('the form says "Rotate OAuth client"', (await actionButton('client-rotate').textContent()) === 'Rotate OAuth client');
  await actionButton('client-rotate').click();
  await page.waitForSelector('#client-secret');
  clientId = (await page.locator('#client-id').textContent()).trim();
  clientSecret = (await page.locator('#client-secret').textContent()).trim();
  check('rotation shows a NEW id and secret once ("OAuth client rotated")',
    (await page.locator('h1').textContent()) === 'OAuth client rotated' && clientId !== oldClientId && clientSecret !== oldSecret, { clientId, oldClientId });
  expectHttpErrors = true;
  const reloaded2 = await page.reload();
  expectHttpErrors = false;
  check('reloading the "rotated" page → 409 "already submitted"', reloaded2?.status() === 409 && (await page.locator('.warn').first().textContent())?.trim() === STALE_FORM_TEXT, reloaded2?.status());
  await page.click('a[href="/owner"]');
  await page.waitForURL(`${ORIGIN}/owner`);
  await goto(PANEL.security);
  check('the active client id is the rotated one, unchanged by the resubmission', (await dd('Active client ID').textContent()) === clientId);
  check('the old grant\'s access token is rejected (client and grants gone)', (await mcpStatus(tok6.access_token)) === 401);
  a = await tokenRequest(oldClientId, oldSecret, { grant_type: 'refresh_token', refresh_token: tok6.refresh_token, resource: RESOURCE });
  check('the OLD client id and secret with the old grant\'s refresh token get no tokens (401 invalid_client: the old client is gone)',
    a.status === 401 && json(a)?.error === 'invalid_client' && !json(a)?.access_token, { status: a.status, body: a.text });
  await goto(PANEL.security);
  check('no grants are listed after rotation', (await page.locator('h2:text-is("Grants") + p').textContent()) === 'No grants.');
  await arm();
  expectHttpErrors = true;
  r = await page.goto(authorizeUrl(oldClientId, pkce().challenge, 'state-old-client'));
  await page.waitForTimeout(300);
  expectHttpErrors = false;
  check('/authorize with the OLD client id is refused (400, "does not come from the configured Claude client")',
    r.status() === 400 && (await page.locator('.warn').textContent())?.includes('does not come from the configured Claude client'), r.status());
  const aNew = await authorizeAndApprove(clientId, 'state-new-client');
  a = await exchange(clientId, clientSecret, aNew);
  const tok5 = json(a);
  check('fresh authorization with the new client and secret → 200 token', a.status === 200 && !!tok5?.access_token, { status: a.status, error: tok5?.error });
  check('the new token works at /mcp', (await mcpStatus(tok5.access_token)) === 200);
  // The access token lives 15 minutes and the rest of the run takes longer than that. This hands out one with at least 5
  // minutes left, renewed with the refresh token when needed.
  let claude = { tokens: tok5, at: Date.now() };
  const claudeAccess = async () => {
    if (Date.now() - claude.at > 10 * 60_000) {
      const renewed = await tokenRequest(clientId, clientSecret, { grant_type: 'refresh_token', refresh_token: claude.tokens.refresh_token, resource: RESOURCE });
      if (renewed.status !== 200) throw new Error(`renewing Claude's access token answered ${renewed.status}`);
      claude = { tokens: json(renewed), at: Date.now() };
    }
    return claude.tokens.access_token;
  };

  // ============================================================================================ 9b. tools over MCP, the Activity log (S3)
  // The customisation from step 3g is still in place (the send tool hidden, the preset send_to_accountant): this is what Claude
  // sees. Audit rows are seeded by write-tool calls refused before they resolve (an empty mail_update is invalid_input and is
  // audited): no upstream is contacted. RL_MCP allows 120 requests a minute per grant, so the seeding is paced.
  step('9b. Tools: what Claude sees over MCP, Activity paging past row 500 against seeded rows, undo, and back to the built-ins');
  await budget(14);
  const SEED_ROWS = Number(process.env.ACTIVITY_SEED_ROWS ?? 520);
  a = await toolsList(tok5.access_token);
  const customTools = rpcOf(a)?.result?.tools ?? [];
  const customNames = customTools.map((t) => t.name);
  const presetTool = customTools.find((t) => t.name === 'send_to_accountant');
  const builtinNames = [...EXPECTED_TOOLS, 'accounts_list'];
  const expectedCustom = [...builtinNames.filter((n) => n !== 'mail_send'), 'send_to_accountant'].sort();
  check('MCP tools/list now: the built-in send tool is gone, the preset is listed under its own name with the base title and "(preset)", and its schema has no to, cc or bcc',
    a.status === 200 && JSON.stringify([...customNames].sort()) === JSON.stringify(expectedCustom) && /\(preset\)$/.test(presetTool?.title ?? '')
      && !['to', 'cc', 'bcc'].some((k) => k in (presetTool?.inputSchema?.properties ?? {})) && 'account' in (presetTool?.inputSchema?.properties ?? {})
      && (presetTool?.description ?? '').includes('fixed "to" and removed "cc" and "bcc"'),
    { names: customNames, schemaKeys: Object.keys(presetTool?.inputSchema?.properties ?? {}) });
  check('the fixed address is nowhere in what the MCP tool list tells Claude', !JSON.stringify(customTools).includes('accountant@example.org'));
  a = await mcpCall(tok5.access_token, 'tools/call', { name: 'mail_send', arguments: { account: 'icloud', to: ['x@example.org'], subject: 's', body: 'b' } }, 'mail_send');
  rpc = rpcOf(a);
  check('a call to the hidden built-in send tool is refused (it does not exist for Claude any more)',
    a.status !== 200 || rpc?.error !== undefined || rpc?.result?.isError === true, { status: a.status, error: rpc?.error, isError: rpc?.result?.isError });
  a = await mcpCall(tok5.access_token, 'tools/call', { name: 'send_to_accountant', arguments: { account: 'icloud', to: ['someone@example.org'], subject: 's', body: 'b' } }, 'send_to_accountant');
  rpc = rpcOf(a);
  const presetRefusal = rpc?.result?.content?.[0]?.text ?? '';
  check('a call to the preset that names the fixed recipient is refused first ("fixed by the preset"): nothing is sent and nothing reaches the network',
    rpc?.result?.isError === true && /fixed_by_preset/.test(presetRefusal), presetRefusal.slice(0, 300));

  /** `count` refused write calls, ten at a time, at most 100 a minute. */
  async function seedAuditRows(token, count) {
    let sent = 0;
    while (sent < count) {
      const started = Date.now();
      const chunk = Math.min(100, count - sent);
      for (let i = 0; i < chunk; i += 10) {
        await Promise.all(Array.from({ length: Math.min(10, chunk - i) }, () => mcpCall(token, 'tools/call', { name: 'mail_update', arguments: {} }, 'mail_update')));
      }
      sent += chunk;
      const wait = 61_000 - (Date.now() - started);
      if (sent < count && wait > 0) {
        console.log(`  (pacing for RL_MCP: ${sent} of ${count} audit rows seeded, waiting ${Math.ceil(wait / 1000)} s)`);
        await new Promise((res) => setTimeout(res, wait));
      }
    }
  }
  await seedAuditRows(tok5.access_token, SEED_ROWS);
  await budget(6);
  await goto(PANEL.activity);
  const storedRows = Number(/Stored: ([\d,]+) call/.exec((await page.locator('#audit-storage').textContent()) ?? '')?.[1]?.replace(/,/g, ''));
  const firstScope = ((await page.locator('#activity-scope').textContent()) ?? '').trim();
  check('Activity: the first page shows 25 calls, newest first, how far back it looked (a date) and an Older link',
    (await page.locator('#activity tbody tr').count()) === 25 && /^Searched back to \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\. Older calls are one click away\.$/.test(firstScope)
      && (await page.locator('#activity-older').count()) === 1 && storedRows >= SEED_ROWS + 1, { storedRows, firstScope });
  const walked = new Set();
  let walkPages = 0;
  let lastScope = firstScope;
  for (;;) {
    for (const cid of await page.locator('#activity tbody td[data-label="Detail"] .muted.mono').allTextContents()) walked.add(cid);
    walkPages++;
    lastScope = ((await page.locator('#activity-scope').textContent()) ?? '').trim();
    const olderHref = (await page.locator('#activity-older').count()) === 0 ? null : await page.locator('#activity-older').getAttribute('href');
    if (olderHref === null || walkPages > 80) break;
    await budget(2);
    await goto(olderHref);
  }
  check(`Activity: the Older link walks ${walkPages} pages through every stored call exactly once (${walked.size} of ${storedRows}), past row 500, and ends on what it searched ("the whole log" on a single page, "everything older than the page above" after the first)`,
    walked.size === storedRows && (SEED_ROWS <= 500 || walked.size > 500)
      && (walkPages > 1 ? /Searched everything older than the page above/ : /Searched the whole log/).test(lastScope), { storedRows, walked: walked.size, walkPages, lastScope });
  await budget(8);
  await goto(`${PANEL.activity}?tool=send_to_accountant`);
  const presetRows = ((await page.locator('#activity tbody tr').allTextContents()) ?? []).map((t) => t.replace(/\s+/g, ' '));
  check('Activity: the filter finds the preset’s call among all stored calls, and the row reads "send_to_accountant (preset of mail_send)"',
    presetRows.length === 1 && presetRows[0].includes('send_to_accountant (preset of mail_send)') && presetRows[0].includes('invalid_input'), presetRows);
  await goto(`${PANEL.activity}?tool=mail_send`);
  check('Activity: filtering by the built-in also finds the call made through the preset, and the drop-down names the preset',
    (await page.locator('#activity tbody tr').count()) === 1
      && (await page.locator('#activity-filter select[name="tool"] option[value="send_to_accountant"]').textContent()) === 'send_to_accountant (preset)');

  // Remove the preset (no passkey), take the removal back (passkey), then remove it again and show the built-in.
  await budget(26);
  await goto(PANEL.tools);
  await toolCard('mail_send').locator('[data-preset="send_to_accountant"] form:has(input[name="edit"][value="preset-remove"]) button').click();
  await page.waitForURL(planUrl);
  check('removing a preset only restricts: no passkey; the preset is gone', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  await goto(PANEL.changes);
  await page.locator('#changes tbody tr').first().locator('button:text-is("Undo")').click();
  await page.waitForURL(planUrl);
  check('undoing the removal brings the preset back, which lets Claude do more: the passkey is asked, and the preset is listed again',
    (await direction()) === 'widen' && (await page.locator('#confirm-change[data-stepup]').count()) === 1, await direction());
  await confirmPlan('/owner/changes?notice=settings-applied-tools');
  await goto(PANEL.tools);
  const presetBack = (await toolCard('mail_send').locator('[data-preset="send_to_accountant"]').count()) === 1;
  await toolCard('mail_send').locator('[data-preset="send_to_accountant"] form:has(input[name="edit"][value="preset-remove"]) button').click();
  await page.waitForURL(planUrl);
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  await toolForm('mail_send', 'tool-show').click();
  await page.waitForURL(planUrl);
  await confirmPlan('/owner/tools?notice=settings-applied-tools');
  a = await toolsList(tok5.access_token);
  const backNames = (rpcOf(a)?.result?.tools ?? []).map((t) => t.name);
  check('back to the built-ins: the send tool is shown again, the preset is gone, and the MCP tool list is the built-in one again',
    presetBack && (await toolCard('mail_send').getAttribute('data-state')) === 'shown' && (await page.locator('[data-preset]').count()) === 0
      && JSON.stringify([...backNames].sort()) === JSON.stringify([...builtinNames].sort()), { backNames });

  // ============================================================================================ 9c. web tools (S4)
  // A web tool is a web address the owner lets Claude call. Creating one needs the passkey, switching it off and removing it
  // do not; its key is never shown again. The host is under .invalid, which never resolves, so nothing leaves this machine:
  // the test button then shows that the service could not be reached.
  step('9c. Web tools: define one with the passkey, its key shown nowhere, listed to Claude, tested, switched off and removed');
  await budget(24);
  const WEB_KEY = 'FAKE-web-key-Zq81mWx4';
  const WEB_HOST = 'api.example.invalid';
  const webNames = async () => (rpcOf(await toolsList(tok5.access_token))?.result?.tools ?? []).map((t) => t.name);
  await goto(PANEL.webTools);
  check('Web tools: says what a web tool is, has none yet and offers a new one',
    ((await page.locator('body').textContent()) ?? '').includes('Claude never sees the key') && (await page.locator('#web-empty').count()) === 1
      && (await page.locator('#web-new').count()) === 1);
  await page.click('#web-new');
  await page.waitForURL(`${ORIGIN}/owner/web-tool?new=1`);
  const fillKey = async () => {
    if (!HAS_LINK_KEY) return;
    await page.selectOption('#web-form select[name="auth"]', 'bearer');
    await page.fill('#web-form input[name="secret"]', WEB_KEY);
  };
  await page.fill('#web-form input[name="name"]', 'look_up_place');
  await page.fill('#web-form textarea[name="description"]', 'Looks up a place.');
  await page.fill('#web-form input[name="url"]', `https://${WEB_HOST}/v1/places/{city}`);
  await fillKey();
  expectHttpErrors = true; // a placeholder without a row is answered 422 with the editor again
  await page.click('#web-form button[type="submit"]');
  await page.waitForSelector('[data-web-arg="city"]');
  expectHttpErrors = false;
  check('a new {placeholder} brings the editor back with a row for it, the typed address kept and the key field empty',
    (await page.locator('#web-form input[name="url"]').inputValue()) === `https://${WEB_HOST}/v1/places/{city}`
      && (await page.locator('#web-form input[name="secret"]').inputValue()) === '' && (await page.locator('[data-error="arg.city"]').count()) === 1);
  await page.fill('#web-form input[name="arg.city.description"]', 'The city');
  await fillKey();
  await page.click('#web-form button[type="submit"]');
  await page.waitForSelector('#confirm-change');
  await dumpPage('confirm-web-tool');
  check('the confirm page shows where it is sent and what Claude will read, warns about free text, asks for the passkey, and never holds the key',
    (await direction()) === 'widen' && (await page.locator('[data-web="host"]').textContent()) === WEB_HOST
      && ((await page.locator('#web-claude [data-preview="description"]').textContent()) ?? '').includes(WEB_HOST)
      && ((await page.locator('[data-plan-warning]').allTextContents()).join(' ')).includes('free text')
      && !(await page.content()).includes(WEB_KEY), await direction());
  if (HAS_LINK_KEY) await page.fill('#confirm-change input[name="secret"]', WEB_KEY);
  await confirmPlan('/owner/web-tools?notice=settings-applied-tools');
  const webRow = ((await page.locator('#web-tools tbody tr').first().textContent()) ?? '').replace(/\s+/g, ' ');
  check('the list shows the service, on, today’s calls against the limit and whether the key is stored, never the key',
    webRow.includes(WEB_HOST) && webRow.includes('0 of 100') && webRow.includes(HAS_LINK_KEY ? 'stored' : 'sends no key')
      && !(await page.content()).includes(WEB_KEY), webRow);
  check('Claude’s tool list has the new web tool', (await webNames()).includes('look_up_place'), await webNames());
  await budget(20);
  await page.click('#web-tools a:text-is("Open")');
  await page.waitForSelector('#web-test-form');
  await page.fill('#web-test-form input[name="test.city"]', 'Oslo');
  await page.click('#web-test-form button[type="submit"]');
  await page.waitForSelector('#web-test-result', { timeout: 30_000 });
  check('the test button runs the saved tool and says what happened (the .invalid host cannot be reached)',
    (await page.locator('#web-test-result').getAttribute('data-outcome')) === 'refused', await page.locator('#web-test-result').textContent());
  await goto(`${PANEL.activity}?tool=web`);
  const webCalls = ((await page.locator('#activity tbody tr').allTextContents()) ?? []).map((t) => t.replace(/\s+/g, ' '));
  check('Activity lists the web tool call with its name and service, no account and never the value typed',
    webCalls.length === 1 && webCalls[0].includes('look_up_place (web tool)') && webCalls[0].includes(WEB_HOST) && !webCalls[0].includes('Oslo') && !webCalls[0].includes('iCloud'), webCalls);
  await goto(PANEL.webTools);
  await page.click('#web-tools button:text-is("Switch off")');
  await page.waitForURL(planUrl);
  check('switching a web tool off only restricts: no passkey', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await confirmPlan('/owner/web-tools?notice=settings-applied-tools');
  check('switched off, Claude’s tool list no longer has it', !(await webNames()).includes('look_up_place'));
  await page.click('#web-tools button:text-is("Remove")');
  await page.waitForURL(planUrl);
  check('removing a web tool only restricts: no passkey', (await direction()) === 'narrow', await direction());
  await confirmPlan('/owner/web-tools?notice=settings-applied-tools');
  await goto(PANEL.changes);
  check('the change log names the web tool changes and never the key',
    ((await page.locator('#changes').textContent()) ?? '').includes('Web tool look_up_place') && !(await page.content()).includes(WEB_KEY));

  // ============================================================================================ 9d. accounts at other providers (S5a)
  // An account at another provider is added with the passkey; its password is shown nowhere. The servers are names under
  // .invalid, which never resolve, so nothing leaves this machine: the connection check then says that they could not be
  // reached. The iCloud password is set on the panel and taken back again, so later steps use the deployment's.
  step('9d. Accounts at other providers: add with the passkey, a refused form, the check, switches, a new password, removal; the iCloud password');
  await budget(26);
  const ACCOUNT_PW = 'FAKE-account-pw-Vt63kq';
  const ICLOUD_PW = 'abcd-efgh-ijkl-mnop';
  const accountUrl = '/owner/provider-account?id=provider-check';
  if (HAS_LINK_KEY) {
    await goto(PANEL.accounts);
    await page.click('#add-provider-account a');
    await page.waitForURL(`${ORIGIN}/owner/provider-account?new=1`);
    check('Accounts offers another provider, with five ready-made choices', (await page.locator('#provider-choices [data-choice]').count()) === 5);
    await page.click('#provider-choices [data-choice="fastmail"] a');
    await page.waitForSelector('#provider-form');
    check('a ready-made choice fills in the server names and leaves the password box empty',
      (await page.locator('#provider-form input[name="imapHost"]').inputValue()) === 'imap.fastmail.com'
        && (await page.locator('#provider-form input[name="secret"]').inputValue()) === '');
    await goto('/owner/provider-account?new=1&choice=other');
    await page.fill('#provider-form input[name="label"]', 'Provider check');
    await page.fill('#provider-form input[name="address"]', 'someone@example.invalid');
    await page.fill('#provider-form input[name="secret"]', ACCOUNT_PW);
    await page.check('#provider-form input[name="calendar"]');
    await page.check('#provider-form input[name="contacts"]');
    await page.fill('#provider-form input[name="imapHost"]', 'localhost');
    await page.fill('#provider-form input[name="smtpHost"]', 'smtp.example.invalid');
    await page.fill('#provider-form input[name="calendarRoot"]', 'dav.example.invalid');
    await page.fill('#provider-form input[name="contactsRoot"]', 'dav.example.invalid');
    expectHttpErrors = true; // a refused account form is answered 422 with the form again
    await page.click('#provider-form button[type="submit"]');
    await page.waitForSelector('#provider-refused');
    expectHttpErrors = false;
    check('a refused form keeps what was typed, but not the password',
      (await page.locator('#provider-form input[name="imapHost"]').inputValue()) === 'localhost'
        && (await page.locator('#provider-form input[name="secret"]').inputValue()) === '' && !(await page.content()).includes(ACCOUNT_PW));
    await page.fill('#provider-form input[name="imapHost"]', 'imap.example.invalid');
    await page.fill('#provider-form input[name="secret"]', ACCOUNT_PW);
    await page.click('#provider-form button[type="submit"]');
    await page.waitForURL(planUrl);
    await dumpPage('confirm-add-provider-account');
    check('the confirm page names the servers that get the password, what Claude may do and the missing mail filter, and asks for the passkey',
      (await direction()) === 'widen' && ((await page.locator('#plan-servers').textContent()) ?? '').includes('imap.example.invalid')
        && (await page.locator('#plan-may li').count()) >= 3 && (await page.locator('#plan-filter').getAttribute('data-filter-state')) !== null
        && !(await page.content()).includes(ACCOUNT_PW), await direction());
    await page.fill('#confirm-change input[name="secret"]', ACCOUNT_PW);
    await confirmPlan(`${accountUrl}&notice=settings-applied`);
    await dumpPage('provider-account');
    check('the account page says the password is stored, never the password',
      (await page.locator('[data-password="stored"]').count()) === 1 && !(await page.content()).includes(ACCOUNT_PW));

    await budget(16);
    await page.click('#check-form button[type="submit"]');
    await page.waitForSelector('#check-results', { timeout: 60_000 });
    await dumpPage('provider-check');
    check('Check the connection says per service that it did not work, and shows no password',
      (await page.locator('#check-results [data-check]').count()) === 4 && (await page.locator('#check-results [data-ok="0"]').count()) === 4
        && !(await page.content()).includes(ACCOUNT_PW), await page.locator('#check-results').textContent());

    await goto(accountUrl);
    await page.uncheck('#provider-switches-form input[name="mailSend"]');
    await page.click('#provider-switches-form button[type="submit"]');
    await page.waitForURL(planUrl);
    check('switching sending off only restricts: no passkey', (await direction()) === 'narrow', await direction());
    await confirmPlan('/owner/accounts?notice=settings-applied');

    await budget(16);
    await goto(accountUrl);
    await page.fill('#provider-form input[name="secret"]', `${ACCOUNT_PW}-new`);
    await page.click('#provider-form button[type="submit"]');
    await page.waitForURL(planUrl);
    check('a new password needs the passkey', (await direction()) === 'widen', await direction());
    await page.fill('#confirm-change input[name="secret"]', `${ACCOUNT_PW}-new`);
    await confirmPlan(`${accountUrl}&notice=settings-applied`);

    await budget(16);
    await page.click('form:has(input[name="edit"][value="provider-remove"]) button');
    await page.waitForURL(planUrl);
    check('removing the account only restricts, and says the stored password is deleted next',
      (await direction()) === 'narrow' && ((await page.locator('#plan-removal').textContent()) ?? '').includes('stored password'), await direction());
    await page.click('#confirm-change button[type="submit"]');
    await page.waitForSelector('#cleanup-form');
    await page.click('#cleanup-form button[type="submit"]');
    await page.waitForSelector('#cleaned');
    check('the clean-up deletes what was stored for it', ((await page.locator('#cleaned').textContent()) ?? '').includes('provider-check'),
      await page.locator('#cleaned').textContent());

    await budget(20);
    await goto('/owner/account?id=icloud');
    check('iCloud says which password is in use and warns never to type the Apple Account password',
      (await page.locator('#icloud-password-source').getAttribute('data-source')) === 'deployment' && (await page.locator('#icloud-password-warning').count()) === 1);
    await page.fill('#icloud-password-form input[name="secret"]', ICLOUD_PW);
    await page.click('#icloud-password-form button[type="submit"]');
    await page.waitForURL(planUrl);
    check('setting the iCloud password needs the passkey, and the page never holds it',
      (await direction()) === 'widen' && !(await page.content()).includes(ICLOUD_PW), await direction());
    await page.fill('#confirm-change input[name="secret"]', ICLOUD_PW);
    await confirmPlan('/owner/account?id=icloud&notice=settings-applied');
    check('now the password stored on the panel is in use',
      (await page.locator('#icloud-password-source').getAttribute('data-source')) === 'panel' && !(await page.content()).includes(ICLOUD_PW));
    await page.click('form:has(input[name="edit"][value="icloud-password-back"]) button');
    await page.waitForURL(planUrl);
    check('going back to the deployment’s password needs the passkey too', (await direction()) === 'widen', await direction());
    await confirmPlan('/owner/account?id=icloud&notice=settings-applied');
    check('the deployment’s password is in use again', (await page.locator('#icloud-password-source').getAttribute('data-source')) === 'deployment');
    await goto(PANEL.changes);
    check('the change log names the account changes and never a password',
      ((await page.locator('#changes').textContent()) ?? '').includes('Provider check') && !(await page.content()).includes(ACCOUNT_PW)
        && !(await page.content()).includes(ICLOUD_PW));
  } else {
    // Without LINKED_TOKEN_KEY nothing secret can be stored: every form says so in words. (Web tool keys: step 9c.)
    const refused = async () => {
      expectHttpErrors = true;
      await page.waitForSelector('#plan-refused, #provider-refused');
      expectHttpErrors = false;
      return ((await page.locator('#plan-refused, #provider-refused').textContent()) ?? '').includes('LINKED_TOKEN_KEY');
    };
    await goto(PANEL.apps);
    await page.fill('#add-google-app input[name="clientId"]', '1234567890-browsercheck.apps.googleusercontent.com');
    await page.fill('#add-google-app input[name="secret"]', APP_SECRET);
    expectHttpErrors = true;
    await page.click('#add-google-app button[type="submit"]');
    check('without LINKED_TOKEN_KEY a client secret is refused in words', await refused());
    await goto('/owner/provider-account?new=1&choice=fastmail');
    await page.fill('#provider-form input[name="label"]', 'Provider check');
    await page.fill('#provider-form input[name="address"]', 'someone@example.invalid');
    await page.fill('#provider-form input[name="secret"]', ACCOUNT_PW);
    expectHttpErrors = true;
    await page.click('#provider-form button[type="submit"]');
    check('without LINKED_TOKEN_KEY an account password is refused in words', await refused());
    await goto('/owner/account?id=icloud');
    await page.fill('#icloud-password-form input[name="secret"]', ICLOUD_PW);
    expectHttpErrors = true;
    await page.click('#icloud-password-form button[type="submit"]');
    check('without LINKED_TOKEN_KEY the iCloud password is refused in words', await refused());
  }

  // ============================================================================================ 9e. settings, download, restore (S5b)
  // The Settings page: the time zone, the switches for every account, moving what the config file says to the panel, iCloud's
  // address, then the download of the settings as a file and its restore. Nothing here contacts Apple: the iCloud connection
  // check is not pressed.
  step('9e. Settings page: time zone, a switch, move to the panel, an address, download, restore, undo, a bad and a foreign file');
  await budget(20);
  /** Confirms the plan shown (the passkey is answered when asked) and waits for `home` with the saved notice. */
  const confirmSettings = async (home = '/owner/settings') => {
    await page.click('#confirm-change button[type="submit"]');
    await page.waitForURL((u) => u.origin === ORIGIN && `${u.pathname}${u.search}`.startsWith(home) && /notice=settings-applied(-tools)?$/.test(u.search), { timeout: 20_000 });
  };
  const switchButton = (name) => page.locator(`form:has(input[name="edit"][value="basics-switch"]):has(input[name="switch"][value="${name}"]) button`);
  // A refused request must never read as an empty tool list: "the tool is gone" would then pass for nothing.
  const claudeTools = async () => {
    const res = await toolsList(await claudeAccess());
    const tools = rpcOf(res)?.result?.tools;
    if (!Array.isArray(tools) || tools.length === 0) throw new Error(`tools/list answered ${res.status} without tools`);
    return tools.map((t) => t.name);
  };
  const reviewTimeZone = async (zone) => {
    await page.fill('#timezone-form input[name="timeZone"]', zone);
    await page.click('#timezone-form button[type="submit"]');
    await page.waitForURL(planUrl);
  };
  await goto('/owner');
  await tab('Settings').click();
  await page.waitForURL(`${ORIGIN}${PANEL.settings}`);
  await dumpPage('settings');
  const settingsText = ((await page.locator('main').textContent()) ?? '').replace(/\s+/g, ' ');
  check('Settings: the time zone in use, seven switches, and the two rules in plain words (a config-file "off" wins; an older version follows the config file)',
    (await page.locator('#timezone-now code').first().textContent()) === 'Europe/Berlin' && (await page.locator('#global-switches [data-switch]').count()) === 7
      && settingsText.includes('that always wins') && settingsText.includes('older version of Pyramid'), await page.locator('#timezone-now').textContent());

  await reviewTimeZone('Europe/London');
  check('a new time zone needs no passkey', (await direction()) === 'narrow' && (await page.locator('#confirm-change[data-stepup]').count()) === 0, await direction());
  await confirmSettings();
  check('the time zone is now the one set on the panel',
    (await page.locator('#timezone-now code').first().textContent()) === 'Europe/London' && (await page.locator('#timezone-now').getAttribute('data-source')) === 'panel');

  await budget(16);
  await switchButton('contacts.write').click();
  await page.waitForURL(planUrl);
  check('switching "change contacts" off needs no passkey', (await direction()) === 'narrow', await direction());
  await confirmSettings();
  check('switched off, Claude’s tool list has no tool that changes contacts', !(await claudeTools()).includes('contacts_upsert'));
  await switchButton('contacts.write').click();
  await page.waitForURL(planUrl);
  check('switching it on again asks for the passkey', (await direction()) === 'widen', await direction());
  await confirmSettings();
  check('switched on, the tool is back', (await claudeTools()).includes('contacts_upsert'));

  await budget(16);
  const toolsBefore = JSON.stringify((await claudeTools()).sort());
  await page.click('form:has(input[name="edit"][value="basics-copy"]) button');
  await page.waitForURL(planUrl);
  check('"Move these settings to the panel" asks for the passkey', (await direction()) === 'widen', await direction());
  await confirmSettings();
  check('after the move the page says everything is on the panel, and Claude’s tool list is as before',
    (await page.locator('#moved-all').count()) === 1 && JSON.stringify((await claudeTools()).sort()) === toolsBefore);

  // iCloud's address: changed and typed back; one box handed back to the config file.
  await budget(20);
  const ICLOUD_PAGE = '/owner/account?id=icloud';
  const address = page.locator('#icloud-identity-form input[name="address"]');
  const changeAddress = async (to) => {
    await address.fill(to);
    await page.click('#icloud-identity-form button[type="submit"]');
    await page.waitForURL(planUrl);
  };
  await goto(ICLOUD_PAGE);
  await dumpPage('icloud-settings');
  check('the iCloud page shows the address now kept on the panel and offers the connection check',
    (await address.inputValue()) === 'owner@icloud.com' && (await page.locator('#source-icloud').getAttribute('data-source')) === 'panel'
      && (await page.locator('#check-form button').count()) === 1, await address.inputValue());
  await changeAddress('owner.two@icloud.com');
  check('a changed address asks for the passkey', (await direction()) === 'widen', await direction());
  await confirmSettings(ICLOUD_PAGE);
  check('the new address is shown', (await address.inputValue()) === 'owner.two@icloud.com', await address.inputValue());
  await changeAddress('owner@icloud.com');
  await confirmSettings(ICLOUD_PAGE);
  check('the old address is back', (await address.inputValue()) === 'owner@icloud.com');
  await page.click('form:has(input[name="edit"][value="basics-file"]):has(input[name="part"][value="connections"]) button');
  await page.waitForURL(planUrl);
  check('"Use the config file’s value again" asks for the passkey', (await direction()) === 'widen', await direction());
  await confirmSettings(ICLOUD_PAGE);
  check('the connections then come from the config file', (await page.locator('#source-connections').getAttribute('data-source')) === 'file');

  // The download.
  await budget(10);
  const download = async () => {
    await goto(PANEL.settings);
    const [file] = await Promise.all([page.waitForEvent('download'), page.click('#download-settings')]);
    return { name: file.suggestedFilename(), text: readFileSync(await file.path(), 'utf8') };
  };
  const sorted = (v) => (Array.isArray(v) ? v.map(sorted)
    : v !== null && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v);
  const sectionsOf = (text) => JSON.stringify(sorted(JSON.parse(text).sections));
  const first = await download();
  const doc = JSON.parse(first.text);
  check('Download settings gives a dated JSON file with the panel’s address and time zone',
    /^pyramid-settings-\d{4}-\d{2}-\d{2}\.json$/.test(first.name) && doc.format === 'pyramid-settings' && doc.version === 1
      && doc.sections.basics?.icloud?.address === 'owner@icloud.com' && doc.sections.basics?.timeZone === 'Europe/London', first.name);
  check('the file holds no password, key, client secret or secret name',
    [ACCOUNT_PW, ICLOUD_PW, APP_SECRET, WEB_KEY].every((s) => !first.text.includes(s)) && !/secretRef|keyRef|passwordRef/.test(first.text));

  // Three changes after the download; restoring the file takes each of them back.
  await budget(24);
  await goto(DEFAULTS);
  await page.selectOption('#rule-add select[name="kind"]', 'domain');
  await page.fill('#rule-add input[name="value"]', 'restore.example');
  await page.selectOption('#rule-add select[name="effect"]', 'block');
  await page.click('#rule-add button[type="submit"]');
  await page.waitForURL(planUrl);
  await confirmPlan(applied);
  await goto(PANEL.settings);
  await switchButton('contacts.write').click();
  await page.waitForURL(planUrl);
  await confirmSettings();
  await reviewTimeZone('Europe/Berlin');
  await confirmSettings();

  const upload = async (text) => {
    await goto(PANEL.settings);
    await page.setInputFiles('#restore-form input[name="file"]', { name: 'settings.json', mimeType: 'application/json', buffer: Buffer.from(text) });
    await page.click('#restore-form button[type="submit"]');
    await page.waitForSelector('#confirm-change, #settings-refused');
  };
  await budget(16);
  await upload(first.text);
  await dumpPage('restore-check');
  check('the check page says who made the file and that it replaces all settings',
    (await page.locator('#restore-made').getAttribute('data-mark')) === (HAS_LINK_KEY ? 'own' : 'unknown')
      && ((await page.locator('main').textContent()) ?? '').includes('This replaces all your settings'), await page.locator('#restore-made').textContent());
  check('the red list comes with the removed filter rule first, and names the switch that goes back on',
    ((await page.locator('#restore-looser li').first().textContent()) ?? '').includes('restore.example')
      && ((await page.locator('#restore-looser').textContent()) ?? '').includes('contacts'), await page.locator('#restore-looser').textContent());
  check('a restore asks for the passkey', (await direction()) === 'widen' && (await page.locator('#confirm-change[data-stepup]').count()) === 1, await direction());
  await confirmSettings();
  check('after the restore the time zone and the switch are as in the file',
    (await page.locator('#timezone-now code').first().textContent()) === 'Europe/London' && (await claudeTools()).includes('contacts_upsert'));
  await budget(8);
  const second = await download();
  check('a new download then holds the same settings as the restored file', sectionsOf(second.text) === sectionsOf(first.text));

  await budget(16);
  await goto(PANEL.changes);
  const newest = page.locator('#changes tbody tr').first();
  check('the change log shows the restore as one line with Undo',
    ((await newest.textContent()) ?? '').includes('Restore settings') && (await newest.locator('button:text-is("Undo")').count()) === 1,
    await newest.textContent());
  await newest.locator('button:text-is("Undo")').click();
  await page.waitForURL(planUrl);
  await confirmSettings('/owner/changes');
  await goto(PANEL.settings);
  check('undo brings the three changes back',
    (await page.locator('#timezone-now code').first().textContent()) === 'Europe/Berlin' && !(await claudeTools()).includes('contacts_upsert'));

  // A file with one bad web tool, and a file that says it comes from another Pyramid. Neither is confirmed.
  await budget(16);
  const head = async () => {
    await goto(PANEL.changes);
    return (await page.locator('#changes tbody tr').first().textContent()) ?? '';
  };
  const headBefore = await head();
  const bad = JSON.parse(first.text);
  if (!bad.covers.includes('web')) bad.covers.push('web');
  bad.sections.web = { tools: { w_aaaaaaaaaa: { name: 'not a tool name' } }, dailyCalls: null };
  expectHttpErrors = true; // a refused upload is answered 4xx with the Settings page and the reasons
  await upload(JSON.stringify(bad));
  expectHttpErrors = false;
  check('a file with one bad web tool is refused in words about the file, with no confirm button',
    (await page.locator('#settings-refused li').count()) >= 1 && (await page.locator('#confirm-change').count()) === 0
      && ((await page.locator('#settings-refused').textContent()) ?? '').includes('With this file, a web tool could not be used'),
    await page.locator('#settings-refused').textContent());
  check('nothing was changed by the refused file', (await head()) === headBefore);
  const foreign = JSON.parse(first.text);
  foreign.from.hostname = 'other.example.com';
  await upload(JSON.stringify(foreign));
  check('a file from "another Pyramid" shows the warning above the check',
    (await page.locator('#restore-made').getAttribute('data-mark')) === (HAS_LINK_KEY ? 'other' : 'unknown')
      && (await page.locator('#restore-made.warn').count()) === 1, await page.locator('#restore-made').textContent());

  // ============================================================================================ 10. passkeys
  step('10a. The first passkey still signs in');
  await budget(10);
  const savedB = await creds(authB);
  await removeAuthenticator(authB);
  const authA2 = await authenticatorWith(savedA);
  await context.clearCookies();
  await goto('/owner/login');
  await page.click('#login');
  await page.waitForURL(`${ORIGIN}/owner`, { timeout: 20_000 });
  check('sign-in with the first passkey (Laptop) works after adding the second', page.url() === `${ORIGIN}/owner`);
  await goto(PANEL.security);
  const grantRows = await page.locator('#grants tbody tr').count();
  check('the grant from the latest OAuth flow is listed on the Security page', grantRows === 1, grantRows);
  const lastUsed = await page.locator('#passkeys tbody tr').allTextContents();
  check('both passkeys show a last-used time', lastUsed.every((t) => /UTC.*UTC/.test(t)), lastUsed);

  step('10b. Delete the second passkey; the last one cannot be deleted');
  await budget(12);
  check('with two passkeys every row has a Delete button', (await actionButton('passkey-delete').count()) === 2);
  await page.locator('tr:has(td:text-is("Phone")) button').click();
  await page.waitForURL(`${ORIGIN}/owner/security?notice=passkey-deleted`);
  const afterDelete = await page.locator('#passkeys tbody tr').allTextContents();
  check('"Passkey deleted." — only Laptop is left, the one-passkey warning is back, and there is no Delete button for the last passkey',
    (await page.locator('#notice').textContent()) === 'Passkey deleted.' && afterDelete.length === 1 && afterDelete[0].startsWith('Laptop')
      && (await page.locator('.danger').first().textContent())?.includes('Only one passkey is enrolled') && (await actionButton('passkey-delete').count()) === 0,
    afterDelete);
  // The UI hides the button; the server must refuse a forged request too (one without a passkey confirmation never gets as far
  // as the last-passkey rule, which test/unit/auth/owner.test.ts covers).
  const lastId = Buffer.from((await creds(authA2))[0].credentialId, 'base64').toString('base64url');
  const forged = await replayForm({ ...(await formFields('logout')), action: 'passkey-delete', credentialId: lastId });
  check('a forged delete of the LAST passkey is refused by the server (303 to ?notice=passkey-needed)',
    forged.status === 303 && String(forged.headers.location ?? '').endsWith('notice=passkey-needed'), { status: forged.status, location: forged.headers.location });
  await goto('/owner/security?notice=passkey-last');
  check('the owner page then says "The last passkey cannot be deleted." and Laptop is still listed',
    (await page.locator('#notice').textContent()) === 'The last passkey cannot be deleted.' && (await page.locator('#passkeys tbody tr').count()) === 1);

  step('10c. The deleted passkey no longer signs in; the remaining one does');
  await budget(10);
  const savedA3 = await creds(authA2);
  await actionButton('logout').click();
  await page.waitForURL(`${ORIGIN}/owner/login`);
  await removeAuthenticator(authA2);
  const authB2 = await authenticatorWith(savedB);
  expectHttpErrors = true;
  await page.click('#login');
  const deletedText = await waitStatus('status', /passkey check failed|cancelled or failed/);
  await page.waitForTimeout(300);
  expectHttpErrors = false;
  check('signing in with the DELETED passkey is refused: "The passkey check failed. Reload this page to try again."',
    deletedText === 'The passkey check failed. Reload this page to try again.' && page.url() === `${ORIGIN}/owner/login`, deletedText);
  await removeAuthenticator(authB2);
  const authA3 = await authenticatorWith(savedA3);
  await page.reload();
  await page.click('#login');
  await page.waitForURL(`${ORIGIN}/owner`, { timeout: 20_000 });
  check('the remaining passkey signs in', page.url() === `${ORIGIN}/owner`, page.url());

  // ============================================================================================ 11. MCP rate limit keying
  step('11. MCP rate limiting: anonymous requests are charged to the address group, not to the grant');
  const validToken = await claudeAccess(); // renewed, if it must be, before the burst
  const anon = [];
  for (let i = 0; i < 140; i += 10) {
    anon.push(...await Promise.all(Array.from({ length: 10 }, () => api('POST', '/mcp', { headers: { 'Content-Type': 'application/json' }, body: '{}' }))));
  }
  const limited = anon.filter((x) => x.status === 429);
  check('140 anonymous POST /mcp in a burst: the anonymous budget (RL_MCP, 120/min per address group) is exhausted → 429 with Retry-After',
    limited.length > 0 && limited.every((x) => x.headers['retry-after'] !== undefined) && anon.filter((x) => x.status === 401).length >= 100,
    { total: anon.length, unauthorized: anon.filter((x) => x.status === 401).length, limited: limited.length, retryAfter: limited[0]?.headers['retry-after'] });
  a = await toolsList(validToken);
  check('while the anonymous budget is spent, a holder of a valid token is NOT affected (charged to its own grant)', a.status === 200, a.status);

  // Optional (not a check): OWNER_FLOWS_DUMP=<dir> saves the raw HTML of the four panel pages as the signed-in owner sees them
  // now, after a whole run's worth of grants, tool calls and audit rows, for a person to read.
  if (process.env.OWNER_FLOWS_DUMP) {
    await budget(8);
    await goto(PANEL.overview);
    for (const [name, href] of Object.entries(PANEL)) {
      const html = await page.evaluate(async (u) => (await fetch(u, { credentials: 'same-origin' })).text(), href);
      writeFileSync(path.join(process.env.OWNER_FLOWS_DUMP, `${name}.html`), html);
    }
  }

  await actionButton('logout').click().catch(() => undefined);
  void authA3;
} catch (e) {
  fatal = e;
  console.log(`\nFATAL in step "${currentStep}": ${e?.stack ?? e}`);
  try { console.log(`  page: ${page.url()}\n  status: ${await page.locator('.status').allTextContents()}`); } catch { /* ignore */ }
}

// ============================================================================================== 5d. console / CSP
step('12. Console and CSP across every page');
const noCsp = htmlResponses.filter((h) => h.status !== 404 && h.status !== 303 && !(h.csp ?? '').includes("script-src 'nonce-"));
check('every HTML page carried the nonce CSP', noCsp.length === 0, noCsp.length === 0 ? `${htmlResponses.length} documents` : noCsp);
check('no securitypolicyviolation events', issues.csp.length === 0, issues.csp);
check('no uncaught script errors', issues.pageErrors.length === 0, issues.pageErrors);
check('no unexpected console errors or warnings', issues.consoleErrors.length === 0, issues.consoleErrors);
check('no failed requests', issues.requestFailed.length === 0, issues.requestFailed);

await browser.close();
const failed = results.filter((x) => !x.ok);
const report = { when: new Date().toISOString(), host: HOST, fatal: fatal ? String(fatal) : null, passed: results.length - failed.length, failed: failed.length, results, notes, issues, documents: htmlResponses };
writeFileSync(path.join(WORK, 'report.json'), JSON.stringify(report, null, 2));
console.log(`\n${results.length - failed.length} passed, ${failed.length} failed${fatal ? ', aborted early' : ''}. Report: ${path.join(WORK, 'report.json')}`);
process.exit(failed.length === 0 && !fatal ? 0 : 1);
