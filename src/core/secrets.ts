// The secrets broker (GATEWAY-DESIGN §6.6, P4b; SEC-99). The ONLY module that reads a secret's value from `env` or indexes
// `env` by a computed secret name; every other module asks it (scan rules R1–R3 in test/security/env-rules.test.ts).
//
// Rules this module keeps:
//  - A value leaves only as a function's return value: nothing here logs, and no error carries a value or a name
//    (an unknown name is a programming error and throws a bare `internal`).
//  - The fixed secrets are a closed set (SECRET_NAMES); each accessor accepts only the names that make sense for it.
//    Presence alone (`secretPresent`) accepts any name, because the typed config model's secret-name rule checks
//    names the owner declares; that computed lookup happens here and nowhere else.
//  - A missing, empty or non-string secret behaves exactly as each call site behaved before the broker: presence is
//    false, strength is 'absent', and the value accessors return null (or undefined for the setup token), so every
//    caller keeps its own fail-closed answer at the same point in its flow.
//  - No `cloudflare:*` import: the module loads in plain Node too.
import { setupTokenStrength, type SetupTokenStrength } from './config';
import { b64urlDecode, b64urlEncode, sha256Hex } from './crypto';
import type { Env } from './env';
import { BridgeError } from './errors';
import { ICLOUD_PANEL_LOGIN, endpointsHash, endpointsText, type PasswordOwner } from './provider-endpoints';
import { getState, stateCall } from './state';

/** Every secret the Worker reads by a fixed name. (S2: the OAuth client secrets moved to the panel; see the end.) */
export const SECRET_NAMES = Object.freeze([
  'APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY',
] as const);
export type SecretName = (typeof SECRET_NAMES)[number];
/** Passwords of a core-run login (IMAP LOGIN, SMTP AUTH, DAV Basic). */
export type PasswordSecretName = 'APPLE_APP_PASSWORD';
/** Secrets judged by the SETUP_TOKEN strength rule (config.ts setupTokenStrength). */
export type StrengthSecretName = 'SETUP_TOKEN' | 'LINKED_TOKEN_KEY';

const PASSWORD_NAMES: ReadonlySet<string> = new Set<PasswordSecretName>(['APPLE_APP_PASSWORD']);
const STRENGTH_NAMES: ReadonlySet<string> = new Set<StrengthSecretName>(['SETUP_TOKEN', 'LINKED_TOKEN_KEY']);

/** The one place `env` is indexed by a name: the raw binding, whatever its type. */
function raw(env: Env, name: string): unknown {
  return (env as unknown as Record<string, unknown>)[name];
}

/** The raw value of a fixed secret; refuses a name outside `allowed` (a programming error, so no detail). */
function fixed(env: Env, name: string, allowed: ReadonlySet<string>): unknown {
  if (typeof name !== 'string' || !allowed.has(name)) throw new BridgeError('internal');
  return raw(env, name);
}

/** A non-empty string, else null. */
function nonEmpty(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

/**
 * Whether `name` is bound to a non-empty string. Any name: the fixed secrets and the names the gateway config model
 * declares (config/load.ts's secret-name rule and memo). Reads presence only.
 */
export function secretPresent(env: Env, name: string): boolean {
  return typeof name === 'string' && nonEmpty(raw(env, name)) !== null;
}

/** The SETUP_TOKEN strength rule applied to SETUP_TOKEN or LINKED_TOKEN_KEY ('absent' when missing or not a string). */
export function secretStrength(env: Env, name: StrengthSecretName): SetupTokenStrength {
  return setupTokenStrength(fixed(env, name, STRENGTH_NAMES));
}

/**
 * The `Authorization` header value `Basic base64(utf8(user:password))` for `user` and the password secret `name`, or
 * null when that secret is missing, empty or not a string. Egress attaches it only after validating the request.
 */
export function basicAuthorization(env: Env, user: string, name: PasswordSecretName): string | null {
  const password = nonEmpty(fixed(env, name, PASSWORD_NAMES));
  if (password === null) return null;
  const bytes = new TextEncoder().encode(`${user}:${password}`);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

/** The password secret `name` for a login the core runs itself (IMAP, SMTP), or null when missing, empty or not a string. */
export function loginPassword(env: Env, name: PasswordSecretName): string | null {
  return nonEmpty(fixed(env, name, PASSWORD_NAMES));
}

/**
 * SETUP_TOKEN as bound when it is a string (empty and weak strings included: the setup flow classifies it and hashes
 * it either way, so open and closed cost the same), else undefined.
 */
export function setupToken(env: Env): string | undefined {
  const v = raw(env, 'SETUP_TOKEN');
  return typeof v === 'string' ? v : undefined;
}

/** LINKED_TOKEN_KEY when it passes the strength rule, else null (then nothing can be sealed or opened). */
export function linkedTokenKey(env: Env): string | null {
  const v = raw(env, 'LINKED_TOKEN_KEY');
  return setupTokenStrength(v) === 'strong' && typeof v === 'string' ? v : null;
}

/**
 * 16 hex of sha256('fp1:' + password), with '' for a missing or non-string password. Identifies the secret for the
 * circuit breaker without revealing it. The derivation is pinned (a changed fingerprint resets an open breaker).
 */
export async function secretFingerprint(env: Env, name: PasswordSecretName): Promise<string> {
  const v = fixed(env, name, PASSWORD_NAMES);
  return (await sha256Hex(`fp1:${typeof v === 'string' ? v : ''}`)).slice(0, 16);
}

// ---------------------------------------------------------------------------------------------------------------------
// Sealed panel secrets (S2): the client secret of each provider app is entered once on the owner panel and stored only
// sealed, in the Durable Object's `secrets` table under `app:<appId>:<first 12 hex of sha256(clientId)>`. The key is
// HKDF-SHA-256 over LINKED_TOKEN_KEY with the linked-accounts salt and the info 'app-secret-v1' (a key of its own: a
// value sealed for a link never opens as a panel secret and the reverse); AES-256-GCM; the 's1.' form. The additional
// data `app1:<appId>:<provider>:<clientId>` binds a secret to its app AND its client id, so a changed client id makes
// the old secret unopenable. Who may call what:
//   - sealPanelSecret: only src/settings/store.ts (the panel's apply);
//   - appClientSecret: only src/core/egress.ts, which attaches the value to that app's token request and nothing else;
//   - secretGet (the Durable Object method) is called here and nowhere else.
// Nothing here logs, and no error carries a value, a name or the client id.

/** A panel-entered secret: 8..512 printable ASCII characters, no space. */
export const PANEL_SECRET_RE = /^[!-~]{8,512}$/;

const encoder = new TextEncoder();
const SALT = encoder.encode('icloud-mcp-bridge/linked-accounts');
const APP_SECRET_INFO = encoder.encode('app-secret-v1');
const SEALED_RE = /^s1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{24,16384})$/;
const APP_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
const CLIENT_ID_RE = /^[!-~]{1,256}$/;

function freshBytes(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const c = new Uint8Array(b.byteLength);
  c.set(b);
  return c;
}

/** The AES-GCM key of panel secrets, or null when LINKED_TOKEN_KEY is absent or weak. */
async function appSecretKey(env: Env): Promise<CryptoKey | null> {
  const secret = linkedTokenKey(env);
  if (secret === null) return null;
  const ikm = await crypto.subtle.importKey('raw', freshBytes(encoder.encode(secret)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: freshBytes(SALT), info: freshBytes(APP_SECRET_INFO) }, ikm,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** The app a panel secret belongs to. */
export interface PanelSecretApp { id: string; provider: 'google' | 'microsoft'; clientId: string }

function appValid(app: PanelSecretApp): boolean {
  return app !== null && typeof app === 'object' && typeof app.id === 'string' && APP_ID_RE.test(app.id)
    && (app.provider === 'google' || app.provider === 'microsoft') && typeof app.clientId === 'string' && CLIENT_ID_RE.test(app.clientId);
}

/** The additional data of an app's client secret: `app1:<appId>:<provider>:<clientId>`. A malformed app is a bare internal. */
export function appSecretAad(app: PanelSecretApp): string {
  if (!appValid(app)) throw new BridgeError('internal');
  return `app1:${app.id}:${app.provider}:${app.clientId}`;
}

/** The secret name of an app's client secret: `app:<appId>:<first 12 hex of sha256(clientId)>` (UTF-8, as entered). */
export async function secretRefOf(app: Pick<PanelSecretApp, 'id' | 'clientId'>): Promise<`app:${string}:${string}`> {
  if (app === null || typeof app !== 'object' || typeof app.id !== 'string' || !APP_ID_RE.test(app.id)
    || typeof app.clientId !== 'string' || !CLIENT_ID_RE.test(app.clientId)) {
    throw new BridgeError('internal');
  }
  return `app:${app.id}:${(await sha256Hex(app.clientId)).slice(0, 12)}`;
}

/**
 * Seals a panel-entered secret under `aad` (appSecretAad for a client secret). Throws a bare internal (no value) when the
 * value is not 8..512 printable characters, the additional data is not a non-empty string, or LINKED_TOKEN_KEY is unusable.
 */
export async function sealPanelSecret(env: Env, plain: string, aad: string): Promise<string> {
  if (typeof plain !== 'string' || !PANEL_SECRET_RE.test(plain) || typeof aad !== 'string' || aad.length === 0 || aad.length > 1024) {
    throw new BridgeError('internal');
  }
  const key = await appSecretKey(env);
  if (key === null) throw new BridgeError('internal');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: freshBytes(encoder.encode(aad)) }, key, freshBytes(encoder.encode(plain)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** Opens a sealed panel secret; null when it does not open or is not a valid panel secret. */
async function openPanelSecret(env: Env, sealed: unknown, aad: string): Promise<string | null> {
  const m = typeof sealed === 'string' ? SEALED_RE.exec(sealed) : null;
  if (m === null) return null;
  const key = await appSecretKey(env);
  if (key === null) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: freshBytes(b64urlDecode(m[1]!)), additionalData: freshBytes(encoder.encode(aad)) },
      key, freshBytes(b64urlDecode(m[2]!)));
    const v = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pt);
    return PANEL_SECRET_RE.test(v) ? v : null;
  } catch {
    return null;
  }
}

/**
 * The client secret of `app`, read from the Durable Object (secretGet, once per call: nothing is cached) and opened with
 * the app's additional data; null when it is missing or does not open (another client id, another key, tampering).
 * A malformed app is a bare internal; a state failure is internal{state_unavailable} (a missing method stays
 * internal{state_method_missing}). Called only by the egress, after it validated the token request.
 */
export async function appClientSecret(env: Env, app: PanelSecretApp): Promise<string | null> {
  const aad = appSecretAad(app);
  const name = await secretRefOf(app);
  let row: { sealed: string; at: number } | null;
  try {
    row = await stateCall(getState(env), 'secretGet', name);
  } catch (e) {
    const missing = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
    throw new BridgeError('internal', { reason: missing ? 'state_method_missing' : 'state_unavailable' });
  }
  if (row === null || typeof row !== 'object') return null;
  return openPanelSecret(env, row.sealed, aad);
}

// ---------------------------------------------------------------------------------------------------------------------
// Web tool keys (S4): the key of one owner-defined web tool, entered on the owner panel and stored only sealed, in the same
// `secrets` table under `tool:<toolId>:<first 12 hex of sha256(host)>`. Same key and form as a panel secret; the additional
// data `tool1:<toolId>:<host>` (never the `app1:` of a client secret) binds it to its tool AND its host, so a definition that
// points at another host cannot open it: the owner enters the key again. Who may call what:
//   - sealWebToolKey: only src/settings/store.ts (the panel's apply);
//   - webToolKey: only src/core/egress.ts (createWebEgress), which attaches the value after everything else validated.

/** A web tool's key: 8..2,048 printable ASCII characters, no space. */
export const WEB_KEY_RE = /^[!-~]{8,2048}$/;

/** The web tool a key belongs to: its stable id and the host of its stored definition. */
export interface WebKeyOwner { id: string; host: string }

const WEB_KEY_ID_RE = /^[a-z][a-z0-9_-]{1,40}$/;
const WEB_KEY_HOST_RE = /^[a-z0-9.-]{1,253}$/;

/** The additional data of a web tool's key: `tool1:<toolId>:<host>`. A malformed owner is a bare internal. */
function webKeyAad(o: WebKeyOwner): string {
  if (o === null || typeof o !== 'object' || typeof o.id !== 'string' || !WEB_KEY_ID_RE.test(o.id)
    || typeof o.host !== 'string' || !WEB_KEY_HOST_RE.test(o.host)) {
    throw new BridgeError('internal');
  }
  return `tool1:${o.id}:${o.host}`;
}

/** The secret name of a web tool's key: `tool:<toolId>:<first 12 hex of sha256(host)>`. A malformed owner is a bare internal. */
export async function webKeyRefOf(o: WebKeyOwner): Promise<`tool:${string}:${string}`> {
  webKeyAad(o);
  return `tool:${o.id}:${(await sha256Hex(o.host)).slice(0, 12)}`;
}

/** Seals a web tool's key for `o`. A bare internal (no value) when the key fails WEB_KEY_RE or LINKED_TOKEN_KEY is unusable. */
export async function sealWebToolKey(env: Env, plain: string, o: WebKeyOwner): Promise<string> {
  const aad = webKeyAad(o);
  if (typeof plain !== 'string' || !WEB_KEY_RE.test(plain)) throw new BridgeError('internal');
  const key = await appSecretKey(env);
  if (key === null) throw new BridgeError('internal');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: freshBytes(encoder.encode(aad)) }, key, freshBytes(encoder.encode(plain)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/**
 * The key of web tool `o`, read from the Durable Object once per call (nothing is cached) and opened with the tool's own
 * additional data; null when it is missing or does not open (another host, another deployment key, tampering). A malformed
 * owner is a bare internal; a state failure is internal{state_unavailable | state_method_missing}, as appClientSecret.
 */
export async function webToolKey(env: Env, o: WebKeyOwner): Promise<string | null> {
  const aad = webKeyAad(o);
  const name = await webKeyRefOf(o);
  let row: { sealed: string; at: number } | null;
  try {
    row = await stateCall(getState(env), 'secretGet', name);
  } catch (e) {
    const missing = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
    throw new BridgeError('internal', { reason: missing ? 'state_method_missing' : 'state_unavailable' });
  }
  const m = row !== null && typeof row === 'object' && typeof row.sealed === 'string' ? SEALED_RE.exec(row.sealed) : null;
  if (m === null) return null;
  const key = await appSecretKey(env);
  if (key === null) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: freshBytes(b64urlDecode(m[1]!)), additionalData: freshBytes(encoder.encode(aad)) },
      key, freshBytes(b64urlDecode(m[2]!)));
    const v = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pt);
    return WEB_KEY_RE.test(v) ? v : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Account passwords (S5a): the one password of an account at another provider, and the deployment's own iCloud password when
// the owner sets it on the panel (ICLOUD_PANEL_LOGIN). Entered on the owner panel and stored only sealed, in the same
// `secrets` table under `acct:<account>:<first 12 hex of endpointsHash>`. Same key and form as a panel secret; the additional
// data `acct1:<account>:<all 64 hex of endpointsHash>` binds it to its account AND to every host, port and user name of it: a
// changed server cannot open it, and it cannot be used for another account. Who may call what:
//   - sealAccountPassword: only src/settings/store.ts (the panel's apply);
//   - accountLogin: only src/gateway/sessions/ (IMAP and SMTP), for the login step on the connection the egress opened for the
//     SAME PasswordOwner;
//   - accountBasic: only src/core/egress.ts, which attaches the value after everything else validated.

/** An account password: 4..256 characters, no control, format or line-separator character and no lone surrogate; no space at
 *  the beginning or the end (spaces inside and non-ASCII characters are allowed). */
export const ACCOUNT_PASSWORD_RE = /^(?!\s)(?!.*\s$)[^\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]{4,256}$/u;

/** AccountIdZ's grammar (src/config/schema.ts); 'icloud' only for ICLOUD_PANEL_LOGIN. */
const PASSWORD_ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;

/** The hash `o`'s password is bound to. A malformed owner is a bare internal: an id outside the grammar, no user name (but
 *  for ICLOUD_PANEL_LOGIN), no service at all, or the id 'icloud' with anything but ICLOUD_PANEL_LOGIN's servers. */
async function ownerHash(o: PasswordOwner): Promise<string> {
  const e = o !== null && typeof o === 'object' ? o.endpoints : null;
  if (e === null || typeof e !== 'object' || typeof o.account !== 'string' || !PASSWORD_ACCOUNT_RE.test(o.account)
    || (e.kind !== 'standard' && e.kind !== 'icloud') || typeof e.user !== 'string') {
    throw new BridgeError('internal');
  }
  const own = o.account === ICLOUD_PANEL_LOGIN.account;
  if (own ? endpointsText(e) !== endpointsText(ICLOUD_PANEL_LOGIN.endpoints)
    : e.user === '' || (e.mail === null && e.calendar === null && e.contacts === null)) {
    throw new BridgeError('internal');
  }
  return endpointsHash(e);
}

/** The secret name of an account's password: `acct:<account>:<first 12 hex of endpointsHash>`. A malformed owner is a bare
 *  internal. */
export async function accountPasswordRefOf(o: PasswordOwner): Promise<`acct:${string}:${string}`> {
  const hash = await ownerHash(o);
  return `acct:${o.account}:${hash.slice(0, 12)}`;
}

/** Seals an account's password for `o`. A bare internal (no value) when the password fails ACCOUNT_PASSWORD_RE, the owner is
 *  malformed or LINKED_TOKEN_KEY is unusable. */
export async function sealAccountPassword(env: Env, plain: string, o: PasswordOwner): Promise<string> {
  const hash = await ownerHash(o);
  const aad = `acct1:${o.account}:${hash}`;
  if (typeof plain !== 'string' || !ACCOUNT_PASSWORD_RE.test(plain)) throw new BridgeError('internal');
  const key = await appSecretKey(env);
  if (key === null) throw new BridgeError('internal');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: freshBytes(encoder.encode(aad)) }, key, freshBytes(encoder.encode(plain)));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** What an IMAP or SMTP login needs, read together so both describe the same password. */
export interface AccountLogin {
  readonly password: string;
  /** 16 hex of sha256('fp2:' + the sealed text): identifies this saved password for the circuit breaker. Never a hash of the
   *  password itself: the breaker's row is stored unsealed, and a weak password could be guessed from it offline. */
  readonly fingerprint: string;
}

/**
 * The password of `o` and its fingerprint, read from the Durable Object once per call (nothing is cached) and opened with
 * the account's own additional data; null when it is missing or does not open (another server or user, another account,
 * another deployment key, tampering). A malformed owner is a bare internal; a state failure is
 * internal{state_unavailable | state_method_missing}, as appClientSecret.
 */
export async function accountLogin(env: Env, o: PasswordOwner): Promise<AccountLogin | null> {
  const hash = await ownerHash(o);
  const aad = `acct1:${o.account}:${hash}`;
  let row: { sealed: string; at: number } | null;
  try {
    row = await stateCall(getState(env), 'secretGet', `acct:${o.account}:${hash.slice(0, 12)}`);
  } catch (e) {
    const missing = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
    throw new BridgeError('internal', { reason: missing ? 'state_method_missing' : 'state_unavailable' });
  }
  const m = row !== null && typeof row === 'object' && typeof row.sealed === 'string' ? SEALED_RE.exec(row.sealed) : null;
  if (m === null) return null;
  const key = await appSecretKey(env);
  if (key === null) return null;
  let password: string;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: freshBytes(b64urlDecode(m[1]!)), additionalData: freshBytes(encoder.encode(aad)) },
      key, freshBytes(b64urlDecode(m[2]!)));
    password = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pt);
  } catch {
    return null;
  }
  if (!ACCOUNT_PASSWORD_RE.test(password)) return null;
  // Of the sealed text (`m[0]`: all of it), which is new on every save, so a newly saved password closes the breaker.
  return { password, fingerprint: (await sha256Hex(`fp2:${m[0]}`)).slice(0, 16) };
}

/**
 * The `Authorization` value `Basic base64(utf8(user:password))` of `o` for a DAV request, or null when accountLogin gives none.
 * `user` must be the account's own user name (`o.endpoints.user`); only for ICLOUD_PANEL_LOGIN, which has none, is it the
 * deployment's. Another user, an empty one or one with a colon or a control character is a bare internal.
 */
export async function accountBasic(env: Env, o: PasswordOwner, user: string): Promise<string | null> {
  await ownerHash(o);
  if (typeof user !== 'string' || user === '' || /[:\p{Cc}]/u.test(user) || (o.endpoints.user !== '' && user !== o.endpoints.user)) {
    throw new BridgeError('internal');
  }
  const login = await accountLogin(env, o);
  if (login === null) return null;
  let bin = '';
  for (const b of encoder.encode(`${user}:${login.password}`)) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

/** The breaker fingerprint of `o`'s password, or null when accountLogin gives none, so that no password reaches category code. */
export async function accountFingerprint(env: Env, o: PasswordOwner): Promise<string | null> {
  return (await accountLogin(env, o))?.fingerprint ?? null;
}

// ---------------------------------------------------------------------------------------------------------------------
// The mark of a settings file (S5b, R10). HMAC-SHA-256 over the file's canonical text without its mark, under a key of its own:
// HKDF over LINKED_TOKEN_KEY with the same salt and the info 'settings-file-v1', so a mark is worth nothing as a sealed value and
// the reverse. It decides ONE SENTENCE on the restore's check page (`Made by this Pyramid`, or not) and never replaces a check:
// a marked file is validated, planned and confirmed exactly like any other. Called only by src/auth/owner.ts.

const SETTINGS_FILE_INFO = encoder.encode('settings-file-v1');

/** The mark (64 hex characters) of `unmarked`, the text buildSettingsFile and parseSettingsFile (src/settings/transfer.ts) give, or
 *  null when LINKED_TOKEN_KEY is absent or weak: then no file is marked, and the page says it cannot tell. */
export async function settingsFileMark(env: Env, unmarked: string): Promise<string | null> {
  if (typeof unmarked !== 'string') throw new BridgeError('internal');
  const secret = linkedTokenKey(env);
  if (secret === null) return null;
  const ikm = await crypto.subtle.importKey('raw', freshBytes(encoder.encode(secret)), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: freshBytes(SALT), info: freshBytes(SETTINGS_FILE_INFO) }, ikm,
    { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, freshBytes(encoder.encode(unmarked))));
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
}
