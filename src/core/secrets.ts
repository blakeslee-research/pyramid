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
import { sha256Hex } from './crypto';
import type { Env } from './env';
import { BridgeError } from './errors';

/** Every secret the Worker reads by a fixed name. */
export const SECRET_NAMES = Object.freeze([
  'APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY', 'M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET',
] as const);
export type SecretName = (typeof SECRET_NAMES)[number];
/** Passwords of a core-run login (IMAP LOGIN, SMTP AUTH, DAV Basic). */
export type PasswordSecretName = 'APPLE_APP_PASSWORD';
/** OAuth client secrets (client_secret_post on the token endpoints). */
export type OAuthClientSecretName = 'M365_CLIENT_SECRET' | 'GMAIL_CLIENT_SECRET';
/** Secrets judged by the SETUP_TOKEN strength rule (config.ts setupTokenStrength). */
export type StrengthSecretName = 'SETUP_TOKEN' | 'LINKED_TOKEN_KEY';

const PASSWORD_NAMES: ReadonlySet<string> = new Set<PasswordSecretName>(['APPLE_APP_PASSWORD']);
const OAUTH_NAMES: ReadonlySet<string> = new Set<OAuthClientSecretName>(['M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET']);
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

/** The OAuth client secret `name`, or null when it is missing, empty or not a string. */
export function oauthClientSecret(env: Env, name: OAuthClientSecretName): string | null {
  return nonEmpty(fixed(env, name, OAUTH_NAMES));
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
