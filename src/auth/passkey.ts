// SimpleWebAuthn wrappers (DESIGN §2.1 step 5–6, §2.3, §5.1; SEC-6, SEC-7, SEC-8, SEC-49, SEC-52).
// Registration (setup, add-passkey: callers already authenticated by the setup token or an owner session) uses a
// challenge stored in the Durable Object with a purpose, a bind value and the caller's ipKey (TTL 300 s, single
// use); verification takes it from the DO first (consuming it whatever happens next).
// Authentication (login, consent: unauthenticated callers) uses STATELESS challenges (review R-3): version, purpose,
// expiry and a random nonce, authenticated with HMAC-SHA256 over those and the bind value under a key held in the
// DO. Minting one stores nothing, so no stranger can fill or evict challenge storage; single use is enforced by
// claiming the challenge's hash in the DO only AFTER the assertion verified, so only the owner creates those rows
// and a replayed assertion is still refused. A missing, expired or foreign challenge is not a lockout failure.
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type PublicKeyCredentialCreationOptionsJSON, type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { AppDeps } from '../core/context';
import { b64urlDecode, sha256Hex } from '../core/crypto';
import { LIMITS } from '../core/limits';
import type { StoredCredential } from '../core/state';
import { decodeUtf8 } from './edge';

export type RegistrationPurpose = 'register' | 'add-passkey';
export type AuthenticationPurpose = 'login' | 'consent';

export type RegistrationOutcome =
  | { ok: true; credential: StoredCredential }
  | { ok: false; reason: 'malformed' | 'challenge' | 'verify' };

export type AssertionOutcome =
  | { ok: true; credentialId: string }
  | { ok: false; reason: 'locked'; retryAfterSec: number }
  | { ok: false; reason: 'malformed' | 'challenge' | 'credential' | 'user_handle' | 'verify' };

export const RP_NAME = 'iCloud MCP Bridge';
const CEREMONY_TIMEOUT_MS = 120_000;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const KNOWN_TRANSPORTS: ReadonlySet<string> = new Set(['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb']);
const MAX_CREDENTIAL_ID = 512;     // DO argument limit (§6.6)
const MAX_PUBLIC_KEY_BYTES = 1024; // DO argument limit

function isB64url(v: unknown, max: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= max && B64URL_RE.test(v);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function cleanTransports(t: unknown): string[] {
  if (!Array.isArray(t)) return [];
  return [...new Set(t.filter((x): x is string => typeof x === 'string' && KNOWN_TRANSPORTS.has(x)))].slice(0, 10);
}

/** A RegistrationResponseJSON with only the known members, bounded; null when malformed. */
function asRegistrationResponse(x: unknown): RegistrationResponseJSON | null {
  if (!isPlainObject(x) || !isB64url(x.id, 1024) || x.rawId !== x.id || x.type !== 'public-key') return null;
  const r = x.response;
  if (!isPlainObject(r) || !isB64url(r.clientDataJSON, 4096) || !isB64url(r.attestationObject, 16_384)) return null;
  const ext = isPlainObject(x.clientExtensionResults) ? x.clientExtensionResults : {};
  return {
    id: x.id,
    rawId: x.id,
    type: 'public-key',
    response: { clientDataJSON: r.clientDataJSON, attestationObject: r.attestationObject, transports: cleanTransports(r.transports) },
    clientExtensionResults: ext,
  };
}

/** An AuthenticationResponseJSON with only the known members, bounded; null when malformed. */
function asAuthenticationResponse(x: unknown): AuthenticationResponseJSON | null {
  if (!isPlainObject(x) || !isB64url(x.id, 1024) || x.rawId !== x.id || x.type !== 'public-key') return null;
  const r = x.response;
  if (!isPlainObject(r) || !isB64url(r.clientDataJSON, 4096) || !isB64url(r.authenticatorData, 4096) || !isB64url(r.signature, 1024)) return null;
  if (r.userHandle !== undefined && r.userHandle !== null && !isB64url(r.userHandle, 512)) return null;
  const ext = isPlainObject(x.clientExtensionResults) ? x.clientExtensionResults : {};
  return {
    id: x.id,
    rawId: x.id,
    type: 'public-key',
    response: {
      clientDataJSON: r.clientDataJSON,
      authenticatorData: r.authenticatorData,
      signature: r.signature,
      ...(typeof r.userHandle === 'string' ? { userHandle: r.userHandle } : {}),
    },
    clientExtensionResults: ext,
  };
}

/** The `challenge` member of a base64url clientDataJSON (strictly decoded), or null. */
export function clientDataChallenge(clientDataJSON: string): string | null {
  let text: string | null;
  try {
    text = decodeUtf8(b64urlDecode(clientDataJSON));
  } catch {
    return null;
  }
  if (text === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  const c = parsed.challenge;
  return typeof c === 'string' && c.length >= 16 && c.length <= 512 && B64URL_RE.test(c) ? c : null;
}

/** Registration options (resident key and user verification required, no attestation); stores the challenge. */
export async function registrationOptions(
  deps: AppDeps, purpose: RegistrationPurpose, bind: string, ipKey: string,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const enrollment = await deps.state.getEnrollment();
  const existing = purpose === 'add-passkey' ? await deps.state.listCredentials() : [];
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: deps.cfg.hostname,
    userName: 'owner',
    userDisplayName: 'Bridge owner',
    userID: b64urlDecode(enrollment.webauthnUserId).slice(),
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
    excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports })),
    timeout: CEREMONY_TIMEOUT_MS,
  });
  await deps.state.putChallenge(purpose, options.challenge, bind, LIMITS.challengeTtlSec, ipKey);
  return options;
}

/** Verifies a registration against a stored challenge; the credential is returned unnamed (`name: ''`). */
export async function checkRegistration(
  deps: AppDeps, response: unknown, purpose: RegistrationPurpose, bind: string,
): Promise<RegistrationOutcome> {
  const r = asRegistrationResponse(response);
  if (r === null) return { ok: false, reason: 'malformed' };
  const challenge = clientDataChallenge(r.response.clientDataJSON);
  if (challenge === null) return { ok: false, reason: 'malformed' };
  if (!(await deps.state.takeChallenge(purpose, challenge, bind))) return { ok: false, reason: 'challenge' };
  let info;
  try {
    const v = await verifyRegistrationResponse({
      response: r,
      expectedChallenge: challenge,
      expectedOrigin: deps.cfg.origin,
      expectedRPID: deps.cfg.hostname,
      requireUserPresence: true,
      requireUserVerification: true,
    });
    if (!v.verified) return { ok: false, reason: 'verify' };
    info = v.registrationInfo;
  } catch {
    return { ok: false, reason: 'verify' };
  }
  const c = info.credential;
  if (!info.userVerified || !isB64url(c.id, MAX_CREDENTIAL_ID) || c.publicKey.byteLength === 0 || c.publicKey.byteLength > MAX_PUBLIC_KEY_BYTES) {
    return { ok: false, reason: 'verify' };
  }
  return {
    ok: true,
    credential: {
      id: c.id,
      publicKey: new Uint8Array(c.publicKey),
      counter: c.counter,
      transports: cleanTransports(c.transports ?? r.response.transports),
      name: '',
      createdAt: deps.now(),
      lastUsedAt: null,
    },
  };
}

/** DESIGN §5.1 signature: the verified credential, or null. */
export async function verifyRegistration(
  deps: AppDeps, response: unknown, purpose: RegistrationPurpose, bind: string,
): Promise<StoredCredential | null> {
  const out = await checkRegistration(deps, response, purpose, bind);
  return out.ok ? out.credential : null;
}

// ----- stateless authentication challenges (review R-3) -----

const CHALLENGE_VERSION = 1;
const PURPOSE_CODE: Readonly<Record<AuthenticationPurpose, number>> = Object.freeze({ login: 1, consent: 2 });
const HEADER_BYTES = 8;   // version (1), purpose (1), expiry in ms (6, big-endian)
const NONCE_BYTES = 16;
const TAG_OFFSET = HEADER_BYTES + NONCE_BYTES;
const CHALLENGE_BYTES = TAG_OFFSET + 32;   // + HMAC-SHA256 tag = 56 bytes, 75 base64url characters
const CHALLENGE_MAC_LABEL = 'icloud-mcp-bridge/webauthn-challenge/v1';
/** A used challenge stays claimed past its validity: the 300 s TTL plus a minute of Worker/DO clock skew. */
export const CHALLENGE_CLAIM_TTL_SEC = LIMITS.challengeTtlSec + 60;
const enc = new TextEncoder();

/**
 * The challenge HMAC key, fetched from the DO once per isolate and kept per Durable Object namespace binding (the
 * deployment has exactly one BridgeState; tests get a fresh binding per test env). A failed fetch is not cached.
 */
const challengeKeys = new WeakMap<object, Promise<CryptoKey>>();

function challengeKey(deps: AppDeps): Promise<CryptoKey> {
  const binding = (deps.env as { STATE?: unknown }).STATE;
  const owner: object = typeof binding === 'object' && binding !== null ? binding : deps.state;
  const cached = challengeKeys.get(owner);
  if (cached !== undefined) return cached;
  const p = (async () => {
    const raw = b64urlDecode(await deps.state.getChallengeKey()).slice();
    if (raw.byteLength < 32) throw new Error('passkey: challenge key too short');
    return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  })();
  challengeKeys.set(owner, p);
  p.catch(() => { if (challengeKeys.get(owner) === p) challengeKeys.delete(owner); });
  return p;
}

/** The MAC covers the label, the header, the nonce and the bind value (last, so the encoding is unambiguous). */
function challengeMacInput(head: Uint8Array, bind: string): Uint8Array<ArrayBuffer> {
  const label = enc.encode(CHALLENGE_MAC_LABEL);
  const b = enc.encode(bind);
  const out = new Uint8Array(label.byteLength + 1 + head.byteLength + b.byteLength);
  out.set(label, 0);
  out.set(head, label.byteLength + 1);   // a zero byte separates the label from the rest
  out.set(b, label.byteLength + 1 + head.byteLength);
  return out;
}

async function mintChallenge(deps: AppDeps, purpose: AuthenticationPurpose, bind: string): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(CHALLENGE_BYTES);
  out[0] = CHALLENGE_VERSION;
  out[1] = PURPOSE_CODE[purpose];
  let exp = Math.floor(deps.now()) + LIMITS.challengeTtlSec * 1000;
  for (let i = HEADER_BYTES - 1; i >= 2; i--) {
    out[i] = exp % 256;
    exp = Math.floor(exp / 256);
  }
  crypto.getRandomValues(out.subarray(HEADER_BYTES, TAG_OFFSET));
  const tag = await crypto.subtle.sign('HMAC', await challengeKey(deps), challengeMacInput(out.subarray(0, TAG_OFFSET), bind));
  out.set(new Uint8Array(tag), TAG_OFFSET);
  return out;
}

/**
 * True iff `challenge` (base64url, as it appears in clientDataJSON) is one this bridge minted for `purpose` and
 * `bind` and it has not expired. Stateless: says nothing about earlier use (that is the claim in
 * checkAuthentication). Exported for tests.
 */
export async function verifyStatelessChallenge(deps: AppDeps, challenge: string, purpose: AuthenticationPurpose, bind: string): Promise<boolean> {
  let bytes: Uint8Array;
  try {
    bytes = b64urlDecode(challenge);
  } catch {
    return false;
  }
  if (bytes.byteLength !== CHALLENGE_BYTES || bytes[0] !== CHALLENGE_VERSION || bytes[1] !== PURPOSE_CODE[purpose]) return false;
  let exp = 0;
  for (let i = 2; i < HEADER_BYTES; i++) exp = exp * 256 + (bytes[i] ?? 0);
  const now = deps.now();
  // Unexpired, and never further ahead than one TTL (plus skew): the MAC already rules out forged expiries.
  if (!(exp > now) || exp > now + (LIMITS.challengeTtlSec + 60) * 1000) return false;
  return crypto.subtle.verify('HMAC', await challengeKey(deps), bytes.slice(TAG_OFFSET), challengeMacInput(bytes.subarray(0, TAG_OFFSET), bind));
}

/**
 * Authentication options: a fresh stateless challenge, user verification required, and NO allowCredentials (review
 * R-7): every passkey is registered as a discoverable credential with a resident key REQUIRED, so the browser finds
 * it unaided, and the answer is the same whether or not (or how many) passkeys are enrolled. Nothing is stored.
 * `ipKey` is unused since challenges became stateless; it stays for the DESIGN §5.1 signature.
 */
export async function authenticationOptions(
  deps: AppDeps, purpose: AuthenticationPurpose, bind: string, ipKey: string,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  void ipKey;
  return generateAuthenticationOptions({
    rpID: deps.cfg.hostname,
    allowCredentials: [],
    userVerification: 'required',
    timeout: CEREMONY_TIMEOUT_MS,
    challenge: await mintChallenge(deps, purpose, bind),
  });
}

/**
 * Per-IP lockout → stateless challenge (ours, purpose, bind, unexpired) → known credential → signature, origin,
 * RP ID, UV and counter (SimpleWebAuthn) → single-use claim of the challenge → `updateCredentialUse`. A malformed
 * response and every credential or signature failure count against the caller's ipKey; a challenge problem
 * (missing, unknown, expired, foreign purpose or bind, already used) does not (review R-3). A success clears that
 * ipKey's failures. While locked, even a valid assertion is refused.
 */
export async function checkAuthentication(
  deps: AppDeps, response: unknown, purpose: AuthenticationPurpose, bind: string, ipKey: string,
): Promise<AssertionOutcome> {
  const { state, cfg } = deps;
  const lock = await state.lockoutStatus('passkey', ipKey);
  if (lock.locked) return { ok: false, reason: 'locked', retryAfterSec: lock.retryAfterSec };
  const fail = async (reason: 'malformed' | 'credential' | 'user_handle' | 'verify'): Promise<AssertionOutcome> => {
    await state.recordFailure('passkey', ipKey);
    return { ok: false, reason };
  };
  const r = asAuthenticationResponse(response);
  if (r === null) return fail('malformed');
  const challenge = clientDataChallenge(r.response.clientDataJSON);
  if (challenge === null || !(await verifyStatelessChallenge(deps, challenge, purpose, bind))) return { ok: false, reason: 'challenge' };
  const stored = (await state.listCredentials()).find((c) => c.id === r.id);
  if (stored === undefined) return fail('credential');
  if (r.response.userHandle !== undefined) {
    const enrollment = await state.getEnrollment();
    if (r.response.userHandle !== enrollment.webauthnUserId) return fail('user_handle');
  }
  let newCounter: number;
  try {
    const v = await verifyAuthenticationResponse({
      response: r,
      expectedChallenge: challenge,
      expectedOrigin: cfg.origin,
      expectedRPID: cfg.hostname,
      credential: { id: stored.id, publicKey: new Uint8Array(stored.publicKey), counter: stored.counter, transports: stored.transports },
      requireUserVerification: true,
    });
    if (!v.verified || !v.authenticationInfo.userVerified) return fail('verify');
    newCounter = v.authenticationInfo.newCounter;
  } catch {
    return fail('verify');
  }
  // Single use, claimed only now that the assertion verified: only the owner can create these rows, and a replay
  // (or a concurrent duplicate) of a valid assertion finds its challenge already claimed.
  if (!(await state.claimUse('webauthn', await sha256Hex(challenge), CHALLENGE_CLAIM_TTL_SEC))) return { ok: false, reason: 'challenge' };
  await state.updateCredentialUse(stored.id, newCounter);
  await state.clearFailures('passkey', ipKey);
  return { ok: true, credentialId: stored.id };
}

/** DESIGN §5.1 signature: true iff `checkAuthentication` succeeds. */
export async function verifyAuthentication(
  deps: AppDeps, response: unknown, purpose: AuthenticationPurpose, bind: string, ipKey: string,
): Promise<boolean> {
  return (await checkAuthentication(deps, response, purpose, bind, ipKey)).ok;
}

/**
 * A credential display name: control and bidi/zero-width characters removed, trimmed, at most 64 UTF-16 units
 * (the DO limit) without splitting a surrogate pair; a dated default when nothing is left.
 */
export function credentialName(raw: unknown, now: number): string {
  let out = '';
  if (typeof raw === 'string' && raw.length <= 1024) {
    const cleaned = raw.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, '').trim();
    for (const cp of cleaned) {
      if (out.length + cp.length > 64) break;
      out += cp;
    }
    out = out.trim();
  }
  if (out.length > 0) return out;
  return `Passkey ${new Date(now).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}
