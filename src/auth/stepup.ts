// Passkey step-up for panel settings changes that let agents do more (plan S2 §3.3; the panel settings integrity rule).
//
// The owner is already signed in (a session). A change whose direction is 'widen' (decided by the settings classifier,
// never here) is applied only with a fresh passkey assertion whose challenge is bound to that change's hash:
// - the challenge is minted by passkey.ts's own authentication path with purpose 'login' and the bind `stepup:<hash>`, so
//   it carries the change hash inside its MAC, expires with every other challenge (300 s) and is single use (passkey.ts
//   claims it in the Durable Object only after the assertion verified);
// - it is verified by passkey.ts's verifier, unchanged: the same relying-party id, origin and required user verification as
//   sign-in, the same per-IP 'passkey' lockout (every failed assertion counts; a locked caller is refused even with a valid
//   assertion), the same counter update;
// - a sign-in challenge (bind 'owner-login') never verifies here, and a step-up challenge never signs in, because the bind
//   value is part of the challenge's MAC and the two binds differ. A step-up for one change hash never verifies another.
//
// Deviation from the plan's wording (stored challenge via putChallenge/takeChallenge): passkey.ts's only verifier works
// with its stateless MAC'd challenges and is reused unchanged, so no challenge row is stored. The properties are the same.
//
// Nothing here applies anything: applyChange (src/settings/store.ts) calls verifyStepUp after it has re-planned from fresh
// state and found the same hash.
import type {
  AuthenticationResponseJSON, PublicKeyCredentialDescriptorJSON, PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import type { AppDeps } from '../core/context';
import { authenticationOptions, checkAuthentication, clientDataChallenge } from './passkey';
import type { OwnerSession } from './session';

/**
 * A step-up proof. `challenge` and `assertion` are what the confirm form posts back when a change widens; `ipKey` is the
 * caller's lockout key, filled by src/auth/owner.ts from the request itself (ip.ts ipKey), NEVER from the form. Build one
 * only with `stepUpProof` below, which takes the browser's answer and the server-side key separately.
 */
export interface StepUpProof { challenge: string; assertion: AuthenticationResponseJSON; ipKey: string }
/** The part of a proof that comes from the browser. */
export type StepUpAnswer = Omit<StepUpProof, 'ipKey'>;

/** A change hash: sha256 hex (src/settings/doc.ts changeHash), exactly 64 lowercase hex characters. */
const HASH_RE = /^[0-9a-f]{64}$/;
const B64URL_RE = /^[A-Za-z0-9_-]{16,512}$/;
/** The bind prefix of a step-up challenge; a sign-in challenge is bound to 'owner-login' (owner.ts LOGIN_BIND). */
export const STEPUP_BIND_PREFIX = 'stepup:';

/** The bind value of a step-up challenge for `hash`, or null when `hash` is not exactly 64 lowercase hex characters. */
export function stepUpBind(hash: string): string | null {
  return typeof hash === 'string' && HASH_RE.test(hash) ? `${STEPUP_BIND_PREFIX}${hash}` : null;
}

/** A proof from the browser's answer and the server-computed lockout key. Only the two named members of `answer` are copied. */
export function stepUpProof(answer: StepUpAnswer, ipKey: string): StepUpProof {
  return { challenge: answer.challenge, assertion: answer.assertion, ipKey };
}

/**
 * Request options for the step-up ceremony of the change `hash`: a fresh challenge bound to `stepup:<hash>`, user
 * verification required, and allowCredentials listing the owner's passkeys (the caller is signed in, so naming them reveals
 * nothing to a stranger, and the browser can go straight to the right authenticator). Throws on a malformed hash or a
 * missing session: the caller has already checked both.
 */
export async function stepUpOptions(deps: AppDeps, s: OwnerSession, hash: string, ipKey: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const bind = stepUpBind(hash);
  if (bind === null || s === null || typeof s !== 'object') throw new Error('stepup: bad hash or session');
  const [options, creds] = await Promise.all([
    authenticationOptions(deps, 'login', bind, ipKey),
    deps.state.listCredentials(),
  ]);
  return {
    ...options,
    allowCredentials: creds.map((c): PublicKeyCredentialDescriptorJSON => ({
      id: c.id, type: 'public-key',
      ...(c.transports.length > 0 ? { transports: c.transports as PublicKeyCredentialDescriptorJSON['transports'] } : {}),
    })),
  };
}

/**
 * True iff `proof` is a fresh, unused passkey assertion of one of the owner's passkeys over a challenge this gateway minted
 * for exactly this change hash. Single use: a second call with the same proof is false. Every refusal of a well-formed
 * request is false (never a throw), so applyChange answers 'stepup_invalid'. Failures count on the 'passkey' lockout under
 * `proof.ipKey`, as at sign-in (passkey.ts); a challenge problem (foreign bind, expired, used) does not, as at sign-in.
 *
 * `ipKey` (optional) exists only so a five-argument call type-checks; when given it must equal `proof.ipKey`.
 */
export async function verifyStepUp(deps: AppDeps, s: OwnerSession, hash: string, proof: StepUpProof, ipKey?: string): Promise<boolean> {
  const bind = stepUpBind(hash);
  if (bind === null || s === null || typeof s !== 'object') return false;
  if (proof === null || typeof proof !== 'object' || typeof proof.challenge !== 'string' || !B64URL_RE.test(proof.challenge)) return false;
  if (typeof proof.ipKey !== 'string' || proof.ipKey.length === 0 || proof.ipKey.length > 512) return false;
  if (ipKey !== undefined && ipKey !== proof.ipKey) return false;
  const a = proof.assertion as unknown;
  if (a === null || typeof a !== 'object') return false;
  const cdj = (a as { response?: { clientDataJSON?: unknown } }).response?.clientDataJSON;
  // The challenge the form says it answered must be the one the authenticator signed; passkey.ts then checks it is ours,
  // for this bind, unexpired and unused.
  if (typeof cdj !== 'string' || clientDataChallenge(cdj) !== proof.challenge) return false;
  try {
    const outcome = await checkAuthentication(deps, a, 'login', bind, proof.ipKey);
    return outcome.ok;
  } catch {
    return false;
  }
}

/**
 * Reads the browser's answer from the confirm form's `stepup` field (JSON text written by the browser script): the shape
 * only, bounded; the assertion's members are checked by passkey.ts. Any other member (an `ipKey` included) is dropped.
 * null when absent or malformed.
 */
export function parseStepUpField(raw: string | null, maxChars: number): StepUpAnswer | null {
  if (raw === null || raw === '' || raw.length > maxChars) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (typeof o.challenge !== 'string' || !B64URL_RE.test(o.challenge)) return null;
  if (o.assertion === null || typeof o.assertion !== 'object' || Array.isArray(o.assertion)) return null;
  return { challenge: o.challenge, assertion: o.assertion as AuthenticationResponseJSON };
}
