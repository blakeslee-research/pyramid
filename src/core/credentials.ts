// Apple credentials (DESIGN §6.5). The password is read only by the secrets broker (core/secrets.ts); these functions
// keep their signatures and results and delegate to it. Removed in P4b's integration step (its callers move to the broker).
import type { Config } from './config';
import type { Env } from './env';
import { BridgeError } from './errors';
import { loginPassword, secretFingerprint } from './secrets';

/** IMAP uses `cfg.mail.imapUser`, SMTP `cfg.mail.smtpUser`. Missing mail config or password → `disabled`. */
export function appleCredentials(env: Env, cfg: Config, svc: 'imap' | 'smtp'): { user: string; password: string } {
  const password = loginPassword(env, 'APPLE_APP_PASSWORD');
  if (cfg.mail === null || password === null) throw new BridgeError('disabled');
  if (svc !== 'imap' && svc !== 'smtp') throw new BridgeError('internal');
  return { user: svc === 'imap' ? cfg.mail.imapUser : cfg.mail.smtpUser, password };
}

/** 16 hex of sha256('fp1:' + APPLE_APP_PASSWORD); identifies the secret for the circuit breaker without revealing it. */
export async function credentialFingerprint(env: Env): Promise<string> {
  return secretFingerprint(env, 'APPLE_APP_PASSWORD');
}
