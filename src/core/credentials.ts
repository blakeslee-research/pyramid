// Apple credentials (DESIGN §6.5). The password is only ever read here and in egress.ts.
import type { Config } from './config';
import { sha256Hex } from './crypto';
import type { Env } from './env';
import { BridgeError } from './errors';

/** IMAP uses `cfg.mail.imapUser`, SMTP `cfg.mail.smtpUser`. Missing mail config or password → `disabled`. */
export function appleCredentials(env: Env, cfg: Config, svc: 'imap' | 'smtp'): { user: string; password: string } {
  const password = env.APPLE_APP_PASSWORD;
  if (cfg.mail === null || typeof password !== 'string' || password.length === 0) throw new BridgeError('disabled');
  if (svc !== 'imap' && svc !== 'smtp') throw new BridgeError('internal');
  return { user: svc === 'imap' ? cfg.mail.imapUser : cfg.mail.smtpUser, password };
}

/** 16 hex of sha256('fp1:' + APPLE_APP_PASSWORD); identifies the secret for the circuit breaker without revealing it. */
export async function credentialFingerprint(env: Env): Promise<string> {
  const pw = typeof env.APPLE_APP_PASSWORD === 'string' ? env.APPLE_APP_PASSWORD : '';
  return (await sha256Hex(`fp1:${pw}`)).slice(0, 16);
}
