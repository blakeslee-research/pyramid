// Scripted SMTP submission transcripts (DESIGN §9.2) for ScriptedTransport / ScriptedConnector.
import type { ScriptStep } from '../../../fakes/scripted-transport';

export const EHLO_NAME = 'bridge.test';

/** Greeting and the plaintext EHLO advertising STARTTLS. */
export const PLAIN_EHLO: ScriptStep[] = [
  { s: '220 smtp.mail.me.com ESMTP ready' },
  { c: `EHLO ${EHLO_NAME}` },
  { s: '250-smtp.mail.me.com Hello\r\n250-8BITMIME\r\n250-PIPELINING\r\n250-SIZE 28319744\r\n250 STARTTLS' },
];

/** STARTTLS accepted and the upgrade. */
export const STARTTLS: ScriptStep[] = [
  { c: 'STARTTLS' },
  { s: '220 2.0.0 Ready to start TLS' },
  { tls: true },
];

/** The EHLO over TLS (multi-line, with AUTH and SIZE). `size` null omits SIZE. */
export function tlsEhlo(size: number | null = 28319744): ScriptStep[] {
  const caps = ['250-smtp.mail.me.com Hello', '250-8BITMIME', '250-AUTH LOGIN PLAIN ATOKEN'];
  if (size !== null) caps.push(`250-SIZE ${size}`);
  caps.push('250 ENHANCEDSTATUSCODES');
  return [{ c: `EHLO ${EHLO_NAME}` }, { s: caps.join('\r\n') }];
}

/** AUTH PLAIN with an initial response, then the given reply. */
export function auth(reply = '235 2.7.0 Authentication successful'): ScriptStep[] {
  return [{ c: /^AUTH PLAIN [A-Za-z0-9+/]+=*$/ }, { s: reply }];
}

/** Everything up to an authenticated session. */
export function session(size: number | null = 28319744): ScriptStep[] {
  return [...PLAIN_EHLO, ...STARTTLS, ...tlsEhlo(size), ...auth()];
}

export const QUIT: ScriptStep[] = [{ c: 'QUIT' }, { s: '221 2.0.0 Bye' }, { close: true }];
