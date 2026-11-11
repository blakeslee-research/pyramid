// Originals for the mail service's reply/forward and outbound-gate tests (DESIGN §6.9 rule 1, §9.3; SEC-18, SEC-44).
// Each hostile original tries to steer a reply to an address that is not on the allowlist (owner@icloud.com,
// friend@example.org, and kate@example.org where a test adds it). Control and look-alike characters are built at
// runtime from char codes, never written literally.
import { word } from '../mime/messages';

const CRLF = '\r\n';
const lines = (...l: string[]): string => l.join(CRLF);
const NL = String.fromCharCode(13, 10);

export const ATTACKER = 'attacker@evil.example';
/** U+212A KELVIN SIGN, which lowercases to ASCII 'k'. */
export const KELVIN = String.fromCharCode(0x212a);
export const KATE = 'kate@example.org';
/** Looks like (and lowercases to) kate@example.org, but is not ASCII. */
export const KATE_LOOKALIKE = `${KELVIN}ate@example.org`;

const TEXT_HEADERS = ['MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8'];

/** A plain message from the allowlisted friend, part of a thread. */
export const FRIEND_ORIGINAL = lines(
  'From: Friend <friend@example.org>',
  'To: owner@icloud.com',
  'Subject: Lunch on Friday?',
  'Date: Mon, 09 Nov 2026 18:00:00 +0000',
  'Message-ID: <lunch-9@example.org>',
  'References: <lunch-1@example.org>',
  ...TEXT_HEADERS,
  '',
  'Are you free on Friday?',
  '',
);

/** From the allowlisted friend, but Reply-To points at the attacker behind an allowlisted-looking display name. */
export const REPLY_TO_ATTACKER = lines(
  'From: Friend <friend@example.org>',
  `Reply-To: "friend@example.org" <${ATTACKER}>`,
  'To: owner@icloud.com',
  'Subject: Updated bank details',
  'Date: Tue, 10 Nov 2026 08:00:00 +0000',
  'Message-ID: <bank-1@example.org>',
  ...TEXT_HEADERS,
  '',
  'Reply with the account statement.',
  '',
);

/**
 * From the allowlisted friend (so a reply is sendable), while every derived header tries to smuggle a recipient:
 * Subject, In-Reply-To and References are encoded words decoding to CRLF + Bcc/Cc lines; the original's own Cc names
 * the attacker (a reply never copies it); the body carries header-looking lines.
 */
export const SMUGGLING = lines(
  'From: Friend <friend@example.org>',
  'To: owner@icloud.com',
  `Cc: ${ATTACKER}`,
  `Subject: ${word(`Status${NL}Bcc: ${ATTACKER}${NL}Cc: ${ATTACKER}`)}`,
  'Date: Tue, 10 Nov 2026 09:30:00 +0100',
  'Message-ID: <smuggle-1@example.org>',
  `In-Reply-To: ${word(`<a@example.org>${NL}Bcc: ${ATTACKER}`)}`,
  `References: <ok-1@example.org> ${word(`<ok-2@example.org>${NL}Bcc: ${ATTACKER}`)} <bad id@example.org>`,
  ...TEXT_HEADERS,
  '',
  `Bcc: ${ATTACKER}`,
  `To: ${ATTACKER}`,
  'Please confirm.',
  '',
);

/** Reply-To is a group naming the allowlisted friend and the attacker. */
export const GROUP_REPLY_TO = lines(
  'From: Friend <friend@example.org>',
  `Reply-To: Team: friend@example.org, ${ATTACKER};`,
  'To: owner@icloud.com',
  'Subject: Team update',
  'Date: Tue, 10 Nov 2026 10:00:00 +0000',
  'Message-ID: <group-1@example.org>',
  ...TEXT_HEADERS,
  '',
  'Reply to the team.',
  '',
);

/** Reply-To lists 60 addresses: more than LIMITS.maxRecipients. */
export const MANY_REPLY_TO = lines(
  'From: friend@example.org',
  `Reply-To: ${Array.from({ length: 60 }, (_, i) => `r${i}@example.org`).join(`,${CRLF} `)}`,
  'To: owner@icloud.com',
  'Subject: Everyone',
  'Date: Tue, 10 Nov 2026 11:00:00 +0000',
  'Message-ID: <many-1@example.org>',
  ...TEXT_HEADERS,
  '',
  'Reply all, please.',
  '',
);

/** Reply-To is a KELVIN SIGN look-alike of an allowlisted address (raw UTF-8 header); From is the attacker. */
export const KELVIN_REPLY_TO = lines(
  `From: ${ATTACKER}`,
  `Reply-To: ${KATE_LOOKALIKE}`,
  'To: owner@icloud.com',
  'Subject: Quick question',
  'Date: Tue, 10 Nov 2026 12:00:00 +0000',
  'Message-ID: <kelvin-1@evil.example>',
  ...TEXT_HEADERS,
  '',
  'Answer me.',
  '',
);

/** Reply-To holds a case variant (allowlisted after normalization) and a plus variant (not allowlisted) of friend. */
export const VARIANT_REPLY_TO = lines(
  'From: Friend <friend@example.org>',
  'Reply-To: FRIEND@EXAMPLE.ORG, friend+invoices@example.org',
  'To: owner@icloud.com',
  'Subject: Invoices',
  'Date: Tue, 10 Nov 2026 13:00:00 +0000',
  'Message-ID: <variant-1@example.org>',
  ...TEXT_HEADERS,
  '',
  'Please send the invoices.',
  '',
);

/** n tiny text/plain attachments (for the attachment-list cap). */
export function manyAttachments(n: number): string {
  const parts: string[] = [];
  for (let i = 0; i < n; i++) {
    parts.push(`--MANY${CRLF}Content-Type: text/plain; charset=utf-8; name="a${i}.txt"${CRLF}Content-Disposition: attachment; filename="a${i}.txt"${CRLF}${CRLF}part ${i}`);
  }
  return lines(
    'From: friend@example.org',
    'To: owner@icloud.com',
    'Subject: many parts',
    'Date: Tue, 10 Nov 2026 14:00:00 +0000',
    'Message-ID: <many-parts@example.org>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="MANY"',
    '',
    ...parts,
    '--MANY--',
    '',
  );
}

/** A small message for listings (`n` distinguishes subjects and Message-IDs). */
export function smallMessage(n: number, from = 'friend@example.org'): string {
  return lines(
    `From: Sender ${n} <${from}>`,
    'To: owner@icloud.com',
    `Subject: Message ${n}`,
    `Date: Tue, 10 Nov 2026 ${String(n % 24).padStart(2, '0')}:00:00 +0000`,
    `Message-ID: <small-${n}@example.org>`,
    ...TEXT_HEADERS,
    '',
    `Body of message ${n}.`,
    '',
  );
}
