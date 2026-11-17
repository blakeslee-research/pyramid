// The generic IMAP/SMTP connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§13; GATEWAY-P4c plan §4, §7 W3). This file
// holds the declaration alone; the connector's code (its capability probe and factory) is beside it in ./index.ts, which
// reads it, as do the registry's tables (src/gateway/registry.ts).
//
// No HTTP endpoint: the connector reaches its server only through the core-run IMAP session handle (port 993, implicit
// TLS) and the core-executed SMTP recipe (465 implicit TLS or 587 with STARTTLS, chosen by `smtpPort`). Both hosts come
// from settings, checked against the owner-host rules at config load (D§12.3). The limits are today's: three IMAP
// leases at most (IMAP_MAX_CONNECTIONS accepts 1..3), LIMITS.imapLoginsPerMinute logins per minute, LIMITS.imapCommandMs
// per command and LIMITS.imapMaxResponseBytes per response.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const imap = defineConnectorDecl({
  id: 'imap',
  category: 'mail',
  label: 'IMAP/SMTP server',
  contract: 1,
  settings: z.object({
    imapHost: z.string().max(253),
    smtpHost: z.string().max(253),
    smtpPort: z.union([z.literal(465), z.literal(587)]).optional(),
    maxConnections: z.number().int().min(1).max(3).optional(),
    mailboxOverrides: z.partialRecord(
      z.enum(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']),
      z.string().min(1).max(200).refine((v) => !/[\u0000-\u001f\u007f-\u009f]/.test(v)),
    ).optional(),
  }).strict(),
  auth: { kind: 'password', protocols: ['imap', 'smtp'] },
  egress: {
    imap: { host: { setting: 'imapHost' } },
    smtp: { host: { setting: 'smtpHost' }, ports: [465, 587], portSetting: 'smtpPort' },
  },
  limits: { concurrency: 1, imapLeases: 3, loginsPerMinute: 20, requestMs: 30_000, maxResponseBytes: 6_291_456 },
  send: 'smtp',
  sentCopy: 'client',
  baseCapabilities: [
    'mail.containers.folders', 'mail.search.substring', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered',
    'mail.draft', 'mail.send', 'mail.sentCopy.client',
  ],
  // D6a: the input fields an error of each method may name. A folder name that fails the IMAP rules is invalid_input{folder}
  // (src/protocols/imap/commands.ts mailbox, utf7.ts), raised by every method that opens or names a mailbox (a move
  // destination is a folder name too); a folder the owner typed is resolved by resolveContainer for the argument it names
  // (folders.ts resolveFolder); an original to reply to or forward is not_found / stale_id for its argument (fetchMessage).
  errorFields: {
    listContainers: ['folder'],
    resolveContainer: ['folder', 'moveTo'],
    search: ['folder'],
    fetchMessage: ['folder', 'replyToId', 'forwardId'],
    update: ['folder'],
    saveDraft: ['folder'],
    saveSentCopy: ['folder'],
  },
});
