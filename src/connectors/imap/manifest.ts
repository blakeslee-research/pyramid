// The generic IMAP/SMTP connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§13; GATEWAY-P4c plan §4, §7 W3). Declaration
// only: no capability probe, no factory and no connector code yet. On the live path it is
// loaded only through the registry the observe-mode decorator (`gateway/checked-egress.ts`) imports, which never reads it.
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
});
