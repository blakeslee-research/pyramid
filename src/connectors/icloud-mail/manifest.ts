// The iCloud Mail connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§13; GATEWAY-P4c plan §4, §7 W3). Declaration only.
//
// The IMAP/SMTP preset of `imap` (its CONNECTOR_BASES entry) on iCloud's fixed hosts, which equal today's egress pins
// (src/core/egress.ts TCP_TARGETS: imap.mail.me.com:993 with implicit TLS, smtp.mail.me.com:587 with STARTTLS). The
// egress constants stay the outer pin; test/unit/connectors/manifest-hosts.test.ts asserts the equality. Only the lease
// count and the role overrides are settable. No HTTP endpoint.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const icloudMail = defineConnectorDecl({
  id: 'icloud-mail',
  category: 'mail',
  label: 'iCloud Mail',
  contract: 1,
  settings: z.object({
    maxConnections: z.number().int().min(1).max(3).optional(),
    mailboxOverrides: z.partialRecord(
      z.enum(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']),
      z.string().min(1).max(200).refine((v) => !/[\u0000-\u001f\u007f-\u009f]/.test(v)),
    ).optional(),
  }).strict(),
  auth: { kind: 'password', protocols: ['imap', 'smtp'] },
  egress: {
    imap: { host: { fixed: 'imap.mail.me.com' } },
    smtp: { host: { fixed: 'smtp.mail.me.com' }, ports: [587] },
  },
  limits: { concurrency: 1, imapLeases: 3, loginsPerMinute: 20, requestMs: 30_000, maxResponseBytes: 6_291_456 },
  send: 'smtp',
  sentCopy: 'client',
  baseCapabilities: [
    'mail.containers.folders', 'mail.search.substring', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered',
    'mail.draft', 'mail.send', 'mail.sentCopy.client',
  ],
  // D6a: the same code as the generic IMAP connector, so the same lists (see ../imap/manifest).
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
