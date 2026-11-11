// Hard limits (DESIGN §6.10).
export const LIMITS = {
  toolBudgetMs: 120_000, imapConnectMs: 10_000, imapCommandMs: 30_000, imapLeaseTtlMs: 150_000, leaseWaitMs: 10_000,
  smtpStepMs: 30_000, davRequestMs: 20_000, davMaxResponseBytes: 8 * 1024 * 1024,
  fullParseMaxBytes: 4 * 1024 * 1024, partialFetchBytes: 2 * 1024 * 1024, imapMaxLiteralBytes: 4 * 1024 * 1024 + 65_536,
  imapMaxLineBytes: 65_536, imapSearchMaxLineBytes: 4 * 1024 * 1024, imapMaxResponseBytes: 6 * 1024 * 1024,
  snippetFetchBytes: 16_384, snippetChars: 240,
  maxResultChars: 120_000, bodyCharsDefault: 20_000, bodyCharsMax: 100_000, attachmentCharsDefault: 50_000,
  readableAttachmentMaxBytes: 2 * 1024 * 1024,
  mailSearchDefault: 20, mailSearchMax: 50, mailUpdateMaxIds: 50, maxRecipients: 50, composeBodyMax: 100_000, subjectMax: 500,
  eventsDefault: 50, eventsMax: 200, eventRangeMaxDays: 93, expansionMaxIterations: 50_000,
  contactsDefault: 25, contactsMax: 100, cardMultigetBatch: 20, maxBackupChars: 1_000_000, auditRetentionDays: 30,
  // Durable Object storage bounds: audit rows beyond auditMaxRows drop the oldest; a backup that would take the stored
  // backup bodies beyond backupMaxTotalBytes (UTF-8) is refused, so the write that needs it fails closed.
  auditMaxRows: 100_000, backupMaxTotalBytes: 1_000_000_000,
  imapLoginsPerMinute: 20, sessionTtlSec: 600, challengeTtlSec: 300, connectArmMs: 600_000,
  // Linked work mail accounts (§14): one HTTP request; a JSON answer; a raw message (Gmail sends it base64url inside
  // JSON, 4/3 larger); folders whose counts are fetched one by one (Gmail labels); concurrent requests per call;
  // the linking flow's state lifetime.
  linkedRequestMs: 20_000, linkedJsonMaxBytes: 2 * 1024 * 1024, linkedRawMaxBytes: 6 * 1024 * 1024,
  linkedFolderCountsMax: 50, linkedConcurrency: 5, linkStateTtlSec: 900,
} as const;
