// The Gmail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3). Declaration only: no capability
// probe, no factory and no connector code yet. On the live path only
// the observe-mode decorator (`gateway/checked-egress.ts`) reads it.
//
// Read-only in P4c: the routes are an exact inventory of the Gmail API GETs today's code sends (src/linked/gmail.ts
// through src/gateway/oauth/access.ts api.get / api.getJson): the label list, one label (its counts), one page of message
// ids, and one message in the metadata / minimal form or in the raw / full form. Every path is under
// /gmail/v1/users/me/ (as egress already requires). Paths carry an already-encoded query (contract amendment A2). The
// raw and full forms are a separate route only because today's code reads them with a larger response cap. The OAuth
// token endpoints and the linking flow's identity read (/gmail/v1/users/me/profile) are core OAuth machinery, not
// connector routes. No attachments endpoint is read (attachments come from the raw message), and no write, send,
// draft, settings or delete route exists (SEC-109; writes are P9).
//
// Response limits equal today's per-call values: LIMITS.linkedJsonMaxBytes, and LIMITS.linkedRawMaxBytes for the raw and
// full forms. A label id is today's LABEL_ID_RE, a message id GMAIL_ID_RE (lowercase hex), both unchanged by encoding.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const gmailMail = defineConnectorDecl({
  id: 'gmail-mail',
  category: 'mail',
  label: 'Gmail (Google Workspace)',
  contract: 1,
  settings: z.object({}).strict(),
  auth: {
    kind: 'oauth2',
    provider: 'google',
    scopes: { read: ['https://www.googleapis.com/auth/gmail.readonly'], write: [] },
  },
  egress: {
    http: [{
      name: 'gmail',
      host: { fixed: 'gmail.googleapis.com' },
      auth: 'bearer',
      routes: [
        // Every label (gmail.ts labels).
        { name: 'labels', method: 'GET', path: '/gmail/v1/users/me/labels', class: 'read', maxBodyBytes: 0, maxResponseBytes: 2_097_152 },
        // One label with its counts (gmail.ts listFolders).
        {
          name: 'label', method: 'GET', path: '/gmail/v1/users/me/labels/(?<label>[A-Za-z0-9_-]{1,128})', class: 'read',
          maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One page of message ids (gmail.ts search).
        {
          name: 'messages-list', method: 'GET', path: '/gmail/v1/users/me/messages', class: 'read',
          query: { allowed: ['maxResults', 'labelIds', 'q', 'pageToken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message, format=metadata (with metadataHeaders) or format=minimal (gmail.ts envelopeOf, minimal).
        {
          name: 'message', method: 'GET', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})', class: 'read',
          query: { allowed: ['format', 'metadataHeaders'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message, format=raw or format=full (gmail.ts rawMessage, get).
        {
          name: 'message-raw', method: 'GET', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})', class: 'read',
          query: { allowed: ['format'] }, maxBodyBytes: 0, maxResponseBytes: 6_291_456,
        },
      ],
    }],
  },
  limits: { concurrency: 4, requestMs: 20_000, maxResponseBytes: 6_291_456 },
  baseCapabilities: ['mail.containers.labels', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered'],
});
