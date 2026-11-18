// FROZEN copy of src/connectors/gmail-mail/manifest.ts as committed in S1a (6ed6358), before step S2 added the write routes.
// Never edit: test/unit/gateway/routes-dav-spellings.test.ts runs the request checker over these routes to show that the checker
// still answers every request that existed at S1a exactly as the committed checker did (the pinned digest).
// The Gmail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3), ENFORCED: the connector reaches
// the Gmail API only through its per-call handles, and a handle sends a request only if the route checker compiled from
// this declaration (src/gateway/routes.ts) accepts it; anything else is refused before any token is read
// (internal{route_refused|host_refused}). The observe-mode decorator (`gateway/checked-egress.ts`) still checks the same
// traffic as a third, silent layer.
//
// Read-only: the routes are an exact inventory of the Gmail API GETs today's code sends (src/linked/gmail.ts
// through src/gateway/oauth/access.ts api.get / api.getJson): the label list, one label (its counts), one page of message
// ids, and one message in the metadata / minimal form or in the raw / full form. Every path is under
// /gmail/v1/users/me/ (as egress already requires). Paths carry an already-encoded query (contract amendment A2). The
// raw and full forms are a separate route only because today's code reads them with a larger response cap. The OAuth
// token endpoints and the linking flow's identity read (/gmail/v1/users/me/profile) are core OAuth machinery, not
// connector routes. No attachments endpoint is read (attachments come from the raw message), and no write, send,
// draft, settings or delete route exists (SEC-109; writes are P9).
//
// Response limits equal today's per-call values: LIMITS.linkedJsonMaxBytes, and LIMITS.linkedRawMaxBytes for the raw and
// full forms. A label id is today's LABEL_ID_RE, a message id GMAIL_ID_RE (lowercase hex), both unchanged by encoding:
// no Gmail id can contain '/', so no route declares `encodedSlash` (amendment A-M15) and every `%2F` is refused here.
import { z } from 'zod';
import { defineConnectorDecl } from '../../../src/gateway/kit';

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
  // Requests in flight per call: 5, exactly the fan-out width of the code this connector replaces (src/linked/gmail.ts
  // before it became a facade: mapLimit with LIMITS.linkedConcurrency, five label counts or five metadata reads at once;
  // the connector uses KIT_LIMITS.linkedConcurrency, tied to it), so nothing waits behind the handle. Not 4 (an amendment
  // of the contract's LimitsDecl.concurrency): under 4 the fifth worker's request reached the token vault later than
  // today's did, which could start a second token refresh, rotate and write a refresh token, and send a request after the
  // call had already failed. It stays a real bound: a sixth request would wait. Five is within the platform's six
  // connections waiting for response headers per invocation (Workers limits, "Simultaneous open connections").
  //
  // Requests per call (requestsPerCall): 52, exactly the most the replaced code could send in one tool call, so no
  // legitimate call is refused and a connector that loops is cut there (each request can cost a token refresh and a
  // refresh-token write below the handle). Per tool, from that code's caps:
  //  - mail_list_folders: the label listing and at most LIMITS.linkedFolderCountsMax = 50 label-count reads: 51;
  //  - mail_search: the label listing (only for a folder named by a label's name or id), one message-id page, and one
  //    metadata read per listed id, at most the search limit LIMITS.mailSearchMax = 50: 1 + 1 + 50 = 52;
  //  - mail_get: the minimal read, the raw read (tried when the size is unknown or at most 4 MiB; too large → the full
  //    form) and the full form: 3;
  //  - mail_get_attachment: the minimal read and the raw read: 2.
  // The maximum is 52. The vault's own refresh and single retry happen below the handle and are not counted.
  limits: { concurrency: 5, requestMs: 20_000, maxResponseBytes: 6_291_456, requestsPerCall: 52 },
  baseCapabilities: ['mail.containers.labels', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered'],
  // D6a: the input fields an error of each method may name. Only resolveContainer names one: a label the owner typed that the
  // provider does not have (or `archive`, which Gmail has no label for) is not_found{folder} or {moveTo} (index.ts resolveRef).
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: [],
  },
});
