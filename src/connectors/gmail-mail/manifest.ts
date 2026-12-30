// The Gmail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3), ENFORCED: the connector reaches
// the Gmail API only through its per-call handles, and a handle sends a request only if the route checker compiled from
// this declaration (src/gateway/routes.ts) accepts it; anything else is refused before any token is read
// (internal{route_refused|host_refused}). The observe-mode decorator (`gateway/checked-egress.ts`) still checks the same
// traffic as a third, silent layer.
//
// Reads: the routes are an exact inventory of the Gmail API GETs the read code sends: the label list, one label (its
// counts), one page of message ids, and one message in the metadata / minimal form or in the raw / full form, plus (S2)
// `message-thread`, the minimal read of a reply's original for its threadId (threadRef). Every path is under
// /gmail/v1/users/me/ (as egress already requires). Paths carry an already-encoded query (contract amendment A2). The
// raw and full forms are a separate route only because they are read with a larger response cap. The OAuth token
// endpoints and the sign-in flow's identity read (/gmail/v1/users/me/profile) are core OAuth machinery, not connector
// routes. No attachments endpoint is read (attachments come from the raw message).
//
// Writes (S2, the reviewed bearer write rule; security rule "REST writes"): exactly three, each class `write`, each with
// a fixed body kind (`bodyType`, which alone sets the content type: no bearer route lists a caller header) and a mandatory
// inspector (src/gateway/inspectors/rest-mail.ts):
//  - message-modify: POST …/messages/{id}/modify, `{"addLabelIds"?, "removeLabelIds"?}`, each at most 4 labels from INBOX,
//    UNREAD, STARRED and user labels (`Label_<digits>`), never SENT, DRAFT, TRASH, SPAM, CHAT or IMPORTANT and never one
//    id in both lists (gmail-modify);
//  - message-trash: POST …/messages/{id}/trash with no body at all (gmail-empty-body). Trash only: there is no untrash and
//    no delete, so nothing is ever deleted permanently;
//  - draft-create: POST /gmail/v1/users/me/drafts, `{"message": {"raw", "threadId"?}}`, raw the base64url of a
//    draft-mode message composed in this call, threadId the call's recorded thread reference (gmail-draft-create).
// There is no PUT (so no drafts.update: drafts are create-only), no DELETE, no /upload/ path, no untrash and no send
// route: a send is the core's own recipe (gmail-send, src/gateway/rest-send.ts, messages/send), which never passes
// through a connector, and the egress method-and-path table pins it separately. A write route exists only in a write
// call of a writable binding (the handles), and the egress allows it only with the call's write ability (the outer pin).
//
// Response limits equal the read code's per-call values: LIMITS.linkedJsonMaxBytes, and LIMITS.linkedRawMaxBytes for the
// raw and full forms; the write routes answer with a Message or Draft resource (ids and labels), within the JSON limit.
// A label id is LABEL_ID_RE, a message id GMAIL_ID_RE (lowercase hex), both unchanged by encoding: no Gmail id can contain
// '/', so no route declares `encodedSlash` (amendment A-M15) and every `%2F` is refused here.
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
    // Per class (plan 3.6): a read needs gmail.readonly (gmail.modify also serves); a write and a send need gmail.modify
    // (which covers sending, so draft-only is enforced by the gateway at Google).
    scopes: {
      read: ['https://www.googleapis.com/auth/gmail.readonly'],
      write: ['https://www.googleapis.com/auth/gmail.modify'],
      send: ['https://www.googleapis.com/auth/gmail.modify'],
    },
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
        // S2: one message, format=minimal, for its threadId (threadRef, a Gmail reply's thread).
        {
          name: 'message-thread', method: 'GET', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})', class: 'read',
          query: { allowed: ['format'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // S2 writes. Labels: add or remove INBOX, UNREAD, STARRED or user labels (archive removes INBOX).
        {
          name: 'message-modify', method: 'POST', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})/modify', class: 'write',
          bodyType: 'json', inspect: 'gmail-modify', maxBodyBytes: 1_024, maxResponseBytes: 2_097_152,
        },
        // Trash (never delete): no body at all.
        {
          name: 'message-trash', method: 'POST', path: '/gmail/v1/users/me/messages/(?<message>[0-9a-f]{6,32})/trash', class: 'write',
          bodyType: 'empty', inspect: 'gmail-empty-body', maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // A draft (create only): `{"message": {"raw", "threadId"?}}`, at most 6 MiB.
        {
          name: 'draft-create', method: 'POST', path: '/gmail/v1/users/me/drafts', class: 'write',
          bodyType: 'json', inspect: 'gmail-draft-create', maxBodyBytes: 6_291_456, maxResponseBytes: 2_097_152,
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
  // The read maximum is 52. S2's writes raise the ceiling to 160, the most one write call can legitimately send:
  //  - mail_update / remove (at most LIMITS.mailUpdateMaxIds = 50 ids): a listing (51), the label list for a destination
  //    named by its label (1), then per id one modify and, for trash, one trash: 2 × 50 = 100; 51 + 1 + 100 = 152, plus
  //    8 spare = 160;
  //  - mail_draft: the original of a reply (1), its thread (1), the draft (1).
  // The send itself is the core recipe and never passes through these handles. The vault's own refresh and single retry
  // happen below the handle and are not counted.
  // Under the owner's mail filter an update of 50 ids sends the label list once, one read per id (describe) and the writes:
  // 1 + 50 + 100 = 151, below the ceiling; a filtered search refills only as many pages as fit below it
  // (src/gateway/mail-filter/missing.ts).
  limits: { concurrency: 5, requestMs: 20_000, maxResponseBytes: 6_291_456, requestsPerCall: 160 },
  // The core send recipe (messages/send with raw and threadId) and the server's own sent copy (Gmail labels it SENT).
  send: 'gmail-send',
  sentCopy: 'server',
  baseCapabilities: [
    'mail.containers.labels', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered', 'mail.update.move',
    'mail.draft', 'mail.send', 'mail.sentCopy.server',
  ],
  // D6a: the input fields an error of each method may name. resolveContainer: a label the owner typed that the provider does
  // not have (or `archive`, which Gmail has no label for) is not_found{folder} or {moveTo} (index.ts resolveRef).
  // fetchMessage and threadRef: a reply's or forward's original that is gone is not_found{replyToId} or {forwardId}.
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: ['replyToId', 'forwardId'],
    update: [],
    saveDraft: [],
    threadRef: ['replyToId'],
  },
});
