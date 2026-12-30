// The Microsoft Graph mail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3), ENFORCED: the
// connector reaches Graph only through its per-call handles, and a handle sends a request only if the route checker
// compiled from this declaration (src/gateway/routes.ts) accepts it; anything else is refused before any token is read
// (internal{route_refused|host_refused}). The observe-mode decorator (`gateway/checked-egress.ts`) still checks the same
// traffic as a third, silent layer.
//
// Reads: the routes are an exact inventory of the Graph GETs the read code sends: the folder listing and its pages, child
// folders and their pages, a well-known folder, a folder by id (the parent folder's display name), one page of a folder's
// messages, one message's properties, its raw MIME (/$value) and its attachment list. Every path is under /v1.0/me/ (the
// signed-in user's own mailbox, as egress already requires). Paths carry an already-encoded query (contract amendment
// A2); the query keys listed are exactly the ones those requests carry. The OAuth token endpoints and the sign-in flow's
// identity read are core OAuth machinery, not connector routes.
//
// Writes (S2, the reviewed bearer write rule; security rule "REST writes"): exactly three, each class `write`, each with
// a fixed body kind (`bodyType`, which alone sets the content type: no bearer route lists a caller header) and a mandatory
// inspector (src/gateway/inspectors/rest-mail.ts) that refuses every key and destination outside its closed list:
//  - draft-create: POST /v1.0/me/messages, the base64 MIME of a draft-mode message composed in this call
//    (graph-draft-mime). Graph saves it in Drafts and answers 201 with its id.
//  - message-move: POST /v1.0/me/messages/{id}/move, `{"destinationId": …}` where the destination is inbox, archive,
//    deleteditems, junkemail or an opaque folder id, never drafts, sentitems, outbox or another well-known name
//    (graph-move). Trash is a move to deleteditems; nothing is ever deleted permanently.
//  - message-flags: PATCH /v1.0/me/messages/{id}, `{"isRead": …}` and/or the NESTED `{"flag": {"flagStatus": …}}` and
//    nothing else (graph-flags-patch).
// There is no PUT, no DELETE, no /sendMail, no /upload/ path and no send route: a send is the core's own recipe
// (graph-sendmail, src/gateway/rest-send.ts: create a draft, then POST /messages/{id}/send), which never passes through a
// connector, and the egress method-and-path table pins it separately. A write route exists only in a write call of a
// writable binding (the handles), and the egress allows it only with the call's write ability (the outer pin).
//
// Response limits equal the read code's per-call values: LIMITS.linkedJsonMaxBytes for JSON, LIMITS.fullParseMaxBytes for
// the raw message; the three write routes answer with the message's JSON, which for a draft carries its body, so they
// take the manifest's 4 MiB ceiling. Id segments: a message id or folder id as encodeURIComponent writes it (unreserved
// characters and escapes; 1 to 1,536 characters, since a Graph id has at most 512 characters of at most three each once
// encoded), a leading '.' allowed (a '.' or '..' segment stays refused by the checker's target rule). The id captures
// (`folder` of folder-children, folder-get and messages-list; `message` of message-meta, message-raw, attachments,
// message-move and message-flags) are declared `encodedSlash` (amendment A-M15): an id containing '/' arrives as an
// uppercase `%2F`, which the checker accepts only inside such a capture, and only when the id, decoded, forms no dot
// segment, is not only slashes and addresses no other route (of any method, so an id `x/move` on message-flags is
// refused). Never on the well-known route (a fixed name) nor anywhere else. `%25`, `%5C`, `%2E` and lowercase `%2f` stay
// refused, so an id containing '%' or '\' is never sent (a declared difference). The folders and folder-children routes
// keep their wider class and query keys (Graph's own path characters `$&+,;=:@`).
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const graphMail = defineConnectorDecl({
  id: 'graph-mail',
  category: 'mail',
  label: 'Microsoft 365 mail (Graph)',
  contract: 1,
  settings: z.object({}).strict(),
  auth: {
    kind: 'oauth2',
    provider: 'microsoft',
    // Per class (plan 3.6; the full Graph URL form is sent): a read needs Mail.Read (Mail.ReadWrite also serves), a write
    // Mail.ReadWrite, a send Mail.Send. The sign-in requests the set the account's switches need (src/gateway/oauth).
    scopes: {
      read: ['offline_access', 'https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'],
      write: ['https://graph.microsoft.com/Mail.ReadWrite'],
      send: ['https://graph.microsoft.com/Mail.Send'],
    },
  },
  egress: {
    http: [{
      name: 'graph',
      host: { fixed: 'graph.microsoft.com' },
      auth: 'bearer',
      routes: [
        // Top-level folders, and the pages of that listing (graph.ts allFolders).
        {
          name: 'folders', method: 'GET', path: '/v1\\.0/me/mailFolders', class: 'read',
          query: { allowed: ['$select', '$top', '$skip', '$skiptoken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // Child folders of one folder, and their pages (graph.ts allFolders).
        {
          name: 'folder-children', method: 'GET',
          path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9._~%!$&'()*+,;=:@-]{1,1536})/childFolders", class: 'read', encodedSlash: ['folder'],
          query: { allowed: ['$select', '$top', '$skip', '$skiptoken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One well-known folder by its Graph name (graph.ts wellKnown; GRAPH_ROLE_FOLDERS), and (S2, review finding C-3)
        // Outbox, read by a write's fresh listing and a move destination typed by path so its folder is protected by id.
        // These seven are the only well-known names the connector can read. No encoded slash.
        {
          name: 'well-known', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>inbox|sentitems|drafts|deleteditems|junkemail|archive|outbox)',
          class: 'read', query: { allowed: ['$select'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One folder by id: the parent folder's display name for mail_get (graph.ts messageMeta). S2 (review finding C-4):
        // the id must hold at least one character that is not a lowercase letter within its first 33, so a lowercase word
        // (the spelling of every Graph well-known name: recoverableitemsdeletions, outbox, …) is never read here; Graph's
        // folder ids start with an uppercase letter (`AAMk…`, `AQMk…`). A well-known name in another case is not refused by
        // this pattern (whether Graph reads one so is not relied on): the move inspector, which accepts only a destination
        // the category resolved in the call, is what keeps a hidden folder's id from becoming a destination.
        {
          name: 'folder-get', method: 'GET', path: "/v1\\.0/me/mailFolders/(?<folder>[a-z%]{0,32}[A-Z0-9._~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})",
          class: 'read', encodedSlash: ['folder'], query: { allowed: ['$select'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One page of a folder's messages, by $filter or by $search, paged by $skiptoken or $skip (graph.ts searchPath).
        {
          name: 'messages-list', method: 'GET', path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9._~%!*'()-]{1,1536})/messages",
          class: 'read', encodedSlash: ['folder'],
          query: { allowed: ['$select', '$expand', '$top', '$filter', '$orderby', '$search', '$skiptoken', '$skip'] },
          maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's properties: the metadata of mail_get / mail_get_attachment, and the structured form of a large
        // message (graph.ts messageMeta, get).
        {
          name: 'message-meta', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})",
          class: 'read', encodedSlash: ['message'], query: { allowed: ['$select', '$expand'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's raw MIME (graph.ts rawMessage).
        {
          name: 'message-raw', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})/\\$value",
          class: 'read', encodedSlash: ['message'], maxBodyBytes: 0, maxResponseBytes: 4_194_304,
        },
        // A large message's attachment list, metadata only (graph.ts get).
        {
          name: 'attachments', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})/attachments",
          class: 'read', encodedSlash: ['message'], query: { allowed: ['$select', '$top'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // S2 writes. A draft from MIME: the body is the base64 of a draft-mode message composed in this call (Graph's MIME
        // form, sent as text/plain); at most 4,000,000 bytes (a compose has no attachments).
        {
          name: 'draft-create', method: 'POST', path: '/v1\\.0/me/messages', class: 'write', bodyType: 'mime-base64',
          inspect: 'graph-draft-mime', maxBodyBytes: 4_000_000, maxResponseBytes: 4_194_304,
        },
        // A move (also trash, to deleteditems, and archive, to archive): `{"destinationId": …}`.
        {
          name: 'message-move', method: 'POST', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})/move",
          class: 'write', encodedSlash: ['message'], bodyType: 'json', inspect: 'graph-move', maxBodyBytes: 4_096,
          maxResponseBytes: 4_194_304,
        },
        // Read and flag state only: `{"isRead"?, "flag"?: {"flagStatus"}}`, at most 256 bytes.
        {
          name: 'message-flags', method: 'PATCH', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})",
          class: 'write', encodedSlash: ['message'], bodyType: 'json', inspect: 'graph-flags-patch', maxBodyBytes: 256,
          maxResponseBytes: 4_194_304,
        },
      ],
    }],
  },
  // Requests in flight per call: 7, exactly the fan-out of the code this connector replaces (src/linked/graph.ts
  // listFolders before it became a facade): the folder listing's first request and the six well-known folder reads, all
  // started at once; everything else it sends is sequential. Not 4 (an amendment of the contract's LimitsDecl.concurrency):
  // under 4 the fifth to seventh requests waited behind the handle and reached the token vault later than today's did,
  // which could start a second token refresh, rotate and write a refresh token, and send requests after the call had
  // already failed. It stays a real bound: an eighth request would wait. Below the handle the platform lets at most six of
  // an invocation's connections wait for response headers at once and holds a seventh until one is answered (Workers
  // limits, "Simultaneous open connections"); today's code starts the same seven at once, so that is as today.
  //
  // Requests per call (requestsPerCall): 66, exactly the most the replaced code could send in one tool call, so no
  // legitimate call is refused and a connector that loops is cut there (each request can cost a token refresh and a
  // refresh-token write below the handle). Per tool, from that code's caps:
  //  - mail_list_folders: the folder walk, at most GRAPH_FOLDER_REQUESTS_MAX = 60 listing requests (the root listing,
  //    child-folder listings and their pages; the walk refuses its 61st before sending it), plus the six well-known
  //    reads started with it: 60 + 6 = 66;
  //  - mail_search: a folder by path, the walk (at most 60) and one message-list page: 61; by role, one well-known read
  //    and the page: 2;
  //  - mail_get: the metadata, the parent folder's name, the raw read (tried when the size is unknown or at most 4 MiB;
  //    too large → the large path), the structured form and the attachment list: 5;
  //  - mail_get_attachment: the metadata, the parent folder's name and the raw read: 3.
  // The read maximum is 66. The writes raise the ceiling to 290, the most one write call can legitimately send:
  //  - mail_update / remove (at most LIMITS.mailUpdateMaxIds = 50 ids): a fresh listing (66, and the Outbox read of a
  //    write's fresh listing: 67) and a destination resolved by path (the walk, 60, its six well-known reads for the role
  //    hints and the Outbox read: 67); under the owner's mail filter, one read per id before the first write (describe,
  //    route message-meta): 50; then per id one PATCH and one move: 2 × 50 = 100; 67 + 67 + 50 + 100 = 284, plus 6 spare
  //    role reads (trash, archive, drafts, sent) = 290;
  //  - mail_draft: the original of a reply (1), the Drafts role read (1), the draft (1).
  // A filtered search refills only as many pages as fit below the ceiling (src/gateway/mail-filter/missing.ts). The send
  // itself is the core recipe and never passes through these handles. The vault's own refresh and single retry happen
  // below the handle and are not counted.
  limits: { concurrency: 7, requestMs: 20_000, maxResponseBytes: 4_194_304, requestsPerCall: 290 },
  // The core send recipe (create a draft, then send it) and the server's own sent copy (Graph keeps one in Sent Items).
  send: 'graph-sendmail',
  sentCopy: 'server',
  baseCapabilities: [
    'mail.containers.folders', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged', 'mail.update.move', 'mail.draft',
    'mail.send', 'mail.sentCopy.server',
  ],
  // D6a: the input fields an error of each method may name. resolveContainer: a folder the owner typed that the provider
  // does not have is not_found{folder} or {moveTo}, for the argument it was typed in (index.ts). fetchMessage: a reply's or
  // forward's original that is gone is not_found{replyToId} or {forwardId}. update and saveDraft name none.
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: ['replyToId', 'forwardId'],
    update: [],
    saveDraft: [],
  },
});
