// FROZEN copy of src/connectors/graph-mail/manifest.ts as committed in S1a (6ed6358), before step S2 added the write routes.
// Never edit: test/unit/gateway/routes-dav-spellings.test.ts runs the request checker over these routes to show that the checker
// still answers every request that existed at S1a exactly as the committed checker did (the pinned digest).
// The Microsoft Graph mail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3), ENFORCED: the
// connector reaches Graph only through its per-call handles, and a handle sends a request only if the route checker
// compiled from this declaration (src/gateway/routes.ts) accepts it; anything else is refused before any token is read
// (internal{route_refused|host_refused}). The observe-mode decorator (`gateway/checked-egress.ts`) still checks the same
// traffic as a third, silent layer.
//
// Read-only: the routes are an exact inventory of the Graph GETs today's code sends (src/linked/graph.ts): the folder
// listing and its pages, child folders and their pages, a well-known folder, a folder by id (the parent folder's display
// name), one page of a folder's messages, one message's properties, its raw MIME (/$value) and its attachment list. Every
// path is under /v1.0/me/ (the signed-in user's own mailbox, as egress already requires). Paths carry an already-encoded
// query (contract amendment A2); the query keys listed are exactly the ones those requests carry. The OAuth token
// endpoints and the linking flow's identity read (/v1.0/me?$select=…) are core OAuth machinery, not connector routes. No
// write, send, move, draft or delete route exists (SEC-109; writes are P9), and no POST route compiles.
//
// Response limits equal today's per-call values: LIMITS.linkedJsonMaxBytes for JSON, LIMITS.fullParseMaxBytes for the
// raw message. Id segments: a message id or folder id as encodeURIComponent writes it (unreserved characters and
// escapes; 1 to 1,536 characters, since a Graph id has at most 512 characters of at most three each once encoded), a
// leading '.' allowed (a '.' or '..' segment stays refused by the checker's target rule). Those six id captures (`folder`
// of folder-children, folder-get and messages-list; `message` of message-meta, message-raw and attachments) are declared
// `encodedSlash` (amendment A-M15): an id containing '/' arrives as an uppercase `%2F`, which the checker accepts only
// inside such a capture, and only when the id, decoded, forms no dot segment, is not only slashes and addresses no other
// route. Never on the well-known route (a fixed name) nor anywhere else. `%25`, `%5C`, `%2E` and lowercase `%2f` stay
// refused, so an id containing '%' or '\' is never sent (a declared difference). The folders and folder-children routes
// keep their wider class and query keys (Graph's own path characters `$&+,;=:@`), unchanged in this step.
import { z } from 'zod';
import { defineConnectorDecl } from '../../../src/gateway/kit';

export const graphMail = defineConnectorDecl({
  id: 'graph-mail',
  category: 'mail',
  label: 'Microsoft 365 mail (Graph)',
  contract: 1,
  settings: z.object({}).strict(),
  auth: {
    kind: 'oauth2',
    provider: 'microsoft',
    scopes: { read: ['offline_access', 'https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'], write: [] },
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
        // One well-known folder by its Graph name (graph.ts wellKnown; GRAPH_ROLE_FOLDERS). No encoded slash.
        {
          name: 'well-known', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>inbox|sentitems|drafts|deleteditems|junkemail|archive)',
          class: 'read', query: { allowed: ['$select'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One folder by id: the parent folder's display name for mail_get (graph.ts messageMeta).
        {
          name: 'folder-get', method: 'GET', path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9._~%!*'()-]{1,1536})",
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
  // The maximum is 66. The vault's own refresh and single retry happen below the handle and are not counted.
  limits: { concurrency: 7, requestMs: 20_000, maxResponseBytes: 4_194_304, requestsPerCall: 66 },
  baseCapabilities: ['mail.containers.folders', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged'],
  // D6a: the input fields an error of each method may name. Only resolveContainer names one: a folder the owner typed that
  // the provider does not have is not_found{folder} or {moveTo}, for the argument it was typed in (index.ts).
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: [],
  },
});
