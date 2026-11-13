// The Microsoft Graph mail connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3). Declaration only:
// no capability probe, no factory and no connector code yet. On the live path only
// the observe-mode decorator (`gateway/checked-egress.ts`) reads it.
//
// Read-only in P4c: the routes are an exact inventory of the Graph GETs today's code sends (src/linked/graph.ts through
// src/gateway/oauth/access.ts api.get / api.getJson): the folder listing and its @odata.nextLink pages, child folders
// and their pages, a well-known folder, a folder by id (the parent folder's display name), one page of a folder's
// messages, one message's properties, its raw MIME (/$value) and its attachment list. Every path is under /v1.0/me/
// (the signed-in user's own mailbox, as egress already requires). Paths carry an already-encoded query (contract
// amendment A2); the query keys listed are exactly the ones today's code (or a nextLink Graph returns for it) carries.
// The OAuth token endpoints and the linking flow's identity read (/v1.0/me?$select=…) are core OAuth machinery, not
// connector routes. No write, send, move, draft or delete route exists (SEC-109; writes are P9).
//
// Response limits equal today's per-call values: LIMITS.linkedJsonMaxBytes for JSON, LIMITS.fullParseMaxBytes for the
// raw message. Segment classes: a message id or folder id as encodeURIComponent writes it (never starting with '.');
// a folder id in a nextLink-paged listing may be spelled by Graph itself, so those two routes admit every RFC 3986
// path character except '/'.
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
    scopes: { read: ['offline_access', 'https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'], write: [] },
  },
  egress: {
    http: [{
      name: 'graph',
      host: { fixed: 'graph.microsoft.com' },
      auth: 'bearer',
      routes: [
        // Top-level folders, and the @odata.nextLink pages of that listing (graph.ts allFolders).
        {
          name: 'folders', method: 'GET', path: '/v1\\.0/me/mailFolders', class: 'read',
          query: { allowed: ['$select', '$top', '$skip', '$skiptoken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // Child folders of one folder, and their nextLink pages (graph.ts allFolders).
        {
          name: 'folder-children', method: 'GET',
          path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9_~%!$&'()*+,;=:@-][A-Za-z0-9._~%!$&'()*+,;=:@-]{0,1535})/childFolders", class: 'read',
          query: { allowed: ['$select', '$top', '$skip', '$skiptoken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One well-known folder by its Graph name (graph.ts wellKnown; GRAPH_ROLE_FOLDERS).
        {
          name: 'well-known', method: 'GET', path: '/v1\\.0/me/mailFolders/(?<folder>inbox|sentitems|drafts|deleteditems|junkemail|archive)',
          class: 'read', query: { allowed: ['$select'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One folder by id: the parent folder's display name for mail_get (graph.ts messageMeta).
        {
          name: 'folder-get', method: 'GET', path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})",
          class: 'read', query: { allowed: ['$select'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One page of a folder's messages, by $filter or by $search, paged by $skiptoken or $skip (graph.ts searchPath).
        {
          name: 'messages-list', method: 'GET', path: "/v1\\.0/me/mailFolders/(?<folder>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})/messages",
          class: 'read', query: { allowed: ['$select', '$expand', '$top', '$filter', '$orderby', '$search', '$skiptoken', '$skip'] },
          maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's properties: the metadata of mail_get / mail_get_attachment, and the structured form of a large
        // message (graph.ts messageMeta, get).
        {
          name: 'message-meta', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})",
          class: 'read', query: { allowed: ['$select', '$expand'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's raw MIME (graph.ts rawMessage).
        {
          name: 'message-raw', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})/\\$value",
          class: 'read', maxBodyBytes: 0, maxResponseBytes: 4_194_304,
        },
        // A large message's attachment list, metadata only (graph.ts get).
        {
          name: 'attachments', method: 'GET', path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9_~%!*'()-][A-Za-z0-9._~%!*'()-]{0,1535})/attachments",
          class: 'read', query: { allowed: ['$select', '$top'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
      ],
    }],
  },
  limits: { concurrency: 4, requestMs: 20_000, maxResponseBytes: 4_194_304 },
  baseCapabilities: ['mail.containers.folders', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged'],
});
