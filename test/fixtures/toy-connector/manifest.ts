// The toy connector's declaration (P5a doc test): a read-only REST mail connector for "Quillpost", an imaginary mail
// service on a reserved example domain, written from docs/CONNECTORS.md and the template alone. It lives under test
// fixtures on purpose: it is not a connector of the gateway, it is not registered, and nothing in src/ imports it. Its kit
// run and rule scan are test/unit/connectors/toy-connector.test.ts.
//
// The Quillpost API (scripted by that test's QuillpostApi):
//   GET /v2/folders[?pageToken=]                         → { folders: [{ id, name, parentId, role, total, unread }], nextPageToken? }
//   GET /v2/folders/<folder>/messages?limit=&pageToken=&q=&unread=&flagged=
//                                                        → { folderPath: [..], messages: [{ id, receivedAt, seen, flagged, draft,
//                                                            size, snippet, headers }], nextPageToken? }
//   GET /v2/messages/<message>                           → { id, folderPath, receivedAt, seen, flagged, draft, size }
//   GET /v2/messages/<message>/raw                       → the message's MIME bytes
import { z } from 'zod';
import { defineConnectorDecl } from '../../../src/gateway/kit';

export const toyMailManifest = defineConnectorDecl({
  id: 'toy-mail',
  category: 'mail',
  label: 'Quillpost (toy)',
  contract: 1,
  settings: z.object({}).strict(),
  // The provider list is closed ('microsoft' | 'google'); the HTTP world scripts a bearer declaration by it, and the
  // test's own scripted API stands in for the provider (docs/CONNECTORS.md §10.6, §15).
  auth: { kind: 'oauth2', provider: 'google', scopes: { read: ['https://api.quillpost.example/auth/mail.readonly'], write: [] } },
  egress: {
    http: [{
      name: 'quillpost',
      host: { fixed: 'api.quillpost.example' },
      auth: 'bearer',
      routes: [
        // The folder listing, one page at a time.
        {
          name: 'folders', method: 'GET', path: '/v2/folders', class: 'read',
          query: { allowed: ['pageToken'] }, maxBodyBytes: 0, maxResponseBytes: 1_048_576,
        },
        // One page of one folder's messages, with the search criteria the API understands.
        {
          name: 'messages', method: 'GET', path: '/v2/folders/(?<folder>[A-Za-z0-9_-]{1,128})/messages', class: 'read',
          query: { allowed: ['limit', 'pageToken', 'q', 'unread', 'flagged'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's metadata (its size, folder and flags), read before its bytes.
        {
          name: 'message', method: 'GET', path: '/v2/messages/(?<message>[A-Za-z0-9]{6,32})', class: 'read',
          maxBodyBytes: 0, maxResponseBytes: 65_536,
        },
        // One message's bytes: only a message of at most 4 MiB (KIT_LIMITS.fullParseMaxBytes) is ever read.
        {
          name: 'message-raw', method: 'GET', path: '/v2/messages/(?<message>[A-Za-z0-9]{6,32})/raw', class: 'read',
          maxBodyBytes: 0, maxResponseBytes: 4_194_304,
        },
      ],
    }],
  },
  // concurrency 1: the connector never has two requests in flight. requestsPerCall: the longest tool is a search of a
  // folder named by the owner: resolveContainer (at most 10 folder pages) + 1 message page = 11 (a get is metadata 1 +
  // raw 1 = 2; a listing at most 10). But the conformance kit chains several methods over ONE handles instance: with the
  // scripted API's two folder pages, mail.core.canary sends 17 requests and mail.core.roles 14 (a listing and six role
  // resolutions), so 11 fails them with internal{route_refused}. 24 covers the kit's longest case with room.
  limits: { concurrency: 1, requestMs: 20_000, maxResponseBytes: 4_194_304, requestsPerCall: 24 },
  baseCapabilities: ['mail.containers.folders', 'mail.ids.stable', 'mail.search.unread', 'mail.search.flagged', 'mail.search.ordered'],
  // The fields an error of each method may name: only resolveContainer names one (not_found{folder|moveTo} for an unknown
  // folder name, index.ts); every other error of the toy connector names none.
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: [],
  },
});
