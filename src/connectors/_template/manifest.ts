// THE TEMPLATE'S DECLARATION: a read-only REST mail connector that talks to one made-up host. Copy this directory to
// src/connectors/<your-id>/ and fill it in (docs/CONNECTORS.md walks through it). This file is the DECLARATION half of a
// connector: pure data, no code. It says what the connector may reach and how much; the code half is ./index.ts.
//
// WHAT A DECLARATION IS FOR (GATEWAY-CONTRACTS C§3). The connector never makes a network call itself. It gets handles
// (`h.http`, ...) and a handle sends a request only if the route checker compiled from THIS declaration accepts it
// (src/gateway/routes.ts): an unknown host, route, method, query key, body size or path shape is refused before any token
// is read (internal{route_refused|host_refused}). So everything the connector may ever send is written down here, and a
// reviewer reads this one file to know it.
//
// WHAT THE SOURCE RULES REQUIRE OF THIS FILE (test/security/connector-rules.test.ts):
//  - the only imports are `zod` and `defineConnectorDecl` from '../../gateway/kit' (no other module, no code);
//  - the first statement after the imports is `export const <name> = defineConnectorDecl({ ... });` and nothing follows it;
//  - the declaration is one object literal (no spread, no computed value), so a scanner can read it as written.
//
// WHAT TO CHANGE WHEN YOU COPY IT: `id` (also the directory name), `label`, `auth`, the `host`, every route, the
// limits and the capabilities. The export name (`templateManifest`) is yours to choose; the directory name, the `id` and the
// category entry in the rules' table (test/security/scan-lib.ts CONNECTOR_CATEGORY) must agree.
//
// This template is deliberately NOT registered: it is not in CONNECTORS or CONNECTOR_DECLS (src/gateway/registry.ts), and
// nothing in the Worker imports it, so it is not in the deployed bundle. Your copy becomes live only when you register it.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const templateManifest = defineConnectorDecl({
  // The connector's id: unique, the key it is registered under, and (for a real connector) the name of its directory under
  // src/connectors/. An id is a lowercase letter, then 1 to 30 lowercase letters, digits or dashes (`gmail-mail`); the id
  // `dav` and `mail` are reserved. The template's DIRECTORY is `_template` (the underscore marks it as not a real connector
  // and is not a valid id), so its declaration carries `template-mail`; in your copy the id and the directory agree.
  id: 'template-mail',
  // The category this connector implements: 'mail', 'calendar' or 'contacts'. It fixes the connector interface the code
  // half must implement (src/categories/mail/dto.ts MailConnector) and the capability vocabulary used below.
  category: 'mail',
  // The name shown to the owner where the connector is listed.
  label: 'Template mail (example)',
  // The contract version this declaration is written against (always 1 today).
  contract: 1,
  // The binding's settings: what the owner may configure per account. `.strict()` refuses unknown keys. This connector has
  // none. A setting that names a host or path prefix is how a route's `host: { setting: ... }` is filled in (see the
  // IMAP and CalDAV connectors); never read an address from anywhere else.
  settings: z.object({}).strict(),
  // How the connector authenticates. The credential is held below the handle and the connector never sees it.
  //  - kind 'oauth2': a linked account; `provider` is a closed list ('microsoft' | 'google') and a provider not on it needs
  //    a core change, not a connector change. `scopes.read` is what a read call asks for; `scopes.write` stays empty for a
  //    read-only connector (it lists no write scope, and no write route below).
  //  - kind 'password' (IMAP, DAV) and kind 'custom' (named secret slots) are the other two; see the IMAP and CalDAV
  //    manifests. (The conformance kit scripts a bearer API as Graph or Gmail by this `provider`, so the template names
  //    one; its test moves the scripted server to the host below.)
  auth: {
    kind: 'oauth2',
    provider: 'google',
    scopes: { read: ['https://example.com/auth/mail.readonly'], write: [] },
  },
  // The network this connector may reach. Only `http` is declared here; an IMAP connector declares `imap` instead.
  egress: {
    http: [{
      // A name for this endpoint (shown in logs and refusals).
      name: 'example',
      // The host. `fixed` is one literal hostname: write a reserved example domain here (example.com, example.org or
      // *.example), and your real provider's host in your copy. A host that must come from the owner is
      // `{ setting: '<name>' }` instead, checked against the public-host rules (no IP literal, no private name).
      host: { fixed: 'api.example.com' },
      // 'bearer': the handle adds the OAuth access token; the connector never holds it. ('basic' is for DAV.)
      auth: 'bearer',
      // The routes: the complete list of requests the connector may send, matched by method, path and query.
      routes: [
        // Every field of a route:
        //  - name: the route's name, which the code gives to `h.http({ route, ... })`. A request must name a route AND
        //    match it; the name is also what a refusal and a log line show.
        //  - method: 'GET' here. A read-only connector declares only GET routes: no POST, PATCH, PUT or DELETE (SEC-109).
        //  - path: a regular expression matched against the whole path, which must start with '/'. Escape the dots
        //    (`\\.`). Name a capture `(?<message>...)` for a part that varies and bound it tightly (`[0-9a-f]{6,32}`, never
        //    `.*`), so an id from the provider cannot reach another resource. A capture that must hold an encoded slash
        //    is declared `encodedSlash`; this template has none.
        //  - class: 'read' for a request that changes nothing. (A write route is 'write' and needs a write scope.)
        //  - query: the query keys this route may carry, as `{ allowed: [...] }`; any other key is refused. A route that
        //    carries no query omits it (and then no `?` is accepted). The code writes the whole query into the path,
        //    already percent-encoded.
        //  - maxBodyBytes: the largest request body; 0 for a GET.
        //  - maxResponseBytes: the largest response the handle reads before it answers too_large; size it to the
        //    answer you expect; it may not exceed `limits.maxResponseBytes` below (8 MiB at most).
        // The folder listing: GET /v1/folders (a page of folders when `pageToken` is given).
        {
          name: 'folders', method: 'GET', path: '/v1/folders', class: 'read',
          query: { allowed: ['pageSize', 'pageToken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One page of one folder's messages: GET /v1/folders/<folder>/messages?pageSize=..&pageToken=..&q=..
        {
          name: 'messages', method: 'GET', path: '/v1/folders/(?<folder>[A-Za-z0-9_-]{1,128})/messages', class: 'read',
          query: { allowed: ['pageSize', 'pageToken', 'q'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152,
        },
        // One message's bytes: GET /v1/messages/<message>/raw (a larger cap: a whole message).
        {
          name: 'message-raw', method: 'GET', path: '/v1/messages/(?<message>[0-9a-f]{6,32})/raw', class: 'read',
          maxBodyBytes: 0, maxResponseBytes: 6_291_456,
        },
      ],
    }],
  },
  // Limits for one tool call (GATEWAY-CONTRACTS C§3 LimitsDecl), each a ceiling the handles enforce:
  //  - concurrency: requests in flight at once (1 to 8; the platform allows six connections waiting for response headers per invocation); a
  //    connector that fans out (a count read per folder) sets the width it needs, one that does not sets 1;
  //  - requestMs: the longest one request may take, in milliseconds;
  //  - maxResponseBytes: the default response cap of a route, at most 8 MiB (a route's own `maxResponseBytes` sets its cap);
  //  - requestsPerCall: the most requests one call may send in total. Count the worst case of your longest tool (one
  //    listing + one message page + a read per hit) and write that; a connector that loops is cut at this number.
  limits: { concurrency: 5, requestMs: 20_000, maxResponseBytes: 6_291_456, requestsPerCall: 52 },
  // What this connector can do, from the category's capability vocabulary (src/gateway/contract.ts MailCapability); the core
  // refuses a tool that needs a capability not listed, so list only what the code really does:
  //  - 'mail.containers.labels' (containers are labels, not exclusive folders), or 'mail.containers.folders';
  //  - 'mail.ids.stable' (an id keeps naming the same message), 'mail.search.unread', 'mail.search.flagged',
  //    'mail.search.ordered' (newest first), 'mail.search.substring';
  //  - 'mail.update.move', 'mail.draft', 'mail.send', 'mail.sentCopy.client|server' belong to a writing connector and
  //    must not appear on a read-only declaration.
  // An empty list is valid: the template does nothing, so it claims nothing.
  baseCapabilities: [],
  // Per method, the input fields an error of that method may name (`detail.field`). List every field some `throw new
  // BridgeError(code, { field })` in that method (or a helper it calls) can name, and nothing else: the checked connector
  // turns an error naming a field outside its method's list into the bare `internal` error and logs one connector_error
  // line, exactly as it does for a code outside the category's vocabulary. `[]` says the method never names a field; a
  // method without an entry is held to the category's list only (MAIL_ERROR_FIELDS), so give every method an entry. The
  // mail vocabulary: folder, moveTo, id, ids, replyToId, forwardId, cursor, remove, trash, index. The template names one:
  // resolveContainer, for an unknown folder name, as the argument the owner typed it in. A connector with update,
  // saveDraft or saveSentCopy adds their entries; a REST connector whose folder names reach the provider only through
  // resolveContainer has no other field to list.
  errorFields: {
    listContainers: [],
    resolveContainer: ['folder', 'moveTo'],
    search: [],
    fetchMessage: [],
  },
});
