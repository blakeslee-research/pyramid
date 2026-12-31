# Writing a connector

This is the authoring guide for connectors in the `pyramid` gateway: how to write one, test it with the conformance kit,
register it and get it reviewed. Everything here was checked against the source on 2026-11-17; where the code does not
support something (section 15) the guide says so. Design background: `docs/GATEWAY-DESIGN.md` §6 and §16, and the
contracts companion `docs/GATEWAY-CONTRACTS.md`. Source rules: `docs/SECURITY.md` and `docs/GATEWAY-SECURITY.md` (SEC-75).

## 1. What a connector is, and the trust tiers

A connector is the code that speaks one upstream's protocol (IMAP, CalDAV, a REST API) for one **category** (`mail`,
`calendar`, `contacts`). It turns the upstream's data into the category's DTOs and nothing else. Everything that decides
whether something may happen (policy, allowlist, gate, quotas, audit, backups, id encoding, untrusted-text wrapping,
presentation) belongs to core and category code, which run whatever a connector returns.

| Tier | Where | Reviewed as | Constraint |
|---|---|---|---|
| Core | everything under `src/` except the two below (`core/`, `gateway/`, `mcp/`, `protocols/`, `state/`, ...) | core | none beyond the usual |
| Category | `src/categories/<id>/` | core (it applies gates and quotas) | n/a |
| Connector | `src/connectors/<id>/` | a connector: held to the source rules C0-C17 (section 11) | the only constrained tier |

A connector is two files in `src/connectors/<id>/`:

- `manifest.ts`, the **declaration**: pure data (id, category, settings, auth, hosts, routes, limits, base capabilities).
  A reviewer reads this one file to know everything the connector may send.
- `index.ts`, the **code**: a connector built over the handles of one binding for one tool call, plus its capability probe.

Connectors share the Worker's isolate, so the constraint is enforced three ways: the source scan (section 11), handles
that refuse anything the declaration does not allow (section 5), and a checked wrapper that re-validates every result
and error (sections 6, 7). It is a guard against mistakes and obvious abuse, not a sandbox (design §6.9).

## 2. Choosing a base

| You are adding... | Do this | Section |
|---|---|---|
| a mail server that speaks standard IMAP/SMTP | no code if the generic `imap` connector fits (configure it, once P8 binds arbitrary accounts); a **preset** (own manifest, `imapMailImpl`) if it has fixed hosts | 12 |
| a CalDAV or CardDAV server | a **preset** over `caldav` / `carddav` (own manifest, `caldavImpl` / `carddavImpl`) | 12 |
| a REST API (Graph, Gmail, a new vendor) | copy `src/connectors/_template/`, write the manifest and the methods | 3 |
| a new category | core work, not a connector: `docs/GATEWAY-DESIGN.md` §16.2 | - |

Read section 15 before starting a REST connector for a new vendor: three things around it (the egress host pin, the
OAuth providers, the HTTP conformance world) are core, and today cover two providers; the template shows how to run the
kit anyway (section 10.6).

## 3. Walkthrough: copy `_template`

`src/connectors/_template/` is a read-only REST mail connector that compiles and returns empty pages. It exports
`templateManifest` (declaration, id `template-mail`: `_template` is the directory name, and not a valid id) from `manifest.ts`, and `templateImpl()` and `templateConnector` (the full
connector, `defineConnector(templateManifest, templateImpl())`) from `index.ts`. It is deliberately **not registered**: it is in
neither `CONNECTORS` nor `CONNECTOR_DECLS`, nothing imports it, so it is not in the deployed bundle. Both files are
commented line by line (what each field or method is for, which handle it uses, what it must never do); read them first. They
implement `listContainers`, `resolveContainer`, `search` and `fetchMessage` as stubs and leave out the optional write methods.
Its kit run is `test/unit/connectors/_template.test.ts`, which also holds the proofs that it is read-only and unregistered.

1. **Copy and rename.** `cp -r src/connectors/_template src/connectors/my-mail`. The directory name, the manifest `id`
   and the registry key must be the same string, `/^[a-z][a-z0-9-]{1,30}$/` (the template's directory `_template` is not a
   valid id, which is what marks it as not real; its declaration carries `template-mail`). Rename the exports
   (`myMailManifest`, `myMailConnector`, and `templateImpl` if you keep that shape) and the imports between the two files.
2. **Fill in `manifest.ts`.** Set `id`, `label`, `auth`, `host`, the routes, `limits`, `baseCapabilities` (section 4). The file
   must be only its imports (`zod`, `defineConnectorDecl` from `'../../gateway/kit'`) and one
   `export const x = defineConnectorDecl({ ... });`: `test/security/connector-rules.test.ts` checks it.
3. **Fill in `index.ts`** (section 6): replace each stub with the real request and mapping over `h.http`, going through the
   template's one `get(route, path)` helper (which sends the request and maps the status with `statusToError`, section 7). Export
   `defineConnector(decl, { capabilities, create })`.
4. **Pin the new directory.** The scan fails with `C0 my-mail is not a registered connector directory` until
   `CONNECTOR_CATEGORY` in `test/security/scan-lib.ts` has `['my-mail', 'mail']`. (`_template` is already there.) Until
   then it also reports `C1 import of src/categories/mail/dto is not on the connector allowlist` on `index.ts`: C1 allows
   the category's `dto` types only to a directory the table maps to that category, so this second finding goes away
   with the first. The same step makes `connector-rules.test.ts` and `manifest-scan.test.ts` fail on the unregistered
   directory (they pin the directories on disk to the registry plus `_template`); that is expected until section 13.
5. **Write its kit run**: copy `test/unit/connectors/_template.test.ts` to `my-mail.test.ts`, change the imports and
   `TEMPLATE_HOST`, and keep the kit part (the `SKIPPED` table, `TemplateApi`, `templateCases`, `runConformance(..., { suite, wire })`).
   Drop its last describe (the "not registered" proofs: yours will be). Why the template needs its own suite and
   scripted API, and what to put in them for your connector, is section 10.6. As you implement a method, make its
   cases pass and delete the matching `SKIPPED` entries. The template's `TemplateApi` answers every request with an empty
   folder list; once your connector returns data, its API must serve data too, and the template's API is not enough
   (section 10.6 says what to replace it with). `test/unit/connectors/toy-connector.test.ts`, over the toy connector in
   `test/fixtures/toy-connector/`, is a worked example of a REST connector with real scripted data that runs 16 of the 29
   stock mail cases.
6. **Run the kit for this one connector:**

   ```
   pnpm exec vitest run test/unit/connectors/my-mail.test.ts
   ```

   Then the rule tests (they scan every file under `src/connectors/` by themselves):

   ```
   pnpm exec vitest run test/security/connector-rules.test.ts test/unit/connectors/manifest-scan.test.ts
   ```
7. **Register** only when the owner wants it live (section 13). Until then the connector is exercised by the kit alone.

### A minimal complete example

A declaration (this is the template's manifest cut to one route; every field is explained in section 4):

```ts
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const myMailManifest = defineConnectorDecl({
  id: 'my-mail',
  category: 'mail',
  label: 'My mail (example)',
  contract: 1,
  settings: z.object({}).strict(),
  auth: { kind: 'oauth2', provider: 'google', scopes: { read: ['https://example.com/auth/mail.readonly'], write: [] } },
  egress: {
    http: [{
      name: 'example',
      host: { fixed: 'api.example.com' },
      auth: 'bearer',
      routes: [
        { name: 'folders', method: 'GET', path: '/v1/folders', class: 'read',
          query: { allowed: ['pageSize', 'pageToken'] }, maxBodyBytes: 0, maxResponseBytes: 2_097_152 },
      ],
    }],
  },
  limits: { concurrency: 1, requestMs: 20_000, maxResponseBytes: 2_097_152, requestsPerCall: 20 },
  baseCapabilities: [],
});
```

One method written out, `listContainers`, the other three required ones as the template's stubs (they compile and
refuse everything; section 6 says what each does), and the connector around it:

```ts
import { asLocal, BridgeError, defineConnector, isLocalId, json, statusToError } from '../../gateway/kit';
import type { ConnectorHandles, HttpResponse, LocalId } from '../../gateway/contract';
import type {
  MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef, MailFetchedDto, MailFetchOptions, MailPageRequest,
  MailQuery, MailSearchPageDto,
} from '../../categories/mail/dto';
import { myMailManifest } from './manifest';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function createMyMail(h: ConnectorHandles<unknown>): MailConnector {
  /** One GET on a declared route, status mapped (the template's helper of the same name). */
  async function get(route: string, path: string): Promise<HttpResponse> {
    const res = await h.http({ route, method: 'GET', path });
    const failure = statusToError(res, { nowMs: h.now() });   // null for 2xx; never put res.body in an error
    if (failure !== null) throw failure;
    return res;
  }

  async function listContainers(): Promise<MailContainerListDto> {
    const res = await get('folders', '/v1/folders?pageSize=100');
    const body: Record<string, unknown> = json(res);          // upstream_unavailable{malformed} when it is not a JSON object
    const out: MailContainerDto[] = [];
    for (const f of Array.isArray(body.folders) ? body.folders : []) {
      if (!isObject(f) || typeof f.id !== 'string' || typeof f.name !== 'string') {
        h.log.event('skip_malformed', { route: 'folders', reason: 'malformed' });
        continue;
      }
      out.push({
        local: asLocal(f.id), name: f.name, fullName: f.name, path: [f.name], kind: 'folder', role: null, roleHints: [],
        selectable: true, messages: null, unseen: null,
      });
    }
    return out;
  }
  // The other three, stubbed as in the template: replace each with requests on its own routes (a `messages` and a
  // `message-raw` route in the full manifest), mapped the same way.
  async function resolveContainer(ref: MailContainerRef): Promise<MailContainerDto> {
    if ('role' in ref) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    if ('ref' in ref) throw new BridgeError('not_found', { field: ref.field });
    throw new BridgeError(isLocalId(ref.local) ? 'not_found' : 'internal');
  }
  async function search(_q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    if (!Number.isInteger(page.limit) || page.limit < 1 || page.limit > 50) throw new BridgeError('internal');
    return { items: [], next: null };
  }
  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    if (o.mode === 'original' || !isLocalId(id)) throw new BridgeError('internal');   // a read-only connector never composes
    throw new BridgeError('not_found');
  }
  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage });
}

export const myMailConnector = defineConnector(myMailManifest, {
  capabilities: async () => myMailManifest.baseCapabilities.slice(),
  create: (h) => createMyMail(h),
});
```

Nothing in `create` does I/O; nothing is kept at module scope (C14); the connector never builds untrusted text.

## 4. The manifest reference

Types: `src/gateway/contract.ts` (`ConnectorManifestDecl`, `RouteSpec`, `LimitsDecl`). `defineConnectorDecl` types the
literal, reports some mistakes at compile time (a forbidden header, a core query key, an `item` that names no capture
group, an unknown base capability) and returns it deep-frozen. The real validator is the route compiler
(`compileManifest` in `src/gateway/routes.ts`): it lists every problem as a closed code (`COMPILE_PROBLEM_CODES`) and,
if there is any, builds no checker, so the connector refuses every request (fail closed).

**Top level.** `id`, `category` (`'mail' | 'calendar' | 'contacts'`, which fixes the interface and capability
vocabulary), `label`, `contract: 1`, `settings` (a strict zod object: what the owner may set per account),
`auth`, `egress`, `limits`, `baseCapabilities`. Mail connectors may also set `send` (`'smtp' | 'graph-sendmail' | 'gmail-send'`,
a recipe the **core** runs) and `sentCopy` (`'client' | 'server'`); setting either on another category is a type error.
The ids `dav` and `mail` are reserved.

**Auth.** `{ kind: 'password', protocols: ['imap'|'smtp'|'http-basic'] }` (IMAP and DAV; the core holds the password),
`{ kind: 'oauth2', provider: 'microsoft' | 'google', scopes: { read, write, send? } }` (a linked account; the provider
list is closed), `{ kind: 'custom', slots }` (named secrets; no connector uses it and no transport carries one yet). Each
HTTP endpoint's `auth` must agree: `oauth2` allows `bearer` or `none`, `password` allows `basic` or `none`, `custom`
allows `custom` or `none`. In this deploy only `bearer` and `basic` endpoints have a transport; a request to any other
is refused (`internal{route_refused}`).

**Hosts** (`HostDecl`, exactly one of): `{ fixed: 'api.example.com' }`; `{ labels: 'p[0-9]{1,3}-caldav', suffix: 'icloud.com' }`
(one DNS label matching the regex, under a literal suffix of at least two labels); `{ setting: 'root' }` (the settings key
holds a hostname or an `https://` URL, checked against the owner-host rules at config load). An endpoint also has
`alsoHosts` (other partitions a request may select with `host`) and `extraHostsSetting` (a settings key listing exact extra
hosts). A host is a lowercase DNS name of at least two labels: no IP literal, port, userinfo, or the gateway's own
hostname. IMAP declares `egress.imap: { host }` (port 993, implicit TLS) and SMTP `egress.smtp: { host, ports }`
instead of `http`.

**Routes.** Each `RouteSpec` is one request shape; a request must name a route *and* match it.

| Field | Meaning |
|---|---|
| `name` | unique in the manifest (`/^[a-z][a-z0-9-]{0,39}$/`); what `h.http({ route })` names and logs show |
| `method` | `GET`, `POST`, `PATCH`, `PUT`, `DELETE`, `PROPFIND`, `REPORT`. A POST compiles only on a `bearer` endpoint, as an inspected write route with a `bodyType` (section 8.1); a PATCH on a `bearer` endpoint only for the flag-only inspector; PUT and DELETE never compile on a `bearer` endpoint |
| `path` | a regular-expression source matched against the whole percent-encoded path; starts with `/`; `^`/`$` are added; no lookaround, no alternation at top level, no unnamed groups |
| `class` | `'read'` or `'write'`; PUT, PATCH, DELETE, POST must be `'write'`; writes exist only while the binding is writable |
| `query` | `{ allowed: [...] }`: the only query keys the route accepts (`/^[A-Za-z0-9$_.~-]{1,64}$/`); a route with no `query` accepts no `?`; never `sendUpdates`/`sendNotifications` or a method-override key |
| `headers` | caller-settable header names (lowercase); never `authorization`, `cookie`, `host`, framing or forwarding headers; a `bearer` endpoint may list none, a `basic` one only `depth`, `content-type`, `if-match`, `if-none-match`, `prefer` |
| `maxBodyBytes`, `maxResponseBytes` | caps, at most 8 MiB; a route's `maxResponseBytes` may not exceed `limits.maxResponseBytes` (else the manifest does not compile: `response_limit_invalid`); a response over the route's cap is `too_large`, and a route without `maxBodyBytes` allows no body |
| `item`, `owner` | names of capture groups of `path` (the thing and the collection it lives in) |
| `snapshot`, `requiresSnapshot`, `overwrites`, `conditional` | the write protections (section 8) |
| `inspect` | id of a body inspector run on the request body before it is sent (below); **mandatory on every bearer POST and PATCH** |
| `bodyType` | `'json'`, `'mime-base64'` or `'empty'`: the body of a bearer write route, which alone fixes its content type (section 8.1); required on every bearer POST and PATCH, refused on every other route |
| `encodedSlash` | capture names (bearer endpoints only) inside which an uppercase `%2F` is accepted |

Path rules that catch newcomers: bound every capture tightly (`(?<message>[0-9a-f]{6,32})`, never `.*`; a capture may not
be empty or cross a `/`); escape dots (`\\.` in a TypeScript string); the checker refuses `.`/`..` segments, `%2e`, `%5c`,
`%25` and any `%2F` you did not declare; two routes with the same method may not match the same path; at most 8 named
captures, 512 characters of pattern. Pass the query inside `HttpRequest.path` already encoded
(`/v1/folders?pageSize=100`); the checker validates the keys and the core appends forced ones.

**Limits** (`LimitsDecl`): `concurrency` 1 to 8 (requests in flight; the first to wait is served first), `requestMs`
at most 30 000 per request, `maxResponseBytes` default route cap at most 8 MiB, `requestsPerCall` 1 to 1 000 (the most
requests one tool call may have *accepted*; the next is refused `internal{route_refused}`, rule `requests_capped`;
size it to the worst case of your longest tool, as `graph-mail` does with 290 and `gmail-mail` with 160 and a comment
showing the sum, the mail filter's `describe` reads included, section 6.6), and for IMAP `imapLeases` (1 to 3) and `loginsPerMinute` (at most 20). Settings may only lower them.
Mind the kit when you size `requestsPerCall`: its cases chain several methods over **one** handles instance (one
"call"), so they need more than any single tool. `mail.core.canary` lists, resolves, searches twice and fetches four
messages in one call; `mail.core.roles` lists and resolves all six roles. A connector whose listing takes two pages sends
17 and 14 requests there, and a `requestsPerCall` sized to one tool fails them with `internal{route_refused}` (the
toy connector needed 24; write the kit's worst case in the comment too).

**Base capabilities** are what is assumed before any probe, drawn from the category vocabulary (section 6.2).

**Snapshot and inspector declarations.** A route with `snapshot: { owner: 'path' | { json: '/pointer' }, etag: 'header' |
{ json: '/pointer' }, parse?: '<inspector id>' }` is a read GET whose response the handle *records* for the call;
`parse` names the category inspector whose parser reads the body. `inspect: '<id>'` names an inspector the category
registry holds (`INSPECTORS` in `src/gateway/inspect.ts`: `ics-participants` for calendar, `vcard-contact` for contacts, and for the
two REST mail connectors the six of section 8.1: `graph-flags-patch`, `graph-move`, `graph-draft-mime`, `gmail-modify`,
`gmail-draft-create`, `gmail-empty-body`; none for iCloud mail). An inspector is a category's pure function that approves or refuses an outgoing body (for
example, refusing an ICS write that adds an attendee the gate did not approve). A route that names an unknown inspector
is refused. A connector cannot add one: an inspector is core-reviewed category code.

## 5. The handles

A connector receives one frozen `ConnectorHandles` (`src/gateway/contract.ts`; built by `src/gateway/handles.ts`) per
binding per tool call, and the handles end with the call (a later use is `internal{session_closed}`).

| Handle | What it gives | What it refuses |
|---|---|---|
| `account` | `{ id, address, selfAddresses, timeZone }`: no label, tags or secrets | - |
| `settings` | the binding's settings parsed by your schema, frozen | - |
| `mode` | `{ read, write }`: informational; enforcement is in the handles | - |
| `http(req)` | `{ route, method, path, host?, headers?, body? }` → `{ status, headers, body: Uint8Array, finalUrl }`. **Never throws on an HTTP status**; map it yourself. `set-cookie` and `www-authenticate` are removed from the response | see below |
| `imap` | only if `egress.imap` is declared: `h.imap('read' \| 'write', (session) => ...)`, a logged-in session the core opened | a read session has no `select`, `storeFlags`, `move` or `append`; a write session is refused outside a write-declared method |
| `secret(slot)` | only for `custom` auth, only declared slots | any other slot: `internal{secret_slot}` |
| `cache` | `get/put/delete` of strings: key `/^[a-z0-9:_-]{1,64}$/`, value at most 64 KiB, ttl 1 to 86 400 s; namespaced per connector and account | other keys: `internal{cache_refused}` |
| `log` | `event(code, fields)` (section 9) | anything outside the closed vocabulary is dropped silently |
| `now()`, `deadlineAt`, `signal` | the clock (the kit's fake clock in tests), this binding's deadline (epoch ms), an abort signal | - |
| `budget.expansionIterations` | a counter shared per call (calendar recurrence expansion) | - |

`h.http` checks, in this order, and every refusal reaches no network and no storage: the request is read once (an accessor
property is refused unrun); the route checker (unknown route, wrong method, path not matching, query key not listed,
header not listed, body over the cap, host not declared) → `internal{route_refused | host_refused | gate_missing}`;
a write route when the binding is not writable → `disabled{read_only}`, and in a read call → `internal{route_refused}`; for a
REST mail call also a write route outside the **tool's own set of write routes**, or sent while the **write gate** is closed
(from any method but `update` and `saveDraft`) → `internal{route_refused}` (section 8.1);
the snapshot binding (section 8) → `internal{snapshot_missing | backup_missing}`; the route's inspector; the transport
(only `bearer` and `basic`); the `requestsPerCall` ceiling; a concurrency slot, then the deadline
(`upstream_unavailable{deadline}`); the send, using the *checker's* URL, headers and body, never your originals; then the
response (the final URL after redirects must still be a declared host, else `upstream_unavailable{redirect_rejected}`; a body
over the route cap is `too_large`). A connector cannot see tokens, passwords, the policy, the allowlist, other accounts, the
audit or quota writers, global ids, or `env`.

## 6. Writing the methods

### 6.1 The interface

The connector is an object holding the methods of its category's interface, which is the entry for your category in
`src/categories/<id>/dto.ts` (types only: C1 allows `import type` from it and nothing else) and whose method table is
`connectorMethods` in `module.ts`. Each row of the table says the op the method needs (`read` or `write`), the DTO schema its
result must parse as, whether the method may be absent, and the capability without which the core never calls it.

| Category | Required methods | Optional (a read-only connector omits them) |
|---|---|---|
| mail | `listContainers`, `resolveContainer`, `search`, `fetchMessage` | `update`, `saveDraft` (needs `mail.draft`), `saveSentCopy` (needs `mail.sentCopy.client`), `threadRef`, `describe` (section 6.6; a mail connector that is wired should have it) |
| calendar | `listCalendars`, `containerOf`, `probeCalendar`, `queryEvents`, `snapshot` | `createEvent`, `putEvent`, `deleteEvent` |
| contacts | `book`, `listCards`, `multiget`, `snapshot` | `createCard`, `putCard`, `deleteCard` |

The mail interface is documented method by method in `src/categories/mail/dto.ts` (`MailConnector`, `MailQuery`,
`MailPageRequest`, `MailFetchOptions`). The calendar and contacts interfaces are shaped around DAV (resource paths, ICS
and vCard text), so they are written as DAV presets (section 12). A method that returns a value must return plain data
and **only** the DTO's keys: unknown keys are refused, optional fields are omitted rather than `undefined`, an accessor, a
class instance, a `Map` or a symbol key is refused.

Rules the interface comment states, which the kit checks: the connector applies no policy, quota or gate; resolves nothing
the category did not ask for; builds no untrusted text or presentation (return raw strings and bytes); never encodes an id
beyond its own `LocalId`; **never retries a write**; a result is built fresh per call (the category freezes the arguments
it passes in).

### 6.2 `null` versus `unsupported`, and capabilities

- **`null` in a DTO field** means the upstream cannot report it (a flag it has no concept of, a count it did not send, an
  attachment indication it does not give). Report what the upstream said, never a guess: do not answer `false` for a
  flag you cannot see (the mail DTO documents where each provider's `null`s are).
- **`unsupported`** is an error for a request the connector cannot honor: `unsupported{reason:'search_criteria'}` for a
  query it cannot express, `folder_role_missing` when a role has no container, `capability_missing`. It is a deliberate
  answer, not a failure of the upstream.
- **Capabilities** (`MailCapability`, `CalendarCapability`, `ContactsCapability` in the contract; closed per category) are
  what the connector can do: `mail.containers.folders|labels` (the container model), `mail.ids.stable`,
  `mail.search.substring|unread|flagged|ordered`, `mail.draft`, `mail.send`, `mail.sentCopy.client|server`, `mail.update.move`
  (the full mail list is `MAIL_CAPABILITIES` in `src/categories/mail/dto.ts`), `cal.list.clientExpand`, `cal.concurrency.strong|weak`, `cal.respond`,
  `contacts.provenance.marker`... List only what the code does. The core calls a method that has a `requires` row only if
  the capability is present, else throws `unsupported{reason:'capability_missing'}` itself, and refuses a tool whose op the
  binding does not have. `baseCapabilities` is what is assumed; `capabilities(h)` may probe (read handles only) and return
  more (the IMAP connector adds `mail.update.move` when the server has MOVE or UIDPLUS; a REST connector returns
  `decl.baseCapabilities.slice()`). A capability you claim but do not implement fails the kit.

### 6.3 Local ids

A `LocalId` is 1 to 1 000 printable ASCII characters without space, **deterministic** (one item, one id, in every call and
every instance, so nothing counted or per-call) and **self-contained** (decodable without the connector having listed it
first; the call's instance keeps nothing). Use the kit's `asLocal(s)` (a provider id that already fits),
`packLocal(...parts)` (percent-encodes each part and joins with `/`) and `unpackLocal(id, n)` (the exact inverse, `null`
on any other spelling), `isLocalId(s)`. A value that is not a valid id is a reason to throw
`upstream_unavailable{reason:'malformed'}` (what `asLocal` does), not to make one up. When the id will be placed in a
route capture, check it against the capture's class *before* the request (`isLocalId`, then the provider's own pattern):
a malformed id is the bare `internal`, never a request and never a refused one.

Pin the id forms in a test (`test/unit/connectors/linked-ids.test.ts` does it for the linked connectors) because the tool
surface embeds them in v2 ids. *(Since D6b it does: the core builds `<letter>2.<account>.<b64url(local)>` at the tool boundary,
`m2.` for a message, `f2.` for a container (the listed container's `local`), `k2.`, `e2.` and `c2.` for calendar, event and contact
(there `local` is the DAV path, which is not a `LocalId`; the payload may be up to 1,400 characters). A connector still sees and
returns only its own local ids, never the global form; a global id naming a container is resolved against a listing taken in the
call, so a forged one never reaches the connector unlisted. The core, not the connector, adds `account` and `tags` to every item
and result, right after `id`: a DTO that carries an `account` or `tags` key is refused by its strict schema.)*

### 6.4 Pagination

A page is `{ items, next }`. `MailPageRequest.limit` is 1 to `KIT_LIMITS.mailSearchMax` (50); keep at most `limit` items;
`position` is `null` for the first page. `next` is the position of the following page or `null`, and it is **only**
resumable data: IMAP's is `{ f, uv, u }` (examined mailbox, UIDVALIDITY, last UID), a REST connector's is `{ f, t }`
(the container's local and the provider's page token, `t` matching `/^[A-Za-z0-9._~%+/=:!*'(),-]{1,4096}$/`).
The category checks that a position names the same container, and a mismatching UIDVALIDITY is `stale_id`. Rebuild the
next request from the token on your own base path and declared query keys; never send a "next link" as the server
spelled it (the Graph connector's `rebuiltPagePath` is the example). The kit's three-page fixture must yield each item
once, in the provider's order, and respect the limit. Bound loops by the deadline: check `h.deadlineAt - h.now()` in
any loop of more than a few requests.

### 6.5 Which DTO forms a REST mail connector returns

The mail DTOs have one form per protocol; `src/categories/mail/dto.ts` documents each, and these are the ones a REST
connector uses (the toy connector, `test/fixtures/toy-connector/index.ts`, does all of this):

- **Container**: `{ local, name, fullName, path, kind: 'folder' | 'label', role, roleHints: [], selectable: true, messages, unseen }`,
  counts `null` unless `o.counts`. `resolveContainer({ ref })` must also accept a role keyword in any case (`inbox`, `INBOX`,
  `Inbox`: the kit's `mail.core.role-keyword`), and a role with no container is `unsupported{folder_role_missing}`.
- **Envelope** (search items): `headerBlock` (the raw header bytes, `new TextEncoder().encode(...)`) *or* the decoded form
  (`addresses`, `subject`, `headersDecoded: true`); `containers: [q.container]`, `containerName` = that container's `fullName`;
  `receivedAt` exactly in `Date.prototype.toISOString` form; `snippet: { kind: 'text', text }` only when `q.includeSnippets`.
- **Position**: `{ f: q.container, t: <the provider's token> }` (section 6.4).
- **`fetchMessage`**: for `get`, the linked raw form `{ mode: 'linked', form: 'raw', bytes, providerSize, summary: { containerName,
  receivedAt, flags } }` (the `rebuilt` form needs the provider's structured JSON; a connector without one refuses a message above
  `KIT_LIMITS.fullParseMaxBytes`, e.g. `too_large{reason:'message_too_large'}`, rather than reading it); for `attachment`,
  `{ mode: 'attachment', bytes, sizeBytes }`, after `too_large{limit: KIT_LIMITS.fullParseMaxBytes}` for a larger one with no
  body read (`mail.core.attachment-too-large` counts body requests); `original` (a reply's or forward's source, since S2) is
  `{ mode: 'original', bytes, sizeBytes }` from the raw form alone, with `not_found{field: 'replyToId' | 'forwardId'}` when the
  message is gone. Read the size first (a metadata route), so a too-large message costs no body read.
- **`update`, `saveDraft` and `threadRef`** (a REST connector that writes, section 8.1): `update(ids, change, o)` returns one
  verdict per id in order (`ok`, `newLocal`, an error code), stopping at the first fatal failure, which it also reports as
  `firstFatal`; `saveDraft(message, o)` returns the created draft's local id; `threadRef(id)` (Gmail only) returns the
  original's `threadId`.

### 6.6 The owner's mail filter: `describe`, containers and search folders

The owner can hide mail from the agent (contracts C§31). The filter is the core's, wrapped around your checked connector:
**a connector never decides visibility** and imports nothing from `src/gateway/mail-filter/`. What it must supply is the truth
about where a message is and what a listing shows of it.

**`describe(ids, { snippets, mode, field? })`** (optional in the interface, needed by any connector the live path calls).
It answers one item per id, in the order asked: `{ local, found: true, envelope }` or `{ local, found: false, error:
'not_found' | 'stale_id', reason?: 'mailbox' }`. Rules:

- the envelope is **the very one your `search` lists** for that message, field for field (build both with one function), with
  the snippet source only when `snippets`; the filter judges a read by id by it, so a difference is a hole;
- read only: no write, no body beyond the snippet's source, the same for every `mode`;
- a message that is not there is an item, never a throw (and writes no `status` event); any other failure (a refused
  request, a broken connection, a malformed answer) is thrown, so nothing is judged that was not read;
- check every id before the first request, and keep to `limits.concurrency`;
- it names no input field in its errors, so it needs no `errorFields` entry, and it declares no capability.

A connector **without** `describe` still works with no filter, and its searches are filtered, but under a filter every call
by id (read, attachment, reply, forward, update) answers "could not be checked".

**Containers.** `envelope.containers` must hold every container of the message that your listing can name. Declare
`mail.containers.labels` in `baseCapabilities` (not only from a probe: the core reads the declaration) **only** if a message can be in several containers, some never listed
(Gmail); list every one, up to 50 (a list at the cap is treated as cut, and matches every folder block rule). **Without that
capability a message is in exactly one folder**, and under a folder block rule (or an allow list made only of folder rules) a
message whose container the listing does not hold is **hidden**, an IMAP id in an unlisted mailbox answers as a missing
mailbox, and a resolved unlisted folder does not exist. So a listing that stops early (depth, count, a stale cache) hides
mail rather than showing it.

**Views.** A container that holds no message of its own but shows those of others must be marked: `kind: 'virtual'`
(Gmail's All Mail, Archive) or `searchFolder: true` (Graph's saved searches). It is left out of a message's folders, and under
such a folder policy a search of a search folder returns nothing. Since S5a the IMAP code (`imap` and the preset over it)
marks mailboxes flagged `\All`, `\Flagged` or `\Important` (RFC 6154, RFC 8457) as `searchFolder: true`. A server whose
combined folder carries no such flag is not recognised (GATEWAY-SECURITY.md risk 58).

**Before any further mail provider is wired** (a precondition, not a later clean-up): `src/gateway/mail-filter/missing.ts`
knows the connector ids by name, so a new IMAP-based connector under a new id would not get the unlisted-mailbox rule until
it is added there. `imap` and `icloud-mail` are listed. Also check that a message cannot sit in several folders without the
server saying so (Gmail's labels over IMAP): a folder rule cannot hide it, which is why S5a refuses Google's and Microsoft's
mail hosts for password accounts.

**Missing answers.** Hidden must look exactly like missing, so what each connector answers for an absent message or folder
is a table (`MAIL_MISSING_ANSWERS` in the mail `conformance.ts`, restated in `src/gateway/mail-filter/missing.ts`), which the
cases `mail.fetch.missing-answers` and `mail.http.missing-answers` compare with the connector. **A new mail connector id is a
core change in that file**: `MailFilterConnectorId`, the missing answers, whether it is IMAP (`isImapConnector`, which also
gates the unlisted-mailbox rule; a preset over `imap` under a new id is not recognised by it today) and, for a REST one, what
a filtered search costs (`searchCost`), so that refills stay under `requestsPerCall`.

**Request ceilings.** Under a filter an update makes one `describe` read per id before its first write. That is why
`graph-mail`'s ceiling is **290** (was 240): a 50-id update to a folder named by path measures 283 requests (the manifest
sums 284: a fresh listing 67, the destination 67, 50 describe reads, 100 writes; plus 6 spare). `gmail-mail` stays at 160
(151 for the same call).

## 7. Errors and `statusToError`

Throw `BridgeError` from the kit (`import { BridgeError } from '../../gateway/kit'`; `core/errors` is type-only, rule C1).
Every error is passed through the **sanitizer**: a genuine `BridgeError` is rebuilt, never passed as your object, and must
lie in the category's closed connector vocabulary; anything else (a non-error, a subclass, a code, key, reason, field or
hint outside the vocabulary) becomes the bare `internal` error plus one log line. **No upstream text ever appears in an
error**: no message, header, body fragment or id echo, only the closed `code`, `reason`, `field`, `limit`,
`retryAfterSec` and `hint`.

Codes a mail connector may raise (`MAIL_CONNECTOR_ERRORS`, `src/categories/mail/dto.ts`, row by row: allowed detail
keys and closed `reason` list): `not_found`, `stale_id`, `conflict`, `rate_limited`, `too_large`, `unsupported`,
`upstream_unavailable`, `upstream_auth_failed` (OAuth declarations only), `outcome_unknown`, `internal` (bare). Never a
connector's: `invalid_input`, `gate_refused`, `readonly_calendar`, `daily_cap_reached`, `busy`, `circuit_open`, `disabled`,
`in_progress`; the core and categories raise those. `field` must be one of `MAIL_ERROR_FIELDS` (`folder`, `moveTo`, `id`,
`ids`, `replyToId`, `forwardId`, `cursor`, `remove`, `trash`, `index`); calendar's are `calendarId`, `eventId`, and
contacts' is `id`, each in its own vocabulary table. Errors the core raises *below* the connector (the egress, handles, the
IMAP session: `timeout`, `redirect_rejected`, `deadline`, ...) pass through unchanged by identity; let them propagate.

`statusToError(res, { notFound?: 'not_found' | 'stale_id', nowMs? })` (kit) turns a non-2xx `HttpResponse` into the right
`BridgeError` (it returns `null` for 2xx and 304):

| Status | Error |
|---|---|
| 401 | `upstream_auth_failed` |
| 404, 410 | `not_found` (or `stale_id` with `notFound: 'stale_id'`) |
| 409, 412 | `conflict` |
| 413 | `too_large` |
| 429 | `rate_limited{retryAfterSec}` from `Retry-After` (seconds or an HTTP date; clamped 1 to 3600; 60 if absent). Pass `nowMs: h.now()` |
| 403 | `upstream_unavailable{reason:'forbidden'}` |
| other 5xx / other | `upstream_unavailable{reason:'upstream_status' / 'unexpected_status'}` |

Map provider-specific bodies *before* calling it (never copy their text). `json(res)` parses a body as a JSON object and
throws `upstream_unavailable{malformed}` otherwise. The two linked connectors use `linkedStatusError('m365' | 'gmail',
status, retryAfter)` instead, an exact restatement of the token vault's mapping (it adds provider reasons and closed
hints), and write a `status` log event first; use it only for the provider that owns it. A 404 on a lookup that is
"absent, not failed" is yours to treat as `null`/skip, as `graph-mail` does for a well-known folder.

## 8. Writes: snapshots, backups, conditional requests

Writes exist for **DAV, IMAP and, since S2, the two REST mail connectors** (Microsoft Graph and Gmail). A `bearer` endpoint
lists no caller header, so a DAV-style PUT, PATCH or DELETE with a precondition header never compiles on one; REST writes
follow their own reviewed rule instead (section 8.1). IMAP writes go through a write session (`update`, `saveDraft`,
`saveSentCopy`). No connector has a send route: sending is always the core's recipe.

A DAV write (from `src/connectors/caldav/manifest.ts`) is protected by its declaration, and the route compiler refuses a
destructive route that lacks the protection:

- **Create**: `PUT` with `conditional: 'create'`, the header list contains `if-none-match` and not `if-match`, and the
  request must carry exactly `if-none-match: *`. The server refuses to overwrite an existing item. Not snapshot-bound.
- **Overwrite or delete**: `PUT` (`'match'`), `PATCH` or `DELETE` need `requiresSnapshot: true`, `overwrites: true`,
  `conditional: 'match'`, `item` and `owner` captures; the request carries a non-empty `if-match` (never `*`) that names the
  snapshot's entity-tag version.
- **Snapshot**: a read `GET` route with `snapshot: { owner: 'path', etag: 'header', parse: '<id>' }` and `item`/`owner`
  captures. When the connector's `snapshot(event)` method does its GET, the handle *records* the response (route, item,
  owner, host, collection, raw path, ETag, parsed body) for this call. A bound write is sent only if its decoded item,
  owner, host and collection equal that snapshot's, and (when `overwrites`) its raw path does byte for byte, and the call's
  `backup()` has stored the snapshot as the backup first (`internal{snapshot_missing | backup_missing}` otherwise). So the
  flow is: category calls `snapshot`, then the core's `ctx.backup`, then `putEvent` or `deleteEvent`; the connector
  never decides to skip a step and never writes the backup itself.
- A `412` or `409` answer is `conflict`, and **a write is never retried**.

Mail's `update` over IMAP needs no snapshot (flag changes and moves are what the session records), and the `mail` category's
backup strategy is `none`.

### 8.1 Bearer write routes (REST mail: Graph and Gmail)

A REST connector writes through `h.http` over a **bearer** endpoint, under a rule of its own (the reviewed bearer write rule;
`src/gateway/routes.ts`, security rule SEC-123). **How to declare a write route:**

```ts
{
  name: 'message-move', method: 'POST', class: 'write',
  path: "/v1\\.0/me/messages/(?<message>[A-Za-z0-9._~%!*'()-]{1,1536})/move",
  encodedSlash: ['message'],
  bodyType: 'json',                 // required: 'json' | 'mime-base64' | 'empty'
  inspect: 'graph-move',            // required: a registered inspector's id
  maxBodyBytes: 4_096,              // required for json and mime-base64, forbidden for empty
  maxResponseBytes: 4_194_304,
}
```

- **Method.** POST or PATCH only. A **PATCH** must name a flag-only inspector (today only `graph-flags-patch`:
  `patch_route_not_flag_only`). **PUT and DELETE never compile** on a bearer endpoint (`bearer_method_forbidden`), so nothing
  is replaced or deleted through a provider API: trash is a move, drafts are create-only.
- **`class: 'write'`, `bodyType` and `inspect` are mandatory** (`route_class_mismatch`, `body_type_missing`,
  `write_route_uninspected`; `bodyType` on any other route is `body_type_unexpected`). The body kind alone fixes the content
  type the request carries (`json` as `application/json`, `mime-base64` as `text/plain`, `empty` with none), because a bearer
  route lists no caller header: **a connector can choose neither a content type nor any header**. A `json` or `mime-base64`
  route sent without a body is refused (`body_missing`); an `empty` route takes no body at all.
- **The inspector is core code, not yours.** The registry (`INSPECTORS`, `src/gateway/inspect.ts`) holds six for REST mail, each
  pure and synchronous, each refusing everything outside a closed list over **canonical** JSON (no duplicate keys, whitespace
  or alternative spellings): `graph-flags-patch` (`isRead` and a nested `flag.flagStatus` only), `graph-move` (`inbox`,
  `archive`, `deleteditems`, `junkemail` or an opaque folder id; never `drafts`, `sentitems` or `outbox`), `graph-draft-mime`,
  `gmail-modify` (`INBOX`, `UNREAD`, `STARRED` and user labels; never `SENT`, `DRAFT`, `TRASH`, `SPAM`, `CHAT`, `IMPORTANT`),
  `gmail-draft-create` and `gmail-empty-body`. A route naming an inspector the registry lacks is refused; you cannot add one
  (adding a write inspector is core-reviewed work, like the DAV ones, and a reviewer reads it first).

**What the core will and will not let a connector do in a write call.**

- A write route exists only in a **write call of a writable binding**; in a read call it is `internal{route_refused}`, on a
  read-only binding `disabled{read_only}`.
- **Per tool:** `mail_draft` and `mail_send` may use only the draft-create route; `mail_update` only the flag, move, modify and
  trash routes. Any other write route of your declaration is refused (`write_route_not_allowed`) until the core lists it
  (`REST_WRITE_ROUTES`, `src/gateway/call-context.ts`).
- **Only from `update` and `saveDraft`.** The core opens a **write gate** while a write-declared method is running; a write
  route sent from `fetchMessage`, `threadRef`, `resolveContainer` or any read method is refused (`write_gate_closed`). (The gate
  is a count, as for IMAP sessions.)
- **Only what the category decided.** For `update`, the category records the message ids it asks you to change and the one
  destination it resolved (`recordWriteTargets`); the inspectors accept a request only for those messages and that destination
  (a Graph move to a folder id you read on your own, or a flag-only call that tries to move, is refused). The rule **fails
  closed**: when no targets were recorded at all, the four update inspectors (`graph-flags-patch`, `graph-move`, `gmail-modify`,
  `gmail-empty-body`) refuse every request, as they do when the recorded set does not contain the message. Your `update`
  therefore gets the destination as `moveTo` and must send exactly what was asked.
- **A draft must be a message the call composed.** `saveDraft(message)` sends the bytes of the composed draft-mode message and
  nothing else (Graph: base64 MIME; Gmail: `{message: {raw, threadId?}}`); `graph-draft-mime` and `gmail-draft-create` compare the
  body with the call's composed drafts byte for byte, and a Gmail `threadId` must be one your own `threadRef` returned in the
  call. You never see a send-mode message.
- **Sends are core-only.** A send is the core's recipe (`graph-sendmail`: create a draft, then send it; `gmail-send`:
  `messages/send`), declared on the manifest as `send: 'graph-sendmail' | 'gmail-send'` and `sentCopy: 'server'`. **No connector
  route reaches a send endpoint**, and none may: the egress's method-and-path table (`src/core/egress.ts`) is a second pin that
  allows each write and send row only with the abilities the core computed for this call, and has no PUT, DELETE, `/sendMail`,
  `/upload/` or `untrash`.
- **Retries and outcomes.** Never retry a write. The vault sends a POST or PATCH once (and once more only after a 401) and maps
  its status (`writeStatusError`, C§29.7); a POST whose result is unknown reaches you as `outcome_unknown`, a failed PATCH or
  Gmail `modify` or `trash` (idempotent) as `upstream_unavailable`. Let those errors propagate.
- **Request ceilings.** Size `requestsPerCall` for the longest write call (`graph-mail` 290, `gmail-mail` 160, each with its
  arithmetic in the manifest; the mail filter's reads are part of it, section 6.6).

**The conformance kit's write mode.** `handles({ mode: 'write' })` in a case builds a write call of a writable binding, so your
declaration's write routes reach the scripted provider (`test/kit/fake-http.ts`), which holds **stateful mailboxes** the case
inspects afterwards (`world.messageState(id)`, `world.createdDrafts()`, `world.moveIssuesNewIds()`, `world.dropRole(role)`).
`world.composeDraft(rawMime)` registers a draft-mode message as the call composed it (what `ctx.compose` does in production), so
the draft inspectors accept exactly those bytes. The kit's write mode also records write targets as the category does (`ctx.recordWriteTargets`), because the recorded-target rule **fails closed**: the four update inspectors (`graph-flags-patch`, `graph-move`, `gmail-modify`, `gmail-empty-body`) refuse a request when no targets were recorded at all, as well as when the recorded set does not contain the message. The write cases of the HTTP world, run for every bearer declaration, are
`mail.http.update-flags`, `update-move`, `update-trash`, `update-archive`, `update-archive-missing`, `update-protected`,
`update-partial`, `write-read-call`, `write-status-mapping`, `write-outcome-unknown`, `save-draft`, `save-draft-refused` and
`thread-ref`, plus `mail.http.original` (reading a reply's or forward's source). They assert the exact write requests (route,
method, body kind, body) and the provider's state afterwards. A read-only connector skips them with a stated reason (the toy
connector's `SKIPPED` table does).

## 9. Logging through the handle

`h.log.event(code, fields)` is the only log a connector has (no `console`: rule C7). Codes: `page`, `retry`, `fallback`,
`skip_malformed`, `probe`, `mapping_gap`, `status`. Fields (`SafeLogFields`): `route`, `status` (100 to 599), `count`
(0 to 1 000 000), `ms` (0 to 600 000), `reason` from a closed list (`malformed`, `missing_field`, `unknown_value`,
`unsupported`, `empty`, `truncated`, `not_found`, `limit`, `status`, `timeout`, `fallback`, `probe_failed`, `probe_ok`,
`unmapped`). Anything else, an unknown code or reason, is dropped silently, at most 64 events per call. Log a skipped
malformed item (`skip_malformed` with `route` and `reason:'malformed'`), a truncated page, a mapping gap; never a value
the upstream sent. `statusToError` users need no `status` event; `graph-mail` and `gmail-mail` write one to reproduce the
vault's own line.

## 10. Testing with the kit

### 10.1 What the kit is

`test/kit/conformance.ts` takes a **full connector** (what `defineConnector` returns) and runs its category's suite
(`src/categories/<id>/conformance.ts`, joined by `test/kit/suites.ts`) as one vitest test per case. The test file is one
call, `test/unit/connectors/<id>.test.ts`:

```ts
import { runConformance } from '../../kit/conformance';
import { icloudMailConnector } from '../../../src/connectors/icloud-mail/index';

runConformance(icloudMailConnector, {
  notApplicable: { 'mail.update.stable-ids': 'IMAP UIDs change when a message moves (no mail.ids.stable)' },
});
```

`settings` (parsed by your schema), `wire` (another scripted world), `suite` (another suite than the category's) and
`httpRecorder` are the other options; section 10.6 uses `suite` and `wire`. Every case runs over real
handles built from your declaration with the real compiled route checker, and the connector under test is the **checked
connector production uses**, so arguments are frozen, results are parsed by the category's method table and errors are
sanitized exactly as in a live call. After each case the runner also checks: every handle and checked connector is ended
and nothing is used afterwards; every result a method returned is plain data accepted by its schema; no log line, console
line or thrown error carries a **canary** (a string the world plants in upstream error bodies, headers and the test
password). The kit's own cases run first in every world: `kit.manifest-matches-suite` and `kit.create-makes-no-request`.

### 10.2 The worlds

The world is chosen from your declaration (`worldOf`):

| World | Chosen when | Serves | Cases |
|---|---|---|---|
| `imap` | `egress.imap` declared | `ScriptedImapServer` (`test/kit/scripted-imap-server.ts`) over the category fixtures | the kit's 2 + `mail.core.*` (13) + the 61 IMAP-tagged mail cases, `mail.describe.missing` and `mail.fetch.missing-answers` |
| `http` | an HTTP endpoint with `auth: 'bearer'` | `ScriptedHttpServer` (`test/kit/fake-http.ts`) behind a bearer transport | the kit's 2 + `mail.core.*` (13) + `mail.http.*` (32: the reads, since S2 the write cases of section 8.1, and `describe` and `missing-answers`) |
| `dav` | calendar or contacts, HTTP `basic` endpoint | `ScriptedDavWorld` (`test/kit/scripted-dav-world.ts`) | the kit's 2 + the calendar (`cal.*`) or contacts suite |

The mail filter's cases are numbers **104 to 108** of the mail suite (108 in all): `mail.core.describe`, `mail.describe.missing`
and `mail.http.describe` are about the optional `describe` and are skipped by the runner, saying so, for a connector without it
(nothing to list in `notApplicable`); `mail.fetch.missing-answers` and `mail.http.missing-answers` run for every connector.

A case tagged for another world is not registered at all (no test, no verdict). The suites assert, in every category:
the connector is created without I/O; every request names a declared route; in a read call no write route is sent and no write
session opens; outputs parse; ids round-trip; errors are known codes with no upstream text; a three-page fixture yields each item
once; the deadline is respected. Per-category cases are in `docs/GATEWAY-DESIGN.md` §16.1; the full list is the `def(...)`
names in the category's `conformance.ts`.

### 10.3 `notApplicable`, with reasons

`notApplicable` maps a case name to a reason. It is legal **only** for a case that declares `needs: '<capability>'` which your
manifest lacks. Today exactly six cases are gated, all in the IMAP world: `mail.update.stable-ids` (needs `mail.ids.stable`),
`mail.append.draft`, `mail.append.draft-no-appenduid`, `mail.append.draft-not-found`, `mail.append.draft-other-error`
(need `mail.draft`) and `mail.append.sent-copy` (needs `mail.sentCopy.client`). No case of the HTTP or DAV world is gated, so
there a `notApplicable` entry always fails: a case that does not apply is not skippable, the connector must pass it. The runner
fails (a) an entry for a case that is not gated, or whose capability you *do* claim, (b) an entry with a blank reason,
(c) a gated case you left unlisted, and (d) an entry naming no case. `caseDisposition` is the one function that decides. A skip
shows as `not applicable (<reason>)`.

### 10.4 Unit tests beside the kit

The kit proves the contract; a connector's own test, `*-unit.test.ts`, proves its behaviour: driving the real handles over
`fakeBearer` (`test/kit/fake-bearer.ts`: a scripted bearer transport recording every `(path, maxBytes, timeoutMs)`),
`fakeHandles` / `fakeBearerHandles` / `fakeDavHandles` (`test/kit/fake-handles.ts`), `FakeClock` (`test/kit/fake-clock.ts`),
and `ScriptedHttpServer`'s fault injection (`server.statusAt(route, n, status)`, `redirectAt`, `oversizedAt`, `slowAt`). The existing
ones were once also compared against frozen copies of the old code (a differential; deleted in D6c, still reproducible at commit `29cac29`; the frozen copies remain for some tests, C§27); a new connector has no old code, so test its
requests, its mappings and each error site directly. Every connector test ends by running the source rules over its own
files and expecting no findings, as `_template.test.ts` does:

```ts
import { connectorImportTargets, connectorRulesAll, runRule, SRC_FILES } from '../../security/scan-lib';
const FILES = new Map([...SRC_FILES].filter(([f]) => f.startsWith('src/connectors/my-mail/')));
expect([...FILES.keys()].sort()).toEqual(['src/connectors/my-mail/index.ts', 'src/connectors/my-mail/manifest.ts']); // not vacuous
expect(runRule(FILES, connectorRulesAll)).toEqual([]);                                     // C0-C17 (state rules included)
expect(runRule(FILES, (f, s) => connectorImportTargets(f, s, SRC_FILES))).toEqual([]);     // every relative import resolves
```

`SRC_FILES` (every `src/**/*.ts`, raw, keyed without the leading `/`) is what the rule tests scan. Every checker returns
`[]` for a path outside `src/connectors/`, so scanning a file under any other name proves nothing: assert the file list,
as above. A file kept elsewhere (a test fixture, like the toy connector) is scanned under the `src/connectors/<id>/` path it
would have, from `import.meta.glob('/test/fixtures/<dir>/*.ts', { query: '?raw', import: 'default', eager: true })` (a
`Record<path, source>`); it then reports C0 and the consequent C1 of section 3 step 4, because its id is not pinned
(`test/unit/connectors/toy-connector.test.ts` pins exactly those two). Two manifest checks are not in `scan-lib.ts` and
cannot be run this way: the manifest form check ("only its imports and one `defineConnectorDecl`") is a function local to
`connector-rules.test.ts` and runs on every `manifest.ts` under `src/connectors/`; the SEC-109 route checks of
`manifest-scan.test.ts` run on **registered** declarations only (so not on an unregistered copy until section 13).

### 10.5 Writing a deliberately broken variant

The kit is trusted only if it fails when it should. `test/unit/kit/conformance.test.ts` builds a variant of a reference
connector with one flaw and asserts that exactly the named cases fail, for a pinned reason. Do the same for yours:

```ts
import { conformanceVerdicts } from '../../kit/conformance';
import { defineConnector } from '../../../src/gateway/kit';
import type { AnyConnectorManifest } from '../../../src/gateway/contract';

const broken = defineConnector(myMailManifest, {
  capabilities: myMailConnector.capabilities,
  create: (h) => ({ ...myMailConnector.create(h), async listContainers() { await h.http({ route: 'nope', method: 'GET', path: '/x' }); return []; } }),
}) as unknown as AnyConnectorManifest;
const verdicts = await conformanceVerdicts(broken, { suite: TEMPLATE_SUITE, wire: WIRE });   // the same options as the real run
expect(verdicts.filter((v) => v.status === 'fail').map((v) => v.name)).toContain('template.list-on-declared-route');
```

`conformanceVerdicts` returns `{ name, status: 'pass' | 'fail' | 'skip' }` per case, in order; assert the failing names and
the failure text (`error`) of the case you target. Good flaws: a request to an undeclared route, a write in a read call,
upstream text in an error, a LocalId over 1 000 characters, a request in `create()`, a 429 mapped to `internal`. (`create` must not
use `this`; `defineConnector` reads `capabilities` and `create` as own data properties.)

### 10.6 A REST connector for an API the kit does not script

The HTTP world scripts Graph (for `provider: 'microsoft'`) and Gmail (for `'google'`); its `mail.http.*` cases pin those APIs' exact
routes and the linked status mapping, and the `mail.core.*` cases compare answers with their fixture data. A connector for another API
cannot pass them, and `notApplicable` cannot skip them (section 10.3). The template's test shows the supported way, in three parts:

1. **A scripted API of your own.** Subclass `ScriptedHttpServer` (`test/kit/fake-http.ts`), call `super('gmail' | 'graph', seed)`
   (the provider your declaration names), set its `host` to your declared host (`(this as { host: string }).host = MY_HOST`; it is
   `readonly`), and override `request(path, o)` to answer your routes, returning `{ status, headers: Headers, bytes }`
   (`LinkedHttpResponse`, or `bearerResponse(...)` from `test/kit/fake-bearer.ts`). Hand it to the kit with
   `wire: { http: () => new MyApi() }`. The kit's real handles and real route checker still sit in front of it, so a request your
   declaration does not allow is refused before it arrives. The template's API stops there (a `mode` switch, empty answers), which
   is enough only for an empty connector. **Overriding `request` alone is not enough once your connector returns data**, because the
   base class keeps its recorder, fault rules and data in private fields that only its own `request` uses:
   - the world's `requests()` (so `upstreamRequests()`, `bodyRequests()`, and the runner's "nothing reached the provider after the call
     ended" check), `raisedBelow()` and `maxInFlight()` stay empty, and `inboxCount()` / `plantLargeMessage()` read and change the
     base's Gmail or Graph data, not yours: override them, keeping your own record of each request (`{ route, path, maxBytes,
     timeoutMs }`; `route` from your own `classify(pathname)`);
   - the fault switches the stock cases call (`statusAt`, `slowAt`, `headerAt`; `redirectAt`, `oversizedAt`, `malformedAt`,
     `pageSize`, `nextLink`, `rawEncoding`) silently do nothing: override the ones you script, and make the rest throw so a case
     that relies on one fails loudly rather than passing for nothing;
   - name your private members differently from the base's (`raise`, `answer`, `json`, `containers`, `messages`, `rules`, ...), or
     TypeScript refuses the subclass (TS2415).
   Serve **the stock fixture of your declaration's provider** (`MAIL_HTTP_FIXTURES.gmail` for `google`), because the stock HTTP cases
   look messages up by `MAIL_HTTP_FIXTURES[provider]` ids; the Gmail fixture has no `archive` container, which `mail.core.roles` needs,
   so add one. Name your routes `message` (a message's metadata, read first) and `message-raw` (its bytes) if you can: the HTTP world
   counts body reads by the route name `message-raw`, and `mail.http.slow-deadline` and `mail.http.header-canary` inject their faults on
   those two names. The toy connector's `QuillpostApi` (`test/unit/connectors/toy-connector.test.ts`) is a complete example.
2. **A suite of your own.** `suite: { category: 'mail', fixtures: mailConformance.fixtures, cases: (t) => [...stock.filter(keep), ...mine(t)] }`:
   the stock mail suite (`mailConformance.cases(t)`) minus a pinned `SKIPPED` table (case name → a reason of at least a sentence), plus
   your own cases in the kit's shape `{ name, world: 'http', run }`, which call `t.handles()` and `t.connector(h)` (the checked
   connector production uses) and assert. The template's five (`template.list-on-declared-route`, `.read-only`, `.status-mapping`,
   `.error-without-provider-text`, `.malformed-id`) are the model: a request on a declared route, no write, statuses mapped through
   `statusToError`, no provider text in an error, a malformed id refused.
3. **A pinned account of the skips.** The template's test asserts that `SKIPPED` and the cases that run are exactly the stock suite, so a
   case cannot be dropped silently, and that every verdict passes. A reviewer reads `SKIPPED` first (checklist item 12).

The kit's generic checks (handles ended, results plain data, no canary in logs or errors) still run around every case. Remove a `SKIPPED`
entry as soon as the connector makes the case pass. With real data and an API as in part 1, 12 of the 13 `mail.core.*` cases run
(`mail.core.describe` too once you implement `describe`), and of the 32 `mail.http.*` cases `no-token`, `header-canary` and
`slow-deadline` do: 15 of 45 for the toy connector, which has no `describe` (two cases skipped by the runner). The other 28 are
in its `SKIPPED` table and stay there whatever you do: 13 pin the scripted Gmail or Graph API itself (its paths, its route names such as `labels`, its
rebuilt form) or the linked mapping (`linkedStatusError`'s `gmail_status`, `gmail_malformed`), and 15 are the write cases,
`mail.http.original` of section 8.1 and `mail.http.missing-answers`, which a read-only connector (no `update`, `saveDraft` or `threadRef`; no `mail.update.move` or
`mail.draft` capability) has nothing to run; a connector of another API passes the first 13 only once the kit has a provider for it
(section 15). Your own cases cover what those pin (status mapping through `statusToError`, paging, the fetch forms).

## 11. The source rules C0 to C17

Scanned automatically for every file under `src/connectors/` by `test/security/connector-rules.test.ts` (checkers in
`test/security/scan-lib.ts`, `connectorRulesAll`) and for the manifests by `test/unit/connectors/manifest-scan.test.ts`.
The scan lexes the code (comments and strings are blanked) and resolves import specifiers, so a rename or deep path
cannot hide a target. It runs on the *whole tree*: a new file is held to the rules the moment it exists.

| Rule | Forbids | Why |
|---|---|---|
| C0 | a file outside `src/connectors/<id>/`, or an `<id>` not in `CONNECTOR_CATEGORY` | adding a connector is a visible diff |
| C1 | any import except: `gateway/contract` and your category's `dto` (`import type` only), `gateway/kit`, `src/core/errors` (type only), pinned connector-safe `src/protocols/*` modules, `zod`, your own directory, and your declared base connector's | no route to the network, core state, SMTP or another connector |
| C2 | the identifiers `fetch connect XMLHttpRequest WebSocket env process globalThis self caches navigator scheduler WebAssembly Function eval Reflect Proxy importScripts global crypto`, also as `x['fetch']` | the only network is `h.http` |
| C3 | computed `import()` / `require()` | no hidden imports |
| C4 | `__proto__`, `.prototype`, `.constructor`, `Object.getPrototypeOf/setPrototypeOf/defineProperty/getOwnPropertyDescriptor(s)` | no reaching shared objects by reflection |
| C5 | bracket access with a non-literal key (also in destructuring) | a scan cannot tell what a handle returns; use `.at(i)` or `Object.entries` |
| C6 | an export whose name starts with `__` | test hooks are core's |
| C7 | `console` | logging is `h.log` |
| C8 | random, crypto, timer or clock calls at module load | no work at load |
| C9 | unicode-escaped identifiers and spellings that make the lexer read a division as a regex | evasion of the scan |
| C10 | writes to a global, an import binding or a shared (non-fresh) object | connectors share one realm with core |
| C11 | `freeze/seal/assign`/mutating methods/`call/apply/bind` on shared objects; `get`/`set` accessors | same |
| C12 | `untrusted`, `UntrustedText`, importing `core/content` or `category-kit` | only categories vouch for text (SEC-111) |
| C13 | zod global configuration and error-stack hooks | global state |
| C14 | module-scope state: only imports, types, functions and `const` of a primitive, function, zod schema or kit definition | a connector keeps nothing between calls |
| C15 | timers, `queueMicrotask`, `WeakRef`, listeners, `AbortSignal` | nothing scheduled beyond the call |
| C16 | `Object.create` except called directly with one argument | no accessor by any route |
| C17 | `class` and `super` | no prototype tricks |

Also: only plain `.ts` files in plain directories under `src/connectors/` (no dotfiles), no `cloudflare:*` import, and the
manifest scan requires `manifest.ts` to be only its imports and one `defineConnectorDecl({...})`, with no route reaching
sending, permanent deletion, settings, rules, forwarding, sharing or subscriptions (SEC-109), and no non-GET route on a
mail connector. The connector-safe protocol list is pinned in `connector-rules.test.ts` (`PINNED_SAFE_PROTOCOLS`); you
cannot use a protocol module not on it, and adding one to it is a core change.

## 12. Presets over a base connector

A **preset** is a connector that runs a base's code over its own declaration. `icloud-mail`, `icloud-calendar` and
`icloud-contacts` are the three: each is its own `manifest.ts` (hosts, settings, limits, base capabilities) and a
short `index.ts` calling `defineConnector(decl, <base>Impl(...))` (iCloud Mail's is this whole file):

```ts
// src/connectors/icloud-mail/index.ts (the whole code half)
import { defineConnector } from '../../gateway/kit';
import { imapMailImpl } from '../imap/index';
import { icloudMail } from './manifest';
export const icloudMailConnector = defineConnector(icloudMail, imapMailImpl(icloudMail.baseCapabilities));
```

| Base | Impl function | What the preset supplies |
|---|---|---|
| `imap` (`src/connectors/imap`) | `imapMailImpl(baseCapabilities)` | its manifest: IMAP/SMTP hosts (`fixed` or settings), `maxConnections`, `mailboxOverrides` |
| `caldav` | `caldavImpl({ baseCapabilities, davPreset })` | its manifest and a `davPreset` function returning `{ service: 'caldav', rootUrl, originOk }` |
| `carddav` | `carddavImpl({ baseCapabilities, davPreset })` | the same, `service: 'carddav'` |

**Since S5a each DAV preset declares its own routes.** `icloud-calendar` and `icloud-contacts` hold iCloud's narrow path
shapes (`/<dsid>/calendars/<calendar>/<name>.ics`), moved there unchanged; the generic `caldav` and `carddav` declare wide
ones, since every server lays its paths out differently: any clean path of up to 8 segments to read, an item as
`…/<collection>/<name>.ics` or `.vcf` to write, and one `/.well-known/…` route. On a wide route the collection is bound from
the **end** of the path (`ownerSegmentOf` in `src/gateway/handles.ts` answers -2 for a capture followed only by one
segment), and what holds a request is the account's hosts, the method, the inspector, the snapshot, the backup and the
entity tag. A preset for one server with a known layout should keep narrow routes. A preset's `davPreset` may also set
`wellKnownPath` (asked before the root when the owner typed a host alone) and `ownerMarksShared` (a calendar of another
`{DAV:}owner` counts as shared). `davPreset.originOk` is the rule a discovered principal's or home's origin must pass
(`isIcloudDavOrigin` is the iCloud one, in `src/protocols/dav/connector-io.ts`).

**Contacts connectors** may implement the optional read `listBooks()` (the address books of the home, at most 100, one
marked `chosen`), used by the owner's connection check only; `carddav` also reads a `book` setting.

**`CONNECTOR_BASES`** (`src/gateway/registry.ts`) maps a preset's id to its base's id; C1 lets a connector import the files of
the connector it is based on and nothing else under `src/connectors/`. The rules' own copy, `CONNECTOR_BASES` in
`scan-lib.ts`, must equal it (a test checks), and `manifest-scan.test.ts` hard-codes which ids share routes. A preset
passes the kit under its own id and settings (`test/unit/connectors/icloud-mail.test.ts`). A new preset therefore needs
four edits besides its two files: `CONNECTOR_BASES` in the registry, the same in `scan-lib.ts`, `CONNECTOR_CATEGORY` in
`scan-lib.ts`, and the lists in `manifest-scan.test.ts`.

A preset adds no behaviour: if a server needs different code (not different hosts and settings), it is a new connector.
A mail preset over `imap` inherits `describe`; before one is wired, read the last two points of section 6.6 (views, and the
filter's table of connector ids).

## 13. Registering a connector, and deploying

A connector becomes live in five steps. Only the first two are files you write; the rest are pins that exist so a new
connector is a visible, reviewed diff.

1. `src/connectors/<id>/manifest.ts` and `index.ts`.
2. `src/gateway/registry.ts`: import the manifest and add it to `CONNECTOR_DECLS` (key = id); import the connector and add it
   to `CONNECTORS` (typed per id: it must be `defineConnector` over *that* declaration and implement the category's
   interface); add `CONNECTOR_BASES` for a preset. The registry test checks each entry's `decl` is the very object
   `CONNECTOR_DECLS` holds, and that the module for each category is the category registry's own.
3. `src/config/connectors.ts` (`CONNECTOR_SPECS`): the connector's category, auth, provider, ops and settings schema, which the
   typed config reads before any connector exists; tests keep it equal to the declaration.
4. Pins in tests: `CONNECTOR_CATEGORY` and `CONNECTOR_BASES` in `test/security/scan-lib.ts`; the connector count (8), the code-file
   list and `EXPORT_NAMES` in `test/unit/connectors/manifest-scan.test.ts`; the directory-equals-registry check in
   `connector-rules.test.ts`. `test/unit/connectors/manifest-hosts.test.ts` requires every fixed host a manifest declares to be one
   the egress layer pins (`src/core/egress.ts`: `TCP_TARGETS`, `LINKED_HOSTS` with `LINKED_API_PATH`, the DAV pin), so a new host
   is a core change to review.
5. Wiring: for the `icloud` account the live call path picks connectors from fixed tables (`calendar-call.ts`,
   `contacts-call.ts`, `LINKED_MAIL_CONNECTORS` in `call-context.ts`). Any other account takes the connector and settings of
   its own binding. Since S5a that is how the accounts the owner adds on the panel reach the generic `imap`, `caldav` and
   `carddav` (and the three presets, for a further Apple Account): no file declaration is needed. **Where a password goes**
   is not a connector matter: the core builds one `login` object for the account (`PasswordOwner`,
   `src/core/provider-endpoints.ts`), and the egress takes host and password from it alone. A connector never sees it.

**Who deploys.** You do not. The owner runs every deploy from a per-step commit, with a checklist. A connector in the registry is
in the deployed bundle, so registering one is a deploy; adding files that nothing imports, as `_template` does, is not. Run
`pnpm typecheck && pnpm test` first; `pnpm check:config` checks a configured account's hosts and secret names.

## 14. Reviewer checklist

Before accepting a connector, check each of these in the diff:

1. **Manifest**: id equals directory and registry key; only `zod` and `defineConnectorDecl` imported; one object literal.
2. **Hosts**: each fixed host is the provider's own and is pinned in `core/egress.ts`; no `setting` host that bypasses the owner-host rules.
3. **Routes**: the exact inventory of what the code sends, no more; every capture tightly bounded; every `query.allowed` key is used
   and none is `sendUpdates`; every route has `maxResponseBytes` sized to what it returns.
4. **No forbidden reach**: no route to send, permanent delete, settings, rules, filters, forwarding, sharing; a REST mail connector's
   write routes are only the draft, move, flag, label and trash routes of section 8.1 (no PUT, DELETE, `/sendMail`, `/upload/`, `untrash`).
5. **Writes** (DAV): create is `conditional: 'create'`; overwrite and delete are snapshot-bound, `overwrites`, `conditional: 'match'`; a
   participant- or contact-bearing write has its inspector; nothing is retried. **Writes** (REST, bearer): every POST and PATCH has
   `class: 'write'`, a `bodyType` and a registered inspector (a PATCH the flag-only one); the tool's route set in `REST_WRITE_ROUTES`
   lists it; `update` and `saveDraft` send only what the category asked and composed; no send route; the write cases of the kit pass.
6. **Limits**: `requestsPerCall` equals the worst case of the longest tool, with the arithmetic in a comment; `concurrency` matches the real fan-out.
7. **Capabilities**: each claimed one is implemented; each optional method present is backed by a claim (`describe` and `threadRef`
   need none); nothing claimed is untested. **Mail filter** (section 6.6): `describe` gives the search's envelope; `mail.containers.labels`
   only for real labels; views marked; the connector id known to `missing.ts`.
8. **Errors**: only vocabulary codes and reasons; `statusToError` (or `linkedStatusError` for its own provider) on every non-2xx; no upstream
   text, id or header in any error or log; a 429 maps to `rate_limited`; `field` only where the method's argument is that field.
9. **DTOs**: `null` where the upstream cannot say; no invented values; ids pass `asLocal`/`packLocal`; ids are deterministic and fit 1 000 characters.
10. **Pagination**: positions are resumable data; the next request is rebuilt on the connector's own base; the limit and the deadline are honoured.
11. **No state, no I/O in `create`**; nothing at module scope but constants and functions (C14); no `class`, timer or `console`.
12. **Tests**: the kit runs; every `notApplicable` entry is capability-gated and justified; for a REST connector of an unscripted API, read the `SKIPPED` table
    first (each skip has a real reason, and the pinned account of skips plus runs equals the stock suite); at least a few broken variants fail the cases they
    should; a unit test per error site; the rule scan passes on the connector's own files.
13. **Pins**: every pin in section 13 moved in the same diff, and nothing else changed (`git diff --stat` shows only the connector, its tests and the pins).
14. **Deploy**: registered or not is stated; if registered, the owner has the step and a rollback.

## 15. What the code does not support yet

State of the tree on 2026-11-18 (S2), so nobody builds on something that is not there:

- **REST writes (built, S2; section 8.1).** On a `bearer` endpoint a POST or PATCH compiles as an inspected write route with a `bodyType`; PUT
  and DELETE never compile. **Not supported:** a send route in any connector (sends are the core's recipes), a new write inspector from a
  connector (core-reviewed work), a PUT (so no draft update and no upload session), a DELETE, attachments in composed mail, and any write
  route of a provider other than Graph and Gmail until the kit has a provider for it. A DAV write is unchanged.
- **New OAuth providers and hosts.** `provider` is `'microsoft' | 'google'`; the bearer transport is the token vault's for those two, and a fixed host
  must be pinned in `src/core/egress.ts`. A REST connector for another vendor needs core changes first.
- **The HTTP conformance world scripts exactly two providers**: Graph for `microsoft`, Gmail for `google` (`httpProviderOf` throws for any other
  bearer declaration). Its provider cases pin those providers' exact request paths, route names (`folders`, `labels`, `message-meta`, ...) and
  `linkedStatusError` mapping. A connector for a third API cannot pass them as they stand, and `notApplicable` cannot skip them, so it runs the
  kit with a suite and a scripted API of its own (section 10.6, as `_template` does). The proper fix is a third provider in the kit
  (`HttpProviderKind`, a scripted server in `fake-http.ts`, branches in `httpCases`, an entry in `MAIL_HTTP_FIXTURES`): core-reviewed kit work, not
  built. IMAP and DAV connectors pass the stock suites in their own worlds.
- **Calendar and contacts interfaces are DAV-shaped.** REST calendar connectors (`google-calendar`, `graph-calendar`) are P9; the
  config table names them, but no manifest exists.
- **Per-method error fields (built, D6a).** The vocabularies list the fields a category's errors may name (`MAIL_ERROR_FIELDS`, calendar per code); a
  declaration narrows that per method with `errorFields` (method name -> field names, see each connector's manifest and the template's comment). An
  error of a method that names a field outside its list is refused as one outside the vocabulary (the bare `internal` and one `connector_error` line);
  a method without an entry is held to the category's list only. It applies to what the connector's own code raises (and to `update`'s first fatal
  error), not to errors the core raised beneath it.
- **Category log interface (built, D6a).** A connector logs through `h.log` (section 9). The categories' own log lines go through the call context's
  `ToolLog` (`log.line`, a closed vocabulary of level, event, `upstream`, `decision` and `reason`); the former `MailOpsTrace` and its calendar and contacts
  counterparts are gone. It is core and category code, not a connector concern.
- **Arbitrary account binding** (P8): built in S5a for accounts that sign in with a password, added on the panel
  (section 13, step 5). *(2026-12-31.)*
- **The mail filter** (F1, section 6.6): `missing.ts` knows the four mail connector ids only. The calendar and contacts
  categories have no filter. A generic IMAP account's `\All`, `\Flagged` and `\Important` mailboxes are marked as views
  since S5a.
- **Other providers' own APIs, other ports and private certificates:** not supported; a password account speaks IMAP,
  SMTP, CalDAV or CardDAV on 993, 465, 587 or 443.
