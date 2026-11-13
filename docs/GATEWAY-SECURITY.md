# Pyramid gateway: security companion

Status: **approved by the owner on 2026-11-11** (decision 38), companion to `docs/GATEWAY-DESIGN.md` (the main document, cited
here as "D§n") and `docs/GATEWAY-CONTRACTS.md` ("C§n"). `docs/SECURITY.md` stays authoritative for today's system until
each phase lands and updates it. File references are `path:line` at commit `f082ab8`. "Decision N" is the owner's
binding decision N, listed in D Appendix A.

Contents:

1. How the requirements are organised
2. SEC-1..74: who owns each existing requirement
3. SEC-75..113: the new requirements, each with its test
4. New risks and their mitigations
5. Residual risks
6. Naming: what is renamed, and what must never be renamed

---

## 1. How the requirements are organised

Owner codes in §2:

- **AF**: the auth front; its code is unchanged except where noted.
- **CORE**: the gateway core (`src/core`, `src/gateway`, `src/mcp`, `src/state`, `src/config`, `src/protocols`).
- **CAT(x)**: category module x, which is core-reviewed code.
- **CONN**: connectors and the protocol libraries they use, verified by the conformance kit.

"R:" in the Note column marks a requirement whose wording changes. Every new requirement in §3 states what must hold,
precisely enough to test, and names the test that proves it. A requirement is met only when its test exists and passes
in the phase listed in D§18.

---

## 2. SEC-1..74: ownership in the gateway

| SEC | Gist | Owner | Note |
|---|---|---|---|
| 1 | unauthenticated `/mcp` → 401, no work done | AF | — |
| 2 | audience binding | AF | — |
| 3 | DCR off | AF | — |
| 4 | client modes, CIMD allowlist | AF | — |
| 5 | S256 PKCE, exact redirects | AF | — |
| 6 | fresh UV passkey per approval; scope `['mcp']` | AF | tags go in the props, not the scope; the approval assertion now also binds the chosen tags (SEC-104) |
| 7 | lockouts per ipKey | AF | — |
| 8 | enrollment | AF | — |
| 9 | owner cookie and CSRF | AF | — |
| 10 | CSP and escaping | AF | the consent tag list and exposure list are escaped |
| 11 | single-use codes | AF | — |
| 12 | token TTLs | AF | — |
| 13 | IP allowlist | AF | — |
| 14 | kill switch → 503 | AF | R: "before any upstream traffic" |
| 15 | circuit breaker | CORE | R: per account, keyed by account and credential fingerprint (SEC-90) |
| 16 | flags fail closed; disabled tools absent from the list | CORE | R: per grant and per op (SEC-82) |
| 17 | allowlist only from config; gate imports | CORE | R: global, legacy, tag and account lists; `GATE_IMPORTS` includes policy |
| 18 | send only to allowlisted recipients, otherwise draft | CAT(mail) + CORE send | core recipes make it independent of the connector (SEC-85); a draft-only binding drafts with the recipient-gate reason `draft_only`; a binding without drafts refuses with `gate_refused{reason:'draft_unavailable'}` instead of sending |
| 19 | fixed headers, CR/LF rejection, RFC 2047 | CORE (`protocols/mime`) | one composer for every provider |
| 20 | calendar gates, no ACTION:EMAIL | CAT(calendar) + CONN(caldav) | plus inspectors and snapshot-derived participants (SEC-86) |
| 21 | never permanently delete | CAT(mail) + CONN | no delete routes (SEC-109); UID EXPUNGE only in `protocols/imap` `move()` |
| 22 | optional daily caps | CORE | R: per scope, all-or-nothing |
| 23 | one egress module, pinned targets | CORE | R: targets from manifests and config (SEC-76, 77) |
| 24 | never fetch content URLs | CORE | — |
| 25 | IMAP injection | CONN (`protocols/imap`) | — |
| 26 | SMTP STARTTLS fails closed | CORE (`protocols/smtp`, send recipe) | — |
| 27 | safe XML | CONN (`protocols/dav`) | — |
| 28 | no raw ICS/VCF input; random UIDs | CAT | no passthrough; UIDs and client ids derived by the core |
| 29 | DAV href validation | CONN (`protocols/dav`) | plus owner-host rules on every href host (SEC-98) |
| 30 | whole-result envelope | CORE | R: notice wording; per-item labels inside the envelope |
| 31 | allowlisted logging; canary | CORE | the canary is extended to connectors |
| 32 | no-store, no CORS | CORE/AF | — |
| 33 | no credentials in output | CORE | — |
| 34 | rate limits | AF | — |
| 35 | edge guard order | AF | — |
| 36 | output ≤ 120k | CORE | shared across sources, with per-source structural budgets (SEC-87) |
| 37 | supply chain | CORE | connectors may import only `zod` from npm |
| 38 | idempotency, outcome_unknown | CORE | the key includes the account (SEC-96) |
| 39 | IMAP/SMTP leases, login rate | CORE | per account; the manifest declares ceilings |
| 40 | workers_dev off, etc. | CORE | plus the compatibility flags and DO code-update mode (SEC-99, 105) |
| 41 | stateless MCP; namespaced keys | CORE | cursors stored server-side (SEC-89) |
| 42 | shared-calendar refusal | CAT(calendar) | on the resolved calendar; for update and delete, the snapshot's owning calendar (SEC-86) |
| 43 | iCal parameter injection, participant re-parse | CONN(caldav) + CORE inspector | — |
| 44 | derived-header injection | CORE (`protocols/mime`) | — |
| 45 | connect arming | AF | — |
| 46 | contact-point protection | CAT(contacts) | R: "created by the gateway" means either provenance marker, `X-ICLOUD-MCP-BRIDGE:1` or `X-PYRAMID-CREATED:1`, both recognized forever; new cards carry the new one; an update never adds, removes or changes a marker (SEC-113) |
| 47 | backup before overwrite or delete | CORE store + CAT ordering | R: the backup body is the core-recorded snapshot, bound to the write's target (SEC-108) |
| 48 | audit every write | CORE | adds an account column |
| 49 | challenge storage bounds | AF | — |
| 50 | decision POST must be JSON with Origin | AF | now carries the tags (SEC-104) |
| 51 | rate limit by grant | AF | — |
| 52 | stateless challenges | AF | the consent challenge binds handle and tags; still storage-free |
| 53 | no state leaks | AF | — |
| 54 | setup-token budget | AF | — |
| 55 | owner action tokens | AF | also guard per-account actions (circuit reset, re-probe, purge, widening acknowledgement) |
| 56 | genuine-code guard | AF | — |
| 57 | grant epoch | AF | — |
| 58 | hard kill switch fails closed | AF | — |
| 59 | recurrence guard | CAT(calendar) validate + `protocols/ical` | applies to writes from every connector |
| 60 | no moves into Drafts or Sent | CAT(mail) | R: on the resolved container; labels too; protected roles `drafts`, `sent`, `outbox`, `system`; roles assigned by specified rules (IMAP overrides including `MAILBOX_OVERRIDES` while present, Graph well-known folder ids); wire inspectors (SEC-97, 102, 110) |
| 61 | contact identity, duplicates | CAT(contacts) | index per account |
| 62 | linear, invisible-free sanitizing | CORE | — |
| 63 | audit targets only from validated input | CORE | accepts the v2 id patterns |
| 64 | Trash counting | CAT(mail) | per scope |
| 65 | DO storage bounds | CORE | plus bounds on `circuits` (256 rows), `links` (64 rows; 1 to 32 scopes each, stored sorted and de-duplicated) and `card_index2` (at most 64 distinct accounts, `icloud` not counted; rows per account are unbounded, as in today's index) from P3, and on `cursors` (5,000 rows of up to 64 KiB, about 320 MB worst case) and `grant_views` in the phases that ship their methods (D4c-contacts and D6); those two tables exist from v4 but are not swept or bounded before then |
| 66 | inert seams; no work at module load | CORE | the new hook `__setGatewayConfigForTest` is listed |
| 67 | work accounts read-only by construction | CORE | R: SEC-84, 95, 101 (structure driven by policy) |
| 68 | client secrets read only in egress/secrets | CORE | R: `core/secrets.ts` and egress (SEC-99) |
| 69 | sealed refresh tokens | CORE (`gateway/oauth/seal.ts`) | R: SEC-93; no legacy rows to preserve (decision 24) |
| 70 | linking requires the session that started it | AF | per account |
| 71 | a link is stored only within allowed scopes | AF + CORE | R: "granted scopes ⊆ the account's requested set" (SEC-101) |
| 72 | unlink or relink takes effect on the next call | CORE | per account |
| 73 | linked content gets the same hygiene | CAT(mail) | generalized: every connector returns raw material (SEC-111) |
| 74 | account chosen by validated account, id or cursor; writes iCloud-only | CORE | R: SEC-80, 81 |

**Status notes after D4c-0 (the first P4c deploy).** No requirement above is weakened or renumbered. Four are touched by
the machinery deploy:

- **SEC-23 (one egress module, pinned targets).** The manifests of the eight connectors of today's providers now declare
  the hosts, and `test/unit/connectors/manifest-hosts.test.ts` asserts that every declared or matched host passes the
  egress pin of its own service and that every pinned target is reachable from some manifest. The egress constants
  stay the outer pin (a double pin with an equality test); removing them waits for P8, when configured hosts need
  per-binding pins. `src/core/egress.ts` remains the only module that calls `fetch` and `cloudflare:sockets`
  (`source-scan.test.ts`: R-NET below, and the existing rule).
- **SEC-31 (allowlisted logging; canary).** The logger gained one closed field, `connector`, which carries a connector id
  and nothing else: a value that is not exactly an id (`LOG_CONNECTOR_ID_RE` in `src/core/log.ts`) is dropped whole,
  never truncated into one (`test/unit/core/log.test.ts`). The observe-mode checker's lines and the connector log handle
  use only closed fields (SEC-76, SEC-78 below). The canary is extended to connectors by `canary.test.ts` (SEC-78). Both
  streams are bounded. The observe-mode decorator writes at most ten lines per isolate for each (connector, observation,
  rule code), then one `observe_capped` line (which carries the capped observation as `code` and the capped rule code as
  `decision`) and silence for that combination; the keys come from closed lists. The connector handles bound their own
  refusal lines per instance, at most one per (route, rule) and 16 in all, then one closed `refusals_capped` line, in
  addition to the 64-event bound on the connector's own log events (`handles.test.ts`, `canary.test.ts`).
- **SEC-47 (backup before overwrite or delete).** The backup requirement is served by SEC-108, and D4c-0 closes a hole
  in how a route could dodge it: a DAV create route and a replace route share one path, so without a declared
  precondition a connector could overwrite an existing item *through the create route*, which carries no snapshot
  requirement, and so skip the snapshot binding and the backup. The route field `conditional` (C§18, amendment A6) closes
  it; see SEC-108 for what enforces it.
- **SEC-66 (inert seams; no work at module load).** The observe-mode decorator has no reset hook: built checkers and
  line counts are keyed per checker source, which production holds exactly once, so the state is per isolate and tests
  get fresh state by passing a fresh source (the test-seam rule would otherwise flag the hook).

**Status notes after D4c-mail-1 (the first of the three D4c-mail steps; decisions 47 and 48).** No requirement above is
weakened or renumbered. Two are touched outside the SEC-75..113 list below:

- **SEC-31 (allowlisted logging; canary).** The built-ins check writes one new line, through the allowlisted logger and
  with closed fields only: `{"level":"error","event":"internal_error","cid":…,"reason":"realm_tampered","count":N}`
  (the handle factory's variant adds `"connector":"<id>"` before `count`). `count` is the number of captured built-ins
  that changed; the line never names one or carries a value. The line is observation only: nothing is refused (decision
  48). `src/services/registry.ts` and `src/gateway/handles.ts` write it; `test/unit/gateway/realm-observe.test.ts` pins
  its exact shape through the real logger.
- **SEC-66 (inert seams; no work at module load).** `src/core/intrinsics.ts` reads and records built-ins when it loads;
  that capture is deliberate (it must run before any other module), calls no random, crypto, timer or clock function,
  logs nothing, and `realmIntact()` never throws or logs (`test/unit/core/intrinsics.test.ts`).

---

## 3. SEC-75..113: new requirements

Each requirement lists the phase whose exit criteria include it.

**SEC-75. Connector static rules (P4b).** Every file under `src/connectors/**`:

- imports only `src/gateway/contract`, `src/gateway/kit` (C§11), `src/categories/<own category>/dto`, `src/core/errors`
  (with `import type` only since D4c-mail-1: a connector takes `BridgeError` from the kit, which re-exports it),
  `src/protocols/{imap,mime,dav,ical,vcard,mailrest}/**` excluding `*session*` files, files in its own directory,
  `zod`, and a base connector listed for it in `CONNECTOR_BASES`; never `protocols/smtp`, `cloudflare:*`, `node:*`, any
  other npm package, or another connector;
- contains none of these free identifiers after literals are stripped: `fetch`, `connect`, `XMLHttpRequest`,
  `WebSocket`, `env`, `process`, `globalThis`, `self`, `caches`, `navigator`, `scheduler`, `WebAssembly`, `Function`,
  `eval`, `Reflect`, `Proxy`, `importScripts`, `crypto` (added in D4c-mail-1; see the note below), and no computed
  `import(`;
- contains no prototype or constructor traversal: `__proto__`, `.prototype`, `.constructor`, `Object.getPrototypeOf`,
  `Object.setPrototypeOf`, `Object.defineProperty`, `Object.defineProperties`, `Object.getOwnPropertyDescriptor(s)`,
  and no bracket access with a non-literal key on a handle or on a value a handle returned;
- does no work at module scope (the existing rule: no random, crypto, timer or clock calls,
  `test/security/source-scan.test.ts:379-385`), exports no `__` hook, and does not use `console`.

The protocol-library import is further limited to a pinned list: a scan test computes which protocol modules have a
transitive value-import closure inside an allowed base (`src/core/{errors,content,address,limits,crypto,transport,retry}`,
`src/protocols/**` except SMTP and `*session*`, and four pinned packages: ical.js, fast-xml-parser, postal-mime and html-to-text, the last because the shared content
module imports it) and pins that list, so a connector may
import only modules on it. Three iCal modules are outside the list today: the mapping module, because it imports the
outbound gate and the config module, and the recurrence and time-zone modules, because they import the config module
for a time-zone validity check. They join when that check moves to a base module and the gate-dependent parts move into
the calendar category. `src/gateway/kit` exists from D4c-0; before then
its allowlist entry matched nothing.

*Test:* `test/security/source-scan.test.ts` and the connector-tree rule tests, each rule with precision tests (a positive
and a negative fixture per rule, run over synthetic files and the empty `src/connectors/` tree), plus the pinned
connector-safe protocol list (the test also pins that the iCal mapping module is not on it).

*Status after D4c-0.* The connector tree now holds files, so the rules scan real code: the eight manifest files
`src/connectors/*/manifest.ts` (declarations only) are scanned by C0–C9 and the C1 import-target and `cloudflare:*`
checks (`test/security/connector-rules.test.ts`, "the real manifests under src/connectors/"; the checkers and their pinned
tables moved to `test/security/scan-lib.ts` unchanged). Three further pins hold: the set of directories under
`src/connectors/` equals the registry's (`CONNECTOR_DECLS`; only `_template`, `google-calendar` and `graph-calendar`
remain as table entries without a directory); each directory's category equals its declaration's; and every manifest
file is its imports plus one `defineConnectorDecl` declaration and nothing else (`manifestShapeProblems`). The pinned list
of connector-safe protocol modules is **unchanged**: the iCal mapping, recurrence and time-zone modules stay off it until
D4c-calendar. The rules for `src/connectors/**` do not yet include a rule for `UntrustedText` (SEC-111). Also from D4c-0,
two rules outside the connector tree (`test/security/source-scan.test.ts`): **R-REG**, `registerBridgeTool` may appear
only in its definition (`src/mcp/server.ts`) and the four tool files `src/mcp/tools/{account,calendar,contacts,mail}.ts`,
as a plain named import or a direct call, `registerTool` only in `server.ts`, `setRequestHandler` nowhere, and
`src/mcp/server` may be value-imported only by those files and `src/mcp/handler.ts`, always as a static named-only import
(`gateway/tools.ts` joins the pins at P6, D§17.2); and **R-NET**, no file under `src/gateway/` uses `fetch` in any
spelling (aliases, destructuring, brackets, a global object, escapes), `eval`, `Function`, `.constructor(` or
`createEgress`, so the gateway reaches the network only through injected egress functions. R-NET's pin
`GATEWAY_FETCH_ALLOWED_FILES` is **empty**, because the token vault and the providers go through
`deps.egress.linkedFetch`; a pin validator (`gatewayFetchPinProblems`) keeps it from rotting.

*Status after D4c-mail-1 (what a connector may reach: the shared realm).* **Enforced now:** the values a connector may
import are frozen. `test/security/connector-exports.test.ts` walks, by own descriptors and without running a getter,
every export of the kit and of each pinned connector-safe protocol module and fails on any value that is not a
primitive, a function or deep-frozen plain data: no regular expression, map, set, weak collection, typed array, buffer,
date or promise at any depth, and no exported class with a writable static. Seven exports were changed to pass it:
`HEADER_NAMES` and `PARSE_OPTIONS` (`src/protocols/mime/headers.ts`, `parse.ts`), `PROVENANCE_MARKERS`
(`src/protocols/vcard/vcard-map.ts`), the day-name array of `src/protocols/ical/rrule-safety.ts` and the vCard document
class (`src/protocols/vcard/vcard.ts`) are frozen, and the exported regular expressions `MESSAGE_ID_RE` and `LOCAL_ID_RE`
are gone (`isMessageId` and `isLocalId` replace them), because `compile` on a shared regular expression replaces its
matcher even when the object is frozen and no assignment rule sees a method call. The core's own decisions then use the
captured built-ins of `src/core/intrinsics.ts`, loaded first (SEC-78 below). The pinned list of connector-safe protocol
modules is unchanged. **Remains:** a lock-down of the built-ins (not done; D§6.9 says what defends them instead and what
is left).

*Added to the connector rules in D4c-mail-1 (static rules for the shared realm; `test/security/scan-lib.ts`,
`connector-rules.test.ts`).* C0–C9 keep a connector from naming the global object, reflection, prototypes or computed
keys, but not from writing to what it can name. Four rules were added, run on lexed code over every file under
`src/connectors/` (the set of rules is `connectorRulesAll`, C0–C13). One existing rule was widened: **C2 now bans the
free identifier `crypto`** (`BANNED_IDENTIFIERS`). A member access such as `o.crypto` is still allowed, but a key spelled
`crypto` in an object literal or a type is flagged, as `fetch` already is. The platform's crypto object is what the
core's sign-in and token code relies on (its random source, its signing function under the constant-time comparison, its
digest), and a connector has no use for it: Message-IDs come from `ctx.compose` in the core, and local ids from
`packLocal`.
- **C10, writes.** No assignment (plain, compound or logical), `++`, `--`, `delete`, destructuring or `for … of` target
  that is an undeclared identifier (a global) or an import binding, and no member write whose object is not **fresh**
  (made in the file: a literal, `new` of a plain container or of a class of the file, a call of a function of the file
  that returns only fresh values). A global, an import, a parameter, a `catch` value, a loop variable, a destructured name
  or a local alias of any of these (chains of any length, re-assignments included) is shared. **Containers are tracked**:
  every local binding has a depth that says how far down it is the file's own, and a container into which a shared value
  is stored, by a literal (`{ c: crypto }`), by a later store (`box.c = s`, `push`, `Map#set`, `Object.assign`, a class
  field) or by being built from shared material (a copy of a shared array: its elements are still shared), is not trusted
  below that point. A write, `delete`, `++`, mutating call or `freeze` *through a member of* such a container
  (`box.c.getRandomValues = …`, `out[0].flag = true`, `m.get(k).push(x)`) is flagged; writing into the container itself
  (`box.k = 1`, `out.push(x)`) is not. Stores follow aliases, so `alias.c = s` and `get().c = s` reach the right container.
- **C11, mutating calls and accessors.** No `freeze`, `seal`, `preventExtensions` or `assign` whose first argument is not
  fresh; no call of a mutating method (the array, map, set, regular-expression and date mutators, `compile` included) on an
  object that is not fresh, with the contract's `h.cache.delete(key)` and zod's `z.set(schema)` the two exemptions; no
  `.call`, `.apply` or `.bind` with a this-value that is not fresh; and no `get` or `set` accessor syntax and no `accessor`
  field anywhere, which is what settles "getter syntax in declarations".
- **C12, untrusted text (SEC-111).** No `untrusted` or `UntrustedText` in code, no string `untrusted`, and no import,
  type-only included, of `src/core/content` or `src/gateway/category-kit`.
- **C13, global configuration.** No zod global configuration (`.config` reached from the zod import, `globalConfig`,
  `globalRegistry`, `setErrorMap`) and no error-stack hook (`prepareStackTrace`, `stackTraceLimit`,
  `captureStackTrace`), as a name or as a string.

The import rule C1 changed too: a connector may no longer value-import `src/core/errors` (it may import it with `import type` only),
because that module's message table is only shallowly frozen and the tool-error mapper, the audit builder and the storage
object read it; a connector takes `BridgeError` from the kit, which re-exports it. The rules are a lint against careless
and good-faith mistakes and obvious abuse, not a sandbox: the file states what they cannot see, and
`connector-rules.test.ts` pins five cases so that a change in their reach shows up: a container handed to a function in
another module, which may store a shared value into it; a method with a built-in name (such as `slice`) on an object
whose method is not the built-in; `this` inside a class, which is trusted to be the instance; an inherited built-in
member read before the file stores an own member of the same name; and names built at run time (C5 refuses the computed
key; C10 and C11 cannot know the name). C13 also cannot see the schema library's object passed into a function and
configured there. A shared value stored into a local container and then written through it is flagged (container
tracking, under C10). Two further rules in
`test/security/source-scan.test.ts` pin the load order (the entry module's first statement is a value import of
`src/core/intrinsics`; that module has no import of any kind; `src/gateway/checked-egress.ts` value-imports the route
checker and the host matcher before the registry) and the reach of the new modules (`REACH_PINS`: nothing imports the
connector handles; only the handles import the inspectors; only the audit builder imports the category kit; and the
value-import closure of the entry module holds neither the handles nor the inspectors).

**SEC-76. Connector HTTP requests match the manifest (P4c; inspectors with their connectors).** A request through
`h.http` reaches the network only if: the endpoint and route exist; the route's class is allowed by the binding's
effective mode; the method matches; the path matches the route regex compiled as `^(?:…)$` and has no dot or empty
segments; every query key is in the route's `query.allowed`; no key in `query.forced` and neither `sendUpdates` nor
`sendNotifications` came from the connector; header names are in the route's list and values pass the CR/LF rule
(`src/core/egress.ts:259`); the body is within `maxBodyBytes`; the route's body inspector approves; a
`requiresSnapshot` or `overwrites` route declares `item` and `owner`, a snapshot was recorded earlier in this call, and
the request's decoded `item` and `owner` captures equal that recorded snapshot's; an `overwrites` route also needs that
snapshot stored as the backup in this call. The host is the endpoint's entry host or one the request selects among the hosts the
endpoint declares (manifest, settings, a pattern match, `extraHosts`), each passing SEC-77. Credentials are attached only
after all of the above. Redirects are manual, at most 3, each re-validated against the binding's host set and SEC-77.
*Test:* `unit/gateway/handles.test.ts`; conformance cases: foreign host, dot segments, unknown query key,
connector-supplied `sendUpdates`, write route in read-only mode, connector-supplied `Authorization`, write without
snapshot, write whose `item` or `owner` differs from the recorded snapshot's.

*Status after D4c-0.* **What enforces it now:** nothing on the live path; what exists is the checker, observing. The
route-spec checker is built (`src/gateway/routes.ts`: `compileManifest`, `bindSettings`, `checkRequest`; tests
`test/unit/gateway/routes.test.ts`, `manifest-compile.test.ts`), and the handle that sends only the checker's outputs
(`src/gateway/handles.ts`; tests `handles.test.ts`, `canary.test.ts`) is built and tested but wired to no live request.
On the live path the checker runs in **observe mode**: `src/gateway/checked-egress.ts`, wired in `createServices`, checks
every live DAV and linked-mail request against the real manifest and logs a mismatch, while the request goes out
unchanged (`checked-egress.test.ts`; the replay of every recorded request, `route-corpus.test.ts`). The egress pin
keeps enforcing throughout. The checker is **stricter than this requirement states**: nothing is normalized, so anything
non-canonical is refused and the string checked is the string sent (encoded dots, separators and percent signs, escaped
unreserved characters, encoded controls, dot and empty segments, fragments, backslashes, a second `?`, a `;` in a query;
query keys compared decoded and case-sensitively; header values printable ASCII and capped; a wide forbidden header
list; a body only on a route that declares a limit, never on `GET` or `DELETE`; unknown fields on a route or endpoint are
compile problems), and a `conditional` precondition keeps a create route from overwriting (SEC-108). Redirects, as
built: the DAV egress follows them against its coarse host pin, so a hop cannot be checked against the binding's host
set one by one; the pin bounds every hop and the handle checks the final URL (https, port 443, no userinfo, a host of the
endpoint). **What remains:** enforcement per category (Graph and Gmail in D4c-mail-3, CalDAV in D4c-calendar, CardDAV in
D4c-contacts, each after clean logs of the deploy before it); the snapshot binding, the inspectors and the forced
`sendUpdates` value become reachable only with D4c-calendar; five live-shape findings (D§6.11, R1 to R5) are open and
must be decided before the connector they concern is enforced. Linked mail is paused, so the logs say nothing about
Graph and Gmail; the replay corpus covers them. Two compile rules were owed before the routes they concern are declared
(the first, on `POST` routes and method-override keys, was closed by D4c-mail-1: see the status note below)
(D§18, "Owed after D4c-0"): a rule for destructive `POST` routes and a ban on method-override query keys (before any
Graph or Gmail write route), and forced query keys compared in the alias form of allowed keys (before a Google or
Graph calendar connector).

*Added after the review of the D4c-0 build (no requirement weakened).* The checker was made stricter in four places, each
recorded as an amendment in C§18.1 with its tests. (1) **Destructive methods need all their protections at compile
time** (A8): a `DELETE` or `PATCH` without `conditional: 'match'`, `requiresSnapshot` and `overwrites`, or a `PUT`
without `conditional` (with both of the others when it is `'match'`), does not compile, and a `POST` is always a write
route; SEC-108 below says what this closes. (2) **A byte body is a plain `Uint8Array`, copied once by the checker, and
the copy is what is measured, inspected and sent** (A9): the limit and the sent bytes can no longer be made to differ by
a subclass or a Proxy. The request itself is read from its own data properties only. (3) **Core query keys are matched in
alias form** (A10): `send_updates` is `sendUpdates`. (4) **The handle's refusal log is bounded** (A11). The observe-mode
decorator's final-URL check now reads a URL as the enforcing handle does (https, port 443 or none, no userinfo), so
`https://host:443/…` is not a finding. **Limits of observe mode, stated so that clean logs are not over-read:** the
decorator does not predict handle-level refusals (snapshot, backup, inspector, write-call), header order, a response's
size after re-encoding, concurrency or deadlines; DAV discovery is cached for 24 hours, so its routes run about once a
day; the etag-after-write routes run only when the server omits an ETag; and the production-flags boot check never builds
services, so the wrap and the lazy compile first run under production flags in the deployed Worker. **Owed, with the
deploy that owes it (details in D§18, "Owed after D4c-0"):** a per-auth-kind header allowlist before any transport
carries caller headers beyond today's five DAV names (the forbidden-header list is a denylist; **built in D4c-mail-1**,
see the status note below); a per-declaration weight
cap or per-check step budget before third-party manifests (a hostile pattern costs about 0.8 s per 2,048-character match
within the caps); writes must not follow redirects, or every hop must be re-checked against the route, before CalDAV
is enforced (the egress layer replays a `PUT` or `DELETE` to a path that is never re-checked, so the risk is the path,
not only the host).

*Status after D4c-mail-1 (routes: `POST`, method overrides, caller headers).* **Enforced now, at compile time and at
request time, by `src/gateway/routes.ts`:** (1) no route whose method is `POST` compiles, in any class
(`post_route_unreviewed`), until a reviewed rule for destructive `POST` routes and a narrower non-destructive mutation
kind replaces the ban; (2) a method-override query key (`method`, `httpmethod`, `xhttpmethod`, `xhttpmethodoverride`,
`xmethodoverride`, compared in the alias form of A10) can be neither allowed nor forced by a route (`query_key_forbidden`),
and a request carrying one in any spelling or encoding is refused (`query_method_override`); (3) **a per-auth-kind header
allowlist replaces reliance on the forbidden-header denylist for these kinds**: a route of a `basic` endpoint may list
only `depth`, `content-type`, `if-match`, `if-none-match` and `prefer`, and a route of a `bearer`, `custom` or `none`
endpoint may list none (`header_auth_disallowed`); the denylist is still checked first, as a second line of defence.
The consequence for bearer endpoints is deliberate: a `PUT`, `PATCH` or `DELETE` must list a precondition header (SEC-108),
so none compiles on a bearer endpoint until a reviewed rule extends the bearer list, and a bearer endpoint can declare read
routes only. All eight real declarations compile and bind unchanged. The checker's own decisions use the captured
built-ins of `src/core/intrinsics.ts` and the verdict on every recorded request is unchanged. *Tests:*
`test/unit/gateway/routes.test.ts` (each rule at compile time and request time; the verdicts with built-ins swapped while
the real checker runs), `manifest-compile.test.ts`, `patterns.test.ts`, `canary.test.ts`. **Remains:** the reviewed rule
for destructive `POST` routes and the narrower mutation kind, and the extension of the bearer allowlist (the provider
phase); forced query keys in alias form (before a Google or Graph calendar connector); enforcement per category (Graph
and Gmail in D4c-mail-3); a per-declaration weight cap before third-party manifests.

**SEC-77. Owner-configured hosts (P4c for manifest hosts and host patterns, which SEC-98 builds on; P8 for hosts
from config).** Every host from config, from a manifest, or matched by a manifest pattern
(including DAV hrefs and redirect targets) is a lowercase DNS name passing `HOSTNAME_RE` (`src/core/config.ts:206`), with no IP
literal, userinfo or port; is refused as an IP literal when its last label is a number in any form the URL parser
accepts (all digits, covering decimal and octal, or `0x`-prefixed hexadecimal, including bare `0x`), and whenever the URL
parser's canonical hostname differs from the configured string; is not `PUBLIC_HOSTNAME` or under it; and is not `localhost`, `*.local`, `*.internal`,
`*.arpa` or `*.workers.dev`. Ports are fixed: HTTPS 443; IMAP 993 over TLS; SMTP 465 over TLS, or 587 with mandatory
STARTTLS and a pinned `expectedServerHostname`; a port setting must be in the manifest's allowed list. *Test:*
`unit/config/hosts.test.ts` (including the IP-literal forms `127.0.0.0x1`, `0x7f.0x1`, `0x7f000001`, `2130706433` and
`127.1`, a bare `0x` last label, uppercase names, and names the URL parser canonicalizes differently),
`unit/core/egress.test.ts`, a manifest evaluation test over `CONNECTORS`.

*Status after D4c-0 (manifest hosts and host patterns).* **Enforced in the checker and tested:** `src/gateway/hosts.ts`
(`hostAcceptable`, which reuses the config model's own `checkOwnerHost`) applies the shape rule (lowercase ASCII DNS
name, at least two labels, no port, userinfo, brackets or IP literal) and the owner-host rule to every fixed host, every
pattern suffix, every host a setting names, every extra host, and every host a request or a final URL names at match
time; the same code binds a checker to a binding's settings (`bindSettings`) and fails closed with a closed code that
never echoes the value. A setting may hold a bare hostname or an `https://` URL, taken after the config model's own
owner-URL rule (`checkOwnerUrl`: https only, no userinfo, no port, no query or fragment; printable ASCII, at most 2,048
characters; a path is ignored); extra hosts and the IMAP and SMTP hosts hold bare hostnames only (`bindMailHost`: a mail host given as a URL fails to bind,
as it fails at config load). The config model permits no port at all, so a
setting with `:443` is refused as well. Tests: `test/unit/gateway/patterns.test.ts`, `manifest-compile.test.ts`,
`routes.test.ts`, `test/unit/connectors/manifest-hosts.test.ts` (the declared hosts equal the egress pins), and the
owner-host rule's own cases in `test/unit/config/load.test.ts` (the `unit/config/hosts.test.ts` named above does not
exist as a file). **Remains:** configured hosts from config are P8. Two known gaps, owed to the
generic-connector phase (D§18, owed items after D4c-0): the checker ignores the path of a URL setting and every route is
rooted at `/`, so a DAV root under a path would be refused; and the config loader itself still lets a control character
through in a URL setting's path (bind refuses it).

**SEC-78. Connectors never receive credentials (P4c).** Passwords, bearer, refresh and access tokens never reach
connector code. The core performs IMAP and SMTP logins and attaches Basic and bearer headers. A `custom` connector
reads only the slots its manifest declares, and `accounts_list`, the owner page and a test list every such connector.
Handles are frozen closures that reference no core object. *Test:* a canary e2e with a fake connector that tries every
handle and walks every returned object (SEC-31 extended); `connectors-custom-secrets.test.ts`. (Neither exists before
the mail category step: until then no connector exists. In P4b the structural part is covered by the broker rules of
SEC-99 and by the frozen IMAP handle of SEC-100.)

*Status after D4c-0.* **Enforced now (structural part, tested, not on the live path):** the handles are frozen closures
over injected parts (`src/gateway/handles.ts`), and the fake-connector canary exists as a unit test, not an e2e one,
because the e2e files are frozen (`test/unit/gateway/canary.test.ts`, its shared harness `canary-connector.ts`; the
unit pool runs in the Workers runtime). It registers a hostile connector that, through the **real** handles over a
recording egress, tries an undeclared host, method, route, query key, forced key and `sendUpdates`, an `authorization`
header, a write route in read mode, `h.imap('write')` in a read call, a write command on a read facade, and the use of
every handle after the call ended, and asserts that each refusal carries its closed code and that **the egress recorder
saw nothing**. It also walks every property, accessor and prototype reachable from the handles and finds no `env`,
state stub, dependency record or secret, and runs the connector rules on the canary's source to prove that
`globalThis.fetch` is flagged. `test/unit/connectors/connectors-custom-secrets.test.ts` asserts that no registered
declaration uses auth kind `custom`, a `custom` endpoint or `secretHeaders`, and that no handle has a `secret` member.
**The `secret` handle is not built:** custom-auth endpoints have no transport in D4c-0, and the owner's decision 6
exception (a connector reads its own instance's secret through a handle its manifest declares) is **not implemented
yet**: nothing is relaxed by that, since no registered connector uses auth kind `custom`. **Remains:** the `secret` handle
and the `accounts_list` and owner-page listing of custom connectors before the first custom connector; the handles' use
on the live path (D4c-mail-2 onward). **Owed before the first connector code lands (D4c-mail-2): shared built-ins** (built in
D4c-mail-1; see the status note after this paragraph). A
connector module can reassign a built-in that core code shares (`TextDecoder`, `Object.freeze`, `Number.isInteger`,
`decodeURIComponent`, `JSON.stringify`, `URL`, `WeakMap`, `Error.prepareStackTrace` and the like) and so subvert the
handles, and the connector rules do not flag plain assignments (rule C8 bans module-scope calls). Through the real
handles the review showed a swapped `TextDecoder` making the inspector see a benign body while the DAV adapter sent a
different one, and a swapped `decodeURIComponent` letting a delete of a different item pass the snapshot comparison.
**There is no exposure in D4c-0:** no connector code exists, and a manifest may hold only imports and one declaration
(`connector-rules.test.ts`). The mail deploy must add a connector rule against assignment, `delete` and property
definition on anything not declared in the file, and make core modules capture the intrinsics they rely on at load time
(or lock them down at the Worker entry), before the first connector code lands. Capturing is not yet done even for the checker: connector modules are evaluated before `src/gateway/routes.ts` (the registry is imported ahead of the checker), and `Reflect.apply` and `Object.getOwnPropertyDescriptor` are looked up when called, not captured at load; the checker must be imported first and these two captured. The no-`fetch`-under-`src/gateway/` rule (R-NET, SEC-75) backs the structural claim.

*Status after D4c-mail-1 (the shared realm; connector-supplied objects are never trusted).* **Enforced now, with no
connector code behind it yet:**
- **The core decides with captured built-ins, loaded first.** `src/core/intrinsics.ts` has no imports and is the first
  import of `src/index.ts`, so it runs before the application and before any connector declaration; the checker, the
  host matcher, the handles, the inspector framework, the kit and the DTO primitives decide with its captures (descriptor
  reads, UTF-8 decoding, percent decoding, integer tests, freezing, set and map lookups, `isWellFormed`), and
  `src/gateway/checked-egress.ts` imports the checker and the host matcher before the registry. A captured entry missing
  at load stops the Worker from starting, so the deploy is refused instead of running on a live global. The three
  attacks the D4c-0 review demonstrated (a replaced text decoder, a replaced percent-decoder, a replaced integer test)
  fail with the built-ins swapped while the real handles run: `test/unit/gateway/handles.test.ts`, `inspect.test.ts`,
  `routes.test.ts`, `patterns.test.ts`.
- **A connector-supplied object is read once and the core's copy is used.** The request is read once through own data
  descriptors, so a getter is never run (`handles.test.ts`); the IMAP facade copies every argument it passes to the
  session (uid arrays, flag lists, option objects, search criteria, names and roles; C§19.5; `imap-handle.test.ts`);
  the inspector's verdict is read as own data properties only (`inspect.test.ts`); and the output check for byte fields
  (`Bytes` in `src/gateway/dto-common.ts`) accepts a genuine byte array only, measures it before copying and parses to a
  private copy, with no `instanceof` and no method of the value run (`kit.test.ts`), the checker's byte rule A9 over the
  same primitives (`isGenuineUint8Array`, `genuineByteLength`, `copyGenuineBytes`).
- **Static rules stop a connector from writing to what it can name.** Connector rules C10 to C13 (SEC-75 above) refuse
  an assignment, `delete` or member write on a global or an import, a mutating call on a shared object (`compile` on an
  imported regular expression included), a write through a member of a local container that holds or may hold a shared
  value, accessor syntax in a declaration, and zod's global configuration and the error-stack hooks, in every file under
  `src/connectors/`; and no connector may name the `crypto` global at all (C2). They are a lint, not a sandbox: a
  malicious author with commit access can still evade a source scan, and five cases the rules cannot see are pinned in
  `connector-rules.test.ts` (listed under SEC-75 above).
- **A built-in replaced after load is reported, not refused (decision 48).** `realmIntact()` names how many captured
  built-ins changed; `createServices` logs one `realm_tampered` line per isolate, on the isolate's first authenticated
  request to the MCP endpoint of any kind (the MCP library builds the server for each request, tool registration asks
  which service families are available, and that builds the services), and the handle factory logs one per isolate at
  the first finding (SEC-31 above). Nothing is refused and no request changes.
  `test/unit/gateway/realm-observe.test.ts` pins the line and that the services are built as before;
  `test/unit/core/intrinsics.test.ts` includes the false-positive guard (importing the entry module and every module under
  `src/`, and serving requests, leaves the realm intact, and every captured function is native), and
  `test/unit/mcp/realm-after-call.test.ts` extends it to real authenticated tool calls (mail search, open, update and
  draft; calendar listing, creating a recurring event and updating an event; contact reading and upserting): after each
  call the built-ins are intact and no `realm_tampered` line was written, so no library on those paths replaces a
  captured built-in.

**Remains:** no lock-down of the built-ins; the string and array prototype methods the core calls on its own values,
iterators and `Date.now` are not captured, and `fetch` and `crypto` are not checked (tests spy on both; connectors may
name neither, C2); a global turned into an accessor that returns the original value is not reported; a built-in replaced
after an isolate's first request is reported only by the handle factory (live from D4c-mail-2); and the check will
refuse only in a later deploy. **What clean logs must mean before it may refuse:** a clean log from D4c-mail-1 shows only
that nothing had replaced a captured built-in by the time each isolate served its first request; it says nothing about a
built-in replaced during the work of a tool call. The handle factory's check, which runs on every mail call from
D4c-mail-2 on, is the evidence a refusing deploy needs. **Owed (D§18):** capturing the platform's cryptographic functions
that the sign-in and token code relies on (random values, the signing function under the constant-time comparison, the
digest). The module that wraps them is byte-pinned, so this is its own careful step, before third-party connectors at the
latest; until then a connector is kept from naming `crypto` by rule C2 only. D§6.9 gives the full statement.

**SEC-79. Output re-validation (P4c).** Every connector result is parsed by the category's strict DTO schema before
use. Unknown keys, oversize strings or malformed LocalIds give `upstream_unavailable{reason:'connector_output_invalid'}`
for that source only. Only the core emits global ids. *Test:* `unit/gateway/boundary.test.ts`; the conformance kit.

*Status after D4c-0.* **Built:** the strict schema primitives in `src/gateway/dto-common.ts` (`LocalIdZ`, `RawText`, `Bytes`,
`Instant`, `SourceLabelZ`, `ConnectorPageZ`, `PositionZ`), tested in `test/unit/gateway/kit.test.ts`; an instant must be a
real calendar time with a valid offset, a connector page has at most 500 items and one position per item, and a source
label refuses duplicate tags and more than eight. **Remains:** the per-category DTO schemas and the re-validation of
connector output (`connector_output_invalid`) need a connector that returns data: D4c-mail-2 first.

*Status after D4c-mail-1.* **Tightened:** `Bytes` no longer uses an instance test: it accepts a genuine byte array only,
measured from its internal length before any copy, and its parse output is a fresh private copy rather than the
connector's object (`src/gateway/dto-common.ts`; `kit.test.ts`); `LocalIdZ`, `AccountIdZ` and `TagZ` decide with private
patterns and the captured `exec`. The contract now has the type that re-validation targets (`DtoSchema`, and
`CategoryModule.dto`; C§19.1). **Remains:** the per-category schemas and the re-validation of connector output
(`connector_output_invalid`): D4c-mail-2 first.

**SEC-80. Cross-account writes (P6).** Writes obey W1–W5 (D§9.8). A referenced id from another account gives
`invalid_input{reason:'cross_account_reference'}` before idempotency, quota, connector or egress. *Test:*
`unit/gateway/resolve.test.ts`; e2e.

**SEC-81. Every account reference is authorized (P6, completed in P7).** Every selector, id, cursor and container
reference is authorized against the grant's visible bindings before any DO lease, quota or egress. An unknown account
and an invisible one get identical answers. *Test:* `unit/gateway/resolve.test.ts`; a proof-of-concept test in the
style of `test/review/*`.

**SEC-82. Listing and static shape (P6).** A tool is listed iff at least one visible binding has its op enabled after
policy. Tool schemas and descriptions never contain account ids, labels or tags and are byte-identical across configs
and grants. *Test:* `unit/mcp/server.test.ts` over config × grant combinations.

**SEC-83. Policy is monotone (P2).** `resolvePolicy` never loosens any field when a tag, policy item, cap or legacy
layer is added. Policy comes from four levels only (global, the legacy layer, each effective tag, the account); a
binding carries tags, never a policy. Each level is re-checked (`sanitizeLevel`) and a malformed one fails closed
(read-only forced, allowlist emptied and marked invalid, cap 0, D§7.3), as does a tag missing from the vocabulary
(read-only). From P2 the mail, calendar and contacts services also fail closed on write and send paths: a policy that
cannot be computed gives `internal{reason:'policy_unavailable'}` and nothing is sent, saved or written; a read-only
policy gives `disabled{reason:'read_only'}`. This property covers policy only; visibility is governed by SEC-106.
The one inherent exception: declaring a global outbound allowlist where none was declared widens the effective set from
nobody to that list (an undeclared global list means nobody, and the global list is the ceiling), so the property test
excludes exactly that item; every other addition (a tag, an account-level item, a cap, a legacy layer, a tag or account
allowlist) can only narrow.
*Test:* seeded property test over generated policies; accessor tests for the two refusals.

**SEC-84. Read-only is structural (P4b, P8).** For a binding that is `readOnly` at any level or lacks the write op:
no write or send tool runs; its handles expose no write route, no IMAP write session and no send recipe; for OAuth
accounts it contributes only read scopes to the account's requested set. In P4b a write session, and a send, for an
account that is not writable is refused (`disabled{read_only}`) before any network or storage call. *Test:* handles,
IMAP and link-flow tests; `unit/gateway/sessions.test.ts` and `unit/gateway/send.test.ts` (nothing contacted, nothing stored).

*Status after D4c-0.* **Built and tested, not on the live path:** the HTTP handle refuses a `write` route while the binding
is not writable (`disabled{read_only}`) and in a call that is not a write call (`internal{route_refused}`), and
`h.imap('write')` on a read-only binding or in a read call (`disabled{read_only}`, `internal{read_session}`), before any
egress, state or session (`test/unit/gateway/handles.test.ts`, `canary.test.ts`). The declared `graph-mail` and
`gmail-mail` manifests contain read routes only and request no write scope. **Remains:** the live use of the handles
(D4c-mail-2 onward), and the link-scope parts (P8).

*Status after D4c-mail-1 (fail-closed logins: no binding, no session account).* **Enforced now:** the interim derivation
of a login from the parsed `Config` is gone. `icloudSessionAccount` (`src/gateway/accounts.ts`) returns the descriptor
read from the `icloud` mail binding, or `null`, and with `null` the mail session answers a bare `disabled` before any
storage or network call. Four situations that used to fall back now answer that way for mail reads: the typed model
invalid, the model's getter throwing (a test seam only), declared mode with no `icloud` account, and a declared `icloud`
account with no mail binding (or one dropped by validation). Mail writes in those situations answer the internal
policy-unavailable error before and after, because the binding's policy is checked before the session. **None of these can
occur on the live deployment:** in the synthesized shape the binding is absent exactly when the Apple password is missing,
and then every mail tool is already refused; `pnpm check:config` reports each case before a deploy. Where a binding exists
(the live case) the descriptor equals the former derivation over 2,000 seeded environments and the shipped one, and the
equivalence golden is unchanged. *Tests:* `test/unit/gateway/accounts.test.ts`, `sessions.test.ts`, and
`test/unit/rollout/policy-fail-closed.test.ts` (its rule now reads: with no usable model mail is unavailable, and
calendar and contacts reads are unaffected in this step).

**SEC-85. Sends are core-only (P4b).** Mail leaves only through `gateway/send.ts` recipes, carrying bytes the core
composed in this call, to exactly the gate's recipients. *Test:* `unit/gateway/send.test.ts` (in P4b, the `smtp` recipe's
recipient set equals the gate's list exactly and an envelope that does not is rejected before connecting; the "bytes
composed in this call" clause needs a per-call compose registry, which arrives with the mail category step); SEC-109's
manifest scan (P4c).

*Status after D4c-0.* SEC-109's manifest scan now exists and proves that no declared route reaches sending. The compose
registry is not built (D4c-mail-2). The SMTP login now reads its username from the mail binding's `smtpUsername`; the
equivalence recording pins the PLAIN login (`test/unit/gateway/equivalence.test.ts`, golden unchanged), and
`test/unit/gateway/accounts.test.ts` pins the binding-derived descriptor equal to the `Config`-derived one over the same
matrix of environments. With the shipped `OUTBOUND_ALLOWLIST=""` every send becomes a draft, so a live send, and with it
the live SMTP login, cannot be exercised by the owner's checklist; only the recording covers it.

*Status after D4c-mail-1.* The contract now states the rule the compose registry will enforce: `CallContext.send` refuses
with `internal{gate_mismatch}` before connecting unless the bytes equal a `send`-mode message composed in this call, an
`email` outbound decision is recorded, and its recipients equal the composed envelope's recipients exactly (C§19.1, B3 and
B9; types only, `contract.test.ts`). Nothing implements it yet: the registry arrives with the mail category (D4c-mail-2).

**SEC-86. Calendar participants (P4c for CalDAV, P9 for Google and Graph).**

- The gate runs before the connector: rule 2 on new attendees, rule 3 on the existing participants for update and
  delete, rule 4 for respond. Stripped attendees are never passed to the connector.
- For update, delete and respond, the existing participants and the owning calendar are derived by the core from the
  `RecordedSnapshot` of the route marked `snapshot` (`ctx.snapshotOf()`), never from connector-returned fields. The
  owner key is the route's `owner` capture (CalDAV, Google) or, for Graph, the expanded calendar id in the recorded
  body. Every update, delete and respond route declares `item` and `owner`, and is refused unless both captures equal
  the recorded snapshot's, so the calendar the shared-calendar check (SEC-42) ran on is the calendar written.
- Every create and update route with a participant-bearing body carries an inspector: the outgoing set ⊆
  gate-allowed ∪ self, else no request and `gate_refused{reason:'participant_mismatch'}`. A PATCH that omits attendees
  is checked against the snapshot's participants.
- Respond: rule 4 over the snapshot's organizer (an event whose organizer is self or absent, or without self among
  the attendees, gives `gate_refused{reason:'not_invited'}`); the decision is recorded with `mode:'respond'`,
  `allowed` = the snapshot's participants and `notify` = the organizer is not self. On participant-bearing respond
  bodies (CalDAV PUT, Google PATCH) the inspector requires the participant set to equal the snapshot's and only self's
  participation status to differ, so a non-allowlisted co-invitee does not block a response; Graph's `sendResponse`
  equals `notify`.
- For Google, the core sets `sendUpdates` as a forced query: for create and update `all` if the decision notifies,
  else `none`; for a response always `none` until the effect of `sendUpdates` on an attendee's PATCH is verified.

*Test:* `unit/categories/calendar/inspect.test.ts` with fixtures per provider, including a response to an event with
a non-allowlisted co-invitee (passes) and a response that alters another attendee's status (refused); a lying-connector
test whose method results claim no attendees while the recorded event has an external attendee; a connector that
snapshots an event under one calendar and writes it under another (refused).

*Status after D4c-0.* **Built:** the inspector framework (`src/gateway/inspect.ts`: registry, `runInspector`, and
`forcedValuesFor`, which supplies `calendar.sendUpdates` `all` or `none` from the recorded decision), tested in
`test/unit/gateway/inspect.test.ts`; it fails closed on an unknown or unregistered inspector, a missing outbound
decision, an over-large body, a throwing inspector, a malformed verdict and an inspector that ran over its time budget.
**The production registry is empty**, so any route that names an inspector (`event-create`, `event-put` and `card-put`
do) is refused with `internal{inspector_refused}` until it ships, and no snapshot is ever recorded, so every
snapshot-bound route is refused (SEC-108). No D4c-0 manifest declares a forced query. **Remains:** the
`ics-participants` inspector and participants parser, snapshot recording, and the lying-connector and wrong-calendar
tests: D4c-calendar; Google and Graph: P9.

*Added after the review of the D4c-0 build.* The inspector's input is the same bytes the wire gets. A byte body must be a
genuine `Uint8Array` (a subclass, Proxy or other view is `body_malformed`); the checker copies it once without running any
of its code, and the copy is what is measured, inspected and sent, with the inspector given its own copy of that copy
(`inspector_body_malformed` otherwise), so a connector can neither show the inspector one body and send another nor
change the bytes after the check (A9 in C§18.1; `routes.test.ts`, `handles.test.ts`, `inspect.test.ts`, and
`canary.test.ts`, where the hostile code runs zero times). **Owed with snapshot recording (D4c-calendar, D4c-contacts):**
the recorded snapshot's binding must cover more than it does now. `owner` captures only the last collection segment and
the comparison ignores the host, so a snapshot of `{item: 'abc.vcf', owner: 'card'}` taken under one principal would not
stop a delete of the same-named item under another principal's collection or on another partition host. The binding must
cover the whole collection path including the principal segment, the recorded snapshot must hold the host and the full
pathname, and both must be compared (consider also binding the principal segment to the discovered principal). Nothing
records a snapshot in D4c-0, so every snapshot-bound route is refused and no write can be sent through a handle.

**SEC-87. Fan-out bounds (P6).** A fan-out refuses more than `maxAccounts` targets with `too_many_targets`; runs at
most 4 accounts concurrently and `limits.concurrency` per binding; gives a single target the full call deadline less
the 5 s reserve, and each of several targets `min(callDeadline − 5 s, scheduledAt + 45 s)`; shares the render and
expansion budgets; gives each source a structural budget and cuts an over-budget source to `truncated` instead of
failing the call; merges mail on server-received time; and never fails one source because of another (`isError` only
if all fail). *Test:* `unit/gateway/fanout.test.ts` and a property test, including a hostile source whose envelopes
exceed the budget.

**SEC-88. Labels are core-set (P6).** Every item's `account` and `tags` and every `sources` entry are set by the core
after validation, never copied from connector data; labels are sanitized. *Test:* a connector returning an `account`
field is rejected by its DTO schema.

**SEC-89. Cursors (P6).** Cursors are random DO handles bound to grant id, tool and query hash, with a 1 h TTL, 64 KiB
state and 5,000 rows. A cursor of another grant or query gives `invalid_input{field:'cursor'}`. *Test:*
`unit/state/cursors.test.ts`, `unit/gateway/cursors.test.ts`.

**SEC-90. Per-account isolation (P4b).** Circuit, leases, login quota, caches, contacts index and health are per
account. One account's failures never open another's breaker. For the legacy account the per-account methods delegate to
today's storage under today's keys, and the one stored addition is its health rows. One breaker serves a whole account,
so storage does not record which DAV service a 401 came from (only the log line does). The DAV client takes its circuit as
an injected port whose type lives in the protocol module and which the gateway satisfies structurally; it imports no
state and no secret. *Test:* `unit/gateway/sessions.test.ts`, `unit/gateway/dav-circuit.test.ts`,
`unit/gateway/account-state.test.ts`, `unit/state/*`.

*Status after D4c-0 (cache keys).* A connector's cache keys are namespaced `<connector>:<key>` and stored under
`c:<account>:<connector>:<key>`, except exactly three pairs of the `icloud` account that keep today's bare keys
(`mail:folders`, `dav:caldav`, `dav:carddav`). Nothing weakens this isolation: the connector ids `dav` and `mail`, the
first segments of those bare keys, are reserved at compile time (`connector_id_reserved`; `RESERVED_CONNECTOR_IDS` in
`src/gateway/routes.ts`), so no other connector can write a key that today's DAV discovery or folder cache reads, and the
handle independently refuses any namespaced key that spells a bare legacy key (`cache_refused`). Tests:
`test/unit/gateway/constants-tied.test.ts` (the reserved ids are the first segments of `LEGACY_CACHE_KEYS`, which agree
with the state layer's keys), `routes.test.ts`, `handles.test.ts`, `canary.test.ts`. The handles are not on the live path
in D4c-0, and nothing has been stored through them.

**SEC-91. Schema rollback safety (P0, P3, then every later schema change).** `migrateSchema` (D§13.2) never writes the
version downward and never touches `min_reader` when the stored version exceeds the code; with `stored` the version row
or 0 and `min_reader` defaulting to `stored`, a store newer than the code opens only if `min_reader` is at or below the
code's version, and then executes and writes nothing; an equal version writes nothing; the version is only ever raised;
P0 never writes `min_reader`; a `version` or `min_reader` that is not a non-negative integer is refused (fail-closed). Every migration from v4 on is re-runnable; a column added to an existing table is
nullable or has a `DEFAULT`; every `INSERT` names its columns; a schema-changing deploy step is never rolled out as a
split or gradual version deployment; a contracting migration may raise `min_reader` only to a version the rollback
target already runs. The v4 migration creates five tables only if absent, adds the nullable `account` column to `audit`
and `backups` through guarded steps, and inserts `min_reader` = 3 with no effect on conflict; it copies, seeds,
rewrites and deletes nothing. Known limit: the v1–v3 statements are not re-runnable, so a store whose version row is
missing refuses to start (fail-closed; accepted). *Test:* `unit/state/migration-compat.test.ts` runs forward, back and
forward again at every schema step and checks rows, version monotonicity and frozen older queries; for v4 it alternates
a frozen copy of the D2 Durable Object (under `test/fixtures/`) and the current code on the same real storage (D2 writes
nothing to `schema_meta` on the v4 store), and adds a forced-back version, an atomically failing step, an unexpected
legacy linked-account row (untouched; the new link read returns nothing) and a differential test of every pre-existing
method; the owner-run `pnpm test:rehearsal` (`test/e2e/rollback-rehearsal.sh`, introduced in P3) performs D2 → D3 → D2 →
D3 with real local worker builds on one persisted store. Recovery: a one-step rollback to D2, never further; if neither
version opens the store, an agreed emergency recovery commit restores to the UTC time the owner recorded before the
deploy (point-in-time recovery is driven only from code in the object; there is no CLI or dashboard restore, D§13.3).

**SEC-92. Grant props acceptance and the v1 cut-off (P7).** From D7c, `/mcp` accepts only `v:2` with validated tags
(a declared-tag list or the explicit `'*'` chosen at consent) and answers anything else, `v:1` included, with 401. D7a
and D7b also honour `v:1` exactly as today's build does (an unscoped view of every binding), and only until D7c; a
`v:1` grant is never read as a tag choice (decision 31). A tag in a v2 grant that the deployed config no longer
declares is ignored, never a 401: the grant keeps working with its remaining tags. No build accepts `v:2` unless it
enforces visibility on every tool, selector, id, cursor, container and on `account_info` and `accounts_list`. Every
step is rollback-safe by one step (D§11.6). *Test:* `unit/mcp/handler.test.ts` (v1 honoured by the D7a and D7b
handlers, 401 from the D7c handler; v2 enforced by all three); a rollback test running a v2 grant against the previous
build's handler, expecting 401 from D6.

**SEC-93. Sealing constants and link AAD (P4b, P8).** A test pins the salt literal `'icloud-mcp-bridge/linked-accounts'`
(`src/gateway/oauth/seal.ts:19`), the derivation template `` `${purpose}-v1` `` with purposes `seal` and `link-state`
(`seal.ts:31`, `seal.ts:35`), and the `s1.` sealed format. New links use AAD `link2:<account>:<provider>:<address>`. A token sealed
for one account never opens under another. (P4b changes only the associated data, which becomes account-bound; the salt,
the template and the `s1.` prefix stay as above.) *Test:* `unit/gateway/oauth/seal.test.ts`.

**SEC-94. Config validation (P1, P8).** Config problems fail closed as in D§7.3 and never echo values. A duplicate
account id removes both entries. An undeclared tag is an error, never a new tag. A secret name must match the pattern,
name a non-empty string in `env`, and not be a binding name, a var name or a reserved secret. At runtime the reserved
names are constant lists (binding names, every recognized configuration variable, the two reserved secrets), because
the loader cannot read `wrangler.jsonc`. A config issue never carries a configured value, and carries `account` only
when the id itself is valid. A config-supplied key is only ever looked up as an own property (`constructor` and
`__proto__` are ordinary unknown names), and a value that is not a plain object fails closed for its position. *Test:* `unit/config/load.test.ts`; `security/config.test.ts`, which compares the constant
lists with `wrangler.jsonc` and checks the shipped config.

**SEC-95. Work-mail writes (P9).** A write or send on an OAuth mail binding needs the binding's `ops.write`/`ops.send`,
no `readOnly` at any level, and a link whose stored scopes include that op's scopes. Write routes and the send recipe
are exposed for that binding only. *Test:* `unit/gateway/oauth/scopes.test.ts`; linked e2e.

**SEC-96. Account in audit, backups and idempotency (P4c, P6).** Audit rows and backups record the account;
idempotency keys are `tool:account:key`, except the `icloud` legacy alias `tool:key`. *Test:* `unit/mcp/audit.test.ts`,
`unit/core/idempotency.test.ts`.

*Status after D4c-0.* Not started: passing the account into audit and backup is plumbing for the mail category deploy
(D4c-mail-2), and the per-account storage methods that carry it shipped in D3. D4c-0 stores nothing new.

*Status after D4c-mail-1 (the audit row's account).* **Built, with no caller:** `auditRecord(tool, input, outcome, cid,
account?)` (`src/mcp/audit.ts`) and `writeAudit(…, account?)` (`src/mcp/server.ts`) take an optional account through
`accountArg` (`src/gateway/category-kit.ts`). For the legacy account `icloud`, for `null` and for no account the stored
row is byte-identical to the row stored before (its own keys are `cid`, `tool`, `outcome`, `targets` and `decision`, with
no `account` key at all); any other valid account id adds exactly the `account` key; an invalid id stores nothing and
logs an `audit` warning, and never changes the tool's result. **No caller passes an account yet,** because every write
today is the `icloud` account's, so nothing stored changes. *Tests:* `test/unit/mcp/audit.test.ts` (a synthetic account,
the byte-identical rows, an invalid id), `test/unit/mcp/server.test.ts`, and `test/unit/gateway/category-kit.test.ts`.
**Remains:** the backup's account (`accountArg` is ready; D4c-calendar), and the first caller that passes a non-`icloud`
account (a later phase).

**SEC-97. Container resolution (P6).** Every container reference (mail folder and `moveTo`, `calendarId`, address
book) is resolved against a listing of that account's containers (for writes, taken in this call with
`{fresh: true}`, bypassing any connector cache), refused with `not_found` if absent, and the protected-role rules
(`drafts`, `sent`, `outbox`, `system`) apply to the resolved container's role. `graph-mail` assigns the Sent, Drafts and
Outbox roles from the well-known folder ids it reads through declared routes, never from display names. *Test:*
`unit/gateway/resolve.test.ts` with forged ids naming Graph `recoverableitemsdeletions`, `sentitems`, `drafts`,
`outbox`, IMAP "Sent Messages", and Gmail `SENT` and `DRAFT`; the mail conformance case on the roles of the fixture's
well-known folders.

**SEC-98. Anchored patterns (P4c).** The core compiles every manifest path and host pattern as `^(?:…)$`. A host
pattern is a regex over the leftmost labels plus a literal registrable suffix; a pattern that could match outside that
suffix is rejected. Every host matched by a pattern passes SEC-77. *Test:* `unit/gateway/patterns.test.ts`, with
unanchored and suffix-escaping fixtures.

*Status after D4c-0.* **Enforced and tested** (`src/gateway/hosts.ts`, `src/gateway/routes.ts`;
`test/unit/gateway/patterns.test.ts`, `manifest-compile.test.ts`): patterns, for paths and for host labels, are written
in a restricted dialect and run by the module's own linear-time matcher, never by the platform's regular-expression
engine; the compiler anchors them (`^` and `$` cannot be written), so an unanchored-looking source cannot match a
substring. A host pattern matches exactly **one** label under a literal suffix of at least two labels that passes the
owner-host rule; a dot (escaped or not), a negated class, a top-level alternative, a pattern that can match the empty
string, and a suffix-escaping source (`.*`, `[^x]+`, `a|evil\.com`) are compile problems and yield no checker; a matched
label that is a reserved-hyphen label (`xn--…`, any `??--` prefix) never matches; an IP-literal last label is refused
(SEC-77). Entry hosts and mail hosts cannot be patterns. A path pattern starts with `/`. **Remains:** nothing for D4c-0;
the iCloud partition patterns (`p<1-3 digits>-caldav` and `p<1-3 digits>-contacts` under `icloud.com`) are the only
host patterns declared today.

**SEC-99. Environment isolation (P0, P4b).** *P0:* `wrangler.jsonc` carries the compatibility flag
`nodejs_compat_do_not_populate_process_env`; no file under `src/` imports `env` from `cloudflare:workers`. *P4b:*
`wrangler.jsonc` also carries `disallow_importable_env`, which cannot ship earlier because the Cloudflare vitest
plugin's runtime imports `env` from `cloudflare:workers` and every test run would fail to start; it ships in the first
P4b deploy (D4b-1). Only the secrets broker, `core/secrets.ts`, reads a secret value or looks one up by a computed name
(the setup token included), under three rules: **R1**, no access to a secret's name as a property outside the broker;
**R2**, indexing or casting the environment object only in the broker plus a count-pinned list of exempt sites that
index non-secret variable names from constant lists (two in the config parser module, one in the config loader's legacy
layer, one in the passkey module), so a new cast anywhere fails; **R3**, the identifier `process` appears nowhere under
`src/`. Known limits of R2: spreading the environment object and following an uncast alias are not detected.
`cloudflare:workers` is imported only for `DurableObject` and `WorkerEntrypoint`. *Test, P0:* `security/config.test.ts` pins the `process.env` flag in the shipped config; the
`source-scan.test.ts` rule forbidding the `env` import under `src/`; `security/env-isolation.test.ts` asserts at runtime
that `process.env` holds no secret. *Test, P4b:* `security/config.test.ts` pins `disallow_importable_env` in the real
`wrangler.jsonc`; `security/env-rules.test.ts` (R1–R3, each with precision fixtures, and the exempt-site count pins);
`security/test-config.test.ts` (the derived Wrangler configuration the unit and e2e pools run under differs from the real
one in exactly that flag, and the generator refuses a configuration where the flag is missing or duplicated);
`unit/core/secrets.test.ts`; and the boot smoke test (`pnpm test:boot`, an owner pre-deploy check on the Mac, run with the
real configuration; the rollback rehearsal, the dry-run build and the deploy use it too). **Residual risk:** no unit or
e2e test runs under `disallow_importable_env`; the owner's boot check before each deploy is what exercises it, backed by
the scan rules. (The connector-tree scan rules are SEC-75.)

**SEC-100. IMAP session kind (P4b).** The IMAP client has a session kind fixed at construction. In a read session,
`exec` refuses every command marked `write` before rendering it, and `select` is refused. The connector's session
handle exposes only typed methods and never the raw client (P4b: the typed `ImapReadSession` and `ImapWriteSession`
handles of C§4, frozen, with no `client`, `login`, `logout` or raw-command property, and refusing use after the session
callback returns; the read handle has no write method at all, and the mail service never holds the client). *Test:*
`unit/protocols/imap/client-kind.test.ts` (in P4b, every write command and `select` is refused with
`internal{read_session}` before any byte is written, and read transcripts are unchanged) and
`unit/gateway/imap-handle.test.ts`; a source-scan pin that only the session module constructs an IMAP client and the
mail service never references one; conformance cases attempting select→store and append in a read
session, which arrive with the connectors in P4c.

*Status after D4c-0.* The connector handle's IMAP part is built on top of the P4b handle: `h.imap('write', …)` in a call
that is not a write call, or an unknown session kind, is `internal{read_session}`; a write on a non-writable binding is
`disabled{read_only}`; each call hands the connector a fresh frozen facade whose read variant has no write method and
which refuses use after the callback returned (`test/unit/gateway/handles.test.ts`, `canary.test.ts`; the P4b tests above
are unchanged). **Remains:** the conformance cases (select→store and append in a read session) arrive with the mail
conformance kit in D4c-mail-2; the call-scoped session (one session per tool call) is also D4c-mail-2.

*Status after D4c-mail-1.* **Tightened on the live mail path:** the folder view the session returns is deep-frozen when
it is built (`src/gateway/sessions/imap.ts`: the view, its entries, each entry and its flags, and the roles record), so
connector code that receives it through the handle cannot change the folders core's protected-folder and Trash
decisions rely on; no consumer in `src/` mutates it, and neither the number of `LIST` commands nor the moments the
folder cache is read or written changed (`test/unit/gateway/sessions.test.ts`, `imap-handle.test.ts`). The handle
carries the session's four folder helpers (`folders`, `resolveFolder`, `roleFolder`, `forgetFolders`) on the read and the
write facade alike, and each is refused with `internal{session_closed}` after the callback returned. The facade copies
every connector-supplied argument before the session sees it, reading each once through own data properties: a uid
array is a genuine array of 0 to 1,000 integers, a flag list has at most 16 entries each from the method's closed set,
an option object is plain with only the method's own key, search criteria are plain with only the nine known keys, and
names and roles are strings (a role one of the six); a value of the wrong type is a bare `internal` thrown before the
session is called, and a well-formed argument reaches the session equal in value to before (C§19.5). **Remains:** the
conformance cases and the call-scoped session, both D4c-mail-2.

**SEC-101. Link scopes (P8).** A link is per account. Requested scopes are the union over the account's OAuth bindings
of read, write-if-writable and send-if-sendable scopes. Every refresh passes the explicit scope list. A binding whose
stored scopes do not cover an op's scopes refuses that op with `disabled{reason:'insufficient_scope'}`. A link whose
stored scopes exceed the requested set is refused, its sealed token deleted, and it is revoked at the provider where an
endpoint exists. *Test:* `unit/gateway/oauth/scopes.test.ts`.

**SEC-102. Legacy safety variables restrict (P1, P4c).** Once accounts are declared, every legacy safety variable that
is present (`OUTBOUND_ALLOWLIST`, `LIMIT_*_PER_DAY`, `CAP_*`; "present" is defined per variable in D§7.6: for the
capability switches only an undefined variable is absent, and any defined value other than the exact string `"true"`,
including JSON `null`, a number or a boolean, restricts) is folded
into the policy meet as a most-restrictive layer, and `MAILBOX_OVERRIDES` keeps assigning folder roles as the `icloud`
mail binding's `mailboxOverrides` unless that binding sets its own; each restricting variable is reported with
`legacy_env_restricting` and listed on the removal checklist. For every legacy safety variable the layer is at least as
restrictive as today's parser for the same value, including non-string values. The layer exists only in declared mode.
*Test, P1:* `unit/config/legacy.test.ts` over every variable with valid, empty, invalid and non-string values, at the model level: the layer
reaches the binding (including a `MAILBOX_OVERRIDES` that makes a non-standard folder the Sent role) and a declaration
can never loosen it. *Test, P4c:* the end-to-end clause, added in the phase where the mail connector consumes the
binding: a move into a legacy-overridden Sent or Drafts folder is still refused once accounts are declared.

*Status after D4c-0.* **The end-to-end clause is built and passes:** since D4c-0 the iCloud mail session reads its
mailbox overrides (and its logins) from the icloud mail binding, and `test/unit/mail/legacy-overrides.test.ts` drives the
**real mail service** with a declared config (injected through the gated `__setGatewayConfigForTest` hook) and a
`MAILBOX_OVERRIDES` variable that marks a non-standard folder as the Sent or Drafts role: a move into that folder is still
refused before any quota or write (`gate_refused{protected_folder}`), and the login in the IMAP transcript is the
declared one, which differs from the `Config`'s, so the session demonstrably runs on the binding. **Remains:** nothing for
this clause; the model-level tests of P1 are unchanged.

**SEC-103. `account_info` is scoped (P7).** Usage, limits, health, tag names and account ids in `account_info` cover
only the grant's visible bindings; global-scope counters appear only for a v2 grant whose consent chose "Everything,
including accounts added later" (`'*'`); a v1 grant, honoured only by D7a and D7b, sees what today's build shows
(SEC-92). *Test:* the scope matrix in
`unit/mcp/scope-matrix.test.ts`.

**SEC-104. Consent binds the tags (P7).** The decision POST must contain `tags` (a declared-tag array or `'*'`); a
missing or empty field is a 400. The approval assertion's challenge binds `sha256(handle ‖ canonical tags)`, and an
assertion over one list never approves another. The server recomputes the exposed bindings and logs them (ids, labels,
categories). *Test:* `unit/auth/consent.test.ts`.

**SEC-105. Durable Object version skew (P0, every phase).** A new DO method ships one deploy before its first caller
(the P3 methods in D3, for callers in the P4b deploys: the link, health and circuit-reset methods gain callers in the first P4b deploy (D4b-1), the per-account circuit, lease and contact-index methods in the second (D4b-2); the cursor methods with D4c-contacts for D6; the grant-view methods with D6
for D7a; the account-purge method one deploy before the phase that first lets an account be removed; D§13.1);
callers reach new methods through `stateCall`, which maps a missing method to `internal{state_method_missing}` and never
falls back (it recognizes the runtime's `The RPC receiver does not implement "<name>"` rejection, because a real RPC stub
reports every property as a function, and rethrows any other error unchanged); existing
methods never change semantics; `wrangler.jsonc` sets `durable_objects.code_update_strategy.mode` to `immediate`, and
DEPLOY.md runs every rollback with `--durable-objects-code-update-mode immediate`, because the strategy is chosen per
deployment (flag, then configuration, then the deferred 300 s default); a rollback does read the configuration, and the
flag is passed as well (D§13.4). In the sessions, every gating call (circuit check, login quota, lease acquisition,
auth-outcome note, folder-cache get and put) rethrows `state_method_missing` unchanged. Two approved exceptions log it at
error level and do not rethrow, because they can run after an upstream write has completed and rethrowing would
misreport that write and invite a repeat: releasing the lease in the final cleanup, and clearing the folder cache between
mailbox groups during an update. Two best-effort contact-index paths (the group-name read, and the index update after a
write, which logs its failure) keep swallowing storage errors as before. *Test:* `unit/state/state-call.test.ts` with a
stub DO lacking the method and a pin of the runtime's rejection message; `unit/gateway/sessions.test.ts` (propagation
from every gating call, and the two exceptions); `unit/gateway/dav-circuit.test.ts`; `security/config.test.ts` pins the mode.

**SEC-106. Visibility is any-tag, and widening is surfaced (P7).** A v2 grant sees a binding iff its tags are `'*'` or
share at least one effective tag with it. When a deploy makes a grant see a binding it did not see under the previous
config, the grant is flagged on the owner page until acknowledged and keeps being served (decision 35). `pnpm check:config` prints every binding that gained a tag.
*Test:* `unit/gateway/accounts.test.ts`, `unit/state/grant-views.test.ts`.

**SEC-107. Old ids (P6).** From P6, any v1 id or `p1.` cursor in tool input gives
`stale_id{reason:'legacy_format'}`. `translateStoredV1` is applied only to stored data (idempotency replays, backups
and audit display) and only maps to the `icloud` account. *Test:* `unit/gateway/ids.test.ts`.

**SEC-108. Backups are bound to their target (P4c).** `ctx.backup(op)` stores the body of the snapshot recorded in
this call (`RecordedSnapshot`). A route marked `overwrites`, and every delete, declares `item` and `owner` and is sent
only if that recorded snapshot was backed up and its `item` and `owner` equal the request's captures; a backup of a
different item, or of the same item id under another container, does not satisfy it. A later recording on the same route with the same `item`, `owner`, and `etag` inherits the
backed-up mark; any other recording clears it. *Test:* `unit/gateway/handles.test.ts`, which also covers a re-read with
the same `item`, `owner` and `etag` (inherits, so the write is sent) and a re-read with a different `item`, `owner` or
`etag` (clears, so the write is refused with `internal{backup_missing}`).

*Status after D4c-0.* **The comparison and the refusal side are built and tested; the recording side is not.**
`src/gateway/handles.ts` computes the snapshot binding (the decoded `item` and `owner` of the request, compared with the
recorded snapshot's, so `%40` in a path equals `@`; for `overwrites`, also the backed-up mark), complete and tested through
injected call-state views (`handles.test.ts`). In D4c-0 nothing records a snapshot or sets the mark
(`NO_CALL_STATE` in `src/gateway/inspect.ts`), so **every `requiresSnapshot` or `overwrites` route is refused**
(`snapshot_missing`); the declared DAV routes `event-put`, `event-delete`, `card-put` and `card-delete` are such routes, and
none of them can be sent through a handle yet. **The create-versus-overwrite hole, and its fix.** A DAV create route and a
replace route share one path. Without a declared precondition, a connector could overwrite an existing item *through the
create route*, which has no snapshot requirement, and so skip the snapshot binding and the backup this requirement
exists to guarantee (SEC-47). D4c-0 closes it with the route field `conditional` (C§3, C§18 amendment A6):
(1) a `'create'` route is an unbound `PUT` that must carry `if-none-match: *` exactly and no `if-match`, so the server
itself refuses to replace an existing item; (2) an overwriting `PUT` or `DELETE` must be a snapshot-bound `'match'`
route, which carries a non-empty `if-match` and no `if-none-match`; (3) the compiler refuses a declaration in which two
same-method routes with intersecting path languages are anything but plain reads or one create route and one match
route (`PUT`), so a request cannot be claimed by an unbound route instead of the bound one. *Tests:*
`test/unit/gateway/routes.test.ts` ("the create/replace precondition": an existing item cannot be overwritten through the
create route, whatever precondition header it carries or omits; `event-put` and `event-delete` without `if-match` are
refused), `manifest-compile.test.ts` (every overwriting route in the real manifests is a snapshot-bound `match` route;
every DAV write route that lists `if-match` or `if-none-match` declares the matching `conditional`), and `canary.test.ts`
(an overwrite through the create route is refused with no egress call). **Remains:** snapshot recording, the `ctx.backup`
mark and its inheritance on a re-read, and the `If-Match` comparison with the recorded snapshot's etag: D4c-calendar
(CalDAV) and D4c-contacts (CardDAV). That comparison must also refuse `if-match: *`, which satisfies a `'match'` route today.

*Status after D4c-0a (the etag fix, a standalone deploy between D4c-0 and D4c-mail-1).* Not overwriting a concurrent change
rests on an etag precondition, and on iCloud it was not satisfiable: a direct read could answer a weak tag (`W/"x"`)
while listings and creates showed the strong one, so the bridge's own comparison or the server's `If-Match` refused every
value a client could hold. D4c-0a changes three things, and weakens no requirement. (1) Tags are compared as versions:
`sameEtagVersion` in `src/core/etag.ts` is RFC 9110 weak comparison for well-formed tags (`"x"` and `W/"x"` are one
version, two different opaque values never are, whatever their prefixes) and exact string equality for anything else, as
before. The calendar and contacts services use it against the fresh read before any quota, backup or write. *Tests:*
`test/unit/core/etag.test.ts` (`sameEtagVersion`, including the seeded properties), the "a genuinely changed item is
refused before any write, backup or quota" block of `test/unit/calendar/etag-forms.test.ts` and the "a changed card is
refused with conflict in both forms of the old tag" cases of `test/unit/contacts/etag-forms.test.ts`. (2) The strong form is always what is sent: every `If-Match` the DAV client sends
is the strong form of the tag just read (calendar and contacts alike, so the server's check covers the window between the
read and the write), and a server that holds only a weak validator answers 412, which is `conflict` with nothing
overwritten, so a genuinely weak tag fails closed. *Tests:* `test/unit/dav/etag-wire.test.ts` ("writes: If-Match in strong
form", including the `weak-only` fake that refuses every strong `If-Match`) and the "server-side refusals still fail
closed" cases of `test/unit/calendar/etag-forms.test.ts`. (3) A wildcard precondition is refused: the DAV client throws
`internal` for `If-Match: *` (after trimming) on a `PUT` or `DELETE` before any request, so it cannot overwrite
unconditionally; a create still sends `If-None-Match: *`. *Test:* `test/unit/dav/etag-wire.test.ts` ("If-Match * is
refused before any request"). One consequence: the client's own etag is no longer sent to the server, so a stale client
etag is stopped by the bridge's comparison, and the server's `If-Match` guards only the window between the read and the
write. **Remains:** the comparison with the recorded snapshot's etag that D4c-calendar and D4c-contacts owe (above) must
use this same `sameEtagVersion`, not a string comparison, and must still refuse `*`.

*Added after the review of the D4c-0 build: no manifest can declare an unconditional overwrite or delete.* The first
version of the compile rules fired `overwrites_unconditional` only when a route set `overwrites` itself, and left
`conditional` and `requiresSnapshot` optional, so a manifest could declare a `PUT` or `DELETE` with no precondition and no
snapshot binding; through the real handles such a request reached the DAV egress with no `If-Match` and no
`snapshot_missing`. A protection must not depend on a flag the author sets about their own route, so the compiler now
requires it (amendment A8, C§18.1): `DELETE` and `PATCH` need `conditional: 'match'`, `requiresSnapshot` and `overwrites`;
`PUT` needs `conditional` (`'create'` with neither of the other two, or `'match'` with both); `POST` is always a write
route; the codes are `conditional_missing`, `requires_snapshot_missing`, `overwrites_missing`, `conditional_binding` and
`overwrites_unconditional`. A later, reviewed amendment may add a narrower non-destructive mutation kind; until then the
strict rule stands, and the real manifests already comply. *Tests:* `test/unit/gateway/handles.test.ts` ("an
unconditional replace and delete added to the real icloud-contacts declaration do not compile, so no handle can be built
to send them"), `routes.test.ts` ("the compliant shape of each destructive method compiles, and nothing weaker does", and
every missing or contradictory field per method), `manifest-compile.test.ts` (every `DELETE`, `PATCH` and `PUT` of the real
declarations has its protections) and `canary.test.ts`.

**SEC-109. Manifest scan (P4c).** No registered manifest declares a route reaching sending, permanent deletion,
mailbox settings, rules or filters, forwarding, delegation, send-as, calendar ACLs or settings, or subscriptions (the
path list in D§6.2). *Test:* `unit/connectors/manifest-scan.test.ts`.

*Status after D4c-0.* **Enforced and tested:** `test/unit/connectors/manifest-scan.test.ts` ("SEC-109") runs the scan over
all eight registered declarations and has teeth (each forbidden shape is flagged in a synthetic declaration). The
Graph and Gmail declarations contain read routes only (`GET`), request no write scope, and declare no write route of any
kind (no send, move, draft, delete or settings route); the DAV declarations contain only the routes today's code sends. The compiler
adds structural limits: `PUT`, `PATCH` and `DELETE` are class `write` and so exist only on a writable binding, and an
unknown field on a route is a compile problem. **Remains:** the scan is re-run over every declaration added later (the
calendar REST connectors in P9, the write routes in P9).

*Status after D4c-mail-1.* The compiler now also refuses every `POST` route (`post_route_unreviewed`) and every
method-override query key (`query_key_forbidden`), so a route cannot reach a provider's delete or move operation by
`POST` or by an override while the scan above stays path-based; the scan is unchanged and still passes over all eight
declarations (SEC-76 status note; `manifest-compile.test.ts`).

**SEC-110. Mail write bodies (P9).** Graph `PATCH /me/messages/{id}` may carry only `isRead`, `flag` and `categories`;
Graph `move` only `destinationId` equal to `inbox`, `archive`, `deleteditems` or the id the core resolved in this call;
Gmail `modify` never adds `SENT` or `DRAFT` or an unresolved label; Graph and Gmail draft creation carry exactly the
MIME the core composed in this call. *Test:* inspector fixtures per route.

**SEC-111. Untrusted text is made in category code (P4c).** Every `UntrustedText` value is produced by category code
through `untrusted(raw, maxChars)` from raw connector material; no connector DTO contains an untrusted-text object.
*Test:* DTO schemas reject the shape; a scan rule in `src/connectors/**`.

*Status after D4c-0.* **Not yet enforced.** `src/gateway/dto-common.ts` offers the raw-material primitives (`RawText`,
`Bytes`), and no connector or DTO exists to hold an untrusted-text object, but the DTO-shape test and the scan rule in
`src/connectors/**` are not built; both arrive with the first DTOs in D4c-mail-2.

*Status after D4c-mail-1.* **The scan rule is built; the DTO-shape test is not.** Rule C12 (described under SEC-75; run
over every file under `src/connectors/` by `test/security/connector-rules.test.ts`) refuses `untrusted` and
`UntrustedText` in connector code, the string `untrusted`, and any import, type-only included, of `src/core/content` or
`src/gateway/category-kit`; the kit a connector may import carries neither. Only category code can build untrusted text:
`src/gateway/category-kit.ts` re-exports `untrusted` and `UntrustedText` unchanged from `src/core/content`
(`test/unit/gateway/category-kit.test.ts`), and the reach pin in `test/security/source-scan.test.ts` lets only the audit
builder (`src/mcp/audit.ts`, for `accountArg`) import the category kit today. **Remains:** the DTO-shape test (the DTO
schemas reject the object), which needs the first DTOs: D4c-mail-2.

**SEC-112. Legacy link rows are never used (P4b for the behaviour and its test; P8 for the owner-page text).** The new
code never reads `linked_accounts`: from the token vault of D4b-1 an account with only a legacy row reads as not linked
(fail closed). If a row exists, it is left untouched, and from P8 the owner page shows "re-link required" for the
matching synthesized account (P4b shows nothing for it). The v4 `links` table is never seeded from it, and `linkGet`
returns nothing for an account that only has a legacy row; the link methods refuse the legacy account `icloud`. *Test:*
`unit/gateway/oauth/legacy.test.ts` with a seeded row, shipping with the vault in P4b rather than with the
multi-account phase; the v4 migration test with an unexpected legacy linked-account row (P3).

**SEC-113. Contact provenance markers (P0 for the reader, P4c for the writer).** A card counts as created by the
gateway iff it has an ungrouped line named `X-ICLOUD-MCP-BRIDGE` or `X-PYRAMID-CREATED` (case-insensitive) whose value
is `1` after unescaping and trimming; every build from D0 on recognizes both, forever (decision 28). From D4c-contacts,
create writes `X-PYRAMID-CREATED:1` and never the old marker. No update adds, removes or changes a provenance line on
any card, so a card the gateway did not create can never gain a marker and an old-marker card keeps its marker; the
`vcard-contact` inspector refuses an update body whose provenance lines differ from the recorded snapshot's. *Test:*
`unit/contacts/provenance-marker.test.ts` for the D0 reader (both markers, grouped and wrong-value lines, case variants),
then `unit/contacts/vcard-map.test.ts` and `unit/contacts/protection.test.ts` for the writer (they stay at their paths behind the P4a shims and move with the category phase); a reader test
running the D4c-calendar build's reader over a card written by the D4c-contacts writer (gateway-created); the contacts
conformance case for create and update; an inspector fixture whose update body adds a marker to a foreign card
(refused).

---

## 4. New risks and their mitigations

| Risk | Mitigation |
|---|---|
| One injected search touches every mailbox (fan-out amplification) | account cap; narrowing by tag or account; consent scope; per-account login quotas and leases; `RL_MCP` per grant |
| A write lands in the wrong account | W1–W5 (SEC-80) |
| Tag scope bypassed with a foreign id or cursor | SEC-81 at every decode |
| A forged container id reaches a protected or hidden folder (near-permanent deletion through Graph's recoverable items) | resolution against the listing, protected roles on the resolved container, `graph-move` and `gmail-modify` inspectors (SEC-97, 110) |
| A route used with an unexpected query or body (for example `sendUpdates=all` on a stripped event, or a PATCH setting forwarding fields) | query allowlists and forced queries, body inspectors, manifest scan (SEC-76, 109, 110) |
| A connector lies about an event's participants or calendar, so cancellations reach outsiders or a shared calendar is edited | participants and owning calendar derived from core-recorded snapshot bytes; every write must match the recorded snapshot's `item` and `owner` (SEC-86, 108) |
| A response to an invitation is refused because a co-invitee is not allowlisted, or a response alters other attendees | respond mode: participant set unchanged, only self's status differs (SEC-86) |
| A folder-role assignment is lost, so a move into Sent or Drafts is allowed again | specified role rules (Graph well-known ids, IMAP overrides), `MAILBOX_OVERRIDES` kept while present (SEC-97, 102) |
| IMAP writes in a read session through `append` or a raw client | chokepoint enforcement and no raw client (SEC-100) |
| Secrets read through `process.env` or an importable `env` | compatibility flags, scan rules, frozen handles (SEC-99, 78) |
| Unanchored or over-broad host patterns | anchored compilation, literal suffixes, SEC-77 on every match (SEC-98) |
| A rollback of the deploy that accepts v2 props exposes everything to a narrowed grant | accept-implies-enforce, 401 in every earlier build (SEC-92) |
| The pre-tag (v1) authorization keeps an unscoped view after tag scoping ships | the owner reconnects with a tag choice right after D7b; D7c refuses v1; each P7 step rolls back by one step (SEC-92, D§11.6) |
| A rollback makes gateway-created contacts look foreign, or an update makes a foreign contact look gateway-created | reader of both markers from D0, writer from D4c-contacts; markers written only on create (SEC-113) |
| A rollback followed by a roll-forward locks the owner out | tolerant reader that never writes downward; re-runnable migrations (SEC-91) |
| A new Worker calls a Durable Object running older code | methods before callers; `stateCall`; immediate code updates on deploy and on rollback (SEC-105) |
| Declaring accounts silently drops today's safety variables | restrictive legacy layer (SEC-102) |
| A token keeps more scope than policy allows | refuse, delete, revoke (SEC-101) |
| A secret name points at a public var or a binding | secret-name rule (SEC-94) |
| `account_info` reveals accounts or usage outside the grant | filtering (SEC-103) |
| One hostile mailbox fails every merged search, or games ranking with a forged `Date` | per-source structural budget; merge on server-received time (SEC-87) |
| Consent tags altered after the owner's gesture | tags bound into the assertion; server-side exposure list (SEC-104) |
| A tag added to an account exposes it to an existing grant (decision 21) | exposure list at consent, per-grant view, widening flag, `check:config` diff (SEC-106) |
| A policy precedence mistake | one pure resolver and a property test (SEC-83) |
| A config typo widens access | typecheck; strict zod; undeclared tags fail; duplicate ids drop both (SEC-94) |
| Misleading labels or text injected through labels | owner config, sanitized, rendered inside the envelope |
| A stale tool list after re-consent | call-time re-resolution |

---

## 5. Residual risks

These remain after the design and are accepted explicitly:

1. **Fresh-compose exfiltration across accounts.** Text read from one account can be typed into a new message or event
   in another. Only the allowlists, draft-only and consent scope bound it (decision 15).
2. **Same-isolate trust.** A deliberately malicious in-repo connector can defeat static rules; only a later RPC boundary
   gives real isolation (D§6.10).
3. **Visibility widening by tagging.** Under decision 21, adding a tag can expose a binding to an existing grant. It is
   surfaced (SEC-106) and keeps being served, not prevented (decision 35).
4. **Weak concurrency on Graph calendars.** Only the pre-write ETag comparison applies; a change between the snapshot
   and the write can be overwritten, and Graph may then notify participants added in that window.
5. **Graph `sendMail`'s 202 is not a delivery confirmation.** Idempotency is the only guard against duplicates.
6. **The v1 grant is unscoped until the reconnect after D7b.** From D7a until the owner reconnects, it sees what it
   sees today; no account beyond the ones synthesized from today's settings exists before P8, and D7c refuses it
   (decision 31).
7. **Microsoft tokens cannot be revoked by the gateway.** After a refuse-and-delete, the owner removes the app's consent
   in their Microsoft account.
8. **Rolling back the deploy that broadened a link deletes the token** (availability, not safety); a re-link follows.
9. **DNS rebinding through `fetch`** is undocumented; Workers egress has no route into the owner's network.
10. **Fabricated ids inside a visible account.** Ids carry no MAC (decision 26), so an agent can try message or event ids
    it was never shown, within accounts it may already search.
11. Every residual risk in `docs/SECURITY.md` §7 still applies.

---

## 6. Naming: what is renamed, and what must never be renamed

### 6.1 Renamed to Pyramid in P10

| Item | Location |
|---|---|
| `SERVER_NAME 'icloud-mcp-bridge'` → `'pyramid'`, and `SERVER_INSTRUCTIONS` (D§9.10) | `src/mcp/server.ts:26-34` |
| `USER_AGENT 'icloud-mcp-bridge/1'` → `'pyramid/1'` | `src/core/egress.ts:96` |
| `RP_NAME` and the `'Bridge owner'` display name | `src/auth/passkey.ts:33,119` |
| owner page h1 and titles; consent text | `src/auth/pages.ts` |
| the envelope notice "comes from iCloud" | `src/mcp/render.ts:19` |
| error messages naming iCloud → "the account's provider", with per-account hints | `src/core/errors.ts:33-39` |
| `PRODID` (ICS and vCard), `X-Generated-By`, the schema `vendor` | `src/protocols/ical/ical-map.ts:24`, `src/protocols/vcard/vcard-map.ts:12`, `compose.ts`, `src/mcp/schemas.ts:307` |
| README and docs; the tests that assert these strings | all; `test/unit/mcp/server.test.ts`, `handler.test.ts`, `test/e2e/mcp.test.ts` |

The contacts provenance marker is not renamed in P10 and is never renamed: new cards carry the new marker
`X-PYRAMID-CREATED:1` from D4c-contacts (its reader ships in D0, reader before writer), and the old marker stays
recognized forever (§6.2, SEC-113, decision 28).

### 6.2 Never renamed

| Item | Why it must stay |
|---|---|
| the seal salt `'icloud-mcp-bridge/linked-accounts'` (`src/gateway/oauth/seal.ts:19`), the template `` `${purpose}-v1` `` and the purposes `seal`, `link-state` (`seal.ts:31`, `seal.ts:35`) | sealed tokens and in-flight link states become unreadable |
| `STATE_OBJECT_NAME 'bridge-state-v1'` (`src/core/state.ts:107`) and the class `BridgeState` | a new name is an empty object: passkeys, audit, backups and counters would be lost |
| recognition of the `X-ICLOUD-MCP-BRIDGE:1` vCard marker (`src/protocols/vcard/vcard-map.ts:12`); it must never stop being recognized, although new cards carry `X-PYRAMID-CREATED:1` | every card created before D4c-contacts carries only the old marker and would otherwise look foreign and become add-only (decision 28, SEC-113) |
| the `X-PYRAMID-CREATED:1` vCard marker | every card created from D4c-contacts on carries it |
| `OWNER_USER_ID` (`src/auth/provider.ts:10`) | part of the grant keys `grant:<userId>:…` in KV |
| the account id `icloud` | the storage alias (circuit, quotas, leases, cache, card index, idempotency keys, NULL account columns) depends on it |
| the secret names (`APPLE_APP_PASSWORD`, `M365_CLIENT_SECRET`, `GMAIL_CLIENT_SECRET`, `LINKED_TOKEN_KEY`, `SETUP_TOKEN`) | the owner would have to re-set them; synthesis and the example config reference them |
| the Worker name `pyramid` and `PUBLIC_HOSTNAME` | the route and the passkey rpID |
| `CHALLENGE_MAC_LABEL 'icloud-mcp-bridge/webauthn-challenge/v1'` (`src/auth/passkey.ts:188`) and the KV key `bridge-maintenance:purge-cursor` | renaming breaks in-flight challenges and restarts the sweep for no benefit |
| the `linked_accounts` table | it is left untouched (SEC-112); dropping or renaming it is a contracting migration with no benefit |
| tool names | Claude's per-tool settings depend on them (decision 11) |

The ids `m365` and `gmail` are no longer on this list: nothing is linked on the live deployment (decision 24), so no
stored data depends on them.
