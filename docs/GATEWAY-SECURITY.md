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

---

## 3. SEC-75..113: new requirements

Each requirement lists the phase whose exit criteria include it.

**SEC-75. Connector static rules (P4b).** Every file under `src/connectors/**`:

- imports only `src/gateway/contract`, `src/gateway/kit` (C§11), `src/categories/<own category>/dto`, `src/core/errors`,
  `src/protocols/{imap,mime,dav,ical,vcard,mailrest}/**` excluding `*session*` files, files in its own directory,
  `zod`, and a base connector listed for it in `CONNECTOR_BASES`; never `protocols/smtp`, `cloudflare:*`, `node:*`, any
  other npm package, or another connector;
- contains none of these free identifiers after literals are stripped: `fetch`, `connect`, `XMLHttpRequest`,
  `WebSocket`, `env`, `process`, `globalThis`, `self`, `caches`, `navigator`, `scheduler`, `WebAssembly`, `Function`,
  `eval`, `Reflect`, `Proxy`, `importScripts`, and no computed `import(`;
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
the calendar category. `src/gateway/kit` does not exist
until the mail category step (P4c), so its allowlist entry matches nothing before then.

*Test:* `test/security/source-scan.test.ts` and the connector-tree rule tests, each rule with precision tests (a positive
and a negative fixture per rule, run over synthetic files and the empty `src/connectors/` tree), plus the pinned
connector-safe protocol list (the test also pins that the iCal mapping module is not on it).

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

**SEC-78. Connectors never receive credentials (P4c).** Passwords, bearer, refresh and access tokens never reach
connector code. The core performs IMAP and SMTP logins and attaches Basic and bearer headers. A `custom` connector
reads only the slots its manifest declares, and `accounts_list`, the owner page and a test list every such connector.
Handles are frozen closures that reference no core object. *Test:* a canary e2e with a fake connector that tries every
handle and walks every returned object (SEC-31 extended); `connectors-custom-secrets.test.ts`. (Neither exists before
the mail category step: until then no connector exists. In P4b the structural part is covered by the broker rules of
SEC-99 and by the frozen IMAP handle of SEC-100.)

**SEC-79. Output re-validation (P4c).** Every connector result is parsed by the category's strict DTO schema before
use. Unknown keys, oversize strings or malformed LocalIds give `upstream_unavailable{reason:'connector_output_invalid'}`
for that source only. Only the core emits global ids. *Test:* `unit/gateway/boundary.test.ts`; the conformance kit.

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

**SEC-85. Sends are core-only (P4b).** Mail leaves only through `gateway/send.ts` recipes, carrying bytes the core
composed in this call, to exactly the gate's recipients. *Test:* `unit/gateway/send.test.ts` (in P4b, the `smtp` recipe's
recipient set equals the gate's list exactly and an envelope that does not is rejected before connecting; the "bytes
composed in this call" clause needs a per-call compose registry, which arrives with the mail category step); SEC-109's
manifest scan (P4c).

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

**SEC-109. Manifest scan (P4c).** No registered manifest declares a route reaching sending, permanent deletion,
mailbox settings, rules or filters, forwarding, delegation, send-as, calendar ACLs or settings, or subscriptions (the
path list in D§6.2). *Test:* `unit/connectors/manifest-scan.test.ts`.

**SEC-110. Mail write bodies (P9).** Graph `PATCH /me/messages/{id}` may carry only `isRead`, `flag` and `categories`;
Graph `move` only `destinationId` equal to `inbox`, `archive`, `deleteditems` or the id the core resolved in this call;
Gmail `modify` never adds `SENT` or `DRAFT` or an unresolved label; Graph and Gmail draft creation carry exactly the
MIME the core composed in this call. *Test:* inspector fixtures per route.

**SEC-111. Untrusted text is made in category code (P4c).** Every `UntrustedText` value is produced by category code
through `untrusted(raw, maxChars)` from raw connector material; no connector DTO contains an untrusted-text object.
*Test:* DTO schemas reject the shape; a scan rule in `src/connectors/**`.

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
