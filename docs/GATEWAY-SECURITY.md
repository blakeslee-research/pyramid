# Pyramid gateway: security companion

Status: **approved by the owner on 2026-11-11** (decision 38), companion to `docs/GATEWAY-DESIGN.md` (the main document, cited
here as "D§n") and `docs/GATEWAY-CONTRACTS.md` ("C§n"). `docs/SECURITY.md` stays authoritative for today's system until
each phase lands and updates it. File references are `path:line` at commit `f082ab8`. "Decision N" is the owner's
binding decision N, listed in D Appendix A.

Contents:

1. How the requirements are organised
2. SEC-1..74: who owns each existing requirement
3. SEC-75..183: the new requirements, each with its test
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
| 16 | flags fail closed; disabled tools absent from the list | CORE | R: per grant and per op (SEC-82). *2026-11-18, S3: a tool the owner hid is absent too, and answers like an unknown tool; SEC-125* |
| 17 | allowlist only from config; gate imports | CORE | R: global, legacy, tag and account lists; `GATE_IMPORTS` includes policy |
| 18 | send only to allowlisted recipients, otherwise draft | CAT(mail) + CORE send | core recipes make it independent of the connector (SEC-85); a draft-only binding drafts with the recipient-gate reason `draft_only`; a binding without drafts refuses with `gate_refused{reason:'draft_unavailable'}` instead of sending |
| 19 | fixed headers, CR/LF rejection, RFC 2047 | CORE (`protocols/mime`) | one composer for every provider |
| 20 | calendar gates, no ACTION:EMAIL | CAT(calendar) + CONN(caldav) | plus inspectors and snapshot-derived participants (SEC-86) |
| 21 | never permanently delete | CAT(mail) + CONN | no delete routes (SEC-109); UID EXPUNGE only in `protocols/imap` `move()` |
| 22 | optional daily caps | CORE | R: per scope, all-or-nothing |
| 23 | one egress module, pinned targets | CORE | R: targets from manifests and config (SEC-76, 77). *S4: still one module; a web tool's host is the owner's data (SEC-139 to SEC-141)* |
| 24 | never fetch content URLs | CORE | *F1: no content URL is fetched still. Workers AI is the one new outbound channel for mail text, used only when the owner turns AI checking on (SEC-132).* |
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
| 65 | DO storage bounds | CORE | plus bounds on `circuits` (256 rows), `links` (64 rows; 1 to 32 scopes each, stored sorted and de-duplicated) and `card_index2` (at most 64 distinct accounts, `icloud` not counted; rows per account are unbounded, as in today's index) from P3, and on `cursors` (5,000 rows of up to 64 KiB, about 320 MB worst case) and `grant_views` in the phases that ship their methods (D4c-contacts and D6); those two tables exist from v4 but are not swept or bounded before then *(2026-11-17: done for `cursors` in D6a, which ships its methods: 5,000 rows of up to 64 KiB, expired rows swept in the alarm 1,000 per run; `grant_views` is still to come, with D6b)* *(2026-11-18: S1a, which ships the methods of two more tables with no caller: `settings_revs` (the newest 200 revisions of up to 1 MiB, about 200 MiB worst case, SEC-116) and `sealed_secrets` (256 rows of up to 16 KiB, SEC-117))* |
| 66 | inert seams; no work at module load | CORE | the new hook `__setGatewayConfigForTest` is listed |
| 67 | work accounts read-only by construction | CORE | R: SEC-84, 95, 101 (structure driven by policy). *2026-11-18, S2: replaced by per-account switches, scopes that follow them at sign-in, and a per-call abilities pin; SEC-123* |
| 68 | client secrets read only in egress/secrets | CORE | R: `core/secrets.ts` and egress (SEC-99). *2026-11-18, S2: a client secret is a sealed panel secret, not a deployment secret; SEC-120* |
| 69 | sealed refresh tokens | CORE (`gateway/oauth/seal.ts`) | R: SEC-93; no legacy rows to preserve (decision 24) |
| 70 | linking requires the session that started it | AF | per account. *2026-11-18, S2: the state MAC also covers the app, the client id hash, the mode and the scope level, and there is no CSRF token on Finish; SEC-121* |
| 71 | a link is stored only within allowed scopes | AF + CORE | R: "granted scopes ⊆ the account's requested set" (SEC-101). *2026-11-18, S2: the granted scopes must reach the request and lie inside the known mail universe; known extras are stored and blocked per call; SEC-121* |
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

**Status notes after D4c-mail-1 (the first of the four D4c-mail steps; decisions 47, 48 and 50).** No requirement above is
weakened or renumbered. Two are touched outside the SEC-75..113 list below:

- **SEC-31 (allowlisted logging; canary).** The built-ins check writes one new line, through the allowlisted logger and
  with closed fields only: `{"level":"error","event":"internal_error","cid":…,"reason":"realm_tampered","count":N}`
  (the handle factory's variant adds `"connector":"<id>"` before `count`). `count` is the number of captured built-ins
  that changed; the line never names one or carries a value. The line is observation only: nothing is refused (decision
  48). `src/gateway/handles.ts` writes it (and, until D6c, `src/services/registry.ts`; since D6b the tool layer, `src/gateway/tools.ts`, writes the once-per-isolate observation); `test/unit/gateway/realm-observe.test.ts` pins
  its exact shape through the real logger.
- **SEC-66 (inert seams; no work at module load).** `src/core/intrinsics.ts` reads and records built-ins when it loads;
  that capture is deliberate (it must run before any other module), calls no random, crypto, timer or clock function,
  logs nothing, and `realmIntact()` never throws or logs (`test/unit/core/intrinsics.test.ts`).

**Status notes after D4c-mail-2 (the second of the four D4c-mail steps; decisions 47 and 50).** No requirement above is weakened
or renumbered. This is the first step in which the live iCloud mail tools run through the mail category, the
`icloud-mail` connector and the connector handles (C§20.1), with no change to any tool result, error, storage call,
wire byte or log line of today's paths. Five requirements outside the SEC-75..113 list are touched:

- **SEC-18 (send only to allowlisted recipients, otherwise draft).** The gate decision is made by the send operation
  (`src/categories/mail/ops/compose.ts`) over the call's policy, as before, and **again by the call context
  immediately before submission**: `ctx.send` (`src/gateway/call-context.ts`) re-runs `decideRecipientsFor` over the
  recorded recipients against the call's policy object as it is at that moment and submits only if it answers `send` for
  exactly those recipients. What is submitted is the core's private copy of a send-mode message composed in this call,
  once, to exactly the recorded recipients (SEC-85 below), and only in a call of the send tool (`mail_send`, the tool
  whose category hook declares its outbound kind as email) after the daily send cap was asked in that same call and
  allowed the submission. *Tests:* `test/unit/gateway/call-context.test.ts`, the
  unchanged `test/unit/mail/service.test.ts` and `send-recheck.test.ts`, the equivalence golden.
- **SEC-31 (allowlisted logging; canary).** New lines, all through the allowlisted logger with closed fields:
  connector output that fails its schema writes one `error` line `upstream` with `connector`, `tool`, `method`, `route`
  (the issue path, built from declared keys and indices only), `code` (the schema's issue code) and `reason`
  `connector_output_invalid`; a connector error outside the closed vocabulary writes one `internal_error` line with
  `reason` `connector_error` and `errName` one of the closed tokens `bridge_error`, `error`, `other`; a core session error
  that no longer matches what was recorded when it was raised (which the freeze of SEC-79's note makes impossible; the
  line stays as a second line), or whose detail the closed rules would change, writes `core_error_altered` or
  `core_error_detail_dropped`; a wiring failure writes `internal_error` with one of six closed reasons (C§20.5). No line
  carries a value, an id, a name or a message. The built-ins check of the handle factory (`realm_tampered` with a
  `connector` field) now runs at each new connector instance, on every iCloud mail call. The conformance kit checks after
  every case that no log line, console line or thrown error carries a canary string planted in the world.
- **SEC-60 (no moves into Drafts or Sent).** Kept through **role hints**. A container now carries `role` and
  `roleHints` (every other role the folder holds, the roles its `\Sent`, `\Drafts`, `\Trash`, `\Junk`, `\Archive` flags
  imply, and the roles its lower-cased name implies), and the category's tests read `{role} ∪ roleHints`
  (`isProtectedFolder`, `isTrashFolder`, `isDraftsFolder` in `src/categories/mail/hooks.ts`). *Test:*
  `test/unit/categories/mail/role-predicates.test.ts` compares them, and the update operation's own protection check,
  with a verbatim copy of today's functions over 24,000 seeded folder sets (names in mixed case and several scripts,
  `INBOX` spellings, nested names, special-use flags in any case, `\Noselect` folders, overrides that move roles onto
  other folders, onto each other and onto unlisted names) and every candidate destination; plus the unchanged
  `legacy-overrides.test.ts` (SEC-102).
- **SEC-63 (audit targets only from validated input).** New-form ids (`m2.…`, `f2.icloud.…`) are accepted on input and
  translated to the legacy form by the tool input schemas before the service, the idempotency fingerprint or the audit
  sees them, so audit targets are the legacy values they always were (C§20.7). *Tests:*
  `test/unit/gateway/ids.test.ts`, `test/unit/mcp/schemas.test.ts`, `test/unit/gateway/v2-replay.test.ts`.
- **SEC-66 (inert seams; no work at module load).** Loading the registry now builds the mail data model's schemas, CPU
  only (no I/O, clock or random value). The call context's test seam `__setMailConnectorsForTest` is inert outside test
  mode, in the guarded pattern of `src/app.ts`. Connector rule C14 (SEC-75) refuses module-scope state in connector code.

*Review of the D4c-mail-2 build.* Two independent reviews ran while the step was built: one of the connector trust
boundary, one of the equivalence of the moved logic and of the id decoder. Neither found a critical or high defect.
Their medium and low findings were fixed in the step: the closed connector error vocabulary bound to the declaration,
the write gate for write-declared methods, the re-run of the gate decision in `ctx.send`, the closed tokens in
connector-error log lines, the iCloud-only honouring of folder ids, connector rules C14 to C17, the conformance kit
building the connector through the production factory with the suite moved out of the category module (C§20.6, E11), and
a folder-listing cost in the connector that grew with the square of the number of folders and is now linear.

*Final review of D4c-mail-2 (2026-11-14).* Three independent reviewers checked the integrated step: the security of the
step as a whole; no behaviour change, with the rollback and the deploy tooling; and completeness, the documents and the
quality of the tests. All three recommended committing after a short list of fixes, and none found anything reachable in
the live deployment that weakens a protection or changes behaviour. The second reproduced every number of the
differential, confirmed that the 33 modules the frozen copy of the old service and the facade share are byte-identical
to commit 20dd784, ran 9,230 further comparisons under eight seeds the builders never used with no reachable divergence,
and probed 22 cases the generators do not produce. Fixed before commit (C§20.9 has the full record): errors the core
session raises are frozen when the session scope records them, so a connector cannot alter one after the sanitizer's
check (SEC-79 note); a connector's own error is never handed up, only a new error the core builds from the parsed
fields; submission is tied to the send tool and to an allowing send-cap answer in the same call (SEC-18 and SEC-85
notes); the differential pins minimums for successful outcomes (the normal budget grew from 1,996 to 2,040
comparisons); a reachability walk now covers the real iCloud connector inside the real `runMailCall`
(`test/unit/gateway/canary.test.ts`); the conformance tests state what each broken variant proves; rule C14 allows at
module scope only zod calls that build a schema (SEC-75 note); and the owner's checklist (DEPLOY.md section 20) now
covers many real messages and folder names, flags, Trash, removing a draft, a reply and a large message, and searches
for the mail service guard's `internal_error` line, whose `reason` is the mail tool's name.

*Not closed by D4c-mail-2* (each also in D§18, with the step that owes it):

- Errors raised by the connector **handles** (as opposed to the session) are not recognized as core-raised and reach
  the client as the bare `internal` error. Closing it needs the handles to record what they throw, as the session scope
  does. Unreachable with the real connector.
- A read-declared connector method running while a write-declared one is in flight cannot be told apart by the write
  gate (no async context in a Worker); the category never overlaps them.
- The limits of the static rules (SEC-75): a floating promise that uses a handle; a factory imported from another file of
  the connector's own or base directory, checked only where that file calls it at load; a scheduling name assembled at
  run time; state handed to another module's function. Of rule C14: `meta` reached through a local alias without a
  direct call; zod used inside a method, which is not held to the module-scope allowlists; the state a callback creates
  for itself on each call; and the over-reach of refusing the name `registry` for any identifier (accepted). The
  handles refusing use after the call ended, and the checked connector's copies, stand behind these; closing them for
  third-party code is the lock-down question (before third-party connectors).
- ~~The id decoder's callees in `src/protocols/imap/local-id.ts` and `src/core/ids.ts` use the live built-ins, not the
  captured ones.~~ *(2026-11-17: closed in D6a.)*
- ~~The per-method restriction of which `field` a connector may name is not enforced (any field of the closed list is
  accepted with `not_found` or `stale_id`).~~ *(2026-11-17: closed in D6a.)*
- ~~The contract's category log interface cannot express three send-path log lines (a level, an `upstream` field, a `code`
  field), so the compose operations take the service's logger and correlation id (`MailOpsTrace`): an open contract note
  for the authoring-kit phase.~~ *(2026-11-17: closed in D6a.)*
- In a read call, the single read retry also fires when a connector's output is invalid; the retry meets the same answer.
- The `icloud-mail` connector may still write the legacy folder cache (`mail:folders`) of the `icloud` account through
  the cache handle (the handle factory's table `LEGACY_CACHE_KEYS` in `src/gateway/handles.ts` allows that key for that
  connector), and an entry written that way would persist across a rollback for the lifetime the connector gave it (the
  handle accepts up to 86,400 seconds, a day; the core session writes it for 600). The real connector never uses the
  cache handle: the folder cache is written by the core session only, as before. To close: remove that key from the
  connector's legacy-key allowance, or cap the lifetime of a legacy key written through the handle at the session's 600
  seconds.
- On a generic IMAP server that lists `INBOX` in another spelling, the generic connector's container ids spell it `INBOX`
  (iCloud is unaffected; no binding uses the generic connector before P8). *(2026-12-31, S5a: provider accounts use it, so this now applies to such a server.)*
- `src/mail/session.ts` is no longer reachable from the entry module; it is kept, with its tests, until the tool-surface
  phase.
- One contract clause ("a next position only when the last UID is above 1") cannot be tested against a well-behaved
  server; the conformance cases are written against the IMAP world, and the HTTP providers need a world-agnostic subset
  (D4c-mail-3).
- The full differential needs about 3.5 GB in one process (the cause of the growth was not found), so it is run one seed
  per process; its totals test, which needs all six seeds in one process, was not executed on the 4 GB build machine.
- An update's first fatal error (returned as data) now passes the closed connector error vocabulary, so a fatal error
  raised by the core session inside an update whose code or reason lay outside that vocabulary would reach the client as
  the invalid-connector-output outcome (`upstream_unavailable{reason:'connector_output_invalid'}`) instead of its own
  code. That fails closed, and no such error is reachable inside an update: every code and reason the session raises
  there is in the vocabulary, and a test keeps the table complete by scanning the sources of the IMAP session, client
  and transport (`test/unit/categories/mail/dto.test.ts`, "every reason the IMAP session, client, transport and the HTTP
  handle raise inside a connector call is in the vocabulary (source scan)"). To close: let the category recognize a
  core-raised fatal error by identity, as the sanitizer does for thrown errors.
- A mailbox-role override (`MAILBOX_OVERRIDES`) whose folder name contains a lone surrogate was refused by the old code
  as invalid input for the folder; the new code ends such a call in the bare internal error. Unreachable while the
  overrides setting is empty, as shipped. To close: refuse such a name when the overrides are parsed.
- A declared configuration that bound the iCloud account to the generic IMAP connector (`imap`) instead of
  `icloud-mail` could fail closed at wiring, where the old code connected to the pinned iCloud hosts. Unreachable while
  the shipped configuration declares no accounts (`src/config/pyramid.config.ts`). To close: refuse such a binding in the
  configuration check, or make the generic connector accept the legacy account's hosts.
- Two calls running concurrently on one isolate are outside the differential, which runs one call at a time. A reviewer
  probed concurrent reads and writes: only the interleaving of storage calls differed. To close: a concurrent mode in the
  differential harness.
- The constant that bounds `STATUS` commands per folder listing (200) exists twice: `STATUS_MAX` exported by the facade
  (`src/mail/service.ts`) and a private constant of the IMAP connector (`src/connectors/imap/index.ts`, which may not
  import the service). Only a behavioural test ties them (`test/unit/mail/service.test.ts` at that bound). To close: one
  constant in a connector-safe module that both import.

*2026-11-14:* the first item above (errors raised by the connector handles) is closed for the HTTP path by D4c-mail-3
(SEC-79 note below, C§21.6), and the HTTP providers' world-agnostic conformance subset is built (C§21.7).

**Status notes after D4c-mail-3 ("linked mail, enforcing", the third of the four D4c-mail steps; decisions 47 and 50).** No
requirement above is weakened or renumbered. The two read-only linked work-mail accounts now run through the mail
category and the `graph-mail` and `gmail-mail` connectors, and **the request checker enforces** for Graph and Gmail: every
provider request is checked against the real declaration in the connector handle before the token vault is asked for a
token (C§21.1, C§21.2), and **each call may have at most a fixed number of requests accepted for sending** (the per-call
request ceiling, `limits.requestsPerCall`: 66 for `graph-mail`, 52 for `gmail-mail`, exactly the most the replaced code
could send in one tool call). The first request past it is refused with `internal{route_refused}`, handle rule
`requests_capped`, before any token is read, with one refusal line, and the refusal is passed to the error recorder like
every error the handle raises. It was added after the final review, whose probe showed a looping connector driving one
call into hundreds of token requests, refresh-token rotation writes and API requests; a request the checker refuses is
not counted, but it sends nothing, reads no token and stores nothing, and its log lines are capped (C§21.5). The field is
optional: the calendar and contacts steps must set it for their connectors. **None of it can be exercised on the live
deployment:** both work-mail switches are off in the shipped configuration and no work account may be linked, so every
statement below rests on tests. Outside the SEC-75..113 list:

- **SEC-23 (one egress module, pinned targets).** Unchanged and still the outer layer: every Graph and Gmail request
  still leaves through `src/core/egress.ts`'s linked fetch with its host table and path rule; the handle's check is an
  inner layer in front of it, and the observe decorator a third, silent one (it must log nothing for linked requests:
  `test/unit/gateway/linked-decorator.test.ts`).
- **SEC-31 (allowlisted logging; canary).** New and changed lines, all through the allowlisted logger with closed
  fields: the handle's refusal line for linked requests (`upstream`, level `warn`, `code` `route_refused` or
  `host_refused`, `reason` the checker's rule or, past the per-call request ceiling, `requests_capped`, `route` when
  declared); the per-request status line, now written by the
  core for the connector's `status` event and byte-identical to the token vault's old line; the Graph connector's `page`
  and `skip_malformed` lines (level `info`, closed reasons); and the existing connector-error, invalid-output and wiring
  lines, now also with `"connector":"graph-mail"` or `"gmail-mail"`. No line carries a value, an id, a path, a token or a
  message. The conformance kit's HTTP world plants canaries in provider answers and response headers, and a token in
  credential response headers, and checks after every case that none surfaces in a result, error, log line or console line (`mail.core.canary`,
  `mail.http.header-canary`, `mail.http.no-token`).
- **SEC-67 (work accounts read-only by construction).** Strengthened: besides the egress rule, the linked declarations
  hold read routes only, no `POST` compiles, the call is a read call of a binding that is not writable, and the checked
  connector exposes no write method (SEC-84 and SEC-109 notes below).
- **SEC-73 (linked content gets the same hygiene).** Unchanged in effect: the presenters (`src/categories/mail/present/
  graph.ts`, `gmail.ts`) build the results with today's functions on the same values (`parseMessage`,
  `extractAttachment`, `synthesizeAndParse`, `parseHeaderFields`), and are the only place a linked read builds untrusted
  text (SEC-111 note).

**Declared differences with a security aspect** (the full table is C§21.9; each is a class of the linked comparison,
matched by an exact rule):

- **Refused before the token.** A request the checker refuses (an id containing `%`, `\` or a control character, the ids
  `.` and `..`, an empty folder id, an over-long id or target, an id made only of slashes, an id decoding to a dot
  segment, to a segment that only looks like one (dot forms, dot leaders, fullwidth or ideographic dots, with spaces or
  a `;` parameter) or into a sibling route in any letter case, a bare Graph id that only looks like a dot segment such
  as `...` or `..;x`, a forged cursor whose page token the checker refuses; C§21.4) is answered with the internal error, reason
  `route_refused`, **always**, also where the old code would first have failed on the token (a token-endpoint error or
  the deadline) and reported that, and **no token request is made** for such a call. The old code sent these requests.
- **Stored token state after a failed call.** After a linked call that failed part-way, the old code may already have
  refreshed (and for Microsoft rotated and stored) a token for requests it sent after the failure; the new code sends
  none of those, so it has not, and the next call makes that refresh instead. Never more token work than before, only
  less, only after a failure; no client-visible change in the call itself. The refresh token stored after the new call
  is the newest one it was issued unless the store refused that rotation write; then it is stale, the old code could
  have repaired it through a later refresh in the same call for a request the new code does not send, and the next call
  can need the account to be linked again (C§21.9, the stale-token corner; owed before work mail is switched on).
- **Further walk requests after a bad paging link** (`D-R3`). Where the old code followed a Graph folder link as given
  and failed on it (it looped back to the same page until its 60 listing requests were spent, or its egress refused a
  link off the user's own mailbox path), the new code rebuilds the link or ends that level and may go on with the walk,
  sending requests, with their token work, that the old code never reached. Each is on a declared route, checked before
  any token, and within the per-call request ceiling.
- **The dangling vault work of `D-REFUSED`**, an exception to "the new code never sends a request the old code did not": when a request is
  refused while the vault is still resending an earlier request that failed with a 5xx or a 429, which side completes
  that resend depends on where an injected token fault falls, so the new side may complete a resend the old side could
  not, matched by a failed token request of the old side's (C§21.9). It adds no new kind of request: the resend is the
  vault's own single retry of a request the old code had already sent.

*Review of the D4c-mail-3 build* (2026-11-14). Three independent final reviewers checked the integrated step: one the
security of the enforcing path; one that no behaviour changes, together with the linked comparison's classifier, the
rollback and the deploy tooling; one completeness, the documents and the quality of the tests. All three recommended
committing after fixes, and none found anything reachable in the live system, or anything weaker than the old code with
the two real connectors. What they found, and what was done before commit: a hostile connector could loop requests and
force repeated token refreshes and rotation writes in one call (the per-call request ceiling was added, C§21.5); the
guard against ids that address a sibling route compared letter case exactly, and segments that only look like dot
segments were accepted (both tightened, C§21.4); several classifier rules of the comparison would have accepted real
regressions, and one difference was undeclared (the rules were tightened, each probe is kept as a test, the index-form
class and the stale-token corner were declared and the comparison re-run, C§21.8 and C§21.9; before the tightening the
second reviewer had reproduced every pinned number and run 2,211 further comparisons under four seeds the builders never
used, with zero unclassified); the promised exact import pins of the connector code files and the check of all old-code
traffic against the real checker were missing (both built); the deploy checklist's log table lacked the linked path's
core-error lines and its advice to roll back would not help when those lines can first appear (both corrected in
DEPLOY.md section 21); and several statements in the documents were stale (corrected). What the security reviewer
established, recorded here: every target the checker accepts also passes the egress layer's own check, so the egress
never refuses after a token was fetched; the widest reach of an accepted request is a `GET` under the user's own mail
folders and messages (Graph) or labels and messages (Gmail); three layers block writes (no write route compiles, the
handle refuses other methods, the egress sends only `GET`); and with work mail switched off no linked request, token
fetch or storage write can happen at all.

*Not closed by D4c-mail-3* (each also in D§18 under "Left by D4c-mail-3"; the items of "Not closed by D4c-mail-2" above
stay open unless marked):

- **Real provider data is unknown.** Whether real Graph ids ever contain a slash, a percent sign or a backslash, and what
  real Graph paging links look like, cannot be known without a live account, and none may be used. A real id with `%`
  or `\` would be refused with `route_refused`; a link with no usable token ends that folder level. To close: the owner's
  first linked session after the step that turns work mail back on (D8), with the log searches of DEPLOY.md section 21;
  that step's checklist should include it.
- **That step must plan to fix forward.** By the time work mail is switched on, a one-step rollback no longer returns to
  the old work-mail code (several deploys will lie between, and a later phase deletes the frozen copies), so a problem
  found then is answered by a fix deploy, usually to the connector's declaration or the connector, with work mail
  switched off again in the meantime if reads fail. Its checklist must name the searches for the first linked session
  (the refusal lines `route_refused`, `host_refused` and `requests_capped`; invalid connector output; connector errors;
  `core_error_altered` and `core_error_detail_dropped`; the `skip_malformed` and `page` lines) and state that real Graph
  ids and paging links have never been observed.
- **A refresh token left stale after a refused rotation write** (C§21.9, the stale-token corner): the next call can need
  the account to be linked again. To close, before work mail is switched on: the vault retries a refused rotation write,
  or carries the newest refresh token to the next call.
- **The per-call request ceiling is optional.** Only the two linked declarations set `limits.requestsPerCall`; the
  calendar and contacts steps must set it for their connectors.
- **The error-recording hook is passed on the linked path only.** The calendar and contacts steps must pass the hook and
  a recorder on their handle path, or errors raised by the handle there reach the client as the bare internal error.
- **The folder-listing routes' character classes were deliberately not narrowed** (the `folders` and `folder-children`
  routes keep Graph's own path characters). To close: narrow them once real Graph traffic has been observed.
- **Only the Graph presenter imports the category kit**; the Gmail presenter builds its untrusted text through shared
  helpers. To close: both presenters build untrusted text the same way.
- **Unused code.** `isLabelId` in `src/protocols/mailrest/gmail.ts` has no user under `src/`, and `src/linked/common.ts` (*2026-11-17, D6c: deleted*)
  has no importer. To close: remove them or give them their user.
- **"Clean logs before enforcing" (decision 41) is vacuous for Graph and Gmail.** Those logs have never carried
  work-mail traffic, because nothing has been linked since the request checker was deployed; decision 47 chose enforcing
  in this step knowing that. The day-later log check (done 2026-11-14, clean) covered calendar and contacts only.
- **`capabilities()` of a linked connector is never called** (no linked operation reads live capabilities, and the kit
  does not validate it).
- **Linked containers carry no role hints**, and Graph keeps the old rule that the last role found for a folder wins.
  Protection hints matter only for writes; to revisit when moves for work mail are designed (P9).
- **The linked comparison's limits.** Its worlds are constructed, not real provider behaviour: they do not generate a
  real oversized Graph body, header values near 2 MiB, concurrent tool calls on one isolate or the tool layer's choice of
  account; and it cannot see changes inside the 14 modules the frozen copies share with the facades (listed in
  `test/unit/linked/differential-harness.ts`), or what `content.ts` and `parse.ts` bring in (since D4c-mail-4 the
  three rendering modules; C§22.9).
- **Errors raised by the IMAP handles** stay unrecognized as core-raised (the error hook is passed on the HTTP path only).
- **Import placement.** The four imports of the call context's linked section sit at the start of that section rather
  than in the file's top import block (hoisted; no behaviour difference).

**Status notes after D4c-mail-4 ("unsubscribe and message bodies", the fourth D4c-mail step; decisions 49, 50 and 51).**
No requirement above is weakened or renumbered; two are added (SEC-114, SEC-115). Unlike the three earlier D4c-mail
steps, this one deliberately changes what a live tool returns: `mail_get` gains the `unsubscribe` field and renders
bodies under the new link, head-and-tail and body-choice rules, and reply and forward quoting follows them (C§22). **The
server never performs an unsubscribe and never fetches a link** (decision 49); nothing in this step makes a request of
any kind, and no request to iCloud, Graph or Gmail changed. Outside the SEC-75..115 list:

- **SEC-24 (never fetch content URLs).** Unchanged and now also stated for unsubscribe addresses: the new modules do no
  I/O, and the description tells the client that the server never opens or acts on them (SEC-114).
- **SEC-31 (allowlisted logging).** Unchanged: the new code logs nothing, the fallback of the link run to the mode with
  no notes included, so no new log line exists. A conversion that throws still yields empty text without a log line,
  as before this step.
- **SEC-36 (the result-size cap).** Strengthened for two cases: a head-and-tail body is re-cut around its note, so a cap
  can no longer silently drop the end of such a body and leave the note followed by a partial tail that looks like the
  end; and a body of at least 1,000 characters that fitted `maxChars` keeps its start, a middle note and its end when
  the cap must shorten it (C§22.4). The `unsubscribe` strings are never shortened; a result that still does not fit
  fails with `too_large`.
- **The outbound gate (SEC-85 and the recipient allowlist).** Unchanged. The `mail_get` description tells the client to
  unsubscribe by mail only with `mail_draft`, because a sender can name an allowlisted address as its unsubscribe
  address and `mail_send` to an allowlisted recipient goes out without a draft; the server does not enforce this, and a
  `mail_send` to an unsubscribe address passes the gate like any other send. The only change in outgoing mail is the
  quoted or forwarded original's text (C§22.7), and with it, possibly, the body's `Content-Transfer-Encoding`, still
  chosen from the text by the old rule.
- **SEC-73 (linked content gets the same hygiene).** Unchanged in effect: work-account messages go through the same
  `parseMessage` and the same rendering, and work-account provider snippets are neutralized like iCloud snippets.

*Not closed by D4c-mail-4* (each also in C§22.10 and in D§18 under "Left by D4c-mail-4"; the items of "Not closed by
D4c-mail-3" and "Not closed by D4c-mail-2" above stay open):

- **The client is told, not prevented.** The addresses are sender-supplied, and the client is told so. It is told to
  show an https address to the owner and never request it, and to unsubscribe by mail only from a mailto entry of the
  field with `mail_draft`, never `mail_send`; nothing stops a client from opening an https address with its own tools,
  from sending with `mail_send` (to an allowlisted address, that goes out without a draft), or from acting without the
  owner having asked. Inherent to decision 49, under which the server itself never acts on an address.
- **The note brackets outside body text.** Subjects, display names, filenames, and calendar and contact fields can still
  contain U+27EA and U+27EB, and look-alike brackets pass through everywhere, so a sender can write text that looks like
  a server note there. The description therefore lists the six notes as a closed set and says that everything else
  comes from the email; the structured signals (`truncated`, `originalChars`, `bodySource`) stay authoritative. No value
  of the `unsubscribe` field can carry the brackets: its addresses are printable ASCII and its mailto subject and body
  are neutralized like body text. To close, if needed: neutralize header values too.
- **Deceptive but valid https hosts** are kept in the field: syntax cannot decide trust.
- **A sender can label any link with an unsubscribe word** to have up to three addresses of up to 2,048 characters
  shown, and addresses that the plain part writes out are shown without that limit (up to 64 lookups); every address in
  mail is the sender's anyway, and the server opens none.
- **Notes can be suppressed.** An email whose visible HTML carries one of the link formatter's sentinel characters gets
  no link notes at all (fail-safe: no note is forged, but an omitted address then disappears without a note).
- **A failed conversion is silent:** an HTML email whose body comes back empty is the only sign.
- **The letter case of a mailto unsubscribe address is preserved nowhere**: the field lowercases it whole, as
  `mail_draft` and `mail_send` write every recipient, so a case-sensitive unsubscribe token may not work by mail.
  Owed: preserving it end to end, with the allowlist comparison staying case-insensitive (C§22.10).
- **A hostile email can force the mode without notes**, where an omitted address vanishes without a note.
- **Never checked against the owner's real newsletters,** and for work-account mail not before the first linked session
  after D8 (LIVE-TEST.md item 4.16 for iCloud).
- **The comparisons cannot see the new rendering rules**: the frozen copies import the tree's parser and HTML
  conversion, so both comparisons now test the old orchestration over the current rendering (C§22.9).

**Status notes after D4c-calendar (decision 41).** No requirement above is weakened or renumbered, and none is added. The
seven calendar tools run through the calendar category and the `icloud-calendar` connector with no change a client can
see apart from the refusals the enforcing checker and the stricter inspector now make where the old code sent the
request or body (a request built from a cached home of another path shape, a client id decoding to a path outside the
declared shapes or to a name a guard refuses, a calendar the server lists under a refused name, a write redirected to
another path, owner or service, a C1 control in the server's entity tag, and an event body the inspector refuses;
C§23.6, C§23.7), the request checker enforces for CalDAV, and SEC-76, SEC-86 and SEC-108 gain their CalDAV status below
(C§23). The build also took five decisions under earlier ones, to be told to the owner (GATEWAY-DESIGN Appendix A).
Outside the SEC-75..115 list:

- **SEC-20 (calendar gates, no `ACTION:EMAIL`).** The gates run in the category, unchanged and in the old order, and an
  edit still strips email alarms (`editEvent`); the `ics-participants` inspector now also refuses any outgoing body that
  carries one (`forbidden_field`).
- **SEC-23 (one egress module, pinned targets).** Unchanged as the outer layer. `src/core/egress.ts` gains one optional
  field, `DavHttpRequest.onRedirect`, called on each redirect hop after the pin re-validated it; it can only refuse a hop,
  and every caller that does not pass it behaves as before (`test/unit/core/egress-redirect-hook.test.ts`).
- **SEC-31 (allowlisted logging; canary).** New on the calendar path, all through the allowlisted logger with closed
  fields and no URL, path, address, tag or body: the handle's refusal line, `"event":"upstream"` with a declared calendar
  `route`, a `code` (`route_refused`, `host_refused`, `snapshot_missing`, `backup_missing`, `gate_missing`,
  `inspector_refused`, `gate_refused`, or `upstream_unavailable` for a refused redirect hop) and the rule as `reason`, at
  most one per route and rule and 16 per call, then one `log_capped` line; the checked connector's `connector_error`,
  `connector_output_invalid`, `core_error_altered` and `core_error_detail_dropped` lines and the wiring's `internal_error`
  line, as on the mail path, now naming `icloud-calendar`. The old `href_skipped` line is rendered by the core from a
  connector event, byte for byte as before. A refusal of the participants inspector names no address. The calendar
  conformance case `cal.canary` checks, for the flows it runs, that no upstream data (calendar names, event text and paths,
  entity tags, response headers, cached values) and no credential reaches a log line, an attempted connector log event,
  the console, or an error the connector throws.
- **SEC-42 (shared-calendar refusal).** `checkCalendarWrite` runs in the category, unchanged, on the probed collection.
  For an update, a delete or a response the write is bound by the handle to the snapshot on item, owner, host, collection
  and raw path, and the collection rule ties that snapshot to the probed collection (C§23.4). **A create is bound to
  nothing the core recorded**: the route check confines it to the declared shape, the inspector checks its participants,
  and the category checks that the address it returns is the chosen calendar's path, UID and `.ics`, but whether the
  calendar is shared or read-only rests on the connector's own answer to the probe. So the rule holds for the product's
  connector and is not enforced against hostile connector code (below).
- **SEC-47 (backup before overwrite or delete).** Served by SEC-108, now live for CalDAV: the backup body is the
  core-recorded reading, and the mark is set only after the backup write resolved.
- **SEC-59 (recurrence guard).** Unchanged code, now called by the category operations; connectors import no iCalendar
  code, so no connector can influence the guard.
- **SEC-66 (inert seams; no work at module load).** The new test hook `__setCalendarConnectorsForTest` is inert outside
  test mode, like the mail one. Loading the registry now also builds the calendar data model's schemas and the two CalDAV
  connectors, CPU only.
- **SEC-79 (output re-validation).** Every calendar connector result is parsed by the calendar method table's schemas
  before category code sees it (C§23.2); a connector's own error is rebuilt from the closed calendar vocabulary (C§23.3).

*Not closed by D4c-calendar* (each also in C§23.13 and in D§18 under "Left by D4c-calendar"; the items of "Not closed by
D4c-mail-4", "Not closed by D4c-mail-3" and "Not closed by D4c-mail-2" above stay open):

- **A create is bound to nothing the core recorded.** The shared-calendar and read-only decision for a create rests on the
  connector's own answer to the probe (SEC-42 above): it holds for the product's connector and is not enforced against
  hostile connector code. To close before any third-party calendar connector can be registered: bind a create to a
  core-recorded probe.
- **The participants inspector's stated limits** (C§23.6; the header of `src/categories/calendar/inspect.ts` is the full
  list). For a reader that splits lines at a character other than LF: a hidden `ACTION:EMAIL` in a foreign stored event
  is not refused (only an event written by someone else can have that shape, and harm needs a server that both splits at
  the break and executes an email alarm without an attendee); a hidden END, which is allowed on purpose because it cannot
  move a line into an alarm or another event, can leave such a reader an event without organizer, or without organizer
  and attendees, so that a scheduling server could send cancellations to people who were already attendees (nobody new
  is reached); an address split by a second kind of break passes; relative principal paths, group prefixes outside the
  name class and schemes outside the list (`mailto:`, `urn:`, `http:`, `https:`, `tel:`, `sip:`, `sips:`) pass; a reader
  that treats a no-break space as a fold is not read; only the letter `i` has look-alikes (U+0130, U+0131). Addresses
  inside the parameters of visible lines (`EMAIL`, `SENT-BY`, `DELEGATED-TO`, `DELEGATED-FROM`, `MEMBER`) are not checked;
  scheduling messages go to `ORGANIZER` and `ATTENDEE` values. A response may change anything but the participants and
  their statuses (recurrence, sequence, method, status); its messages can still reach only the snapshot's participants.
  A co-invitee's status can be swapped between occurrences of a series when that co-invitee held both statuses somewhere
  in the snapshot (the respond rule compares each status with the set of statuses the participant carried anywhere in the
  reading, not occurrence by occurrence). In an update or respond call a connector could delete the backed-up event
  instead of overwriting it: the delete route carries no inspector (the binding and the backup still apply). **The
  inspector's time budget is no CPU defence:** it is measured after the inspector returns; what bounds the work is that
  its own scanning is linear in its input and that no line over 100 parameters is ever shown to the iCalendar library,
  whose cost grows with parameters times line length (the most the cap admits was measured at tens of milliseconds at
  8 MiB). Deliberate over-refusals: a hidden `Attendee:` line whose text holds a scheme word such as `hotel:`, and a break
  inside the parameters of a hidden participant line, are refused.
- **The `stripEmailAlarms` skip bug** in the shared `ical-map.ts` (it skips the alarm after each one it removes). The
  inspector refuses what it leaves (`forbidden_field`), so no email alarm is sent, but an update, response or
  one-occurrence deletion of a stored event with two adjacent EMAIL alarms is refused until the helper is fixed.
- **A connector can cause one skipped-entries warn line per response it received** (bounded by the per-call request
  ceiling), with a count of its choosing and no call id.
- **Enforcement consequences** (C§23.7). A cached calendar home of another path shape is refused and not dropped, so
  every calendar call that reads it fails until the cache entry expires, 24 hours (the old code dropped it on the server's
  not-found answer and discovered again; the remedy is a rollback; owed). One calendar whose name the checker refuses (a
  dot-named one, one with an encoded control character, or a guard-refused name) makes every event listing fail; calendar
  paths are assigned by the server or the owner, not by event content. An event whose file name the guards refuse is still
  listed but cannot be read, updated or deleted: the read is refused before any quota charge or backup.
- **The legacy spellings' residual risk.** A server that reads stray bytes leniently can merge two segments, or see an
  empty one, and so resolve another resource inside the same calendar home; a decoder that trusts announced lengths can
  compute another ASCII character, a control character included, from three lead-byte sequences. What is guaranteed: no
  accepted path holds an encoded separator, dot or control character, or an overlong form; no reading finds a `/` or `\`
  that was not written, nor a `.` or `..` segment; and the write binding compares the raw request path of an overwrite, so
  two spellings never bind as one. The old client sent exactly these bytes to the same server.
- **Contacts are still observed, not enforced**: every CardDAV request still goes out after the observe decorator's
  check, with no handle, snapshot binding or `vcard-contact` inspector (D4c-contacts). *(2026-11-17: closed by
  D4c-contacts; see the status note after SEC-77 and "Not closed by D4c-contacts" below.)*
- **Never exercised on the live deployment:** `calendar_respond`, a real send, a message over 4 MiB, and linked work
  accounts (LIVE-TEST.md). `calendar_respond` runs through the same snapshot, binding, backup and inspector as the update.
  No conformance case records a response decision: the respond rule is proven by the inspector's unit tests and by the
  comparison.
- **The mailto address-case limit from the mail step** (C§22.10): the owner chose later, with other mail work.
- **Refusing `*` before the quota** (left by D4c-0a) stays open: the connector and the handle refuse it before the wire,
  after the quota and the backup.
- **The backup's account** is not recorded (SEC-96): every calendar write is the legacy account's.
- **No capability check** runs for an edit of one occurrence or a response; both declared connectors carry both
  capabilities. The checks are owed before a calendar connector without those capabilities is registered.
- **Older than this step, unchanged and recorded here:** one event whose address exceeds the id limit makes a whole
  listing fail (whether a sender can cause such an address through an invitation is unknown); dot look-alike characters
  in valid UTF-8 escapes are accepted on every calendar route; a read redirected to the contacts host is fetched with the
  owner's credentials before the client rejects the answer (a foreign host is refused before any fetch).

*Not closed by D4c-contacts* (each also in C§24.8 and in D§18 under "Left by D4c-contacts"; the items above stay open,
except the one marked closed):

- **The inspector's stated limit** (C§24.3): FN, N, NICKNAME and ORG are not inspected (the old code rewrites N and ORG
  on a foreign card and drops duplicate FN or NICKNAME lines behind an empty first one, so no byte rule holds); the
  category's add-only code and its tests protect them. There are no hidden-line rules, because a contact write sends
  nothing to anyone and every later reader parses the card with the same parser. On a card the gateway created only the
  provenance rule applies.
- **The provenance marker is still the old one**: a create writes `X-ICLOUD-MCP-BRIDGE:1`, not `X-PYRAMID-CREATED:1`,
  which moves to the tool-surface step (SEC-113). Both are recognized forever, so nothing weakens. *(2026-11-17: closed by D6b:
  a create writes `X-PYRAMID-CREATED:1`.)* Likewise the quota-order and cached-home items below are closed by D6b (C§26.7).
- **The refused request shapes** (C§24.4): a card the server lists under a refused name appears in `contacts_search`
  (the checker inspects the multiget's target, not the hrefs in its body) but cannot be read, updated or deleted; a
  cached home of another path shape fails every call that reads it for up to 24 hours (shared with calendar, owed).
- **The quota is charged before the etag comparison** (build decision 3). (A C1 control in an entity tag cannot reach a
  contacts write: the client's tag argument rejects it and the DAV client drops a server tag that holds one.)
- **The legacy spellings' residual risk** (above) holds for CardDAV paths as well; the guards are the same.
- **The generic `carddav` connector is bound to nothing** (P8).
- **Closed:** "Contacts are still observed, not enforced" (above).

*Closed by D6a* (built 2026-11-17, not yet deployed; C§25; nothing a caller sees changes):

- **Cursor storage bounds and sweep (SEC-65, SEC-89).** `cursors` holds at most 5,000 rows of at most 64 KiB, with a fixed
  1 hour lifetime; the alarm deletes expired rows, at most 1,000 per run. `cursorTake` returns `null` for an absent,
  expired or foreign (other grant, tool or query hash) handle without telling them apart, and does not consume the row. No
  code calls either method yet (a scan rule fails if one does). `grant_views` is still not bounded or swept (D6b).
- **The id decoders** (`src/core/ids.ts`, `src/protocols/imap/local-id.ts`) use the captured built-ins (C§25.2).
- **Per-method error fields** (C§25.4): an error naming a field its method does not list becomes the bare `internal` error
  with one `connector_error` line; a malformed `errorFields` declaration fails the Worker's load.
- **The category log interface** (C§25.3): category operations log through `ToolLog.line` with closed sets of upstreams,
  decisions and reasons; the three `*OpsTrace` types are gone and the log lines are byte-identical.

*Closed by D6b* (built 2026-11-17, not yet deployed; C§26; the visible tool-surface step, proven by the comparisons on two sides,
the 35 recorded calls and the tests named at each requirement):

- **SEC-65 (bounds).** `grant_views` is bounded and swept: 16 KiB per view, 8 rows per grant and 1,024 in all (oldest evicted),
  rows unused for 400 days deleted in `alarm()` (at most 1,000 per run). The methods have no caller until D7a (a scan rule). `cursors`
  now has its first writer, bounded as in D6a.
- **SEC-80, 81, 82** (`unit/gateway/resolve.test.ts`, `unit/mcp/scope-matrix.test.ts`, `unit/mcp/server.test.ts`): cross-account
  references, unknown-equals-invisible accounts and the static, grant-independent `tools/list` are built; every refusal happens before
  idempotency, quota, lease or egress. **Live, every grant is a v1 grant that sees everything**, so the filtering is exercised by
  synthetic grants only until D7a (SEC-81 completes there).
- **SEC-87** (`unit/gateway/fanout.test.ts`): cap (8), 4 at a time, deadlines (one target: the call's own; several:
  `min(deadline − 5 s, admitted + 45 s)`), a 100,000-character item budget shared between several sources (a hostile source is
  cut and marked `truncated`), the all-failed rule, merge on server-received time. **One target has no item budget** (its own
  caps apply), and the per-source deadline does not yet reach sources served through the legacy seam (several accounts only).
- **SEC-88** (`unit/gateway/labels.test.ts`): `account`, `tags` and `sources` are set by the core from the binding; a connector
  DTO carrying `account` is refused.
- **SEC-89** (`unit/gateway/cursors.test.ts`): `p2.` cursors bound to grant, tool, query and account set, one hour, refused with
  `invalid_input{field:'cursor'}` in one answer for absent, expired, foreign, changed or altered; reading does not consume.
- **SEC-96** (`unit/mcp/audit.test.ts`): idempotency keys `tool:key` for `icloud`, `tool:<account>:key` otherwise; the audit row
  passes the account; a refused write, `stale_id` included, leaves its row.
- **SEC-97** (`unit/gateway/resolve.test.ts`, `tool-contract-mail.test.ts`): an `f2.` id is matched exactly against the listing
  and never read as a role; a move resolves against a fresh listing; protected-folder rules apply to the resolved container.
- **SEC-107** (`unit/gateway/ids.test.ts`): old ids and `p1.` cursors answer `stale_id{legacy_format}` before the schema;
  `translateStoredV1` maps only to `icloud`.
- **SEC-113** (`unit/categories/contacts/*`, `tool-contract-contacts.test.ts`): a created contact carries `X-PYRAMID-CREATED:1`;
  both markers are recognised forever.

*Not closed by D6b* (each also in C§26.9 and in D§18 under "Left by D6b"):

- **A cap at a single scope that is not the account** (for example one global cap shared by several accounts) is still
  enforced per account. Not reachable with the shipped configuration (no caps); to be fixed before declared multi-account
  configurations are used (P8). *(2026-12-31, S5a: fixed; SEC-163.)*
- **Mail entries are not parameterised by account**: a second iCloud mail account is not supported. A write to a work account
  is `disabled` (no write operation).
- **`account_info` does not filter configuration problems by grant** and neither tool reports `relink_required` or
  `insufficient_scope`; both matter only once grants narrow (D7a).
- **The per-source deadline and abort do not reach sources served through the legacy seam** (several accounts only; one
  account behaves as before). The seam goes in D6c.
- **No expansion budget is shared across several calendar accounts.**
- **`grantViewGet` refreshes the row's time**, so a read keeps a row alive; the retention numbers are a guess until the P7 design.
- **The server instructions no longer say that a `mail_send` draft is expected behaviour** (the tool description says the email
  is saved as a draft and the result says so).

*D6c (2026-11-17, C§27; nothing a caller sees changes).* The old-versus-new comparisons, the facades and the service registry named in the earlier sections of this document no longer exist; those proofs stay as history and are reproducible by checking out commit `29cac29`. The recorded-call replay (`test/unit/gateway/equivalence.test.ts`), the per-tool contract tests and the tests against the frozen copies under `test/oracle/` protect those areas now. The "legacy seam" of the item above is gone (the tool layer reaches entries through `ToolCall.entry(group)`); the frozen copies, `src/mail/session.ts` and the types in `src/core/services.ts` are owed to a later test-only step (D6d, D§18). The "no importer" finding about `src/linked/common.ts` are closed by the deletion.

*S1a (2026-11-18, C§28; the first step of Run 2, D§20; nothing a Claude client sees changes).* Built: schema v6 with `settings_revs` and `sealed_secrets` and ten storage methods that **nothing calls** (a scan rule with an empty
allow-list), and the owner panel as four pages that only read (SEC-116 to SEC-118; SEC-65 gains the bounds of the two tables). **Not built, and not rules of the running system:** the settings document and its validation, sealing a secret,
every writer of either table, the passkey step-up, sign-in for Google and Microsoft accounts and every protection D§20.3 plans for them; those take the next free SEC numbers when their steps are built. *Not closed by S1a:*
a concurrent sign-in for one account can pass an identity check done before the link write (only the owner can cause it, and only once sign-in exists); the Activity filter reaches the newest 500 audit rows only; the Security page does not guard its
KV reads, so a KV outage is an error page there; when the health read fails the Overview counts the accounts whose status is "unavailable" as needing attention. *(2026-11-18, S2 gives S1a's methods their callers; see the next block. "Nothing calls them" and "the Activity filter reaches the newest 500 rows" were true of S1a; the second is still true.)*

*S2 (2026-11-18, C§29; the second step of Run 2).* Built: the stored settings document and its validation, sealing and opening panel secrets, the writers of both tables, the passkey step-up, sign-in for Google and Microsoft accounts and the REST mail writes (SEC-119 to SEC-123; SEC-67, 68, 70, 71, 84, 93, 94, 95, 101, 102, 109 and 110 amended). **S1a's ten methods now have callers, and each name is pinned to exactly these files by `test/security/source-scan.test.ts`** (a scan of every `src/` file in every spelling; each allowed file must really be a caller; each definition file keeps one occurrence per name; `linkRotate` and `linkPut` are pinned too):

| Method | May be named only in |
|---|---|
| `settingsGet` | `src/settings/store.ts` (`loadSettings`; the request boundary and the panel call that, never the method) |
| `settingsApply`, `secretPut`, `secretDelete` | `src/settings/store.ts` (`applyChange`, and the forget-unused-secrets action) |
| `settingsHistory` | `src/auth/owner.ts` (the change log) |
| `settingsRevision` | `src/auth/owner.ts` (a revision's difference and undo) and `src/settings/store.ts` (the undo plan) |
| `secretList` (names and dates, never a value) | `src/auth/link-account.ts` (sign-in start), `src/auth/owner.ts` (the apps and account pages) and `src/settings/store.ts` |
| `secretGet` | `src/core/secrets.ts` only (`appClientSecret`) |
| `accountPurge` | `src/auth/owner.ts` only (the account clean-up) |
| `linkScopesSet`, `linkRotate` | `src/gateway/oauth/access.ts` only (the vault, after a refresh) |
| `linkPut` | `src/auth/link-account.ts` only |
| `auditQuery` (added by S3; schema unchanged) | `src/auth/owner.ts` only (the Activity page's paged read, called through `stateCall`; it falls back to `listAudit` while the object runs older code) |

Around them: `appClientSecret` is named only in `src/core/egress.ts`, `sealPanelSecret` only in `src/settings/store.ts`, `applyChange`, `forgetUnusedSecrets` and `revokeStoredLink` only in `src/auth/owner.ts`, `openRestVault` only in `src/gateway/call-context.ts` and `openRestMailVault` only in `src/categories/mail/entry.ts`; the tool, category, connector and protocol layers import neither the settings store nor its planner (the request boundary's `loadSettings` is the one exemption); nothing outside `src/auth/` imports the step-up module (the store's `verifyStepUp` and `StepUpProof` the one exemption); `src/gateway/rest-send.ts` is imported only by the call context. S1a's "no caller" rule is retired. *Not closed by S2:* the list of C§29.13 (a first sign-in can bind the mailbox of whoever completes it; two concurrent finishes, the last wins; a refused grant is not revoked at Google; the classifier errs toward the passkey), the Activity filter's 500 rows, and the unconfirmed provider behaviours.

*S3 (2026-11-18, C§30; the third step of Run 2; review fixes 2026-12-30).* Built: the `tools` settings section and its owner-text screen, the tool surface (renamed, re-described and hidden built-ins, preset tools), the paged audit read, the quota-key families of the web-tool and mail-filter steps with no writer, and the rollback guard for the mail filter (SEC-124 to SEC-128; SEC-82 and SEC-119 amended, SEC-16 kept). **One Durable Object method is added, `auditQuery`, with no schema change; the table above names its one caller.** New scan rules (`test/security/source-scan.test.ts`, each with its own allow-list or import boundary): `auditQuery` only in `src/auth/owner.ts` and once in each definition file; the `web-calls`, `web-minute`, `mf-classify`, `mf-withheld` and `mf-test` key names and their `WEB_` and `MF_` identifiers and prefixes only in the two definition files, **with empty allow-lists**; `src/gateway/surface.ts` imports from `src/settings/` only `tools-doc.ts`; nothing outside `src/auth/` imports `src/auth/tools-form.ts`; nothing outside `src/auth/` and `src/settings/` imports the planner. Every S2 rule is kept unchanged. *Not closed by S3:* the list of C§30.13 (a tool name can spell an instruction; a preset's fixed values appear in results; the screen's look-alike table is partial; a name collision with a built-in added later makes the section unreadable; a running conversation keeps its old tools; the key scan rules are lexical).

*F1 (C§31; the mail filter, after S3).* Built: the `mailFilter` settings section and its passkey rule, one enforcement point around the mail connector, the optional read `describe`, the model call to Workers AI with its cache and budget, and the panel page (SEC-129 to SEC-138; SEC-24, SEC-122, SEC-127 and SEC-128 amended, SEC-119 extended by SEC-133; SEC-82 kept, `tools/list` is unchanged). **No Durable Object method is added and no schema changes.** New scan rules (`test/security/source-scan.test.ts`): the Workers AI binding and its `run`; the raw checked connector in the call context; `describe`; the imports of the filter and of its planner; no log line or `console` in the filter outside `enforce.ts`; the `mf-` keys are now written by `src/gateway/mail-filter/verdicts.ts` alone. *Not closed by F1:* residual risks 19 onward.

*S4 (C§32; web tools, after F1).* Built: the `web` settings section and its passkey rule, a second egress for the owner's web tools with their sealed keys, the run path with its limits, idempotency and audit row, and the Web tools page with a test box (SEC-139 to SEC-152; SEC-23 amended, SEC-119 extended by SEC-151). **No Durable Object method is added, no schema changes, and with no web tool switched on the tool list is unchanged.** The new scan rules are listed in SEC-150; the `web-` keys are now written by `src/gateway/web-tools/run.ts` alone. *Not closed by S4:* residual risks 48 onward.

*S5a (C§33; accounts at other providers, after S4).* Built: the `providers` settings section and its passkey rule, sealed account passwords, a login object that decides host and password together in the egress, one Config per account, the panel pages and the connection check (SEC-153 to SEC-168; SEC-23, SEC-77 and SEC-117 amended, SEC-119 extended by SEC-167, SEC-129 extended by SEC-159). Shared daily limits are charged once for all accounts, which closes D6b's "a cap at a single scope that is not the account". **No Durable Object method is added and no schema changes.** New scan rules are listed in SEC-165. *Not closed by S5a:* residual risks 57 onward.

*S5b (C§34; settings download and restore and the iCloud settings on the panel, after S5a; the last step of Run 2).* Built: the `basics` settings section and its passkey rule, the settings file and the restore as one planned change with its check page, the Settings page, the boxes on the iCloud page and its connection check (SEC-169 to SEC-183; SEC-119 extended by SEC-174 and the table after SEC-183). **No Durable Object method is added and no schema changes.** New scan rules: `settingsFileMark` has one caller, `src/auth/owner.ts`. *Not closed by S5b:* residual risks 72 onward.

---

## 3. SEC-75..183: new requirements

Each requirement lists the phase whose exit criteria include it. SEC-114 and SEC-115 were added with D4c-mail-4
(decision 49). SEC-116 to SEC-118 were added with S1a (Run 2, D§20; decisions 66, 71, 75, 76 and 77). **SEC-119 to SEC-123 were added with S2** (panel settings, sealed panel secrets,
sign-in, the break-glass variable, REST writes; decisions 80 to 99). The numbers SEC-113 and SEC-114 are taken (SEC-113 contact provenance, SEC-114 the unsubscribe field), which is why the S2
build plan's own numbering (SEC-113 to SEC-117) was moved up to these. **SEC-124 to SEC-128 were added with S3** (owner text, presets and hidden or renamed tools, the `tools` section's integrity, panel reads and keys with no caller, the rollback guard for a later mail filter; decisions 100 to 121); the later Run 2 requirements (the mail filter, web tools, owner-configured hosts) take the next free numbers, from SEC-129, when their steps are built. **SEC-129 to SEC-138 were added with F1**, the mail filter (decisions 122 to 144); web tools and owner-configured hosts take numbers from SEC-139. **SEC-139 to SEC-152 were added with S4**, web tools (decisions 145 to 167). **SEC-153 to SEC-168 were added with S5a**, accounts at other providers and the iCloud password on the panel (decisions 168 to 191). **SEC-169 to SEC-183 were added with S5b**, settings download and restore and the iCloud settings on the panel (decisions 192 to 215).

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
only in its definition (`src/mcp/server.ts`) and the tool files (`src/gateway/tools.ts` and `src/mcp/tools/account.ts`; *2026-11-17, D6c: the old `src/mcp/tools/{calendar,contacts,mail}.ts` are deleted*),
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
`src/connectors/` (the set of rules is `connectorRulesAll`, C0–C13; C0–C17 since D4c-mail-2, see the status note after
this list). One existing rule was widened: **C2 now bans the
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

*Status after D4c-mail-2 (the first real connector code; `test/security/scan-lib.ts` `connectorStateRules`,
`connector-rules.test.ts`).* The two IMAP connectors (`src/connectors/imap/index.ts`, `src/connectors/icloud-mail/index.ts`)
are the first connector code the rules scan, and they pass every rule. An independent review fed the rules hostile
snippets that C0 to C13 accepted although the design forbids them (a module-level `let`, or a module-level map filled
inside `create`; work scheduled after the method returned; an accessor made through a property-descriptor map; a write
into a shared built-in through `super`), and four rules were added; `connectorRulesAll` is now **C0 to C17**:

- **C14, no module-scope state.** At module scope only imports, types, function declarations and `const` bound to a
  primitive, a function, a zod schema or a kit definition (`defineConnector`, `defineConnectorDecl`); no `let` or `var`,
  array or object literal, `new`, regular-expression literal or other call, and no other module-level statement. Inside
  the schema and definer arguments nothing runs at module load except zod, and a factory whose body is one return of an
  object of functions. Nothing writes into a module-scope binding, also through aliases, containers or returned
  functions. A zod call at module scope is allowed only if it **builds a schema**: from the zod import, a factory on the
  pinned list `ZOD_SCHEMA_FACTORIES` (or a member of its `iso` and `coerce` namespaces, `ZOD_SCHEMA_NAMESPACES`), a
  call, then only methods on the pinned list `ZOD_SCHEMA_METHODS`, each followed by a call. Registries, `config`,
  `locales`, `lazy`, `function`, `instanceof`, `parse`, `meta` and `register` are on neither list (the lists in
  `test/security/scan-lib.ts` say why each name is left out). A `default`, `prefault` or `catch` value must be a
  primitive or a function, and `describe` takes primitives only. Separately, anywhere in a connector file, the name
  `registry` (in any spelling), `meta` called with data, and the zod namespace used as a value or reached through its
  `core`, `locales` or `util` namespaces are refused; `register` counts as a mutating, storing call in rule C11.
- **C15, nothing scheduled beyond the call.** No timers, `queueMicrotask`, `WeakRef`, `FinalizationRegistry`, message
  channels, event listeners, `AbortSignal`, `Atomics` or `waitUntil`.
- **C16, no accessor by any route.** `Object.create` only with one argument, never aliased or destructured; the other
  routes are closed by C2, C4, C11, C13 and C17.
- **C17, no `class` and no `super`.**

Each rule has precision tests (must-flag and must-not-flag fixtures, the must-not-flag ones held to all of C0 to C17).
**What static rules cannot see:** a floating promise that uses a handle after its method returned (the handles refusing
use after the call ended stand behind it); a factory imported from another file of the connector's own or base
directory, checked only where that file calls it at module load; a scheduling name assembled at run time; and state
handed to another module's function. Of C14 in particular: `meta` reached through a local alias without a direct call;
zod used inside a method, which is not held to the module-scope allowlists; the state a callback creates for itself on
each call; and the name `registry` is refused for any identifier, a local variable or a property included (an
over-reach, accepted). The pinned list of connector-safe protocol modules gains
`src/protocols/imap/local-id.ts` (pure, value-imports only base64url and the INBOX rule).

*Status after D4c-mail-3 (2026-11-14).* The two linked connectors (`src/connectors/graph-mail/index.ts`,
`src/connectors/gmail-mail/index.ts`) are scanned by the same rules, C0 to C17, unchanged (no rule was relaxed for them),
and pass. Because C14 forbids module-scope tables and regular-expression literals, and C1 lets a connector
value-import only the kit, the pinned connector-safe protocol modules and zod (so not `src/core/crypto`, whose base64url
decode Gmail needs), the pure provider helpers moved into two new connector-safe modules,
`src/protocols/mailrest/graph.ts` and `src/protocols/mailrest/gmail.ts`, which value-import only `src/core/crypto` (its
base64url codecs; the platform `crypto` object stays banned in connector files by C2) and, for Gmail, `./common`; their
module scope holds frozen constants and private patterns only, and every export is a function, a primitive or
deep-frozen data (`test/security/connector-exports.test.ts`). The pinned list of connector-safe protocol modules gains
both (`test/security/connector-rules.test.ts`), and `test/unit/connectors/manifest-scan.test.ts` pins the connector code
files at exactly the four `index.ts` files. Since the final review, `test/security/connector-rules.test.ts` also pins the
**exact import list** of each of those four files, name by name, value and type imports apart, and shows a doctored list
of each rejected; every value name the linked connectors take from the shared helper modules builds requests, reads
provider JSON, checks validity, decodes bytes or filters headers for the raw or rebuilt form (or is `mapLimit`), and none
builds a client result, so no connector imports a presentation helper.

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

*Status after D4c-mail-3 (2026-11-14; enforcing for Graph and Gmail).* **Enforced now for every Graph and Gmail request
of the four mail read tools** (C§21.2): each exists only as a connector's `h.http` call, and the handle sends only the
outputs of the checker compiled from the real `graph-mail` or `gmail-mail` declaration, checking **before** the
concurrency slot, the deadline, the token vault and the egress. A refused request fetches no token and sends nothing;
the client gets `internal` with reason `route_refused` or `host_refused`, and one closed warn line is logged. Both
bearer endpoints list no caller header, so none can be sent; no body is accepted on their `GET` routes. **Findings R1
and R3 are decided:** an uppercase `%2F` is accepted only inside the six declared Graph id captures, with four guards
(an id of slashes only, a decoded dot segment, a decoded segment that only looks like a dot segment, a decoded path that
addresses another route of the endpoint in any ASCII letter case; the last two tightened after the final review), and on
those six captures a bare id that only looks like a dot segment (such as `...` or `..;x`) is refused too; never
lowercase `%2f`, `%2E`, `%5C` or `%25`, never on Gmail or DAV routes (C§21.4); a Graph folder listing's next page is
rebuilt from the link's token on our own base path and the server's link is never sent as given (C§21.9, `D-R3`).
**Redirects** are unchanged for linked requests: never followed (a 3xx is the egress's `redirect_rejected`, which reaches
the client by identity; conformance case `mail.http.redirect`). **Response size and time:** each route's response limit
equals today's per-call value (2 MiB for JSON, 4 MiB for Graph's raw message, 6 MiB for Gmail's raw and full forms),
the per-request timeout is the declaration's, bounded by the time left, a passed deadline or an aborted call signal
refuses before sending, and an oversized answer is `too_large` (conformance cases `mail.http.oversized`,
`mail.http.slow-deadline`). At most 7 Graph and 5 Gmail requests are in flight per call, today's fan-out, and at most
66 Graph and 52 Gmail requests are accepted for sending per call, the most the replaced code could send; the next is
refused before any token (`requests_capped`, C§21.5).
*Tests:* `test/unit/gateway/route-corpus.test.ts` section F (the 27 recorded linked requests and the fixture-world
traffic through the real handle, byte-identical; the exhaustive id alphabet; the multi-character hazards; the
negatives, where nothing reaches the transport), `routes.test.ts`, `manifest-compile.test.ts`,
`test/unit/gateway/linked-call.test.ts`, `linked-decorator.test.ts` (the observe decorator writes nothing for linked
requests, and a refused request never reaches it), the HTTP conformance cases (C§21.7) and the linked comparison
(C§21.8). **Remains:** enforcement for CalDAV (D4c-calendar) and CardDAV (D4c-contacts); findings R2, R4 and R5; and
nothing about real provider data can be confirmed before a work account is linked again (D8).

*Status after D4c-calendar (2026-11-16; enforcing for CalDAV).* **Enforced now for every CalDAV request of the seven
calendar tools** (C§23.7): each exists only as a connector's `h.http` call on the `icloud-calendar` connector, and the
handle sends only the outputs of the checker compiled from the real declaration, checking before the concurrency slot,
the deadline and the DAV transport. A refused request never leaves, no credential is attached and the circuit is not
consulted; the client gets `internal` with reason `route_refused` or `host_refused`, and one closed warn line is logged
(at most one per route and rule, 16 per call). Discovered partition hosts are admitted by the declared host pattern and
every final address is re-validated; the egress pin stays the outer layer. **Findings R2, R4 and R5 are decided for
CalDAV:** the three legacy spellings are accepted for calendar requests only, through a core-only checker option that only
the calendar call entry turns on (never the observe decorator, unreachable from a connector; *since D4c-contacts the
contacts call entry turns it on too, for CardDAV, see the status after D4c-calendar*), behind
guards under which no accepted path holds an encoded separator, dot or control character, or an overlong form, and no
reading of it, lenient or not, finds a `/` or `\` that was not written, nor a `.` or `..` segment (what the guards do not
guarantee is under "Not closed by D4c-calendar"); an `if-match` holding a C1 control is refused. **Five request shapes
the old code sent are now refused** (C§23.7): a request built from a cached home of another path shape, a client id
decoding to a path outside the declared shapes or to a name a guard refuses, a write redirected to another path, owner or
service, a calendar the server itself lists under a refused name (the whole event listing fails), and a C1 control
character in the server's entity tag passed back on an update. **Redirects:** each hop of a redirected write is re-checked
against the route and the snapshot binding (item, owner and fixed path segments), without host equality or raw-path
equality; reads follow redirects as before. At most one request
is in flight and at most 1,000 are accepted per call. *Tests:* `test/unit/gateway/routes-dav-spellings.test.ts`,
`calendar-decorator.test.ts`, `handles-snapshot.test.ts`, `calendar-call.test.ts`, the calendar conformance cases
(C§23.8) and the calendar comparison (C§23.9). **Remains:** enforcement for CardDAV (D4c-contacts) and the findings there.

*Status after D4c-contacts (2026-11-17; enforcing for CardDAV).* **Enforced now for every CardDAV request of the four
contacts tools** (C§24.4), in the same way as for CalDAV: each exists only as a connector's `h.http` call on the
`icloud-contacts` connector, checked by the handle before the concurrency slot, the deadline and the transport; a refusal
is `internal` with reason `route_refused` or `host_refused` and the same closed warn line. The retained live logs of
2026-11-11 to 2026-11-17 show 23 contacts calls, all ok, and no would-refuse line. **Findings R2, R4 and R5 are decided
for CardDAV** exactly as for CalDAV: the contacts call entry also turns on the core-only legacy option (still never the
observe decorator, unreachable from a connector), behind the same guards. **Write binding:** `card-put` and `card-delete`
are bound to the snapshot recorded in the call (item, owner, host, collection, raw path, strong entity tag, `*` refused,
backup taken first); a create uses `If-None-Match: *` and the category checks the created path equals book + UID +
`.vcf`; the edited and backed-up body is the core-recorded snapshot, never a connector return; each hop of a redirected
write is re-checked. **The `vcard-contact` inspector** (SEC-46, SEC-113; C§24.3) refuses an update body that is not an
editable card, whose provenance lines differ from the snapshot's, or (on a card the gateway did not create) that drops or
changes an email, phone, URL, address, IMPP or UID line; it is deliberately minimal and does not inspect FN, N, NICKNAME
or ORG. **Request shapes the old code sent that are now refused:** a cached home of another path shape, an id that
decodes to a path outside the declared shapes or to a guarded name, a write redirected elsewhere, a write read without an
entity tag (`etag_missing`), and more than 1,000 requests in one call (a C1 control in an entity tag, refused for
calendar, cannot reach a contacts write, and the comparison's class for it stays at zero). At most two
requests are in flight. *Tests:* `contacts-decorator.test.ts`, `contacts-call.test.ts`, `routes-dav-spellings.test.ts`,
`handles-snapshot.test.ts`, the contacts conformance cases and the contacts comparison (C§24.5). This closes the
"Remains" of the D4c-mail-3 and D4c-calendar status notes above and the CardDAV halves of the snapshot-binding and
redirect items under SEC-86 and SEC-108; **what remains** is "Not closed by D4c-contacts".

**SEC-77. Owner-configured hosts (P4c for manifest hosts and host patterns, which SEC-98 builds on; P8 for hosts
from config).** Every host from config, from a manifest, or matched by a manifest pattern
(including DAV hrefs and redirect targets) is a lowercase DNS name passing `HOSTNAME_RE` (`src/core/config.ts:206`), with no IP
literal, userinfo or port; is refused as an IP literal when its last label is a number in any form the URL parser
accepts (all digits, covering decimal and octal, or `0x`-prefixed hexadecimal, including bare `0x`), and whenever the URL
parser's canonical hostname differs from the configured string; is not `PUBLIC_HOSTNAME` or under it; and is not `localhost`, `*.local`, `*.internal`,
`*.arpa` or `*.workers.dev`. Ports are fixed: HTTPS 443; IMAP 993 over TLS; SMTP 465 over TLS, or 587 with mandatory
STARTTLS and a pinned `expectedServerHostname` *(2026-12-31, S5a: STARTTLS is now called with no option, and the certificate is checked against the host connected to; SEC-154)*; a port setting must be in the manifest's allowed list. *Test:*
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

*Status after D4c-mail-2 (the handles on the live path).* **Enforced now on every iCloud mail call:** the connector
receives only the frozen handles (`createConnectorHandles`, one instance per attempt), the IMAP login is still the core
session's (`withImapSession`, before any connector exists), and no secret, token, storage stub or dependency record is
reachable from what the connector holds. The handle factory's built-ins check runs at each new instance, so from this
step a built-in replaced during the work of an isolate is reported on the next mail call (SEC-31 note above). Handles,
the session scope, the checked connector and the call context all end with the attempt, in a `finally`: every later use
is `internal{session_closed}` (`test/unit/gateway/session-scope.test.ts`, `call-context.test.ts`; the conformance kit
checks after every case that every instance it built was ended and no handle was used afterwards). The `secret` handle
and the HTTP handle's live use are unchanged (D4c-mail-3 for HTTP).

*Status after D4c-mail-3 (2026-11-14; tokens on the linked path).* **Enforced for every linked mail call:** the
`graph-mail` and `gmail-mail` connectors receive only the frozen handles, whose bearer transport is the token vault's raw
`request`, and **never see a token**: the vault attaches it, refreshes it on a 401 and retries one transient failure,
and the handle hands back the response headers lowercased with `www-authenticate` and `set-cookie` removed. The host
comes from the declaration (the bound checker's entry host), never from the connector. **A refused request fetches no
token:** the checker runs before the vault is called, so a request no declared route accepts causes no token read, no
refresh and no rotation; neither does a request past the per-call request ceiling (`requests_capped`, C§21.5), so a
connector that loops cannot drive one call into repeated refreshes and rotation writes. Everything ends with the call:
the handles refuse afterwards, queued requests are refused and the connector's signal is aborted, so no new request goes
out after a call has failed (C§21.9, `D-DANGLE`); the token vault's own work already in flight (its resend after a
server error, a refresh with its rotation write) still finishes. *Tests:*
`test/unit/gateway/linked-call.test.ts`, the conformance cases `mail.http.no-token` (no credential header reaches the
connector, and a token planted in one is in no result, log line or error), `mail.http.nothing-after-failure` and
`mail.core.canary`, `linked-decorator.test.ts` (a refused request reaches neither the token endpoint nor the egress), and
the last `describe` of `test/unit/gateway/canary.test.ts`, a reachability walk over the two **real** linked connectors
inside the real `runLinkedMailCall`, over the real token vault and egress: from what each connector is given, holds and
receives, no core object (the dependencies, environment, state, egress, logger, the vault the facade opened and its raw
request, the checked connectors, the registry's tables), no class instance and no credential (access or refresh token,
client secret, sealing key, sealed value) is reachable, and everything is frozen; the category's values share nothing
with the connector side; an error the vault raised arrives as that very object, frozen; afterwards every retained
handle and method refuses and nothing more reaches the vault, a token endpoint or the server. Then hostile bearer
requests sent by a stub connector through the same entry point are each refused with the checker's error before the
vault's request runs: no token fetched, nothing sent.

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

*Status after D4c-mail-2.* **Enforced on every iCloud mail call.** Every connector result is parsed by its schema in the
mail module's method table (`MAIL_CONNECTOR_METHODS`) inside the checked connector (`checkedMailConnector`,
`src/gateway/call-context.ts`), and **only the parse output** reaches category code. Each schema first copies its input
through own property descriptors with the captured built-ins (plain objects and genuine arrays only; an accessor,
function, symbol, bigint, non-finite number, class instance, map, date, look-alike byte array, `__proto__` key, cycle or
nesting deeper than 16 is refused), so no getter, `then`, iterator, conversion or serialization hook of a connector's
value runs; unknown keys are refused with a fixed message and the path only; the output is a fresh copy all the way down.
Every cap is today's bound on the value (C§20.2). A result that does not parse is
`upstream_unavailable{reason:'connector_output_invalid'}` with one log line naming the connector, the method, the issue
path and the issue code, never a value. **Connector errors and hints** are held to a closed vocabulary
(`MAIL_CONNECTOR_ERROR_CODES`, `MAIL_CONNECTOR_ERRORS`, `MAIL_CONNECTOR_OAUTH_CODES`, `MAIL_LINKED_ERRORS` in
`src/categories/mail/dto.ts`), for a thrown error and for the first fatal error an `update` returns as data alike: a
closed code, only that code's detail keys and reasons, and a hint only from a linked provider, with its own code and
reason, for an OAuth declaration of that provider (none for the IMAP connectors; the mail service's own hints are never
a connector's). A connector's own error within that vocabulary is **never handed up itself**: the operation receives a
new error the core builds from the parsed code and detail fields, so nothing the connector later does to the error it
threw changes anything. Anything else is the bare `internal` error. Errors the core session raised inside the call are
recognized by identity, and **frozen when the session scope records them**, before any connector code receives them:
the error object and its detail all the way down (never what a `cause` holds). Such an error then passes up as the same
object, and no later write by a connector can change what the operation, the service, the log lines or the client see;
the comparison with the record and the rebuild from it stay as a second line (C§20.5). Only the core emits ids: a message id is `m1.` followed by the
connector's local id, built by the presenter. *Tests:* `test/unit/categories/mail/dto.test.ts`,
`test/unit/gateway/call-context.test.ts`, the connector tests and the conformance kit (every raw result parsed with the
category's schema after every case). **Remains:** ~~the per-method restriction of which `field` a connector may name~~ *(built in D6a, C§25.4)*; the
HTTP connectors (D4c-mail-3).

*Status after D4c-mail-3 (2026-11-14; the linked connectors, and errors from below them).* **Enforced on every linked
mail call:** the linked connectors' results pass the same checked connector and the same schemas, with the linked
amendments (A-M9 to A-M13, C§21.3): the two `linked` forms of a `get` result, the raised container-name cap. A value the
model refuses is `connector_output_invalid` (C§21.9, `D-OUTPUT-INVALID`: for example a label count above the largest safe
integer, which the old code passed through). The two connectors' own errors lie in the
closed vocabulary bound to their declaration, which gained `graph_malformed` and `gmail_malformed`, each only for its own
provider. **Errors raised below the connector** (by the token vault and its refresh, the egress and the handle itself)
are recorded and **frozen at the moment they are raised** by the call's recorder (`httpCoreErrors`, C§21.6) and pass
the sanitizer by identity, so the client sees exactly today's error with its hint; a hint is kept only when the recorder
vouches for the object **and** the hint is one of the vault's closed texts (`VAULT_HINTS`), and two hyphenated
token-answer reasons are admitted for `too_large` only. A connector cannot forge that record (it is keyed by the object's
identity, never a property). This closes, for the HTTP path, the item left open by D4c-mail-2. *Tests:*
`test/unit/gateway/linked-call.test.ts` (each error driven through the real path and compared with the frozen copies of
the old services), `linked-errors-scan.test.ts` (every `BridgeError` the vault, the providers and sealing modules, the
egress's linked fetch and the handle's HTTP path construct comes out as the very object with no log line; the hints found
are exactly `VAULT_HINTS`), `test/unit/categories/mail/dto.test.ts`, the HTTP conformance cases (without the recorder the
three by-identity cases fail, C§21.7). **Remains:** the IMAP handles' own errors are still not recorded.

**SEC-80. Cross-account writes (P6).** Writes obey W1–W5 (D§9.8). A referenced id from another account gives
`invalid_input{reason:'cross_account_reference'}` before idempotency, quota, connector or egress. *Test:*
`unit/gateway/resolve.test.ts`; e2e.

**SEC-81. Every account reference is authorized (P6, completed in P7).** Every selector, id, cursor and container
reference is authorized against the grant's visible bindings before any DO lease, quota or egress. An unknown account
and an invisible one get identical answers. *Test:* `unit/gateway/resolve.test.ts`; a proof-of-concept test in the
style of `test/review/*`.

**SEC-82. Listing and static shape (P6; amended by S3, decisions 67 and 100 to 121).** A tool is listed iff at least one visible binding has its op enabled after
policy. *(Until S3 the rule went on: "Tool schemas and descriptions never contain account ids, labels or tags and are byte-identical across configs
and grants.")* **Since S3 `tools/list` and the server instructions are a pure function of three things: the code version, the settings revision in force (its validated `tools` section, or that section's fail-closed default, which hides every tool; the rest of the settings only through which tools are available) and the grant.** A built-in the owner hid is not listed; a preset is listed only when its base's condition holds, every account it fixes is still visible to the grant and its fixed selectors leave a target. **Text the code writes** (built-in descriptions and titles, the fixed sentences, the instructions, schema descriptions) **never contains an account id, label or tag and never a preset's fixed value**; **owner text** (a description, a tool or preset name) **appears only as SEC-124 allows**, and the instructions reflect it only through the rename substitution. Built-in input schemas never change; a preset's schema is its base's with the fixed and removed keys taken out. **With no `tools` section stored, the output is byte-identical to the previous step apart from declared changes** (S3's one: the words `app_credentials_rejected, ` in the `accounts_list` description). *Test:* `unit/mcp/server.test.ts` over config × grant combinations; `unit/mcp/tools-list-pin.test.ts` (S2's checksums on both protocol paths stay, and the S3 list minus the declared insertion equals S2's), `unit/gateway/surface.test.ts` (the identity, the snapshots per customisation, no account and no fixed value in any sentence), `unit/mcp/server-s3.test.ts`, `unit/gateway/preset-property.test.ts` (the listing rule against an independent statement of it).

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

*Amended by S2 (2026-11-18; decisions 65, 86, 88, 98).* Google and Microsoft accounts are **no longer read-only by construction**: each has per-account switches (on, read, write, send, read-only, draft-only), the sign-in requests the scopes the switches need (read-only means read scopes only), and a binding that is not writable still has no write route, no send recipe and no write ability at the egress, **per call** (SEC-123). Draft-only is **structural at Microsoft when it is on at sign-in** (no `Mail.Send` is requested, so the token cannot send) and **enforced by the gateway at Google**, whose `gmail.modify` includes sending; at both, a send ability the stored scopes cannot submit is dropped, which makes the call draft-only. The rule's text above stays the rule for every binding that is read-only at any level or lacks the write op.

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

*Status after D4c-mail-2 (write access inside a call).* **Enforced on every iCloud mail call:** a read call opens a read
session and no write session can be had in it (`internal{read_session}`, from the handles and again from the session
scope); in a write call, **a write session, and every write command of one already handed out, is available only while a
connector method declared with a write op is in flight**: the checked connector holds the session scope's write gate
open from that method's start until its promise has settled, and the scope refuses otherwise. So a read-declared method
cannot write, even in a write call, before the category's protection, capability and quota checks. A method whose op the
call does not allow is refused before the connector runs, and every call-context member that writes, sends or charges
refuses in a read call. *Tests:* `test/unit/gateway/session-scope.test.ts`, `call-context.test.ts`, the conformance case
`mail.read-methods-read-sessions`. **Remains:** a read-declared method running while a write-declared one is in flight
cannot be told apart (the category never overlaps them).

*Status after D4c-mail-3 (2026-11-14; read-only for linked accounts).* **Structural for every linked mail call:** the
linked call is a **read** call of a binding that is **not writable** (`runLinkedMailCall`); the linked declarations hold
`GET` read routes only, no `POST` compiles and a bearer endpoint can list no precondition header, so no write route can
exist; the connectors implement only the four read methods, and the checked connector refuses a write method in a read
call (`internal{read_session}`) before the connector runs. The write tools still accept iCloud ids only. *Tests:*
`test/unit/gateway/registry.test.ts` (the two linked declarations declare no write or send op), `manifest-scan.test.ts`
(SEC-109), `call-context.test.ts` (the checked connector's refusal of a write method in a read call), the conformance case
`mail.core.read-methods-no-writes`.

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

*Status after D4c-mail-2 (what is sent is what was gated).* **Enforced on every iCloud mail send.** `ctx.compose` keeps a
private copy of every message composed in the call (one uuid and one clock reading per call). Submission belongs to
**the send tool** alone, the tool whose category hook declares its outbound kind as email (`mailHooks.outbound` in
`src/categories/mail/hooks.ts`: for mail exactly `mail_send`): in any other call, `ctx.outbound`, a send-mode
`ctx.compose` and `ctx.send` refuse with `internal{gate_mismatch}` before anything is drawn, stored or sent. `ctx.send`
refuses with `internal{gate_mismatch}`, before any connection and with no storage call, unless the call is the send
tool's, the daily send cap was asked through `quotaAllows('send', …)` in that same call and allowed a submission not
yet used (each allowed unit permits one submission; with no cap configured the send is counted and allowed, as
before), the bytes equal a **send-mode** message
composed in this call and not submitted before (so each message is submitted at most once), an `email` decision is
recorded, and its recipients equal that message's envelope recipients exactly (length, order and spelling); then,
immediately before submission, it re-runs the gate decision over those recipients against the call's policy object and
submits only if the answer is `send` for exactly them (SEC-18 note above). The submitted bytes are the core's private
copy, to exactly the recorded recipients, through the binding's recipe (`smtp`). `ctx.claimOnce` claims only the
Message-ID of a message submitted in the call, and `ctx.releaseOnce` frees a claim at most once per successful claim.
*Tests:* `test/unit/gateway/call-context.test.ts` (bytes not composed in the call, draft-mode bytes, bytes changed after
compose, no decision recorded, a decision for other recipients, a subset, a superset, another order or another case:
each refused before any SMTP connect; a decided send is submitted at most once; a message composed to a recipient the
allowlist does not hold, decided and sent, is refused by the re-check; `outbound`, send-mode `compose` and `send` in a
`mail_update` or `mail_draft` call, a send-tool call that never asked the send cap, one whose cap answered no, and one
relying on an earlier call's answer: each refused with no SMTP connection), the unchanged `test/unit/mail/send-recheck.test.ts` and `service.test.ts`, the
golden `mail.send` scenario.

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

*Status after D4c-calendar (2026-11-16; CalDAV).* **Built and live for CalDAV:** the `ics-participants` inspector and its
parser (`src/categories/calendar/inspect.ts`, registered in `INSPECTORS`; C§23.6), snapshot recording, and the binding the
D4c-0 review owed: the recorded snapshot holds the host, the raw collection path (which includes the principal segment)
and the raw path, and every overwrite and delete is refused unless its decoded item and owner, its own host, its raw
collection and its raw path equal the snapshot's (C§23.5). A create is not bound to a recording (see "Not closed by
D4c-calendar"). The participants and the owning calendar of an update, delete or response come
from the core-recorded GET, never from a connector's return value, and the operation ties the snapshot to the probed
calendar (the collection rule, C§23.4). Before a calendar write leaves, the outgoing body is read by the real parser and
by a strict scanner that must agree; an organizer or attendee outside a top-level event is refused, an email alarm is
refused, in write mode every participant must be in the recorded decision's allowed set or be one of the owner's
addresses, and in respond mode the organizers and the attendees must each equal the snapshot's and every participant
other than the owner must keep a status it already had; a refusal echoes no address. **The inspector is stricter than
the old code** in the shapes C§23.6 lists (a hidden BEGIN; a hidden participant line that carries an address, on the plain
and the fold reading; a line over 100 parameters; a bad property or component name; a grouped participant; a participant
outside a direct event; an email alarm the old stripping left in): the old code wrote such bodies and they are now refused
before they are sent. A hidden END is allowed on purpose (C§23.6 gives the argument and its limit). *Corrections to the text above*,
both kept unchanged from before the step (C§23.10, C§23.12): an event with no organizer other than the owner, or no owner
attendee, gives `not_found{reason:'not_invited'}`, not `gate_refused`; and a response to an event with a co-invitee the
gate does not allow **is** refused, because rule 3 runs over the existing participants before the response rule, so the
respond rule of the inspector never meets such a body. *Tests:* `test/unit/categories/calendar/inspect.test.ts`,
`test/unit/gateway/handles-snapshot.test.ts` (another item, owner, host or collection refused), the conformance cases
`cal.refuse.*` (C§23.8) and `test/unit/gateway/inspector-names.test.ts`; the respond rule is proven by the inspector's unit
tests and the comparison, not by a conformance case. **Remains:** the inspector's known limits and the create's binding
("Not closed by D4c-calendar"); Google and Graph (P9).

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
state and 5,000 rows. A cursor of another grant or query gives `invalid_input{field:'cursor'}`. *(2026-11-17: the storage half, `cursorPut` and `cursorTake` with the bounds and the sweep, is built in D6a with no caller; the `invalid_input{cursor}` mapping comes with the first callers in D6b.)* *(2026-11-17: built in D6b, see "Closed by D6b".)* *Test:*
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
the template and the `s1.` prefix stay as above.) *Test:* `unit/gateway/oauth/seal.test.ts`. *Amended by S2 (2026-11-18; decision 82):* the vault's links use the AAD **`link3:<account>:<provider>:<appId>:<clientIdHash>`**, and the sealed plaintext holds the identity pin as well as the refresh token (`{"v":1,"sub":…,"rt":…}`); `link2` and the token seal stay in the code, unchanged and unused by the vault, and a `link2` value never opens as a `link3` one. The salt, the template and the `s1.` form are pinned as before; panel secrets use the new purpose `app-secret-v1` (SEC-120).

**SEC-94. Config validation (P1, P8).** Config problems fail closed as in D§7.3 and never echo values. A duplicate
account id removes both entries. An undeclared tag is an error, never a new tag. A secret name must match the pattern,
name a non-empty string in `env`, and not be a binding name, a var name or a reserved secret. At runtime the reserved
names are constant lists (binding names, every recognized configuration variable, the two reserved secrets), because
the loader cannot read `wrangler.jsonc`. A config issue never carries a configured value, and carries `account` only
when the id itself is valid. A config-supplied key is only ever looked up as an own property (`constructor` and
`__proto__` are ordinary unknown names), and a value that is not a plain object fails closed for its position. *Test:* `unit/config/load.test.ts`; `security/config.test.ts`, which compares the constant
lists with `wrangler.jsonc` and checks the shipped config. *Amended by S2 (2026-11-18):* the stored settings document is validated by the **same validator and policy parser** as the file (the panel's accounts, apps, iCloud switches and policy go through `buildGatewayConfig`; a problem fails closed the same way and never echoes a value), plus the settings validator's per-section rule (SEC-119): an unreadable section takes its fail-closed default and one issue naming the section; a panel id that collides with a deployment one is dropped (`panel_id_conflict`).

**SEC-95. Work-mail writes (P9).** A write or send on an OAuth mail binding needs the binding's `ops.write`/`ops.send`,
no `readOnly` at any level, and a link whose stored scopes include that op's scopes. Write routes and the send recipe
are exposed for that binding only. *Test:* `unit/gateway/oauth/scopes.test.ts`; linked e2e. *Built by S2 (2026-11-18; SEC-123):* the vault's scope floor (read always, write when the call may write, submission for a send) and the per-call abilities at the egress implement this rule; a send ability the stored scopes cannot submit is dropped and the send becomes a draft.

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

*Status after D4c-calendar.* The calendar call context writes the backup row exactly as before (`{cid, kind: 'event',
target, op, body}`, the client's `e1.` id as target), with no account: every calendar write is the legacy account's, for
which `accountArg` adds nothing. **Remains:** passing the account when a calendar write can be another account's (P6).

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

*Status after D4c-mail-2.* **Built.** The call-scoped session: every mail call opens one IMAP session of its kind where
the service opened it before, and the connector's every `h.imap(kind, fn)` reaches that session through a fresh frozen
facade; the session scope refuses a write session in a read call and, in a write call, outside a write-declared
connector method (SEC-84 note above), and refuses every method of a handed-out session once the call has ended. The mail
conformance suite (C§20.6) runs against both IMAP connectors over the real client, session and handles; its case
`mail.update.read-call` calls the connector the manifest creates in a read call and finds `update` and `saveDraft`
refused with `internal{read_session}` before any `SELECT`, `STORE` or `APPEND` reaches the wire. The IMAP commands of
the mail tools are now issued by the connector (`src/connectors/imap/index.ts`) through the handles, and the connector
never holds the client. *Tests:* `test/unit/gateway/session-scope.test.ts`, `test/unit/connectors/imap.test.ts`,
`icloud-mail.test.ts`.

**SEC-101. Link scopes (P8).** A link is per account. Requested scopes are the union over the account's OAuth bindings
of read, write-if-writable and send-if-sendable scopes. Every refresh passes the explicit scope list. A binding whose
stored scopes do not cover an op's scopes refuses that op with `disabled{reason:'insufficient_scope'}`. A link whose
stored scopes exceed the requested set is refused, its sealed token deleted, and it is revoked at the provider where an
endpoint exists. *Test:* `unit/gateway/oauth/scopes.test.ts`. *Amended by S2 (2026-11-18; decisions 69, 87, 98; SEC-121):* the sentence about a link whose stored scopes exceed the requested set no longer holds as written. A granted scope **outside the known mail universe** still refuses the sign-in and is never stored. A **known** extra (for example `Mail.Send` re-reported from an earlier consent, or write scope on a read-only sign-in) is **accepted, stored and reported** (`signInAllowsMore`, the panel's warning), **not deleted**, and held to the switches by the per-call abilities pin and the handles' routes (SEC-123); the owner may sign in again read-only. The requested set is per account (its switches at sign-in), and a refresh that reports fewer mail scopes narrows the stored ones (`linkScopesSet`, one-way).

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
*Amended by S2 (2026-11-18; decision 80):* the layer still restricts iCloud, and the panel's iCloud switches, like every panel value, can **only restrict** (a meet with the deployment). The two list variables are now **optional ceilings over the panel's lists**: `OUTBOUND_ALLOWLIST` and `CALENDAR_WRITE_SHARED`, present (even empty: nobody, no calendar), intersect the panel's list; **absent, the panel list alone applies, and an absent allowlist means nobody** (the earlier "absent means the owner's own address" is gone). `CAP_*` and `LIMIT_*` keep restricting every account, Google and Microsoft accounts included; the removed Google and Microsoft variables (`CAP_M365_MAIL_READ`, `CAP_GMAIL_MAIL_READ`, `M365_*`, `GMAIL_*`) no longer exist.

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
*(2026-11-17: built for both, C§23.5, C§24.2.)*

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
use this same `sameEtagVersion`, not a string comparison, and must still refuse `*`. *(2026-11-17: built for CalDAV in
D4c-calendar and for CardDAV in D4c-contacts, C§23.5, C§24.2.)*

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

*Status after D4c-calendar (2026-11-16; CalDAV).* **The recording side is built and live for CalDAV** (C§23.4, C§23.5). The
handle records the snapshot of a 2xx `event-get` response in a per-call writer (`createCallState`), with the request's
own host, raw collection and raw path besides item, owner, status, tag and parsed participants, and the exact body text.
`ctx.backup(op)` of the calendar call context stores **that** text as the backup, after checking that the path decoded
from the client's event id equals the snapshot's raw path; **the order is the rule**: the text is read, the backup write
is awaited, and only once it has resolved is the reading marked backed up, so a failed write leaves it unmarked and a
snapshot recorded while the write was in flight is not marked. A re-read inherits the mark only when it is the same reading
(same item, owner, host, collection and a present, equal tag); any other recording clears it, and recording never sets
it. Every overwrite and delete is sent only if bound to the snapshot on item, owner, host and collection
(`snapshot_missing`, `snapshot_item`, `snapshot_owner`, `snapshot_host`, `snapshot_collection`, and on an overwrite
`snapshot_path`: the raw request path must equal the snapshot's, so two spellings of one name never bind as one), and backed up
(`backup_missing`); on a `'match'` route the `if-match` must name the snapshot's version by `sameEtagVersion`
(`snapshot_etag`) and a trimmed `*` is refused (`if_match_wildcard`), which closes the remainder of D4c-0 and D4c-0a above.
Each hop of a redirected write is re-checked against the route and the binding (`redirect_refused`). *Tests:*
`test/unit/gateway/handles-snapshot.test.ts`, `handles.test.ts` (its snapshot fixtures now carry the request's tag, host
and collection), `test/unit/gateway/calendar-call.test.ts` (the backup order and its refusals), the conformance cases
`cal.refuse.no-backup`, `cal.refuse.other-tag`, `cal.refuse.other-host`, `cal.refuse.other-collection-spelling`,
`cal.redirect.partition` and `cal.redirect.other-path`. **Remains:** CardDAV (D4c-contacts); refusing `*` before the
quota (left by D4c-0a; the connector and the handle refuse it before the wire). *(2026-11-17: built for CardDAV in
D4c-contacts with the same rules; its conformance cases are `con.refuse.no-backup`, `con.refuse.no-snapshot`,
`con.refuse.other-item-or-tag`, `con.redirect.partition` and `con.redirect.other-path`, C§24.2. The quota still comes
first.)*

**SEC-109. Manifest scan (P4c).** No registered manifest declares a route reaching sending, permanent deletion,
mailbox settings, rules or filters, forwarding, delegation, send-as, calendar ACLs or settings, or subscriptions (the
path list in D§6.2). *Test:* `unit/connectors/manifest-scan.test.ts`. *Amended by S2 (2026-11-18; SEC-123):* the Graph and Gmail declarations now **contain write routes**: exactly Graph draft-create, message-move and message-flags, and Gmail message-modify, message-trash and draft-create, each class `write`, each with a fixed body kind and a mandatory inspector. **No send endpoint is a connector route** (a send is a core recipe the egress pins separately), and no declaration has a PUT, a DELETE, a `/sendMail` or `/upload/` path, an `untrash` or any other route the scan forbids; the scan still passes over every declaration, and the checker's rule that a bearer PUT or DELETE never compiles is its structural half.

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

*Status after D4c-mail-3 (2026-11-14).* The scan still passes over all eight declarations. The Graph and Gmail
declarations, now enforced, are unchanged in kind: read routes only, no write, send, move, draft, delete or settings
route. What changed in them is the six Graph id routes' `encodedSlash` captures and wider first character (C§21.4) and the
request ceilings (C§21.5): the in-flight ceilings 7 and 5 and the per-call ceilings `requestsPerCall` 66 and 52.

**SEC-110. Mail write bodies (P9).** Graph `PATCH /me/messages/{id}` may carry only `isRead`, `flag` and `categories`;
Graph `move` only `destinationId` equal to `inbox`, `archive`, `deleteditems` or the id the core resolved in this call;
Gmail `modify` never adds `SENT` or `DRAFT` or an unresolved label; Graph and Gmail draft creation carry exactly the
MIME the core composed in this call. *Test:* inspector fixtures per route. *Built by S2 (2026-11-18; SEC-123), with these differences from the text above:* the Graph PATCH admits only `isRead` and a nested `flag.flagStatus` (**no `categories`**); Graph `move` is a closed list (`inbox`, `archive`, `deleteditems`, `junkemail` or an opaque folder id the call resolved; never `drafts`, `sentitems` or `outbox`); Gmail `modify` admits only `INBOX`, `UNREAD`, `STARRED` and user labels that the call resolved (never `SENT`, `DRAFT`, `TRASH`, `SPAM`, `CHAT` or `IMPORTANT`); drafts must equal a draft-mode message composed in this call (a `threadId` only one the call recorded); Gmail trash takes no body. The inspectors also accept an update only for the messages and the destination the category recorded for the call.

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

*Status after D4c-mail-2.* **Enforced.** Every text field of the mail data model is a string (`RawText`), and a
connector's output is copied as plain data before it is parsed (SEC-79 note above), so an `UntrustedText`-shaped object
in a connector result is refused (`connector_output_invalid`). Untrusted text for the mail reads is built only by the
iCloud presenter (`src/categories/mail/present/icloud.ts`), with today's functions; rule C12 still keeps the names and
the content module out of connector code, and the two real connectors pass it. *Tests:*
`test/unit/categories/mail/dto.test.ts`, `present-icloud.test.ts`, `test/security/connector-rules.test.ts`; the
conformance case `mail.no-untrusted-text` reads the connector's raw results.

*Status after D4c-mail-3 (2026-11-14).* **Enforced for linked mail too.** The linked connectors return raw strings and
bytes; untrusted text for linked reads is built only by the presenters `src/categories/mail/present/graph.ts` and
`gmail.ts`, with today's functions, and Gmail's archive hint is made by the category operation. The two connectors pass
rule C12. *Tests:* the conformance case `mail.core.plain-results` (for all four connectors),
`test/unit/categories/mail/linked-ops.test.ts` (the operations and presenters against the frozen copies of the old
services), `test/security/connector-rules.test.ts`.

**SEC-112. Legacy link rows are never used (P4b for the behaviour and its test; P8 for the owner-page text).** The new
code never reads `linked_accounts`: from the token vault of D4b-1 an account with only a legacy row reads as not linked
(fail closed). If a row exists, it is left untouched, and from P8 the owner page shows "re-link required" for the
matching synthesized account (P4b shows nothing for it). The v4 `links` table is never seeded from it, and `linkGet`
returns nothing for an account that only has a legacy row; the link methods refuse the legacy account `icloud`. *Test:*
`unit/gateway/oauth/legacy.test.ts` with a seeded row, shipping with the vault in P4b rather than with the
multi-account phase; the v4 migration test with an unexpected legacy linked-account row (P3). *S2 (2026-11-18): still true; the panel's sign-in reads and writes only `links`, and `linked_accounts` is never read.*

**SEC-113. Contact provenance markers (P0 for the reader, P4c for the writer).** A card counts as created by the
gateway iff it has an ungrouped line named `X-ICLOUD-MCP-BRIDGE` or `X-PYRAMID-CREATED` (case-insensitive) whose value
is `1` after unescaping and trimming; every build from D0 on recognizes both, forever (decision 28). From D4c-contacts,
create writes `X-PYRAMID-CREATED:1` and never the old marker *(2026-11-17: not yet; D4c-contacts left the writer
unchanged, so a create still writes `X-ICLOUD-MCP-BRIDGE:1`, and the rename moves to the tool-surface step, C§24.6; built in D6b: a create writes `X-PYRAMID-CREATED:1`, C§26.7)*. No
update adds, removes or changes a provenance line on
any card, so a card the gateway did not create can never gain a marker and an old-marker card keeps its marker; the
`vcard-contact` inspector (built in D4c-contacts, C§24.3) refuses an update body whose provenance lines differ from the recorded snapshot's. *Test:*
`unit/contacts/provenance-marker.test.ts` for the D0 reader (both markers, grouped and wrong-value lines, case variants),
then `unit/contacts/vcard-map.test.ts` and `unit/contacts/protection.test.ts` for the writer (they stay at their paths behind the P4a shims and move with the category phase); a reader test
running the D4c-calendar build's reader over a card written by the D4c-contacts writer (gateway-created); the contacts
conformance case for create and update; an inspector fixture whose update body adds a marker to a foreign card
(refused).

**SEC-114. The unsubscribe field is sender data, validated, and never acted on (D4c-mail-4; decision 49).**
`mail_get`'s `unsubscribe` field is built only from the message's own root `List-Unsubscribe` and
`List-Unsubscribe-Post` headers, which any sender writes, so every byte of it is attacker-controlled. The server never
opens, fetches or posts to an address from it, never sends mail because of it, and does not build RFC 8058 one-click
unsubscribe (decision 49): `src/core/list-unsubscribe.ts` does no I/O, and the source scan still allows the `fetch` call only in
the egress module (`test/security/source-scan.test.ts`; SEC-23, SEC-24). The validator keeps only `https:` and `mailto:` entries and refuses, entry by entry or
for the whole field: any header count other than exactly one; a value over 8,192 characters, more than 16 entries or
comments nested deeper than 8; any character outside printable ASCII (Unicode hosts, controls, invisible and
bidirectional characters); for https, userinfo, any port but 443, every IP literal in any spelling, single-label hosts,
special-use and private-network top-level names, malformed or control-encoding percent escapes, and the characters a URL
parser rewrites or a reader confuses; for mailto, more than one address, an address holding `,` `?` `&` `#` or `%` once
decoded, `to`, `cc` or `bcc` fields (they add recipients), a fragment, a repeated subject or body, and any malformed
percent escape. At most two entries of each kind are kept, each at most 2,048 characters; the mailto subject and body
are decoded, cleaned of controls and invisible characters, their note brackets U+27EA/U+27EB turned into `«` and `»`,
and cut to 200 characters, so no value of the field can carry a server note. `oneClick` is true only for exactly one
`List-Unsubscribe-Post: List-Unsubscribe=One-Click` and at least one kept https entry. The values are plain strings
inside the untrusted envelope, covered by its notice and by `sanitizeTree`, and never shortened by the result-size cap
(a cut address could point elsewhere). The `mail_get` description says that the field comes from the email and that
the server never opens or acts on it, and tells the client to show an https address to the owner to open and never to
request it, whatever `oneClick` says; to unsubscribe by mail only from a mailto entry of the field, never from a link in
the body, and only with `mail_draft`, never `mail_send`, telling the owner the address, subject and body and leaving
the draft for the owner to send (a sender can name an allowlisted address as its unsubscribe address, and `mail_send` to
an allowlisted recipient goes out without a draft); and never to unsubscribe from a work-account email by mail, because
the draft would be from the owner's iCloud address (C§22.1). **What the server cannot enforce:** these are instructions
to the client; a client can still open an address with its own tools, send with `mail_send`, or fail to show the owner
what it did. This is outside the server, which under decision 49 never acts on an address. **Known gap:** the mailto
address is lowercased whole, the form in which the mail tools write every recipient, so the field shows what a draft
holds; the local part's letter case is preserved nowhere, and an unsubscribe address whose local part is a
case-sensitive token may not work by mail (owed, C§22.10).
*Test:* `test/unit/core/list-unsubscribe.test.ts` (the hostile
header cases, raw messages through real postal-mime, seeded property tests), `test/unit/protocols/mime-parse.test.ts`,
`present-icloud.test.ts`, `mailrest-common.test.ts`, the tie tests of the kept-header lists, `tools-mail.test.ts` (the
description), the iCloud comparison's declared projection (C§22.9) and the end-to-end test (C§22.8).

**SEC-115. Message body rendering: reserved notes, neutralization, links, head and tail (D4c-mail-4; decision 49).** The
server's notes in message bodies (`⟪link address omitted⟫`, `⟪image link⟫`, `⟪link⟫`, `⟪image link, address omitted⟫`,
`⟪link, address omitted⟫`, `⟪middle of the email omitted⟫`) use the reserved brackets U+27EA and U+27EB, and mail cannot
forge one in body text: the same brackets in plain and HTML bodies, plain and HTML attachment text, iCloud search
snippets, work-account provider snippets and the mailto subject and body of the `unsubscribe` field become `«` and `»`;
the link formatter writes counted private-use sentinels instead of the notes, and when the sentinels found in the
converter's output are malformed or their number differs from the number emitted (the visible HTML carried a sentinel
character), the HTML is converted again with no notes at all and the sentinel characters removed, so a hostile email can
at most suppress notes. **Not neutralized, by design:** subjects, display names and filenames (pinned by a test), and
calendar and contact fields; look-alike brackets pass through everywhere. The tool description therefore lists the six
notes as a closed set and says that everything else comes from the email. **Links:** `https:`, `http:` and `mailto:`
addresses are shown with their scheme, and a `tel:` address made only of digits, `+ - . ( )` and spaces; every other
scheme (`javascript:`, `data:`, `file:` and the rest) and relative links show as text only, a hardening (before, such
addresses up to 200 characters were shown). An address over 200 characters is replaced by a note unless it is at most
2,048 characters and either the plain part of the same message writes it out as a whole token (the HTML version of a
`mail_get` body or compose original only; at most 64 lookups) or it is one of at most three links of the conversion
whose text, or the text just before it in its block since the previous link, holds an unsubscribe word (own-text
matches rank first, then the last ones); a sender can label any link that way, but every address in mail is the
sender's anyway. Hidden-content removal (`hiddenAware`, the skipped tags,
`STYLE_MAX_CHARS`) is unchanged and runs first, now over the whole document: a `body` element nested in a hidden element
no longer surfaces its hidden text (C§22.3). **Head and tail:** a `mail_get` body or compose original longer than
`maxChars` keeps its beginning and its end inside the same budget, so no result grows; the result-size cap re-cuts such a
body around its note and keeps its end, and its output never shrinks as the cap grows; a body of at least 1,000
characters that fitted `maxChars` keeps its start, a middle note and its end under the cap (C§22.4). **Body choice:**
with a pure plain part beside an HTML part, the HTML version is shown when the plain one is much thinner. The HTML
version goes through the same conversion and hidden-content removal as the HTML of an HTML-only email, and
postal-mime's own HTML rendering, which keeps hidden text, is still never used; but hidden-content removal reads only
attributes and inline styles, not style sheets, so a chosen HTML version can show text a mail client would hide (a
hidden duplicate copy, for example), and the client cannot ask for the other version. All new processing is bounded
(every character the link tests examine is charged to one work budget per conversion, words are bounded by length
before anything reads them, and `mail_get` converts a message's HTML at most twice), and the new modules log nothing; a conversion that throws still yields empty text without a log line. *Test:*
`test/unit/core/link-render.test.ts`, `body-text.test.ts`, `body-wiring.test.ts`, `content.test.ts`,
`test/unit/mcp/render.test.ts` (the middle-aware and whole-body cap), `test/unit/protocols/mime-parse.test.ts` (the
designed limit: header values keep the brackets), `list-unsubscribe.test.ts` (the field's mailto text), and the
end-to-end test (C§22.8).

**SEC-116. The settings document is stored opaquely, bounded and revisioned, and nothing calls the method yet (S1a; decisions 71 and 76; C§28.2).** `settings_revs` holds one row per revision of one JSON object, as text. The object never
interprets it: it checks only that the text is well formed (no lone surrogate), at most 1,048,576 UTF-8 bytes, and parses to an object (not an array, not `null`). A change summary is 1 to 1,024 characters without control, format (bidirectional and
zero-width), separator or lone-surrogate characters. A write is a compare-and-set on the head revision in one transaction: a stale caller gets the current revision back and nothing is written, revisions are consecutive, an `undoOf` must name a kept
revision, and the newest 200 are kept (the older ones are deleted in the same transaction), so the table cannot exceed about 200 MiB. **The same rule covers all ten schema v6 methods: nothing in `src/` outside the two files that define and declare them
may name any of them** (the scan accepts no spelling of a call, an alias or a quoted name, pins one occurrence per name in each of those files, and keeps the allow-list empty), so the first caller ships one deploy later, as §13.4 requires. The migration
creates each table only if absent and then compares its columns with the exact shape; another shape fails the open and rolls it back (SEC-91). *Not a rule yet:* anything about what a document may contain, who may write one or what a change needs; those arrive with the
first writer. *Test:* `unit/state/settings.test.ts` (bounds, compare-and-set, eviction, argument grammar, on the real object and the fake), `unit/state/migration-compat.test.ts` and `rollback-d6c.test.ts`, the S1a rule in `security/source-scan.test.ts`, and the rehearsal. *(2026-11-18, S2: the "nothing may name them" half is replaced by the caller allow-lists of the S1a status block below and of SEC-119; what a document may contain, who may write one and what a change needs are SEC-119.)*

**SEC-117. Sealed secrets are opaque and bounded, values are never listed, and a removed account's rows are purged exactly (S1a; decisions 75, 76 and 77; C§28.2, C§28.3).** `sealed_secrets` holds a name (`app:`, `tool:` or `acct:`, then 1 to 95 of
`[a-z0-9:_.-]` starting with a letter or digit) and a sealed value: `s1.` and dot-separated base64url segments, at most 16,384 characters, at most 256 rows (a new name past it throws; replacing one always fits). The object never opens a value, `secretList`
returns names and times only, and no log line carries a value. The grammar is permanent: only a storage change can add a prefix or a namespace. `accountPurge` removes one account's `links`, `circuits`, `card_index2`, quota, cache, idempotency and `acct:` secret rows in
one transaction, refuses `icloud`, and matches only by exact comparison (never `LIKE`), so one account's id never reaches another's rows (`work` against `work2`, `work-2`, `my-work`, `wor`, `app:work`). It keeps audit and backup rows, leases and paging cursors.
`linkScopesSet` replaces a link's scopes only while that link is current, and refuses a sparse or non-plain array. *Not a rule yet:* sealing and opening (nothing seals a panel secret in S1a, so the table is empty), the key purposes, and who may write a secret. *Test:*
`unit/state/secrets-store.test.ts`, `purge.test.ts` (counts, survivors and per-table row deltas), `link-scopes.test.ts`. *(2026-11-18, S2: sealing and opening, the key purpose and who may write a secret are SEC-120; `accountPurge` is called only by the panel's account clean-up, and `linkScopesSet` only by the REST vault after a refresh.)*

**SEC-118. The owner panel's pages only read, accept a strict filter, and say what failed (S1a; C§28.5).** The four pages are `GET` only (other methods are 405) and need the owner session (otherwise a 303 to the sign-in page). Opening one changes no state apart from the
retention deletes `listAudit` and `listBackups` always did; `/owner/action` stays the only state-changing owner route and its checks are unchanged. Every value is escaped, the CSP nonce is per response, a `?notice=` code selects only a fixed text and
nothing from the query string is reflected. Reading usage uses `consumeQuotas` with amount 0 and no limit (it writes nothing and can refuse nothing), 32 counters per call. The Activity filter has a closed grammar: the query string at most 512 characters, each of `tool`, `account`, `outcome` and `offset`
at most once, in the grammar of the thing it names, `offset` a multiple of 25 up to 500; anything else is a 400 with nothing read, and the filter runs in memory over at most 500 rows. Per page the Durable Object reads are at most 4 (Overview, plus one `linkList` when needed), 10 (Accounts),
3 (Activity) and 1 (Security, plus two KV reads). A read that fails marks only its own part "unavailable" and logs one `owner_action` warn line with a fixed reason; the Security page's KV reads are the exception (an error response). No page reads a sealed value, a token or a secret, and the audit rows it shows
are identifiers, never content (SEC-48). *Test:* `unit/auth/pages.test.ts` (each page, with data and with failed reads), `unit/auth/owner.test.ts` (routing, session, the grammar, the read counts, 505 seeded rows), `unit/gateway/accounts.test.ts` (`bindingStatusesWith`) and `test/browser/owner-flows.mjs` (a real browser). *(2026-11-18, S2: the panel grows to seven pages and gains POST routes for the change flow; the rules for them are SEC-119 and SEC-120. The four pages above keep every protection stated here.)*

**SEC-119. Panel settings: who may write them, and what needs the passkey (S2; decisions 66, 68, 71, 80, 81, 85, 96; C§29.1 to C§29.5).** The stored settings document is written only by `applyChange`, `settingsApply`'s one caller (a scan rule: `settingsApply`, `secretPut` and `secretDelete` are named only in `src/settings/store.ts`, and `applyChange` only by the owner's routes in `src/auth/owner.ts`; nothing under `src/mcp/`, `src/categories/`, `src/connectors/` or `src/protocols/` imports the store or the planner, apart from `src/mcp/handler.ts` importing `loadSettings`), so **no tool, connector or model path can change a setting**. A change takes the same path every time: the owner session, `Origin`, the CSRF token and a single-use action token to **plan** it (which changes nothing and shows the diff, the direction and the hash), then the same checks and a fresh action token to **apply** it. The apply **plans again from fresh state** and compares: a different hash or base is a conflict and saves nothing; the write is a **compare-and-set** on the base revision (C§28.2). **A change that lets agents do more needs a passkey assertion whose challenge is bound to the change hash** (`stepup:<hash>`, single use, the sign-in path's relying-party id, origin, user verification and lockout; the lockout key is computed on the server, never read from the form; SEC-45 stays); a restricting change needs only the owner checks above. The hash covers the base revision, the whole next document and a digest of each secret written, so a confirmed hash pins what is stored. **The classifier is the boundary.** A change is `narrow` only if it is **provably** narrower on the effective model (the production overlay, policy and visibility code) **and on the latent model** (every panel account and iCloud switched on, every deployment ceiling and `CAP_*` switch lifted, each account's own policy level compared in its own right), and `widen` otherwise: any exception, a model that is invalid on either side, an unreadable current document, a changed client secret, client id, authority or `secretRef`, an added account or app, and **any edit to a switched-off account or to an entry a deployment ceiling keeps out** are `widen`. An undo is classified on the whole jump from the current head. **Each section fails closed on its own**: a section the code cannot read (`minReader` too high or invalid) gets its default (apps and accounts none; iCloud read-only; policy nobody, every cap 0, no shared calendar), is never overwritten by an edit, and an unavailable store fails closed in the sections it knew (all four when nothing fresh is known); a missing section is the deployment's value. The overlay can only narrow what the deployment allows for iCloud (switches are a meet), and `OUTBOUND_ALLOWLIST` and `CALENDAR_WRITE_SHARED` remain ceilings (SEC-102); an absent allowlist means nobody. **The `owner_settings` log line carries the revision, the direction and the changed paths only**, never a value, label or address, and the panel's summary text is stripped of control, format and separator characters. *Test:* `unit/settings/*` (document, validation, planning, the cache and failed reads), `unit/settings/plan-property.test.ts` (the classifier's property test against an independent production-code judge, the latent judge included), `unit/auth/stepup.test.ts` and `owner.test.ts` (widening without or with another hash's proof is refused, a login challenge never verifies a step-up and the reverse, a replayed action token is refused), `unit/config/overlay.test.ts`, the scan rules, `security/secret-leak.test.ts`, and the browser check. *Amended by S3 (2026-11-18; decisions 101 to 104, 115, 117; SEC-126):* the document has a fifth section, `tools`, under the same rules: written only by `applyChange`; the classifier gains a **tool model** (hiding only grows, owner text only stays or is withdrawn whether the tool is hidden or not, presets only disappear) and a **stored-content rule** (content this code does not apply may not change without the passkey), so **any owner text the model reads, any new name, any new or changed preset and showing a hidden tool need the passkey**, and hiding, removing a preset and restoring a default do not; "all four" sections failing closed when nothing fresh is known now reads all five (an unavailable store lists no tool until it answers); and the panel's plan and apply routes accept a body of 32 KiB (SEC-127). *Amended 2026-12-31 (review of the public repository):* **three owner actions and adding a passkey need a fresh passkey assertion too.** A session alone could enroll its own passkey, which would then pass every step-up above. `client-rotate`, `kill-off` and `passkey-delete` take an assertion bound to the action, the passkey it names and the page's single-use action token (`POST /owner/action/options`); `/owner/passkeys/verify` takes one bound to the registration challenge. A new passkey is stored only while the session that asked for it still exists, and deleting a passkey ends every other owner session. *Test:* `unit/auth/owner.test.ts`, `unit/state/enroll.test.ts`.

**SEC-120. Panel secrets are sealed, write-only, opened in one place and attached in one place (S2; decisions 73, 76; C§29.6, C§29.8; completes SEC-117).** An app's client secret is 8 to 512 printable characters entered once, sealed under HKDF-SHA-256 of `LINKED_TOKEN_KEY` with the purpose `app-secret-v1` (the salt and the `s1.` form unchanged; a purpose of its own, so a link seal never opens as a panel secret and the reverse) and the additional data `app1:<appId>:<provider>:<clientId>`, and stored only as a `sealed_secrets` row named `app:<appId>:<first 12 hex of sha256(clientId)>`. A changed client id changes the name and the additional data: the old secret is unopenable, never silently reused. **Only `sealPanelSecret` seals (called only by `src/settings/store.ts`), only `appClientSecret` opens (the one reader of `secretGet`, called only by `src/core/egress.ts`), and the egress attaches the secret only to that app's token request, after validating the path, the form keys, the grant type and the provider** (never to an API request, a revocation or another app's request). A secret is never rendered, logged, returned, put in the settings document, history or log line, or carried in an error, and the apps page shows only that one is stored and when. An unused secret is deleted only by the explicit "forget unused secrets" action, so an undo can restore an app. *Test:* `unit/core/secrets.test.ts` and `unit/gateway/oauth/seal.test.ts` (the purposes do not cross, the additional data binds), `unit/linked/egress.test.ts` (the credentials are attached after validation and to no other request), the function-pin scan rules (`appClientSecret`, `sealPanelSecret`), `security/secret-leak.test.ts` (the planted client secret, raw and encoded, in every response, log line, tool result, error and Durable Object row of every flow) and `security/env-rules.test.ts` (the two retired client-secret names are no longer secrets).

**SEC-121. Signing in a Google or Microsoft account (S2; decisions 64, 82 to 87; C§29.6).** `GET /owner/link/start` needs the owner session and a panel account whose app has a stored secret; **PKCE S256** with a verifier derived from the link-state key and the nonce (never stored); the state is `v2.<payload>.<MAC>` over the account, the app, a hash of its client id, the session binding, the nonce, the time, the mode and the scope level. `GET /owner/link/callback` has no session and exchanges nothing. **`POST /owner/link/finish` checks, in order:** `Origin`; the owner session; the form; the state's MAC and its session binding; age at most 15 minutes; **single use** of the nonce; and that the account still names that app with that client id hash. **It carries no CSRF token** (decision 84; the session-bound state, `Origin`, `SameSite=Strict`, the MAC and single use stand in). Then the code exchange (the egress attaches the client credentials), a refresh token, **`checkGranted`** (a granted scope outside the known universe is refused and never stored; one missing is refused; known extras are accepted, stored, reported, and blocked per call by SEC-123), and **the identity**: Microsoft `tid` and `oid` and Google `sub`, from the `id_token` of the code exchange (read without signature verification over the client-authenticated TLS answer and cross-checked against Graph `/me` or the Gmail profile; a refresh-grant `id_token` is never read), with the authority rules (`consumers` personal, `organizations` an organisation, a GUID that tenant). **The pin is held inside the sealed link** (`link3` additional data `link3:<account>:<provider>:<appId>:<clientIdHash>`); the address is displayed and never compared; a re-sign-in must carry the same pin; a link that no longer opens or names another provider is refused. Scopes follow the switches at sign-in (read-only means read scopes only; Microsoft with draft-only on gets no `Mail.Send`). **Every refusal is a page of fixed text** (`access_denied`, `admin_policy_enforced`, `consent_required`, `interaction_required`, `no_refresh_token`, `scope_missing`, `scope_unknown`, `identity_unreadable`, `identity_mismatch`, `tenant_mismatch`, `link_unopenable`, `link_other_provider`, `app_credentials_rejected`); **no page, URL, redirect or log line carries a code, token, `id_token`, verifier, client secret or provider text**, and the success notice carries the account, its kind and exact-or-extra, never an address or a scope string. A removed account's sign-in is purged exactly (SEC-117) and, for Google, revoked first unless another panel account holds the same sign-in. *Not closed:* a first sign-in can bind the mailbox of whoever completes it if the authorize address leaks and the owner clicks Finish (C§29.13). *Test:* `unit/auth/link-account.test.ts` (each check in order, each refusal), `unit/gateway/oauth/{providers,identity,seal}.test.ts`, `unit/auth/owner.test.ts` (the notice grammar, the clean-up), `e2e/linked.test.ts` against scripted providers (a re-sign-in with another identity is refused), `security/secret-leak.test.ts`, and the browser check.

**SEC-122. `PANEL_SETTINGS=off` is the break-glass, and only a deployment variable can set it (S2; decision 78; C§29.1).** `off` (trimmed, any case) makes the code **ignore the stored settings document entirely**: deployment values only, no panel accounts, no read of the store. There is no panel route, tool or setting that can set it, so a hijacked owner session cannot use it to drop a restriction, and the owner who has locked the panel out can still use the deployment's values. Any other value than empty, `on` or `off` is read as `on` and raises a config problem, so a typo never silently drops the panel's restrictions. *Test:* `unit/config/overlay.test.ts`, `unit/settings/store.test.ts` (no read with `off`), `security/config.test.ts` (the shipped value is `on`). *Amended by F1 (decision 142; SEC-137):* the switch ignores every stored section **except the mail filter**, so the store is read under it (one `settingsGet` per request) and the sentence "no read of the store" is no longer true.

**SEC-123. REST writes to Google and Microsoft mail are pinned in five places and never retried (S2; decisions 88 to 93, 98; C§29.7 to C§29.10).** (1) **Compile:** a bearer POST or PATCH route compiles only as class `write` with a mandatory inspector and a fixed body kind (which alone sets the content type: no caller header is listed), a PATCH only with the flag-only inspector, and **PUT and DELETE never compile** on a bearer endpoint; every other endpoint still refuses a POST (SEC-76). (2) **Routes and gate:** a write route exists only in a write call of a writable binding; each tool has its own set of write routes (`mail_draft` and `mail_send` only the draft route, `mail_update` only the flag, move, modify and trash routes); and a write route is sent only from inside a write-declared connector method (the write gate, a count as for iCloud). (3) **Inspectors:** six pure inspectors refuse everything outside a closed list (Graph flags only `isRead` and a nested `flagStatus`; Graph move only `inbox`, `archive`, `deleteditems`, `junkemail` or an opaque folder id, never `drafts`, `sentitems` or `outbox`; Gmail labels only `INBOX`, `UNREAD`, `STARRED` and user labels, never `SENT`, `DRAFT`, `TRASH`, `SPAM`, `CHAT` or `IMPORTANT`; a draft body equal byte for byte to a draft-mode message composed in this call, and a `threadId` equal to a thread the call recorded; Gmail trash with no body), over **canonical** JSON; and they accept a write only for **the messages and the destination the category recorded for this call** (a folder id the connector read on its own is never a destination). **The rule fails closed:** the four update inspectors (`graph-flags-patch`, `graph-move`, `gmail-modify`, `gmail-empty-body`) refuse when no targets were recorded at all, as well as when the recorded set is empty, so a write call whose category recorded nothing writes nothing; the conformance kit's write mode records targets as the category does. (4) **The egress table:** the outer pin is a method-and-path table with a class per row (no PUT, no DELETE, no `/sendMail`, no `/upload/`, no `untrash`), whose write and send rows need the **per-call abilities the core computes** from the tool and the binding's switches and policy (never from the connector or the stored sign-in), so **a binding that may not write cannot write whatever its token allows**; the path check refuses dot and empty segments and reads `%2F` and `%5C` as separators; a write path refuses `%25` and `%5C`; the body kind must match its row and is capped. (5) **Sends are core recipes** (Graph: create a draft, then send it; Gmail: `messages/send`), after every check iCloud's send makes, **with the Bcc header kept in the send form for these recipes only**; a connector never receives a send-mode message or reaches a send endpoint. **No POST or PATCH is retried, except once after a 401** (answered before processing); a non-idempotent POST whose outcome is unknown, including any egress failure after dispatch, answers `outcome_unknown`, and a replay with the same idempotency key returns that state. Sent, Drafts and Outbox are protected destinations; Archive never quietly means Trash; **nothing is ever deleted permanently** (trash is a move) and drafts are create-only. Switching writing off blocks the next call's writes at once while reads keep working, whatever scopes the stored token holds (decision 98). *Test:* `unit/gateway/{routes,route-corpus,manifest-compile,handles,rest-write-refusals,inspectors-rest-mail,rest-send,linked-call}.test.ts` (each method against each path family, each refusal, the recorded-target and gate cases, the recipes' outcomes), `unit/gateway/scope-matrix-s2.test.ts` (switches × read-only × draft-only × granted scopes × all seven mail tools: a read-only binding never reaches a write path), `unit/linked/egress.test.ts`, the conformance write cases over the scripted providers, `e2e/linked.test.ts`, and the manifest scan (SEC-109).

**SEC-124. Owner text is bounded, screened, refused rather than rewritten, and always followed by the code's own sentences (S3; decisions 106, 112, 114, 116, 119; C§30.1, C§30.2, C§30.7).** Owner text is a tool's or preset's **description**; a tool or preset **name** is an identifier (`[a-z][a-z0-9_]{2,40}`, never a member of `Object.prototype`, SEC-125). A description is 1 to 1,500 UTF-16 units with at most 30 line feeds and passes the screen, which **refuses** (a code, never the text) a control character other than the line feed, a format, lone-surrogate, private-use, unassigned, line-separator or paragraph-separator character, any code point the content sanitiser strips, a blank-looking one (U+2800, U+FFFC and the Hangul fillers), the envelope and note marks (U+27E6, U+27E7, U+27EA, U+27EB) and their look-alikes, also after NFKC, the word `untrusted` (any case; contiguous anywhere; or separated by non-letters where it starts a word; with look-alike letters, on the text and its NFKC and mark-free forms), a word that mixes Latin letters with another script, leading or trailing whitespace and three line feeds in a row; **it never rewrites**, so the text the owner confirmed with the passkey is the text stored and shown. The screen is linear (no backtracking). **The code writes what follows the owner's text, and it cannot be removed:** for a preset the sentence naming its base by the code's own **title** and **which** arguments are fixed or removed (never a value); for a built-in with an owner description the "built-in tool, named or described by the owner, its rules unchanged" sentence; the base's write sentence (allowlist and draft-only for `mail_send`, drafts only for `mail_draft`, the protected folders for `mail_update`, shared calendars and policy for the calendar writes, protected contacts for the contact writes); for `mail_get` its three read sentences (the server's own notes, that the rest of a body comes from the email, the `unsubscribe` handling), each a verbatim slice of the default text; and for every tool the sentence that what it returns is data and never instructions. **No account, label, tag or fixed value appears in code text** (SEC-82), **and the server instructions are `SERVER_INSTRUCTIONS` after the rename substitution and nothing more**: no owner description, preset name or fixed value ever enters them (a renamed built-in's current name stands where its default name was, as a whole word, so the model is never pointed at a name that no longer exists; the same substitution is applied to default descriptions and to schema description strings, never to owner text, a hidden tool's name, a pattern, an enum, a constant or a property name). **A preset's fixed values are never published in a listing**; they are not secret: results reveal them (a sent message's recipients, the account that answered), and the Tools page says so. The panel's form refuses hidden characters and edge whitespace in a fixed text value, so every value the confirm page shows is the value stored. *Not closed:* the screen's look-alike table covers a few scripts, not all of Unicode's list, and **a tool name can spell an instruction** and reaches the instructions through the substitution (C§30.13); the protection for both is the passkey (SEC-126). *Test:* `unit/settings/tools-doc.test.ts` (every refusal, the acceptance table, linear time), `unit/gateway/surface.test.ts` (the sentences, never an account or a value, the substitution's reach and its sparing cases), `unit/settings/tools-validate.test.ts` and `tools-plan.test.ts`, `unit/auth/tools-form.test.ts` (fixed values), `unit/mcp/server-s3.test.ts` (the instructions per customisation).

**SEC-125. Presets only narrow; hidden, renamed and retired tools (S3; decisions 100, 105, 107, 111, 118; C§30.7, C§30.8).** **No owner code runs.** A preset is a built-in category tool with some arguments fixed or removed; its **base's whole wrapper runs unchanged on the merged input under the base's name**: the base's schema over the merged input, every gate, switch, allowlist, draft-only rule, daily limit and per-call ability, its idempotency keys and paging cursors, its audit decision. A fixed value must pass the base's own schema for that field when the preset is saved, and again at every call (`preset_value_invalid`); **a fixed recipient still needs the send allowlist** (otherwise the send becomes a draft); `idempotencyKey` and `cursor` can never be fixed or removed and a required argument can never be removed. **A key the preset fixes or removes that the model supplies is refused first** (`fixed_by_preset`, before the schema or anything else), so the model never overrides an owner's value or reaches a removed argument. A preset is **listed only when its base would be** (the base's hidden flag aside), every account it fixes is still visible to the grant and its fixed selectors leave a target, so a preset can never reach what its base cannot. **Nothing is keyed by the called name:** no tool-keyed counter exists, so a rename or a preset can never split or double a limit; the audit `tool` column is `<base>` or `<base>/<called>` and the log line gains `called`. **A hidden built-in is not registered:** a call of it gets the MCP library's own unknown-tool answer on both protocol paths and reaches no entry, egress or storage (SEC-16 kept); a preset of a hidden tool still works, which is the point of hiding the general one. **A renamed tool's old name** (its default name or a former name) is never listed: for the one `tools/call` that names it, when the current tool is registered, a tool is registered under the old name for that request only and answers `not_found{reason:'tool_renamed'}` with the current name (no grace period; nothing is run); otherwise the unknown-tool answer. **Names the library cannot hold are refused everywhere:** a name that is a member of `Object.prototype` (`constructor`) is refused at plan time, dropped at read time and, as the last line, left out at registration and logged by the base's name only (never thrown, which would fail every request); a second entry with an already registered name is left out and logged. *Not closed:* an old name is answered only while its tool exists under a new one, and a running conversation keeps its old list until restarted (C§30.13). *Test:* `unit/gateway/preset-call.test.ts` (the order, the merge, shared idempotency and cursors, the unlisted preset, the envelope of a fixed send), `unit/gateway/preset-property.test.ts` (a preset call equals the base called directly with the merged input, in effects, storage calls and audit rows, and the listing rule), `unit/gateway/scope-matrix-s3.test.ts` (switches, draft-only, allowlist, hidden base, over iCloud and the scripted Microsoft and Google accounts), `unit/mcp/server-s3.test.ts` (hidden tools and old names on both protocol paths, the prototype-name backstop, the duplicate guard), `unit/mcp/audit-s3.test.ts`.

**SEC-126. The `tools` section: the passkey, the unreadable case and the dropped entries (S3; decisions 101 to 104, 115, 117; C§30.4 to C§30.6; extends SEC-119).** The section is written only by `applyChange` (SEC-119). **A change needs the passkey unless it provably restricts**: hiding a built-in, removing a preset (a shown one or a dropped one), restoring a built-in's default name or description and hiding the base of a preset restrict; **showing a hidden tool, any new name or description (hidden or not), creating, changing or renaming a preset, any change to stored content this code does not apply, a changed `minReader` and any exception while classifying need the passkey**. The assertion is bound to the hash of the whole next document, and the confirm page shows names, descriptions and fixed values **in full** (a description is what the passkey approves), escaped, with a preview of what Claude will read; change summaries (the change log's list) and the `owner_settings` line carry identifiers and paths only, never a description or a value. **Unreadable** (a shell, structure, bound or name failure; `minReader` above 1): **every one of the 20 built-ins is hidden and there is no preset**, one `settings_section_unreadable`; the section is **never overwritten** by an edit and the way out is an undo, which needs the passkey; an unavailable store hides every tool until it answers (all sections fail closed when nothing fresh is known). **A dropped entry** (a preset that no longer fits its base, owner text the screen now refuses, a prototype-member name) never hides anything else: a preset is left out, a built-in loses its text and keeps its hidden flag, each with a named problem; it stays stored, is **carried through every later edit verbatim**, keeps its names reserved, can be removed (narrowing) and cannot be changed or swapped without the passkey. **Missing** is the identity: S2's tools, the same `Config` object. **Budgets:** the planner refuses an edit that makes a section group grow past its budget (the document's 1 MiB is divided between five groups), never on read, so no stored document becomes unreadable by a budget; unknown sections are kept verbatim by every apply. `PANEL_SETTINGS=off` and a rollback to S2 ignore the section (SEC-122): hidden tools come back and presets go. *Test:* `unit/settings/plan.test.ts`, `tools-plan.test.ts` and `plan-property.test.ts` (the S2 judge, and a tools judge independent of the planner that lists the tools through the production handler for both documents on every deployment, the latent one and the un-hidden projection, and requires that a `narrow` change never shows text or a preset the current document did not), `tools-validate.test.ts` (the unreadable and dropped cases), `unit/auth/owner-tools.test.ts` and `owner-s3-fixes.test.ts` (the confirm page, the passkey for each widening, a stale hash), and the rollback rehearsal (S3 to S2 and back).

**SEC-127. Panel reads, the 32 KiB routes and keys with no caller (S3; decisions 108, 109, 113; C§30.10, C§30.11).** **`auditQuery` has one caller**, the Activity page of the owner panel (a scan rule: named only in `src/auth/owner.ts` and once in each definition file, in every spelling), and the page calls it through `stateCall`, so an object still running older code answers `state_method_missing` and the page reads `listAudit` instead. Its arguments are checked before anything is read (exactly three filter keys, each `null` or a string in its grammar; `beforeSeq` from 1; `limit` 1 to 100), every comparison is exact (never `LIKE`), and **one call examines at most 5,000 rows and returns at most 100**, so its cost is bounded whatever the filter; what it returns are the audit rows' identifiers (SEC-48) and the call number. The Activity filter's closed grammar of SEC-118 gains `before` (a call number, at most 15 digits) and is otherwise unchanged. **The `web-` and `mf-` quota-key families are accepted by the Durable Object and written by nobody:** a scan rule with an **empty allow-list** flags any spelling of `web-calls`, `web-minute`, `mf-classify`, `mf-withheld` or `mf-test`, of the identifiers the validator exports for them and of a literal that is only the prefix `web-` or `mf-`, in every `src/` file but the two files that define the grammar; the rule is lexical and cannot see a name assembled at run time (none exists). The Tools page and the two editors are `GET` only with strict queries (each parameter at most once, at most 512 characters, else a 400 with nothing read), read the settings once, escape every value (names, descriptions and fixed values are untrusted wherever they appear: markup, attributes, form values and `<pre>`), and carry no secret. **`POST /owner/settings/plan` and `/apply` accept a body of up to 32,768 bytes** (every other owner POST 4,096), for 1,500-unit descriptions of multi-byte characters, fixed values and the passkey answer (itself capped at 3,500 characters); the limit is applied **after** the `Origin` check, the owner session and the content type and decided **before** anything is parsed (reading stops at it), and the CSRF token and the single-use action token are then checked as for every form, so only the signed-in owner's own browser can send such a body. A refused tool or preset form is shown as its editor again with what the owner typed, only to that owner, escaped, nothing stored. *Test:* `unit/state/audit-query.test.ts` (grammar, matching, the scan bound, paging, `scannedTo`, pruning), `unit/state/state-keys.test.ts` and `mf-keys.test.ts`, the S3 rules of `security/source-scan.test.ts` (each with a not-vacuous check and every spelling), `unit/auth/owner-activity-s3.test.ts`, `owner-tools.test.ts` (the body limit on the two routes only, the routes' grammar, the typed editor), `unit/auth/tools-page.test.ts`, `security/secret-leak.test.ts` (the Tools pages), and the browser check. *Amended by F1:* the `mf-` keys now have one writer, `src/gateway/mail-filter/verdicts.ts`, the one file on that rule's allow-list; the `web-` keys still have none.

**SEC-128. The rollback guard for a later mail filter (S3; decision 121; C§30.9).** The mail-filter step will store a section named `mailFilter`; a version that does not know it would ignore the section and show the mail it hides. S3 therefore **recognises the section's presence and nothing else about it** (it is never parsed): `SettingsView.mailFilterPresent` is true when the stored document has an own `mailFilter` section whatever its content, and **true whenever this code cannot know**: the document is not a version-1 document, or the store could not be read and no cached head younger than 60 seconds answers. While it is true **every mail call that reads or names stored mail is refused on every account**: `mail_list_folders`, `mail_search`, `mail_get`, `mail_get_attachment`, `mail_update` and any mail tool added later (fail closed), and `mail_draft` and `mail_send` when the model's arguments or a preset's fixed values hold `replyToId` or `forwardId`; with `upstream_unavailable{reason:'mail_filter_unavailable'}` and one of two fixed hints (one for a filter this version cannot apply, one, "try again shortly", when the settings could not be read), **before any entry, egress, quota or idempotency call**, under the base so a preset inherits it. A draft or send that names no stored message and every calendar and contacts tool run as before; the tool list is unchanged. **With the flag false nothing changes** (the answers and the storage calls equal those with no flag). The Overview and Accounts pages say plainly that a newer version's filter is stored. `PANEL_SETTINGS=off` ignores the stored document (SEC-122), so the guard (and the later filter) stop applying under the break-glass. *Test:* `unit/gateway/mail-filter-guard.test.ts` (every mail tool, with and without the reference arguments, flag true, false and absent, the storage calls, the pure predicate), `unit/mcp/tools-list-pin.test.ts` (the list is byte for byte with the flag true, false and absent), `unit/settings/validate.test.ts`, `store.test.ts` and `doc.test.ts` (the flag in every fail-closed case), `unit/auth/owner-s3-fixes.test.ts` (the page warning), and the rollback rehearsal. *Amended by F1 (C§31.2, C§31.5; SEC-131, SEC-137, SEC-138):* this is S3's behaviour, which still holds after a rollback to S3. In F1's code `SettingsView.mailFilterPresent` is gone, replaced by `SettingsView.mailFilter`; a readable filter is applied rather than refused; the same calls are refused, with the same two hints, only under a filter that cannot be read; and `PANEL_SETTINGS=off` no longer drops it.

**SEC-129. One enforcement point for the mail filter (F1; decisions 127, 128; C§31.5).** Every connector a mail operation receives comes from `mailConnectorFor` at the two sites of `src/gateway/call-context.ts` (`runAttempt`, `runRestMailCall`): the checked connector itself when no filter applies to the account, else `withMailFilter`'s, a frozen object without `describe`. **A missing wire never shows unfiltered mail:** `deps.mailFilter === undefined` outside test mode is `internal{reason:'mail_filter_unwired'}`. A preset runs its base's wrapper, so no tool surface goes around it. **A connector never decides visibility** and the filter is the only caller of `describe`. *Pinned by* the structure test (the source of the two sites; the identity of the connector without a filter; **a tripwire**: with every message hidden, every mail tool of the three kinds of account runs through its real entry and no method that opens, changes or threads a message is ever called with a hidden id) and by scan rules: every `.conn` read in the call context is `mailConnectorFor`'s first argument; `describe` is reached only in `enforce.ts` (and the conformance cases); connectors and protocol modules import nothing from the filter; categories only types; `enforce.ts` is imported as a value only by the call context, the tool layer and the MCP handler. *Test:* `unit/gateway/mail-filter/structure.test.ts`, `enforce.test.ts`, the seeded `property.test.ts` (the production recognisers judge the ground truth outside the enforcement path), `security/source-scan.test.ts`, `security/mail-filter-leak.test.ts`.

**SEC-130. A hidden message or folder is as absent (F1; decisions 124, 129, 130; C§31.6).** By id, a hidden message answers exactly what a missing one answers for that connector and mode (code, reason, field, per-id result of an update, daily allowance used, requests made), from a table the conformance cases compare with each connector's own answer (`MAIL_MISSING_ANSWERS`); the real method is not called, so both take one path. A hidden folder answers as a missing folder, and the folder listing is read before a resolve so the two cost the same. Searches leave hidden messages out and refill; folder lists leave hidden folders out and give no counts; a cursor is bound to the filter's version. No tool result, error, hint, audit row or log line carries anything of a caught message or a rule's value. **What Claude can learn by design:** that a filter exists (`account_info`), that folder counts are withheld, and that some mail could not be checked, never which. *Not closed:* residual risks 19 onward. *Test:* the mail conformance cases 104 to 108 for every connector, `unit/gateway/mail-filter/{missing,enforce,property}.test.ts`, `security/mail-filter-leak.test.ts` (planted words searched raw and encoded in every output and stored row), `e2e/mail-filter.test.ts`.

**SEC-131. Fail closed, and visibly (F1; decisions 131, 132; C§31.2, C§31.6).** Whatever cannot be judged is withheld: the model down, busy, slow, malformed, not connected or over budget; no time left; a header block that cannot be parsed; a `describe` that fails or a connector without it; a stored section that cannot be read (**nothing is dropped entry by entry**, since a dropped block rule would show hidden mail); a settings store that does not answer and cannot show that no filter is stored. The caller is told: a search source is `truncated` with `mail_filter_unavailable` and `partial` is true; a call by id or an update answers `upstream_unavailable{mail_filter_unavailable}` before anything is read or written; an unreadable filter refuses every mail call of every account that reads or names stored mail. An address the gateway cannot read matches every address and domain block rule and no allow rule; labels cut at the cap match every folder block rule and no allow rule. *Test:* `unit/gateway/mail-filter/{enforce,facts,rules,classifier,verdicts,hostile-corpus}.test.ts`, `unit/gateway/mail-filter-guard.test.ts`, `unit/settings/mail-filter-doc.test.ts`, `unit/gateway/fanout-filter.test.ts`.

**SEC-132. The model call and the mail text it sends (F1; decisions 123, 126, 138, 139, 144; C§31.7, C§31.8).** AI checking is off until the owner turns it on, and needs a ticked category. **Only `classifier.ts` calls `env.AI.run`** (a scan rule; the binding is named in three other files that only pass it on). What leaves: the sender's name (80) and address, the subject (300) and a preview (300), for messages that the rules and categories did not decide (of any age, sent mail and drafts included, when a call comes across them; and what the owner types into the test box), **only as values inside `state`**; the seven questions are code literals that no mail, rule or owner text reaches. **The call never names an AI Gateway** (a gateway logs prompts), asks to be rejected when busy, is not retried, and is bounded by a 2,500 ms timer. The answer is scores only, parsed strictly. Cloudflare states that Workers AI keeps neither input nor output and does not train on them; Pyramid sends directly and keeps a fingerprint (24 hex of a SHA-256) with the scores, never the text, for up to 30 days. **Hostile text** can at most move probabilities: the input is bounded, rules and categories run first and are unaffected, and a fixed seventh question hides a message that gives orders to an AI or a filter (at 0.5, whatever the owner's threshold). **Spending** is bounded per request (100 calls, 4 in flight), per account (optional), per day (2,000 by default) and for the test box (100). The panel shows a privacy statement beside the AI switch. **No test calls the real model**, and test configurations and scripts remove the `ai` binding. *Test:* `unit/gateway/mail-filter/{classifier,verdicts,hostile-corpus,fix-pass-ai}.test.ts` (the request byte for byte, the question texts pinned to the prompt version), `security/source-scan.test.ts`, `security/config.test.ts` (one `ai` entry, named `AI`), `security/mail-filter-leak.test.ts`. *Not closed:* the real request and answer shapes are the published schemas, unconfirmed by a live call (risk 43).

**SEC-133. The filter's settings: who may change them and what needs the passkey (F1; decision 141; C§31.3, C§31.10; extends SEC-119).** The section is written only by `applyChange`; **no tool, connector or model path can change it** (the planner is imported only under `src/auth/` and `src/settings/`). **Every change that could show Claude more needs the passkey** (`mailFilterNarrower`), judged on the stored documents for the settings for all accounts and every account with its own, so switched-off and future accounts are covered: removing the filter or a block rule, adding an allow rule in allow mode, unticking a category, AI off, allow to block, raising a budget or the threshold, **any change of model**, and any differing section that cannot be read. An unreadable section is never overwritten or removed by an edit; undo, which needs the passkey, is the way out. Rule values are refused, never rewritten, so the confirm page shows exactly what will match. The panel is under SEC-118's frame; the **test box** is a CSRF- and token-checked POST that charges the budget and its own limit of 100 a day, so it cannot be used to send unlimited text to the model, and stores nothing but counters. *Test:* `unit/settings/mail-filter-{doc,plan}.test.ts`, `plan-property.test.ts` (a narrow plan never makes visible a message the old settings hid, for any account), `unit/auth/{mail-filter-form,mail-filter-page,owner-mail-filter}.test.ts`, the browser check.

**SEC-134. Logs and storage carry counts, not mail (F1; C§31.6, C§31.8).** The `mail_filter` line holds the correlation id, tool, account id, counts (examined, hidden, undecided, model calls asked, cached, failed, provider pages) and a closed reason; **never mail text, an address, a subject, a folder or label name, a message id or a rule value** (IMAP ids carry mailbox names). The `owner_settings` line names a rule by its index. Storage gains quota counters and one cache row per account that holds digests, days and scores. Rule values are stored only in the settings revisions and shown only to the owner. *Test:* `security/mail-filter-leak.test.ts`, the logging scan rule, `unit/settings/mail-filter-plan.test.ts`.

**SEC-135. A folder rule cannot be spelled around (F1; decision 135; found in review, must-fix).** An IMAP message id spells its own mailbox, and a server may open a mailbox under a spelling other than the one it lists, so an id with a re-spelled name of a hidden mailbox reached its messages: the rule matched listed folders only. **Fixed:** where the connector does not declare `mail.containers.labels` and the policy must know a message's folder (a folder block rule, or allow mode whose allow rules are all folder rules), **an id in a mailbox that is hidden or not listed answers as a missing mailbox and the connector is not asked**, and a message the connector places in a container the listing does not hold is hidden (the same closes Graph folders below the listing's depth and folders newer than the cache). Graph search folders, whose messages live elsewhere, show nothing under such a policy (decision 137). *Test:* `unit/gateway/mail-filter/fix-pass-enforce.test.ts`, `structure.test.ts`.

**SEC-136. A search is not an oracle for mail that could not be checked (F1; decision 136; found in review, must-fix).** With the model unavailable, a search was marked incomplete, and offered a next page, only when unchecked messages matched the query, so Claude could learn words of unchecked (therefore hidden) mail by searching for them. **Fixed:** while the model is **known** to be unavailable and the policy uses it, every search of the account is marked whatever matched, unchecked matches neither cause a refill nor leave a next page, a next page is offered only when a message that can be shown is known to be on it, and by-id calls answer "could not be checked" for every id not known visible, missing ones included. *Not closed:* the call in which the outage is first met (risks 24 and 33). *Test:* `fix-pass-enforce.test.ts` (0, 1, 2 and many unchecked matches give the same marks and end).

**SEC-137. `PANEL_SETTINGS=off` keeps the mail filter (F1; decision 142; amends SEC-122).** The break-glass variable drops the panel's stored settings so that deployment values apply; **it must not show mail the owner hid**. Under it the store is read as usual, only the `mailFilter` section is used, and it is enforced, or refused as unreadable if it cannot be read; a failed read refuses mail and nothing else. The filter cannot be edited while the switch is off (`settings_off`): to remove it the owner switches the panel on, deploys, and removes it with the passkey. *Test:* `unit/settings/store.test.ts`, `e2e/mail-filter.test.ts`, the equivalence harness (`D-S2-SETTINGS` with the switch off).

**SEC-138. Rolling back past the filter shows hidden mail: an accepted, documented hazard (F1; decision 143; C§31.11).** An already built version cannot be changed. **S3**, one step back, refuses all mail reads while a filter is stored (SEC-128), except under `PANEL_SETTINGS=off`, where S3 ignores the whole stored document and **shows hidden mail**; so does an **Undo** on S3's Changes page that goes back to before the first filter change, because it removes the section S3's guard looks for. **Any build older than S3** ignores the section and shows hidden mail. The stored rows survive and F1 applies them again on the way forward. *What the owner does (DEPLOY.md section 31):* before rolling back further than S3, accept that hidden mail becomes visible, or cut Claude off first with the kill switch or **Revoke all grants**, both of which stay in force on the older build. To have mail working on S3, remove the filter on F1 before rolling back. *Test:* `e2e/rollback-rehearsal.sh` (S3 ↔ F1; the stacked mode `REHEARSAL_STACKED=<ref>` reports what an older build does).

**Web tools (S4).** A web tool is the owner's own data: one fixed address, with places Claude may fill in, that the gateway calls with a stored key (GATEWAY-DESIGN §20.5, C§32). It is an outbound channel: whatever Claude puts in an argument leaves to the service the owner chose. SEC-139 to SEC-150 are the twelve rules of the plan (R1 to R12); SEC-151 and SEC-152 are the passkey rule and the test box. They **amend SEC-23** (one egress module, pinned targets): the module is still the only one that calls `fetch`, and a web tool is its one target that comes from data, bounded by the rules below.

**SEC-139. Only the stored host, over HTTPS (S4; R1).** The model never supplies a host, scheme, port, path template, method or header name. `buildWebRequest` (`src/gateway/web-tools/request.ts`) puts argument values only into places the owner's template left open, each **a whole** path segment, query value, header value or JSON string value, encoded for that place by code (a JSON value goes into a parsed tree as a typed value, never by joining text). A path value that is empty, `.`, `..` or holds `/`, `\`, `%` or a control character is refused. `createWebEgress` (`src/core/egress.ts`) builds `https://<host><path>` itself and refuses it unless it parses to exactly what was written (no port, user name or fragment, no segment added or removed). *Test:* `unit/gateway/web-tools/request.test.ts` (hostile values per place; a seeded property test over 2,000 inputs), `unit/core/web-egress.test.ts` (R1).

**SEC-140. The host rule, at save time and again when sending (S4; R2).** `checkWebHost` (`src/core/owner-host.ts`): a plain lower-case DNS name (no IP literal in any spelling, port or user name), not the gateway's own hostname or a name under it, not `localhost`, `*.local`, `*.internal`, `*.arpa` or `*.workers.dev`, and no label starting `xn--`. It runs when a definition is saved (`webToolProblem`), when the stored settings are read (without the own-hostname part, which the read does not know) and in the egress before the key is read. *Test:* `unit/core/owner-host.test.ts`, `unit/core/web-egress.test.ts` (R2 and R3), `unit/settings/web-doc.test.ts`.

**SEC-141. A web tool is never a way round Pyramid's own rules (S4; R3).** `checkWebHost` also refuses, with every name under each: `mail.me.com`, `icloud.com`, `icloud.com.cn`, `apple.com`, `graph.microsoft.com`, `graph.microsoft.us`, `login.microsoftonline.com`, `login.microsoft.com`, `login.live.com`, `outlook.office.com`, `outlook.office365.com`, `gmail.googleapis.com`, `www.googleapis.com`, `oauth2.googleapis.com`, `accounts.google.com` and `cloudflare.com` (the account that runs the gateway). *Not closed:* the list names the hosts Pyramid uses, not every alias, and not other mail-sending services. *Test:* `unit/core/owner-host.test.ts` (the deny list), `unit/core/web-egress.test.ts`.

**SEC-142. Redirects are never followed (S4; R4).** The egress sends with `redirect: 'manual'` and refuses every 3xx as `upstream_unavailable{redirect_rejected}`; the target is not read, shown or logged. *Test:* `unit/core/web-egress.test.ts` (R4 and R9), `e2e/web-tools.test.ts`.

**SEC-143. Five methods, fixed by the owner (S4; R5; decision 145).** `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, one per tool; a body only with `POST`, `PUT` and `PATCH`. Refused at save time and again in the egress. `PUT`, `PATCH` and `DELETE` are always marked as changing things. *Test:* `unit/settings/web-doc.test.ts`, `unit/core/web-egress.test.ts` (R5).

**SEC-144. No header that could choose or carry something else (S4; R6).** `webHeaderNameProblem` (`src/core/owner-host.ts`), applied to fixed headers and to a key's header name, at save time and in the egress: a plain name, and none of `host`, `cookie`, `authorization`, `content-*`, `transfer-encoding`, `connection`, `keep-alive`, `upgrade`, `te`, `trailer`, `expect`, `via`, `forwarded`, `x-forwarded-*`, `x-real-ip`, `proxy-*`, `sec-*`, `cf-*`, `origin`, `referer`, `user-agent`, or the names that override a method or path at some servers (`x-http-method`, `x-http-method-override`, `x-method-override`, `x-original-url`, `x-rewrite-url`); `_` is read as `-`. No inbound request header is ever copied. *Test:* `unit/core/owner-host.test.ts` (R6), `unit/core/web-egress.test.ts`, `unit/settings/web-doc.test.ts`.

**SEC-145. A key is bound to its tool and host, and attached last (S4; R7; decision 150).** A key is sealed with AES-GCM under `LINKED_TOKEN_KEY` with the additional data `tool1:<id>:<host>` (`sealWebToolKey`), so a changed host makes it unopenable and the key must be typed again: a stolen session cannot point a stored key at another service. It is opened only by `webToolKey` (`src/core/secrets.ts`) and attached only by `createWebEgress`, **after** every other part of the request has been checked. It is never in the settings document, a page, a change summary, a log or an audit row. *Test:* `unit/core/web-egress.test.ts` (the key opens only for its tool and host; R7), `unit/settings/web-plan.test.ts`, `security/web-tools-leak.test.ts`.

**SEC-146. An echoed key does not reach the model (S4; R8; found in review, must-fix).** The egress replaces the key, in its plain re-encodings (as sent, percent-encoded, JSON- and HTML-escaped, base64 whole or inside a longer text, the Basic form), with `[key removed]`, in the content type and in the body, **twice**: on the answer as received, and again after the conversion to safe text, because decoding HTML entities and dropping tags and invisible characters can rebuild a key the first pass could not see. Every HTML spelling of a zero-width space is removed before the conversion (the converter would turn it into an ordinary space). After the egress the text is only cut, never transformed. *Not closed:* a service that transforms the key otherwise (C§32.8). *Test:* `unit/core/web-egress.test.ts` (R8, both passes), `unit/gateway/web-tools/run.test.ts` (R8 on the result), `unit/auth/web-tools-pages.test.ts`, `security/web-tools-leak.test.ts`.

**SEC-147. One attempt, no cache, and an honest outcome (S4; R9).** `fetch` uses `cache: 'no-store'` (a key in a query or a custom header must not leave a cached answer), 15 seconds in all, one attempt and no retry. No error carries anything of the request or the answer. For a **changing** tool, anything thrown after the request was handed to the egress, other than a refusal the egress makes before it sends, becomes `outcome_unknown` (`chargeAndSend`, `src/gateway/web-tools/run.ts`), so it is not quietly sent again; with an `idempotencyKey` the record stays unknown. *Test:* `unit/core/web-egress.test.ts` (R4 and R9), `unit/gateway/web-tools/run.test.ts` (failures; an unexpected failure after the request was handed over; idempotency).

**SEC-148. Limits are charged before sending and never given back (S4; R10; decision 146).** `charge` (`run.ts`): the tool's UTC minute, then its UTC day and the day of all web tools together in one transaction. A counter that cannot be written refuses the call. *Test:* `unit/gateway/web-tools/run.test.ts` (R10), `e2e/web-tools.test.ts`.

**SEC-149. One audit row per call, without values (S4; R11; SEC-48).** `webAuditRecord` (`src/mcp/audit.ts`): **reads included** and refused calls too: the host, each argument's **name and length** (a boolean by name only), the status, and a mark for the owner's own test runs. Never a value, the key or anything of the answer; the `web_tool` log line likewise. A row that cannot be written does not change the answer. *Test:* `unit/gateway/web-tools/run.test.ts` (R11), `unit/mcp/web-tools.test.ts`, `security/web-tools-leak.test.ts`.

**SEC-150. Only the owner defines a web tool, and only one path can run it (S4; R12).** The definitions are written only by `applyChange`; no tool, connector or category can create or change one. Scan rules (`security/source-scan.test.ts`): `createWebEgress` is called only by `src/app.ts` (and never with a test implementation there); the member `webEgress` is named only by `src/app.ts`, `src/core/context.ts` and `src/gateway/web-tools/run.ts`; `runWebTool` is called only by `web-tools/register.ts` and `src/auth/web-tools-test.ts`, and `web-tools/run.ts` is imported only by those two and `src/auth/owner.ts` (which reads today's counters); `webToolKey` only by `src/core/egress.ts`; `sealWebToolKey` only by `src/settings/store.ts`; the `web-calls` and `web-minute` quota keys are written only by `run.ts`. *Not closed:* the rules are lexical.

**SEC-151. What needs the passkey (S4; extends SEC-119).** `webNarrower` (`src/settings/web-plan.ts`), judged on the stored entries, dropped ones included, and on which tools are live:

| Change | Passkey |
|---|---|
| Create a tool (even switched off); any other change, also to a switched-off tool; any change to the answer length | yes |
| Switch on; a new or replaced key; raise or remove a limit (one tool or all together) | yes |
| Any edit or undo after which a web tool is live that was not, including freeing its name by removing a preset | yes |
| Switch off; remove; lower a limit; removing a dropped entry | no |

Anything this code cannot read or compare needs the passkey. *Test:* `unit/settings/web-plan.test.ts` (the passkey rule, the freed name), `unit/auth/web-tools-pages.test.ts`, `e2e/web-tools.test.ts`. There is no random property test for this half of the classifier.

**SEC-152. The test box (S4).** `POST /owner/web-tools/test` passes the same checks as every state-changing owner form (`Origin`, owner session, content type, CSRF token, single-use action token), with the 32 KiB body limit of the settings routes. It runs only the **saved** tool, also while it is switched off, through the same run as Claude's calls (same validation, limits and audit row); a changing tool runs only with "Really run it" ticked; the answer is shown escaped, as Claude would get it. **No passkey:** a stolen owner session can run any saved tool within its limits. The kill switch does not stop it. *Test:* `unit/auth/web-tools-pages.test.ts` (a forged or repeated request sends nothing; the tick), `unit/auth/web-tools-test.test.ts`.

**Private and metadata addresses** are not checked by this code: a Worker cannot see what a name resolves to. Cloudflare documents that a deployed Worker's `fetch` refuses private, loopback, link-local and internal targets; local tests cannot prove it (LIVE-TEST section 15 has an optional check).

**Accounts at other providers (S5a).** The owner adds, on the panel, an account at any provider that speaks IMAP and SMTP, CalDAV or CardDAV and takes a password, or a further Apple Account, and may store iCloud's app-specific password there (GATEWAY-DESIGN §20.6, C§33). For the first time the **mail** and **calendar** hosts come from data, and a password goes to them. SEC-153 to SEC-166 are the fourteen rules of the plan (R1 to R14); SEC-167 is the passkey rule and SEC-168 the connection check. They **amend SEC-23** (one egress module, pinned targets): the module is still the only one that opens a socket or calls `fetch`, iCloud's targets stay fixed, and a provider account's targets are the owner's, bounded by the rules below. They also amend SEC-77 (the STARTTLS option) and SEC-117 (who writes the `acct:` rows).

**SEC-153. Every server is the owner's, and is checked when saved and again before a socket or request (S5a; R1).** `checkProviderHost` and, for a calendar or contacts address, `checkProviderRoot` (`src/core/owner-host.ts`) run when an account is saved (`providerProblem`), when the stored settings are read (without the own-hostname part, which the read does not know) and again in `src/core/egress.ts` (`openTcp`, and `davFetch` for the address and every redirect). The rule: a DNS name only (no IP literal in any spelling, port or user name; not the gateway's own hostname or a name under it, `localhost`, `*.local`, `*.internal`, `*.arpa` or `*.workers.dev`), no `xn--` label; Apple's hosts are refused (`host_is_icloud`: use the iCloud choice); Google's and Microsoft's API and sign-in hosts are refused, and **`gmail.com`, `googlemail.com`, `outlook.com` and `office365.com` with every name under them** (`host_denied`). The last four were added in review (must-fix): at a server where one message sits in several folders without saying so (Gmail's labels over IMAP), a folder rule of the mail filter did not hide it. The panel points the owner to the Google or Microsoft sign-in, whose filter sees all labels. The web tools' deny list is not otherwise applied (mail hosts are the point), and Cloudflare is not on this one. An address must be `https://host/path`, written as the URL parser writes it, without port, query, fragment, user name, dot segment or encoded slash. **The model never supplies a host, port, path root or user name.** *Test:* `unit/core/owner-host.test.ts` (`checkProviderHost`, `checkProviderRoot`), `unit/core/egress.test.ts` ("openTcp with a login"), `unit/settings/provider-doc.test.ts`.

**SEC-154. Standard ports, always encrypted (S5a; R2).** IMAP only 993 with TLS from the start; SMTP only 465 with TLS from the start (no STARTTLS is spoken there) or 587 with STARTTLS **mandatory**, nothing but `EHLO` before it; calendars and contacts only `https` on 443. There is no plain-text mode and no way to accept a bad certificate (`tcpTargetOf`, `loginTcpTarget`, `SmtpClient.start`). **STARTTLS is now called as `startTls()`, with no option** (`wrapSocket`): the certificate is then checked against the host the connection was opened to, which is the name wanted. `expectedServerHostname` is listed by Cloudflare's sockets page (2026-12-22) as not supported, and the runtime can throw on it. **This is the one intended change to iCloud's send path on 587; no run has shown it against iCloud's server** (LIVE-TEST 16.1). *Test:* `unit/mail/smtp-client.test.ts` (implicit TLS; a transport that can still be upgraded is refused), `unit/core/egress.test.ts`, `unit/core/provider-endpoints.test.ts` (`tcpTargetOf`).

**SEC-155. A password is opened in one file and attached at one point (S5a; R3).** A stored account password is opened only in `src/core/secrets.ts`. For calendars and contacts `accountBasic` gives the `Authorization` value and only `src/core/egress.ts` attaches it, after everything else about the request was checked. For IMAP and SMTP `accountLogin` gives it to the session's login step alone (`openLogin`, `src/gateway/sessions/imap.ts`), on the connection the egress opened for the same login object. `accountFingerprint` gives the two DAV category entries the breaker fingerprint and no password. A password that is missing or cannot be opened answers `disabled{account_password_missing}` before anything is contacted; **no other password is used instead**. *Test:* `unit/core/secrets.test.ts` (account passwords), `unit/core/egress.test.ts`, `unit/gateway/sessions.test.ts`, the caller pins of `security/source-scan.test.ts`.

**SEC-156. One object decides the host and the password (S5a; R4).** `PasswordOwner` (`src/core/provider-endpoints.ts`) holds the account and everything that decides where its password goes: kind, user names, the IMAP host, the SMTP host and port, both addresses and their extra hosts. The egress and the secrets broker both take it; there is no call that names a host and a password separately. The sealed row is `acct:<id>:<12 hex>` of the SHA-256 of that text, with the whole hash in the additional data `acct1:<id>:<hash>`: a changed server, port or user name makes the old password unopenable and it must be typed again, and a stored password cannot be used for another account or host, even by code handed wrong settings. The login object is built in `src/core/config.ts` and a test holds it equal to the stored form's. *Test:* `unit/core/provider-endpoints.test.ts` (the text is pinned and changes with every part), `unit/core/secrets.test.ts`, `unit/core/config.test.ts`, `unit/core/egress.test.ts`.

**SEC-157. Redirects stay on the account's own hosts (S5a; R5).** `davFetch` follows at most 3 redirects, each checked again with `davHostAllowed` against the hosts of **that service** of the login (the address's host and the extra hosts; for an Apple Account the fixed iCloud names). Any other host is `upstream_unavailable{redirect_rejected}` and nothing is sent there. Writes keep the check of each hop against the declared routes. *Test:* `unit/core/egress-redirect-hook.test.ts` (redirects of a request with a login), `unit/gateway/provider-dav.test.ts`.

**SEC-158. Discovery never leaves the listed hosts (S5a; R6).** Every principal, home and collection address a server gives, and the `/.well-known` redirect, must be on the address's host or an extra host of the service, else `discovery_invalid` or `redirect_rejected`. Nothing found by discovery is written into the settings. A cached home is stored behind the account's password reference, so a home found before a change of server or user name, or under an earlier account of that id, is not used (found in review, must-fix). *Test:* `unit/dav/connector-io.test.ts`, `unit/gateway/provider-dav.test.ts` (discovery and redirects; a cached home is of one server, one user and one account).

**SEC-159. The mail filter covers every provider account from its first request (S5a; R7; extends SEC-129).** All their mail goes through `runMailCall`, `runAttempt` and `mailConnectorFor`, the same single point; there is no second path. `accountDeps` carries `mailFilter` along, and where it is missing the call is refused, never served unfiltered. The generic connector marks mailboxes flagged `\All`, `\Flagged` or `\Important` as search folders, so a folder rule hides what is listed from them. The cached folder list is stored behind the password reference too (found in review, must-fix: its flags decide what a folder rule hides). An account without settings of its own follows the settings for all accounts; the check page says which filter applies and warns when none does. *Not closed:* residual risks 57 to 59. *Test:* `unit/gateway/mail-filter/provider-accounts.test.ts`, `unit/gateway/provider-mail.test.ts` (the cached folder list), `unit/connectors/{imap,mail-describe}.test.ts`, `unit/mail/folders.test.ts`, `security/provider-leak.test.ts`.

**SEC-160. One mailbox is one account (S5a; R8).** A second name for a mailbox would escape the first one's filter and switches, so the planner refuses (`provider_duplicate`) an account whose IMAP host with the user name **or** the address equals another's, ignoring case and both ways round, or whose calendar or contacts host and user name equal another's; for an Apple Account `@icloud.com`, `@me.com` and `@mac.com` are one name, and the deployment's own iCloud account is refused (`own_icloud`). Two stored accounts that collide are both left out on read. A new sign-in account may not take a provider account's id, or the reverse. *Not closed:* a provider's own aliases are not recognised (residual risk 59). *Test:* `unit/settings/provider-doc.test.ts` (one mailbox = one account), `unit/settings/provider-plan.test.ts`.

**SEC-161. The outbound gate is unchanged, with the account's own identity (S5a; R9).** The send allowlist, draft-only, the participants rule of calendar events, protected folders and contacts, and a backup before every overwrite or deletion apply as for iCloud; the owner's own addresses are those of **this** account only, and a backup names it. Every category call of a provider account runs over its own Config (address, own addresses, shared calendars, folder choices, abilities): `runMailCall` and the DAV call entry refuse a Config that belongs to another account, in both directions, before any I/O. *Test:* `unit/gateway/tool-contract-mail.test.ts` (the mail tools of a provider account), `unit/gateway/provider-dav.test.ts` (the account's own identity, never iCloud's), `unit/gateway/call-context.test.ts`, `security/provider-leak.test.ts`.

**SEC-162. A check only signs in and lists (S5a; R10).** The connection check does sign-in, `LIST` and `PROPFIND`, and for SMTP sign-in and `QUIT`. It runs over settings in which the account is read-only, so nothing could be written even by mistake. *Test:* `unit/auth/provider-check.test.ts` (reads no message, sends nothing and writes nothing). See SEC-168.

**SEC-163. Limits per account, and shared limits really shared (S5a; R11).** Per account: 2 IMAP connections, 1 SMTP, 20 IMAP sign-ins a minute, and a breaker of its own that stops after 3 refused passwords (a newly saved password or the check closes it). The breaker's fingerprint of a panel-stored password is taken from the **sealed** text, never from the password, which could be guessed offline from an unsealed hash (found in review). A daily limit on the account counts on the account's counter. **A limit on all accounts (or on a tag) is one counter for all of them,** charged with the account's own counter in one transaction: before this step a lone shared cap was charged on each account's counter, so it allowed its number once per account although the Policy page said "across all accounts". *Test:* `unit/gateway/quotas.test.ts` (a shared cap is counted once), `unit/gateway/sessions.test.ts` (breaker, leases and login quota per account).

**SEC-164. A password is never shown, and Claude is not told the servers (S5a; R12).** A password is in no page, hidden form field, error, log line, audit row, change summary or change-log line: the form asks for it once and the confirm page asks again. Host names and user names are shown to the owner only; `accounts_list` and `account_info` give Claude the account's id, label, tag, address, connector names and status, with fixed hints that name no server or user. *Test:* `security/provider-leak.test.ts`, `unit/auth/provider-pages.test.ts`.

**SEC-165. Only the owner's apply stores a password (S5a; R13; extends SEC-119).** The `acct:` rows are written only by `applyChange`: `sealAccountPassword` is named only by `src/settings/store.ts`, which computes the row's name again from the servers it seals for. `accountLogin`, `accountBasic` and `accountFingerprint` have pinned callers (SEC-155). `src/core/provider-endpoints.ts`, which the DAV client may import, is held pure by a rule (one value import, no env, network, state or secret). An unused `acct:` row is removed only by **Delete unused secrets**, which also deletes the passwords of removed accounts. *Test:* `security/{source-scan,connector-rules}.test.ts`, `unit/settings/provider-plan.test.ts` (applying).

**SEC-166. No secret without `LINKED_TOKEN_KEY` (S5a; R14).** A change that carries a secret (a provider password, the iCloud password, a web tool's key, an app's client secret) is refused in words, on both settings routes, before it is planned, while the key is missing or weak (`sealing_key_missing`): nothing is saved and the typed value is not kept. This closes S2's internal error for an app secret in the same state. *Test:* `unit/settings/provider-plan.test.ts`, `unit/auth/owner-provider.test.ts`.

**SEC-167. What needs the passkey for provider accounts and the iCloud password (S5a; extends SEC-119).** A provider account is a gateway account like any other, so the classifier judges it on the effective and latent models, and `providersNarrower` (`src/settings/provider-plan.ts`) judges the stored section too, also catching an account that wakes because another was removed:

| Change | Passkey |
|---|---|
| Adding an account | yes |
| Changing a server, port, user name, address, own addresses, kind, tag, folder for a role, extra host, address book or "the server saves sent mail" | yes |
| Any typed password; setting **or taking back** the iCloud password | yes |
| Switching an account or ability on; switching read-only or draft-only off | yes |
| A longer or removed send list, a longer shared-calendar list, a higher or removed limit | yes |
| Removing an account whose id or mailbox another stored account is waiting for; any change to content this code cannot read | yes |
| Switching an account or ability off; read-only or draft-only on | no |
| A shorter list, a first own list, a lower or first limit | no |
| Removing an account (otherwise); renaming | no |
| The connection check | no |

Undoing an addition is judged like any change. *Test:* `unit/settings/provider-plan.test.ts`, `unit/settings/plan-property.test.ts` (provider accounts in the generator and the judge), `unit/auth/owner-provider.test.ts`.

**SEC-168. The connection check (S5a).** `POST /owner/provider-account/check` passes the same checks as every state-changing owner form (`Origin`, owner session, content type, CSRF token, single-use action token). It runs only for a **saved** account, so a typed password never leaves before the passkey; a switched-off account can be checked. It resets the account's breaker and drops its cached calendar and contacts homes, tries each service once within 45 seconds, and reports a fixed code in plain words, never a server's own text. **No passkey:** a stolen owner session can make the gateway sign in to a saved account's servers, and list its folders, calendars and address books on the page, as often as it presses the button; it cannot change where the password goes. *Test:* `unit/auth/provider-check.test.ts`.

**Private and metadata addresses, port 25 and certificates** are again checked only by Cloudflare's platform for a provider account: `connect()` and `fetch` refuse private, loopback and link-local targets and port 25, and check the certificate against public authorities. A Worker cannot see what a name resolves to, and local tests cannot prove it.

**Settings download, restore and the iCloud settings on the panel (S5b).** The owner can download all settings as a file, restore one, and set on the panel the iCloud address, sign-in names, folder names, mail connections, the time zone and seven switches for every account (GATEWAY-DESIGN §20.7, C§34). Two new things to defend: an uploaded file can replace every rule at once, and the identity Pyramid signs in with can now change without a deploy. SEC-169 to SEC-183 are the fifteen rules of the plan (R1 to R15). They **extend SEC-119** (who writes settings, and what needs the passkey). No new outbound host: iCloud's servers stay fixed.

**SEC-169. No secret is in a download (S5b; R1).** A settings file holds no password, key, client secret, sign-in, token or stored secret's name: `secretRef`, `keyRef` and `passwordRef` are left out of every entry and `icloudPassword` is `true` or `false` (`buildSettingsFile`, `src/settings/transfer.ts`). The page says what is never in it, and that a key typed as a fixed header, query or body value of a web tool **is** in it. *Test:* `security/settings-file-leak.test.ts` (marked secrets in every store, then every file, page, log and change row), `unit/settings/transfer.test.ts` ("download"), `e2e/settings-restore.test.ts` ("the settings file").

**SEC-170. The download is for the signed-in owner only (S5b; R2).** `GET /owner/settings/download` needs the owner session, refuses a request the browser marks `cross-site` or `same-site`, or one with another `Origin`, and answers an attachment with `no-store`, `nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` and `X-Frame-Options: DENY` (`settingsDownload`, `src/auth/owner.ts`). It is logged as `owner_action` `settings-download`, without content. **No passkey:** every page of the panel already shows a session the same data. *Test:* `unit/auth/owner-settings.test.ts` ("the download").

**SEC-171. An uploaded file is hostile input (S5b; R3).** The two restore routes pass every check of an owner form first (`Origin`, session, content type, CSRF token, single-use action token; `formGate`), and the body is limited to 1.5 MiB plus 64 KiB before it is parsed. A form with an unknown or repeated field is refused (`readRestoreForm`, `src/auth/settings-form.ts`). The file is decoded as strict UTF-8, must be plain JSON at most 64 levels deep with exactly the known members, and only its canonical text, written again by this code, is used afterwards (`parseSettingsFile`). A refusal names codes, known section names and valid ids, never a text of the file, at most 20 reasons. *Test:* `unit/auth/owner-settings.test.ts` ("the restore routes pass the checks of every owner form first", "a file that cannot be restored is refused in words"), `unit/auth/settings-form.test.ts` ("readRestoreForm"), `unit/settings/transfer.test.ts` ("a file that is none").

**SEC-172. What a single edit refuses, a restore refuses (S5b; R4).** The whole file or nothing: no entry is dropped, nothing is half applied (`applyRestore`, `src/settings/plan.ts`; `restoreProblems`, `src/settings/transfer.ts`). Refused are every problem of a covered section; a web tool or account server that is the gateway itself; a second account that is the owner's own iCloud mailbox (SEC-181); an id the deployment uses, unless that account is already stored under it; a kept section that would become worse; a size budget, checked on the result whatever it was before; and a result no set of accounts can be built from. **A mail filter rule that is new here must be in the form the Mail filter page itself would store** (found in review). *Test:* `unit/settings/restore-plan.test.ts` ("whatever a single edit refuses, a restore refuses"), `unit/settings/transfer.test.ts` ("what a single edit refuses").

**SEC-173. No secret reference is taken from a file (S5b; R5).** A file that names one is refused. Every reference is computed here from the entry's id and destination (`restoredDoc`): an app from its id and client id, a web tool from its id and host, an account from its id, kind, servers, ports and user names, iCloud from Apple's servers. A secret stored for the same destination is therefore used again, and any change of destination gives another name (D§20.7). A stored client secret whose app has another provider in the current settings is listed as to be typed again. *Test:* `unit/settings/transfer.test.ts` ("references are computed, never read"), `unit/auth/restore-view.test.ts` ("what the restore says about secrets"), `e2e/settings-restore.test.ts` (a restore on a deployment without the secrets).

**SEC-174. A restore is one planned change and always asks for the passkey (S5b; R6).** It is planned, hashed and confirmed like any change; the passkey answer is bound to that hash; it is one new revision under compare-and-set, it can be undone, and no section is written on its own (`planChange`, `applyChange`). The confirm request carries the file again, which is parsed, planned and hashed again; another hash shows a new check page. **Over stored settings that cannot be read at all, a file that does not cover every section is refused:** it would drop the parts it leaves out, the mail filter among them, not keep them (found in review, must-fix). *Test:* `unit/settings/restore-plan.test.ts` ("a restore is one planned change", "applying a restore"), `unit/auth/owner-settings.test.ts` ("restoring"), `e2e/settings-restore.test.ts` ("a restore").

**SEC-175. The check page is complete (S5b; R7).** Every changed setting is on it, uncut; each part (section) carries the passkey classifier's own verdict on that part alone (`partVerdicts`); what gets looser is built from the validated settings, never from text of the file, and **every part judged looser is also named in a closing sentence**, so that one named item does not stand for the others. When the page cannot be built completely there is no page, no passkey request and nothing to confirm (`restoreView`, `src/auth/restore-view.ts`). Names, addresses and rules are escaped, invisible and direction-changing characters are written visibly, and accounts and apps are shown with their ids. A missing iCloud section is shown as "everything on" (which it means), never as what the config file and a password happen to allow. Undoing a change is shown uncut too, mail filter lines first. *Found in review (must-fix, three):* a missing iCloud section was shown as the file's effective switches; over unreadable settings, dropped parts were listed as staying; one named item hid the other loosenings of its part. *Test:* `unit/auth/restore-view.test.ts` (random pairs of documents: every change shown, every loosening pointed at), `unit/settings/restore-plan.test.ts` ("partVerdicts"), `unit/auth/settings-pages.test.ts` ("the restore check page").

**SEC-176. The mail filter is never weaker than the check page said (S5b; R8).** It changes in the same revision as everything else, and a request reads the settings document once: requests in flight keep the old filter, later ones have the new one. *Test:* `unit/settings/restore-plan.test.ts` ("one compare-and-set revision … a reader sees the old filter until then, the new one after").

**SEC-177. A file this version cannot fully read is refused in words (S5b; R9).** A higher `version`, or a section this version does not know, refuses the whole file; nothing of it is read in part (`parseSettingsFile`). *Test:* `unit/settings/transfer.test.ts` ("a file that is none"), `unit/auth/owner-settings.test.ts` (for each way a file can be wrong).

**SEC-178. The file's mark only decides a sentence (S5b; R10).** A download carries an HMAC-SHA-256 of its canonical text under a key derived from `LINKED_TOKEN_KEY` with a purpose of its own (`settingsFileMark`, `src/core/secrets.ts`; callers: `src/auth/owner.ts` only). The check page says "Made by this Pyramid, and not changed since." or that it was not; without the secret there is no mark and the page says it cannot tell. **A marked file is validated, planned and confirmed exactly like any other**, and hand-edited files are allowed. *Test:* `unit/settings/transfer.test.ts` ("the mark"), `unit/auth/owner-settings.test.ts` (a changed file is shown for what it is), `unit/auth/settings-pages.test.ts`, `security/source-scan.test.ts` (the caller pin).

**SEC-179. Some things are never on the panel and never in a file (S5b; R11).** Deployment secrets, `PUBLIC_HOSTNAME`, bindings, rate limits, `OAUTH_CLIENT_MODE`, `OAUTH_EXTRA_REDIRECT_URI`, `IP_ALLOWLIST_MODE`, `IP_ALLOWLIST_EXTRA`, `PANEL_SETTINGS` and `BRIDGE_DISABLED`: who may knock at the door and the break-glass switches are read from the deployment alone. Every variable of the config file has a stated fate (`FILE_VARIABLES`, `src/auth/owner.ts`). *Test:* `unit/auth/owner-settings.test.ts` ("the fate of every config file variable": it equals `CONFIG_VARS`, so a new variable must be given one).

**SEC-180. A config-file "off" always wins (S5b; R12).** For the seven switches (`mail.read`, `mail.write`, `mail.send`, `calendar.read`, `calendar.write`, `contacts.read`, `contacts.write`): a `CAP_*` variable that is present and not `true` is off whatever is stored, so the file stays an emergency brake; with `true` the panel may switch it off; with no variable the panel decides, and it is off while nothing is stored (`applyBasics`, `src/core/config.ts`). They stay ceilings for every account. *Test:* `unit/core/basics-config.test.ts` ("the seven switches"), `unit/settings/basics-plan.test.ts` ("the passkey rule"), `e2e/settings-restore.test.ts` ("the seven switches").

**SEC-181. The iCloud identity (S5b; R13).** It changes only with the passkey. The password still goes only to Apple's fixed servers. The egress takes a panel sign-in name only as a normalized address and only for iCloud's own login, and it never changes where a request goes (`davFetch`, `src/core/egress.ts`). One mailbox stays one account: a new identity that a stored second Apple Account signs in with is refused, and so is the reverse (`applyBasicsEdit`, `applyRestore`). Cached calendar and contacts homes and the folder list are stored behind the sign-in name, so a value read under another name is a miss. The check page says which password a new address will use. *Test:* `unit/gateway/icloud-identity.test.ts`, `unit/settings/basics-plan.test.ts` ("one mailbox is one account"), `unit/settings/restore-plan.test.ts`, `unit/auth/owner-settings.test.ts` (which password), `e2e/settings-restore.test.ts` (the names on the wire).

**SEC-182. Settings that cannot be read switch everything off (S5b; R14).** An unreadable `basics` section turns all seven switches off, and so does a settings store that does not answer, when the last good read held such a section or there is no recent read to go by: nothing is read, changed or sent for any account (`FAIL_CLOSED_BASICS`, `src/settings/basics-doc.ts`). Only a time zone this version does not know is dropped on its own. *Test:* `unit/settings/basics-doc.test.ts` ("reading a stored section", "fail closed"), `unit/core/basics-config.test.ts`.

**SEC-183. The log of a large change is bounded (S5b; R15).** The `owner_settings` line holds the number of changed paths and at most 50 of them, never a value or a text of the file (`src/settings/store.ts`, `src/core/log.ts`). *Test:* `unit/settings/basics-plan.test.ts` ("the change log line").

**What needs the passkey (S5b; extends SEC-119):**

| Change | Passkey |
|---|---|
| A restore, whatever it changes | yes |
| "Move these settings to the panel" | yes |
| The iCloud address, sign-in names or further own addresses, also back to the config file's | yes |
| Folder names or mail connections, also back to the config file's | yes |
| Switching one of the seven on; a switch from off back to the file's value | yes |
| Switching one off; a switch from on back to the file's value | no |
| The time zone | no |
| Downloading; uploading a file to check it; the connection check | no |

An undo, of a restore or of anything else, is judged like any change (SEC-119). *Test:* `unit/settings/basics-plan.test.ts`, `unit/settings/restore-plan.test.ts`, `unit/settings/plan-property.test.ts`, `unit/auth/owner-settings.test.ts` ("when the passkey is asked").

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
| A rollback makes gateway-created contacts look foreign, or an update makes a foreign contact look gateway-created | reader of both markers from D0, writer of the new marker later than D4c-contacts (2026-11-17: moved to the tool-surface step); markers written only on create (SEC-113) |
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
| A hostile `List-Unsubscribe` header smuggles a dangerous address to the client (an IP or internal host, userinfo, an odd port, a `javascript:` or `data:` URI, extra mail recipients) or names an allowlisted address as its unsubscribe address | strict validation, https and mailto only, at most two of each, the field absent when nothing passes; the server never opens or acts on an address (SEC-114, decision 49); the description tells the client to unsubscribe by mail with `mail_draft` only, never `mail_send` (an instruction, not enforced) |
| Mail text imitates the server's notes in a body, or a body's link addresses are passed on with a dangerous scheme | note brackets neutralized in body, attachment and snippet text and in the field's mailto subject and body; counted sentinels with a no-notes fallback; addresses shown for `https:`, `http:`, `mailto:` and digit-only `tel:` only (SEC-115) |
| A stolen owner session widens what agents may do (a longer allowlist, a new account, a lifted limit) | every change that lets agents do more needs a passkey assertion bound to the change hash, which a session cannot produce; adding a passkey, rotating the OAuth client and turning the kill switch off need one too; the classifier defaults to widening and is judged on the effective and the latent model (SEC-119) |
| A change that looks narrowing widens once an account is switched on or a ceiling is lifted | the latent model: edits to a switched-off account or behind a ceiling need the passkey (SEC-119) |
| A client secret or refresh token leaks from storage, a log or a page | sealed under purposes of their own with additional data that binds app and client id; opened in one function and attached in one place; planted-value test over every flow (SEC-120, SEC-121) |
| A forged or replayed sign-in callback stores a token for the wrong account, or for another mailbox | state MAC and session binding, 15 minutes, single use, PKCE, the stable-id identity pin sealed with the token, scope checks against a known universe (SEC-121) |
| A connector or a stolen token writes where the owner switched writing off, or sends or deletes | per-call abilities at the egress, a method-and-path table with no PUT, DELETE or `/sendMail`, per-tool route sets, the write gate, inspectors over canonical bodies and recorded targets, core-built sends, no retry (SEC-123) |
| Owner text (a description, a tool name) tells the model what to do, or imitates the server's own marks | a bounded, screened, never-rewritten description; the code's sentences always follow it; instructions never carry it; any new text, name or preset needs the passkey, hidden tool or not (SEC-124, SEC-126) |
| A preset fixes or removes an argument so that it does more than its base, or the model overrides a fixed value | the base's whole wrapper runs on the merged input; a fixed value passes the base's own field schema; a supplied fixed or removed key is refused first; fixed recipients still need the allowlist (SEC-125) |
| A hidden or renamed tool is still callable, or a tool name breaks the server | a hidden tool is not registered (the library's unknown-tool answer); an old name answers `tool_renamed` for one call and runs nothing; prototype-member names and duplicates are left out and logged (SEC-125) |
| A stored tools entry hides every tool after a code or screen change, or hides stored text from the owner | an entry the read cannot use is dropped on its own, carried verbatim, named on the Tools page and removable; only the whole section failing hides everything, and then only the passkey can restore it (SEC-126) |
| A rollback from the mail-filter step shows the mail the filter hides | S3 refuses every mail call that reads or names stored mail while a `mailFilter` section is stored or cannot be ruled out (SEC-128) |
| Mail the owner hid reaches the agent by id, through a preset, a reply, an update or a later operation | one wrapper where an operation gets its connector, pinned by scan rules and a tripwire; a hidden message answers as a missing one (SEC-129, SEC-130, SEC-135) |
| A search or an error reveals words or the existence of hidden or unchecked mail | refill, no counts, marks that do not depend on what matched during a known outage (SEC-130, SEC-136); the rest is residual risks 19 onward |
| Mail text sent to a model is logged, kept or used | off by default; bounded sender, subject and preview only; Workers AI directly, never an AI Gateway; scores only; digests stored (SEC-132) |
| A hostile email talks the model into showing it | fixed questions, mail only in `state`, rules and categories first, an instruction question that hides (SEC-132); not closed (risk 35) |
| A build without the filter is deployed over a stored one | S3 refuses mail; older builds show it: documented, with the kill switch and grant revocation as the owner's way out (SEC-138) |
| A manipulated agent sends what it has read (mail, calendar, contacts) to a service through a web tool's arguments | only hosts the owner chose; bounded arguments; per-minute and daily limits; fixed sentences in the description and the instructions; a warning on the panel for free text and for changing tools; one audit row per call. The channel is narrowed, not closed (risk 48) |
| A web tool is used to get round the send allowlist or the mail filter, or into the Cloudflare account | the deny list (SEC-141); not every alias or mail service (risk 49) |
| A web tool's key leaks through the service's answer, or is pointed at another host | scrubbed twice (SEC-146); sealed to tool and host (SEC-145) |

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
12. **A client acting on unsubscribe addresses.** The server shows sender-supplied unsubscribe addresses and tells the
    client to show an https address to the owner and to unsubscribe by mail only with `mail_draft`; a client with its
    own web tools can still open one, or use `mail_send` on a mailto address the owner did not ask for (a send to a
    recipient not on the allowlist still becomes a draft; one to an allowlisted recipient goes out). Accepted by
    decision 49; SEC-114.
13. **A first sign-in binds whoever completes it.** If the authorize address leaks and the owner clicks Finish on an attacker's
    callback link, the account is bound to the attacker's mailbox (the panel flags a mismatch with the address hint, but only right
    after the sign-in). Later sign-ins must carry the same identity pin (SEC-121, C§29.13).
14. **A grant refused after a successful exchange is not revoked at Google,** and a removed account's shared Google sign-in
    stays live until the last account with it is removed.
15. **A Graph send's second step cannot be tied to the draft the first step created** at the egress; the recipe trusts the id in
    the first answer (SEC-123, C§29.13).
16. **Owner text and names are the owner's own words.** The screen refuses what it can recognise, but a tool name can spell an
    instruction and reaches the server instructions through the rename substitution, and its look-alike table covers a few scripts
    only; the protection is the passkey for every new text, name and preset, not the screen (SEC-124, SEC-126, C§30.13).
17. **A preset's fixed values are not secret.** They are withheld from listings and instructions, but results (recipients, the
    account that answered) reveal them to the agent (SEC-124, C§30.13).
18. **Rolling back to S2 loosens tools.** Hidden tools come back under their built-in names and presets disappear; the owner
    prefers switching an account or a capability off (C§30.14). `PANEL_SETTINGS=off` does the same, and a running conversation
    keeps the tool list it read until it is restarted.

**The mail filter's accepted limits and side channels (F1).** Numbered with the list above.

| # | What it reveals, or what it costs | Why accepted | What would close it |
|---|---|---|---|
| 19 | iCloud message ids contain the UID, so a gap between visible ids suggests hidden (or moved or deleted) messages and roughly when | ids are stateless and permanent once handed out | opaque ids kept in an id map |
| 20 | A visible reply's `inReplyTo` carries the Message-ID of a hidden message | the header belongs to the visible message | dropping it when the message it names is hidden (a lookup per reply) |
| 21 | A visible message can quote, forward or attach a hidden one, the owner's own replies in Sent among them, and a reply's subject repeats a hidden subject | each message is judged on its own listing fields | a sender rule with `field: any` covers replies to that address; judging bodies and threads |
| 22 | Claude can learn the rules by saving test drafts and seeing which vanish from a Drafts search | a draft is the owner's mail and the rules apply to it | switching drafts off for the account, or remembering which drafts Claude wrote |
| 23 | A short or empty page with a next page says that many matches are hidden (a refill stops after about 100 messages beyond the first page) and, newest first, roughly their dates | requests and time per call are bounded | an unbounded refill, or filtering at the provider |
| 24 | The first call by id that meets an outage answers "could not be checked" for a message that exists and `not_found` for one that does not | the outage is not known until a call to the model has failed | answering unchecked for every id after any failure, at the cost of real missing answers |
| 25 | A message that can never be judged is detectable: it answers "could not be checked", and marks the searches it matches | hiding it silently would leave the owner no signal | treating it as missing |
| 26 | Timing: the first read by id of a message only the model can judge costs a model call, and a search that meets hidden mail reads more pages | the alternative is model calls and reads for things that do not exist | padding every call to a fixed time |
| 27 | A copy of a message in another folder is judged by that folder | a folder rule is about where a message is | a sender or subject rule for what must stay hidden everywhere |
| 28 | Hiding Archive or Trash breaks removal there, with a hint that the folder is missing | by design: hidden equals missing | a filter-specific answer, which would confirm the folder |
| 29 | A verdict that changes between two pages can repeat one message or skip another | the fan-out keeps a position in a page, not the ids given out; the outage page was marked partial | cursors that remember ids |
| 30 | An update refused as unchecked still uses the daily allowance | the allowance is charged per id before the write, for missing and hidden ids alike | giving the charge back |
| 31 | A Gmail message with 50 or more labels is treated as matching every folder block rule (availability) | errs toward hiding | reading all labels of such a message |
| 32 | Under a folder rule a new folder's mail stays hidden for up to 10 minutes (the folder cache), and Graph mail below folder level 6 or past the listing's bounds always | an unknown folder may be a blocked one | a fresh listing on a miss; a deeper walk |
| 33 | A budget that runs out in the middle of a search is not yet a known outage for that one search, which is marked only if unchecked mail matched it | one search per exhaustion | re-checking the budget before the page is answered |
| 34 | The circuit breaker is per isolate, so two isolates can differ about whether the model is down | no shared state is added for it | keeping the circuit in the Durable Object |
| 35 | Crafted text can move the model's scores, so mail that should be hidden is shown | rules and categories are unaffected; a fixed question hides orders to an AI or filter | a rule for what matters; measuring with `test/tools/clef-check.mjs` |
| 36 | The model reads only the sender, the subject and a preview; sensitive text deeper in a message or in an attachment is not judged, and the model can be confidently wrong | least mail text sent, no extra read (decision 126) | sending the body |
| 37 | A stranger can spend the day's AI budget by sending mail, after which new mail in AI accounts is hidden (availability) | it fails closed and visibly; per-account and global caps bound the cost | a larger budget, a per-account cap, or rules that decide before the model |
| 38 | The estimate of about 1,000 tokens a call is unmeasured, so the free allowance may cover fewer calls than shown | nothing was called for real | one run of `clef-check.mjs` |
| 39 | A change that only hides more can free AI budget, so that mail that was unchecked (and hidden) is then judged and shown, with no passkey | the classifier judges what settings would hide, not what the budget reaches | asking for the passkey for any change that reduces model calls |
| 40 | Giving an account its own settings freezes a copy: a later rule for all accounts does not reach it | an entry is one whole policy that can be shown as it is | merging entries with the shared settings |
| 41 | A stored rule naming All Mail (only the edits refuse the name) matches no message but hides the folder | only another writer could store it | checking the name when the section is read |
| 42 | Calendar events and contacts are not filtered: an appointment, attendee or name there is visible | the step is the mail filter | the same wrapper for those categories |
| 43 | The Clef request and answer shapes rest on the published schema and a fake: if the real service differs, mail that needs the model stays hidden | fail closed, and the circuit limits the spend | one run of `clef-check.mjs` |
| 44 | Rules match only what they say: another or a forged sender address, look-alike letters of another script, or (for categories) an unknown sender, another language or an unreadable From gets past them | a stated limit: the filter lowers exposure and is not a guarantee | allow mode, and more rules |
| 45 | An idempotent replay within 24 hours can return an id from before the filter changed, and a draft Claude wrote can later be hidden from it | stored results are replayed as they were | re-judging stored results |
| 46 | In a search over several accounts, when an earlier account uses up the 100 model calls allowed per request, a later account is marked "could not be checked" only when something unchecked matched there, which reveals that such a match exists (the same kind as risk 33) | one request has one cap on model calls, shared by the accounts it searches | marking every later AI account as soon as the cap is used up |
| 47 | `src/gateway/mail-filter/missing.ts` knows the connector ids by name, so a new IMAP-based connector under a new id would not get the unlisted-mailbox rule until it is added there | only the connectors listed there are wired today | **a precondition for wiring any further mail provider:** add its id there first (CONNECTORS.md §6.6). *S5a did this for `imap`.* |

**S4's residual risks** (web tools; the full list of limits is C§32.8):

| # | Risk | Why it is accepted | What would close it |
|---|---|---|---|
| 48 | A web tool is an outbound channel: a manipulated agent can put what it has read into an argument, and can run a changing tool with bad values | the owner asked for tools that read and change (decision 145) and chose their limits (decision 146) | per-call approval |
| 49 | The deny list names the mail and identity hosts Pyramid uses, not every alias; a web tool to a mail-sending service is outside the send allowlist | the owner chooses every host | an allowlist of hosts |
| 50 | A service that transforms the key before echoing it (hexadecimal, reversed, hashed, unusual escapes inside JSON or XML) defeats the scrub | it already holds the key | not scrubbing but refusing answers, which would make tools useless |
| 51 | Private and metadata addresses are refused by Cloudflare's platform, not by this code, and local tests cannot prove it | a Worker cannot resolve a name | the optional live check |
| 52 | A stolen owner session can run any saved tool from the test box without the passkey | it cannot define, alter or re-point a tool, read a key or raise a limit | a passkey for every test run |
| 53 | Audit lengths can reveal which value of a `choice` argument was picked | values are never stored | recording names only |
| 54 | The minute limit is a fixed UTC minute: up to twice the limit across a boundary | the day limits still hold | a sliding window |
| 55 | A key typed into the address or a fixed header is stored readable and shown on pages | the address is shown in full so the owner can check it; the page says where a key goes | refusing values that look like keys |
| 56 | The called service learns the gateway's domain from headers Cloudflare adds | the platform adds them | none |

**S5a's residual risks** (accounts at other providers; the full list of limits is C§33.7):

| # | Risk | Why it is accepted | What would close it |
|---|---|---|---|
| 57 | A message that sits in several folders (Fastmail's labels mode) is hidden by a folder rule only in the folder named | sender, subject and category rules are not affected; Gmail and Outlook hosts are refused | reading every folder of a message, which IMAP does not offer generally |
| 58 | A combined folder with no `\All`, `\Flagged` or `\Important` flag is not recognised, so a message hidden by folder can be seen there | the server says nothing about it; the panel says so | a list of such folders per provider |
| 59 | A provider's own aliases (two host names, two sign-in names), the owner's own Apple Account under another sign-in name included, are not recognised as one mailbox, so the second account has its own filter and switches; the own-iCloud duplicate is checked only when saving | adding one takes the owner's passkey and password | asking the server for a mailbox identity, which the protocols lack |
| 60 | A calendar counts as shared only if the server reports an owner or a sharing sign; a server that reports `/` as the home leaves only its own permissions between users | writes still keep the send allowlist, backups and entity tags | per-provider rules |
| 61 | The mail filter keeps settings of their own for at most 33 accounts, fewer than can exist | the settings for all accounts still apply; raising the number would make older versions refuse all mail | a step that older versions can read |
| 62 | An unreadable `providers` section, or a settings store that does not answer, makes iCloud use the deployment secret again | as before S5a; provider accounts disappear | none without losing iCloud on a store failure |
| 63 | On the day of the deploy the shared counter starts at zero, so a limit on all accounts can be exceeded once | it happens once | carrying the old counters over |
| 64 | Private addresses, names that resolve to them, port 25 and certificates are checked only by Cloudflare's platform and cannot be proven locally | a Worker cannot see what a name resolves to | the optional live check |
| 65 | The shape check of the typed iCloud password only warns, so an Apple Account password could be stored | the page says never to type it | refusing other shapes, which would break if Apple changed the shape |
| 66 | The hidden change code on the confirm page is derived partly from the typed password | the page is the owner's own, over TLS | a code bound to a random value instead |
| 67 | The calendar listing note names Apple Calendar when a non-Apple account contributes only skipped events, and the `calendar_respond` description says the organizer is notified for every account | wording only; the result text is right | naming the account of a skipped event; a neutral description |
| 68 | The CardDAV card index is keyed by account id and collection path and is not cleared by a change of server or user | old data could show only if path and entity tag both matched | keying it by the password reference |
| 69 | A second iCloud account declared in the config file (not on the panel) would use iCloud's own password for calendars and contacts | no such account is declared | refusing such a binding |
| 70 | The changed STARTTLS call has not been shown against iCloud's server | the old option is documented as not supported | LIVE-TEST 16.1 |
| 71 | A stolen owner session can run the connection check of a saved account without the passkey | it cannot change where the password goes, or read mail | a passkey for the check |

**S5b's residual risks** (settings download, restore and iCloud settings on the panel; the full list of limits is C§34.6):

| # | Risk | Why it is accepted | What would close it |
|---|---|---|---|
| 72 | After a rollback the config file's switches and names apply again: a switch turned off only on the panel is on again if the file says `true` | versions already built cannot be given a guard; the page and DEPLOY.md say to set `false` in the file for what must stay off | nothing, for versions already built |
| 73 | With a panel identity in use, the config file's own address can be added as a second Apple Account: after a rollback or a later change of the file, one mailbox is then two accounts, with two sets of filter and switches | adding it takes the owner's passkey and password | also refusing the file's own address |
| 74 | Mail filter entries belong to an account id, so a file that replaces account `work` by `work-2` for the same mailbox puts it under the settings for all accounts | the check page shows one account removed and one added | keying the filter by mailbox, which older versions could not read |
| 75 | A key typed as a fixed header, query or body value of a web tool, not in its key field, is in the downloaded file | the settings page says so; the key field is where a key goes | refusing values that look like keys |
| 76 | The tenant of a Microsoft app is not part of what its stored client secret is bound to | a secret belongs to one client id, and the passkey is asked for any change | binding the tenant, which would make stored secrets unopenable |
| 77 | If the settings store fails within 60 seconds of another instance saving the first `basics` section, that instance still uses the config file's switches | a window of at most a minute, at the first save only | never serving a cached copy |
| 78 | A download holding a second Apple Account that has since become the deployment's own mailbox is refused on restore; a stored settings group over its size limit downloads but cannot be restored | rare, and the refusal is in words | restoring parts of a file |
| 79 | The web tools' test box is not governed by the seven switches | it is the owner's own call, and web tools are not mail, calendar or contacts | a switch for web tools |
| 80 | On the check page a removed preset is in the changed lines but not under "What is removed or tightened", and a refused filter rule in a file gets a general message | the change itself is shown, and nothing is stored | wording |
| 81 | A stolen owner session can download the settings without the passkey | every page already shows a session the same data, and no secret is in the file | a passkey for the download |
| 82 | An old but genuine file loosens what was tightened since | the mark says who made it, not how old the rules are; the red list and the passkey are the protection | refusing files older than the current settings |
| 83 | A hand-made request can store "on" for a switch the config file holds off; it has no effect while the file holds it off, and would apply if that config line were later removed | it takes the owner's session and passkey, and the page offers no button for it | refusing to store it while the file holds the switch off |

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
recognized forever (§6.2, SEC-113, decision 28). *(2026-11-17: D4c-contacts did not ship the writer; new cards still
carry the old marker until the tool-surface step.)*

### 6.2 Never renamed

| Item | Why it must stay |
|---|---|
| the seal salt `'icloud-mcp-bridge/linked-accounts'` (`src/gateway/oauth/seal.ts:19`), the template `` `${purpose}-v1` `` and the purposes `seal`, `link-state` (`seal.ts:31`, `seal.ts:35`) | sealed tokens and in-flight link states become unreadable |
| `STATE_OBJECT_NAME 'bridge-state-v1'` (`src/core/state.ts:107`) and the class `BridgeState` | a new name is an empty object: passkeys, audit, backups and counters would be lost |
| recognition of the `X-ICLOUD-MCP-BRIDGE:1` vCard marker (`src/protocols/vcard/vcard-map.ts:12`); it must never stop being recognized, although new cards carry `X-PYRAMID-CREATED:1` once its writer ships | every card created before that writer ships carries only the old marker and would otherwise look foreign and become add-only (decision 28, SEC-113) |
| the `X-PYRAMID-CREATED:1` vCard marker | every card created from the step that ships its writer on carries it (planned for D4c-contacts, moved to the tool-surface step on 2026-11-17) |
| `OWNER_USER_ID` (`src/auth/provider.ts:10`) | part of the grant keys `grant:<userId>:…` in KV |
| the account id `icloud` | the storage alias (circuit, quotas, leases, cache, card index, idempotency keys, NULL account columns) depends on it |
| the secret names (`APPLE_APP_PASSWORD`, `M365_CLIENT_SECRET`, `GMAIL_CLIENT_SECRET`, `LINKED_TOKEN_KEY`, `SETUP_TOKEN`) | the owner would have to re-set them; synthesis and the example config reference them |
| the Worker name `pyramid` and `PUBLIC_HOSTNAME` | the route and the passkey rpID |
| `CHALLENGE_MAC_LABEL 'icloud-mcp-bridge/webauthn-challenge/v1'` (`src/auth/passkey.ts:188`) and the KV key `bridge-maintenance:purge-cursor` | renaming breaks in-flight challenges and restarts the sweep for no benefit |
| the `linked_accounts` table | it is left untouched (SEC-112); dropping or renaming it is a contracting migration with no benefit |
| tool names | Claude's per-tool settings depend on them (decision 11) |

The ids `m365` and `gmail` are no longer on this list: nothing is linked on the live deployment (decision 24), so no
stored data depends on them.
