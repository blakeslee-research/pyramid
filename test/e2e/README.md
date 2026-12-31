# End-to-end tests

The unit suites test every module on its own, with fakes on both sides. These tests drive the **whole Worker as one
system** — the gap in which two real defects had slipped past the unit tests (owner-page forms that a real browser
refused, and a startup crash caused by generating random numbers at module load).

| Command | What runs | Time |
|---|---|---|
| `pnpm run test:e2e` | `test/e2e/{mcp,linked,mail-filter,mail-unsubscribe,web-tools,provider-accounts,settings-restore,canary}.test.ts` in workerd (vitest workers pool, `vitest.e2e.config.ts`); `linked.test.ts` drives the scripted Google and Microsoft servers in `test/e2e/providers/` | ~1 min |
| `pnpm run test:boot` | `test/e2e/boot-smoke.sh`: a real `wrangler dev --local` boot, checked with `curl` | ~10 s |
| `pnpm run test:rehearsal` | `test/e2e/rollback-rehearsal.sh`: the previous deploy step and this tree on one persisted store, old, new, old, new (see its header for what it covers) | ~2 min |

Invoke scripts with `pnpm run …`; `pnpm deploy` is a built-in pnpm command, not the `deploy` script.

`vitest.e2e.config.ts`, like the unit configuration, drops the source maps of dependencies (`dropDependencySourcemaps()`,
`test/tools/drop-dependency-sourcemaps.ts`). The pool sends a test file's modules to workerd in one message with a limit of
32 MiB; with the larger Worker, three end-to-end files went over it when the files ran together.

## What is real and what is replaced

`test/e2e/helpers.ts` calls the Worker's real entry point (`src/index.ts` default export, then `app.ts` `handleFetch`).
Everything behind it is real code:

- the edge guard, the token guard and the auth front;
- `@cloudflare/workers-oauth-provider` on the test KV binding;
- the `BridgeState` Durable Object;
- the MCP handler and the SDK;
- the real tool layer (`src/gateway/tools.ts`) and the real mail, calendar and contacts categories and connectors behind it;
- the real egress (`createEgress`), so the host pin, header allowlist, redirect checks and credential placement all
  run.

Only the outermost I/O is replaced:

- **DAV** traffic goes to `FakeDav` (`test/fakes/fake-dav.ts`), an in-memory iCloud. It is seeded with calendars in
  each sharing state, events (recurring, an invitation, plain) and Apple and bridge-created vCards.
- **IMAP and SMTP** go to `ScriptedConnector` transcripts (`test/fakes/scripted-transport.ts`). These are built from
  the iCloud-shaped pieces in `test/unit/mail/helpers.ts` and `test/fixtures/mail/**`, and every byte the bridge
  writes is checked. Composed messages are predictable because the Message-ID UUID is pinned per call and the
  services get a fixed clock.
- **Google and Microsoft** traffic goes to the **scripted provider servers** in `test/e2e/providers/` (below), reached
  without any production seam: the Worker's egress calls `fetch()` only in `src/core/egress.ts`, so the test replaces
  what that `fetch` meets. Tool calls use the egress the call-deps seam builds (`World.egressFor`, whose `fetch` is
  `World.linked`, the `ProviderWorld`). The owner pages (the sign-in finish, the Google revoke of an account's
  clean-up) use the egress `makeDeps` builds, whose final call is the global `fetch`: while `World.linked` is set,
  `World.fetch` replaces `globalThis.fetch` with a function that answers the four provider hosts
  (`login.microsoftonline.com`, `graph.microsoft.com`, `accounts.google.com`/`oauth2.googleapis.com`,
  `gmail.googleapis.com`) from `World.linked` and passes every other host through (`interceptProviderFetch` in
  `test/e2e/helpers.ts`). The Durable Object namespace, KV and `LINKED_TOKEN_KEY` (`E2E_LINK_KEY`, which seals the apps'
  client secrets and the sign-ins) are the real bindings the harness already uses.

The I/O fakes enter through the documented test seam, `app.ts` `__setCallDepsForTest` (test mode only). The tool layer
still builds its own per-call dependencies and service state (the observe-mode checked egress, the realm check); the
installed function receives the app's dependencies and changes only `deps.egress` (the real egress over the fakes) and
`deps.now`. No production code path is bypassed. No end-to-end test uses the fake-entries seam
(`__setEntriesForTest` in `src/gateway/tools.ts`).

Each scenario (`World.create()`) also gets the following:

- **Its own Durable Object instance.** A namespace wrapper maps the production object name to `<name>#<world>`.
- **An empty KV.** KV is shared by the tests of one file, so each world wipes it first.
- **Always-allowing rate limiters** from `test/fakes/test-deps.ts`. The local `RL_AUTH` binding allows only 30
  requests per minute.

A request can override any variable for itself alone (`w.send(req, { env: { BRIDGE_DISABLED: 'TRUE' } })`), which is
how the tests exercise capability switches and both kill switches. The owner flows (setup, passkeys, consent, owner
actions) reuse `test/unit/auth/helpers.ts`, with `SoftAuthenticator` as the passkey.

## `mcp.test.ts`: scenarios and requirements

| Scenario | SEC |
|---|---|
| **First-time story.** Unauthenticated `/mcp` gets 401 with `resource_metadata`, no service is built and nothing leaves the Worker. Both metadata documents (no `registration_endpoint`, no CIMD field). Setup token and passkey enrollment, then OAuth client creation and arming. Authorization code flow with PKCE S256 and `resource`, consent with a UV passkey, and the `iss` parameter. Code exchange (900 s, scope `mcp`), then `tools/list`. A replayed code is refused and revokes the grant. | 1, 3, 4, 5, 6, 8, 11, 12, 45, 52, 57 |
| An approval without arming is refused (`not_armed`), and only after the passkey. | 45, 53 |
| **Protocol forms.** 2026-07-28 `server/discover` (cache hints), `tools/list` and `tools/call` with `_meta` and the headers. A 2025-era client (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`, with and without the version header, and with a client-sent session id). The mismatched-header client and missing headers. GET/DELETE give 405, a batch gives -32600, a foreign `Origin` gives 403, OPTIONS gives 405, and `/mcp/x` gives 404. | 16, 32, 35, 41 |
| **All 20 tools**, each checked for result shape (D6b contract: second-format ids, `account` on every write, `{items, sources, partial, nextCursor}` from the read tools, `account` and `tags` after `id`): one JSON text block, the per-response `⟦untrusted⟧` nonce, no forged marker in the data, and every string sanitized. Hostile mail (zero-width, bidi, forged marker) comes back sanitized. `mail_get` and attachments are read without marking anything read (EXAMINE, BODY.PEEK). | 30, 36 |
| **Outbound gates.** A send to an allowlisted recipient produces exactly one `RCPT TO` and one Sent copy. A send to a non-allowlisted recipient opens no SMTP connection and APPENDs a draft, with the gate in the result. A reply to an original with an attacker Reply-To becomes a draft. `mail_update` into Drafts or Sent is refused before any mailbox is touched (review D-2). | 18, 21, 44 |
| **Calendar.** A create with allowlisted attendees writes ORGANIZER and ATTENDEE. A create with a non-allowlisted attendee is written without attendees, and the result says who was removed. A write to a shared calendar is refused with zero PUTs. Update and delete take a backup before writing, and the backup exists at the moment the DELETE arrives. A delete consumes the `deletes` quota. A respond to an `@me.com` invitation sets PARTSTAT. | 20, 42, 47 |
| **Contacts.** Replacing an email on a card the bridge did not create, renaming it, and creating a duplicate name are each refused with zero PUTs. A delete takes a backup first and consumes both quotas. PHOTO URLs are never fetched. | 24, 46, 47 |
| **Audit.** Every write tool leaves a row with no addresses or subjects; read tools leave none. | 48 |
| **Capability switches.** With a write family off, its tools are absent and a direct call is refused with no write. Malformed switches fail closed. A service group that throws during construction takes only its own tools away. | 16 |
| **Lifecycle.** Refresh rotation. A token for another resource is refused. A code exchange naming another resource is refused, the claim on the code is released, and the right exchange then succeeds. A new approval replaces the client's earlier grant. | 2, 11, 12 |
| **IP allowlist.** It blocks `/mcp` and `/token` from a non-allowlisted or missing address, while browser routes keep working. | 13 |
| **Kill switches.** The soft switch returns 503 on `/mcp` and `/token`, owner pages keep working, and turning it off restores the grant. The hard switch `BRIDGE_DISABLED` does the same for `true`, `TRUE`, ` yes `, `1` and `flase`, and lets `false`, ` False ` and `''` through. | 14, 58 |
| **Revoke-all and client rotation.** Revoke-all rejects the old access and refresh tokens at once, and a fresh authorization works. After client rotation the old client is refused at `/token` and on `/mcp` and cannot start an authorization; the new client can. | 12, 57 |
| **Fail closed.** No token, garbage tokens and forged tokens of the issued shape produce zero egress (no `fetch`, no socket, no DAV request) and never build a service. Three upstream authentication failures open the circuit, after which there is no Apple contact for mail, calendar or contacts until the owner resets it. | 1, 15, 51 |
| **Review D-1.** An event whose RRULE can never occur must not crash or hang `calendar_list_events`. The other events are listed, and the hostile series is reported as skipped and contributes only its stored component (flagged `recurrenceUnexpanded`). A sentinel in ical.js turns an unbounded loop into a quick failure, so the suite cannot hang. This is a normal passing test; the fix is `src/protocols/ical/rrule-safety.ts`. | — |
| **Tool contract (D6b).** `tools/list` is exactly the 20 tools in order, with no account, label or tag in any description or schema, and the same text whatever the capability switches. `accounts_list` and the reshaped `account_info` (accounts with status and health, limits and usage per scope). A read tool given `account` and a write without `account` are `invalid_input`; an unknown account or tag is refused. First-format ids and a `p1.` cursor answer `stale_id{legacy_format}` with nothing sent upstream. An idempotent write replayed returns the stored result with second-format ids and writes once. | 80, 81, 82, 96 |
| **`p2.` paging.** `mail_search` over three IMAP pages and `contacts_search` over three pages with a server-held cursor: every item once, in order. The cursor is refused (`invalid_input{cursor}`) for another query, another tool, a tampered handle and an absent one, without any upstream contact, and still works afterwards. | 89 |

## `linked.test.ts`, `providers/` and `mail-unsubscribe.test.ts`

`linked.test.ts` runs **Google and Microsoft mail accounts end to end**: the real Worker entry, the OAuth front, the owner
panel, the settings store, the `BridgeState` Durable Object, the MCP handler, the tool layer, the Graph and Gmail
connectors, the core's send recipes and the egress. Only the providers' HTTP endpoints are scripted (`providers/`, below).
It runs **four accounts**, one personal and one organisation account per provider (Microsoft: Outlook.com and a work
tenant, one app with the `common` authority; Google: gmail.com and a Workspace domain, one app), each through the whole
flow: the app entered on the panel (with a real passkey step-up from the soft authenticator, since every widening change
is bound to its change hash), the account added (passkey), signed in (start, scripted authorize, callback, finish), reads
(folders, a search with a second page, opening a message), a draft saved, a send to an allowlisted recipient, a send to a
non-allowlisted one that becomes a draft, a move, a flag and a trash. The rest of the file covers refusals at sign-in, a
re-sign-in as another person, a read-only re-sign-in that narrows, a switch that blocks the next write, removal that
purges and revokes at Google, undo, token expiry and rotation, throttling and writes whose outcome is unknown, no secret
in any response or log, and a `tools/list` that never names an account.

### `providers/`: the scripted Google and Microsoft servers

Test code only; no real provider, account, token or address exists in it (every value is a fixture and every token
carries the word `FAKE`). Each server answers the way the provider's documentation says, and records, **as a violation
that fails the test**, anything the product's egress table forbids: a method other than GET, POST or PATCH, a `PUT` or
`DELETE`, `/sendMail`, an `/upload/` path, a path outside the table, a client secret anywhere but a token request,
credentials on Google's revoke, a protected destination, a body outside the closed key sets. A test calls
`assertClean()` after every scenario, so a forbidden request fails the test even when the product happens to survive it.

| File | Stands for |
|---|---|
| `token-server.ts` | The sign-in side and the shared kit: both authorize endpoints (the client must be registered, the redirect URI must match exactly, PKCE S256, the flow parameters the product promises), the token endpoints (client authentication per app, single-use codes, the verifier against the challenge, Microsoft's refresh-token rotation, Google's non-rotation, an `id_token` on the code exchange, `invalid_grant`), Google's revoke, and the bearer check the mailbox servers use. A scripted consent says who signs in and what they tick (a permission left unticked, an extra one, one the product does not know, a refusal, no refresh token). |
| `graph-server.ts` | A stateful Microsoft Graph mailbox, one per signed-in identity: well-known folders (with or without `archive`, because personal mailboxes are unconfirmed), messages, paging, create a draft from base64 MIME, move (the id kept under immutable ids), PATCH of read state and flag, send of a draft (202), scope checks as Graph documents them, and injected faults (throttling, errors, a lost answer after the request took effect). |
| `gmail-server.ts` | A stateful Gmail mailbox, one per signed-in identity: labels, messages with label ids, threads, a label-change history, modify (`SENT` and `DRAFT` can never be applied), trash (an empty body), drafts, send (a thread is honoured only when the message really belongs to it), profile, scope checks, and the same injected faults. |

**How the Worker reaches them** is described under "What is real and what is replaced" above (`World.linked`, `ProviderWorld`,
`interceptProviderFetch` in `helpers.ts`); no production seam was added for it.

`mail-unsubscribe.test.ts` drives `mail_get` and `mail_search` over constructed newsletters: the `unsubscribe` field and
its validator (identical duplicate headers collapse; different ones give no field), link markers, body cuts and the
published `mail_get` description. Every message id it passes is read from one `mail_search` first.

## `provider-accounts.test.ts`: accounts at other providers (S5a)

The real Worker entry, owner panel (with the passkey), settings store, sealed passwords, generic connectors, sessions and
egress; the provider's IMAP, SMTP and DAV servers are fakes (`test/fakes/fake-providers.ts`; its DAV paths are not
iCloud's shapes). An account is added on the panel, checked, listed in a new session and used for mail, calendar and
contacts. Three facts it pins: an account's own send list only narrows the global one, and `OUTBOUND_ALLOWLIST` limits
both; a switched-off account answers `invalid_input` / `unknown_account` to the tools, not `disabled`; an account follows
the mail filter settings for all accounts until it is given its own entry, and only then takes its own rules. The last
test sets iCloud's password on the panel and takes it back.

## `settings-restore.test.ts`: the Settings page, iCloud settings, download and restore (S5b)

The same real Worker, with fake IMAP, SMTP and DAV servers for iCloud and for one provider account, and a fake web
service. With nothing set on the panel, the tools and an iCloud read are unchanged, and moving the settings to the panel
changes nothing for Claude. A switch turned off (no passkey) takes its tools off the list for every account, so a call
answers as for a tool that does not exist; on again needs the passkey. A switch the config file holds off stays off even
when the form is posted by hand (it takes the passkey, is stored, and has no effect). An iCloud identity set on the panel
is on the wire for IMAP, SMTP, DAV and the connection check, and nothing cached under the other name is used. The
download holds no password, key, sign-in or secret name, and is refused to another site. A restore names what gets
looser (removed mail filter rules first), stores the downloaded document as one change, and Undo returns the exact state
before it. On a deployment without the secrets, the account and iCloud answer `disabled` / `account_password_missing`, the
web tool `disabled` / `web_key_missing`, and `Still needed` lists all four until each is typed. A file that is not JSON,
newer, has an unknown section or names a stored secret is refused with a sentence and nothing stored; a file changed
between the check and the confirmation shows a new check page.

## `canary.test.ts`: the whole-run leak canary (SEC-31, SEC-33)

One long run covers successes, refusals, upstream failures, malformed input carrying the secret, and errors whose
message carries the secret: an IMAP `NO` that echoes the password, a DAV 500 body, a thrown DAV error naming the Basic
header, and a socket connect error. It also covers refresh, re-login, client rotation, the kill switch and revoke-all.

At the end, the run searches these places:

- every HTTP response (status, headers and body);
- every tool result;
- every audit row;
- every backup;
- every captured `console.*` line, including output the OAuth provider and MCP SDK write themselves.

It looks for these values:

| Value | Where it may appear |
|---|---|
| The app-specific password, in every encoding (raw, base64, base64url, SASL PLAIN, HTTP Basic) | Nowhere |
| The setup token | Nowhere |
| The OAuth client secret, raw or URL-encoded | Only in the one response that shows it |
| Each authorization code, access token and refresh token | Only in the response that issues it |
| Owner session cookies | Only in the `Set-Cookie` that sets them |
| Email addresses and the subject the run used | Never in a log line |

A third test guards against a vacuous run by checking that the error paths were actually exercised.

The audit log records model-supplied ids that are syntactically valid as targets (DESIGN §6.13), whatever text they
contain. The canary therefore uses malformed ids for its secret-bearing inputs.

## `boot-smoke.sh`: real runtime boot

The vitest workers pool tolerates some global-scope work that workerd under `wrangler dev`, and at deploy, rejects.
The script starts the Worker with `wrangler dev --local`, using a throwaway copy of `wrangler.jsonc` and an env file,
both in a temporary directory outside the repository. The env file holds a strong random setup token, a dummy
password, and `IP_ALLOWLIST_EXTRA=127.0.0.1/32`, so the allowlist stays enforced, as `test/browser/start-worker.sh`
does. Once the Worker is up, the script checks that:

- it booted with no startup exception (on failure it stops at once and prints the log);
- an unauthenticated `/mcp` gets 401 with the `resource_metadata` challenge;
- both metadata documents are served;
- `/owner/login` is served with the strict CSP and `X-Frame-Options: DENY`;
- OPTIONS gets 405, `/mcp/x` gets 404, a foreign `Origin` on `/token` gets 403, and `/setup` is served;
- the base headers are present on the checked responses (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  no `Access-Control-*`);
- the log shows no startup or request-time exception, and the setup token never appears in it.

It then stops the Worker and every process under it (found with `ps`: TERM first, KILL after 5 s) and removes the
temporary directory. It fails if a `.wrangler/` directory was created in the tree.

The script is portable: it runs under bash 3.2 (the macOS system `/bin/bash`) and bash 5.x, with BSD or GNU userlands. It
uses no job control (`set -m`), no bash-4 features and no GNU-only options.

To prove the check works, `BOOT_MAIN=/abs/path/entry.ts` swaps in a different entry module. An entry that calls
`crypto.getRandomValues` at module scope fails within seconds with workerd's "Disallowed operation called within global
scope". `BOOT_KEEP=1` keeps the temporary directory.

Under `wrangler dev`, the local proxy rewrites the upstream origin in response *headers* to its own address, so the
challenge may name `http://127.0.0.1:<port>`. The exact `https://<host>` value is asserted by `mcp.test.ts`.

`test/security/source-scan.test.ts` also has a **module-scope rule**. It flags calls the runtime rejects, or answers
wrongly, while a module is being evaluated: `crypto.getRandomValues`, `crypto.randomUUID`, `crypto.subtle.*`, the
project's random and crypto helpers, timers, and clocks. When the rule is unsure it does not report, so the boot smoke
remains the backstop for blocks it cannot classify, IIFEs and class static initialisers.

## `rollback-rehearsal.sh`: the one-step rollback

Pairs the previous deploy step (default `67a5f00`, S5a) with this tree (S5b) on ONE persisted store. S5b changes no schema
(both are v6); what it adds to a store is the settings section `basics`. Which build is "one step back" depends on what the
owner has deployed, so there are three pairs, and all three must pass:

| Command | One step back | Use it when |
|---|---|---|
| `pnpm run test:rehearsal` | `67a5f00`, S5a | S5a is live before S5b is deployed |
| `REHEARSAL_STACKED=ecf4664 pnpm run test:rehearsal` | S4 | S5a and S5b are deployed together onto S4 |
| `REHEARSAL_STACKED=40dfa6b pnpm run test:rehearsal` | F1 | S4, S5a and S5b are deployed together onto F1 |

`pnpm run deploy:checked` runs only the first. The six steps ("previous" is the other build):

1. Previous stores its own data: a mail filter; from S4 also two web tools with a sealed key; S5a also a provider account,
   its password, the panel's iCloud password and a shared drafts limit.
2. S5b opens that store: tools, instructions, account list, mail read, iCloud's address, time zone, revision, secrets and
   schema are identical, and the Settings page offers to move the settings.
3. S5b stores the provider account and web tools previous could not, then moves the settings to the panel (nothing
   changes), switches `contacts.write` off on the Settings page, sets an iCloud identity that differs from the config
   file's (the fake mail server then accepts only that name) and a time zone. It downloads the settings file, changes the
   time zone, and restores the file: the stored settings equal the downloaded ones.
4. Rollback: tools, instructions, accounts, address, time zone and filtered mail are previous's baseline, and iCloud
   signs in with the config file's name. **The switch that was off only on the panel is ON again** (`contacts_upsert` and
   `contacts_delete` are listed), because the config file says `true`: this is documented, and the script asserts it and
   prints a `rehearsal: REPORT:` line saying so. To keep something off after a rollback, set it to `false` in the config
   file too, or use the switches on the iCloud page and on each account's page. The panel pages load; sections, sealed
   values and counters are unchanged.
5. Previous edits a setting: `basics` stays byte-identical, undoing the change that added it counts as widening, "forget
   unused secrets" deletes nothing.
6. S5b again: the switch is off again, the identity and time zone are the panel's, and the counters continue.

It ends with one of

- `rehearsal: OK — S5a -> S5b -> S5a -> S5b on one persisted store (67a5f00 -> <tree>)`
- `rehearsal: OK — the older build ecf4664 -> S5b -> the older build ecf4664 -> S5b on one persisted store (ecf4664 -> <tree>)`
- `rehearsal: OK — the older build 40dfa6b -> S5b -> the older build 40dfa6b -> S5b on one persisted store (40dfa6b -> <tree>)`

The switch off, the time zone, the download and the upload's check page go through the panel's real routes. What needs the
owner's passkey is stored with the tree's own planner or sealing functions, because a shell has none; the MCP handler is
driven from a Worker entry generated in the throwaway directory, with a scripted IMAP server and no real upstream. No DAV
or SMTP server is played. Its header lists what is not covered, which the end-to-end tests and the browser check cover. It
leaves no worktree, branch or directory behind.

## What these tests do not cover

- **The real Claude client** (Claude Duet's hosted connector: its OAuth behaviour, `Origin`, callback host, refresh
  and parallel calls; U-2, U-15).
- **Real iCloud** (capabilities after login, sharing properties, TZID acceptance, CardDAV speed, live throttling; U-3,
  U-4, U-6, U-14, U-16).
- **Real Google and Microsoft** (tenant and Workspace consent policy, the unverified-app click-through, real token lifetimes
  and rotation, throttling, personal-mailbox details such as the `archive` folder and the Sent copy's timing; U-21 to
  U-28). The scripted servers answer as the documentation says, not as the live services do.
- **Real IP and IPv6 egress, and the WAF** (U-7).
- **A real browser.** The owner pages, WebAuthn with a real authenticator, and Origin/Referer behaviour of forms are
  covered by `test/browser/` (Playwright with a CDP virtual authenticator against `wrangler dev`).
- **Deployment itself** (custom domain, secrets, cron).

These are covered by the owner's live checklist in [`docs/LIVE-TEST.md`](../../docs/LIVE-TEST.md) and by the browser
check in [`test/browser/`](../browser/README.md). The protocol integration tests against real open-source servers live
in `test/integration/` (`pnpm run test:integration`, needs Docker).
