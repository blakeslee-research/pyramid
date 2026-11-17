# End-to-end tests

The unit suites test every module on its own, with fakes on both sides. These tests drive the **whole Worker as one
system** — the gap in which two real defects had slipped past the unit tests (owner-page forms that a real browser
refused, and a startup crash caused by generating random numbers at module load).

| Command | What runs | Time |
|---|---|---|
| `pnpm run test:e2e` | `test/e2e/{mcp,linked,mail-unsubscribe,canary}.test.ts` in workerd (vitest workers pool, `vitest.e2e.config.ts`) | ~30 s |
| `pnpm run test:boot` | `test/e2e/boot-smoke.sh`: a real `wrangler dev --local` boot, checked with `curl` | ~10 s |
| `pnpm run test:rehearsal` | `test/e2e/rollback-rehearsal.sh`: the previous deploy step and this tree on one persisted store, old, new, old, new (see its header for what it covers) | ~2 min |

Invoke scripts with `pnpm run …`; `pnpm deploy` is a built-in pnpm command, not the `deploy` script.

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

The I/O fakes enter through the documented test seam, `app.ts` `__setCallDepsForTest` (test mode only). The tool layer
still builds its own per-call dependencies and service state (the observe-mode checked egress, the realm check); the
installed function receives the app's dependencies and changes only `deps.egress` (the real egress over the fakes) and
`deps.now`. No production code path is bypassed. No end-to-end test uses the fake-services seam
(`__setServicesFactoryForTest`, which a later clean-up step removes).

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

## `linked.test.ts` and `mail-unsubscribe.test.ts`

`linked.test.ts` runs the Microsoft 365 and Gmail accounts end to end against `FakeLinked` (the providers' HTTP endpoints
are the only fakes): one `mail_search` over both work accounts (`accounts: ['m365', 'gmail']`) with `received` order,
account and tags after the id and null `answered`/`sizeBytes`, reads by id, a partial fan-out with one account unlinked,
`accounts_list` and `account_info` with link status, work accounts read-only (a write is `disabled`, another account's id
in a write is `cross_account_reference`), no secret in any response or log, and a `tools/list` identical with and without
linked accounts.

`mail-unsubscribe.test.ts` drives `mail_get` and `mail_search` over constructed newsletters: the `unsubscribe` field and
its validator (identical duplicate headers collapse; different ones give no field), link markers, body cuts and the
published `mail_get` description. Every message id it passes is read from one `mail_search` first.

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

Runs the previous deploy step (default `24c834c`, D6a) and this tree (D6b) on ONE persisted store: old, new, old, new. It
checks the schema, the control row and the lockout at every step, and carries two D6b rows across the rollback: a `p2.`
cursor row and an idempotency row whose stored result is in the first id format. Under D6a it shows the key replays
without running the write, the second-format ids are accepted as input, the cursor row reads and a `p2.` cursor is
refused with `invalid_input{cursor}`. It cannot drive `/mcp` (the owner's passkey is needed), so those rows are made by
each tree's own functions through a Worker entry generated in the throwaway directory; its header lists what is not
covered. It leaves no worktree, branch or directory behind.

## What these tests do not cover

- **The real Claude client** (Claude Duet's hosted connector: its OAuth behaviour, `Origin`, callback host, refresh
  and parallel calls; U-2, U-15).
- **Real iCloud** (capabilities after login, sharing properties, TZID acceptance, CardDAV speed, live throttling; U-3,
  U-4, U-6, U-14, U-16).
- **Real IP and IPv6 egress, and the WAF** (U-7).
- **A real browser.** The owner pages, WebAuthn with a real authenticator, and Origin/Referer behaviour of forms are
  covered by `test/browser/` (Playwright with a CDP virtual authenticator against `wrangler dev`).
- **Deployment itself** (custom domain, secrets, cron).

These are covered by the owner's live checklist in [`docs/LIVE-TEST.md`](../../docs/LIVE-TEST.md) and by the browser
check in [`test/browser/`](../browser/README.md). The protocol integration tests against real open-source servers live
in `test/integration/` (`pnpm run test:integration`, needs Docker).
