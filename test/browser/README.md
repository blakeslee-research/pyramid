# Real-browser check of the owner flows (opt-in, manual)

`owner-flows.mjs` runs the owner-facing pages and their inline WebAuthn script in a real browser. It uses headless
Chromium with a virtual authenticator (the Chrome DevTools Protocol `WebAuthn` domain) against the Worker running on
the real runtime (`wrangler dev`: workerd with local KV and Durable Object storage). It is **not** part of `pnpm test`
and needs no change to `package.json`. Playwright is installed outside the project's dependency tree.

Starting the Worker under `wrangler dev` is itself a check: workerd refuses work that is forbidden in the global scope
(for example generating random values at module load), which the unit-test runtime tolerates. If the Worker does not
come up, `start-worker.sh` exits and the log in `/tmp/wrangler.log` shows why.

What it covers, in order (270 checks in a run with `LINKED_TOKEN_KEY` set, as `start-worker.sh` sets it; it prints each as PASS or FAIL; the numbering below groups them by topic, and the script's own step numbers differ slightly in order):

1. **First-time setup.**
   - The throwaway `SETUP_TOKEN` is strong (random, 48 characters).
   - Open `/setup`. Registration options require a **resident key** and user verification. An authenticator that
     **cannot** create a discoverable credential cannot enroll: the browser refuses, the page says "The passkey prompt
     was cancelled or failed.", and nothing is stored.
   - A wrong setup token is refused (403 `invalid_setup_token`). Submit the real token and register a passkey
     (resident key, user verification on). The run lands signed in on `/owner/security?notice=enrolled`.
   - `/setup` then still answers **200 with the same static page** (it never reveals whether enrollment is open), and
     a setup attempt with the consumed token is answered **exactly like a wrong token** (403, identical body).
2. **Sign out and back in.** Sign out, then check that `/owner` redirects to the login page. Sign in with the
   passkey: the sign-in options carry an **empty `allowCredentials`**, so the browser must find the passkey as a
   discoverable credential. A credential imported **without** discoverability cannot sign in (the page ends on "The
   passkey prompt was cancelled or failed."); the same passkey as a discoverable credential can.
3. **Owner panel** (eleven pages: `/owner` Overview, `/owner/accounts`, `/owner/apps` Provider apps, `/owner/policy`,
   `/owner/tools` Tools, `/owner/web-tools` Web tools, `/owner/mail-filter` Mail filter, `/owner/settings` Settings, `/owner/changes`,
   `/owner/activity`, `/owner/security`, each reached through the navigation).
   - **Web tools (S4, step 9c in the script).** Define one tool with a `{placeholder}` (the editor comes back with a row
     for it), confirm with the passkey, and see that the key is shown nowhere. The tool is in Claude's tool list; the
     test button answers "refused" because the `.invalid` host cannot be reached; Activity names the call with no account
     and no typed value. Switching it off and removing it need no passkey.
   - **Accounts at other providers (S5a, step 9d in the script).** Accounts offers five ready-made choices. An account is
     added under "Other" with server names under `.invalid`, which never resolve: a refused form keeps what was typed but
     not the password, the confirm page names the servers, what Claude may do and the mail filter and asks for the passkey,
     and the password appears in no page. "Check the connection" then says per service that it did not work (a real server
     is needed to see folders and calendars: unit tests and the live test cover that). Switching sending off needs no
     passkey, a new password does, removing needs none and the clean-up deletes the stored password. The iCloud
     app-specific password is set with the passkey and taken back again. In a run without `LINKED_TOKEN_KEY` the step only
     checks that a client secret, an account password and the iCloud password are each refused in words.
   - **Settings page, download and restore (S5b, step 9e in the script).** The page shows the time zone, seven switches
     and the two rules (a config-file "off" wins; an older version follows the config file). A new time zone needs no
     passkey. "Change contacts" goes off without the passkey and Claude's tool list loses the contact-changing tool; on
     again needs the passkey. "Move these settings to the panel" needs the passkey and leaves the tool list as it was. On
     the iCloud page the address is changed and typed back, and the connections are handed back to the config file, each
     with the passkey (the iCloud connection check is offered but **not pressed**: it would contact Apple). "Download
     settings" gives a dated JSON file that holds no password, key or secret name. After three changes, uploading that
     file shows the check page: who made it, that it replaces everything, and a red list with the removed mail filter
     rule first; confirming needs the passkey, a new download then holds the same settings, the change log shows one line
     with Undo, and Undo brings the three changes back. A file with one bad web tool is refused in words and changes
     nothing; a file naming another host shows the warning (neither is confirmed).
   - **Mail filter (F1).** The page renders with no filter and says what a caught message means. A value that is not a
     domain is refused (422). Adding a block rule and ticking the Financial category need no passkey. The test box
     answers with the rule, with the category, and "Would be shown". With the rule in place, tool calls through the
     local Worker no longer see the message: a search omits it, opening its old id answers `not_found`, folder counts
     are null and `account_info` says a filter applies. The page shows the counts (mail withheld, AI checks, daily
     budgets). The AI switch stands beside the privacy statement and the "Workers AI is not connected" note (the local
     Worker has no `ai` binding); with AI on, the test box and a search say that mail could not be checked. Removing the
     rule, and removing the whole filter, need the passkey, after which both messages are there again. The mail is a
     scripted server inside the local Worker (see `start-worker.sh`, `POST /__check/mail`): no mail provider is
     contacted.
   - Every owner form carries the CSRF token and a **single-use action token**. Create the OAuth client: the id and
     secret are shown once. **Reloading that page (form resubmission) shows the 409 "already submitted" page**, no
     secret, and the client id is unchanged.
   - Add a second passkey from a second virtual authenticator.
   - Check the read-only display ("Rules for every account" on the Accounts page, which points to Policy for changing them): capabilities, outbound allowlist, IP allowlist
     (Security page), limits and time zone. Each capability and limit shows a plain label with the
     raw code or key as small secondary text. The unset daily caps show `no daily cap`, the deletes cap shows `10`
     (set by `start-worker.sh`), and the IMAP connection limit shows `2`.
   - Turn the kill switch on: `/token` and `/mcp` answer 503. Turn it off again. **Replaying the earlier "Turn ON"
     form** (spent action token) answers 409 and changes nothing.
   - **Connect Claude now**, then **Disarm**: an approval after Disarm is refused.
   - **Settings (S2).** Every change is shown on a confirm page first; one that lets Claude do more is confirmed with the
     passkey (the virtual authenticator answers the step-up), a restricting one is saved without it.
     - Provider apps shows the exact redirect address with a Copy button and a how-to per provider. Add a Google app: the
       confirm page asks for the passkey and the client secret again; afterwards the secret shows only as "Stored on …"
       and never appears in a page.
     - Add an account (every switch on, read-only and draft-only off, with the note that sends to people not on the
       allowlist become drafts): the card offers Sign in. Switch it off (no passkey) and on again (passkey). Remove it
       (no passkey), then run the clean-up step.
     - iCloud: switch writing off (no passkey) and on again (passkey).
     - Remove the one allowlist address (no passkey): the list is empty. The change log lists every change with Undo on
       the newest, and a change's details show the removed address as "before". Undo it there (passkey): the address
       is back.
     - The provider-app and account steps need `LINKED_TOKEN_KEY` in `$WORK/bridge.env` (the key that seals client secrets
       and sign-ins). Without it the script records one failure and skips them.
   - **Tools (S3).** The Tools page lists the 20 built-in tools (each shown), opens with "Let Claude send only to certain
     people" in three steps with a button, and always says that tool changes show in a new Claude conversation. The tool
     editor previews exactly what Claude sees now (name, description, input schema as JSON, whether it can be used).
     - **Hide** a tool: restricting, no passkey; the confirm page says Claude will not see it. **Show** it again needs the
       passkey. **Rename** needs the passkey; the confirm page shows the planned name. Give a tool a description containing
       `<script>` and `</pre>`: the confirm page, the Tools page and the editor show it as text (nothing runs, nothing is
       injected), the confirm page shows all of it, and the preview adds the fixed sentences the code appends. A **refused**
       description (a 1,400-character text with the word the screen refuses) comes back as the editor itself: the reasons
       above it, the whole typed text still in the form, nothing saved, and no advice to use the Back button (a browser's Back
       would show an empty form). **Restore**
       the built-in name and description: restricting, no passkey.
     - The guided flow: the button opens the preset form for the send tool with `to` to be fixed and `cc` and `bcc` taken
       away. Create "send_to_accountant" (passkey): the confirm page previews what Claude will read, with no address in
       it and no `to`, `cc` or `bcc` left to fill in. The Tools page then offers "Hide this tool" in one click
       (no passkey); the preset stays listed under the hidden send tool. The change log reads these changes in plain
       words and never shows a description.
   - **Tools over MCP and the Activity log (S3, after the client rotation).** With the preset in place and the send tool
     hidden, `tools/list` no longer lists `mail_send`, lists `send_to_accountant` with the base title and "(preset)" and a
     schema without `to`, `cc` and `bcc`, and carries the fixed address nowhere. A call to the hidden `mail_send` is refused;
     a call to the preset that names a recipient is refused first (`fixed_by_preset`), before anything is sent.
     The script then **seeds audit rows** with refused write calls (an empty `mail_update` is `invalid_input` and is
     audited; no upstream is contacted): 520 by default, set `ACTIVITY_SEED_ROWS=<n>` for a shorter run (the "past row 500"
     claim is then only proven when n is above 500). RL_MCP allows 120 requests a minute per grant, so seeding is paced at
     100 a minute (about five minutes for 520 rows). Activity shows 25 calls a page with "Searched back to <date>", the
     Older link walks every stored call exactly once to "Searched everything older than the page above" (a page after the
     first never claims "the whole log"), the filter finds the preset's call
     ("send_to_accountant (preset of mail_send)") among all of them, and filtering by the built-in finds it too.
     Finally the preset is removed (no passkey), the removal is undone from the change log (passkey: it lets Claude do
     more), the preset is removed again and the send tool shown again, and the tool list is the one of step 4c.
4. **OAuth authorization-code flow, acting as Claude's client.**
   - Read the RFC 9728 and RFC 8414 metadata.
   - Open `/authorize` with PKCE S256, the exact redirect URI `https://claude.ai/api/mcp/auth_callback` and
     `resource=https://<host>/mcp`. The browser's navigation to claude.ai is intercepted and never leaves the machine.
   - The consent page has **no arming information**. Approve with a fresh passkey assertion (empty
     `allowCredentials` on this page too).
   - Exchange the code with the client secret that was shown **before** the page was reloaded (`client_secret_basic`).
   - Call MCP `tools/list` in the 2026-07-28 stateless form and assert that **every DESIGN §7 tool of the mail,
     calendar and contacts families is listed** (19 tools with all families on). No mail, calendar or contacts tool
     is called. `account_info` is called, because the design says it reads Durable Object state only and makes no
     upstream (iCloud) call.
   - Refresh the token and call `/mcp` again with the new access token.
5. **Negative checks.**
   - `/authorize` without arming shows the normal consent page; approving it with the passkey is refused with 403
     `not_armed` and the "start again from your own Claude" message, no redirect.
   - Deny redirects with `error=access_denied` and no code.
   - Arming is single use: a second approval after an approval is refused (403 `not_armed`).
   - Every page is watched for `securitypolicyviolation` events, uncaught script errors, console errors and warnings,
     and failed requests. Only the HTTP 4xx console lines of the deliberate negative steps are allowed.
6. **Revoke all grants** (the "grants not valid before" epoch). The previously working access token is rejected at
   `/mcp` (401 `invalid_token`) and its refresh token is refused. Then arm, authorize again, and the new token works.
7. **Re-connecting replaces the grant** (the OAuth library keeps one grant per user, client and resource): the older
   token is rejected and one grant is listed. **Revoke a single grant** with the row's button: its tokens stop working.
8. **Reset the circuit breaker.**
9. **Rotate the OAuth client.** A new id and secret are shown once (the reloaded page is again a 409). The old
   client id is refused at `/authorize`, the old grant's tokens are rejected, there are no grants left, and a fresh
   authorization with the new client works.
10. **Passkeys.** Sign in with the first passkey after the second was added; both show a last-used time. **Delete the
    second passkey**: only one is left, the one-passkey warning returns and the last passkey has no Delete button; a
    forged delete of the last passkey is refused by the server (`?notice=passkey-last`). The deleted passkey can no
    longer sign in ("The passkey check failed. Reload this page to try again."), the remaining one can.
11. **MCP rate limiting.** A burst of 140 anonymous `POST /mcp` exhausts the anonymous budget (429 with
    `Retry-After`), while a holder of a valid token is still served (its budget is per grant).
12. Console, CSP and failed-request checks across every page visited.

The script exits 0 only when every check passes, and writes a JSON report to `$WORK/report.json`.

## How the local run satisfies the Worker and WebAuthn

- The Worker only serves `https://` requests whose host is `PUBLIC_HOSTNAME`. WebAuthn needs a secure context, an
  RP ID equal to that hostname, and an origin without a port.
- `start-worker.sh` therefore runs `wrangler dev --local-protocol https --port 443 --local-upstream <host>` with a
  throwaway CA and leaf certificate that it generates.
- Chromium maps the hostname to 127.0.0.1 with `--host-resolver-rules`, and every other name to NOTFOUND, so nothing
  reaches the internet. It accepts the leaf certificate with `--ignore-certificate-errors-spki-list` (an SPKI pin),
  not with a blanket "ignore all certificate errors". The Node-side client in the script trusts the throwaway CA only.
- The default test hostname is `mcp.example.com`; override it with `BRIDGE_HOST`. The shipped `wrangler.jsonc` holds
  `REPLACE_ME` placeholders, which the Worker never sees in this run: the script writes a copy of `wrangler.jsonc` to
  `$WORK/wrangler.jsonc` and passes it with `--config`. In the copy `main` is `$WORK/entry.ts` (generated: the
  repository's own Worker, plus the local-only `POST /__check/mail` route for the mail filter checks), the route pattern
  is the test hostname, and the `ai` binding is deleted (Workers AI has no local simulation; the script refuses to start
  if any form of it is left).
- The identity and settings it needs come from the script as well. Secrets and local overrides go into
  `$WORK/bridge.env`, which is loaded with `wrangler dev --env-file` and lives outside the repository:
  - a random 48-character alphanumeric `SETUP_TOKEN` (weak tokens are treated as no token by the Worker; the script
    refuses a draw with fewer than 32 characters or fewer than 12 distinct ones)
  - a dummy `APPLE_APP_PASSWORD` (no Apple connection is made)
  - `PUBLIC_HOSTNAME` (the test hostname), `MAIL_ADDRESS=owner@icloud.com`, `DAV_USERNAME=owner@example.com`,
    `OUTBOUND_ALLOWLIST=owner@icloud.com` and `OWNER_TIMEZONE=Europe/Berlin` (the identity the script's checks expect)
  - `IP_ALLOWLIST_MODE=enforce` and `IP_ALLOWLIST_EXTRA=127.0.0.1/32`, so the allowlist stays on and only loopback
    is added (workerd reports `CF-Connecting-IP: 127.0.0.1`)
  - `LIMIT_DELETES_PER_DAY=10`, the only daily cap set. The daily caps are optional and off by default (an absent or
    empty `LIMIT_*_PER_DAY` means no cap; `wrangler.jsonc` sets none), so the other daily limits stay unset and show
    `no daily cap`.
- Local KV and Durable Object state go to `$WORK/state` (`--persist-to`). Nothing is written into the working tree:
  because the configuration is a copy in `$WORK`, wrangler's own bundling directory `.wrangler/` lands in `$WORK` too, so
  removing `$WORK` removes it. (Wrangler also writes its logs outside the tree: under `~/.config/.wrangler/logs/` on
  Linux and `~/Library/Preferences/.wrangler/logs/` on macOS. Under `sudo` that is root's home, not yours.)
- `RL_AUTH` allows 30 requests per minute per address group, and the local rate limiter enforces it. The script counts
  its requests and pauses (about a minute at a time) when needed, so a full run takes about 20 minutes in a container
  (6–8 without the tool steps; the Activity seeding in step 9b adds about five minutes, see `ACTIVITY_SEED_ROWS`).
  `/mcp` is charged to `RL_MCP` (120 per minute): anonymous requests per address group, authenticated ones per grant.
- An owner session lasts 10 minutes, shorter than a full run. When a panel page sends the browser to the login page the
  script signs in again with the same passkey and opens the page again (it prints a note; the sign-in itself is checked
  in steps 2 and 10a), so a long run is not a failure.

## Prerequisites

You need Node 22+, `pnpm` (through corepack), `openssl`, the project's dependencies installed (`pnpm install`, not
repeated here), and permission to listen on port 443. Run it as root in a throwaway container, or grant
`CAP_NET_BIND_SERVICE`. On macOS, binding 127.0.0.1:443 needs root (a normal user gets `bind(): Permission denied`), so the
Worker is started with `sudo` (see "Run on macOS" below). Do not bind 0.0.0.0 instead.

Install Playwright and its Chromium headless shell **outside** the repository. In a container with a small root disk,
mount a tmpfs first (`mount -t tmpfs -o size=1500m tmpfs /tmp/pw`); Chromium needs about 300 MB:

```bash
mkdir -p /tmp/pw && cd /tmp/pw && echo '{"name":"pw-runner","private":true}' > package.json
npm install --no-audit --no-fund playwright
PLAYWRIGHT_BROWSERS_PATH=/tmp/pw/browsers npx playwright install --only-shell chromium
# On a minimal Debian/Ubuntu also: npx playwright install-deps chromium
```

## Run

From the repository root, using a fresh `$WORK`. The script expects setup not yet completed, so delete `$WORK/state`
before every run.

```bash
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0 CI=1 WRANGLER_SEND_METRICS=false
export WORK=/tmp/bridge-browser
rm -rf "$WORK/state"                                 # fresh Worker state (setup open again)
test/browser/start-worker.sh > /tmp/wrangler.log 2>&1 &   # wait for "Ready on https://127.0.0.1:443"
# Wait for readiness, but stop (and show the log) if startup fails or the Worker exits:
until grep -q 'Ready on' /tmp/wrangler.log; do
  if grep -q -E 'ERROR|Uncaught|Disallowed operation' /tmp/wrangler.log || ! kill -0 $! 2>/dev/null; then
    cat /tmp/wrangler.log; echo 'Worker failed to start' >&2; break
  fi
  sleep 2
done
PW_DIR=/tmp/pw PLAYWRIGHT_BROWSERS_PATH=/tmp/pw/browsers node test/browser/owner-flows.mjs
kill %1; pkill -f '[w]rangler dev'; pkill -f '[w]orkerd'   # stop wrangler dev and workerd
rm -rf "$WORK"                                       # throwaway CA, secrets, state, config copy, bundle
```

The script writes nothing into the repository, so there is no `.wrangler/` to delete.

### Run on macOS

Binding 127.0.0.1:443 needs root on macOS, so start the Worker with `sudo`, passing `PATH` so that `node` and `pnpm`
are found (the work directory then belongs to root):

```bash
export WORK=/tmp/bridge-browser
sudo rm -rf "$WORK/state"
sudo env PATH="$PATH" WORK="$WORK" test/browser/start-worker.sh > /tmp/wrangler.log 2>&1 &
until grep -q 'Ready on' /tmp/wrangler.log; do
  if grep -q -E 'ERROR|Uncaught|Disallowed operation' /tmp/wrangler.log; then cat /tmp/wrangler.log; break; fi
  sleep 2
done
# The browser script reads and writes $WORK. Either give it to yourself once the Worker is ready:
sudo chown -R "$USER" "$WORK"
PW_DIR=/tmp/pw PLAYWRIGHT_BROWSERS_PATH=/tmp/pw/browsers node test/browser/owner-flows.mjs
#   ... or run the browser script with sudo as well (sudo env PATH="$PATH" PW_DIR=... PLAYWRIGHT_BROWSERS_PATH=... WORK="$WORK" node ...).
sudo pkill -f '[w]rangler dev'; sudo pkill -f '[w]orkerd'   # stop wrangler dev and workerd
sudo rm -rf "$WORK"
```

`PW_DIR` is the directory where Playwright was installed; the script loads `playwright` from there. The Worker's
structured log in `/tmp/wrangler.log` shows every request with its correlation id. For example,
`owner_action … reason: origin` means a refused owner form POST, `reason: stale_form` a refused resubmission.

## Notes

- A weak `SETUP_TOKEN` is not tested by the script (it needs a second Worker start). To try it by hand, start the
  Worker with a bridge.env whose `SETUP_TOKEN` is short (`short-token-123`) or repetitive (`a1b2c3` × 8): the token is
  treated as none, `/setup/options` answers 403 `invalid_setup_token` even for that very token, and the Worker log
  logs a `setup` warning with `reason: setup_token_weak` (only the owner reads the log).
- `wrangler dev` reloads when files under `src/` change. Avoid editing sources during a run.
- Chromium headless ends a sign-in ceremony at once when no discoverable credential matches; a desktop browser shows
  its own "no passkeys" sheet instead, until the owner cancels or the 120 s ceremony timeout ends it.
