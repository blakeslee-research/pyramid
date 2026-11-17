# Operations guide

This guide covers running the bridge after the first deployment: the owner page, re-authorizing, rotation, the kill switches, the audit trail, backups and storage, limits, logs and alerts, upgrades, incident response and troubleshooting. First deployment is in [DEPLOY.md](DEPLOY.md). Security background is in [SECURITY.md](SECURITY.md). Tool behaviour and error results are in [TOOLS.md](TOOLS.md).

Placeholders: `mcp.example.com` is your bridge hostname. Commands use `pnpm exec wrangler …`; project scripts are run as `pnpm run <script>`.

Contents: [The owner page](#the-owner-page) · [Re-authorizing](#re-authorizing-claude) · [Revocation timing](#revocation-timing) · [Rotation](#rotation) · [Apple Account password changes](#when-the-apple-account-password-changes) · [The circuit breaker](#the-circuit-breaker) · [Kill switches](#kill-switches) · [The audit trail](#the-audit-trail) · [Backups and storage](#restoring-from-backups) · [Daily caps and limits](#daily-caps-and-limits) · [Logs and alerts](#logs-and-alerts) · [Upgrading](#upgrading-dependencies-safely) · [The mail differential test](#changing-the-mail-code-the-mail-differential-test) · [The linked comparison](#changing-the-work-mail-code-the-linked-comparison) · [Incident response](#incident-response-runbook) · [Passkey loss recovery](#passkey-loss-recovery) · [Troubleshooting](#troubleshooting)

---

## The owner page

`https://mcp.example.com/owner` is your control panel. You can reach it from any browser; it is **not** subject to the Anthropic IP allowlist, and it is protected by a passkey sign-in.

- **Sign-in:** `https://mcp.example.com/owner/login` → **Sign in with passkey** (user verification required). Without a session, `/owner` redirects there.
- **Session:** lasts **10 minutes** (cookie `__Host-owner`, `HttpOnly; Secure; SameSite=Strict`). Sign in again when it ends.
- **Throttling:** five failed passkey sign-ins within 15 minutes lock that client address group out for 15 minutes, even for a correct passkey. An address group is one IPv4 address, or one IPv6 /56 network. Other addresses are unaffected. A sign-in whose challenge expired or went missing (for example, a page left open too long) does not count as a failure; reload the page and try again.
- The kill switch and `BRIDGE_DISABLED` do **not** disable the owner page.

### What the page shows

From top to bottom:

- your hostname, when the session ends, and **Sign out**;
- a red warning while only one passkey is enrolled;
- **Status:** the kill switch, the iCloud circuit breaker (open or closed, since when, consecutive failures), the **iCloud sign-in health** line (last successful sign-in, and the last error code with its time; it shows **no data yet** until the first sign-in attempt to the mail or DAV server after the data-path update, accepted or rejected, then fills in. A rejected sign-in also records the last error code and time, so until one succeeds the line reads that no successful sign-in is recorded yet, followed by the last error. The last error is kept after a later success, so compare the two times: an error older than the last success is history, and one newer is marked "since the last success". After a rollback to the previous version the line stops updating until you roll forward again, because the earlier code records only the circuit breaker), and the configuration problems (codes only);
- **Connect Claude:** "Not armed" or "Armed until …";
- **Removed mail:** where mail goes when your AI client removes it with the `remove` action of `mail_update` ("When you ask your AI client to remove or delete an email, it goes to **Archive**" or "…**Trash**", with the iCloud 30-day note when Trash is chosen), one button to switch to the other place, and a note: drafts always go to Trash, mail you explicitly ask to put in Trash still goes there, the bridge never deletes anything permanently, and if Archive is chosen and your iCloud account has no Archive folder, removing is refused and nothing moves. Archive is the default. If the setting cannot be read, the section says "Where removed mail goes is unavailable right now." and offers no button; the rest of the page is unaffected;
- **OAuth client:** the mode, the active client ID (never the secret), and the redirect URIs. In `own` mode these are the URIs **registered on the client**; if your configuration (`OAUTH_EXTRA_REDIRECT_URI`) differs from them, a warning tells you to rotate the client. It also warns if the client cannot be found or read;
- **Grants:** the active connections (up to 100), with a note that this list is read from Workers KV and can lag by a minute or so;
- **Passkeys:** name, created, last used;
- read-only configuration: capabilities (switch and effective state), the outbound allowlist, writable shared calendars, the IP allowlist, the limits (each optional daily cap as its number, or **no daily cap** when you have not set one, plus `imapMaxConnections`; today's usage is not shown on the page, read it from `account_info`), and the owner time zone;
- **Audit:** the latest 100 write calls, and a line with the stored row count against its bound;
- **Backups (30 days):** the stored backups with **Download** links, and a line with the stored count and bytes against the bound.

The two storage lines turn into warnings at 90 % of their bound. If the figures cannot be read, both say "Storage figures are unavailable right now."

### What each control does

Every control is a form protected by your session, a CSRF token, an `Origin` check and a **single-use action token**. Use the page itself rather than scripts. If a form is submitted twice (a reload, the Back button, a double click), the second submission gets a **409 page: "This owner form was already submitted, so nothing was changed this time…"** with a link back. Nothing changes; open the owner page again to continue.

| Button | Effect |
|---|---|
| **Sign out** | Ends your owner session. |
| **Turn ON** / **Turn off** (kill switch) | Soft kill switch on or off ([below](#kill-switches)). Turning it on asks for confirmation. |
| **Reset** (circuit breaker) | Closes the circuit breaker ([below](#the-circuit-breaker)). |
| **Connect Claude now** | Opens a 10-minute window in which one new connection can be approved. |
| **Disarm** | Closes that window at once. |
| **Send to Trash instead** (removed mail) | Shown while removed mail goes to Archive. Makes `remove` send mail to Trash from now on. Asks for confirmation first: "Send removed mail to Trash from now on? iCloud deletes messages in Trash after about 30 days." The page then says "Removed mail now goes to Trash." Mail that is already in Archive stays there. |
| **Send to Archive instead** (removed mail) | Shown while removed mail goes to Trash. Makes `remove` send mail to Archive from now on. Asks for no confirmation. The page then says "Removed mail now goes to Archive." Mail already in Trash stays there. |
| **Create OAuth client** | Shown while no client exists. Creates the confidential client for `own` mode and shows its id and secret **once**. |
| **Rotate OAuth client** | Shown once a client exists. Creates a new client, shows its id and secret once, and invalidates **every** existing grant immediately. The old client can no longer authenticate. |
| **Revoke** (per grant) | Revokes one connection ([timing below](#revocation-timing)). |
| **Revoke all grants** | Revokes every connection, effective immediately. |
| **Add a passkey** | Registers an additional passkey (up to 10). |
| **Delete** (per passkey) | Deletes a passkey. Shown only while two or more exist; the last passkey cannot be deleted. |
| **Download** (per backup) | Downloads one stored backup as a file (`GET /owner/backup/<id>`). |

### What the page cannot do

It cannot change the allowlist, the capability switches or the daily caps (if you set any). Those are deploy-time configuration only: edit `wrangler.jsonc` and run `pnpm exec wrangler deploy`. This is deliberate: nothing that an attacker reaches through the agent, or through a stolen session, can widen the bridge's permissions.

The one setting the page does store is the removed-mail switch above. It is a choice between two destinations that an agent can already reach with `trash` and `moveTo`, and neither deletes anything, so it widens nothing: it cannot change what the agent may do, only whether `remove` sends mail to Archive or to Trash. It is read only when a call uses `remove`, and the agent cannot change it. Every other setting, and every policy and limit, stays in `wrangler.jsonc`.

---

## Re-authorizing Claude

A connection stops working when:

- its refresh token expires (30-day lifetime, 14-day idle timeout);
- you revoke its grant, or **Revoke all grants**;
- you rotate the OAuth client;
- you enroll passkeys with a setup token (this revokes all grants);
- you switch `OAUTH_CLIENT_MODE`;
- you connect Claude again: a new approval **replaces** the client's previous grant, so the earlier connection's tokens stop working.

Access tokens last 15 minutes and Claude refreshes them by itself; that needs nothing from you. Be prepared to re-authorize roughly monthly.

To re-authorize:

1. Sign in to `/owner` and click **Connect Claude now**.
2. In Claude, reconnect the connector, or remove and re-add it (in `own` mode, with the current OAuth client id and secret).
3. Approve on the consent page with your passkey.

If Duet reports the connector as unauthorized or disconnected, this is almost always the cause. A scheduled or unattended Duet run cannot re-authorize on its own; it fails until you do the steps above.

## Revocation timing

| Action | When the old tokens stop working |
|---|---|
| **Revoke all grants** | Immediately, everywhere. A "grants not valid before" time in the Durable Object rejects every older grant on `/mcp` and at `/token`. |
| **Rotate OAuth client** | Immediately (same mechanism). |
| Passkey enrollment or recovery with a setup token | Immediately (same mechanism). |
| **Revoke** on one grant | Usually within about a minute. This relies on Workers KV, which is eventually consistent, so an access token issued moments before can, in rare cases, keep working until it expires (at most 15 minutes). Use **Revoke all grants** when that matters. |
| Kill switch | Immediately, for all traffic to `/mcp` and `/token`, but it revokes nothing: turning it off restores the existing connections. |

---

## Rotation

### Apple app-specific password

Rotate it on a schedule you choose, whenever it may have been exposed, and after any suspected compromise.

1. At `https://account.apple.com` → **Sign-In and Security** → **App-Specific Passwords**, **create a new** password.
2. Update the secret in your own terminal (never paste the password into an agent session):

   ```bash
   pnpm exec wrangler secret put APPLE_APP_PASSWORD
   ```

3. Check from Claude (`account_info`, then one read call) that everything works.
4. **Revoke the old** app-specific password at account.apple.com.

The circuit breaker resets by itself when the stored password changes (it compares a fingerprint of the password), so no manual reset is needed. In this order there is no outage.

### OAuth client (id and secret)

1. On `/owner`, click **Rotate OAuth client** and confirm. Every existing grant stops working at once.
2. Store the new id and secret in your password manager (shown once). If you reload the page you get the 409 page; the values you were shown stay valid.
3. Click **Connect Claude now**, then re-add the connector in Claude with the new id and secret, and approve with your passkey.

Rotate whenever the secret may have been seen by anyone else, and after changing `OAUTH_EXTRA_REDIRECT_URI` (a client keeps the callback URIs it was created with).

### Setup token

`SETUP_TOKEN` is a break-glass enrollment key and should normally be **unset** (deleted after enrollment).

- A token that has been used is spent: the bridge remembers its hash and treats it like a wrong token. If you find a used token still set, delete it with `pnpm exec wrangler secret delete SETUP_TOKEN`.
- ⚠️ **Setting a new token reopens enrollment**, and completing enrollment replaces all passkeys and revokes all grants. Do this only deliberately ([Passkey loss recovery](#passkey-loss-recovery)), and delete the token afterwards.
- If an *unused* token may have leaked, delete it at once with `pnpm exec wrangler secret delete SETUP_TOKEN`, or replace it (`openssl rand -base64 36`, then `pnpm exec wrangler secret put SETUP_TOKEN`).
- A weak token (shorter than 32 characters, or too repetitive) counts as no token and shows the problem `setup_token_weak`.

### Passkeys

On `/owner`: add a new passkey first, sign in with it to test it, then delete the old one. Keep at least two. Up to 10 are allowed. Passkeys are bound to `PUBLIC_HOSTNAME`; do not change the hostname.

---

## Work mail accounts

Linked Microsoft 365 and Gmail accounts are read-only through the bridge ([DEPLOY.md §14](DEPLOY.md#14-optional-work-mail-accounts-microsoft-365-gmail-read-only)). The owner page section **Linked work accounts** shows, per provider, the configured address, whether agents can use it (its `CAP_*_MAIL_READ` switch), and whether and since when it is linked.

**Interim: linking is unavailable.** Since the gateway token-vault update, the section says **"Linking returns in a later update"** and has no **Link** button; `/owner/link/start`, `/callback` and `/finish` answer 409 with the same message and change nothing. **Unlink** still works for an existing link. Links made before that update (the old storage) are not carried over: such an account shows as **not linked**, and agent calls answer `disabled` (`account_not_linked`). The Link / Re-link steps below apply again once linking returns.

- **Link or re-link:** click **Link** / **Re-link**, sign in at the provider, then **Finish linking**. Re-linking replaces the stored token at once.
- **Unlink:** click **Unlink**. The bridge deletes its stored token; the next agent call answers `disabled` (`account_not_linked`). To revoke the app at the provider as well: My Apps (`https://myapps.microsoft.com`) for Microsoft 365, Google Account → Security → Third-party connections for Gmail.
- **Stop agent access without unlinking:** set the account's switch to `"false"` and deploy.

**When to re-link.** Calls answer `upstream_auth_failed` or `disabled` with reason `relink_required` when the provider no longer accepts the stored token: about 90 days without use or a tenant policy (Microsoft), a password change or revocation (both), an External Google app in Testing status (every 7 days), a changed `M365_MAIL_ADDRESS`/`GMAIL_ADDRESS`, or a changed `LINKED_TOKEN_KEY`. Link again.

**Rotating a client secret.** Microsoft client secrets expire (at most 24 months). Before the expiry: create a new secret in the app registration, `pnpm exec wrangler secret put M365_CLIENT_SECRET` with the new value, deploy, check one work-account call, then delete the old secret in Entra. No re-link is needed: the stored refresh token stays valid for the same app. Gmail: create a second client secret in the Google client, update `GMAIL_CLIENT_SECRET`, then disable the old one.

**Rotating `LINKED_TOKEN_KEY`.** Changing it makes every stored work-account token unreadable (they are sealed under the old key), so plan to re-link each account right after: `pnpm exec wrangler secret put LINKED_TOKEN_KEY`, deploy, link again. Rotate it if you suspect it leaked, and revoke the app at the provider in that case too.

**Errors you may see in tool results:** `rate_limited` with `retryAfterSec` (provider throttling; retry later); `unsupported` with reason `m365_rejected` or `gmail_rejected` (the provider rejected a search or id); `upstream_unavailable` with reason `m365_status`, `gmail_status` or `linked_token` (provider outage).

---

## When the Apple Account password changes

Changing your Apple Account password makes Apple **revoke every app-specific password**. The bridge then sees IMAP login refusals, SMTP `535` answers and DAV `401` answers, all at once. The same happens if the stored password is simply wrong.

What you see:

- Tools return `upstream_auth_failed` ("iCloud rejected the app-specific password…").
- After **three consecutive** Apple authentication failures, the circuit breaker opens and tools return `circuit_open`. No further traffic is sent to Apple, so the bridge does not keep hammering a revoked login.
- `account_info` shows `circuitOpen: true` in the account's `health` (and `status: "circuit_open"`). The owner page shows the breaker as **OPEN** with the time it opened.
- The Worker log has `circuit` events with reason `auth_failed`, then `opened`.

What to do:

1. Create a new app-specific password at account.apple.com.
2. `pnpm exec wrangler secret put APPLE_APP_PASSWORD`.
3. The breaker closes by itself on the next call, because the password changed. If it stays open, click **Reset** on `/owner`.
4. Verify with `account_info` and one read call.

---

## The circuit breaker

Purpose: stop repeated bad logins to Apple, which could trigger throttling or a lockout, while the stored app-specific password is wrong or revoked.

- **Opens** after 3 consecutive Apple authentication failures (IMAP, SMTP or DAV).
- **While open**, every iCloud-backed tool returns `circuit_open` immediately, with no network traffic. Tools that need no iCloud (`account_info`) still work.
- **Closes** when you click **Reset** on `/owner`, or by itself when `APPLE_APP_PASSWORD` changes.
- ⚠️ Fix the cause *first*, then reset. Resetting with a still-wrong password spends three more login attempts and opens the breaker again.

---

## Kill switches

Use these to stop the bridge from serving the agent. Both affect only `/mcp` and `/token`; the owner and setup pages keep working, so you can still investigate and recover.

| | Soft | Hard |
|---|---|---|
| **How** | On `/owner`, kill switch **Turn ON** (and **Turn off** to restore). | Set `"BRIDGE_DISABLED": "true"` in the `vars` of `wrangler.jsonc` and run `pnpm exec wrangler deploy`; **or** detach the custom-domain route (remove it from `wrangler.jsonc` and deploy, or remove the domain in the dashboard). |
| **Needs** | A passkey sign-in and a working Durable Object. | Only your Cloudflare access. No passkey, no Durable Object. |
| **Effect** | `/mcp` and `/token` answer `503 {"error":"temporarily_unavailable"}` before any Apple call. Immediate. | `/mcp` and `/token` answer 503 (with `BRIDGE_DISABLED`); with the route detached nothing is reachable at all. |
| **Undo** | **Turn off**. | Set `"BRIDGE_DISABLED": "false"` and deploy; re-attach the route. |

`BRIDGE_DISABLED` fails closed: only an absent, empty or `false` value (any case) keeps the bridge running. Any other value, including typos such as `"flase"` or values such as `"1"` or `"yes"`, disables it and shows the problem `bridge_disabled_invalid`.

Existing grants and tokens are untouched by either switch; use **Revoke all grants** to invalidate them. While the soft switch is on, Claude gets 503s; once it is off again, the connector recovers without re-authorizing (live-test item 7.4 confirms this for Duet).

Choose the soft switch for a quick pause or while investigating; the hard switch when you cannot sign in to the owner page or suspect the Durable Object itself.

---

## The audit trail

Every **write** tool call is recorded, whether it succeeded, failed or replayed an idempotent result. Reads are not in the audit trail; they appear only as content-free `tool_call` log lines. Rows are kept 30 days, and at most 100,000 rows are kept (beyond that the oldest are dropped, so a very large burst of actions can push older rows out early). The owner page shows the **newest 100**.

Each row has: time · tool · outcome (`ok` or the error code) · decision · targets · correlation id.

- **Targets** are identifiers, never content: the input ids (message, event, contact, calendar), the result ids (new message id, draft id, event id, contact id, the sent mail's `Message-ID` header), and backups as `b<id>` (for example `b17`, which is the file `/owner/backup/17`).
- A call that **fails input validation** is recorded with its tool and outcome but **no targets**, whatever it sent.
- **No addresses, subjects or other content** are ever recorded. Calendar and contact ids do contain your Apple Account's numeric identifier, because iCloud's server paths do.
- The **correlation id** is also returned to the agent in error results and in the `X-Correlation-Id` header, and appears in the Worker's log lines, so you can follow one call across the audit row and the logs.

Decision values:

| Decision | Meaning |
|---|---|
| `send` | Mail sent directly (all recipients allowlisted). |
| `draft:not_allowlisted` | At least one recipient is not on the allowlist; saved as a draft. |
| `draft:allowlist_invalid` | The configured allowlist has an invalid entry; everything becomes a draft. |
| `draft:daily_send_cap` | Only if you set `LIMIT_SEND_PER_DAY` and it is reached; saved as a draft. |
| `none` / `allow` | Calendar: no attendees involved / attendees written (all allowlisted). |
| `stripped` | Calendar: non-allowlisted attendees were removed; the event was written without any. |
| `refused:<reason>` | Calendar write refused (`participants_not_allowlisted`, `organizer_not_allowlisted`). |
| (empty) | Other tools. |

What to look for:

- repeated `draft:not_allowlisted` or `stripped`: something is trying to reach people outside the allowlist;
- `gate_refused` outcomes: something tried to move mail into Drafts or Sent, change a protected contact, create a duplicate contact name, or write to a shared calendar;
- a burst of deletes, moves to Trash, or changes of any kind. With no daily caps set, nothing in the bridge limits how many happen in a day ([Daily caps and limits](#daily-caps-and-limits)), so the audit trail is where you notice them;
- `daily_cap_reached`, if you have set a cap;
- outcomes you cannot match to anything you asked an agent to do.

Review the trail regularly, and always during an incident. Also check **Drafts**, **Sent** and **Trash** in Apple Mail, because mail changes are audited but not backed up.

---

## Restoring from backups

Before every calendar-event or contact **update that overwrites**, and every **delete**, the bridge stores the previous version of that item (the whole `.ics` or `.vcf`) for **30 days**. If it cannot store the backup, it does **not** make the change:

- an item over 1,000,000 characters: `too_large` with reason `backup_too_large`;
- the backup store is full, or the storage write failed: `internal` with reason `backup_failed`.

**Storage bound.** Backups together may take at most 1,000,000,000 bytes. While a new backup would exceed that, calendar and contact changes that need a backup are refused until older backups expire (after 30 days). Creating new events and contacts still works. The owner page shows how close you are.

Not backed up: mail (changes are limited to flags, moves and moves to Trash, and are recorded in the audit trail; the bridge never permanently deletes mail, but **iCloud empties Trash after about 30 days**), and newly created items (nothing to restore).

To restore:

1. Sign in to `/owner` and find the backup. Each row shows time, kind (`event` or `contact`), operation (`update` or `delete`), target and size. Match it to the audit row (`b<id>`).
2. Click **Download**. You get `backup-<id>.ics` (events) or `backup-<id>.vcf` (contacts). Only a signed-in owner session can download.
3. Import the file on your Mac or iPhone: open the `.ics` with Calendar (**File → Import**, choose the calendar), or the `.vcf` with Contacts (**File → Import**).
4. **Check the result.** For a deleted item, the import recreates it. For an overwritten item, the import may create a second copy instead of replacing the changed one; if so, delete the unwanted copy yourself. Importing does not pass through the bridge, so none of its gates apply; for events with attendees, make sure Calendar does not send invitations you do not want.

Treat downloaded backups as sensitive personal data and delete them when you are done.

A restored contact card is an ordinary card again. A card that carries the line `X-ICLOUD-MCP-BRIDGE:1` (the bridge's marker for cards it created) is treated as bridge-created and is **not** protected; do not import cards from untrusted sources that might carry that line.

---

## Daily caps and limits

### Daily caps (optional; none set by default; UTC day)

**The shipped configuration sets no daily caps**, by the owner's decision: the bridge does not bound how many sends, drafts, mail updates, Trash moves, calendar changes, contact changes or deletes happen in a day. Each cap below is optional and exists only if you add its variable to `vars` in `wrangler.jsonc` and deploy.

- **Absent or `""` (empty or only spaces):** no cap for that action.
- **A whole number in the range shown** (digits only; no sign, fraction or exponent; `0` allowed): that many per UTC day, applied as described in the table. `0` allows none.
- **Anything else** (`"unlimited"`, `"-1"`, `"2.5"`, a number above the range): the cap fails closed. It counts as `0` (the action is refused or, for sends, becomes a draft) and a configuration problem `limit_<name>_per_day_invalid` is reported ([codes below](#configuration-problem-codes-account_info-and-owner)).

All counters reset at **00:00 UTC**. Every action is counted whether or not a cap is set. Today's usage is returned by `account_info` (`usageToday`, per scope, for example `usageToday["account:icloud"]`: `send`, `drafts`, `mailUpdates`, `mailTrash`, `calendarWrites`, `contactWrites`, `deletes`), next to each cap (`limits`, the same scopes; `null` means no cap is set). The owner page shows the caps (or **no daily cap**) but not today's usage.

| Variable | Range | When reached (only if set) |
|---|---|---|
| `LIMIT_SEND_PER_DAY` | 0–500 | `mail_send` saves a draft instead (`draft:daily_send_cap`). |
| `LIMIT_DRAFTS_PER_DAY` | 0–1000 | Drafting (including `mail_send`'s fallback draft) fails with `daily_cap_reached`. |
| `LIMIT_MAIL_UPDATES_PER_DAY` | 0–5000 | `mail_update` fails with `daily_cap_reached` (counted per message id); nothing is changed. |
| `LIMIT_MAIL_TRASH_PER_DAY` | 0–500 | Moves to Trash (by `trash`, or `moveTo` naming Trash) fail with `daily_cap_reached`, reason `daily_trash_cap`; nothing is moved. Also counted in the previous limit. |
| `LIMIT_CALENDAR_WRITES_PER_DAY` | 0–1000 | Calendar create, update, delete and respond fail with `daily_cap_reached`. |
| `LIMIT_CONTACT_WRITES_PER_DAY` | 0–1000 | Contact upsert and delete fail with `daily_cap_reached`. |
| `LIMIT_DELETES_PER_DAY` | 0–100 | `contacts_delete` and `calendar_delete_event` with scope `all` fail with `daily_cap_reached`. These also count toward their family's limit. |

For example, to cap Trash moves at 50 and deletes at 10 a day, add these to `vars` and run `pnpm exec wrangler deploy`:

```jsonc
"LIMIT_MAIL_TRASH_PER_DAY": "50",
"LIMIT_DELETES_PER_DAY": "10",
```

To remove a cap again, delete its line (or set it to `""`) and deploy. Changing a cap always means editing `vars` and deploying. A value of `0` blocks that action entirely (for sends: every message becomes a draft). To stop activity in an emergency without waiting for a deploy, use the soft kill switch.

If the Durable Object that holds the counters fails, an action with a cap set is refused (fails closed). An action with no cap set goes ahead, and the failed count is logged as `event = "quota"` with `decision = "count_failed"`.

**Why this matters.** With no caps set, nothing limits the volume of what a manipulated agent can do in a day, within the other gates. In particular, iCloud empties Trash after about 30 days, so a large Trash move that you do not notice in that time becomes permanent. Consider setting at least `LIMIT_MAIL_TRASH_PER_DAY` and `LIMIT_DELETES_PER_DAY` ([SECURITY.md](SECURITY.md#7-residual-risks)). Without caps, noticing runaway activity is up to you. Check the `account_info` usage figures, the audit trail (also for a flood that pushes older rows out), and Trash in Apple Mail regularly, and set up the log alerts described under [Logs and alerts](#logs-and-alerts).

Because the counters reset at 00:00 UTC, an agent can use a full day's allowance just before midnight UTC and another just after it: in practice, up to twice a configured cap within a short time. This applies only to caps you have set.

### Fixed limits (not configurable)

| Limit | Value |
|---|---|
| IMAP logins to iCloud | 20 per minute (then `rate_limited`) |
| IMAP sessions | `IMAP_MAX_CONNECTIONS` (default 2, max 3); SMTP 1 at a time |
| Rate limit on `/mcp` | 120 requests per 60 s. Requests **without** a valid-looking token are counted per client address group (IPv4 address or IPv6 /56); requests with your token are counted per grant, after the token is validated, so strangers cannot use up your budget. |
| Rate limit on everything else (`/token`, `/authorize`, `/setup`, `/owner`, metadata) | 30 requests per 60 s per client address group |
| Rate-limit answer | 429 with `Retry-After: 60` |
| One tool call | 120 s time budget |
| Tool result | 120,000 characters (long text fields are shortened first; `too_large` only if that is not enough) |
| Request body to `/mcp` | 1 MiB (else 413); JSON-RPC batches refused (400) |
| Mail search page | 50; `mail_update` ids per call: 50 |
| Recipients per message | 50 in total (To + Cc + Bcc) |
| Event query range | 93 days; events per page 200; recurrence expansion 50,000 steps per series |
| Contacts per page | 100 |
| Audit rows kept | 30 days, at most 100,000 |
| Backups kept | 30 days, at most 1,000,000,000 bytes in total; each item at most 1,000,000 characters |

Apple's own sending limits (about 1,000 messages and 500 recipients per day, 20 MB per message) apply whatever the optional send cap is. With no `LIMIT_SEND_PER_DAY` set they are the only daily bound on sending to allowlisted recipients.

---

## Logs and alerts

### Where logs go

Logs go to Cloudflare Workers Logs (enabled in `wrangler.jsonc`). To watch live:

```bash
pnpm exec wrangler tail
```

To search past logs, use the Cloudflare dashboard: **Workers & Pages → Observability**, where the Query Builder and the search bar filter on any field of a log line. How long Cloudflare keeps these logs depends on your plan and settings (Cloudflare documents up to 7 days for Workers Logs), which the bridge does not control.

Each log line is one JSON object: `level` (`info`, `warn` or `error`), `event`, and a short list of allowed fields (`cid`, `route`, `method`, `status`, `durMs`, `tool`, `code`, `upstream`, `attempt`, `count`, `decision`, `reason`, `family`, `adjust`, `errName`, `connector`). The `connector` field carries a connector id and nothing else (a value that is not exactly an id is dropped); it appears on the request checker's `upstream` lines, whose `reason` and `code` values are explained in [DEPLOY.md section 15](DEPLOY.md#15-updating-a-live-deployment-d4c-0-the-request-checker-observing), under "Check the logs", and, since D4c-mail-2, on the lines the iCloud mail connector's checks write (`icloud-mail`; see the table below and [DEPLOY.md section 20](DEPLOY.md#20-updating-a-live-deployment-d4c-mail-2-icloud-mail-category)). Since D4c-mail-3 the same lines can carry the work-mail connectors, `graph-mail` and `gmail-mail`, but only while work mail is switched on ([DEPLOY.md section 21](DEPLOY.md#21-updating-a-live-deployment-d4c-mail-3-linked-mail-enforcing)).

Events: `request`, `auth_reject`, `ip_reject`, `rate_limited`, `kill_switch`, `oauth_error`, `consent`, `passkey`, `setup`, `owner_action`, `tool_call`, `upstream`, `circuit`, `gate`, `quota`, `compat`, `config`, `audit`, `internal_error`.

**Never logged:** request or response objects, headers, URLs with query strings, bodies, tokens, email addresses, subjects, ids of messages, events or contacts, transcripts, error messages and stack traces. Strings are stripped of control and invisible characters and cut to 64 characters. The platform's own invocation logging is off (`invocation_logs: false`).

Known exception, accepted by the design: the OAuth provider library may itself log grant ids, client ids and client-metadata fetch errors in some failure paths. These are identifiers, not secrets. The bridge supplies its own error handler so that token-endpoint error descriptions are not printed.

**The old `responseMode: 'json' drops mid-call notifications` line.** The MCP handler now uses the library's automatic response mode, so that warn-level line no longer appears in new log entries; if you see it in old logs (from before that deploy, one per MCP request), it was never a fault, because this server sends no mid-call notifications and nothing was dropped.

Check the "no sensitive data in logs" property yourself once ([LIVE-TEST.md](LIVE-TEST.md) item 9.1).

### Nothing alerts you automatically

The bridge sends no email, push message or other alert. The owner page and `account_info` show the current state only when you look. If you want to be told, set it up in Cloudflare yourself. Useful filters on the log fields:

| What it means | Filter |
|---|---|
| iCloud login is failing; the breaker opened | `event = "circuit"` and `reason = "opened"` (failures before that: `reason = "auth_failed"`) |
| A tool failed (any code) | `event = "tool_call"` and `code != "ok"`; for example `code = "upstream_auth_failed"` or `code = "circuit_open"` |
| A daily cap you set was hit, or counting an uncapped action failed | `event = "quota"` (`reason` names the counter: `send`, `drafts`, `mail-updates`, `mail-trash`, `calendar-writes`, `contact-writes`, `deletes`, `imap-logins`; `decision = "count_failed"` marks a failed count). `imap-logins` is the fixed iCloud login throttle, not an optional cap. |
| Unusual volume of writes (matters most with no daily caps set) | `event = "tool_call"` and `tool = "mail_update"` (or `calendar_delete_event`, `contacts_delete`, and so on), counted over a period; each call is one line, so compare the count with what you expect |
| A gate refused or rerouted something | `event = "gate"`; `decision = "refused"` with `reason` `protected_folder` or `duplicate_contact_name`, or `decision = "draft"` / `"stripped"` |
| Someone is guessing the setup token, or the token is weak | `event = "setup"` with `reason` `bad_token`, `locked`, `locked_global` or `setup_token_weak` |
| Failed passkey sign-ins or consents | `event = "passkey"` |
| A connection was approved, denied or refused for not being armed | `event = "consent"` (`decision = "approve"`, `"deny"`, `"rejected"`; `reason = "not_armed"`) |
| Owner actions (who changed what, and refused forms) | `event = "owner_action"` |
| The removed-mail switch was used on the owner page | `event = "owner_action"` and `decision = "mail-remove-archive"` or `"mail-remove-trash"` (level `info`; like the kill switch it writes no audit row, because the audit table lists tool calls) |
| The owner page could not read the removed-mail setting (the page still opens and says it is unavailable) | `event = "owner_action"` and `level = "warn"` with `reason = "state_method_missing"` (the storage object is too old to have the setting) or `"mail_remove_read_failed"` |
| A `remove` was refused for want of an Archive or Trash folder, or for lack of MOVE and UIDPLUS | `event = "tool_call"`, `tool = "mail_update"` and `code = "unsupported"` (the line carries no reason: read the reason in the tool's error result, and check `mail_list_folders` for a folder with role `archive`) |
| A `remove` could not read the removed-mail setting (nothing moved) | `event = "internal_error"` with `reason = "remove_setting_unavailable"` (the read failed), `"remove_setting_invalid"` (the stored value is neither `archive` nor `trash`) or `"state_method_missing"` (the storage object is too old), followed by a `tool_call` line with `code = "internal"` |
| A JavaScript built-in that the gateway captured at start-up was found replaced (observation only: nothing is refused and no result changes) | `event = "internal_error"` and `reason = "realm_tampered"`, level `error`, with `count` (how many captured built-ins changed; the line never names one or carries a value). At most one such line per Worker instance, written on that instance's first authenticated request to the MCP endpoint, of any kind (its `cid` is that request's); since D4c-mail-2 the check also runs each time an iCloud mail call creates its connector, until its first finding, and that line carries `"connector":"icloud-mail"` before `count`; this path too writes at most one line per instance, so one instance can write two (one from each path). **Action:** copy the line with its time and report it; it is evidence that something in the running Worker replaced a built-in, not a failure of the bridge, so do not roll back for it alone ([DEPLOY.md](DEPLOY.md#19-updating-a-live-deployment-d4c-mail-1-realm) says what does mean roll back). A later deploy will make the check refuse, once the logs are clean. The "any `level = "error"`" alert below will fire on it |
| The iCloud mail connector returned data that failed its check (the call answered `upstream_unavailable`; a read was retried once and met the same answer; since D4c-mail-3 also a work-mail connector, with no retry) | `event = "upstream"` and `reason = "connector_output_invalid"`, level `error`, with `connector` (`icloud-mail`; or `graph-mail`, `gmail-mail`), `tool`, `method` (the connector method, such as `search`), `route` (where in the data the check failed, such as `$.items.0.local`; never a value) and `code` (the kind of failure). It means the mail code does not accept something in your mailbox (an unusual folder name or date, for example). **Action:** copy the line and report it; if iCloud mail calls that used to work now fail with it right after a deploy, roll back one step. For `graph-mail` or `gmail-mail` a rollback will not help (these lines can first appear at the later update that switches work mail on, when a rollback no longer returns to the old work-mail code): switch work mail off if work-mail reads fail, and plan a fix deploy, usually to the connector |
| The iCloud mail connector raised an error outside its closed list (the call answered a bare `internal`; since D4c-mail-3 also a work-mail connector) | `event = "internal_error"` and `reason = "connector_error"`, with `connector` (`icloud-mail`; or `graph-mail`, `gmail-mail`), `tool`, `method`, `errName` (`bridge_error`, `error` or `other`: a closed token, never a name the connector chose) and, when it was one, the error `code`. **Action:** report it; for a work-mail connector, if work-mail reads fail with it, switch work mail off and plan a fix deploy (a rollback will not help, as in the row above) |
| An error of the gateway's own IMAP session (since D4c-mail-3 also an error the token vault, the outgoing-request layer or the request handle raised below a work-mail connector) was changed on its way back through the connector, or carried a detail outside the closed rules (the client got the error as raised, or its well-formed fields only) | `event = "internal_error"` and `reason = "core_error_altered"` or `"core_error_detail_dropped"`, with `connector` (`icloud-mail`; or `graph-mail`, `gmail-mail`), `tool` and `method`. **Action:** report it; for a work-mail connector, if work-mail calls fail because of it, switch work mail off and plan a fix deploy |
| A mail call could not be set up (every mail call answers `internal` before any connection) | `event = "internal_error"` with `tool` and `reason` `binding_unavailable` (no usable mail binding of the `icloud` account), `connector_unavailable` (no code for its connector), `connector_malformed`, `connector_mismatch` (the connector's declaration is not the binding's), `checker_unavailable` (its route declaration failed to compile or bind; `code` names the problem) or `capabilities_invalid`; `connector` where known. Since D4c-mail-3 the same line, with `connector` `graph-mail` or `gmail-mail` and without `binding_unavailable`, means a work-mail call could not be set up. **Action:** for iCloud mail right after a deploy, roll back one step and report; for a work-mail connector, report it, switch work mail off and plan a fix deploy (a rollback will not help, as above) |
| A work-mail request was refused by the request checker (since D4c-mail-3; only while work mail is switched on): nothing was sent and no token was fetched, and the AI client got an `internal` error | `event = "upstream"`, level `warn`, and `code = "route_refused"` or `"host_refused"`, with `reason` (the checker's rule, such as `path_encoded_separator` or `path_unmatched`; or `requests_capped`, when one tool call tried to send more requests than the old code ever could, 66 for Microsoft 365 and 52 for Gmail, and the rest were refused before any token was read) and `route` (the declared request it was checked against, when there is one); never a value, id or address. At most one line per tool call, route and rule, 16 in all, then one line with `code = "log_capped"` and `reason = "refusals_capped"`. The same kind of line with `code = "session_closed"` and `reason = "ended"` marks a request a connector attempted after its call had ended, and with `code = "upstream_unavailable"` and `reason = "deadline"` one refused because the call's time was up; both can follow a failed or slow call and need no action of their own. **Action:** report a `route_refused` or `host_refused` line with the tool call it came from: a real work-mail id or paging link the declaration does not cover would show up this way ([DEPLOY.md section 21](DEPLOY.md#21-updating-a-live-deployment-d4c-mail-3-linked-mail-enforcing)) |
| A work-mail provider answered a request with an error status | `event = "upstream"`, level `warn`, `upstream` (`graph` or `gmail`), `reason = "status"` and `status` (the HTTP status). Unchanged in form since before D4c-mail-3; it is now written by the gateway for the work-mail connector. The tool's error result says what happened |
| A Microsoft 365 folder listing was cut short, or a folder left out (since D4c-mail-3; only while work mail is switched on) | `event = "upstream"`, level `info`, `connector = "graph-mail"` and `code = "page"` with `reason = "truncated"` (a paging link carried no usable page token, so that level of the folder tree ended there), or `code = "skip_malformed"` with `route` and `reason = "malformed"` (a folder whose id cannot form a container id was left out). **Action:** report it if folders you expect are missing |
| Kill switch blocking traffic | `event = "kill_switch"` (`reason` `soft` or `env`) |
| Rejected tokens or origins | `event = "auth_reject"` |
| Traffic from outside the IP allowlist | `event = "ip_reject"` (also from internet scanners; mostly noise) |
| Something broke | `level = "error"`, or `event = "internal_error"` (except the observation-only line above, whose `reason` is `realm_tampered`) |
| The daily maintenance did not run cleanly | `event = "internal_error"` and `route = "scheduled"` |

Cloudflare offers several ways to be notified, which change over time; check its current documentation. At the time of writing these include **Monitors** in **Notifications** (alerts from queries over your logs), and **Workers Issues** (grouping of Worker errors, with automations that can notify you). A minimal useful set: an alert on `event = "circuit"` with `reason = "opened"`, one on any `level = "error"`, and one on `event = "gate"` with `decision = "refused"`. With no daily caps set, also consider an alert on the call count of the destructive tools (`mail_update`, `calendar_delete_event`, `contacts_delete`), because nothing else in the bridge reacts to a flood of them.

Maintenance happens automatically: a daily cron (03:17 UTC) purges expired OAuth data, and an hourly Durable Object alarm deletes expired rows (challenges, sessions, single-use markers, leases, quota windows, lockouts, idempotency records after 24 h, caches, and audit rows and backups after 30 days).

---

## Upgrading dependencies safely

Every dependency is pinned to an exact version, and `pnpm-lock.yaml` pins the rest. The configuration test fails if any version in `package.json` uses `^` or `~`. Upgrade deliberately, one change at a time.

1. Work on a branch. Change one dependency to an **exact** version (for example `pnpm add --save-exact <package>@<version>`; `.npmrc` already sets `save-exact`). Never loosen a pin, and never allow build scripts beyond `esbuild` and `workerd`.
2. Keep the updated `package.json` and `pnpm-lock.yaml` together.
3. Run, in order:

   ```bash
   pnpm install --frozen-lockfile
   pnpm run typecheck
   pnpm test
   pnpm run test:e2e
   pnpm run test:boot                 # startup on the real runtime; nothing else catches startup-time failures
   pnpm run test:integration          # when mail, calendar or contacts code or their libraries changed (servers must be running)
   pnpm exec wrangler deploy --dry-run --outdir dist
   ```

4. If you upgraded `wrangler`, `compatibility_date` must stay **no later than the date of the workerd bundled with that Wrangler** (a test enforces it).
5. Read the release notes of `@modelcontextprotocol/server`, `@cloudflare/workers-oauth-provider`, `@simplewebauthn/server` and `ical.js` carefully. The design relies on specific behaviour of exactly the pinned versions:
   - **`@cloudflare/workers-oauth-provider`.** The token guard reads the library's internal grant record, and the consent step checks the library's consent cookie. Two tests pin these internals and fail loudly when they change: "the provider's grant record has the layout the guard relies on" in `test/unit/auth/token-guard.test.ts`, and the consent-cookie assertions (`__Host-oauth-consent-…`) in `test/unit/auth/authorize.test.ts`. If either fails after an upgrade, do not deploy until the guard is adapted.
   - **`ical.js`.** The recurrence guard (`src/protocols/ical/rrule-safety.ts`) models exactly how version 2.2.1 iterates. After any change to `ical.js`, re-run `pnpm test test/unit/calendar/rrule-safety.test.ts` (its corpus, witness and property tests) and `pnpm test test/review/data-path.review.test.ts`; a newer version may iterate differently, and the guard's bounds would no longer hold.
   - **`@modelcontextprotocol/server`.** Header handling and result shapes; `pnpm run test:e2e` covers them.
6. Deploy, then re-run [LIVE-TEST.md](LIVE-TEST.md). At minimum: the endpoints (section 1), the consent flow (sections 2–3), one read and one write per family, and the log check (item 9.1).
7. If the deploy misbehaves, roll back one step to the version id you noted before deploying: `pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate` ([DEPLOY.md, "Rolling back"](DEPLOY.md#rolling-back)).

### Since D6b: the four comparisons run on two sides, and the recorded calls replay

Since D6b ([GATEWAY-CONTRACTS.md C§26.8](GATEWAY-CONTRACTS.md#c268-proof)) each of the four comparisons below (mail, work mail, calendar, contacts) can run on **two sides**. The default is the **facade side**: the old facades against the frozen copies, as described in the sections below. With **`VITE_DIFF_SIDE=tool`** the new side is the **new tool core** (the same code Claude reaches), driven through an independent projection back to the old shapes (`test/unit/gateway/projection-sides.ts`, `tool-sides.ts`): ids and cursors are lifted to the new forms and results projected back, and every difference must fall into a declared class (D-ETAG512, D-FIX-HOME, D-FIX-QUOTA, D-FIX-ATT, D-SCOPES, D-SCHEMA with its forms, D-UNLISTED, D-FRESH, D-ROLE, D-CURSOR-LONG; each recognised from the input or the world by its own trigger and pinned by count). Run the tool side after **any** change to the tool layer, the categories' entries or operations, the id codec or the cursors. The variable is inlined when the test file is transformed, so `--no-fsModuleCache` is **required** with it, and a plain run afterwards must not reuse a cached transform. Default budget (part of `pnpm test` only on the facade side; the tool side is selected by the variable):

```bash
VITE_DIFF_SIDE=tool node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 test/unit/mail/facade-differential.test.ts
VITE_DIFF_SIDE=tool node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 test/unit/linked/linked-differential.test.ts
VITE_DIFF_SIDE=tool node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 test/unit/calendar/facade-differential.test.ts
VITE_DIFF_SIDE=tool node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 test/unit/contacts/facade-differential.test.ts
```

Pinned sizes at the default budget: mail 2,059, work mail 2,924, calendar 3,085, contacts 2,230 comparisons, zero unclassified. At the **full budget** the facade side runs all seeds (mail 73,278; work mail 93,111; calendar 13,738; contacts 40,092 comparisons), **one seed per process** as the sections below say; the tool side is pinned for **seed 1 of each** (add `VITE_DIFF_SIDE=tool` to the seed command of the section, for seed 1 only). Memory is as before (about 3.5 GB for six mail seeds in one process): never run these while another test run is going on a small machine.

**The recorded real calls.** `test/unit/gateway/equivalence.test.ts` replays the 35 calls recorded from the real iCloud, Microsoft and Google code paths (`test/fixtures/equivalence/d3-golden.json`) through the **tool path**, with the recorded inputs lifted to the new forms and the results projected back, and must equal the recording apart from four declared entries: the fresh folder listing before a move, the outcome sentences naming the label, the new contact marker, and the contacts quota order. It is part of `pnpm test` and **stays after the comparisons are deleted** (D6c): it is the permanent regression net, with the contract tests (`test/unit/gateway/tool-contract-*.test.ts`) and the scope matrix. **Never regenerate the golden** to make a difference go away: fix the code.

### Deploying D6b: what it needs from you

Only the deploy ([DEPLOY.md section 26](DEPLOY.md#26-updating-a-live-deployment-d6b-the-tool-surface)): no variable, secret, configuration or schema change. Two things are yours to do. Save the AI client's `account_info` output first (its shape changes: `accounts`, per-scope `limits` and `usageToday`, `configProblems`), and **start a new conversation in Claude after the deploy and after any rollback**, because a conversation keeps the tool list it started with. Paging cursors are now kept by the server for one hour; a cursor older than that is refused and the search starts again.

### Changing the mail code: the mail differential test

Since D4c-mail-2 the iCloud mail tools run through a facade (`src/mail/service.ts`), the call context (`src/gateway/call-context.ts`), the mail operations (`src/categories/mail/ops/`), the iCloud presenter (`src/categories/mail/present/icloud.ts`) and the IMAP connector (`src/connectors/imap/`, `src/connectors/icloud-mail/`). A permanent randomized differential test (`test/unit/mail/facade-differential.test.ts`, with its harness `test/unit/mail/differential-harness.ts`) drives that code and a **frozen copy of the mail service as it was before** (`test/oracle/mail-service-head.ts`, the file at commit 20dd784) through identical IMAP, SMTP and storage worlds, and compares every storage call, wire byte, result or error, log line and the final state. Run it after **any** change to the mail operations, the call context, the connector, the presenter or the facade, and after upgrading anything the frozen copy shares with the new code (the IMAP client, the MIME code): such a change moves the pinned totals, which must then be re-derived and the change explained.

- **Normal budget** (part of `pnpm test`; about 20 seconds; 2,059 comparisons since D4c-mail-4 added 19 newsletter and body-edge scenarios, asserted as `DEFAULT_PIN`), while you work. Besides the calls per tool, it checks minimums for **successful** outcomes (per tool, per update action and per send answer), so a change that thins the success paths fails instead of passing on error paths alone; the full budget checks them per seed and over all six seeds:

  ```bash
  node_modules/.bin/vitest run test/unit/mail/facade-differential.test.ts
  ```

- **Full budget** (about a quarter of an hour; 73,278 comparisons over six seeds), before you hand a change off or deploy it. The variable is inlined when the test file is transformed, so `--no-fsModuleCache` is **required** with it: without it the variable can be ignored, or `full` can stick in the cache and make later plain runs use the full budget.

  ```bash
  VITE_MAIL_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache test/unit/mail/facade-differential.test.ts
  ```

  In one process the six seeds need about 3.5 GB of memory (the growth's cause is not known); with less, the machine thrashes instead of failing. On a smaller machine run one seed per process (each seed checks its own pinned counts; the totals test, which needs all six in one process, is left out by the filter):

  ```bash
  for n in 1 2 3 4 5 6; do VITE_MAIL_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache \
    -t "seed $n of 6" test/unit/mail/facade-differential.test.ts || break; done
  ```

**What a pass means.** No difference at all in any state the deployment can reach. The test also runs cases with a deliberately corrupted folder cache, where exactly three kinds of difference are expected and pinned with their counts (a cached name that cannot form a container id makes the new code fail closed; of two cached spellings of INBOX, the new code names the second `INBOX`; with a non-canonically spelled cached INBOX, the id of a message moved into it is spelled with `INBOX`). Such a cache cannot occur on the live deployment: its only writer stores what the IMAP client's folder listing returned, which canonicalizes, de-duplicates and bounds every name. A difference anywhere else, or a fourth kind, fails the test.

**One declared difference since D4c-mail-4.** The frozen copy builds its `mail_get` result itself and cannot produce the new `unsubscribe` entry. So, on the new side only, a successful `mail_get` result that has `unsubscribe` must have it as its last key, with exactly the value the real validator gives for that message's headers; the key is then removed before the results are compared (`NEW_RESULT_FIELDS` in the harness). The key anywhere else, with any other value, on the old side or on another tool's result fails the test. Only the deterministic newsletter scenarios carry unsubscribe headers. **Since that step the comparison checks the old orchestration over the current rendering, not the rendering of the frozen commit**: the frozen copy is still a byte copy, but it imports the tree's MIME parser and HTML conversion, which changed under both sides, so the body choice, the notes, head and tail and the snippet guillemets appear on both sides alike, are invisible to it, and are proven only by unit tests with hand-written expected values, an ordinary-message corpus checked against the previous commit's real outputs, and the end-to-end newsletter test ([GATEWAY-CONTRACTS.md C§22.9](GATEWAY-CONTRACTS.md#c229-the-declared-differences-in-the-comparisons)). The commands above are unchanged.

**Never edit the frozen copy.** `test/oracle/mail-service-head.ts` is pinned by checksum against `git show 20dd784:src/mail/service.ts` (`test/unit/oracle/mail-service-head.test.ts`), and nothing under `src/` may import it. Fix the new code, not the copy. The copy and the differential are deleted together when the tool-surface phase (P6) replaces the legacy tool behaviour.

### Changing the work-mail code: the linked comparison

Since D4c-mail-3 the work-mail tools (Microsoft 365 and Gmail) run through two facades (`src/linked/graph.ts`, `src/linked/gmail.ts`), the linked call path (`runLinkedMailCall` and its recorder in `src/gateway/call-context.ts`), the linked operations (`src/categories/mail/ops/linked-graph.ts`, `linked-gmail.ts`), the presenters (`src/categories/mail/present/graph.ts`, `gmail.ts`), the connectors (`src/connectors/graph-mail/`, `src/connectors/gmail-mail/`) and their helper modules (`src/protocols/mailrest/graph.ts`, `gmail.ts`). A permanent randomized comparison (`test/unit/linked/linked-differential.test.ts`, with its harness `test/unit/linked/differential-harness.ts`) drives that code and **frozen copies of the two work-mail services as they were before** (`test/oracle/linked-graph-head.ts` and `linked-gmail-head.ts`, the files at commit 20dd784) through identical scripted Graph and Gmail worlds, with the real egress, token vault and observe decorator on both sides, and compares every storage call, egress call and wire request, result or error, log line and the token state afterwards. Run it after **any** change to any of those files, and after upgrading anything the copies share with the new code (the MIME code, the token vault, `src/protocols/mailrest/common.ts`; the harness header lists the shared modules, including what `content.ts` and `parse.ts` bring in since D4c-mail-4): such a change can move the pinned counts, which must then be re-derived and the change explained.

- **Normal budget** (part of `pnpm test`; about 45 seconds for the file; 2,924 comparisons since D4c-mail-4 added 24 newsletter and body-edge scenarios), while you work:

  ```bash
  node_modules/.bin/vitest run --maxWorkers=1 test/unit/linked/linked-differential.test.ts
  ```

- **Full budget** (93,111 comparisons over six seeds, roughly two minutes and about 1 GB of memory per seed), before you hand a change off or deploy it. Run **one seed per process** (each seed checks its own pinned counts; there is no all-seeds totals test). The variable has its own name (not the iCloud comparison's), and `--no-fsModuleCache` is **required** with it, for the same reason as above:

  ```bash
  for n in 1 2 3 4 5 6; do VITE_LINKED_DIFF_BUDGET=full node_modules/.bin/vitest run --no-fsModuleCache --maxWorkers=1 \
    -t "seed $n of 6" test/unit/linked/linked-differential.test.ts || break; done
  ```

  Delete any `.vitest/` directory a run leaves behind.

**What a pass means.** Zero unclassified differences: every difference between the old and the new code falls into one of the declared classes, each matched by an exact rule, with its count pinned per budget and per seed ([GATEWAY-CONTRACTS.md C§21.9](GATEWAY-CONTRACTS.md#c219-the-declared-differences) lists them: requests the old code sent after a call had already failed, Graph folder paging rebuilt from the link's token, requests the checker now refuses before any token, log-only differences, Graph searches in folders whose ids need the index form, three rare data cases, and one named corner in which a refresh token can be left stale after a refused storage write). Refusals are judged by the real request checker compiled from the declarations, and in the normal budget every request the old code sends is put to that checker. The comparison cannot see changes inside the modules both sides share, and its provider worlds are constructed, not real provider behaviour.

**Since D4c-mail-4** the shared modules include the new rendering rules (`src/core/link-render.ts`, `body-text.ts` and `list-unsubscribe.ts`, reached through `content.ts` and `parse.ts`), and both frozen copies take `messageFromParsed` and `synthesizeAndParse` from the tree, so the new `unsubscribe` entry appears on both sides alike: this comparison needs no declared difference for that step. **Like the iCloud one, it now checks the old orchestration over the current rendering:** the parser, the HTML-to-text conversion and `src/protocols/mailrest/common.ts` changed under both sides (the frozen copies are still byte copies), so the body choice, the notes, head and tail, the guillemets in provider snippets and the new entry are invisible to it, and are proven by direct assertions and unit tests only, against scripted provider servers. The commands above are unchanged.

**Never edit the frozen copies.** `test/oracle/linked-graph-head.ts` and `linked-gmail-head.ts` are pinned by checksum against `git show 20dd784:src/linked/graph.ts` and `gmail.ts` (`test/unit/oracle/linked-heads.test.ts`), and nothing under `src/` may import them. Fix the new code, not the copies. They and the comparison are deleted together when the tool-surface phase (P6) replaces the legacy tool behaviour.

### Changing the calendar code: the calendar comparison

Since D4c-calendar the calendar tools run through a facade (`src/calendar/service.ts`), the calendar call entry (`src/gateway/calendar-call.ts`), the calendar operations (`src/categories/calendar/ops/`), the presenter (`src/categories/calendar/present/icloud.ts`), the CalDAV connectors (`src/connectors/caldav/`, `src/connectors/icloud-calendar/`) over `src/protocols/dav/caldav.ts` and `connector-io.ts`, and the connector handles, with the old DAV client (`src/protocols/dav/client.ts`, through `send`) below them ([GATEWAY-CONTRACTS.md C§23](GATEWAY-CONTRACTS.md#c23-amendments-from-the-d4c-calendar-build)). A permanent randomized comparison (`test/unit/calendar/facade-differential.test.ts`, with its harness `test/unit/calendar/differential-harness.ts`) drives that code and **frozen copies of the old calendar code** through identically seeded worlds, and compares every storage call, every request at the egress and on the wire, the result or error with its rendering, every log line, the final state, every random draw and clock read, and their merged order. Run it after **any** change to those files, the handles, the route checker, the participants inspector (`src/categories/calendar/inspect.ts`) or the DAV transport.

**The frozen copies** are `test/oracle/calendar-service-head.ts`, `calendar-caldav-head.ts`, `dav-client-head.ts` and `dav-discovery-head.ts`: byte copies of the old service, CalDAV module, DAV client and discovery at commit `e06082c`, pinned by checksum in `test/unit/oracle/calendar-heads.test.ts`. Never edit them, and nothing under `src/` may import them; fix the new code, not the copies. They and the comparison are deleted together in the tool-surface phase (P6).

**The shared-module pin.** The copies still import 28 modules from the tree (the iCalendar code, the DAV href, multistatus and XML readers, the gate, the policy, ids, etags, limits, the configuration code and a few more). The comparison cannot see a change in one of those, because both sides change together. So `calendar-heads.test.ts` pins each of them by sha256 at `e06082c` (`CALENDAR_SHARED_MODULES`), and **editing any of them turns that test red, by design.** When a change must touch a shared module, decide which kind it is:

- **A change that may alter calendar behaviour** (anything in `src/protocols/ical/`, the gate, ids, etags, the DAV readers): first vendor a frozen copy of the module as it is at `e06082c` under `test/oracle/`, point the frozen copies at it (and add it to the checksum pins), so the comparison keeps the old behaviour on its old side and sees your change; then make the change and run the comparison.
- **A change that cannot reach calendar behaviour** (a comment, or code no calendar path calls): re-pin that module's checksum in `CALENDAR_SHARED_MODULES` in the same commit, with a one-line written reason beside it.

Never re-pin to make a red test pass without one of these. Two modules are deliberately not pinned, because the comparison's world supplies them to both sides: `src/core/egress.ts` (covered by its own tests, `test/unit/core/egress.test.ts` and `egress-redirect-hook.test.ts`) and `src/core/log.ts`.

- **Default budget** (part of `pnpm test`; about 45 seconds): the first 400 random cases of each of three seeds with their fault variants (1,660 comparisons), plus 1,413 coverage scenarios for every path of the old service, 3,073 in all, asserted as `DEFAULT_PIN` with minimum counts of successful outcomes per tool and scope:

  ```bash
  node_modules/.bin/vitest run --maxWorkers=1 test/unit/calendar/facade-differential.test.ts
  ```

- **Full budget** (6 seeds × 10 chunks × 160 random cases with their fault variants, 13,738 comparisons), before you hand a change off or deploy it, **one seed per process** (each seed checks its own pinned counts; the totals test, which needs all six in one process, is left out by the filter). The variable is inlined when the test file is transformed, so `--no-fsModuleCache` is **required** with it: without it the variable can be ignored, or the full budget can stick in the cache and make later plain runs use it:

  ```bash
  for n in 1 2 3 4 5 6; do VITE_CAL_DIFF_FULL=1 node_modules/.bin/vitest run --maxWorkers=1 --no-fsModuleCache \
    -t "seed $n of 6" test/unit/calendar/facade-differential.test.ts || break; done
  ```

**What a pass means.** Every difference in any recorded field falls into a declared class, with its count pinned. There are three declared classes, each with a pinned count per shape. **`D-CAL-REFUSED`**: a request, or a write's redirect hop, that the old code sent and that the product's own checker or hop re-check refuses, with everything before it identical, exactly one refusal line and the matching error, and nothing after. It is pinned by five shapes (a cached home of another shape; a client id outside the declared shapes or with a name a guard refuses; a write redirected to another path, owner or service; a calendar the server lists under a refused name; a C1 control character in the server's entity tag), and never admits a refusal of the three legacy spellings except as one of their documented guards. **`D-CAL-INSPECTED`**: an event body the old code wrote that the participants inspector refuses, in one of its strict shapes (D1 to D10 and D9S), only when an independent detector finds the same shape. **`D-CAL-CEILING`**: a listing past the 1,000-request ceiling, one scenario. Every request and event body the old side sends is judged by the product's own checker, hop re-check and participants inspector, never by a model of them. Anything else fails. **The results to expect:** default 3,073 comparisons with 83 `D-CAL-REFUSED`, 162 `D-CAL-INSPECTED` and 1 `D-CAL-CEILING`, none unclassified; full 13,738 comparisons over the six seeds with 107 declared (49 and 58), none unclassified; 1,084 bodies read by both the inspector and the detector with no disagreement. A new declared shape or a changed count is a change of behaviour to decide on, not a number to re-pin; the full table is in [GATEWAY-CONTRACTS.md C§23.9](GATEWAY-CONTRACTS.md#c239-proof-and-its-limits). **What it cannot see:** a change inside the 28 shared modules (which the pin turns into a red test instead) or in the scripted world, concurrent calls on one isolate, elapsed time, contacts, and the tool layer (idempotency, audit, the result-size cap, the observe decorator), which the recorded equivalence file and `test/unit/mcp/tools-calendar.test.ts` cover.

**When the checker refuses a calendar request.** Since D4c-calendar the request checker refuses, for calendar, any request outside the `icloud-calendar` declaration ([DEPLOY.md section 23](DEPLOY.md#23-updating-a-live-deployment-d4c-calendar-calendar-category-enforcing)). Nothing leaves for that request: no credential is attached and the circuit breaker is not touched. The AI client receives `internal` with reason `route_refused` (or `host_refused`), and the log has one warn line per route and rule, for example `{"level":"warn","event":"upstream","cid":"…","route":"event-put","code":"route_refused","reason":"path_unmatched"}`: `route` is the declared route the request named, `reason` the rule that refused it, and no address, path, tag or content appears. The line means the bridge's own code produced a request its declaration does not allow, or iCloud handed it an address of a shape never seen before. Shapes the old code sent are refused this way on purpose: a request built from a cached calendar home of an unexpected shape (every calendar call then fails, and keeps failing for up to 24 hours, because the cached home is not dropped), a client-supplied id that names a path of another shape or a name the legacy-spelling guards refuse (before: not found, or served; an event so named is still listed but cannot be read, updated or deleted), a calendar that iCloud lists under such a name (the whole event listing fails), and a write that iCloud redirects to another path, owner or service. A body the participants inspector refuses is not a request refusal: it is a line with `"code":"inspector_refused"` or `"code":"gate_refused"`, and the client gets `internal` or `gate_refused` (reason `participant_mismatch`). The redirect is the one exception to "nothing left": the write was sent, and only the redirect was refused, with `"code":"upstream_unavailable"`, `"reason":"redirect_refused"` and the error `upstream_unavailable` (reason `redirect_rejected`); nothing was sent to the redirect's target. Do not retry; roll back one step if it follows a deploy (always if every calendar call fails this way), and report the line with the `cid`'s `tool_call` line.

### Changing the contacts code: the contacts comparison

Since D4c-contacts the contacts tools run through a facade (`src/contacts/service.ts`), the contacts call entry (`src/gateway/contacts-call.ts`, over `src/gateway/dav-call.ts`, which the calendar call entry shares), the contacts operations and card index (`src/categories/contacts/`), the CardDAV connectors (`src/connectors/carddav/`, `src/connectors/icloud-contacts/`) over `src/protocols/dav/carddav.ts` and `connector-io.ts`, the connector handles and the `vcard-contact` inspector (`src/categories/contacts/inspect.ts`), with the old DAV client below them ([GATEWAY-CONTRACTS.md C§24](GATEWAY-CONTRACTS.md#c24-amendments-from-the-d4c-contacts-build)). A permanent randomized comparison (`test/unit/contacts/facade-differential.test.ts`, harness `test/unit/contacts/differential-harness.ts`) drives that code and **frozen copies of the old contacts code** through identically seeded worlds and compares the same things the calendar comparison does. Run it after **any** change to those files, the handles, the route checker or the DAV transport; **after a change to `dav-call.ts` or the handles, run the calendar comparison too.**

**The frozen copies** are `test/oracle/contacts-service-head.ts`, `contacts-carddav-head.ts` and `contacts-card-index-head.ts` (with the DAV client and discovery copies of the calendar step), byte copies of the old code at commit `60195b3`, pinned by checksum in `test/unit/oracle/contacts-heads.test.ts`. Never edit them; fix the new code. They and the comparison are deleted together in P6. The same file pins the modules the copies share with the tree by sha256 (`CONTACTS_SHARED_MODULES`), and the rule of the calendar section applies: a change that may alter contacts behaviour first needs a frozen copy of the module as it was at `60195b3`; one that cannot reach it is re-pinned with a written reason. **`src/protocols/vcard/vcard-map.ts` is shared and pinned, not frozen:** changing what it writes, for instance the provenance marker rename owed for the tool-surface step, needs its frozen copy first.

- **Default budget** (part of `pnpm test`):

  ```bash
  node_modules/.bin/vitest run --maxWorkers=1 test/unit/contacts/facade-differential.test.ts
  ```

- **Full budget**, before you hand a change off or deploy it, **one seed per process** (`--no-fsModuleCache` is required with the variable, for the reason the calendar section gives):

  ```bash
  for n in 1 2 3 4; do VITE_CON_DIFF_FULL=1 node_modules/.bin/vitest run --maxWorkers=1 --no-fsModuleCache \
    -t "seed $n of 4" test/unit/contacts/facade-differential.test.ts || break; done
  ```

**What a pass means.** Every difference falls into a declared class with its count pinned (`D-CON-REFUSED-1` to `-3`, `D-CON-REDIRECT`, `D-CON-C1ETAG`, `D-CON-NOETAG`, `D-CON-CEILING`, `D-CON-INSPECTED`; the last and `D-CON-C1ETAG` are pinned at zero; the requests are judged by the product's own checker, hop re-check and inspector, and the inspector's verdicts also by an independent detector), and none is unclassified. The results to expect, and the classes in full, are in [GATEWAY-CONTRACTS.md C§24.4 and C§24.5](GATEWAY-CONTRACTS.md#c245-proof-and-its-limits). A new declared shape or a changed count is a change of behaviour to decide on, not a number to re-pin. **What it cannot see:** a change inside the shared modules (the pin turns it red instead), the scripted world, concurrent calls, elapsed time, and the tool layer. **A test limit:** the shared test fake returns card data only for lower-case `.vcf` paths, so no test reads an upper-case `.VCF` card through multiget.

**When the checker refuses a contacts request.** The same as for calendar (the paragraph above), with the `icloud-contacts` declaration and routes `book-list`, `multiget`, `card-get`, `card-create`, `card-put` and `card-delete` ([DEPLOY.md section 24](DEPLOY.md#24-updating-a-live-deployment-d4c-contacts-contacts-category-enforcing)). A card body the `vcard-contact` inspector refuses is a line with `"code":"inspector_refused"` and the client gets `internal`; a first sync over 1,000 requests is `route_refused` with rule `requests_capped`. If every contacts call fails after a deploy, roll back one step.

---

## Incident response runbook

Use this when you suspect that someone else has used the connector, that a secret or token has leaked, that an agent was manipulated into doing something, or that a device holding your passkey is lost. Do the steps in order; stop and think before skipping any.

1. **Stop the traffic: turn on the kill switch.**
   - On `/owner`: kill switch **Turn ON**.
   - If you cannot sign in, or the page does not respond: the **hard** switch (`"BRIDGE_DISABLED": "true"` and `pnpm exec wrangler deploy`, or detach the domain route).
   - Note the time.
2. **Invalidate every token: Revoke all grants** on `/owner`. This takes effect immediately.
3. **Rotate the OAuth client: Rotate OAuth client.** This invalidates the client secret in case it leaked.
4. **Rotate the Apple app-specific password:** create a new one, `pnpm exec wrangler secret put APPLE_APP_PASSWORD`, then **revoke the old one** at account.apple.com. If you believe your Apple Account itself is at risk, also review its signed-in devices and change its password, which in itself revokes all app-specific passwords; then create a fresh one.
5. **Review what happened:**
   - the audit rows on `/owner` (the last 100 are shown; correlate by time and correlation id);
   - the backups list;
   - in Apple Mail: **Sent**, **Drafts** and **Trash** (mail you did not write, drafts you did not ask for, messages moved). Recover anything you need from Trash soon: iCloud empties it after about 30 days;
   - in Calendar and Contacts: new, changed or removed items, and contacts with addresses you do not recognise (the bridge allows *adding* addresses to existing contacts);
   - the Worker logs (`pnpm exec wrangler tail` or the dashboard), looking for `ip_reject`, `auth_reject`, `oauth_error`, `consent`, `passkey`, `owner_action`, `gate`, `setup`.
6. **Restore** damaged calendar events and contacts from the backups ([above](#restoring-from-backups)). Mail you must repair by hand from Trash and Drafts.
7. **If the passkeys may be compromised** (a device lost or stolen, `passkey` or `owner_action` log entries you cannot explain), recover with a new setup token ([Passkey loss recovery](#passkey-loss-recovery)). That replaces all passkeys. Also review your Cloudflare account security: it is the root of trust.
8. **Close the incident:** fix the cause (remove the malicious email, fix the allowlist, drop a capability family you do not need, remove the risky other tool from the agent's sessions), then turn the kill switch off or set `BRIDGE_DISABLED` back to `"false"`, click **Connect Claude now**, and reconnect with the new client credentials.

If you suspect your Cloudflare account was compromised, the bridge cannot protect itself. Secure that account first (reset credentials, revoke API tokens and sessions, review Workers and DNS changes), then rotate everything above.

---

## Passkey loss recovery

If you cannot sign in because every enrolled passkey is lost, the break-glass path runs through your **Cloudflare account**, the root of trust.

1. Generate a new, strong setup token and store it:

   ```bash
   openssl rand -base64 36
   pnpm exec wrangler secret put SETUP_TOKEN
   ```

   A token different from the one used before reopens enrollment, with a fresh failed-attempt budget.
2. Open `https://mcp.example.com/setup`, enter the token and click **Create passkey**. Completing it **replaces all existing passkeys, revokes every grant (immediately), ends all owner sessions and disarms** any connection window.
3. On `/owner`, add a second passkey, then delete the token: `pnpm exec wrangler secret delete SETUP_TOKEN`. (`/setup` keeps showing the same page; that is expected.)
4. Reconnect: click **Rotate OAuth client** (or **Create OAuth client**), then **Connect Claude now**, and re-add the connector.
5. If the loss might have been a theft rather than an accident, run the [incident runbook](#incident-response-runbook), including rotating the Apple app-specific password.

---

## Troubleshooting

First check `account_info` and `accounts_list` (from Claude) and the owner page: they show the accounts and their status, configuration problem codes and whether the circuit is open (which tools are listed shows the capability state). Then the logs (`pnpm exec wrangler tail`).

### Connection, routes and the owner pages

| Symptom | Likely cause | Fix |
|---|---|---|
| Every request returns 503, including `/owner` | `PUBLIC_HOSTNAME` missing, invalid or still `REPLACE_ME` (`hostname_invalid`), or the `OAUTH_KV` or `STATE` binding is missing | Fix `wrangler.jsonc`, deploy again. |
| `/mcp` and `/token` return 503 `temporarily_unavailable`; `/owner` works | The soft kill switch is on, or `BRIDGE_DISABLED` is anything other than absent, empty or `false` | **Turn off** on `/owner`, or set `BRIDGE_DISABLED` to `"false"` and deploy. |
| Problem `bridge_disabled_invalid` | `BRIDGE_DISABLED` has a value other than `true` or `false` (a typo, `1`, `yes`); the bridge is off | Set it to `"false"` (on) or `"true"` (off). |
| Everything returns 404 | The request's `Host` is not `PUBLIC_HOSTNAME` (wrong hostname, or a `workers.dev` or preview URL, which are disabled) | Use the configured hostname. |
| `/.well-known/oauth-protected-resource` returns 404 | Correct: the document is served only at `/.well-known/oauth-protected-resource/mcp` | None. |
| `/mcp/<anything>` returns 404 | By design | The connector URL must be exactly `https://mcp.example.com/mcp`. |
| GET or DELETE on `/mcp` returns 405; `OPTIONS` anywhere returns 405 | By design (no CORS, stateless server) | None. |
| 400 with JSON-RPC error `-32600` on `/mcp` | A batch (several calls in one request) | One call per request. |
| 403 on `/mcp` or `/token` | The source IP is not in Anthropic's ranges (`ip_reject`), a foreign `Origin` header (`auth_reject`), or your WAF rule | From your own machine this is expected. For Claude: check the logs; if Claude arrives from other ranges (for example IPv6), add them to `IP_ALLOWLIST_EXTRA` and the WAF rule (U-7). An `Origin` is accepted only if absent, your own origin, `https://claude.ai` or `https://claude.com`. |
| 429 on `/mcp` with `Retry-After: 60` | Your connection made more than 120 requests in 60 s (counted per grant), or anonymous traffic from that address group did | Wait; look for a looping agent. Strangers cannot use up your own connection's budget. |
| 429 elsewhere | More than 30 requests in 60 s from your address group to the owner, setup, authorize, token or metadata routes | Wait a minute. |
| 413 | Request body over 1 MiB | Send smaller requests. |
| 401 `invalid_token` on `/mcp` | Token expired or revoked; after **Revoke all grants**, client rotation or passkey recovery every older connection is refused; after a new approval the previous connection is replaced; or a client mismatch (`OAUTH_CLIENT_MODE` changed) | Claude normally refreshes expired tokens; otherwise [re-authorize](#re-authorizing-claude). |
| 401 `invalid_client` on `/token` | Wrong client id or secret; client rotated; mode mismatch | Re-add the connector with the current credentials. |
| 400 `invalid_grant` on `/token` | Authorization code reused or expired (codes are single use; a replay also revokes the grant), or a grant older than the last **Revoke all grants** | Arm and reconnect. |
| `/authorize` shows "This connection request does not come from the configured Claude client." | The `client_id` is not the active client (a connector left over from before a rotation, or the wrong mode) | Re-add the connector with the current client id and secret. |
| `/authorize` shows "This authorization request is invalid." or the PKCE message | Wrong redirect URI or `resource`, or the request lacks PKCE S256 | Use the connector URL `https://mcp.example.com/mcp`. If Claude uses a different callback, see `OAUTH_EXTRA_REDIRECT_URI` (and rotate the client after changing it). |
| The consent page appears although you did not arm | Correct: the page never reveals the arming | Approving without a live arming is refused after your passkey (next row). Click **Deny** if you did not start it. |
| After approving: "Not approved: this bridge was not armed for a new connection…" (403 `not_armed`) | You did not click **Connect Claude now**, the 10 minutes passed, or the arming was already used | Click **Connect Claude now**, then start again **from Claude** (do not reuse the old page). |
| "This consent page expired or was already used. Start again from Claude." | The consent page is older than 10 minutes, was used already, or was opened in another browser | Start again from Claude. |
| Owner page: "Redirect URIs" warning about the configuration differing from the client | `OAUTH_EXTRA_REDIRECT_URI` changed after the client was created | **Rotate OAuth client**, then re-add the connector. |
| A 409 page "This owner form was already submitted, so nothing was changed this time…" | A reload, the Back button or a double click resubmitted an owner form | Nothing changed. Open the owner page again. After creating or rotating the client, the id and secret you were shown are still current. |
| Sign-in or consent: "Too many failed attempts from this network." (429 `locked`) | 5 failed passkey attempts in 15 minutes from your address group; setup: 5 failures in 60 minutes | Wait (15 or 60 minutes), or use another network. |
| Setup: "Setup is paused after too many failed attempts…" (429 `setup_locked`) | 50 failed setup attempts in 60 minutes across all addresses | Wait up to an hour, or set a new `SETUP_TOKEN` (it gets a fresh budget). Check the logs for `setup` events: someone may be guessing. |
| Setup: "The setup token is wrong." with the right token | The token was already used; no token is set; or the token is weak (problem `setup_token_weak`) | Set a new strong token (`openssl rand -base64 36`). |
| Problem `setup_token_weak` | `SETUP_TOKEN` is shorter than 32 characters or too repetitive; enrollment is closed | Use a token from `openssl rand -base64 36`, or delete it if you are not enrolling. |
| Passkey creation fails at once ("The passkey prompt was cancelled or failed.") | The authenticator cannot create a discoverable passkey, or you cancelled | Use a platform authenticator (Touch ID, Face ID, Windows Hello) or a security key that supports resident keys. |
| Passkeys stop working | `PUBLIC_HOSTNAME` changed (passkeys are bound to it) | Restore the old hostname, or [recover](#passkey-loss-recovery). |
| An owner action asks you to sign in again, or says "The page is out of date…" | The session expired (10 minutes), or the CSRF or `Origin` check failed | Sign in again; use the page itself. |
| Duet says the connector needs re-authorization | Refresh token expired (30 days, or 14 days idle), grants revoked, client rotated, or a newer connection replaced this one | [Re-authorize](#re-authorizing-claude). |

### Tool results

| Symptom (error code) | Likely cause | Fix |
|---|---|---|
| A tool is missing from the tool list | Its family is off (switch not `"true"`), a prerequisite is missing, or that service group failed to start (`internal_error` with reason `service_unavailable_<group>` in the logs) | Check `account_info` `configProblems` and `accounts_list` `access`; fix `vars` or secrets, deploy. A tool is also absent when no account the caller can use has that operation on. After a deploy of the tool surface (D6b), a conversation started before it keeps the old list: start a new one. |
| `upstream_auth_failed` | App-specific password wrong or revoked; wrong username variable (mail and calendar/contacts use different logins); the Apple Account password was changed | Check the usernames; create a new app-specific password and update the secret. |
| `circuit_open` | Three consecutive Apple authentication failures | Fix the password, then see [The circuit breaker](#the-circuit-breaker). |
| `busy` | All IMAP sessions are in use | Retry in a few seconds. Do not raise `IMAP_MAX_CONNECTIONS` above 3 (Apple allows about 5 per account). |
| `rate_limited` | More than 20 IMAP logins per minute | Retry later. |
| `upstream_unavailable` | iCloud was briefly unavailable (intermittent 503s on DAV are common and retried automatically); reasons such as `starttls_missing`, `recipient_rejected`, `xml_rejected` | Retry. If it persists, check Apple's system status. |
| `stale_id` | The mailbox was reorganised since the id was issued, or (`reason: legacy_format`) the id or cursor is in the format used before D6b, typically from a conversation started before that deploy | Search again for fresh ids; start a new conversation if it keeps happening. |
| `invalid_input`, `reason: unknown_account`, `no_matching_accounts`, `too_many_targets`, `cross_account_reference`; `field: cursor`; `disabled`, `op_disabled` | The caller named an account that does not exist or cannot be used, selectors left nothing, a write mixed accounts, a paging cursor expired (one hour) or was altered, or the account has that operation off | Call `accounts_list`; use ids of the account named in `account`; page again from the start. |
| `conflict` | The item changed since it was read | Read it again, retry with the new etag. |
| `gate_refused`, `participants_not_allowlisted` or `organizer_not_allowlisted` | An event involves people outside the allowlist | By design. Edit it in Apple Calendar, or allowlist the addresses (configuration change). |
| `gate_refused`, `shared_calendar` | The target is a shared, published or subscribed calendar | By design. To allow one calendar, add its id to `CALENDAR_WRITE_SHARED` and deploy. |
| `gate_refused`, `protected_folder` | `mail_update` tried to move messages **into** Drafts or Sent | By design: only drafts the bridge writes may appear in Drafts. Moving messages out of those folders works. |
| `gate_refused`, `contact_point_protected` | An update would drop or clear an existing email, phone, URL or address, or change or clear the name, a name part, the nickname or the organization, of a contact the bridge did not create | By design. Add to the lists instead, or make the change in Apple Contacts. |
| `gate_refused`, `duplicate_contact_name` | A new contact, or a rename, would have the same display name as an existing contact (`ids` lists it) | By design. Update the existing contact instead, or rename in Apple Contacts. |
| `gate_refused`, `participant_mismatch` | The calendar data the bridge built did not have exactly the intended attendees; nothing was written | Should not occur normally. Report it with the correlation id; it is a safety backstop. |
| `readonly_calendar` | The server reports the calendar as read-only | Choose another calendar. |
| `daily_cap_reached` | Only if you set a daily cap (`LIMIT_*_PER_DAY`): it was used up (`limit` gives its value; `0` can also mean the value was invalid, see `limit_*_invalid` below) | Wait for 00:00 UTC, or raise or remove the cap (configuration). |
| `daily_cap_reached`, reason `daily_trash_cap` | Only if you set `LIMIT_MAIL_TRASH_PER_DAY`: that many messages were already moved to Trash today; nothing was moved | Wait for 00:00 UTC, move them yourself in Apple Mail, or raise or remove the limit. Look at what was trashed today first. |
| `mail_send` returned `disposition: "draft"` | Expected: a recipient is not allowlisted, the allowlist is empty or invalid, or the send cap you set (`LIMIT_SEND_PER_DAY`) is used | Review and send the draft from Apple Mail (check every recipient, including Bcc), or allowlist the address (configuration). |
| `too_large`, reason `search_result` | A mailbox search matched an enormous number of messages | Add filters (sender, dates, subject). |
| `too_large`, reason `backup_too_large` | The item to be overwritten or deleted exceeds 1,000,000 characters and cannot be backed up | Make the change in Apple's apps. |
| `internal`, reason `backup_failed` | The backup could not be stored: usually the backup store is full (see the storage line on `/owner`) | Wait until older backups expire, or make the change in Apple's apps. |
| `too_large`, reason `result_too_large` | Even with every text field shortened, the result exceeded 120,000 characters | Lower `limit` or `maxChars`. (`resultTruncated: true` in a successful result means text fields were shortened.) |
| `unsupported`, reason `search_criteria` | iCloud rejected the search (for example non-ASCII or `text`; unverified, U-6) | Simplify the search. |
| `unsupported`, reason `move_unavailable` | The IMAP server offers neither MOVE nor UIDPLUS (U-3) | None in the bridge; flagging and reading still work. |
| `unsupported`, reason `folder_role_missing` | A folder role (Sent, Drafts, Trash …) could not be found | Set `MAILBOX_OVERRIDES`, for example `{"sent":"Sent Messages"}`. |
| `unsupported`, reason `binary_attachment` | The attachment is not text-like | By design. |
| `unsupported`, reason `recurrence_unsafe` | A per-instance operation on a recurring event whose rule the bridge cannot expand safely | Edit or delete the whole series (scope `all`), or use Apple Calendar. |
| A listing has `skipped` and a `note`; an event has `recurrenceUnexpanded: true` | A recurring event's rule cannot be expanded safely, so it is shown once as stored | Check the event in Apple Calendar. If it came from an untrusted invitation, delete it. |
| `invalid_input` with field `rrule` | The recurrence rule is not allowed, can never occur, or never occurs from that start | Use a simpler rule ([TOOLS.md](TOOLS.md#calendar_create_event)). |
| `not_found` for a folder | The name is neither a role keyword nor an exact folder name | Use `mail_list_folders`. |
| `outcome_unknown` after `mail_send` | The connection dropped after the message was transmitted; it may or may not have been delivered. The Sent folder has no copy either way | **Do not resend automatically.** Ask the recipients, or check their replies. |
| `outcome_unknown` (other writes) | The connection dropped after the request was sent; the write may have happened | **Check first**: read the item or list the time range. Do not blindly retry. |
| `in_progress` | The same idempotency key is still running | Retry shortly. |
| `invalid_input` with `field` | A parameter was invalid; the value is never echoed | Fix that field. `calendarId` on create means no default calendar exists; pass one explicitly. |
| First `contacts_search` is slow or times out | First sync of a large address book (unverified U-16; may approach the 120 s budget above about 10,000 cards) | Retry; record the timings in the live test. |
| An event shows `shared: true` unexpectedly, or a shared calendar is *not* flagged | Sharing detection depends on properties iCloud reports (U-14) | There is no switch since D4c-calendar: report it with the calendar's name; the remedy is a code change ([LIVE-TEST.md](LIVE-TEST.md) item 5.1). |
| Event times are off by hours | `OWNER_TIMEZONE` is wrong, or iCloud mishandles the generated time-zone data (U-4) | Check the variable; see live-test item 5.2. |
| `sentCopySaved: false` after a send | Saving the Sent copy failed after iCloud accepted the message | The mail was delivered; it is just missing from Sent. |

### Reading a `mail_get` result (since D4c-mail-4)

What the fields of an email read mean, for when you look at a result yourself or the AI client describes one ([TOOLS.md](TOOLS.md#mail_get) has the full rules):

- **`bodySource`**: which version of the email the body comes from. `text` is the plain-text version, `html` the HTML version converted to text, `none` an email with neither. When an email has both and the plain-text version is much thinner (no visible characters, or at most half the HTML's and at least 200 fewer), the HTML version is used, so a newsletter whose plain part is only a "view in your browser" line now reads as `html`. The HTML version is not always the better one (an email can hide a duplicate copy with a style sheet, which the bridge does not read), and there is no way to ask for the other version.
- **`truncated` and `originalChars`**: `truncated: true` means the body was shortened; `originalChars` is its full length. A body longer than `maxChars` keeps its beginning and its end, with `⟪middle of the email omitted⟫` on a line of its own between them; ask again with a larger `maxChars` (up to 100,000) to see more. Only the beginning is kept, with no note, for an iCloud email over 4 MB (only its first 2 MB is read; there `truncated` is always `true`, even when the text is short), for a work-account email whose body was cut before reading, and for attachments.
- **Notes in `⟪ ⟫`**: in a body or attachment text, text in these brackets is always one of the bridge's six notes: `⟪link address omitted⟫` (a link address was left out), `⟪image link⟫` or `⟪link⟫` (a link with no text, followed by its address), their "address omitted" forms, and `⟪middle of the email omitted⟫`. A link address up to 200 characters is shown; a longer one, up to 2,048, only when the email's plain-text version writes it out or the link is one of at most three labelled with an unsubscribe word (links whose own text has the word first, then the last ones). The same brackets written by the sender come out as `«` and `»`, in bodies, attachment text, snippets and the `unsubscribe` entry's subject and body. They are **not** converted in subjects, sender names or filenames, so brackets there come from the sender, as do look-alike brackets anywhere. An email that interferes with the link notes gets none; its long addresses then simply disappear. A note can be cut in half where a body is shortened.
- **`unsubscribe`** (the last entry, present only when the email has usable unsubscribe headers): `https` links, `mailto` addresses with any subject and body, and `oneClick`. They are the sender's, checked but not trusted. **The bridge never unsubscribes anyone and never opens a link.** The AI client is told to show you an https address to open yourself and never to open it, and to unsubscribe by email only from a `mailto` entry, only by saving a draft (`mail_draft`, never `mail_send`) and telling you its address, subject and body; the bridge cannot enforce this. Drafts only, because a sender can name an address on your allowlist, and `mail_send` to an allowlisted address goes out at once. A mailto address is shown in lower case, as every draft writes it; its capitals are kept nowhere, so an unsubscribe address whose capitals matter may not work by email. Do not unsubscribe from a work-account email by email: the draft would be from your iCloud address.
- **`resultTruncated: true`**: the whole result was over 120,000 characters and its texts were shortened; a body with the middle note keeps its end even then, and so does a body of at least 1,000 characters that had fitted `maxChars` (it gains the middle note).
- **Nothing is logged** by the new rendering. An error elsewhere in reading a message shows as `"event":"internal_error"` with `"reason":"mail_get"` and `"event":"tool_call"` with `"tool":"mail_get"` and `"code":"internal"` ([DEPLOY.md section 22](DEPLOY.md#22-updating-a-live-deployment-d4c-mail-4-unsubscribe-and-message-bodies)). **A failure inside the HTML conversion is silent**: it is caught and gives empty text, with no log line. An HTML email whose body comes back empty although it has content is the sign (with a plain-text version beside it, the plain text is shown instead); if that happens to several emails after an update, roll the update back.

### Configuration problem codes (`account_info` and `/owner`)

| Code | Meaning | Fix |
|---|---|---|
| `hostname_invalid` | `PUBLIC_HOSTNAME` missing, invalid or still `REPLACE_ME`; every request answers 503 | Set a valid lowercase hostname. |
| `mail_address_invalid` | `MAIL_ADDRESS` missing, invalid or still `REPLACE_ME`; mail off | Set your iCloud Mail address. |
| `imap_user_invalid` | `IMAP_USERNAME` invalid; mail off | Fix it, or leave it empty. |
| `dav_user_missing` | `DAV_USERNAME` missing, not an email address, or still `REPLACE_ME`; calendar and contacts off | Set your Apple Account email. |
| `password_missing` | `APPLE_APP_PASSWORD` not set; all Apple families off | `pnpm exec wrangler secret put APPLE_APP_PASSWORD`. |
| `timezone_invalid` | `OWNER_TIMEZONE` is not a valid IANA zone; `UTC` is used | Fix it. |
| `allowlist_invalid` | An allowlist entry is invalid (a typo, or an empty entry from a trailing or doubled comma); the whole allowlist is treated as empty (drafts only) | Fix the entry. |
| `extra_redirect_invalid` | `OAUTH_EXTRA_REDIRECT_URI` ignored | Use an `https://claude.ai/…` or `https://claude.com/…` URL without query or fragment. |
| `ip_extra_invalid` | An `IP_ALLOWLIST_EXTRA` entry ignored | Fix the CIDR. |
| `mailbox_overrides_invalid` | `MAILBOX_OVERRIDES` ignored | Valid JSON, known roles only. |
| `ratelimit_binding_missing` | `RL_MCP` or `RL_AUTH` missing; that limit is not applied | Restore the `ratelimits` entries. |
| `setup_token_weak` | `SETUP_TOKEN` too short or too repetitive; enrollment closed | Generate one with `openssl rand -base64 36`, or delete it. |
| `calendar_write_shared_invalid` | A `CALENDAR_WRITE_SHARED` entry ignored | Use ids exactly as `calendar_list_calendars` returns them. |
| `bridge_disabled_invalid` | `BRIDGE_DISABLED` has an unrecognised value; the bridge is **off** | Set it to `"false"` or `"true"`. |
| `limit_send_per_day_invalid`, `limit_drafts_per_day_invalid`, `limit_mail_updates_per_day_invalid`, `limit_mail_trash_per_day_invalid`, `limit_calendar_writes_per_day_invalid`, `limit_contact_writes_per_day_invalid`, `limit_deletes_per_day_invalid` | The matching optional `LIMIT_*_PER_DAY` variable is set to something other than a whole number in its range (a sign, a fraction, text, or a number above the maximum). It is **not** read as "no cap": the cap counts as `0`, so that action is refused (for sends, every message becomes a draft) | Set a whole number in the range, or delete the variable (or set it to `""`) for no cap, then deploy. |
| `m365_config_invalid`, `gmail_config_invalid` | A work account is configured (a variable is set or its switch is on) but an address, tenant or client id is missing or malformed (`common`, `organizations` and `consumers` are not accepted as tenant); that account is off | Set all of its variables as in DEPLOY.md §14, or clear them all. |
| `m365_client_secret_missing`, `gmail_client_secret_missing` | The account's client secret is not set; it cannot be linked or used | `pnpm exec wrangler secret put M365_CLIENT_SECRET` (or `GMAIL_CLIENT_SECRET`). |
| `linked_token_key_missing` | A work account is configured but `LINKED_TOKEN_KEY` is missing or weak; no work account can be linked or used | Generate one with `openssl rand -base64 36` and `wrangler secret put LINKED_TOKEN_KEY`; then link again. |

### Checking the gateway config file

`src/config/pyramid.config.ts` is the typed config of the Pyramid gateway ([DESIGN.md](DESIGN.md) §4.4). It declares no accounts yet, so the bridge still builds everything from the variables in `wrangler.jsonc` and behaves exactly as before. To validate the file against those variables before a deploy, run:

```sh
pnpm run check:config
```

It prints one line, for example `0 problems, synthesized: icloud{mail,calendar,contacts}`, then one line per issue code (codes, account ids and variable names only, never values), and exits non-zero if any issue other than the informational `legacy_env_restricting` is found. Secrets are not read: stand-ins are used, so the check cannot tell you that a real secret is unset on the deployed worker; that shows up at runtime as a missing-secret issue (`secret_missing`) for the binding that needs it. Once accounts are declared, it also prints the list of legacy variables that are safe to remove (those that still appear in `wrangler.jsonc` but no longer restrict anything). The checklist for removing legacy variables from `wrangler.jsonc` arrives with the update that declares accounts in this file; until then, change nothing.

### Storage schema

The owner page shows the storage schema of the Durable Object under the backups line, for example `Storage schema v5 (oldest compatible code: v3; this code: v5)`. The first number is the schema the store is at, the second is the oldest code version that may still open it, and the third is the code version now running.

Schema v4 (deploy step D3, [DESIGN.md](DESIGN.md) §4.6) only adds things: a circuit breaker and health record per account (`circuits`), one OAuth link per account (`links`), a contact index per account (`card_index2`), two tables for later updates (`cursors`, `grant_views`), and an optional account on audit and backup rows. Nothing existing is copied or changed: your iCloud account keeps using exactly the rows it uses today, so its breaker, counters, contact index, audit and backups carry on as before. Of the new tables, only `circuits` is in use today: its `icloud` row holds the health columns that feed the iCloud sign-in health line on the owner page (the iCloud breaker itself stays in `control`). `links` is read and deleted by live code (the OAuth access path and the owner page's unlink), but nothing writes a row to it yet, because the link flow that creates one ships later, so it is empty. `card_index2` is written only for accounts other than `icloud`; every caller today passes `icloud`, which keeps using `card_index`, so it is empty. `cursors` and `grant_views` have no methods yet and stay empty. Because v4 records "oldest compatible code: v3", rolling back one step to D2 still opens the store ([DEPLOY.md, "Rolling back"](DEPLOY.md#rolling-back)).

Schema v5 (deploy step D4c-0b, [DEPLOY.md section 17](DEPLOY.md#17-updating-a-live-deployment-d4c-0b-remove-storage)) adds one column to the stored control record, `mail_remove_to`, with the default `archive`. It is meant to hold where mail goes when your AI client removes it with the `remove` action of `mail_update`: Archive, or Trash if you choose that. Nothing uses it until D4c-0c is deployed, which brings the action and the owner-page switch; D4c-0b adds only the two storage methods that read and write it, and nothing calls them. From D4c-0c on, the column holds where removed mail goes, and the owner page's "Removed mail" switch is the only thing that changes it. After D4c-0b the storage line reads `Storage schema v5 (oldest compatible code: v3; this code: v5)` and nothing else on the owner page changes. v5 still records oldest compatible code v3, so rolling back one step to D4c-0a opens the store and writes nothing; after such a rollback the line reads `Storage schema v5 (oldest compatible code: v3; this code: v4)`, which is expected and not a fault, and there is nothing to undo. Rolling forward again runs nothing and keeps the stored value.

Before deploying a schema step, rehearse the rollback on your Mac:

```sh
pnpm run test:rehearsal
```

It starts the previous deploy step and this checkout in turn with `wrangler dev --local`, alternately on one local store, in the order previous → this → previous → this. The two steps it pairs are named by the labels at the top of `test/e2e/rollback-rehearsal.sh`, which each deploy step updates; the deploy step's section of [DEPLOY.md](DEPLOY.md) names them too. At the time of writing they are D4c-mail-1 (commit 20dd784, schema v5) and this checkout, D4c-mail-2 (schema v5: this deploy changes no schema) *(2026-11-14: since D4c-mail-3 they are D4c-mail-2, commit 178a0fc, schema v5, and this checkout, D4c-mail-3, schema v5: that deploy changes no schema either; the final line then reads `rehearsal: OK — D4c-mail-2 -> D4c-mail-3 -> D4c-mail-2 -> D4c-mail-3 on one persisted store (…)`)*; below, `<previous>` and `<this>` stand for the two labels. After each start it checks that the stored data still reads back (the setup lockout stored in the first step still answers `429` `locked`, and the sign-in options still answer with a challenge), and after each stop that the store is as expected: schema v5 with oldest compatible code v3, the `mail_remove_to` column with its exact definition, the sign-in challenge key, the WebAuthn user id and the setup lockout as the first step stored them, and, from the second step on, every table definition unchanged. After the second step (`<this>` opening the `<previous>` store) it writes the non-default value `trash` into `mail_remove_to`, as the owner page would, and records the whole control record; the rollback and the roll-forward must then leave that record exactly as recorded (a column rewritten to the value it already holds would not show). It prints one `OK` line per step (`rehearsal: step 1/4 (<previous> on an empty store): OK (…)` and so on) and a final `rehearsal: OK — <previous> -> <this> -> <previous> -> <this> on one persisted store (…)`, or `rehearsal: FAIL in step …` naming the step, with the wrangler log, ending with `rehearsal: it is NOT safe to deploy <this> (schema v5) until this rehearsal passes: a one-step rollback to <previous> might not open its store.` The step labels, the previous commit and the expected schema values are constants at the top of `test/e2e/rollback-rehearsal.sh`, which each deploy step updates. It never touches the repository or the deployed worker; everything lives in a temporary directory that is removed afterwards (`REHEARSAL_KEEP=1` keeps it). It needs Node 22.13 or later, and takes under a minute.
