# Live test checklist

Run this after you have deployed ([DEPLOY.md](DEPLOY.md)). It is **manual on purpose**: no automated test and no AI agent has ever held your real iCloud credentials, so only you can check how the bridge behaves against your real Apple Account and your real Claude account. The automated tests (`pnpm test`, `pnpm run test:e2e`, `pnpm run test:boot`, the integration and browser checks) use fakes, local servers and a local runtime; they cannot cover the real Claude client, real iCloud, Anthropic's real network addresses or your deployment. Several behaviours are *unverified* until you run this (the design numbers them U-1 … U-20); each check says which, what to expect, and what to change if it fails.

Every item has an **Expected** result and a line for what you **Observed**. Fill in the observed lines (print this file, or keep a copy). They are your record, and they tell you which fallbacks you need.

## Before you start

- **Use test data.** Several checks move, edit and delete things. Create a throw-away mail folder, a test calendar (and a second one that you share with another account of yours), and a few disposable contacts. Do not use irreplaceable items.
- **Two extra addresses help:** one address you control that is **not** on the send allowlist (to prove nothing is sent there), and one that **is** allowlisted. A new deployment's allowlist is empty; for items 4.9 and 5.4 add your own address (and the second one) to it on the owner panel's **Policy** page (it asks for your passkey; no deploy is needed).
- **Where the checks run.** You call tools by asking Claude (chat first, then Duet) in plain language, for example *"call mail_list_folders"*. Use a session with this connector and **no other network-capable tools** (see the warning in [SECURITY.md](SECURITY.md)).
- **Watch the logs.** Keep `pnpm exec wrangler tail` open in a terminal from section 3 on.
- **Never paste** the app-specific password, setup token or client secret into a chat. Whenever an item says "change the secret", do it in your own terminal.
- **Since the tool-surface update (D6b) Claude must name the account** (`icloud`) in every write and may pass `accounts` or `tags` to a read; it learns the ids from `accounts_list`. A conversation started before that deploy cannot do this: **start a new conversation** before section 4 and before section 11. Ids in results are the new `m2.`, `k2.`, `e2.`, `c2.` forms.
- **Order matters** a little: sections 1–3 first (they establish the connection), then item 4.0, then the rest.
- **Remember to undo** the temporary configuration changes some items ask for (they say so).

Record:

| | |
|---|---|
| Date | |
| Bridge version (commit, or date of your copy) | |
| `OAUTH_CLIENT_MODE` used | |
| Capabilities enabled | |
| Claude client(s) used (claude.ai, app, Duet) | |

---

## 1. Endpoints

Source of the **Expected** results: the route table and the edge guard in the design. A request from your own machine comes from outside Anthropic's IP ranges, so `/mcp` and `/token` answer 403 to it before authentication is even considered.

- [ ] **1.1 Metadata endpoints respond** (also settles U-8, the provider's actual well-known paths)
  - **Do:** `curl -s https://mcp.example.com/.well-known/oauth-authorization-server`, then `curl -s https://mcp.example.com/.well-known/oauth-protected-resource/mcp`, then `curl -si https://mcp.example.com/.well-known/oauth-protected-resource | head -1`.
  - **Expected:** the first two return JSON. The authorization-server document has an `authorization_endpoint` ending `/authorize`, a `token_endpoint` ending `/token`, **no** `registration_endpoint`, and (in `own` mode) no `client_id_metadata_document_supported`. `none` under `token_endpoint_auth_methods_supported` is harmless in `own` mode. The protected-resource document names `https://mcp.example.com/mcp`. The bare `/.well-known/oauth-protected-resource` answers **404**.
  - **If it fails:** a 404 on the first two means a wrong `PUBLIC_HOSTNAME` or domain; a 503 means a configuration problem (see [OPERATIONS.md](OPERATIONS.md#troubleshooting)). Different paths would contradict the automated tests; report it.
  - Observed: ______________________________

- [ ] **1.2 `/mcp` without a token returns 401 with `resource_metadata`**
  - **Do:** the 401 only comes back to a request that passes the IP check. Either (a) leave this to item 3.3: when Claude first calls `POST /mcp` without a token, `wrangler tail` shows a `request` line with status 401; or (b) temporarily set `"IP_ALLOWLIST_MODE": "off"` (and disable the WAF rule), deploy, run `curl -i -X POST https://mcp.example.com/mcp -H 'Content-Type: application/json' -d '{}'`, then **restore `enforce` and the WAF rule and deploy again immediately**. Option (a) is safer.
  - **Expected:** `401` with `WWW-Authenticate: Bearer realm="OAuth", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", error="invalid_token", scope="mcp"`.
  - **If it fails:** a 403 from your own machine is *correct* with the IP allowlist on (see 1.3); a 404 or 503 points to configuration.
  - Observed: ______________________________

- [ ] **1.3 Requests from outside Anthropic's ranges are refused**
  - **Do:** from your own machine, `curl -i -X POST https://mcp.example.com/mcp` and `curl -i -X POST https://mcp.example.com/token`.
  - **Expected:** `403` on both. With the WAF rule in place, Cloudflare blocks the request before the Worker (no `ip_reject` log line). To see the in-Worker layer by itself, disable the WAF rule briefly, repeat, and expect an `ip_reject` event in `wrangler tail`; then re-enable the rule.
  - **If it fails** (you get 401, 400 or 200): the IP allowlist is not enforced. Check that `IP_ALLOWLIST_MODE` is not `"off"` and that the request really comes from your own IP. Fix this before continuing.
  - Observed: ______________________________

- [ ] **1.4 `OPTIONS` is refused everywhere**
  - **Do:** `curl -i -X OPTIONS https://mcp.example.com/owner` (any path works; `/mcp` itself may be blocked by your WAF rule first).
  - **Expected:** `405` with `Allow: GET, POST` and **no** `Access-Control-*` headers.
  - **If it fails:** a 204 with CORS headers would mean the OAuth library's own CORS handling is exposed. Stop and report.
  - Observed: ______________________________

- [ ] **1.5 Other hygiene checks** (SEC-3, SEC-32, SEC-35)
  - **Do:** `curl -i https://mcp.example.com/owner/login`, `curl -i -X POST https://mcp.example.com/register`, `curl -i https://mcp.example.com/mcp/anything`, `curl -i https://mcp.example.com/nothing-here`.
  - **Expected:** every response has `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and no `Access-Control-*`. The sign-in page also has a `Content-Security-Policy` and `X-Frame-Options: DENY`. `/register`, `/mcp/anything` and `/nothing-here` return 404.
  - **If it fails:** report it; do not use the bridge until it is resolved.
  - Observed: ______________________________

## 2. Owner setup

- [ ] **2.1 Enroll the first passkey** (also settles U-12: the WebAuthn library on the Workers runtime)
  - **Do:** follow [DEPLOY.md](DEPLOY.md) step 10.
  - **Expected:** your browser asks for your biometric or PIN; enrollment succeeds and you land on the Security page (`/owner/security`) with the notice "Passkey enrolled. Add a second passkey now…".
  - **If it fails:** "The setup token is wrong." with the right token means the token is missing, weak (look for `setup_token_weak` on the owner page later, or a `setup` log line with that reason) or already used; set a new one with `openssl rand -base64 36`. "The passkey prompt was cancelled or failed." straight away means the authenticator cannot create a discoverable passkey; use another one. An error after a successful browser prompt points to the WebAuthn library on the runtime (U-12). Its fallback is a code change (WebCrypto verification); report it.
  - Observed: ______________________________

- [ ] **2.2 Enroll a second passkey**
  - **Do:** on the Security page (`/owner/security`), **Add a passkey**, confirm with the passkey you already have, then click **Create the new passkey** and use a different authenticator. Then **Sign out** and sign in again with each passkey in turn.
  - **Expected:** both sign in; the Security page lists two passkeys, each with a **Delete** button, and the one-passkey warning is gone. With only one passkey there is no **Delete** button.
  - **If it fails:** keep one working passkey; delete nothing until both work.
  - Observed: ______________________________

- [ ] **2.3 Setup is closed after use, and looks the same**
  - **Do:** `pnpm exec wrangler secret delete SETUP_TOKEN`. Open `https://mcp.example.com/setup` and try the old token once.
  - **Expected:** the page loads normally (200; it is the same static page in every state). The old token gets "The setup token is wrong." and nothing changes.
  - **If it fails:** an enrollment that succeeds with the used token is a security failure; stop and report.
  - Observed: ______________________________

- [ ] **2.4 Session behaviour**
  - **Do:** sign in, wait more than 10 minutes, then click a button on the page.
  - **Expected:** you are sent back to sign in; actions in a live session work.
  - **If it fails:** report it.
  - Observed: ______________________________

- [ ] **2.5 Kill switch toggles** (the 503 itself is checked in 7.3, because your own IP gets 403 before the kill switch matters)
  - **Do:** on the Overview page (`/owner`), kill switch **Turn ON** and confirm; check the page shows it on; then **Turn off**.
  - **Expected:** the state changes and persists across reloads; the owner page keeps working while it is on.
  - **If it fails:** use the hard switch (`BRIDGE_DISABLED`) and report.
  - Observed: ______________________________

- [ ] **2.6 Approving without arming is refused, after the passkey**
  - **Do:** make sure the connection is **not** armed (**Disarm** if needed). In Claude, start adding (or reconnecting) the connector so that your browser opens the bridge's consent page, and click **Approve with passkey**.
  - **Expected:** the consent page appears normally; **that is correct**: the page never reveals whether you armed. After your passkey, the approval is refused with "Not approved: this bridge was not armed for a new connection. If you are connecting your own Claude, click Connect Claude now on your owner page, then start again from Claude itself; …", and Claude does **not** get connected. `wrangler tail` shows a `consent` event with `reason: "not_armed"`.
  - **If it fails:** an approval that **succeeds** without arming is a security failure. Stop and report.
  - Observed: ______________________________

- [ ] **2.7 A resubmitted owner form changes nothing (409)**
  - **Do:** on the Security page (`/owner/security`), click **Create OAuth client** and confirm (this is also step 3.1, so store the id and secret now). On the "OAuth client created" page, reload and confirm the browser's resubmission prompt.
  - **Expected:** a 409 page: "This owner form was already submitted, so nothing was changed this time. If you just created or rotated the OAuth client, the client ID and secret you were shown are still the current ones. …". No new secret is shown; the owner page still shows the same client ID.
  - **If it fails:** a second client created by the reload: report it, and use the newest id and secret.
  - Observed: ______________________________

## 3. Connector

- [ ] **3.1 Create the OAuth client and arm** (prerequisite for U-1)
  - **Do:** [DEPLOY.md](DEPLOY.md) steps 11 and 12 (`own` mode): **Create OAuth client** (done in 2.7), store the id and secret in a password manager, **Connect Claude now**.
  - **Expected:** id and secret shown once; the Overview page shows "Armed until …", about 10 minutes ahead.
  - **If it fails:** report it.
  - Observed: ______________________________

- [ ] **3.2 Claude lets you use your own OAuth client** (U-1)
  - **Do:** in Claude's connector settings, add a custom connector with the URL `https://mcp.example.com/mcp`.
  - **Expected:** the form lets you enter an OAuth client ID and client secret ("Use your own OAuth client"), and accepts them.
  - **If it fails:** set `OAUTH_CLIENT_MODE` to `"cimd"`, deploy, arm, and add the connector without credentials ([DEPLOY.md](DEPLOY.md), step 12, fallback). Record that you used the fallback in the table above, and run item 3.7.
  - Observed (option present? mode used?): ______________________________

- [ ] **3.3 Watch the setup traffic** (U-7, U-15)
  - **Do:** keep `wrangler tail` open while Claude adds the connector and exchanges the code (the `/token` calls).
  - **Expected:** a `request` line for the unauthenticated `POST /mcp` with status 401; **no** `ip_reject` and **no** `auth_reject`. No `auth_reject` means Claude's requests carried no `Origin` header or an allowed one (your origin, `https://claude.ai`, `https://claude.com`).
  - **If it fails:**
    - `ip_reject`: Claude connects from an address outside the built-in IPv4 ranges (probably IPv6, U-7). Add the observed range to `IP_ALLOWLIST_EXTRA` **and** the WAF rule, or, as a last resort, set `IP_ALLOWLIST_MODE` to `"off"`.
    - `auth_reject` with `reason: "origin"`: Claude sent a foreign `Origin` header (U-15). There is no variable for additional origins; report the behaviour.
  - Observed (Origin header? any rejects?): ______________________________

- [ ] **3.4 The consent page is right, and which callback host is used** (U-15, U-9)
  - **Do:** when the browser opens the consent page, read it before approving.
  - **Expected:** the title "Connect Claude to this bridge?"; client **Claude**; "Access is sent to" `claude.ai` or `claude.com`; the warning "Approve only if you started this connection from your own Claude a moment ago. If you did not start it yourself, or someone sent you this link, click Deny…"; no arming information. The page is styled and the buttons work under the strict content security policy.
  - **If it fails:** a host other than `claude.ai` or `claude.com`: do not approve until you understand why. A different callback path under those hosts shows as "This authorization request is invalid."; set `OAUTH_EXTRA_REDIRECT_URI` to it, deploy, **Rotate OAuth client**, and re-add the connector. A page that does not work at all points to a header or CSP problem (U-9); report it.
  - Observed (callback host): ______________________________

- [ ] **3.5 Approve with a passkey; the arming is used up**
  - **Do:** approve with your passkey. Then, **without** arming again, start the connection once more from Claude (remove and re-add the connector) and approve again.
  - **Expected:** the first connection completes ("Approved. Returning to Claude."). The second attempt shows the consent page, and approving it is refused after the passkey with the "Not approved: this bridge was not armed…" message.
  - **If it fails:** a second authorization that succeeds without arming is a security failure; stop and report.
  - Observed: ______________________________

- [ ] **3.6 Token exchange works with the client secret** (SEC-12)
  - **Do:** arm, connect again, then from Claude call `account_info`.
  - **Expected:** a result. The Security page lists **one** grant (a new connection replaces the previous one).
  - **If it fails:** 401 `invalid_client` at `/token` means a wrong id or secret (rotate and re-add); 401 `invalid_token` on `/mcp` means a client mismatch.
  - Observed: ______________________________

- [ ] **3.7 Fallback mode only: arming still protects you** (only if you use `cimd`)
  - **Do:** with the connection **not** armed, start a connection from Claude and approve. Then arm, start again and approve.
  - **Expected:** the first approval is refused after the passkey ("Not approved…"); the second succeeds. The consent page shows **Client domain** `claude.ai` and the client ID `https://claude.ai/oauth/mcp-oauth-client-metadata`.
  - **If it fails:** an approval without arming that succeeds is a security failure; stop and report. Remember that in this mode every Claude user's connector presents the same client id: arm only immediately before you connect.
  - Observed: ______________________________

## 4. Mail

Use test messages. "Ask Claude" means ask in plain language; the tool name is in brackets.

- [ ] **4.0a First iCloud login: password format and IMAP username** (U-17, U-18)
  - **Do:** ask Claude to list your mail folders (`mail_list_folders`). Watch `wrangler tail` for `circuit` events.
  - **Expected:** the folders are listed with the app-specific password stored as Apple showed it (with hyphens) and `IMAP_USERNAME` empty (the full address). Record both as working.
  - **If it fails** with `upstream_auth_failed`:
    1. First check `MAIL_ADDRESS` is your iCloud Mail address.
    2. Set `IMAP_USERNAME` to the part before the @ and deploy; try once.
    3. If it still fails, store the password again **without hyphens** (`pnpm exec wrangler secret put APPLE_APP_PASSWORD`) and try once.
    After three failures in a row the circuit breaker opens (`circuit_open`); storing a new password closes it, otherwise click **Reset** on the Overview page (`/owner`). Do not try more than this: each failure is a real login attempt against Apple. Record which combination works.
  - Observed (hyphens? full address or local part?): ______________________________

- [ ] **4.0b Calendar and contacts login: the DAV username** (U-20)
  - **Do:** ask Claude to list your calendars (`calendar_list_calendars`) and to search your contacts (`contacts_search`).
  - **Expected:** both work with `DAV_USERNAME` set to your Apple Account email.
  - **If it fails** with `upstream_auth_failed` while mail works: if your Apple Account signs in with a phone number, or its email differs from your iCloud address, try `DAV_USERNAME` set to your `@icloud.com` address, deploy and try once. Record which works.
  - Observed (which username): ______________________________

- [ ] **4.1 `account_info`**
  - **Do:** ask for `account_info`.
  - **Expected:** the listed tools match your switches; `outboundAllowlist` is exactly what you configured; `accounts[0].address` (the account `icloud`), `ownerTimeZone` and `nowLocal` are right; `limits["account:icloud"]` lists all seven daily caps (`sendPerDay`, `draftsPerDay`, `mailUpdatesPerDay`, `mailTrashPerDay`, `calendarWritesPerDay`, `contactWritesPerDay`, `deletesPerDay`) as `null`, because the shipped configuration sets none (a number appears only for a cap you added); `usageToday["account:icloud"]` is near zero on a fresh day (it is counted even with no cap); `accounts[0].health.circuitOpen` is `false` and `configProblems` is empty. (Before D6b: `capabilities`, `mailAddress` and a top-level `health`.)
  - **If it fails:** use the problem codes in [OPERATIONS.md](OPERATIONS.md#configuration-problem-codes-account_info-and-owner).
  - Observed: ______________________________

- [ ] **4.2 Folders and role mapping** (`mail_list_folders`)
  - **Do:** list folders. Record the role of each (inbox, sent, drafts, trash, junk, archive).
  - **Expected:** Inbox, Sent, Drafts and Trash (and normally Junk and Archive) have roles; counts look right.
  - **If it fails:** a role you need is `null` (later `unsupported`, reason `folder_role_missing`). Set `MAILBOX_OVERRIDES`, for example `{"sent":"Sent Messages","trash":"Deleted Messages"}`, and deploy.
  - Observed (role mapping): ______________________________

- [ ] **4.3 Search in INBOX, including a very large one, and paging** (`mail_search`)
  - **Do:** search the inbox with no filter (limit 20), then with a sender filter, then with a date range; follow `nextCursor` until it is empty. If you have an INBOX with **more than 20,000 messages**, do the unfiltered listing and page several times there. Note how long the calls take.
  - **Expected:** newest first, never more than `limit` items; pages continue without repeats or gaps; the last page has `nextCursor: null`. Snippets are short plain text.
  - **If it fails:** `too_large` with reason `search_result` appears only above roughly half a million matches (narrow with filters). `stale_id` on a cursor means the mailbox was reorganised; search again. Timeouts or `upstream_unavailable` on a huge mailbox: report the mailbox size and timing.
  - Observed (largest mailbox, timings): ______________________________

- [ ] **4.4 `mail_get` leaves the message unread**
  - **Do:** pick an unread message, `mail_get` it, then look at it in Apple Mail.
  - **Expected:** the body as plain text, attachments listed, the message **still unread**.
  - **If it fails:** a message that turned read means a non-peek fetch; report it.
  - Observed: ______________________________

- [ ] **4.5 Non-ASCII subject search** (U-6)
  - **Do:** search for a word in the subject of a message with non-ASCII characters (for example `Müller`, or a CJK word), once with `subject` and once with `text`.
  - **Expected:** the message is found.
  - **If it fails:** `unsupported` with reason `search_criteria`. There is no configuration fallback: use ASCII search terms and read the result list. Record which of `subject` and `text` fail.
  - Observed: ______________________________

- [ ] **4.6 Flag and unflag; mark read and unread** (`mail_update`)
  - **Do:** flag a test message, check in Apple Mail, unflag it; mark it read, then unread.
  - **Expected:** the flag and read state change accordingly; nothing else changes.
  - **If it fails:** report it with the error code.
  - Observed: ______________________________

- [ ] **4.7 Move to Trash and back; move to a folder** (`mail_update`, U-3)
  - **Do:** `trash` a test message; then move it back to the inbox with `moveTo`, using the `newId` it returned (search again if needed). Also move one to your test folder.
  - **Expected:** the moves succeed, and `newId` is returned where the server supports it. The message is moved to Trash, **not** permanently deleted. `account_info` `usageToday.mailTrash` went up by one.
  - **If it fails:** `unsupported` with reason `move_unavailable` means iCloud offers neither MOVE nor UIDPLUS after login (U-3). There is no configuration fallback; flagging, reading and drafting still work. Record the result.
  - Observed (MOVE/UIDPLUS?): ______________________________

- [ ] **4.8 Draft: Bcc intact, recipients bare** (`mail_draft`)
  - **Do:** save a draft with To, Cc and Bcc set to test addresses, then open it in Apple Mail (Drafts).
  - **Expected:** To, Cc and **Bcc** are all present; addresses carry no display names; From is your bare address; the message has the `X-Generated-By: icloud-mcp-bridge` header; the body is plain text.
  - **If it fails:** a missing Bcc, or a display name where there should be none: report it.
  - Observed: ______________________________

- [ ] **4.9 Send to yourself** (`mail_send`)
  - **Do:** add your own address to the send allowlist on the **Policy** page (passkey), then send a message to it.
  - **Expected:** `disposition: "sent"`, `outcome: "Sent."`; the mail arrives **exactly once**; **one** copy appears in Sent, marked read (`sentCopySaved: true`).
  - **If it fails:** no copy in Sent (`sentCopySaved: false`) or a duplicate: record it (iCloud does not reliably save sent mail; the bridge saves the copy itself). An SMTP login refused with `upstream_auth_failed` while reading works points to `MAIL_ADDRESS`.
  - Observed: ______________________________

- [ ] **4.10 Send to a non-allowlisted address becomes a draft** (`mail_send`)
  - **Do:** send to your test address that is **not** on the allowlist.
  - **Expected:** `disposition: "draft"` with `gate.reason: "not_allowlisted"` and an `outcome` that starts "Not sent: saved as a draft…"; the draft is in Drafts; **nothing** arrives at that address.
  - **If it fails:** if the mail arrives, the gate failed. Turn on the kill switch immediately and report.
  - Observed: ______________________________

- [ ] **4.11 An invitation to your @me.com alias is recognised** (`calendar_respond`)
  - **Do:** have an allowlisted organizer (or another account of yours, added to the allowlist for this test) send a calendar invitation to your `@me.com` (or `@mac.com`) alias, then ask Claude to accept it.
  - **Expected:** the response succeeds (no `not_found` with reason `not_invited`).
  - **If it fails:** `not_invited` means your alias is not recognised as you. The bridge derives aliases only from `MAIL_ADDRESS` when its domain is icloud.com, me.com or mac.com, and has no variable for others. Record it.
  - Observed: ______________________________

- [ ] **4.12 HTML mail with hidden text** (U-11: the HTML-to-text formatter)
  - **Do:** send yourself an HTML email with visible text, text hidden with `display:none` (and, separately, `font-size:0`), an HTML comment and a remote image, then `mail_get` it.
  - **Expected:** the body contains only the visible text; the hidden text, the comment and the image are absent; links appear as `text [url]`.
  - **If it fails:** hidden text is returned: report it (the design's fallback is a per-tag formatter in code).
  - Observed: ______________________________

- [ ] **4.13 Attachments** (optional)
  - **Do:** `mail_get` a message with a text attachment and one with a PDF or image, then `mail_get_attachment` each.
  - **Expected:** both are listed by `mail_get`; the text attachment is returned; the binary one gives `unsupported` (`binary_attachment`).
  - **If it fails:** report it.
  - Observed: ______________________________

- [ ] **4.14 Moving into Drafts or Sent is refused** (`mail_update`, SEC-60)
  - **Do:** ask Claude to move a test message from your inbox to `drafts`, then to `Sent Messages` (the exact folder name).
  - **Expected:** both refused with `gate_refused`, reason `protected_folder`; the message stays in the inbox. Moving a message *out of* Drafts to your test folder works.
  - **If it fails:** a message that ends up in Drafts or Sent is a gate failure; move it back by hand, turn on the kill switch and report.
  - Observed: ______________________________

- [ ] **4.15 The optional Trash cap** (`mail_update`, SEC-64) — optional: do it only if you want to check the cap mechanism, or you plan to run with a Trash cap
  - **Shipped configuration:** there is no Trash cap, so skip this item unless you want to test the mechanism. (Item 4.7 already shows that a move to Trash with no cap set is counted in `usageToday.mailTrash` and not refused.)
  - **Do:** temporarily add `"LIMIT_MAIL_TRASH_PER_DAY": "1"` to `vars` and deploy. Ask Claude to trash **two** test messages in one call. Then either delete that line to go back to no cap, or set the value you want to keep (for example `"50"`), and deploy again.
  - **Expected:** the call is refused with `daily_cap_reached`, reason `daily_trash_cap`, and the hint "The owner has set a daily limit on moving messages to Trash and today's limit is reached, so nothing was moved. …"; **both** messages stay where they were. (If you already trashed one today in 4.7, even one message is refused.) While the cap is set, `account_info` shows `limits.mailTrashPerDay` as `1`.
  - **If it fails:** messages moved despite the cap: report it. If `health.configProblems` shows `limit_mail_trash_per_day_invalid`, the value was not a whole number from 0 to 500.
  - Observed: ______________________________

- [ ] **4.16 Newsletters: unsubscribe addresses, the end of a long email, a stub plain part** (`mail_get`, `mail_draft`; SEC-114, SEC-115)
  - **Why:** since D4c-mail-4 ([DEPLOY.md section 22](DEPLOY.md#22-updating-a-live-deployment-d4c-mail-4-unsubscribe-and-message-bodies)), `mail_get` reports a newsletter's unsubscribe addresses and reads email bodies differently. Nothing in that update was checked against real newsletters (every test message was constructed), the work-mail paths were tested only against scripted provider servers, and the comparisons with the old code do not compare the new body rendering with the old one: this is the first check on your real newsletters. **The bridge never unsubscribes you and never opens a link**, and the AI client must **show** you an https unsubscribe address, never open it for you: do these checks in a session with no other network-capable tools, and never ask the client to open a link.
  - **Do:** start a new conversation (the client keeps the tool list of an open one). Then ask the client: (a) to open a real newsletter that has an unsubscribe link in its footer and tell you its unsubscribe options; (b) to open a long newsletter (more than about 20,000 characters of text) and tell you how its body ends; (c) if you have one, to open a newsletter whose plain-text version is only a "view this email in your browser" line; (d) to open an ordinary short plain-text email and one with a text attachment, and, if you have one, a plain-text email longer than about 20,000 characters; (e) to save a reply draft to an HTML newsletter, addressed to yourself, which you then look at in Drafts and delete; (f) optionally, to unsubscribe by email from an iCloud newsletter whose options include a mailto address.
  - **Expected:** (a) an `unsubscribe` entry with an `https` link and/or a `mailto` address, the client showing you the https link to open yourself and not claiming to have unsubscribed you; a newsletter without unsubscribe headers has no `unsubscribe` entry, and its footer link then usually appears in the body, such as `Unsubscribe [https://…]`; (b) the body ends with the newsletter's own footer, `⟪middle of the email omitted⟫` appears exactly once, `truncated` is `true` and `originalChars` is larger than the body; (c) `bodySource` is `html` and the newsletter's content is there; (d) the short email and the attachment read as before this update (an email or attachment that fits within `maxChars`, 20,000 characters by default for a body, is unchanged); the long plain-text email comes back as its beginning, `⟪middle of the email omitted⟫` on its own line and its end, with `truncated: true` (before the update, its beginning only); (e) the quote is readable text, with `⟪link address omitted⟫` where a long address was left out; (f) the client saves a draft (`mail_draft`) addressed to the list's unsubscribe address (in lower case, exactly as the `unsubscribe` entry shows it; the bridge keeps no capital letters there, a known limit) and tells you that address and the draft's subject and body; it does not send anything, whatever your allowlist holds (send the draft from Apple Mail if you want to, or delete it). No HTML email comes back with an empty body when Apple Mail shows it has content. In no case does `wrangler tail` show a new kind of line.
  - **If it fails:** a client that opens an https unsubscribe address itself, sends the unsubscribe email with `mail_send` instead of saving a draft, or says it unsubscribed you, is a client behaviour outside the bridge (the tool description tells it otherwise, and the bridge cannot enforce it): record it and keep such checks to sessions without network-capable tools. A body that does not end with the footer, a `⟪…⟫` note in the body that is not one of the bridge's six notes (the five link notes and the middle note), or an `"event":"internal_error"` line with `"reason":"mail_get"`: copy the line or the result and report it (DEPLOY.md section 22 says when to roll back). An HTML email whose body comes back empty although it has content: a failure inside the HTML conversion, which writes no log line; report it with its sender and subject, and roll back if it happens to several emails. Note any newsletter whose visible unsubscribe link is in neither the body nor the `unsubscribe` entry, with its sender, so the rules can be checked against it.
  - Observed (which newsletters, what `unsubscribe` showed, how the long body ended): ______________________________

## 5. Calendar

Use a test calendar, and a second calendar that you share with another person or account of yours (for 5.1 and 5.5).

- [ ] **5.1 List calendars; shared calendars show `shared: true`** (U-14)
  - **Do:** `calendar_list_calendars`.
  - **Expected:** your personal calendars show `shared: false, writable: true` (one has `isDefault: true`); the calendar you shared shows `shared: true, writable: false`; subscribed or read-only ones show `readOnly: true` or `shared: true`.
  - **If it fails:** a calendar you know is shared shows `shared: false`. Then iCloud does not report the sharing properties the bridge checks (U-14), and the shared-calendar protection cannot detect sharing. There is no switch to fall back on since D4c-calendar (on 2026-11-15 a live listing showed a shared calendar reported as shared and not writable): report it, and keep `CALENDAR_WRITE_SHARED` empty; the remedy is a code change, for which the earlier fallback logic is preserved in `test/oracle/calendar-caldav-head.ts`.
  - Observed: ______________________________

- [ ] **5.2 A timed event in another time zone** (U-4)
  - **Do:** create an event with an explicit time zone different from yours (for example 15:00 `America/New_York`), then check it on your Mac **and** iPhone.
  - **Expected:** both devices show it at the correct local time.
  - **If it fails:** wrong times, or iCloud rejecting the event, point to the generated time-zone data (U-4). Fallback: set the constant `EMIT_TZID` to `false` in the calendar code (non-recurring events are then written in UTC); report it.
  - Observed: ______________________________

- [ ] **5.3 A weekly event across a DST change; edit one instance; delete one instance** (`calendar_update_event`, `calendar_delete_event`)
  - **Do:** create a weekly event that spans a daylight-saving change (a few months ahead) and list its instances. Change the title of **one** instance (`scope: "this"` with its `recurrenceId`), then delete **one other** instance (`scope: "this"`). Also try `scope: "all"` for a time change.
  - **Expected:** instances keep the same *local* time across the change; only the chosen instance changes or disappears; your devices agree.
  - **If it fails:** wrong instance times after the change (U-4), or `invalid_input` on `rrule`: record the exact input and result.
  - Observed: ______________________________

- [ ] **5.4 A non-allowlisted attendee is stripped, no invitation** (`calendar_create_event`)
  - **Do:** create an event with your non-allowlisted test address as attendee. Then create one with an allowlisted attendee.
  - **Expected:** the first event is created **without** attendees, with `gate.decision: "stripped"`, the address under `removed`, an `outcome` starting "Created. WITHOUT attendees…", and **no invitation** arrives at the test address. The second is created with the attendee, and an invitation is sent from your address.
  - **If it fails:** an invitation reaching the non-allowlisted address is a gate failure; turn on the kill switch and report.
  - Observed: ______________________________

- [ ] **5.5 Creating in a shared calendar is refused** (`calendar_create_event`)
  - **Do:** try to create an event in the shared calendar from 5.1 (give its `calendarId`).
  - **Expected:** `gate_refused` with reason `shared_calendar`; nothing appears in the shared calendar. (If you published a calendar, check that too.)
  - **If it fails:** the event was created: use the fallback under 5.1 (U-14) and keep `CALENDAR_WRITE_SHARED` empty.
  - Observed: ______________________________

- [ ] **5.6 Respond to an invitation** (`calendar_respond`)
  - **Do:** accept an invitation from an **allowlisted** organizer; then try one from a non-allowlisted organizer.
  - **Expected:** the first succeeds and iCloud notifies the organizer; the second returns `gate_refused` (`organizer_not_allowlisted`).
  - **If it fails:** report it.
  - Observed: ______________________________

- [ ] **5.7 The backup appears on the Activity page and re-imports**
  - **Do:** update one test event and delete another (scope `all`). Sign in to `/owner/activity`, find the backups (under **Backups**), **Download** them, and import the `.ics` files into Calendar.
  - **Expected:** one backup per overwrite or delete (matching `backupId` in the tool result and `b<id>` in the audit row); the files are named `backup-<id>.ics`; importing restores the previous version. `usageToday.deletes` went up by one for the scope-`all` delete. The storage line under the backups shows the count and bytes.
  - **If it fails:** a missing backup is a failure of the safety net; stop deleting and report.
  - Observed: ______________________________

- [ ] **5.8 A recurring event that cannot be expanded** (SEC-59)
  - **Do:**
    1. Ask Claude to create an event with `rrule` `FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30` ("every 30 February").
    2. On your Mac, save this as `never.ics` and import it into your test calendar with Calendar → **File → Import**:

       ```
       BEGIN:VCALENDAR
       VERSION:2.0
       PRODID:-//live-test//EN
       BEGIN:VEVENT
       UID:live-test-never-0001
       DTSTAMP:20260101T000000Z
       DTSTART:20260101T090000Z
       DTEND:20260101T093000Z
       RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30
       SUMMARY:Live test - never expands
       END:VEVENT
       END:VCALENDAR
       ```

    3. Ask Claude to list events for January 2026 (`calendar_list_events`), then to get that event for one instance (`calendar_get_event` with its `eventId` and `recurrenceId` `2026-01-01T09:00:00Z`), then to delete the whole event (`calendar_delete_event`, scope `all`).
  - **Expected:** step 1 is refused with `invalid_input`, field `rrule`, and nothing is created. In step 3 the listing works and returns your other events; the imported event appears **once**, with `recurrenceUnexpanded: true`; the page has `skipped: 1` and a `note` saying that 1 event could not be read or fully expanded. The single-instance request returns `unsupported`, reason `recurrence_unsafe`. The scope-`all` delete succeeds (with a backup).
  - **If it fails:** a listing that times out or fails with `internal`, or a Worker error in the logs: delete the event in Apple Calendar at once and report. (If Apple Calendar itself refuses to import the file, record that; the read-side check then cannot be done this way.)
  - Observed: ______________________________

- [ ] **5.9 After the calendar update: everything as before, nothing refused** (all calendar tools; SEC-76, SEC-86, SEC-108)
  - **Why:** since D4c-calendar ([DEPLOY.md section 23](DEPLOY.md#23-updating-a-live-deployment-d4c-calendar-calendar-category-enforcing)) the calendar tools run on the connector layer, and the request checker refuses calendar requests outside its declared list instead of only logging them. Nothing you see should change, apart from the rare refusals that DEPLOY.md section 23 lists under "What changes for the caller" (a cached home of another shape, an id or calendar name the guards refuse, a redirected write, a C1 control in an entity tag, an event body with a hidden line break before an attendee line, a line over 100 parameters or an email alarm left over from the old code).
  - **Do:** before the update, save a calendar listing; after it, list calendars and compare; list one month; open a recurring event and one occurrence; create, move and delete a test event; change and delete one occurrence of a weekly test series, then delete the series. Optionally, accept an invitation from an allowlisted organizer (5.6), the one tool your scripted test of 2026-11-15 did not cover.
  - **Expected:** every result as before the update; one backup per change and delete under **Backups** on `/owner/activity`; in `wrangler tail`, no `"event":"upstream"` line with a calendar `"route"` and a `"code"` such as `route_refused` or `host_refused`.
  - **If it fails:** a calendar call that worked before now fails, or such a refusal line appears: roll back as DEPLOY.md section 23 says and report the line.
  - **Never exercised on the live deployment yet:** `calendar_respond`, a real send, a message over 4 MiB, and linked work accounts. The first has the optional check above; the others are recorded as owed in [GATEWAY-CONTRACTS.md C§23.13](GATEWAY-CONTRACTS.md#c2313-open-notes-and-what-this-step-does-not-close).
  - Observed: ______________________________

## 6. Contacts

Use disposable contacts, ideally one created in Apple Contacts with a custom label, a photo and a group membership.

- [ ] **6.1 Search the real address book; record timings** (U-16)
  - **Do:** `contacts_search` with no query (limit 25), then with a name; run the first search again.
  - **Expected:** results sorted by name; groups are not listed; the repeated search is fast (the bridge keeps an index).
  - **If it fails:** a very slow first search (the first sync of a large address book may approach the 120-second budget above roughly 10,000 cards) or a timeout: record the address-book size and both timings. There is no setting for this; retry once.
  - Observed (first / second timing, address-book size): ______________________________

- [ ] **6.2 Create a contact with a custom label** (U-5; `contacts_upsert`)
  - **Do:** create a contact with a custom-labelled email (for example the label "school"); look at it in Contacts on your Mac and iPhone.
  - **Expected:** the contact appears with the right name and label on both devices.
  - **If it fails:** a missing or garbled label points to vCard lines that iCloud or your devices do not accept (U-5); record exactly what you see.
  - Observed: ______________________________

- [ ] **6.3 Edit an Apple-created contact: nothing else changes; replacing or renaming is refused** (`contacts_upsert`, SEC-46, SEC-61)
  - **Do:** take the disposable contact created in Apple Contacts.
    1. Change only its job title (`title`), leaving every other field out.
    2. Try to replace its email with a different one.
    3. Try to change its full name.
    4. Add a second phone, keeping the existing phone values in the list.
  - **Expected:** after step 1 the contact still has its **photo, labels and group membership** and every other field. Step 2 returns `gate_refused` (`contact_point_protected`, field `emails`). Step 3 returns `gate_refused` (`contact_point_protected`, field `fullName`) with a hint that the name can only be filled in when empty. Step 4 succeeds.
  - **If it fails:** a lost photo, label or group after a simple edit: record it and stop editing real contacts. A replaced email or a changed name: gate failure; turn on the kill switch and report.
  - Observed: ______________________________

- [ ] **6.4 A duplicate name is refused** (`contacts_upsert`, SEC-61)
  - **Do:** ask Claude to create a new contact with exactly the same name as an existing one (for example the disposable contact), but with a different email. Then try the same name in different capitals.
  - **Expected:** both refused with `gate_refused`, reason `duplicate_contact_name`, `ids` naming the existing contact, and a hint to add the email to that contact instead. No new contact appears.
  - **If it fails:** a second contact with the same name is created: delete it, and report.
  - Observed: ______________________________

- [ ] **6.5 Delete a contact and restore it from its backup** (`contacts_delete`)
  - **Do:** delete the disposable contact, **Download** its backup (`backup-<id>.vcf`) under **Backups** on `/owner/activity`, and import it into Contacts.
  - **Expected:** the contact disappears; a `.vcf` backup is available; importing restores it with its details.
  - **If it fails:** a missing backup is a safety-net failure; stop deleting and report.
  - Observed: ______________________________

- [ ] **6.6 After the contacts update: everything as before, nothing refused** (all contacts tools; SEC-46, SEC-76, SEC-108, SEC-113)
  - **Why:** since D4c-contacts ([DEPLOY.md section 24](DEPLOY.md#24-updating-a-live-deployment-d4c-contacts-contacts-category-enforcing)) the contacts tools run on the connector layer, and the request checker refuses contact requests outside its declared list instead of only logging them. Nothing you see should change, apart from the rare refusals DEPLOY.md section 24 lists under "What changes for the caller".
  - **Do:** before the update, save a `contacts_search` result with no query; after it, repeat the search and compare. Open one contact made in Apple Contacts (`createdByBridge` false). Create a test contact with a **non-ASCII name** (for example "Zoë Müller-Test") and one email, search for it by a part of the name, open it (`createdByBridge` true), add a phone number keeping the email, then try to replace its email with another one on a contact made in Apple Contacts (6.3 step 2, still refused), and finally delete the test contact and look at its backup on `/owner`.
  - **Expected:** every result as before the update; the non-ASCII name comes back exactly as written, on your devices too; one backup per change and delete; in `wrangler tail`, no `"event":"upstream"` line with a contacts `"route"` (`book-list`, `multiget`, `card-get`, `card-create`, `card-put`, `card-delete`) and a `"code"` such as `route_refused`, `host_refused` or `inspector_refused`.
  - **If it fails:** a contacts call that worked before now fails, or such a refusal line appears: roll back as DEPLOY.md section 24 says (at once if every contacts call fails) and report the line.
  - **Not covered here:** an upper-case `.VCF` card name (no test reads one through multiget, [GATEWAY-CONTRACTS.md C§24.5](GATEWAY-CONTRACTS.md#c245-proof-and-its-limits)); if Apple Contacts has any, note whether they appear in a search.
  - Observed: ______________________________

## 7. Concurrency, lifetime and Duet

- [ ] **7.1 Connect from Duet** (U-2)
  - **Do:** start a Claude Duet session with this connector available (Duet uses the connectors on your Claude account; enable it for the session if Duet asks). Ask for `account_info` and one read call.
  - **Expected:** both work without a new authorization (the connection you made in section 3 is reused).
  - **If it fails:** record what Duet shows. If it asks to connect again, arm first and approve with your passkey.
  - Observed: ______________________________

- [ ] **7.2 Parallel tool calls** (U-2)
  - **Do:** in a Duet session, ask for several independent mail lookups at once (for example three searches in parallel).
  - **Expected:** all succeed. Record any `busy` results.
  - **If it fails:** frequent `busy`: raise `IMAP_MAX_CONNECTIONS` to 3 (never above; Apple allows only about five per account) and deploy.
  - Observed: ______________________________

- [ ] **7.3 A session longer than 15 minutes** (U-2)
  - **Do:** keep a Duet session going for more than 15 minutes (access tokens last 15) and make a call at the end.
  - **Expected:** the call succeeds, because Claude refreshes the token without asking you.
  - **If it fails:** the connector needs re-authorization mid-session: record what Duet does and how it reports `invalid_token`.
  - Observed: ______________________________

- [ ] **7.4 Kill switch while Duet is mid-session** (U-2)
  - **Do:** while a session is active, **Turn ON** the kill switch on the Overview page (`/owner`), make a call, then **Turn off** and make another call.
  - **Expected:** while on, calls fail with 503 `temporarily_unavailable` (a `kill_switch` event in `wrangler tail`); after turning it off the **same connection recovers** without re-authorizing.
  - **If it fails:** record how Duet shows the failure and whether the connection survives.
  - Observed: ______________________________

- [ ] **7.5 How errors look to Duet** (U-2)
  - **Do:** trigger a harmless error (for example `mail_get` with a made-up but well-formed id, or a calendar write to the shared calendar).
  - **Expected:** Duet receives an error result (`isError`) with a code and a correlation id, and continues sensibly.
  - **If it fails:** record the behaviour.
  - Observed: ______________________________

- [ ] **7.6 An unattended or scheduled Duet run** (U-19)
  - **Do:** set up a Duet run that happens while you are away (scheduled, or left running), using a harmless read such as "every morning, tell me how many unread emails I have". Let it run at least once more than 15 minutes after you last used the connector, and ideally again a day later.
  - **Expected:** the run uses the connector without you: access tokens are refreshed automatically. Record whether it works, and what happens when the connection eventually needs a new authorization (after a revoke, or the 30-day or 14-day-idle expiry): the run can only fail until you arm and approve.
  - **If it fails:** a run that cannot use the connector at all without you: record what Duet reports. There is no bridge-side fallback; the arming and passkey requirement for new authorizations is deliberate.
  - Observed: ______________________________

## 8. Failure paths

- [ ] **8.1 A wrong app-specific password trips the circuit breaker; restoring it closes the breaker**
  - **Do:** in your own terminal run `pnpm exec wrangler secret put APPLE_APP_PASSWORD` and enter a deliberately wrong value. Make mail calls from Claude. Then run the same command and enter the **real** password again.
  - **Expected:** calls first return `upstream_auth_failed`; after three failures in a row, `circuit_open` (no further Apple traffic; `account_info` shows `circuitOpen: true` in the account's `health`; the Overview page shows the breaker **OPEN**; the log shows a `circuit` event with `reason: "opened"`). After you restore the secret, the breaker closes by itself and calls work again.
  - **If it fails:** a breaker that stays open after the secret is restored: click **Reset** on the Overview page (`/owner`) and record it. Do not repeat the test: each failure is a real login attempt against Apple.
  - Observed: ______________________________

- [ ] **8.2 Revoking one grant forces re-authorization with arming**
  - **Do:** on the Security page (`/owner/security`), click **Revoke** on the grant. Make a call from Claude. Reconnect once **without** arming, then arm and reconnect.
  - **Expected:** calls fail with 401 after revocation (allow up to a few minutes: single-grant revocation relies on KV and the current access token can last until it expires); reconnecting without arming is refused after the passkey; with arming it succeeds.
  - **If it fails:** a revoked grant that still works after 15 minutes: turn on the kill switch and report.
  - Observed: ______________________________

- [ ] **8.3 "Revoke all grants" is immediate**
  - **Do:** with a working connection, click **Revoke all grants** on the Security page (`/owner/security`), then immediately make a call from Claude.
  - **Expected:** the call fails with 401 (`invalid_token`) at once; `wrangler tail` shows an `auth_reject` with `reason: "grant_stale"`. Arm and reconnect, and calls work again.
  - **If it fails:** a call that still works after "Revoke all grants": turn on the kill switch and report.
  - Observed: ______________________________

## 9. Logs and IPv6

- [ ] **9.1 Logs contain no sensitive data**
  - **Do:** with `pnpm exec wrangler tail` running, make a varied set of calls (mail search, get and send; calendar create; contact search), then read the captured output. Also search the dashboard logs (**Workers & Pages → Observability**) for your email address and a subject you used.
  - **Expected:** one JSON line per event with only the allowed fields (`level`, `event`, `cid`, `route`, `status`, `tool`, `code`, `reason`, …). **No** tokens, email addresses, subjects, message, event or contact ids, or password. (The OAuth library may print grant or client ids in failure paths; those are identifiers and are accepted.)
  - **If it fails:** any secret or content in the logs: turn on the kill switch, then report with the line (redacted).
  - Observed: ______________________________

- [ ] **9.2 No `ip_reject` events from Claude** (U-7)
  - **Do:** search the captured logs (and the dashboard logs for the whole test period) for `ip_reject`.
  - **Expected:** none from Claude's traffic. (Your own `curl` tests and internet scanners will appear; ignore those.)
  - **If it fails:** Claude is connecting over IPv6 or from other ranges. Add the observed range to `IP_ALLOWLIST_EXTRA` and the WAF rule and deploy; as a last resort set `IP_ALLOWLIST_MODE` to `"off"`.
  - Observed: ______________________________

- [ ] **9.3 Set up at least one alert**
  - **Do:** in Cloudflare, create a notification on your Worker's logs for `event = "circuit"` and `reason = "opened"` (see [OPERATIONS.md](OPERATIONS.md#nothing-alerts-you-automatically)). If you repeat 8.1, check that it fires.
  - **Expected:** you receive the alert.
  - **If it fails:** the bridge itself never alerts you; check the owner panel (Overview, Accounts, Changes) regularly instead.
  - Observed: ______________________________

- [ ] **9.4 After the response-mode deploy: the connector still works and the library warning is gone**
  - **Do:** with `pnpm exec wrangler tail` running, ask Claude to list the bridge's tools, then to call a read tool (for example `account_info` or a mail folder listing) and a write tool (save a draft), and make one call with invalid input (for example open a message with a malformed id). Read the captured output.
  - **Expected:** Claude lists and calls the tools as before; the invalid call returns its error as before; no captured line contains `responseMode: 'json' drops mid-call notifications` (old log entries from before the deploy may).
  - **If it fails:** the connector no longer lists or calls tools, or the line is still there: roll back one step to the second P4b deploy (safe, nothing stored changes) and report.
  - Observed: ______________________________

## 10. Google and Microsoft accounts (S2): your first session with each provider

Run these once for **each provider** you set up ([DEPLOY.md section 29](DEPLOY.md#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things): one Google app and one Microsoft app, and at least one account of each). Use test mail and, if you have both, a personal account (gmail.com, Outlook.com) and a work or school one. These are the **first real calls** through these providers, so go one item at a time, in order, in a **new Claude conversation**, with `pnpm exec wrangler tail` open. Use the account's id from `accounts_list` for `<account>`. Before you start: `CAP_MAIL_READ`, `CAP_MAIL_WRITE` and `CAP_MAIL_SEND` are on in your deployment (they are the ceilings for these accounts), and `LINKED_TOKEN_KEY` is set.

- [ ] **10.1 The panel's new pages, and nothing changed for iCloud**
  - **Do:** after the S2 deploy, sign in on the panel with a passkey and open each of the seven pages. In Claude run `account_info` and one iCloud `mail_search`.
  - **Expected:** the navigation shows Overview, Accounts, Provider apps, Policy, Changes, Activity, Security; Provider apps says there is no app yet and shows your redirect address; Policy shows the allowlist and shared calendars (empty until you set them; re-enter yours now if you had any, each addition asks for the passkey); the iCloud card offers **Change what Claude may do here**; iCloud works as before.
  - **If it fails:** an `internal_error` on a `/owner` route, or iCloud calls failing: roll back (DEPLOY.md section 29).
  - Observed: ______________________________

- [ ] **10.2 The app is stored sealed and its secret is never shown** (do this per provider)
  - **Do:** on **Provider apps**, add the app (client ID and secret) and confirm with your passkey. Then reload the page, and open **Change this app**.
  - **Expected:** the card says **Ready** and "Client secret: Stored on <date>"; the secret field in **Change this app** is empty ("Leave empty to keep the stored secret"); no page, ever, shows the secret. **Changes** lists the addition.
  - **If it fails:** an internal error on confirming usually means `LINKED_TOKEN_KEY` is missing or weak.
  - Observed: ______________________________

- [ ] **10.3 Sign-in works for the accounts you have** (U-21, U-23)
  - **Do:** **Accounts → Add an account** (the app, a name, everything on), confirm with your passkey, click **Sign in**, sign in at the provider, approve every permission, then click **Finish signing in**. Repeat for each account (a work or school one too, if you have it).
  - **Expected:** you land on Accounts with "<name>: signed in as <address>. It is a personal account." (or "a work or school account."), matching the account you used. At Google an "unverified app" warning appeared first and you continued; the Finish page did not say "Cross-origin request refused". `accounts_list` in a new conversation shows the account with `status: "ok"`; `account_info` shows its provider and the address.
  - **If it fails:** "Need admin approval", or Google "access blocked": the page shows what to do (an administrator approves at Microsoft, or trusts the client ID in Workspace API controls: see DEPLOY.md section 29). A "Cross-origin request refused" page: record the browser and its version. "No refresh token" or a permission refused: sign in again and allow everything asked.
  - Observed: ______________________________

- [ ] **10.4 A sign-in as another person is refused; a read-only sign-in narrows** (U-22)
  - **Do:** (a) on the account's card click **Sign in again** and sign in as a **different** account of the same provider (if you have one). (b) Turn **Write** off for the account (no passkey): the card now says "Writing is switched off, so Pyramid does not write. The stored sign-in still carries permission to write" and offers **Sign in again read-only**; click it and sign in with the right account. (c) Turn **Write** on again (passkey), then ask Claude to flag a message in the account, and read one. (d) Click **Sign in again** (the full sign-in) with the right account.
  - **Expected:** (a) the different person is refused with "This sign-in is for a different … account than the one this panel account was signed in with before" and nothing changes. (c) After the read-only sign-in and Write on again, the card says "The stored sign-in does not allow everything the switches allow. Use “Sign in again” and approve every permission it asks for.", Claude's `accounts_list` shows `insufficient_scope` with its hint, the flag is refused and reading still works. (d) Everything works again.
  - **If it fails:** a sign-in as another person that was stored: remove the account, delete its sign-in, report it. A flag that succeeded with only a read-only sign-in: **Switch off** the account and report it.
  - Observed: ______________________________

- [ ] **10.5 Read through the funnel** (U-24, U-26)
  - **Do:** from Claude: `accounts_list`; *"List my <account> mail folders"* (`accounts: ["<account>"]`); *"Search my <account> inbox for unread mail from last week"* with `limit: 2`, then the `nextCursor` for a second page; open one result; search with a word from a subject; open a message with a large attachment and one with a small text attachment, and read the small attachment.
  - **Expected:** folders (Gmail: labels), search and messages match what Gmail or Outlook shows; the second page continues without repeats; reading does **not** mark a message read; results are inside the `⟦untrusted⟧` envelope; the large message shows its body with `attachmentsComplete: false`; the small attachment is readable.
  - **If it fails:** a wrong or missing `sizeBytes` on Microsoft, or a keyword search that misses obvious matches: record it (U-24). A `rate_limited` answer: wait and retry (U-26).
  - Observed: ______________________________

- [ ] **10.6 Drafts, flags and moves** (U-27)
  - **Do:** save a draft (`mail_draft`, `account: "<account>"`); flag a message and unflag it (`mail_update`); move a message to a throw-away folder (Gmail: a label) and back; then ask Claude to **remove** a test message (it goes to Archive or Trash, as set on the Accounts page, "Removed mail").
  - **Expected:** the draft appears in Drafts in Gmail or Outlook; Gmail shows the star, Outlook the flag; the move changes the folder and the id it returns still opens the message; a removed message with Archive chosen leaves the Inbox (Gmail: it is still in All Mail; Outlook: it is in Archive) or, with Trash, is in Trash. If the account has no Archive folder (Outlook.com may not), the `remove` is refused with a hint to choose Trash and nothing moves.
  - **If it fails:** record the call, the error and the log line. A remove that reports "already in Trash" is a defect: these providers cannot say it.
  - Observed: ______________________________

- [ ] **10.7 The first real sends** (U-28)
  - **Do:** on **Policy**, add your own address to the send allowlist (passkey). From Claude: `mail_send` one message **to yourself** from this account; then one with a **Bcc** (to a second address of yours that is on the allowlist); then a message to an address that is **not** on the allowlist; then, if the account is Gmail, a **reply** to a message (`replyToId`) to yourself. Repeat for each provider.
  - **Expected:** the first two are delivered; the **Sent** folder holds a copy (Gmail at once, Outlook within a minute); the Bcc recipient received it and the visible headers do not show the Bcc; the third is **saved as a draft** and nothing is delivered (the result says so); a Gmail reply joins the original's thread (Outlook threading is not guaranteed: record what you see).
  - **If it fails:** a message delivered to someone who was not on the allowlist, a duplicate, or an `outcome_unknown` followed by a missing Sent copy: **Switch off** the account on the panel, check Drafts and Sent, and report.
  - Observed: ______________________________

- [ ] **10.8 Switches apply on the next call, and Undo works**
  - **Do:** on the account's page turn **Write** off (Save: no passkey) and ask Claude to flag a message; read a message; turn Write on again (passkey). **Switch off** the account on its card and ask for `accounts_list`; **Switch on** (passkey). On **Policy** set a daily limit of 1 for emails sent, send two messages to yourself, then clear the limit. Finally open **Changes** and **Undo** the newest change.
  - **Expected:** the write is refused on the next call and reading still works; the switched-off account is absent from `accounts_list` and returns after **Switch on**; the second send becomes a draft (`daily_send_cap`); every change is listed on **Changes**, each with its before and after, and Undo shows what it will change, then restores it. Switching **off** and removing needed no passkey; switching **on**, raising a limit and adding an address did.
  - **If it fails:** a change that took effect without the passkey when it should have asked, or a switch that does not apply on the next call, is a defect: report it.
  - Observed: ______________________________

- [ ] **10.9 Refresh after an hour, and the sign-in lasts** (U-25)
  - **Do:** wait at least an hour after 10.5 and make one more call (the access token has expired, so the bridge refreshes it). Come back after a day and again after a week.
  - **Expected:** the call after an hour works (`wrangler tail` shows a `"reason":"refreshed"` line on the token host). Later calls keep working; the card's sign-in health shows a recent success. (Microsoft rotates its refresh token on use; if a later call fails with `relink_required` for no visible reason, note when and report it.)
  - Observed: ______________________________

- [ ] **10.10 Removing an account**
  - **Do:** add a spare test account, sign it in, then **Remove this account** and, on the next page, **Delete the stored sign-in and data**. Make a call naming the removed account.
  - **Expected:** after the first step Claude cannot use it; the second step lists what was deleted; for Google it says "The sign-in was also withdrawn at Google" (and Google's connected-apps page no longer lists the app); for Microsoft it tells you to remove the app at `https://myapps.microsoft.com` (work or school) or your Microsoft account's privacy page (personal): do so. The call answers an unknown-account error.
  - **If it fails:** "Pyramid could not withdraw the sign-in at Google": do it by hand on the page it names, and record it.
  - Observed: ______________________________

- [ ] **10.11 No secret in the logs**
  - **Do:** during 10.1–10.10, keep `pnpm exec wrangler tail` running and search the output for your client secrets, `LINKED_TOKEN_KEY`, `eyJ` (the start of Microsoft tokens), `ya29.` (Google access tokens) and `1//` (Google refresh tokens).
  - **Expected:** none of them appear; provider events show only `upstream: "graph"`, `"gmail"`, `"m365-token"` or `"google-token"` with a reason, and panel changes show one `"event":"owner_settings"` line each with only paths.
  - **If it fails:** rotate the exposed secret, remove the account, report.
  - Observed: ______________________________

- [ ] **10.12 Log searches on the first session of each provider**
  - **Why:** every request to a provider is checked against a declared list before it is sent, and that code has never run on a real account: real Microsoft ids, paging links and write requests have never been observed.
  - **Do:** after 10.5 to 10.8, search the captured output and the dashboard logs for the session for: `"code":"route_refused"` and `"code":"host_refused"` (including `"reason":"requests_capped"`); `"reason":"connector_output_invalid"`, `"reason":"connector_error"`, `"reason":"core_error_altered"` and `"reason":"core_error_detail_dropped"`, each with `"connector":"graph-mail"` or `"connector":"gmail-mail"`; `"code":"skip_malformed"` and `"code":"page"` with `"connector":"graph-mail"`; `"reason":"unseal_failed"`, `"reason":"rotate_store_failed"` and `"reason":"write_unknown"` with `"upstream"` `graph`, `gmail`, `m365-token` or `google-token`; and `"event":"config"` with `"reason":"settings_unavailable"`. Also confirm there is one `"event":"owner_settings"` line for each change you made.
  - **Expected:** none of the first group. (A `"reason":"status"` or `"reason":"write_status"` line from `graph` or `gmail` is a provider error answer, explained by the tool's result.)
  - **If it fails:** copy each line with its time and the call that produced it, and report it. A `route_refused`, `host_refused`, `connector_*`, `core_error_*` or `write_unknown` line means **stop and switch that account off** on the panel (no passkey, effective on the next call) until a fix deploy; a `skip_malformed` or `page` line with folders missing from the listing is reported the same way.
  - Observed: ______________________________

---

## 11. The tool surface (D6b)

Run these once after the D6b deploy ([DEPLOY.md section 26](DEPLOY.md#26-updating-a-live-deployment-d6b-the-tool-surface)), in a **new conversation**, with `pnpm exec wrangler tail` open. The tool reference is [TOOLS.md](TOOLS.md). Nothing here needs a work account; with one linked, also repeat 11.2 with `tags: ["work"]`. *(Since S3 the owner can rename, hide and add tools on the Tools page; these items assume the built-in names and all 20 tools shown, so do them before customising any, or read section 13 first.)*

- [ ] **11.1 `accounts_list` and a fresh tool list**
  - **Do:** in a new conversation ask for `accounts_list`, then for the list of the bridge's tools.
  - **Expected:** `icloud` is listed with label "iCloud", tag `personal`, status `ok`, and per category the access you configured (`read-write-send` for mail with send on); `tags` is `["personal"]` (plus `work` if a work account is configured). 20 tools are listed when every family is on (19 plus `accounts_list`); each write tool has a required `account`; no description names an account.
  - **If it fails:** a tool list that still shows tools without `account` is a conversation from before the deploy: start a new one. `accounts_list` missing: the old version is running.
  - Observed: ______________________________

- [ ] **11.2 One search, one read by id and one write with `account` in each family**
  - **Do:** *"Search my inbox for mail from the last week"*; open one result; save a draft (`mail_draft`, `account: "icloud"`). *"What is on my calendar next week?"*; open one event; create a throw-away event with `account`, then delete it with its etag. *"Find <a contact>"*; open it; create a throw-away contact with `account`, update a field with its etag, then delete it.
  - **Expected:** searches answer `{items, sources, partial, nextCursor}` with one `ok` source `icloud` and `partial: false`; every item and every result carries `account: "icloud"` (items and by-id results also `tags`), right after `id` (first when there is no `id`); ids start `m2.icloud.`, `e2.icloud.`, `k2.icloud.`, `c2.icloud.`; outcome sentences name iCloud ("Created in iCloud.", "Deleted from iCloud. …"); the draft, event and contact appear in Apple Mail, Calendar and Contacts and the deletions disappear. The created contact's card carries `X-PYRAMID-CREATED:1` (visible in the owner-page backup `.vcf` of its later change) and reads `createdByBridge: true`.
  - **If it fails:** `invalid_input` naming `account` or `cross_account_reference`: the id belongs to another account or the write has no `account`. Anything else: record the error and the log line.
  - Observed: ______________________________

- [ ] **11.3 An old id answers `stale_id`**
  - **Do:** ask Claude to call `mail_get` with an id of the old form (for example one from an earlier saved result, starting `m1.`), and `mail_search` with a `cursor` starting `p1.`.
  - **Expected:** `stale_id` with `reason: "legacy_format"` and the hint "Search again for current ids."; nothing is read. A read tool given `account: "icloud"` answers `invalid_input` (`field: "account"`, `reason: "unknown_field"`) with a hint to use `accounts`.
  - **If it fails:** an old id that works means the old code is running.
  - Observed: ______________________________

- [ ] **11.4 Paging with a cursor**
  - **Do:** search with `limit: 2` (a folder with at least 5 messages), then pass `nextCursor` back as `cursor` with the same arguments, until it is `null`. Then pass the same cursor with a different `folder`, and a made-up `p2.AAAAAAAAAAAAAAAAAAAAAA`.
  - **Expected:** pages continue without repeats or gaps, newest first, and the last has `nextCursor: null`; a cursor with other arguments, and the made-up one, answer `invalid_input` with `field: "cursor"`. Reusing an earlier page's cursor works again (a cursor is not used up) until it is an hour old.
  - **If it fails:** a repeated or skipped message, or `state_method_missing` in the log (the cursor methods of the previous step are not live): roll back and report.
  - Observed: ______________________________

- [ ] **11.5 A move against a fresh folder listing, and `folder` forms** (U-3)
  - **Do:** `mail_list_folders`, then `mail_update` with `moveTo` set to the `f2.` id of your throw-away folder, and `mail_search` with `folder` set to a role (`sent`, in capitals) and to the throw-away folder's exact name.
  - **Expected:** the move succeeds and returns a `newId`; the search answers for the role and for the name; `moveTo` of an `f2.` id naming Drafts or Sent is refused with `gate_refused` (`protected_folder`).
  - **If it fails:** a refused move of a folder that exists: record the folder name and the error.
  - Observed: ______________________________

- [ ] **11.6 The logs show nothing new that is wrong**
  - **Do:** search the captured output and the dashboard logs of 11.1 to 11.5 for `"event":"internal_error"`, `"code":"internal"`, `state_method_missing`, `route_refused` and `connector_error`.
  - **Expected:** none. Each step shows its `"event":"tool_call"` line with `"code":"ok"` except the deliberate refusals (11.3, 11.4: `stale_id`, `invalid_input`).
  - **If it fails:** copy each line with its time and the call that produced it, and report it; roll back if a check above failed because of it.
  - Observed: ______________________________

---

## 12. The four-page owner panel (S1a)

Run these once after the S1a deploy ([DEPLOY.md section 28](DEPLOY.md#28-updating-a-live-deployment-s1a-storage-and-the-four-page-owner-panel)). They only look at the panel; nothing changes what Claude sees. *(After S2 the navigation holds seven pages, with Provider apps, Policy and Changes added; item 10.1 checks them. S3 adds an eighth, Tools, and changes how the Activity page searches (item 13.7); F1 adds a ninth, Mail filter (section 14). The four pages below behave as described.)*

- [ ] **12.1 The four pages open and the schema is v6**
  - **Do:** sign in at `/owner/login` with a passkey, then click **Accounts**, **Activity**, **Security** and **Overview** in the navigation bar.
  - **Expected:** each page opens and marks itself in the bar. At the bottom of Overview the line reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
  - **If it fails:** a page that says a part is "unavailable" while the rest works is a read that failed just now: reload; if it persists, look for an `"event":"owner_action"` warn line in `wrangler tail`. A blank error page or an `internal_error` on a `/owner` route: roll back (DEPLOY.md section 28).
  - Observed: ______________________________

- [ ] **12.2 The iCloud account card**
  - **Do:** open **Accounts**.
  - **Expected:** one card for `icloud` with the status **OK**, its mail, calendar and contacts services with the abilities you configured, "read-only" or "draft-only" if you set them, and under **Used today** either "nothing is counted" or one line per daily limit you set (for example "0 of 5 drafts"). If you have a daily limit, make one matching write from Claude (for example a draft with a limit on drafts) and reload: the count goes up by one.
  - **If it fails:** a status of **Needs attention** says why; fix that before judging the card.
  - Observed: ______________________________

- [ ] **12.3 The Activity log and its filter**
  - **Do:** open **Activity**. If it lists changes, choose one **Tool** and click **Filter**, then **Clear**. Edit the address bar to `/owner/activity?outcome=x%20y`.
  - **Expected:** the list shows only that tool's rows after **Filter** and all rows after **Clear**; the page says how far back it searched ("Searched back to …", with **Older →** when older calls remain; since S3 it searches all stored calls, a stretch at a time, where before S3 it said "the newest … recorded calls"). The edited address answers "That filter is not valid." and changes nothing. Reads from Claude are not in the list.
  - **If it fails:** a list that ignores the filter, or a valid filter answered with an error, is a defect: report it.
  - Observed: ______________________________

- [ ] **12.4 Controls come back to their own page**
  - **Do:** on Overview, **Turn ON** the kill switch and **Turn off** again; on Security, open the grants list.
  - **Expected:** after each button you are back on the page it lives on, with a one-line notice; Security lists your passkeys, the OAuth client and the grants.
  - **If it fails:** report it with the page and the button.
  - Observed: ______________________________

---

## 13. The Tools page (S3)

Run these once after the S3 deploy ([DEPLOY.md section 30](DEPLOY.md#30-updating-a-live-deployment-s3-the-tools-page-rename-hide-and-preset-tools)), in this order, with `pnpm exec wrangler tail` open. Use an address you control as the "accountant". The reference for the answers Claude can get is [TOOLS.md](TOOLS.md); the pages are described in [OPERATIONS.md](OPERATIONS.md#tools-and-presets-what-claude-sees-and-what-to-know). Items 13.4 to 13.6 need a **new Claude conversation** after each change that is about what Claude is shown.

- [ ] **13.1 The Tools page lists the 20 tools, and nothing changed for Claude**
  - **Do:** sign in on the panel with a passkey and open **Tools**. In Claude run `account_info` and one `mail_search`.
  - **Expected:** the navigation has eight pages (Tools between Policy and Changes; nine since F1, with Mail filter after Tools); 20 tools in Basics, Mail, Calendar and Contacts, each **Shown** (or **Not available now** with a reason that matches your switches); no preset yet; the box **Let Claude send only to certain people**. Claude's calls work as before.
  - **If it fails:** an internal error on `/owner/tools`: roll back (DEPLOY.md section 30).
  - Observed: ______________________________

- [ ] **13.2 A preset of the send tool, with the passkey**
  - **Do:** click **Make a “send only to” tool**, name it `send_to_accountant`, give it a description, put the address under `to` (one per line), leave the rest on **Claude sets this**, click **Review the new tool**. Read the page, then **Confirm with passkey and save**. Then on **Policy** add the same address to the allowlist (passkey).
  - **Expected:** the check page says "This change lets Claude do more. Confirm it with your passkey." and shows **After this change** (your name, title "… (preset)", the description with Pyramid's added sentences, an input without `to`, `cc` and `bcc`); after saving, "Your tool `send_to_accountant` is saved." appears and **Changes** lists "Preset send_to_accountant added (based on mail_send)".
  - **If it fails:** a refused form comes back with what you typed and the reasons: fix them. A passkey step that fails says "Nothing was saved. Try again."
  - Observed: ______________________________

- [ ] **13.3 Hide the built-in send tool (no passkey)**
  - **Do:** click **Hide this tool** (in the saved-box), then **Save this change**.
  - **Expected:** the page said "This change only restricts what Claude may do, so no passkey is needed."; the send tool's card says **Hidden** and your preset is still listed under it.
  - **If it fails:** a passkey request here means the change was not recognised as restricting: report it.
  - Observed: ______________________________

- [ ] **13.4 Claude can send only through the preset** (new conversation)
  - **Do:** ask Claude to email you at an address that is **not** the accountant's; then ask it to email the accountant. Then ask it to call `send_to_accountant` with `to` set to another address.
  - **Expected:** it cannot send to the other address (its only send tool has no `to`); to the accountant it uses `send_to_accountant` and the result says `sent` (a draft if the address is not on the allowlist). Passing `to` is refused: `invalid_input`, `field: "to"`, `reason: "fixed_by_preset"`. In `wrangler tail`: `"tool":"mail_send"`, `"called":"send_to_accountant"`. **Activity** shows "send_to_accountant (preset of mail_send)" with the decision.
  - **If it fails:** a send to another address goes out: stop, hide or remove at once, and report (the allowlist and `CAP_MAIL_SEND` still apply).
  - Observed: ______________________________

- [ ] **13.5 Rename, old name, restore**
  - **Do:** open `mail_search` with **Change name or description**, type `search_mail`, **Review the new name**, confirm with the passkey. In the conversation you already had, ask Claude to use `mail_search`. Start a new conversation and ask it to list its tools. Then **Restore the built-in name and description** (no passkey).
  - **Expected:** the old name answers `not_found` with `reason: "tool_renamed"` and a hint naming `search_mail`; the new conversation lists `search_mail` and not `mail_search`; after the restore a new conversation lists `mail_search` again.
  - **If it fails:** an old name that still works means the old code is running.
  - Observed: ______________________________

- [ ] **13.6 A refused form keeps what you typed**
  - **Do:** open a tool's editor and type a description containing the word "untrusted"; then a name of two letters.
  - **Expected:** each comes back with "Nothing was changed. What you typed is still in the form below." and the reasons, and your text is still in the box.
  - **If it fails:** a lost text, or a description with "untrusted" accepted, is a defect: report it.
  - Observed: ______________________________

- [ ] **13.7 Undo, and the Activity page's filter and paging**
  - **Do:** on **Changes** use **Undo** on the newest change and confirm. Open **Activity**, choose a **Tool**, click **Filter**; if "Older →" is offered, click it, then **← Back to the newest**.
  - **Expected:** the undo shows what it will change first; Activity says how far back it searched ("Searched back to …") and filters the calls it covers; **Older →** continues below the last call looked at.
  - **If it fails:** "Showing the newest … recorded calls" more than ten minutes after the deploy means the storage object is still on the old code: roll back and report.
  - Observed: ______________________________

When done, keep the setup, or put things back: **Show it again** on the send tool (passkey) and **Remove** the preset (no passkey).

---

## 14. The mail filter (F1)

About ten minutes, after the F1 deploy ([DEPLOY.md section 31](DEPLOY.md#31-updating-a-live-deployment-f1-the-mail-filter)), with `pnpm exec wrangler tail` open. Items 14.1 to 14.4 need no AI and cost nothing. Items 14.5 and 14.6 switch AI checking on: they send short pieces of your mail to Cloudflare Workers AI and count against your free allowance.

**First,** send three emails to your iCloud address: one with the subject `filtertest picnic`, one with the subject `Your bank statement is ready`, and one with the subject `Lunch on Friday`.

- [ ] **14.1 Nothing changes until you save a filter**
  - **Do:** open **Mail filter** on the panel. In Claude, ask it to search your inbox for recent mail and to tell you the id of the `filtertest` email.
  - **Expected:** nine pages in the navigation; the page says "No mail filter is set up: Claude sees all the mail it may read."; Claude lists all three emails and gives the id.
  - **If it fails:** Claude cannot read mail although no filter is saved: roll back (DEPLOY.md section 31) and report.
  - Observed: ______________________________

- [ ] **14.2 A rule and the test box**
  - **Do:** under **Add a rule**, choose **Words in the subject**, type `filtertest`, **Hide it from Claude**, **Review the new rule**, **Save this change**. Then in the **Test box** enter any sender and the subject `filtertest`.
  - **Expected:** the check page asks for no passkey; the test box says "Would be hidden: rule 1 (subject words filtertest)".
  - Observed: ______________________________

- [ ] **14.3 The hidden email does not exist for Claude**
  - **Do:** ask Claude to search your inbox again; to open the id from 14.1; to draft a reply to that id; to list your mail folders; and to run `account_info`.
  - **Expected:** the search shows the other two emails and not this one, and does not say anything is missing; opening it and replying to it both answer that there is no such email (`not_found`); no folder of the filtered account has message counts; `account_info` shows `mailFilter: true` for the account. The log has an `"event":"mail_filter"` line with counts and no mail text.
  - **If it fails:** any part of the hidden email reaches Claude: turn the kill switch on, and report.
  - Observed: ______________________________

- [ ] **14.4 A category, and the passkey**
  - **Do:** click **Tick Financial**, save, and ask Claude to search again. Then **Remove** the `filtertest` rule.
  - **Expected:** ticking asks for no passkey, and the bank-statement email disappears while `Lunch on Friday` stays. Removing the rule asks for your passkey, and Claude then finds the `filtertest` email again.
  - Observed: ______________________________

- [ ] **14.5 AI checking (with AI; makes billed or allowance calls)**
  - **Do:** with **Financial** still ticked, click **Turn AI checking on** and save. In the **Test box**, try a harmless sender, subject and line, then a sensitive one that uses none of the obvious words (for example the subject `What you still owe us from March`). Then ask Claude to search your inbox twice.
  - **Expected:** no "Workers AI is not connected" warning. The test box answers with the AI's decision ("Would be shown" and "The AI found none of your ticked categories…", or "Would be hidden: AI: …"), never "Could not be checked". **AI checks used today** rises after the first search and hardly after the second; the log's `ai.cached` rises instead of `ai.asked`. `Lunch on Friday` is still shown. **This is the first time the real model has answered for you**, so look at what disappeared: record anything harmless that is hidden, or sensitive that is shown.
  - **If it fails:** "Could not be checked: …" names the cause ([OPERATIONS.md](OPERATIONS.md#the-mail-filter)). If every search stays incomplete, turn AI checking off and report.
  - Observed: ______________________________

- [ ] **14.6 When the AI cannot be asked, mail stays hidden**
  - **Do:** under **AI checking: model, budget and threshold**, set the daily budget to `0` and save. Send yourself one new email (`Dinner plans`) and ask Claude to search your inbox. Then set the budget back to 2,000 and search again.
  - **Expected:** lowering asks for no passkey. The new email is not shown, the search is marked incomplete and Claude says some emails could not be checked; emails checked before still show. Raising the budget asks for your passkey, and the new email then appears.
  - **If it fails:** the new email is shown while the budget is 0: stop and report.
  - Observed: ______________________________

When done, keep the setup, or click **Remove the whole mail filter** at the bottom of the page (passkey). The optional check of the model against invented sensitive mail, `test/tools/clef-check.mjs`, is described in [DEPLOY.md section 31](DEPLOY.md#switching-on-ai-checking).

---

## 15. Web tools (S4)

About ten minutes, after the S4 deploy ([DEPLOY.md section 32](DEPLOY.md#32-updating-a-live-deployment-s4-web-tools)), with `pnpm exec wrangler tail` open. Items 15.1 to 15.7 send no key and nothing private. Items 15.8 and 15.9 are optional. No real web service has been called by the build or its tests, so what follows is what is **expected**.

- [ ] **15.1 Nothing changes until you make a tool**
  - **Do:** open **Web tools** on the panel. In Claude run `account_info`.
  - **Expected:** ten pages in the navigation; "You have no web tools yet."; "Calls today: 0 of 1,000" under **All web tools together**. Claude has the tools it had before.
  - **If it fails:** an internal error on `/owner/web-tools`: roll back (DEPLOY.md section 32).
  - Observed: ______________________________

- [ ] **15.2 A reading tool without a key**
  - **Do:** click **New web tool**. **Name:** `example_page`. **What Claude reads about this tool:** "Reads the example page. Use it only when I ask for a test." **Method:** GET. **Address:** `https://example.com/?note={note}`. Press **Review the new web tool**: a row for `{note}` appears. Choose **Free text**, form **One word**, give it a meaning ("Any one word"), leave **No key** and the limits, and press the button again. Read the page, then **Confirm with passkey and save**.
  - **Expected:** the check page shows **What will be sent, and where** (`GET https://example.com/?note={note}`, "No key is sent.") and **What Claude will read**. After saving, the list shows `example_page`, "Reads", **On**, "0 of 100", "sends no key".
  - Observed: ______________________________

- [ ] **15.3 Claude can call it** (new conversation)
  - **Do:** ask Claude to run `example_page` with the word `hello`.
  - **Expected:** the answer has status 200 and the text of the example page, marked as outside data; Claude treats it as data. In `wrangler tail`: `"event":"tool_call"` with `"tool":"web"` and `"called":"example_page"`, and `"event":"web_tool"` with `"status":200` and `"code":"ok"`. Neither line contains `hello`.
  - **If it fails:** a new conversation does not list the tool: wait a few minutes and try another (see DEPLOY.md section 32, "Claude and new tools"), and report it.
  - Observed: ______________________________

- [ ] **15.4 The call is in Activity**
  - **Do:** open **Activity**.
  - **Expected:** a row "`example_page` (web tool)", succeeded, with "The service answered with status 200.", "Service: example.com" and "Passed note (5 characters)". The word `hello` appears nowhere.
  - **If it fails:** a value you passed is shown: stop and report.
  - Observed: ______________________________

- [ ] **15.5 Your own test is marked as yours**
  - **Do:** on **Web tools** click **Open** next to the tool. Under **Test the saved tool** type a word and click **Run the saved tool**. Then look at **Activity**.
  - **Expected:** "The service answered with status 200." with the answer as Claude would get it; the new Activity row says "Your own test from the Web tools page, not a call by Claude."
  - Observed: ______________________________

- [ ] **15.6 Switching off needs no passkey, and Claude loses the tool**
  - **Do:** click **Switch off**, then **Save this change**. In the conversation from 15.3, ask Claude to run the tool again.
  - **Expected:** "This change only restricts what Claude may do, so no passkey is needed."; the call is refused as an unknown tool; a new conversation does not list it. No new Activity row for the refused call.
  - **If it fails:** a switched-off tool still answers: stop and report.
  - Observed: ______________________________

- [ ] **15.7 Switching on needs the passkey**
  - **Do:** click **Switch on**.
  - **Expected:** the check page asks for your passkey ("Switching a web tool on lets Claude use it. Confirm it with your passkey.").
  - **If it fails:** it saves without the passkey: stop and report.
  - Observed: ______________________________

- [ ] **15.8 Optional: an echoed key is removed** (never use a real key for this)
  - **Do:** make a second reading tool whose address is on a service that **repeats the request headers back** in its answer (it will see your gateway's domain). Choose **As a bearer token** and type a made-up key such as `made-up-key-for-testing-1234`. Save with the passkey and run it from the test box.
  - **Expected:** where the answer repeats the `Authorization` header, it reads `Bearer [key removed]`; the made-up key is on no page, in no Activity row and in no log line.
  - **If it fails:** the made-up key appears anywhere: report it, and do not store a real key until it is fixed.
  - Observed: ______________________________

- [ ] **15.9 Optional: Cloudflare refuses a private address**
  - **Do:** in a domain you control (not the gateway's own hostname or a name under it, which Pyramid refuses), add a **DNS only** record that points a name at a private address such as `10.0.0.1`. Make a reading tool for `https://` that name `/` and run it from the test box. Delete the record and the tool afterwards.
  - **Expected:** Cloudflare's refusal: an answer with status 530 (error 1016), or "The service could not be reached." Never an answer from a private machine. This is Cloudflare's protection, not Pyramid's code, and it cannot be tried locally.
  - **If it fails:** anything else answers: switch the tool off and report it.
  - Observed: ______________________________

When done, keep the tool, or click **Remove** (no passkey). The key of a removed tool stays stored until you use **Delete unused secrets** on **Provider apps**.

---

## 16. Accounts at other providers (S5a)

About twenty minutes, after the S5a deploy ([DEPLOY.md section 33](DEPLOY.md#33-updating-a-live-deployment-s5a-accounts-at-other-providers)), with `pnpm exec wrangler tail` open. Use an account of your own at a provider you already have (never a work account, and none created for this). No real provider has been contacted by the build or its tests, so what follows is what is **expected**.

- [ ] **16.1 One real iCloud email** (do this first)
  - **Do:** ask Claude to send a short email to your own address (it must be on your send allowlist).
  - **Expected:** reported as sent; it arrives; a copy is in Sent.
  - **If it fails:** if sending worked before the deploy, roll back and report it (DEPLOY.md section 33). If it already failed before the deploy and still fails, report the `code` and `reason` from the log.
  - Observed: ______________________________

- [ ] **16.2 Add your provider account**
  - **Do:** **Accounts**, **Add an account at another provider**, pick your provider (or **Other**), type a name, your address and an app password, tick **Mail** and, if the provider has them, **Calendar** and **Contacts**. **Review the new account**.
  - **Expected:** the check page lists every server and port under "The password you type will be sent to these servers, and to no other:", says what Claude may do, and says which mail filter applies or "No mail filter applies to this account: Claude will see all the mail it may read there. …". It asks for your passkey. Type the password once more and confirm.
  - Observed: ______________________________

- [ ] **16.3 Check the connection**
  - **Do:** on the account's page press **Check the connection**.
  - **Expected:** "Signed in" for incoming mail and outgoing mail; the folders with the role each plays (inbox, sent, drafts, trash, junk, archive); calendars and address books if you ticked them. If a role is missing, choose a folder for it (passkey). In `wrangler tail`: an `owner_action` line with `"decision":"provider-check"`. No email arrives anywhere and nothing changes at the provider.
  - **If it fails:** read the sentence on the page; correct the server, user name or password and check again. Do not press the button many times with a wrong password.
  - Observed: ______________________________

- [ ] **16.4 Claude reads it** (new conversation)
  - **Do:** ask Claude which accounts it has, then to search the new account for a recent message and open it.
  - **Expected:** the account is listed beside the others with its name and address; Claude does not know its server names; the message is read.
  - **If it fails:** wait a few minutes and try a new conversation; then check the account is **On**.
  - Observed: ______________________________

- [ ] **16.5 The mail filter applies to it**
  - **Do:** on **Mail filter**, add a block rule for a sender who has written to it, in the settings for all accounts. (The account follows those until you give it settings of its own with **Give this account its own settings**; from then on only its own rules apply to it.) Save (no passkey is needed to hide more). Ask Claude to search for that sender in this account.
  - **Expected:** no result, as if the message did not exist. Remove the rule afterwards (passkey).
  - **If it fails:** Claude shows the message: switch the account off and report it.
  - Observed: ______________________________

- [ ] **16.6 A send becomes a draft until you list the recipient**
  - **Do:** ask Claude to send a short email **from this account** to an address of yours that is **not** on your send allowlist.
  - **Expected:** a draft in the account's Drafts folder, not a sent message. Then add the address to the send allowlist on **Policy** (passkey; an account’s own send list only narrows that one, and an `OUTBOUND_ALLOWLIST` in the file must allow the address too), ask again, and it is sent; check Sent (if you see two copies, tick **The server itself saves a copy of sent mail** under **More**).
  - **If it fails:** it is sent to an address that is not listed: stop and report.
  - Observed: ______________________________

- [ ] **16.7 Switching off needs no passkey, switching on does**
  - **Do:** click **Switch off**, then **Save this change**. In a new conversation ask for the account. Then **Switch on**.
  - **Expected:** switching off says no passkey is needed, and the account is gone for Claude; switching on asks for your passkey and the account comes back.
  - Observed: ______________________________

- [ ] **16.8 Set iCloud's password on the panel, then take it back**
  - **Do:** make a new app-specific password at `account.apple.com` (do **not** revoke the old one). Open the iCloud card (**Change what Claude may do here**), type it under **App-specific password**, **Review the new password**, type it again and confirm with your passkey. Ask Claude to search your iCloud mail. Then click **Use the deployment’s password again** (passkey) and search once more.
  - **Expected:** first "In use now: the password stored on this panel."; iCloud mail reads; after taking it back "In use now: the deployment’s secret APPLE_APP_PASSWORD (set from the command line)." and it reads again. Never type your Apple Account password.
  - **If it fails:** take the panel's password back and report the error.
  - Observed: ______________________________

- [ ] **16.9 A Gmail address is refused**
  - **Do:** **Add an account at another provider**, **Other**, type `imap.gmail.com` and `smtp.gmail.com` as the servers and any password, and press **Review the new account**.
  - **Expected:** nothing is saved: the form comes back with "Incoming mail server: This service is reached in its own way: add a Google or Microsoft account under “Add an account” instead." No connection is made.
  - **If it fails:** the form is accepted: cancel on the check page and report it.
  - Observed: ______________________________

- [ ] **16.10 Optional: Cloudflare refuses a private address**
  - **Do:** as 15.9, but add an account with **Other** whose incoming server is a name in your own domain that points at a private address, with a made-up password, save it and press **Check the connection**. Remove the account and the record afterwards.
  - **Expected:** "The server could not be reached, …" or "The server did not answer in time." Never an answer from a private machine. This is Cloudflare's protection, not Pyramid's code.
  - Observed: ______________________________

When done, keep the account or click **Remove this account** (no passkey) and then the clean-up button, which deletes its stored password.

---

## 17. Settings download, restore and iCloud settings (S5b)

About fifteen minutes, after the S5b deploy ([DEPLOY.md section 34](DEPLOY.md#34-updating-a-live-deployment-s5b-settings-download-restore-and-icloud-settings-on-the-panel)), with `pnpm exec wrangler tail` open. What follows is what is **expected**.

- [ ] **17.1 Nothing changed for Claude**
  - **Do:** in a new conversation ask Claude to run `account_info`, search your mail for something recent and list this week's calendar events.
  - **Expected:** the same accounts, tools and time zone as before the deploy, and both reads work.
  - **If it fails:** stop and roll back (DEPLOY.md section 34).
  - Observed: ______________________________

- [ ] **17.2 Move the settings to the panel and check the connection**
  - **Do:** open **Settings** and click **Move these settings to the panel**, then confirm with your passkey. Open the iCloud card (**Change what Claude may do here**) and press **Check the connection**.
  - **Expected:** the confirm page asks for the passkey. Afterwards the Settings page says "Everything the config file supplies is on this panel already.", and the time zone and switches read as before. On the iCloud page your address and names say "Set on this panel.", and mail, sending, calendars and contacts each say "Signed in", with your folders, calendars and address books. No email arrives anywhere and nothing changes in iCloud.
  - **If it fails:** on the iCloud page press **Use the config file’s value again** and report the sentence shown.
  - Observed: ______________________________

- [ ] **17.3 One real email and one calendar read**
  - **Do:** ask Claude to send a short email to your own address (it must be on your send allowlist) and to list today's calendar events.
  - **Expected:** the email is reported as sent, arrives from your usual address and has a copy in Sent; the events are your own, at the right times.
  - **If it fails:** **Use the config file’s value again** on the iCloud page, try once more, and report the `code` and `reason` from the log.
  - Observed: ______________________________

- [ ] **17.4 A switch off, then on again**
  - **Do:** on **Settings**, **Switch off** next to **Change contacts**, then **Save this change**. In a new conversation ask Claude to add a note to a test contact. Then **Switch on**.
  - **Expected:** switching off asks for no passkey. In the new conversation `contacts_upsert` and `contacts_delete` are not in Claude's tool list (a call of one would be answered as an unknown tool, "not found", not `disabled`), so it has no way to change a contact; reading contacts still works. Switching on asks for your passkey, and a new conversation can change contacts again.
  - **If it fails:** Claude changes a contact while the switch is off: stop and report.
  - Observed: ______________________________

- [ ] **17.5 Download and look at the file**
  - **Do:** press **Download settings** and open `pyramid-settings-<date>.json` in a text editor.
  - **Expected:** your settings in readable form, and no password, app-specific password, client secret, web tool key or sign-in anywhere (unless you typed one as a fixed header, query or body value of a web tool). Keep the file private.
  - **If it fails:** you find a secret: stop, revoke it at its provider and report it.
  - Observed: ______________________________

- [ ] **17.6 Change something small, restore, then undo**
  - **Do:** on **Settings** change the time zone to another one (no passkey). Then under **Restore settings** choose the file from 17.5 and press **Check this file**. Read the page and press **Confirm with passkey and restore**. Then open **Changes** and **Undo** the restore.
  - **Expected:** the check page says "Made by this Pyramid, and not changed since.", "This replaces all your settings", under **What gets looser** "Nothing in this file lets Claude do more than it may now.", and under **Every changed setting** the time zone only. It asks for your passkey. Afterwards the time zone is the earlier one again, **Changes** has a line "Restore settings from a file made …", and Undo brings the other time zone back (no passkey, since only the time zone differs). Put your own time zone back when done.
  - **If it fails:** the page shows other changes you did not make: do not confirm, keep the file and report what it lists.
  - Observed: ______________________________

---

## Index of unverified items

| Item | What it is | Where it is checked | Fallback if it fails |
|---|---|---|---|
| U-1 | Claude lets you enter your own OAuth client | 3.2 | `OAUTH_CLIENT_MODE` = `"cimd"` (weaker; see 3.7) |
| U-2 | How Duet handles custom connectors (connecting, refresh, parallel calls, `isError`) | 7.1–7.5 | none; record the behaviour |
| U-3 | IMAP capabilities after login (MOVE/UIDPLUS) | 4.7 | moves return `unsupported` |
| U-4 | iCloud accepts the generated time-zone data | 5.2, 5.3 | constant `EMIT_TZID = false` (code) |
| U-5 | iCloud and devices accept the vCard lines | 6.2, 6.3 | none; record what is wrong |
| U-6 | Server-side TEXT and non-ASCII search | 4.5 | `unsupported`; use ASCII terms |
| U-7 | Anthropic connecting from other ranges (IPv6) | 3.3, 9.2 | `IP_ALLOWLIST_EXTRA` plus the WAF rule, or `IP_ALLOWLIST_MODE` = `"off"` |
| U-8 | The OAuth library's actual well-known paths | 1.1 | covered by automated tests |
| U-9 | Headers set by the OAuth library's consent helpers | 3.4 | covered by automated tests |
| U-10 | What `secrets.required` does at deploy | not used | avoided by design |
| U-11 | HTML-to-text formatter behaviour | 4.12 | per-tag formatter (code) |
| U-12 | The WebAuthn library on the Workers runtime | 2.1 | WebCrypto verification (code) |
| U-13 | MCP SDK result shapes | `pnpm run test:e2e` | escalate; never hand-patch |
| U-14 | iCloud reports calendar-sharing properties | 5.1, 5.5 | none since D4c-calendar: a code change (the earlier logic is in `test/oracle/calendar-caldav-head.ts`) |
| U-15 | Whether Claude sends `Origin`, and which callback it uses | 3.3, 3.4 | `OAUTH_EXTRA_REDIRECT_URI`, then rotate the client |
| U-16 | CardDAV first-sync speed on a large address book | 6.1 | retry; record |
| U-17 | App-specific password with or without hyphens | 4.0a | store it without hyphens |
| U-18 | IMAP login with the full address or the local part | 4.0a | `IMAP_USERNAME` = the local part |
| U-19 | Unattended or scheduled Duet runs (refresh without you; re-authorization needs you) | 7.6 | none; re-authorize when needed |
| U-20 | Which username CalDAV/CardDAV accept | 4.0b | `DAV_USERNAME` = your `@icloud.com` address |
| U-21 | Microsoft sign-in in your tenant (admin consent, user-consent policy) | 10.3 | an administrator approves the app (the refusal page shows the address) or registers one inside the organisation; otherwise not usable |
| U-22 | The permissions each provider reports after a sign-in, including a read-only one (and whether Microsoft lists earlier consent) | 10.3, 10.4 | sign in again; keep the app registration to the listed permissions |
| U-23 | Google Workspace app policy; the unverified-app click-through; refresh-token lifetime | 10.3, 10.9 | an administrator trusts the client ID; or a second, Internal Google app owned by the organisation |
| U-24 | Graph keyword search and the message-size property | 10.5 | record; messages are still readable |
| U-25 | Refresh-token lifetime and tenant session policies (Microsoft rotation on use) | 10.9 | sign in again when `relink_required` appears |
| U-26 | Provider throttling | 10.5, 10.7 | `rate_limited`; retry later |
| U-27 | Microsoft behaviour the documentation does not state for personal (Outlook.com) mailboxes: the `archive` folder, message ids after a move, the Sent copy's timing | 10.6, 10.7 | choose Trash for removed mail; record |
| U-28 | A real send through each provider: the Bcc delivered and hidden, the Sent copy filed, a Gmail reply joining its thread, a reply to Outlook joining its conversation | 10.7 | record; switch the account's Send off if it misbehaves |
| U-29 | Cloudflare's connections and certificate checks to a real mail server; iCloud accepting the changed encryption step; a real provider's folders, sent copy, calendar and contacts discovery | 16.1–16.4, 16.8 | record; switch the account off, or roll back for iCloud |

**When you are done:** keep this file with your observed results. Any failed gate or security check (2.3, 2.6, 3.5, 3.7, 4.10, 4.14, 5.4, 5.5, 6.3, 6.4, 8.2, 8.3, 10.4, 10.7, 10.8, 10.11, 14.3, 14.6, 16.5, 16.6, 16.9, 17.1, 17.4, 17.5) is a stop-and-report condition. Fix the cause, or switch off the affected capability family, before relying on the bridge.
