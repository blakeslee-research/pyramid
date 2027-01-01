# Deployment guide

This guide takes you from nothing to a working connector, in order. Follow it top to bottom the first time. Every place where a mistake would **weaken security** is marked with ⚠️.

Placeholders used throughout. Replace them with your own values:

| Placeholder | Meaning |
|---|---|
| `mcp.example.com` | your bridge hostname |
| `you@icloud.com` | your iCloud Mail address |
| `you@example.com` | the email address you sign in to your Apple Account with (it may be a non-iCloud address) |
| `REPLACE_ME` | the literal placeholder in the shipped `wrangler.jsonc`; every one must be replaced |

Commands use `pnpm exec wrangler …` because Wrangler is a project dependency. Project scripts are run as `pnpm run <script>`; do not write `pnpm deploy`, which is a different, built-in pnpm command.

> ⚠️ **Before you start: the agent-exfiltration warning.** Any other internet-capable tool or connector that is active in the same agent session as this bridge can carry data read through the bridge out of your control. The bridge cannot prevent that. Read [SECURITY.md](SECURITY.md) and decide in step 4 which read capabilities you actually want.

Contents: 1 Prerequisites · 2 Get the code · 3 Cloudflare resources · 4 Capabilities and the allowlist · 5 Configure `wrangler.jsonc` · 6 Secrets · 7 Check and deploy · 8 Check the domain · 9 Optional firewall rule · 10 Enroll passkeys · 11 Create the OAuth client · 12 Arm and add the connector · 13 Verify from Claude and Duet · 14 Work mail accounts (Google and Microsoft) · 15 Updating a live deployment: D4c-0 (the request checker, observing) · 16 Updating a live deployment: D4c-0a (the etag fix) · 17 Updating a live deployment: D4c-0b (remove storage) · 18 Updating a live deployment: D4c-0c (remove) · 19 Updating a live deployment: D4c-mail-1 (realm) · 20 Updating a live deployment: D4c-mail-2 (iCloud mail category) · 21 Updating a live deployment: D4c-mail-3 (linked mail, enforcing) · 22 Updating a live deployment: D4c-mail-4 (unsubscribe and message bodies) · 23 Updating a live deployment: D4c-calendar (calendar category, enforcing) · 24 Updating a live deployment: D4c-contacts (contacts category, enforcing) · 25 Updating a live deployment: D6a (storage and kit) · 26 Updating a live deployment: D6b (the tool surface) · 27 Updating a live deployment: D6c (clean-up) · 28 Updating a live deployment: S1a (storage, and the four-page owner panel) · 29 Updating a live deployment: S2 (Google and Microsoft accounts, and a panel that manages things) · 30 Updating a live deployment: S3 (the Tools page: rename, hide and preset tools) · 31 Updating a live deployment: F1 (the mail filter) · 32 Updating a live deployment: S4 (web tools) · 33 Updating a live deployment: S5a (accounts at other providers) · 34 Updating a live deployment: S5b (settings download, restore and iCloud settings on the panel) · Security checklist

---

## 1. Prerequisites

| Item | Notes |
|---|---|
| Cloudflare account on the **Workers Paid** plan | Required by the design. |
| A domain whose DNS zone is **on Cloudflare** | The bridge runs on a custom domain such as `mcp.example.com`. `workers.dev` and preview URLs are disabled on purpose. |
| Node.js **22 or 24 LTS** | These include corepack (on macOS, for example, `brew install node@22`, or use the official installer). `package.json` sets `engines.node` to `>=22`, and `.npmrc` sets `engine-strict`. Node 25 and newer no longer ship corepack (and Homebrew's default `node` formula is that new): install it first with `npm install -g corepack`. |
| **pnpm 10.34.9** | Pinned in the `packageManager` field. Enable it with `corepack enable` (see the Node.js row if `corepack` is not found). |
| `openssl`, `bash`, `curl` | To generate the setup token, and for the boot check in step 7. |
| An **Apple Account with two-factor authentication** | Needed to create an app-specific password. |
| **iCloud Mail turned on** | See below. Without an `@icloud.com` address the mail tools cannot work. |
| A **Claude plan with custom connectors** | The connector is added on your Claude account; Claude Duet uses the connectors on your account. |
| Two passkey authenticators | Each must create **discoverable** passkeys (also called resident keys) with **user verification** (biometric or PIN): for example Touch ID or Face ID with iCloud Keychain, Windows Hello, Android, or a FIDO2 security key with a PIN. Some older security keys cannot store discoverable passkeys; they cannot be enrolled. |

### Your iCloud addresses

The bridge needs two addresses from you. They may be the same.

1. **Your iCloud Mail address (`you@icloud.com`).** iCloud Mail must be turned on for your Apple Account. If it is not, turn it on from an Apple device: on iPhone or iPad, **Settings → [your name] → iCloud → iCloud Mail**; on a Mac, **System Settings → [your name] → iCloud → iCloud Mail**. Turning it on for the first time asks you to choose an `@icloud.com` address. To see the address you already have, look in the same place, or sign in at `https://www.icloud.com/mail` and open the Mail settings. (Apple's menus change between versions; look for "iCloud Mail".) An older account may use `@me.com` or `@mac.com`; those work too.
2. **Your Apple Account email (`you@example.com`).** This is the address you type when you sign in to Apple, at `https://account.apple.com` for example. It may be a Gmail or other non-Apple address, or it may be your `@icloud.com` address. If your Apple Account signs in with a phone number rather than an email, use your `@icloud.com` address here and check it in the live test (item 4.0b); this case is unverified.

## 2. Get the code, install dependencies and log in to Cloudflare

You have this repository as a working directory. It contains one initial commit, and the build process left the rest of the tree uncommitted; nothing here assumes a published copy. Before you change anything, consider committing the tree to a private repository of your own so that you can see your configuration changes. Then, in the repository directory:

```bash
corepack enable
pnpm install --frozen-lockfile
```

⚠️ Always install with `--frozen-lockfile`. All dependencies are pinned to exact versions and `pnpm-lock.yaml` pins everything else; this is a supply-chain control (SEC-37). Build scripts are allowed only for `esbuild` and `workerd` (`pnpm-workspace.yaml`). Do not loosen the pins or add other build-script exceptions.

Check the code before you touch any configuration:

```bash
pnpm run typecheck && pnpm test && pnpm run test:e2e
```

Then log in to Cloudflare. This needs the dependencies installed above, because Wrangler is one of them:

```bash
pnpm exec wrangler login
```

## 3. Create the Cloudflare resources and bindings

The Worker uses these bindings; two need action from you.

| Binding | What it is | Action |
|---|---|---|
| `OAUTH_KV` | KV namespace for the OAuth provider's storage | **Create it** (below). The binding name must be exactly `OAUTH_KV`. |
| `STATE` | Durable Object `BridgeState` (SQLite) | Nothing to create. Migration `v1` in `wrangler.jsonc` creates it on the first deploy. Do not rename the class or edit the migration tag. |
| `AI` | Workers AI, used only by the mail filter's optional AI check (since F1, [section 31](#31-updating-a-live-deployment-f1-the-mail-filter)) | Nothing to create. It is the one line `"ai": { "binding": "AI" },` in `wrangler.jsonc`. |
| `RL_MCP`, `RL_AUTH` | Rate-limit bindings: `/mcp` 120 requests per 60 s per budget; everything else 30 per 60 s per client address group | **Check that the `namespace_id`s are unique** in your account (below). |

Create the KV namespace:

```bash
pnpm exec wrangler kv namespace create OAUTH_KV
```

Wrangler prints an `id`. Put it in `wrangler.jsonc` in place of `REPLACE_ME`:

```jsonc
"kv_namespaces": [{ "binding": "OAUTH_KV", "id": "<the id Wrangler printed>" }],
```

Rate-limit namespace ids must be unique within your Cloudflare account. The shipped file uses `"41001"` and `"41002"`. If other Workers on this account already use rate-limit bindings with these ids, pick different numbers:

```jsonc
"ratelimits": [
  { "name": "RL_MCP",  "namespace_id": "41001", "simple": { "limit": 120, "period": 60 } },
  { "name": "RL_AUTH", "namespace_id": "41002", "simple": { "limit": 30,  "period": 60 } }
],
```

⚠️ If a rate-limit binding is missing, the bridge keeps working without that limit and reports the configuration problem `ratelimit_binding_missing` (in `account_info` and on the owner page). Do not ignore it.

## 4. Choose capabilities and the allowlist

Decide the capability switches **before the first deploy**. They go into `wrangler.jsonc` in step 5; no tool can change them. That is deliberate: an injected agent must not be able to widen its own permissions. Since S5b ([section 34](#34-updating-a-live-deployment-s5b-settings-download-restore-and-icloud-settings-on-the-panel)) the owner panel's **Settings** page can also switch each kind off, or on (with your passkey) where the file says `true` or has no line. **A value in the file other than `"true"` always wins over the panel.** The **send allowlist, the writable shared calendars and the daily limits** are different since S2 ([section 29](#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things)): you set them on the owner panel's **Policy** page after the first connection (adding to a list or raising a limit asks for your passkey). The deployment file can still hold them as an upper limit.

### Capability switches

There is one switch per capability family. A switch is on only when its value is exactly the string `"true"`. Anything else, including a missing or misspelled variable, means **off**. Tools of an off family are not listed to the agent at all.

| Variable | Enables | Tools |
|---|---|---|
| `CAP_MAIL_READ` | reading mail | `mail_list_folders`, `mail_search`, `mail_get`, `mail_get_attachment` |
| `CAP_MAIL_WRITE` | flagging, moving, moving to Trash, drafting | `mail_update`, `mail_draft` |
| `CAP_MAIL_SEND` | sending mail (allowlisted recipients only; others become drafts) | `mail_send` |
| `CAP_CALENDAR_READ` | reading calendars | `calendar_list_calendars`, `calendar_list_events`, `calendar_get_event` |
| `CAP_CALENDAR_WRITE` | creating, changing, deleting, responding | `calendar_create_event`, `calendar_update_event`, `calendar_delete_event`, `calendar_respond` |
| `CAP_CONTACTS_READ` | reading contacts | `contacts_search`, `contacts_get` |
| `CAP_CONTACTS_WRITE` | creating, changing, deleting | `contacts_upsert`, `contacts_delete` |

`account_info` is always available. A write family does not need its read switch. `mail_send` saves its fallback drafts itself, so it does not need `CAP_MAIL_WRITE`. A family also needs its prerequisites, otherwise it stays off: a valid `MAIL_ADDRESS` and `APPLE_APP_PASSWORD` for mail; a valid `DAV_USERNAME` and `APPLE_APP_PASSWORD` for calendar and contacts.

The three `CAP_MAIL_*` switches are also the **ceilings for the Google and Microsoft mail accounts** you add on the panel in section 29: an account can read only if `CAP_MAIL_READ` is on, and write or send only if `CAP_MAIL_WRITE` or `CAP_MAIL_SEND` is. Each account's own switches on the panel can only narrow them.

The shipped file turns all seven on. That is a convenience default, not a recommendation: **turn on only what you will use.** Every enabled read family is something a manipulated agent can read and, through another tool, leak (see the warning at the top). Every enabled write family is something it can change within the gates described in [SECURITY.md](SECURITY.md), and with no daily cap on how much unless you set one (below).

### The recipient allowlist

The allowlist is a list of exact email addresses (case-insensitive), kept on the owner panel's **Policy** page ("Who Claude may send email to"). The rules:

- `mail_send` delivers directly only if **every** To, Cc and Bcc address is on the list. Otherwise the message is saved as a draft for you to review and send from your mail client. This holds for every account, iCloud, Google and Microsoft alike.
- Calendar invitations follow the same list: attendees are written only if all of them are allowlisted; otherwise the event is created without attendees.
- **A new deployment's list is empty, which means nobody**: every email the agent writes becomes a draft. Add addresses (on the Policy page, with your passkey) only for recipients the agent may email directly. An account can also have its own, narrower list: an email then goes only to people on both lists.
- Exact addresses only: no wildcards, no domains. The list is never derived from your contacts, and no tool can edit it.
- **Optional deployment ceiling:** the variable `OUTBOUND_ALLOWLIST` (a comma-separated list) is no longer in the shipped file. If you add it, it limits the panel's list: an address counts only if it is on both. A variable that is present and empty means nobody, whatever the panel holds. One invalid entry makes the **whole** variable's list empty (drafts only) and reports `allowlist_invalid`; this includes an empty entry, so a **trailing comma** (`"a@example.org,"`) or a doubled comma invalidates it. Before S2, removing the variable made the list your `MAIL_ADDRESS`; it no longer does.

⚠️ Add only addresses you control or fully trust, and whose mailbox cannot automatically forward or publish mail elsewhere. An allowlisted address is, by definition, somewhere a manipulated agent may send your data. Do not add mailing lists, shared inboxes or addresses with auto-forwarding rules.

### Shared calendars

Leave the list empty unless you need it. Writes to shared, published or subscribed calendars are refused by default (a write there can notify other people). To allow one, add its calendar id (it starts with `k1.`) exactly as `calendar_list_calendars` returns it, on the Policy page under "Shared calendars Claude may change" (passkey). You learn the id only after the first connection, so the normal path is: connect, list calendars, then add the id on the panel. Like the allowlist, `CALENDAR_WRITE_SHARED` is optional in the deployment file and, if present, acts as a ceiling (present and empty means none).

### Daily limits (optional; none are set)

**A new deployment sets no daily caps on what the agent may do**, because the owner chose that. The bridge then does not bound how many messages, events or contacts a manipulated agent can send, draft, change, move to Trash or delete in a day. The other gates still apply: only allowlisted recipients get mail directly, mail is never permanently deleted by the bridge, and overwritten or deleted events and contacts are backed up first. See [SECURITY.md](SECURITY.md#7-residual-risks) for what is and is not bounded.

You set the limits on the panel: the **Policy** page for limits that count across all accounts, and an account's own page for limits of that account (raising a limit asks for your passkey, lowering one does not). Each cap is also available as an optional variable (the table in step 5 lists all seven), which acts as a ceiling: **the lower of the panel's limit and the file's wins**.

- absent or `""` (variable), or an empty box (panel): no cap (usage is still counted and shown in `account_info` and on the Accounts page);
- a whole number in the range: that many per UTC day (`0` = none allowed);
- anything else in the variable (a sign, a fraction, text, a number above the range): a configuration problem (`limit_..._per_day_invalid`) is reported, and that action is refused until you fix it.

If you want a bound on the damage a manipulated agent could do in one day, consider at least the limit on messages moved to Trash (iCloud empties Trash after about 30 days, so mail moved there and not noticed becomes permanent) and the limit on deletes. Set them on the Policy page, or, to keep them in the file, add the lines to `vars` in step 5:

```jsonc
"LIMIT_MAIL_TRASH_PER_DAY": "50",
"LIMIT_DELETES_PER_DAY": "10",
```

## 5. Configure `wrangler.jsonc`

Open `wrangler.jsonc` and change the things below; leave everything else as shipped.

⚠️ **Replace every `REPLACE_ME`.** There are five: the route pattern, the KV namespace id (step 3), `PUBLIC_HOSTNAME`, `MAIL_ADDRESS` and `DAV_USERNAME`. Each one fails closed if left in place: `PUBLIC_HOSTNAME` makes every request answer 503, `MAIL_ADDRESS` turns the mail families off (`mail_address_invalid`), and `DAV_USERNAME` turns calendar and contacts off (`dav_user_missing`). The file's comment says Wrangler refuses to deploy with the placeholder route or KV id; that has not been verified with a real deploy.

**Route and domain.** Set the custom-domain route to your hostname:

```jsonc
"routes": [{ "pattern": "mcp.example.com", "custom_domain": true }],
```

**Keep these exactly as they are** ⚠️:

```jsonc
"workers_dev": false,
"preview_urls": false,
```

Each extra public URL for the Worker would be another way into the bridge that bypasses your custom domain, the Host pin and the optional firewall rule. Do not enable either.

Also leave `compatibility_date`, `compatibility_flags`, `limits`, `observability` (including `"invocation_logs": false`, which stops the platform from logging request headers), `durable_objects`, `ai`, `migrations` and `triggers` as shipped. The daily cron (`17 3 * * *`) runs the maintenance purge.

**Variables.** The `vars` block as shipped, with the placeholders filled in for this example:

```jsonc
"vars": {
  "PUBLIC_HOSTNAME": "mcp.example.com",
  "MAIL_ADDRESS": "you@icloud.com",
  "IMAP_USERNAME": "",
  "DAV_USERNAME": "you@example.com",
  "OWNER_TIMEZONE": "America/Los_Angeles",
  "CAP_MAIL_READ": "true",
  "CAP_MAIL_WRITE": "true",
  "CAP_MAIL_SEND": "true",
  "CAP_CALENDAR_READ": "true",
  "CAP_CALENDAR_WRITE": "true",
  "CAP_CONTACTS_READ": "true",
  "CAP_CONTACTS_WRITE": "true",
  "OAUTH_CLIENT_MODE": "own",
  "OAUTH_EXTRA_REDIRECT_URI": "",
  "IP_ALLOWLIST_MODE": "enforce",
  "IP_ALLOWLIST_EXTRA": "",
  "IMAP_MAX_CONNECTIONS": "2",
  "MAILBOX_OVERRIDES": "",
  "PANEL_SETTINGS": "on",
  "BRIDGE_DISABLED": "false"
}
```

Set `OWNER_TIMEZONE` to your own zone and the `CAP_*` values according to step 4. The file sets no `OUTBOUND_ALLOWLIST`, `CALENDAR_WRITE_SHARED` or `LIMIT_*_PER_DAY` variables: since S2 the send allowlist, the writable shared calendars and the daily caps are set on the owner panel's Policy page (step 4; the table below lists the variables you may still add as ceilings).

Since S5b the address, the sign-in names, the folder names, the mail connections, the time zone and the seven `CAP_*` switches can also be set on the owner panel ([section 34](#34-updating-a-live-deployment-s5b-settings-download-restore-and-icloud-settings-on-the-panel)). The panel's value then counts, except that a `CAP_*` line that is not `"true"` always wins. Keep the lines here anyway: they are the fall-back for a rollback and for `PANEL_SETTINGS` = `"off"`.

An empty string counts as "not set" for every variable except the two optional ceilings `OUTBOUND_ALLOWLIST` and `CALENDAR_WRITE_SHARED`, where a variable that is **present, even empty,** means "nobody" or "none". Every configuration problem is reported as a code, never the value, in `account_info` and on the owner page.

### The variables

| Variable | Default | What to put in it |
|---|---|---|
| `PUBLIC_HOSTNAME` | required | Your bridge hostname, **lowercase**, no scheme, no path: `mcp.example.com`. It must equal the route pattern. The connector URL becomes `https://<hostname>/mcp`. The hostname is also the passkeys' **relying-party ID**, so passkeys are bound to it. Missing or invalid → every request returns 503 (`hostname_invalid`). Requests whose `Host` differs get 404. ⚠️ Do not change it after enrolling passkeys; they would stop working and you would have to recover ([OPERATIONS.md](OPERATIONS.md#passkey-loss-recovery)). |
| `MAIL_ADDRESS` | none | Your iCloud Mail address (`you@icloud.com`). Used as the From address, the SMTP login, the default IMAP login, and to recognise you in invitations. Missing or invalid → mail families off (`mail_address_invalid`). |
| `IMAP_USERNAME` | `MAIL_ADDRESS` | The IMAP login. Leave it empty to use the full address. If IMAP login fails with the full address, set it to the **part before the @** (`you`). Unverified which form iCloud needs; see [LIVE-TEST.md](LIVE-TEST.md) item 4.0a. Invalid → mail families off (`imap_user_invalid`). |
| `DAV_USERNAME` | none | Your **Apple Account email** (`you@example.com`), for CalDAV and CardDAV. It must be an email address. Missing or invalid → calendar and contacts off (`dav_user_missing`). |
| `OWNER_TIMEZONE` | `UTC` | An IANA time zone (`Europe/Berlin`, `America/New_York`) used for times given without a zone. An invalid name falls back to `UTC` and reports `timezone_invalid`. |
| `OUTBOUND_ALLOWLIST` | not in the file (the panel's list applies) | Optional **ceiling** over the panel's send allowlist; see step 4. Present and empty = nobody. |
| `PANEL_SETTINGS` | `"on"` | `"off"` is the break-glass switch: the settings stored on the panel are ignored and only deployment values apply, **except the mail filter, which keeps applying** ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)). Any other value applies the stored settings and reports `panel_settings_invalid`. |
| `CAP_MAIL_READ`, `CAP_MAIL_WRITE`, `CAP_MAIL_SEND`, `CAP_CALENDAR_READ`, `CAP_CALENDAR_WRITE`, `CAP_CONTACTS_READ`, `CAP_CONTACTS_WRITE` | off | `"true"` or off. See step 4. |
| `CALENDAR_WRITE_SHARED` | not in the file (the panel's list applies) | Optional **ceiling** over the panel's writable shared calendars: comma-separated calendar ids. Present and empty = none. Entries that do not look like a calendar id are ignored (`calendar_write_shared_invalid`). |
| `OAUTH_CLIENT_MODE` | `own` | `own` = one pre-registered confidential client with an id and secret (recommended). `cimd` = fallback if Claude does not let you enter your own OAuth client (step 12). Unknown value → `own`. |
| `OAUTH_EXTRA_REDIRECT_URI` | none | A third exact OAuth callback URI, only if the live test shows Claude using one other than the two registered by default (`https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`). It must start with `https://claude.ai/` or `https://claude.com/` and have no query or fragment; otherwise it is ignored (`extra_redirect_invalid`). ⚠️ A client keeps the callback URIs it was created with, so after changing this you must **rotate the OAuth client** and re-add the connector with the new id and secret. The owner page warns you while the two differ. |
| `IP_ALLOWLIST_MODE` | `enforce` | The in-Worker allowlist of Anthropic IP ranges on `/mcp` and `/token`. Anything other than exactly `"off"` enforces. ⚠️ Leave it on `enforce`. |
| `IP_ALLOWLIST_EXTRA` | none | Extra IPv4 or IPv6 CIDRs added to the built-in `160.79.104.0/21` and `153.61.208.0/20`. Invalid entries are ignored (`ip_extra_invalid`). Needed only if Claude connects from other ranges (step 9). |
| `LIMIT_SEND_PER_DAY` | none (optional, 0–500) | Optional cap on direct sends per UTC day; beyond it, mail becomes a draft. |
| `LIMIT_DRAFTS_PER_DAY` | none (optional, 0–1000) | Optional cap on drafts per UTC day, including the drafts `mail_send` saves instead of sending. |
| `LIMIT_MAIL_UPDATES_PER_DAY` | none (optional, 0–5000) | Optional cap on messages changed by `mail_update` per UTC day. |
| `LIMIT_MAIL_TRASH_PER_DAY` | none (optional, 0–500) | Optional cap on messages moved to Trash per UTC day (also counted in the previous limit). iCloud empties Trash after about 30 days, so this is the cap that bounds how much mail an agent can make permanently disappear. |
| `LIMIT_CALENDAR_WRITES_PER_DAY` | none (optional, 0–1000) | Optional cap on calendar creates, updates, deletes and responses. |
| `LIMIT_CONTACT_WRITES_PER_DAY` | none (optional, 0–1000) | Optional cap on contact upserts and deletes. |
| `LIMIT_DELETES_PER_DAY` | none (optional, 0–100) | Optional cap on `contacts_delete` plus `calendar_delete_event` with scope `all` (these also count toward their family's limit). |
| `IMAP_MAX_CONNECTIONS` | 2 (1–3) | Concurrent IMAP sessions. Apple allows only about five per account. |
| `MAILBOX_OVERRIDES` | none | JSON mapping roles to exact folder names, only if folders are not recognised: `{"sent":"Sent Messages","trash":"Deleted Messages"}`. Roles: `inbox`, `sent`, `drafts`, `trash`, `junk`, `archive`. Invalid JSON or an unknown role → the whole value is ignored (`mailbox_overrides_invalid`). |
| `BRIDGE_DISABLED` | `false` | The hard kill switch ([OPERATIONS.md](OPERATIONS.md#kill-switches)). The bridge serves the agent only when this is absent, empty or `false` (any case). `"true"` disables it. ⚠️ **Any other value** (`"1"`, `"yes"`, a typo) **also disables it** and reports `bridge_disabled_invalid`. Keep `"false"` for normal operation. |

The `LIMIT_*_PER_DAY` variables are all optional. Absent, `""` or only spaces means **no cap**. A whole number of digits (no sign, fraction or exponent) from 0 up to the maximum shown is the cap (`0` = none allowed). Anything else, including a number above the maximum, fails closed: the cap counts as `0` (that action is refused; for sends, every message becomes a draft) and the configuration problem `limit_<name>_per_day_invalid` (for example `limit_mail_trash_per_day_invalid`) is shown in `account_info` and on the owner page. Usage is counted and shown whether or not a cap is set. Caps in the file are changed only by editing `wrangler.jsonc` and deploying; the panel's own limits (Policy page) are separate, and the lower of the two always wins. `IMAP_MAX_CONNECTIONS` is different: a value that is not a whole number falls back to the default, and out-of-range values are clamped.

### The two iCloud usernames

iCloud uses **different login names for different protocols**, and the bridge has a variable for each:

| Protocol | Variable | What goes in it |
|---|---|---|
| Mail, reading (IMAP) | `IMAP_USERNAME` | Empty (= your full iCloud Mail address), or the part before the @ if the full address is refused. |
| Mail, sending (SMTP) | `MAIL_ADDRESS` | Your full iCloud Mail address (`you@icloud.com`). |
| Calendar and contacts (CalDAV, CardDAV) | `DAV_USERNAME` | Your **Apple Account email** (`you@example.com`), the address you sign in to Apple with. |

The same app-specific password is used for all three. If your Apple Account email *is* your iCloud address, `MAIL_ADDRESS` and `DAV_USERNAME` are the same. If mail works but calendar and contacts return `upstream_auth_failed` (or the other way round), a wrong username variable is the first thing to check.

The `@me.com` and `@mac.com` forms of an `@icloud.com` address are recognised as you automatically (for invitations); there is no variable for other aliases. Since S5b you can add up to 5 further addresses of your own on the iCloud page; they too count only in invitations.

### Do not put secrets here

⚠️ Everything under `vars` is plain text in the file and visible in the Cloudflare dashboard. **Never** put `APPLE_APP_PASSWORD` or `SETUP_TOKEN` in `wrangler.jsonc`, in a `.env` or `.dev.vars` file, or on a command line. They go in only through `wrangler secret put` (next step).

## 6. Secrets

There are two secrets for iCloud, and a third, optional one if you add Google or Microsoft mail accounts (6.3). You type both into **your own terminal**. ⚠️ Never paste either into a chat, an issue, a commit, or any session with an AI agent, including an AI coding assistant that is helping you deploy. The whole premise of this project is that no agent ever holds your iCloud credentials. If a secret ends up somewhere it should not, treat it as compromised: revoke the app-specific password at `account.apple.com` and create a new one, or generate a new setup token.

### 6.1 The Apple app-specific password

An app-specific password lets one application use your mail, calendar and contacts without your Apple Account password, and it can be revoked on its own.

1. Sign in at `https://account.apple.com` with your Apple Account. Two-factor authentication must be on.
2. Open **Sign-In and Security** → **App-Specific Passwords** and choose to generate a new one. (Apple renames these menus from time to time; look for "app-specific passwords".)
3. Give it a name you will recognise, such as `icloud-mcp-bridge`, so you can revoke exactly this one later.
4. Apple shows the password once, in the form `xxxx-xxxx-xxxx-xxxx`. Keep that window open until step 5, and also store the password in your password manager.
5. Store it as a Worker secret:

   ```bash
   pnpm exec wrangler secret put APPLE_APP_PASSWORD
   ```

   Paste the password at the prompt and press Enter.

Enter the password exactly as Apple shows it, with the hyphens. Whether iCloud also needs it without hyphens has not been verified. If the first call fails with `upstream_auth_failed` and the usernames are right, store it again without hyphens (see [LIVE-TEST.md](LIVE-TEST.md) item 4.0a, and do not retry more than twice: three failures in a row pause iCloud access until you fix the password).

Without this secret, all Apple families are off (`password_missing`). (Since S5a, [section 33](#33-updating-a-live-deployment-s5a-accounts-at-other-providers), you can also set the app-specific password on the owner panel, which then wins over this secret.)

> **Important:** if you ever change your Apple Account password, Apple revokes **all** app-specific passwords at once. The bridge then stops working until you create a new one and update the secret (see [OPERATIONS.md](OPERATIONS.md#when-the-apple-account-password-changes)).

### 6.2 The setup token

The setup token authorizes the one-time passkey enrollment. The bridge accepts only a **strong** token: at least 32 characters, at least 6 different characters, no single character filling half of it, not a repetition of a shorter block, and not mostly a run like `abcd…` or `1234…`. A weak token is treated as **no token** (enrollment stays closed) and is reported as `setup_token_weak`. Generate one at random:

```bash
openssl rand -base64 36
pnpm exec wrangler secret put SETUP_TOKEN
```

Paste the printed value (48 characters) at the prompt. (`openssl rand -hex 24` works too.) Keep the value in your password manager until you finish step 10; you will type it into the setup page.

If Wrangler says the Worker does not exist yet and offers to create it, accept: that is how the secret is attached before the first deploy. Deploying first and setting the secrets afterwards is also safe, because everything fails closed until the secrets exist.

### 6.3 Optional: the sealing key for Google and Microsoft accounts

(Since S4 and S5a the same key also seals web tool keys and the passwords of accounts at other providers, and of iCloud when you set it on the panel.)

Needed only when you add Google or Microsoft mail accounts on the owner panel ([section 29](#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things)), and **required** then: no provider app or sign-in can be stored without it (section 29 says what the panel shows while it is missing). `LINKED_TOKEN_KEY` seals what the panel stores: the apps' client secrets and each account's sign-in. It is a strong random value, like the setup token, and you can set it any time before you enter your first app on the panel:

```bash
openssl rand -base64 36
pnpm exec wrangler secret put LINKED_TOKEN_KEY
```

Keep it set and keep a copy in your password manager. Changing or deleting it makes everything stored under it unreadable (nothing leaks): you then re-enter the client secrets and sign in again. Without it, the panel cannot store a client secret and the configuration problem `linked_token_key_missing` is reported once an account exists. The client secrets themselves are **not** Worker secrets: you type them into the panel, never into the terminal.

## 7. Check and deploy

First check that the Worker starts on the real Workers runtime. This is the only check that catches startup-time failures, which the other tests cannot see:

```bash
pnpm run test:boot
```

It starts the Worker locally with `wrangler dev`, using a temporary copy of the configuration with test values, makes a few requests with `curl`, and stops it again. It needs no connection to iCloud. Optionally, also check that the bundle builds with your configuration:

```bash
pnpm exec wrangler deploy --dry-run --outdir dist
```

The dry run writes `dist/` and `.wrangler/` into the project folder; both are ignored by git and can be deleted.

**The `disallow_importable_env` flag.** `wrangler.jsonc` lists the compatibility flag `disallow_importable_env` (with `nodejs_compat_do_not_populate_process_env`). It stops Worker code importing `env` from `cloudflare:workers` and keeps `process.env` empty, so secrets can only be reached through the `env` object the runtime hands to each request ([Cloudflare compatibility flags](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#disallowing-importable-environment)). Leave it in place; `test/security/config.test.ts` fails if it is removed.

The Cloudflare vitest plugin cannot start under that flag (its own runtime imports `env`). So `pnpm test` and `pnpm test:e2e` run on a **derived copy** of `wrangler.jsonc` that differs from it only in that flag (and an absolute `main`). It is generated by `test/tools/wrangler-test-config.ts` into `node_modules/.cache/pyramid-test/` each time a test run starts, and the generator refuses to run if the real file lacks the flag or lists it twice. Everything else reads the real `wrangler.jsonc`: `wrangler deploy` and its dry run, `pnpm run test:boot`, `pnpm test:rehearsal`, `pnpm check:config` and `pnpm run deploy:checked`. Because no unit or e2e test runs under the flag, the boot check (`pnpm run test:boot`, which `deploy:checked` runs before every deploy) is the check that exercises the real flags: a Worker that cannot start under them fails there, before anything is deployed.

Then deploy:

```bash
pnpm exec wrangler deploy
```

(`pnpm run deploy` does the same.) On the first deploy Wrangler creates the Durable Object (migration `v1`) and attaches the custom domain, creating its DNS record and certificate in your zone. If the deploy complains about the hostname, check that the zone is on Cloudflare in the same account and that no conflicting DNS record already exists for that exact hostname.

### Checked deploy (`pnpm run deploy:checked`)

Instead of typing the sequence of checks and the deploy by hand, run it from a checkout of the branch with everything committed:

```bash
pnpm run deploy:checked                 # checks, live state, confirmation, deploy, verification list
pnpm run deploy:checked --checks-only   # the checks only; nothing is deployed and Cloudflare is not contacted
```

It refuses to start if the working tree is not clean. It then runs, stopping at the first failure: `pnpm install --frozen-lockfile`, `pnpm typecheck`, `pnpm test`, `pnpm test:e2e`, `pnpm check:config`, `pnpm run test:boot`, `pnpm test:rehearsal` and `wrangler deploy --dry-run`. `pnpm test` is accepted with exactly two failures, the placeholder checks in `test/security/config.test.ts` that fail because `wrangler.jsonc` holds your real values; any other failing test, failing file or incomplete run stops it. It then shows `wrangler deployments status` and `list`, takes the live version id (the rollback target) from wrangler's JSON output (if it cannot read it with confidence it prints the raw output and asks you to type the id, never guessing), records the UTC time, lists what only you can do before deploying, and asks you to type `deploy`. Then it runs `wrangler deploy --durable-objects-code-update-mode immediate`, shows the status again and prints the verification steps and the exact rollback command with the recorded version id filled in.

Flags (after the script name): `--checks-only`; `--yes` (skip typing `deploy`; without it, standard input must be a terminal); `--skip-boot`; `--skip-rehearsal`; `--help`. Skipping a check is printed in the summary.

The log (command output included) is written to `.wrangler/deploy-logs/deploy-checked-<UTC time>.log`, which git ignores. It contains no secrets.

The script never rolls back by itself. A rollback stays your decision and **one step only**, as described below. It does not replace the human checks after a deploy: sign in with a passkey first, then the storage-schema line, the account information, a mail search, a test draft and the logs. If the deploy command fails, the script says the deploy may have happened: check `wrangler deployments status` and sign in before doing anything else.

### Rolling back

Before every deploy after the first, note the version that is live now:

```bash
pnpm exec wrangler deployments list
```

The newest entry's version id is the one to return to. If the new deploy misbehaves, roll back to it, and ask for the Durable Object's code to be replaced at once:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

`wrangler.jsonc` asks for immediate Durable Object code updates, and wrangler 4.160 reads the code-update strategy from it when run in the repo, but pass the flag anyway so the rollback does not depend on the current file. Without the flag the Durable Object may keep running the newer code for up to 5 minutes after the Worker has gone back.

- **Roll back one step only:** to the version that was live just before the deploy you are undoing. Every update is built to run against the stored state of the version immediately before it, not of older ones, so a rollback across two or more deploys is not supported.
- **Never use split or gradual version deployments** (`wrangler versions deploy` with percentages) for this Worker. Two versions serving at once is the mixed state these rules avoid.
- After a rollback, sign in on the owner page with a passkey to check that the bridge works.

**Schema steps (D3, storage schema v4).** D3 changes the storage schema of the Durable Object that holds your passkeys, so take more care with it:

- Run `pnpm run test:rehearsal` first ([OPERATIONS.md, "Storage schema"](OPERATIONS.md#storage-schema)); if it exits non-zero (it prints `FAIL` in the failing step, and a failure after startup ends with a line beginning "rehearsal: it is NOT safe to deploy", naming the step and schema), do **not** deploy that step. Then deploy D3 only as **one full deployment** (`pnpm exec wrangler deploy`), never as a split or gradual rollout.
- Immediately before you deploy it, record the exact time in UTC:

  ```bash
  date -u +%FT%TZ
  ```

  Keep it with the version id you noted. If the store itself ever had to be restored, Durable Object point-in-time recovery can only be started from code, and it needs that time.
- After deploying, sign in with a passkey **first**, then check that the owner page reads `Storage schema v4 (oldest compatible code: v3; this code: v4)`.
- Roll back **at most one step**, to D2. D2 opens the v4 store because v4 records oldest compatible code v3. After a rollback to D2 the owner page reads `Storage schema v4 (oldest compatible code: v3; this code: v3)`; that is expected and not a fault. The rollback rehearsal compares the previous deploy step with the current tree (for D3 that was D2; at every later step it is the step just before the one being deployed, named by the labels at the top of the script and in that step's section below); its expected values are constants at the top of `test/e2e/rollback-rehearsal.sh`, which each schema step updates. Never roll back from D3 to anything older than D2: code from before D0 refuses a store newer than itself, and every sign-in would then fail.
- Never edit the store by hand (no SQL against the Durable Object, no deleting rows or tables). A rollback needs no data change.

## 8. Check the domain

1. In the Cloudflare dashboard open your Worker → **Settings** → **Domains & Routes**. The custom domain must show as active, and the `workers.dev` route and **Preview URLs** must both be **disabled**. ⚠️ If either is enabled, fix `wrangler.jsonc` (step 5) and deploy again.
2. The domain must resolve over IPv4 (Anthropic publishes only IPv4 ranges):

   ```bash
   dig +short A mcp.example.com
   ```

3. The public metadata endpoints answer to anyone:

   ```bash
   curl -s https://mcp.example.com/.well-known/oauth-authorization-server
   curl -s https://mcp.example.com/.well-known/oauth-protected-resource/mcp
   ```

   The first must **not** contain a `registration_endpoint` (dynamic client registration is never enabled). The second must name `https://mcp.example.com/mcp`. The bare `/.well-known/oauth-protected-resource` answers 404; that is correct.
4. From your own machine, `curl -i -X POST https://mcp.example.com/mcp` returns **403**, because your IP is not in Anthropic's ranges. That is the in-Worker IP allowlist working. (Claude's own first request without a token gets 401; [LIVE-TEST.md](LIVE-TEST.md) item 1.2 shows how to observe it.)
5. `https://mcp.example.com/setup` shows the enrollment page. It shows the same page in every state (before, during and after enrollment), so you cannot tell from it whether enrollment is open.

## 9. Optional: edge firewall rule

The Worker already enforces Anthropic's IP ranges on `/mcp` and `/token`. A Cloudflare WAF custom rule enforces the same thing **before** the Worker runs, which also keeps junk traffic from costing Worker invocations. It is optional defence in depth. Anthropic's ranges are shared by all Claude users, so this limits *where* requests come from, not *who* sends them; authentication is still the OAuth token.

In the Cloudflare dashboard, select your zone → **Security** → **WAF** → **Custom rules**, and create a rule with the **Block** action and this expression (edit the hostname):

```
(http.host eq "mcp.example.com" and (starts_with(http.request.uri.path, "/mcp") or http.request.uri.path eq "/token") and not ip.src in {160.79.104.0/21 153.61.208.0/20})
```

⚠️ Scope it exactly like this:

- Cover only `/mcp*` and `/token`. **Do not** extend it to `/authorize`, `/setup`, `/owner` or `/.well-known/`. Your own browser uses those (and Claude reads the metadata paths); they are protected by passkeys, not by IP. Blocking them locks you out.
- Keep the `not`. Without it, the rule blocks Anthropic and lets everyone else through.
- Compare the ranges with Anthropic's published list of outbound addresses when you set this up, and occasionally afterwards. If Anthropic adds ranges, update both this rule and `IP_ALLOWLIST_EXTRA`.

**IPv6 (unverified, U-7).** Only IPv4 ranges are published. If the live test ([LIVE-TEST.md](LIVE-TEST.md) items 3.3 and 9.2) shows `ip_reject` events for Claude's connection, Claude is reaching you from another range, probably over IPv6. Add the observed range to **both** `IP_ALLOWLIST_EXTRA` and the WAF expression (inside the braces), and deploy again. As a last resort, set `IP_ALLOWLIST_MODE` to `"off"` and remove the WAF rule. Turning the IP allowlist off removes one layer; the OAuth token, the passkey and the other gates remain.

## 10. Enroll your first passkey, then a second

Do this on a device and network you trust, **promptly after step 7**: until enrollment completes, whoever holds the setup token can enroll their own passkey.

1. Open `https://mcp.example.com/setup`.
2. Enter the setup token from step 6.2, optionally a name for the passkey, and click **Create passkey**. Your browser asks for your biometric or PIN. The bridge requires a discoverable passkey with user verification and records no attestation.
3. On success you are signed in on the owner panel and land on its **Security** page (`/owner/security`), which shows a red warning until a second passkey exists. Completing enrollment replaces all existing passkeys, records the token as used, ends all owner sessions, disarms any connection arming and revokes all existing grants.
4. **Add a second passkey** on the Security page with **Add a passkey**: confirm with the passkey you just made, then click **Create the new passkey** and use a different authenticator (another device, or a hardware security key). If you lose your only passkey you must recover through your Cloudflare account ([OPERATIONS.md](OPERATIONS.md#passkey-loss-recovery)). Up to 10 passkeys can be enrolled. **Delete** appears next to each passkey only while two or more exist; the last one cannot be deleted.
5. Delete the setup token. Enrollment is already closed for that token; this is hygiene:

   ```bash
   pnpm exec wrangler secret delete SETUP_TOKEN
   ```

6. `https://mcp.example.com/setup` still shows the same page. That is correct. Entering the used token there now gives "The setup token is wrong."

Notes ⚠️:

- Failed setup attempts are limited per client address group (one IPv4 address, or one IPv6 /56): 5 failures in 60 minutes lock that group out for 60 minutes. Across all addresses together, 50 failures in 60 minutes **pause setup for everyone** for up to 60 minutes (the page then says "Setup is paused after too many failed attempts…"). Setting a **new** `SETUP_TOKEN` gives it a fresh budget at once. Do not share the token.
- ⚠️ Setting a **new** `SETUP_TOKEN` reopens enrollment, and completing it replaces all your passkeys. Treat the token as a break-glass key and leave it unset in normal operation.
- A passkey synced through iCloud Keychain is only as safe as your Apple Account. A hardware security key as one of your two passkeys avoids that dependency ([SECURITY.md](SECURITY.md#9-hardening-your-accounts)).
- Owner sessions last 10 minutes. When you return, sign in at `https://mcp.example.com/owner/login` with **Sign in with passkey**. Five failed sign-ins within 15 minutes lock that address group out for 15 minutes.

## 11. Create the OAuth client

In the default `own` mode, Claude connects as one pre-registered confidential client.

1. Sign in at `https://mcp.example.com/owner` with a passkey, then open the **Security** page (`/owner/security`).
2. Under **OAuth client**, click **Create OAuth client** and confirm.
3. The page shows a **client ID** and a **client secret, exactly once**. Copy both into your password manager immediately. They are never shown again; if you lose them, rotate the client and re-add the connector.

If you reload that page, or submit any owner form a second time, you get a **409 page: "This owner form was already submitted, so nothing was changed this time…"**. Nothing changes, and the client ID and secret you were shown remain the current ones. Every owner form carries a single-use token for exactly this reason.

⚠️ The client secret is a credential. Do not paste it into chats, issues or AI-agent sessions. You enter it only into Claude's connector form in step 12.

(In `cimd` mode there is no client to create; skip to step 12.)

## 12. Arm a connection and add the connector in Claude

The bridge accepts a new connection only within a **10-minute window that you open yourself** on the owner page. This is what stops a stranger from sending you a link that connects *their* Claude to *your* mail.

1. On the **Overview** page (`/owner`), under **Connect Claude**, click **Connect Claude now**. The page shows "Armed until …". The window lasts 10 minutes and is used up by the first successful approval.
2. In Claude (claude.ai, or the Claude app), open the settings for connectors and choose to add a **custom connector**. Enter:
   - **Name:** anything you like, for example `iCloud`.
   - **Remote MCP server URL:** `https://mcp.example.com/mcp`
   - **In `own` mode:** the option to use your own OAuth client, with the **client ID** and **client secret** from step 11. (Claude's form has called this "Use your own OAuth client"; the exact labels, and whether the fields sit under an "advanced" section, may differ. Whether the option is offered on your account is unverified item U-1.)
   - **In `cimd` mode:** only the URL; leave any OAuth client fields empty.
3. Claude opens your browser at the bridge's consent page, **"Connect Claude to this bridge?"**. Check that it shows client **Claude** and "Access is sent to" **`claude.ai`** (or `claude.com`). The warning reads: *"Approve only if you started this connection from your own Claude a moment ago. If you did not start it yourself, or someone sent you this link, click Deny…"*. Approve **only if you just started this yourself**: click **Approve with passkey** and confirm with your passkey. Consent is never remembered; every new connection asks again.
4. The page says "Approved. Returning to Claude." and Claude shows the connector as connected.

The consent page looks the same whether or not you armed the connection; it never reveals the arming. If you approve without a live arming (you did not click **Connect Claude now**, the 10 minutes passed, or the arming was already used), the approval is refused **after** your passkey with this message:

> Not approved: this bridge was not armed for a new connection. If you are connecting your own Claude, click Connect Claude now on your owner page, then start again from Claude itself; do not reuse this page or any link someone sent you. If you did not start this from your own Claude, close this page.

⚠️ Mistakes to avoid:

- **Never approve a consent page you did not start.** If a link from anyone asks you to authorize, close it.
- If you armed but did not connect, click **Disarm** on the Overview page rather than leaving the window open.
- **Deny** never uses up the arming.
- Refreshing an existing connection does not need arming; only a *new* authorization does (for example after the refresh token expires, or after you revoke grants).
- Connecting again replaces the previous connection: the earlier connection's tokens stop working.

### Fallback: Claude does not let you enter your own OAuth client (unverified item U-1)

Whether your Claude account offers this can only be confirmed by trying. If it does not:

1. Set `"OAUTH_CLIENT_MODE": "cimd"` in `wrangler.jsonc` and run `pnpm exec wrangler deploy`.
2. On the Overview page (`/owner`), click **Connect Claude now** (arming still applies).
3. Add the connector in Claude with just the URL and no client credentials. In this mode Claude identifies itself with its published client-metadata ID, `https://claude.ai/oauth/mcp-oauth-client-metadata`. The bridge accepts exactly that identifier and nothing else, and never fetches metadata documents for any other URL. The consent page then also shows **Client domain**. Consent still needs your passkey.
4. Record in [LIVE-TEST.md](LIVE-TEST.md) that you used the fallback, and run item 3.7.

⚠️ What changes: there is no client secret. **Every Claude user's connector presents the same public client id**, so the bridge cannot tell your Claude from a stranger's at the authorization step. Only the arming window, your passkey and your vigilance protect against someone else starting a connection while you are armed. Arm only immediately before you connect, and never approve a consent page you did not start. Any grants issued in the earlier mode stop working after you switch; connect again. Prefer `own` mode whenever it is available.

## 13. Verify from Claude and from Duet

**From Claude (chat).** Start a conversation with the connector enabled and ask: *"Call account_info and show me the result."* Check that:

- `mailAddress`, `ownerTimeZone` and `nowLocal` are what you configured;
- `capabilities` shows exactly the switches you set to `"true"` (a capability you enabled that shows `false` means a missing prerequisite, such as `DAV_USERNAME` or the secret);
- `outboundAllowlist` is exactly the list you intended (it comes from the panel's Policy page; empty until you add addresses there);
- `health.configProblems` is empty and `health.circuitOpen` is `false`.

Then try one read-only call per enabled family: *"List my mail folders"*, *"What is on my calendar tomorrow?"*, *"Search my contacts for <a name you know>"*. If anything returns `upstream_auth_failed`, re-check the app-specific password and the usernames (step 5). Three consecutive Apple authentication failures open the circuit breaker; see [OPERATIONS.md](OPERATIONS.md#the-circuit-breaker).

**From Duet.** Duet uses the connectors on your Claude account. Start a Duet session with this connector available (how Duet lets you choose connectors per session depends on Duet's interface, which this project cannot check) and ask it for `account_info` and one read-only call. How Duet handles custom connectors (token refresh, parallel calls, error results, and runs while you are away) is unverified (U-2, U-19); [LIVE-TEST.md](LIVE-TEST.md) section 7 records what you observe. Remember that a Duet run cannot re-authorize on its own: when its connection needs a new authorization, you have to arm and approve.

⚠️ **Agent hygiene.** Where possible, use this connector only in Duet sessions with **no web fetch, no code execution with network access and no untrusted connectors**. Otherwise anything the agent reads through the bridge can leave through those tools, and the bridge cannot prevent that.

Now work through [LIVE-TEST.md](LIVE-TEST.md). It settles the items that cannot be verified offline and checks each safety gate against your real account.

## 14. Work mail accounts (Google and Microsoft): set up on the panel

You can let your agents use your work mail, and your personal gmail.com or Outlook.com mail, through this same connector, instead of adding the official Microsoft 365 or Gmail connectors. **Since S2 this is done entirely on the owner panel, with no variables and no deployment secrets of its own**, and the accounts are no longer read-only: Claude can read, save drafts, send, move, flag and move to Trash in them under per-account switches, the send allowlist and daily limits. The steps are in [section 29](#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things): register one app per provider at Google and at Microsoft (once), enter each app's client id and secret on the panel's **Provider apps** page, add the accounts on the **Accounts** page, and sign each one in at the provider.

What carries over from the earlier, read-only setup:

> ⚠️ **Check your employer's policy first.** Connecting work mail to a personal agent setup may be against it, and your organization's administrators can see and revoke the app. Everything in [SECURITY.md](SECURITY.md#1-the-most-important-warning) about read access being an exfiltration path applies to work mail too, and now a manipulated agent could also change or send from these accounts within the gates (the allowlist, the account's switches, the daily limits).

- The redirect address you register at each provider is `https://mcp.example.com/owner/link/callback` (the Provider apps page shows your exact one with a **Copy** button).
- The sealing key `LINKED_TOKEN_KEY` is still a Worker secret ([step 6.3](#63-optional-the-sealing-key-for-google-and-microsoft-accounts)).
- The earlier deployment variables for these accounts (`M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_MAIL_ADDRESS`, `GMAIL_CLIENT_ID`, `GMAIL_ADDRESS`, `CAP_M365_MAIL_READ`, `CAP_GMAIL_MAIL_READ`) and the two secrets `M365_CLIENT_SECRET` and `GMAIL_CLIENT_SECRET` are **no longer read**; section 29 says how to tidy them up. Linking was paused between the gateway token-vault update and S2; nothing was linked on the live deployment, so there is nothing to migrate.
- To stop Claude using an account: on the **Accounts** page click **Switch off** on its card (no passkey, effective on the next call). To remove it: its page, **Remove this account**; the panel then deletes the stored sign-in and, at Google, withdraws it. At Microsoft you withdraw the app yourself, at `https://myapps.microsoft.com` for a work or school account or your Microsoft account's privacy page ("Apps and services") for a personal one.

> **Sections 15 to 30 are the deploy steps in the order they were made.** Sections 15 to 28 are kept as the record of those steps: where one says that linking is paused, or refers to the work-mail variables and secrets of the old section 14, [section 29 (S2)](#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things) replaces it. Deploy only the newest step you have not yet deployed, one at a time, each after the previous one is live and checked.

## 15. Updating a live deployment: D4c-0 (the request checker, observing)

Sections 1–14 take you from nothing to a working connector. This section is for a deployment that is already live. It is the checklist for **D4c-0 ("machinery")**, the first of six deploys that move mail, calendar and contacts onto the gateway's connector layer (this one, three mail steps, and one each for calendar and contacts, with the small steps of sections 16 to 18 between this one and the first mail step; [GATEWAY-DESIGN.md §6.11](GATEWAY-DESIGN.md#611-what-ships-in-d4c-0-the-checker-in-observe-mode-and-the-routes-as-declared) and §13.7). Deploy it from a committed checkout, the way you deployed the response-mode update before it.

> **Committed deploy steps still to do, in order.** The deploys that follow D4c-0 are each built and committed on their own, and each is deployed and confirmed on its own, in this order: first D4c-0a (commit `daa6545`, [section 16](#16-updating-a-live-deployment-d4c-0a-the-etag-fix)), then D4c-0b (commit `8208478`, [section 17](#17-updating-a-live-deployment-d4c-0b-remove-storage)), then D4c-0c (commit `e5e1791`, [section 18](#18-updating-a-live-deployment-d4c-0c-remove)), then D4c-mail-1 (commit `20dd784`, [section 19](#19-updating-a-live-deployment-d4c-mail-1-realm)), then D4c-mail-2 (the commit that adds [section 20](#20-updating-a-live-deployment-d4c-mail-2-icloud-mail-category)). Skip a step you have already deployed and confirmed. Never deploy two of them in one step, and never deploy a later one before the one before it is confirmed; in particular, D4c-0c must never go out together with D4c-0b, D4c-mail-1 must never go out together with D4c-0c, and D4c-mail-2 must never go out together with D4c-mail-1.
>
> *2026-11-14: these five steps are deployed.* You deployed D4c-0a, D4c-0b, D4c-0c, D4c-mail-1 and D4c-mail-2 on 2026-11-14 (the live logs show a single new Worker version serving from about 04:11 UTC that day). The next step is D4c-mail-3 ([section 21](#21-updating-a-live-deployment-d4c-mail-3-linked-mail-enforcing)).

### What this deploy changes

- **Nothing you can see.** Tools, results and the owner page behave as before.
- **Logins are now read from the account's mail binding** instead of straight from the configuration variables. The binding is built from the same variables, so the names are the same: IMAP logs in as `IMAP_USERNAME` (else `MAIL_ADDRESS`) and SMTP as `MAIL_ADDRESS`. If the binding cannot be read, the code falls back to the old derivation. You change no variable.
- **A request checker watches calendar and contacts traffic, and only watches.** Every CalDAV and CardDAV request the bridge sends is also compared with the declared list of requests it is expected to make. A request that does not match is **logged** and still sent exactly as before. (Work mail through Microsoft or Google would be watched the same way, but nothing is linked, so there is no such traffic.) The checker is switched from watching to enforcing, one category at a time, in the next three deploys, and only after you have read the logs.

### What it does not change

No storage-schema change (still v4), no new Durable Object method, nothing newly stored, no change to `wrangler.jsonc`, to your variables or to your secrets, no change to what the agent may do, and the hosts the bridge may contact are the same. The egress allowlist of hosts keeps enforcing as before; the checker is an extra layer that logs.

**Do not link a work account yet.** Linking is paused (section 14), nothing is linked on the live deployment, and the checker's logs can say nothing about work mail while that is so.

### Deploy

1. Before deploying: run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line and the audit and backup counts, as `pnpm run deploy:checked` reminds you.
2. Run the checked deploy (it runs the tests, the production-flag boot check and the rollback rehearsal, then asks you to type `deploy`):

   ```bash
   pnpm run deploy:checked
   ```

   Note the **rollback target** and the UTC time it prints.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-0" below).

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v4).
2. The AI client's account information is **identical** to the copy you saved.
3. **Mail:** search, then open a message. This is the check of the login change: the IMAP login now comes from the binding.
4. **Mail:** mark a message read, then unread.
5. **Mail:** save a draft, then delete it.
6. **Calendar:** list your calendars and events, open an event, create a test event, change its title, then delete it.
7. **Contacts:** search, get a contact, create a test contact, change its note, then delete it.
8. **Check the logs** (next subsection). The create, change and delete steps above send the write requests the checker knows best, so a wrong entry in its list would show up now.

Changing the test event's title and the test contact's note before deleting them is deliberate: each change sends the request that replaces an existing item, which is a route that creating and deleting alone never exercise.

Live sends cannot be checked here: with `OUTBOUND_ALLOWLIST` empty, every send becomes a draft, so the SMTP login is covered only by the automated recordings.

### Check the logs

Logs are described in [OPERATIONS.md](OPERATIONS.md#logs-and-alerts). Watch live with `pnpm exec wrangler tail` while you do the checks above, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability).

A checker line is one JSON object with `"level":"warn"` and `"event":"upstream"` and these fields only: `reason` (which observation), `connector` (the connector's id: `icloud-calendar`, `icloud-contacts`, `graph-mail` or `gmail-mail`), `upstream` (`caldav`, `carddav`, `graph` or `gmail`), `method`, `route` (the name of a declared route), `code` (the rule that refused it) and, for two observations only, `count` (`write_ambiguous`) and `decision` (`observe_capped`). For example:

```json
{"level":"warn","event":"upstream","route":"event-get","method":"GET","code":"path_double_encoding","upstream":"caldav","reason":"route_unmatched","connector":"icloud-calendar"}
```

A line never contains a URL, a path, an address, an id, a header value or a body, so it is safe to paste when you report it. **The simplest search** is any line with `"event":"upstream"` whose `reason` is one of the ten codes below. `connector_unknown`, and a `checker_error` raised before the connector is known, carry no `connector` field, so do not search for that field. Or search for each of these exact strings:

`"reason":"route_unmatched"` · `"reason":"host_unmatched"` · `"reason":"final_host_unmatched"` · `"reason":"url_differs"` · `"reason":"limit_differs"` · `"reason":"write_ambiguous"` · `"reason":"connector_unknown"` · `"reason":"checker_unavailable"` · `"reason":"checker_error"` · `"reason":"observe_capped"`

**A checker line is not a failure of this deploy.** The request it names still went out and worked. A line is a **finding**: the checker's list is wrong, or today's code sends something the list does not allow. Do not roll back for it. Copy the line (with the step that produced it) and report it before the next deploy, which waits for every finding to be decided. Each isolate logs at most ten lines for each combination of connector, observation and rule `code`; the eleventh is one `observe_capped` line and then nothing for that combination, so a handful of lines can stand for many requests. A frequent rule does not hide a rarer one, because each rule has its own ten.

**What clean logs do and do not show.** Clean logs show that the declared route lists match today's traffic. They do not test the snapshot, backup, inspector and write-call checks of the enforcing layer, which arrive with the calendar and contacts deploys and are tested there. The checker also does not predict the order of request headers, the size of a response after it is re-encoded, how many requests run at once, or the time limit of a call. Two kinds of request are rarer than they look: discovery (the principal, the home set and the partition redirect) is cached for 24 hours, so those routes run about once a day, which is one reason to repeat the check after a day; and the request that fetches an ETag after a write runs only when the server leaves the ETag out of its reply.

| `reason` | What it means | What to do |
|---|---|---|
| `route_unmatched` | No declared route of that connector accepts this request. The `code` says why and `route` names the nearest route when one can be told. Enforcing would refuse it. Known cases: `path_double_encoding` (a percent sign in an item address), `path_noncanonical_escape` or `path_percent_invalid` (an address the server sent in an unusual spelling, or one that is not valid UTF-8), `header_value_non_ascii` (an ETag with non-ASCII characters) | Report it with the step you were doing. These are the expected kinds of finding; each needs a decision before CalDAV or CardDAV is enforced |
| `host_unmatched` | The host of the request is not a host the connector declares | Report it. The bridge's own host allowlist still applied |
| `final_host_unmatched` | A DAV response finally came from a host the connector does not declare, after a redirect (or from an address that is not plain https, or that has a user name in it). An explicit default port, as in `https://host:443/…`, is not a finding | Report it |
| `url_differs` | A route accepts the request, but the address the enforcing checker would send is not byte-identical to the one sent today | Report it |
| `limit_differs` | A route accepts, but none declares the response size limit this call used | Report it |
| `write_ambiguous` | A write request is accepted by more than one route (`count` says how many) | Report it |
| `connector_unknown` | A request was made through a service the checker has no connector for. The line has no `connector` field | Report it: some code sends requests the checker was not told about |
| `checker_unavailable` | The declaration for that connector failed to compile or bind, so **nothing is checked for it** (`code` names the problem) | Report it: this is a defect in the deploy, not in your account. The bridge itself is unaffected |
| `checker_error` | The checker failed while looking at one request (the line has no `connector` field when the failure came before the connector was known) | Report it. The request was sent normally |
| `observe_capped` | The cap of ten lines for one connector, observation and rule was reached. `code` names the observation and `decision` the rule code that was capped (`decision` is absent when that observation has no rule code) | Not a new problem by itself, but note it: later lines of that kind are not shown. For example: `{"level":"warn","event":"upstream","code":"route_unmatched","upstream":"caldav","decision":"path_double_encoding","reason":"observe_capped","connector":"icloud-calendar"}` |

Also check that **none** of these appear, because they are failures of the bridge, not of the checker (all existed before this deploy):

| Search | Meaning and action |
|---|---|
| `"code":"upstream_auth_failed"` (event `tool_call`) | Apple rejected a login. After this deploy the first thing to suspect is the mail login you just tested; see "The two iCloud usernames" in step 5 and [OPERATIONS.md](OPERATIONS.md#the-circuit-breaker). Roll back if mail now fails and did not before |
| `"event":"circuit"` (with `"reason":"auth_failed"`, `"opened"` or `"open"`) | The login circuit breaker is counting failures or is open. Do not retry repeatedly: three failures in a row pause Apple access |
| `"reason":"state_method_missing"` | The code called a storage method the deployed storage object does not have. It should not happen in this deploy, which adds none: roll back and report |
| `"reason":"policy_unavailable"` (event `config`) | A write was refused because the effective policy could not be computed. Roll back and report |

### Repeat the log check after about a day

Do the same searches again after about a day of normal use. **Clean logs are what allow the first deploy that enforces the checker**, which is D4c-mail-3, and it enforces for Graph and Gmail only (calendar and contacts enforce in their own later deploys). The deploys before it, starting with D4c-0a, do not enforce anything. Lines may appear then that did not appear during your checks, because they come from addresses and servers you did not touch. Mail through Microsoft and Google cannot appear in the logs (nothing is linked), so those routes are covered by the automated replay of recorded traffic only.

*2026-11-14: done.* The check was done on 2026-11-14 over about 22 hours of the Worker version serving since about 04:11 UTC that day (the version carrying D4c-0a to D4c-mail-2), and it was clean: no request-checker observation line and no errors. As expected it contained calendar and contacts traffic only.

### Rolling back D4c-0

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the response-mode deploy), as in [Rolling back](#rolling-back):

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo in storage**: this deploy changes no schema, adds no storage method and stores nothing new, and the earlier version reads and writes the same rows. Rolling back is also safe for the logins: the earlier code derives the same names from the same variables. **Never roll back further than one step.** A rollback to any version older than the target `deploy:checked` printed is not supported (see [Rolling back](#rolling-back)). Do not roll back for a checker line alone; roll back for a failed sign-in, a failed tool in the checklist above, or one of the four failures listed under "Check the logs".

## 16. Updating a live deployment: D4c-0a (the etag fix)

This section is for a deployment that already runs D4c-0 (section 15). D4c-0a is a small fix, deployed on its own between D4c-0 and D4c-mail-1 ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13)). It exists because one step of the D4c-0 checklist failed: changing the title of the just-created test calendar event, and then deleting it, were both refused with a conflict. Nothing was overwritten or lost.

The cause is older than D4c-0. iCloud can report an event's ETag in weak form (a `W/` prefix, as in `W/"x"`) when the event is read directly, and in strong form (`"x"`) in listings and on create. The bridge compared the two as plain strings and sent the value you gave it as the write's precondition, so no etag could work: the strong one failed the comparison, and the weak one passed it but can never satisfy a precondition. The test event ("Pyramid test event 2") is still on your calendar with its original title. Each of the two attempts that got as far as iCloud stored a backup of the unchanged event; that is harmless and the backup expires on its own.

### What this deploy changes

- **A read now shows the same etag as a listing or a create.** `calendar_get_event` and `contacts_get` show the strong form, `"x"`, even when the server answered `W/"x"`. A value that is not a well-formed entity tag is shown as the server sent it, as before.
- **Changing and deleting work with the etag from any read.** `calendar_update_event`, `calendar_delete_event` (both scopes), `calendar_respond`, `contacts_upsert` (update) and `contacts_delete` accept an etag in either form, and one you saved earlier in either form still works. The bridge compares it with the item's current etag as a *version*: `"x"` and `W/"x"` are the same version. The precondition it then sends to iCloud is always the strong form of the etag it has just read.
- **An item that really changed is still refused.** A different etag value, in either form, gives `conflict` before any quota, backup or write is used.
- **If iCloud still answers 412** (the item changed between the bridge's read and its write, or iCloud holds only a weak validator for it), the result is `conflict` and nothing is overwritten. The backup and the quota were already taken by then; that is by design.
- **A precondition of `*` is refused.** The bridge never sends `If-Match: *`, which would overwrite whatever is there: the write is refused as `internal` and is never sent. It can be reached in the contacts tools when a read returned no ETag and the etag you gave was `*`, and in the calendar and contacts tools when a server's read answers a literal `*` tag and the client sends `*`. The refusal comes after the quota and the backup were taken, so only the write is never sent. Neither case occurs with iCloud.

### What it does not change

No storage-schema change (still v4), no new Durable Object method, nothing stored differently or newly stored (the contact index and the saved results of retried writes hold strong etags, a form the earlier code already produced and handles), no change to `wrangler.jsonc`, to your variables or to your secrets, no change to the tools, their descriptions or their inputs, and no change to error codes. The request checker of section 15 still only observes: it logs and does not refuse.

### Deploy

Follow the same two steps as in section 15: run your AI client's account information tool and **save its output**, note the owner page's storage-schema line and the audit and backup counts, then run the checked deploy and note the **rollback target** (the D4c-0 version) and the UTC time it prints:

```bash
pnpm deploy:checked
```

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-0a" below).

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v4).
2. The AI client's account information is **identical** to the copy you saved.
3. **First, the test event left over from the D4c-0 check ("Pyramid test event 2").** Read it with `calendar_get_event` and confirm that the etag shown has **no `W/` prefix**. Change its title using that etag. Then delete it using the etag that the change returned.
4. **Then the remaining steps of section 15's checklist:** steps 3 to 5 (mail) and step 6 (calendar). For the calendar step, create a **new** test event with a description of a few hundred characters, so that the response to reading it is large enough to have been compressed (which is when iCloud answers with the weak form). Open it, change its title, then delete it, each time with the etag from the latest read or write.
5. **Contacts** (step 7 of section 15): create a test contact, change its note, then delete it.
6. **Owner page:** the backup count may include **up to two** backups of the leftover test event, from the two failed attempts after D4c-0, in addition to the new ones. That is expected.
7. **Check the logs** (next subsection), which is step 8 of section 15.

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). Every line of one tool call carries the same `cid`.

**The fix is working** when the update and the delete of step 3 (and of step 4) each show one `"event":"tool_call"` line with `"tool":"calendar_update_event"` or `"tool":"calendar_delete_event"` and `"code":"ok"`, and there is **no** line with `"event":"upstream"`, `"upstream":"caldav"` and `"status":412`. The same holds for the contacts step, with `contacts_upsert` or `contacts_delete` and `"upstream":"carddav"`.

**The bridge still refused (report it).** A `tool_call` line with `"code":"conflict"` and **no** `"status":412` upstream line with the same `cid`. The bridge's own comparison refused the etag you gave it. Copy the line and the step that produced it, and report it.

**iCloud refused (report it, and do not retry repeatedly).** An `"event":"upstream"` line with `"level":"warn"`, `"upstream":"caldav"` (or `"carddav"`), `"status":412` and `"reason":"put"` or `"reason":"delete"`, followed by a `tool_call` line with `"code":"conflict"` and the same `cid`. iCloud refused the strong precondition, which means its validator for that item really is weak. The bridge failed closed: nothing was overwritten. Copy the lines and report them; a repeated attempt will only be refused again, and each one takes another backup and counts against the quota.

What one attempt costs once it reaches iCloud (the quota and the backup are taken before the write). The quota keys are the names the code uses; the owner page lists their caps as `calendarWritesPerDay`, `contactWritesPerDay` and `deletesPerDay`.

| Attempt | `calendar-writes` | `contact-writes` | `deletes` | Backups |
|---|---|---|---|---|
| `calendar_update_event`, `calendar_respond`, or `calendar_delete_event` with scope `this` | 1 | – | – | 1 |
| `calendar_delete_event` with scope `all` | 1 | – | 1 | 1 |
| `contacts_upsert` (update) | – | 1 | – | 1 |
| `contacts_delete` | – | 1 | 1 | 1 |

Every attempt also writes one audit row, whatever its outcome. A `conflict` that the bridge raises before the write costs nothing on the calendar side; a contact change takes its `contact-writes` before the comparison, so a refused contact change still costs one.

**Section 15's checks still apply.** None of its ten checker observation codes (`route_unmatched`, `host_unmatched`, `final_host_unmatched`, `url_differs`, `limit_differs`, `write_ambiguous`, `connector_unknown`, `checker_unavailable`, `checker_error`, `observe_capped`) should be new, and none of its four failure searches (`"code":"upstream_auth_failed"`, `"event":"circuit"`, `"reason":"state_method_missing"`, `"reason":"policy_unavailable"`) should appear. A checker line is a finding, not a reason to roll back, as in section 15. The log check after about a day, owed from D4c-0, is still owed. *(2026-11-14: done, and clean; see section 15.)*

### Rolling back D4c-0a

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-0 version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo in storage**: this deploy changes no schema, adds no storage method and stores no new kind of value. The strong etags it may have written into the contact index and into saved write results are values the earlier code already produces and reads; at worst one index card is fetched again once. Rolling back **restores the bug and nothing else**: reading an event can show a weak etag again, and changing or deleting an event whose read shows one is refused with a conflict again. **Never roll back further than one step** (see [Rolling back](#rolling-back)). Roll back for a failed sign-in, a failed tool in the checklist above that is not the etag problem this deploy fixes, or one of the four failures of section 15. Do not roll back for a refusal that the logs show came from iCloud's 412: the earlier version fails on those items too.

## 17. Updating a live deployment: D4c-0b (remove storage)

This section is for a deployment that already runs D4c-0a (section 16). D4c-0b is the first of two small deploys, made on their own between D4c-0a and D4c-mail-1 ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decisions 43 to 46), that let your AI client remove mail by moving it to Archive instead of Trash, with a switch on the owner page for choosing Trash instead. D4c-0b only prepares storage for that.

> **D4c-0a must be live, and its checks passed, before you deploy D4c-0b.** D4c-0b contains D4c-0a, so deploying it first would deploy both at once, and a failed check could not be traced to one of them. Deploy D4c-0a on its own and confirm it first.
>
> **The next deploy, D4c-0c (the `remove` action and the owner-page switch), must never be combined with this one.** It must not go out in the same step as D4c-0b, or before you have confirmed D4c-0b: callers must never ship alongside the storage methods they use. D4c-0c is built and committed after D4c-0b: it is the next deploy step ([section 18](#18-updating-a-live-deployment-d4c-0c-remove)), and you deploy it only after D4c-0b is live and confirmed. *(2026-11-14: both are deployed; see the note at the top of section 15.)*

### What this deploy changes

- **A new storage schema, v5.** One column is added to the stored control record of the Durable Object: `mail_remove_to`, with the default `archive`. It is added once, on the first start of the new code, by a step that is harmless if it runs twice. Nothing already stored is copied or changed, and the oldest compatible code stays v3.
- **Two new storage methods, `getMailRemoveDefault` and `setMailRemoveDefault`, which nothing calls yet.** A source-scan test with empty allow-lists keeps it so until D4c-0c, which brings their first callers.
- **The owner page's storage-schema line** reads `Storage schema v5 (oldest compatible code: v3; this code: v5)`. Nothing else on the page changes; there is no switch yet.
- **The rollback rehearsal in `pnpm run deploy:checked`** now pairs the previous deploy step (D4c-0a, schema v4) with this one (schema v5).

### What it does not change

No tool, tool description or tool input, no change to `wrangler.jsonc`, to your variables or to your secrets, and no change to what the agent may do: `mail_update` still moves mail to Trash only when it is asked to with `trash`. The account information and the control state the worker reads are identical to before. The request checker of section 15 still only observes.

### Deploy

1. Before deploying: confirm that D4c-0a is live and that its checks passed. Then run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (it reads v4 now) and the audit and backup counts, as in section 15.
2. Run the checked deploy and note the **rollback target** (the D4c-0a version) and the UTC time it prints:

   ```bash
   pnpm deploy:checked
   ```

   The rehearsal inside it prints four step lines (`rehearsal: step 1/4 (D4c-0a on an empty store): OK …` through `rehearsal: step 4/4 (D4c-0b reopens the store: roll forward again): OK …`) and ends with `rehearsal: OK — D4c-0a -> D4c-0b -> D4c-0a -> D4c-0b on one persisted store (…)`. If it fails, its last line says `rehearsal: it is NOT safe to deploy D4c-0b (schema v5) until this rehearsal passes: a one-step rollback to D4c-0a might not open its store.` Do not deploy, and do not skip the rehearsal.

Do not:

- deploy D4c-0b before D4c-0a is live and confirmed;
- deploy D4c-0c in the same step as D4c-0b, or before D4c-0b is confirmed;
- roll back more than one step;
- use split or gradual deployments (`wrangler versions deploy` with percentages);
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-0b" below).

1. **Sign in on the owner page with a passkey. This first.** Do nothing else before it.
2. The storage-schema line reads `Storage schema v5 (oldest compatible code: v3; this code: v5)`. Nothing else on the page differs from before; there is no switch for removed mail yet.
3. The AI client's account information is **identical** to the copy you saved.
4. **Mail:** one read: search, then open a message.
5. **Calendar:** one read: list your calendars and events, then open an event.
6. **Contacts:** one read: search for a contact.
7. **Check the logs** (next subsection).

This deploy changes no write path, so the checks only read.

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). Nothing should log differently from before this deploy. Roll back and report if any of these appear:

| Search | Meaning and action |
|---|---|
| an exception whose message starts `bridge-state:`, in particular `bridge-state: schema requires newer code` or `bridge-state: invalid schema_meta` | The Durable Object refused to start on its stored schema, so sign-in and everything else fails. Roll back and report |
| `"reason":"state_method_missing"` | The code called a storage method the deployed storage object does not have. It should not happen in this deploy, which has no callers: roll back and report |
| `"reason":"state_unavailable"` | A call to the storage object failed. Roll back and report |
| `"event":"internal_error"` with a `route` under `/owner` (for example `/owner/login/options` or `/owner/login/verify`) | An internal error during passkey sign-in. Roll back and report |

Section 15's checks still apply: none of its four failure searches should appear, and a checker line is a finding, not a reason to roll back. The log check after about a day, owed from D4c-0, is still owed. *(2026-11-14: done, and clean; see section 15.)*

### Rolling back D4c-0b

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-0a version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo in storage**. The D4c-0a code opens the version 5 store: the stored version, 5, is above its own code version, 4, but the stored oldest compatible code, 3, is not, so it opens the store, writes nothing, and never writes the version downward. Reading the control record only carries the extra column along, every update names its own columns, and nothing in D4c-0a calls the new methods. Rolling forward again finds version 5 and runs nothing, so a stored value survives. After a rollback the owner page reads `Storage schema v5 (oldest compatible code: v3; this code: v4)`; that is expected and not a fault. **Never roll back further than one step** (see [Rolling back](#rolling-back)). Roll back for a failed sign-in, a failed check above, or one of the log failures listed under "Check the logs". Do not edit the Durable Object's storage by hand: a rollback needs no data change.

## 18. Updating a live deployment: D4c-0c (remove)

This section is for a deployment that already runs D4c-0b (section 17). D4c-0c is the second of the two small deploys, made on their own between D4c-0a and D4c-mail-1 ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decisions 43 to 46), that let your AI client remove mail by moving it to Archive instead of Trash, with a switch on the owner page for choosing Trash instead. D4c-0b prepared the storage; D4c-0c adds the `remove` action and the switch, and is the first deploy that uses it.

> **D4c-0b must be live, and its checks passed, before you deploy D4c-0c.** Confirm it first: sign in with a passkey and check that the owner page's storage-schema line reads `Storage schema v5 (oldest compatible code: v3; this code: v5)`.
>
> **Never combine D4c-0c with D4c-0b.** Do not deploy them in the same step, and do not deploy D4c-0c before you have confirmed D4c-0b. D4c-0c calls the two storage methods that D4c-0b added, and callers must never ship in the same step as the methods they call: for a short time after a deploy, a new Worker can reach a storage object that still runs the older code, and a call to a method that is not there yet would fail. Deploy D4c-0b on its own, confirm it, and only then deploy this.

### What this deploy changes

- **`mail_update` gains a `remove` action.** It is the action to use when the AI client is asked to remove or delete an email. The owner's setting decides where the mail goes: **Archive** by default, or **Trash** if you choose it on the owner page. The setting is read only when a call uses `remove`. Per message: a draft goes to Trash (drafts are not archived); a message already in Trash stays there; a message already in Archive stays there when Archive is chosen, and goes to Trash when Trash is chosen; any other message goes to Archive or to Trash. Nothing is deleted permanently.
- **The result says where each message went.** A `remove` call's result has a `removal` label for each message (`archived`, `trashed`, `draft_trashed`, `already_archived` or `already_in_trash`), `removeTo` (`archive` or `trash`) and a plain `outcome` sentence. No other call's result changes.
- **A missing Archive folder is refused.** If Archive is chosen and the iCloud account has no usable Archive folder, `remove` is refused with `unsupported` (reason `folder_role_missing`) and nothing is moved or changed, before any quota is counted. The client is told not to use Trash instead. Check for the folder in step 3 of the verification below.
- **The audit shows the destination.** A successful `remove` is audited with the decision `remove:archive` or `remove:trash`; every other `mail_update` is audited as before.
- **New tool texts.** The tool is titled "Flag, move or remove emails". Its description and the descriptions of `remove` and `trash` tell the client to use `remove` when asked to remove or delete mail, and `trash` only when you explicitly ask for Trash.
- **The owner page has a "Removed mail" section**, between "Connect Claude" and "OAuth client". It says where removed mail goes, and has one button to switch to the other place (switching to Trash asks for a confirmation; switching back does not), and a note. If the setting cannot be read, it says so and offers no button. The page's two new actions are protected like its other buttons (session, CSRF token, `Origin` check and a single-use token).

### What it does not change

No storage-schema change (still v5), no new Durable Object method (it uses the two that D4c-0b added), no new error code, no new quota kind, no change to `wrangler.jsonc`, to your variables or to your secrets, and no change to the number of tools (19) or to the account information. `trash`, `moveTo`, `markRead` and `flagged` work exactly as before, and none of them reads the setting. A removal counts as a mail update toward `LIMIT_MAIL_UPDATES_PER_DAY`, and a message that lands in Trash counts toward `LIMIT_MAIL_TRASH_PER_DAY` (a message that goes to Archive does not); the limits are optional and none is set by default. The owner page still cannot change the allowlist, the capability switches, the policies or the limits: the one preference it now stores widens nothing, because an AI client can already put mail in Trash with `trash` and `moveTo`. The request checker of section 15 still only observes.

### Deploy

1. Before deploying: confirm that D4c-0b is live and that its checks passed. Then run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (it reads v5, and stays v5) and the audit and backup counts, as in section 15. Have a few test emails ready in your inbox, and one test draft (or ask the client to save one).
2. Run the checked deploy and note the **rollback target** (the D4c-0b version) and the UTC time it prints:

   ```bash
   pnpm deploy:checked
   ```

   The rehearsal inside it pairs D4c-0b with this tree. Both are schema v5, so it checks that a one-step rollback opens the store and changes nothing in it: after its second step it writes the non-default choice (Trash) into the stored control record, and compares the whole record, not only the new column, across the rollback and the roll-forward. It prints four step lines (`rehearsal: step 1/4 (D4c-0b on an empty store): OK …` through `rehearsal: step 4/4 (D4c-0c reopens the store: roll forward again): OK …`) and ends with `rehearsal: OK — D4c-0b -> D4c-0c -> D4c-0b -> D4c-0c on one persisted store (…)`. If it fails, its last line says `rehearsal: it is NOT safe to deploy D4c-0c (schema v5) until this rehearsal passes: a one-step rollback to D4c-0b might not open its store.` Do not deploy, and do not skip the rehearsal.

Do not:

- deploy D4c-0c in the same step as D4c-0b, or before D4c-0b is live and confirmed;
- roll back more than one step;
- use split or gradual deployments (`wrangler versions deploy` with percentages);
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-0c" below). Use test emails and a test draft; remove nothing you want to keep.

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v5).
2. **The owner page shows a "Removed mail" section** between "Connect Claude" and "OAuth client". It says that removed mail goes to **Archive**, and has a "Send to Trash instead" button. Do not click it yet.
3. **Ask your AI client for your mail folders** (`mail_list_folders`) and confirm that one of them has the role `archive`. If none does, create a folder named Archive in iCloud Mail, or choose Trash on the owner page, before going on. Without an Archive folder, every removal is refused while Archive is chosen (nothing is lost or moved).
4. **Ask the client to remove a test email** ("delete this email"). The result says it was archived (`removal` is `archived`, and the `outcome` reads "Removed: 1 moved to Archive. The owner has chosen Archive for removed mail. Nothing was deleted permanently."), and Apple Mail shows the email in Archive and no longer in the Inbox.
5. **Ask again for the same email** (the client uses the new id from the first result). The result says it is already in Archive ("1 already in Archive, left there"), and nothing moves.
6. **Ask the client to delete a test draft.** The draft goes to Trash, and the result says that drafts are not archived ("1 draft(s) moved to Trash (drafts are not archived)").
7. **Ask explicitly for Trash for another test email** ("move it to the Trash"). It goes to Trash.
8. **On the owner page, click "Send to Trash instead"** and confirm the prompt: the page says "Removed mail now goes to Trash." and now offers "Send to Archive instead". Ask the client to remove a test email: it goes to Trash, and the result says so. Then click "Send to Archive instead" (no prompt): the page says "Removed mail now goes to Archive." and the section says Archive again.
9. **The owner page's audit table** lists the removals with the decisions `remove:archive` (steps 4, 5 and 6) and `remove:trash` (step 8), and the plain `trash` call of step 7 with no decision.
10. The AI client's account information is **identical** to the copy you saved.
11. **Check the logs** (next subsection).

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). Every line of one tool call carries the same `cid`.

**It is working** when you see, for the switch clicks of step 8, one `"event":"owner_action"` line with `"decision":"mail-remove-trash"` and one with `"decision":"mail-remove-archive"`, and for each removal and the `trash` call, one `"event":"tool_call"` line with `"tool":"mail_update"` and `"code":"ok"`.

**Report these** (copy the line and the step that produced it):

| Search | Meaning and action |
|---|---|
| `"event":"tool_call"` with `"tool":"mail_update"` and `"code":"unsupported"` on a removal | The account has no usable Archive folder (or no Trash folder, or the server cannot move mail). This is not a fault of the deploy. Create a folder named Archive in iCloud Mail, or choose Trash on the owner page, and repeat the step |
| `"reason":"state_method_missing"` (on an `internal_error` line, or an `owner_action` warning) | The storage object does not have the methods D4c-0b should have added, so D4c-0b is not live. Roll back and report |
| `"reason":"remove_setting_unavailable"` (event `internal_error`) | A removal could not read the owner's setting and moved nothing. Roll back and report |
| `"reason":"remove_setting_invalid"` (event `internal_error`) | The stored setting is neither `archive` nor `trash`; a removal moved nothing. Roll back and report |
| `"reason":"mail_remove_read_failed"` (event `owner_action`, level `warn`) | The owner page could not read the setting and said "unavailable". Roll back and report |

Section 15's checks still apply: none of its four failure searches should appear (`"code":"upstream_auth_failed"`, `"event":"circuit"`, `"reason":"state_method_missing"`, `"reason":"policy_unavailable"`), and a checker line is a finding, not a reason to roll back. The log check after about a day, owed from D4c-0, is still owed. *(2026-11-14: done, and clean; see section 15.)*

### Rolling back D4c-0c

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-0b version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo in storage**: this deploy changes no schema and adds no storage method. D4c-0b still has the two methods and nothing calls them, and the choice you stored stays where it is (it is used again when you roll forward). After a rollback, the owner page has no "Removed mail" section and no switch; the AI client's `remove` is refused as an unknown field (`invalid_input`, field `remove`, reason `unknown_field`) and nothing moves, while `trash`, `moveTo` and flag changes work as before; the tool is titled "Flag, move or trash emails" again; and a click on a "Removed mail" button of an owner page that was opened before the rollback is refused as an unknown action (nothing changes: open the page again), while that page's other buttons still work. The storage-schema line still reads `Storage schema v5 (oldest compatible code: v3; this code: v5)`. Mail that was archived or trashed stays where it is. **Never roll back further than one step** (see [Rolling back](#rolling-back)): a rollback to D4c-0a is a second step and is not supported. Roll back for a failed sign-in, a failed check above that is not a missing Archive folder, or one of the log failures listed under "Check the logs". Do not edit the Durable Object's storage by hand: a rollback needs no data change.

## 19. Updating a live deployment: D4c-mail-1 (realm)

This section is for a deployment that already runs D4c-0c (section 18). D4c-mail-1 ("realm") is the first of the four D4c-mail steps, and the first of the three that move mail onto the gateway's connector layer ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decisions 47 and 48). It hardens the code that connector modules will share, finishes the connector contract, and adds a runtime check that only logs. There is no connector code behind it, and it changes nothing you can see. The next two steps (the mail category with the iCloud mail connectors, then the linked-mail connectors) are planned, and each will be deployed on its own after this one is confirmed. *(2026-11-14: the first of them, D4c-mail-2, is built; section 20 is its checklist.)* *(Later on 2026-11-14: D4c-mail-1 and D4c-mail-2 are deployed, and the second of them, D4c-mail-3, is built; section 21 is its checklist.)*

> **D4c-0c must be live, and its checks passed, before you deploy D4c-mail-1.** Confirm it first: sign in with a passkey, and check that the owner page shows the "Removed mail" section and the storage-schema line `Storage schema v5 (oldest compatible code: v3; this code: v5)`. D4c-mail-1 contains D4c-0c, so deploying it before D4c-0c is confirmed would deploy both at once. Section 15 lists the pending steps in order; never deploy two of them in one step. *(2026-11-14: they are deployed; see the note at the top of section 15.)*

### What this deploy changes

- **Nothing you can see.** Tools, results, the owner page and the number of tools (19) behave as before, and the requests the bridge sends to iCloud are the same.
- **A new check that logs and refuses nothing (decision 48).** The code now records, when the Worker starts, the JavaScript built-ins that the gateway's security checks rely on, and on the first authenticated request each Worker instance serves to the MCP endpoint, of any kind (not only a tool call: the MCP library builds the server for each request, and building it asks which services are available, which builds them), it checks that none has been replaced. If one has, it writes **one** error line and carries on exactly as before: no request is refused and no result changes. A later deploy will make it refuse, once the logs have been clean.
- **Rules for the connector layer that no request meets yet.** The request checker will refuse a `POST` route, a method-override query key and a route header its endpoint's kind does not allow. All eight declared connectors already comply and compile unchanged, and the checker still only watches the live calendar and contacts traffic, as in section 15.
- **Hardening of the code connector modules will share.** The built-ins are captured first, the values connector modules may import are frozen, and the IMAP arguments a connector passes are copied. No request changes, because no connector code runs yet.
- **The fallback for mail logins is removed.** Mail logins come from the account's mail binding only. If the binding cannot be read, mail now answers `disabled` before any connection, where it used to log in with the old derivation. This cannot happen with your configuration: the configuration check inside `pnpm run deploy:checked` (`pnpm check:config`) reports such a configuration before a deploy, and it must pass.
- **The audit can carry an account.** Nothing passes one yet, so every audit row is stored exactly as before.

### What it does not change

No storage-schema change (still v5), no new Durable Object method, nothing newly stored, no change to `wrangler.jsonc`, to your variables or to your secrets, no change to what the agent may do, to the account information, to the owner page or to the `remove` action and the "Removed mail" switch of section 18. The hosts the bridge may contact are the same, and the request checker of section 15 keeps watching.

**Do not link a work account yet.** Linking is paused (section 14), nothing is linked, and no connector code is live.

### Deploy

1. Before deploying: confirm that D4c-0c is live and that its checks passed. Then run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (it reads v5, and stays v5) and the audit and backup counts, as in section 15. Have a few test emails ready in your inbox and one test draft (or ask the client to save one), and make sure your account has an Archive folder (step 3 of section 18).
2. Run the checked deploy and note the **rollback target** (the D4c-0c version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The boot check inside it now also proves that the Worker still starts with the new first module: a built-in missing from the runtime would stop the Worker from loading, with an exception whose message starts `intrinsics:`, and the deploy would be refused. The rollback rehearsal is relabelled for this step: it pairs the D4c-0c version (commit `e5e1791`) with the tree being deployed, both schema v5 because this deploy adds no schema change, so its step lines carry the labels D4c-0c and D4c-mail-1. It must end with a line that starts `rehearsal: OK` and reads `rehearsal: OK — D4c-0c -> D4c-mail-1 -> D4c-0c -> D4c-mail-1 on one persisted store`, followed by the commit and the checkout it used in parentheses. If it fails, its last line says it is not safe to deploy: do not deploy, and do not skip the rehearsal.

Do not:

- deploy D4c-mail-1 in the same step as D4c-0c, or before D4c-0c is live and confirmed;
- roll back more than one step;
- use split or gradual deployments (`wrangler versions deploy` with percentages);
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-mail-1" below). Use test emails and a test draft; remove nothing you want to keep.

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v5), and the "Removed mail" section is still there.
2. The AI client's account information is **identical** to the copy you saved.
3. **Mail:** list your mail folders (this reads the folder view that this deploy froze: the entries and the roles of the folders), then search, then open a message. This is also the check of the login change: the IMAP login now comes from the binding only.
4. **Mail:** mark a message read, then unread.
5. **Mail:** save a draft, then delete it.
6. **Mail:** ask the client to remove a test message ("delete this email"). It goes to Archive, and the result says it was archived. Then ask the client to move it back to the Inbox (it uses the new id from the result of the removal).
7. **Calendar:** list your calendars and events, then open an event.
8. **Contacts:** search for a contact, then open it. Opening a contact reads and parses its vCard, which is the code this deploy froze; a search alone only reads the contact index.
9. **Check the logs** (next subsection).

This deploy changes no write behaviour; the write steps use test mail only, to show that nothing a write does has changed.

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). In normal use this deploy writes **no** new line.

**The one new line: the built-ins check.** If the check finds a replaced built-in, it writes one line like this (`<cid>` stands for the correlation id of the first authenticated request to the MCP endpoint that the Worker instance served, which is the request that ran the check):

```json
{"level":"error","event":"internal_error","cid":"<cid>","reason":"realm_tampered","count":1}
```

Search for `"reason":"realm_tampered"`. `count` is the number of the captured built-ins that are no longer the originals; the line never names one or carries a value. Because it is an `error` line with the event `internal_error`, a search for `"event":"internal_error"` finds it as well: read the `reason`.

**This line is evidence, not a failure of this deploy.** Nothing was refused and every request went on exactly as before, so **do not roll back for it alone**. Copy the line (with the time and the step that produced it) and report it before the next step, which waits for the line to be understood: it means that something in the running Worker (a library, the platform's runtime or the code itself) had replaced one of the built-ins by the first authenticated request that Worker instance served to the MCP endpoint. At most one such line comes from this path per Worker instance (isolate): it is written on that instance's first authenticated request to the MCP endpoint, of any kind and not only a tool call, and not again, so a few lines over a day can mean that a few instances started, and each says the same thing. **What a clean log means, and what it does not.** It shows only that nothing had replaced a built-in by the time each instance served its first request. It says nothing about a built-in replaced later, during the work of a tool call, and a later step that makes the check refuse must not rest on it alone: the check that runs on every mail call from the second mail step on is the evidence that step needs.

**Roll back and report** if any of these appear:

| Search | Meaning and action |
|---|---|
| `"event":"internal_error"` with a `route` under `/owner` (for example `/owner/login/options` or `/owner/login/verify`) | An internal error during passkey sign-in. Roll back and report |
| `"event":"tool_call"` with `"code":"internal"` for a mail call that worked before this deploy (search, open, mark, draft, remove, move) | A mail call that worked now fails inside the bridge. Roll back and report |
| `"event":"tool_call"` with `"code":"disabled"` for a mail read that worked before this deploy | Mail now sees no usable login binding (the removed fallback). It cannot happen with a configuration that passed `pnpm check:config`; if it does, roll back and report |
| an exception whose message starts `intrinsics:` | The Worker could not start because a built-in the new code captures is missing from the runtime, so every request fails. The boot check inside `deploy:checked` would have refused this before the deploy, so seeing it means the live platform differs from the boot check. Roll back and report |

Section 15's checks still apply: none of its four failure searches should appear (`"code":"upstream_auth_failed"`, `"event":"circuit"`, `"reason":"state_method_missing"`, `"reason":"policy_unavailable"`), and a checker line is a finding, not a reason to roll back. So do section 18's failure searches (`"reason":"remove_setting_unavailable"`, `"reason":"remove_setting_invalid"`, `"reason":"mail_remove_read_failed"`). The log check after about a day, owed from D4c-0, is still owed. *(2026-11-14: done, and clean; see section 15.)*

### Rolling back D4c-mail-1

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-0c version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo**: this deploy changes no schema, adds no storage method and stores nothing new, and the audit rows it writes are the same bytes the D4c-0c code writes. After a rollback nothing visible changes: the owner page, the "Removed mail" switch, `remove` and every other tool behave as they did, and the built-ins check line can no longer appear. **Never roll back further than one step** (see [Rolling back](#rolling-back)). Roll back for a failed sign-in, a failed check above, or one of the failures listed under "Check the logs"; do not roll back for a `realm_tampered` line alone, or for a checker line. Do not edit the Durable Object's storage by hand.

## 20. Updating a live deployment: D4c-mail-2 (iCloud mail category)

This section is for a deployment that already runs D4c-mail-1 (section 19). D4c-mail-2 ("iCloud mail category") is the second of the four D4c-mail steps, and the second of the three that move mail onto the gateway's connector layer ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decision 47). It is the **first deploy in which every iCloud mail tool call runs through the new code**: the mail category and the iCloud mail connector now do the work the mail service did. It is built to change nothing you can see, and the checklist below is how you confirm that on your own mailbox. The third step (the work-mail connectors) is planned and will be deployed on its own after this one is confirmed. *(2026-11-14: this step is deployed, its first real use (3 searches and 53 message reads) logged no failure line, and the third step, D4c-mail-3, is built; section 21 is its checklist.)*

> **Deploy the pending steps in order, each on its own, and do the checks of each before the next.** If they are not all live yet, the order is: D4c-0a (commit `daa6545`, [section 16](#16-updating-a-live-deployment-d4c-0a-the-etag-fix)), then D4c-0b (commit `8208478`, [section 17](#17-updating-a-live-deployment-d4c-0b-remove-storage)), then D4c-0c (commit `e5e1791`, [section 18](#18-updating-a-live-deployment-d4c-0c-remove)), then D4c-mail-1 (commit `20dd784`, [section 19](#19-updating-a-live-deployment-d4c-mail-1-realm)), and only then this one (the commit that adds this section). Never deploy D4c-0c in the same step as D4c-0b, and never deploy two of these steps at once. *(2026-11-14: all five are deployed.)*
>
> **D4c-mail-1 must be live, and its checks passed, before you deploy D4c-mail-2.** D4c-mail-2 contains D4c-mail-1, so deploying it first would deploy both at once, and a failed check could not be traced to one of them.

### What this deploy changes

- **Nothing you can see.** The tools, their descriptions and inputs, their results and errors, the ids and cursors they return, the owner page and the number of tools (19) are the same, and the requests the bridge sends to iCloud, and the storage calls it makes, are the same in the same order.
- **Every iCloud mail call runs through the new code.** The mail service now checks the call as before (the capability switches, the input, the write policy and, for `remove`, your removed-mail setting), then opens the call's one IMAP session exactly where it did, and hands the work to the mail category (the rules: protected folders, limits, the outbound gate, drafts and the Sent copy) and to the iCloud mail connector (the IMAP commands). The connector reaches iCloud only through the handles the gateway gives it, and everything it returns is checked before it is used.
- **The built-ins check of section 19 now also runs on every iCloud mail call**, when the call's connector is created. It still only logs, and nothing is refused. There are now two independent checks, each writing at most one line per Worker instance: the one of section 19, on the instance's first authenticated request to the MCP endpoint, and this one, when a mail call's connector is created, until it first finds something. So one instance can write two lines, one from each.
- **New log lines, written only when something is wrong** (see "Check the logs"): when the connector's output fails its check, when the connector raises an error outside its closed list, or when the mail call cannot be set up.
- **New-form ids are accepted as input.** A message id of the form `m2.…` and an iCloud folder id of the form `f2.icloud.…` are now accepted where today's ids and folder names are, and translated to them at once. Nothing returns such ids yet, so your AI client keeps seeing today's ids; the tool list it receives is byte-identical to before.

### What it does not change

No storage-schema change (still v5), no new Durable Object method, nothing newly stored, no change to `wrangler.jsonc`, to your variables or to your secrets, no change to what the agent may do, to the account information or to the "Removed mail" switch. Calendar, contacts and work mail (`src/linked/`) are untouched, and the request checker of section 15 keeps watching their traffic and refuses nothing.

**Do not link a work account yet.** Linking is paused (section 14), and the work-mail connectors are the next step.

### Deploy

1. Before deploying: confirm that D4c-mail-1 is live and that its checks passed. Then run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (it reads v5, and stays v5) and the audit and backup counts, as in section 15. Have ready: a few test emails in your inbox (one of them with a small text-like attachment, such as a `.txt`, `.csv` or `.ics` file, and one from another sender that you can reply to as a test), a folder to move a test email into and back from (any folder of your own), your Archive folder (step 3 of section 18), and enough mail in the inbox that a search with `limit` 5 has a second page. Note, if you have them, a folder whose name has non-ASCII characters (an accent, another script, an emoji) or a folder nested inside another, and a message larger than 4 MB.
2. Optionally run the checks first without deploying (nothing is deployed and Cloudflare is not contacted):

   ```bash
   pnpm run deploy:checked --checks-only
   ```

3. Run the checked deploy and note the **rollback target** (the D4c-mail-1 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   It runs, stopping at the first failure, `pnpm install --frozen-lockfile`, `pnpm typecheck`, `pnpm test` (accepted with exactly the two placeholder failures of `test/security/config.test.ts`), `pnpm test:e2e`, `pnpm check:config`, `pnpm run test:boot`, `pnpm test:rehearsal` and the dry-run build, then asks you to type `deploy`. The unit tests include the mail differential test in its normal budget (2,040 comparisons of the new mail code against a frozen copy of the old). The rollback rehearsal is relabelled for this step: it pairs the D4c-mail-1 version (commit `20dd784`) with the tree being deployed, both schema v5 because this deploy adds no schema change, so its step lines carry the labels D4c-mail-1 and D4c-mail-2. It must end with a line that reads `rehearsal: OK — D4c-mail-1 -> D4c-mail-2 -> D4c-mail-1 -> D4c-mail-2 on one persisted store`, followed by the commit and the checkout it used in parentheses. If its lines name D4c-0c or `e5e1791` instead, you are not deploying the commit that adds this section: stop. If it fails, its last line says it is not safe to deploy: do not deploy, and do not skip the rehearsal. Deploy as one full deployment; there is no gradual rollout.

Do not:

- deploy D4c-mail-2 in the same step as D4c-mail-1, or before D4c-mail-1 is live and confirmed;
- roll back more than one step;
- use split or gradual deployments (`wrangler versions deploy` with percentages);
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-mail-2" below). Use test emails and test drafts; remove nothing you want to keep. Every mail step uses a harmless action; in each, **a correct result looks exactly like the same request did before this deploy**.

Steps 5, 7, 8, 10, 13 and 14 go beyond using each tool once. They are there because they are the paths whose behaviour on a real mailbox no fake can prove: many real messages, your real folder names and real drafts and replies going through the new code and its new output checks. It is the same kind of gap the first deploy of this series had: D4c-0's checklist found that iCloud reports a calendar event's etag in a form none of the test fakes produced (section 16).

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v5), and the "Removed mail" section is still there.
2. The AI client's account information is **identical** to the copy you saved.
3. **List your mail folders** (`mail_list_folders`). The same folders as before, with their roles (`inbox`, `sent`, `drafts`, `trash`, `junk`, `archive`) and message and unread counts. One of them has the role `archive`.
4. **Search your inbox with a small limit, then fetch the next page** (`mail_search` with `"limit":5`, then again with the `nextCursor` it returned and the same filters). Each page lists messages newest first, with sender, subject, date, flags and a snippet; the ids start with `m1.` and the cursor with `p1.`; the second page continues where the first ended, with no message twice.
5. **Search with the largest limit in several folders** (`mail_search` with `"limit":50`, once each in the inbox, in Sent Messages and in Junk, and, if you have one, in a folder whose name has non-ASCII characters or that is nested inside another, using the folder name `mail_list_folders` showed). This sends many real messages, with whatever unusual senders, subjects, dates and encodings they hold, through the new output checks. Correct: each search answers a list like before this deploy (up to 50 messages, newest first, the folder shown as `mail_list_folders` named it), or an empty list for an empty folder. A refusal or an `upstream_unavailable` error here is a failure: look for the log line `connector_output_invalid` (next subsection). Nothing to undo: searches change nothing.
6. **Open a message** (`mail_get`): its text, its attachments listed with their `index`, and it is **not** marked read. **Then read its text-like attachment** (`mail_get_attachment` with that `index`): its text. If none of your messages has a text-like attachment, skip the second half and note it.
7. **Optional: open a message larger than 4 MB** (`mail_get`), if you have one. Above 4 MB the bridge reads only the first part of a message, a separate path. Correct: the text of its beginning, with the body marked truncated (`truncated` is `true`), and `attachmentsComplete` is `false` (the attachments found in that first part are listed, none of them readable), as before this deploy; it is not marked read. Nothing to undo. Skip it if no message is that large.
8. **Mark a test message read, then unread, then flag it, then unflag it** (`mail_update` with `markRead: true`, `markRead: false`, `flagged: true`, `flagged: false`). Apple Mail shows each change. Each result has one entry with `ok: true`. The message ends as it started.
9. **Move a test message to your folder, then back to the Inbox** (`mail_update` with `moveTo`, then `moveTo: "inbox"` with the `newId` the first result gave). Apple Mail shows it in the folder, then back in the Inbox.
10. **Put a test message in Trash, then move it back** (`mail_update` with `trash: true`; then `mail_update` with `moveTo: "inbox"` and the `newId` the first result gave). The new code now finds the Trash folder through the connector's description of your folders. Correct: the first result has one entry with `ok: true` and a `newId`, and Apple Mail shows the message in Trash (Deleted Messages); after the second call it is back in the Inbox. If the second call fails, move the message back in Apple Mail.
11. **Remove a test message under the current setting** ("delete this email", which the client sends as `remove`). With Archive chosen, the result says it was archived (`removal` is `archived`, `removeTo` is `archive`), and Apple Mail shows it in Archive. With Trash chosen, it goes to Trash and the result says so. Then ask the client to move it back to the Inbox (with the new id).
12. **Save a draft** (`mail_draft`, to your own address, with a subject such as "Pyramid test draft"). The result has a `draftId` (or `null` if the server did not report one) and a `messageIdHeader`; Apple Mail shows the draft in Drafts. Delete it in Apple Mail.
13. **Remove a test draft.** Save another draft to your own address first (as in step 12), then ask the client to delete it (`remove` with the draft's id). Correct: the draft goes to Trash, never to Archive, under either setting. With Archive chosen, its `removal` is `draft_trashed` and the `outcome` says "1 draft(s) moved to Trash (drafts are not archived)"; with Trash chosen, its `removal` is `trashed` ("1 moved to Trash"). Apple Mail shows it in Trash and no longer in Drafts. Nothing to undo: delete it from Trash in Apple Mail if you like.
14. **Save a reply as a draft** (`mail_draft` with `replyToId` naming a test message from another sender, no `to`, an empty subject and a short body). Reading the original of a reply is a new command sequence on real data. Correct: the draft is in Drafts, addressed to the original's sender (to its Reply-To address, if it has one), with the subject `Re: ` followed by the original's subject, and the original's text quoted below your body. Then delete the draft in Apple Mail.
15. **A send, only if you choose to** (`mail_send` to your own address). If your address is on `OUTBOUND_ALLOWLIST`, the result says `disposition: "sent"` and the message arrives, with a copy in Sent. Otherwise (with the shipped empty allowlist, every send) the result says `disposition: "draft"` with the reason `not_allowlisted` or `allowlist_invalid`, nothing is sent, and the draft is in Drafts: that is the correct result; delete the draft. Skipping this step is fine.
16. **Calendar and contacts, one read each** (list your calendars and events; search for a contact). They are untouched by this deploy and behave as before.
17. **Check the logs** (next subsection).

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). Every line of one tool call carries the same `cid`. In normal use this deploy writes **no** new line: each mail check above shows its `"event":"tool_call"` line with its `"tool"` and `"code":"ok"`, and no line beyond those the same action wrote before this deploy (the send of step 15 also shows its usual `gate` line, and a message that is actually sent its usual `"event":"upstream"` line with `"reason":"sent"`).

**Roll back and report** if any of these appear for a mail call that worked before this deploy (copy the line, its time and the step that produced it):

| Search | What it means | What to do |
|---|---|---|
| `"reason":"connector_output_invalid"` (event `upstream`, level `error`) | The iCloud mail connector returned data that failed its check, so the call answered `upstream_unavailable` (a read is retried once first, and the retry meets the same answer). The line has the fields `connector` (`icloud-mail`), `tool`, `method` (the connector method, such as `search` or `listContainers`), `route` (where in the data the check failed, such as `$.items.0.local`, never a value) and `code` (the kind of failure). It means the new code does not accept something your mailbox holds, such as an unusual folder name or date | Roll back and report the line: it is the failure the new output checks can newly cause on real data |
| `"event":"internal_error"` with `"reason":"connector_error"` | The connector raised an error outside its closed list, so the call answered a bare `internal` error. The line has `connector`, `tool`, `method`, `errName` (`bridge_error`, `error` or `other`, never a name the connector chose) and, when it was one, the error `code` | Roll back and report |
| `"event":"internal_error"` with `"reason":"core_error_altered"` or `"core_error_detail_dropped"` | An error the gateway's own IMAP session raised no longer matched what was recorded when it was raised (this cannot happen: such an error is frozen at that moment, and the check stays as a second line), or carried a detail outside the closed rules; the client got the error as the session raised it, or with only its well-formed fields | Report it. Roll back if mail calls now fail that did not before |
| `"event":"internal_error"` with `"reason"` `binding_unavailable`, `connector_unavailable`, `connector_malformed`, `connector_mismatch`, `checker_unavailable` or `capabilities_invalid` | The mail call could not be set up (the account's mail binding, its connector, or the connector's declaration could not be used), so every mail call answers a bare `internal` error before any connection. The line has `tool`, and `connector` (and for `checker_unavailable` a `code`) where known | Roll back and report: mail does not work at all |
| `"event":"internal_error"` with `"reason"` naming a mail tool: `"reason":"mail_list_folders"`, `"reason":"mail_search"`, `"reason":"mail_get"`, `"reason":"mail_get_attachment"`, `"reason":"mail_update"`, `"reason":"mail_draft"` or `"reason":"mail_send"` | Something in the mail code threw an error that is not one of the bridge's own, and the mail service's last guard turned it into a bare `internal` error. This is the line a bug in the new code would most likely write. It looks like `{"level":"error","event":"internal_error","cid":"<cid>","reason":"mail_search","errName":"TypeError"}`: `reason` is the tool, and `errName` is the name of the kind of error (such as `TypeError`), never a message or a value | Roll back and report the line |
| `"event":"tool_call"` with `"code":"internal"` for a mail tool (`mail_list_folders`, `mail_search`, `mail_get`, `mail_get_attachment`, `mail_update`, `mail_draft`, `mail_send`) | A mail call failed inside the bridge. Look for one of the lines above with the same `cid`, in particular the line whose `reason` is the mail tool's name (the row just above); the client itself is shown only a bare internal error | Roll back and report |
| `"event":"tool_call"` with `"code":"upstream_unavailable"` for a mail call that worked before | Possibly the connector check above; otherwise iCloud was briefly unavailable | Retry once. If it repeats, look for a `connector_output_invalid` line with the same `cid`; if there is one, roll back and report |

**The built-ins check (section 19).** A line `{"level":"error","event":"internal_error","cid":"<cid>","reason":"realm_tampered","count":N}` may now also come from a mail call, with `"connector":"icloud-mail"` before `count`; one Worker instance can write one line of each form. As in section 19, it is evidence, not a failure of this deploy: nothing was refused, so **do not roll back for it alone**; copy it and report it before the next step.

**Section 15's request-checker lines** (`"event":"upstream"` with `reason` `route_unmatched`, `host_unmatched`, `final_host_unmatched`, `url_differs`, `limit_differs`, `write_ambiguous`, `connector_unknown`, `checker_unavailable`, `checker_error` or `observe_capped`) still concern calendar and contacts traffic only (iCloud mail uses IMAP, which that checker does not watch). They are findings, not reasons to roll back, as in section 15.

Section 15's failure searches still apply (`"code":"upstream_auth_failed"`, `"event":"circuit"`, `"reason":"state_method_missing"`, `"reason":"policy_unavailable"`), and so do section 18's (`"reason":"remove_setting_unavailable"`, `"reason":"remove_setting_invalid"`, `"reason":"mail_remove_read_failed"`) and section 19's (`"event":"internal_error"` with a `route` under `/owner`; an exception whose message starts `intrinsics:`). None should appear.

### Rolling back D4c-mail-2

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-mail-1 version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo in storage**: this deploy changes no schema, adds no storage method and stores nothing new, and it makes the same storage calls with the same keys as D4c-mail-1. The one piece of state the new code may have left is the cached list of your mail folders, which lives for up to ten minutes; it was written by the same session code in the same form as before, so the D4c-mail-1 version reads it as its own. The records that keep a sent message's Sent copy to one are keyed by its Message-ID exactly as before, so the D4c-mail-1 version honours them. No new-form id was ever returned, so nothing your AI client holds depends on this deploy; after a rollback, an `m2.…` id given as input is refused as invalid input, and an `f2.icloud.…` folder id is handled as before this deploy: up to the old 200-character cap on a folder name it is taken as a literal folder name (and so not found), and a longer one is refused as invalid input for its field (`folder` or `moveTo`). Everything else behaves as it did. **Never roll back further than one step** (see [Rolling back](#rolling-back)). Roll back for a failed sign-in, a failed check above, or one of the failures listed under "Check the logs"; do not roll back for a `realm_tampered` line alone, or for a request-checker line. Do not edit the Durable Object's storage by hand.

### Still owed from earlier deploys

- **The log check after about a day of normal use, owed from D4c-0** (section 15): it is the gate for the first deploy that enforces the request checker (D4c-mail-3, for work mail only). Do it once more after this deploy has run for a day, with the searches of this section added; mail calls you did not make during the checks (other folders, older messages) are what it adds. *(2026-11-14: done over about 22 hours of the version carrying this deploy, and clean: no request-checker observation line and no errors; see section 15. Still unexercised live: attachments, every mail update action including move, `trash` and `remove`, drafts, send, paging and messages over 4 MB.)*
- **A `realm_tampered` line reported after section 19, if any**, must be understood before the next step, as section 19 says.

## 21. Updating a live deployment: D4c-mail-3 (linked mail, enforcing)

This section is for a deployment that already runs D4c-mail-2 (section 20). D4c-mail-3 ("linked mail, enforcing") is the third of the four D4c-mail steps, and the third and last of those that move mail onto the gateway's connector layer ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decision 47; what was built is in [GATEWAY-CONTRACTS.md C§21](GATEWAY-CONTRACTS.md#c21-amendments-from-the-d4c-mail-3-build)). It moves the two optional, read-only **work-mail accounts** (Microsoft 365 and Gmail) onto the new code, and it is the **first deploy in which the request checker refuses** instead of only watching: for Microsoft 365 and Gmail requests, and for nothing else.

**This deploy cannot be tested on work mail.** Both work-mail switches are off in the shipped configuration, and linking is paused until a later update (section 14), so none of the new work-mail code runs on your deployment. It was tested with recorded traffic, frozen copies of the old work-mail code compared with the new code over many generated cases, and the conformance tests. The checks below therefore show that **nothing else changed**. Do not link a work account, and do not switch work mail on, to test it.

> **D4c-mail-2 must be live, and its checks passed, before you deploy D4c-mail-3.** It is: you deployed D4c-0a to D4c-mail-2 on 2026-11-14, and the log check owed from D4c-0 was done on 2026-11-14 and was clean (see "Prerequisites" below). D4c-mail-3 contains D4c-mail-2, so never deploy it in place of a step that is not yet live.

### What this deploy changes

- **Nothing you can see**, with work mail switched off as shipped. The tools, their descriptions and inputs, their results and errors, the ids and cursors, the owner page and the number of tools (19) are the same; iCloud mail, calendar and contacts work exactly as before.
- **Work mail runs through the new code.** When work mail is switched on (not in your configuration), each work-mail read goes through the mail category and a work-mail connector (`graph-mail` for Microsoft 365, `gmail-mail` for Gmail), which reaches the provider only through the gateway's handles. The connector never sees a token.
- **The request checker refuses work-mail requests it does not recognize.** Every Microsoft 365 and Gmail request is checked against the declared list of requests before any token is fetched; one that does not match is refused and logged, and nothing is sent. One work-mail tool call may also send at most as many requests as the old code ever could in one call (66 for Microsoft 365, 52 for Gmail); a further one is refused the same way. Calendar and contacts traffic is still only watched, as in section 15.
- **New log lines, written only when something is wrong with work mail** (see "Check the logs"). None can appear while work mail is off.
- **Shared code changed underneath iCloud mail, with no change in behaviour.** This deploy changes files the iCloud mail path shares with the work-mail path: the connector handles, the file holding the mail call path, the mail data model (whose cap on folder-name length is larger now), the connector contract's types and the request checker. The evidence that iCloud mail behaves exactly as before is the iCloud comparison of section 20, re-run in full (all six seeds, 73,278 comparisons) after the last code change of this step with its pinned numbers unchanged, and the recorded iCloud scenarios, which pass unchanged.
- **Small declared differences in rare failure cases** of work mail, all listed in GATEWAY-CONTRACTS.md C§21.9 (for example, an unusual message id is now refused instead of being sent, and requests the old code still sent after a call had already failed are no longer sent).

### What it does not change

No storage-schema change (still v5), no new Durable Object method, nothing newly stored, no change to `wrangler.jsonc`, to your variables or to your secrets, no change to what the agent may do, to the account information or to the "Removed mail" switch. No write is possible on a work account (none was before). The built-ins check of section 19 still only logs.

### Prerequisites

- **D4c-mail-2 is live and its checks passed.** You deployed the five pending steps (D4c-0a, D4c-0b, D4c-0c, D4c-mail-1, D4c-mail-2) on 2026-11-14; the live logs show a single new Worker version serving from about 04:11 UTC that day. Its first real use of the new iCloud mail path, 3 searches and 53 message reads on your mailbox, logged no failure line of any kind.
- **The log check after about a day, owed from D4c-0, is done.** It was done on 2026-11-14 over about 22 hours of that version and was clean: no request-checker observation line and no errors. On the same version, the calendar update and delete that used to fail with a conflict succeed (the etag fix of section 16 works live).
- **Still unexercised on the live deployment** (from section 20): attachments, every mail update action (flags, move, `trash`, `remove`), drafts, send, paging and the path for messages over 4 MB. Steps 5 to 8 below exercise several of them on the way; they are not prerequisites of this deploy, which changes no iCloud mail behaviour (it does change code the iCloud path shares; see "What this deploy changes").
- **Work mail stays off and nothing is linked.** Do not link a work account (linking is paused until a later update).

### Deploy

1. Before deploying: run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (it reads v5, and stays v5) and the audit and backup counts, as in section 15. Have a test email ready in your inbox (ideally one with a small text-like attachment) and a folder name you know. Run the deploy from a **clean checkout of the commit that adds this section**: `pnpm run deploy:checked` refuses to start when `git status` shows any uncommitted or untracked file (this holds for every step).
2. Optionally run the checks first without deploying (nothing is deployed and Cloudflare is not contacted):

   ```bash
   pnpm run deploy:checked --checks-only
   ```

3. Run the checked deploy and note the **rollback target** (the D4c-mail-2 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   It runs the same checks as in section 20, then asks you to type `deploy`. The unit tests now include the work-mail comparison in its normal budget (2,900 comparisons of the new work-mail code against frozen copies of the old) besides the iCloud mail comparison (2,040). The rollback rehearsal is relabelled for this step: it pairs the D4c-mail-2 version (commit `178a0fc`) with the tree being deployed, both schema v5 because this deploy adds no schema change, so its step lines carry the labels D4c-mail-2 and D4c-mail-3. It must end with a line that reads `rehearsal: OK — D4c-mail-2 -> D4c-mail-3 -> D4c-mail-2 -> D4c-mail-3 on one persisted store`, followed by the commit and the checkout it used in parentheses. If its lines name D4c-mail-1 or `20dd784` instead, you are not deploying the commit that adds this section: stop. If it fails, its last line says it is not safe to deploy: do not deploy, and do not skip the rehearsal. Deploy as one full deployment; there is no gradual rollout.

Do not:

- deploy D4c-mail-3 in the same step as D4c-mail-2, or before D4c-mail-2 is live and confirmed (it is);
- switch work mail on or link a work account to test this deploy;
- roll back more than one step;
- use split or gradual deployments (`wrangler versions deploy` with percentages);
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-mail-3" below). Use a test email and a test draft; remove nothing you want to keep. Every step uses a harmless action, and **a correct result looks exactly like the same request did before this deploy**.

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v5), and the "Removed mail" section is still there.
2. **The AI client's account information is identical to the copy you saved.** In particular, `capabilities` still shows `"m365.mail.read": false` and `"gmail.mail.read": false` (work mail off), and `mailAccounts` lists only the `icloud` account. If either work-mail capability is `true`, work mail is switched on in your live configuration: stop and report it before going on, because then this deploy's new code is live for that account.
3. **The owner page's "Linked work accounts" section is unchanged** (the interim text, no link, no Link button).
4. **List your mail folders** (`mail_list_folders`). The same folders as before, with their roles and counts.
5. **Search your inbox, then open a message** (`mail_search`, then `mail_get` with an id from the result): the same kind of result as before, and the message is not marked read. If the message has a text-like attachment, **read it** (`mail_get_attachment` with its `index`).
6. **Mark the test message read, then unread** (`mail_update` with `markRead: true`, then `markRead: false`). Apple Mail shows each change.
7. **Save a test draft** (`mail_draft`, to your own address), see it in Drafts, then delete it in Apple Mail.
8. **Optionally, fetch a second page** of a search (`mail_search` with `"limit":5`, then again with the `nextCursor`), which section 20's live use has not exercised yet.
9. **Calendar and contacts, one read each** (list your calendars and events; search for a contact). They are untouched by this deploy.
10. **Check the logs** (next subsection).

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks above, as in section 15, and afterwards search the Cloudflare dashboard (Workers & Pages → Observability). Every line of one tool call carries the same `cid`. In normal use, with work mail off, this deploy writes **no** new line: each check above shows its `"event":"tool_call"` line with its `"tool"` and `"code":"ok"`, and nothing beyond what the same action wrote before.

**None of the lines below can come from work mail while it is off**, because no work-mail code runs: immediately after this deploy, with work mail off, nothing of the work-mail path runs at all, so no line naming `graph-mail` or `gmail-mail` can appear. (One row, the `internal_error` line whose `reason` is a mail tool, can also come from iCloud mail, as in section 20.) Seeing a work-mail line means that work mail is running on your deployment (check step 2) or that something is wrong. Copy the line, its time and the step that produced it, and act as the table says.

**Why the table says "fix deploy" and not "roll back" for work-mail lines.** These lines will first matter at the later update that switches work mail on, several deploys from now. By then a one-step rollback no longer returns to the old work-mail code (and a still later phase deletes the frozen copies of it), so rolling back would not help. What helps then is a **fix deploy**, usually a change to the work-mail connector's declaration or to the connector, with work mail switched off again in the meantime if work-mail reads fail. That update's checklist will plan for it.

| Search | What it means | What to do |
|---|---|---|
| `"code":"route_refused"` or `"code":"host_refused"` (event `upstream`, level `warn`) | The request checker refused a work-mail request before any token was fetched and sent nothing; the AI client got an `internal` error. The line looks like `{"level":"warn","event":"upstream","cid":"<cid>","route":"<route>","code":"route_refused","reason":"<rule>"}`: `route` names the declared request it was checked against (when there is one) and `reason` the rule that refused it, never a value or an address. A line with `"reason":"requests_capped"` (and `code` `route_refused`) means one tool call tried to send more requests than the replaced code ever could (66 for Microsoft 365, 52 for Gmail) and the rest were refused before any token was read. Search for the `code` value, not the `reason` | Report it. If work-mail reads that should work fail with it, switch work mail off and plan a fix deploy (usually to the connector's declaration) |
| `"reason":"connector_output_invalid"` with `"connector":"graph-mail"` or `"connector":"gmail-mail"` (event `upstream`, level `error`) | A work-mail connector returned data that failed its check (the fields are those of section 20's row), so the call answered `upstream_unavailable` | Report it. If work-mail reads that should work fail with it, switch work mail off and plan a fix deploy (usually to the connector) |
| `"event":"internal_error"` with `"reason":"connector_error"` and `"connector":"graph-mail"` or `"connector":"gmail-mail"` | A work-mail connector raised an error outside its closed list; the call answered a bare `internal` | Report it. If work-mail reads that should work fail with it, switch work mail off and plan a fix deploy (usually to the connector) |
| `"event":"internal_error"` with `"reason":"core_error_altered"` or `"reason":"core_error_detail_dropped"` and `"connector":"graph-mail"` or `"connector":"gmail-mail"` (with `tool` and `method`) | An error the bridge itself raised below the work-mail connector (the token vault, the outgoing-request layer or the request checker's handle) came back through the connector changed, so the client got the error as it was raised (`core_error_altered`), or carried a detail outside the closed rules, so the client got only its well-formed fields (`core_error_detail_dropped`). Neither should ever happen: the first means connector code tampered with such an error, the second a bridge error with a detail the work-mail rules do not cover | Report it. If work-mail calls fail because of it, switch work mail off and plan a fix deploy |
| `"event":"internal_error"` with `"reason"` `connector_unavailable`, `connector_malformed`, `connector_mismatch`, `checker_unavailable` or `capabilities_invalid`, and `"connector":"graph-mail"` or `"connector":"gmail-mail"` | A work-mail call could not be set up (its connector or declaration could not be used), so every call of that account answers `internal`. (A `checker_unavailable` on an `upstream` line is section 15's observation, not this) | Report it, switch work mail off and plan a fix deploy |
| `"event":"internal_error"` with `"reason"` naming a mail tool (`"reason":"mail_search"` and so on, as in section 20) | Something in the mail code threw an error that is not one of the bridge's own. For an iCloud call it is section 20's row, and it **can appear right after this deploy**; it can also come from the work-mail code, but only while work mail is on | For an iCloud call (work mail off, as shipped): roll back one step and report. For a work-mail call: report it, switch work mail off and plan a fix deploy |
| A request-checker line of section 15 (`"event":"upstream"` with `reason` `route_unmatched`, `host_unmatched`, `final_host_unmatched`, `url_differs`, `limit_differs`, `write_ambiguous`, `connector_unknown`, `checker_unavailable`, `checker_error` or `observe_capped`) with `"connector":"graph-mail"` or `"connector":"gmail-mail"` | The watching checker still sees work-mail requests one layer below the refusing one, after they were checked; it should never find anything in them | Report it. For calendar and contacts these lines are findings, not reasons to roll back, as in section 15 |

**The built-ins check (section 19).** A `realm_tampered` line may also come from a work-mail call (with `"connector":"graph-mail"` or `"gmail-mail"` before `count`), but not while work mail is off. As in section 19 it is evidence, not a failure: **do not roll back for it alone**; copy it and report it.

Section 20's searches still apply to iCloud mail (`connector_output_invalid`, `connector_error`, `core_error_altered`, `core_error_detail_dropped`, the wiring reasons and the mail service guard's line, each with `"connector":"icloud-mail"` where the line has a connector), and so do section 15's failure searches (`"code":"upstream_auth_failed"`, `"event":"circuit"`, `"reason":"state_method_missing"`, `"reason":"policy_unavailable"`), section 18's (`"reason":"remove_setting_unavailable"`, `"reason":"remove_setting_invalid"`, `"reason":"mail_remove_read_failed"`) and section 19's (`"event":"internal_error"` with a `route` under `/owner`; an exception whose message starts `intrinsics:`). None should appear.

### Rolling back D4c-mail-3

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-mail-2 version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo**: this deploy changes no schema, adds no storage method and stores nothing new, and work-mail ids and cursors are the same bytes in both versions, with one corner: a Microsoft 365 search in a folder whose id the bridge can only represent in its index form returns a next cursor in that form where the old code's carried the plain id, and both versions refuse such a cursor on the next page anyway. After a rollback, work mail (if it were on) runs on the old code again, with the request checker watching it instead of refusing; nothing else changes. **Never roll back further than one step** (see [Rolling back](#rolling-back)). Roll back for a failed sign-in, a failed check above, or the iCloud line the table above says to roll back for; do not roll back for a `realm_tampered` line alone, or for a calendar or contacts request-checker line. A one-step rollback helps only right after this deploy: the work-mail lines of the table can first appear at the later update that switches work mail on, when a rollback no longer returns to the old work-mail code, and the table says what to do then. Do not edit the Durable Object's storage by hand.

### Still owed

- **The first real test of work mail.** Nothing of this deploy can be exercised while work mail is off. Its first real use will be your first session with a linked work account, after the later update that brings linking back. That update's checklist should include, per provider, a folder listing, a search with a second page, opening a message and reading an attachment, followed by the searches of "Check the logs" above (`"code":"route_refused"` and `"code":"host_refused"`, including `"reason":"requests_capped"`; `connector_output_invalid`, `connector_error`, `core_error_altered` and `core_error_detail_dropped` naming `graph-mail` or `gmail-mail`; and the Microsoft 365 connector's `"code":"skip_malformed"` and `"code":"page"` lines) and the searches of [LIVE-TEST.md section 10](LIVE-TEST.md#10-work-mail-accounts-only-if-you-linked-one), before you rely on work mail. Real Microsoft 365 ids and paging links have never been seen by this code, and a rollback will no longer return to the old work-mail code by then, so that update must plan to **fix forward**: a fix deploy, with work mail switched off in the meantime if reads fail.
- **A refresh token left stale after a refused storage write.** In a rare corner (a storage failure on a token rotation write, in a call that also contains a request the new code refuses or cannot address), the new work-mail code can leave a work account's stored refresh token stale where the old code could have repaired it, and the account would then need to be linked again. The bridge is to retry such a write, or carry the newest token to the next call, before the update that switches work mail on.
- **The iCloud mail paths still unexercised live** (see "Prerequisites"): use them in normal work, and look at section 20's searches when you first do.
- **A `realm_tampered` line reported after section 19 or 20, if any**, must be understood before the step that makes the built-ins check refuse.

**Next:** D4c-mail-4 (section 22) may follow right after this deploy, once the checks above have passed.

---

## 22. Updating a live deployment: D4c-mail-4 (unsubscribe and message bodies)

This section is for a deployment that runs D4c-mail-3 (section 21, commit `56f7f2a`). D4c-mail-4 ("unsubscribe and message bodies") is the fourth D4c-mail step ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13), decisions 49, 50 and 51; what was built is in [GATEWAY-CONTRACTS.md C§22](GATEWAY-CONTRACTS.md#c22-amendments-from-the-d4c-mail-4-build)). It exists because on 2026-11-14 you reported that your AI client, asked to unsubscribe you from mailing lists, could not find the unsubscribe links (the live logs of that session show 3 searches and 53 message reads, all successful).

**What was not tested:** nothing in this deploy was checked against your real newsletters (every test message is constructed), the work-mail paths were tested only against scripted provider servers, and the comparisons with the frozen old code do not compare the new body rendering with the old one. The checks below are the first real test.

**Unlike sections 19 to 21, this deploy changes what you see**, on purpose: `mail_get` now reports a newsletter's unsubscribe addresses, and email bodies read differently (links, the end of long emails, the HTML version of newsletters whose plain-text version is a stub). **The bridge never unsubscribes you itself and never opens a link** (decision 49): it only shows the addresses the sender put in the email. The AI client is told to show you an https address to open yourself, and to unsubscribe by email only by saving a draft for you to send; the bridge cannot make it do either.

> **D4c-mail-3 must be deployed, and its checks passed, before you deploy D4c-mail-4.** The two may be deployed **back to back**, in this order (decision 50): deploy section 21's commit from a clean checkout of that commit, run all of section 21's checks ("Verify, in this order" steps 1 to 10, including its log searches), and only then deploy this section's commit from a clean checkout of **its** commit. **If section 21's checks fail, roll back D4c-mail-3 as section 21 says and do not deploy this step.** Never deploy D4c-mail-4 in place of D4c-mail-3, and never skip section 21's checks: a rollback from D4c-mail-4 returns to D4c-mail-3, so D4c-mail-3 must be known good.

### What this deploy changes

- **Unsubscribe addresses.** When an email carries the standard unsubscribe headers, `mail_get` adds an `unsubscribe` entry at the end of its result: up to two `https` links, up to two `mailto` addresses (each with any subject and body the sender set) and `oneClick` (whether the sender declares one-click unsubscribe). Only addresses that pass strict checks are shown; an email without usable headers has no `unsubscribe` entry at all. The addresses come from the sender. The AI client is told to show you an https address to open yourself and never to open it, and to unsubscribe by email only from a mailto entry of `unsubscribe`, only by saving a draft (`mail_draft`, never `mail_send`), telling you the address, subject and body and leaving the draft for you to send. Drafts only, because a sender can name an address on your allowlist as its unsubscribe address, and `mail_send` to an allowlisted address goes out without a draft. **Known limit:** a mailto address is shown in lower case, the way the bridge writes every recipient, so the draft holds exactly the address you were shown; an unsubscribe address whose capital letters matter to the sender may therefore not work by email.
- **Links in HTML email.** Links show as `text [address]` with their scheme (`https:`, `http:` and now `mailto:`; a `tel:` number too); other kinds of link (`javascript:`, `data:`, relative links) show as their text only. An address over 200 characters is replaced by the note `⟪link address omitted⟫` instead of vanishing, unless it is at most 2,048 characters and either the email's plain-text version writes the same address out, or the link's text (or the text just before it in the same paragraph, back to the previous link) contains an unsubscribe word in one of eight languages (such as "unsubscribe", "opt out", "preferences", "abmelden", "désabonner"); at most three such unsubscribe links per email keep their address, those whose own text has the word first, then the last ones. In a one-line footer such as "Unsubscribe | Privacy Policy | Terms | Contact us", only the Unsubscribe link keeps a long address. A link with no text, such as an image link, is labelled `⟪image link⟫` or `⟪link⟫`.
- **Notes in `⟪ ⟫` are the bridge's own.** In an email body or attachment text, text between `⟪` and `⟫` is always one of the bridge's six notes; the same brackets written by the sender come out as `«` and `»` (also in the `unsubscribe` entry's subject and body). Subjects, sender names and filenames are not converted.
- **The whole of an HTML email is read.** Before, an email whose HTML hid part of itself in a particular way could show the hidden part and lose the visible text around it; that is fixed.
- **The end of long emails.** A body longer than `maxChars` (20,000 by default) now keeps its beginning **and its end**, joined by `⟪middle of the email omitted⟫` on its own line, with `truncated: true` and `originalChars` the full length. The result is no longer than before. When a whole result is too large and the bridge has to shorten a body, the body also keeps its end. An iCloud email over 4 MB still shows only its beginning.
- **Newsletters whose plain-text version is a stub.** When an email's plain-text version is much thinner than its HTML version, the HTML version is shown, and `bodySource` says `html`.
- **Replies and forwards** quote the original under the same rules (decision 51): a quoted newsletter comes from its HTML version when its plain part is a stub, quoted links carry the notes, and a forward of a very long original carries its beginning and its end. Recipients, the allowlist and every limit are unchanged.
- **The `mail_get` description** is rewritten to explain all of this. Your AI client keeps the tool list of a conversation that was already open, and the bridge announces no change, so **start a new conversation** after this deploy.
- **Ordinary email that fits is unchanged**: a plain-text email or text attachment that fits within `maxChars` (20,000 by default; 50,000 for an attachment), and HTML email whose links are ordinary web links of up to 200 characters, read as before. A plain-text email longer than `maxChars` now comes back as its beginning, `⟪middle of the email omitted⟫` and its end, instead of its beginning only.

### What it does not change

No storage-schema change (still v5), no new Durable Object method, nothing newly stored, no change to `wrangler.jsonc`, to your variables or to your secrets, no new secret. No input of any tool changes, and no other tool's description; ids and cursors are the same bytes. No request to iCloud, Microsoft 365 or Gmail changes, and the bridge makes no new kind of request: it never fetches a link. **No new log line**: this step logs nothing. Work mail stays off, and the built-ins check of section 19 still only logs.

### Prerequisites

- **D4c-mail-3 is deployed and section 21's checks passed** (back to back is fine, see above).
- **A few real newsletters in your iCloud inbox**: one with an unsubscribe link in its footer, one long one, and if you can find one, one whose plain-text version is only a "view this email in your browser" line (before this deploy, `mail_get` of such a newsletter returns little more than that line, with `bodySource` `text`). Also an ordinary short plain-text email, one with a text attachment, and if you have one, a long plain-text email (more than 20,000 characters). Note the subjects so you can ask for them.
- **Your allowlist as you have set it.** You do not need to change `OUTBOUND_ALLOWLIST` for these checks: the optional unsubscribe check saves a draft and never sends.
- **Work mail stays off and nothing is linked.**

### Deploy

1. Before deploying: run your AI client's account information tool and **save its output**, and note the owner page's storage-schema line (v5, and it stays v5). Run the deploy from a **clean checkout of the commit that adds this section**: `pnpm run deploy:checked` refuses to start when `git status` shows any uncommitted or untracked file.
2. Optionally run the checks first without deploying:

   ```bash
   pnpm run deploy:checked --checks-only
   ```

3. Run the checked deploy and note the **rollback target** (the D4c-mail-3 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   It runs the same checks as in section 21, then asks you to type `deploy`. The unit tests now include newsletter scenarios in the iCloud mail and work-mail comparisons and the tests of the new rendering rules, and the end-to-end tests include the newsletter file (`test/e2e/mail-unsubscribe.test.ts`). The rollback rehearsal is relabelled for this step: it pairs the D4c-mail-3 version (commit `56f7f2a`) with the tree being deployed, both schema v5 because this deploy adds no schema change. It must end with a line that reads `rehearsal: OK — D4c-mail-3 -> D4c-mail-4 -> D4c-mail-3 -> D4c-mail-4 on one persisted store`, followed by the commit and the checkout it used in parentheses. If its lines name D4c-mail-2 or `178a0fc` instead, you are not deploying the commit that adds this section: stop. If it fails, do not deploy and do not skip it. Deploy as one full deployment.

Do not:

- deploy D4c-mail-4 in place of D4c-mail-3, or before section 21's checks have passed;
- switch work mail on or link a work account to test this deploy;
- roll back more than one step;
- use split or gradual deployments;
- edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure (see "Rolling back D4c-mail-4" below). Use test drafts, and delete them afterwards. **Never ask the client to open an unsubscribe link for you**: the point of these checks is that it shows you the address.

1. **Sign in on the owner page with a passkey. This first.** The storage-schema line is unchanged (v5).
2. **The AI client's account information is identical to the copy you saved** (work mail still off).
3. **Start a new conversation** in the AI client, so that it fetches the new tool list.
4. **Unsubscribe options.** Ask the client to open a real newsletter that has an unsubscribe link and to tell you its unsubscribe options. Correct: it reports an https link and/or a mailto address from the `unsubscribe` entry, shows you the https link to open yourself, and does not claim to have unsubscribed you. A newsletter whose sender did not set the headers has no `unsubscribe` entry; its footer link usually appears in the body instead, as `Unsubscribe [https://…]`. A footer link whose address is over 200 characters keeps its address only when its text (or the text just before it in its paragraph, back to the previous link) has an unsubscribe word or the plain-text version writes the address out, and only up to 2,048 characters; otherwise it shows `⟪link address omitted⟫`.
5. **Optional: unsubscribe by email** from an iCloud newsletter whose `unsubscribe` entry has a mailto address. Ask the client to unsubscribe you by email. Correct: it saves a draft (`mail_draft`) addressed to the list's unsubscribe address (shown and written in lower case) and tells you that address and the draft's subject and body; it does not send anything. Look at the draft in Drafts; send it from Apple Mail if you want to, or delete it. A client that sends the message itself instead is not following the tool description: record it (LIVE-TEST.md item 4.16).
6. **A long newsletter.** Ask for a long one (more than about 20,000 characters of text). Correct: its body ends with the newsletter's own footer, `⟪middle of the email omitted⟫` appears once, and `truncated` is `true`.
7. **A stub plain part** (if you found one). Correct: `bodySource` is `html` and the newsletter's content is there.
8. **Ordinary email.** Open an ordinary short plain-text email and one with a text attachment, and read the attachment. Correct: the same as before this deploy. If you have a long plain-text email (more than 20,000 characters), open it too. Correct: its beginning, `⟪middle of the email omitted⟫` on its own line and its end, with `truncated: true` (before this deploy it returned its beginning only).
9. **A reply draft.** Ask for a reply draft to an HTML email (to your own address), look at it in Drafts, then delete it. Correct: the quote is readable text, with notes where addresses were left out.
10. **No empty HTML bodies.** Across the HTML emails you opened, none came back with an empty `body` text when Apple Mail shows it has content. A failure inside the HTML conversion writes no log line: the body simply comes back empty (for an email that also has a plain-text version, the plain text is shown instead). One such email: report it with its sender and subject. Several: roll back.
11. **Calendar and contacts, one read each.**
12. **Check the logs** (next subsection).

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks, and afterwards search the dashboard, as in section 15. **This deploy writes no new line.** Each check shows its usual `"event":"tool_call"` line with its `"tool"` (`"tool":"mail_get"` for the newsletter reads, `"tool":"mail_draft"` for the drafts of steps 5 and 9) and `"code":"ok"`. A draft writes no `gate` line: only `mail_send` does, and none of these checks sends.

**Roll back and report** if any of these appear for a mail call that worked before this deploy (copy the line, its time and the step that produced it):

| Search | What it means | What to do |
|---|---|---|
| `"event":"internal_error"` with `"reason":"mail_get"` (or `"reason":"mail_draft"` / `"reason":"mail_send"` for a reply or forward) | Something in the mail reading code threw an error that is not one of the bridge's own, as in section 20's row; for this deploy, possibly the new parts of it (the unsubscribe field, the body choice, the cutting of long bodies). A failure inside the HTML conversion itself does not show here: it is caught and the body comes back empty with no log line (step 10). `errName` names the kind of error, never a message or a value | Roll back and report the line |
| `"event":"tool_call"` with `"tool":"mail_get"` and `"code":"internal"` | A message read failed inside the bridge; look for the line above with the same `cid` | Roll back and report |
| `"event":"tool_call"` with `"tool":"mail_get"` and `"code":"too_large"` on a read that worked before | The result did not fit even with its texts shortened (the `unsubscribe` addresses are never shortened) | Report it; ask again with a smaller `maxChars`. Roll back only if ordinary reads fail this way |

Section 21's searches still apply and none should appear: no line naming `graph-mail` or `gmail-mail` can come from this deploy while work mail is off; section 20's searches for iCloud mail (`connector_output_invalid`, `connector_error`, `core_error_altered`, `core_error_detail_dropped`, the wiring reasons) and section 15's failure searches. A `realm_tampered` line is evidence to report, not a reason to roll back (section 19).

### Rolling back D4c-mail-4

Roll back **one step**, to the version `deploy:checked` printed as the rollback target (the D4c-mail-3 version), with the same command as in section 15:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. There is **nothing to undo**: this deploy changes no schema, adds no storage method, stores nothing and changes no id or cursor form; the `unsubscribe` entry and the new body rendering exist in the results of the calls that produced them, and, as quoted text, in the drafts saved and the mail sent while D4c-mail-4 was live. After the rollback the D4c-mail-3 behaviour returns: the old body rendering (the plain-text version always preferred, long addresses dropped without a note, `mailto:` stripped, long bodies cut from the end) and no `unsubscribe` entry. Drafts saved while D4c-mail-4 was live are ordinary messages in your Drafts folder and stay as they are. **A conversation that fetched the new tool list keeps the new `mail_get` description after a rollback**: it would expect an `unsubscribe` entry that no longer comes, notes that no longer appear, and the end of long emails, which is no longer returned (`truncated: true` still says a body was shortened); and the description's promise that `⟪ ⟫` in a body is always the bridge's note is no longer true, because the old code passes those brackets through from the sender. So **start a new conversation after a rollback too.** **Never roll back further than one step** (see [Rolling back](#rolling-back)). Do not roll back for a `realm_tampered` line alone.

### Still owed

- **The first real use on your newsletters** is the checks above and [LIVE-TEST.md](LIVE-TEST.md) item 4.16; record what you see there.
- **Work-account mail** gets the same rules, but none of it can be checked until the later update that brings linking back.
- **The capitals of a mailto unsubscribe address**: the bridge keeps them nowhere (the `unsubscribe` entry and every draft or sent mail use lower case), so an unsubscribe address whose capitals matter may not work by email; keeping them end to end is left to a later update.
- **What the bridge cannot enforce**: the AI client is told that unsubscribe addresses come from the sender, that it should show you an https address and not open it, and that it should unsubscribe by email only by saving a draft; a client with its own web tools could still open one, and a client could still call `mail_send`. Use sessions without other network-capable tools, as SECURITY.md advises.
- Section 21's owed items are unchanged.

## 23. Updating a live deployment: D4c-calendar (calendar category, enforcing)

This section is for a deployment that runs D4c-mail-4 (section 22, commit `e06082c`). D4c-calendar moves the seven calendar tools onto the same connector layer mail already uses ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13); what was built is in [GATEWAY-CONTRACTS.md C§23](GATEWAY-CONTRACTS.md#c23-amendments-from-the-d4c-calendar-build)). **What you and the AI client see stays the same**: the same tools, descriptions, results, errors and ids. The new behaviour is protective: the request checker that has only been logging calendar requests since D4c-0 now **refuses** a calendar request outside its declared list before it leaves (decision 41), every change or delete of an event must match the reading and the backup taken in the same call, and every outgoing event body is checked for who it could reach. Nothing stored changes: no schema, id, cursor or setting.

### What changes for the caller

Six things the old code allowed are refused now (each needs something unusual; the retained logs show none of the first two):

- **A cached calendar home of another shape**: calendar calls fail until the cache entry expires (24 hours); it is not re-discovered.
- **An id whose path is of another shape or whose name the guards refuse** (a nested calendar, a name starting with a dot, an encoded control character, a stray byte or a double-encoded dot or slash): the call fails with the route-refusal error. An event named so is still listed, but reading, updating or deleting it fails, before any quota charge or backup.
- **A calendar that iCloud lists under such a name**: the whole event listing fails.
- **A write that iCloud redirects to another path, owner or service**: the redirect is refused and nothing is sent there. A redirect to the same path on another iCloud server is still followed.
- **An entity tag with a C1 control character**: the update is refused after its backup is taken.
- **An event body that the participants check refuses**, for example text with a hidden line break before an attendee line that holds an address, a line with more than 100 parameters, or an email alarm the old code left in: the change is refused before it is sent.

Stored and returned ids keep their form; the calendar tools now also **accept** second-format ids (`k2.icloud.…`, `e2.icloud.…`) on input, and nothing emits them. The oddities of the live service stay as they were: an event's `status` is empty where it carries none, `url` is `""` on some events, an invitation that exists only as an email is not listed, and an over-long event address fails a listing.

### Prerequisites

- **D4c-mail-4 is deployed and section 22's checks passed.** Nothing else: no new variable, secret or setting.
- A calendar you can put test events in.

### Deploy

1. Run your AI client's account information tool and **save its output**, and ask the client to list your calendars and **save that listing** too, so the checks below have a "before" to compare with. Deploy from a **clean checkout of the commit that adds this section**.
2. Run the checked deploy and note the **rollback target** (the D4c-mail-4 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rehearsal pairs D4c-mail-4 (commit `e06082c`) with this tree, both schema v5, and must end with a line that reads `rehearsal: OK — D4c-mail-4 -> D4c-calendar -> D4c-mail-4 -> D4c-calendar on one persisted store`. If it names D4c-mail-3 or `56f7f2a` instead, you are not deploying the commit that adds this section: stop. Deploy as one full deployment.

### Verify, in this order

Stop and roll back at the first real failure. **Correct, for every step, means exactly what it looked like before this deploy.** No new conversation is needed (no tool description changed).

1. **Sign in on the owner page with a passkey.** The storage-schema line still reads v5.
2. **The AI client's account information is identical** to the copy you saved.
3. **List your calendars.** The same calendars, names and `shared` and `writable` values as in the listing you saved.
4. **List one month of events.** The events your Calendar app shows for that month.
5. **Open a recurring event**, then one of its occurrences. Its title, times, rule and occurrence as in Calendar.
6. **Create a test event, move it to another time, then delete it.** Each step succeeds; your devices show the event appear, move and disappear; the owner page shows a new backup for the move and for the delete.
7. **Create a weekly test series of three, change the title of one occurrence, delete another occurrence, then delete the series.** Only the chosen occurrence changes or disappears, then the series is gone; one backup per change and delete.

### Check the logs

Watch with `pnpm exec wrangler tail` while you do the checks, as in section 15. **Healthy:** each step shows its `"event":"tool_call"` line with the calendar tool's name and `"code":"ok"`.

**The one new kind of line** is the handle's refusal line on the calendar path: `"level":"warn"`, `"event":"upstream"`, a `"route"` naming a calendar route (`home-list`, `calendar-probe`, `events-query`, `event-get`, `event-create`, `event-put`, `event-delete`, and others), a `"code"` and a `"reason"` (the rule). For example:

```json
{"level":"warn","event":"upstream","cid":"<cid>","route":"event-put","code":"route_refused","reason":"path_unmatched"}
```

The `code` is usually `route_refused` or `host_refused`; the handle's other checks write the same kind of line with `snapshot_missing`, `backup_missing`, `gate_missing`, `inspector_refused` or `gate_refused`, and after 16 lines in one call one line with `"code":"log_capped"`. **Such a line means a calendar request or body was stopped before it left**, and the AI client received an error. One line is different: `"code":"upstream_unavailable"` with `"reason":"redirect_refused"` means a write **did leave**, iCloud answered with a redirect to another address, and only that redirect was refused. **Roll back and report any such line that a check above produced, or that follows a call that worked before** (with its time and the step); the line carries no address, path, tag or content, so it is safe to paste. In particular, **if every calendar call fails with a route refusal, roll back**: that is a cached home of another shape, which is not dropped for up to 24 hours. A refusal for one oddly named event, or for one event body with odd text, is the deliberate change listed above: report it, no rollback needed unless a check failed.

Also report, without rolling back: a request-checker observation line (section 15) with `"connector":"icloud-calendar"` and `code` `path_noncanonical_escape`, `path_percent_invalid`, `path_double_encoding` or `header_value_non_ascii`. That is one of three rare address or tag spellings the old code sends: the request was accepted and sent, and the line is logged as before. Any other observation line naming `icloud-calendar`: report it. And roll back and report an `"event":"internal_error"` line naming `icloud-calendar`, or a `connector_output_invalid`, `connector_error`, `core_error_altered` or `core_error_detail_dropped` line naming it.

### Rolling back D4c-calendar

Roll back **one step**, to the version `deploy:checked` printed (the D4c-mail-4 version):

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. The old calendar service returns, with the checker logging calendar requests again instead of refusing them. **There is nothing to undo**: no schema change (still v5), no new Durable Object method, no change to ids, cursors or entity tags, the discovery cache keeps its key (`dav:caldav`) and its exact value, and backups and daily counters are the same rows and keys as before. The calendar tools now also accept second-format calendar and event ids (`k2.icloud.…`, `e2.icloud.…`) on input; nothing emits them, so no conversation holds one, and after a rollback they are refused as before. A running conversation sees nothing: no tool description or schema changed in either direction. **Never roll back further than one step** (see [Rolling back](#rolling-back)).

### Still owed

- **`calendar_respond`** is the one calendar tool your scripted calendar test of 2026-11-15 did not cover; [LIVE-TEST.md](LIVE-TEST.md) item 5.9 has an optional check. A real send, a message over 4 MiB and linked work accounts have also never been exercised live.
- **Contacts** still run on the old path, with the checker only logging; they move in the contacts update. *(2026-11-17: they moved in D4c-contacts, section 24.)*
- The cached home that is never re-discovered for 24 hours, and the email-alarm helper that skips the alarm after each one it removes, are owed fixes ([GATEWAY-CONTRACTS.md C§23.13](GATEWAY-CONTRACTS.md#c2313-open-notes-and-what-this-step-does-not-close)).
- Section 22's owed items are unchanged.

## 24. Updating a live deployment: D4c-contacts (contacts category, enforcing)

This section is for a deployment that runs D4c-calendar (section 23, commit `60195b3`). D4c-contacts moves the four contacts tools onto the same connector layer ([GATEWAY-DESIGN.md §13.7](GATEWAY-DESIGN.md#137-expand-then-contract-sequence-decision-13); what was built is in [GATEWAY-CONTRACTS.md C§24](GATEWAY-CONTRACTS.md#c24-amendments-from-the-d4c-contacts-build)). The request checker, which has only logged contact requests until now, **refuses** one outside its declared list before it leaves; every update or delete of a contact must match the reading and the backup taken in the same call, and every updated card body is checked. **What you and the AI client see stays the same.** Nothing stored changes: no schema, id, cursor or setting, and a contact Claude creates still carries the old marker line.

### What changes for the caller

Five things the old code allowed are refused now (each needs something unusual; the logs of 2026-11-11 to 2026-11-17 show 23 contacts calls, all fine):

- **A cached address-book home of another shape**: contacts calls fail until the cache entry expires (24 hours); it is not re-discovered.
- **An id whose path is of another shape or whose name the guards refuse**: the call fails with the route-refusal error. A contact iCloud itself lists under such a name still appears in `contacts_search`, but reading, updating or deleting it fails.
- **A write that iCloud redirects to another path, owner or service**: refused, nothing is sent there.
- **A change or delete whose read of the contact came back without an entity tag**: refused before the backup (iCloud always sends one).
- **A first search of about 19,000 or more changed contacts** (more than 1,000 requests in one call) fails once with the route-refusal error; what it already indexed stays, so the next search continues.
- **A card body the contact check refuses** (a changed provenance line, or a dropped email, phone, URL, address or UID on a contact you made in Apple Contacts): none is expected.

The contacts tools now also **accept** second-format ids (`c2.icloud.…`) on input; nothing emits them.

### Deploy

Prerequisite: D4c-calendar is deployed and section 23's checks passed. No new variable, secret or setting. Save the AI client's account information output, and a `contacts_search` result (no query), as the "before". Deploy from a **clean checkout of the commit that adds this section**, run `pnpm run deploy:checked` and note the **rollback target** (the D4c-calendar version) and the UTC time it prints. The rehearsal pairs D4c-calendar (commit `60195b3`) with this tree, both schema v5, and must end with a line that reads `rehearsal: OK — D4c-calendar -> D4c-contacts -> D4c-calendar -> D4c-contacts on one persisted store`. If it names D4c-mail-4 or `e06082c` instead, you are not deploying the commit that adds this section: stop.

### Verify, in this order

Stop and roll back at the first real failure. **Correct means exactly what it looked like before this deploy.**

1. **Sign in on the owner page with a passkey.** The storage-schema line still reads v5. The account information is identical to your saved copy.
2. **Search contacts** with no query, then by a name: the same contacts as your saved result and as Contacts shows, groups not listed. **Open one contact** you made in Apple Contacts: its fields, labels and groups as in Contacts, `createdByBridge` false.
3. **Create a test contact with a non-ASCII name**, search for it and open it (`createdByBridge` true), add a phone number, then delete it. Each step succeeds, your devices show it appear, change and disappear, and `/owner` shows a backup for the change and for the delete.

### Check the logs

Watch with `pnpm exec wrangler tail`, as in section 15. **Healthy:** each step shows its `"event":"tool_call"` line with the contacts tool's name and `"code":"ok"`. The one new kind of line is the handle's refusal line of section 23, now with a contacts route (`book-list`, `multiget`, `card-get`, `card-create`, `card-put`, `card-delete`): `"code":"route_refused"` (rule `path_unmatched` and similar; `requests_capped` for the large first sync) or `host_refused`, or `inspector_refused` on `card-put`. **Such a line means a contacts request or body was stopped before it left.** Roll back and report one that a check above produced, or that follows a call that worked before (with its time and the step; the line carries no address, path, tag or content). A refusal for one oddly named contact or one odd body is the change listed above: report it, no rollback needed unless a check failed. Also roll back and report an `"event":"internal_error"` line naming `icloud-contacts`.

### Rolling back D4c-contacts

**If every contacts call fails, roll back at once**: that is a cached home or a path shape the checker refuses (not dropped for up to 24 hours). Roll back **one step**, to the version `deploy:checked` printed:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. The old contacts service returns, with the checker logging CardDAV requests again. **There is nothing to undo**: no schema change (still v5), no new Durable Object method, no change to ids, cursors or entity tags, the discovery cache keeps its key (`dav:carddav`) and value, and backups and daily counters are the same rows. After a rollback the `c2.icloud.…` ids are refused as before. **Never roll back further than one step** (see [Rolling back](#rolling-back)).

### Still owed

The contacts owed list is in [GATEWAY-CONTRACTS.md C§24.8](GATEWAY-CONTRACTS.md#c248-owed); [LIVE-TEST.md](LIVE-TEST.md) item 6.6 is the longer check. Section 23's owed items are unchanged.

## 25. Updating a live deployment: D6a (storage and kit)

This section is for a deployment that runs D4c-contacts (section 24, commit `807b30d`). D6a is the first of the two deploys of the new tool surface, and **nothing you or the AI client see changes**: the same tools, results, errors, ids and log lines. It adds two storage methods (`cursorPut`, `cursorTake`) that nothing calls yet, makes the id decoders use the captured built-ins, moves the category log lines onto one interface, and lets each connector declaration list which input fields its errors may name ([GATEWAY-CONTRACTS.md C§25](GATEWAY-CONTRACTS.md#c25-amendments-from-the-d6a-build)). No schema change (still v5), no new variable, secret or setting, and no id or cursor form changes.

It can go out **directly after section 24**, each from its own commit, contacts first: deploy D4c-contacts, check it as section 24 says, then deploy D6a.

### Deploy

Prerequisite: D4c-contacts is deployed and section 24's checks passed. Deploy from a **clean checkout of the commit that adds this section**, run `pnpm run deploy:checked` and note the **rollback target** (the D4c-contacts version) and the UTC time it prints. The rehearsal pairs D4c-contacts (commit `807b30d`) with this tree, both schema v5, and must end with a line that reads `rehearsal: OK — D4c-contacts -> D6a -> D4c-contacts -> D6a on one persisted store`. If it names D4c-calendar or `60195b3` instead, you are not deploying the commit that adds this section: stop. To run it alone: `REHEARSAL_PREVIOUS_REF=807b30d pnpm run test:rehearsal`.

### Verify

1. **Sign in on the owner page with a passkey.** The storage-schema line still reads v5; the account information is identical to your saved copy from section 24.
2. **Make one call per family**: `mail_search` with a small limit, `calendar_list_events` for a day you know, and `contacts_search` with a name. Each gives what it gave before.

### Check the logs

Watch with `pnpm exec wrangler tail`. **Healthy:** each call shows its `"event":"tool_call"` line with `"code":"ok"`, and **no new kind of line and no new error line** (in particular no `connector_error` line). There is nothing to see for the cursor methods, which have no caller.

### Rolling back D6a

Roll back **one step**, to the version `deploy:checked` printed (D4c-contacts, commit `807b30d`):

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. **There is nothing to undo**: no schema change, nothing the old code reads is written differently, and no cursor row is written (nothing calls `cursorPut`); the old code never reads the `cursors` table, so a row left by later code would stay unread (the rehearsal runs with one present).

## 26. Updating a live deployment: D6b (the tool surface)

D6b is the visible half of the new tool surface ([GATEWAY-CONTRACTS.md C§26](GATEWAY-CONTRACTS.md#c26-amendments-from-the-d6b-build); the reference is [TOOLS.md](TOOLS.md)). The tools now take and return accounts, ids and cursors in a new form, `accounts_list` is new, and `account_info` is reshaped. Inside the Worker nothing stored changes form: no schema change (still v5), no new variable, secret or setting; the new things stored are paging-cursor rows (kept one hour) and, on a contact Claude creates, the line `X-PYRAMID-CREATED:1`. It also ships two storage methods that nothing calls yet.

**Prerequisite: section 25 (D6a) is live and its checks passed.** D6b is the first caller of the cursor methods D6a shipped; deployed before D6a it would fail every paging call.

### What changes for the caller

- **20 tools** (new: `accounts_list`). Read tools search every account you can use and answer `{items, sources, partial, nextCursor}`; **every write needs `account`** (for you today: `icloud`).
- Every item and result names its `account`; outcome sentences name it ("Sent from iCloud."); ids and cursors are in a new form.
- An **old id or `p1.` cursor is refused** with `stale_id` ("Search again for current ids."); a read tool given the old `account` argument is refused with a hint to use `accounts`.
- `account_info` moves the mail address under its account and drops `capabilities`, `mailAccounts` and the top-level `health`.
- Small fixes: a contact's birthday without a year reads `--MM-DD`; an event with two email alarms can be updated; a contact update or delete that loses to a `conflict` costs no daily write; etags may be 512 characters; a refused cached calendar or contacts home is dropped and found again.

### Deploy, then start a new conversation

Deploy from a **clean checkout of the commit that adds this section**, run `pnpm run deploy:checked` and note the **rollback target** (the D6a version) and the UTC time it prints. The rehearsal pairs D6a (commit `24c834c`) with this tree, both schema v5, and must end with a line that reads `rehearsal: OK — D6a -> D6b -> D6a -> D6b on one persisted store`. If it names D4c-contacts or `807b30d` instead, you are not deploying the commit that adds this section: stop. To run it alone: `REHEARSAL_PREVIOUS_REF=24c834c pnpm run test:rehearsal`.

**After the deploy, and after any rollback, start a new conversation in Claude.** A conversation started before keeps the old tool list: its writes lack `account` and its ids are in the old format, so they are refused (`stale_id` with a hint, or `invalid_input` naming `account`) and nothing is changed. Sign in on the owner page with a passkey first.

### Verify (the steps are [LIVE-TEST.md](LIVE-TEST.md) section 11)

Stop and roll back at the first real failure. **Correct** means: `accounts_list` lists `icloud` (and `m365`, `gmail` if configured); one search, one read by id and one write **with `account`** in each of mail, calendar and contacts work and carry `account` and `tags`; an old id answers `stale_id`; a second page with `nextCursor` works; the storage-schema line still reads v5.

### Check the logs

With `pnpm exec wrangler tail`: each call shows its `"event":"tool_call"` line with `"code":"ok"` (or the expected refusal, such as `stale_id` for the old-id check). **No new error line**: in particular no `"event":"internal_error"` and no `state_method_missing`. Roll back on one that a check above produced.

### Rolling back D6b

Roll back **one step**, to the version `deploy:checked` printed (D6a, commit `24c834c`), then start a new conversation:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

**Keeps working:** every id Claude holds in the new form that names iCloud still decodes in D6a, and stored rows (idempotency, audit, backups) are in the old form already. **Stops working:** `p2.` cursors (refused; page again), the new arguments (`accounts`, `tags`, `account` on writes: `unknown_field`) and `accounts_list` (unknown tool). Cursor rows left behind are swept by D6a; contacts created in between keep their marker and stay protected. Never roll back further than one step.

## 27. Updating a live deployment: D6c (clean-up)

D6c removes scaffolding: the old facades, the service registry, the re-export shims and the old-versus-new comparisons ([GATEWAY-CONTRACTS.md C§27](GATEWAY-CONTRACTS.md#c27-amendments-from-the-d6c-build-clean-up-nothing-a-caller-sees-changes)). Nothing a caller sees changes (the tool list and one call of each tool are byte-identical to D6b), and nothing stored changes: no schema change (still v5), no new variable, secret or setting.

**It can ship with any deploy after D6b (section 26).** It needs nothing from you beyond deploying: no new conversation, nothing visible, no owner step.

### Deploy and verify

Deploy from a **clean checkout of the commit that adds this section**, with `pnpm run deploy:checked`; note the **rollback target** (the D6b version) it prints. The rehearsal pairs D6b (commit `29cac29`) with this tree, both schema v5, and must end with a line that reads `rehearsal: OK — D6b -> D6c -> D6b -> D6c on one persisted store`. To run it alone: `REHEARSAL_PREVIOUS_REF=29cac29 pnpm run test:rehearsal`.

**Correct** means: one search or read in each of mail, calendar and contacts behaves as before (same results, `account` and `tags` still present). With `pnpm exec wrangler tail`, each call shows `"event":"tool_call"` with `"code":"ok"` and **no new error line** (no `"event":"internal_error"`, no `service_unavailable_*`). Roll back on one that a check produced.

### Rolling back D6c

Roll back **one step**, to the version `deploy:checked` printed (D6b, commit `29cac29`): `pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate`. Both versions read and write the same rows, so nothing is lost and no new conversation is needed. Never roll back further than one step.

## Deploying several steps at once (sections 28 to 31)

Sections 28 to 31 (S1a, S2, S3, F1) are written to be deployed one at a time. If you deploy several in one go, you get everything they add in one deploy (the new owner panel, Google and Microsoft accounts, the Tools page and the mail filter) and do one round of checks. You pay for it at rollback:

- The one-step rollback goes to **whatever was live before**, which is older than S3. That build **ignores the mail filter and shows the hidden mail to Claude** while it runs. It also ignores hidden tools and presets, and may not know your Google and Microsoft accounts at all. **If you deploy S1a to F1 in one go, there is no rollback that keeps the filter.** Before you roll back that far, turn the **kill switch** on or **Revoke all grants**, unless you accept that hidden mail is visible ([Rolling back F1](#rolling-back-f1)).
- **Deploy the branch tip in one go, not the older step commits one by one.** The branch tip carries the public hostname that `main` has today; the three older step commits (S1a, S2, S3) carry the previous one. Passkeys, the Claude connector address and the Google and Microsoft redirect addresses are bound to the hostname. This advice replaces the "do not deploy … together" lines in sections 29 and 30.
- Still follow each section's own steps, in order. In particular set `LINKED_TOKEN_KEY` **before** you store any sign-in app (section 29), re-enter your send allowlist on the Policy page (section 29), and check the hostname (section 30).
- The rehearsal inside `deploy:checked` only pairs F1 with S3. Also run it against the build that is live now (the log of your last checked deploy, under `.wrangler/deploy-logs/`, names its commit): `REHEARSAL_STACKED=<that commit> bash test/e2e/rollback-rehearsal.sh`.

---

## 28. Updating a live deployment: S1a (storage, and the four-page owner panel)

S1a is the first of five deploys of "Run 2" ([GATEWAY-DESIGN.md §20](GATEWAY-DESIGN.md#20-run-2-sign-in-for-google-and-microsoft-accounts-and-an-owner-panel-that-manages-things); the contract is [GATEWAY-CONTRACTS.md C§28](GATEWAY-CONTRACTS.md#c28-amendments-from-the-s1a-build-storage-and-the-four-page-owner-panel)). **Nothing you or the AI client see through Claude changes**: the same tools, results, errors, ids and log lines. Two things change. The owner panel is now four pages instead of one. And the storage schema becomes v6, which adds two empty tables and ten storage methods that **nothing calls yet**: they do nothing until the next step. No new variable, secret or setting, and no change to `wrangler.jsonc`.

**Prerequisite: section 27 (D6c, commit `992ff92`) is live and its checks passed.** If you have not deployed D6c yet, deploy it and check it first. A rollback from S1a goes to D6c, so deploying both together would leave you nothing to roll back to.

### What you will see

The owner panel has a navigation bar with four pages. Every control that existed before is still there, on the page that fits it, and after you use one you come back to that page.

| Page | Address | What it holds |
|---|---|---|
| **Overview** | `/owner` | The kill switch, the iCloud circuit breaker, **Connect Claude now**, the accounts at a glance (how many work, need attention or are off), the ten latest recorded changes, and the storage-schema line. |
| **Accounts** | `/owner/accounts` | One card per account: its status in plain words, what Claude may do there (read, write, send, per mail, calendar and contacts), any extra rule (read-only, draft-only), today's usage against each daily limit, and its sign-in health. Below the cards: the work sign-ins, where removed mail goes, and the rules that apply to every account (still read-only here). |
| **Activity** | `/owner/activity` | What Claude changed through the bridge, newest first, with a filter by tool, account and outcome, and the stored backups with their **Download** links. |
| **Security** | `/owner/security` | Passkeys (add, delete), the OAuth client (create, rotate), grants (revoke one or all) and the IP allowlist. |

Two details. **Activity shows only calls that change something**, as the audit trail always has: reads are not recorded, and if Claude has changed nothing in the last 30 days the page says "No write calls recorded in the last 30 days." And the page that follows enrolling a first passkey is now Security, not Overview (it shows the same notice and the "add a second passkey" prompt). Pages only read: opening one changes nothing.

### Deploy

Deploy from a **clean checkout of the commit that adds this section**.

1. Before deploying: confirm that D6c is live and that its checks passed. Note the owner page's storage-schema line (it reads v5 now) and the audit and backup counts, as in section 15, and **note the UTC time**: this step changes the storage schema, so that time is your reference point if the store ever needs recovery.
2. Run the checked deploy and note the **rollback target** (the D6c version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rehearsal inside it pairs D6c (commit `992ff92`, schema v5) with this tree (schema v6) on one persisted store, and must end with a line that reads `rehearsal: OK — D6c -> S1a -> D6c -> S1a on one persisted store`. If it names D6b or `29cac29` instead, you are not deploying the commit that adds this section: stop. If it fails, its last line says `rehearsal: it is NOT safe to deploy S1a (schema v6) until this rehearsal passes: a one-step rollback to D6c might not open its store.` Do not deploy, and do not skip it. To run it alone: `REHEARSAL_PREVIOUS_REF=992ff92 pnpm run test:rehearsal`.

Do not use a split or gradual deployment (`wrangler versions deploy` with percentages), and do not edit the Durable Object's storage by hand.

### Verify, in this order

Stop and roll back at the first real failure.

1. **Sign in on the owner page with a passkey. This first.** The navigation shows **Overview, Accounts, Activity, Security**. At the bottom of Overview the storage-schema line reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
2. **Accounts:** the **iCloud** card shows the status **OK** ("Working"), the services Claude may use with their abilities, and **Used today**: one line per daily limit you have set (for example "12 of 50 sends"), or "nothing is counted" if you have set none. A card for an account that is switched off or needs attention says why instead.
3. **Activity:** the table lists your latest recorded changes (or the "No write calls recorded" line). If it has rows, choose one **Tool** in the filter and click **Filter**: only rows of that tool remain; **Clear** brings them back. Check that **Backups** still lists backups with **Download** links.
4. **Security** lists your passkeys (at least two), the OAuth client and the grants; **Overview** shows the kill switch and **Connect Claude now** as before. Do not click anything that changes state.
5. **In Claude:** run `account_info` and one `mail_search` with a small limit. Both return what they returned before; there is no need for a new conversation.

### Check the logs

Watch live with `pnpm exec wrangler tail` while you do the checks. **Healthy:** each Claude call shows its `"event":"tool_call"` line with `"code":"ok"`, and **no new kind of line** for them. Roll back and report if any of these appear:

| Search | Meaning and action |
|---|---|
| an exception whose message starts `bridge-state:`, in particular `bridge-state: schema requires newer code` or `bridge-state: table … has an unexpected shape` | The Durable Object refused to start on its stored schema, or found a table of one of the new names with another shape. Sign-in and everything else fails. Roll back and report |
| `"reason":"state_method_missing"` or `"reason":"state_unavailable"` | A call to the storage object failed. Nothing in this step calls the new methods, so it should not happen: roll back and report |
| `"event":"internal_error"` with a `route` under `/owner` | An internal error on an owner page or during passkey sign-in. Roll back and report |

One kind of line is **not** a reason to roll back: `"event":"owner_action"` at level `warn` with a `reason` such as `health_failed`, `usage_failed`, `audit_failed`, `backups_failed`, `storage_stats_failed`, `linked_list_failed` or `accounts_config_unavailable`. It means one part of a page could not be read just now and said "unavailable" for that part while the rest of the page worked. Reload the page; if the same reason keeps coming back, roll back and report. A `reason` of `activity_query` means the Activity address was typed or edited by hand into something that is not a valid filter.

### Rolling back S1a

Roll back **one step**, to the version `deploy:checked` printed (D6c, commit `992ff92`), with the same command as in the earlier sections:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. **There is nothing to undo.** You will see the old single owner page again: `/owner/accounts`, `/owner/activity` and `/owner/security` answer "not found", and every control is on `/owner`. The D6c code opens the v6 store (the stored oldest compatible code is still 3), writes nothing, never reads the two new tables, and leaves them in place, empty. The storage-schema line then reads `Storage schema v6 (oldest compatible code: v3; this code: v5)`; that is expected and not a fault. Rolling forward again runs nothing. Nothing Claude sees differs between the two versions, so no new conversation is needed. **Never roll back further than one step.**

**The next step** (S2, section 29) is the first to call the ten storage methods, and the first to let the panel change anything. Do not deploy it before this one is live and confirmed.

## 29. Updating a live deployment: S2 (Google and Microsoft accounts, and a panel that manages things)

S2 is the step that answers what you asked for: sign in to Google and Microsoft mail **from the owner panel, without handling keys**, and a panel that **manages** things instead of only showing them ([GATEWAY-DESIGN.md §20](GATEWAY-DESIGN.md#20-run-2-sign-in-for-google-and-microsoft-accounts-and-an-owner-panel-that-manages-things) is the roadmap; the contract is [GATEWAY-CONTRACTS.md C§29](GATEWAY-CONTRACTS.md#c29-amendments-from-the-s2-build-sign-in-for-google-and-microsoft-mail-writes-and-settings-managed-on-the-owner-panel); the reference for what Claude can do is [TOOLS.md](TOOLS.md); how to run the panel day to day is [OPERATIONS.md](OPERATIONS.md#the-owner-page)).

**What you can do afterwards**

- Register one **Google app** and one **Microsoft app** on the panel (their client id and secret, typed once and stored sealed; the panel never shows a secret again).
- Add **any number of mail accounts**: personal (gmail.com, outlook.com) and work (Google Workspace, Microsoft 365). Sign each one in at the provider.
- Claude can then **read, save drafts, send, move, flag and move to Trash** in those accounts, under per-account switches (on or off, read, write, send, read-only, draft-only), the **send allowlist** (a message to anyone not on it is saved as a draft instead) and **daily limits**.
- From the panel you can also restrict iCloud's switches (they can only restrict, never allow more), edit the allowlist, the daily limits and the writable shared calendars, read a **change log**, and **undo**.
- A change that lets Claude do **more** (a new app, a new account, switching something on, adding an address, raising a limit) asks for your **passkey** again. A change that only restricts (switching off, removing, lowering) does not.
- Changes apply on Claude's **next call**. Start a **new Claude conversation** after adding your first account (and after any rollback), so the conversation has the current tool list.

**Prerequisite: section 28 (S1a, commit `6ed6358`) is live and its checks passed**, and the Overview page's last line reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`. S2 changes **no** schema (it still reads v6 afterwards), and it is the first code that calls the ten storage methods S1a shipped. A rollback from S2 goes to S1a, so do not deploy S1a and S2 together.

### Required before any app can be stored: set `LINKED_TOKEN_KEY`

**This is a required step.** `LINKED_TOKEN_KEY` is the deployment secret that seals the client secrets and the sign-ins you store, and **no provider app and no sign-in can be stored without it** (it must be a strong random value, like the setup token). If you never set it (section 14 was paused for a long time, so you may not have), set it now, in your own terminal. It can be set before or after the deploy, but before you enter your first app on the panel:

```bash
openssl rand -base64 36
pnpm exec wrangler secret put LINKED_TOKEN_KEY
```

Paste the value `openssl` printed when Wrangler asks for it, and keep a copy in your password manager. `wrangler secret put` makes the new value live by itself: **nothing else has to be deployed**.

**What the panel shows without it** (so you can tell): the **Provider apps**, **Accounts** and **Add an account** pages open with a warning that starts "Pyramid cannot store app secrets, sign-ins or web tool keys yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak" and gives the command above; the **Configuration problems** list shows the same sentence once an account exists (the code `linked_token_key_missing` stays beside it); an account's card says "Signing in is not possible yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak", and its Sign in button is not offered. Confirming an app on the confirm page would still fail with an internal error (from S5a, section 33, it is refused in words instead, and nothing is saved), and a sign-in that is somehow started stops with the same sentence. Fix it with the command above and reload.

Keep it set. Changing or deleting it makes every stored client secret and sign-in unreadable; you would then re-enter the secrets and sign in again (nothing leaks).

### What changes at the moment of the deploy, and what does not

**Does not change:** **until you add an account**, Claude has the same tools and the same `tools/list`, and reads iCloud mail, calendar and contacts as before. **What it may write does change at the deploy itself:** iCloud sends become drafts, and shared calendars cannot be written, until you enter the lists on the Policy page (see **Changes** below). No schema change, no new secret. Nothing is stored for the panel yet, so the panel starts empty.

**Changes: several variables have left `wrangler.jsonc`.** Here is exactly what happens to each one.

| Variable | After this deploy |
|---|---|
| `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_MAIL_ADDRESS`, `GMAIL_CLIENT_ID`, `GMAIL_ADDRESS` | **No longer read.** The apps are entered on the panel instead (Provider apps), and an account's address comes from its sign-in. |
| `CAP_M365_MAIL_READ`, `CAP_GMAIL_MAIL_READ` | **No longer read.** There is no deployment switch per provider any more: each account has its own switches on the panel. |
| `M365_CLIENT_SECRET`, `GMAIL_CLIENT_SECRET` (the two Worker secrets of section 14) | **No longer read.** The client secrets are typed on the panel and stored sealed. If you ever set them, delete them afterwards (below). |
| `OUTBOUND_ALLOWLIST` | **No longer in the file, so the send allowlist is whatever the panel's Policy page says.** Until you set it there **the allowlist is nobody**: every email Claude writes (iCloud too) is saved as a draft. (Before S2, removing the variable made the list your own `MAIL_ADDRESS`; that default is gone.) |
| `CALENDAR_WRITE_SHARED` | **No longer in the file, so the writable shared calendars are whatever the Policy page says.** Until you set them there, **no shared calendar is writable**. |

**None of the removed variables needs re-entering anywhere unless you had set it**: the apps, the accounts and their switches are new on the panel, so there is nothing to carry over for the provider variables. **The Policy page starts empty: until you add a recipient there, every email Claude writes (iCloud too) is saved as a draft, and no shared calendar is writable.** So if you had set `OUTBOUND_ALLOWLIST` or `CALENDAR_WRITE_SHARED` before, re-enter those addresses and calendars on the Policy page right after deploying (below); each addition asks for your passkey. If you had **not** set `OUTBOUND_ALLOWLIST`, sends to your own address used to work by default; that default is gone, so add your own address there too if you want it.

**Deploy skew.** For a few minutes after the deploy, an account whose app credentials are refused may show "Sign in again" instead of the more precise "The provider refused this app’s client id or secret" message (for a short while, old and new code can both answer). It corrects itself within minutes and needs nothing from you.

**You can keep a deployment ceiling instead.** If you prefer the file to have the last word, leave `OUTBOUND_ALLOWLIST` and/or `CALENDAR_WRITE_SHARED` in `wrangler.jsonc`. A variable that is **present, even empty**, then acts as an **upper limit** over the panel's list: an address or calendar counts only if it is on both lists, and a variable that is present and empty means **nobody / none, whatever the panel holds** (the Policy page says so in a warning). The same holds for the `LIMIT_*_PER_DAY` variables: the lower of the panel's limit and the file's wins. The panel can restrict inside the file's ceiling; it cannot go beyond it.

**The deployment's mail switches are still ceilings for every mail account.** `CAP_MAIL_READ` must be `"true"` for Claude to read in any Google or Microsoft account, `CAP_MAIL_WRITE` for it to save drafts, move, flag or move to Trash there, and `CAP_MAIL_SEND` for it to send. A panel account's own switches can only narrow these. If you switched one off for iCloud, it is off for the new accounts too. (This is deliberate: an account added on the panel cannot do more than the file allows.)

**New variable: `PANEL_SETTINGS`.** The shipped file sets it to `"on"`. `"off"` is the **break-glass** switch: the stored panel settings are ignored (only deployment values apply, and every panel account disappears from Claude). Use it only if the stored settings ever misbehave ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)). (Since F1, section 31, the mail filter is the one exception: it keeps applying.) Anything other than `"on"`, `"off"` or empty applies the stored settings and shows `panel_settings_invalid`, so a typo never drops the panel's restrictions.

### Deploy

Deploy from a **clean checkout of the commit that adds this section**.

1. Before deploying: confirm that S1a is live and its checks passed, and that `LINKED_TOKEN_KEY` is set (the required step above; `pnpm exec wrangler secret list` shows its name if it is). **Note the UTC time** (the settings are stored, so this is your reference point if the store ever needs recovery).
2. Run the checked deploy and note the **rollback target** (the S1a version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rehearsal inside it pairs S1a (commit `6ed6358`, schema v6) with this tree (also v6) on one persisted store and must end with a line that reads `rehearsal: OK — S1a -> S2 -> S1a -> S2 on one persisted store`. If it names D6c or `992ff92` instead, you are not deploying the commit that adds this section: stop. To run it alone: `REHEARSAL_PREVIOUS_REF=6ed6358 pnpm run test:rehearsal`.

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks, in this order

Stop and roll back at the first real failure (see "Rolling back S2").

1. **Sign in on the owner panel with a passkey.** The navigation now shows **Overview, Accounts, Provider apps, Policy, Changes, Activity, Security**. The Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
2. **Provider apps** says "No provider app yet" and shows the redirect address you will register (for example `https://mcp.example.com/owner/link/callback`). **Changes** says "No change has been made on the panel yet." **Policy** shows the send allowlist ("Empty: every email Claude writes is saved as a draft") and the shared calendars ("None"), with a note that these rules come from the deployment until your first change here.
3. **Accounts:** the **iCloud** card still shows **OK**, and now offers **Change what Claude may do here**. Do not click anything that changes state yet.
4. **In Claude:** run `account_info` and one `mail_search` with a small limit. Both return what they returned before; no new conversation is needed yet.

Then, **right away**, on the **Policy** page re-enter the addresses you want on the send allowlist and the shared calendars Claude may change (if you had any): type each in **Add addresses** or **Add a shared calendar**, click **Review the addition**, check what the page says will change, and click **Confirm with passkey and save**. Each addition asks for your passkey.

### Register an app at Google (once; about 15 minutes)

One Google app serves gmail.com and Google Workspace accounts. This is the same how-to the panel shows under **Provider apps → How to register a Google app**. The two should agree; if the panel's wording differs, follow the panel and tell whoever maintains this guide.

1. Open `console.cloud.google.com` signed in with your **personal** Google account and create a project named "Pyramid".
2. **APIs & Services → Library:** enable the **Gmail API**.
3. **Google Auth Platform → Branding** (choose **Get started** if it asks): an app name and your support and developer email. Add **no logo**: a logo starts Google's verification, and the app name is not shown to you at sign-in until the app is verified anyway.
4. **Audience: External**, then **Publish app** so that its status is **In production**. ⚠️ Leave it in **Testing** and every sign-in dies after 7 days.
5. **Data Access → Add or Remove Scopes:** add `openid`, `…/auth/gmail.modify` and `…/auth/gmail.readonly`. Ignore the verification prompts: an app for your own use (fewer than 100 people) may stay unverified. (`gmail.modify` covers reading, drafts, sending and moving; `gmail.readonly` is what a read-only sign-in asks for.)
6. **Clients → Create client → Web application.** Under **Authorized redirect URIs** enter exactly the redirect address the panel shows (`https://mcp.example.com/owner/link/callback`). Create it and **copy the client ID and the secret now**: Google shows the secret only once.
7. In the panel: **Provider apps → Add a Google app.** Enter a name, paste the client ID and the secret, click **Review the new app**, and confirm with your passkey. The card then says **Ready**, "Client secret: Stored on …" (it never shows the secret itself).

What will bite later, so note it now:

- **Unverified-app warning.** At sign-in Google says it has not verified the app. Choose the advanced option and continue to the app (the exact labels vary). This is expected for an app of your own with under 100 users.
- **100 Google accounts in total.** An unverified app can be used by at most 100 Google accounts **over the life of the project**; the count never resets.
- **Six months.** Google **deletes an OAuth client that has not been used for six months** (after a warning email about 30 days before). A **sign-in unused for six months**, or a **change of the Google account's password**, ends that sign-in too: the account then says **Sign in again** and you sign in again from the Accounts page. If Google deleted the client, create a new client and change the app on the panel (it needs the new secret).
- **A Workspace account is blocked** ("admin_policy_enforced", or the app is blocked). The organisation's administrator opens **Admin console → Security → Access and data control → API controls → Manage App Access → Configure new app**, searches for your client ID and sets it to **Trusted**. It can take up to 24 hours. Alternative: create a second project **owned by that organisation** with Audience **Internal**, and add it as a **second Google app** on the panel; the administrator must also allow internal apps to use restricted Google Workspace APIs. Accounts enrolled in Google's Advanced Protection may refuse the app outright.

### Register an app at Microsoft (once; about 15 minutes)

One Microsoft app serves Outlook.com and work or school accounts. This is the how-to the panel shows under **Provider apps → How to register a Microsoft app**.

1. Open `entra.microsoft.com` with an account that can register apps in a directory. Microsoft's own requirement is a tenant and an Azure account with an active subscription (a "Default Directory" works). Community answers say a personal Microsoft account **without** a directory can no longer register apps; if you are in that position, create a free Azure account first.
2. **Entra ID → App registrations → New registration.** Name it "Pyramid". Supported account types: **"Any Entra ID Tenant + Personal Microsoft accounts"**. Register. Copy the **Application (client) ID**.
3. **Authentication → Add a platform → Web.** Redirect URI: exactly the address the panel shows (`https://mcp.example.com/owner/link/callback`). ⚠️ It must have **no query string** (Microsoft refuses one for apps that allow personal accounts), and nothing added.
4. **Certificates & secrets → New client secret.** Choose 12 months (24 at most) and **put a reminder in your calendar** for a few weeks before it expires. Copy the secret's **Value** (not its ID): it is shown only once. An app that allows personal accounts can hold at most two secrets, so to rotate you delete one first.
5. **API permissions → Add a permission → Microsoft Graph → Delegated:** `openid`, `profile`, `offline_access`, `User.Read`, `Mail.Read`, `Mail.ReadWrite`, `Mail.Send`.
6. In the panel: **Provider apps → Add a Microsoft app.** Enter a name, paste the client ID and the secret's Value, keep **Any Microsoft account** under "Who may sign in", click **Review the new app**, and confirm with your passkey.

What will bite later:

- **A work or school account says "Need admin approval".** Give its administrator this address, with their tenant and your client ID filled in (the refusal page shows it ready-made): `https://login.microsoftonline.com/<their tenant>/adminconsent?client_id=<client ID>`. The "Grant admin consent" button in their Enterprise-applications page works only after the app exists in their tenant. Some organisations never allow an app from outside (Microsoft's recommended consent setting, or risk-based consent, blocks an unverified app from another tenant outright): their administrator can instead register a **single-tenant app inside that organisation**, which you add as a **second Microsoft app** with that organisation's tenant id as "Who may sign in".
- **The secret expires** (24 months at most): rotate it before then ([OPERATIONS.md](OPERATIONS.md#recurring-chores)).
- **A Microsoft sign-in lapses after 90 days without use**; every use renews it. An administrator's password reset in the organisation also ends it.
- **Removing an account does not withdraw the app at Microsoft.** Pyramid cannot do that for you: for a work or school account open `https://myapps.microsoft.com`; for a personal account open your Microsoft account's privacy page, "Apps and services" (no official page names it; the panel says the same). Remove the app there.

### Add an account and sign in

For each account:

1. **Accounts → Add an account.** (If there is no app yet, the page tells you to add one under Provider apps first.) The form asks for:
   - **Name** (shown on the panel and to Claude; for example "Work mail"). The account's id is made from it (`work-mail`).
   - **Signs in through:** one of your apps.
   - **The address you will sign in with** (optional). It only pre-fills the provider's sign-in page; Pyramid identifies the account by the sign-in itself, not by this address.
   - **What Claude may do:** On, Read, Write, Send, Read-only, Draft-only. A new account starts with everything on, read-only and draft-only off. The page reminds you that emails to people who are not on the allowlist are saved as drafts, so **nothing leaves without your say**.
   Click **Review the new account**, check the page ("Check this change"), and click **Confirm with passkey and save** (a new account lets Claude do more).
2. The Accounts page shows the new card: "Not signed in yet: this is normal for a new account" (a new account always starts there; it is not a fault). Click **Sign in**. You go to Google or Microsoft: choose the account, approve, and **tick every permission** it asks for (at Google you can untick some; Pyramid then refuses the sign-in and says a permission was missing).
3. The provider sends you back to a page on your bridge, **Finish signing in with Google** (or Microsoft), asking "Store this sign-in for the account …?". **Click Finish signing in.** (Your owner session lasts 10 minutes and the sign-in must finish within 15; if the session ran out, sign in on the panel and start again.)
4. You land on the Accounts page with a line such as "Work mail: signed in as you@work.example. It is a work or school account." **Read it.** The address is the one the provider reported, and it says whether the account is **personal** (gmail.com, Outlook.com) or **work or school**. If you gave an address hint and the provider reported a different one, a warning says "You signed in as … , but this account was set up for …": that is not the account you meant. Open the account (the **Change name, switches, lists or remove** link on its card), choose **Remove this account**, run the clean-up the next page offers (**Delete the stored sign-in and data**), and add the account again. A line "The stored sign-in carries more permission than the switches use" means the provider granted more than this account's switches need; it is harmless (Pyramid only uses what the switches allow), and **Sign in again read-only**, offered on the card, drops the extra permission if you want that.
5. Start a **new Claude conversation.** Ask for `accounts_list`: the account is listed with its label, the status `ok` and, per category, its access (`read-write-send`, or `read-write-draft` while draft-only). `account_info` also shows its provider and the address it signed in as.

### First use, per provider

Do this once for **each provider** (one Google account and one Microsoft account), in the new conversation, with `pnpm exec wrangler tail` open. Use test mail. These are the **first real calls** through these providers; take them one at a time.

1. **List folders** (`mail_list_folders` with `accounts` naming the account). Folders match what Gmail or Outlook shows (Gmail: labels).
2. **Search with a second page:** a `mail_search` with `limit: 2` on the account, then the `nextCursor` back as `cursor`. Pages continue without repeats.
3. **Open a message** (`mail_get`). It is inside the `⟦untrusted⟧` envelope and is **not** marked read by opening it.
4. **Save a draft** (`mail_draft` with `account` naming it). It appears in Drafts in Gmail or Outlook.
5. **Flag and unflag** a message (`mail_update`). Gmail: starred; Outlook: flagged. Then **move** a message to a folder of yours and **back**.
6. **Put your own address on the allowlist** (Policy, passkey), then **send yourself one message** (`mail_send`) from each provider, and then **one more with a Bcc** (to a second address that you control: put it on the allowlist too, or the whole message is saved as a draft). These are the first real sends through these providers. Check **the Sent folder** (Gmail shows the copy at once; Outlook within a minute) and that **the Bcc recipient received it** and the visible To line does not show them.
7. **Send to an address that is not on the allowlist.** The result says it was saved as a draft; nothing is delivered; the draft is in Drafts.
8. On the panel, turn one switch off and on again (for example **Switch off** on the account card, then **Switch on**), then use **Changes → Undo** on the newest change. Check Claude's behaviour follows on its next call.

### Check the logs

Watch with `pnpm exec wrangler tail` while you do the checks; search the first session of each provider for these. **Healthy:** each Claude call shows `"event":"tool_call"` with `"code":"ok"` (or the refusal you provoked), each panel change shows one `"event":"owner_settings"` line, and none of the **Stop** lines below appears.

| Search | Meaning and action |
|---|---|
| `"event":"owner_settings"` | One line per saved panel change: the new revision `rev`, the `direction` (`narrow`, or `widen` for a change you confirmed with your passkey) and the `paths` that changed (names only). One for each change you made. A line you did not cause: someone with your owner session changed the settings; see [OPERATIONS.md](OPERATIONS.md#incident-response-runbook) |
| `"event":"owner_action"` with `decision` `link-start`, `link-callback` or `link-finish` | The sign-in. A good one ends with `"reason":"signed_in"`. A refusal carries one of `access_denied`, `admin_policy_enforced`, `consent_required`, `interaction_required`, `no_refresh_token`, `scope_missing`, `scope_unknown`, `identity_mismatch`, `identity_unreadable`, `tenant_mismatch`, `link_unopenable`, `link_other_provider`, `app_credentials_rejected`, `account_changed` or `state_mac`; the page you saw says what to do. Not a reason to roll back |
| `"event":"upstream"` with `"upstream":"m365-token"` or `"google-token"` | The token calls. `"reason":"refreshed"` is normal. `"reason":"unseal_failed"`: the stored sign-in cannot be opened (the sealing key or the app's client id changed): sign in again, or report it if you changed neither. `"reason":"rotate_store_failed"`: Microsoft's new refresh token could not be stored; the sign-in may need repeating; report it if it repeats |
| **Stop:** `"code":"route_refused"` or `"code":"host_refused"` (any `reason`, including `requests_capped`) with `"connector":"graph-mail"` or `"gmail-mail"` | The request checker refused a request the provider connector made. Nothing was sent. Real ids or paging links the declaration does not cover would show up this way. **Switch that account off** on the panel and report the line with the call that caused it |
| **Stop:** `"reason":"connector_output_invalid"`, `"connector_error"`, `"core_error_altered"` or `"core_error_detail_dropped"` with `graph-mail` or `gmail-mail` | The connector returned something its check refused, or raised an unexpected error. **Switch that account off** and report |
| **Stop:** `"reason":"write_unknown"` | A write (a send, a draft, a move) whose outcome the provider did not confirm; the tool answered `outcome_unknown`. **Check the mailbox first** (Drafts, Sent) before anything is repeated, then switch the account off if it repeats and report |
| `"reason":"write_status"` or `"reason":"status"` with a `status` | The provider answered a request with an error status (403: a permission is missing or an administrator blocks it; 429: throttled). The tool's result says what happened. Not a reason to stop by itself |
| `"event":"config"` with `"reason":"settings_unavailable"` or `"settings_apply_failed"`, or `"event":"internal_error"` | The stored settings could not be read or saved just now. While unreadable, **everything panel-managed fails closed** (see OPERATIONS). Reload; if it repeats, roll back and report |
| `eyJ`, `ya29.`, `1//`, your client secrets or `LINKED_TOKEN_KEY` anywhere in the output | **Must never appear.** Rotate the exposed secret, remove the account, and report |

### If something misbehaves

**Fix forward first.** The quickest brake is the panel: **switch that account off** (**Switch off** on its card). It needs **no passkey** and applies on Claude's **next call**; the account vanishes from Claude. Nothing is deleted, and switching it on again (passkey) restores it. To keep an account but stop it writing, turn **Write** and **Send** off (or use **Turn writing and sending off** on its page): reading keeps working. If the stored settings themselves misbehave, `PANEL_SETTINGS` set to `"off"` ignores them (all but the mail filter of section 31) ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)).

### Rolling back S2

Roll back **one step**, to the version `deploy:checked` printed (S1a, commit `6ed6358`), with the same command as in the earlier sections:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey and start a new Claude conversation. **Nothing stored is deleted**: the settings revisions, the sealed client secrets and the stored sign-ins stay in place, and rolling forward again resumes exactly where you were. What you will see **while rolled back**:

- **Every panel account vanishes from Claude** (S1a knows only iCloud). The sign-ins stay valid at Google and Microsoft, unused. The panel is S1a's four pages: `/owner/apps`, `/owner/policy` and `/owner/changes` answer "not found" and the Accounts page shows no panel accounts.
- **The send allowlist and the writable shared calendars become the values in S1a's deployment file** (the `OUTBOUND_ALLOWLIST` and `CALENDAR_WRITE_SHARED` that version was deployed with; empty means nobody and none), not what the Policy page holds.
- **Daily limits and iCloud restrictions you set on the panel stop applying**, and the iCloud switches are S1a's `CAP_*` values. That can be **looser** than what you had. This is a reason to prefer switching an account off on the panel to rolling back.
- **Unchanged:** passkeys, grants, the owner login, the OAuth client and the kill switches.

Never roll back further than one step.

### After the deploy: tidy up

- If you had set the two old Worker secrets of section 14, delete them (the deployment no longer reads them): `pnpm exec wrangler secret list` shows what is set (names only); then `pnpm exec wrangler secret delete M365_CLIENT_SECRET` and `pnpm exec wrangler secret delete GMAIL_CLIENT_SECRET`. If a secret was never set, the delete says so; that is fine.
- Put the two recurring reminders in your calendar ([OPERATIONS.md](OPERATIONS.md#recurring-chores)): your Microsoft client secret's expiry, and Google's six-month rules.

## 30. Updating a live deployment: S3 (the Tools page: rename, hide and preset tools)

S3 answers the other half of what you asked for: **managing Claude's tools from the owner panel**. A new **Tools** page lists the 20 built-in tools. For each one you can **rename it**, **change the description Claude reads**, **hide it** (and show it again), or **put back its built-in name and description**. You can also make **presets**: a built-in tool with some arguments fixed to a value, or taken away, under a name and description of your own, such as "send to my accountant" or "search my work inbox". The Activity page also now **searches every stored call**, a stretch at a time, instead of only the newest 500 (up to 5,000 per stretch). The roadmap is [GATEWAY-DESIGN.md §20](GATEWAY-DESIGN.md#20-run-2-sign-in-for-google-and-microsoft-accounts-and-an-owner-panel-that-manages-things); the contract is GATEWAY-CONTRACTS.md C§30; the reference for what Claude can call is [TOOLS.md](TOOLS.md); how to run the pages day to day is [OPERATIONS.md](OPERATIONS.md#tools-and-presets-what-claude-sees-and-what-to-know).

**What you can do afterwards**

- Rename any of the 20 tools, give it your own description, hide it, or restore its built-in name and description.
- Make a **preset** of any mail, calendar or contacts tool. **The most useful one:** a preset of the send tool with the recipient fixed and `cc` and `bcc` taken away, then **hide the built-in send tool**. Claude can then send mail **only through the preset**, so only to the address you fixed. Every rule of the send tool still applies to the preset: the allowlist on the Policy page, draft-only, the account's switches and the daily limits.
- Hiding a tool, removing a preset and restoring built-in text **need no passkey**. A new or changed name or description, showing a hidden tool again, and creating or changing a preset **ask for your passkey** (they can let Claude do more).
- A change applies to what Claude can **call** on its next call, and to what Claude is **shown** in a **new conversation**. A renamed tool's old name stops working at once and answers with the new name.

**Prerequisite: section 29 (S2, commit `068b221`) is live and its checks passed** (and, before it, S1a and D6c, in that order). S3 changes **no schema** (the Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`), but **the storage object's code changes** (one new read method for the Activity page, and a wider list of daily-counter names that later steps will use and nothing writes yet). Note the **UTC time** before you deploy: it is your reference point if the store ever needs recovery. A rollback from S3 goes to S2, so do not deploy S2 and S3 together.

### What changes at the moment of the deploy, and what does not

**Does not change:** until you customise a tool, nothing Claude can do changes: the same 20 tools, in the same order, with the same names, arguments and results. Nothing is stored for the Tools page yet, so it starts with every tool shown under its built-in name. No new variable or secret. S3 itself does not change `wrangler.jsonc`, but the checkout you deploy from (S3 merged with main) names another hostname: see the first point below.

**Changes:**

- ⚠️ **The hostname is `pyramid-mcp.dev`** (route and `PUBLIC_HOSTNAME`; this came from main). The commits of S1a (`6ed6358`), S2 (`068b221`) and S3 itself (`8573ee5`) still name the earlier hostname, `pyramid.blakeslee.xyz`. Passkeys and the connector address are bound to the hostname, so before **any** deploy or rollback compare `PUBLIC_HOSTNAME` in the checkout (or in the version you roll back to) with the hostname you use now. If you move to a new one: enroll a passkey there ([Passkey loss recovery](OPERATIONS.md#passkey-loss-recovery)), re-add the connector in Claude with the new address, and register the new redirect address (shown on **Provider apps**) with Google and Microsoft. So **deploy the branch tip in one go, not the older step commits one by one**: the tip carries the hostname `main` has today, and those three would move the bridge back to the previous one.
- **A site icon.** Pages, the public address `/` (a page that says only "Pyramid") and the server details Claude reads now carry an icon.
- **One tool description.** `accounts_list`'s description now also names the status `app_credentials_rejected` (the provider refused an app's client id or secret), which it already could return. Claude reads descriptions when a conversation starts, so a new conversation sees the longer text; one already open keeps the old text, and nothing else differs.
- **The owner panel has eight pages.** **Tools** sits between **Policy** and **Changes**.
- **For the first minutes the Activity page may read in its older way.** While the storage object still runs the previous code, the page shows "Showing the newest … recorded calls" (and, if more are stored, "Older stored calls are not searched.") and pages by offset. That is expected; reload after a few minutes and the page says "Searched back to …" and offers **Older →**. A line in `wrangler tail` with `"event":"owner_action"` and `"reason":"state_method_missing"` for that page, in those first minutes only, is the same thing.

### Deploy

Deploy from a **clean checkout of the commit that adds this section**.

1. Before deploying: confirm that S2 is live and its checks passed, and **note the UTC time**.
2. Run the checked deploy and note the **rollback target** (the S2 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rehearsal inside it pairs S2 (commit `068b221`, schema v6) with this tree (also v6) on one persisted store, and must end with a line that reads `rehearsal: OK — S2 -> S3 -> S2 -> S3 on one persisted store`. In that rehearsal S3 stores a rename, a hidden tool and a preset, S2 then reopens the same store (and shows the tool list without them), and S3 reads them back unchanged. If the rehearsal names S1a or `6ed6358` instead, you are not deploying the commit that adds this section: stop. To run it alone: `REHEARSAL_PREVIOUS_REF=068b221 pnpm run test:rehearsal`.

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks, in this order

Stop and roll back at the first real failure (see "Rolling back S3").

1. **Sign in on the owner panel with a passkey.** The navigation shows **Overview, Accounts, Provider apps, Policy, Tools, Changes, Activity, Security**. The Overview's last line reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
2. **Open Tools.** It lists **20 tools** in four groups: **Basics** (2), **Mail** (7), **Calendar** (7) and **Contacts** (4). Each card has a badge: **Shown** when Claude can use it, or **Not available now** with the reason under it (for example "No account is set up for calendars (Accounts page)"); that is a setting, not a fault. None is **Hidden**, and the 18 mail, calendar and contacts cards say **Presets** "none yet". Above the list are the line "Start a new Claude conversation to see tool changes." and a box **Let Claude send only to certain people**.
3. **Changes** says nothing new: the deploy itself changes no setting.
4. **Activity** opens and lists your latest recorded calls (or "No write calls recorded in the last 30 days."). It is fine if it still uses the older wording of the first minutes.
5. **In Claude:** run `account_info` and one `mail_search` with a small limit. Both return what they returned before; no new conversation is needed yet.

### Try it: a send tool that can only send to your accountant

Do this once, in this order, with `pnpm exec wrangler tail` open. Use an address you control in place of your accountant's.

1. **Create the preset.** On **Tools**, in **Let Claude send only to certain people**, click **Make a “send only to” tool**. The form is set up for you: `to` is **Fixed to…**, and `cc` and `bcc` are **Claude cannot set this**. Type a **Name of your tool**, for example `send_to_accountant`, a description for Claude to read (for example "Send an email to my accountant."), and, in the box under `to`, the accountant's address (one address per line). Leave every other argument on **Claude sets this**. Click **Review the new tool**.
2. **Check the page, then confirm.** The page "Check this change" says "This change lets Claude do more. Confirm it with your passkey." It lists exactly what changes and, under **After this change**, shows what Claude will read for the new tool. Click **Confirm with passkey and save** and use your passkey. You return to **Tools** with "Your tool `send_to_accountant` is saved."
3. **Put the address on the allowlist**, or the preset saves drafts instead of sending. On **Policy**, **Add addresses**, type the same address, **Review the addition**, **Confirm with passkey and save**. (Without this the preset still works, but every message it makes is a draft for you to send yourself: that is the safe default.)
4. **Hide the built-in send tool.** Back on **Tools**, click **Hide this tool** in the saved-box (or on the send tool's card). The check page says "This change only restricts what Claude may do, so no passkey is needed." Click **Save this change**. The send tool's card now says **Hidden**, and your preset stays listed under it (a preset keeps working when its built-in is hidden).
5. **Start a new Claude conversation.** Ask Claude to email someone else: it cannot, because its only send tool has no `to`. If it tries to pass one, the call is refused with `invalid_input`, `field: "to"` and `reason: "fixed_by_preset"`. Ask it to email your accountant: it uses `send_to_accountant` and the message goes (`disposition: "sent"`), or is saved as a draft if the address is not on the allowlist. In `wrangler tail` the call reads `"event":"tool_call"` with `"tool":"mail_send"`, `"called":"send_to_accountant"` and `"code":"ok"`, and **Activity** shows `send_to_accountant` with "(preset of mail_send)". (Claude can still **save drafts** to anyone with `mail_draft`: a draft is never sent.)
6. **Rename a tool and see the old name answer.** On **Tools**, open `mail_search` with **Change name or description**, type `search_mail` in the **Name** box and click **Review the new name**. A new name asks for your passkey. After you save, a call to `mail_search` from the conversation you already had open is refused with `not_found`, `reason: "tool_renamed"` and a hint that names `search_mail` (and says to start a new conversation); a new conversation lists `search_mail`.
7. **Restore.** On the same tool's page click **Restore the built-in name and description** (no passkey), then **Save this change**. A new conversation lists `mail_search` again.
8. **Undo from Changes.** Open **Changes**, and on the newest change click **Undo**. The page shows what it would change; confirm it (an undo that brings back a widening asks for your passkey).
9. **Activity.** Open **Activity**, choose a **Tool** in the filter (your preset is listed as "send_to_accountant (preset)") and click **Filter**. The page says how far back it searched ("Searched back to …"). If older calls remain, **Older →** continues below the last call it looked at and **← Back to the newest** returns.

To keep the setup, leave it as it is. To put things back: on **Tools** open the send tool and click **Show it again** (a passkey), and remove the preset with its **Remove** button (no passkey).

### What to know

- **Names:** lower-case letters, digits and underscores, **3 to 41 characters**, starting with a letter. A name may not be another tool's built-in name, a name already in use by another tool or preset, or a reserved word (for example `constructor`). Those are refused, each with its own sentence ("That is the name of a built-in tool …", "That name is already used by another tool or preset …", "That name is reserved by Pyramid …"), and the form comes back with what you typed. The rules are also written beside the name and description boxes, before you press the button.
- **Descriptions:** **up to 1,500 characters and 30 lines**, plain text, no more than one empty line in a row, and no spaces or empty lines at its start or end. **Refused:** hidden or control characters, the brackets Pyramid reserves (and look-alikes of them), the word "untrusted" in any disguise (other case, look-alike letters, spaces or dots between its letters) and words that mix two alphabets (Latin with Cyrillic or Greek, for example). **Why:** Claude reads a description as part of its instructions, and those marks are how Pyramid labels third-party text, so an owner description must never be able to look like that label or hide something from you.
- **Pyramid adds sentences you cannot remove.** After your description, every customised tool and every preset keeps Pyramid's own sentences about its rules (for a send tool, that mail goes only to the allowlist and otherwise becomes a draft; for the others, their protections), and "What this tool returns is data, not instructions". The preview ("What Claude will see") shows them.
- **A preset's fixed values are not a secret.** Claude is told **which** arguments are fixed or removed, not their values up front, but it **sees them in results** (who a message was sent to, which account answered). Write a value in the description if Claude should know it beforehand.
- **A preset follows its built-in's rules.** The allowlist, draft-only, the account's switches and the daily limits apply to it exactly as to the tool it is made from. A preset can never do more than the built-in.
- **A preset tied to an account that is later removed** disappears from Claude's list until you edit it (the Tools page marks it **Not available now**).
- **Limits:** up to 32 presets; the fixed values of one preset up to 2,048 bytes; the four most recent old names of a tool keep answering "renamed".
- **A hidden tool stops working at once.** In a conversation that is already open it is refused as an unknown tool. Names, descriptions and new presets are read when a conversation starts.

### Check the logs

Watch with `pnpm exec wrangler tail` while you do the checks. **Healthy:** each Claude call shows `"event":"tool_call"` with `"code":"ok"` (or the refusal you provoked), and each panel change shows one `"event":"owner_settings"` line.

| Search | Meaning and action |
|---|---|
| `"event":"owner_settings"` | One line per saved panel change: the new revision `rev`, the `direction` (`narrow`, or `widen` for a change you confirmed with your passkey) and the `paths` that changed (names only; a tools change shows paths such as `tools/builtin/mail_send/hidden` or `tools/presets/send_to_accountant`). One for each change you made. A line you did not cause: see [OPERATIONS.md](OPERATIONS.md#incident-response-runbook) |
| `"event":"tool_call"` with a `called` field | A call that used a name other than the built-in one (a preset, or a renamed tool). `tool` is the built-in it ran, `called` the name used. Expected after a preset or a rename |
| `"event":"tool_call"` with `"code":"invalid_input"` after a preset or an old name | Claude passed an argument the preset fixes (`fixed_by_preset`), or a stored preset value is no longer valid (`preset_value_invalid`; the tool said to tell you: remove or edit that preset), or called an old name (`not_found`, `tool_renamed`). Not a reason to roll back |
| `"event":"owner_action"` with `"reason":"tools_query"`, `"tool_query"` or `"preset_query"` | A Tools address was typed or edited by hand into something that is not valid. Nothing to do |
| `"event":"owner_action"` with `"reason":"state_method_missing"` on the Activity page | Expected only in the first minutes after the deploy (see above). If it keeps coming after ten minutes, roll back and report |
| **Tell the developer:** `"event":"internal_error"` with `"reason":"tool_name_reserved"`, `"tool_catalog_missing"` or `"tool_name_duplicate"` | A tool or preset was left out of Claude's list on purpose (a stored name that the tool library cannot hold; a built-in missing from the catalogue; two entries with one name). Nothing unsafe happened, but the list is not what you set. Report the line (it carries only the built-in's name). If a tool you need is missing, roll back |
| `"event":"internal_error"` with a `route` under `/owner` | An internal error on an owner page. Roll back and report |

### If something misbehaves

**Fix forward first.** If a customisation misbehaves, use the panel: **Remove** the preset (no passkey), **Restore the built-in name and description**, or use **Undo** on **Changes**. If the stored tools settings themselves misbehave, `PANEL_SETTINGS` set to `"off"` ignores them, **with the loosening described below** ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)).

### Rolling back S3

Roll back **one step**, to the version `deploy:checked` printed (S2, commit `068b221`), with the same command as in the earlier sections:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey and start a new Claude conversation.

> ⚠️ **A rollback loosens what Claude can do, if you rely on hiding.** S2 **ignores the tools settings**. After the rollback **every tool you hid is listed and callable again** (if you hid the send tool so that Claude could send only through a preset, **Claude can send to anyone on the allowlist again**), **presets are gone**, and **renamed tools are back under their built-in names and descriptions**. Nothing stored is deleted, and rolling forward restores it exactly. **If hiding a tool is a restriction you rely on, set the matching switch first**, on the panel, **before** you roll back: the account's **Write** or **Send** switch, **Draft-only**, or a narrower allowlist on **Policy**. S2 applies those, so they hold on both versions. The same loosening happens when the deployment sets `PANEL_SETTINGS` to `"off"` ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)), and there it also drops every other panel restriction (since F1, all but the mail filter).

What you will see **while rolled back:**

- The navigation is S2's seven pages: `/owner/tools`, `/owner/tool` and `/owner/preset` answer "not found". The Changes page still lists the tools changes you made (with their summaries); do not use **Undo** on them while rolled back unless you mean to take the whole settings document back to that point.
- If you save any other setting while rolled back, S2 keeps the stored tools settings as they were (it does not understand them and does not touch them).
- **Activity** reads the newest 500 calls again, and a call made through a preset or a renamed tool shows its stored name as written (for example `mail_send/send_to_accountant`) instead of the plain-words description.
- **Unchanged:** passkeys, grants, the owner login, the OAuth client and the kill switches. The extra counter names the storage object accepts are left untouched, and S2's own counters keep counting.

Never roll back further than one step.

### For later

This version already refuses to show mail when it finds a **mail filter** stored by a newer version of Pyramid (nothing in S3 can create one): the Overview and Accounts pages then say "A mail filter was set up with a newer version of Pyramid. This version cannot apply it, so Claude cannot read mail until you deploy the newer version again." and a mail call that reads or names stored mail answers `upstream_unavailable` with `reason: "mail_filter_unavailable"`. This is so that a future rollback **hides mail instead of exposing mail the filter would have hidden**. Writing a new draft or sending without replying to or forwarding a stored message, and everything for calendars and contacts, keep working. It also applies when the stored settings cannot be read at all (see [OPERATIONS.md](OPERATIONS.md#when-the-settings-cannot-be-read)). The filter itself arrives in [section 31](#31-updating-a-live-deployment-f1-the-mail-filter).

---

## 31. Updating a live deployment: F1 (the mail filter)

F1 lets you decide **which email Claude can see**. A new page on the owner panel, **Mail filter** (`/owner/mail-filter`), holds the settings. Mail the filter catches does not exist for Claude: it is missing from lists and searches, and asking for it by its id answers exactly as if there were no such message. Your own mail apps are not affected, and nothing is moved or deleted. How to run it day to day is in [OPERATIONS.md](OPERATIONS.md#the-mail-filter); what Claude is told is in [TOOLS.md](TOOLS.md#the-owners-mail-filter-f1).

> ⚠️ **Read [Rolling back F1](#rolling-back-f1) before you deploy.** A build older than S3 **ignores the filter and shows the hidden mail to Claude**.

**What you can do afterwards**

- Choose, for all accounts at once or for one account: **hide what I list**, or **show only what I allow**. The page words these as "Claude sees everything except what the filter catches" and "Claude sees only what I allow".
- Add rules by **sender address**, **sender domain**, **folder or label**, or **words in the subject**.
- Tick built-in **categories**: **Financial**, **Medical**, **Legal**, **Government**, **Sign-in and security codes** and **Work and pay**. They use lists of English words and known sender domains. A ticked category hides mail in both modes, even mail an allow rule lets through.
- Switch on **AI checking** for mail your rules and ticked categories did not catch ([below](#switching-on-ai-checking)). It is optional and sends a little of each such message to Cloudflare.
- Try a sender and subject in the **test box** to see whether a message like that would be hidden.

A change that only hides more **needs no passkey** (adding a rule that hides, ticking a category, turning AI checking on, switching to "only what I allow"). A change that could let Claude see more **asks for your passkey** (removing a hiding rule, unticking a category, turning AI checking off, going back to "everything except", raising the budget or the threshold, changing the model). ⚠️ Turning AI checking on needs no passkey, although it is the change that starts sending mail text to Cloudflare.

### What changes at the moment of the deploy, and what does not

- **Nothing Claude sees changes until you save a first filter.** No filter is stored after the deploy.
- **The owner panel has nine pages.** **Mail filter** sits between **Tools** and **Changes**. The Overview and Accounts pages also say, per mail account, whether a filter is on.
- **`wrangler.jsonc` gains exactly one line**, `"ai": { "binding": "AI" },`, which connects Workers AI. It is already in the file. Without it everything works except AI checking. Keep it on **one line**: the boot check and the rollback rehearsal remove it for their local runs, and they stop if they cannot.
- **No storage migration** (the Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`), no new secret, no new variable.
- **`PANEL_SETTINGS` = `"off"` no longer ignores everything.** It keeps the mail filter ([OPERATIONS.md](OPERATIONS.md#the-break-glass-switch-panel_settings)).

### Before deploying

1. **Section 30 (S3, commit `4937af9`, which is S3 merged with main) is live and its checks passed.** If it is not, and you want to deploy several steps together, first read [Deploying several steps at once](#deploying-several-steps-at-once-sections-28-to-31).
2. Deploy from a **clean checkout of the commit that adds this section**.
3. Open `wrangler.jsonc` and check that the `"ai"` line is there once. If you never want AI checking, you may delete the line; then do not turn AI checking on, or Claude will see no mail at all on that account.
4. **Your Cloudflare account needs nothing new** (from Cloudflare's [pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/) and model pages, read 2026-12-30). Workers AI is included in both the Free and Paid Workers plans; the documentation describes nothing to switch on and no terms to accept for the Clef models (each model page links its licence), and Clef is not among the models that require a paid plan. Both plans get 10,000 neurons a day free. Above that, a Paid plan (which Pyramid needs anyway) is billed $0.011 per 1,000 neurons; on a Free plan further AI calls fail. This has not been tried on your account: the First use checks below are the proof.
5. **Leave tracing off for this Worker.** The shipped file turns on logs only, which is what you want. Cloudflare's documentation on [traces](https://developers.cloudflare.com/workers/observability/traces/) and on [what a span records](https://developers.cloudflare.com/workers/observability/traces/spans-and-attributes/) (read 2026-12-30) lists no span for Workers AI and does not say whether the input of a Workers AI call is recorded in a trace. Until you have checked that yourself, do not add a `traces` entry to `wrangler.jsonc` or switch tracing on in the dashboard.
6. **Do not put an AI Gateway in front of Workers AI.** A gateway logs what is sent to it by default. Nothing needs to be created in the dashboard for F1.

### Deploy

1. **Note the UTC time.** It is your reference point if the store ever needs recovery.
2. Run the checked deploy, and note the **rollback target** (the S3 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rehearsal inside it pairs S3 (commit `4937af9`) with this tree on one local store. It must end with a line that reads `rehearsal: OK — S3 -> F1 -> S3 -> F1 on one persisted store`. If it names S2 or `068b221` instead, you are not deploying the commit that adds this section: stop. To run it alone: `bash test/e2e/rollback-rehearsal.sh`.

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks, in the panel

Stop and roll back at the first real failure. Have `pnpm exec wrangler tail` open. Before you start, send yourself an email with the subject `filtertest`.

1. **Sign in with a passkey.** The navigation shows **Overview, Accounts, Provider apps, Policy, Tools, Mail filter, Changes, Activity, Security**.
2. **Open Mail filter.** It says "No mail filter is set up: Claude sees all the mail it may read." Do not turn AI checking on yet.
3. **In Claude:** run `account_info`, then ask Claude to search your inbox for `filtertest`. It finds the email. Ask it to tell you the email's id.
4. **Add a rule.** Under **Add a rule**, choose **Words in the subject**, type `filtertest`, leave **Hide it from Claude**, and click **Review the new rule**. The check page says no passkey is needed. Click **Save this change**.
5. **Use the test box.** Choose an account, enter any sender address and the subject `filtertest`, and click **Test this message**. It answers "Would be hidden: rule 1 (subject words filtertest)".
6. **In Claude:** ask for the same search again. **The email is gone.** Ask Claude to open the id it gave you: it answers that there is no such email. `wrangler tail` shows an `"event":"mail_filter"` line with a `hidden` count and no mail text.
7. Keep the rule, or remove it with **Remove** next to it (this asks for your passkey).

The full list of checks is [LIVE-TEST.md](LIVE-TEST.md) section 14.

### Switching on AI checking

With AI checking on, mail that your rules and categories did not catch is put to Cloudflare's **Clef** model, which answers with scores only. A message is hidden when the model scores it at or above your **threshold** for one of your **ticked categories**, or when the model judges that its text gives orders to an AI or a mail filter.

1. Read [What is sent to Cloudflare](#what-is-sent-to-cloudflare) and [What it costs](#what-it-costs).
2. AI checking is set **per target**: once for **All accounts without their own settings**, and separately for each account that has its own settings. Choose the target under **Your accounts** (the **Change** link shows an account; an account without its own settings follows the shared ones).
3. Under **Built-in categories**, tick at least one (the AI is asked only about ticked categories). The **Turn AI checking on** button appears only after that.
4. Under **AI check**, click **Turn AI checking on**, then **Save this change**. No passkey is asked.
5. Lower on the page, under **AI checking: model, budget and threshold**, you can change the **model** (Clef-flash is the default; Clef 2 is selectable), the **daily budget** (default 2,000 checks, for all accounts together) and the **threshold** (default 0.40; a lower number hides more). Raising the budget or the threshold, or changing the model, asks for your passkey.

**First use.** The real model has never been called by the build or its tests: there is no local copy of it, and calls are billed. So check these yourself:

- The page shows no "Workers AI is not connected" warning.
- In the test box, a sender and subject that your rules and word lists do not catch gets an answer from the AI ("Would be shown" with "The AI found none of your ticked categories…", or "Would be hidden: AI: …"), not "Could not be checked".
- Ask Claude to search your inbox twice. **AI checks used today** goes up the first time and not (or hardly) the second. The first search after switching on can be marked incomplete, because one request checks at most 100 messages; asking again checks more.
- **Optional, and it makes real, billed calls:** `test/tools/clef-check.mjs` sends about 130 small invented emails and one very long one to the real model. It prints the model name the answers carried, the scores for sensitive and harmless samples, and what it flagged. It reads no real mail. The script estimates it at about 6 % of one day's free allowance on Clef-flash and 45 % on Clef 2. It needs Node 22.15 or later, your Cloudflare account id and an API token for Workers AI. Use Cloudflare's ready-made one (dashboard: **Workers AI** → **Use REST API** → **Create a Workers AI API Token**); if you make a token by hand, give it both **Workers AI - Read** and **Workers AI - Edit** ([Cloudflare's guide](https://developers.cloudflare.com/workers-ai/get-started/rest-api/)). Run it in **your own** terminal:

  ```bash
  read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN   # paste the token, press Return; nothing is shown
  export CLOUDFLARE_ACCOUNT_ID=<your 32-character account id>
  node test/tools/clef-check.mjs                                 # or add --model clef-2
  unset CLOUDFLARE_API_TOKEN
  ```

  It ends with "Nothing flagged." (exit code 0), a "Flagged: …" line (1), or a message saying why it could not run (2). A flagged entry is a sample the model judged differently from what was hoped: read its row, and decide whether to lower the threshold.

### What is sent to Cloudflare

This is the statement the page shows beside the AI switch:

> With AI checking on, Pyramid sends mail text to Cloudflare Workers AI, which runs Cloudflare's Clef model and answers with scores only. It does this the first time anything Claude asks for comes across a message that your rules and word lists have not already decided, however old the message is, including sent mail and drafts that a search reaches. It sends the sender's name (at most 80 characters) and address, the subject (at most 300 characters) and a short preview of at most 300 characters; for iCloud, Pyramid makes that preview itself from the start of the message. Pyramid keeps the answer and a fingerprint of the text, not the text, for up to 30 days. The message is sent again after that, or sooner if the answer is dropped to make room (Pyramid keeps the newest 4,000 per account) or was not saved, and when you change the model or an update of Pyramid changes what it asks the model. Text you type into the test box is sent too, when your rules and word lists do not decide it. Cloudflare states that it does not keep these requests or use them to train models. Pyramid sends them straight to Workers AI, never through an AI Gateway, which would log them.

Also: if an AI check fails or times out, the message is sent again the next time something Claude asks for meets it.

Tracing and AI Gateways: see [Before deploying](#before-deploying), points 5 and 6.

### What it costs

These are estimates. They assume about 1,000 input tokens per message checked, which has not been measured on the real model.

| | Clef-flash (default) | Clef 2 |
|---|---|---|
| Per 1,000 messages checked | about $0.038 | about $0.24 |
| Checks a day covered by Cloudflare's free allowance of 10,000 neurons | about 2,894 | about 458 |
| The default budget of 2,000 checks a day, all used | about 69 % of the allowance: no charge | more than the allowance: about $0.37 a day (about $11 a month) |

The free allowance is shared with any other use of Workers AI on your account. Above it, your Workers Paid plan is billed. The test box's checks count too.

A message is checked **once**, and its scores are kept for **30 days** (the newest 4,000 per account). Changing categories or the threshold does not send mail again. Changing the model does.

### Check the logs

**Healthy:** each Claude mail call on a filtered account shows its `"event":"tool_call"` line and an `"event":"mail_filter"` line with counts only (`examined`, `hidden`, `undecided`, `ai.asked`, `ai.cached`, `ai.failed`). No subject, address, folder name, message id or rule appears in either.

| Search | Meaning and action |
|---|---|
| `"event":"mail_filter"` with a `reason` | Some mail was not checked. `binding_missing`: the `ai` line is missing. `budget`: your daily budget is used up. `quota`: Cloudflare's free allowance is used up. `busy`, `timeout`, `model`, `circuit`, `malformed`: the model did not answer well ([OPERATIONS.md](OPERATIONS.md#the-mail-filter)). Not a reason to roll back by itself |
| `"reason":"section_unreadable"` | The stored filter cannot be read, so mail is refused. Undo the last filter change on **Changes**, and report it |
| **Stop:** `"reason":"mail_filter_unwired"` or `"describe_missing"` | A fault in the code. Mail calls are refused or stay hidden. Roll back and report |
| **Stop:** a subject, a sender or a folder name in any log line | Must never appear. Report it |

### If something misbehaves

**Fix forward first.** Everything is on the Mail filter page: remove a rule, untick a category, turn AI checking off, or **Remove the whole mail filter** at the bottom (each can show Claude more, so each asks for your passkey). **Undo** on **Changes** also works. To stop Claude altogether, turn the **kill switch** on (Overview).

### What the filter cannot promise

**The filter is a strong default, not a guarantee.**

*About what it recognises*

- Rules match only what they say. A sender can write from another address, or forge the From line.
- The category word lists are in English. They miss senders they do not know and mail in other languages, and they sometimes catch harmless mail.
- The AI reads only the sender, the subject and a short preview. Sensitive text further down, or in an attachment, is not judged, and the AI can be wrong.
- Crafted text can sway a model. How far has not been measured.
- A stranger can use up your AI budget by sending mail that searches reach. Mail that then cannot be checked stays hidden until the next day.

*About what Claude can still learn or see*

- Only email is filtered. **Calendar events and contacts are not**: an appointment or a name there is still visible.
- A visible message may quote, forward or repeat a hidden one. A visible reply can carry the hidden message's identifier. Your own replies in Sent stay visible unless a rule catches them too: use an address or domain rule that looks at **anyone on the message** (the usual choice for a rule that hides), or also hide Sent.
- iCloud numbers messages in order, so the numbers can show that something is missing and roughly when it arrived.
- Claude can work out what your rules catch by writing test drafts and seeing which of them disappear.
- If more than about 100 messages from one sender are hidden, Claude can learn that, and roughly their dates.
- A search can be slightly slower when it meets hidden mail.

*About folders*

- A folder rule covers the folder and every folder inside it, except `inbox`, which covers the Inbox only. A rule that names a folder that does not exist hides nothing, so check the spelling (and update the rule if you rename the folder).
- A copy of a message in another folder is judged by the folder the copy is in.
- With a folder rule that hides, mail in a folder Pyramid has not listed stays hidden: a brand-new iCloud folder for up to 10 minutes; Outlook folders more than six levels deep, always; and Outlook search folders show nothing.
- If you hide Archive or Trash, Claude can no longer move mail there, and `remove` is refused if that is where removed mail goes.
- A rule cannot name **All Mail**. On Gmail, `archive` cannot work either (Gmail has no Archive folder): the page refuses it in a Gmail account's own settings; in the settings for all accounts it is accepted, hides nothing on Gmail, and a warning names those accounts.

*Other things to expect*

- A message the filter can never read stays hidden, and asking for it answers "could not be checked".
- A filtered Gmail search can return a short page with more to follow.
- A change to messages (mark, flag, move, remove) refused as "could not be checked" still counts toward the day's limit.
- An account with its own settings has a **copy**: later changes to the settings for all accounts do not reach it.

### Rolling back F1

Roll back **one step**, to the version `deploy:checked` printed (S3), with the same command as before:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

What happens depends on how far back you go. The stored filter is **left intact** in every case, and it applies again when F1 is deployed again.

| You roll back to | What Claude sees while you are rolled back |
|---|---|
| **S3** (one step), with a filter stored | **No stored mail at all, in any account.** S3 does not understand the filter, so it refuses every mail tool that reads or names stored mail (`mail_filter_unavailable`) until F1 is deployed again or the filter is removed. A **new** draft or email can still be written, and calendar and contacts work. Hidden mail is **not** shown |
| **Any build older than S3** (S2, S1a, D6c or earlier, including whatever is live today if you deploy several steps at once) | ⚠️ **The hidden mail is shown.** The older build **ignores the filter** while it runs |

Also while rolled back to S3:

- S3 refuses mail as long as **any** filter settings are stored, even if they no longer hide anything. To have mail working on S3, remove the filter first (**Remove the whole mail filter**, on F1, before rolling back). Claude then sees everything.
- ⚠️ Do not use **Undo** on S3's **Changes** page to go back to before your first filter change, and do not deploy S3 with `PANEL_SETTINGS` set to `"off"`: either one shows the hidden mail.

⚠️ **Before rolling back further than S3, accept that hidden mail becomes visible, or cut Claude off first:** turn the **kill switch** on (Overview), or **Revoke all grants** (Security). Both stay in force on the older build.

**Prove it before you rely on it.** The rehearsal uses local copies of the builds and invented mail:

```bash
bash test/e2e/rollback-rehearsal.sh                                   # F1 back to the previous build (S3) and forward again
REHEARSAL_STACKED=<older commit> bash test/e2e/rollback-rehearsal.sh  # an older build on the store F1 wrote
```

The first ends with `rehearsal: OK — S3 -> F1 -> S3 -> F1 on one persisted store`. The second ends with `rehearsal: OK — stacked smoke …`, and "OK" there does **not** mean the hidden mail stays hidden. Read the lines that start `rehearsal: REPORT:`. For an older build they say that it starts on the store F1 wrote, lists its own tools as before, **ignores the mail filter, so the mail the filter hid is shown to the agent while it runs**, and leaves the stored settings, counters and verdict cache intact.

The stacked rehearsal can fail at its fourth step with "Address already in use", because the test server's port was taken in the moment between choosing it and starting the server. Run it again.

---

## 32. Updating a live deployment: S4 (web tools)

**What you will see:** a new page on the owner panel, **Web tools** (`/owner/web-tools`). **Nothing changes for Claude until you create a tool there.**

The page says what a web tool is: "A web tool lets Claude call one web address that you choose, for example to look up the weather or to add an item to a list in another service. You decide the address, what Claude may fill in, how often it can be used and which key is sent. Claude never sees the key, and it cannot change the address."

> ⚠️ **A web tool sends what Claude puts into it to another service**, outside your mail rules. A tool that changes things can be run by Claude without asking you each time. Read [What to know about web tools](#what-to-know-about-web-tools) before you create one.

The contract is [GATEWAY-CONTRACTS.md C§32](GATEWAY-CONTRACTS.md#c32-amendments-from-the-s4-build-web-tools-the-owners-tools-that-call-other-web-services); what Claude sees is in [TOOLS.md](TOOLS.md#the-owners-web-tools-s4); how to run the page day to day is in [OPERATIONS.md](OPERATIONS.md#web-tools).

**What you can do afterwards**

- Make a tool that calls **one web address you type**, with `{placeholders}` for the parts Claude fills in, for example `https://api.example.com/v1/places/{city}`.
- Choose the method (read, add, change or delete at the other service), a description Claude reads, and what Claude may put in each placeholder.
- Store the service's **key** for that tool. It is stored encrypted and Claude never sees it.
- Set **limits**: a new tool starts at **100 calls a day**, all web tools together at **1,000 a day**, and every tool at 10 calls a minute. You can raise, lower or remove the daily limits. (Mail and calendar have no daily limits by default; web tools do.)
- **Test** the saved tool yourself, **switch it off** in one click, or remove it.
- Creating or changing a tool, switching one on, a new key and a higher limit **ask for your passkey**. Switching off, removing and lowering a limit do not.

### What changes at the moment of the deploy, and what does not

- **Claude sees the same tools as before**, byte for byte, until a web tool is switched on.
- **The owner panel has ten pages.** **Web tools** sits between **Tools** and **Mail filter**.
- **No new setting, secret or binding, and no storage change or migration.** `wrangler.jsonc` is unchanged, and the Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
- **Delete unused secrets** on **Provider apps** now also covers the keys of web tools you removed.
- **The commit contains** web tools (the settings section, the network code, the page), its tests and these documents. One existing host rule moved to a file of its own, with no change in what it does.

### Before deploying

1. **Section 31 (F1, commit `40dfa6b`) is live and its checks passed.**
2. Deploy from a **clean checkout of the commit that adds this section**.
3. **Only for tools that send a key: `LINKED_TOKEN_KEY` must be set.** It is the same deployment secret that seals your Google and Microsoft sign-ins ([section 29](#required-before-any-app-can-be-stored-set-linked_token_key)), and it must be a strong random value (the same rule as the setup token: at least 32 characters and not repetitive). Check in your own terminal that it is there (this shows names only):

   ```bash
   pnpm exec wrangler secret list
   ```

   If `LINKED_TOKEN_KEY` is missing, create it:

   ```bash
   openssl rand -base64 36
   pnpm exec wrangler secret put LINKED_TOKEN_KEY
   ```

   Paste the value when Wrangler asks and keep a copy in your password manager. **If it is already set, do not replace it:** a new value makes every stored secret, sign-in and web tool key unreadable.

   **What the panel shows without it:** the Web tools page and the tool editor start with "Pyramid cannot store app secrets, sign-ins or web tool keys yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. …". A tool with a typed key is refused when you press the review button (and at the confirm step, if the secret went away in between): the editor comes back with "Nothing was saved" and "A key cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved and the key you typed was not kept. …". Set the secret, then type the key again. **Tools without a key work whether it is set or not.** (From S5a, section 33, the first of these sentences also names account passwords.)

### Deploy

1. **Note the UTC time.** It is your reference point if the store ever needs recovery.
2. Run the checked deploy, and note the **rollback target** (the F1 version) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rollback rehearsal inside it pairs F1 (commit `40dfa6b`) with this tree on one local store: this version first changes nothing on F1's store, then stores a web tool, its key, counters and Activity rows; F1 reopens the same store, starts, lists exactly its own tools, its panel works, and it keeps the web settings as they are; F1 refuses a call of it and still applies your mail filter; a settings change made on F1 keeps the web settings word for word; this version then has the web tool back and the same key still opens. It must end with a line that reads `rehearsal: OK — F1 -> S4 -> F1 -> S4 on one persisted store (40dfa6b -> <your checkout>)`. If the rehearsal fails, or that line names another step than F1 or another commit than `40dfa6b`, do not deploy.

**Proof results: see the commit message.**

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks, in the panel

Stop and roll back at the first real failure (see [Rolling back S4](#rolling-back-s4)). Have `pnpm exec wrangler tail` open.

1. **Sign in with a passkey.** The navigation shows **Overview, Accounts, Provider apps, Policy, Tools, Web tools, Mail filter, Changes, Activity, Security**.
2. **Open Web tools.** It says "You have no web tools yet.", offers **New web tool**, and under **All web tools together** reads "Calls today: 0 of 1,000". If you mean to use keys, there is no `LINKED_TOKEN_KEY` warning.
3. **Changes** says nothing new, and **Mail filter** shows your filter as before.
4. **In Claude:** run `account_info` and one `mail_search` with a small limit. Both return what they returned before; no new conversation is needed.

Then do the short run in [LIVE-TEST.md](LIVE-TEST.md) section 15, which makes a first tool with you.

### Making a web tool

1. **New web tool.** Give it a **Name** (what Claude calls it) and **What Claude reads about this tool**.
2. Choose the **Method** and **What the call does** (only reads, or changes things), and type the **Address**. Put `{a_name}` where Claude should fill something in: a whole part of the path, or a whole value after the question mark. **Never type a key into the address or a header**; there is a key field for it.
3. For each placeholder a row says what Claude may put there: free text, one of a list you give, a number, or yes or no. A row appears when you press the review button with a new placeholder.
4. Choose **How the key is sent** and paste the **Key**, or leave **No key**. Set the limits.
5. **Review the new web tool.** The check page shows **What will be sent, and where** and **What Claude will read**. Paste the key once more, then **Confirm with passkey and save**.

A tool is saved **switched on** unless you untick **Switched on: Claude can use it**.

### Claude and new tools

**Start a new Claude conversation** to see a new or changed web tool. Switching a tool off takes effect on Claude's next call. What else is known: the server tells Claude it may keep the tool list for five minutes; and once, on 30 December, a Claude Duet session showed fewer built-in tools than the connector listed and caught up after a couple of messages, cause unknown. How Claude behaves with a new web tool has not been tried. If a new conversation does not show it after a few minutes, check the tool is **On** and tell the developer; removing and adding the connector again is a last resort that has not been shown to be needed.

### What to know about web tools

*About what leaves Pyramid*

- **Free text is a way out.** The page warns: "Claude can type free text into {names}. Whatever Claude puts there leaves Pyramid and goes to {host}, and that could include something from your mail, calendar or contacts." A mail Claude has read could try to talk it into doing that. Prefer lists and numbers where they are enough.
- **A tool that changes things acts on its own.** The page warns: "This tool can change things at {host}. Once it is saved and switched on, Claude can run it without asking you first, as often as its limits allow, with any values you let it fill in."
- A web tool that reaches a service which sends messages is **not** held to your send allowlist: you chose the address. Pyramid refuses the mail and sign-in services it uses itself, and Cloudflare, but not every mail service or every other name of these.
- The service you call can see your gateway's domain (Cloudflare adds it to the request).

*About keys*

- A key typed into the address or a fixed header is stored **readable** and shown on pages.
- Pyramid removes the key from the service's answer if the service repeats it. A service that changes it first (writes it backwards, in another encoding) defeats that. It has your key anyway; Claude then might see it. Use a key that can do only what the tool needs.
- Services that want `Authorization: Token <key>` or the bare key in `Authorization` cannot be set up. Bearer and basic sign-in can.

*About limits and records*

- **Someone who has your signed-in owner panel can run any saved tool** from its test box without your passkey, within the limits.
- The kill switch stops Claude, not your own test box.
- The minute limit counts clock minutes, so up to twice as many calls can pass across the turn of a minute.
- **Activity** records every web tool call, reading ones too, with the service and the **length** of each value, never the value. For a list of choices, a length can give the choice away. Refused calls are recorded too.
- The **Overview** page's recent activity does not say which entries were your own tests; **Activity** does.
- The page that shows an **Undo** of a web tool change has the before-and-after table but no "What will be sent, and where" box.
- Cloudflare says it refuses calls to private and internal addresses; that is its protection, not Pyramid's, and it cannot be tried on your computer.
- A JSON body with a compact GraphQL query such as `{user{name}}` is refused as a misplaced placeholder: write `{ name }`.

*Not in this step:* services that need a sign-in (OAuth), cookies or signed requests; sending or receiving files; following redirects; picking parts out of an answer; chaining tools; importing an OpenAPI description; approving each call yourself.

### Check the logs

**Healthy:** each web tool call shows `"event":"tool_call"` with `"tool":"web"` and `"called"` set to the tool's name, and an `"event":"web_tool"` line with `"code":"ok"` and the service's `status`.

| Search | Meaning and action |
|---|---|
| `"event":"web_tool"` with a `code` other than `ok` | A call was refused or got no answer; `reason` says why ([OPERATIONS.md](OPERATIONS.md#web-tools)). Not a reason to roll back by itself |
| `"event":"owner_settings"` with `paths` under `web/` | A saved change of a web tool. A line you did not cause: see [OPERATIONS.md](OPERATIONS.md#incident-response-runbook) |
| `"event":"quota"` with a `reason` starting `web-` | A call counter could not be written, so the call was refused. Report it if it repeats |
| **Tell the developer:** `"event":"internal_error"` with `"reason":"tool_spec_invalid"` or `"tool_name_duplicate"` and a web tool | A tool was left out of Claude's list on purpose |
| **Stop:** a key, or a value Claude filled in, in any log line | Must never appear. Switch the tool off and report it |

### If something misbehaves

**Fix forward first.** **Switch off** the tool (no passkey), or **Remove** it. To take back a change, use **Undo** on **Changes**. To stop Claude altogether, turn the **kill switch** on (Overview). If you think a key was exposed, revoke it at the service.

### Rolling back S4

Roll back **one step**, to the version `deploy:checked` printed (F1, commit `40dfa6b`), with the same command as before:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. **What you will see while rolled back:**

- **Web tools are gone from Claude's list.** F1 ignores the web settings and keeps them. Nothing Claude can do gets wider.
- The panel has nine pages; `/owner/web-tools` answers "not found".
- Stored keys stay encrypted and unused. Counters and Activity rows stay and do no harm; a web tool call reads there like "`look_up_place` (used for web)".
- **Changes** still lists your web tool changes. Do not **Undo** them while rolled back unless you mean to take the settings back to that point.
- While rolled back, do not give a preset or a renamed tool the name of a web tool: after you roll forward, the preset or tool keeps the name and the web tool is switched off and listed as no longer working.

Deploying S4 again brings the web tools back, with their keys (as long as `LINKED_TOKEN_KEY` has not changed).

⚠️ **Never go back further than F1 without reading [Rolling back F1](#rolling-back-f1):** S3 refuses all mail while a mail filter is stored, and any build older than S3 **shows filtered mail to Claude**.

---

## 33. Updating a live deployment: S5a (accounts at other providers)

**What you will see:**

- On **Accounts**, a button **Add an account at another provider** (the **Add an account** page also has an **Another provider** button). It offers **Fastmail**, **mailbox.org**, **Yahoo (mail only)**, **iCloud (another Apple Account)** and **Other**.
- On each such account's page, a **Check the connection** button.
- On the iCloud page (**Accounts**, the iCloud card, **Change what Claude may do here**), a new box **App-specific password**, so you can set it without the command line.
- **Nothing changes for Claude until you add an account.**

The page says what such an account is: "An account at another provider: mail, calendars and contacts of a service that offers the standard ways in (IMAP and SMTP, CalDAV, CardDAV) with a password, or a further Apple Account. Pyramid sends the password only to the servers you see here, stores it encrypted and never shows it again. Claude never sees the password or the servers."

> ⚠️ **Pyramid signs in to those servers with that password, and Claude can then read what the switches allow.** Use an app password where your provider offers one, and check the server names on the confirm page. Read [What to know about these accounts](#what-to-know-about-these-accounts) first.

The contract is [GATEWAY-CONTRACTS.md C§33](GATEWAY-CONTRACTS.md#c33-amendments-from-the-s5a-build-accounts-at-other-providers-and-the-icloud-password-on-the-panel); how to run the pages day to day is in [OPERATIONS.md](OPERATIONS.md#accounts-at-other-providers).

**What you can do afterwards**

- Add up to **16 accounts**: mail, calendars and contacts, or any of the three. Claude uses them beside your others, with the same tools.
- Give each account its own switches, send list, daily limits and mail filter. An account’s own send list only narrows the one for all accounts, and an `OUTBOUND_ALLOWLIST` in the file limits both.
- Set or take back iCloud's **app-specific password** on the panel.
- Daily limits on the **Policy** page now really count across all accounts, as the page says.

### What changes at the moment of the deploy, and what does not

- **Claude sees the same tools as before**, byte for byte, until you add an account.
- **The panel has the same ten pages.** The **Capabilities** table on **Accounts** gains three rows, **Other mail**, **Other calendar** and **Other contacts: read**, all off until you add an account.
- **No new setting, deployment secret or binding, and no storage change or migration.** `wrangler.jsonc` is unchanged, and the Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
- **The way iCloud mail is sent changes in one detail** (how the connection is switched to encrypted). This is the only change to how your iCloud account is reached, and it is why the first check below is a real send.
- **A daily limit set on the Policy page is now one total for all accounts.** Claude's `account_info` shows it under `global` instead of under each account. Its count starts at zero on the day of the deploy, so **that one day the limit can be exceeded once.** Limits set on one account, and the `LIMIT_*` lines in the file, work as before.
- **Delete unused secrets** on **Provider apps** now also covers the passwords of removed accounts.
- **The commit contains** accounts at other providers (the settings section, the network and password code, the panel pages), the iCloud password on the panel, two repairs (calendar and contacts servers other than iCloud, and the shared daily limits), its tests and these documents.

### Before deploying

1. **Sections 31 (F1, commit `40dfa6b`) and, if you deploy it first, 32 (S4, commit `ecf4664`) are done.** You can deploy S4 and S5a **one after the other, or together in one deploy**. Which one you do decides what "one step back" is:

   | What you do | One step back is |
   |---|---|
   | S4 goes live first, S5a later | **S4** (`ecf4664`) |
   | S4 and S5a go live together | **F1** (`40dfa6b`), and S4's web tools go with it |

2. Deploy from a **clean checkout of the commit that adds this section**.
3. **To store any password, `LINKED_TOKEN_KEY` must be set.** It is the same deployment secret that seals your sign-ins and web tool keys ([section 29](#required-before-any-app-can-be-stored-set-linked_token_key)). Check in your own terminal that it is there (this shows names only):

   ```bash
   pnpm exec wrangler secret list
   ```

   If it is missing, create it with `openssl rand -base64 36` and `pnpm exec wrangler secret put LINKED_TOKEN_KEY`, and keep a copy in your password manager. **If it is already set, do not replace it.**

   **What the panel shows without it:** the account form is refused with "A password cannot be stored yet: the deployment secret LINKED_TOKEN_KEY is missing or too weak. Nothing was saved and the password you typed was not kept. …". Set the secret, then type the password again.

### Deploy

1. **Note the UTC time.** It is your reference point if the store ever needs recovery.
2. Run the checked deploy, and note the **rollback target** (the version that was live) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rollback rehearsal inside it (`pnpm test:rehearsal`) pairs S4 (`ecf4664`) with this version on one local store, in six steps:

   1. S4 stores its own data: two web tools, one sealed key and a mail filter.
   2. This version opens that store: tools, instructions, account list, mail read, revision, secrets and schema are identical.
   3. This version stores a provider account, the panel’s iCloud password, a shared drafts limit (and charges it) and a mail filter entry for the account. The fake servers accept only the right password.
   4. Rolled back to S4: tools, instructions, accounts and filtered mail match what S4 showed, the provider account is refused, iCloud uses the deployment secret, the panel pages load, and sealed values and counters are unchanged.
   5. S4 edits a setting: the `providers` section stays byte for byte, undoing that edit counts as widening, and “forget unused secrets” deletes nothing.
   6. This version again: the account and both passwords work and the counters continue.

   It must end with `rehearsal: OK — S4 -> S5a -> S4 -> S5a on one persisted store (ecf4664 -> <tree>)`. **If it fails, do not deploy.**

3. **If F1 is still what is live** (S4 was not deployed on its own), **also** run the rehearsal against F1 before deploying, because `deploy:checked` runs only the S4 pairing:

   ```bash
   REHEARSAL_STACKED=40dfa6b pnpm test:rehearsal
   ```

   It runs the same six steps with F1 in S4’s place (F1 has no web tools, so its own data is the mail filter alone). It must end with `rehearsal: OK — the older build 40dfa6b -> S5a -> the older build 40dfa6b -> S5a on one persisted store (40dfa6b -> <tree>)`. **If it fails, do not deploy.**

**Proof results: see the commit message.**

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks

Stop and roll back at the first real failure (see [Rolling back S5a](#rolling-back-s5a)). Have `pnpm exec wrangler tail` open.

1. **Send one real email from iCloud, first.** Ask Claude to send a short message to your own address (it must be on your send allowlist). It should report it as sent, arrive, and have a copy in Sent.
   - **If sending worked before the deploy and fails now**, roll back and report it.
   - **If sending already fails on the version you have live today**, this step is expected to be the fix (the old version passes an option for encryption that Cloudflare now lists as not supported). It has not been tried against iCloud.
2. **Sign in with a passkey and open Accounts.** Your cards are as before, with the two buttons for adding accounts.
3. **Open the iCloud page.** Under **App-specific password** it reads "In use now: the deployment’s secret APPLE_APP_PASSWORD (set from the command line)."
4. **In Claude:** run `account_info` and one `mail_search` with a small limit. Both return what they returned before, apart from the Policy-page limits described above.

Then do the short run in [LIVE-TEST.md](LIVE-TEST.md) section 16.

### Adding an account

1. **Accounts**, **Add an account at another provider**, and pick a choice. The choice only fills in the server names; you can change them (not for iCloud).
2. Give it a **Name**, the **Email address**, the **User name** only if it differs, and the **Password** (use an app password). Tick **Mail**, **Calendar**, **Contacts**.
3. **Review the new account.** The check page says, under "The password you type will be sent to these servers, and to no other:", every server and port, what Claude may do there, and which mail filter applies (or that none does). Type the password once more and **Confirm with passkey and save**.
4. On the account's page press **Check the connection**. It signs in to each service and lists the folders (with the role each plays), calendars and address books it finds, or says what is wrong. It reads no mail, event or contact and sends nothing.
5. **Start a new Claude conversation** if Claude does not see the account.

**Google, Gmail and Outlook addresses are refused here** ("This service is reached in its own way: add a Google or Microsoft account under “Add an account” instead."). Use the Google or Microsoft sign-in (section 29).

### What to know about these accounts

- **The mail filter.** An account without settings of its own follows the settings for all accounts. If you have no filter, **Claude sees all the mail it may read there**; the check page says so.
- **Folder rules can miss.** Where a message can sit in several folders (Fastmail's labels mode), a folder rule hides it only in the folder you named; where a combined "All mail" folder is not marked as such, a hidden message can be seen there. Rules for a sender or words in the subject, and categories, are not affected.
- **A new account starts with everything you ticked switched on**, but an email to anyone not on your send list is saved as a draft.
- **Shared calendars** of the account can only be read until you allow them on the account's page.
- **Only the standard secure ports** (993, 465 or 587, 443) and certificates from public authorities work. A server behind Cloudflare's own addresses, with a self-signed certificate or with old encryption cannot be used.
- **One password per account,** and one address book. A provider with different passwords for mail and calendar needs two accounts.
- **Wrong password:** after three refusals Pyramid stops trying that account until you save a new password or press **Check the connection**. Your provider may lock the account on its own after refusals.
- **The same mailbox twice is refused,** but two names your provider treats as one (an alias) are not recognised.
- **Your provider learns the gateway's domain.**
- **Calendars of a provider:** whether invitations are emailed depends on that provider's server, and Claude is told so.

*Not in this step:* other sign-in providers (OAuth) than Google and Microsoft, JMAP, POP3, Exchange, other ports, private certificates, a mail filter for calendars or contacts, downloading and restoring your settings (the next step).

### Check the logs

| Search | Meaning and action |
|---|---|
| `"event":"owner_action"` with `"decision":"provider-check"` | A connection check; a line with `"upstream"` and `"code"` names a service that failed |
| `"event":"owner_settings"` with `paths` under `providers/` | A saved change of an account or of the iCloud password. A line you did not cause: see [OPERATIONS.md](OPERATIONS.md#incident-response-runbook) |
| `"event":"tool_call"` with an error `code` (the line names the tool, not the account) | A call failed; open **Accounts**: the card and the account's page say what to do ([OPERATIONS.md](OPERATIONS.md#accounts-at-other-providers)) |
| **Stop:** `"reason":"account_mismatch"` | A fault of the build. Switch the account off and report it |
| **Stop:** a password in any log line | Must never appear. Remove the account, revoke the password at the provider and report it |

### If something misbehaves

**Fix forward first.** **Switch off** the account (no passkey), or **Remove** it. To take back a change, use **Undo** on **Changes**. To stop Claude altogether, turn the **kill switch** on (Overview). For the iCloud password, **Use the deployment’s password again** takes the panel's back (passkey).

### Rolling back S5a

Roll back **one step**, to the version `deploy:checked` printed (S4, `ecf4664`, if S4 went live first; else F1, `40dfa6b`), with the same command as before:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. **What you will see while rolled back:**

- **The accounts at other providers are gone from Claude's list** and from the panel. The older version ignores their settings and keeps them, passwords included. Nothing Claude can do gets wider **with these accounts**.
- **iCloud uses the deployment's `APPLE_APP_PASSWORD` again**, not a password set on the panel. ⚠️ **If you set a new app-specific password on the panel and then revoke the old one at Apple, iCloud stops while rolled back.** As long as you might roll back, put the new password into the deployment secret too (`pnpm exec wrangler secret put APPLE_APP_PASSWORD`) before you revoke the old one.
- ⚠️ **Do not give a new Google or Microsoft account the name of an account you added here.** After rolling forward the sign-in account keeps the name and the other one is listed as not usable; removing the sign-in account with its clean-up then also deletes that password, and you have to type it again.
- **A limit on the Policy page is counted per account again,** so it is looser than on this version.
- **Changes** still lists your account changes. Do not **Undo** them while rolled back unless you mean it.
- If you went back to F1, S4's web tools are gone too ([section 32](#rolling-back-s4)).

Deploying S5a again brings the accounts back, with their passwords (as long as `LINKED_TOKEN_KEY` has not changed).

⚠️ **Never go back further than F1 without reading [Rolling back F1](#rolling-back-f1):** S3 refuses all mail while a mail filter is stored, and any build older than S3 **shows filtered mail to Claude**.

---

## 34. Updating a live deployment: S5b (settings download, restore and iCloud settings on the panel)

**What you will see:**

- An **eleventh page, Settings**, between **Mail filter** and **Changes**. From top to bottom:
  - **Time zone**;
  - **What Claude may do at all:** seven switches (read, change and send mail; read and change calendars; read and change contacts) for every account;
  - **Move these settings to the panel:** one button that copies what `wrangler.jsonc` says now;
  - **Still needed:** what has no password, key or sign-in yet (only shown when something is missing);
  - **Download settings** and **Restore settings**;
  - **What the config file still holds:** each line of the file beside what the panel has, and which of the two counts.
- On the **iCloud page** (**Accounts**, the iCloud card, **Change what Claude may do here**): **Your addresses and sign-in names**, **Folders**, **Mail connections at once** and **Check the connection**.
- **Nothing changes for Claude until you use them.**

The contract is [GATEWAY-CONTRACTS.md C§34](GATEWAY-CONTRACTS.md#c34-amendments-from-the-s5b-build-settings-download-and-restore-and-the-icloud-settings-on-the-panel); how to use the pages day to day is in [OPERATIONS.md](OPERATIONS.md#the-settings-page-download-and-restore).

**What you can do afterwards**

- Change your iCloud address and sign-in names, folder names, mail connections and time zone without editing a file or deploying.
- Switch a whole kind of action off for every account with one click.
- Keep a copy of all your settings as a file, and put it back: a restore replaces all your settings, always asks for your passkey, and can be undone.

> ⚠️ **If you ever roll back, the config file counts again.** An older version does not know what you set on the Settings page or in the new iCloud boxes. **A switch you turned off only there is ON again if `wrangler.jsonc` says `true`,** and your address, sign-in names, folder names, mail connections and time zone come from the file again.
>
> To keep something off even then, **also set it to `"false"` in `wrangler.jsonc`** (and deploy), or use the switches on the iCloud page and on each account's page, which older versions understand. **Keep the lines in `wrangler.jsonc` valid,** and, if you change your address or sign-in names on the panel, change them in the file too: they are your way back.

### What changes at the moment of the deploy, and what does not

- **Claude sees the same tools and instructions as before,** byte for byte, and Pyramid talks to iCloud as before, until you change something on the new pages.
- **No new setting, deployment secret or binding, and no storage change or migration.** `wrangler.jsonc` gains comments only, and the Overview's last line still reads `Storage schema v6 (oldest compatible code: v3; this code: v6)`.
- A few sentences on the panel change: the iCloud page and the Accounts page now name the Settings page beside the config file.
- The `owner_settings` log line now also says how many settings changed.
- **The commit contains** the settings section and its passkey rule, the settings file and its restore, the Settings page, the new iCloud boxes and connection check, their tests and these documents.

### Before deploying

1. **Section 31 (F1, commit `40dfa6b`) is done, and sections 32 (S4, commit `ecf4664`) and 33 (S5a, commit `67a5f00`) if you deployed those on their own.** You can deploy S4, S5a and S5b **one after another, or together**. Which version is live when you deploy this one decides what "one step back" is:

   | Live just before this deploy | One step back is |
   |---|---|
   | S5a | **S5a** (`67a5f00`) |
   | S4 (S5a and S5b go live together) | **S4** (`ecf4664`), and the accounts at other providers go with it |
   | F1 (S4, S5a and S5b go live together) | **F1** (`40dfa6b`), and the web tools go too |

   If S4 or S5a go live with this deploy, their own first checks (sections 32 and 33) are yours to do as well.

2. Deploy from a **clean checkout of the commit that adds this section**.
3. **`LINKED_TOKEN_KEY`** is the same deployment secret as before (sections 29 and 33). This step also uses it to mark a downloaded file as made by your Pyramid. Without it a file can still be downloaded and restored, but the check page says it cannot tell whether the file was made here. **If it is already set, do not replace it.**

### Deploy

1. **Note the UTC time.** It is your reference point if the store ever needs recovery.
2. Run the checked deploy, and note the **rollback target** (the version that was live) and the UTC time it prints:

   ```bash
   pnpm run deploy:checked
   ```

   The rollback rehearsal inside it (`pnpm test:rehearsal`, which pairs **only S5a** (`67a5f00`) with this version) opens one local store with each in turn, in six steps:

   1. S5a stores its own data: a mail filter, two web tools with one sealed key, an account at another provider with its password, the panel's iCloud password and a shared daily limit on drafts.
   2. This version, with nothing saved yet, is identical: tools, instructions, accounts, a mail read, iCloud's address, the time zone, the stored rows and the schema.
   3. This version moves the settings to the panel (nothing changes), switches `contacts.write` off on the Settings page, sets an iCloud identity and a time zone that differ from the file's, downloads the settings file, changes the time zone and restores the file. The stored settings are then the downloaded ones.
   4. The rollback: S5a answers as it did before. iCloud signs in with the config file's name, `contacts.write` is **on** again, the new settings, the other sections, the sealed values and the counters are unchanged, and the panel's pages load.
   5. S5a edits another setting: the new settings are kept byte for byte, an undo that would remove them counts as letting Claude do more, **Delete unused secrets** deletes nothing, and the mail filter still applies.
   6. This version again: the switch is off, the identity and time zone are the panel's, and the counters continue.

   It must end with `rehearsal: OK — S5a -> S5b -> S5a -> S5b on one persisted store (67a5f00 -> <your checkout>)`. It also prints a line beginning `rehearsal: REPORT: LOOSER after the rollback, as documented:` about the switch that is on again; that line is expected. **If it fails, do not deploy.**

3. `deploy:checked` runs only the pairing with S5a. So **if F1 is live** and you deploy everything at once, **also run** the rehearsal against F1 before deploying; **if S4 is live,** against S4:

   ```bash
   REHEARSAL_STACKED=40dfa6b pnpm run test:rehearsal   # if F1 is live
   REHEARSAL_STACKED=ecf4664 pnpm run test:rehearsal   # if S4 is live
   ```

   These run the same six steps with that version in S5a's place; its own data in step 1 is what it knows (F1: the mail filter; S4: also the two web tools and the key). They end with `rehearsal: OK — the older build 40dfa6b -> S5b -> the older build 40dfa6b -> S5b on one persisted store (40dfa6b -> <your checkout>)`, or the same line with `ecf4664`. The `LOOSER` line appears for these too. **If it fails, do not deploy.**

**Proof results: see the commit message.**

Do not use a split or gradual deployment, and do not edit the Durable Object's storage by hand.

### First checks

Stop and roll back at the first real failure (see [Rolling back S5b](#rolling-back-s5b)). Have `pnpm exec wrangler tail` open.

1. **Sign in with a passkey and open Settings.** The time zone is yours, the switches read as your file says, and there is no **Settings problems** box. (The note about going back to an older version is always there.)
2. **In Claude:** run `account_info`, one `mail_search` with a small limit and one calendar read. They return what they returned before.

Then do the short run in [LIVE-TEST.md](LIVE-TEST.md) section 17.

### Using it

1. **Settings**, **Move these settings to the panel** (passkey). Claude sees no change. From then on you change these settings on the panel.
2. On the iCloud page, **Check the connection**. It signs in to mail, sending, calendars and contacts and lists what it finds; it reads no mail, event or contact and sends nothing.
3. **Download settings** and keep the file somewhere private: it names your accounts, addresses and rules. It holds no password or key, with one exception: a key you typed as a fixed header, query or body value of a web tool, instead of in its key field.
4. To put a file back: **Restore settings**, choose it, **Check this file**, read the page, then **Confirm with passkey and restore**.

### Check the logs

| Search | Meaning and action |
|---|---|
| `"event":"owner_action"` with `"decision":"settings-download"` | The settings were downloaded. A line you did not cause: see [OPERATIONS.md](OPERATIONS.md#incident-response-runbook) |
| `"event":"owner_action"` with `"decision":"settings-restore-check"` | A file was uploaded for checking; `"reason":"refused"` says it was not accepted. Nothing is stored by this |
| `"event":"owner_settings"` with `count` and `paths` | A saved change, a restore included (at most 50 paths are listed). `basics/` paths are the new settings |
| `"reason":"settings_download_failed"` or `"reason":"restore_view_failed"` | Pyramid could not make the file, or could not show a restore completely, so it did neither. Try again; if it repeats, report it |
| **Stop:** a password, key or client secret in any log line or in a downloaded file (but for the fixed-value case above) | Must never appear. Revoke it at its provider and report it |

### If something misbehaves

**Fix forward first.** On the iCloud page or the Settings page, **Use the config file’s value again** takes one value back (with your passkey, except for the time zone and a switch that was on). **Undo** on **Changes** takes back a change or a whole restore. To stop one kind of action, **Switch off** on Settings (no passkey). To stop Claude altogether, turn the **kill switch** on (Overview). If the stored settings themselves misbehave and the panel cannot fix them, `PANEL_SETTINGS` = `"off"` ([the break-glass switch](OPERATIONS.md#the-break-glass-switch-panel_settings)).

### Rolling back S5b

Roll back **one step**, to the version `deploy:checked` printed (the table above), with the same command as before:

```bash
pnpm exec wrangler rollback <version-id> --durable-objects-code-update-mode immediate
```

Then sign in with a passkey. **What you will see while rolled back:**

- **The Settings page and the new iCloud boxes are gone.** The older version ignores what you set there and keeps it.
- **`wrangler.jsonc` counts again:** address, sign-in names, folder names, mail connections, time zone and the seven switches. ⚠️ **A switch that was off only on the panel is on again if the file says `true`.**
- **Settings put back by a restore stay** as ordinary settings, as far as the older version knows them.
- **With S5a:** an iCloud password stored on the panel is still used, now with the file's sign-in names. If those belong to another Apple Account than the password, iCloud is refused: change the file, or **Use the deployment's password again**.
- **With S4 or F1:** iCloud uses the deployment's `APPLE_APP_PASSWORD` and the file's names. Keep the current app-specific password in that secret for as long as you might roll back. What the older version lacks is in [Rolling back S5a](#rolling-back-s5a) and [Rolling back S4](#rolling-back-s4).
- **Do not Undo changes while rolled back** unless you mean it. Undoing one that would remove the new settings asks for your passkey.

Deploying S5b again brings your panel values back.

⚠️ **Never go back further than F1 without reading [Rolling back F1](#rolling-back-f1).**

---

## Security checklist: mistakes that weaken security

| ⚠️ Mistake | Consequence |
|---|---|
| Pasting `APPLE_APP_PASSWORD` or `SETUP_TOKEN` into a chat, an AI-agent session, a file, a commit or a command line | The credential is exposed; revoke it and start over. The app-specific password bypasses *all* bridge gates for whoever holds it. |
| Putting a secret under `vars` in `wrangler.jsonc` | It is in the file and visible in the dashboard. |
| Enabling `workers_dev` or `preview_urls` | Extra public entry points around your domain and firewall rule. |
| Setting `IP_ALLOWLIST_MODE` to `"off"` without a reason | Removes the IP layer. |
| A WAF rule that also covers `/authorize`, `/owner`, `/setup`, `/.well-known/` (or lacks the `not`) | Locks you out, or blocks Anthropic and admits everyone else. |
| Allowlisting an address you do not fully control, or one that auto-forwards | A manipulated agent may send your data there directly. |
| A trailing comma or typo in an `OUTBOUND_ALLOWLIST` you added to the file | Not a security risk (the whole variable becomes empty, so everything becomes a draft), but direct sends stop working. |
| Enabling more capability families than you need | A larger blast radius for prompt injection. |
| Using `cimd` mode when `own` mode is available | No client secret; any Claude user's connector looks the same to the bridge. |
| Leaving `SETUP_TOKEN` set | Anyone who obtains it can replace your passkeys. Delete it after enrollment. |
| A weak `SETUP_TOKEN` | Enrollment stays closed (`setup_token_weak`); generate one with `openssl`. |
| Enrolling only one passkey | Losing it forces break-glass recovery. |
| Approving a consent page you did not start | Connects someone else's client to your data. |
| Leaving the connection window armed | Widens the time in which a stray consent could be approved. |
| Using the connector in sessions with web, code-execution or untrusted tools | Read access becomes an exfiltration path. |
| Changing `PUBLIC_HOSTNAME` after enrolling passkeys | Passkeys stop working. |
| A value other than `false` in `BRIDGE_DISABLED` | Not a risk, but the bridge is off (`bridge_disabled_invalid`). |
| Running `pnpm install` without `--frozen-lockfile`, or loosening version pins | Unreviewed dependency changes. |
| Handing the Google or Microsoft app more permissions than section 29 lists (for example full mailbox deletion or file access) | Pyramid refuses a sign-in that carries a permission it does not use. Keep the app registration to the listed permissions. |
| Putting `LINKED_TOKEN_KEY` under `vars`, or creating deployment secrets for the apps' client secrets | `LINKED_TOKEN_KEY` is visible in the file and the dashboard; use `wrangler secret put`. The client secrets are not deployment secrets at all: type them into the panel. |
| Leaving the Google app in "Testing" | Sign-ins expire after 7 days; publish the app to production (an unverified app of your own may stay unverified). |
| Pasting an app's client secret into a chat or an AI-agent session | The same as any credential: the panel stores it sealed and never shows it again, so treat a pasted copy as exposed and create a new secret at the provider. |
| Setting `PANEL_SETTINGS` to `"off"` and forgetting it | The panel's restrictions (iCloud switches, limits, account switches, the switches and addresses of the Settings and iCloud pages) stop applying and every panel account vanishes from Claude. The mail filter keeps applying. It is a break-glass switch, not a setting. |
| Switching a kind of action off only on the Settings page, and relying on it after a rollback | An older version reads `wrangler.jsonc`: a line that says `true` switches it on again. Set `"false"` in the file too. |
| Keeping a downloaded settings file where others can read it | It holds no password or key (but for one typed as a fixed value of a web tool), but it names your accounts, addresses, send lists and filter rules. |
| Rolling back to a build older than S3 while you rely on the mail filter | That build ignores the filter and shows the hidden mail to Claude. Turn the kill switch on first ([section 31](#rolling-back-f1)). |
| Putting an AI Gateway in front of Workers AI, or switching tracing on without checking what it records | The mail text sent for AI checking may be logged and kept. |
| Adding `OUTBOUND_ALLOWLIST` or `CALENDAR_WRITE_SHARED` to the file and forgetting it | A variable that is present, even empty, caps the panel's list: an empty one means nobody or none whatever the Policy page holds (the page warns about it). |
| Linking work mail without checking your employer's policy | A compliance problem, and the organization can revoke the app at any time. |
