# iCloud MCP Bridge

A single-user remote [MCP](https://modelcontextprotocol.io) server that runs as one Cloudflare Worker on your own domain. It connects **your** iCloud Mail, Calendar and Contacts to Claude through a custom connector on your Claude account. That includes Claude Duet, Anthropic's autonomous cloud agent, which uses the connectors on your account.

The bridge logs in to iCloud with an Apple **app-specific password** that exists only as a Worker secret. The agent never sees your Apple credentials. You deploy and operate the bridge yourself.

> ## ⚠️ Read this before you connect anything
>
> **The bridge cannot stop data it returns from leaving your control through other tools.**
>
> Suppose the agent session that uses this connector also has *any* other tool that can reach the internet or another party: web fetch or search, code execution with network access, another connector, another MCP server. Then anything read through this bridge (mail bodies, calendar details, contacts) can be sent out through that other tool. A malicious email or invitation can try to steer the agent into doing exactly that (prompt injection). The bridge's safety rules govern only the bridge's *own* outbound actions (sending mail, inviting attendees, editing contacts). They cannot govern what the agent does with other tools.
>
> Read access is an exfiltration path, for Google and Microsoft mail as much as for iCloud. Either run sessions that use this connector **without** network-capable tools and untrusted connectors, or accept that risk knowingly. You can reduce it by switching off the read capabilities you do not need ([docs/DEPLOY.md](docs/DEPLOY.md), step 4). Details: [docs/SECURITY.md](docs/SECURITY.md).

## What this is, and is not

**It is:**

- A stateless MCP server (Streamable HTTP at `https://<your-host>/mcp`) with 20 tools for mail, calendar and contacts ([docs/TOOLS.md](docs/TOOLS.md)). Since S3 you can **rename, re-describe and hide** any of them on the owner panel's **Tools** page, and make **presets** (a tool with some arguments fixed or taken away, such as a send tool that can only send to your accountant), so what Claude is shown may differ from the built-in list in TOOLS.md; every rule of the built-in tool still applies to a preset ([docs/DEPLOY.md](docs/DEPLOY.md#30-updating-a-live-deployment-s3-the-tools-page-rename-hide-and-preset-tools), [docs/OPERATIONS.md](docs/OPERATIONS.md#tools-and-presets-what-claude-sees-and-what-to-know)).
- Optionally, one funnel for your **Google and Microsoft mail** too, personal (gmail.com, Outlook.com) or work (Google Workspace, Microsoft 365), any number of accounts. You register one Google app and one Microsoft app once, type their client id and secret on the owner panel (stored sealed, never shown again), add the accounts and sign each in at the provider, with no keys to handle in a file or terminal. The same seven mail tools then **read, save drafts, send, move, flag and move to Trash** in those accounts (`account` names the one you mean; `accounts_list` shows them, each with its provider, the address it signed in as, its status and, when something needs doing, a hint). The same gates hold: an email goes out only to the allowlist, otherwise it is saved as a draft; every account has its own switches (on or off, read, write, send, read-only, draft-only) and daily limits; a `remove` moves to Archive or Trash and nothing is deleted for good ([docs/DEPLOY.md](docs/DEPLOY.md#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things), [docs/OPERATIONS.md](docs/OPERATIONS.md#the-owner-page)). Check your employer's policy before adding work mail.
- An owner panel that **manages** things, not only shows them: provider apps, accounts and their switches, iCloud's switches (they can only restrict), the send allowlist, daily limits and writable shared calendars, the **tools Claude sees** (rename, hide, presets), a change log with **undo**, and the audit trail (searchable across every stored call). A change that lets Claude do more asks for your passkey again; one that only restricts does not. Changes apply on Claude's next call.
- **Web tools** of your own: on the panel you give a web address, what Claude may fill in, a key Claude never sees and limits, and Claude gets a tool that calls that service and, if you choose, changes things there. It is one more way for data to leave: whatever Claude puts into such a tool goes to that service ([docs/DEPLOY.md](docs/DEPLOY.md#32-updating-a-live-deployment-s4-web-tools), [docs/OPERATIONS.md](docs/OPERATIONS.md#web-tools)).
- A **mail filter** that decides which email Claude can see: hide what you list, or show only what you allow, per account, by sender, domain, folder, subject words or built-in categories (such as financial or medical), with an optional AI check through Cloudflare Workers AI that sends a little of each checked message there. Mail it catches does not exist for Claude. It is a strong default, not a guarantee, and it covers email only ([docs/DEPLOY.md](docs/DEPLOY.md#31-updating-a-live-deployment-f1-the-mail-filter), [docs/OPERATIONS.md](docs/OPERATIONS.md#the-mail-filter)).
- Its own OAuth 2.1 authorization server. You approve each connection with a **passkey** on the bridge's own consent page. An approval succeeds only within 10 minutes of you clicking **Connect Claude now** on the owner panel's Overview page.
- A set of server-side safety gates for an agent that may be manipulated:
  - mail goes out only to an allowlist of addresses, otherwise it becomes a draft for you to review;
  - calendar attendees follow the same allowlist;
  - shared calendars are protected;
  - existing contact details can only be added to, the names of existing contacts cannot be changed, and duplicate contact names are refused;
  - nothing can be moved into Drafts or Sent;
  - mail is never permanently deleted by the bridge, and changed or deleted events and contacts are backed up for 30 days;
  - every write is audited.
- Without daily caps by default. Each per-day cap on sends, drafts, mail updates, moves to Trash, calendar changes, contact changes and deletes is an **optional** setting that is off unless you set it, and the shipped configuration sets none. So the bridge does not bound how much a manipulated agent can do in a day: for example, how many messages it moves to Trash (iCloud empties Trash after about 30 days) or how many events and contacts it changes or deletes. You can set any cap with one variable; consider at least the Trash and delete caps ([docs/DEPLOY.md](docs/DEPLOY.md#daily-limits-optional-none-are-set), [docs/SECURITY.md](docs/SECURITY.md#7-residual-risks)).
- Capability switches set at deploy time, everything else on the owner panel. The capability switches (`CAP_*`) live in `wrangler.jsonc` and cannot be changed through any MCP tool or the owner page. The allowlist, the daily caps and the writable shared calendars are set on the owner panel (a change that adds to them asks for your passkey) and cannot be changed through any MCP tool; the deployment file can still hold them as an upper limit.

**It is not:**

- A multi-user service. One Apple Account, one owner.
- A replacement for a mail client. Outgoing mail is plain text without attachments. Attachments of incoming mail are returned as text only if they are text-like.
- A way to make an agent safe against everything. See the warning above and [Residual risks](docs/SECURITY.md#7-residual-risks).
- Verified against live iCloud or the live Claude client. The automated tests use fakes and local open-source servers. Several behaviours can only be confirmed by running [docs/LIVE-TEST.md](docs/LIVE-TEST.md) yourself.

## Architecture

```
 Claude / Duet (Anthropic IPs) ──HTTPS──► Cloudflare edge (your domain)
                                             │  optional WAF rule: /mcp* and /token only from Anthropic ranges
                                             ▼
   ┌────────────────────────── one Worker ─────────────────────────────┐
   │ edge guard: Host pin, no CORS, Origin check, IP allowlist,         │
   │             rate limits, kill switch                               │
   │ OAuth 2.1 provider (KV)  ──►  /mcp  ──►  per-request MCP server    │
   │ /authorize /setup /owner (passkeys)       │ tools of enabled       │
   │                                           │ families only          │
   │                                  mail / calendar / contacts        │
   │                                  services + gates + audit          │
   │ Durable Object "BridgeState" (SQLite): kill switch, arming,        │
   │   circuit breaker, passkeys, quotas, audit, backups, caches        │
   └───────────────────────────────┬────────────────────────────────────┘
                                   │  the only outbound path, hard-coded targets
        imap.mail.me.com:993 (TLS) · smtp.mail.me.com:587 (STARTTLS) · CalDAV/CardDAV *.icloud.com (HTTPS)
        optional, Google and Microsoft mail: graph.microsoft.com · gmail.googleapis.com (reads, and a few fixed, checked writes) + their token endpoints
        optional, your web tools (HTTPS): only the one host you typed into each tool
```

No unauthenticated request reaches Apple. Every route needs a valid OAuth token for this exact resource, a passkey, or the setup token.

## Security model in a paragraph

The overriding requirement is that nobody but you can reach the data. A request to `/mcp` needs an OAuth access token (15-minute lifetime, bound to your resource URL). Only the client you pre-registered can obtain one, and only after you arm the connection on the owner page *and* approve it with a user-verifying passkey. The owner page also needs a passkey sign-in, and every owner action needs a CSRF token and a single-use form token. Calls to Apple go through one egress module with hard-coded hosts, and the app-specific password exists only as a Worker secret. Against a *manipulated agent*, the bridge enforces the gates listed above and wraps every result that contains iCloud data in an "untrusted data" envelope. A kill switch (soft, on the owner page; hard, in your deploy configuration) stops all agent traffic. **The root of trust is your Cloudflare account**, followed by your passkeys and your Claude account: whoever controls those controls the bridge. See [docs/SECURITY.md](docs/SECURITY.md).

## Requirements

- A **Cloudflare account on the Workers Paid plan**, with a **domain (zone) on Cloudflare** for the bridge's hostname (for example `mcp.example.com`).
- An **Apple Account with two-factor authentication**, **iCloud Mail turned on** (so that you have an `@icloud.com` address), and the ability to create an app-specific password at `account.apple.com`.
- A **Claude plan that offers custom connectors** on your account, so that Claude (and Duet) can use the connector.
- A device or security key that can create **discoverable passkeys with user verification** (Touch ID, Face ID, Windows Hello, or a PIN-protected security key that supports resident keys). Plan on two.
- On your workstation: **Node.js 22 or 24 LTS**, which include corepack (on macOS, for example, `brew install node@22`, or use the official installer), **pnpm 10.34.9** (through `corepack enable`; the version is pinned in `package.json`), and `openssl` to generate a random token. Node 25 and newer no longer ship corepack, and Homebrew's default `node` formula is that new: on such a version, install corepack first with `npm install -g corepack`.
- Optional, for the protocol integration tests only: Docker, or a Debian 13 Linux machine or container where you have root.

## Quick start

The repository has a single initial commit and the rest of the tree is uncommitted. Work from this directory as it is, or commit it to a private repository of your own first; the guides do not assume any published copy.

1. Read the warning above and [docs/SECURITY.md](docs/SECURITY.md).
2. Follow [docs/DEPLOY.md](docs/DEPLOY.md) from top to bottom. In outline:
   1. `pnpm install --frozen-lockfile`, then `pnpm run typecheck`, `pnpm test` and `pnpm run test:boot`.
   2. Create the KV namespace. Edit `wrangler.jsonc`: replace every `REPLACE_ME` (route, KV id, hostname, mail address, DAV username), and set the capability switches. (The send allowlist is set later on the owner panel.)
   3. `pnpm exec wrangler secret put APPLE_APP_PASSWORD` and `pnpm exec wrangler secret put SETUP_TOKEN`, typed in **your own** terminal only.
   4. `pnpm exec wrangler deploy`; optionally add the WAF rule.
   5. Enroll two passkeys at `https://<host>/setup` and on the owner panel's Security page (`/owner/security`), create the OAuth client there, click **Connect Claude now** on the Overview page (`/owner`), and add the custom connector in Claude. Optionally, then register a Google and a Microsoft app and add your mail accounts on the panel ([docs/DEPLOY.md section 29](docs/DEPLOY.md#29-updating-a-live-deployment-s2-google-and-microsoft-accounts-and-a-panel-that-manages-things)), and rename, hide or preset tools on the Tools page ([section 30](docs/DEPLOY.md#30-updating-a-live-deployment-s3-the-tools-page-rename-hide-and-preset-tools)).
3. Run the manual checklist in [docs/LIVE-TEST.md](docs/LIVE-TEST.md). No automated test and no AI agent has ever held your real iCloud credentials, so only you can do this.
4. Keep [docs/OPERATIONS.md](docs/OPERATIONS.md) at hand for rotation, the kill switches, restoring backups, alerts and incident response.

## Documentation

| Document | Contents |
|---|---|
| [docs/DEPLOY.md](docs/DEPLOY.md) | Ordered first-deployment guide, every variable and secret |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | The owner panel (ten pages: Overview, Accounts, Provider apps, Policy, Tools, Web tools, Mail filter, Changes, Activity, Security), how a change is made and undone, Google and Microsoft sign-ins, rotation, kill switches, audit, backups, limits, logs and alerts, upgrades, incident response, troubleshooting |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, trust boundaries, what the gates do and do not guarantee, residual risks, requirements SEC-1…SEC-66 |
| [docs/LIVE-TEST.md](docs/LIVE-TEST.md) | Manual post-deployment checklist, including every item that cannot be verified offline |
| [docs/TOOLS.md](docs/TOOLS.md) | Reference for all 20 MCP tools (and how the owner's renames, hidden tools and presets change what a client sees), identifiers, pagination, time zones, the untrusted-content envelope, errors |
| [docs/DESIGN.md](docs/DESIGN.md) | The design specification, describing the system as built, with the review resolutions |

## Project layout

```
README.md, docs/              this file and the guides above
wrangler.jsonc                Worker configuration, bindings, and all non-secret variables
package.json, pnpm-*.yaml     exact dependency pins; build scripts allowed only for esbuild and workerd
src/index.ts, src/app.ts      Worker entry and composition root
src/core/                     config, errors, logger, egress (the only outbound path), gates, ids, limits, content hygiene
src/auth/                     edge guard, OAuth provider setup, token guard, /authorize, /setup, /owner, passkeys, maintenance
src/state/bridge-state.ts     the Durable Object (all atomic state)
src/protocols/                protocol code: IMAP, SMTP, MIME, WebDAV plumbing (XML, multistatus, client, hrefs, connector I/O),
                              iCalendar mapping, recurrence and its safety guard, time zones, vCard editor, mail-REST mapping
src/config/                   the typed gateway config (schema, loader, connector tables, binding policy)
src/connectors/               the connectors: iCloud mail, calendar and contacts, IMAP, Microsoft and Gmail mail (reads and writes), CalDAV, CardDAV
src/categories/               the mail, calendar and contacts categories: entries, operations, presenters, tool specs
src/gateway/                  accounts, registry, call contexts, checked egress, sessions, OAuth token vault, cursors, tool registration
src/settings/                 the panel settings: the document, planning a change, the store
src/mail/                     the iCloud mail session
src/mcp/                      MCP handler, request normalization, server, rendering, audit, the account tools
test/unit, test/security      unit tests in workerd; source-scan and configuration tests
test/review                   proof-of-concept tests from the security reviews, kept as regression tests
test/e2e                      the whole Worker end to end (workerd), the leak canary, and the real-runtime boot check
test/integration              protocol tests against open-source servers (opt-in)
test/browser                  real-browser check of the owner pages (opt-in, manual)
```

## Running the tests

Write every script as `pnpm run <script>`: `pnpm deploy` is a different, built-in pnpm command. (`pnpm test` is the one exception that works either way.)

```bash
pnpm install --frozen-lockfile
pnpm run typecheck          # tsc --noEmit
pnpm test                   # unit, security and review suites, run in workerd
pnpm run test:e2e           # the whole Worker end to end, plus the leak canary
pnpm run test:boot          # boots the Worker on the real runtime (wrangler dev) and checks it answers correctly
pnpm run test:integration   # opt-in; needs the local protocol servers (see below)
```

What each one covers:

- **`pnpm test`** runs every module's unit tests with fakes, the security tests (a source scan for forbidden calls and imports, and checks of `wrangler.jsonc` and the dependency pins), and the review proof-of-concept tests. A full run prints about 150 lines of `uncaught exception … bridge-state: invalid argument …` and `RPC receiver does not implement …` on stderr; these come from tests that deliberately call the Durable Object with invalid arguments or removed methods to prove they are rejected, so ignore them and read the pass/fail summary.
- **`pnpm run test:e2e`** drives the real Worker entry with the real OAuth provider, Durable Object, services and egress code, and replaces only the network traffic to iCloud with fakes. A canary run checks that a fake password, the setup token, tokens, email addresses and a subject never appear where they must not (logs, results, errors, audit rows).
- **`pnpm run test:boot`** is the only check that catches **startup-time failures**: work the Workers runtime refuses at module load, which the unit-test runtime tolerates. It needs `bash`, `curl` and the installed dependencies, and makes no connection to iCloud. Run it before every deploy.
- **`pnpm run test:integration`** runs the bridge's own IMAP, SMTP, CalDAV and CardDAV clients against Dovecot, an SMTP sink and Radicale. Start those servers first, either with Docker Compose or natively with `test/integration/servers/start-local.sh`; see [test/integration/README.md](test/integration/README.md).
- **`test/browser/`** is an opt-in script that runs the owner pages and passkey ceremonies in headless Chromium with a virtual authenticator; see [test/browser/README.md](test/browser/README.md).

The project was verified on macOS (Apple silicon) with the system bash 3.2 and LibreSSL. The integration-test servers' native start script (`start-local.sh`) is Linux/Debian-only; on a Mac use Docker Compose.

**What none of them cover:** the real Claude client (including Duet), real iCloud, real Anthropic IP ranges and your WAF rule, and your actual deployment (custom domain, secrets, cron). That is what [docs/LIVE-TEST.md](docs/LIVE-TEST.md) is for.

Other scripts: `pnpm run types` regenerates the runtime types (`wrangler types --include-env=false`); `pnpm run deploy` runs `wrangler deploy`.

## Status and known limitations

**Status.** The implementation follows [docs/DESIGN.md](docs/DESIGN.md), which records the design as built, including the resolutions of an auth-boundary review, a data-path review and a completeness review. The design lists 20 items that only a live test against iCloud and Claude can settle (U-1 … U-20). Until you have run [docs/LIVE-TEST.md](docs/LIVE-TEST.md), treat the bridge as unverified against the real services. Each item has a documented fallback. Since then the owner panel, Google and Microsoft mail accounts, the Tools page, the mail filter and web tools have been added ([docs/DEPLOY.md](docs/DEPLOY.md), sections 28 to 32); no real web service has been called by the web tools' build or tests. Planned next: accounts of other providers (any IMAP and SMTP mail, CalDAV, CardDAV), the iCloud password on the panel, and downloading and restoring your settings.

**Not in v1 (non-goals):**

- Attachments on outgoing mail; binary attachment content (only metadata and text-like attachments are returned).
- Mail-thread tools, IMAP IDLE, reuse of IMAP connections across requests.
- Permanent deletion of mail by the bridge ("delete" means move to Trash; iCloud empties Trash after about 30 days).
- Reminders and tasks, "this and following" recurrence edits, calendar-sharing management, a free/busy tool; subscribed calendars are read-only.
- Contact photos (never fetched, returned or written); editing contact groups (groups are read-only and hidden from lists).
- More than one user or Apple Account; sending from aliases; MCP prompts, resources, sampling or elicitation.
- Changing the send allowlist, the capability switches or the limits through any MCP tool: Claude cannot change them. The capability switches (`CAP_*`) are deploy-time configuration only; the send allowlist, the daily limits and the writable shared calendars are managed by you on the owner panel (a change that adds to them asks for your passkey), and the deployment file can still hold them as an upper limit.

**Other limitations to know about:**

- A new connection, including a reconnection after the refresh token expires or is revoked, needs you to click **Connect Claude now** and approve with your passkey. An unattended Duet run cannot reconnect on its own.
- Connecting Claude again replaces the previous connection: the OAuth library keeps one grant per client, so the earlier connection's tokens stop working.
- "Revoke all grants", client rotation and passkey recovery take effect immediately. Revoking a *single* grant relies on Workers KV, so its current access token can, in rare cases, keep working until it expires (at most 15 minutes). The kill switch is immediate.
- Some unusual recurring events are shown once, unexpanded, rather than as individual occurrences ([docs/TOOLS.md](docs/TOOLS.md#recurring-events)).

**Licence.** The repository contains no licence file; it is a private, single-owner project. The dependencies keep their own licences. One of them, the calendar library `ical.js`, is under the Mozilla Public License 2.0 (MPL-2.0). Check each dependency's licence before you redistribute a bundle.
