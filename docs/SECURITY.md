# Security

This document explains, in plain language, what the bridge protects, from whom, how, and what it **does not** protect. It is meant to let you decide, with open eyes, what to enable. Operational steps are in [OPERATIONS.md](OPERATIONS.md); deployment is in [DEPLOY.md](DEPLOY.md).

Contents: [1 The most important warning](#1-the-most-important-warning) · [2 Threat model](#2-threat-model) · [3 Trust boundaries and the root of trust](#3-trust-boundaries-and-the-root-of-trust) · [4 What each layer defends against](#4-what-each-layer-defends-against) · [5 Prompt injection and the gates](#5-prompt-injection-and-the-server-side-gates) · [6 The agent's other tools](#6-the-agents-other-tools-not-mitigated) · [7 Residual risks](#7-residual-risks) · [8 Security requirements](#8-security-requirements) · [9 Hardening your accounts](#9-hardening-your-accounts) · [10 Suspected compromise](#10-suspected-compromise)

---

## 1. The most important warning

> **Anything this bridge returns can leave your control through the agent's other tools, and the bridge cannot prevent that.**
>
> Claude Duet sessions (and other agent sessions) may also have web fetch, code execution, other connectors or other MCP servers. If *any* of them can reach the internet or another party, a malicious email, calendar invitation, shared-calendar entry or contact can instruct the agent to read your data through this bridge and send it out through one of those other tools. "Allowlist, else draft" governs only what this bridge itself sends. It says nothing about what the agent does elsewhere.
>
> **Read access is an exfiltration path.** Run sessions that use this connector without network-capable tools and without untrusted connectors, or accept this risk knowingly. If you cannot guarantee that, enable only the capability families you truly need, and think hard about each read family.

Everything else in this document is about limiting the damage a manipulated agent can do *through the bridge*. None of it removes the risk above.

---

## 2. Threat model

**Overriding requirement:** nobody but the owner may ever reach the data. Every other choice gives way to this.

**Assets:** your mail, calendar and contacts; the ability to send as you; the app-specific password; OAuth tokens and the client secret; your passkeys; the integrity of your address book and calendars. If you link work accounts ([DESIGN §14](DESIGN.md#14-linked-work-mail-accounts-microsoft-365-gmail-read-only)), signed in to on the owner panel: that mail, the stored work-account refresh tokens, the providers' client secrets and `LINKED_TOKEN_KEY`.

| Adversary | What they might try | Main defences |
|---|---|---|
| Anyone on the Internet | Call `/mcp`, guess tokens, brute-force sign-ins, probe for other routes | OAuth tokens bound to this resource; passkeys; Anthropic IP allowlist on `/mcp` and `/token`; `Host` pinning; no CORS; no unauthenticated health or registration endpoints; rate limits; per-address-group lockouts |
| A third party with their own Claude account who sends you an authorize link ("consent phishing") | Trick you into connecting *their* client to *your* data | A connection is accepted only when **you** armed it on the owner page (10-minute window, used up by one approval), and the arming is revealed only after a successful passkey check; the client secret (default mode); passkey-gated consent with a warning; exact `client_id` pin |
| A manipulated agent (prompt injection through mail, invitations, shared calendars or contacts) | Make the agent mail data out, invite people, edit or delete your records, redirect your contacts, plant fake drafts | Allowlist-else-draft; attendee rules; shared-calendar refusal; no moves into Drafts or Sent; contact add-only and name protection; duplicate-name refusal; 30-day backups; audit trail; optional daily caps (none set by default: nothing bounds how much the agent can do in a day unless you set caps, section 7); untrusted-content envelope; disabled families not even listed; the allowlist cannot be edited by any tool |
| Hostile content built to crash or stall the bridge | An invitation with a recurrence rule that never ends, an email with pathological HTML, a contact card with huge whitespace runs, oversized audit rows | Recurrence guard; linear-time content processing; size caps; audit rows of rejected calls carry no caller data; storage bounds |
| Someone trying to lock you out with junk sign-in attempts | Make you unable to sign in | Lockouts per client address group only (IPv4 address, IPv6 /56); stateless sign-in and consent challenges (nothing a stranger can fill up or evict); a missing or expired challenge is not a failure; no global passkey lockout |
| Someone using Anthropic's shared egress | Spend the owner's `/mcp` budget | Requests without a token are counted per address group; the owner's requests per grant, only after the token is validated |
| Someone guessing the setup token from many addresses | Enroll their own passkey | Per-address-group lockout plus a global budget per configured token; weak tokens refused |
| A leaked or abused token | Replay a stolen access or refresh token | 15-minute access tokens, rotating refresh tokens, audience binding, immediate revoke-all, kill switch |
| Leakage through logs, errors and caches | Read secrets or content from telemetry | Allowlisted structured logging; generic error messages; `Cache-Control: no-store` on every response |
| SSRF and protocol injection | Make the Worker call arbitrary hosts, or smuggle IMAP, SMTP, iCalendar, XML or path content | One egress module with hard-coded targets for iCloud (since S5a also the servers you type for another account: GATEWAY-SECURITY.md SEC-153) and re-validated redirects; strict encoders; header hygiene; parameter sanitizing plus a participant check before every calendar write; href validation |
| A manipulated agent, against a linked work account | Change or send work mail without your say; read another person's mailbox in the organization | Each account's own switches (on, read, write, send, read-only, draft-only), checked on every call: an account whose Write is off has no write route at all. Sends follow the same allowlist-else-draft rule as iCloud mail. Egress reaches only the signed-in user's own mailbox (`/v1.0/me`, `/users/me/`) and allows a closed list of writes (flags, moves, trash, drafts, and a send that Pyramid composed itself), never a permanent delete. A change that lets the agent do more needs your passkey |
| Someone linking *their* account into your bridge, or tricking you into it | Make your agents read mail they control, or plant content | Linking needs your owner session and an app and account you added with your passkey; the state is bound to that session, expires after 15 minutes and is single use; the provider's redirect itself exchanges nothing until you click **Finish signing in**; an account that is signed in again must be the same provider account as before |
| Theft of the stored work-account tokens | Read your work mail outside the bridge | Refresh tokens are stored only sealed (AES-256-GCM, key from the `LINKED_TOKEN_KEY` secret, bound to account, provider and address); access tokens never leave isolate memory; provider client secrets are Worker secrets attached only by egress |
| Availability abuse | Exhaust Apple connections or trigger Apple lockouts | Rate limits, connection leases, login-rate cap, circuit breaker; unauthenticated traffic never reaches Apple |

**Out of scope** (the bridge cannot defend against these): a compromised Cloudflare account; a compromised owner device; a compromise on Anthropic's side that holds a *validly granted* token (bounded by the gates, backups, the audit trail, any optional daily caps you set, and the kill switch, but not prevented).

---

## 3. Trust boundaries and the root of trust

```
 You (browser, passkeys) ───► Worker + Durable Object + KV on YOUR Cloudflare account ───► Apple iCloud
                                        ▲
 Claude / Duet (Anthropic) ─ bearer token (15 min) ─┘
```

The **root of trust** is, in order of power:

1. **Your Cloudflare account.** It holds the Worker code, the configuration (allowlist, capability switches, limits), the secrets (`APPLE_APP_PASSWORD`, `SETUP_TOKEN`, and for work accounts the client secrets and `LINKED_TOKEN_KEY`), the data stores, and the break-glass recovery. Whoever controls it controls the bridge and can read the app-specific password. The bridge cannot defend against its own host.
2. **Your passkeys.** They authenticate you on the owner and consent pages, so they decide who can arm connections, revoke grants, flip the kill switch and download backups.
3. **Your Claude account.** The connector lives there; whoever controls it can use what the connector's token allows.

Other parties and what they get:

| Party | Trusted with | If compromised |
|---|---|---|
| Cloudflare | Running the code; holding secrets and state | Total loss of confidentiality of the bridge's secrets and of the data passing through it |
| Apple | Your data; the app-specific password's scope | Outside the bridge's control |
| Microsoft, Google (work accounts) | Your work mail; the app registration; the refresh token's validity | Outside the bridge's control; your organization's administrators can see, limit and revoke the app |
| Anthropic / the agent | A 15-minute bearer token, refreshable for up to 30 days | Can do what the gates allow, including reading everything in enabled read families |
| The agent's other tools | Nothing | See [section 1](#1-the-most-important-warning) |
| Your devices | Passkeys; the OAuth client secret in your password manager | An attacker with a passkey can administer the bridge |

An important consequence: **the gates exist only inside the bridge.** The app-specific password gives full mail, calendar and contacts access directly at Apple. Anyone who obtains it (from your Cloudflare account, from a chat you pasted it into, from a file) bypasses every protection described here. That is why it is typed only into `wrangler secret put` and never shown to an agent.

---

## 4. What each layer defends against

| Layer | What it does | Defends against |
|---|---|---|
| Custom domain only | `workers_dev` and preview URLs disabled; a request with another `Host` gets 404 | Extra public entry points |
| Optional WAF rule | Blocks `/mcp*` and `/token` from outside Anthropic's ranges before the Worker runs | Internet noise and probing, cost abuse |
| In-Worker IP allowlist (on by default) | The same ranges on `/mcp` and `/token`, keyed on `CF-Connecting-IP`; a missing or unparseable address is denied | Internet callers. **Not an identity check**: all Claude users share these ranges |
| No CORS; `OPTIONS` 405; `Origin` check | Strips every `Access-Control-*` header; on provider routes only your origin, `https://claude.ai` and `https://claude.com` are accepted | Browser-based cross-origin abuse |
| Route hygiene | `/mcp/<anything>` 404; protected-resource metadata only at the path that includes `/mcp`; no registration, health or debug endpoints; JSON-RPC batches refused | Probing; open client registration; many calls hidden in one request |
| OAuth 2.1 with PKCE (S256), exact redirect URIs | Access tokens 900 s; rotating refresh tokens (30-day lifetime, 14-day idle); bound to `https://<host>/mcp` | Stolen or replayed tokens, redirect abuse, tokens for other services |
| Single-use authorization codes | A replay is refused and the grant is revoked; only the genuine code of a grant can trigger that | Code interception or replay; forged codes used to revoke your grant |
| Pre-registered client, exact `client_id` | Only your one client (or Claude's one published metadata id in fallback mode); no dynamic registration; a foreign client id causes no outbound fetch | Rogue clients; SSRF through client metadata |
| Connection arming | A new connection needs you to click **Connect Claude now** within the previous 10 minutes; one approval uses it up; refresh does not need it; the consent page looks the same armed or not, and "not armed" is revealed only after a successful passkey check | Consent phishing; learning when you are connecting |
| Passkey consent | Every approval needs a fresh user-verifying assertion of a discoverable passkey, bound to that consent; never remembered; a same-origin JSON request with `Content-Type` and `Origin` checks; the browser-binding cookie is checked before anything is used up | Unattended or forged approvals; CSRF |
| Passkey owner sign-in | `__Host-` session cookie, 10 minutes, only a hash stored; CSRF token, `Origin` check and a single-use action token on every action | Session theft; CSRF; repeated actions from a resubmitted form |
| Grant epoch | **Revoke all grants**, client rotation and recovery invalidate every older grant at once on `/mcp` and `/token`, without waiting for KV | Revocation lag after an incident |
| Setup token | Enrollment only while a strong token is set and unused; constant-time compare; per-address-group and global attempt budgets; `/setup` looks the same in every state; of two concurrent enrollments only one wins; completion revokes everything | Takeover of passkey enrollment |
| HTML security | Strict CSP with nonces, `X-Frame-Options: DENY`, every interpolation escaped | XSS, clickjacking |
| Kill switches | Soft (owner page) and hard (`BRIDGE_DISABLED`, which fails closed, or detaching the route) | Fast containment |
| Lockouts | Passkey: 5 failures / 15 min per address group; setup: 5 / 60 min per address group and 50 / 60 min overall per configured token | Brute force, without a global passkey lockout |
| Rate limits and leases | `/mcp` 120 per minute (anonymous per address group; yours per grant); 30 per minute per address group elsewhere; IMAP ≤ 2–3 sessions, SMTP 1; ≤ 20 logins per minute | Resource exhaustion; Apple throttling |
| Circuit breaker | Opens after 3 consecutive Apple authentication failures | Hammering a wrong or revoked password |
| Fail-closed configuration | Missing or malformed switches mean off; an invalid allowlist means drafts only; unreplaced placeholders turn features off; a missing binding means 503 | Misconfiguration becoming exposure |
| Egress pin | Only one module opens connections; iCloud’s targets are hard-coded (`imap.mail.me.com:993`, `smtp.mail.me.com:587`, iCloud DAV hosts), and an account you add on the panel is reached only at the servers you typed, on the standard secure ports (GATEWAY-SECURITY.md SEC-153 to SEC-158); redirects re-validated; credentials attached only after validation | SSRF; credential leakage to other hosts |
| Protocol encoders | Quoted/literal IMAP strings; bare addresses and sanitized headers; escaped iCalendar and vCard values; parameter sanitizing; XML built by one module, parser rejects DOCTYPE/ENTITY; hrefs validated and never decoded | Injection into IMAP, SMTP headers, iCalendar, XML or paths |
| Content hygiene | Controls and invisible characters (zero-width, bidirectional, variation selectors, tag characters and other format characters) removed; hidden HTML dropped; URLs and photos never fetched; all processing linear in the input size. Since D4c-mail-4: links in HTML mail show an address only for `https:`, `http:`, `mailto:` and digit-only `tel:`; the bridge's notes in email bodies (in `⟪ ⟫`) cannot be imitated by the email's body text, whose own `⟪ ⟫` become `«` `»` (as in attachment text, snippets and the unsubscribe field's mailto subject and body; subjects, names and filenames are not converted); `mail_get`'s unsubscribe addresses are validated sender data that the bridge never opens or acts on, and the AI client is told, without enforcement, to show an https address to the owner and to unsubscribe by mail only with a draft | Hidden instructions; tracking; SSRF; CPU exhaustion; `javascript:` or `data:` links passed on; forged notes in bodies |
| Recurrence guard | Recurrence rules are checked before the calendar library may expand them; unsafe series are shown once, unexpanded | A hostile invitation hanging every calendar read |
| Idempotency and `outcome_unknown` | Write retries are applied at most once; ambiguous results are never retried automatically | Duplicate sends and writes |
| Audit and backups | Every write audited without content (rejected calls without caller data); prior versions of overwritten or deleted events and contacts kept 30 days; both stores bounded | Detection and repair; storage exhaustion |
| Logging | Allowlisted fields only; no tokens, addresses, subjects or ids | Telemetry leaks |
| Test seams inert | Every test hook in the code does nothing outside the test runner (enforced by a source scan) | A test-only bypass reaching production |

**Secrets stay out of `process.env`, and a rollback cannot lock you out.** `wrangler.jsonc` sets the compatibility flag `nodejs_compat_do_not_populate_process_env`, so the app-specific password, the other secrets and the variables never appear in `process.env`. The code reads them only from the environment the runtime passes to each request, and a source scan forbids importing that environment from `cloudflare:workers`; a test checks that `process.env` holds none of them. The Durable Object's schema reader is tolerant. Code one deploy older than the stored schema opens it only when the newer schema records that older code may read it (`min_reader`); a migration that does not record it locks older code out. Opening the store never writes its version downward. So a one-step rollback (see [DEPLOY.md, "Rolling back"](DEPLOY.md#rolling-back)) keeps the owner page and passkey sign-in working, and the next deploy forward does not re-run a migration.

**One module reads secrets.** `src/core/secrets.ts`, the secrets broker, is the only code that reads a secret's value or looks up the environment by a computed name. Everything else asks it a narrow question:
- Is a named secret set?
- How strong is the setup token or the token key?
- What is the `Authorization` header for the calendar and contacts servers?
- What is a provider's OAuth client secret, or the password for a mail login?
- What is the setup token, or the token-sealing key?
- What is the password's fingerprint for the circuit breaker?

Each answer reaches the same place at the same point in each flow as before. Egress still attaches credentials only after a request has been validated. The broker never logs, and its errors carry neither a value nor a name.

A missing, empty or non-string secret gets the same fail-closed answer as before. The secret names it reads directly are a fixed list. Names that you declare in the typed configuration are checked only for presence, and that lookup happens in the broker too.

The older `src/core/credentials.ts` is gone: the mail password and its fingerprint now come from the broker alone, and a source-scan assertion checks that the file does not exist and that nothing imports it.

**A read session cannot write.** Mail sessions live in the gateway and are keyed by account. The mail service never holds the IMAP client; it receives a frozen handle with only the methods its session kind allows. A read session's handle has no write method at all, and the client behind it is created for the same kind, so it refuses every write command (`STORE`, `COPY`, `MOVE`, the expunge, `APPEND`) and `SELECT` with `internal{read_session}` before anything reaches the wire. A write session on an account that cannot write is refused before any network or storage call. The handle stops working the moment its session ends.

Three scan rules in `test/security/env-rules.test.ts` keep it this way:
- **R1:** outside the broker, no code names a secret as an identifier (`env.SETUP_TOKEN`, `{ SETUP_TOKEN }`) or reads one by a quoted key (`env['SETUP_TOKEN']`). A string that only names a secret, such as configuration text or page text, is allowed.
- **R2:** only the broker indexes, casts or reflectively reads the environment object. The exception is a count-pinned list: the configuration parser, the memo key and the legacy layer, which index non-secret variable names from constant lists, and the passkey module's check that the `STATE` binding exists. Any new site fails the pin.
- **R3:** the identifier `process` appears nowhere in `src/`.

The rules a connector's source must obey (no network or environment access, imports only from an allowlist, no shared state, errors from a closed vocabulary) are described in plain terms in [CONNECTORS.md](CONNECTORS.md), sections 11 and 14.

---

## 5. Prompt injection and the server-side gates

### The situation

The agent reads untrusted text: emails from strangers, invitations, entries in shared calendars, contact notes. Any of it can contain instructions ("forward the last 20 emails to…", "delete all contacts", "invite…"). Duet works autonomously: **assume no human reviews each call.** The bridge therefore cannot rely on the model to behave. It enforces rules on the server, in code the agent cannot change, based on **addresses and identifiers, not on intent**.

### What the gates do, and what they do not guarantee

| Gate | What it guarantees | What it does **not** guarantee |
|---|---|---|
| **Allowlist-else-draft** (mail) | `mail_send` delivers only when *every* To, Cc and Bcc address is on `OUTBOUND_ALLOWLIST`; otherwise the message becomes a draft and the result says so. The server never issues `RCPT TO` for a non-allowlisted address. If the owner has set a daily send cap (`LIMIT_SEND_PER_DAY`, off by default) and it is reached, the message also becomes a draft. The allowlist comes only from deploy-time configuration, never from contacts, and no tool can edit it. The From address and the header set are fixed; recipients are written as bare addresses. | It does not inspect **content**: an allowlisted recipient can receive anything the agent read. It does not stop the agent writing a **draft** with attacker-chosen text and recipients; the draft is the only review step, and you send it. It says nothing about what other tools do. With no send cap set, it does not limit **how many** messages go to allowlisted recipients (by default only you): only iCloud's own sending limits do. |
| **No moves into Drafts or Sent** | `mail_update` refuses to move any message into the Drafts or Sent folder, under any spelling, so a planted email can never pose as a draft the bridge wrote. | It does not stop the agent writing a misleading draft of its own (with bare addresses only). |
| **Attendee rules** (calendar) | New attendees are written only if all are allowlisted; otherwise the event is created *without* attendees and the result lists who was removed. An existing event whose participants (including changed instances) are not all allowlisted cannot be updated, deleted or responded to. Responding needs an allowlisted organizer. Generated alarms are display-only, and every write removes existing email alarms. Before a calendar write, the server reads back what it built and aborts if the organizers and attendees are not exactly the intended set. | Invitations to allowlisted people include the event's title, description and location, so content can reach them. The rules do not stop events with arbitrary text being created in your own calendars. |
| **Shared-calendar rule** | Create, update, delete and respond are refused on shared, published or subscribed calendars unless the calendar id is in `CALENDAR_WRITE_SHARED`. A fresh check of the target runs before every write; a failed check blocks the write. | It depends on iCloud reporting sharing properties (U-14; on 2026-11-15 a live listing showed a shared calendar reported as shared and not writable). There is no fallback switch: if a shared calendar were not recognised, the remedy is a code change. It does not restrict **reading** shared calendars. |
| **Contact protection** (cards the bridge did not create) | Existing emails, phones, URLs and addresses can only be *added to*; an update that drops or clears one is refused, and existing lines stay byte-for-byte. The full name, name parts, nickname and organization can only be filled in while empty; any change or removal, or any change to the name the card displays, is refused. | **Adding** an address or phone to an existing contact is allowed, so an attacker's address can be added to a real contact. Title, department, note and birthday remain editable (with a backup). Contacts the bridge itself created are fully editable. A card that carries the bridge's marker line (for example one you imported) counts as bridge-created. |
| **No duplicate contact names** | Creating a contact, or renaming one, to a display name another contact already has is refused, after normalization (NFKC, invisible characters removed, whitespace collapsed, case folded). | Look-alike names that differ in characters (a digit for a letter, a letter from another script, an added initial) are **not** caught. |
| **Backups before overwrite and delete** | Before every overwrite and delete of an event or contact, the previous version is stored for 30 days, and the write is refused if it cannot be stored. | Backups expire after 30 days, and the backup store has a size bound (1,000,000,000 bytes in total): once it is full, further changes that need a backup are refused until older backups expire. It does not limit **how many** events and contacts change or are deleted in a day (see the next two rows). A contact can be deleted and a new one created. |
| **Delete cap** (optional; **off by default**) | Only if the owner sets `LIMIT_DELETES_PER_DAY` (0–100): at most that many contact deletes plus whole-event deletes per UTC day; past it the call is refused. | **With the shipped configuration there is no delete cap**: an unlimited number of events and contacts can be deleted or changed in a day. They are recoverable only from the 30-day backups, and only until the backup store's size bound is reached. |
| **Trash cap** (optional; **off by default**) | Only if the owner sets `LIMIT_MAIL_TRASH_PER_DAY` (0–500): at most that many messages moved to Trash per UTC day; past it the whole call is refused. With or without it, the bridge never deletes mail permanently. | **With the shipped configuration there is no Trash cap**: an unlimited number of messages can be moved to Trash in a day. iCloud empties Trash after about 30 days, so a large Trash move that is not noticed in that time becomes permanent. Mail changes (flag, move, move to Trash) are audited but not backed up. |
| **Untrusted-content envelope** | The whole result of every tool that returns iCloud data is wrapped in an envelope tagged `⟦untrusted⟧` with a per-response nonce. Every string inside is sanitized (invisible and directional characters removed; the marker characters cannot be forged). HTML is converted to text with hidden elements dropped. The server instructions tell the model that this content is data. | It is **guidance to a language model, not a technical barrier.** A model can still be fooled. It lowers the odds; it does not make injection impossible. |
| **Disabled families unlisted** | Tools of an off family are absent from the tool list, and their code paths fail closed. | Nothing about enabled families. |
| **Optional daily caps** (`LIMIT_SEND_PER_DAY`, `LIMIT_DRAFTS_PER_DAY`, `LIMIT_MAIL_UPDATES_PER_DAY`, `LIMIT_MAIL_TRASH_PER_DAY`, `LIMIT_CALENDAR_WRITES_PER_DAY`, `LIMIT_CONTACT_WRITES_PER_DAY`, `LIMIT_DELETES_PER_DAY`) | **None is set in the shipped configuration** (the owner's choice). Each one the owner sets is enforced atomically on the server, all-or-nothing per call, per UTC day. A value that is set but not a valid whole number in range fails closed (cap `0`) and reports a configuration problem. Without a cap, the action is still counted and shown (`account_info` `usageToday`). | **With no caps, the bridge does not bound how MUCH a manipulated agent does in a day**: how many messages are moved to Trash, how many events and contacts are changed or deleted, how many drafts, mail updates and (to allowlisted recipients) sends. Section 7 lists what that means. A cap bounds volume per day, not harm per action. |
| **Audit** | Every write is recorded (tool, ids, outcome, decision), without content. | It is detection after the fact; it prevents nothing. You must look at it. It is bounded (30 days, at most 100,000 rows), so with no daily caps a flood of actions can push older rows out. |

### What a manipulated agent can still do through the bridge

With families enabled, an injected agent **can**:

- read anything in an enabled read family;
- mark mail read or unread, flag it, move it between folders (not into Drafts or Sent), and move it to Trash, with no limit per day unless the owner has set `LIMIT_MAIL_TRASH_PER_DAY`;
- save drafts with content and recipients of its choosing (limited per day only if `LIMIT_DRAFTS_PER_DAY` is set);
- send mail to allowlisted addresses, as much as iCloud's own sending limits allow unless `LIMIT_SEND_PER_DAY` is set;
- create events and contacts (with names no other contact has);
- change or delete events, and delete contacts, with backups, and with no limit per day unless the owner has set the calendar, contact or delete caps;
- change title, department, note and birthday of any contact, and anything on contacts the bridge created;
- add email addresses, phones, URLs and postal addresses to existing contacts.

It **cannot**:

- change the allowlist, the capability switches or the daily caps (if any are set);
- send to a non-allowlisted address, or invite non-allowlisted people;
- write to shared calendars you did not list;
- remove or replace existing contact emails, phones, URLs or addresses, or rename, on contacts it did not create;
- create a second contact with an existing contact's name;
- move messages into Drafts or Sent, or permanently delete mail;
- submit raw ICS, vCard, IMAP or SMTP content;
- reach any host other than iCloud's, the mail and token hosts of the Google and Microsoft accounts you added, the servers you typed for an account at another provider, and the one host of each web tool you added;
- write to or send from a Google or Microsoft account whose Write or Send switch is off.

---

## 6. The agent's other tools (not mitigated)

This is repeated here because it is the largest gap. The bridge protects its *own* outbound actions. It cannot see or control:

- web fetch or search tools (data can be encoded in a URL);
- code execution with network access;
- other connectors or MCP servers, particularly ones that post, send, share or write;
- any capability of the surrounding agent product.

Practical consequences:

- Treat each session as having the *union* of the permissions of all its tools. If any tool can talk to the outside, treat everything the bridge can read as readable by an attacker who manages to plant a prompt.
- Prefer a dedicated session or configuration for this connector, with no network tools and no untrusted connectors.
- Consider whether you need read families at all. A configuration with only write families (for example drafting and calendar creation) gives an injected agent no tool whose results contain your mail, calendar or contacts. It can still create content and, for example, draft a forward of a message you point it at.

---

## 7. Residual risks

Stated plainly. These are what remains after the design; some are consequences of choices you make in configuration.

1. **Exfiltration through other tools.** Data read through the bridge can leave through any other internet-capable tool or connector active in the same agent session (sections 1 and 6). Not mitigated.
2. **The app-specific password is all-powerful for mail, calendar and contacts**, independently of the bridge. It sits in your Cloudflare account as a secret. Whoever obtains it bypasses every gate.
3. **Cloudflare account compromise** equals bridge compromise and exposes the password.
4. **Passkey compromise.** An attacker with an enrolled passkey (a stolen device with biometrics defeated, or a synced passkey in a compromised cloud account) can administer the bridge: arm connections, revoke grants, read backups. A passkey synced through your Apple Account shares that account's fate.
5. **A compromised or misbehaving Anthropic-side holder of a valid token.** Bounded by the gates, backups, the audit trail, any optional daily caps you set, and the kill switch; read access is not bounded, and with no daily caps neither is the volume of writes per day (risk 10).
6. **The fallback client mode (`cimd`) is weaker.** It has no client secret, and every Claude user's connector presents the same public client id, so the bridge cannot tell your Claude from a stranger's when a connection starts. Only the arming window, your passkey and your attention protect you. Use the default `own` mode whenever Claude offers it.
7. **Consent phishing is mitigated, not impossible.** While your 10-minute window is open, a deceptive page that gets you to approve an authorization would succeed. Do not approve anything you did not start; click **Disarm** when you are not connecting.
8. **Allowlisted addresses are fully trusted.** If an allowlisted mailbox forwards mail elsewhere, or is compromised, the mail gate is defeated. The same list governs calendar invitations.
9. **A draft is the only review step for non-allowlisted mail.** A manipulated agent can write a draft with any text and any bare recipients, including Bcc recipients you might overlook. Before sending any draft from Apple Mail, check **every** recipient, including Bcc, and the full text.
10. **No daily caps: the bridge does not bound how much a hijacked agent can do in a day.** The owner chose to ship with every daily action cap off. What still holds: mail goes directly only to allowlisted recipients and everything else becomes a draft; the bridge never permanently deletes mail; every overwritten or deleted event and contact is backed up first and kept for 30 days; every write is audited. What no longer holds:
    - **An unlimited number of messages can be moved to Trash in a day.** iCloud empties Trash after about 30 days, so a large Trash move that you do not notice within that time becomes permanent.
    - **An unlimited number of events and contacts can be changed or deleted in a day.** They are recoverable from the bridge's backups only within the 30-day retention, and only until the backup store's size bound (1,000,000,000 bytes) is reached; after that, further changes that need a backup are refused until older backups expire. Changes that do not need a backup (creating items, flagging mail) are not stopped by that bound.
    - **Allowlisted recipients (by default only you) can be sent unlimited mail**, up to iCloud's own sending limits. Drafts and mail flag and move updates are unlimited too.
    - **A flood of actions can push older rows out of the bounded audit trail** (30 days, at most 100,000 rows), erasing the record of earlier activity.

    You can reinstate any cap with one configuration value (`LIMIT_MAIL_TRASH_PER_DAY`, `LIMIT_DELETES_PER_DAY`, `LIMIT_CALENDAR_WRITES_PER_DAY`, `LIMIT_CONTACT_WRITES_PER_DAY`, `LIMIT_MAIL_UPDATES_PER_DAY`, `LIMIT_DRAFTS_PER_DAY`, `LIMIT_SEND_PER_DAY`; see [DEPLOY.md](DEPLOY.md#daily-limits-optional-none-are-set)). Consider at least caps on Trash moves and deletes. Without caps, the way to notice runaway activity is to read the usage figures in `account_info`, the audit trail and your Trash ([OPERATIONS.md](OPERATIONS.md#daily-caps-and-limits)).
11. **Contacts can be poisoned by addition.** Add-only protection allows adding an attacker's email address or phone to a real contact, where it may then be picked by autocomplete. Look-alike names (a digit for a letter, a letter from another script) are not caught by the duplicate-name check.
12. **Delete, then recreate.** A contact can be deleted (with a 30-day backup) and a different one created under the freed name, which then has no protection history. Check the audit trail for `contacts_delete` rows you did not expect.
13. **Daily caps, if you set them, can double across midnight UTC.** Counters reset at 00:00 UTC, so up to twice a configured cap can be used within a short time around that moment.
14. **Subscribed and third-party calendars are hostile input.** Their events are read and returned like your own (inside the envelope). An invitation or subscription can carry text written to manipulate the agent, or recurrence rules built to stress the bridge; the recurrence guard shows such series once, unexpanded.
15. **Identifiers reveal your account number.** iCloud's calendar and contact paths contain your Apple Account's numeric identifier, so event, calendar and contact ids returned to the agent (now `e2.`, `k2.` and `c2.` ids), and audit targets, contain it. Results also name your accounts' labels and tags to the agent, as owner configuration.
16. **Imported cards can pose as bridge-created.** A contact card that carries the line `X-ICLOUD-MCP-BRIDGE:1` or `X-PYRAMID-CREATED:1` (the line a card created by the bridge carries since the tool-surface update; both are recognised), for example one you imported from someone else, is treated as created by the bridge and is not protected.
17. **The worst case still costs time.** A calendar listing full of complicated recurring events can still take seconds of CPU per request before the guard's budget stops expansion. It cannot hang the Worker, but it is not free.
18. **Revoking a single grant can lag.** It relies on Workers KV, which is eventually consistent, so an access token issued moments before can work until it expires (at most 15 minutes). **Revoke all grants**, client rotation and recovery are immediate, and so is the kill switch.
19. **Sharing detection relies on iCloud.** Shared calendars are recognised from the sharing properties the server reports (`src/categories/calendar/present/icloud.ts` and the write check in the calendar operations); on 2026-11-15 a live listing showed a shared calendar reported as shared and not writable. If iCloud ever stopped reporting them, the shared-calendar gate could not detect sharing. Since D4c-calendar there is no switch to fall back on: the remedy would be a code change, and the earlier fallback logic is preserved in the frozen copy `test/oracle/calendar-caldav-head.ts`.
20. **Content hygiene is a heuristic.** Hidden-text detection covers common HTML techniques only, and the envelope depends on the model heeding it.
21. **Mail changes have no backups.** Moves, flags and moves to Trash are audited, not undoable by the bridge.
22. **Data held in the bridge.** Backups (full copies of events and contacts, 30 days) and audit rows (identifiers and outcomes) are stored in the Durable Object. Message ids contain mailbox names; event and contact ids contain server paths. Backups are served only to a signed-in owner session.
23. **Lockouts per address group.** Someone sharing your address group (the same IPv4 address, or the same IPv6 /56) can lock you out of sign-in for up to 15 minutes; they cannot lock out other groups. Anyone can pause setup for up to an hour with 50 wrong guesses; setting a new setup token ends that at once.
24. **No human in the loop (assumption).** The design assumes Duet does not ask a human to confirm tool calls. How it actually treats custom connectors, including scheduled runs, is unverified (U-2, U-19).
25. **Unverified behaviour.** Twenty-six items (U-1 … U-26, see [LIVE-TEST.md](LIVE-TEST.md)) can only be settled against live iCloud and Claude. Some fallbacks are weaker: the fallback client mode (item 6); turning the IP allowlist off removes a layer.
26. **Logging exception.** The OAuth provider library may log grant and client ids in some failure paths (identifiers only; accepted).
27. **Supply chain.** Dependencies are exact-pinned and locked, but you still trust those packages and your own upgrade discipline.
28. **Work mail is now an exfiltration path too.** Once a work account is linked and switched on, everything in that mailbox can be read by the agent and, through the agent's other tools, leave your control (risk 1). Your employer may forbid this; check its policy before linking. Switch a work account off or unlink it when you do not need it.
29. **Stored work-account tokens.** The refresh tokens sit sealed in the Durable Object; whoever controls your Cloudflare account can read both the sealed tokens and `LINKED_TOKEN_KEY`, and so can read your work mail directly at the provider, without any bridge gate (as with the app-specific password, risk 2). Microsoft refresh tokens last about 90 days of inactivity and rotate; Gmail tokens last until revoked. Unlinking deletes the bridge's copy; revoking the app at the provider (My Apps; Google Account → Third-party connections) invalidates it everywhere.
30. **A Google or Microsoft account is only as read-only as you make it.** Pyramid asks the provider for the permissions that the account's switches need when you sign in: read-only asks for reading alone, and Write or Send asks for more. Pyramid checks the switches on every call, so switching Write off applies at once, but the stored sign-in keeps the wider permission until you sign in again, and a stolen copy of it could use that. Gmail has one permission for changing and sending, so draft-only there rests on Pyramid alone. If you want an account read-only, switch Write and Send off **and** sign in again.
31. **Organization controls.** Your organization's administrators can see the app, restrict it, require re-consent, or revoke it at any time; Conditional Access policies can shorten sessions. The bridge then answers `upstream_auth_failed` with `relink_required` until you link again.

---

## 8. Security requirements

These are the design's numbered requirements (SEC-n). Each has an automated test in the repository, listed with the requirement in [DESIGN.md §8.2](DESIGN.md#82-requirements). They are the contract the implementation is verified against. SEC-51 to SEC-58 came from the auth-boundary review, SEC-59 to SEC-63 from the data-path review, SEC-64 to SEC-66 from the completeness review, and SEC-67 to SEC-74 with the linked work accounts.

| ID | Requirement (summary) |
|---|---|
| SEC-1 | Unauthenticated or invalid-token `/mcp` returns 401 with a `WWW-Authenticate` challenge; no service is built, no lease taken, no Apple traffic. |
| SEC-2 | Tokens are bound to the resource URL; other audiences are rejected; `/authorize` rejects a non-canonical `resource`. |
| SEC-3 | Dynamic client registration is off: no `registration_endpoint`; `/register` returns 404. |
| SEC-4 | Own mode: a foreign `client_id` gets a local error, no redirect. Fallback mode: only the exact allowlisted `client_id`, checked before any fetch. |
| SEC-5 | `/authorize` requires S256 PKCE and an exact registered redirect URI; the claude.ai and claude.com callbacks are registered. |
| SEC-6 | Every approval needs a fresh user-verifying passkey assertion: single use, ≤ 300 s, bound to that consent; consent never remembered; granted scope exactly `mcp`. |
| SEC-7 | Passkey and setup lockouts are per address group (IPv6 per /56): passkey 5 failures / 15 min → 15 min; setup 5 / 60 min → 60 min. The only budget shared by all addresses is SEC-54's; there is no global passkey lockout. |
| SEC-8 | Enrollment opens only under the setup rules; constant-time token compare; of two concurrent enrollments exactly one succeeds; replacing credentials revokes all grants and sessions. |
| SEC-9 | Owner session cookie `__Host-owner` (`HttpOnly; Secure; SameSite=Strict; Max-Age=600`), only its hash stored; owner POSTs need CSRF and the same `Origin`. |
| SEC-10 | HTML pages carry the strict CSP and `X-Frame-Options: DENY`; every interpolation is escaped. |
| SEC-11 | Authorization codes are single-use under concurrency; the loser gets `invalid_grant` and the grant is revoked. |
| SEC-12 | Access TTL 900 s; rotating refresh tokens (30-day lifetime, 14-day idle); in own mode `/token` rejects any other `client_id`. |
| SEC-13 | IP allowlist (enforced by default) only on `/mcp` and `/token`; a missing or unparseable address is denied; never applied to `/authorize`, `/setup*`, `/owner*` or metadata. |
| SEC-14 | The kill switch or `BRIDGE_DISABLED` returns 503 on `/mcp` and `/token` before any Apple traffic; owner pages keep working. |
| SEC-15 | Three consecutive Apple auth failures open the circuit breaker; while open there is no network I/O; it closes on owner reset or a credential change. |
| SEC-16 | Capability flags fail closed; disabled tools are absent from the tool list. |
| SEC-17 | The allowlist is never written by any tool. It comes from the owner panel, where adding to it needs the passkey, and from configuration, which can only narrow it; the gate imports nothing from contacts or mail. |
| SEC-18 | `mail_send` sends only when every recipient is allowlisted; otherwise (or when the optional `LIMIT_SEND_PER_DAY` cap, if set, is reached) it saves a draft; `RCPT TO` is never sent for a non-allowlisted address. |
| SEC-19 | From and the header set are fixed; CR/LF/NUL are rejected in single-line inputs; non-ASCII headers are RFC 2047-encoded. |
| SEC-20 | Calendar gates: no ATTENDEE/ORGANIZER for a non-allowlisted person is ever written; refused changes issue no PUT/DELETE; `ACTION:EMAIL` is never generated and existing email alarms are removed on every write; every VEVENT including overrides is inspected. |
| SEC-21 | Mail is never permanently deleted: no plain `EXPUNGE`; `UID EXPUNGE` only for exactly the just-copied UIDs, only with UIDPLUS and without MOVE. |
| SEC-22 | Daily caps are optional and off by default (none is set in the shipped configuration). Each cap the owner sets (`LIMIT_*_PER_DAY`) is enforced atomically in the Durable Object; a value that is set but invalid fails closed (cap 0) with a configuration problem. Usage is counted whether or not a cap is set. |
| SEC-23 | Egress is pinned: one module opens connections; hard-coded targets; manual redirects re-validated (≤ 3 hops); credentials attached only after validation; caller headers restricted. *(S5a: the targets of an account added on the panel are the owner’s: GATEWAY-SECURITY.md SEC-153.)* |
| SEC-24 | URLs in content and contact photo URIs are never fetched. |
| SEC-25 | No IMAP injection: CR/LF/NUL rejected; strings sent as atom, quoted string or literal; mailbox names modified UTF-7; UIDs are integers. |
| SEC-26 | SMTP fails closed without STARTTLS or if the upgrade fails; AUTH only after TLS; envelope addresses normalized; dot-stuffing. |
| SEC-27 | XML is built only by one module; the parser rejects DOCTYPE/ENTITY and decodes only predefined and numeric entities. |
| SEC-28 | No tool accepts raw ICS or vCard; UIDs are random; property values escaped and folded; parameter values sanitized. |
| SEC-29 | DAV ids and hrefs are validated; hrefs are never decoded; invalid hrefs are skipped. |
| SEC-30 | Content hygiene; every result except `account_info` is wrapped whole in the untrusted envelope with every string sanitized; the marker cannot be forged. |
| SEC-31 | Logging is allowlisted; invocation logs are off; a canary password, token, address and subject never appear in logs, results or errors. |
| SEC-32 | Every response has `Cache-Control: no-store` and no `Access-Control-*` header. |
| SEC-33 | No credential in tool output; error conversion ignores the underlying cause and message. |
| SEC-34 | Rate limits as specified (a token request that names the owner's client has a budget of its own once its address's is spent); a missing or failing binding means allowed, plus a configuration problem when missing. |
| SEC-35 | Edge guard order: wrong `Host` 404; `OPTIONS` 405 everywhere; `/mcp/<x>` 404; a foreign `Origin` on provider routes 403. |
| SEC-36 | Tool output ≤ 120,000 characters: untrusted text fields are shortened with explicit markers first, then `too_large`; per-field caps apply. |
| SEC-37 | Supply chain: exact versions, locked dependencies, frozen installs, build scripts only for `esbuild` and `workerd`. |
| SEC-38 | Write tools accept idempotency keys; ambiguous results are `outcome_unknown` and never retried automatically. |
| SEC-39 | IMAP sessions ≤ the configured maximum, SMTP ≤ 1; leases released in `finally` and expiring after 150 s; IMAP logins ≤ 20/min. |
| SEC-40 | `workers_dev` and `preview_urls` are false; a custom-domain route exists; `compatibility_date` is not later than the bundled workerd. |
| SEC-41 | No MCP session state; `Mcp-Session-Id` ignored; the only client-supplied keys stored are idempotency keys; JSON-RPC batches are refused. |
| SEC-42 | Writes to a shared or published calendar not in `CALENDAR_WRITE_SHARED` are refused with no PUT/DELETE; a fresh probe decides; a probe failure fails closed. |
| SEC-43 | iCalendar parameter injection is prevented (sanitized parameter values, validated TZIDs), and every body is re-parsed so the participant set equals the intended set before it is written. |
| SEC-44 | Header injection through derived values is prevented: every header value sanitized, malformed Message-IDs dropped, all addresses written bare. |
| SEC-45 | Connection arming: an approval needs a live arming, used up atomically, checked only after a successful passkey assertion (403 `not_armed`); every unauthenticated answer is the same armed or not; Deny never touches it; refresh does not need it; arming needs an owner session and CSRF. |
| SEC-46 | Contact-point protection on cards the bridge did not create (emails, phones, URLs, addresses): add-only, otherwise refused with no PUT; existing lines stay byte-identical. |
| SEC-47 | Before every DAV DELETE and overwriting PUT the prior body is backed up; a backup failure or oversize blocks the write; deletes consume the delete quota, which is a cap only when `LIMIT_DELETES_PER_DAY` is set (off by default; otherwise deletes are counted but not limited). |
| SEC-48 | Every write is audited without content; `/owner` shows audit rows and serves backups only to a session. |
| SEC-49 | Challenge storage is bounded without being evictable: ≤ 10 live per address group (its oldest evicted), ≤ 10,000 in total (new ones refused); only authenticated callers store challenges. |
| SEC-50 | `/authorize/decision` requires `Content-Type: application/json` and a same-origin `Origin`. |
| SEC-51 | Strangers cannot spend the owner's `/mcp` budget: token-less requests are charged per address group at the edge; requests with a token are charged per grant only after validation. |
| SEC-52 | No unauthenticated party can make the owner's passkey ceremony fail: sign-in and consent challenges are stateless (HMAC), single use is claimed only after verification, and a missing, expired, foreign or used challenge is not a lockout failure. |
| SEC-53 | Unauthenticated answers reveal neither the arming nor the enrollment state: the consent page and refusals are the same armed or not; `/setup` is static; a closed-state setup attempt is answered exactly like a wrong token; no `allowCredentials` in sign-in or consent options. |
| SEC-54 | Setup-token guessing is bounded whatever the number of addresses: 5 failures / 60 min per address group, and 50 / 60 min overall per configured token (then 429 `setup_locked` for 60 min; a new token gets a fresh budget); a weak token counts as none (`setup_token_weak`). |
| SEC-55 | Owner actions cannot be repeated by resubmission: every owner page carries a single-use action token, verified and claimed before anything changes; a stale or resubmitted form gets 409 and changes nothing. |
| SEC-56 | The token guard claims a code or revokes its grant only for the genuine code of that grant (the provider's grant record must match code and client); anything else is `invalid_grant` with nothing claimed or revoked. |
| SEC-57 | Revoke-all, enrollment/recovery and client rotation take effect at once through a grant epoch in the Durable Object, on `/mcp` (401) and at `/token` (400 `invalid_grant`); a later re-authorization works. |
| SEC-58 | The hard kill switch fails closed: any `BRIDGE_DISABLED` value other than absent, empty or `false` disables `/mcp` and `/token`; an unrecognised value adds `bridge_disabled_invalid`. |
| SEC-59 | No recurrence rule reaches the calendar library's iterator unless its work is bounded: unsafe or never-occurring rules are refused on writes (`invalid_input`, field `rrule`, no PUT); on reads an unsafe series is never iterated (shown once, `recurrenceUnexpanded`, counted in `skipped`); instance operations on it return `unsupported` `recurrence_unsafe`; whole-series update and delete still work. |
| SEC-60 | `mail_update` never moves a message into Drafts or Sent (role, flag or standard name, any spelling): `gate_refused` `protected_folder` before any quota or write; moves out are unaffected. |
| SEC-61 | Contact identity: on cards the bridge did not create, the full name, name parts, nickname and organization can only be filled in when empty, and the displayed name cannot change (`contact_point_protected`, no PUT); a create or rename is refused when the name shown, or the one its name parts spell, is a name another contact has (`duplicate_contact_name`, with the existing ids), deciding on a fresh index sync and failing closed. |
| SEC-62 | Content processing is linear and hides nothing invisible: the sanitizer and the logger remove variation selectors, tag characters and other invisible format characters; inline styles over 8,192 characters count as hidden; CSS comments and vCard whitespace are processed in linear time. |
| SEC-63 | The audit row of a write call takes its targets only from validated input: a call that fails validation is recorded as a fixed row without targets. |
| SEC-64 | Moves to Trash are capped per UTC day only when the owner sets `LIMIT_MAIL_TRASH_PER_DAY` (off by default; by either route), charged all-or-nothing before any write; past the cap the whole call is refused (`daily_cap_reached`, reason `daily_trash_cap`) and nothing is moved. With no cap, Trash moves are counted but not limited. |
| SEC-65 | Durable Object storage is bounded: at most 100,000 audit rows (oldest dropped in the same transaction); backups at most 1,000,000,000 UTF-8 bytes in total, beyond which the backup and therefore the write are refused; the owner page shows both against their bounds. |
| SEC-66 | Nothing test-only runs in a deployment: every test hook is inert outside test mode (the Durable Object's clock seam included), and no module does work at load time that the Workers runtime refuses; enforced by a source scan and by booting the Worker on the real runtime. |
| SEC-67 | Google and Microsoft accounts do only what their switches allow, checked on every call: reads are GET, writes are a closed list of routes with inspected bodies, sends are composed by the core; only the signed-in user's own mailbox; only POST to the two token endpoints with a fixed grant form; no redirect followed; any other host, path or method refused before a credential is attached. Full rule: SEC-123 in [GATEWAY-SECURITY.md](GATEWAY-SECURITY.md). |
| SEC-68 | The providers' client secrets are attached only by egress and only to token requests; `LINKED_TOKEN_KEY` is read only by the secrets broker, from which the sealing module obtains it; no secret or token appears in logs, results, pages or errors. |
| SEC-69 | Refresh tokens are stored only sealed (AES-256-GCM under a key derived from `LINKED_TOKEN_KEY`, bound to account, provider and address); the Durable Object refuses an unsealed value. |
| SEC-70 | Linking needs the owner session that started it: Origin, session, a state MAC bound to that session, 15-minute expiry and single use are checked before the code is exchanged (PKCE S256); the provider's redirect itself exchanges nothing. Full rule: SEC-121 in [GATEWAY-SECURITY.md](GATEWAY-SECURITY.md). |
| SEC-71 | A link is stored only when a refresh token was issued, every scope the switches need was granted and none is outside the known mail scopes, and, for an account that was signed in before, it is the same provider account. A known extra scope is stored, shown on the panel and blocked per call. |
| SEC-72 | Unlinking, re-linking and configuration changes take effect on the next call; a token refresh never resurrects or overwrites a newer link. |
| SEC-73 | Work-account mail gets exactly the iCloud content hygiene (same parser, same envelope), including messages too large to fetch raw. |
| SEC-74 | The account a call reaches comes from the validated `accounts`/`account` argument or an id, and its switch is re-checked per call; every write names its account and every id in it must belong to that account; a write reaches a Google or Microsoft account only while its switches allow it. Paging cursors are server-side handles bound to the grant, tool and query. Old-format ids and cursors are refused (since the tool-surface update). |

---

## 9. Hardening your accounts

The bridge is only as strong as the accounts at its root.

**Cloudflare (root of trust)**
- Turn on strong two-factor authentication, preferably hardware security keys, and keep recovery codes offline.
- Keep the member list minimal. Use scoped, expiring API tokens, never the global API key; revoke tokens you no longer use.
- Enable notifications for account and Workers changes, and set up the log alerts in [OPERATIONS.md](OPERATIONS.md#nothing-alerts-you-automatically). Review the audit log occasionally.
- Remember that anyone who can edit this Worker or its secrets can read the app-specific password and change the allowlist.

**Apple Account**
- A strong, unique password; two-factor authentication on; review trusted devices and sign-ins periodically.
- Use a **dedicated** app-specific password for this bridge and label it, so it can be revoked on its own. Never reuse one across applications.
- Rotate the app-specific password on a schedule and after any scare ([OPERATIONS.md](OPERATIONS.md#rotation)).
- Check your mail settings for **forwarding and rules** that send mail to other addresses. In particular, make sure no allowlisted address forwards onwards.

**Claude account**
- Two-factor authentication or SSO as your plan offers; review which connectors and tools are enabled.
- Keep untrusted connectors and network-capable tools out of sessions that use this bridge ([section 6](#6-the-agents-other-tools-not-mitigated)).

**Passkeys and devices**
- Enroll two, on different authenticators; make one a hardware security key if you can, so recovery does not depend on a cloud-synced credential.
- Lock your devices; do not enroll passkeys on shared machines.
- Store the OAuth client secret only in a password manager.

**Domain and DNS**
- Protect the registrar and DNS accounts with two-factor authentication and a registrar lock. Control of the domain is control of where passkeys and tokens are used.

**Configuration**
- Enable only the capability families you need; keep the allowlist short and exact; consider setting daily caps, at least `LIMIT_MAIL_TRASH_PER_DAY` and `LIMIT_DELETES_PER_DAY` (none is set by default); leave `CALENDAR_WRITE_SHARED` empty unless needed; keep `IP_ALLOWLIST_MODE` on `enforce`; add the WAF rule; use `own` client mode.
- Keep `SETUP_TOKEN` deleted when you are not enrolling.

**Habits**
- Review the audit trail, your Drafts folder (every recipient, including Bcc) and your Trash regularly ([OPERATIONS.md](OPERATIONS.md#the-audit-trail)).
- Disarm the connection window when you are not connecting.
- Never type or paste the app-specific password, setup token or client secret into a chat, an issue or an AI coding agent.
- Upgrade with exact pins and re-run the tests and the live checklist ([OPERATIONS.md](OPERATIONS.md#upgrading-dependencies-safely)).

---

## 10. Suspected compromise

If you suspect misuse, a leaked secret, a manipulated agent or a lost device, follow the **[incident response runbook](OPERATIONS.md#incident-response-runbook)** immediately: kill switch → revoke all grants → rotate the OAuth client → rotate the Apple app-specific password → review the audit trail, backups, Sent, Drafts, Trash and the logs → restore from backups → recover the passkeys if needed. Do not wait to be sure; turning the kill switch on and off costs a minute.

Where to report things:

- **Compromise of an external account** (Apple, Cloudflare, Anthropic): use that provider's own security channel and account-recovery process.
- **A suspected vulnerability in this code:** the project is private and single-owner and defines no public disclosure channel. Report it to whoever maintains your copy, privately, with the correlation id and time of any related event. Never include real credentials, tokens, or mail content in a report.
