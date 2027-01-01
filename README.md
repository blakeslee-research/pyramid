# <img src="pyramid-icon.svg" alt="" width="32" height="32"> Pyramid

A self-hosted [MCP](https://modelcontextprotocol.io) gateway that lets an AI agent work with your mail, calendar and contacts without being trusted with them. It runs as one Cloudflare Worker with one Durable Object, and connects iCloud, Google and Microsoft accounts, and accounts at other providers.

The design starts from an uncomfortable fact: **the client is a language model, and the data it reads is written by strangers.** Any email or calendar invitation can try to give it instructions. So Pyramid assumes the caller may already be working for an attacker, and enforces every rule on the server, below anything the model can reach.

- TypeScript, about 72k lines of source and 167k lines of tests, fakes and fixtures
- 13,000+ unit tests running inside `workerd`, plus end-to-end tests of the whole Worker
- IMAP, SMTP, CalDAV and CardDAV clients written for the Workers runtime
- 8 runtime dependencies, all pinned to exact versions

## Architecture

```
   MCP client (Claude)                         Owner (browser + passkey)
          │ OAuth 2.1, 15-minute tokens                  │
          ▼                                              ▼
 ┌─────────────────────────────── one Worker ───────────────────────────────┐
 │ edge guard      host pin, origin check, IP allowlist, rate limits        │
 │ auth front      own authorization server, passkeys, owner panel          │
 │ MCP surface     stateless Streamable HTTP, built per request             │
 │ categories      mail · calendar · contacts                               │
 │                 gates, quotas, audit, backups, ids, untrusted-text wrap  │
 │ connectors      declared routes, frozen handles, no network of their own │
 │ egress          the only module that opens a socket or calls fetch()     │
 └──────────┬─────────────────────────────────────────────┬─────────────────┘
            ▼                                             ▼
   Durable Object (SQLite)                  iCloud · Microsoft Graph · Gmail · other IMAP/DAV
   all atomic state                         and owner-defined web services
```

Policy lives above the connectors. A connector turns one provider's protocol into a shared data model and does nothing else; whether an action is allowed is decided by code it cannot call around.

## Engineering highlights

### Assume the agent has been hijacked

Mail goes only to addresses the owner listed, and anything else becomes a draft. Calendar invitations follow the same list. Existing contact details can be added to but not replaced, so an injected instruction cannot quietly redirect who "Mum" is. Nothing is permanently deleted from mail, and changed events and contacts are backed up for 30 days. No MCP tool can edit any of these rules.

The owner can change rules live from a web panel. A change that only restricts applies at once; a change that lets the agent do more needs a fresh passkey touch bound to that exact change. The function that tells the two apart is therefore a security boundary, so a [property test](test/unit/settings/plan-property.test.ts) judges it against an independently built model over 20,000 random settings documents: whenever it says "narrower", nothing may have become wider.

### A dependency that hangs on a calendar invitation

`ical.js` 2.2.1 accepts `FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30`. The first call to `next()` returns the start date. The second never returns, because February 30 never comes. A Worker cannot interrupt synchronous code, and anyone can send you an invitation.

The fix is to decide termination *before* the library runs. [`rrule-safety.ts`](src/protocols/ical/rrule-safety.ts) models what the iterator actually evaluates, including where it departs from RFC 5545, walks the 400-year Gregorian cycle along the lattice it will visit, and refuses any rule whose work it cannot bound. A hostile series is shown once, flagged; the rest of the calendar lists normally.

### Containing connector code in a shared isolate

Every connector declares its hosts and routes in a manifest that is pure data. The [route checker](src/gateway/routes.ts) sends the URL *it* built from a matched route, never the connector's string. Connectors receive frozen closures instead of clients or credentials, and their results are validated against a schema before use.

A [source scanner](test/security/scan-lib.ts) with its own small lexer fails the build on `fetch`, computed property access, prototype traversal, and unicode-escaped identifiers (`f\u0065tch` type-checks and reaches the network). Since connectors share a realm with the core, security decisions use [built-ins captured before any connector loads](src/core/intrinsics.ts).

This stops mistakes and casual abuse. It is **not** a sandbox against a hostile author with commit access, and the [design](docs/GATEWAY-DESIGN.md) says so.

### Re-architecting a live system without changing its behaviour

Pyramid began as a single-account iCloud bridge and became a multi-provider gateway while deployed. Each category moved behind the new connector interface with differential tests: frozen byte copies of the old services, pinned by SHA-256, ran against the new code over identical fake worlds with the same clock, randomness and injected faults. They compared storage calls, wire bytes, results, errors and log lines. The iCloud mail comparison reached [73,278 cases](docs/GATEWAY-CONTRACTS.md) with no divergence in any state the deployment could reach. A recorded [golden transcript](test/fixtures/equivalence) is still compared on every run.

### Schema changes that survive a rollback

A Worker and its Durable Object can briefly run different versions, and a rollback reopens storage written by newer code. So new storage methods ship one deploy before their first caller, older builds tolerate newer schemas, and a [rehearsal script](test/e2e/rollback-rehearsal.sh) opens one persisted store with the previous build, the new one, and the previous one again. [`deploy:checked`](scripts/deploy-checked.sh) runs the gates, records the live version and prints the exact rollback command.

### Concurrency without locks

All atomic state (single-use codes, quotas, connection leases, circuit breakers) lives in [one Durable Object](src/state/bridge-state.ts). Each method does its reads and writes in one synchronous SQLite transaction with no `await` between them, so there is no window to race. Writes that accept an idempotency key run at most once, and an ambiguous failure is reported as `outcome_unknown` instead of being retried blindly.

### Hidden mail that leaves no trace

The owner can hide mail by sender, folder, subject, built-in category or an optional classifier on Workers AI. [Hidden means nonexistent](src/gateway/mail-filter/enforce.ts): folder counts are withheld, short search pages are refilled, and asking for a hidden message gets the same answer, by the same code path, as asking for a missing one. The classifier treats mail as hostile data: its questions are code literals, and text that appears to instruct an AI filter is hidden.

## What the agent gets

- 20 tools across mail, calendar and contacts, with search fanning out over every account ([reference](docs/TOOLS.md)).
- Tools the owner can rename, hide, or preset with fixed arguments, such as "send, but only to my accountant".
- Owner-defined web tools: on the panel you give a web address, what Claude may fill in, a key Claude never sees and limits, and Claude gets a tool that calls that service and, if you choose, changes things there. HTTPS only, only the one host you typed, no redirects, with a sealed key bound to that tool and host. It is one more way for data to leave: whatever Claude puts into such a tool goes to that service ([deployment](docs/DEPLOY.md#32-updating-a-live-deployment-s4-web-tools), [operations](docs/OPERATIONS.md#web-tools)).
- Accounts at other providers, added on the panel: mail (IMAP and SMTP), calendars (CalDAV), contacts (CardDAV) or a further Apple Account, used through the same tools under the same rules. The password is stored encrypted, goes only to the servers you typed, on the standard secure ports, and is never shown to the agent ([deployment](docs/DEPLOY.md#33-updating-a-live-deployment-s5a-accounts-at-other-providers), [operations](docs/OPERATIONS.md#accounts-at-other-providers)).
- A passkey-protected panel for accounts, switches, limits, a change log with undo, and the audit trail.
- A Settings page for the time zone and the switches that hold for every account, and all settings as one file to download and restore. The file holds no password or key (except one you typed as a fixed value of a web tool instead of in its key field); a restore shows every change first, asks for the passkey and can be undone ([deployment](docs/DEPLOY.md#34-updating-a-live-deployment-s5b-settings-download-restore-and-icloud-settings-on-the-panel), [operations](docs/OPERATIONS.md#the-settings-page-download-and-restore)).

## Testing

| Command | What it proves |
|---|---|
| `pnpm test` | Unit, security and review-regression suites, inside `workerd` |
| `pnpm run test:e2e` | The real Worker, OAuth provider and Durable Object, with only the upstream network faked. Includes a [leak canary](test/e2e/canary.test.ts) that searches every response, log line, audit row and backup for secrets |
| `pnpm run test:boot` | The Worker starts on the real runtime, catching failures the test pool tolerates |
| `pnpm run test:rehearsal` | A rollback over real builds and persisted storage |
| `pnpm run test:integration` | Protocol clients against Dovecot, an SMTP sink and Radicale ([setup](test/integration/README.md)) |

Findings from security reviews are kept as [regression tests](test/review). In this checkout, two configuration tests in `test/security/config.test.ts` fail on purpose: they require placeholders, and `wrangler.jsonc` holds a real deployment's values.

Every push to `main` and every pull request [runs these on GitHub](.github/workflows/checks.yml), through the same `scripts/deploy-checked.sh --checks-only` that precedes a deploy: it accepts those two failures and no other. The rehearsal and the integration tests are left to run by hand.

## Limits, stated plainly

- **It cannot stop exfiltration through the agent's other tools.** If the same session can browse the web or call another service, whatever it reads here can leave that way. This is true of any mail connector. See [Security](docs/SECURITY.md).
- One owner. It is not a multi-user service.
- Daily action caps are optional and none are set by default.
- iCloud mail, calendar and contacts have been exercised against the live service. The Google and Microsoft paths, web tools and accounts at other providers are proven against scripted fakes and local test servers and are still on the live checklist; no real web service or other provider has been called by their build or tests.
- Another provider must offer IMAP and SMTP, CalDAV or CardDAV with a password on the standard secure ports and a certificate from a public authority. A provider with only its own API needs a new connector.
- Status: the second build run is complete: sign-in for Google and Microsoft mail, and a panel that manages accounts, tools, web tools, the mail filter, accounts at other providers and the settings themselves. Its last step (the Settings page, download and restore, and the iCloud settings on the panel) is built and awaiting deployment and its live checks.

## How it was built

AI coding agents (Claude Code) wrote the code. I set the requirements, made the design decisions, ran every deploy and tested against the live services. The process is in the repository: a [numbered decision log](docs/GATEWAY-DESIGN.md), [numbered security requirements](docs/GATEWAY-SECURITY.md) traced to tests, separate review passes whose findings became tests, and changes delivered in small deploy steps with a rollback for each.

The interesting work was making agent-written code something I could trust with my own mail.

## Running it

You need a Cloudflare account on the Workers Paid plan with your own domain, Node.js 22 or 24, pnpm (version pinned in `package.json`), and an Apple app-specific password.

```bash
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm test
pnpm run test:e2e
```

Then replace the hostname, addresses and KV id in `wrangler.jsonc` with your own and follow the [deployment guide](docs/DEPLOY.md).

| Document | Contents |
|---|---|
| [DEPLOY](docs/DEPLOY.md) | First deployment, and each upgrade step with its rollback |
| [OPERATIONS](docs/OPERATIONS.md) | Owner panel (eleven pages: Overview, Accounts, Provider apps, Policy, Tools, Web tools, Mail filter, Settings, Changes, Activity, Security), kill switches, rotation, incident response |
| [SECURITY](docs/SECURITY.md) | Threat model, trust boundaries, residual risks |
| [TOOLS](docs/TOOLS.md) | MCP tool reference |
| [CONNECTORS](docs/CONNECTORS.md) | How to write a connector |
| [DESIGN](docs/DESIGN.md), [GATEWAY-DESIGN](docs/GATEWAY-DESIGN.md) | Original bridge and gateway architecture |

No licence file is included.
