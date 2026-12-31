# Protocol integration harness

Opt-in tests that run the product's **hand-written IMAP, SMTP, CalDAV and CardDAV clients unmodified, in Node, against real
open-source servers** (DESIGN §10.4). No test may ever use the owner's real iCloud credentials; this is what proves the
clients speak the protocols correctly instead.

| Server | Software | Local endpoint (defaults) |
|---|---|---|
| IMAP, implicit TLS, MOVE + UIDPLUS | Dovecot 2.4 | `127.0.0.1:9993` |
| IMAP, implicit TLS, UIDPLUS only (MOVE not advertised) | Dovecot 2.4 | `127.0.0.1:9994` |
| SMTP submission, STARTTLS then AUTH PLAIN/LOGIN | Python `aiosmtpd` sink (`servers/smtp_sink.py`) | `127.0.0.1:9587` |
| CalDAV + CardDAV | Radicale 3.5 | `http://127.0.0.1:5232` |

Both start methods run **the same configuration** (`servers/lib.sh`): a native one that needs no Docker daemon, and Docker Compose.

```
test/integration/
  docker-compose.yml     Docker Compose (owner's machine)
  node-transport.ts      node:net / node:tls  →  ByteTransport / ConnectFn   (incl. STARTTLS upgrade)
  test-egress.ts         Egress over the adapter + Node fetch, endpoints loader, dependency assembly
  harness.itest.ts       connectivity test of the harness itself
  servers/               start-local.sh, stop-local.sh, lib.sh, smtp_sink.py, probe.py, Dockerfile, seed/
  *.itest.ts             imap / smtp / caldav / carddav tests (written by the protocol workstreams)
```

## Starting and stopping the servers

### A. Native (no Docker) — a root Linux container or VM

```sh
test/integration/servers/start-local.sh            # installs packages with apt on first use, starts everything, waits until ready
test/integration/servers/start-local.sh --reset    # wipe mail/DAV/SMTP data and re-seed (restarts the servers)
test/integration/servers/stop-local.sh             # stop all four servers
test/integration/servers/stop-local.sh --purge     # ... and delete the state directory
```

* Needs Debian 13 (trixie) or newer for the packages `dovecot-core dovecot-imapd radicale python3-aiosmtpd openssl curl`
  (Dovecot **2.4** configuration syntax; older Dovecot will not read it). Installation is skipped when they are already present;
  `--no-install` forbids it. Root is required for the install and for Dovecot (it drops to the `vmail` user, uid 5000).
* Idempotent: a server that already answers is left alone; seed data is written once. Re-running is safe.
* Everything generated lives in the **state directory** `ITEST_STATE_DIR` (default `/tmp/icloud-mcp-bridge-itest`): the test CA and
  server certificate (generated at start time, valid 30 days, regenerated when expiring), seeded mail and DAV data, the SMTP outbox,
  `logs/`, `pids/`, and `endpoints.json`. Nothing is written into the repository and nothing generated is committed.
* Knobs (environment): `ITEST_STATE_DIR`, `ITEST_IMAP_PORT` (9993), `ITEST_IMAP_NOMOVE_PORT` (9994), `ITEST_SMTP_PORT` (9587),
  `ITEST_DAV_PORT` (5232), `ITEST_PASSWORD` (`itest-app-password`), `ITEST_BIND` (`127.0.0.1`).
* If `apt` fails on a third-party source, the script carries on with the Debian index. In minimal containers whose `/bin/sh`
  cannot run debconf's `confmodule`, the `ssl-cert` post-install script fails and leaves Dovecot unconfigured; the script then replaces
  that one maintainer script with a minimal equivalent (we never use the snakeoil certificate) and finishes `dpkg --configure -a`.

### B. Docker Compose (owner's machine)

```sh
docker compose -f test/integration/docker-compose.yml up -d --build --wait
docker compose -f test/integration/docker-compose.yml down
```

One image (`servers/Dockerfile`, `debian:trixie-slim` pinned by digest) serves every role; a one-shot `init` service generates the
certificates and seed data and writes `endpoints.json` into `ITEST_STATE_DIR` on the host (same default path as the native
scripts), then `imap`, `imap-nomove`, `smtp` and `radicale` start with health checks. Ports are published on `127.0.0.1` only.
*The compose setup could not be built in the environment this harness was verified in (no Docker daemon); the native path was
run end to end.*

## Running the tests

```sh
pnpm test:integration                                  # = vitest run -c vitest.integration.config.ts  (Node environment)
pnpm test:integration test/integration/harness.itest.ts    # one file
```

The config includes `test/integration/**/*.itest.ts`, runs files serially (`fileParallelism: false`), `testTimeout` 60 s.
Every file calls `loadEndpoints()` in `beforeAll`; with no servers running it fails with instructions instead of skipping.
`pnpm test` and `pnpm test:e2e` never touch this directory.

## Seeded accounts and data

One test password for everything: **`itest-app-password`** (`ITEST_PASSWORD`). The usernames mirror what the Worker config would hold.

| Protocol | User | Notes |
|---|---|---|
| IMAP / SMTP | `owner@icloud.com` | `MAIL_ADDRESS`; IMAP and SMTP login are the full address |
| IMAP / SMTP | `friend@example.org` | second mailbox; receives what the SMTP sink delivers to it |
| CalDAV / CardDAV | `owner@example.com` | `DAV_USERNAME`; Radicale `owner_only` rights |

**owner@icloud.com mailboxes** (Maildir++, separator `/`, iCloud-style names, **no `\Sent`/`\Trash`/… SPECIAL-USE flags** so name-based
role resolution is exercised): `INBOX`, `Sent Messages`, `Deleted Messages` (empty), `Drafts`, `Junk`, `Archive`.
`seed/mail/manifest.txt` lists the messages (UIDs are assigned in that order, starting at 1):

| Folder | Messages |
|---|---|
| INBOX | UID 1 *Welcome to the harness* (unseen) · 2 *Grüße aus Köln* (RFC 2047 subject, multipart/alternative with hidden HTML, seen) · 3 *Quarterly report* (`\Flagged`) · 4 *Notes attached* (text attachment `notes.txt`) · 5 *Lunch on Friday?* · 6 *Re: Lunch on Friday?* (`In-Reply-To`/`References`, `\Answered`) |
| Sent Messages | 1 *Sent earlier* |
| Drafts | 1 *Draft in progress* (`\Draft`) |
| Junk | 1 *You have won* (unseen) |
| Archive | 1 *Archived note* |

`friend@example.org` has the same empty folder layout and no messages. Dates are fixed (October 2026).

**Radicale** (`/owner%40example.com/`, which is both the principal and the home set for CalDAV and CardDAV):

* `calendar/` "Personal" (VEVENT): *Lunch with Friend* (timed, UTC, 2026-11-20), *Winter break* (multi-day all-day), *Weekly standup*
  (`Europe/Berlin` with VTIMEZONE, weekly on Mondays from 2026-11-02, `COUNT=10`, an `EXDATE` on 11-16, an override of 11-09, a `VALARM`).
* `scratch/` "Scratch": an empty calendar for tests that create events.
* `contacts/` "Contacts" (address book): *Alice Example* (Apple-style `item1.` groups, `_$!<Work>!$_` labels, an unknown `X-CUSTOM-LINE`),
  *Bob Builder* (custom label `Golf Buddy`, address, birthday, note), *Carol Plain* (minimal).

Tests mutate state. Use unique names/UIDs, clean up what you create, and do not depend on counts that other tests change; run
`start-local.sh --reset` to get the pristine seed back.

## `endpoints.json`

Written by the start scripts (compose: by `init`) to `$ITEST_STATE_DIR/endpoints.json`; `endpoints.env` has the same facts as `ITEST_*` variables.
Tests locate it with `ITEST_ENDPOINTS` (a path) or `ITEST_STATE_DIR`, else `<os tmpdir>/icloud-mcp-bridge-itest/endpoints.json`.

```jsonc
{
  "version": 1,
  "stateDir": "/tmp/icloud-mcp-bridge-itest",
  "host": "127.0.0.1",
  "tls": { "caPath": "/tmp/icloud-mcp-bridge-itest/tls/ca.pem", "serverName": "localhost" },
  "accounts": {
    "owner":  { "address": "owner@icloud.com",  "imapUser": "owner@icloud.com",  "smtpUser": "owner@icloud.com",  "password": "itest-app-password" },
    "friend": { "address": "friend@example.org", "imapUser": "friend@example.org", "smtpUser": "friend@example.org", "password": "itest-app-password" }
  },
  "imap":       { "host": "127.0.0.1", "port": 9993, "tls": "implicit", "advertisesMove": true },
  "imapNoMove": { "host": "127.0.0.1", "port": 9994, "tls": "implicit", "advertisesMove": false },
  "smtp": { "host": "127.0.0.1", "port": 9587, "tls": "starttls",
            "outboxDir": "/tmp/icloud-mcp-bridge-itest/smtp/outbox", "mailRoot": "/tmp/icloud-mcp-bridge-itest/mail" },
  "dav": { "baseUrl": "http://127.0.0.1:5232", "username": "owner@example.com", "password": "itest-app-password",
           "principalPath": "/owner%40example.com/", "calendarPath": "/owner%40example.com/calendar/",
           "scratchCalendarPath": "/owner%40example.com/scratch/", "addressbookPath": "/owner%40example.com/contacts/" }
}
```

## Contract for `imap.itest.ts`, `smtp.itest.ts`, `caldav.itest.ts`, `carddav.itest.ts`

Everything comes from `./test-egress` (TypeScript types are exported there as `Endpoints`, `IntegrationContext`, …). Do not read env
vars, hard-code ports, or import `cloudflare:*`-dependent modules (`src/core/egress.ts` as a *value*, `test/fakes/test-deps.ts`).

```ts
import { createIntegrationContext, loadEndpoints, createTestEgress, type Endpoints, type IntegrationContext } from './test-egress';

let ep: Endpoints; let ctx: IntegrationContext;
beforeAll(() => {
  ep = loadEndpoints();                                   // throws with start instructions if the servers are down
  ctx = createIntegrationContext({ endpoints: ep });      // add { imap: 'nomove' } for the UIDPLUS-only profile
});
```

`createIntegrationContext({ endpoints?, env?, imap?, dav?, transport?, connect?, fetch?, budgetMs? })` returns:

| Field | What it is |
|---|---|
| `egress` | an `Egress`: `openTcp('imap' \| 'smtp', timeoutMs)` → `ByteTransport` (implicit TLS / plain-then-`startTls()`), `davFetch(req)`; `egress.calls` records every call |
| `credentials` | `{ imap: {user,password}, smtp: {user,password} }` — the IMAP user (`cfg.mail.imapUser`), the SMTP user (`cfg.mail.smtpUser`) and the app password from the secrets broker, for the test Config (`owner@icloud.com` / test password) |
| `deps` (`AppDeps`), `sctx` (`ServiceContext`, 60 s budget), `scope`, `cfg`, `env`, `log`/`logs`, `state` (`FakeState`) | pass `ctx.deps, ctx.sctx` to `createMailService`, `createCalendarService`, `createContactsService`; `cfg.allowlist` = owner + friend, all seven families on, `OWNER_TIMEZONE` overridable via `env` |
| `davClient(service)` | `new DavClient({ egress, service, state, fingerprint, log, sctx })` for `'caldav'` / `'carddav'` |
| `endpoints` | the parsed `endpoints.json` (ports, outbox directory, seeded paths) |

* **IMAP.** (verified with the real `ImapClient`, unmodified)
  ```ts
  const ctx = createIntegrationContext({ imap: 'move' });          // or 'nomove' (port 9994)
  const t = await ctx.egress.openTcp('imap', 10_000);              // implicit TLS, already verified against the harness CA
  const c = new ImapClient(t, { commandTimeoutMs: 15_000, maxLiteralBytes: LIMITS.imapMaxLiteralBytes, searchMaxLineBytes: LIMITS.imapSearchMaxLineBytes });
  await c.greeting();
  await c.login(ctx.credentials.imap.user, ctx.credentials.imap.password);   // owner@icloud.com / itest-app-password
  ```
  Services and `src/mail/session.ts` that call `egress.openTcp('imap')` themselves (`createMailService(ctx.deps, ctx.sctx)`) get the same
  transport, because `ctx.deps.egress` is the test egress. `openTcp` ignores the production hostnames (`imap.mail.me.com:993`) and connects to
  the profile's local port; the profile is chosen by the context option, not by anything the product passes.
* **SMTP.** (verified with the real `SmtpClient`, unmodified)
  ```ts
  const t = await ctx.egress.openTcp('smtp', 10_000);              // plain TCP; the transport has startTls() (node:tls on the same socket)
  const c = new SmtpClient(t, { stepTimeoutMs: 10_000, ehloName: 'bridge.test' });
  await c.start();                                                 // greeting, EHLO, STARTTLS, EHLO
  await c.authenticate(ctx.credentials.smtp);                      // owner@icloud.com / itest-app-password
  await c.send({ from: 'owner@icloud.com', recipients: ['friend@example.org'] }, messageBytes);
  await c.quit();
  ```
  **Inspecting what the submission server accepted:** `ctx.endpoints.smtp.outboxDir` (a plain host directory) gets, per accepted message,
  `NNNNNN-<epoch>.eml` (the exact bytes after dot-unstuffing, no added headers) and `NNNNNN-<epoch>.json`
  `{ file, mailFrom, rcptTos, authUser, tls, bytes, receivedAt, deliveredLocally: { "<rcpt>": boolean } }`. Find your message by a unique
  `Message-ID` (`readdirSync` + `includes`) — the sequence number is global, so never index by position. Mail for `owner@icloud.com` or
  `friend@example.org` is **also delivered into that user's Dovecot INBOX** (new unseen message, readable over IMAP, e.g.
  `UID SEARCH HEADER Message-ID "<id>"`, then fetch it); any other recipient is accepted into the outbox only. Nothing is ever relayed.
  The outbox is not cleared between tests (only by `start-local.sh --reset` / `stop-local.sh --purge`).
  Server behaviour to rely on: `220` greeting; first EHLO offers `STARTTLS` and **no** `AUTH`; `MAIL FROM` before AUTH is refused; after TLS the EHLO lists
  `AUTH LOGIN PLAIN`, `SIZE 28319744`, `8BITMIME`, `SMTPUTF8`; wrong password → `535 5.7.8`; the sink never creates a Sent copy.
* **CalDAV / CardDAV.** The product keeps using its pinned URLs: `https://caldav.icloud.com/` and `https://contacts.icloud.com/`
  (any `pNN-` prefix). `ctx.egress.davFetch` re-applies the production validation (https, port, userinfo, host pattern, header allowlist,
  redirect re-validation, size cap) and then **translates that host to Radicale**; responses report the pretend `finalUrl`, so discovery
  (`discoverHome`) yields `origin: 'https://caldav.icloud.com'`, `homePath: '/owner%40example.com/'`, and CardDAV's `collectionPath: '/owner%40example.com/contacts/'`.
  Use the seeded collection paths from `ep.dav` (`calendarPath`, `scratchCalendarPath`, `addressbookPath`) or discover them.
  `createIntegrationContext({ dav: { username, password } })` swaps the Basic credentials (e.g. to assert 401 handling).
* **An account at another provider (S5a).** `createProviderContext()` stores a `providers` section for the local Radicale
  (pretend host `dav.example.net`), seals its password and returns that account's `deps`, so the **generic** `caldav` and `carddav`
  connectors run; with `{ mail: true }` the account is a mail account on Dovecot and the SMTP sink, so the generic `imap` connector
  runs (folder roles by name). The iCloud presets must keep refusing Radicale (`route_refused`). Observed from Radicale:
  `/.well-known/caldav` and `/.well-known/carddav` answer `301 Location: /` to any method, with or without credentials; `/` names
  the `current-user-principal` but has an empty `{DAV:}owner`; the principal and the collections name it as their owner.
* **TLS trust.** The adapter trusts only the harness CA (`ep.tls.caPath`, passed as `ca` to `tls.connect`; SNI/identity name `localhost`,
  which is in the certificate's SANs together with `127.0.0.1`, `::1`, `imap.mail.me.com`, `smtp.mail.me.com`). Verification is never
  disabled (`insecureLocalTls` exists only for debugging). The adapter throws synchronously for any **non-loopback** host, and
  `loadEndpoints()` refuses an `endpoints.json` that points anywhere but loopback.
* **Faults / custom sockets.** `createIntegrationContext({ connect })` replaces the socket layer (wrap `createNodeConnect(...)` from
  `./node-transport`); `{ fetch }` replaces the HTTP layer.
* **Production code is untouched.** Nothing under `src/` imports from `test/`; no production path calls `createEgress(` with a third
  argument (the source-scan rule). The Node `Egress` is an independent implementation of the `Egress` interface, which `src/protocols/dav/**` and the mail
  clients import only as a type.

## Behavioural differences from iCloud that tests should keep in mind

**IMAP (Dovecot 2.4)** — capabilities that matter to the client (as observed through the real `ImapClient.capability()`):

| Capability | port 9993 (`'move'`) | port 9994 (`'nomove'`) |
|---|---|---|
| before login | `SASL-IR LITERAL+ AUTH=PLAIN AUTH=LOGIN` (no UIDPLUS/MOVE/SPECIAL-USE yet) | `SASL-IR UIDPLUS SPECIAL-USE LITERAL+ AUTH=PLAIN AUTH=LOGIN` |
| after login | `SASL-IR UIDPLUS MOVE SPECIAL-USE LITERAL+` | `SASL-IR UIDPLUS SPECIAL-USE LITERAL+` (**no MOVE**) |

So: `LITERAL+` and `SASL-IR` always; `UIDPLUS` (APPENDUID/COPYUID, `UID EXPUNGE`) always after login; `MOVE` only on 9993; `SPECIAL-USE` is *advertised* but
**no seeded folder carries a special-use flag** (`LIST` flags are all empty), so role resolution must fall back to the folder names. Folder separator is `/`.
`UIDVALIDITY` is one value per state directory (it changes only after `--reset`), identical on both ports since they share the same Maildirs; UIDs start at 1.
* Advertises far more than iCloud (CONDSTORE, QRESYNC, SORT, THREAD, NOTIFY, MULTIAPPEND, BINARY, COMPRESS, …); the pre-login greeting lists little, and the tagged
  OK of `AUTHENTICATE` carries **no** `[CAPABILITY …]`, so the client's "fresh `CAPABILITY`" fallback is the path exercised. Whether iCloud
  includes it is unverified (DESIGN U-3).
* Port 9994 hides `MOVE` by overriding the capability list; the server still implements the command. Only capability-driven behaviour is testable there.
* `EXAMINE` is truly read-only (iCloud reports READ-WRITE); `ENABLE` and `BODYSTRUCTURE` are well-formed; no connection limit or login throttling;
  UIDVALIDITY is stable across runs of one state directory and changes after `--reset`; fresh mailboxes start at UID 1.
* A failed login is delayed about 2 s (Dovecot's auth penalty) — keep timeouts generous.
* Message storage is Maildir with `INTERNALDATE` = file time; messages show `\Recent` on first access.
* iCloud quirks (malformed BODYSTRUCTURE, ESEARCH PARTIAL → BAD, 20k+ mailbox SEARCH lines, …) are covered by unit fixtures, not here.

**SMTP (aiosmtpd sink)**
* A sink, not a mail server: any recipient is accepted, nothing is relayed, no bounces, no queue, no DKIM/SPF, no `Received:`/`Message-ID` rewriting (the
  stored `.eml` is exactly what was sent). iCloud rewrites some headers and enforces sending limits.
* Mail is never copied to a Sent mailbox — like iCloud's unreliable behaviour, the product APPENDs its own copy.
* AUTH is offered only after STARTTLS and `MAIL FROM` needs AUTH (as iCloud); failure is `535 5.7.8`. Advertised `SIZE 28319744` matches iCloud's.
  Mechanisms are `LOGIN PLAIN`; `SMTPUTF8` and `8BITMIME` are also advertised. A failed AUTH can take a couple of seconds.

**CalDAV / CardDAV (Radicale)**
* One host instead of iCloud's `caldav.icloud.com` / `pNN-caldav.icloud.com` / `contacts.icloud.com` split, mapped by the test egress; discovery returns
  path-only percent-encoded hrefs (`/owner%40example.com/…`) and one shared principal/home for both services, not iCloud's `/<dsid>/principal/`,
  `/<dsid>/calendars/`, `/<dsid>/carddavhome/card/` with absolute `pNN-` URLs.
* No real CalendarServer sharing: `cs:invite`, `cs:publish-url`, `cs:pre-publish-url`, `cs:shared-url`, `calendar-order` and colour come back 404 (not set), so
  the shared-calendar gate is only proven by unit fixtures. **Careful with `cs:source`:** Radicale answers it on *every* calendar with HTTP 200 and an
  **empty** `<href/>` (`<CS:source><href /></CS:source>`). A client must treat a sharing/subscription property as present only when it contains a
  non-empty href; "a 2xx `cs:source` exists" alone would make every Radicale calendar look subscribed and refuse all writes (`gate_refused`).
* No intermittent 503s, no 412 on UID-filtered REPORTs, `addressbook-query` works, no PHOTO bloat (iCloud's quirks are unit-fixture territory).
* No implicit scheduling: PUTting an event with ORGANIZER/ATTENDEE does **not** send invitation mail here (iCloud does), so the participant gates
  (`assertParticipants`) can only be asserted on what the client writes, not on emitted mail.
* Radicale validates and may normalise stored objects (it expects a UID in each one), and its ETags are quoted content hashes. Failed
  logins get a 401 after about a second.

**Transport**
* Non-standard ports (9993/9994/9587/5232), certificates from a throw-away CA (iCloud uses a public CA and the real hostnames; STARTTLS here verifies
  `localhost`, not `smtp.mail.me.com`), plain HTTP to Radicale behind the pretend HTTPS host.

## Troubleshooting

* `Integration servers are not running: …/endpoints.json does not exist` — start the servers (above).
* Logs: `$ITEST_STATE_DIR/logs/{dovecot-move,dovecot-nomove,smtp,radicale}.log` (compose: `docker compose logs`).
* Ports busy — set the `ITEST_*_PORT` variables for both the start script and the test process (or just use the generated `endpoints.json`,
  which the tests read); stale processes from an earlier run are stopped by `stop-local.sh`.
* Certificate errors after a long pause — `start-local.sh` regenerates certificates that expire within a day; restart the servers (`stop-local.sh && start-local.sh`).
