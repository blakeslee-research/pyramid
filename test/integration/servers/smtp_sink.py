#!/usr/bin/env python3
"""Submission server for the protocol-integration harness (aiosmtpd).

* Greets with 220, offers STARTTLS (required before MAIL/AUTH), then AUTH PLAIN and LOGIN after the TLS upgrade.
* Accepts mail only from authenticated users, NEVER relays: every accepted message is
    - written to <outbox>/<seq>-<epoch>.eml with an envelope sidecar <seq>-<epoch>.json that tests can read, and
    - delivered into <mail-root>/<rcpt>/Maildir/new/ when that Maildir exists (the Dovecot test accounts),
  so IMAP tests can read what SMTP tests sent.
* Advertises SIZE 28319744 (iCloud's limit, DESIGN section 9.2).
"""
import argparse
import asyncio
import json
import os
import signal
import ssl
import sys
import time

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword

SIZE_LIMIT = 28319744


def _login_of(session):
    login = getattr(getattr(session, "auth_data", None), "login", None)
    return login.decode() if isinstance(login, bytes) else None


class Sink:
    def __init__(self, outbox, mail_root, vmail_uid):
        self.outbox = outbox
        self.mail_root = mail_root
        self.vmail_uid = vmail_uid
        self.seq = 0

    def _chown(self, path):
        try:
            os.chown(path, self.vmail_uid, self.vmail_uid)
        except OSError:
            pass

    def _deliver_local(self, rcpt, data, stamp):
        maildir = os.path.join(self.mail_root, rcpt.lower(), "Maildir")
        if not os.path.isdir(maildir) or "/" in rcpt or rcpt.startswith("."):
            return False
        tmp = os.path.join(maildir, "tmp", stamp)
        new = os.path.join(maildir, "new", stamp)
        with open(tmp, "wb") as fh:
            fh.write(data)
        self._chown(tmp)
        os.rename(tmp, new)
        return True

    async def handle_DATA(self, server, session, envelope):
        self.seq += 1
        now = time.time()
        base = "%06d-%d" % (self.seq, int(now))
        data = envelope.original_content
        eml = os.path.join(self.outbox, base + ".eml")
        with open(eml, "wb") as fh:
            fh.write(data)
        delivered = {}
        for rcpt in envelope.rcpt_tos:
            delivered[rcpt] = self._deliver_local(rcpt, data, "%d.%s.%s.itest" % (int(now), base, os.getpid()))
        meta = {
            "file": os.path.basename(eml),
            "mailFrom": envelope.mail_from,
            "rcptTos": list(envelope.rcpt_tos),
            "authUser": _login_of(session),
            "tls": session.ssl is not None,
            "bytes": len(data),
            "receivedAt": now,
            "deliveredLocally": delivered,
        }
        with open(os.path.join(self.outbox, base + ".json"), "w") as fh:
            json.dump(meta, fh)
        return "250 OK: queued as %s" % base


def make_authenticator(users, password):
    allowed = {u.encode() for u in users}
    pw = password.encode()

    def authenticator(server, session, envelope, mechanism, auth_data):
        if mechanism not in ("PLAIN", "LOGIN") or not isinstance(auth_data, LoginPassword):
            return AuthResult(success=False, handled=False)
        if auth_data.login in allowed and auth_data.password == pw:
            return AuthResult(success=True, handled=True, auth_data=auth_data)
        return AuthResult(success=False, handled=False)  # aiosmtpd answers 535

    return authenticator


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--user", action="append", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--outbox", required=True)
    ap.add_argument("--mail-root", required=True)
    ap.add_argument("--vmail-uid", type=int, default=5000)
    a = ap.parse_args()

    os.makedirs(a.outbox, exist_ok=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(a.cert, a.key)

    controller = Controller(
        Sink(a.outbox, a.mail_root, a.vmail_uid),
        hostname=a.bind,
        port=a.port,
        server_hostname="smtp.itest.local",
        tls_context=ctx,
        require_starttls=True,
        authenticator=make_authenticator(a.user, a.password),
        auth_required=True,
        auth_require_tls=True,
        data_size_limit=SIZE_LIMIT,
        ready_timeout=15,
    )
    controller.start()
    print("smtp sink listening on %s:%d (STARTTLS required, AUTH PLAIN/LOGIN)" % (a.bind, a.port), flush=True)

    stop = asyncio.Event()
    loop = asyncio.new_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        loop.run_until_complete(stop.wait())
    finally:
        controller.stop()
        loop.close()


if __name__ == "__main__":
    sys.exit(main())
