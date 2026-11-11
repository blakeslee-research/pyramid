#!/usr/bin/env python3
"""Readiness probe: `probe.py imaps|smtp|http HOST PORT [CA_PEM]` exits 0 when the server answers correctly."""
import socket
import ssl
import sys


def imaps(host, port, ca):
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl._create_unverified_context()
    with socket.create_connection((host, port), timeout=3) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            return s.recv(512).startswith(b"* OK")


def smtp(host, port, _ca):
    with socket.create_connection((host, port), timeout=3) as s:
        return s.recv(512).startswith(b"220")


def http(host, port, _ca):
    with socket.create_connection((host, port), timeout=3) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        return s.recv(64).startswith(b"HTTP/1.")  # 401 without credentials is a healthy Radicale


def main():
    kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    ca = sys.argv[4] if len(sys.argv) > 4 else None
    try:
        ok = {"imaps": imaps, "smtp": smtp, "http": http}[kind](host, port, ca)
    except Exception as e:  # noqa: BLE001 - any failure means "not ready"
        print("not ready: %s" % e, file=sys.stderr)
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
