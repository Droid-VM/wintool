#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The addresses wintool downloads UUP packages from: a broken connection is tried again,
waiting for them is reported, and the next ones are asked for before they are needed."""

import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HOST = "tlu.dl.delivery.mp.microsoft.com"
UPDATE = "11111111-2222-3333-4444-555555555555"
FILES = 140  # more than the 128 addresses one request may ask for


def content(n):
    return b"package %d\n" % n


ITEMS = [{"id": "%040x" % (n + 1), "name": "p%03d.cab" % n, "sizeBytes": len(content(n)),
          "sha256": hashlib.sha256(content(n)).hexdigest()} for n in range(FILES)]


class Service(http.server.ThreadingHTTPServer):
    """The catalog, and as a proxy of HTTPS the delivery host as well."""
    daemon_threads = True

    def __init__(self, tls, answers):
        super().__init__(("127.0.0.1", 0), Handler)
        self.tls = tls
        self.answers = list(answers)  # one per request for addresses: "drop", a status, or seconds to take
        self.asked = []  # (files delivered so far, addresses asked for)
        self.delivered = 0
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, *_):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True  # else 40 ms for each of the small answers

    def reply(self, status, body):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/file/"):
            time.sleep(0.02)
            self.server.delivered += 1
            return self.reply(200, content(int(self.path[6:])))
        if "/files" in self.path:
            return self.reply(200, {"items": ITEMS, "total": FILES, "nextCursor": None})
        self.reply(200, {"id": UPDATE, "revision": 1, "title": "Test", "build": "26100.1", "architecture": "arm64"})

    def do_POST(self):
        ids = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["fileIds"]
        self.server.asked.append((self.server.delivered, len(ids)))
        answer = self.server.answers.pop(0)
        if answer == "drop":
            self.close_connection = True
            return
        if answer >= 400:
            return self.reply(answer, {"error": {"code": "broken", "message": "broken"}})
        time.sleep(answer)
        self.reply(200, {"items": [{"fileId": i, "url": "https://%s/file/%d" % (HOST, int(i, 16) - 1), "expiresAt": None}
                                   for i in ids]})

    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.connection = self.server.tls.wrap_socket(self.connection, server_side=True)
        self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)

    def log_message(self, *_):
        pass


def fetch(wintool, tls, cert, answers):
    s = Service(tls, answers)
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "all_proxy", "no_proxy")}
    base = "http://127.0.0.1:%d" % s.server_address[1]
    env.update(WINTOOL_UUP_API=base + "/v1", https_proxy=base, SSL_CERT_FILE=cert)
    with tempfile.TemporaryDirectory() as tmp:
        catalog = os.path.join(tmp, "catalog.json")
        run = lambda *a: subprocess.run([wintool, "uup", *a], env=env, text=True, capture_output=True, timeout=60)
        r = run("plan", UPDATE, "1", catalog)
        assert r.returncode == 0, r.stderr
        with open(catalog) as f:
            lock = next(iter(json.load(f)["updates"]))
        cache = os.path.join(tmp, "cache")
        os.mkdir(cache)
        r = run("fetch", catalog, lock, cache)
        assert r.returncode == 0, r.stderr[-2000:]
        for item in ITEMS:
            assert os.path.getsize(os.path.join(cache, item["sha256"])) == item["sizeBytes"]
    s.shutdown()
    events = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
    return s.asked, [e for e in events if e.get("phase") == "resolve"], events


def main(wintool):
    if not shutil.which("openssl"):
        return 77
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=test",
                        "-addext", "subjectAltName=DNS:" + HOST], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)

        # The first connection breaks, the second answers slowly. The rest is asked for while files still
        # download, and nobody waits for it.
        asked, waits, events = fetch(wintool, tls, cert, ["drop", 2.4, 0])
        assert [n for _, n in asked] == [128, 128, 12], asked
        assert asked[1][0] == 0 and 100 < asked[2][0] < 128, asked
        assert waits[0]["waited_seconds"] == 0 and waits[0]["attempt"] == 1, waits
        assert [(e["waited_seconds"], e["attempt"]) for e in waits[1:]] == [(1, 2), (2, 2)], waits
        assert all("attempt" not in e for e in events if e.get("phase") == "transfer")

        # Asking ahead fails: no error, the addresses are asked for again when they are needed.
        asked, waits, _ = fetch(wintool, tls, cert, [0, 500, 0])
        assert [n for _, n in asked] == [128, 12, 12] and asked[2][0] == 128, asked
        assert len(waits) == 2, waits

        # Asking ahead is slower than the downloads: the wait for it is reported as well.
        asked, waits, _ = fetch(wintool, tls, cert, [0, 3])
        assert [n for _, n in asked] == [128, 12], asked
        assert waits[-1]["waited_seconds"] >= 1 and waits[-1]["file"] == "p128.cab", waits
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
