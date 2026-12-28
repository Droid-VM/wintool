#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""wintool and a busy UUP catalog service: it waits as long as the service asks,
gives up when that is unreasonable, and can be cancelled while it waits."""

import fcntl
import http.server
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time


# Neither sorted nor known to wintool: it hands on what the catalog says.
OPTIONS = {"families": [{"id": "windows11", "name": "Windows 11", "versions": [
    {"id": "26h1-canary", "name": "26H1 (28020)", "query": "28020", "count": 2, "architectures": ["arm64"],
     "latestBuild": "28020.2207", "latestBuilds": {"arm64": "28020.2207"}, "new": True},
    {"id": "25h2", "name": "25H2 (26200)", "query": "26200", "count": 1, "architectures": [],
     "latestBuild": "26200.1", "latestBuilds": {}}]}],
    "channels": [{"id": "canary"}, {"id": "retail"}], "architectures": ["arm64", "amd64"]}
UPDATE = {"id": "11111111-2222-3333-4444-555555555555", "revision": 1, "build": "28020.2207", "architecture": "arm64",
          "title": "Windows 11 Insider Preview Feature Update (28020.2207)"}


class Service(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, script, items=()):
        super().__init__(("127.0.0.1", 0), Handler)
        self.items = list(items)
        self.script = list(script)  # (status, Retry-After) per request; the last one repeats
        self.asked = 0
        self.first = threading.Event()
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d/v1" % self.server_address[1]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        s = self.server
        status, wait = s.script[min(s.asked, len(s.script) - 1)]
        s.asked += 1
        body = {"items": s.items, "total": len(s.items), "nextCursor": None}
        if self.path == "/v1/options":
            body = OPTIONS
        if status != 200:
            body = {"error": {"code": "user_rate_limited", "message": "busy"}}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if wait is not None:
            self.send_header("Retry-After", str(wait))
        self.end_headers()
        self.wfile.write(data)
        s.first.set()

    def log_message(self, *_):
        pass


def updates(wintool, script, command="updates", items=()):
    s = Service(script, items)
    start = time.monotonic()
    r = subprocess.run([wintool, "uup", command],
                       env={**os.environ, "WINTOOL_UUP_API": s.url, "WINTOOL_JSON_ERRORS": "1"},
                       text=True, capture_output=True, timeout=60)
    s.shutdown()
    return r, s.asked, time.monotonic() - start


def error(r, code, **details):
    e = json.loads(r.stderr.splitlines()[-1])
    assert r.returncode == 1 and e["error_code"] == code, (r.returncode, e)
    assert all(e["details"].get(k) == v for k, v in details.items()), e
    return e


def planning(wintool, tmp, url, *more):
    return subprocess.run([wintool, "uup", "servicing-plan", "--cache-dir", tmp, "--language", "zh-cn", "--edition",
                           "professional", *more], text=True, capture_output=True, timeout=60,
                          env={**os.environ, "WINTOOL_UUP_API": url, "WINTOOL_JSON_ERRORS": "1"})


def main(wintool):
    # Another client's request can keep the service busy for several rounds.
    r, asked, took = updates(wintool, [(429, 1)] * 4 + [(200, None)])
    assert r.returncode == 0 and asked == 5, (r.returncode, asked, r.stderr)
    assert took >= 4, took
    # A wait of an hour is reported at once instead of being sat out or ignored.
    r, asked, took = updates(wintool, [(429, 3600)])
    assert r.returncode == 1 and asked == 1 and took < 5, (r.returncode, asked, took)
    assert "user_rate_limited" in r.stderr and "3600" in r.stderr, r.stderr
    error(r, "service_busy", retry_after=3600, service_code="user_rate_limited")
    # The catalog's own names and order.
    r, _, _ = updates(wintool, [(200, None)], "options")
    assert r.returncode == 0 and json.loads(r.stdout) == OPTIONS, (r.stdout, r.stderr)
    r, _, _ = updates(wintool, [(500, None)], "options")
    error(r, "service_failed", status=500)
    named = {**UPDATE, "displayVersion": "Windows 11 26H1"}
    r, _, _ = updates(wintool, [(200, None)], items=[UPDATE, named])
    assert r.returncode == 0 and json.loads(r.stdout)["items"] == [UPDATE, named], (r.stdout, r.stderr)
    # Other errors are not retried.
    r, asked, _ = updates(wintool, [(500, None)])
    assert r.returncode == 1 and asked == 1, (r.returncode, asked)
    error(r, "service_failed", status=500, service_code="user_rate_limited")
    # No service at all, an empty catalog, and a cache in use.
    with tempfile.TemporaryDirectory() as tmp:
        s = Service([(200, None)])
        e = error(planning(wintool, tmp, s.url, "--architecture", "amd64", "--catalog-build", "26100.1"),
                  "update_not_found", architecture="amd64", build="26100.1")
        assert "26100.1" in e["error"], e
        lock = os.open(tmp, os.O_RDONLY)
        fcntl.flock(lock, fcntl.LOCK_EX)
        error(planning(wintool, tmp, s.url), "cache_busy", path=tmp)
        os.close(lock)
        s.shutdown()
        s.server_close()
        e = error(planning(wintool, tmp, s.url), "network_unreachable", host=s.url.split("/")[2])
        assert e["details"]["reason"] and e["details"]["host"] in e["error"], e
        error(planning(wintool, tmp, "https://name.invalid/v1"), "network_unreachable", host="name.invalid")
        error(planning(wintool, os.path.join(tmp, "none"), s.url, "--offline"), "file_unreadable")
    # Cancelling a build that is waiting for the service.
    s = Service([(429, 30)])
    with tempfile.TemporaryDirectory() as tmp:
        p = subprocess.Popen([wintool, "uup", "build", "--cache-dir", tmp, "--language", "zh-CN", "--edition",
                              "professional", "--output", os.path.join(tmp, "x.qcow2")], text=True,
                             env={**os.environ, "WINTOOL_UUP_API": s.url}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert s.first.wait(20), "the build did not ask the service"
        start = time.monotonic()
        p.send_signal(signal.SIGTERM)
        out, err = p.communicate(timeout=20)
        took = time.monotonic() - start
        assert took < 3, took
        last = json.loads(out.splitlines()[-1])
        assert last["phase"] == "error" and last["error_code"] == "cancelled", (p.returncode, out, err)
        assert p.returncode == 130, p.returncode
    s.shutdown()


if __name__ == "__main__":
    main(sys.argv[1])
