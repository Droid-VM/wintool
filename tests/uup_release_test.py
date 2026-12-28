#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""What a release calls itself is read from the registry inside one of its images, and
only the parts of the image that this takes are fetched."""

import hashlib
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile

import uup_links_test as links
from boot_diag_disks_test import make_minimal_hive

FILES = {}  # number in the address: (name, bytes)
SENT = []  # (first, last) of every range


class Handler(links.Handler):
    def do_GET(self):
        if self.path.startswith("/file/"):
            data = FILES[int(self.path[6:])][1]
            first, last = map(int, self.headers["Range"].split("=")[1].split("-"))
            SENT.append((first, last))
            self.send_response(206)
            self.send_header("Content-Range", "bytes %d-%d/%d" % (first, last, len(data)))
            self.send_header("Content-Length", str(last + 1 - first))
            self.end_headers()
            return self.wfile.write(data[first:last + 1])
        if "/files" in self.path:
            items = [{"id": "%040x" % (n + 1), "name": name, "sizeBytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()} for n, (name, data) in FILES.items()]
            return self.reply(200, {"items": items, "total": len(items), "nextCursor": None})
        return super().do_GET()


def run(*argv, **more):
    r = subprocess.run(argv, text=True, capture_output=True, timeout=60, **more)
    assert r.returncode == 0, (argv, r.stdout[-500:], r.stderr[-1500:])
    return r


def make_image(tmp, name, kind, build, version):
    """An .esd as Microsoft's: setup media first, then Windows with files around its registry."""
    media, tree = os.path.join(tmp, name + ".media"), os.path.join(tmp, name + ".tree")
    config = os.path.join(tree, "Windows/System32/config")
    os.makedirs(media)
    os.makedirs(config)
    with open(os.path.join(media, "setup.bin"), "wb") as f:
        f.write(os.urandom(600000))
    hive = os.path.join(config, "SOFTWARE")
    with open(hive, "wb") as f:
        f.write(make_minimal_hive())
    script = ["cd \\", "add Microsoft", "cd Microsoft", "add Windows NT", "cd Windows NT", "add CurrentVersion",
              "cd CurrentVersion", "setval 2", "CurrentBuildNumber", "string:" + build, "DisplayVersion", "string:" + version,
              "commit"]
    run("hivexsh", "-w", hive, input="\n".join(script) + "\n")
    out = os.path.join(tmp, name)
    solid = ("--solid", "--solid-compress=LZX:20", "--solid-chunk-size=64K")
    run("wimlib-imagex", "capture", media, out, "Windows Setup Media", *solid)
    run("wimlib-imagex", "append", tree, out, "Windows 11 Pro", *solid)
    run("wimlib-imagex", "info", out, "2", "--image-property", "WINDOWS/INSTALLATIONTYPE=" + kind)
    with open(out, "rb") as f:
        return f.read()


def make_update(tmp, name, versions):
    """A cumulative .msu: a WIM that holds the WIM with the manifests, all stored as they are."""
    outer, inner = os.path.join(tmp, name + ".outer"), os.path.join(tmp, name + ".inner")
    os.makedirs(outer)
    os.makedirs(inner)
    for n in range(300):
        with open(os.path.join(inner, "arm64_filler-%d_31bf3856ad364e35_10.0.26100.1_none_0.manifest" % n), "wb") as f:
            f.write(os.urandom(3000))
    for version, said in versions.items():
        manifest = os.path.join(inner, "arm64_microsoft-product-data-displayversion_31bf3856ad364e35_%s_none_0.manifest" % version)
        with open(manifest, "w") as f:
            f.write('<?xml version="1.0"?><assembly xmlns="urn:schemas-microsoft-com:asm.v3"><registryKeys>'
                    '<registryKey keyName="HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion">'
                    '<registryValue name="DisplayVersion" valueType="REG_SZ" value="%s"/></registryKey></registryKeys></assembly>' % said)
    run("wimlib-imagex", "capture", inner, os.path.join(outer, "Windows11.0-KB1-arm64.wim"), "--compress=none")
    with open(os.path.join(outer, "DesktopDeployment.cab"), "wb") as f:
        f.write(os.urandom(200000))
    out = os.path.join(tmp, name)
    run("wimlib-imagex", "capture", outer, out, "--compress=none")
    with open(out, "rb") as f:
        return f.read()


def main(wintool):
    if not all(shutil.which(t) for t in ("openssl", "wimlib-imagex", "hivexsh")):
        return 77
    links.Handler = Handler
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
            "-out", cert, "-days", "2", "-subj", "/CN=test", "-addext", "subjectAltName=DNS:" + links.HOST)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)

        def release(files, answers=(0,)):
            FILES.clear()
            FILES.update(enumerate(files))
            SENT.clear()
            s = links.Service(tls, answers)
            env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "all_proxy", "no_proxy")}
            base = "http://127.0.0.1:%d" % s.server_address[1]
            env.update(WINTOOL_UUP_API=base + "/v1", https_proxy=base, SSL_CERT_FILE=cert, WINTOOL_JSON_ERRORS="1")
            r = subprocess.run([wintool, "uup", "release", links.UPDATE, "1"], env=env, text=True, capture_output=True,
                               timeout=60)
            s.shutdown()
            return r

        image = make_image(tmp, "professional_en-us.esd", "Client", "26100", "26H1")
        # Files that only look like an edition's image must not be taken for one.
        others = [("Microsoft-Windows-Foo_en-us.esd", b"x"), ("professional_en-us.cab", b"x"), ("foo.esd", b"x"),
                  ("core_zh-cn.esd", image + bytes(100))]
        r = release(others + [("professional_en-us.esd", image)])
        assert r.returncode == 0, r.stderr[-1500:]
        out = json.loads(r.stdout)
        assert out["displayVersion"] == "26H1" and out["imageBuild"] == "26100" and out["product"] == "Windows 11 Pro", out
        assert out["image"] == "professional_en-us.esd", out
        # The setup media lies in another part of the file and stays there.
        assert out["fetchedBytes"] == sum(b + 1 - a for a, b in SENT) < len(image) - 500000, (out, SENT, len(image))

        # An enablement package made build 26100 out of another one. The cumulative update names it ...
        old = [("professional_en-us.esd", make_image(tmp, "old.esd", "Client", "26000", "24H2")), ("SSU-1.msu", b"x" * 300)]
        msu = make_update(tmp, "a.msu", {"10.0.26000.9": "24H2", "10.26100.26000.9": "25H2", "10.26300.26000.9": "26H2"})
        r = release(old + [("Windows11.0-KB1-arm64.msu", msu), ("Windows11.0-KB2-arm64.msu", b"x" * 300)], (0, 0))
        assert r.returncode == 0, r.stderr[-1500:]
        out = json.loads(r.stdout)
        assert (out["displayVersion"], out["imageBuild"], out["build"]) == ("25H2", "26000", "26100.1"), out
        assert out["fetchedBytes"] == sum(b + 1 - a for a, b in SENT) < len(old[0][1]) + len(msu) - 1200000, out
        # ... or leaves the name as it is ...
        msu = make_update(tmp, "b.msu", {"10.0.26000.9": "24H2"})
        r = release(old + [("Windows11.0-KB1-arm64.msu", msu)], (0, 0))
        assert r.returncode == 0 and json.loads(r.stdout)["displayVersion"] == "24H2", (r.stdout, r.stderr[-1500:])
        # ... and without that update nobody knows.
        r = release(old)
        assert r.returncode == 0 and "displayVersion" not in json.loads(r.stdout), (r.stdout, r.stderr[-1500:])

        r = release(others[:3])
        assert r.returncode == 1 and json.loads(r.stderr.splitlines()[-1])["error_code"] == "image_not_found", r.stderr
        r = release([("professional_en-us.esd", bytes(4096))])
        assert r.returncode == 1 and "not a Windows image" in r.stderr, r.stderr
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
