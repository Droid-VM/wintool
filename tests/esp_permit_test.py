#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""WINTOOL_ESP_PERMIT_FD: a build into partitions asks before it first writes the EFI system partition,
and without a yes not one byte of it changes. Needs root, loop devices and wimlib-imagex; skipped (77) without."""

import hashlib
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile

from boot_diag_disks_test import make_minimal_hive, make_pe_stub

MIB = 1 << 20
ESP_AT, ESP, WIN_AT, WIN = 1, 100, 101, 5000  # MiB; the Windows partition only has to be large, not full
BASIC = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


def sh(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, **kw).stdout


def digest(device):
    h = hashlib.sha256()
    with open(device, "rb") as f:
        while data := f.read(MIB):
            h.update(data)
    return h.hexdigest()


def build(wintool, args, answer):
    """answer: what to do when asked: bytes to send, None to close, or a signal. None of it without a question."""
    r, w = os.pipe()
    env = {**os.environ, "WINTOOL_ESP_PERMIT_FD": str(r)}
    p = subprocess.Popen([wintool, "build", *args], env=env, pass_fds=[r], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(r)
    events, asked, rest = [], False, b""
    while True:
        if not select.select([p.stdout], [], [], 120)[0]:
            p.kill()
            raise AssertionError(f"no progress for two minutes after {events[-2:]}")
        data = os.read(p.stdout.fileno(), 65536)
        if not data:
            break
        *lines, rest = (rest + data).split(b"\n")
        for line in filter(None, lines):
            events.append(json.loads(line))
            if events[-1].get("phase") == "esp_permit":
                assert not asked, "asked twice"
                asked = True
                if isinstance(answer, signal.Signals):
                    p.send_signal(answer)
                elif answer is not None:
                    os.write(w, answer)
                else:
                    os.close(w)
    if answer is not None:
        os.close(w)
    err = p.stderr.read().decode()
    return p.wait(), [e.get("phase") for e in events], events[-1], err


def main(wintool):
    if os.geteuid() or not shutil.which("wimlib-imagex") or \
            subprocess.run(["losetup", "-f"], capture_output=True).returncode:
        return 77
    with tempfile.TemporaryDirectory(prefix="wintool-permit-", dir=os.environ.get("WINTOOL_TEST_DIR")) as tmp:
        tree, wim, image = (os.path.join(tmp, n) for n in ("tree", "install.wim", "disk.img"))
        for name, data in (("Windows/Boot/EFI/bootmgfw.efi", make_pe_stub()), ("Windows/System32/winload.efi", make_pe_stub()),
                           ("Windows/System32/config/BCD-Template", make_minimal_hive()),
                           ("Windows/Boot/Fonts/a.ttf", b"font"), ("Windows/Boot/Resources/bootres.dll", make_pe_stub())):
            path = os.path.join(tree, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
        sh("wimlib-imagex", "capture", tree, wim, "Test", "--compress=none")
        sh("wimlib-imagex", "info", wim, "1", "--image-property", "WINDOWS/ARCH=12")
        with open(image, "wb") as f:
            f.truncate((WIN_AT + WIN + 1) * MIB)
        sh("sfdisk", "-q", image, input="label: gpt\nstart=%dMiB, size=%dMiB, type=U\nstart=%dMiB, size=%dMiB, type=%s\n" % (
            ESP_AT, ESP, WIN_AT, WIN, BASIC))
        loop = sh("losetup", "-f", "--show", "-P", image).strip()
        try:
            sh("udevadm", "settle")
            esp, win = loop + "p1", loop + "p2"
            sh("mkfs.vfat", "-F", "32", esp)
            before = digest(esp)
            for more in ((), ("--format-esp",)):
                args = (wim, "--esp", esp, "--windows", win, *more)
                # A no, the end of the pipe, and a cancel while it waits
                for answer in (b"0", None, signal.SIGTERM):
                    code, phases, last, err = build(wintool, args, answer)
                    assert code == 130 and last["error_code"] == "cancelled", (answer, code, last, err)
                    assert last["details"]["touched"] == "windows", (answer, last)
                    assert phases.count("esp_permit") == 1 and "configure_boot" not in phases, (answer, phases)
                    assert digest(esp) == before, f"{answer}: the EFI system partition changed"
                # A yes: goes on to write it. This little image cannot become a whole Windows, so how it ends is not the point.
                code, phases, last, err = build(wintool, args, b"1")
                assert phases.index("esp_permit") + 1 == phases.index("configure_boot"), phases
                if more:
                    assert digest(esp) != before, (code, last, err)
                sh("mkfs.vfat", "-F", "32", esp)
                before = digest(esp)
            # Nobody asked for the question
            r = subprocess.run([wintool, "build", *args], capture_output=True, text=True,
                               env={k: v for k, v in os.environ.items() if k != "WINTOOL_ESP_PERMIT_FD"})
            assert "configure_boot" in r.stdout and "esp_permit" not in r.stdout, r
        finally:
            sh("losetup", "-d", loop)
    print("esp_permit_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(os.path.abspath(sys.argv[1])))
