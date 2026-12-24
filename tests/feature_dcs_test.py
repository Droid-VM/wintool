#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Enable a feature whose staged files are still compressed (DCS) in WinSxS.

Needs a disk that `wintool build` made from Microsoft's install.wim, never booted, with
TelnetClient disabled: set WINTOOL_TEST_ISO_DISK to it. The disk is copied, not changed.
telnet.exe matters: its short name gives the store file one name only, unlike most.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

SKIP = 77
FILE = "/Windows/System32/telnet.exe"


def run(*cmd, check=True):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and r.returncode:
        raise AssertionError(f"{' '.join(cmd[1:4])}: {r.stderr.strip()}")
    return r


def main():
    wintool, source = sys.argv[1], os.environ.get("WINTOOL_TEST_ISO_DISK")
    if not source:
        print("skipped: WINTOOL_TEST_ISO_DISK is not set")
        return SKIP
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(source))) as tmp:
        disk, out = os.path.join(tmp, "disk"), os.path.join(tmp, "telnet.exe")
        if run("cp", "--reflink=auto", "--sparse=always", source, disk, check=False).returncode:
            shutil.copyfile(source, disk)
        os.chmod(disk, 0o600)

        def state():
            return json.loads(run(wintool, "image", "feature-info", disk, "TelnetClient").stdout)["state"]

        assert state() == "Disabled", "the test disk already has TelnetClient"
        # Disabling keeps the expanded store file: the second round starts from that.
        for _ in range(2):
            run(wintool, "image", "enable-feature", disk, "TelnetClient")
            assert state() == "Enabled"
            run(wintool, "fs", "get", disk, "windows", FILE, out)
            with open(out, "rb") as f:
                assert f.read(2) == b"MZ", "telnet.exe is not expanded"
            os.unlink(out)
            health = json.loads(run(wintool, "image", "scan-health", disk, "--no-write").stdout)
            assert health["state"] == "healthy", health["message"]
            run(wintool, "image", "disable-feature", disk, "TelnetClient")
            assert run(wintool, "fs", "get", disk, "windows", FILE, out, check=False).returncode
            assert state() == "Disabled"
    print("feature_dcs: OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} /path/to/wintool")
    sys.exit(main())
