#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The root directory of a Windows partition is hidden and system whatever the image
says of it: without "system", chkdsk finds file record 5 incorrect. Skipped (77)
without wimlib-imagex."""

import os
import shutil
import subprocess
import sys
import tempfile

HIDDEN_SYSTEM = 6


def run(*cmd):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    assert r.returncode == 0, (cmd, r.returncode, r.stdout[-500:], r.stderr[-500:])
    return r.stdout


def number(data, at, size):
    return int.from_bytes(data[at:at + size], "little")


def root_attributes(disk, sector):
    """The attributes in the standard information of file record 5."""
    with open(disk, "rb") as f:
        f.seek(2 * sector)
        table = f.read(128 * 128)
        for entry in range(0, len(table), 128):
            start = number(table, entry + 32, 8) * sector
            f.seek(start)
            boot = f.read(512)
            if start and boot[3:7] == b"NTFS":
                break
        else:
            raise AssertionError("no NTFS partition")
        cluster = number(boot, 11, 2) * boot[13]
        size = boot[64] * cluster if boot[64] < 128 else 1 << (256 - boot[64])
        f.seek(start + number(boot, 48, 8) * cluster + 5 * size)
        record = f.read(size)
    first = number(record, 20, 2)
    assert record[:4] == b"FILE" and number(record, first, 4) == 0x10
    return number(record, first + number(record, first + 20, 2) + 32, 4)


def main():
    wintool = sys.argv[1]
    if not shutil.which("wimlib-imagex"):
        print("skipped: no wimlib-imagex")
        return 77
    with tempfile.TemporaryDirectory() as tmp:
        tree, wim = os.path.join(tmp, "tree"), os.path.join(tmp, "a.wim")
        os.makedirs(os.path.join(tree, "Windows/System32"))
        with open(os.path.join(tree, "Windows/System32/a.txt"), "w") as f:
            f.write("a")
        run("wimlib-imagex", "capture", tree, wim, "Test", "--compress=none")
        run("wimlib-imagex", "info", wim, "1", "--image-property", "WINDOWS/ARCH=12")
        for sector in (512, 4096):
            disk = os.path.join(tmp, f"{sector}.raw")
            run(wintool, "build", wim, "--output", disk, "--format", "raw", "--data-only",
                "--sector-size", sector, "--size-mib", 512)
            got = root_attributes(disk, sector)
            assert got & HIDDEN_SYSTEM == HIDDEN_SYSTEM, (sector, hex(got))
    print("root attributes: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
