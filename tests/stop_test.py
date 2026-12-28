#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SIGTERM while a command writes a disk: it stops where the file systems are whole and says so,
or it finishes, with the programs that it started. Skipped (77) without the programs that make
the disk."""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile

from boot_diag_disks_test import run, sha256_file, write_slice_fs

BASIC = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
MIB = 1 << 20
WIN, SIZE = 66, 200  # MiB


def main(wintool):
    if not all(shutil.which(t) for t in ("sfdisk", "mkfs.vfat", "mkfs.ntfs", "mke2fs", "ntfsfix")):
        print("skipped: a program that makes disks is missing")
        return 77

    def ok(*args):
        r = subprocess.run([wintool, *map(str, args)], capture_output=True, text=True)
        assert r.returncode == 0, (args, r.returncode, r.stdout[-900:], r.stderr[-900:])
        return json.loads(r.stdout.splitlines()[-1])

    def stopped(*args):
        """Runs it, and ends it as soon as it writes: from then on it holds the signal back."""
        p = subprocess.Popen([wintool, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env={**os.environ, "WINTOOL_JSON_ERRORS": "1"}, start_new_session=True)
        held = 0
        while p.poll() is None and not held:
            with open(f"/proc/{p.pid}/status") as f:
                held = next(int(line.split()[1], 16) for line in f if line.startswith("SigBlk")) >> (signal.SIGTERM - 1) & 1
        assert held, "it ended without holding the signal back"
        os.killpg(p.pid, signal.SIGTERM)  # its children as well, as the daemon does
        out, err = p.communicate(timeout=120)
        return p.returncode, out, err

    with tempfile.TemporaryDirectory(prefix="wintool-stop-") as td:
        path = lambda name: os.path.join(td, name)
        disk = path("a.img")
        with open(disk, "wb") as f:
            f.truncate(SIZE * MIB)
        run(["sfdisk", "-q", disk], input_text="label: gpt\nstart=2048, size=131072, type=U\nstart=%d, size=%d, type=%s\n" % (
            WIN * 2048, (SIZE - WIN - 1) * 2048, BASIC))
        write_slice_fs(disk, MIB, 64 * MIB, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, WIN * MIB, (SIZE - WIN - 1) * MIB, ["mkfs.ntfs", "-Q", "-F", "-L", "System"])
        for name, size in (("gone", 90), ("kept", 6)):
            with open(path(name), "wb") as f:
                f.write(os.urandom(MIB) * size)
            ok("fs", "put", disk, "windows", path(name), "/" + name)
        ok("fs", "rm", disk, "windows", "/gone")

        def check():
            out = ok("disk", "inspect", disk)
            assert out["issues"] == [], out
            ok("fs", "get", disk, "windows", "/kept", path("back"))
            assert sha256_file(path("back")) == sha256_file(path("kept"))
            with open(disk, "rb") as src, open(path("ntfs"), "wb") as dst:
                src.seek(WIN * MIB)
                shutil.copyfileobj(src, dst)
                dst.truncate((SIZE - WIN - 1) * MIB)
            run(["ntfsfix", "-n", path("ntfs")])
            os.unlink(path("ntfs"))

        # In the middle of long work
        code, out, err = stopped("disk", "zero-free", disk)
        assert code == 130 and json.loads(err.splitlines()[-1])["error_code"] == "cancelled", (code, out, err)
        check()
        left = ok("disk", "zero-free", disk)
        assert left["bytesZeroed"] > 30 * MIB, left  # it had stopped long before the end
        check()

        # What cannot stop half way is finished, and that is no error. mke2fs is a program of its own.
        code, out, err = stopped("disk", "part-format", disk, "--partition", 1, "--fs", "ext4")
        assert code == 0, (code, out, err)
        assert ok("disk", "inspect", disk)["partitions"][0]["fs"] == "ext4"
        with open(disk, "rb") as src, open(path("ext4"), "wb") as dst:
            src.seek(MIB)
            dst.write(src.read(64 * MIB))
        run(["e2fsck", "-fn", path("ext4")])
        code, out, err = stopped("fs", "put", disk, "windows", path("kept"), "/second")
        assert code == 0, (code, out, err)
        ok("fs", "get", disk, "windows", "/second", path("back"))
        assert sha256_file(path("back")) == sha256_file(path("kept"))
        check()
    print("stop: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
