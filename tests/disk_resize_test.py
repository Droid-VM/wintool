#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""wintool disk resize: the file, its last partition and the file system get the new size
together, the files stay, --progress never goes back, and what cannot be done changes
nothing. Skipped (77) without the programs that make the disk."""

import json
import os
import shutil
import subprocess
import sys
import tempfile

from boot_diag_disks_test import run, sha256_file, write_slice_fs

BASIC = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
MIB = 1 << 20
WIN, SIZE, SMALL, LARGE = 66, 160, 110, 220  # MiB; small, as the folder may be in memory


def main(wintool):
    if not all(shutil.which(t) for t in ("sfdisk", "mkfs.vfat", "mkfs.ntfs", "qemu-img")):
        print("skipped: a program that makes disks is missing")
        return 77

    def call(*args):
        return subprocess.run([wintool, *map(str, args)], capture_output=True, text=True, env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})

    def ok(*args):
        r = call(*args)
        assert r.returncode == 0, (args, r.returncode, r.stdout[-900:], r.stderr[-900:])
        return [json.loads(line) for line in r.stdout.splitlines()]

    def fails(code, disk, *args):
        before = sha256_file(disk)
        r = call(*args)
        assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr[-900:])
        e = json.loads(r.stderr.splitlines()[-1])
        assert e["error_code"] == code and sha256_file(disk) == before, (args, e)

    with tempfile.TemporaryDirectory(prefix="wintool-resize-") as td:
        path = lambda name: os.path.join(td, name)
        disk = path("a.img")
        with open(disk, "wb") as f:
            f.truncate(SIZE * MIB)
        run(["sfdisk", "-q", disk], input_text="label: gpt\nstart=2048, size=131072, type=U\nstart=%d, size=%d, type=%s\n" % (
            WIN * 2048, (SIZE - WIN - 1) * 2048, BASIC))
        write_slice_fs(disk, MIB, 64 * MIB, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, WIN * MIB, (SIZE - WIN - 1) * MIB, ["mkfs.ntfs", "-Q", "-F", "-L", "System"])
        # Files that lie far behind, as the first one takes the room before them and goes away again.
        for name, size in (("big", 60), ("kept1", 6), ("kept2", 6)):
            with open(path(name), "wb") as f:
                f.write(os.urandom(MIB) * size)
            ok("fs", "put", disk, "windows", path(name), "/" + name)
        ok("fs", "rm", disk, "windows", "/big")

        def check(file, size):
            [out] = ok("disk", "inspect", file)
            win = out["partitions"][1]
            assert out["virtual_size"] == size * MIB and not [i for i in out["issues"] if i["code"].startswith("gpt")], out
            assert 0 <= size * MIB - (win["start"] + win["size"]) <= 2 * MIB and win["needs_check"] and win["label"] == "System", out
            for name in ("kept1", "kept2"):
                ok("fs", "get", file, "windows", "/" + name, path("back"))
                assert sha256_file(path("back")) == sha256_file(path(name)), (file, name)
                os.unlink(path("back"))

        def told(lines):
            """The phases in their order; no number goes back within one."""
            *events, last = lines
            assert last["phase"] == "complete" and last["result"]["ok"], last
            phases = []
            for e in events:
                if not phases or phases[-1][0] != e["phase"]:
                    phases.append([e["phase"], 0, 0])
                assert e["done"] >= phases[-1][1] and e["done"] <= e["total"], (phases, e)
                phases[-1][1:] = e["done"], e["total"]
            return phases

        run(["qemu-img", "convert", "-O", "vhdx", disk, path("a.vhdx")])
        for kind in ("img", "vhdx"):
            small, large = path("small." + kind), path("large." + kind)
            shutil.copyfile(path("a." + kind), small)
            shutil.copyfile(path("a." + kind), large)

            phases = told(ok("disk", "resize", small, "--bytes", SMALL * MIB, "--progress"))
            assert [p[0] for p in phases] == ["check_file_system", "move_files", "write_file_system", "shrink_disk"], phases
            assert phases[0][1:] == phases[1][1:] == [10000, 10000], phases
            check(small, SMALL)
            assert os.path.getsize(small) == SMALL * MIB if kind == "img" else os.path.getsize(small) <= os.path.getsize(path("a.vhdx"))
            fails("ntfs_journal_open", small, "disk", "resize", small, "--bytes", LARGE * MIB)  # Windows has to look at it first
            os.unlink(small)

            [out] = ok("disk", "resize", large, "--bytes", LARGE * MIB)
            assert out["ok"] and (out["oldDiskBytes"], out["newDiskBytes"]) == (SIZE * MIB, LARGE * MIB), out
            check(large, LARGE)
            os.unlink(large)

            for size in (70 * MIB, SIZE * MIB, LARGE * MIB + 512):
                fails("resize_out_of_range", path("a." + kind), "disk", "resize", path("a." + kind), "--bytes", size)

        # The commands for the partition alone tell the same.
        phases = told(ok("disk", "shrink-partition", disk, "--partition", 2, "--target-disk-bytes", SMALL * MIB, "--progress"))
        assert [p[0] for p in phases] == ["check_file_system", "move_files", "write_file_system"], phases
        os.unlink(disk)

        # A file system without a partition table is not cut off, and neither is what is not known. Only the disk gets larger.
        whole = path("whole.img")
        for make in (["mkfs.ntfs", "-Q", "-F"], ["mkfs.vfat", "-F", "32"], ["mke2fs", "-q", "-t", "ext4", "-F"], None):
            with open(whole, "wb") as f:
                f.write(b"" if make else b"something")
                f.truncate(64 * MIB)
            if make:
                run([*make, whole])
            fails("resize_out_of_range", whole, "disk", "resize", whole, "--bytes", 40 * MIB)
            [plan] = ok("disk", "resize-plan", whole)
            assert plan["partitions"] == [] and not plan["isBlank"] and not plan["canSafeShrink"], (make, plan)
            assert plan["cut"]["loses"] == ("filesystem" if make else "unknown") and "min" not in plan["cut"], (make, plan)
            [out] = ok("disk", "inspect", whole, "--resize")
            assert not out["resize"]["can_shrink"] and "min_size" not in out["resize"], (make, out)
            head = open(whole, "rb").read()
            ok("disk", "resize", whole, "--bytes", 80 * MIB)
            assert open(whole, "rb").read() == head + bytes(16 * MIB), make
        # Nothing on it
        with open(whole, "wb") as f:
            f.truncate(64 * MIB)
        ok("disk", "resize", whole, "--bytes", 40 * MIB)
        assert os.path.getsize(whole) == 40 * MIB
        os.unlink(whole)

        # What a disk loses with its end, whatever file it is in.
        def cut(change=None, label=None):
            with open(whole, "wb") as f:
                f.truncate(64 * MIB)
            if label:
                run(["sfdisk", "-q", whole], input_text=label)
            if change:
                with open(whole, "r+b") as f:
                    f.seek(change[0])
                    f.write(change[1])
            plans = [ok("disk", "resize-plan", whole)[0]]
            for kind in ("vhdx", "qcow2"):
                run(["qemu-img", "convert", "-O", kind, whole, path("cut." + kind)])
                plans += ok("disk", "resize-plan", path("cut." + kind))
            assert plans[0]["cut"] == plans[1]["cut"] == plans[2]["cut"], plans
            assert len({p["isBlank"] for p in plans}) == 1, plans
            return plans[0]["cut"], plans[0]["isBlank"]

        nothing = lambda least: {"loses": "none", "min": least * MIB}
        assert cut() == (nothing(1), True)
        # Zeros that are written are zeros too.
        assert cut((20 * MIB, bytes(4 * MIB))) == (nothing(1), True)
        for at in (4096, 200 << 10, 40 * MIB, 64 * MIB - 1):
            assert cut((at, b"x")) == ({"loses": "unknown"}, False), at
        for kind in ("gpt", "dos"):
            assert cut(label="label: %s\n" % kind)[1], kind
            # 16 MiB from the second one on; behind it a GPT has its copy.
            table = "label: %s\nstart=2048, size=32768\n" % kind
            assert cut(label=table) == (nothing(18 if kind == "gpt" else 17), False), kind
            assert cut((40 * MIB, b"x"), table) == (nothing(18 if kind == "gpt" else 17), False), kind
        # A GPT with one good copy only, that at the end.
        table = "label: gpt\nstart=2048, size=32768\n"
        for change in ((512 + 40, b"\xff"), (512, bytes(512)), (512, b"\xff" * 512)):
            assert cut(change, table) == ({"loses": "table"}, False), change
        assert cut((0, bytes(MIB)), table) == ({"loses": "unknown"}, False)
        os.unlink(whole)

        run(["qemu-img", "convert", "-O", "qcow2", path("a.vhdx"), path("a.qcow2")])
        fails("disk_format_unsupported", path("a.qcow2"), "disk", "resize", path("a.qcow2"), "--bytes", LARGE * MIB)
        ok("disk", "snapshot", path("a.vhdx"), path("s.vhdx"))
        fails("disk_format_unsupported", path("a.vhdx"), "disk", "resize", path("a.vhdx"), "--bytes", LARGE * MIB)
    print("disk resize: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
