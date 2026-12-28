#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Changing a GPT keeps what else is in those sectors, never spreads damage from one copy to the
other, and `disk repair-table` puts a damaged copy right. Skipped (77) without sfdisk."""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

MIB = 1 << 20
SIZE = 32 * MIB
CODE = bytes(range(1, 201)) + b"\xee" * 240 + b"\x4d\x3c\x2b\x1a\0\0"  # a boot loader and the signature of the disk


def main(wintool):
    if not shutil.which("sfdisk"):
        print("skipped: no sfdisk")
        return 77

    def call(*args):
        return subprocess.run([wintool, "disk", *map(str, args)], capture_output=True, text=True, env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})

    def ok(*args):
        r = call(*args)
        assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
        return json.loads(r.stdout)

    def content(path):
        with open(path, "rb") as f:
            return f.read()

    def fails(code, disk, *args):
        before = content(disk)
        r = call(*args)
        assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
        e = json.loads(r.stderr.splitlines()[-1])
        assert e["error_code"] == code and content(disk) == before, (args, e)

    with tempfile.TemporaryDirectory(prefix="wintool-table-") as td:
        disk = os.path.join(td, "a.img")

        def make(header="", mbr=b""):
            with open(disk, "wb") as f:
                f.truncate(SIZE)
            subprocess.run(["sfdisk", "-q", disk], check=True, text=True, capture_output=True, input="label: gpt\n" + header +
                           'start=2048, size=8192, type=U, name="one"\nstart=10240, size=16384, type=L, name="two"\n')
            put(0, CODE)
            if mbr:
                put(446, mbr)

        def put(at, data):
            with open(disk, "r+b") as f:
                f.seek(at if at >= 0 else SIZE + at)
                f.write(data)

        def check(names, issues=()):
            out = ok("inspect", disk)
            assert [i["code"] for i in out["issues"]] == list(issues) and [p["name"] for p in out["partitions"]] == names, out
            subprocess.run(["sfdisk", "-q", "--verify", disk], check=True, capture_output=True)
            assert content(disk)[:446] == CODE

        rename = ("part-edit", disk, "--partition", 1, "--label")

        # The code that a BIOS starts stays, and so do a table and a first sector that are not the usual ones.
        make()
        ok(*rename, "new")
        check(["new", "two"])
        ok("part-delete", disk, "--partition", 1)
        check(["two"])
        make("first-lba: 2048\ntable-length: 56\n")
        ok(*rename, "new")
        check(["new", "two"])
        for at in (512, -512):
            head = content(disk)[at:][:92]
            assert struct.unpack_from("<Q", head, 40)[0] == 2048 and struct.unpack_from("<I", head, 80)[0] == 56, at
        # An MBR that lists more than the GPT, for a system that knows none
        hybrid = struct.pack("<BBBBBBBBII", 0x80, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, 2047) + struct.pack("<BBBBBBBBII", 0, 0, 0, 0, 0x83, 0, 0, 0, 10240, 16384)
        make(mbr=hybrid)
        ok(*rename, "new")
        assert content(disk)[446:478] == hybrid

        # Nothing wrong: nothing written.
        make()
        before = content(disk)
        assert ok("repair-table", disk) == {"ok": True, "changed": False, "source": "primary"} and content(disk) == before

        # A damaged table is not changed: what is whole would be lost with it. The name of partition 2, the header, all of it.
        for at, data in ((1024 + 128 + 56, b"X"), (512 + 40, b"\xff"), (512, bytes(512))):
            make()
            before = content(disk)
            put(at, data)
            assert [i["code"] for i in ok("inspect", disk)["issues"]] == ["gpt_damaged"], at
            fails("disk_damaged", disk, *rename, "new")
            fails("disk_damaged", disk, "part-delete", disk, "--partition", 1)
            out = ok("repair-table", disk)
            assert out["changed"] and out["source"] == "backup", out
            check(["one", "two"])
            assert content(disk)[512:512 + 92] == before[512:512 + 92] and content(disk)[1024:34 * 512] == before[1024:34 * 512]
        make()
        put(-512, b"\0" * 512)
        assert ok("repair-table", disk)["source"] == "primary"
        check(["one", "two"])
        put(512 + 40, b"\xff")
        put(-512 + 40, b"\xff")
        fails("disk_damaged", disk, "repair-table", disk)

        # The file got another size.
        for size in (SIZE + 4 * MIB, SIZE - 4 * MIB):
            make()
            os.truncate(disk, size)
            assert ok("repair-table", disk)["source"] == "primary"
            check(["one", "two"])
        make()
        os.truncate(disk, 13 * MIB)
        fails("disk_damaged", disk, "repair-table", disk)

        # A new table is new.
        make()
        ok("init-table", disk, "gpt")
        assert content(disk)[:446] == bytes(446) and ok("inspect", disk)["issues"] == []
        end = content(disk)[-512:]
        assert end[:8] == b"EFI PART"
        ok("init-table", disk, "mbr")
        assert content(disk)[-512:] == bytes(512)
        # A copy that is left at the end of a disk with an MBR, or with one file system and no table, is no table to go back to.
        put(-512, end)
        fails("disk_layout_unsupported", disk, "repair-table", disk)
        if shutil.which("mke2fs"):
            make()
            put(0, bytes(4096))
            subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", disk, "30M"], check=True, capture_output=True)
            assert content(disk)[-512:][:8] == b"EFI PART"
            fails("disk_layout_unsupported", disk, "repair-table", disk)
    print("partition table: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
