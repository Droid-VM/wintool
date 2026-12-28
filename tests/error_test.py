#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""What went wrong, for people and for programs: every failure here is made with
a real file, and has the code, the values and a sentence that names them."""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

MIB = 1 << 20
wintool = ""


def run(args, json_errors=True):
    env = dict(os.environ)
    env.pop("WINTOOL_JSON_ERRORS", None)
    env["LC_ALL"] = "C"  # the system's reasons are compared in English
    if json_errors:
        env["WINTOOL_JSON_ERRORS"] = "1"
    return subprocess.run([wintool, *map(str, args)], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def fails(code, *args, says=(), **details):
    """The command fails with this code, at least these details, and a sentence with these words."""
    r = run(args)
    assert r.returncode not in (0, 2) and r.returncode > 0, (args, r.returncode, r.stdout, r.stderr)
    lines = r.stderr.splitlines()
    e = json.loads(lines[-1])
    assert e["phase"] == "error" and e["error_code"] == code, (args, e)
    for name, value in details.items():
        assert e["details"].get(name) == value, (args, name, e)
    for word in says:
        assert str(word) in e["error"], (args, word, e)
    assert "wintool: " + e["error"] in lines[-2:], (args, lines)
    # Without the variable the same text, and no JSON.
    plain = run(args, json_errors=False)
    assert plain.returncode == r.returncode and plain.stderr.splitlines() == lines[:-1], (args, plain.stderr)
    return e


def sparse(path, size):
    with open(path, "wb") as f:
        f.truncate(size)
    return path


def patched(source, path, *changes):
    shutil.copyfile(source, path)
    with open(path, "r+b") as f:
        for at, data in changes:
            f.seek(at, os.SEEK_END if at < 0 else os.SEEK_SET)
            f.write(data)
    return path


def arguments(tmp):
    src = os.path.join(tmp, "none.wim")
    fails("argument_missing", "plan", name="SOURCE")
    fails("argument_missing", "plan", src, "--size-mib", name="--size-mib")
    fails("argument_unknown", "plan", src, "--sise-mib", "4096", name="--sise-mib")
    for bad in ("12x", "", "-1", "511", "262145", "99999999999999999999"):
        fails("argument_invalid", "plan", src, "--size-mib", bad, name="--size-mib", value=bad, min=512, max=262144)
    fails("argument_invalid", "plan", src, "--format", "vmdk", name="--format", value="vmdk",
          allowed="qcow2, raw, vhdx, wim, esd, iso", says=["vmdk", "qcow2"])
    fails("argument_invalid", "plan", src, "--sector-size", "1024", name="--sector-size", allowed="512, 4096")

    out, cache = os.path.join(tmp, "new.qcow2"), os.path.join(tmp, "cache")
    base = ["uup", "build", "--cache-dir", cache, "--language", "zh-cn", "--edition", "professional", "--output", out]
    # As `uup servicing-plan`: a build runs in a worker, which the next function looks at.
    plan = ["uup", "servicing-plan", "--cache-dir", cache, "--language", "zh-cn", "--edition", "professional", "--offline"]
    fails("argument_missing", *plan[:2], *plan[4:], name="--cache-dir")
    fails("argument_missing", *plan[:4], *plan[6:], name="--language")
    fails("argument_missing", *plan[:6], "--offline", name="--edition")
    fails("argument_repeated", *plan, "--offline", name="--offline")
    fails("argument_unknown", *plan, "--output", out, name="--output")
    fails("argument_unknown", *plan, "--what", "x", name="--what")
    fails("argument_missing", *plan, "--architecture", name="--architecture")
    fails("argument_invalid", *plan, "--architecture", "x86", name="--architecture", value="x86", allowed="arm64, amd64")
    for bad in ("26100", "26100.", ".1", "26100.1.2", "26100.x", "99999999999.1"):
        fails("argument_invalid", *plan, "--catalog-build", bad, name="--catalog-build", value=bad)
    return base, out


def worker(base, out):
    """A worker says it on stdout, with or without the variable."""
    def last(json_errors):
        r = run(base, json_errors)
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        return json.loads(r.stdout.splitlines()[-1]), r.stderr.splitlines()

    sparse(out, 1)
    e, text = last(False)
    assert e["error_code"] == "output_exists" and e["details"]["path"] == out, e
    assert text[-1] == "wintool: " + e["error"], text
    again, text = last(True)
    assert again == e and json.loads(text[-1]) == e, text
    os.unlink(out)


def images(tmp):
    none = os.path.join(tmp, "none.img")
    for args in (["disk", "list-partitions", none], ["fs", "ls", none, "windows", "/"],
                 ["image", "reg-list", none, "HKLM\\SYSTEM"], ["disk", "part-delete", none, "--partition", 1]):
        fails("file_unreadable", *args, path=none, reason="No such file or directory", says=[none])
    fails("disk_format_unsupported", "disk", "list-partitions", tmp, path=tmp)
    small = sparse(os.path.join(tmp, "small.img"), 100)
    fails("disk_damaged", "disk", "list-partitions", small, path=small, part="file", reason="range", says=["100 bytes"])
    vmdk = patched(sparse(os.path.join(tmp, "x.img"), 8 * MIB), os.path.join(tmp, "vmdk.img"), (0, b"KDMV"))
    fails("disk_format_unsupported", "image", "reg-list", vmdk, "HKLM\\SYSTEM", path=vmdk)

    qcow = os.path.join(tmp, "ok.qcow2")
    # Magic, version 2, 64 KiB clusters, 64 MiB, one L1 entry at 128 KiB, refcount table at 64 KiB.
    head = struct.pack(">IIQIIQIIQQIIQ", 0x514649FB, 2, 0, 0, 16, 64 * MIB, 0, 1, 2 * 65536, 65536, 1, 0, 0)
    sparse(qcow, 4 * 65536)
    patched(qcow, qcow + ".a", (0, head[:24] + struct.pack(">Q", 0) + head[32:]))
    fails("disk_damaged", "image", "reg-list", qcow + ".a", "HKLM\\SYSTEM", part="qcow2_header", reason="range")
    patched(qcow, qcow + ".b", (0, head[:40] + struct.pack(">Q", 1 << 40) + head[48:]))
    fails("disk_damaged", "disk", "init-table", qcow + ".b", "gpt", part="qcow2_header", reason="range")
    patched(qcow, qcow + ".c", (0, head[:48] + struct.pack(">Q", 1 << 40) + head[56:]))
    fails("disk_damaged", "disk", "init-table", qcow + ".c", "gpt", part="qcow2_refcount", reason="range")
    patched(qcow, qcow + ".d", (0, head))  # an empty refcount table
    fails("disk_damaged", "disk", "init-table", qcow + ".d", "gpt", part="qcow2_refcount", reason="range")


def partitions(tmp):
    blank = sparse(os.path.join(tmp, "blank.img"), 64 * MIB)
    fails("disk_layout_unsupported", "disk", "part-delete", blank, "--partition", 1, path=blank)
    fails("disk_damaged", "image", "reg-list", blank, "HKLM\\SYSTEM", path=blank)
    fails("argument_invalid", "disk", "init-table", blank, "apm", value="apm", allowed="gpt, mbr")
    fails("argument_unknown", "disk", "part-remove", blank, name="disk part-remove")

    gpt = shutil.copyfile(blank, os.path.join(tmp, "gpt.img"))
    assert run(["disk", "init-table", gpt, "gpt"]).returncode == 0
    for start, size in ((2048, 32768), (34816, 32768)):
        r = run(["disk", "part-create", gpt, "--start-lba", start, "--size-lba", size, "--type", "linux"])
        assert r.returncode == 0, r.stderr
    before = open(gpt, "rb").read()
    sectors = 64 * MIB // 512
    fails("argument_missing", "disk", "part-create", gpt, "--start-lba", 80000, name="--size-lba")
    fails("argument_invalid", "disk", "part-create", gpt, "--start-lba", "x", name="--start-lba", value="x")
    fails("argument_invalid", "disk", "part-create", gpt, "--start-lba", 80000, "--size-lba", 1000000,
          name="start", value=80000, min=34, max=sectors - 34)
    for op in (["part-edit", "--label", "x"], ["part-format", "--fs", "ext4"], ["part-resize", "--size-lba", 2048], ["part-delete"]):
        fails("partition_not_found", "disk", op[0], gpt, "--partition", 7, *op[1:], partition=7, count=2, path=gpt)
    mbr = shutil.copyfile(blank, os.path.join(tmp, "mbr.img"))
    assert run(["disk", "init-table", mbr, "mbr"]).returncode == 0
    fails("partition_not_found", "disk", "part-delete", mbr, "--partition", 2, partition=2, count=0, path=mbr)
    fails("argument_invalid", "disk", "part-delete", gpt, "--partition", 129, name="--partition", min=0, max=128)
    fails("resize_out_of_range", "disk", "part-resize", gpt, "--partition", 1, "--size-lba", 40000,
          requested=40000 * 512, min=512, max=32768 * 512, current=32768 * 512, says=[40000 * 512, 32768 * 512])
    fails("resize_out_of_range", "disk", "expand-partition", gpt, "--partition", 1, max=32768 * 512, current=32768 * 512)
    fails("resize_out_of_range", "disk", "shrink-partition", gpt, "--partition", 2, "--target-disk-bytes", 8 * MIB,
          requested=8 * MIB, max=64 * MIB, current=64 * MIB)
    fails("resize_out_of_range", "disk", "shrink-partition", gpt, "--partition", 2, "--target-bytes", 32 * MIB,
          requested=32 * MIB, max=16 * MIB, current=16 * MIB)
    fails("argument_missing", "disk", "shrink-partition", gpt, "--partition", 2, name="--target-disk-bytes")
    fails("argument_invalid", "fs", "ls", gpt, "partition1", "/", name="PART", value="partition1")
    fails("argument_invalid", "fs", "ls", gpt, "part:x", "/", name="PART", value="x")
    assert open(gpt, "rb").read() == before, "a refused command changed the disk"

    # A step of a batch: errorCode says what became of the disk, the cause why.
    plan = os.path.join(tmp, "plan.json")
    with open(plan, "w") as f:
        json.dump([{"op": "part-edit", "partition": 1, "label": "new"}, {"op": "part-edit", "partition": 9, "label": "x"}], f)
    r = run(["disk", "part-apply", gpt, "--plan-json", plan])
    out, err = json.loads(r.stdout), json.loads(r.stderr.splitlines()[-1])
    assert r.returncode == 1 and out["errorCode"] == "part_apply_rolled_back" and out["failedStep"] == 1, out
    assert out["cause"] == {"error_code": "partition_not_found", "details": err["details"]}, out
    assert err["error_code"] == "partition_not_found" and err["details"]["partition"] == 9, err

    # The GPT itself: which copy, and what is wrong with it.
    read = ["image", "reg-list"]
    for name, part, reason, *changes in (
            ("crc", "gpt_primary", "crc", (512 + 40, b"\x23")),
            ("lost", "gpt_backup", "signature", (-512, bytes(512))),
            ("entries", "gpt_primary", "crc", (1024 + 56, b"Z"))):
        bad = patched(gpt, os.path.join(tmp, name + ".img"), *changes)
        fails("disk_damaged", *read, bad, "HKLM\\SYSTEM", path=bad, part=part, reason=reason)


def tools(tmp):
    """Programs come from WINTOOL_TOOLS_DIR alone, also under the names an APK needs."""
    disk = sparse(os.path.join(tmp, "tools.img"), 64 * MIB)
    assert run(["disk", "init-table", disk, "gpt"]).returncode == 0
    own = os.path.join(tmp, "tools")
    os.mkdir(own)
    before = os.environ.get("WINTOOL_TOOLS_DIR")
    os.environ["WINTOOL_TOOLS_DIR"] = own
    try:
        def formatters():
            return json.loads(run(["disk", "list-partitions", disk]).stdout)["formatters"]

        create = ["disk", "part-create", disk, "--start-lba", 2048, "--size-lba", 65536, "--type", "linux", "--fs"]
        assert formatters() == ["ntfs", "fat32", "swap"], formatters()
        for fs in ("ext4", "f2fs", "exfat", "btrfs"):
            fails("argument_invalid", *create, fs, name="--fs", value=fs, allowed="ntfs, fat32, swap, none")
        assert json.loads(run(["disk", "list-partitions", disk]).stdout)["partitions"] == [], "refused after creating it"
        # A folder, a file that is no program and another name are not the tool.
        os.mkdir(os.path.join(own, "mkfs.exfat"))
        sparse(os.path.join(own, "mkfs.btrfs"), 10)
        assert formatters() == ["ntfs", "fat32", "swap"], formatters()
        real = shutil.which("mke2fs", path="/sbin:/usr/sbin:/usr/bin:/bin")
        with open(os.path.join(own, "libmkfs.f2fs.so"), "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(own, "libmkfs.f2fs.so"), 0o755)
        assert formatters() == ["ntfs", "fat32", "swap", "f2fs"], formatters()
        if real:
            os.symlink(real, os.path.join(own, "libmke2fs.so"))
            assert formatters() == ["ntfs", "fat32", "swap", "ext4", "ext3", "ext2", "f2fs"], formatters()
            r = run([*create, "ext4"])
            assert r.returncode == 0, r.stderr
            assert json.loads(run(["disk", "list-partitions", disk]).stdout)["partitions"][0]["fsType"] == "ext4"
    finally:
        del os.environ["WINTOOL_TOOLS_DIR"]
        if before is not None:
            os.environ["WINTOOL_TOOLS_DIR"] = before


def main():
    global wintool
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wintool", file=sys.stderr)
        return 2
    wintool = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="wintool-errors-") as tmp:
        tmp = os.path.realpath(tmp)
        worker(*arguments(tmp))
        images(tmp)
        partitions(tmp)
        tools(tmp)
        drivers = os.path.join(tmp, "drivers")
        os.makedirs(os.path.join(drivers, "below"))
        fails("driver_not_found", "image", "add-driver", os.path.join(tmp, "none.img"), drivers, name=drivers, says=["--recurse"])
        cab = os.path.join(tmp, "none.cab")
        fails("file_unreadable", "image", "add-driver", os.path.join(tmp, "none.img"), cab, path=cab)
        assert run(["--help"]).returncode == 0
    print("error_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
