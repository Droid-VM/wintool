#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""wintool disk inspect: one look at a disk says what is on it and what is wrong, and
changes nothing. Skipped (77) without the programs that make the disk."""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

from boot_diag_disks_test import run, sha256_file, write_slice_fs
from sipolicy_disks_test import make_minimal_system_hive

BASIC, LINUX = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
# first sector, sectors, type, name
ESP, WIN, ROOT = (2048, 131072, "U", "EFI"), (133120, 180000, BASIC, "Basic data partition"), (315392, 40960, LINUX, "root")
SIZE = 180 << 20


def make_branding(names):
    """A basebrd.dll with nothing but its resources: which strings a product has, and the strings."""
    rows = b"".join(struct.pack("<I7H", product, 200, 207, number - 3000, number, 1, 122, 123) for product, (number, _) in names.items())
    texts = b"".join(struct.pack("<H", number) + (text + "\0").encode("utf-16-le") for number, text in names.values()) + b"\0\0"
    label = "BRANDING_REQUIRED_RESOURCEID_MAP"
    # Two types (named ones first), each with one resource in one language.
    base, tree = 0x1000, bytearray(16 + 2 * 8 + 2 * (24 + 24 + 16))
    blobs = [struct.pack("<H", len(label)) + label.encode("utf-16-le"), rows, texts]
    at, where = len(tree), []
    for blob in blobs:
        where.append(at)
        at += (len(blob) + 7) & ~7
    struct.pack_into("<HH", tree, 12, 1, 1)
    for n, (kind, blob) in enumerate(((0x80000000 | where[0], 1), (10, 2))):
        ids = 32 + n * 64
        struct.pack_into("<II", tree, 16 + 8 * n, kind, 0x80000000 | ids)
        struct.pack_into("<HHII", tree, ids + 12, 0, 1, 1, 0x80000000 | (ids + 24))
        struct.pack_into("<HHII", tree, ids + 36, 0, 1, 0, ids + 48)
        struct.pack_into("<II", tree, ids + 48, base + where[blob], len(blobs[blob]))
    data = bytes(tree) + b"".join(blob + bytes(-len(blob) % 8) for blob in blobs)
    head = bytearray(512)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 64)
    struct.pack_into("<4sHHIIIHH", head, 64, b"PE\0\0", 0xAA64, 1, 0, 0, 0, 240, 0)
    struct.pack_into("<H", head, 88, 0x20B)
    struct.pack_into("<I", head, 88 + 108, 16)
    struct.pack_into("<II", head, 88 + 128, base, len(data))
    struct.pack_into("<8sIIII", head, 88 + 240, b".rsrc", len(data), base, len(data), 512)
    return bytes(head) + data


def main(wintool):
    if not all(shutil.which(t) for t in ("sfdisk", "mkfs.vfat", "mkfs.ntfs", "mke2fs", "qemu-img")):
        print("skipped: a program that makes disks is missing")
        return 77

    def inspect(path, *more):
        before = sha256_file(path)
        r = subprocess.run([wintool, "disk", "inspect", path, *more], capture_output=True, text=True)
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        assert sha256_file(path) == before, path
        return json.loads(r.stdout)

    def codes(out):
        return [(i["code"], i.get("partition")) for i in out["issues"]]

    with tempfile.TemporaryDirectory(prefix="wintool-inspect-") as td:
        path = lambda name: os.path.join(td, name)

        def patch(name, at, data):
            copy = path(name)
            shutil.copyfile(disk, copy)
            with open(copy, "r+b") as f:
                f.seek(at)
                f.write(data)
            return copy

        disk = path("a.img")
        with open(disk, "wb") as f:
            f.truncate(SIZE)
        run(["sfdisk", "-q", disk], input_text="label: gpt\n" + "".join(
            f'start={at}, size={n}, type={kind}, name="{name}"\n' for at, n, kind, name in (ESP, WIN, ROOT)))
        write_slice_fs(disk, ESP[0] * 512, ESP[1] * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, WIN[0] * 512, WIN[1] * 512, ["mkfs.ntfs", "-Q", "-F", "-L", "System"])
        write_slice_fs(disk, ROOT[0] * 512, ROOT[1] * 512, ["mke2fs", "-q", "-t", "ext4", "-F", "-L", "debian"])

        out = inspect(disk)  # a volume for Windows, and none on it yet
        assert out["guest_os"] == "linux" and out["windows"]["error_code"], out
        assert [p["role"] for p in out["partitions"]] == ["esp", "data", "linux"], out

        with open(path("SOFTWARE"), "wb") as f:
            f.write(make_minimal_system_hive())
        made = ""
        for name in ("Windows", "System32", "config"):
            made += "/" + name
            run([wintool, "fs", "mkdir", disk, "windows", made])
        run([wintool, "fs", "put", disk, "windows", path("SOFTWARE"), made + "/SOFTWARE"])
        for name, kind, value in (("CurrentBuild", "REG_SZ", "26200"), ("UBR", "REG_DWORD", "9550"), ("EditionID", "REG_SZ", "Professional"),
                                  ("BuildLabEx", "REG_SZ", "26100.1.arm64fre.ge_release.240331-1435")):
            run([wintool, "image", "set-registry", disk, "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name, kind, value])

        out = inspect(disk)
        assert (out["format"], out["virtual_size"], out["sector_size"], out["table"]) == ("raw", SIZE, 512, "gpt"), out
        assert out["guest_os"] == "dual" and out["writable"] and out["issues"] == [], out
        w = out["windows"]
        assert (w["partition"], w["version"], w["arch"], w["EditionID"]) == (2, "10.0.26200.9550", "arm64", "Professional"), w
        # What it is called: not by its registry or build number, but by its own branding.
        assert "product_name" not in w, w
        with open(path("basebrd.dll"), "wb") as f:
            f.write(make_branding({4: (3314, "Windows 11 Enterprise"), 48: (3332, "Windows 11 Pro"), 101: (3402, "Windows 11 Home")}))
        run([wintool, "fs", "put", disk, "windows", path("SOFTWARE"), made + "/SYSTEM"])
        run([wintool, "fs", "mkdir", disk, "windows", "/Windows/Branding/Basebrd", "--parents"])
        run([wintool, "fs", "put", disk, "windows", path("basebrd.dll"), "/Windows/Branding/Basebrd/basebrd.dll"])
        assert "product_name" not in inspect(disk)["windows"]
        for pfn, name in (("Microsoft.Windows.48.X19-98841_8wekyb3d8bbwe", "Windows 11 Pro"),
                          ("Microsoft.Windows.101.X19-98868_8wekyb3d8bbwe", "Windows 11 Home"),
                          ("Microsoft.Windows.7.X19-1_8wekyb3d8bbwe", None), ("Microsoft.Windows.48", None)):
            run([wintool, "image", "set-registry", disk, "HKLM\\SYSTEM\\ControlSet001\\Control\\ProductOptions", "OSProductPfn", "REG_SZ", pfn])
            assert inspect(disk)["windows"].get("product_name") == name, (pfn, inspect(disk)["windows"])
        for file in (made + "/SYSTEM", "/Windows/Branding/Basebrd/basebrd.dll"):
            run([wintool, "fs", "rm", disk, "windows", file])
        out = inspect(disk)
        w = out["windows"]

        parts = out["partitions"]
        assert [(p["index"], p["name"], p["start"], p["size"], p["fs"], p["role"]) for p in parts] == [
            (1, "EFI", ESP[0] * 512, ESP[1] * 512, "fat32", "esp"),
            (2, "Basic data partition", WIN[0] * 512, WIN[1] * 512, "ntfs", "windows"),
            (3, "root", ROOT[0] * 512, ROOT[1] * 512, "ext4", "linux")], parts
        assert (parts[1]["label"], parts[2]["label"]) == ("System", "debian") and parts[1]["type_guid"] == BASIC.lower(), parts
        assert all(0 < p["used"] < p["size"] for p in parts), parts
        assert not any(parts[1][k] for k in ("hibernated", "journal_open", "needs_check")), parts

        for kind in ("qcow2", "vhdx"):
            other = path("a." + kind)
            run(["qemu-img", "convert", "-O", kind, disk, other])
            got = inspect(other)
            assert got["format"] == kind and got["virtual_size"] == SIZE and got["partitions"] == parts, got
            assert got["windows"] == w and got["issues"] == [], got
            assert got.get("log_pending") is (False if kind == "vhdx" else None), got
            assert got["resizable"] is (kind == "vhdx") and "resize" not in got, got
            assert ("resize" in inspect(other, "--resize")) is (kind == "vhdx")

        # How small it can get, as `disk resize` sees it: not below that.
        out = inspect(disk, "--resize")
        size = out["resize"]
        assert out["resizable"] and size["can_expand"] and size["can_shrink"] and size["partition"] == 3, out
        assert ROOT[0] * 512 < size["min_size"] <= SIZE and size["min_size"] % (1 << 20) == 0, out
        size = inspect(patch("b.img", WIN[0] * 512 + 3, b"-FVE-FS-"), "--resize")["resize"]
        assert size == {"can_expand": False, "can_shrink": False, "partition": 3}, size
        assert subprocess.run([wintool, "disk", "inspect", disk, "--size"], capture_output=True).returncode != 0

        # An MBR is known by its signature.
        mbr = path("mbr.img")
        with open(mbr, "wb") as f:
            f.truncate(32 << 20)
        run(["sfdisk", "-q", mbr], input_text="label: dos\nlabel-id: 0x1a2b3c4d\nstart=2048, size=40960, type=83\n")
        out = inspect(mbr)
        assert (out["table"], out["disk_guid"], len(out["partitions"])) == ("mbr", "0x1A2B3C4D", 1), out

        # A byte in the header or in the entries of either copy of the table.
        assert codes(inspect(patch("b.img", SIZE - 512 + 60, b"\xff"))) == [("gpt_backup_damaged", None)]
        assert codes(inspect(patch("b.img", SIZE - 512 * 33 + 60, b"\xff"))) == [("gpt_backup_damaged", None)]
        assert codes(inspect(patch("b.img", 512 * 2 + 128 * 9, b"\0" * 56 + b"x"))) == [("gpt_damaged", None)]
        shutil.copyfile(disk, path("b.img"))
        os.truncate(path("b.img"), SIZE + (1 << 20))
        assert codes(inspect(path("b.img"))) == [("gpt_backup_not_at_end", None)]

        # ext4: mounted when the machine stopped, and with errors.
        sb = ROOT[0] * 512 + 1024
        with open(disk, "rb") as f:
            f.seek(sb + 96)
            incompat = struct.unpack("<I", f.read(4))[0]
        out = inspect(patch("b.img", sb + 96, struct.pack("<I", incompat | 4)))
        assert out["partitions"][2]["journal_open"] and codes(out) == [], out
        out = inspect(patch("b.img", sb + 58, struct.pack("<H", 2)))
        assert out["partitions"][2]["needs_check"] and codes(out) == [("filesystem_needs_check", 3)], out

        # An NTFS that cannot be read is said so; the rest is there. It is taken for a Windows, which can want a repair.
        out = inspect(patch("b.img", WIN[0] * 512 + 48, b"\xff" * 8))
        assert codes(out) == [("filesystem_damaged", 2)] and out["partitions"][1]["error_code"] and not out["writable"], out
        assert out["guest_os"] == "dual" and out["windows"]["error_code"] and out["partitions"][0]["role"] == "esp", out
        out = inspect(patch("b.img", WIN[0] * 512 + 3, b"-FVE-FS-"))
        assert codes(out) == [("bitlocker", 2)] and out["guest_os"] == "dual" and not out["writable"], out

        # Without its SOFTWARE hive: the kernel says that there is a Windows, or else its boot files.
        run([wintool, "fs", "rm", disk, "windows", made + "/SOFTWARE"])
        assert inspect(disk)["guest_os"] == "linux"
        for part, file in (("windows", "/Windows/System32/ntoskrnl.exe"), ("esp", "/EFI/Microsoft/Boot/BCD")):
            if part == "esp":
                run([wintool, "fs", "mkdir", disk, part, "/EFI/Microsoft/Boot", "--parents"])
            run([wintool, "fs", "put", disk, part, path("SOFTWARE"), file])
            out = inspect(disk)
            assert out["guest_os"] == "dual" and out["windows"]["error_code"], (part, out)
            assert out["partitions"][1]["role"] == ("windows" if part == "windows" else "data"), (part, out)
            run([wintool, "fs", "rm", disk, part, file])

        # A Linux whose file system is not known here.
        out = inspect(patch("b.img", ROOT[0] * 512, bytes(128 << 10)))
        assert out["partitions"][2]["fs"] == "unknown" and out["partitions"][2]["role"] == "linux" and out["guest_os"] == "linux", out

        # One file system on the whole disk, without a table: the same is looked at and said.
        whole = path("whole.img")
        for tool, fs, role in ((["mkfs.ntfs", "-Q", "-F", "-L", "Data"], "ntfs", "data"), (["mkfs.vfat", "-F", "32"], "fat32", "other"),
                               (["mke2fs", "-q", "-t", "ext4", "-F", "-L", "root"], "ext4", "linux")):
            with open(whole, "wb") as f:
                f.truncate(64 << 20)
            write_slice_fs(whole, 0, 64 << 20, tool)
            out = inspect(whole)
            assert out["table"] == "none" and out["partitions"] == [] and out["issues"] == [] and out["writable"], out
            assert "disk_guid" not in out, out
            v = out["volume"]
            assert (v["fs"], v["role"], v["size"]) == (fs, role, 64 << 20) and "index" not in v, out
            assert out["guest_os"] == ("linux" if fs == "ext4" else "unknown"), out
            if fs != "ntfs":
                continue
            assert v["label"] == "Data" and not v["hibernated"], out
            for at, data, code in ((3, b"-FVE-FS-", "bitlocker"), (48, b"\xff" * 8, "filesystem_damaged")):
                shutil.copyfile(whole, path("b.img"))
                with open(path("b.img"), "r+b") as f:
                    f.seek(at)
                    f.write(data)
                out = inspect(path("b.img"))
                assert codes(out) == [(code, None)] and not out["writable"] and out["partitions"] == [], out

        # Nothing on it at all.
        with open(path("b.img"), "wb") as f:
            f.truncate(1 << 20)
        out = inspect(path("b.img"))
        assert out["table"] == "none" and out["partitions"] == [] and out["guest_os"] == "unknown", out
    print("disk inspect: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
