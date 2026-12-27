#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A Windows on two partitions of a disk whose other partition is mounted, and the
volume commands, on real block devices: a loop device with 512- and with
4096-byte sectors. Needs root; skipped (77) without."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

from sipolicy_disks_test import make_minimal_system_hive

MIB = 1 << 20
SIZE = 801 * MIB
# Partition: name, first MiB, MiB, type. "win" has free space behind it.
ESP, DATA = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
LINUX, RECOVERY = "0FC63DAF-8483-4772-8E79-3D69D8477DE4", "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC"
PARTS = (("userdata", 1, 64, LINUX), ("esp", 65, 260, ESP), ("win", 325, 200, DATA), ("other", 625, 175, DATA))
WIN = 325
wintool = ""


def sh(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, text=True, capture_output=True, **kw).stdout


def run(*args):
    return subprocess.run([wintool, *map(str, args)], text=True, capture_output=True,
                          env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})


def ok(*args):
    r = run(*args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout.splitlines()[-1]) if r.stdout.strip() else None


def fails(code, *args, **details):
    r = run(*args)
    assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
    e = json.loads(r.stderr.splitlines()[-1])
    assert e["error_code"] == code and all(e["details"].get(k) == v for k, v in details.items()), (args, e)
    return e


def outside(image, *names):
    """A digest of every byte of the disk that is not in the named partitions."""
    os.sync()
    h = hashlib.sha256()
    keep = [(at * MIB, (at + n) * MIB) for name, at, n, _ in PARTS if name in names]
    with open(image, "rb") as f:
        for at in range(0, SIZE, MIB):
            block = f.read(MIB)
            if not any(a <= at < b for a, b in keep):
                h.update(block)
    return h.hexdigest()


def same_as_image(tmp, image, pair):
    """Every command does on the partitions what it does on an image with the same
    content, so none gets in its own way by opening them more than once."""
    config = "/Windows/System32/config/"
    hive = os.path.join(tmp, "SYSTEM")
    for name in ("SOFTWARE", "COMPONENTS", "DRIVERS", "DEFAULT", "SAM", "SECURITY"):
        ok("fs", "put", *pair, "windows", hive, config + name)
    ok("fs", "mkdir", *pair, "windows", "/Users/Default", "--parents")
    ok("fs", "put", *pair, "windows", hive, "/Users/Default/NTUSER.DAT")
    copy, disk = os.path.join(tmp, "copy.img"), pair[3][:-2]
    for kind in (LINUX, DATA):  # an image may have one Windows partition only
        sh("sfdisk", "-q", "--no-reread", "--force", "--part-type", disk, "4", kind)
        os.sync()
        if kind == LINUX:
            sh("cp", "--sparse=always", image, copy)
    inf = os.path.join(tmp, "x.inf")
    with open(inf, "w") as f:
        f.write("[Version]\nSignature=\"$WINDOWS NT$\"\n")
    system = "HKLM\\SYSTEM\\Select"
    commands = [[c] for c in (
        "packages", "features", "info", "intl", "analyze-components", "check-health", "scan-health", "check-services",
        "sp-superseded", "revert-pending", "drivers", "default-app-associations", "appx", "optimize-appx", "target-editions",
        "reserved-storage", "capabilities", "nonremovable-apps", "retire-superseded", "get-tweaks", "sipolicy-status",
        "remove-sipolicy", "repair-hives", "cleanup-components", "reset-specialize", "remove-default-app-associations")]
    commands += [["add-driver", inf], ["remove-driver", "oem0.inf"], ["export-driver", os.path.join(tmp, "out")],
                 ["add-root-device", "ROOT\\X"], ["set-timezone", "UTC"], ["set-reserved-storage", "disabled"],
                 ["set-user-locale", "en-US"], ["set-all-intl", "en-US"], ["set-edition", "Professional"],
                 ["enable-feature", "X"], ["disable-feature", "X"], ["remove-package", "X"], ["remove-capability", "X"],
                 ["add-certificate", inf], ["set-tweaks", "defender=off"], ["set-unattend", inf], ["apply-unattend", inf],
                 ["reg-create-key", system], ["set-registry", system, "A", "REG_SZ", "b"], ["reg-delete-value", system, "A"],
                 ["diagnose-boot"], ["repair-boot"], ["repair-boot", "--apply"], ["diagnose-boot"]]
    clean = lambda text: text.replace(pair[3], "DISK").replace(copy, "DISK")
    worked = set()
    for action, *more in commands:
        a, b = run("image", action, *pair, *more), run("image", action, copy, *more)
        assert "disk_in_use" not in a.stderr, (action, a.stderr)
        assert a.returncode == b.returncode, (action, a.returncode, a.stderr, b.returncode, b.stderr)
        if a.returncode:
            x, y = (json.loads(r.stderr.splitlines()[-1]) for r in (a, b))
            assert (x["error_code"], clean(x["error"])) == (y["error_code"], clean(y["error"])), (action, x, y)
        else:
            worked.add(action)
    for action in ("diagnose-boot", "repair-boot", "get-tweaks", "drivers", "set-registry"):
        assert action in worked, (action, sorted(worked))
    os.unlink(copy)


def check(tmp, sector):
    image, mount = os.path.join(tmp, f"{sector}.img"), os.path.join(tmp, f"mnt{sector}")
    os.mkdir(mount)
    with open(image, "wb") as f:
        f.truncate(SIZE)
    loop = sh("losetup", "-f", "--show", "-P", "-b", sector, image).strip()
    mounted = False
    try:
        table = f"label: gpt\nsector-size: {sector}\n" + "".join(
            f"start={at * MIB // sector}, size={n * MIB // sector}, type={t}, name={name}\n" for name, at, n, t in PARTS)
        sh("sfdisk", "-q", "--wipe=never", loop, input=table)
        sh("udevadm", "settle")
        userdata, esp, win, other = (f"{loop}p{i}" for i in range(1, 5))
        sh("mke2fs", "-q", "-t", "ext4", "-F", userdata)
        sh("mount", userdata, mount)
        mounted = True
        with open(os.path.join(mount, "keep"), "wb") as f:
            f.write(os.urandom(MIB))

        # volume format, info, label
        before = outside(image, "userdata", "esp", "win")
        ok("volume", "format", esp, "--fs", "fat32", "--label", "ESP")
        v = ok("volume", "format", win, "--fs", "ntfs", "--label", "Windows 系统")
        assert (v["fs"], v["label"], v["size"], v["fs_size"]) == ("ntfs", "Windows 系统", 200 * MIB, 200 * MIB), v
        assert (v["sector_size"], v["cluster_size"]) == (sector, 4096), v
        assert not (v["hibernated"] or v["journal_open"] or v["needs_check"]) and 0 < v["used"] < v["min_size"] < v["size"], v
        assert ok("volume", "info", win) == v and ok("volume", "info", esp)["fs"] == "fat32"
        with open(win, "rb") as f:
            boot = f.read(sector)
        assert int.from_bytes(boot[0x1C:0x20], "little") == WIN * MIB // sector, "hidden sectors"
        if sector == 4096:
            fails("disk_layout_unsupported", "volume", "format", win, "--fs", "fat32", found=200 * MIB)
        assert ok("volume", "label", win, "")["label"] == ""
        assert ok("volume", "label", win, "系统")["label"] == "系统"
        fails("argument_invalid", "volume", "label", win, "x" * 33, name="LABEL")
        fails("argument_invalid", "volume", "format", win, "--fs", "ext4", name="--fs", allowed="ntfs, fat32")
        fails("argument_missing", "volume", "resize", win, name="--bytes")
        fails("argument_unknown", "volume", "wipe", win)
        assert ok("volume", "info", win)["label"] == "系统", "a refused command changed the volume"
        # A mounted partition, and the whole disk, are never touched.
        for args in (("info",), ("format", "--fs", "ntfs"), ("label", "x"), ("resize", "--bytes", 32 * MIB)):
            fails("disk_in_use", "volume", args[0], userdata, *args[1:])
            fails("disk_layout_unsupported", "volume", args[0], loop, *args[1:])
        fails("disk_layout_unsupported", "volume", "label", esp, "x", found="fat32")
        assert outside(image, "userdata", "esp", "win") == before, "a volume command wrote outside its partition"

        # The two partitions as one Windows disk
        pair = ("--esp", esp, "--windows", win)
        assert run("fs", "ls", loop, "windows", "/").returncode == 1, "the whole disk is in use"
        before = outside(image, "userdata", "esp", "win")
        ok("fs", "mkdir", *pair, "windows", "/Windows/System32/config", "--parents")
        hive = os.path.join(tmp, "SYSTEM")
        with open(hive, "wb") as f:
            f.write(make_minimal_system_hive())
        ok("fs", "put", *pair, "windows", hive, "/Windows/System32/config/SYSTEM")
        ok("fs", "put", "--windows", win, "--esp", esp, "efi", hive, "/hive")
        back = os.path.join(tmp, "back")
        ok("fs", "get", *pair, "efi", "/hive", back)
        with open(back, "rb") as f:
            assert f.read() == make_minimal_system_hive()
        os.unlink(back)
        ok("image", "set-registry", *pair, "HKLM\\SYSTEM\\Select", "Test", "REG_DWORD", "7")
        listed = ok("image", "reg-list", *pair, "HKLM\\SYSTEM\\Select")
        assert {x["name"]: x["data"] for x in listed["values"]} == {"Current": 1, "Test": 7}, listed
        status = ok("image", "sipolicy-status", *pair)
        assert status["windows"] is True, status
        assert outside(image, "userdata", "esp", "win") == before, "something outside the two partitions changed"

        same_as_image(tmp, image, pair)
        assert outside(image, "userdata", "esp", "win") == before, "something outside the two partitions changed"

        # A Windows partition may have the recovery type if it is named, but no other type
        for kind in (RECOVERY, LINUX, DATA):
            sh("sfdisk", "-q", "--no-reread", "--force", "--part-type", loop, "3", kind)
            os.sync()
            typed = outside(image, "esp", "win")
            if kind == LINUX:
                fails("disk_layout_unsupported", "image", "reg-list", *pair, "HKLM\\SYSTEM\\Select", path=win)
            else:
                ok("image", "set-registry", *pair, "HKLM\\SYSTEM\\Select", "Kind", "REG_SZ", kind)
                listed = ok("image", "reg-list", *pair, "HKLM\\SYSTEM\\Select")
                assert {x["name"]: x["data"] for x in listed["values"]}["Kind"] == kind, listed
            assert outside(image, "esp", "win") == typed, "the partition table changed"
        # Any other type only if the caller names exactly that one
        own = "7B6E3F52-9C1D-4A8E-B0F4-2D5A61C8E973"
        sh("sfdisk", "-q", "--no-reread", "--force", "--part-type", loop, "3", own)
        os.sync()
        select = "HKLM\\SYSTEM\\Select"
        fails("disk_layout_unsupported", "image", "reg-list", *pair, select, path=win)
        fails("disk_layout_unsupported", "image", "reg-list", *pair, "--windows-type", DATA, select, path=win)
        assert ok("image", "reg-list", *pair, "--windows-type", own.lower(), select)["values"]
        ok("image", "set-registry", *pair, "--windows-type", own, select, "Kind", "REG_SZ", "own")
        for bad in (ESP, "E3C9E316-0B5C-4DB8-817D-F92DF00215AE", "0" * 8 + "-0000-0000-0000-" + "0" * 12, "ntfs", own[:-1], own + "0", ""):
            fails("argument_invalid", "image", "reg-list", *pair, "--windows-type", bad, select, name="--windows-type")
        fails("argument_missing", "image", "reg-list", *pair, "--windows-type", name="--windows-type")
        fails("disk_layout_unsupported", "image", "reg-list", "--esp", esp, "--windows", other, "--windows-type", own, select, path=other)
        # The same option for an installation, which has its own reading of the arguments
        fails("argument_missing", "build", back, "--windows-type", own, name="--esp")
        fails("argument_missing", "build", back, *pair, "--windows-type", name="--windows-type")
        fails("argument_invalid", "build", back, *pair, "--windows-type", ESP, name="--windows-type")
        fails("argument_repeated", "build", back, *pair, "--windows-type", own, "--windows-type", own, name="--windows-type")
        sh("sfdisk", "-q", "--no-reread", "--force", "--part-type", loop, "3", DATA)
        os.sync()
        assert outside(image, "userdata", "esp", "win") == before, "the type is as before"

        # Wrong nodes
        fails("argument_missing", "image", "reg-list", "--esp", esp, "HKLM\\SYSTEM", name="--windows")
        fails("argument_unknown", "disk", "list-partitions", *pair, name="--esp")
        fails("argument_invalid", "fs", "ls", *pair, "part:1", "/", name="PART")
        fails("argument_invalid", "fs", "ls", "--esp", esp, "--windows", loop, "windows", "/", name="--windows")
        fails("argument_invalid", "fs", "ls", "--esp", win, "--windows", win, "windows", "/", name="--esp")
        fails("disk_layout_unsupported", "fs", "ls", "--esp", win, "--windows", other, "windows", "/", path=win)
        fails("disk_layout_unsupported", "fs", "ls", "--esp", esp, "--windows", other, "windows", "/", path=other)
        fails("disk_in_use", "fs", "ls", "--esp", esp, "--windows", userdata, "windows", "/", path=userdata)
        # NTFS made for the other sector size, as a copied image would have it.
        if sector == 4096:
            file = os.path.join(tmp, "ntfs512")
            with open(file, "wb") as f:
                f.truncate(32 * MIB)
            sh("mkfs.ntfs", "-Q", "-F", "-s", 512, file)
            sh("dd", f"if={file}", f"of={other}", "bs=1M")
            before = outside(image, "userdata", "esp", "win")
            fails("disk_layout_unsupported", "fs", "ls", "--esp", esp, "--windows", other, "windows", "/",
                  path=other, found="NTFS with 512-byte sectors")

        # A reinstall that is refused has not touched anything.
        source = os.path.join(tmp, "none.wim")
        with open(source, "wb") as f:
            f.write(b"not a WIM" * 1000)
        whole = outside(image)
        for args, code, details in (
                (pair, None, {"touched": "none"}),
                (("--esp", esp), "argument_missing", {"name": "--windows"}),
                (("--windows", win), "argument_missing", {"name": "--esp"}),
                (("--format-esp", "--output", back), None, {}),
                ((*pair, "--output", back), "argument_unknown", {"name": "--output"}),
                ((*pair, "--size-mib", 65536), "argument_unknown", {"name": "--size-mib"}),
                (("--esp", userdata, "--windows", win), None, {"touched": "none"}),
                (("--esp", esp, "--windows", userdata), None, {"touched": "none"})):
            r = run("build", source, *args)
            e = json.loads(r.stderr.splitlines()[-1])
            assert r.returncode == 1 and code in (None, e["error_code"]), (args, r.returncode, e)
            assert all(e["details"].get(k) == v for k, v in details.items()), (args, e)
        assert not os.path.exists(back) and outside(image) == whole, "a refused reinstall wrote something"

        # Shrink the file system, then the partition; then both larger again.
        # A volume with a SOFTWARE hive keeps gigabytes free for Windows.
        v = ok("volume", "info", win)
        assert v["min_size"] == v["fs_size"] and v["windows_free_bytes"] >= 4 << 30, v
        ok("fs", "rm", *pair, "windows", "/Windows/System32/config/SOFTWARE")
        v = ok("volume", "info", win)
        fails("resize_out_of_range", "volume", "resize", win, "--bytes", v["min_size"] - MIB, min=v["min_size"], max=200 * MIB)
        fails("resize_out_of_range", "volume", "resize", win, "--bytes", 201 * MIB, max=200 * MIB, current=200 * MIB)
        assert v["min_size"] < 120 * MIB, v
        s = ok("volume", "resize", win, "--bytes", 120 * MIB)
        assert (s["fs_size"], s["size"], s["needs_check"]) == (120 * MIB, 200 * MIB, True), s
        assert ok("volume", "resize", win, "--bytes", 120 * MIB) if not s["needs_check"] else fails(
            "ntfs_needs_check", "volume", "resize", win, "--bytes", 100 * MIB, path=win)
        assert outside(image, "userdata", "esp", "win") == before

        def move_end(mib):
            sh("sfdisk", "-q", "-N", "3", "--no-reread", "--force", loop, input=f"start={WIN * MIB // sector}, size={mib * MIB // sector}\n")
            sh("partx", "-u", "--nr", "3", loop)

        move_end(120)
        v = ok("volume", "info", win)
        assert (v["size"], v["fs_size"], v["label"]) == (120 * MIB, 120 * MIB, "系统"), v
        assert ok("image", "reg-list", *pair, "HKLM\\SYSTEM\\Select")["values"], "the content survived"
        sh("ntfsfix", "-d", win)  # what chkdsk does for the flag
        move_end(300)
        v = ok("volume", "resize", win, "--bytes", 300 * MIB)
        assert (v["size"], v["fs_size"]) == (300 * MIB, 300 * MIB), v
        assert ok("image", "reg-list", *pair, "HKLM\\SYSTEM\\Select")["values"], "the content survived"
        with open(os.path.join(mount, "keep"), "rb") as f:
            assert len(f.read()) == MIB
    finally:
        if mounted:
            sh("umount", mount)
        sh("losetup", "-d", loop)
        os.unlink(image)


def main():
    global wintool
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wintool", file=sys.stderr)
        return 2
    if os.geteuid() or subprocess.run(["losetup", "-f"], capture_output=True).returncode:
        print("needs root and loop devices")
        return 77
    wintool = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="wintool-parts-", dir="/var/tmp") as tmp:
        for sector in (512, 4096):
            check(tmp, sector)
    print("partition_nodes_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
