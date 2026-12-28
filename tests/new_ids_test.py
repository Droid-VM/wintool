#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""wintool disk new-ids and disk derive --new-ids: a copy of a Windows disk gets GUIDs of its own, in the
partition table and wherever Windows names them; the original stays as it is, a failure leaves no copy."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

from boot_diag_disks_test import make_minimal_hive, run, sha256_file, write_slice_fs

BASIC = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
ESP_AT, ESP_SECTORS, WIN_AT, WIN_SECTORS = 2048, 131072, 133120, 180000
BCD, SYSTEM = "/EFI/Microsoft/Boot/BCD", "/Windows/System32/config/SYSTEM"
REAGENT = "/Windows/System32/Recovery/ReAgent.xml"
LOADER = "Objects\\{11111111-2222-3333-4444-555555555555}\\Elements\\"


def make_hive(path, values):
    """values: {key: {name: bytes}}"""
    with open(path, "wb") as f:
        f.write(make_minimal_hive())
    script, made = [], set()
    for key, entries in values.items():
        at = ""
        for part in key.split("\\"):
            script.append("cd \\" + at)
            at = at + "\\" + part if at else part
            if at not in made:
                made.add(at)
                script.append("add " + part)
        script += ["cd \\" + at, "setval %d" % len(entries)]
        for name, data in entries.items():
            script += [name, "hex:3:" + ",".join("%02x" % b for b in data)]
    run(["hivexsh", "-w", path], input_text="\n".join(script + ["commit"]) + "\n")


def hive_values(path, key):
    out = run(["hivexsh", path], input_text="cd \\%s\nlsval\n" % key).stdout
    found = {}
    for name, data in re.findall(r'"((?:[^"\\]|\\.)*)"=hex\(?3?\)?:(?:3:)?([0-9a-f,]*)', out):
        found[name.replace("\\\\", "\\")] = bytes(int(b, 16) for b in data.split(",") if b)
    return found


def table(raw):
    out = run(["sgdisk", "-v", raw]).stdout
    assert "No problems found" in out, out
    ids = [re.search(r"Disk identifier \(GUID\): (\S+)", run(["sgdisk", "-p", raw]).stdout).group(1)]
    for n in (1, 2):
        ids.append(re.search(r"unique GUID: (\S+)", run(["sgdisk", "-i", str(n), raw]).stdout).group(1))
    return [uuid.UUID(i) for i in ids]


def main(wintool):
    if not all(shutil.which(t) for t in ("sfdisk", "sgdisk", "mkfs.vfat", "mkfs.ntfs", "hivexsh", "qemu-img")):
        return 77

    def fs(op, disk, part, *more, check=True):
        return run([wintool, "fs", op, disk, part, *more], check=check)

    with tempfile.TemporaryDirectory(prefix="wintool-new-ids-") as td:
        path = lambda name: os.path.join(td, name)

        def contents(disk, what):
            """The GUIDs the Windows files of a disk hold."""
            for part, name, to in (("esp", BCD, "bcd"), ("windows", SYSTEM, "system"), ("windows", REAGENT, "xml")):
                if os.path.exists(path(to)):
                    os.unlink(path(to))
                fs("get", disk, part, name, path(to))
            disk_id, esp_id, win_id = what
            device = hive_values(path("bcd"), LOADER + "11000001")["Element"]
            assert device == b"head" + win_id.bytes_le + b"mid" + disk_id.bytes_le + b"tail", device
            assert hive_values(path("bcd"), LOADER + "12000004")["Element"] == b"nothing of a disk"
            mounted = hive_values(path("system"), "MountedDevices")
            assert mounted == {"\\DosDevices\\C:": b"DMIO:ID:" + win_id.bytes_le,
                               "\\??\\Volume{%s}" % esp_id: b"DMIO:ID:" + esp_id.bytes_le,
                               "\\DosDevices\\D:": b"another disk"}, mounted
            with open(path("xml")) as f:
                assert f.read().lower() == '<winrelocation path="\\r" offset="1" guid="{%s}"/>' % disk_id

        disk = path("win.img")
        with open(disk, "wb") as f:
            f.truncate(160 << 20)
        run(["sfdisk", "-q", disk], input_text="label: gpt\nstart=%d, size=%d, type=U\nstart=%d, size=%d, type=%s\n" % (
            ESP_AT, ESP_SECTORS, WIN_AT, WIN_SECTORS, BASIC))
        write_slice_fs(disk, ESP_AT * 512, ESP_SECTORS * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, WIN_AT * 512, WIN_SECTORS * 512, ["mkfs.ntfs", "-Q", "-F"])
        empty = path("empty.img")
        shutil.copyfile(disk, empty)
        old = disk_id, esp_id, win_id = table(disk)
        make_hive(path("BCD"), {
            LOADER + "11000001": {"Element": b"head" + win_id.bytes_le + b"mid" + disk_id.bytes_le + b"tail"},
            LOADER + "12000004": {"Element": b"nothing of a disk"}})
        make_hive(path("SYSTEM"), {"MountedDevices": {
            "\\DosDevices\\C:": b"DMIO:ID:" + win_id.bytes_le, "\\DosDevices\\D:": b"another disk",
            "\\??\\Volume{%s}" % esp_id: b"DMIO:ID:" + esp_id.bytes_le}})
        with open(path("ReAgent.xml"), "w") as f:
            f.write('<WinreLocation path="\\R" offset="1" guid="{%s}"/>' % str(disk_id).upper())
        for part, folder in (("esp", "/EFI/Microsoft/Boot"), ("windows", "/Windows/System32/config"),
                             ("windows", "/Windows/System32/Recovery")):
            made = ""
            for name in folder.strip("/").split("/"):
                made += "/" + name
                fs("mkdir", disk, part, made, check=False)
        fs("put", disk, "esp", path("BCD"), BCD)
        fs("put", disk, "windows", path("SYSTEM"), SYSTEM)
        fs("put", disk, "windows", path("ReAgent.xml"), REAGENT)
        run(["qemu-img", "convert", "-O", "vhdx", disk, path("base.vhdx")])

        # In place.
        out = json.loads(run([wintool, "disk", "new-ids", disk]).stdout)
        new = table(disk)
        assert not set(new) & set(old), (old, new)
        assert out["disk_id"] == str(new[0]) and out["old_disk_id"] == str(old[0]), out
        assert [(p["number"], p["id"], p["old_id"]) for p in out["partitions"]] == [
            (n, str(new[n]), str(old[n])) for n in (1, 2)], out
        contents(disk, new)

        # ReAgent.xml in UTF-16, as some tools write it.
        with open(path("wide.xml"), "wb") as f:
            f.write(('\ufeff<WinreLocation guid="{%s}"/>' % str(new[0]).upper()).encode("utf-16-le"))
        fs("put", disk, "windows", path("wide.xml"), REAGENT, "--overwrite")
        out = json.loads(run([wintool, "disk", "new-ids", disk]).stdout)
        os.unlink(path("wide.xml"))
        fs("get", disk, "windows", REAGENT, path("wide.xml"))
        with open(path("wide.xml"), "rb") as f:
            assert f.read().decode("utf-16-le") == '\ufeff<WinreLocation guid="{%s}"/>' % out["disk_id"]
        new = table(disk)
        # One that cannot be read (here: too large) is not taken for a missing one.
        shutil.copyfile(disk, path("large.img"))
        with open(path("wide.xml"), "wb") as f:
            f.write(b" " * (2 << 20))
        fs("put", path("large.img"), "windows", path("wide.xml"), REAGENT, "--overwrite")
        was = sha256_file(path("large.img"))
        r = run([wintool, "disk", "new-ids", path("large.img")], check=False)
        assert r.returncode and "ReAgent.xml" in r.stderr and sha256_file(path("large.img")) == was, r
        fs("rm", path("large.img"), "windows", REAGENT)
        out = json.loads(run([wintool, "disk", "new-ids", path("large.img")]).stdout)
        assert out["recovery_config"] is False and out["mounted_devices"] == 2, out
        os.unlink(path("large.img"))

        # A new disk on a snapshot; what it stands on does not change.
        before = sha256_file(path("base.vhdx"))
        ids = json.loads(run([wintool, "disk", "derive", path("base.vhdx"), path("copy.vhdx"), "--new-ids"]).stdout)["ids"]
        derived = [uuid.UUID(ids["disk_id"])] + [uuid.UUID(p["id"]) for p in ids["partitions"]]
        assert not set(derived) & (set(old) | set(new)), (old, new, derived)
        contents(path("copy.vhdx"), derived)
        contents(path("base.vhdx"), [disk_id, esp_id, win_id])
        assert sha256_file(path("base.vhdx")) == before
        # Without the switch it is the same disk as before.
        run([wintool, "disk", "derive", path("base.vhdx"), path("same.vhdx")])
        contents(path("same.vhdx"), old)

        # Windows partitions without a boot store: refused, and there is no new disk.
        run(["qemu-img", "convert", "-O", "vhdx", empty, path("empty.vhdx")])
        r = run([wintool, "disk", "derive", path("empty.vhdx"), path("none.vhdx"), "--new-ids"], check=False)
        assert r.returncode and "BCD" in r.stderr and not os.path.exists(path("none.vhdx")), r
        assert not [n for n in os.listdir(td) if n.endswith(".draft")], os.listdir(td)
        # Another disk has that name already: it stays.
        was = sha256_file(path("copy.vhdx"))
        r = run([wintool, "disk", "derive", path("base.vhdx"), path("copy.vhdx"), "--new-ids"], check=False)
        assert r.returncode and sha256_file(path("copy.vhdx")) == was, r
        was = sha256_file(empty)
        assert run([wintool, "disk", "new-ids", empty], check=False).returncode and sha256_file(empty) == was

        # The store of the recovery environment alone does not make up for the main one.
        for folder in ("/EFI", "/EFI/Microsoft", "/EFI/Microsoft/Recovery"):
            fs("mkdir", empty, "esp", folder, check=False)
        fs("put", empty, "esp", path("BCD"), "/EFI/Microsoft/Recovery/BCD")
        was = sha256_file(empty)
        r = run([wintool, "disk", "new-ids", empty], check=False)
        assert r.returncode and "Boot/BCD" in r.stderr and sha256_file(empty) == was, r

        # A damaged table is not made worse.
        with open(disk, "r+b") as f:
            f.seek(-512 + 60, os.SEEK_END)
            f.write(b"\xff")
        was = sha256_file(disk)
        r = run([wintool, "disk", "new-ids", disk], check=False)
        assert r.returncode and "backup" in r.stderr and sha256_file(disk) == was, r

        # No Windows on it: only the table.
        with open(path("data.img"), "wb") as f:
            f.truncate(64 << 20)
        run(["sgdisk", "-n", "1:2048:40000", "-t", "1:8300", "-n", "2:40960:0", "-t", "2:8300", path("data.img")])
        a = table(path("data.img"))
        assert "boot_store_elements" not in json.loads(run([wintool, "disk", "new-ids", path("data.img")]).stdout)
        assert not set(a) & set(table(path("data.img")))

        # Partitions that share a GUID, or have none: nobody can tell which one is meant.
        for guid in (str(table(path("data.img"))[1]), str(uuid.UUID(int=0))):
            run(["sgdisk", "-u", "2:" + guid, path("data.img")])
            was = sha256_file(path("data.img"))
            r = run([wintool, "disk", "new-ids", path("data.img")], check=False)
            assert r.returncode and "partition 2" in r.stderr and sha256_file(path("data.img")) == was, r
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
