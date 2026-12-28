#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""image add-driver-pack and set-boot-disk on a small image: what they report, that a
second run writes nothing, and that a failure leaves the image as it was. Skipped (77)
without wimlib-imagex or openssl."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from sipolicy_disks_test import make_minimal_system_hive

wintool = ""
INF = """[Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {{4d36e97d-e325-11ce-bfc1-08002be10318}}
Provider = "Test"
CatalogFile = {name}.cat
DriverVer = 12/28/2026,{version}
[DestinationDirs]
DefaultDestDir = 13
[SourceDisksNames]
1 = "Disk",,,""
[SourceDisksFiles]
{name}.sys = 1,,
[Manufacturer]
"Test" = Models,NTARM64
[Models.NTARM64]
"Device {name}" = Inst, ROOT\\{name}
[Inst.NT]
CopyFiles = Copy
[Copy]
{name}.sys
[Inst.NT.Services]
AddService = {name}, 2, Svc
[Svc]
ServiceType = 1
StartType = {start}
ErrorControl = 1
ServiceBinary = %13%\\{name}.sys
"""


def run(*args):
    return subprocess.run([wintool, *map(str, args)], text=True, capture_output=True,
                          env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})


def ok(*args):
    r = run(*args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return [json.loads(line) for line in r.stdout.splitlines()] if "--progress" in args else json.loads(r.stdout)


def fails(code, disk, *args, **details):
    before = digest(disk)
    r = run(*args)
    assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
    e = json.loads(r.stderr.splitlines()[-1])
    assert e["error_code"] == code and all(e["details"].get(k) == v for k, v in details.items()), (args, e)
    assert digest(disk) == before, args
    return e


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def pack(folder, drivers, **manifest):
    """drivers: name -> version, and what else its entry says."""
    entries = []
    for name, (version, more) in drivers.items():
        d = os.path.join(folder, "drivers", name)
        os.makedirs(d)
        for ext in ("sys", "cat"):
            with open(os.path.join(d, f"{name}.{ext}"), "w") as f:
                f.write(f"{name} {version}")
        with open(os.path.join(d, f"{name}.inf"), "w") as f:
            f.write(INF.format(name=name, version=version, start=0 if name == "winvdisks" else 3))
        entries.append({"id": name, "inf": f"{name}.inf", **more})
    with open(os.path.join(folder, "manifest.json"), "w") as f:
        json.dump({"arch": "arm64", "drivers": entries, **manifest}, f)
    return folder


def main():
    global wintool
    wintool = sys.argv[1]
    if not shutil.which("wimlib-imagex") or not shutil.which("openssl"):
        print("skipped: no wimlib-imagex or no openssl")
        return 77
    with tempfile.TemporaryDirectory() as tmp:
        path = lambda *p: os.path.join(tmp, *p)
        os.makedirs(path("tree/Windows/System32/config"))
        os.makedirs(path("tree/Windows/System32/DriverStore/FileRepository"))
        os.makedirs(path("tree/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"))
        os.makedirs(path("tree/Windows/INF"))
        for hive in ("SYSTEM", "SOFTWARE"):
            with open(path("tree/Windows/System32/config", hive), "wb") as f:
                f.write(make_minimal_system_hive())
        wim, disk = path("a.wim"), path("a.raw")
        subprocess.run(["wimlib-imagex", "capture", path("tree"), wim, "Test", "--compress=none"], check=True, capture_output=True)
        subprocess.run(["wimlib-imagex", "info", wim, "1", "--image-property", "WINDOWS/ARCH=12"], check=True, capture_output=True)
        r = run("build", wim, "--output", disk, "--format", "raw", "--data-only", "--size-mib", 512)
        assert r.returncode == 0, r.stderr
        control = "HKLM\\SYSTEM\\CurrentControlSet"
        ok("image", "set-registry", disk, control + "\\Control\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE", "REG_SZ", "ARM64")
        for key in ("HKLM\\SYSTEM\\DriverDatabase\\DriverPackages", "HKLM\\SYSTEM\\DriverDatabase\\DriverInfFiles",
                    "HKLM\\SYSTEM\\DriverDatabase\\DeviceIds", control + "\\Enum\\ROOT", control + "\\Services"):
            ok("image", "set-registry", disk, key, "test", "REG_SZ", "x")
            ok("image", "reg-delete-value", disk, key, "test")

        one, two = path("one"), path("two")
        both = {"set": "disks", "cert": "a.cer"}
        pack(one, {"winvdisks": ("1.0.0.1", {**both, "rootDevice": "ROOT\\winvdisks"}), "wvdufs": ("1.0.0.1", both), "other": ("3.0.0.0", {})},
             certs=["a.cer", {"path": "b.cer", "stores": ["TrustedPeople"]}])
        pack(two, {"winvdisks": ("1.0.0.2", both), "wvdufs": ("1.0.0.2", both)}, cert="a.cer")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path("key"), "-out", path("one/a.cer"),
                        "-subj", "/CN=Test", "-days", "9"], check=True, capture_output=True)
        shutil.copy(path("one/a.cer"), path("one/b.cer"))  # one certificate under two names
        shutil.copy(path("one/a.cer"), path("two/a.cer"))

        here = ["--partition", "12345678-9abc-def0-1234-56789abcdef0", "--path", "/disks/a.vhdx"]
        fails("driver_not_found", disk, "image", "set-boot-disk", disk, *here, name="winvdisks")
        fails("driver_not_found", disk, "image", "add-driver-pack", disk, one, "--only", "nothing", name="nothing")

        copy = path("b.raw")
        shutil.copyfile(disk, copy)
        out = ok("image", "add-driver-pack", copy, one, "--no-root-devices", "--no-certificates")
        assert out["root_devices"] == [] and out["certificates"] == [] and len(out["drivers"]) == 3 and out["changed"], out
        # Then the devices alone: that is a change as well.
        out = ok("image", "add-driver-pack", copy, one, "--no-certificates")
        assert out["root_devices"][0]["action"] == "added" and {d["status"] for d in out["drivers"]} == {"present"} and out["changed"], out
        os.unlink(copy)

        *events, last = ok("image", "add-driver-pack", disk, one, "--progress")
        assert last["phase"] == "complete", last
        out = last["result"]
        for phase in ("check_drivers", "add_drivers"):
            seen = [(e["done"], e["total"], e.get("item")) for e in events if e["phase"] == phase]
            assert seen == [(0, 3, "winvdisks.inf"), (1, 3, "wvdufs.inf"), (2, 3, "other.inf"), (3, 3, None)], seen
        assert [(d["id"], d["status"], d["from"]) for d in out["drivers"]] == [(n, "added", one) for n in ("winvdisks", "wvdufs", "other")], out
        assert [sorted(s["store"] for s in c["stores"]) for c in out["certificates"]] == [["ROOT", "TrustedPeople", "TrustedPublisher"]], out
        assert [(d["hardware_id"], d["action"]) for d in out["root_devices"]] == [("ROOT\\winvdisks", "added")] and out["changed"], out

        before = digest(disk)
        again = ok("image", "add-driver-pack", disk, one)
        assert {d["status"] for d in again["drivers"]} == {"present"} and not again["changed"], again
        assert [d["action"] for d in again["root_devices"]] == ["present"] and digest(disk) == before

        # A set of two versions, in the image or in the folders; and a driver that cannot be read, after one that can.
        e = fails("driver_invalid", disk, "image", "add-driver-pack", disk, two, "--only", "wvdufs", name="disks")
        assert "winvdisks.inf 1.0.0.1" in e["error"] and "wvdufs.inf 1.0.0.2" in e["error"], e
        broken = pack(path("broken"), {"good": ("1.0.0.0", {}), "zbad": ("1.0.0.0", {})})
        with open(os.path.join(broken, "drivers/zbad/zbad.inf"), "w") as f:
            f.write("[Version]\nSignature=\"$WINDOWS NT$\"\n")
        fails("driver_invalid", disk, "image", "add-driver-pack", disk, broken, name="zbad.inf")
        assert not [n for n in ok("fs", "ls", disk, "windows", "/Windows/System32/DriverStore/FileRepository")["entries"] if n["name"].startswith("good")]

        boot = ok("image", "set-boot-disk", disk, *here)
        assert boot["device"] == "ROOT\\winvdisks\\0000" and boot["version"] == "1.0.0.1" and boot["changed"], boot
        # The driver does not know a GUID without its braces.
        assert boot["partition"] == "{12345678-9abc-def0-1234-56789abcdef0}", boot
        before = digest(disk)
        assert not ok("image", "set-boot-disk", disk, "--partition", boot["partition"], *here[2:])["changed"], boot
        assert not ok("image", "set-boot-disk", disk, *here)["changed"] and digest(disk) == before

        # The folder given last has the say, and the device that Windows starts from gets its driver at once.
        out = ok("image", "add-driver-pack", disk, one, two)
        assert [(d["id"], d["status"], d["from"]) for d in out["drivers"]] == [
            ("winvdisks", "added", two), ("wvdufs", "added", two), ("other", "present", one)], out
        assert out["drivers"][0]["bound"] == ["ROOT\\winvdisks\\0000"], out
        boot = ok("image", "set-boot-disk", disk, *here)
        assert boot["version"] == "1.0.0.2" and not boot["changed"], boot

        # An extension INF whose filter is in the driver itself now: it goes, its service and the filter stay.
        filters = "AddService = pilfilter, , FilterSvc\n[FilterSvc]\nServiceType = 1\nStartType = 3\nErrorControl = 1\n" \
                  "ServiceBinary = %13%\\{name}.sys\n[Inst.NT.Filters]\nAddFilter = pilfilter, , Filter\n[Filter]\nFilterPosition = Upper\n"

        def with_filter(folder, name, extension=False):
            at = os.path.join(folder, "drivers", name, name + ".inf")
            with open(at) as f:
                text = f.read()
            text = text.replace("[Svc]\n", filters.format(name=name) + "[Svc]\n")
            if extension:
                text = text.replace("Class = System", "Class = Extension").replace("4d36e97d-e325-11ce-bfc1-08002be10318", "e2f84ce7-8efa-411c-aa69-97454ca4cb57")
                text = text.replace("DriverVer", "ExtensionId = {11111111-2222-3333-4444-555555555555}\nDriverVer")
                text = text.replace("ROOT\\" + name, "ROOT\\pil").replace(f"AddService = {name}, 2, Svc\n", "")
            with open(at, "w") as f:
                f.write(text)

        def stored():
            entries = ok("fs", "ls", disk, "windows", "/Windows/System32/DriverStore/FileRepository")["entries"]
            return sorted(n["name"].split("_")[0] for n in entries if n["name"].startswith(("pil", "foreign")))

        old = pack(path("old"), {"pil": ("1.0.0.0", {"rootDevice": "ROOT\\pil"}), "pilext": ("1.0.0.0", {})})
        with_filter(old, "pilext", extension=True)
        new = pack(path("new"), {"pil": ("2.0.0.0", {"rootDevice": "ROOT\\pil", "replaces": ["PilExt.inf", "none.inf"]})})
        with_filter(new, "pil")
        out = ok("image", "add-driver-pack", disk, old, "--no-certificates")
        assert out["removed"] == [] and stored() == ["pil.inf", "pilext.inf"], out
        ext = next(d["published_name"] for d in out["drivers"] if d["id"] == "pilext")
        device = control + "\\Enum\\ROOT\\pil\\0000"
        listed = device + "\\Properties\\{540b947e-8b40-45bc-a8a2-6a0b894cbda2}\\000F"
        multi = lambda *items: ("\0".join(items) + "\0\0").encode("utf-16-le").hex()
        ok("image", "set-registry", disk, device, "UpperFilters", "REG_MULTI_SZ", "pilfilter")
        ok("image", "set-registry", disk, listed, "", "REG_BINARY", multi(ext + ":x", "oem99.inf:y"))

        # A driver of somebody else that has the same name is not touched, and nothing changes when the pack is wrong.
        foreign = pack(path("foreign"), {"pil": ("2.0.0.0", {"replaces": ["pilext.inf"]})})
        at = os.path.join(foreign, "drivers/pil/pil.inf")
        with open(at) as f:
            text = f.read()
        with open(at, "w") as f:
            f.write(text.replace('Provider = "Test"', 'Provider = "Other"'))
        copy = path("b.raw")
        shutil.copyfile(disk, copy)
        assert ok("image", "add-driver-pack", copy, foreign, "--no-certificates")["removed"] == []
        os.unlink(copy)
        for bad in ("pilext", "../pilext.inf", 3):
            shutil.rmtree(path("wrong"), ignore_errors=True)
            wrong = pack(path("wrong"), {"pil": ("3.0.0.0", {"replaces": [bad]})})
            before = digest(disk)
            assert run("image", "add-driver-pack", disk, wrong, "--no-certificates").returncode == 1 and digest(disk) == before, bad

        out = ok("image", "add-driver-pack", disk, old, new, "--no-certificates")
        assert [(d["id"], d["status"]) for d in out["drivers"]] == [("pil", "added")] and out["changed"], out
        [gone] = out["removed"]
        assert (gone["published_name"], gone["original_file_name"], gone["replaced_by"], gone["services_removed"]) == (ext, "pilext.inf", "pil", []), gone
        assert stored() == ["pil.inf", "pil.inf"], stored()
        values = lambda key: {v["name"]: v for v in ok("image", "reg-list", disk, key)["values"]}
        assert values(control + "\\Services\\pilfilter")["ImagePath"]["data"].lower().endswith("pil.sys"), values(control + "\\Services\\pilfilter")
        assert values(device)["UpperFilters"]["data"] == ["pilfilter"], values(device)
        assert values(listed)[""]["hex"] == multi("oem99.inf:y"), values(listed)
        before = digest(disk)
        again = ok("image", "add-driver-pack", disk, new, "--no-certificates")
        assert again["removed"] == [] and not again["changed"] and digest(disk) == before, again
    print("driver pack: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
