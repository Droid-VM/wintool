#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Manifest-less driver packs, windows-drivers-replaces.txt in add-driver and
add-driver-pack, ZIP/folder/single-driver layouts, and structured driver_pack_invalid
errors. Skipped (77) without wimlib-imagex or openssl."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

from sipolicy_disks_test import make_minimal_system_hive

wintool = ""

INF = """[Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {{4d36e97d-e325-11ce-bfc1-08002be10318}}
Provider = "{provider}"
CatalogFile = {name}.cat
DriverVer = 12/29/2026,{version}
[DestinationDirs]
DefaultDestDir = 13
[SourceDisksNames]
1 = "Disk",,,""
[SourceDisksFiles]
{name}.sys = 1,,
[Manufacturer]
"{provider}" = Models,NTARM64
[Models.NTARM64]
"Device {name}" = Inst, {hwid}
[Inst.NT]
CopyFiles = Copy
[Copy]
{name}.sys
[Inst.NT.Services]
AddService = {name}, 2, Svc
[Svc]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %13%\\{name}.sys
"""

FILTERS = """AddService = qcPILFC, , FilterSvc
[FilterSvc]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %13%\\{name}.sys
[Inst.NT.Filters]
AddFilter = qcPILFC, , Filter
[Filter]
FilterPosition = Upper
"""


def run(*args):
    return subprocess.run(
        [wintool, *map(str, args)],
        text=True,
        capture_output=True,
        env={**os.environ, "WINTOOL_JSON_ERRORS": "1"},
    )


def ok(*args):
    r = run(*args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def fails(code, disk, *args, **details):
    before = digest(disk)
    r = run(*args)
    assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
    assert "open UUP file" not in r.stderr, (args, r.stderr)
    e = json.loads(r.stderr.splitlines()[-1])
    assert e["error_code"] == code, (args, e)
    for k, v in details.items():
        if v is None:
            assert e["details"].get(k), (args, k, e)
        else:
            assert e["details"].get(k) == v, (args, k, v, e)
    assert digest(disk) == before, args
    return e


def write_driver(folder, name, version="1.0.0.0", provider="Qualcomm Technologies, Inc.",
                 hwid=None, extension=False, with_filter=False):
    os.makedirs(folder, exist_ok=True)
    for ext in ("sys", "cat"):
        with open(os.path.join(folder, f"{name}.{ext}"), "w") as f:
            f.write(f"{name} {version}")
    text = INF.format(name=name, version=version, provider=provider, hwid=hwid or f"ROOT\\{name}")
    if with_filter:
        text = text.replace("[Svc]\n", FILTERS.format(name=name) + "[Svc]\n")
    if extension:
        text = text.replace("Class = System", "Class = Extension")
        text = text.replace("4d36e97d-e325-11ce-bfc1-08002be10318", "e2f84ce7-8efa-411c-aa69-97454ca4cb57")
        text = text.replace("DriverVer", "ExtensionId = {11111111-2222-3333-4444-555555555555}\nDriverVer")
        text = text.replace(f"AddService = {name}, 2, Svc\n", "")
    with open(os.path.join(folder, f"{name}.inf"), "w") as f:
        f.write(text)


def stored_infs(disk):
    entries = ok("fs", "ls", disk, "windows", "/Windows/System32/DriverStore/FileRepository")["entries"]
    return sorted(n["name"].split("_")[0].lower() for n in entries if "_" in n["name"])


def make_zip(src_dir, zip_path, prefix=""):
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(src_dir):
            for fname in sorted(files):
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, src_dir)
                arc = os.path.join(prefix, rel) if prefix else rel
                zf.write(full, arc)


def make_base_disk(tmp):
    path = lambda *p: os.path.join(tmp, *p)
    os.makedirs(path("tree/Windows/System32/config"))
    os.makedirs(path("tree/Windows/System32/DriverStore/FileRepository"))
    os.makedirs(path("tree/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"))
    os.makedirs(path("tree/Windows/INF"))
    for hive in ("SYSTEM", "SOFTWARE"):
        with open(path("tree/Windows/System32/config", hive), "wb") as f:
            f.write(make_minimal_system_hive())
    wim, disk = path("base.wim"), path("base.raw")
    subprocess.run(["wimlib-imagex", "capture", path("tree"), wim, "Test", "--compress=none"],
                   check=True, capture_output=True)
    subprocess.run(["wimlib-imagex", "info", wim, "1", "--image-property", "WINDOWS/ARCH=12"],
                   check=True, capture_output=True)
    r = run("build", wim, "--output", disk, "--format", "raw", "--data-only", "--size-mib", 512)
    assert r.returncode == 0, r.stderr
    control = "HKLM\\SYSTEM\\CurrentControlSet"
    ok("image", "set-registry", disk, control + "\\Control\\Session Manager\\Environment",
       "PROCESSOR_ARCHITECTURE", "REG_SZ", "ARM64")
    for key in (
        "HKLM\\SYSTEM\\DriverDatabase\\DriverPackages",
        "HKLM\\SYSTEM\\DriverDatabase\\DriverInfFiles",
        "HKLM\\SYSTEM\\DriverDatabase\\DeviceIds",
        control + "\\Enum\\ROOT",
        control + "\\Services",
    ):
        ok("image", "set-registry", disk, key, "test", "REG_SZ", "x")
        ok("image", "reg-delete-value", disk, key, "test")
    return disk


def main():
    global wintool
    wintool = sys.argv[1]
    if not shutil.which("wimlib-imagex") or not shutil.which("openssl"):
        print("skipped: no wimlib-imagex or no openssl")
        return 77

    with tempfile.TemporaryDirectory(prefix="wintool-drvpack-opt-") as tmp:
        path = lambda *p: os.path.join(tmp, *p)
        base = make_base_disk(tmp)
        control = "HKLM\\SYSTEM\\CurrentControlSet"

        # 1. Missing / non-directory DIR gives driver_pack_invalid with path & reason (not "open UUP file").
        missing = path("does-not-exist")
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, missing, path=missing, reason=None)
        not_a_dir = path("plain.txt")
        with open(not_a_dir, "w") as f:
            f.write("hello")
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, not_a_dir, path=not_a_dir, reason=None)

        # 2. Folder with zero INFs fails with driver_not_found.
        empty_dir = path("empty-pack")
        os.makedirs(os.path.join(empty_dir, "certificates"))
        with open(os.path.join(empty_dir, "README.txt"), "w") as f:
            f.write("no drivers here")
        fails("driver_not_found", base, "image", "add-driver-pack", base, empty_dir, name=empty_dir)

        # 3. Single driver folder with no manifest.json, no certificates/, no replaces file.
        single_dir = path("solo_drv")
        write_driver(single_dir, "solo", version="1.0.0.1", provider="TestVendor")
        d1 = path("single_pack.raw")
        shutil.copyfile(base, d1)
        out = ok("image", "add-driver-pack", d1, single_dir)
        assert [(d["id"], d["status"]) for d in out["drivers"]] == [("solo_drv", "added")], out
        assert out["certificates"] == [] and out["removed"] == [] and out["changed"], out
        before = digest(d1)
        again = ok("image", "add-driver-pack", d1, single_dir)
        assert not again["changed"] and digest(d1) == before, again
        os.unlink(d1)

        d2 = path("single_add.raw")
        shutil.copyfile(base, d2)
        out = ok("image", "add-driver", d2, single_dir)
        assert len(out["drivers"]) == 1 and stored_infs(d2) == ["solo.inf"], (out, stored_infs(d2))
        os.unlink(d2)

        # Prepare a disk seeded with old qcpilfilter8750.inf (Qualcomm) + foreignfilter.inf (Other).
        seeded = path("seeded.raw")
        shutil.copyfile(base, seeded)
        old_ext = path("seed_old_ext")
        write_driver(old_ext, "qcpilfilter8750", version="1.0.0.0",
                     provider="Qualcomm Technologies, Inc.", hwid="ACPI\\QCOMF10C",
                     extension=True, with_filter=True)
        foreign_ext = path("seed_foreign")
        write_driver(foreign_ext, "foreignfilter", version="1.0.0.0",
                     provider="OtherVendor", hwid="ACPI\\QCOMF10C",
                     extension=True, with_filter=True)
        ok("image", "add-driver", seeded, old_ext)
        ok("image", "add-driver", seeded, foreign_ext)
        assert stored_infs(seeded) == ["foreignfilter.inf", "qcpilfilter8750.inf"], stored_infs(seeded)

        # Build a manifest-less pack like pkg-261229-r24 (subfolders + certificates/ + windows-drivers-replaces.txt).
        r24_like = path("r24_like")
        write_driver(os.path.join(r24_like, "qcpil"), "qcpil", version="2.0.0.0",
                     provider="Qualcomm Technologies, Inc.", hwid="ACPI\\QCOMF10C", with_filter=True)
        write_driver(os.path.join(r24_like, "alpha"), "alpha", version="1.2.3.4",
                     provider="Qualcomm Technologies, Inc.")
        os.makedirs(os.path.join(r24_like, "certificates"))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", path("cakey"), "-out", os.path.join(r24_like, "certificates/root.crt"),
             "-subj", "/CN=PackTestRoot", "-days", "9"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "x509", "-in", os.path.join(r24_like, "certificates/root.crt"),
             "-outform", "DER", "-out", os.path.join(r24_like, "certificates/root.cer")],
            check=True, capture_output=True,
        )
        with open(os.path.join(r24_like, "windows-drivers-replaces.txt"), "w") as f:
            f.write("# folder in this package\tINF that it replaces\n"
                    "qcpil\tqcpilfilter8750.inf\n"
                    "qcpil\tnonexistent_old.inf\n"
                    "qcpil\tforeignfilter.inf\n")

        # 4. add-driver-pack without manifest.json: installs folders, certs (deduped), and replaces old same-provider INF.
        d3 = path("pack_nomani.raw")
        shutil.copyfile(seeded, d3)
        out = ok("image", "add-driver-pack", d3, r24_like)
        assert [(d["id"], d["status"]) for d in out["drivers"]] == [("alpha", "added"), ("qcpil", "added")], out
        assert [sorted(s["store"] for s in c["stores"]) for c in out["certificates"]] == [
            ["ROOT", "TrustedPublisher"]
        ], out["certificates"]
        assert [(r["original_file_name"], r["replaced_by"]) for r in out["removed"]] == [
            ("qcpilfilter8750.inf", "qcpil")
        ], out["removed"]
        assert stored_infs(d3) == ["alpha.inf", "foreignfilter.inf", "qcpil.inf"], stored_infs(d3)
        before = digest(d3)
        again = ok("image", "add-driver-pack", d3, r24_like)
        assert not again["changed"] and again["removed"] == [] and digest(d3) == before, again
        os.unlink(d3)

        # 5a. add-driver --recurse on manifest-less folder honors windows-drivers-replaces.txt.
        d4 = path("add_dir.raw")
        shutil.copyfile(seeded, d4)
        out = ok("image", "add-driver", d4, r24_like, "--recurse")
        assert len(out["drivers"]) == 2, out
        assert [(r["original_file_name"], r["replaced_by"]) for r in out["removed"]] == [
            ("qcpilfilter8750.inf", "qcpil")
        ], out
        assert stored_infs(d4) == ["alpha.inf", "foreignfilter.inf", "qcpil.inf"], stored_infs(d4)
        os.unlink(d4)

        # 5b. add-driver on flat ZIP and wrapped ZIP both honor windows-drivers-replaces.txt.
        for label, prefix in (("flat", ""), ("wrapped", "pkg-261229-r24")):
            zpath = path(f"r24_{label}.zip")
            make_zip(r24_like, zpath, prefix=prefix)
            dz = path(f"add_zip_{label}.raw")
            shutil.copyfile(seeded, dz)
            out = ok("image", "add-driver", dz, zpath)
            assert len(out["drivers"]) == 2, (label, out)
            assert [(r["original_file_name"], r["replaced_by"]) for r in out["removed"]] == [
                ("qcpilfilter8750.inf", "qcpil")
            ], (label, out)
            assert stored_infs(dz) == ["alpha.inf", "foreignfilter.inf", "qcpil.inf"], (label, stored_infs(dz))
            os.unlink(dz)
            os.unlink(zpath)

        # 6. windows-drivers-replaces.txt naming an INF absent from the image succeeds with removed=[].
        absent_pack = path("absent_replaces")
        write_driver(os.path.join(absent_pack, "alpha"), "alpha", version="1.0.0.0", provider="TestVendor")
        with open(os.path.join(absent_pack, "windows-drivers-replaces.txt"), "w") as f:
            f.write("alpha\tnever_installed.inf\n")
        for mode in ("pack", "add"):
            da = path(f"absent_{mode}.raw")
            shutil.copyfile(base, da)
            out = ok("image", "add-driver-pack", da, absent_pack) if mode == "pack" else ok(
                "image", "add-driver", da, absent_pack, "--recurse"
            )
            assert out.get("removed", []) == [] and stored_infs(da) == ["alpha.inf"], (mode, out)
            os.unlink(da)

        # 7. When manifest.json exists, it takes precedence over folder scanning and windows-drivers-replaces.txt.
        with_manifest = path("with_manifest")
        write_driver(os.path.join(with_manifest, "drivers/alpha"), "alpha", version="1.0.0.0",
                     provider="Qualcomm Technologies, Inc.")
        write_driver(os.path.join(with_manifest, "qcpil"), "qcpil", version="2.0.0.0",
                     provider="Qualcomm Technologies, Inc.", hwid="ACPI\\QCOMF10C", with_filter=True)
        with open(os.path.join(with_manifest, "windows-drivers-replaces.txt"), "w") as f:
            f.write("qcpil\tqcpilfilter8750.inf\n")
        with open(os.path.join(with_manifest, "manifest.json"), "w") as f:
            json.dump({"arch": "arm64", "drivers": [{"id": "alpha_only", "path": "drivers/alpha"}]}, f)
        dm = path("manifest_wins.raw")
        shutil.copyfile(seeded, dm)
        out = ok("image", "add-driver-pack", dm, with_manifest)
        assert [(d["id"], d["status"]) for d in out["drivers"]] == [("alpha_only", "added")], out
        assert out["removed"] == [] and stored_infs(dm) == [
            "alpha.inf", "foreignfilter.inf", "qcpilfilter8750.inf"
        ], (out, stored_infs(dm))
        os.unlink(dm)

        # 8. Invalid windows-drivers-replaces.txt fails cleanly with driver_pack_invalid and leaves disk untouched.
        bad_rep = path("bad_replaces")
        write_driver(os.path.join(bad_rep, "qcpil"), "qcpil", version="2.0.0.0")
        rep_file = os.path.join(bad_rep, "windows-drivers-replaces.txt")
        with open(rep_file, "w") as f:
            f.write("qcpil\t../evil.inf\n")
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, bad_rep, path=rep_file, reason=None)
        fails("driver_pack_invalid", base, "image", "add-driver", base, bad_rep, "--recurse", path=rep_file, reason=None)

        # 9. add-driver on an image that already has some same-version drivers skips present ones,
        # installs new ones, still runs windows-drivers-replaces.txt, and reports present on single INF too.
        partial = path("partial_present.raw")
        shutil.copyfile(seeded, partial)
        ok("image", "add-driver", partial, os.path.join(r24_like, "alpha"))
        out = ok("image", "add-driver", partial, r24_like, "--recurse")
        assert out["added"] == 1 and out["present"] == 1 and out["changed"] is True, out
        statuses = {d["original_file_name"].lower(): d["status"] for d in out["drivers"]}
        assert statuses == {"alpha.inf": "present", "qcpil.inf": "added"}, (statuses, out)
        assert [(r["original_file_name"], r["replaced_by"]) for r in out["removed"]] == [
            ("qcpilfilter8750.inf", "qcpil")
        ], out
        assert stored_infs(partial) == ["alpha.inf", "foreignfilter.inf", "qcpil.inf"], stored_infs(partial)

        # Second run of the whole folder: everything present, nothing removed, zero disk writes.
        before = digest(partial)
        again = ok("image", "add-driver", partial, r24_like, "--recurse")
        assert again["added"] == 0 and again["present"] == 2 and again["removed"] == [] and again["changed"] is False, again
        assert digest(partial) == before

        # Single INF already present: returns status=present (exit 0) and writes nothing.
        one_inf = os.path.join(r24_like, "alpha", "alpha.inf")
        single_again = ok("image", "add-driver", partial, one_inf)
        assert single_again["added"] == 0 and single_again["present"] == 1 and single_again["removed"] == [], single_again
        assert single_again["changed"] is False and single_again["drivers"][0]["status"] == "present", single_again
        assert digest(partial) == before

        # 10. SHOULD-2 Trigger 1: same INF bytes + arch, DIFFERENT .sys payload MUST NOT be skipped as present!
        diff_payload = path("alpha_diff_payload")
        shutil.copytree(os.path.join(r24_like, "alpha"), diff_payload)
        with open(os.path.join(diff_payload, "alpha.sys"), "w") as f:
            f.write("TAMPERED PAYLOAD BYTES")
        fails("driver_conflict", partial, "image", "add-driver", partial, diff_payload, name="alpha.inf")
        fails("driver_conflict", partial, "image", "add-driver", partial, diff_payload, "--force", name="alpha.inf")
        fails("driver_conflict", partial, "image", "add-driver-pack", partial, diff_payload, name="alpha.inf")

        # 11. SHOULD-2 Trigger 2: --force on already-present non-boot driver with identical payload and no Enum match
        # is a no-op and MUST report status=present, added=0, changed=False, writing zero bytes.
        before = digest(partial)
        force_noop_add = ok("image", "add-driver", partial, os.path.join(r24_like, "alpha"), "--force")
        assert force_noop_add["added"] == 0 and force_noop_add["present"] == 1 and force_noop_add["changed"] is False, force_noop_add
        assert force_noop_add["drivers"][0]["status"] == "present" and digest(partial) == before, force_noop_add

        force_noop_pack = ok("image", "add-driver-pack", partial, os.path.join(r24_like, "alpha"), "--force")
        assert force_noop_pack["changed"] is False and force_noop_pack["drivers"][0]["status"] == "present", force_noop_pack
        assert digest(partial) == before
        os.unlink(partial)

        # 12. SHOULD-3 Trigger 1: Case-insensitive Manifest.json MUST be recognized (not silently bypassed).
        case_manifest = path("case_manifest")
        write_driver(os.path.join(case_manifest, "drivers/alpha"), "alpha", version="1.0.0.0",
                     provider="Qualcomm Technologies, Inc.")
        write_driver(os.path.join(case_manifest, "qcpil"), "qcpil", version="2.0.0.0",
                     provider="Qualcomm Technologies, Inc.", hwid="ACPI\\QCOMF10C", with_filter=True)
        with open(os.path.join(case_manifest, "windows-drivers-replaces.txt"), "w") as f:
            f.write("qcpil\tqcpilfilter8750.inf\n")
        with open(os.path.join(case_manifest, "Manifest.json"), "w") as f:
            json.dump({"arch": "arm64", "drivers": [{"id": "alpha_case", "path": "drivers/alpha"}]}, f)
        dc = path("case_manifest.raw")
        shutil.copyfile(seeded, dc)
        out_case = ok("image", "add-driver-pack", dc, case_manifest)
        assert [(d["id"], d["status"]) for d in out_case["drivers"]] == [("alpha_case", "added")], out_case
        assert out_case["removed"] == [] and stored_infs(dc) == [
            "alpha.inf", "foreignfilter.inf", "qcpilfilter8750.inf"
        ], (out_case, stored_infs(dc))
        os.unlink(dc)

        # 13. SHOULD-3 Trigger 2: Symlinks escaping the driver pack root MUST be rejected with driver_pack_invalid.
        outside = path("outside_secret")
        write_driver(outside, "escape", version="1.0.0.0", provider="EvilVendor")
        outside_replaces = path("outside_replaces.txt")
        with open(outside_replaces, "w") as f:
            f.write("alpha\tqcpilfilter8750.inf\n")
        outside_manifest = path("outside_manifest.json")
        with open(outside_manifest, "w") as f:
            json.dump({"arch": "arm64", "drivers": [{"id": "alpha", "path": "alpha"}]}, f)

        # 13a. Manifest-less pack with symlinked driver directory pointing outside pack root
        sym_drv_pack = path("sym_drv_pack")
        os.makedirs(sym_drv_pack)
        os.symlink(outside, os.path.join(sym_drv_pack, "escape"))
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, sym_drv_pack)

        # 13b. Manifest-less pack with symlinked windows-drivers-replaces.txt pointing outside pack root
        sym_rep_pack = path("sym_rep_pack")
        write_driver(os.path.join(sym_rep_pack, "alpha"), "alpha", version="1.0.0.0")
        os.symlink(outside_replaces, os.path.join(sym_rep_pack, "windows-drivers-replaces.txt"))
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, sym_rep_pack)

        # 13c. Manifest-based pack with symlinked manifest.json pointing outside pack root
        sym_man_pack = path("sym_man_pack")
        write_driver(os.path.join(sym_man_pack, "alpha"), "alpha", version="1.0.0.0")
        os.symlink(outside_manifest, os.path.join(sym_man_pack, "manifest.json"))
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, sym_man_pack)

        # 13d. Manifest-based pack with driver path symlink pointing outside pack root
        sym_man_drv = path("sym_man_drv")
        os.makedirs(sym_man_drv)
        os.symlink(outside, os.path.join(sym_man_drv, "linked_drv"))
        with open(os.path.join(sym_man_drv, "manifest.json"), "w") as f:
            json.dump({"arch": "arm64", "drivers": [{"id": "linked", "path": "linked_drv"}]}, f)
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, sym_man_drv)

        # 14. SHOULD-3 Trigger 3: Duplicate driver IDs across manifest-less packs MUST fail (never silently overwrite).
        dup_a = path("dup_a")
        dup_b = path("dup_b")
        write_driver(os.path.join(dup_a, "alpha"), "alpha", version="1.0.0.0", provider="VendorA")
        write_driver(os.path.join(dup_b, "alpha"), "alpha", version="2.0.0.0", provider="VendorB")
        fails("driver_pack_invalid", base, "image", "add-driver-pack", base, dup_a, dup_b)

        # 15. Report-4 SHOULD-1: Re-importing an existing package with a >64 MiB payload file MUST
        #     succeed as present (NOT fail with false driver_conflict from a 64 MiB readback cap).
        big_disk = path("big_payload.raw")
        shutil.copyfile(base, big_disk)
        big_dir = path("bigdrv")
        write_driver(big_dir, "bigdrv", version="1.0.0.0")
        with open(os.path.join(big_dir, "bigdrv.sys"), "wb") as f:
            f.truncate(65 * 1024 * 1024)
        r_big1 = ok("image", "add-driver", big_disk, big_dir)
        assert r_big1["added"] == 1 and r_big1["changed"] is True, r_big1
        before_big = digest(big_disk)
        r_big2 = ok("image", "add-driver", big_disk, big_dir)
        assert r_big2["added"] == 0 and r_big2["present"] == 1 and r_big2["changed"] is False, r_big2
        assert r_big2["drivers"][0]["status"] == "present", r_big2
        assert digest(big_disk) == before_big

    print("driver pack optional manifest: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
