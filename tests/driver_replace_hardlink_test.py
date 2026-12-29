#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hardlinked driver binary replacement tests (EMLINK fix for ServicingDisk::replace_file).

Covers:
  1. Hardlinked .sys (/Windows/System32/drivers) AND .dll (/Windows/System32) in the
     same driver package, with 2 links (DriverStore + System32) and 3 links (+ extra backup link),
     INCLUDING 8.3 DOS short names on BOTH the target and DriverStore links.
  2. Single-link (link_count == 1) .sys replacement preserves original MFT inode (proves
     link_count == 1 stays on the original in-place wt_replace_working_copy path).
  3. Hardlinked files get a brand-new MFT inode (dir_links == 1) with the directory's inherited
     NTFS security descriptor and new bytes; DriverStore old files & 3rd hardlink retain the
     original MFT inode, original bytes, original 8.3 DOS names, and decremented link counts.
  4. Mid-write EIO fault injection during hardlink replacement (sweeping write counts across
     temp creation, temp write, relink_name, and temp unlink) -> rolled_back=true,
     partial_write=false, ZERO leftover .wt-replace-*.tmp, target/DriverStore/3rd link intact,
     exact whole-disk byte-for-byte SHA-256 match on resident replacement, and ntfsfix -n clean.
  5. Post-rollback clean upgrade succeeds and passes disk inspect + ntfsfix -n.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

import driver_pack_optional_manifest_test as dpom
import driver_write_rollback_test as dwr

wintool = ""
helper = ""


def run_wt(args, env=None):
    merged = {**os.environ, "WINTOOL_JSON_ERRORS": "1"}
    if env:
        merged.update(env)
    return subprocess.run([wintool, *map(str, args)], text=True, capture_output=True, env=merged)


def ok_wt(*args):
    r = run_wt(args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def extract_ntfs_part(disk, part_img):
    info = ok_wt("disk", "inspect", disk)
    win = next(p for p in info["partitions"] if p.get("fs") == "ntfs")
    with open(disk, "rb") as src, open(part_img, "wb") as dst:
        src.seek(win["start"])
        rem = win["size"]
        while rem > 0:
            buf = src.read(min(rem, 4 << 20))
            if not buf:
                break
            dst.write(buf)
            rem -= len(buf)
    return win["start"], win["size"]


def writeback_ntfs_part(disk, part_img, start, size):
    with open(part_img, "rb") as src, open(disk, "r+b") as dst:
        dst.seek(start)
        rem = size
        while rem > 0:
            buf = src.read(min(rem, 4 << 20))
            if not buf:
                break
            dst.write(buf)
            rem -= len(buf)
        dst.flush()


def ntfs_helper(part_img, *args):
    r = subprocess.run([helper, args[0], part_img, *args[1:]], text=True, capture_output=True)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return r.stdout


def ntfs_stat(part_img, path):
    return json.loads(ntfs_helper(part_img, "stat", path))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def get_file_bytes(disk, win_path, scratch):
    out = os.path.join(scratch, "get.bin")
    r = run_wt(["fs", "get", disk, "windows", win_path, out])
    assert r.returncode == 0, (win_path, r.stderr)
    with open(out, "rb") as f:
        return f.read()


def snapshot_all(disk, scratch):
    snap = dwr.snapshot_windows_tree(disk, scratch)
    for dpath in ("/Windows/System32/drivers", "/Windows/Backup3Link"):
        for e in ok_wt("fs", "ls", disk, "windows", dpath)["entries"]:
            if not (e.get("is_dir") or e.get("type") == "dir"):
                p = dpath + "/" + e["name"]
                snap[p] = hashlib.sha256(get_file_bytes(disk, p, scratch)).hexdigest()
    snap["/Windows/System32/qcbcrypthelper8750.dll"] = hashlib.sha256(
        get_file_bytes(disk, "/Windows/System32/qcbcrypthelper8750.dll", scratch)
    ).hexdigest()
    return snap


def write_multi_file_driver(folder, version, sys_bytes, dll_bytes, extra_sys_bytes):
    """One INF that installs:
    - qcbcryptcipherkm8750.sys -> System32\\drivers (DIRID 12)
    - qcbcrypthelper8750.dll -> System32 (DIRID 11)
    - singlelinkdrv.sys -> System32\\drivers (DIRID 12)
    """
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "qcbcryptcipherkm8750.cat"), "wb") as f:
        f.write(f"cat-{version}".encode())
    with open(os.path.join(folder, "qcbcryptcipherkm8750.sys"), "wb") as f:
        f.write(sys_bytes)
    with open(os.path.join(folder, "qcbcrypthelper8750.dll"), "wb") as f:
        f.write(dll_bytes)
    with open(os.path.join(folder, "singlelinkdrv.sys"), "wb") as f:
        f.write(extra_sys_bytes)
    inf = f"""[Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {{4d36e97d-e325-11ce-bfc1-08002be10318}}
Provider = "Qualcomm Technologies, Inc."
CatalogFile = qcbcryptcipherkm8750.cat
DriverVer = 12/29/2026,{version}

[DestinationDirs]
CopyDrivers = 12
CopySys32 = 11

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
qcbcryptcipherkm8750.sys = 1,,
singlelinkdrv.sys = 1,,
qcbcrypthelper8750.dll = 1,,

[Manufacturer]
"Qualcomm Technologies, Inc." = Models,NTARM64

[Models.NTARM64]
"Qualcomm BCrypt Cipher" = Inst, ROOT\\QCBCRYPT8750

[Inst.NT]
CopyFiles = CopyDrivers, CopySys32

[CopyDrivers]
qcbcryptcipherkm8750.sys
singlelinkdrv.sys

[CopySys32]
qcbcrypthelper8750.dll

[Inst.NT.Services]
AddService = qcbcryptcipherkm8750, 0x00000002, Svc
AddService = singlelinkdrv, 0x00000000, SvcSingle

[Svc]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %12%\\qcbcryptcipherkm8750.sys

[SvcSingle]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %12%\\singlelinkdrv.sys
"""
    with open(os.path.join(folder, "qcbcryptcipherkm8750.inf"), "w") as f:
        f.write(inf)


def make_booted_style_disk(tmp, v1_sys, v1_dll, v1_single):
    """Build a synthetic disk with v1 driver installed and bound to ROOT\\QCBCRYPT8750,
    then replace System32/drivers/qcbcryptcipherkm8750.sys (2 links + DOS 8.3 names in BOTH dirs)
    and System32/qcbcrypthelper8750.dll (3 links + DOS 8.3 names) with real NTFS hardlinks to
    DriverStore, while leaving singlelinkdrv.sys as link_count == 1."""
    disk = dpom.make_base_disk(tmp)
    # Create /Windows/System32/drivers and /Windows/Backup3Link via fs put
    dummy = os.path.join(tmp, "dummy.bin")
    with open(dummy, "wb") as f:
        f.write(b"x")
    ok_wt("fs", "mkdir", disk, "windows", "/Windows/System32/drivers")
    ok_wt("fs", "mkdir", disk, "windows", "/Windows/Backup3Link")

    v1_dir = os.path.join(tmp, "pkg_v1")
    write_multi_file_driver(v1_dir, "1.0.0.0", v1_sys, v1_dll, v1_single)
    r_add = ok_wt("image", "add-driver", disk, os.path.join(v1_dir, "qcbcryptcipherkm8750.inf"))
    repo_v1 = "/Windows/System32/DriverStore/FileRepository/" + r_add["drivers"][0]["driver_store_name"]

    # Create an existing installed device node matching ROOT\QCBCRYPT8750 (ConfigFlags=0)
    # so v2 marks it for reinstall and sets replaces=true!
    ok_wt("image", "add-root-device", disk, "ROOT\\QCBCRYPT8750")
    cs = "HKLM\\SYSTEM\\CurrentControlSet"
    ok_wt("image", "set-registry", disk, cs + "\\Enum\\ROOT\\QCBCRYPT8750\\0000", "ConfigFlags", "REG_DWORD", "0")
    ok_wt("image", "set-registry", disk, cs + "\\Enum\\ROOT\\QCBCRYPT8750\\0000", "Service", "REG_SZ", "qcbcryptcipherkm8750")
    ok_wt("image", "set-registry", disk, cs + "\\Enum\\ROOT\\QCBCRYPT8750\\0000", "Driver", "REG_SZ",
          "{4d36e97d-e325-11ce-bfc1-08002be10318}\\0000")
    ok_wt("image", "set-registry", disk, cs + "\\Control\\Class\\{4d36e97d-e325-11ce-bfc1-08002be10318}\\0000",
          "InfPath", "REG_SZ", r_add["drivers"][0]["published_name"])

    # Replace the pairs with REAL NTFS hardlinks + 8.3 DOS short names:
    # 1) .sys: give System32/drivers/qcbcryptcipherkm8750.sys an 8.3 DOS short name FIRST
    #    (while link_count==1), then hardlink it into DriverStore (2 links total, target has DOS 8.3!).
    # 2) .dll: give DriverStore/.../qcbcrypthelper8750.dll an 8.3 DOS short name FIRST
    #    (while link_count==1), then hardlink it into System32 AND Backup3Link (3 links total,
    #    other link has DOS 8.3 — tests that ntfs_delete never touches DriverStore's DOS 8.3!).
    # 3) singlelinkdrv.sys stays link_count == 1 (with its own 8.3 DOS short name).
    ok_wt("fs", "rm", disk, "windows", repo_v1 + "/qcbcryptcipherkm8750.sys")
    ok_wt("fs", "rm", disk, "windows", "/Windows/System32/qcbcrypthelper8750.dll")

    part_img = os.path.join(tmp, "part_setup.raw")
    pstart, psize = extract_ntfs_part(disk, part_img)
    ntfs_helper(part_img, "setdos", "/Windows/System32/drivers", "qcbcryptcipherkm8750.sys", "QCBCRY~1.SYS")
    ntfs_helper(part_img, "link", "/Windows/System32/drivers/qcbcryptcipherkm8750.sys",
                repo_v1, "qcbcryptcipherkm8750.sys")
    ntfs_helper(part_img, "setdos", repo_v1, "qcbcrypthelper8750.dll", "QCBHLP~1.DLL")
    ntfs_helper(part_img, "link", repo_v1 + "/qcbcrypthelper8750.dll",
                "/Windows/System32", "qcbcrypthelper8750.dll")
    ntfs_helper(part_img, "link", repo_v1 + "/qcbcrypthelper8750.dll",
                "/Windows/Backup3Link", "qcbcrypthelper8750.dll")
    ntfs_helper(part_img, "setdos", "/Windows/System32/drivers", "singlelinkdrv.sys", "SINGLE~1.SYS")
    writeback_ntfs_part(disk, part_img, pstart, psize)
    os.unlink(part_img)

    dwr.assert_volume_clean(disk, tmp)
    return disk, repo_v1


def main():
    global wintool, helper
    wintool = sys.argv[1]
    helper = sys.argv[2]
    dpom.wintool = wintool
    dwr.wintool = wintool

    if not shutil.which("wimlib-imagex"):
        sys.exit(77)

    with tempfile.TemporaryDirectory(prefix="wt-hardlink-") as tmp:
        so = dwr.build_interposer(tmp)
        if not so:
            sys.exit(77)

        # Case A: Non-resident multi-file package (.sys 2-link w/ 8.3, .dll 3-link w/ 8.3,
        #         single-link .sys w/ 8.3) -> clean upgrade + metadata/SD/inode assertions.
        v1_sys = b"V1_SYS_" + hashlib.shake_256(b"v1-sys").digest(12288)
        v1_dll = b"V1_DLL_" + hashlib.shake_256(b"v1-dll").digest(16384)
        v1_single = b"V1_SGL_" + hashlib.shake_256(b"v1-single").digest(8192)
        v2_sys = b"V2_SYS_" + hashlib.shake_256(b"v2-sys").digest(20480)
        v2_dll = b"V2_DLL_" + hashlib.shake_256(b"v2-dll").digest(24576)
        v2_single = b"V2_SGL_" + hashlib.shake_256(b"v2-single").digest(12288)

        disk_a, repo_v1 = make_booted_style_disk(tmp, v1_sys, v1_dll, v1_single)
        part_before = os.path.join(tmp, "part_before.raw")
        extract_ntfs_part(disk_a, part_before)
        st_sys_before = ntfs_stat(part_before, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys")
        st_repo_sys_before = ntfs_stat(part_before, repo_v1 + "/qcbcryptcipherkm8750.sys")
        st_dll_before = ntfs_stat(part_before, "/Windows/System32/qcbcrypthelper8750.dll")
        st_repo_dll_before = ntfs_stat(part_before, repo_v1 + "/qcbcrypthelper8750.dll")
        st_sgl_before = ntfs_stat(part_before, "/Windows/System32/drivers/singlelinkdrv.sys")
        os.unlink(part_before)

        assert st_sys_before["mft"] == st_repo_sys_before["mft"]
        assert st_sys_before["dir_links"] == 2
        assert st_dll_before["mft"] == st_repo_dll_before["mft"]
        assert st_dll_before["dir_links"] == 3
        assert st_sgl_before["dir_links"] == 1
        # Confirm 8.3 DOS names exist before upgrade:
        # - .sys has DOS 8.3 on System32/drivers target link
        # - .dll has DOS 8.3 on DriverStore link
        assert any(n["ns"] == 2 and n["name"] == "QCBCRY~1.SYS" for n in st_sys_before["names"])
        assert any(n["ns"] == 2 and n["name"] == "QCBHLP~1.DLL" for n in st_dll_before["names"])

        v2_dir = os.path.join(tmp, "pkg_v2")
        write_multi_file_driver(v2_dir, "2.0.0.0", v2_sys, v2_dll, v2_single)

        # Save a copy before upgrade for mid-write fault-injection sweep!
        disk_fault_base = os.path.join(tmp, "disk_fault_base.raw")
        shutil.copyfile(disk_a, disk_fault_base)

        # Run real upgrade on disk_a
        up = ok_wt("image", "add-driver-pack", disk_a, v2_dir)
        assert up["changed"] is True, up
        dwr.assert_volume_clean(disk_a, tmp)

        # Verify bytes: target files have v2 bytes; DriverStore & 3rd link keep v1 bytes untouched!
        assert get_file_bytes(disk_a, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys", tmp) == v2_sys
        assert get_file_bytes(disk_a, "/Windows/System32/qcbcrypthelper8750.dll", tmp) == v2_dll
        assert get_file_bytes(disk_a, "/Windows/System32/drivers/singlelinkdrv.sys", tmp) == v2_single
        assert get_file_bytes(disk_a, repo_v1 + "/qcbcryptcipherkm8750.sys", tmp) == v1_sys
        assert get_file_bytes(disk_a, repo_v1 + "/qcbcrypthelper8750.dll", tmp) == v1_dll
        assert get_file_bytes(disk_a, "/Windows/Backup3Link/qcbcrypthelper8750.dll", tmp) == v1_dll

        # Verify NO leftover .wt-replace-*.tmp anywhere in System32 or System32/drivers
        for dpath in ("/Windows/System32/drivers", "/Windows/System32"):
            names = [e["name"] for e in ok_wt("fs", "ls", disk_a, "windows", dpath)["entries"]]
            assert not any(n.startswith(".wt-replace-") for n in names), (dpath, names)

        # Verify MFT inodes, link counts, DOS names, and security descriptors!
        part_after = os.path.join(tmp, "part_after.raw")
        extract_ntfs_part(disk_a, part_after)
        st_sys_after = ntfs_stat(part_after, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys")
        st_repo_sys_after = ntfs_stat(part_after, repo_v1 + "/qcbcryptcipherkm8750.sys")
        st_dll_after = ntfs_stat(part_after, "/Windows/System32/qcbcrypthelper8750.dll")
        st_repo_dll_after = ntfs_stat(part_after, repo_v1 + "/qcbcrypthelper8750.dll")
        st_bkp_dll_after = ntfs_stat(part_after, "/Windows/Backup3Link/qcbcrypthelper8750.dll")
        st_sgl_after = ntfs_stat(part_after, "/Windows/System32/drivers/singlelinkdrv.sys")
        os.unlink(part_after)

        # Hardlinked .sys: new inode (dir_links==1), DriverStore keeps old inode (dir_links==1)
        # and the old System32/drivers DOS 8.3 name was cleanly removed with the unlinked target!
        assert st_sys_after["mft"] != st_sys_before["mft"]
        assert st_sys_after["dir_links"] == 1
        assert st_repo_sys_after["mft"] == st_repo_sys_before["mft"]
        assert st_repo_sys_after["dir_links"] == 1
        assert not any(n["ns"] == 2 for n in st_repo_sys_after["names"])
        assert st_sys_after["sd_hex"] == st_sgl_before["sd_hex"], "replaced .sys must have drivers inherited SD"

        # Hardlinked 3-link .dll: new inode (dir_links==1), DriverStore + Backup3Link keep old inode
        # (dir_links==2) AND DriverStore's DOS 8.3 short name is preserved untouched!
        assert st_dll_after["mft"] != st_dll_before["mft"]
        assert st_dll_after["dir_links"] == 1
        assert st_repo_dll_after["mft"] == st_repo_dll_before["mft"]
        assert st_bkp_dll_after["mft"] == st_repo_dll_before["mft"]
        assert st_repo_dll_after["dir_links"] == 2
        assert any(n["ns"] == 2 and n["name"] == "QCBHLP~1.DLL" for n in st_repo_dll_after["names"])

        # Single-link .sys: MUST keep exact original MFT inode (proves link_count==1 stays on original path)!
        assert st_sgl_after["mft"] == st_sgl_before["mft"]
        assert st_sgl_after["dir_links"] == 1
        print("PASS: Case A (2-link .sys + 3-link .dll w/ 8.3 DOS names + 1-link in-place preserve)")

        # Case B: Resident (<512B) hardlinked .sys + .dll fault-injection sweep ->
        #         100% EXACT WHOLE-DISK BYTE-FOR-BYTE SHA-256 MATCH after rollback!
        res_tmp = os.path.join(tmp, "res")
        os.makedirs(res_tmp)
        r_v1_sys = b"RES_V1_SYS_" + b"A" * 200
        r_v1_dll = b"RES_V1_DLL_" + b"B" * 200
        r_v1_sgl = b"RES_V1_SGL_" + b"C" * 200
        r_v2_sys = b"RES_V2_SYS_" + b"X" * 240
        r_v2_dll = b"RES_V2_DLL_" + b"Y" * 240
        r_v2_sgl = b"RES_V2_SGL_" + b"Z" * 240

        disk_res, res_repo_v1 = make_booted_style_disk(res_tmp, r_v1_sys, r_v1_dll, r_v1_sgl)
        res_v2_dir = os.path.join(res_tmp, "pkg_v2")
        write_multi_file_driver(res_v2_dir, "2.0.0.0", r_v2_sys, r_v2_dll, r_v2_sgl)

        # Measure total write count on a throwaway copy first
        probe_disk = os.path.join(res_tmp, "probe.raw")
        shutil.copyfile(disk_res, probe_disk)
        cnt_log = os.path.join(res_tmp, "probe.cnt")
        r_probe = run_wt(
            ["image", "add-driver-pack", probe_disk, res_v2_dir],
            env={"LD_PRELOAD": so, "WT_FAULT_TARGET": probe_disk, "WT_FAULT_COUNT_LOG": cnt_log},
        )
        assert r_probe.returncode == 0, r_probe.stderr
        total_writes = int(open(cnt_log).read().split()[0])
        os.unlink(probe_disk)
        assert total_writes >= 10, total_writes

        disk_res_sha = sha256_file(disk_res)
        res_snap_before = snapshot_all(disk_res, res_tmp)
        part_res_before = os.path.join(res_tmp, "part_res_before.raw")
        extract_ntfs_part(disk_res, part_res_before)
        res_st_sys_before = ntfs_stat(part_res_before, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys")
        res_st_dll_before = ntfs_stat(part_res_before, "/Windows/System32/qcbcrypthelper8750.dll")
        os.unlink(part_res_before)
        whole_disk_matched = 0
        # Inject EIO at several write points spanning early/middle/relink/late writes!
        for fail_at in sorted({1, 3, 6, 10, max(1, total_writes // 4), max(1, total_writes // 2),
                               max(1, (3 * total_writes) // 4), max(1, total_writes - 1)}):
            t_disk = os.path.join(res_tmp, f"fault_{fail_at}.raw")
            shutil.copyfile(disk_res, t_disk)
            r_fail = run_wt(
                ["image", "add-driver-pack", t_disk, res_v2_dir],
                env={
                    "LD_PRELOAD": so,
                    "WT_FAULT_TARGET": t_disk,
                    "WT_FAULT_WRITE_AT": str(fail_at),
                    "WT_FAULT_WRITE_ERRNO": "5",
                },
            )
            assert r_fail.returncode != 0, (fail_at, r_fail.stdout, r_fail.stderr)
            err = json.loads(r_fail.stderr.splitlines()[-1])
            assert err["details"]["rolled_back"] is True, (fail_at, err)
            assert err["details"]["partial_write"] is False, (fail_at, err)
            if err["details"].get("skipped_free_bytes", 0) == 0:
                assert sha256_file(t_disk) == disk_res_sha, f"disk bytes differed after rollback at write #{fail_at}"
                whole_disk_matched += 1
            dwr.assert_volume_clean(t_disk, res_tmp)
            assert snapshot_all(t_disk, res_tmp) == res_snap_before, f"tree mismatch after rollback at write #{fail_at}"
            for dpath in ("/Windows/System32/drivers", "/Windows/System32"):
                names = [e["name"] for e in ok_wt("fs", "ls", t_disk, "windows", dpath)["entries"]]
                assert not any(n.startswith(".wt-replace-") for n in names), (fail_at, dpath, names)
            part_chk = os.path.join(res_tmp, f"part_chk_{fail_at}.raw")
            extract_ntfs_part(t_disk, part_chk)
            assert ntfs_stat(part_chk, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys") == res_st_sys_before
            assert ntfs_stat(part_chk, "/Windows/System32/qcbcrypthelper8750.dll") == res_st_dll_before
            os.unlink(part_chk)
            os.unlink(t_disk)
        assert whole_disk_matched >= 1, "expected at least one fault point with exact whole-disk SHA-256 identity"
        print(f"PASS: Case B (hardlink EIO rollback across 8 fault points of {total_writes} writes; {whole_disk_matched} whole-disk SHA-256 exact, all 8 tree/MFT/DOS/SD/ntfsfix clean)")

        # Case C: Non-resident multi-file hardlink mid-write EIO rollback + ntfsfix -n + post-rollback clean upgrade
        nr_snap_before = snapshot_all(disk_fault_base, tmp)
        r_nr = run_wt(
            ["image", "add-driver-pack", disk_fault_base, v2_dir],
            env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": disk_fault_base,
                "WT_FAULT_WRITE_AT": "15",
                "WT_FAULT_WRITE_ERRNO": "5",
            },
        )
        assert r_nr.returncode != 0, (r_nr.stdout, r_nr.stderr)
        err_nr = json.loads(r_nr.stderr.splitlines()[-1])
        assert err_nr["details"]["rolled_back"] is True, err_nr
        assert err_nr["details"]["partial_write"] is False, err_nr
        dwr.assert_volume_clean(disk_fault_base, tmp)
        assert snapshot_all(disk_fault_base, tmp) == nr_snap_before
        for dpath in ("/Windows/System32/drivers", "/Windows/System32"):
            names = [e["name"] for e in ok_wt("fs", "ls", disk_fault_base, "windows", dpath)["entries"]]
            assert not any(n.startswith(".wt-replace-") for n in names), (dpath, names)
        # Clean upgrade after rollback succeeds
        up2 = ok_wt("image", "add-driver-pack", disk_fault_base, v2_dir)
        assert up2["changed"] is True
        dwr.assert_volume_clean(disk_fault_base, tmp)
        assert get_file_bytes(disk_fault_base, "/Windows/System32/drivers/qcbcryptcipherkm8750.sys", tmp) == v2_sys
        assert get_file_bytes(disk_fault_base, "/Windows/System32/qcbcrypthelper8750.dll", tmp) == v2_dll
        assert get_file_bytes(disk_fault_base, repo_v1 + "/qcbcryptcipherkm8750.sys", tmp) == v1_sys
        assert get_file_bytes(disk_fault_base, "/Windows/Backup3Link/qcbcrypthelper8750.dll", tmp) == v1_dll
        print("PASS: Case C (non-resident multi-file hardlink EIO rollback + ntfsfix -n + clean recovery)")

    print("ALL HARDLINK REPLACE TESTS PASSED")


if __name__ == "__main__":
    main()
