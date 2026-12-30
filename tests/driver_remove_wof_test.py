#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for CompactOS/WOF-compressed regular files (IO_REPARSE_TAG_WOF) during
DriverStore and WindowsApps removal:
  1. WOF-compressed regular files (including non-resident WofCompressedData)
     remove cleanly with ntfsfix -n passing.
  2. Hardlinked WOF regular files preserve surviving links and WOF streams.
  3. DIRID 12 drivers with WOF-compressed .sys clean up System32\\drivers and
     preserve shared services when a surviving owner's .sys is WOF-compressed.
  4. Non-WOF NTFS_DT_REPARSE regular files (IO_REPARSE_TAG_APPEXECLINK),
     truncated WOF reparse attributes, symlinks, directory junctions, WOF-tagged
     subdirectories, and reparse-point root directories all fail closed with
     EINVAL and roll back intact.
  5. AppX WindowsApps removal (wt_remove_appx_dir / plan_tree) removes WOF files
     and fails closed with EINVAL on non-WOF NTFS_DT_REPARSE without deleting
     sibling files.
  6. wt_remove_driver_repository accepts mixed-case .INF_ names and rejects
     missing/empty architecture segments and dot/parent-traversal names.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import driver_replace_hardlink_test as drh
import driver_write_rollback_test as dwr

wintool = ""
helper = ""
WOF_TAG = 0x80000017


def run_wt(args):
    return subprocess.run(
        [wintool, *map(str, args)],
        text=True,
        capture_output=True,
        env={**os.environ, "WINTOOL_JSON_ERRORS": "1", "LC_ALL": "C"},
    )


def ok_wt(*args):
    r = run_wt(args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def make_dirid13_driver(parent, name="testwof"):
    d = os.path.join(parent, name)
    os.makedirs(os.path.join(d, "sub"), exist_ok=True)
    inf = os.path.join(d, f"{name}.inf")
    with open(inf, "w", encoding="ascii", newline="\r\n") as f:
        f.write(
            "[Version]\n"
            "Signature=\"$Windows NT$\"\n"
            "Class=Display\n"
            "ClassGUID={4d36e968-e325-11ce-bfc1-08002be10318}\n"
            "Provider=TestVendor\n"
            f"CatalogFile={name}.cat\n"
            "DriverVer=12/30/2026,20.15.1.1325\n"
            "\n"
            "[DestinationDirs]\n"
            "MainFiles = 13\n"
            "SubFiles = 13,sub\n"
            "\n"
            "[SourceDisksNames]\n"
            "1 = \"Disk\",,,\"\"\n"
            "\n"
            "[SourceDisksFiles]\n"
            f"{name}.sys = 1\n"
            "um.dll = 1,sub\n"
            "\n"
            "[Manufacturer]\n"
            "TestVendor=Models,NTarm64\n"
            "\n"
            "[Models.NTarm64]\n"
            "\"Test WOF GPU\" = Install, PCI\\VEN_1AF4&DEV_1050\n"
            "\n"
            "[Install]\n"
            "CopyFiles = MainFiles, SubFiles\n"
            "\n"
            "[MainFiles]\n"
            f"{name}.sys\n"
            "\n"
            "[SubFiles]\n"
            "um.dll\n"
            "\n"
            "[Install.Services]\n"
            f"AddService = TestWofGpu, 0x00000002, SvcInst\n"
            "\n"
            "[SvcInst]\n"
            "ServiceType = 1\n"
            "StartType = 3\n"
            "ErrorControl = 1\n"
            f"ServiceBinary = %13%\\{name}.sys\n"
        )
    with open(os.path.join(d, f"{name}.cat"), "wb") as f:
        f.write(b"cat-wof-test")
    with open(os.path.join(d, f"{name}.sys"), "wb") as f:
        f.write(b"MZ" + b"\x00" * 4094)
    with open(os.path.join(d, "sub", "um.dll"), "wb") as f:
        f.write(b"MZ" + b"\x11" * 4094)
    return inf


def make_dirid12_driver(parent, inf_name, svc_name, sys_name, hw_id, ver="20.15.1.100", sys_fill=b"\x22"):
    d = os.path.join(parent, inf_name)
    os.makedirs(d, exist_ok=True)
    inf = os.path.join(d, f"{inf_name}.inf")
    with open(inf, "w", encoding="ascii", newline="\r\n") as f:
        f.write(
            "[Version]\n"
            "Signature=\"$Windows NT$\"\n"
            "Class=System\n"
            "ClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n"
            "Provider=TestVendor\n"
            f"CatalogFile={inf_name}.cat\n"
            f"DriverVer=12/30/2026,{ver}\n"
            "\n"
            "[DestinationDirs]\n"
            "DrvFiles = 12\n"
            "\n"
            "[SourceDisksNames]\n"
            "1 = \"Disk\",,,\"\"\n"
            "\n"
            "[SourceDisksFiles]\n"
            f"{sys_name} = 1\n"
            "\n"
            "[Manufacturer]\n"
            "TestVendor=Models,NTarm64\n"
            "\n"
            "[Models.NTarm64]\n"
            f"\"Test DIRID12 {inf_name}\" = Install, {hw_id}\n"
            "\n"
            "[Install]\n"
            "CopyFiles = DrvFiles\n"
            "\n"
            "[DrvFiles]\n"
            f"{sys_name}\n"
            "\n"
            "[Install.Services]\n"
            f"AddService = {svc_name}, 0x00000002, SvcInst\n"
            "\n"
            "[SvcInst]\n"
            "ServiceType = 1\n"
            "StartType = 3\n"
            "ErrorControl = 1\n"
            f"ServiceBinary = %12%\\{sys_name}\n"
        )
    with open(os.path.join(d, f"{inf_name}.cat"), "wb") as f:
        f.write(f"cat-{inf_name}".encode("ascii"))
    with open(os.path.join(d, sys_name), "wb") as f:
        f.write(b"MZ" + sys_fill * 4094)
    return inf


def prepare_base_installed_disk(tmp):
    base_dir = os.path.join(tmp, "base")
    os.makedirs(base_dir, exist_ok=True)
    disk = dwr.make_large_disk(base_dir, 512)
    ok_wt("fs", "mkdir", disk, "windows", "/Windows/System32/drivers", "--parents")
    inf = make_dirid13_driver(os.path.join(tmp, "drv_base"))
    add = ok_wt("image", "add-driver", disk, inf)
    entry = add["drivers"][0]
    published = entry["published_name"]
    repo = entry["driver_store_name"]
    return disk, published, repo


def clone_disk(base_disk, tmp, tag):
    dst = os.path.join(tmp, f"{tag}.raw")
    shutil.copyfile(base_disk, dst)
    return dst


def edit_ntfs(disk, tmp, tag, ops):
    """Apply helper operations (('setreparse', path, kind) or ('link', src, dir, name)) to NTFS."""
    part = os.path.join(tmp, f"{tag}.ntfs")
    start, size = drh.extract_ntfs_part(disk, part)
    for op in ops:
        r = subprocess.run([helper, op[0], part, *op[1:]], text=True, capture_output=True)
        assert r.returncode == 0, (op, r.stdout, r.stderr)
    drh.writeback_ntfs_part(disk, part, start, size)


def stat_ntfs(disk, tmp, tag, path):
    part = os.path.join(tmp, f"{tag}_stat.ntfs")
    drh.extract_ntfs_part(disk, part)
    r = subprocess.run([helper, "stat", part, path], text=True, capture_output=True)
    assert r.returncode == 0, (path, r.stdout, r.stderr)
    return json.loads(r.stdout)


def check_ntfsfix(disk, tmp, tag):
    if shutil.which("ntfsfix"):
        part = os.path.join(tmp, f"{tag}_fix.ntfs")
        drh.extract_ntfs_part(disk, part)
        nf = subprocess.run(["ntfsfix", "-n", part], text=True, capture_output=True)
        assert nf.returncode == 0, (tag, nf.stdout, nf.stderr)


def assert_repo_intact(disk, repo):
    ls_root = ok_wt("fs", "ls", disk, "windows", "/Windows/System32/DriverStore/FileRepository")
    assert repo.lower() in {e["name"].lower() for e in ls_root["entries"]}, ls_root
    ls_repo = ok_wt("fs", "ls", disk, "windows", f"/Windows/System32/DriverStore/FileRepository/{repo}")
    names = {e["name"].lower() for e in ls_repo["entries"]}
    assert "testwof.sys" in names and "sub" in names, names


def main():
    global wintool, helper
    wintool = sys.argv[1]
    helper = sys.argv[2]
    dwr.wintool = wintool
    drh.wintool = wintool
    drh.helper = helper

    for tool in ("wimlib-imagex",):
        if not shutil.which(tool):
            print(f"skip: missing {tool}")
            return 77

    with tempfile.TemporaryDirectory(prefix="wt-wof-remove-") as tmp:
        base_disk, pub, repo = prepare_base_installed_disk(tmp)
        repo_path = f"/Windows/System32/DriverStore/FileRepository/{repo}"

        # 1. Positive: WOF regular files with non-resident 8 KiB WofCompressedData
        #    (top-level + nested subdir) remove cleanly and pass ntfsfix -n.
        disk1 = clone_disk(base_disk, tmp, "wof_ok")
        edit_ntfs(disk1, tmp, "wof_ok", [
            ("setreparse", f"{repo_path}/testwof.sys", "wof_large"),
            ("setreparse", f"{repo_path}/sub/um.dll", "wof"),
        ])
        rem1 = ok_wt("image", "remove-driver", disk1, pub)
        assert rem1["removed"][0]["driver_store_name"] == repo, rem1
        ls_after = ok_wt("fs", "ls", disk1, "windows", "/Windows/System32/DriverStore/FileRepository")
        assert repo.lower() not in {e["name"].lower() for e in ls_after["entries"]}
        check_ntfsfix(disk1, tmp, "wof_ok")

        # 2. Positive: Hardlinked WOF regular file (link_count == 2) unlinks only
        #    the repository name, preserving the surviving link & WofCompressedData.
        disk2 = clone_disk(base_disk, tmp, "wof_hardlink")
        ok_wt("fs", "mkdir", disk2, "windows", "/Windows/Temp", "--parents")
        edit_ntfs(disk2, tmp, "wof_hardlink", [
            ("setreparse", f"{repo_path}/testwof.sys", "wof_large"),
            ("link", f"{repo_path}/testwof.sys", "/Windows/Temp", "keep_wof.sys"),
        ])
        st_before = stat_ntfs(disk2, tmp, "wof_hl_before", "/Windows/Temp/keep_wof.sys")
        assert st_before["mrec_links"] == 2 and st_before["reparse_tag"] == WOF_TAG, st_before
        assert st_before["wof_stream_size"] == 8192, st_before
        ok_wt("image", "remove-driver", disk2, pub)
        st_after = stat_ntfs(disk2, tmp, "wof_hl_after", "/Windows/Temp/keep_wof.sys")
        assert st_after["mft"] == st_before["mft"], (st_before, st_after)
        assert st_after["mrec_links"] == 1 and st_after["reparse_tag"] == WOF_TAG, st_after
        assert st_after["wof_stream_size"] == 8192, st_after
        check_ntfsfix(disk2, tmp, "wof_hardlink")

        # 3a. Positive: DIRID 12 driver with WOF-compressed .sys in both
        #     FileRepository and System32\drivers (separate inodes) cleans up both.
        disk3a = clone_disk(base_disk, tmp, "wof_dirid12")
        inf12 = make_dirid12_driver(
            os.path.join(tmp, "drv12a"), "testwof12", "TestWof12Svc", "testwof12.sys",
            "PCI\\VEN_1AF4&DEV_1051",
        )
        add12 = ok_wt("image", "add-driver", disk3a, inf12)
        pub12 = add12["drivers"][0]["published_name"]
        repo12 = add12["drivers"][0]["driver_store_name"]
        edit_ntfs(disk3a, tmp, "wof_dirid12", [
            ("setreparse", f"/Windows/System32/DriverStore/FileRepository/{repo12}/testwof12.sys", "wof_large"),
            ("setreparse", "/Windows/System32/drivers/testwof12.sys", "wof_large"),
        ])
        rem12 = ok_wt("image", "remove-driver", disk3a, pub12)
        removed_sys = [s.lower() for s in rem12["removed"][0]["system_drivers_removed"]]
        assert "testwof12.sys" in removed_sys, rem12
        ls_drv = ok_wt("fs", "ls", disk3a, "windows", "/Windows/System32/drivers")
        assert "testwof12.sys" not in {e["name"].lower() for e in ls_drv["entries"]}, ls_drv
        check_ntfsfix(disk3a, tmp, "wof_dirid12")

        # 3b. Positive: Shared service with WOF-compressed surviving owner .sys
        #     must NOT be deleted when removing the first owner package.
        disk3b = clone_disk(base_disk, tmp, "wof_shared_svc")
        inf_s1 = make_dirid12_driver(
            os.path.join(tmp, "drv_sh1"), "shareda", "TestSharedWofSvc", "sharedwof.sys",
            "PCI\\VEN_1AF4&DEV_1052", ver="20.15.1.100",
        )
        inf_s2 = make_dirid12_driver(
            os.path.join(tmp, "drv_sh2"), "sharedb", "TestSharedWofSvc", "sharedwof.sys",
            "PCI\\VEN_1AF4&DEV_1053", ver="20.15.1.200",
        )
        add_s1 = ok_wt("image", "add-driver", disk3b, inf_s1)
        add_s2 = ok_wt("image", "add-driver", disk3b, inf_s2)
        pub_s1 = add_s1["drivers"][0]["published_name"]
        repo_s2 = add_s2["drivers"][0]["driver_store_name"]
        edit_ntfs(disk3b, tmp, "wof_shared_svc", [
            ("setreparse", f"/Windows/System32/DriverStore/FileRepository/{repo_s2}/sharedwof.sys", "wof"),
        ])
        rem_s1 = ok_wt("image", "remove-driver", disk3b, pub_s1)
        assert not rem_s1["removed"][0].get("services_removed"), rem_s1
        svc_reg = ok_wt("image", "reg-list", disk3b, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\TestSharedWofSvc")
        assert any(v["name"].lower() == "imagepath" for v in svc_reg["values"]), svc_reg

        # 4. Negative: Non-WOF NTFS_DT_REPARSE regular file (IO_REPARSE_TAG_APPEXECLINK)
        #    must fail closed with EINVAL and roll back intact.
        disk4 = clone_disk(base_disk, tmp, "appexeclink_reject")
        edit_ntfs(disk4, tmp, "appexeclink_reject", [
            ("setreparse", f"{repo_path}/sub/um.dll", "appexeclink"),
        ])
        r4 = run_wt(["image", "remove-driver", disk4, pub])
        assert r4.returncode != 0 and "Invalid argument" in r4.stderr, (r4.returncode, r4.stderr)
        assert_repo_intact(disk4, repo)

        # 5. Negative: Truncated 4-byte AT_REPARSE_POINT with IO_REPARSE_TAG_WOF
        #    must fail closed with EINVAL and roll back intact.
        disk5 = clone_disk(base_disk, tmp, "wof_trunc_reject")
        edit_ntfs(disk5, tmp, "wof_trunc_reject", [
            ("setreparse", f"{repo_path}/testwof.sys", "wof_truncated"),
        ])
        r5 = run_wt(["image", "remove-driver", disk5, pub])
        assert r5.returncode != 0 and "Invalid argument" in r5.stderr, (r5.returncode, r5.stderr)
        assert_repo_intact(disk5, repo)

        # 6. Negative: Symlink, directory junction, WOF-tagged subdir, and
        #    mount-point root repo dir must all fail closed with EINVAL and roll back.
        disk6a = clone_disk(base_disk, tmp, "symlink_reject")
        edit_ntfs(disk6a, tmp, "symlink_reject", [
            ("setreparse", f"{repo_path}/testwof.sys", "symlink"),
        ])
        r6a = run_wt(["image", "remove-driver", disk6a, pub])
        assert r6a.returncode != 0 and "Invalid argument" in r6a.stderr, (r6a.returncode, r6a.stderr)
        assert_repo_intact(disk6a, repo)

        disk6b = clone_disk(base_disk, tmp, "junction_reject")
        ok_wt("fs", "mkdir", disk6b, "windows", f"{repo_path}/junc")
        edit_ntfs(disk6b, tmp, "junction_reject", [
            ("setreparse", f"{repo_path}/junc", "mount"),
        ])
        r6b = run_wt(["image", "remove-driver", disk6b, pub])
        assert r6b.returncode != 0 and "Invalid argument" in r6b.stderr, (r6b.returncode, r6b.stderr)
        assert_repo_intact(disk6b, repo)

        disk6c = clone_disk(base_disk, tmp, "wofdir_reject")
        ok_wt("fs", "mkdir", disk6c, "windows", f"{repo_path}/wofdir")
        edit_ntfs(disk6c, tmp, "wofdir_reject", [
            ("setreparse", f"{repo_path}/wofdir", "wof"),
        ])
        r6c = run_wt(["image", "remove-driver", disk6c, pub])
        assert r6c.returncode != 0 and "Invalid argument" in r6c.stderr, (r6c.returncode, r6c.stderr)
        assert_repo_intact(disk6c, repo)

        disk6d = clone_disk(base_disk, tmp, "root_reparse_reject")
        edit_ntfs(disk6d, tmp, "root_reparse_reject", [
            ("setreparse", repo_path, "mount"),
        ])
        r6d = run_wt(["image", "remove-driver", disk6d, pub])
        assert r6d.returncode != 0 and "Invalid argument" in r6d.stderr, (r6d.returncode, r6d.stderr)
        assert_repo_intact(disk6d, repo)

        # 7. AppX directory removal (wt_remove_appx_dir / plan_tree):
        #    7a positive WOF removal, 7b negative non-WOF NTFS_DT_REPARSE -> EINVAL
        #    without deleting sibling files.
        pkg_full = "TestWofApp_1.0.0.0_arm64__8wekyb3d8bbwe"
        appx_dir = f"/Program Files/WindowsApps/{pkg_full}"
        dummy_host = os.path.join(tmp, "dummy.bin")
        with open(dummy_host, "wb") as f:
            f.write(b"appx-wof-payload" * 64)

        def setup_appx(disk):
            ok_wt("fs", "mkdir", disk, "windows", f"{appx_dir}/sub", "--parents")
            ok_wt("fs", "put", disk, "windows", dummy_host, f"{appx_dir}/AppxManifest.xml")
            ok_wt("fs", "put", disk, "windows", dummy_host, f"{appx_dir}/sub/app.bin")
            reg_key = (
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\"
                f"AppxAllUserStore\\Applications\\{pkg_full}"
            )
            ok_wt("image", "reg-create-key", disk, reg_key)
            ok_wt(
                "image", "set-registry", disk, reg_key, "Path", "REG_SZ",
                f"C:\\Program Files\\WindowsApps\\{pkg_full}\\AppxManifest.xml",
            )

        disk7a = clone_disk(base_disk, tmp, "appx_wof_ok")
        setup_appx(disk7a)
        edit_ntfs(disk7a, tmp, "appx_wof_ok", [
            ("setreparse", f"{appx_dir}/AppxManifest.xml", "wof_large"),
            ("setreparse", f"{appx_dir}/sub/app.bin", "wof"),
        ])
        rem_appx = ok_wt("image", "remove-appx", disk7a, pkg_full)
        assert pkg_full in rem_appx["removed"][0]["folders"], rem_appx
        ls_apps = ok_wt("fs", "ls", disk7a, "windows", "/Program Files/WindowsApps")
        assert pkg_full.lower() not in {e["name"].lower() for e in ls_apps["entries"]}
        check_ntfsfix(disk7a, tmp, "appx_wof_ok")

        disk7b = clone_disk(base_disk, tmp, "appx_reparse_reject")
        setup_appx(disk7b)
        edit_ntfs(disk7b, tmp, "appx_reparse_reject", [
            ("setreparse", f"{appx_dir}/sub/app.bin", "appexeclink"),
        ])
        r7b = run_wt(["image", "remove-appx", disk7b, pkg_full])
        assert r7b.returncode != 0 and "Invalid argument" in r7b.stderr, (r7b.returncode, r7b.stderr)
        ls_appx_keep = ok_wt("fs", "ls", disk7b, "windows", appx_dir)
        assert "appxmanifest.xml" in {e["name"].lower() for e in ls_appx_keep["entries"]}, ls_appx_keep

        # 8. wt_remove_driver_repository name validation:
        #    8a mixed-case .INF_ repository name removes cleanly.
        #    8b missing/empty architecture segment and dot/parent names fail closed (EINVAL).
        def retarget_repo(disk, new_repo):
            ok_wt("fs", "mv", disk, "windows", repo_path,
                  f"/Windows/System32/DriverStore/FileRepository/{new_repo}")
            inf_key = f"HKLM\\SYSTEM\\DriverDatabase\\DriverInfFiles\\{pub}"
            ok_wt("image", "set-registry", disk, inf_key, "Active", "REG_SZ", new_repo)
            ok_wt("image", "set-registry", disk, inf_key, "", "REG_MULTI_SZ", new_repo)
            # Duplicate DriverPackages key metadata under new_repo so remove_driver_registration finds it
            # (or rename by creating the new package key with InfName).
            pkg_key = f"HKLM\\SYSTEM\\DriverDatabase\\DriverPackages\\{new_repo}"
            ok_wt("image", "reg-create-key", disk, pkg_key)
            ok_wt("image", "set-registry", disk, pkg_key, "", "REG_SZ", "testwof.inf")
            ok_wt("image", "set-registry", disk, pkg_key, "InfName", "REG_SZ", pub)

        mixed_repo = "TestWof.INF_arm64_0123456789ABCDEF"
        disk8a = clone_disk(base_disk, tmp, "repo_mixed_case")
        retarget_repo(disk8a, mixed_repo)
        edit_ntfs(disk8a, tmp, "repo_mixed_case", [
            ("setreparse", f"/Windows/System32/DriverStore/FileRepository/{mixed_repo}/testwof.sys", "wof"),
        ])
        rem8a = ok_wt("image", "remove-driver", disk8a, pub)
        assert rem8a["removed"][0]["driver_store_name"] == mixed_repo, rem8a
        ls8a = ok_wt("fs", "ls", disk8a, "windows", "/Windows/System32/DriverStore/FileRepository")
        assert mixed_repo.lower() not in {e["name"].lower() for e in ls8a["entries"]}

        for idx, bad_repo in enumerate([
            "testwof.inf_0123456789abcdef",        # missing architecture segment
            "testwof.inf__0123456789abcdef",       # empty architecture segment
            ".testwof.inf_arm64_0123456789abcdef", # leading dot
            "a..b.inf_arm64_0123456789abcdef",     # parent traversal sequence
        ]):
            disk8b = clone_disk(base_disk, tmp, f"repo_bad_{idx}")
            retarget_repo(disk8b, bad_repo)
            r8b = run_wt(["image", "remove-driver", disk8b, pub])
            assert r8b.returncode != 0 and "Invalid argument" in r8b.stderr, (bad_repo, r8b.returncode, r8b.stderr)

    print("driver_remove_wof: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
