#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end CLI integration test for `wintool image diagnose-boot` and `repair-boot`."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile


def run(cmd, *, input_text=None, check=True, env=None):
    done = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert not check or done.returncode == 0, (cmd, done.returncode, done.stderr[-900:])
    return done


def write_slice_fs(disk_path, offset_bytes, size_bytes, mkfs_cmd):
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        part_file = tmp.name
    try:
        with open(part_file, "wb") as f:
            f.truncate(size_bytes)
        run(mkfs_cmd + [part_file])
        with open(part_file, "rb") as src, open(disk_path, "r+b") as dst:
            dst.seek(offset_bytes)
            shutil.copyfileobj(src, dst)
    finally:
        if os.path.exists(part_file):
            os.unlink(part_file)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def make_pe_stub(machine=0xAA64, tag=0x42):
    pe = bytearray([tag] * 256)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 0x84, machine)
    return bytes(pe)


def make_pagedu64_dump(bugcheck=0x0000007B, machine=0xAA64):
    d = bytearray(8192)
    d[0:8] = b"PAGEDU64"
    struct.pack_into("<II", d, 0x08, 15, 26100)
    struct.pack_into("<III", d, 0x30, machine, 4, bugcheck)
    struct.pack_into("<QQQQ", d, 0x40, 0x1111, 0x2222, 0x3333, 0x4444)
    struct.pack_into("<I", d, 0x0F98, 4)
    return bytes(d)


def make_minimal_hive():
    """Minimal valid empty regf hive (4096 base + 4096 hbin)."""
    hbin = bytearray(4096)
    hbin[0:4] = b"hbin"
    struct.pack_into("<II", hbin, 4, 0, 4096)
    nk_off = 0x20
    nk_size = 88
    struct.pack_into("<i", hbin, nk_off, -nk_size)
    hbin[nk_off + 4 : nk_off + 6] = b"nk"
    struct.pack_into("<H", hbin, nk_off + 6, 0x002C)
    struct.pack_into("<I", hbin, nk_off + 20, 0xFFFFFFFF)
    struct.pack_into("<I", hbin, nk_off + 32, 0xFFFFFFFF)
    struct.pack_into("<I", hbin, nk_off + 36, 0xFFFFFFFF)
    struct.pack_into("<I", hbin, nk_off + 44, 0xFFFFFFFF)
    struct.pack_into("<I", hbin, nk_off + 48, 0x78)
    struct.pack_into("<I", hbin, nk_off + 52, 0xFFFFFFFF)
    struct.pack_into("<H", hbin, nk_off + 76, 4)
    hbin[nk_off + 80 : nk_off + 84] = b"ROOT"

    sk_off = 0x78
    sk_size = 0x30
    struct.pack_into("<i", hbin, sk_off, -sk_size)
    hbin[sk_off + 4 : sk_off + 6] = b"sk"
    struct.pack_into("<IIII", hbin, sk_off + 8, 0x78, 0x78, 1, 20)
    struct.pack_into("<i", hbin, sk_off + sk_size, 4096 - (sk_off + sk_size))

    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<II", base, 4, 1, 1)
    struct.pack_into("<IIII", base, 20, 1, 5, 0, 1)
    struct.pack_into("<III", base, 36, nk_off, 4096, 1)
    csum = 0
    for i in range(0, 508, 4):
        csum ^= struct.unpack_from("<I", base, i)[0]
    if csum == 0:
        csum = 1
    elif csum == 0xFFFFFFFF:
        csum = 0xFFFFFFFE
    struct.pack_into("<I", base, 508, csum)
    return bytes(base) + bytes(hbin)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write(f"usage: {sys.argv[0]} /path/to/wintool\n")
        return 2
    wintool = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="wintool-boot-diag-") as td:
        disk = os.path.join(td, "win.img")
        with open(disk, "wb") as f:
            f.truncate(160 * 1024 * 1024)

        # Partition with GPT: part 1 = ESP (64 MiB FAT32), part 2 = Windows (NTFS)
        run(
            ["sfdisk", "-q", disk],
            input_text=(
                "label: gpt\n"
                "start=2048, size=131072, type=U\n"
                "start=133120, size=180000, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n"
            ),
        )
        write_slice_fs(disk, 2048 * 512, 131072 * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, 133120 * 512, 180000 * 512, ["mkfs.ntfs", "-Q", "-F"])

        # Populate NTFS Windows layout
        for d in [
            "/Windows/System32/config",
            "/Windows/System32/drivers",
            "/Windows/Boot/EFI",
            "/Windows/Minidump",
        ]:
            run([wintool, "fs", "mkdir", disk, "windows", d, "--parents"])

        def put_file(part, guest_path, data):
            tmp = os.path.join(td, "blob.bin")
            with open(tmp, "wb") as f:
                f.write(data)
            run([wintool, "fs", "put", disk, part, tmp, guest_path, "--overwrite"])

        bootmgfw = make_pe_stub(0xAA64, 0x55)
        winload = make_pe_stub(0xAA64, 0x66)
        put_file("windows", "/Windows/Boot/EFI/bootmgfw.efi", bootmgfw)
        put_file("windows", "/Windows/System32/winload.efi", winload)
        put_file("windows", "/Windows/System32/drivers/viostor.sys", b"MZ\x90\x00")
        put_file("windows", "/Windows/Minidump/122626-1000-01.dmp", make_pagedu64_dump(0x7B, 0xAA64))
        put_file("windows", "/Windows/System32/config/SYSTEM", make_minimal_hive())

        # Populate SYSTEM hive via wintool image set-registry
        def reg_set(key, name, rtype, data):
            run([wintool, "image", "set-registry", disk, key, name, rtype, data])

        reg_set("HKLM\\SYSTEM\\Select", "Current", "REG_DWORD", "1")
        reg_set("HKLM\\SYSTEM\\ControlSet001\\Control\\Session Manager\\Environment",
                "PROCESSOR_ARCHITECTURE", "REG_SZ", "ARM64")
        # Intentionally disable viostor (Start=3) and mark it unsigned (SignerScore=0x0d000004)
        reg_set("HKLM\\SYSTEM\\ControlSet001\\Services\\viostor", "Type", "REG_DWORD", "1")
        reg_set("HKLM\\SYSTEM\\ControlSet001\\Services\\viostor", "Start", "REG_DWORD", "3")
        reg_set("HKLM\\SYSTEM\\ControlSet001\\Services\\viostor", "ImagePath", "REG_EXPAND_SZ",
                "System32\\drivers\\viostor.sys")
        reg_set("HKLM\\SYSTEM\\DriverDatabase\\DriverPackages\\viostor.inf_arm64_deadbeef",
                "InfName", "REG_SZ", "viostor.inf")
        reg_set("HKLM\\SYSTEM\\DriverDatabase\\DriverPackages\\viostor.inf_arm64_deadbeef",
                "SignerName", "REG_SZ", "")
        reg_set("HKLM\\SYSTEM\\DriverDatabase\\DriverPackages\\viostor.inf_arm64_deadbeef",
                "SignerScore", "REG_DWORD", "0x0d000004")

        # Populate ESP with bootmgfw.efi + minimal BCD (intentionally omit EFI/Boot/bootaa64.efi!)
        run([wintool, "fs", "mkdir", disk, "efi", "/EFI/Microsoft/Boot", "--parents"])
        put_file("efi", "/EFI/Microsoft/Boot/bootmgfw.efi", bootmgfw)
        put_file("efi", "/EFI/Microsoft/Boot/BCD", make_minimal_hive())

        # Configure BCD hive entries via a temporary hive file then import it
        bcd_file = os.path.join(td, "BCD")
        run([wintool, "fs", "get", disk, "efi", "/EFI/Microsoft/Boot/BCD", bcd_file])
        # Build a valid BCD via wintool bcd / set-registry? Easier: write a tiny hive via wintool!
        # Let's build BCD by putting it temporarily as SYSTEM-like or using hivex? No: put minimal
        # BCD keys by placing a temporary hive and using `wintool bcd` after seeding {bootmgr} + loader!
        # Even cleaner: seed BCD with bootmgr + loader right on ESP using python regf or copy via bcd!
        # Wait: let's build BCD using our Python minimal hive helper? No, let's check if BCD-Template works,
        # OR even simpler: seed BCD hive via `wintool image set-registry` on a scratch disk? No, we can
        # just write the BCD hive to `/Windows/System32/config/BCD-Template` or edit a hive directly!
        # Actually `wintool image set-registry` edits `HKLM\SYSTEM`; let's NOT pollute SYSTEM.
        # We can test missing/corrupt BCD OR write a tiny valid BCD hive directly!
        # Wait: let's check what happens when BCD is valid on ESP:
        # Build a clean BCD with {bootmgr} and {loader} using a second temp file or Python regf?
        # Even simpler: `wintool image set-registry` works on `HKLM\DRIVERS` too — put an empty hive at
        # `/Windows/System32/config/DRIVERS`, populate BCD keys into it with `set-registry`, extract it to
        # `EFI/Microsoft/Boot/BCD`, and delete `/Windows/System32/config/DRIVERS`! Genius!
        put_file("windows", "/Windows/System32/config/DRIVERS", make_minimal_hive())
        bm = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
        ld = "{11111111-2222-3333-4444-555555555555}"
        reg_set("HKLM\\DRIVERS\\Description", "System", "REG_DWORD", "1")
        reg_set("HKLM\\DRIVERS\\Description", "TreatAsSystem", "REG_DWORD", "1")
        reg_set(f"HKLM\\DRIVERS\\Objects\\{bm}\\Description", "Type", "REG_DWORD", "0x10100002")
        reg_set(f"HKLM\\DRIVERS\\Objects\\{bm}\\Elements\\23000003", "Element", "REG_SZ", ld)
        reg_set(f"HKLM\\DRIVERS\\Objects\\{ld}\\Description", "Type", "REG_DWORD", "0x10200003")
        reg_set(f"HKLM\\DRIVERS\\Objects\\{ld}\\Elements\\12000002", "Element", "REG_SZ",
                "\\Windows\\System32\\winload.efi")
        reg_set(f"HKLM\\DRIVERS\\Objects\\{ld}\\Elements\\12000004", "Element", "REG_SZ", "Windows 11")
        reg_set(f"HKLM\\DRIVERS\\Objects\\{ld}\\Elements\\22000002", "Element", "REG_SZ", "\\Windows")
        run([wintool, "fs", "get", disk, "windows", "/Windows/System32/config/DRIVERS", bcd_file])
        run([wintool, "fs", "rm", disk, "windows", "/Windows/System32/config/DRIVERS"])
        run([wintool, "fs", "put", disk, "efi", bcd_file, "/EFI/Microsoft/Boot/BCD", "--overwrite"])
        run([wintool, "bcd", "set", disk, "{bootmgr}", "device", "partition=esp"])
        run([wintool, "bcd", "set", disk, "{default}", "device", "partition=windows"])
        run([wintool, "bcd", "set", disk, "{default}", "osdevice", "partition=windows"])

        # 1. Diagnose broken disk
        diag_res = run([wintool, "image", "diagnose-boot", disk])
        diag = json.loads(diag_res.stdout)
        assert diag["windows"] is True, diag
        assert diag["healthy"] is False, diag
        assert diag["arch"] == "arm64", diag
        assert diag["esp"]["fallback_loader"]["present"] is False, diag
        assert diag["storage_drivers"]["drivers"]["viostor"]["start"] == 3, diag
        assert diag["esp"]["bcd"]["testsigning"] is False, diag
        assert len(diag["crash_dumps"]) == 1, diag
        assert diag["crash_dumps"][0]["bugcheck_code_hex"] == "0x0000007B", diag
        assert diag["crash_dumps"][0]["bugcheck_name"] == "INACCESSIBLE_BOOT_DEVICE", diag

        # 2. --dry-run must plan repairs WITHOUT changing a single byte of the disk image!
        digest_before = sha256_file(disk)
        dry_res = run([wintool, "image", "repair-boot", disk, "--dry-run"])
        digest_after_dry = sha256_file(disk)
        assert digest_before == digest_after_dry, "dry-run mutated the disk image!"
        dry = json.loads(dry_res.stdout)
        assert dry["dry_run"] is True and dry["applied"] is False and dry["mutated"] is False, dry
        actions_by_name = {a["action"]: a for a in dry["actions"]}
        assert actions_by_name["restore_fallback_loader"]["status"] == "planned", dry
        assert actions_by_name["repair_storage_driver_start"]["status"] == "planned", dry
        assert actions_by_name["enable_bcd_testsigning"]["status"] == "skipped_requires_opt_in", dry

        # 3. --apply WITHOUT --allow-testsigning repairs bootaa64.efi & viostor, creates SYSTEM backup,
        #    and leaves testsigning untouched!
        apply1 = json.loads(run([wintool, "image", "repair-boot", disk, "--apply"]).stdout)
        assert apply1["applied"] is True and apply1["mutated"] is True, apply1
        assert apply1["diagnosis"]["esp"]["fallback_loader"]["present"] is True, apply1
        assert apply1["diagnosis"]["storage_drivers"]["drivers"]["viostor"]["start"] == 0, apply1
        assert apply1["diagnosis"]["esp"]["bcd"]["testsigning"] is False, apply1
        bak_paths1 = {b["backup_path"] for b in apply1["backups"]}
        assert "/Windows/System32/config/SYSTEM.droidvm.bak" in bak_paths1, apply1

        # 4. --apply --allow-testsigning enables testsigning and creates fixed-name BCD.droidvm.bak!
        apply2 = json.loads(
            run([wintool, "image", "repair-boot", disk, "--apply", "--allow-testsigning"]).stdout
        )
        assert apply2["applied"] is True and apply2["healthy_after"] is True, apply2
        assert apply2["diagnosis"]["esp"]["bcd"]["testsigning"] is True, apply2
        bak_paths2 = {b["backup_path"] for b in apply2["backups"]}
        assert "EFI/Microsoft/Boot/BCD.droidvm.bak" in bak_paths2, apply2

        # 5. Dual-boot safety: replace bootaa64.efi with a different valid ARM64 PE (e.g. GRUB/shim)
        #    and confirm repair-boot --apply leaves it byte-for-byte identical!
        grub_stub = make_pe_stub(0xAA64, 0x99)
        put_file("efi", "/EFI/Boot/bootaa64.efi", grub_stub)
        dual_rep = json.loads(run([wintool, "image", "repair-boot", disk, "--apply"]).stdout)
        assert dual_rep["applied"] is False and dual_rep["mutated"] is False, dual_rep
        extracted_fb = os.path.join(td, "bootaa64.after.efi")
        run([wintool, "fs", "get", disk, "efi", "/EFI/Boot/bootaa64.efi", extracted_fb])
        with open(extracted_fb, "rb") as f:
            assert f.read() == grub_stub, "dual-boot fallback EFI binary was modified!"

        # 6. Subsequent diagnose-boot confirms healthy
        diag2 = json.loads(run([wintool, "image", "diagnose-boot", disk]).stdout)
        assert diag2["healthy"] is True, diag2

        # 7. CLI repair-boot MUST-1 regression: hibernated + un-replayed $LogFile MUST refuse
        #    `--apply --discard-hibernation` (without --discard-journal) with ntfs_journal_open
        #    and write zero bytes, and succeed only when both opt-in flags are passed.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from fs_clear_dirty_test import patch_logfile_rstr

        win_part_off = 133120 * 512
        put_file("windows", "/hiberfil.sys", b"hibr" + b"\x00" * 4092)
        patch_logfile_rstr(disk, win_part_off, major=2, minor=0, clean=False)

        diag_hj = json.loads(run([wintool, "image", "diagnose-boot", disk]).stdout)
        assert diag_hj["ntfs"]["state"] == "hibernated_journal_open", diag_hj
        assert diag_hj["ntfs"]["hibernated"] is True and diag_hj["ntfs"]["journal_open"] is True, diag_hj

        before_hj = sha256_file(disk)
        r_refuse = run(
            [wintool, "image", "repair-boot", disk, "--apply", "--discard-hibernation"],
            check=False,
            env={**os.environ, "WINTOOL_JSON_ERRORS": "1"},
        )
        assert r_refuse.returncode == 1, (r_refuse.returncode, r_refuse.stdout, r_refuse.stderr)
        err_hj = json.loads(r_refuse.stderr.splitlines()[-1])
        assert err_hj["error_code"] == "ntfs_journal_open", err_hj
        assert sha256_file(disk) == before_hj, "repair-boot --discard-hibernation mutated hibernated+journal_open disk!"

        rep_both = json.loads(
            run([wintool, "image", "repair-boot", disk, "--apply", "--discard-hibernation", "--discard-journal"]).stdout
        )
        assert rep_both["applied"] is True and rep_both["healthy_after"] is True, rep_both

        # 8. CLI repair-boot fast-startup case: hibernated + CLEAN LFS 2.0 clears with --discard-hibernation alone.
        put_file("windows", "/hiberfil.sys", b"hibr" + b"\x00" * 4092)
        patch_logfile_rstr(disk, win_part_off, major=2, minor=0, clean=True)
        diag_fs = json.loads(run([wintool, "image", "diagnose-boot", disk]).stdout)
        assert diag_fs["ntfs"]["state"] == "hibernated", diag_fs
        assert diag_fs["ntfs"]["hibernated"] is True and diag_fs["ntfs"]["journal_open"] is False, diag_fs
        rep_fs = json.loads(run([wintool, "image", "repair-boot", disk, "--apply", "--discard-hibernation"]).stdout)
        assert rep_fs["applied"] is True and rep_fs["healthy_after"] is True, rep_fs

    print("boot_diag_disks_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
