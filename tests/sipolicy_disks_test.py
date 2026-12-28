#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration test for `wintool image sipolicy-status` across 6 disk layouts + real error cases."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile


def run(cmd, *, input_text=None, check=True):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def make_sparse(path, size_mb=64):
    with open(path, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)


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


def make_minimal_system_hive():
    """Build a minimal valid Windows registry hive with Select\\Current=1 and ControlSet001."""
    # Base block (4096 bytes) + 1 hbin (4096 bytes)
    hbin = bytearray(4096)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 4, 0)       # file offset relative to first hbin
    struct.pack_into("<I", hbin, 8, 4096)    # hbin size

    pos = 0x20

    def alloc_cell(payload: bytes) -> int:
        nonlocal pos
        raw_len = 4 + len(payload)
        size = (raw_len + 7) & ~7
        cell_off = pos
        struct.pack_into("<i", hbin, pos, -size)  # negative = allocated
        hbin[pos + 4 : pos + 4 + len(payload)] = payload
        pos += size
        return cell_off

    # The security that all three keys have (an empty DACL): a new key takes its parent's.
    sd = struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + struct.pack("<BBHHH", 2, 0, 8, 0, 0)
    sk = alloc_cell(b"sk\0\0" + struct.pack("<IIII", pos, pos, 3, len(sd)) + sd)

    def make_nk(name: bytes, flags: int, parent: int, subkeys_cnt: int, subkeys_off: int,
                values_cnt: int, values_off: int) -> int:
        # nk record: 76 bytes fixed + name
        buf = bytearray(76 + len(name))
        buf[0:2] = b"nk"
        struct.pack_into("<H", buf, 2, flags)
        struct.pack_into("<I", buf, 16, parent)
        struct.pack_into("<I", buf, 20, subkeys_cnt)
        struct.pack_into("<I", buf, 28, subkeys_off)
        struct.pack_into("<I", buf, 32, 0xFFFFFFFF)  # volatile subkeys
        struct.pack_into("<I", buf, 36, values_cnt)
        struct.pack_into("<I", buf, 40, values_off)
        struct.pack_into("<I", buf, 44, sk)
        struct.pack_into("<I", buf, 48, 0xFFFFFFFF)  # class
        struct.pack_into("<H", buf, 72, len(name))
        buf[76 : 76 + len(name)] = name
        return alloc_cell(bytes(buf))

    def make_vk_dword(name: bytes, value: int) -> int:
        buf = bytearray(20 + len(name))
        buf[0:2] = b"vk"
        struct.pack_into("<H", buf, 2, len(name))
        struct.pack_into("<I", buf, 4, 0x80000004)  # inline 4-byte DWORD
        struct.pack_into("<I", buf, 8, value)
        struct.pack_into("<I", buf, 12, 4)          # REG_DWORD
        struct.pack_into("<H", buf, 16, 1)          # ASCII name flag
        buf[20 : 20 + len(name)] = name
        return alloc_cell(bytes(buf))

    def make_value_list(offsets) -> int:
        buf = bytearray(4 * len(offsets))
        for i, off in enumerate(offsets):
            struct.pack_into("<I", buf, 4 * i, off)
        return alloc_cell(bytes(buf))

    def make_lh(entries) -> int:
        buf = bytearray(4 + 8 * len(entries))
        buf[0:2] = b"lh"
        struct.pack_into("<H", buf, 2, len(entries))
        for i, (off, name) in enumerate(entries):
            h = 0
            for ch in name.upper():
                h = (h * 37 + ch) & 0xFFFFFFFF
            struct.pack_into("<II", buf, 4 + 8 * i, off, h)
        return alloc_cell(bytes(buf))

    # Reserve root nk at known offset 0x20 by creating it last? Better: create children first, patch parent!
    vk_cur = make_vk_dword(b"Current", 1)
    vlist_sel = make_value_list([vk_cur])
    nk_cs = make_nk(b"ControlSet001", 0x0020, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF)
    nk_sel = make_nk(b"Select", 0x0020, 0xFFFFFFFF, 0, 0xFFFFFFFF, 1, vlist_sel)
    lh_root = make_lh([(nk_cs, b"ControlSet001"), (nk_sel, b"Select")])
    nk_root = make_nk(b"ROOT", 0x002C, 0xFFFFFFFF, 2, lh_root, 0, 0xFFFFFFFF)
    # Patch parent offsets of ControlSet001 and Select
    struct.pack_into("<I", hbin, nk_cs + 4 + 16, nk_root)
    struct.pack_into("<I", hbin, nk_sel + 4 + 16, nk_root)
    # Trailing free cell
    rem = 4096 - pos
    struct.pack_into("<i", hbin, pos, rem)

    # regf base block (4096 bytes)
    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<I", base, 4, 1)        # seq1
    struct.pack_into("<I", base, 8, 1)        # seq2
    struct.pack_into("<I", base, 20, 1)       # major
    struct.pack_into("<I", base, 24, 5)       # minor
    struct.pack_into("<I", base, 28, 0)       # type
    struct.pack_into("<I", base, 32, 1)       # format
    struct.pack_into("<I", base, 36, nk_root) # root cell offset
    struct.pack_into("<I", base, 40, 4096)    # hive bins data size
    struct.pack_into("<I", base, 44, 1)       # clustering factor
    return with_checksum(base) + bytes(hbin)


def with_checksum(base):
    # XOR-32 checksum over first 508 bytes
    base = bytearray(base)
    csum = 0
    for i in range(0, 508, 4):
        csum ^= struct.unpack_from("<I", base, i)[0]
    if csum == 0:
        csum = 1
    elif csum == 0xFFFFFFFF:
        csum = 0xFFFFFFFE
    struct.pack_into("<I", base, 508, csum)
    return bytes(base)


def marvin32(data):
    p0, p1 = 0x7A4E55C5, 0x82EF4D88

    def rotl(x, n):
        return (x << n | x >> (32 - n)) & 0xFFFFFFFF

    # Every hashed part of a log is a multiple of four bytes long.
    for word in (*struct.unpack(f"<{len(data) // 4}I", data), 0x80, 0):
        p0 = (p0 + word) & 0xFFFFFFFF
        p1 ^= p0
        p0 = (rotl(p0, 20) + p1) & 0xFFFFFFFF
        p1 = rotl(p1, 9) ^ p0
        p0 = (rotl(p0, 27) + p1) & 0xFFFFFFFF
        p1 = rotl(p1, 19)
    return struct.pack("<II", p0, p1)


def unclean(hive):
    """The hive as a Windows that was cut off leaves it: its only page is in the log."""
    base, bins = bytearray(hive[:4096]), hive[4096:]
    struct.pack_into("<II", base, 4, 2, 1)
    primary = with_checksum(base) + bytes(len(bins))
    struct.pack_into("<II", base, 4, 2, 2)
    struct.pack_into("<I", base, 28, 6)
    body = struct.pack("<II", 0, len(bins)) + bins
    size = (40 + len(body) + 511) // 512 * 512
    body = body.ljust(size - 40, b"\0")
    head = b"HvLE" + struct.pack("<IIIII", size, 0, 2, len(bins), 1) + marvin32(body)
    return primary, with_checksum(base[:512]) + head + marvin32(head) + body


def check_status(wintool, disk_path, *, expect_windows, expect_ready):
    res = run([wintool, "image", "sipolicy-status", disk_path], check=False)
    if res.returncode != 0:
        raise AssertionError(
            f"expected exit 0 for {disk_path}, got {res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
        )
    data = json.loads(res.stdout)
    if data.get("windows") is not expect_windows or data.get("ready") is not expect_ready:
        raise AssertionError(
            f"unexpected status for {disk_path}: got {data}, expected windows={expect_windows} ready={expect_ready}"
        )
    return data


def check_root_values(wintool, disk):
    """The root key of a hive holds values as any other key, and is never deleted."""
    def image(*args, check=True):
        res = run([wintool, "image", args[0], disk, *args[1:]], check=check)
        return json.loads(res.stdout) if res.returncode == 0 else None

    def values():
        listed = image("reg-list", "HKLM\\SYSTEM")
        assert listed["key"] == "HKLM\\SYSTEM", listed
        assert "Select" in listed["subkeys"], listed
        return {v["name"]: v["data"] for v in listed["values"]}

    assert values() == {}
    done = image("set-registry", "HKLM\\SYSTEM", "Root", "REG_SZ", "one")
    assert (done["action"], done["key"]) == ("created", "HKLM\\SYSTEM"), done
    image("set-registry", "HKLM\\SYSTEM", "Number", "REG_DWORD", "7")
    done = image("set-registry", "HKLM\\SYSTEM", "Root", "REG_SZ", "two")
    assert done["action"] == "replaced", done
    assert values() == {"Root": "two", "Number": 7}
    image("reg-delete-value", "HKLM\\SYSTEM", "Root")
    assert image("reg-delete-value", "HKLM\\SYSTEM", "Root", check=False) is None
    image("reg-delete-value", "HKLM\\SYSTEM", "Number")
    assert values() == {}
    assert image("reg-delete-key", "HKLM\\SYSTEM", check=False) is None
    assert image("set-registry", "HKLM\\SYSTEM\\\\", "x", "REG_SZ", "x")["key"] == "HKLM\\SYSTEM"
    image("reg-delete-value", "HKLM\\SYSTEM", "x")


# Every hive the registry commands name, and its file.
HIVES = {
    "HKLM\\SOFTWARE": "/Windows/System32/config/SOFTWARE",
    "HKLM\\SYSTEM": "/Windows/System32/config/SYSTEM",
    "HKLM\\SAM": "/Windows/System32/config/SAM",
    "HKLM\\SECURITY": "/Windows/System32/config/SECURITY",
    "HKLM\\COMPONENTS": "/Windows/System32/config/COMPONENTS",
    "HKLM\\DRIVERS": "/Windows/System32/config/DRIVERS",
    "HKU\\.DEFAULT": "/Windows/System32/config/DEFAULT",
    "HKU\\DefaultUser": "/Users/Default/NTUSER.DAT",
}


def check_every_hive(wintool, disk, tmp):
    """A hive that can be read can also be written: values and keys, each read back."""
    hive = os.path.join(tmp, "hive")
    with open(hive, "wb") as f:
        f.write(make_minimal_system_hive())
    run([wintool, "fs", "mkdir", disk, "windows", "/Users/Default", "--parents"])
    for path in HIVES.values():
        run([wintool, "fs", "put", disk, "windows", hive, path, "--overwrite"])

    def image(*args):
        res = run([wintool, "image", args[0], disk, *args[1:]], check=False)
        assert res.returncode == 0, (args, res.stderr)
        return json.loads(res.stdout)

    # No new key: the small hive has no security descriptor one could inherit.
    for root in HIVES:
        key = root + "\\ControlSet001"
        image("set-registry", key, "F", "REG_BINARY", "0000000000000080")
        listed = image("reg-list", key)
        values = [(v["name"], v["type"], v["hex"]) for v in listed["values"]]
        assert values == [("F", "REG_BINARY", "0000000000000080")], listed
        image("reg-delete-value", key, "F")
        assert image("reg-list", key)["values"] == []
        # Every write goes to its own hive: the others still have the key.
        image("reg-delete-key", key)
        done = list(HIVES)[: list(HIVES).index(root) + 1]
        for other in HIVES:
            left = ["Select"] if other in done else ["ControlSet001", "Select"]
            assert sorted(image("reg-list", other)["subkeys"]) == left, (root, other)


def product_policy(entries):
    rows = b""
    for name, value in entries:
        text = name.encode("utf-16-le")
        row = struct.pack("<HHHHII", (16 + len(text) + 8) & ~3, len(text), 4, 4, 0, 0) + text + struct.pack("<I", value)
        rows += row.ljust((16 + len(text) + 8) & ~3, b"\0")
    return struct.pack("<IIIII", 20 + len(rows) + 4, len(rows), 4, 0, 1) + rows + b"\x45\0\0\0"


def check_deploy(wintool, disk, tmp):
    """Deploy and remove a policy: all or nothing, and a removal that was cut off is finished by the next."""
    def path(name):
        return os.path.join(tmp, name)

    def image(*args, check=True):
        res = run([wintool, "image", args[0], disk, *args[1:]], check=False)
        assert not check or res.returncode == 0, (args, res.stderr)
        return json.loads(res.stdout) if res.returncode == 0 else None

    def content():
        with open(disk, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    os.mkdir(path("ssde"))
    for name in ("ssde.sys", "ssde_enable.exe", "ssde_query.exe", "policy"):
        with open(path("ssde/" + name), "wb") as f:
            f.write(name.encode() * 100)
    # A key of this run only. A signature without attributes over plain data is SignedData version 1.
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path("key"), "-out", path("cert"),
         "-subj", "/CN=Test", "-days", "2"])
    run(["openssl", "smime", "-sign", "-binary", "-nodetach", "-noattr", "-outform", "DER", "-in", path("ssde/policy"),
         "-signer", path("cert"), "-inkey", path("key"), "-out", path("p7b")])
    deploy = ("deploy-sipolicy", "--policy", path("p7b"), "--ssde-dir", path("ssde"))
    options = "HKLM\\SYSTEM\\ControlSet001\\Control\\ProductOptions"

    # Nothing is written when one part cannot be.
    image("set-registry", options, "ProductPolicy", "REG_BINARY", "00112233")
    before = content()
    assert image(*deploy, check=False) is None
    assert content() == before

    # Not in order, as in a real Windows
    policy = product_policy([("Zeta", 1), ("{6296CE48}", 2), ("UMDF", 3)])
    image("set-registry", options, "ProductPolicy", "REG_BINARY", policy.hex())
    status = image(*deploy)
    assert status["ready"] and status["custom_kernel_signers"]["value"] == 1, status

    # Cut off after its first step
    run([wintool, "fs", "rm", disk, "esp", "/EFI/Microsoft/Boot/SiPolicy.p7b"])
    for _ in range(2):
        status = image("remove-sipolicy")
        assert not status["ready"] and not status["custom_kernel_signers"]["enabled"], status
        for name in ("esp_sipolicy", "windows_sipolicy", "ssde_driver", "ssde_service"):
            assert not status[name]["present"], status
    left = [e["name"] for e in json.loads(run([wintool, "fs", "ls", disk, "windows", "/Windows/System32"]).stdout)["entries"]]
    assert not [n for n in left if n.startswith("ssde")], left


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wintool", file=sys.stderr)
        return 2
    wintool = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="wintool-sipolicy-") as tmp:
        # 1. Blank raw disk (zeros)
        blank = os.path.join(tmp, "1-blank.img")
        make_sparse(blank, 64)
        check_status(wintool, blank, expect_windows=False, expect_ready=False)

        # 2. Raw ext4 without partition table
        raw_ext4 = os.path.join(tmp, "2-raw-ext4.img")
        make_sparse(raw_ext4, 64)
        run(["mke2fs", "-q", "-t", "ext4", "-F", raw_ext4])
        check_status(wintool, raw_ext4, expect_windows=False, expect_ready=False)

        # 3. GPT with only Linux partition
        gpt_linux = os.path.join(tmp, "3-gpt-linux.img")
        make_sparse(gpt_linux, 64)
        run(["sfdisk", "-q", gpt_linux], input_text="label: gpt\nstart=2048, size=120000, type=L\n")
        write_slice_fs(gpt_linux, 2048 * 512, 120000 * 512, ["mke2fs", "-q", "-t", "ext4", "-F"])
        check_status(wintool, gpt_linux, expect_windows=False, expect_ready=False)

        # 4. GPT with ESP (FAT32) + Linux partition (UEFI Linux, most common)
        gpt_uefi_linux = os.path.join(tmp, "4-gpt-esp-linux.img")
        make_sparse(gpt_uefi_linux, 96)
        run(
            ["sfdisk", "-q", gpt_uefi_linux],
            input_text=(
                "label: gpt\n"
                "start=2048, size=65536, type=U\n"
                "start=67584, size=120000, type=L\n"
            ),
        )
        write_slice_fs(gpt_uefi_linux, 2048 * 512, 65536 * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(gpt_uefi_linux, 67584 * 512, 120000 * 512, ["mke2fs", "-q", "-t", "ext4", "-F"])
        check_status(wintool, gpt_uefi_linux, expect_windows=False, expect_ready=False)

        # 5. MBR with Linux partition
        mbr_linux = os.path.join(tmp, "5-mbr-linux.img")
        make_sparse(mbr_linux, 64)
        run(["sfdisk", "-q", mbr_linux], input_text="label: dos\nstart=2048, size=120000, type=83\n")
        write_slice_fs(mbr_linux, 2048 * 512, 120000 * 512, ["mke2fs", "-q", "-t", "ext4", "-F"])
        check_status(wintool, mbr_linux, expect_windows=False, expect_ready=False)

        # 6. Windows disk (GPT ESP + NTFS with minimal SYSTEM hive) without SiPolicy
        win_disk = os.path.join(tmp, "6-windows-no-sipolicy.img")
        make_sparse(win_disk, 160)
        run(
            ["sfdisk", "-q", win_disk],
            input_text=(
                "label: gpt\n"
                "start=2048, size=131072, type=U\n"
                "start=133120, size=180000, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n"
            ),
        )
        write_slice_fs(win_disk, 2048 * 512, 131072 * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(win_disk, 133120 * 512, 180000 * 512, ["mkfs.ntfs", "-Q", "-F"])
        hive_file = os.path.join(tmp, "SYSTEM")
        with open(hive_file, "wb") as f:
            f.write(make_minimal_system_hive())
        run([wintool, "fs", "mkdir", win_disk, "windows", "/Windows/System32/config", "--parents"])
        run([wintool, "fs", "put", win_disk, "windows", hive_file, "/Windows/System32/config/SYSTEM"])
        win_data = check_status(wintool, win_disk, expect_windows=True, expect_ready=False)
        assert win_data["esp_sipolicy"]["present"] is False
        assert win_data["ssde_service"]["present"] is False
        assert win_data["custom_kernel_signers"]["enabled"] is False

        check_root_values(wintool, win_disk)
        hives_disk = os.path.join(tmp, "6b-hives.img")
        shutil.copyfile(win_disk, hives_disk)
        check_every_hive(wintool, hives_disk, tmp)
        deploy_disk = os.path.join(tmp, "6c-deploy.img")
        shutil.copyfile(win_disk, deploy_disk)
        check_deploy(wintool, deploy_disk, tmp)

        # 7. Real error cases MUST fail non-zero (missing file & corrupt QCOW2)
        missing_res = run([wintool, "image", "sipolicy-status", os.path.join(tmp, "missing.img")], check=False)
        if missing_res.returncode == 0:
            raise AssertionError("expected non-zero exit for missing file")

        bad_qcow2 = os.path.join(tmp, "7-corrupt.qcow2")
        with open(bad_qcow2, "wb") as f:
            f.write(b"QFI\xfb" + b"\x00" * 100)  # truncated/corrupt QCOW2 header
        bad_res = run([wintool, "image", "sipolicy-status", bad_qcow2], check=False)
        if bad_res.returncode == 0:
            raise AssertionError("expected non-zero exit for corrupt QCOW2")

        # 8. BitLocker (-FVE-FS-) encrypted Windows volume MUST fail non-zero
        bitlocker_disk = os.path.join(tmp, "8-bitlocker.img")
        shutil.copyfile(win_disk, bitlocker_disk)
        with open(bitlocker_disk, "r+b") as f:
            f.seek(133120 * 512 + 3)
            f.write(b"-FVE-FS-")
        bl_res = run([wintool, "image", "sipolicy-status", bitlocker_disk], check=False)
        if bl_res.returncode == 0 or "-FVE-FS-" not in bl_res.stderr:
            raise AssertionError(
                f"expected BitLocker failure with -FVE-FS-, got rc={bl_res.returncode} stderr={bl_res.stderr}"
            )

        # 9. Corrupt SYSTEM hive on Windows volume MUST fail non-zero
        corrupt_hive_disk = os.path.join(tmp, "9-corrupt-hive.img")
        shutil.copyfile(win_disk, corrupt_hive_disk)
        bad_hive = os.path.join(tmp, "SYSTEM.corrupt")
        with open(bad_hive, "wb") as f:
            f.write(b"NOT_A_VALID_REGISTRY_HIVE" * 64)
        run([wintool, "fs", "put", corrupt_hive_disk, "windows", bad_hive, "/Windows/System32/config/SYSTEM", "--overwrite"])
        hive_res = run([wintool, "image", "sipolicy-status", corrupt_hive_disk], check=False)
        if hive_res.returncode == 0:
            raise AssertionError(
                f"expected non-zero exit for corrupt SYSTEM hive, got stdout={hive_res.stdout}"
            )

        # 10. A Windows that was not shut down is read with its logs, as the kernel would
        unclean_disk = os.path.join(tmp, "10-unclean.img")
        shutil.copyfile(win_disk, unclean_disk)
        for name, content in zip(("SYSTEM", "SYSTEM.LOG1"), unclean(make_minimal_system_hive())):
            part = os.path.join(tmp, name)
            with open(part, "wb") as f:
                f.write(content)
            run([wintool, "fs", "put", unclean_disk, "windows", part, "/Windows/System32/config/" + name, "--overwrite"])
        assert check_status(wintool, unclean_disk, expect_windows=True, expect_ready=False) == win_data

    print("sipolicy_disks_test: OK (7 disk layouts + 4 error cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
