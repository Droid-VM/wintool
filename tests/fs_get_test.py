#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression test for E3(3): `wintool fs get` and `fs pread` must verify the
source exists before opening/truncating DEST, leaving no empty file on failure."""

import json
import os
import shutil
import subprocess
import sys
import tempfile


def run(cmd, *, input_text=None, check=True):
    return subprocess.run(
        cmd, input=input_text, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check
    )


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


def verify_partition(wintool, disk, part, tmp, tag):
    # Put a known file + directory first
    src_file = os.path.join(tmp, f"{tag}_hello.txt")
    with open(src_file, "wb") as f:
        f.write(b"hello-wintool-12345")
    run([wintool, "fs", "mkdir", disk, part, "/sub"])
    run([wintool, "fs", "put", disk, part, src_file, "/sub/hello.txt"])

    # 1. Missing source + nonexistent dest -> MUST fail and NOT create dest
    for mode_args in [
        ["fs", "get", disk, part, "/sub/does-not-exist.txt"],
        ["fs", "pread", disk, part, "/sub/does-not-exist.txt", "0", "10"],
    ]:
        dest = os.path.join(tmp, f"{tag}_{mode_args[1]}_missing.bin")
        r = run([wintool] + mode_args + [dest], check=False)
        assert r.returncode != 0, f"{tag} {mode_args[1]} missing source should fail"
        assert not os.path.exists(dest), f"{tag} {mode_args[1]} created empty dest on missing source!"

    # 2. Missing source + existing dest -> MUST fail and NOT truncate existing dest
    for mode_args in [
        ["fs", "get", disk, part, "/sub/does-not-exist.txt"],
        ["fs", "pread", disk, part, "/sub/does-not-exist.txt", "0", "10"],
    ]:
        dest = os.path.join(tmp, f"{tag}_{mode_args[1]}_existing.bin")
        with open(dest, "wb") as f:
            f.write(b"PRESERVE-ME")
        r = run([wintool] + mode_args + [dest], check=False)
        assert r.returncode != 0, f"{tag} {mode_args[1]} missing source should fail"
        assert open(dest, "rb").read() == b"PRESERVE-ME", f"{tag} {mode_args[1]} truncated existing dest!"

    # 3. Directory source -> MUST fail and NOT create dest
    dir_dest = os.path.join(tmp, f"{tag}_dir_dest.bin")
    r = run([wintool, "fs", "get", disk, part, "/sub", dir_dest], check=False)
    assert r.returncode != 0, f"{tag} fs get on directory should fail"
    assert not os.path.exists(dir_dest), f"{tag} fs get on directory created empty dest!"

    # 4. Valid source -> succeeds and writes exact bytes
    ok_get = os.path.join(tmp, f"{tag}_ok_get.bin")
    run([wintool, "fs", "get", disk, part, "/sub/hello.txt", ok_get])
    assert open(ok_get, "rb").read() == b"hello-wintool-12345"

    ok_pread = os.path.join(tmp, f"{tag}_ok_pread.bin")
    run([wintool, "fs", "pread", disk, part, "/sub/hello.txt", "6", "7", ok_pread])
    assert open(ok_pread, "rb").read() == b"wintool"


def listed(wintool, disk, part, path):
    return json.loads(run([wintool, "fs", "ls", disk, part, path]).stdout)["entries"]


def verify_preview(wintool, disk, part, tmp):
    """The start of a file as text, whatever it is written in, and never half a character."""
    text = "wintool 中文 \U0001f600\r\n"
    for name, data, encoding, shown in (
        ("a", text.encode(), "utf-8", text), ("b", b"\xef\xbb\xbf" + text.encode(), "utf-8", text),
        ("c", b"\xff\xfe" + text.encode("utf-16-le"), "utf-16le", text), ("d", b"\xfe\xff" + text.encode("utf-16-be"), "utf-16be", text),
        ("e", "[Version]\r\n".encode("utf-16-le"), "utf-16le", "[Version]\r\n"), ("f", "驱动程序".encode("gbk"), "other", None),
        ("g", bytes(range(256)), "binary", None), ("h", b"MZ" + bytes(300), "binary", None), ("i", b"", "utf-8", ""),
        ("j", b"\xed\xa0\x80 a surrogate", "other", None),
    ):
        host = os.path.join(tmp, "preview")
        with open(host, "wb") as f:
            f.write(data)
        run([wintool, "fs", "put", disk, part, host, "/sub/" + name])
        out = json.loads(run([wintool, "fs", "preview", disk, part, "/sub/" + name]).stdout)
        assert (out["encoding"], out.get("text"), out["bytes"], out["truncated"]) == (encoding, shown, len(data), False), (part, name, out)
        if name in "abcd":  # cut anywhere: what is there is the start of it
            for n in range(4, len(data)):
                out = json.loads(run([wintool, "fs", "preview", disk, part, "/sub/" + name, "--bytes", str(n)]).stdout)
                assert out["encoding"] == encoding and text.startswith(out["text"]) and out["truncated"] and out["bytes"] == n, (part, name, n, out)
        run([wintool, "fs", "rm", disk, part, "/sub/" + name])
    r = run([wintool, "fs", "preview", disk, part, "/sub"], check=False)
    assert r.returncode != 0, (part, r.stdout)


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wintool", file=sys.stderr)
        return 2
    wintool = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="wintool-fsget-") as tmp:
        disk = os.path.join(tmp, "disk.img")
        with open(disk, "wb") as f:
            f.truncate(220 * 1024 * 1024)
        run(
            ["sfdisk", "-q", disk],
            input_text=(
                "label: gpt\n"
                "start=2048, size=131072, type=U\n"
                "start=133120, size=131072, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n"
                "start=264192, size=131072, type=L\n"
            ),
        )
        write_slice_fs(disk, 2048 * 512, 131072 * 512, ["mkfs.vfat", "-F", "32"])
        write_slice_fs(disk, 133120 * 512, 131072 * 512, ["mkfs.ntfs", "-Q", "-F"])
        write_slice_fs(disk, 264192 * 512, 131072 * 512, ["mke2fs", "-q", "-t", "ext4", "-F"])

        verify_partition(wintool, disk, "esp", tmp, "fat32")
        verify_partition(wintool, disk, "windows", tmp, "ntfs")
        verify_partition(wintool, disk, "part:3", tmp, "ext4")
        for part in ("esp", "windows", "part:3"):
            verify_preview(wintool, disk, part, tmp)
        # What mkntfs and FAT say of a file; its folder is an entry like any other.
        for part in ("esp", "windows"):
            [entry] = listed(wintool, disk, part, "/")
            assert entry["name"] == "sub" and entry["is_dir"] and entry["attributes"] == [], entry
        run(["mcopy", "-i", f"{disk}@@{2048 * 512}", os.path.join(tmp, "fat32_hello.txt"), "::/sub/secret.txt"])
        run(["mattrib", "-i", f"{disk}@@{2048 * 512}", "+h", "+s", "+r", "::/sub/secret.txt"])
        [entry] = [e for e in listed(wintool, disk, "esp", "/sub") if e["name"] == "secret.txt"]
        assert entry["attributes"] == ["readonly", "hidden", "system"] and entry["size"] == 19 and entry["mtime"] > 0, entry
        write_link = os.path.join(tmp, "link.cmd")
        with open(write_link, "w") as f:
            f.write("symlink /sub/link hello.txt\n")
        part3 = os.path.join(tmp, "linked.ext4")
        with open(disk, "rb") as src, open(part3, "wb") as dst:
            src.seek(264192 * 512)
            dst.write(src.read(131072 * 512))
        run(["debugfs", "-w", "-f", write_link, part3])
        with open(part3, "rb") as src, open(disk, "r+b") as dst:
            dst.seek(264192 * 512)
            dst.write(src.read())
        [entry] = [e for e in listed(wintool, disk, "part:3", "/sub") if e["name"] == "link"]
        assert entry["attributes"] == ["reparse_point"], entry

        # G1: ext4 setxattr / getxattr / setxattr-batch + e2fsck -fn
        import json as _json
        cap_hex = "0100000200200000000000000000000000000000"
        run([wintool, "fs", "setxattr", disk, "part:3", "/sub/hello.txt", "security.capability", cap_hex])
        got = _json.loads(run([wintool, "fs", "getxattr", disk, "part:3", "/sub/hello.txt", "security.capability"]).stdout)
        assert got["hex"] == cap_hex and got["size"] == 20, f"unexpected getxattr: {got}"

        cap_uid_hex = "0100000280000000000000000000000000000000"
        manifest = os.path.join(tmp, "xattrs.json")
        with open(manifest, "w") as mf:
            _json.dump([{"path": "/sub/hello.txt", "name": "security.capability", "hex": cap_uid_hex}], mf)
        batch_res = _json.loads(run([wintool, "fs", "setxattr-batch", disk, "part:3", manifest]).stdout)
        assert batch_res["applied"] == 1
        got2 = _json.loads(run([wintool, "fs", "getxattr", disk, "part:3", "/sub/hello.txt", "security.capability"]).stdout)
        assert got2["hex"] == cap_uid_hex, f"unexpected batch getxattr: {got2}"

        part3_img = os.path.join(tmp, "part3.ext4")
        with open(disk, "rb") as src, open(part3_img, "wb") as dst:
            src.seek(264192 * 512)
            dst.write(src.read(131072 * 512))
        run(["e2fsck", "-fn", part3_img])

    print("fs_get_test: OK (fat32, ntfs, ext4 + xattr + e2fsck)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
