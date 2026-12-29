#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""wintool fs clear-dirty safety on constructed NTFS volumes:
- journal_open refuses by default (ntfs_journal_open) and writes zero bytes;
- journal_open with --discard-journal resets $LogFile and warns explicitly that
  the journal was not replayed and filesystem metadata may be corrupted;
- clean journal with VOLUME_IS_DIRTY alone behaves as before."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

wintool = ""
MIB = 1 << 20
PART_START_LBA = 2048
PART_SIZE_LBA = 120000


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


def parse_ntfs_boot(f, part_off):
    f.seek(part_off)
    boot = f.read(512)
    assert boot[3:11] == b"NTFS    ", boot[:16]
    bps = struct.unpack_from("<H", boot, 11)[0]
    spc = boot[13]
    cluster_size = bps * spc
    mft_lcn = struct.unpack_from("<Q", boot, 48)[0]
    mftmirr_lcn = struct.unpack_from("<Q", boot, 56)[0]
    raw_rec = struct.unpack_from("<b", boot, 64)[0]
    mft_rec_size = (1 << (-raw_rec)) if raw_rec < 0 else (raw_rec * cluster_size)
    return bps, cluster_size, mft_lcn, mftmirr_lcn, mft_rec_size


def apply_usa_decode(buf, bps):
    buf = bytearray(buf)
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    usn = buf[usa_off : usa_off + 2]
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        assert buf[sec_end : sec_end + 2] == usn
        buf[sec_end : sec_end + 2] = buf[usa_off + 2 * i : usa_off + 2 * i + 2]
    return buf


def apply_usa_encode(buf, bps):
    buf = bytearray(buf)
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    usn = buf[usa_off : usa_off + 2]
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        buf[usa_off + 2 * i : usa_off + 2 * i + 2] = buf[sec_end : sec_end + 2]
        buf[sec_end : sec_end + 2] = usn
    return buf


def iter_mft_attrs(rec):
    off = struct.unpack_from("<H", rec, 20)[0]
    while off + 8 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, off)
        if atype == 0xFFFFFFFF or alen == 0:
            break
        yield off, atype, alen, rec[off : off + alen]
        off += alen


def decode_first_run_lcn(runlist):
    hdr = runlist[0]
    len_sz = hdr & 0x0F
    off_sz = (hdr >> 4) & 0x0F
    assert len_sz > 0 and off_sz > 0
    length = int.from_bytes(runlist[1 : 1 + len_sz], "little", signed=False)
    lcn = int.from_bytes(runlist[1 + len_sz : 1 + len_sz + off_sz], "little", signed=True)
    return length, lcn


def build_open_rstr_page(page_size=4096, sector_size=512):
    """Construct a valid NTFS 1.1 RSTR restart page with an active client and
    RESTART_VOLUME_IS_CLEAN unset so libntfs-3g detects journal_open."""
    page = bytearray(page_size)
    usa_off = 0x1E
    usa_cnt = 1 + (page_size // sector_size)
    restart_area_off = 0x30
    # RESTART_PAGE_HEADER
    page[0:4] = b"RSTR"
    struct.pack_into("<HH", page, 4, usa_off, usa_cnt)
    struct.pack_into("<Q", page, 8, 0)  # chkdsk_lsn
    struct.pack_into("<II", page, 16, page_size, page_size)  # system_page_size, log_page_size
    struct.pack_into("<HHH", page, 24, restart_area_off, 1, 1)  # restart_area_offset, minor=1, major=1
    # Update Sequence Number = 1
    struct.pack_into("<H", page, usa_off, 1)

    # RESTART_AREA (size 0x40, followed by 1 LOG_CLIENT_RECORD of size 0xA0)
    ra = restart_area_off
    client_array_off = 0x40
    client_rec_size = 0xA0
    restart_area_len = client_array_off + client_rec_size
    struct.pack_into("<Q", page, ra + 0x00, 0x1000)  # current_lsn
    struct.pack_into("<H", page, ra + 0x08, 1)  # log_clients = 1
    struct.pack_into("<H", page, ra + 0x0A, 0xFFFF)  # client_free_list = LOGFILE_NO_CLIENT
    struct.pack_into("<H", page, ra + 0x0C, 0)  # client_in_use_list = 0 (OPEN!)
    struct.pack_into("<H", page, ra + 0x0E, 0)  # flags = 0 (RESTART_VOLUME_IS_CLEAN unset!)
    struct.pack_into("<I", page, ra + 0x10, 40)  # seq_number_bits
    struct.pack_into("<H", page, ra + 0x14, restart_area_len)
    struct.pack_into("<H", page, ra + 0x16, client_array_off)
    struct.pack_into("<Q", page, ra + 0x18, 2 * MIB)  # file_size
    struct.pack_into("<I", page, ra + 0x20, 0)  # last_lsn_data_length
    struct.pack_into("<H", page, ra + 0x24, 0x30)  # log_record_header_length
    struct.pack_into("<H", page, ra + 0x26, 0x28)  # log_page_data_offset
    struct.pack_into("<I", page, ra + 0x28, 1)  # restart_log_open_count

    # LOG_CLIENT_RECORD[0]: "NTFS"
    cr = ra + client_array_off
    struct.pack_into("<QQ", page, cr + 0x00, 0x1000, 0x1000)  # oldest_lsn, client_restart_lsn
    struct.pack_into("<HH", page, cr + 0x10, 0xFFFF, 0xFFFF)  # prev_client, next_client
    struct.pack_into("<H", page, cr + 0x14, 0)  # seq_number
    name_utf16 = "NTFS".encode("utf-16-le")
    struct.pack_into("<I", page, cr + 0x1C, len(name_utf16))
    page[cr + 0x20 : cr + 0x20 + len(name_utf16)] = name_utf16

    return bytes(apply_usa_encode(page, sector_size))


def mark_journal_open(disk_path, part_off):
    with open(disk_path, "r+b") as f:
        bps, cluster_size, mft_lcn, _, mft_rec_size = parse_ntfs_boot(f, part_off)
        mft_off = part_off + mft_lcn * cluster_size
        # MFT record 2 is $LogFile
        f.seek(mft_off + 2 * mft_rec_size)
        rec = apply_usa_decode(f.read(mft_rec_size), bps)
        assert rec[0:4] == b"FILE"
        logfile_lcn = None
        for _, atype, _, attr in iter_mft_attrs(rec):
            if atype == 0x80 and attr[8] == 1:  # non-resident $DATA
                run_off = struct.unpack_from("<H", attr, 32)[0]
                _, logfile_lcn = decode_first_run_lcn(attr[run_off:])
                break
        assert logfile_lcn is not None
        rstr = build_open_rstr_page(page_size=4096, sector_size=bps)
        # Write both primary (page 0) and secondary (page 1) RSTR pages
        f.seek(part_off + logfile_lcn * cluster_size)
        f.write(rstr)
        f.write(rstr)


def mark_volume_dirty_only(disk_path, part_off):
    with open(disk_path, "r+b") as f:
        bps, cluster_size, mft_lcn, mftmirr_lcn, mft_rec_size = parse_ntfs_boot(f, part_off)
        mft_off = part_off + mft_lcn * cluster_size
        mirr_off = part_off + mftmirr_lcn * cluster_size
        # MFT record 3 is $Volume (mirrored in $MFTMirr records 0..3)
        rec_pos = mft_off + 3 * mft_rec_size
        f.seek(rec_pos)
        rec = apply_usa_decode(f.read(mft_rec_size), bps)
        assert rec[0:4] == b"FILE"
        patched = False
        for off, atype, _, attr in iter_mft_attrs(rec):
            if atype == 0x70 and attr[8] == 0:  # resident $VOLUME_INFORMATION
                val_off = struct.unpack_from("<H", attr, 20)[0]
                flags_pos = off + val_off + 10
                flags = struct.unpack_from("<H", rec, flags_pos)[0]
                struct.pack_into("<H", rec, flags_pos, flags | 0x0001)  # VOLUME_IS_DIRTY
                patched = True
                break
        assert patched
        encoded = apply_usa_encode(rec, bps)
        f.seek(rec_pos)
        f.write(encoded)
        f.seek(mirr_off + 3 * mft_rec_size)
        f.write(encoded)


def make_ntfs_disk(path):
    with open(path, "wb") as f:
        f.truncate(64 * MIB)
    ok("disk", "init-table", path, "gpt")
    ok("disk", "part-create", path, "--start-lba", PART_START_LBA, "--size-lba", PART_SIZE_LBA,
       "--type", "basic", "--fs", "ntfs")
    return PART_START_LBA * 512


def main():
    global wintool
    wintool = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="wintool-clear-dirty-") as tmp:
        p = lambda name: os.path.join(tmp, name)

        # 1. journal_open disk
        j_disk = p("journal_open.raw")
        part_off = make_ntfs_disk(j_disk)
        mark_journal_open(j_disk, part_off)

        info = ok("disk", "inspect", j_disk)
        win_part = info["partitions"][0]
        assert win_part["journal_open"] is True and win_part["hibernated"] is False, win_part

        # 1a. Default clear-dirty MUST refuse with ntfs_journal_open and write ZERO bytes!
        before = digest(j_disk)
        r = run("fs", "clear-dirty", j_disk, "part:1")
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        err = json.loads(r.stderr.splitlines()[-1])
        assert err["error_code"] == "ntfs_journal_open", err
        assert err["details"].get("path") == j_disk, err
        assert err["details"].get("partition") == "part:1", err
        assert err["details"].get("previous_state") == "journal_open", err
        assert "replay" in err["error"].lower(), err
        assert digest(j_disk) == before, "clear-dirty mutated image despite refusing journal_open!"

        # 1b. Unknown option fails cleanly and writes zero bytes.
        r_bad = run("fs", "clear-dirty", j_disk, "part:1", "--unknown-flag")
        assert r_bad.returncode == 1 and digest(j_disk) == before, (r_bad.returncode, r_bad.stderr)

        # 1c. Explicit --discard-journal resets $LogFile and warns explicitly about un-replayed journal / corruption.
        out = ok("fs", "clear-dirty", j_disk, "part:1", "--discard-journal")
        assert out["previous_state"] == "journal_open", out
        assert out["journal_reset"] is True, out
        assert out["journal_replayed"] is False, out
        assert out["hiberfil_removed"] is False, out
        warn = out.get("warning", "").lower()
        assert "replay" in warn and ("corrupt" in warn or "metadata" in warn), out

        after_info = ok("disk", "inspect", j_disk)["partitions"][0]
        assert after_info["journal_open"] is False and after_info["needs_check"] is True, after_info

        # Verify subsequent write succeeds now that journal was explicitly discarded
        src_file = p("hello.txt")
        with open(src_file, "w") as f:
            f.write("after discard\n")
        ok("fs", "put", j_disk, "part:1", src_file, "/hello.txt", "--overwrite")

        # 2. Clean journal + VOLUME_IS_DIRTY only: behaves as before without needing --discard-journal.
        d_disk = p("dirty_only.raw")
        d_part_off = make_ntfs_disk(d_disk)
        mark_volume_dirty_only(d_disk, d_part_off)
        d_info = ok("disk", "inspect", d_disk)["partitions"][0]
        assert d_info["journal_open"] is False and d_info["needs_check"] is True, d_info

        d_out = ok("fs", "clear-dirty", d_disk, "part:1")
        assert d_out["previous_state"] == "clean", d_out
        assert d_out["journal_reset"] is False and d_out["hiberfil_removed"] is False, d_out

    print("fs clear-dirty: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
