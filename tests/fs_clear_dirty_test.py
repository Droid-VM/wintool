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


def build_rstr_page(page_size=4096, sector_size=512, major=1, minor=1, clean=False, file_size=2 * MIB):
    """Construct a valid NTFS RSTR restart page with given LFS version and clean flag."""
    page = bytearray(page_size)
    usa_off = 0x1E
    usa_cnt = 1 + (page_size // sector_size)
    restart_area_off = 0x30
    # RESTART_PAGE_HEADER
    page[0:4] = b"RSTR"
    struct.pack_into("<HH", page, 4, usa_off, usa_cnt)
    struct.pack_into("<Q", page, 8, 0)  # chkdsk_lsn
    struct.pack_into("<II", page, 16, page_size, page_size)  # system_page_size, log_page_size
    struct.pack_into("<HHH", page, 24, restart_area_off, minor, major)
    # Update Sequence Number = 1
    struct.pack_into("<H", page, usa_off, 1)

    # RESTART_AREA (size 0x40, followed by 1 LOG_CLIENT_RECORD of size 0xA0)
    ra = restart_area_off
    client_array_off = 0x40
    client_rec_size = 0xA0
    restart_area_len = client_array_off + client_rec_size
    seq_number_bits = 67 - file_size.bit_length()
    struct.pack_into("<Q", page, ra + 0x00, 0x1000)  # current_lsn
    struct.pack_into("<H", page, ra + 0x08, 1)  # log_clients = 1
    # Match Windows XP+/Win11 layout: client 0 in use; RESTART_VOLUME_IS_CLEAN (0x0002) marks clean shutdown / fast startup.
    struct.pack_into("<H", page, ra + 0x0A, 0xFFFF)  # client_free_list = LOGFILE_NO_CLIENT
    struct.pack_into("<H", page, ra + 0x0C, 0)  # client_in_use_list = 0
    struct.pack_into("<H", page, ra + 0x0E, 0x0002 if clean else 0)  # flags (RESTART_VOLUME_IS_CLEAN=0x0002)
    struct.pack_into("<I", page, ra + 0x10, seq_number_bits)
    struct.pack_into("<H", page, ra + 0x14, restart_area_len)
    struct.pack_into("<H", page, ra + 0x16, client_array_off)
    struct.pack_into("<Q", page, ra + 0x18, file_size)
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


def patch_logfile_rstr(disk_path, part_off, major=1, minor=1, clean=False):
    with open(disk_path, "r+b") as f:
        bps, cluster_size, mft_lcn, _, mft_rec_size = parse_ntfs_boot(f, part_off)
        mft_off = part_off + mft_lcn * cluster_size
        # MFT record 2 is $LogFile
        f.seek(mft_off + 2 * mft_rec_size)
        rec = apply_usa_decode(f.read(mft_rec_size), bps)
        assert rec[0:4] == b"FILE"
        logfile_lcn = None
        logfile_size = 2 * MIB
        for _, atype, _, attr in iter_mft_attrs(rec):
            if atype == 0x80 and attr[8] == 1:  # non-resident $DATA
                logfile_size = struct.unpack_from("<Q", attr, 48)[0]
                run_off = struct.unpack_from("<H", attr, 32)[0]
                _, logfile_lcn = decode_first_run_lcn(attr[run_off:])
                break
        assert logfile_lcn is not None
        rstr = build_rstr_page(
            page_size=4096,
            sector_size=bps,
            major=major,
            minor=minor,
            clean=clean,
            file_size=logfile_size,
        )
        # Write both primary (page 0) and secondary (page 1) RSTR pages
        f.seek(part_off + logfile_lcn * cluster_size)
        f.write(rstr)
        f.write(rstr)


def mark_journal_open(disk_path, part_off):
    patch_logfile_rstr(disk_path, part_off, major=1, minor=1, clean=False)


def corrupt_logfile_mft_record(disk_path, part_off):
    """Corrupt MFT record 2 ($LogFile) in $MFT and $MFTMirr so RDONLY mount succeeds
    but ntfs_inode_open(FILE_LogFile) fails (triggers SHOULD-1 probe failure)."""
    with open(disk_path, "r+b") as f:
        bps, cluster_size, mft_lcn, mftmirr_lcn, mft_rec_size = parse_ntfs_boot(f, part_off)
        for base_lcn in (mft_lcn, mftmirr_lcn):
            pos = part_off + base_lcn * cluster_size + 2 * mft_rec_size
            f.seek(pos)
            f.write(b"XXXX")


def write_active_hiberfil(disk_path, tmp_dir):
    hib = os.path.join(tmp_dir, "hiberfil.sys")
    with open(hib, "wb") as f:
        f.write(b"hibr" + b"\x00" * 4092)
    ok("fs", "put", disk_path, "part:1", hib, "/hiberfil.sys", "--overwrite")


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

        # 3. MUST-1: Hibernated + unclean $LogFile MUST refuse without --discard-journal (zero writes),
        # and succeed only when --discard-journal is passed explicitly.
        hj_disk = p("hiber_and_journal_open.raw")
        hj_off = make_ntfs_disk(hj_disk)
        write_active_hiberfil(hj_disk, tmp)
        patch_logfile_rstr(hj_disk, hj_off, major=2, minor=0, clean=False)

        hj_info = ok("disk", "inspect", hj_disk)["partitions"][0]
        assert hj_info["hibernated"] is True and hj_info["journal_open"] is True, hj_info

        before = digest(hj_disk)
        r = run("fs", "clear-dirty", hj_disk, "part:1")
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        err = json.loads(r.stderr.splitlines()[-1])
        assert err["error_code"] == "ntfs_journal_open", err
        assert err["details"].get("hibernated") is True, err
        assert digest(hj_disk) == before, "clear-dirty mutated hibernated+journal_open disk without --discard-journal!"

        hj_out = ok("fs", "clear-dirty", hj_disk, "part:1", "--discard-journal")
        assert hj_out["previous_state"] == "hibernated_journal_open", hj_out
        assert hj_out["hiberfil_removed"] is True and hj_out["journal_reset"] is True, hj_out
        assert hj_out["journal_replayed"] is False and "replay" in hj_out.get("warning", "").lower(), hj_out
        ok("fs", "put", hj_disk, "part:1", src_file, "/after_hj.txt", "--overwrite")

        # 4. MUST-1 fast startup case: Hibernated + CLEAN LFS 2.0 restart page MUST NOT be treated
        # as un-replayed journal; fs clear-dirty without --discard-journal succeeds and unlocks writes.
        fs_disk = p("fast_startup_clean_lfs2.raw")
        fs_off = make_ntfs_disk(fs_disk)
        write_active_hiberfil(fs_disk, tmp)
        patch_logfile_rstr(fs_disk, fs_off, major=2, minor=0, clean=True)

        fs_info = ok("disk", "inspect", fs_disk)["partitions"][0]
        assert fs_info["hibernated"] is True and fs_info["journal_open"] is False, fs_info

        fs_out = ok("fs", "clear-dirty", fs_disk, "part:1")
        assert fs_out["previous_state"] == "hibernated", fs_out
        assert fs_out["hiberfil_removed"] is True and fs_out["journal_reset"] is True, fs_out
        ok("fs", "put", fs_disk, "part:1", src_file, "/after_fast_startup.txt", "--overwrite")

        # 5. SHOULD-1: NTFS probe error (unreadable $LogFile inode) MUST fail closed (never report clean).
        bad_disk = p("probe_fail.raw")
        bad_off = make_ntfs_disk(bad_disk)
        corrupt_logfile_mft_record(bad_disk, bad_off)
        before = digest(bad_disk)
        r_probe = run("fs", "clear-dirty", bad_disk, "part:1")
        assert r_probe.returncode == 1, (r_probe.returncode, r_probe.stdout, r_probe.stderr)
        err_probe = json.loads(r_probe.stderr.splitlines()[-1])
        assert err_probe["error_code"] == "ntfs_probe_failed", err_probe
        assert digest(bad_disk) == before, "clear-dirty mutated disk despite NTFS probe failure!"

        # 6. --no-discard-hibernation fail-closed semantics:
        # 6a. Hibernated only + --no-discard-hibernation -> ntfs_hibernated, 0 writes.
        nh_disk = p("hiber_only_no_discard.raw")
        make_ntfs_disk(nh_disk)
        write_active_hiberfil(nh_disk, tmp)
        before = digest(nh_disk)
        r_nh = run("fs", "clear-dirty", nh_disk, "part:1", "--no-discard-hibernation")
        assert r_nh.returncode == 1, (r_nh.returncode, r_nh.stdout, r_nh.stderr)
        err_nh = json.loads(r_nh.stderr.splitlines()[-1])
        assert err_nh["error_code"] == "ntfs_hibernated", err_nh
        assert err_nh["details"].get("hibernated") is True, err_nh
        assert digest(nh_disk) == before, "--no-discard-hibernation mutated hibernated-only disk!"

        # 6b. Fast startup (hibernated + clean LFS 2.0) + --no-discard-hibernation -> ntfs_hibernated, 0 writes.
        nfs_disk = p("fast_startup_no_discard.raw")
        nfs_off = make_ntfs_disk(nfs_disk)
        write_active_hiberfil(nfs_disk, tmp)
        patch_logfile_rstr(nfs_disk, nfs_off, major=2, minor=0, clean=True)
        before = digest(nfs_disk)
        r_nfs = run("fs", "clear-dirty", nfs_disk, "part:1", "--no-discard-hibernation")
        assert r_nfs.returncode == 1, (r_nfs.returncode, r_nfs.stdout, r_nfs.stderr)
        err_nfs = json.loads(r_nfs.stderr.splitlines()[-1])
        assert err_nfs["error_code"] == "ntfs_hibernated", err_nfs
        assert err_nfs["details"].get("hibernated") is True, err_nfs
        assert digest(nfs_disk) == before, "--no-discard-hibernation mutated fast-startup disk!"

        # 6c. Hibernated + journal_open + --no-discard-hibernation --discard-journal
        # MUST fail closed BEFORE resetting $LogFile -> ntfs_journal_open + details.hibernated=true, 0 writes.
        nhj_disk = p("hiber_journal_no_discard_hiber.raw")
        nhj_off = make_ntfs_disk(nhj_disk)
        write_active_hiberfil(nhj_disk, tmp)
        patch_logfile_rstr(nhj_disk, nhj_off, major=1, minor=1, clean=False)
        before = digest(nhj_disk)
        r_nhj = run("fs", "clear-dirty", nhj_disk, "part:1", "--no-discard-hibernation", "--discard-journal")
        assert r_nhj.returncode == 1, (r_nhj.returncode, r_nhj.stdout, r_nhj.stderr)
        err_nhj = json.loads(r_nhj.stderr.splitlines()[-1])
        assert err_nhj["error_code"] == "ntfs_journal_open", err_nhj
        assert err_nhj["details"].get("hibernated") is True, err_nhj
        assert digest(nhj_disk) == before, "--no-discard-hibernation mutated $LogFile on hibernated+journal_open disk!"

        # 6d. Journal-open only (no hibernation) + --no-discard-hibernation --discard-journal -> resets $LogFile only!
        jo_disk = p("journal_only_no_discard_hiber.raw")
        jo_off = make_ntfs_disk(jo_disk)
        mark_journal_open(jo_disk, jo_off)
        jo_out = ok("fs", "clear-dirty", jo_disk, "part:1", "--no-discard-hibernation", "--discard-journal")
        assert jo_out["previous_state"] == "journal_open", jo_out
        assert jo_out["journal_reset"] is True and jo_out["hiberfil_removed"] is False, jo_out
        ok("fs", "put", jo_disk, "part:1", src_file, "/after_jo.txt", "--overwrite")

        # 7. Readable but corrupt $LogFile (no valid RSTR page): remains journal_open (recoverable with --discard-journal).
        corrupt_log_disk = p("corrupt_logfile_readable.raw")
        corrupt_log_off = make_ntfs_disk(corrupt_log_disk)
        with open(corrupt_log_disk, "r+b") as f:
            bps, cluster_size, mft_lcn, _, mft_rec_size = parse_ntfs_boot(f, corrupt_log_off)
            f.seek(corrupt_log_off + mft_lcn * cluster_size + 2 * mft_rec_size)
            rec = apply_usa_decode(f.read(mft_rec_size), bps)
            lcn = None
            for _, atype, _, attr in iter_mft_attrs(rec):
                if atype == 0x80 and attr[8] == 1:
                    run_off = struct.unpack_from("<H", attr, 32)[0]
                    _, lcn = decode_first_run_lcn(attr[run_off:])
                    break
            assert lcn is not None
            f.seek(corrupt_log_off + lcn * cluster_size)
            f.write(b"\x5A" * 8192)
        before = digest(corrupt_log_disk)
        r_cl = run("fs", "clear-dirty", corrupt_log_disk, "part:1")
        assert r_cl.returncode == 1, (r_cl.returncode, r_cl.stdout, r_cl.stderr)
        err_cl = json.loads(r_cl.stderr.splitlines()[-1])
        assert err_cl["error_code"] == "ntfs_journal_open", err_cl
        assert digest(corrupt_log_disk) == before
        cl_out = ok("fs", "clear-dirty", corrupt_log_disk, "part:1", "--discard-journal")
        assert cl_out["journal_reset"] is True and cl_out["hiberfil_removed"] is False, cl_out
        ok("fs", "put", corrupt_log_disk, "part:1", src_file, "/after_corrupt_log.txt", "--overwrite")

        # 8. Direct `fs put` on dirty NTFS volumes must emit structured error_code AND details
        #    (hibernated / journal_open / previous_state) so callers distinguish BOTH vs single-scope
        #    on the very first refusal without double-prompting.
        # 8a. Hibernated only:
        r_put_h = run("fs", "put", nh_disk, "part:1", src_file, "/blocked_hiber.txt", "--overwrite")
        assert r_put_h.returncode == 1, (r_put_h.returncode, r_put_h.stdout, r_put_h.stderr)
        err_put_h = json.loads(r_put_h.stderr.splitlines()[-1])
        assert err_put_h["error_code"] == "ntfs_hibernated", err_put_h
        assert err_put_h["details"].get("hibernated") is True, err_put_h
        assert err_put_h["details"].get("journal_open") is False, err_put_h
        assert err_put_h["details"].get("previous_state") == "hibernated", err_put_h

        # 8b. Hibernated + un-replayed journal:
        r_put_hj = run("fs", "put", nhj_disk, "part:1", src_file, "/blocked_both.txt", "--overwrite")
        assert r_put_hj.returncode == 1, (r_put_hj.returncode, r_put_hj.stdout, r_put_hj.stderr)
        err_put_hj = json.loads(r_put_hj.stderr.splitlines()[-1])
        assert err_put_hj["error_code"] == "ntfs_journal_open", err_put_hj
        assert err_put_hj["details"].get("hibernated") is True, err_put_hj
        assert err_put_hj["details"].get("journal_open") is True, err_put_hj
        assert err_put_hj["details"].get("previous_state") == "hibernated_journal_open", err_put_hj

    print("fs clear-dirty: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
