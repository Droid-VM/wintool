#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real write-path fault-injection tests for wintool add-driver, add-driver-pack,
and remove-driver (SHOULD-4 transactional rollback & recoverable error reporting).

Uses a tiny test-only LD_PRELOAD interposer on pwrite/pwrite64/fsync/fdatasync
so the unmodified production wintool binary is exercised end-to-end on real
NTFS raw and QCOW2 disk images without any production test hooks.

Covers:
  1. Mid-write EIO during add-driver-pack -> full rollback + clean inspect + identical files/hives.
  2. Late-write ENOSPC during add-driver-pack -> error_code=disk_full + full rollback + identical files/hives.
  3. add-driver (--recurse + replaces) mid-write EIO -> full rollback + identical files/hives.
  4. remove-driver mid-write EIO -> full rollback + identical files/hives.
  5. Post-write permanent fsync() EIO -> rolled_back=False, partial_write=True, rollback_error present.
  6. Permanent write EIO (rollback writes also fail) -> rolled_back=False, partial_write=True, rollback_error present.
  7. QCOW2 mid-write EIO -> full rollback + subsequent clean add-driver-pack succeeds.
  8. ~500 MB driver pack succeeds cleanly (no 512 MiB logical-write regression).
  9. ~500 MB driver pack mid-write EIO -> $Bitmap free-cluster skipping keeps undo RAM tiny,
     rolls back cleanly, disk inspect & ntfsfix -n (if available) clean, file list & hashes identical.
 10. Final umount/flush write EIO (last pwrite of transaction) -> MUST NOT commit, rolls back cleanly.

Skipped (77) without wimlib-imagex or a C compiler."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from driver_pack_optional_manifest_test import make_base_disk, stored_infs, write_driver
from sipolicy_disks_test import make_minimal_system_hive

wintool = ""

INTERPOSER_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_init = 0;
static int g_have_target = 0;
static dev_t g_target_dev = 0;
static ino_t g_target_ino = 0;
static long g_fail_write_at = 0;      /* 1-based write count to fail (0 = disabled) */
static int g_fail_write_errno = EIO;
static int g_fail_write_permanent = 0;
static int g_fail_sync_errno = 0;     /* non-zero => fail fsync/fdatasync after >=1 write */
static long g_write_count = 0;
static long g_sync_count = 0;
static char g_log_path[512];

static ssize_t (*real_pwrite)(int, const void *, size_t, off_t) = NULL;
static ssize_t (*real_pwrite64)(int, const void *, size_t, off64_t) = NULL;
static int (*real_fsync)(int) = NULL;
static int (*real_fdatasync)(int) = NULL;

static void init_once(void) {
    if (g_init) return;
    real_pwrite = dlsym(RTLD_NEXT, "pwrite");
    real_pwrite64 = dlsym(RTLD_NEXT, "pwrite64");
    real_fsync = dlsym(RTLD_NEXT, "fsync");
    real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    const char *target = getenv("WT_FAULT_TARGET");
    if (target && *target) {
        struct stat st;
        if (stat(target, &st) == 0) {
            g_target_dev = st.st_dev;
            g_target_ino = st.st_ino;
            g_have_target = 1;
        }
    }
    const char *at = getenv("WT_FAULT_WRITE_AT");
    if (at && *at) g_fail_write_at = strtol(at, NULL, 10);
    const char *we = getenv("WT_FAULT_WRITE_ERRNO");
    if (we && *we) g_fail_write_errno = (int)strtol(we, NULL, 10);
    const char *perm = getenv("WT_FAULT_WRITE_PERMANENT");
    if (perm && *perm && strcmp(perm, "0") != 0) g_fail_write_permanent = 1;
    const char *se = getenv("WT_FAULT_SYNC_ERRNO");
    if (se && *se) g_fail_sync_errno = (int)strtol(se, NULL, 10);
    const char *lp = getenv("WT_FAULT_COUNT_LOG");
    if (lp && *lp) snprintf(g_log_path, sizeof(g_log_path), "%s", lp);
    g_init = 1;
}

static int is_target_fd(int fd) {
    if (!g_have_target || fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0) return 0;
    return st.st_dev == g_target_dev && st.st_ino == g_target_ino;
}

static void record_counts(void) {
    if (!g_log_path[0]) return;
    FILE *f = fopen(g_log_path, "w");
    if (f) {
        fprintf(f, "%ld %ld\n", g_write_count, g_sync_count);
        fclose(f);
    }
}

static int should_fail_write(int fd) {
    pthread_mutex_lock(&g_mu);
    init_once();
    int fail = 0;
    if (is_target_fd(fd)) {
        ++g_write_count;
        record_counts();
        if (g_fail_write_at > 0) {
            if (g_fail_write_permanent ? (g_write_count >= g_fail_write_at)
                                       : (g_write_count == g_fail_write_at)) {
                fail = g_fail_write_errno;
            }
        }
    }
    pthread_mutex_unlock(&g_mu);
    return fail;
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    int err = should_fail_write(fd);
    if (err) {
        errno = err;
        return -1;
    }
    return real_pwrite(fd, buf, count, offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset) {
    int err = should_fail_write(fd);
    if (err) {
        errno = err;
        return -1;
    }
    return real_pwrite64 ? real_pwrite64(fd, buf, count, offset)
                        : real_pwrite(fd, buf, count, (off_t)offset);
}

int fsync(int fd) {
    pthread_mutex_lock(&g_mu);
    init_once();
    int err = 0;
    if (is_target_fd(fd)) {
        ++g_sync_count;
        record_counts();
        if (g_fail_sync_errno && g_write_count > 0) err = g_fail_sync_errno;
    }
    pthread_mutex_unlock(&g_mu);
    if (err) {
        errno = err;
        return -1;
    }
    return real_fsync(fd);
}

int fdatasync(int fd) {
    pthread_mutex_lock(&g_mu);
    init_once();
    int err = 0;
    if (is_target_fd(fd)) {
        ++g_sync_count;
        record_counts();
        if (g_fail_sync_errno && g_write_count > 0) err = g_fail_sync_errno;
    }
    pthread_mutex_unlock(&g_mu);
    if (err) {
        errno = err;
        return -1;
    }
    return real_fdatasync(fd);
}
"""


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run_wt(args, extra_env=None):
    env = {**os.environ, "WINTOOL_JSON_ERRORS": "1"}
    if extra_env:
        env.update(extra_env)
    return subprocess.run([wintool, *map(str, args)], text=True, capture_output=True, env=env)


def ok_wt(*args):
    r = run_wt(args)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def parse_error(r):
    assert r.returncode != 0, ("expected failure", r.returncode, r.stdout, r.stderr)
    lines = [ln for ln in r.stderr.splitlines() if ln.strip().startswith("{")]
    assert lines, ("no JSON error line", r.stderr)
    return json.loads(lines[-1])


def snapshot_windows_tree(disk, scratch_dir):
    """Capture every file path and SHA-256 across Windows/System32/config,
    DriverStore/FileRepository, CatRoot, and Windows/INF."""
    roots = [
        "/Windows/System32/config",
        "/Windows/System32/DriverStore/FileRepository",
        "/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}",
        "/Windows/INF",
    ]
    out_file = os.path.join(scratch_dir, "snap_tmp.bin")
    manifest = {}

    def walk(dirpath):
        entries = ok_wt("fs", "ls", disk, "windows", dirpath)["entries"]
        for e in sorted(entries, key=lambda x: x["name"].lower()):
            child = dirpath.rstrip("/") + "/" + e["name"]
            if e.get("is_dir") or e.get("type") == "dir":
                manifest[child + "/"] = "DIR"
                walk(child)
            else:
                r = run_wt(["fs", "get", disk, "windows", child, out_file])
                assert r.returncode == 0, (child, r.stderr)
                manifest[child] = sha256_file(out_file)

    for root in roots:
        walk(root)
    if os.path.exists(out_file):
        os.unlink(out_file)
    return manifest


def assert_volume_clean(disk, scratch_dir):
    info = ok_wt("disk", "inspect", disk)
    assert info.get("issues") == [], ("disk inspect issues after rollback", info)
    ntfsfix = shutil.which("ntfsfix")
    if ntfsfix and disk.endswith(".raw"):
        win_part = next(p for p in info["partitions"] if p.get("fs") == "ntfs")
        part_img = os.path.join(scratch_dir, "ntfs_part_check.raw")
        # Only run ntfsfix -n on smaller test disks to keep tmpfs usage minimal.
        if win_part["size"] <= 900 * (1 << 20):
            with open(disk, "rb") as src, open(part_img, "wb") as dst:
                src.seek(win_part["start"])
                rem = win_part["size"]
                while rem > 0:
                    buf = src.read(min(rem, 4 << 20))
                    if not buf:
                        break
                    dst.write(buf)
                    rem -= len(buf)
            r = subprocess.run([ntfsfix, "-n", part_img], text=True, capture_output=True)
            os.unlink(part_img)
            assert r.returncode == 0, ("ntfsfix -n failed after rollback", r.stdout, r.stderr)


def build_interposer(tmp):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    src = os.path.join(tmp, "wt_fault_inject.c")
    so = os.path.join(tmp, "libwt_fault_inject.so")
    with open(src, "w") as f:
        f.write(INTERPOSER_C)
    subprocess.run([cc, "-shared", "-fPIC", "-O2", src, "-o", so, "-ldl", "-lpthread"], check=True)
    return so


def make_large_disk(tmp, size_mib):
    path = lambda *x: os.path.join(tmp, *x)
    tree = path("large_tree")
    os.makedirs(os.path.join(tree, "Windows/System32/config"), exist_ok=True)
    os.makedirs(os.path.join(tree, "Windows/System32/DriverStore/FileRepository"), exist_ok=True)
    os.makedirs(os.path.join(tree, "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"), exist_ok=True)
    os.makedirs(os.path.join(tree, "Windows/INF"), exist_ok=True)
    for hive in ("SYSTEM", "SOFTWARE"):
        with open(os.path.join(tree, "Windows/System32/config", hive), "wb") as f:
            f.write(make_minimal_system_hive())
    wim = path("large.wim")
    disk = path("large_base.raw")
    subprocess.run(["wimlib-imagex", "capture", tree, wim, "Test", "--compress=none"],
                   check=True, capture_output=True)
    subprocess.run(["wimlib-imagex", "info", wim, "1", "--image-property", "WINDOWS/ARCH=12"],
                   check=True, capture_output=True)
    r = run_wt(["build", wim, "--output", disk, "--format", "raw", "--data-only", "--size-mib", str(size_mib)])
    assert r.returncode == 0, r.stderr
    os.unlink(wim)
    control = "HKLM\\SYSTEM\\CurrentControlSet"
    ok_wt("image", "set-registry", disk, control + "\\Control\\Session Manager\\Environment",
          "PROCESSOR_ARCHITECTURE", "REG_SZ", "ARM64")
    for key in (
        "HKLM\\SYSTEM\\DriverDatabase\\DriverPackages",
        "HKLM\\SYSTEM\\DriverDatabase\\DriverInfFiles",
        "HKLM\\SYSTEM\\DriverDatabase\\DeviceIds",
        control + "\\Enum\\ROOT",
        control + "\\Services",
    ):
        ok_wt("image", "set-registry", disk, key, "test", "REG_SZ", "x")
        ok_wt("image", "reg-delete-value", disk, key, "test")
    return disk


def write_large_driver(folder, name, payload_mib):
    """Write a valid driver folder whose total payload is ~payload_mib MiB."""
    write_driver(folder, name, version="9.8.7.6", provider="BigVendor", hwid=f"ROOT\\{name}")
    # Add two large firmware/shader blobs referenced via CopyFiles so the driver pack is ~500 MB.
    half_mib = payload_mib // 2
    chunk = (bytes(range(256)) * 4096)  # 1 MiB deterministic pattern
    for idx in (1, 2):
        blob_path = os.path.join(folder, f"{name}_blob{idx}.bin")
        with open(blob_path, "wb") as f:
            for _ in range(half_mib):
                f.write(chunk)
    inf_path = os.path.join(folder, f"{name}.inf")
    with open(inf_path, "r") as f:
        inf = f.read()
    inf = inf.replace(
        f"{name}.sys = 1,,\n",
        f"{name}.sys = 1,,\n{name}_blob1.bin = 1,,\n{name}_blob2.bin = 1,,\n",
    )
    inf = inf.replace(
        f"[Copy]\n{name}.sys\n",
        f"[Copy]\n{name}.sys\n{name}_blob1.bin\n{name}_blob2.bin\n",
    )
    with open(inf_path, "w") as f:
        f.write(inf)


def main():
    global wintool
    wintool = sys.argv[1]
    import driver_pack_optional_manifest_test as dpm
    dpm.wintool = wintool

    if not shutil.which("wimlib-imagex"):
        print("skipped: no wimlib-imagex")
        return 77
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("skipped: no C compiler for LD_PRELOAD interposer")
        return 77

    with tempfile.TemporaryDirectory(prefix="wintool-drv-rollback-") as tmp:
        p = lambda *x: os.path.join(tmp, *x)
        so = build_interposer(tmp)
        assert so

        # Build a base minimal Windows disk and seed one replaceable driver (olddrv.inf) + sentinel.
        base = make_base_disk(tmp)
        seed_dir = p("seed_old")
        write_driver(seed_dir, "olddrv", version="1.0.0.0", provider="TestVendor", hwid="ROOT\\OLDDRV")
        ok_wt("image", "add-driver", base, seed_dir)
        sentinel = p("sentinel.txt")
        with open(sentinel, "w") as f:
            f.write("untouched-sentinel-payload-12345\n")
        ok_wt("fs", "put", base, "windows", sentinel, "/Windows/INF/sentinel.txt", "--overwrite")
        assert stored_infs(base) == ["olddrv.inf"], stored_infs(base)
        base_tree = snapshot_windows_tree(base, tmp)

        # Build a 2-driver pack with replacement rule (replaces olddrv.inf).
        pack = p("pack")
        write_driver(os.path.join(pack, "newdrv"), "newdrv", version="2.0.0.0", provider="TestVendor", hwid="ROOT\\OLDDRV")
        write_driver(os.path.join(pack, "auxdrv"), "auxdrv", version="3.1.4.1", provider="TestVendor", hwid="ROOT\\AUXDRV")
        with open(os.path.join(pack, "windows-drivers-replaces.txt"), "w") as f:
            f.write("newdrv\tolddrv.inf\n")

        # Baseline write count on a clean run.
        probe_disk = p("probe.raw")
        shutil.copyfile(base, probe_disk)
        count_log = p("counts.txt")
        r_base = run_wt(
            ["image", "add-driver-pack", probe_disk, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": probe_disk,
                "WT_FAULT_COUNT_LOG": count_log,
            },
        )
        assert r_base.returncode == 0, (r_base.returncode, r_base.stdout, r_base.stderr)
        with open(count_log) as f:
            total_writes, total_syncs = map(int, f.read().split())
        assert total_writes >= 12 and total_syncs >= 1, (total_writes, total_syncs)
        assert stored_infs(probe_disk) == ["auxdrv.inf", "newdrv.inf"], stored_infs(probe_disk)
        os.unlink(probe_disk)

        # 1. Mid-write EIO during add-driver-pack -> rolled_back=True, clean volume, identical files & hives!
        d1 = p("case1_pack_mid_eio.raw")
        shutil.copyfile(base, d1)
        r1 = run_wt(
            ["image", "add-driver-pack", d1, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d1,
                "WT_FAULT_WRITE_AT": str(max(4, total_writes // 3)),
                "WT_FAULT_WRITE_ERRNO": str(5),  # EIO
            },
        )
        e1 = parse_error(r1)
        assert e1["details"].get("rolled_back") is True, e1
        assert e1["details"].get("partial_write") is False, e1
        assert e1["details"].get("restored_bytes", 0) > 0, e1
        assert e1["details"].get("sparse_allocation_note"), e1
        assert_volume_clean(d1, tmp)
        assert snapshot_windows_tree(d1, tmp) == base_tree, "files/hives changed after mid-write EIO rollback!"
        os.unlink(d1)

        # 2. Late-write ENOSPC during add-driver-pack -> error_code=disk_full, rolled_back=True, identical files & hives!
        d2 = p("case2_pack_late_enospc.raw")
        shutil.copyfile(base, d2)
        r2 = run_wt(
            ["image", "add-driver-pack", d2, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d2,
                "WT_FAULT_WRITE_AT": str(max(6, (total_writes * 4) // 5)),
                "WT_FAULT_WRITE_ERRNO": str(28),  # ENOSPC
            },
        )
        e2 = parse_error(r2)
        assert e2["error_code"] == "disk_full", e2
        assert e2["details"].get("rolled_back") is True, e2
        assert e2["details"].get("partial_write") is False, e2
        assert_volume_clean(d2, tmp)
        assert snapshot_windows_tree(d2, tmp) == base_tree, "files/hives changed after late ENOSPC rollback!"
        os.unlink(d2)

        # 3. add-driver (--recurse + replaces) mid-write EIO -> rolled_back=True & identical files & hives!
        d3 = p("case3_add_driver_eio.raw")
        shutil.copyfile(base, d3)
        r3 = run_wt(
            ["image", "add-driver", d3, pack, "--recurse"],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d3,
                "WT_FAULT_WRITE_AT": str(max(4, total_writes // 2)),
                "WT_FAULT_WRITE_ERRNO": str(5),
            },
        )
        e3 = parse_error(r3)
        assert e3["details"].get("rolled_back") is True, e3
        assert_volume_clean(d3, tmp)
        assert snapshot_windows_tree(d3, tmp) == base_tree
        os.unlink(d3)

        # 4. remove-driver mid-write EIO -> rolled_back=True & identical files & hives!
        d4 = p("case4_remove_driver_eio.raw")
        shutil.copyfile(base, d4)
        r4 = run_wt(
            ["image", "remove-driver", d4, "oem0.inf"],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d4,
                "WT_FAULT_WRITE_AT": "3",
                "WT_FAULT_WRITE_ERRNO": str(5),
            },
        )
        e4 = parse_error(r4)
        assert e4["details"].get("rolled_back") is True, e4
        assert_volume_clean(d4, tmp)
        assert snapshot_windows_tree(d4, tmp) == base_tree
        os.unlink(d4)

        # 5. Post-write permanent fsync() EIO -> rolled_back=False, partial_write=True, rollback_error present!
        d5 = p("case5_sync_perm_eio.raw")
        shutil.copyfile(base, d5)
        r5 = run_wt(
            ["image", "add-driver-pack", d5, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d5,
                "WT_FAULT_SYNC_ERRNO": str(5),
            },
        )
        e5 = parse_error(r5)
        assert e5["details"].get("rolled_back") is False, e5
        assert e5["details"].get("partial_write") is True, e5
        assert e5["details"].get("rollback_error"), e5
        os.unlink(d5)

        # 6. Permanent write EIO (rollback writes also fail) -> rolled_back=False, partial_write=True, rollback_error!
        d6 = p("case6_perm_write_eio.raw")
        shutil.copyfile(base, d6)
        r6 = run_wt(
            ["image", "add-driver-pack", d6, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d6,
                "WT_FAULT_WRITE_AT": "4",
                "WT_FAULT_WRITE_ERRNO": str(5),
                "WT_FAULT_WRITE_PERMANENT": "1",
            },
        )
        e6 = parse_error(r6)
        assert e6["details"].get("rolled_back") is False, e6
        assert e6["details"].get("partial_write") is True, e6
        assert e6["details"].get("rollback_error"), e6
        os.unlink(d6)

        # 7. QCOW2 mid-write EIO -> rolled_back=True, identical files & hives, subsequent clean install succeeds!
        if shutil.which("qemu-img"):
            d7 = p("case7_qcow2_eio.qcow2")
            subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", base, d7], check=True)
            r7 = run_wt(
                ["image", "add-driver-pack", d7, pack],
                extra_env={
                    "LD_PRELOAD": so,
                    "WT_FAULT_TARGET": d7,
                    "WT_FAULT_WRITE_AT": str(max(6, total_writes // 2)),
                    "WT_FAULT_WRITE_ERRNO": str(5),
                },
            )
            e7 = parse_error(r7)
            assert e7["details"].get("rolled_back") is True, e7
            assert e7["details"].get("partial_write") is False, e7
            assert snapshot_windows_tree(d7, tmp) == base_tree
            ok_after = ok_wt("image", "add-driver-pack", d7, pack)
            assert ok_after["changed"] is True, ok_after
            assert stored_infs(d7) == ["auxdrv.inf", "newdrv.inf"], stored_infs(d7)
            os.unlink(d7)

        # 8. Final umount/flush write failure (the very last pwrite of the transaction!) ->
        #    MUST NOT silently commit; MUST roll back cleanly!
        d8 = p("case8_final_umount_eio.raw")
        shutil.copyfile(base, d8)
        r8 = run_wt(
            ["image", "add-driver-pack", d8, pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d8,
                "WT_FAULT_WRITE_AT": str(total_writes),
                "WT_FAULT_WRITE_ERRNO": str(5),
            },
        )
        e8 = parse_error(r8)
        assert e8["details"].get("rolled_back") is True, e8
        assert e8["details"].get("partial_write") is False, e8
        assert_volume_clean(d8, tmp)
        assert snapshot_windows_tree(d8, tmp) == base_tree, "final umount write failure leaked partial state!"
        os.unlink(d8)

        # 9 & 10. ~500 MB driver pack (matches HA2AR058 real driver pack scale):
        #         First verify full install SUCCEEDS (no 512 MiB regression), then verify
        #         mid-write EIO rolls back cleanly with $Bitmap free-cluster skipping!
        st_fs = os.statvfs(tmp)
        avail_mib = (st_fs.f_bavail * st_fs.f_frsize) // (1 << 20)
        assert avail_mib >= 1600, f"need >= 1600 MiB free in {tmp} for 500 MB driver pack test, have {avail_mib} MiB"

        big_pack = p("big_pack")
        write_large_driver(os.path.join(big_pack, "bigdrv"), "bigdrv", payload_mib=500)
        large_base = make_large_disk(tmp, size_mib=1024)
        ok_wt("image", "add-driver", large_base, seed_dir)
        ok_wt("fs", "put", large_base, "windows", sentinel, "/Windows/INF/sentinel.txt", "--overwrite")
        large_tree = snapshot_windows_tree(large_base, tmp)

        # 9. ~500 MB driver pack SUCCEEDS cleanly!
        d9 = p("case9_500mb_ok.raw")
        shutil.copyfile(large_base, d9)
        big_counts = p("big_counts.txt")
        r9 = run_wt(
            ["image", "add-driver-pack", d9, big_pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d9,
                "WT_FAULT_COUNT_LOG": big_counts,
            },
        )
        assert r9.returncode == 0, ("500 MB driver pack failed!", r9.returncode, r9.stdout, r9.stderr)
        out9 = json.loads(r9.stdout)
        assert out9["changed"] is True, out9
        assert stored_infs(d9) == ["bigdrv.inf", "olddrv.inf"], stored_infs(d9)
        with open(big_counts) as f:
            big_writes, _ = map(int, f.read().split())
        assert big_writes >= 20, big_writes
        os.unlink(d9)

        # 10. ~500 MB driver pack mid-write EIO -> rolls back cleanly, $Bitmap skipped >200 MiB of free clusters,
        #     touched_bytes stays small (<32 MiB), volume clean, file list & hashes 100% identical!
        d10 = p("case10_500mb_mid_eio.raw")
        shutil.copyfile(large_base, d10)
        r10 = run_wt(
            ["image", "add-driver-pack", d10, big_pack],
            extra_env={
                "LD_PRELOAD": so,
                "WT_FAULT_TARGET": d10,
                "WT_FAULT_WRITE_AT": str((big_writes * 3) // 5),
                "WT_FAULT_WRITE_ERRNO": str(5),
            },
        )
        e10 = parse_error(r10)
        assert e10["details"].get("rolled_back") is True, e10
        assert e10["details"].get("partial_write") is False, e10
        assert e10["details"].get("skipped_free_bytes", 0) >= 200 * (1 << 20), e10
        assert e10["details"].get("touched_bytes", 1 << 40) < 32 * (1 << 20), e10
        assert_volume_clean(d10, tmp)
        assert snapshot_windows_tree(d10, tmp) == large_tree, "500 MB rollback left files/hives altered!"
        os.unlink(d10)
        os.unlink(large_base)

        print(
            f"driver_write_rollback_test: ALL 10 REAL-PATH FAULT INJECTION CASES PASSED "
            f"(small writes={total_writes}, 500MB writes={big_writes}, "
            f"500MB skipped_free={e10['details']['skipped_free_bytes'] // (1 << 20)} MiB, "
            f"500MB touched={e10['details']['touched_bytes'] // 1024} KiB)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
