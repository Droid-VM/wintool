// SPDX-License-Identifier: GPL-3.0-or-later
/* Fault-injection unit tests for wt_ntfs_in_use() and wt_ntfs_clear_dirty_opts():
 * - Probe 1 (hiberfil.sys): EIO and short read must yield WT_NTFS_UNKNOWN,
 *   refuse clear-dirty, and write zero bytes.
 * - Probe 2 ($LogFile): EIO and short read must yield WT_NTFS_UNKNOWN,
 *   refuse clear-dirty, and write zero bytes.
 * - Readable but invalid $LogFile (no valid restart page) must stay
 *   WT_NTFS_JOURNAL_OPEN (not WT_NTFS_UNKNOWN) so --discard-journal can recover it.
 * - Hibernation clear's second mount must NOT pass NTFS_MNT_RECOVER: if $LogFile
 *   is unclean on the second mount, it must fail with zero writes rather than
 *   silently resetting the journal.
 * - discard_hibernation=0 on a hibernated (or hibernated+journal_open) volume
 *   must fail closed BEFORE resetting $LogFile with zero writes.
 */
#include "volumes.h"
#include "ntfs_bcache.h"
#include <config.h>
#include <errno.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/device.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/inode.h>
#include <ntfs-3g/logfile.h>
#include <ntfs-3g/runlist.h>
#include <ntfs-3g/volume.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DISK_BYTES (32U * 1024U * 1024U)
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

static uint8_t *g_disk = NULL;
static uint8_t *g_snapshot = NULL;
static uint64_t g_virtual_size = DISK_BYTES;
static int g_readonly = 0;
static uint64_t g_write_count = 0;

/* Read fault injection */
static int g_eio_active = 0;
static uint64_t g_eio_start = 0;
static uint64_t g_eio_end = 0;

/* Second-mount TOCTOU/disagreement hook: on the Nth read overlapping target,
 * serve patched unclean RSTR bytes instead of the on-disk clean bytes. */
static int g_flip_active = 0;
static uint64_t g_flip_off = 0;
static size_t g_flip_len = 0;
static uint8_t g_flip_bytes[4096];
static int g_flip_trigger_on_hit = 0;
static int g_flip_hits = 0;

/* Transient short-read injection: after the tail probe succeeds, shrink virtual
 * size right when ntfs_check_logfile() reads page 0 so part_pread returns a
 * positive short read with errno == 0. */
static int g_transient_short_active = 0;
static uint64_t g_transient_trigger_off = 0;
static uint64_t g_transient_new_size = 0;

static void reset_faults(void) {
    g_virtual_size = DISK_BYTES;
    g_eio_active = 0;
    g_eio_start = 0;
    g_eio_end = 0;
    g_flip_active = 0;
    g_flip_hits = 0;
    g_flip_trigger_on_hit = 0;
    g_transient_short_active = 0;
    g_transient_trigger_off = 0;
    g_transient_new_size = 0;
    g_readonly = 0;
    wt_ntfs_bcache_invalidate();
}

static void snapshot_disk(void) {
    memcpy(g_snapshot, g_disk, DISK_BYTES);
    g_write_count = 0;
}

static int disk_unchanged(void) {
    return g_write_count == 0 && memcmp(g_snapshot, g_disk, DISK_BYTES) == 0;
}

uint64_t wt_size(int part) {
    (void)part;
    return g_virtual_size;
}
uint64_t wt_start(int part) {
    (void)part;
    return 0;
}
uint32_t wt_sector_size(void) {
    return 512;
}
int wt_readonly(void) {
    return g_readonly;
}
int wt_sync(void) {
    return 0;
}
int wt_inherited_security(const void *parent, size_t size, int directory, void *out, size_t limit) {
    (void)parent;
    (void)size;
    (void)directory;
    (void)out;
    (void)limit;
    errno = ENOTSUP;
    return -1;
}

int wt_read(int part, uint64_t offset, void *buf, size_t n) {
    (void)part;
    if (offset > g_virtual_size || n > g_virtual_size - offset) {
        errno = EIO;
        return -1;
    }
    if (g_eio_active && n > 0 && offset < g_eio_end && offset + n > g_eio_start) {
        errno = EIO;
        return -1;
    }
    memcpy(buf, g_disk + offset, n);
    if (g_transient_short_active && offset == g_transient_trigger_off) {
        g_transient_short_active = 0;
        g_virtual_size = g_transient_new_size;
    }
    if (g_flip_active && n > 0 && offset < g_flip_off + g_flip_len && offset + n > g_flip_off) {
        g_flip_hits++;
        if (g_flip_hits >= g_flip_trigger_on_hit) {
            uint64_t s = offset > g_flip_off ? offset : g_flip_off;
            uint64_t e = (offset + n) < (g_flip_off + g_flip_len) ? (offset + n) : (g_flip_off + g_flip_len);
            memcpy((uint8_t *)buf + (s - offset), g_flip_bytes + (s - g_flip_off), (size_t)(e - s));
        }
    }
    return 0;
}

int wt_write(int part, uint64_t offset, const void *buf, size_t n) {
    (void)part;
    if (g_readonly) {
        errno = EROFS;
        return -1;
    }
    if (offset > DISK_BYTES || n > DISK_BYTES - offset) {
        errno = EIO;
        return -1;
    }
    memcpy(g_disk + offset, buf, n);
    g_write_count++;
    return 0;
}

/* Locate the first physical data run of either $LogFile (by_path == NULL) or a file path. */
extern struct ntfs_device *wt_ntfs_device(void);
static int find_data_extent(const char *path, uint64_t *off_out, uint64_t *size_out) {
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return -1;
    ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_RDONLY);
    if (!v) {
        ntfs_device_free(d);
        return -1;
    }
    ntfs_inode *ni = path ? ntfs_pathname_to_inode(v, NULL, path) : ntfs_inode_open(v, FILE_LogFile);
    ntfs_attr *na = ni ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0) : NULL;
    int rc = -1;
    if (na && NAttrNonResident(na) && !ntfs_attr_map_whole_runlist(na) && na->rl && na->rl[0].lcn >= 0) {
        *off_out = (uint64_t)na->rl[0].lcn * (uint64_t)v->cluster_size;
        *size_out = (uint64_t)na->data_size;
        rc = 0;
    }
    if (na)
        ntfs_attr_close(na);
    if (ni)
        ntfs_inode_close(ni);
    ntfs_umount(v, FALSE);
    return rc;
}

static int write_file_to_ntfs(const char *path, const void *data, size_t len) {
    char tmpl[] = "/tmp/wt_probe_test_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return -1;
    unlink(tmpl);
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, (const uint8_t *)data + written, len - written);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        written += (size_t)w;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        return -1;
    }
    int overwritten = 0;
    uint64_t bytes = 0;
    int rc = wt_ntfs_fs_put(path, fd, 1, &overwritten, &bytes);
    close(fd);
    return rc;
}

static void build_rstr_page(uint8_t page[4096], uint16_t major, uint16_t minor, int clean, uint64_t file_size) {
    memset(page, 0, 4096);
    const uint16_t usa_off = 0x1E;
    const uint16_t usa_cnt = 1 + (4096 / 512);
    const uint16_t ra_off = 0x30;
    memcpy(page, "RSTR", 4);
    memcpy(page + 4, &usa_off, 2);
    memcpy(page + 6, &usa_cnt, 2);
    uint32_t psz = 4096;
    memcpy(page + 16, &psz, 4);
    memcpy(page + 20, &psz, 4);
    memcpy(page + 24, &ra_off, 2);
    memcpy(page + 26, &minor, 2);
    memcpy(page + 28, &major, 2);
    uint16_t usn = 1;
    memcpy(page + usa_off, &usn, 2);

    /* RESTART_AREA */
    uint8_t *ra = page + ra_off;
    uint64_t lsn = 0x1000;
    uint16_t clients = 1, free_list = 0xFFFF, in_use = 0;
    uint16_t flags = clean ? 0x0002 : 0;
    unsigned bits = 0;
    for (uint64_t t = file_size; t > 0; t >>= 1)
        bits++;
    uint32_t seq_bits = 67U - bits;
    uint16_t client_off = 0x40;
    uint16_t ra_len = 0x40 + 0xA0;
    uint16_t rec_hdr = 0x30, data_off = 0x28;
    uint32_t open_cnt = 1;
    memcpy(ra + 0x00, &lsn, 8);
    memcpy(ra + 0x08, &clients, 2);
    memcpy(ra + 0x0A, &free_list, 2);
    memcpy(ra + 0x0C, &in_use, 2);
    memcpy(ra + 0x0E, &flags, 2);
    memcpy(ra + 0x10, &seq_bits, 4);
    memcpy(ra + 0x14, &ra_len, 2);
    memcpy(ra + 0x16, &client_off, 2);
    memcpy(ra + 0x18, &file_size, 8);
    memcpy(ra + 0x24, &rec_hdr, 2);
    memcpy(ra + 0x26, &data_off, 2);
    memcpy(ra + 0x28, &open_cnt, 4);

    /* LOG_CLIENT_RECORD[0] = "NTFS" */
    uint8_t *cr = ra + client_off;
    memcpy(cr + 0x00, &lsn, 8);
    memcpy(cr + 0x08, &lsn, 8);
    memcpy(cr + 0x10, &free_list, 2);
    memcpy(cr + 0x12, &free_list, 2);
    const uint8_t name_u16[8] = {'N', 0, 'T', 0, 'F', 0, 'S', 0};
    uint32_t name_len = 8;
    memcpy(cr + 0x1C, &name_len, 4);
    memcpy(cr + 0x20, name_u16, 8);

    /* Apply USA fixup */
    for (uint16_t i = 1; i < usa_cnt; ++i) {
        size_t sec_end = (size_t)i * 512 - 2;
        memcpy(page + usa_off + 2 * i, page + sec_end, 2);
        memcpy(page + sec_end, &usn, 2);
    }
}

int main(void) {
    g_disk = calloc(1, DISK_BYTES);
    g_snapshot = calloc(1, DISK_BYTES);
    CHECK(g_disk && g_snapshot);
    wt_ntfs_bcache_set_enabled(0); /* deterministic direct reads for fault injection */

    /* Format a real in-memory NTFS volume */
    reset_faults();
    CHECK(wt_format_ntfs("PROBE") == 0);

    uint64_t log_off = 0, log_size = 0;
    CHECK(find_data_extent(NULL, &log_off, &log_size) == 0);
    CHECK(log_size >= 2 * 4096);

    /* Create an active 8 KiB hiberfil.sys */
    uint8_t hiber_data[8192];
    memset(hiber_data, 0, sizeof(hiber_data));
    memcpy(hiber_data, "hibr", 4);
    CHECK(write_file_to_ntfs("/hiberfil.sys", hiber_data, sizeof(hiber_data)) == 0);

    uint64_t hib_off = 0, hib_size = 0;
    CHECK(find_data_extent("/hiberfil.sys", &hib_off, &hib_size) == 0);
    CHECK(hib_size == sizeof(hiber_data));

    /* Sanity check: baseline detects WT_NTFS_HIBERNATED (and NOT UNKNOWN / JOURNAL_OPEN). */
    reset_faults();
    int st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_HIBERNATED) != 0);
    CHECK((st & (WT_NTFS_UNKNOWN | WT_NTFS_JOURNAL_OPEN)) == 0);

    /* 1. Probe 1 (hiberfil.sys) EIO -> WT_NTFS_UNKNOWN, clear-dirty refuses, 0 writes */
    reset_faults();
    snapshot_disk();
    g_eio_active = 1;
    g_eio_start = hib_off;
    g_eio_end = hib_off + 4096;
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_UNKNOWN) != 0);
    int prev = 0, hr = 0, jr = 0;
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) < 0);
    CHECK((prev & WT_NTFS_UNKNOWN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: hiberfil_eio\n");

    /* 2. Probe 1 (hiberfil.sys) SHORT READ -> WT_NTFS_UNKNOWN (NOT WT_NTFS_HIBERNATED), 0 writes */
    reset_faults();
    snapshot_disk();
    /* Truncate virtual partition 512 bytes into hiberfil.sys so part_pread returns short read (512 < 4096). */
    CHECK(hib_off > log_off + log_size || hib_off + 512 > 4096);
    g_virtual_size = hib_off + 512;
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_UNKNOWN) != 0);
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) < 0);
    CHECK((prev & WT_NTFS_UNKNOWN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: hiberfil_short_read\n");

    /* 3. Probe 2 ($LogFile) EIO -> WT_NTFS_UNKNOWN (NOT WT_NTFS_JOURNAL_OPEN), 0 writes */
    reset_faults();
    snapshot_disk();
    g_eio_active = 1;
    g_eio_start = log_off;
    g_eio_end = log_off + 4096;
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_UNKNOWN) != 0);
    CHECK((st & WT_NTFS_JOURNAL_OPEN) == 0);
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) < 0);
    CHECK((prev & WT_NTFS_UNKNOWN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: logfile_eio\n");

    /* 4. Probe 2 ($LogFile) SHORT READ -> WT_NTFS_UNKNOWN (NOT WT_NTFS_JOURNAL_OPEN), 0 writes */
    reset_faults();
    snapshot_disk();
    /* Truncate virtual partition partway through $LogFile so reading $LogFile hits a short read! */
    g_virtual_size = log_off + log_size - 4096;
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_UNKNOWN) != 0);
    CHECK((st & WT_NTFS_JOURNAL_OPEN) == 0);
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) < 0);
    CHECK((prev & WT_NTFS_UNKNOWN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: logfile_short_read\n");

    /* 4b. Probe 2 ($LogFile) TRANSIENT SHORT READ (errno==0) during ntfs_check_logfile():
     * Tail probe succeeds, then virtual size shrinks to log_off+256 so ntfs_check_logfile's
     * 512-byte read at log_off gets a positive short read (256 < 512) with errno == 0.
     * Must STILL yield WT_NTFS_UNKNOWN (never WT_NTFS_JOURNAL_OPEN), 0 writes. */
    reset_faults();
    snapshot_disk();
    g_transient_short_active = 1;
    g_transient_trigger_off = log_off + log_size - 4096;
    g_transient_new_size = log_off + 256;
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_UNKNOWN) != 0);
    CHECK((st & WT_NTFS_JOURNAL_OPEN) == 0);
    /* Reset trigger for clear-dirty call too */
    reset_faults();
    g_transient_short_active = 1;
    g_transient_trigger_off = log_off + log_size - 4096;
    g_transient_new_size = log_off + 256;
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) < 0);
    CHECK((prev & WT_NTFS_UNKNOWN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: logfile_transient_short_read_in_check\n");

    /* 5. Second-mount NTFS_MNT_RECOVER regression:
     * Volume is hibernated with clean $LogFile during wt_ntfs_in_use() probe,
     * then $LogFile becomes unclean before the hibernation-clear RW mount.
     * With discard_journal=0, second mount MUST fail and write ZERO bytes
     * (must NOT silently reset $LogFile via NTFS_MNT_RECOVER!). */
    reset_faults();
    uint8_t clean_rstr[4096], dirty_rstr[4096];
    build_rstr_page(clean_rstr, 1, 1, 1, log_size);
    build_rstr_page(dirty_rstr, 1, 1, 0, log_size);
    memcpy(g_disk + log_off, clean_rstr, 4096);
    memcpy(g_disk + log_off + 4096, clean_rstr, 4096);
    snapshot_disk();
    /* Count how many reads hit log_off during wt_ntfs_in_use() so we flip right after it! */
    g_flip_active = 1;
    g_flip_off = log_off;
    g_flip_len = 4096;
    memcpy(g_flip_bytes, dirty_rstr, 4096);
    g_flip_trigger_on_hit = 1000000;
    g_flip_hits = 0;
    st = wt_ntfs_in_use();
    CHECK(st == WT_NTFS_HIBERNATED);
    int probe_hits = g_flip_hits;
    CHECK(probe_hits > 0);
    /* Now trigger dirty RSTR on the very next read after wt_ntfs_in_use() completes (i.e. inside 2nd mount)! */
    g_flip_hits = 0;
    g_flip_trigger_on_hit = probe_hits + 1;
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 0) < 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: second_mount_no_silent_recover\n");

    /* 6. discard_hibernation=0 fail-closed BEFORE touching $LogFile (hibernated + journal_open):
     * Must fail with 0 writes even when discard_journal=1! */
    reset_faults();
    memcpy(g_disk + log_off, dirty_rstr, 4096);
    memcpy(g_disk + log_off + 4096, dirty_rstr, 4096);
    snapshot_disk();
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_HIBERNATED) != 0 && (st & WT_NTFS_JOURNAL_OPEN) != 0);
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 0, 1) < 0);
    CHECK((prev & WT_NTFS_HIBERNATED) != 0 && (prev & WT_NTFS_JOURNAL_OPEN) != 0);
    CHECK(hr == 0 && jr == 0);
    CHECK(disk_unchanged());
    printf("PASS: no_discard_hibernation_fail_closed\n");

    /* 7. Readable but invalid $LogFile (no valid RSTR page) MUST remain WT_NTFS_JOURNAL_OPEN
     * (NOT WT_NTFS_UNKNOWN) so explicit discard_journal=1 can recover it! */
    reset_faults();
    memset(g_disk + log_off, 0x5A, 8192);
    snapshot_disk();
    st = wt_ntfs_in_use();
    CHECK((st & WT_NTFS_JOURNAL_OPEN) != 0);
    CHECK((st & WT_NTFS_UNKNOWN) == 0);
    /* Default (discard_journal=0) refuses with 0 writes */
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 0) < 0);
    CHECK(disk_unchanged());
    /* Explicit discard_hibernation=1, discard_journal=1 succeeds and recovers volume! */
    CHECK(wt_ntfs_clear_dirty_opts(&prev, &hr, &jr, 1, 1) == 0);
    CHECK(hr == 1 && jr == 1);
    st = wt_ntfs_in_use();
    CHECK(st == WT_NTFS_CLOSED);
    printf("PASS: readable_corrupt_logfile_recoverable\n");

    /* 8. wt_ntfs_file_equals & wt_ntfs_files_equal + wt_check_csi_dir ENOENT vs EIO */
    reset_faults();
    int created = 0;
    CHECK(wt_ntfs_fs_mkdir("/Windows", 1, &created) == 0);
    uint8_t sample_a[100000], sample_b[100000], sample_diff[100000];
    for (size_t i = 0; i < sizeof(sample_a); ++i) {
        sample_a[i] = (uint8_t)(i * 31U + 7U);
        sample_b[i] = sample_a[i];
        sample_diff[i] = sample_a[i];
    }
    sample_diff[sizeof(sample_diff) - 1] ^= 0xFF;
    CHECK(write_file_to_ntfs("/Windows/a.bin", sample_a, sizeof(sample_a)) == 0);
    CHECK(write_file_to_ntfs("/Windows/b.bin", sample_b, sizeof(sample_b)) == 0);
    CHECK(write_file_to_ntfs("/Windows/c.bin", sample_diff, sizeof(sample_diff)) == 0);

    g_readonly = 1;
    int eq = 0;
    CHECK(wt_ntfs_file_equals("/Windows/a.bin", sample_a, sizeof(sample_a), 1U << 30, &eq) == 0 && eq == 1);
    CHECK(wt_ntfs_file_equals("/Windows/a.bin", sample_diff, sizeof(sample_diff), 1U << 30, &eq) == 0 && eq == 0);
    /* Size mismatch short-circuits to equal=0 without error */
    CHECK(wt_ntfs_file_equals("/Windows/a.bin", sample_a, sizeof(sample_a) - 1, 1U << 30, &eq) == 0 && eq == 0);
    CHECK(wt_ntfs_files_equal("/Windows/a.bin", "/Windows/b.bin", 1U << 30, &eq) == 0 && eq == 1);
    CHECK(wt_ntfs_files_equal("/Windows/a.bin", "/Windows/c.bin", 1U << 30, &eq) == 0 && eq == 0);

    /* wt_check_csi_dir: existing -> 0, missing -> ENOENT, regular file -> ENOTDIR, EIO -> EIO */
    errno = 0;
    CHECK(wt_check_csi_dir("/Windows", 0, 0) == 0);
    errno = 0;
    CHECK(wt_check_csi_dir("/Windows/NoSuchDir", 0, 0) < 0 && errno == ENOENT);
    errno = 0;
    CHECK(wt_check_csi_dir("/Windows/a.bin", 0, 0) < 0 && errno == ENOTDIR);
    g_eio_active = 1;
    g_eio_start = 0;
    g_eio_end = DISK_BYTES;
    errno = 0;
    CHECK(wt_check_csi_dir("/Windows", 0, 0) < 0 && errno != ENOENT && errno != ENOTDIR);
    printf("PASS: file_equals_and_check_csi_dir_errno\n");

    free(g_snapshot);
    free(g_disk);
    printf("ALL NTFS PROBE FAULT TESTS PASSED\n");
    return 0;
}
