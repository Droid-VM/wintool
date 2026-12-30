// User-space NTFS partition view. None of these operations touches a host block device.
#include "volumes.h"
#include "ntfs_bcache.h"
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>
#include <ntfs-3g/volume.h>
#include <ntfs-3g/device.h>
#include <ntfs-3g/cache.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/security.h>
#include <ntfs-3g/logfile.h>
#include <ntfs-3g/ntfstime.h>
#include <time.h>

struct cursor {
    s64 pos;
};
static int part_open(struct ntfs_device *d, int flags) {
    if (NDevOpen(d)) {
        errno = EBUSY;
        return -1;
    }
    d->d_private = calloc(1, sizeof(struct cursor));
    if (!d->d_private)
        return -1;
    NDevSetOpen(d);
    if ((flags & O_ACCMODE) == O_RDONLY)
        NDevSetReadOnly(d);
    return 0;
}
static int part_close(struct ntfs_device *d) {
    free(d->d_private);
    d->d_private = NULL;
    NDevClearOpen(d);
    return 0;
}
static s64 part_seek(struct ntfs_device *d, s64 off, int whence) {
    struct cursor *c = d->d_private;
    s64 base;
    switch (whence) {
    case SEEK_SET:
        base = 0;
        break;
    case SEEK_CUR:
        base = c->pos;
        break;
    case SEEK_END:
        base = wt_size(WT_NTFS);
        break;
    default:
        errno = EINVAL;
        return -1;
    }
    s64 v;
    if (__builtin_add_overflow(base, off, &v) || v < 0) {
        errno = EINVAL;
        return -1;
    }
    return c->pos = v;
}
static int ntfs_bcache_raw_read(void *ctx, uint64_t offset, void *buf, size_t n) {
    (void)ctx;
    return wt_read(WT_NTFS, offset, buf, n);
}
static int g_probe_read_fault = 0;

static s64 part_pread(struct ntfs_device *d, void *p, s64 n, s64 o) {
    (void)d;
    if (n < 0 || o < 0) {
        errno = EINVAL;
        return -1;
    }
    uint64_t size = wt_size(WT_NTFS);
    if ((uint64_t)o >= size) {
        if (n > 0)
            g_probe_read_fault = 1;
        return 0;
    }
    if ((uint64_t)n > size - o) {
        g_probe_read_fault = 1;
        n = size - o;
    }
    if (wt_ntfs_bcache_pread(size, (uint64_t)o, p, (size_t)n, ntfs_bcache_raw_read, NULL)) {
        g_probe_read_fault = 1;
        return -1;
    }
    return n;
}
static s64 part_pwrite(struct ntfs_device *d, const void *p, s64 n, s64 o) {
    if (n < 0 || o < 0) {
        errno = EINVAL;
        return -1;
    }
    if (NDevReadOnly(d)) {
        errno = EROFS;
        return -1;
    }
    return wt_write(WT_NTFS, o, p, n) ? -1 : n;
}
static s64 part_read(struct ntfs_device *d, void *p, s64 n) {
    struct cursor *c = d->d_private;
    s64 r = part_pread(d, p, n, c->pos);
    if (r > 0)
        c->pos += r;
    return r;
}
static s64 part_write(struct ntfs_device *d, const void *p, s64 n) {
    struct cursor *c = d->d_private;
    s64 r = part_pwrite(d, p, n, c->pos);
    if (r > 0)
        c->pos += r;
    return r;
}
static int part_stat(struct ntfs_device *d, struct stat *s) {
    (void)d;
    memset(s, 0, sizeof(*s));
    s->st_mode = S_IFREG | 0600;
    s->st_size = wt_size(WT_NTFS);
    s->st_blksize = 4096;
    return 0;
}
static int part_ioctl(struct ntfs_device *d, unsigned long cmd, void *p) {
    (void)d;
    switch (cmd) {
    case BLKGETSIZE64:
        *(uint64_t *)p = wt_size(WT_NTFS);
        return 0;
    case BLKGETSIZE:
        *(unsigned long *)p = wt_size(WT_NTFS) / 512;
        return 0;
    case BLKSSZGET:
        *(int *)p = (int)wt_sector_size();
        return 0;
    case BLKBSZSET:
        return 0;
    default:
        errno = ENOTTY;
        return -1;
    }
}
static int part_sync(struct ntfs_device *d) {
    (void)d;
    int rc = wt_sync();
    if (rc)
        wt_ntfs_bcache_invalidate();
    return rc;
}
static struct ntfs_device_operations ops = {part_open,  part_close,  part_seek, part_read, part_write,
                                            part_pread, part_pwrite, part_sync, part_stat, part_ioctl};
struct ntfs_device *wt_ntfs_device(void) {
    return ntfs_device_alloc("wintool:windows", 0, &ops, NULL);
}
/* libntfs-3g refuses a read-write mount (EOPNOTSUPP, EPERM) of a volume
 * Windows did not close: an unclean $LogFile, a version 2.0 restart page
 * (fast startup, or a hard reset or power loss with metadata still in
 * Windows' cache), or an active hiberfil.sys. Its own message goes to the
 * silent ntfs_log, so say which, once, from a read-only look at the volume.
 * The journal is never reset here: that discards the metadata changes it
 * holds. */
enum { WT_HIBERFILE_HEADER_SIZE = 4096 };

static ntfs_inode *open_hiberfile_ro(ntfs_volume *v) {
    ntfs_inode *root = ntfs_inode_open(v, FILE_root);
    if (!root) {
        if (!errno)
            errno = EIO;
        return NULL;
    }
    ntfschar *unicode = NULL;
    errno = 0;
    int ulen = ntfs_mbstoucs("hiberfil.sys", &unicode);
    if (ulen < 0) {
        int saved = errno ? errno : EIO;
        ntfs_inode_close(root);
        errno = saved;
        return NULL;
    }
    errno = 0;
    u64 ref = ntfs_inode_lookup_by_name(root, unicode, ulen);
    int saved = errno;
    free(unicode);
    if (ntfs_inode_close(root) && ref != (u64)-1) {
        if (!errno)
            errno = EIO;
        return NULL;
    }
    if (ref == (u64)-1) {
        errno = saved ? saved : ENOENT;
        return NULL;
    }
    errno = 0;
    ntfs_inode *hi = ntfs_inode_open(v, MREF(ref));
    if (!hi && !errno)
        errno = EIO;
    return hi;
}

int wt_ntfs_in_use(void) {
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return WT_NTFS_UNKNOWN;
    ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_RDONLY);
    if (!v) {
        ntfs_device_free(d);
        return WT_NTFS_UNKNOWN;
    }
    int state = WT_NTFS_CLOSED;

    /* Probe 1: hiberfil.sys. Read the header explicitly so short reads and I/O
     * errors become WT_NTFS_UNKNOWN rather than libntfs-3g's EPERM (hibernated). */
    g_probe_read_fault = 0;
    errno = 0;
    ntfs_inode *hi = open_hiberfile_ro(v);
    if (!hi) {
        if (g_probe_read_fault || errno != ENOENT)
            state |= WT_NTFS_UNKNOWN;
    } else {
        ntfs_attr *ha = ntfs_attr_open(hi, AT_DATA, AT_UNNAMED, 0);
        if (!ha || ha->data_size < 0) {
            state |= WT_NTFS_UNKNOWN;
        } else {
            unsigned char hdr[WT_HIBERFILE_HEADER_SIZE];
            const s64 want = ha->data_size < WT_HIBERFILE_HEADER_SIZE
                                 ? ha->data_size
                                 : WT_HIBERFILE_HEADER_SIZE;
            if (want > 0) {
                errno = 0;
                const s64 got = ntfs_attr_pread(ha, 0, want, hdr);
                if (g_probe_read_fault || got != want) {
                    state |= WT_NTFS_UNKNOWN;
                } else if (ha->data_size < WT_HIBERFILE_HEADER_SIZE) {
                    state |= WT_NTFS_HIBERNATED;
                } else if (memcmp(hdr, "hibr", 4) == 0 || memcmp(hdr, "HIBR", 4) == 0) {
                    state |= WT_NTFS_HIBERNATED;
                }
            } else {
                /* 0-byte hiberfil.sys (same non-system partition rule as libntfs-3g). */
                state |= WT_NTFS_HIBERNATED;
            }
        }
        if (ha)
            ntfs_attr_close(ha);
        if (ntfs_inode_close(hi))
            state |= WT_NTFS_UNKNOWN;
    }

    /* Probe 2: $LogFile. Always inspect even when hibernated: an active
     * hiberfil.sys and an un-replayed $LogFile can coexist and require separate
     * opt-ins. Track any part_pread short-read or EIO directly via
     * g_probe_read_fault (plus a single 4 KiB tail probe to catch tail
     * truncation without pre-reading the entire 64 MiB $LogFile) so short
     * reads (even when errno==0), EIO, and OOM ALWAYS become WT_NTFS_UNKNOWN,
     * while a genuinely readable but corrupt journal stays WT_NTFS_JOURNAL_OPEN. */
    g_probe_read_fault = 0;
    ntfs_inode *ni = ntfs_inode_open(v, FILE_LogFile);
    ntfs_attr *na = ni ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0) : NULL;
    RESTART_PAGE_HEADER *rp = NULL;
    if (!ni || !na || na->data_size < 0 || g_probe_read_fault) {
        state |= WT_NTFS_UNKNOWN;
    } else {
        s64 to_read = na->data_size;
        if (to_read > (s64)MaxLogFileSize)
            to_read = (s64)MaxLogFileSize;
        int tail_ok = 1;
        if (to_read > 0) {
            unsigned char tail_buf[4096];
            const s64 tail_want = to_read < (s64)sizeof(tail_buf) ? to_read : (s64)sizeof(tail_buf);
            const s64 tail_pos = to_read - tail_want;
            errno = 0;
            const s64 tail_got = ntfs_attr_pread(na, tail_pos, tail_want, tail_buf);
            if (g_probe_read_fault || tail_got != tail_want)
                tail_ok = 0;
        }
        if (!tail_ok) {
            state |= WT_NTFS_UNKNOWN;
        } else {
            errno = 0;
            const BOOL valid = ntfs_check_logfile(na, &rp);
            if (g_probe_read_fault) {
                state |= WT_NTFS_UNKNOWN;
            } else if (!valid) {
                if (errno == ENOMEM || errno == EIO)
                    state |= WT_NTFS_UNKNOWN;
                else
                    state |= WT_NTFS_JOURNAL_OPEN;
            } else {
                const BOOL clean = ntfs_is_logfile_clean(na, rp);
                const BOOL lfs2 = rp && rp->major_ver == const_cpu_to_le16(2) &&
                                  rp->minor_ver == const_cpu_to_le16(0);
                if (g_probe_read_fault)
                    state |= WT_NTFS_UNKNOWN;
                else if (!clean)
                    state |= WT_NTFS_JOURNAL_OPEN;
                else if (lfs2)
                    state |= WT_NTFS_CACHED_LFS2;
            }
        }
    }
    free(rp);
    if (na)
        ntfs_attr_close(na);
    if (ni && ntfs_inode_close(ni))
        state |= WT_NTFS_UNKNOWN;
    if (ntfs_umount(v, FALSE))
        state |= WT_NTFS_UNKNOWN;
    return state;
}
static int g_refused_write_state = WT_NTFS_CLOSED;

int wt_ntfs_refused_write_state(void) {
    return g_refused_write_state;
}

const char *wt_ntfs_refused_write_reason(int state) {
    if (state & WT_NTFS_UNKNOWN) {
        return "its NTFS state ($LogFile / hibernation) could not be verified safely (read-only probe failed); "
               "refusing to write to avoid corrupting the volume";
    }
    if ((state & WT_NTFS_HIBERNATED) && (state & WT_NTFS_JOURNAL_OPEN)) {
        return "Windows on it is hibernated (hiberfil.sys is active) and its NTFS journal ($LogFile) has not been "
               "replayed. Boot Windows cleanly to resume and replay the journal, or explicitly discard both "
               "hibernation and the journal (--discard-journal)";
    }
    if (state & WT_NTFS_JOURNAL_OPEN) {
        return "its NTFS journal ($LogFile) has not been replayed: Windows did not shut down cleanly (a hard reset, "
               "power loss, or crash) and metadata changes may still be only in the journal. "
               "Boot Windows to replay the journal cleanly, or explicitly discard the journal without replay (--discard-journal)";
    }
    if (state & WT_NTFS_HIBERNATED) {
        return "Windows on it is hibernated or was shut down with fast startup (hiberfil.sys is active). "
               "Boot Windows and shut it down fully (fast startup off), or clear the hibernation state to allow writing";
    }
    if (state & WT_NTFS_CACHED_LFS2) {
        return "its NTFS $LogFile uses version 2.0 cached metadata (Windows fast startup or unclean shutdown). "
               "Boot Windows and shut it down fully, or explicitly discard the cached journal state (--discard-journal)";
    }
    return NULL;
}

static void explain_refused_write(void) {
    static int told;
    int state = wt_ntfs_in_use();
    if (state != WT_NTFS_CLOSED)
        g_refused_write_state = state;
    if (told)
        return;
    const char *why = wt_ntfs_refused_write_reason(state);
    if (!why)
        return;
    told = 1;
    fprintf(stderr,
            "wintool: libntfs-3g refuses to write the Windows NTFS volume: %s.\n", why);
}

static int delete_repo_entry(ntfs_volume *v, const char *dir, const char *name);

int wt_ntfs_clear_dirty_opts(int *previous_state, int *hiberfil_removed, int *journal_reset,
                             int discard_hibernation, int discard_journal) {
    wt_ntfs_bcache_invalidate();
    if (previous_state)
        *previous_state = WT_NTFS_CLOSED;
    if (hiberfil_removed)
        *hiberfil_removed = 0;
    if (journal_reset)
        *journal_reset = 0;
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }

    int state = wt_ntfs_in_use();
    if (previous_state)
        *previous_state = state;
    if (state & WT_NTFS_UNKNOWN) {
        g_refused_write_state = state;
        errno = EIO;
        return -1;
    }
    const int has_journal = (state & WT_NTFS_JOURNAL_OPEN) != 0;
    const int has_hiber = (state & WT_NTFS_HIBERNATED) != 0;
    const int has_cached_lfs2 = (state & WT_NTFS_CACHED_LFS2) != 0;
    /* Fail closed BEFORE any write if hibernation is active and caller opted out. */
    if (has_hiber && !discard_hibernation) {
        g_refused_write_state = state;
        errno = has_journal ? EOPNOTSUPP : EPERM;
        return -1;
    }
    /* Un-replayed $LogFile ALWAYS requires --discard-journal, even when hibernated. */
    if (has_journal && !discard_journal) {
        g_refused_write_state = state;
        errno = EOPNOTSUPP;
        return -1;
    }
    /* Non-hibernated clean LFS 2.0 still blocks libntfs-3g RW mount until reset. */
    if (has_cached_lfs2 && !has_hiber && !discard_journal) {
        g_refused_write_state = state;
        errno = EOPNOTSUPP;
        return -1;
    }

    const int want_hiber_clear = has_hiber && discard_hibernation;
    const int need_logfile_reset =
        (has_journal && discard_journal) ||
        (has_cached_lfs2 && (want_hiber_clear || discard_journal));

    int rc = 0, saved = 0;
    if (need_logfile_reset) {
        struct ntfs_device *d = wt_ntfs_device();
        if (!d)
            return -1;
        ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_FORENSIC);
        if (!v) {
            saved = errno;
            ntfs_device_free(d);
            fprintf(stderr, "wintool: clear-dirty forensic mount failed (errno=%d)\n", saved);
            errno = saved ? saved : EIO;
            return -1;
        }
        ntfs_create_lru_caches(v);

        if (ntfs_logfile_reset(v)) {
            rc = -1;
            saved = errno ? errno : EIO;
            fprintf(stderr, "wintool: clear-dirty ntfs_logfile_reset failed (errno=%d)\n", saved);
        } else {
            if (journal_reset)
                *journal_reset = 1;
            /* Match ntfsfix default: resetting $LogFile may leave uncommitted
             * metadata inconsistent, so mark the volume dirty for Windows chkdsk
             * on the next boot. Leave already-clean volumes untouched. */
            if (!(v->flags & VOLUME_IS_DIRTY)) {
                if (ntfs_volume_write_flags(v, v->flags | VOLUME_IS_DIRTY)) {
                    rc = -1;
                    saved = errno ? errno : EIO;
                    fprintf(stderr, "wintool: clear-dirty set VOLUME_IS_DIRTY failed (errno=%d)\n", saved);
                }
            }
        }
        if (ntfs_umount(v, FALSE)) {
            if (!rc) {
                rc = -1;
                saved = errno ? errno : EIO;
                fprintf(stderr, "wintool: clear-dirty forensic umount failed (errno=%d)\n", saved);
            }
        }
        if (!rc && wt_sync()) {
            rc = -1;
            saved = errno ? errno : EIO;
        }
        if (rc) {
            errno = saved ? saved : EIO;
            return -1;
        }
    }

    if (want_hiber_clear) {
        struct ntfs_device *d = wt_ntfs_device();
        if (!d)
            return -1;
        /* Do NOT pass NTFS_MNT_RECOVER: any explicit $LogFile reset already ran
         * above, and libntfs-3g must never silently reset $LogFile here. */
        ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_IGNORE_HIBERFILE);
        if (!v) {
            saved = errno;
            ntfs_device_free(d);
            fprintf(stderr, "wintool: clear-dirty rw mount for hiberfil failed (errno=%d)\n", saved);
            errno = saved ? saved : EIO;
            return -1;
        }
        ntfs_create_lru_caches(v);
        ntfs_inode *hi = ntfs_pathname_to_inode(v, NULL, "/hiberfil.sys");
        if (hi) {
            ntfs_inode_close(hi);
            if (delete_repo_entry(v, "/", "hiberfil.sys")) {
                rc = -1;
                saved = errno ? errno : EIO;
                fprintf(stderr, "wintool: clear-dirty delete hiberfil.sys failed (errno=%d)\n", saved);
            } else if (hiberfil_removed) {
                *hiberfil_removed = 1;
            }
        } else if (errno != ENOENT) {
            rc = -1;
            saved = errno ? errno : EIO;
        }
        if (ntfs_umount(v, FALSE)) {
            if (!rc) {
                rc = -1;
                saved = errno ? errno : EIO;
            }
        }
        if (!rc && wt_sync()) {
            rc = -1;
            saved = errno ? errno : EIO;
        }
        if (rc) {
            errno = saved ? saved : EIO;
            return -1;
        }
    }

    g_refused_write_state = (has_hiber && !want_hiber_clear) ? WT_NTFS_HIBERNATED : WT_NTFS_CLOSED;
    wt_ntfs_bcache_invalidate();
    return 0;
}

int wt_ntfs_clear_dirty(int *previous_state, int *hiberfil_removed, int *journal_reset, int discard_journal) {
    return wt_ntfs_clear_dirty_opts(previous_state, hiberfil_removed, journal_reset, 1, discard_journal);
}
ntfs_volume *wt_mount_target(void) {
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return NULL;
    ntfs_volume *v = ntfs_device_mount(d, wt_readonly() ? NTFS_MNT_RDONLY : 0);
    if (!v) {
        int saved = errno;
        ntfs_device_free(d);
        if (!wt_readonly() && (saved == EPERM || saved == EOPNOTSUPP))
            explain_refused_write();
        errno = saved;
    } else
        ntfs_create_lru_caches(v);
    return v;
}
/* What a look at the volume tells without writing to it, also when Windows did not close it. */
int wt_ntfs_describe(struct wt_ntfs_volume *out) {
    memset(out, 0, sizeof *out);
    out->state = wt_ntfs_in_use();
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return -1;
    ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_RDONLY);
    if (!v) {
        int saved = errno;
        ntfs_device_free(d);
        errno = saved;
        return -1;
    }
    out->needs_check = (v->flags & VOLUME_IS_DIRTY) != 0;
    out->sector_size = v->sector_size;
    out->cluster_size = v->cluster_size;
    out->bytes = (uint64_t)v->nr_clusters * v->cluster_size;
    if (!ntfs_volume_get_free_space(v))
        out->free_bytes = (uint64_t)v->free_clusters * v->cluster_size;
    if (v->vol_name)
        snprintf(out->label, sizeof out->label, "%s", v->vol_name);
    return ntfs_umount(v, FALSE);
}
int wt_ntfs_set_label(const char *label) {
    wt_ntfs_bcache_invalidate();
    ntfs_volume *v = wt_mount_target();
    if (!v)
        return -1;
    ntfschar *name = NULL;
    int len = *label ? ntfs_mbstoucs(label, &name) : 0;
    /* An empty name still needs a buffer to point to. */
    static const ntfschar none[1];
    int rc = len < 0 ? -1 : ntfs_volume_rename(v, name ? name : none, len), saved = errno;
    free(name);
    if (ntfs_umount(v, FALSE) && !rc)
        rc = -1, saved = errno;
    if (!rc && wt_sync())
        rc = -1, saved = errno;
    wt_ntfs_bcache_invalidate();
    errno = saved;
    return rc;
}
/* An image has the attributes of an ordinary directory for its root. Without
 * "system", chkdsk finds file record 5 incorrect and stops. */
int wt_ntfs_mark_root(void) {
    wt_ntfs_bcache_invalidate();
    ntfs_volume *v = wt_mount_target();
    if (!v)
        return -1;
    const FILE_ATTR_FLAGS wanted = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
    ntfs_inode *root = ntfs_inode_open(v, FILE_root);
    int rc = root ? 0 : -1, saved = errno;
    if (root && (root->flags & wanted) != wanted) {
        const u32 attrib = le32_to_cpu(root->flags | wanted);
        if (ntfs_set_ntfs_attrib(root, (const char *)&attrib, sizeof attrib, 0))
            rc = -1, saved = errno;
    }
    if (root && ntfs_inode_close(root) && !rc)
        rc = -1, saved = errno;
    if (ntfs_umount(v, FALSE) && !rc)
        rc = -1, saved = errno;
    if (!rc && wt_sync())
        rc = -1, saved = errno;
    wt_ntfs_bcache_invalidate();
    errno = saved;
    return rc;
}
extern int wt_mkntfs(int argc, char **argv);
int wt_format_ntfs(const char *label) {
    wt_ntfs_bcache_invalidate();
    char sectors[32], start[32], sector_size[8];
    const unsigned ss = wt_sector_size();
    snprintf(sectors, sizeof sectors, "%llu", (unsigned long long)(wt_size(WT_NTFS) / ss));
    snprintf(start, sizeof start, "%llu", (unsigned long long)(wt_start(WT_NTFS) / ss));
    snprintf(sector_size, sizeof sector_size, "%u", ss);
    // Without a label the arguments end at the sector count.
    const int labelled = label && *label;
    char *args[] = {"mkntfs",
                    "-Q",
                    "-F",
                    "-q",
                    "-s",
                    sector_size,
                    "-c",
                    "4096",
                    "-H",
                    "255",
                    "-S",
                    "63",
                    "-p",
                    start,
                    "wintool:windows",
                    sectors,
                    labelled ? "-L" : NULL,
                    labelled ? (char *)label : NULL,
                    NULL};
    int rc = wt_mkntfs((int)(sizeof(args) / sizeof(args[0])) - (labelled ? 1 : 3), args);
    wt_ntfs_bcache_invalidate();
    return rc;
}
/* CBS identities are normalized independently of the spelling stored in NTFS.
 * Resolve both existing files and new hardlinks with the volume's own upcase
 * table. Keep the WIM extraction mount separate so its namespace is unchanged. */
/* Every mount reads the same $UpCase; its lowercase table (128 KiB, rebuilt by
 * ntfs_set_ignore_case on each mount) is built once and copied while $UpCase
 * stays byte-identical. */
static ntfschar *wt_locase, *wt_locase_upcase;
static u32 wt_locase_len;
static int wt_set_ignore_case(ntfs_volume *v) {
    if (!v->upcase)
        return ntfs_set_ignore_case(v);
    size_t bytes = (size_t)v->upcase_len * sizeof(ntfschar);
    if (!wt_locase || wt_locase_len != v->upcase_len || memcmp(wt_locase_upcase, v->upcase, bytes)) {
        if (ntfs_set_ignore_case(v))
            return -1;
        ntfschar *lc = malloc(bytes), *uc = malloc(bytes);
        if (lc && uc) {
            memcpy(lc, v->locase, bytes);
            memcpy(uc, v->upcase, bytes);
            free(wt_locase);
            free(wt_locase_upcase);
            wt_locase = lc;
            wt_locase_upcase = uc;
            wt_locase_len = v->upcase_len;
        } else {
            free(lc);
            free(uc);
        }
        return 0;
    }
    v->locase = malloc(bytes); /* ntfs_umount frees it with free() */
    if (!v->locase)
        return -1;
    memcpy(v->locase, wt_locase, bytes);
    NVolClearCaseSensitive(v);
    return 0;
}
static int wt_ntfs_cache_depth = 0;
static ntfs_volume *wt_cached_vol = NULL;
static int wt_cached_vol_ro = 0;

#define WT_DIR_CACHE_SLOTS 256
struct wt_dir_cache_slot {
    u64 mft_no;
    uint32_t hash;
    char path[256];
};
static struct wt_dir_cache_slot wt_dir_cache[WT_DIR_CACHE_SLOTS];

static uint32_t wt_dir_path_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        unsigned char c = *p;
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + 32);
        h = (h ^ c) * 16777619u;
    }
    return h;
}
static void wt_dir_cache_clear(void) {
    memset(wt_dir_cache, 0, sizeof(wt_dir_cache));
}

int wt_ntfs_cache_flush(void) {
    wt_dir_cache_clear();
    if (!wt_cached_vol) {
        wt_ntfs_bcache_reset(1);
        return 0;
    }
    ntfs_volume *v = wt_cached_vol;
    wt_cached_vol = NULL;
    wt_cached_vol_ro = 0;
    if (v->secure_ni) {
        ntfs_index_ctx_put(v->secure_xsii);
        ntfs_index_ctx_put(v->secure_xsdh);
        v->secure_xsii = NULL;
        v->secure_xsdh = NULL;
        (void)ntfs_inode_close(v->secure_ni);
        v->secure_ni = NULL;
    }
    int rc = ntfs_umount(v, FALSE);
    wt_ntfs_bcache_reset(1);
    return rc;
}
void wt_ntfs_cache_begin(void) {
    if (++wt_ntfs_cache_depth == 1)
        wt_ntfs_bcache_set_enabled(1);
}
void wt_ntfs_cache_end(void) {
    if (wt_ntfs_cache_depth > 0 && --wt_ntfs_cache_depth == 0) {
        (void)wt_ntfs_cache_flush();
        wt_ntfs_bcache_set_enabled(0);
    }
}
static ntfs_volume *wt_mount_windows(void) {
    if (wt_ntfs_cache_depth > 0) {
        int want_ro = wt_readonly();
        if (wt_cached_vol) {
            if (!wt_cached_vol_ro || want_ro)
                return wt_cached_vol;
            if (wt_ntfs_cache_flush())
                return NULL;
        }
        ntfs_volume *v = wt_mount_target();
        if (!v)
            return NULL;
        if (wt_set_ignore_case(v)) {
            int saved = errno ? errno : EIO;
            ntfs_umount(v, FALSE);
            errno = saved;
            return NULL;
        }
        if (!want_ro && v->major_ver >= 3)
            (void)ntfs_open_secure(v);
        wt_cached_vol = v;
        wt_cached_vol_ro = want_ro;
        wt_dir_cache_clear();
        return v;
    }
    ntfs_volume *v = wt_mount_target();
    if (v && wt_set_ignore_case(v)) {
        int saved = errno ? errno : EIO;
        ntfs_umount(v, FALSE);
        errno = saved;
        return NULL;
    }
    return v;
}
static int wt_cache_match_negative_lookup(const struct CACHED_GENERIC *a, const struct CACHED_GENERIC *b) {
    (void)b;
    const struct CACHED_LOOKUP *lk = (const struct CACHED_LOOKUP *)a;
    return lk->inum == (u64)-1 ? 0 : 1;
}
static void wt_invalidate_name_caches(ntfs_volume *v) {
    if (!v)
        return;
    /* ntfs_delete already invalidates deleted entries in both lookup_cache
     * and xinode_cache, and xinode_cache only stores positive entries.
     * Only negative entries (ENOENT -> inum == -1) in lookup_cache can become
     * stale after ntfs_create / ntfs_link. Keeping positive entries warm avoids
     * re-walking /Windows/WinSxS/... from MFT on every single file. */
    struct CACHED_GENERIC dummy = {0};
    if (v->lookup_cache)
        ntfs_invalidate_cache(v->lookup_cache, &dummy, wt_cache_match_negative_lookup, CACHE_NOHASH);
}
static int wt_umount_windows(ntfs_volume *v) {
    if (!v)
        return 0;
    if (wt_ntfs_cache_depth > 0 && v == wt_cached_vol) {
        /* Every ntfs_create / ntfs_link updates v->lookup_cache directly via
         * ntfs_inode_update_mbsname, and ntfs_delete invalidates deleted entries,
         * avoiding an O(N) CACHE_NOHASH linear scan on every file operation. */
        return 0;
    }
    return ntfs_umount(v, FALSE);
}
int wt_read_repository_page(const char *name, uint32_t physical, uint32_t minimum_pages, void *data) {
    const s64 block = 8192;
    if (!data || !wt_readonly() || physical >= minimum_pages)
        return -1;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, name);
    int rc = -1;
    if (i && !(i->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(i->flags & FILE_ATTR_REPARSE_POINT)) {
        ntfs_attr *a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
        if (a) {
            if (a->data_size >= (s64)minimum_pages * block && a->data_size % block == 0 &&
                ntfs_attr_pread(a, (s64)physical * block, block, data) == block)
                rc = 0;
            ntfs_attr_close(a);
        }
    }
    if (i && ntfs_inode_close(i))
        rc = -1;
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}
static ntfs_inode *projection_dir(ntfs_volume *v, const char *path, int create);
static ntfs_inode *wt_open_path(ntfs_volume *v, const char *path) {
    if (!path || path[0] != '/')
        return ntfs_pathname_to_inode(v, NULL, path);
    const char *slash = strrchr(path, '/');
    if (slash && slash > path && slash[1] && (size_t)(slash - path) < 256) {
        char parent[256];
        size_t plen = (size_t)(slash - path);
        memcpy(parent, path, plen);
        parent[plen] = 0;
        ntfs_inode *dir = projection_dir(v, parent, 0);
        if (!dir)
            return NULL;
        u64 ref = ntfs_inode_lookup_by_mbsname(dir, slash + 1);
        int saved = errno;
        ntfs_inode_close(dir);
        if (ref == (u64)-1) {
            errno = saved;
            return NULL;
        }
        return ntfs_inode_open(v, ref);
    }
    return ntfs_pathname_to_inode(v, NULL, path);
}
int wt_get_ntfs_file(const char *name, void **data, size_t *size, size_t limit) {
    int ret = -1;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = wt_open_path(v, name);
    ntfs_attr *a = NULL;
    void *b = NULL;
    if (i && (a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0)) && a->data_size >= 0 &&
        (uint64_t)a->data_size <= limit) {
        b = malloc(a->data_size ? a->data_size : 1);
        if (b && ntfs_attr_pread(a, 0, a->data_size, b) == a->data_size) {
            *size = a->data_size;
            *data = b;
            b = NULL;
            ret = 0;
        }
    }
    free(b);
    if (a)
        ntfs_attr_close(a);
    if (i)
        ntfs_inode_close(i);
    if (wt_umount_windows(v))
        ret = -1;
    return ret;
}

int wt_ntfs_file_equals(const char *name, const void *expected, size_t expected_size, size_t limit, int *equal) {
    if (!name || (!expected && expected_size) || !equal) {
        errno = EINVAL;
        return -1;
    }
    *equal = 0;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0;
    ntfs_inode *i = wt_open_path(v, name);
    ntfs_attr *a = NULL;
    unsigned char *buf = NULL;
    if (!i) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if ((i->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (i->flags & FILE_ATTR_REPARSE_POINT)) {
        saved = EINVAL;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size < 0) {
        saved = errno ? errno : EIO;
        goto done;
    }
    if ((uint64_t)a->data_size > limit) {
        saved = EFBIG;
        goto done;
    }
    if ((uint64_t)a->data_size != expected_size) {
        *equal = 0;
        rc = 0;
        goto done;
    }
    if (expected_size == 0) {
        *equal = 1;
        rc = 0;
        goto done;
    }
    const size_t chunk = 65536;
    buf = malloc(chunk);
    if (!buf) {
        saved = ENOMEM;
        goto done;
    }
    const unsigned char *exp = (const unsigned char *)expected;
    int eq = 1;
    for (size_t pos = 0; pos < expected_size;) {
        size_t want = expected_size - pos < chunk ? expected_size - pos : chunk;
        errno = 0;
        s64 got = ntfs_attr_pread(a, (s64)pos, (s64)want, buf);
        if (got != (s64)want) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (memcmp(buf, exp + pos, want) != 0) {
            eq = 0;
            break;
        }
        pos += want;
    }
    *equal = eq;
    rc = 0;
done:
    free(buf);
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

// CompactOS / WOF-compressed regular files (IO_REPARSE_TAG_WOF) carry
// FILE_ATTR_REPARSE_POINT, so libntfs-3g's ntfs_readdir reports them as
// NTFS_DT_REPARSE instead of NTFS_DT_REG. Only a non-directory inode with a
// well-formed AT_REPARSE_POINT whose tag is strictly IO_REPARSE_TAG_WOF may
// be treated as a WOF regular file; junctions, symlinks, and other reparse
// types remain rejected.
static int wt_inode_is_wof_regular_file(ntfs_inode *ni) {
    if (!ni || (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) || !(ni->flags & FILE_ATTR_REPARSE_POINT))
        return 0;
    int saved = errno;
    int ok = 0;
    ntfs_attr *na = ntfs_attr_open(ni, AT_REPARSE_POINT, AT_UNNAMED, 0);
    if (na) {
        REPARSE_POINT hdr;
        if (na->data_size >= (s64)sizeof hdr &&
            ntfs_attr_pread(na, 0, (s64)sizeof hdr, &hdr) == (s64)sizeof hdr &&
            hdr.reparse_tag == IO_REPARSE_TAG_WOF &&
            (s64)sizeof hdr + (s64)le16_to_cpu(hdr.reparse_data_length) == na->data_size)
            ok = 1;
        ntfs_attr_close(na);
    }
    errno = saved;
    return ok;
}

static int wt_is_wof_regular_file(ntfs_volume *v, u64 dir_mft_no, MFT_REF ref) {
    if (!v || MREF(ref) < FILE_first_user || MREF(ref) == dir_mft_no)
        return 0;
    int saved = errno;
    ntfs_inode *ni = ntfs_inode_open(v, ref);
    if (!ni) {
        errno = saved;
        return 0;
    }
    int ok = wt_inode_is_wof_regular_file(ni);
    ntfs_inode_close(ni);
    errno = saved;
    return ok;
}

static int wt_attrs_equal(ntfs_attr *aa, ntfs_attr *ab, size_t limit, int *equal) {
    *equal = 0;
    if (!aa || !ab || aa->data_size < 0 || ab->data_size < 0) {
        errno = EIO;
        return -1;
    }
    if ((uint64_t)aa->data_size > limit || (uint64_t)ab->data_size > limit) {
        errno = EFBIG;
        return -1;
    }
    if (aa->data_size != ab->data_size) {
        *equal = 0;
        return 0;
    }
    if (aa->data_size == 0) {
        *equal = 1;
        return 0;
    }
    const size_t chunk = 65536;
    unsigned char *ba = malloc(chunk);
    unsigned char *bb = malloc(chunk);
    if (!ba || !bb) {
        free(ba);
        free(bb);
        errno = ENOMEM;
        return -1;
    }
    int eq = 1, rc = 0, saved = 0;
    for (s64 pos = 0; pos < aa->data_size;) {
        s64 want = aa->data_size - pos < (s64)chunk ? aa->data_size - pos : (s64)chunk;
        errno = 0;
        if (ntfs_attr_pread(aa, pos, want, ba) != want) {
            saved = errno ? errno : EIO;
            rc = -1;
            break;
        }
        errno = 0;
        if (ntfs_attr_pread(ab, pos, want, bb) != want) {
            saved = errno ? errno : EIO;
            rc = -1;
            break;
        }
        if (memcmp(ba, bb, (size_t)want) != 0) {
            eq = 0;
            break;
        }
        pos += want;
    }
    free(ba);
    free(bb);
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    *equal = eq;
    return 0;
}

int wt_ntfs_files_equal(const char *path_a, const char *path_b, size_t limit, int *equal) {
    if (!path_a || !path_b || !equal) {
        errno = EINVAL;
        return -1;
    }
    *equal = 0;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0;
    ntfs_inode *ia = NULL, *ib = NULL;
    ntfs_attr *aa = NULL, *ab = NULL, *ra = NULL, *rb = NULL, *wa = NULL, *wb = NULL;
    ntfschar *wof_name = NULL;
    ia = wt_open_path(v, path_a);
    if (!ia) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    ib = wt_open_path(v, path_b);
    if (!ib) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if ((ia->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (ib->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        saved = EINVAL;
        goto done;
    }
    int wof_a = 0, wof_b = 0;
    if (ia->flags & FILE_ATTR_REPARSE_POINT) {
        if (!wt_inode_is_wof_regular_file(ia)) {
            saved = EINVAL;
            goto done;
        }
        wof_a = 1;
    }
    if (ib->flags & FILE_ATTR_REPARSE_POINT) {
        if (!wt_inode_is_wof_regular_file(ib)) {
            saved = EINVAL;
            goto done;
        }
        wof_b = 1;
    }
    if (ia->mft_no == ib->mft_no) {
        *equal = 1;
        rc = 0;
        goto done;
    }
    if (wof_a != wof_b) {
        *equal = 0;
        rc = 0;
        goto done;
    }
    aa = ntfs_attr_open(ia, AT_DATA, AT_UNNAMED, 0);
    ab = ntfs_attr_open(ib, AT_DATA, AT_UNNAMED, 0);
    if (!aa || !ab || aa->data_size < 0 || ab->data_size < 0) {
        saved = errno ? errno : EIO;
        goto done;
    }
    if (wof_a) {
        if ((uint64_t)aa->data_size > limit || (uint64_t)ab->data_size > limit) {
            saved = EFBIG;
            goto done;
        }
        if (aa->data_size != ab->data_size) {
            *equal = 0;
            rc = 0;
            goto done;
        }
        ra = ntfs_attr_open(ia, AT_REPARSE_POINT, AT_UNNAMED, 0);
        rb = ntfs_attr_open(ib, AT_REPARSE_POINT, AT_UNNAMED, 0);
        int eq = 0;
        if (!ra || !rb || wt_attrs_equal(ra, rb, limit, &eq)) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (!eq) {
            *equal = 0;
            rc = 0;
            goto done;
        }
        int wlen = ntfs_mbstoucs("WofCompressedData", &wof_name);
        if (wlen <= 0 || !wof_name) {
            saved = errno ? errno : ENOMEM;
            goto done;
        }
        wa = ntfs_attr_open(ia, AT_DATA, wof_name, (u32)wlen);
        wb = ntfs_attr_open(ib, AT_DATA, wof_name, (u32)wlen);
        if (!wa && !wb && aa->data_size == 0) {
            *equal = 1;
            rc = 0;
            goto done;
        }
        if (!wa || !wb || wt_attrs_equal(wa, wb, limit, &eq)) {
            saved = errno ? errno : EIO;
            goto done;
        }
        *equal = eq;
        rc = 0;
        goto done;
    }
    if (wt_attrs_equal(aa, ab, limit, equal)) {
        saved = errno ? errno : EIO;
        goto done;
    }
    rc = 0;
done:
    free(wof_name);
    if (wa)
        ntfs_attr_close(wa);
    if (wb)
        ntfs_attr_close(wb);
    if (ra)
        ntfs_attr_close(ra);
    if (rb)
        ntfs_attr_close(rb);
    if (aa)
        ntfs_attr_close(aa);
    if (ab)
        ntfs_attr_close(ab);
    if (ia && ntfs_inode_close(ia) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (ib && ntfs_inode_close(ib) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

struct sxs_visit {
    ntfs_volume *vol;
    u64 dir_mft_no;
    unsigned type;
    int include_wof;
    int (*visit)(const char *, void *);
    void *ctx;
};
// WinSxS assembly directory identities are ASCII. Never use disk names as host paths.
static int visit_sxs_dir(void *opaque, const ntfschar *name, const int len, const int name_type,
                         const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct sxs_visit *v = opaque;
    unsigned entry_type = type;
    if (v->include_wof && v->type == NTFS_DT_REG && entry_type == NTFS_DT_REPARSE &&
        wt_is_wof_regular_file(v->vol, v->dir_mft_no, ref))
        entry_type = NTFS_DT_REG;
    if (entry_type != v->type || name_type == FILE_NAME_DOS || len <= 0 || len > 255)
        return 0;
    char label[256];
    for (int i = 0; i < len; ++i) {
        unsigned c = le16_to_cpu(name[i]);
        if (c < 32 || c >= 127 || c == '/' || c == '\\')
            return 0;
        label[i] = (char)c;
    }
    label[len] = 0;
    return v->visit(label, v->ctx);
}
int wt_visit_entries_wof(const char *path, int dirs, int include_wof, int (*visit)(const char *, void *), void *ctx) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, path);
    s64 pos = 0;
    struct sxs_visit callback = {v, d ? d->mft_no : 0, dirs ? NTFS_DT_DIR : NTFS_DT_REG, include_wof, visit, ctx};
    int rc = d ? ntfs_readdir(d, &pos, &callback, visit_sxs_dir) : -1;
    if (d && ntfs_inode_close(d))
        rc = -1;
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}
int wt_visit_entries(const char *path, int dirs, int (*visit)(const char *, void *), void *ctx) {
    return wt_visit_entries_wof(path, dirs, 0, visit, ctx);
}

struct tree_plan {
    char **path;
    size_t count, cap;
};
static int plan_push(struct tree_plan *p, const char *path) {
    if (p->count == p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 256;
        char **grown = realloc(p->path, cap * sizeof *grown);
        if (!grown)
            return -1;
        p->path = grown;
        p->cap = cap;
    }
    if (!(p->path[p->count] = strdup(path)))
        return -1;
    ++p->count;
    return 0;
}

// The entries of a superseded DriverStore package or component folder, which
// is removed with all it holds. Its files can be hardlinks: only these names go.
struct repo_names {
    ntfs_volume *vol;
    u64 dir_mft_no;
    struct {
        char *name;
        unsigned type;
    } *entry;
    int count, capacity;
    int error; // why the folder is left alone (ntfs_readdir() does not keep errno)
};
static int collect_repo_entry(void *opaque, const ntfschar *name, const int len, const int name_type,
                              const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct repo_names *l = opaque;
    if (name_type == FILE_NAME_DOS)
        return 0;
    char *label = NULL;
    if (len <= 0 || len > 255 || ntfs_ucstombs(name, len, &label, 0) < 0 || !label || strpbrk(label, "/\\")) {
        free(label);
        l->error = EILSEQ;
        return -1;
    }
    if (!strcmp(label, ".") || !strcmp(label, "..")) {
        free(label);
        return 0;
    }
    unsigned entry_type = type;
    if (entry_type == NTFS_DT_REPARSE && wt_is_wof_regular_file(l->vol, l->dir_mft_no, ref))
        entry_type = NTFS_DT_REG;
    if (entry_type != NTFS_DT_DIR && entry_type != NTFS_DT_REG) {
        free(label);
        l->error = EINVAL;
        return -1;
    }
    if (l->count == l->capacity) {
        const int capacity = l->capacity ? 2 * l->capacity : 64;
        void *grown = realloc(l->entry, sizeof *l->entry * (size_t)capacity);
        if (!grown) {
            free(label);
            l->error = ENOMEM;
            return -1;
        }
        l->entry = grown;
        l->capacity = capacity;
    }
    l->entry[l->count].name = label;
    l->entry[l->count++].type = entry_type;
    return 0;
}
static int delete_repo_entry(ntfs_volume *v, const char *dir, const char *name) {
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, dir);
    if (!d)
        return -1;
    u64 ref = ntfs_inode_lookup_by_mbsname(d, name);
    ntfs_inode *ni = ref == (u64)-1 ? NULL : ntfs_inode_open(v, ref);
    ntfschar *u = NULL;
    int len = ni ? ntfs_mbstoucs(name, &u) : -1;
    if (!ni || len <= 0 || len > 255) {
        int saved = ni ? EINVAL : errno;
        if (ni)
            ntfs_inode_close(ni);
        ntfs_inode_close(d);
        free(u);
        errno = saved;
        return -1;
    }
    int rc = ntfs_delete(v, NULL, ni, d, u, (u8)len); // closes both inodes
    wt_dir_cache_clear();
    free(u);
    return rc;
}
// Validate and plan the whole repository tree post-order before deleting any
// entry so an unexpected reparse point inside a subdirectory deletes nothing.
static int plan_repo_tree(ntfs_volume *v, const char *path, int depth, struct tree_plan *p) {
    if (depth > 16 || p->count > 200000) {
        errno = ELOOP;
        return -1;
    }
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, path);
    if (!d)
        return -1;
    if (!(d->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (d->flags & FILE_ATTR_REPARSE_POINT)) {
        ntfs_inode_close(d);
        errno = EINVAL;
        return -1;
    }
    struct repo_names l = {0};
    l.vol = v;
    l.dir_mft_no = d->mft_no;
    s64 pos = 0;
    int rc = ntfs_readdir(d, &pos, &l, collect_repo_entry), saved = errno;
    if (ntfs_inode_close(d) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (l.error) {
        rc = -1;
        saved = l.error;
    }
    char child[1024];
    for (int i = 0; !rc && i < l.count; ++i) {
        if (snprintf(child, sizeof child, "%s/%s", path, l.entry[i].name) >= (int)sizeof child) {
            saved = ENAMETOOLONG;
            rc = -1;
        } else if (l.entry[i].type == NTFS_DT_DIR) {
            rc = plan_repo_tree(v, child, depth + 1, p);
            if (rc)
                saved = errno;
        } else {
            rc = plan_push(p, child);
            if (rc)
                saved = errno;
        }
    }
    for (int i = 0; i < l.count; ++i)
        free(l.entry[i].name);
    free(l.entry);
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    return plan_push(p, path);
}
static int remove_repo_tree(ntfs_volume *v, const char *path, int depth) {
    struct tree_plan plan = {0};
    int rc = plan_repo_tree(v, path, depth, &plan), saved = errno;
    char dir[1024];
    for (size_t i = 0; !rc && i < plan.count; ++i) {
        const char *slash = strrchr(plan.path[i], '/');
        if (!slash || slash == plan.path[i] || (size_t)(slash - plan.path[i]) >= sizeof dir) {
            saved = EINVAL;
            rc = -1;
            break;
        }
        size_t len = (size_t)(slash - plan.path[i]);
        memcpy(dir, plan.path[i], len);
        dir[len] = 0;
        if (delete_repo_entry(v, dir, slash + 1)) {
            saved = errno;
            rc = -1;
        }
    }
    for (size_t i = 0; i < plan.count; ++i)
        free(plan.path[i]);
    free(plan.path);
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    return 0;
}
// Delete Windows\INF\oemN.inf (and its .PNF, if any) of a removed driver package.
int wt_remove_oem_inf(const char *name) {
    size_t n = name ? strlen(name) : 0;
    if (wt_readonly() || n < 8 || n > 16 || strncmp(name, "oem", 3) || strcmp(name + n - 4, ".inf") ||
        strspn(name + 3, "0123456789") != n - 7) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = delete_repo_entry(v, "/Windows/INF", name), saved = errno;
    if (!rc) {
        char pnf[24];
        snprintf(pnf, sizeof pnf, "%.*s.PNF", (int)(n - 4), name);
        ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, "/Windows/INF");
        u64 ref = d ? ntfs_inode_lookup_by_mbsname(d, pnf) : (u64)-1;
        if (d)
            ntfs_inode_close(d);
        if (ref != (u64)-1 && delete_repo_entry(v, "/Windows/INF", pnf))
            rc = -1, saved = errno;
    }
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// Delete System32\CatRoot\{F750E6C3-...}\oemN.cat, the catalog a removed
// driver package published; nothing when it is not there.
int wt_remove_oem_catalog(const char *name) {
    static const char *dir = "/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
    size_t n = name ? strlen(name) : 0;
    if (wt_readonly() || n < 8 || n > 16 || strncmp(name, "oem", 3) || strcmp(name + n - 4, ".cat") ||
        strspn(name + 3, "0123456789") != n - 7) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, dir);
    u64 ref = d ? ntfs_inode_lookup_by_mbsname(d, name) : (u64)-1;
    if (d)
        ntfs_inode_close(d);
    int rc = ref == (u64)-1 ? 0 : delete_repo_entry(v, dir, name), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
int wt_remove_driver_binary(const char *name) {
    size_t n = name ? strlen(name) : 0;
    if (wt_readonly() || !n || n > 255 || strpbrk(name, "/\\:") || !strcmp(name, ".") || !strcmp(name, "..")) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = delete_repo_entry(v, "/Windows/System32/drivers", name), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// A purged component store entry (image remove-capability):
// 0 servicing\Packages\<name> (a .mum or .cat), 1 the WinSxS\<name> payload
// folder, 2 WinSxS\Manifests\<name>.manifest, 3 WinSxS\Catalogs\<name>.cat.
// Names are plain ASCII store names; nothing outside those folders is touched.
int wt_remove_store_entry(int kind, const char *name) {
    size_t n = name ? strlen(name) : 0;
    int ok = !wt_readonly() && n && n <= 200 && kind >= 0 && kind <= 3 && name[0] != '.' &&
             strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-~") == n;
    if (ok && kind == 0)
        ok = n > 4 && (!strcasecmp(name + n - 4, ".mum") || !strcasecmp(name + n - 4, ".cat"));
    if (ok && kind == 3)
        ok = n == 64 && strspn(name, "0123456789abcdef") == 64;
    if (!ok) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    char path[320], leaf[220];
    int rc;
    if (kind == 1) {
        snprintf(path, sizeof path, "/Windows/WinSxS/%s", name);
        rc = remove_repo_tree(v, path, 0);
    } else {
        const char *dir = kind == 0 ? "/Windows/servicing/Packages"
                          : kind == 2 ? "/Windows/WinSxS/Manifests"
                                      : "/Windows/WinSxS/Catalogs";
        snprintf(leaf, sizeof leaf, "%s%s", name, kind == 2 ? ".manifest" : kind == 3 ? ".cat" : "");
        rc = delete_repo_entry(v, dir, leaf);
    }
    int saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// C:\Users: the directories that hold a registry of their own, as the disk
// spells them. "Default User" and "All Users" are junctions, "Public" has none.
struct profile_names {
    char **name;
    int count;
};
static int collect_profile(void *opaque, const ntfschar *name, const int len, const int name_type, const s64 pos,
                           const MFT_REF ref, const unsigned type) {
    (void)pos;
    (void)ref;
    struct profile_names *l = opaque;
    if (type != NTFS_DT_DIR || name_type == FILE_NAME_DOS || len <= 0 || len > 255 || l->count >= 256)
        return 0;
    char *label = NULL;
    if (ntfs_ucstombs(name, len, &label, 0) < 0 || !label)
        return 0; // not a name this side can spell
    if (!strcmp(label, ".") || !strcmp(label, "..")) {
        free(label);
        return 0;
    }
    char **grown = realloc(l->name, sizeof *grown * (size_t)(l->count + 1));
    if (!grown) {
        free(label);
        return -1;
    }
    l->name = grown;
    l->name[l->count++] = label;
    return 0;
}
int wt_visit_user_profiles(int (*visit)(const char *, void *), void *ctx) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    struct profile_names l = {0};
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, "/Users");
    s64 pos = 0;
    int saved = d ? 0 : errno;
    int rc = d ? ntfs_readdir(d, &pos, &l, collect_profile) : saved == ENOENT ? 0 : -1; // Windows PE has no profiles
    if (rc && !saved)
        saved = errno ? errno : EIO;
    if (d && ntfs_inode_close(d))
        rc = -1;
    for (int i = 0; i < l.count; ++i) {
        char path[1100];
        snprintf(path, sizeof path, "/Users/%s", l.name[i]);
        ntfs_inode *dir = rc ? NULL : ntfs_pathname_to_inode(v, NULL, path);
        const int own = dir && !(dir->flags & FILE_ATTR_REPARSE_POINT);
        if (dir)
            ntfs_inode_close(dir);
        strcat(path, "/NTUSER.DAT");
        ntfs_inode *hive = own ? ntfs_pathname_to_inode(v, NULL, path) : NULL;
        if (hive) {
            ntfs_inode_close(hive);
            rc = visit(path, ctx);
        }
        free(l.name[i]);
    }
    free(l.name);
    if (wt_umount_windows(v))
        rc = -1;
    else if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
// C:\hiberfil.sys. A volume whose file holds a session is never mounted for
// writing, so the one removed here is only taking up space.
int wt_hibernation_file(uint64_t *size, int remove) {
    if (!size || (remove && wt_readonly())) {
        errno = EINVAL;
        return -1;
    }
    *size = 0;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = 0, saved = 0;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, "/hiberfil.sys");
    if (i) {
        *size = (uint64_t)i->allocated_size;
        ntfs_inode_close(i);
        if (remove && delete_repo_entry(v, "/", "hiberfil.sys")) {
            rc = -1;
            saved = errno;
        }
    } else if (errno != ENOENT) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v))
        rc = -1;
    else if (rc)
        errno = saved;
    return rc;
}
// \Windows\System32\OEMDefaultAssociations.xml, the default application
// associations DISM imports (a new file each time) and removes.
int wt_remove_default_associations(void) {
    if (wt_readonly()) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = delete_repo_entry(v, "/Windows/System32", "OEMDefaultAssociations.xml"), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// Program Files\WindowsApps\<package>\microsoft.system.package.metadata\
// Custom.data, an AppX package's provisioning custom data, before it is
// replaced.
int wt_remove_appx_custom_data(const char *package) {
    size_t n = package ? strlen(package) : 0;
    if (wt_readonly() || !n || n > 200 || package[0] == '.' || strstr(package, "..") ||
        strspn(package, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-~") != n) {
        errno = EINVAL;
        return -1;
    }
    char path[300];
    snprintf(path, sizeof path, "/Program Files/WindowsApps/%s/microsoft.system.package.metadata", package);
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = delete_repo_entry(v, path, "Custom.data"), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
static const char *find_inf_tag(const char *repo) {
    if (!repo)
        return NULL;
    for (const char *p = repo; p[0] && p[1] && p[2] && p[3] && p[4]; ++p) {
        if (p[0] == '.' && (p[1] == 'i' || p[1] == 'I') && (p[2] == 'n' || p[2] == 'N') &&
            (p[3] == 'f' || p[3] == 'F') && p[4] == '_')
            return p;
    }
    return NULL;
}
int wt_remove_driver_repository(const char *repo) {
    size_t n = repo ? strlen(repo) : 0;
    const char *inf = find_inf_tag(repo), *tail = repo ? strrchr(repo, '_') : NULL;
    if (wt_readonly() || !n || n > 200 || repo[0] == '.' || strstr(repo, "..") || !inf || inf == repo ||
        !tail || tail < inf + 6 || strlen(tail + 1) != 16 ||
        strspn(tail + 1, "0123456789abcdefABCDEF") != 16 ||
        strspn(repo, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != n) {
        errno = EINVAL;
        return -1;
    }
    char path[300];
    snprintf(path, sizeof path, "/Windows/System32/DriverStore/FileRepository/%s", repo);
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = remove_repo_tree(v, path, 0), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}

// Remove Program Files\WindowsApps\<name> of a deprovisioned AppX package. The
// whole tree is listed and checked first (ASCII names, regular files and plain
// directories only), so an unexpected entry deletes nothing.
struct tree_names {
    ntfs_volume *vol;
    u64 dir_mft_no;
    char (*name)[256];
    unsigned *type;
    size_t count, cap;
    int invalid;
};
static int collect_tree_entry(void *opaque, const ntfschar *name, const int len, const int name_type,
                              const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct tree_names *l = opaque;
    if (name_type == FILE_NAME_DOS)
        return 0;
    if (len <= 0 || len > 255 || l->count >= 100000) {
        l->invalid = 1;
        return -1;
    }
    char label[256];
    for (int i = 0; i < len; ++i) {
        unsigned c = le16_to_cpu(name[i]);
        if (c < 32 || c >= 127 || c == '/' || c == '\\') {
            l->invalid = 1;
            return -1;
        }
        label[i] = (char)c;
    }
    label[len] = 0;
    if (!strcmp(label, ".") || !strcmp(label, ".."))
        return 0;
    unsigned entry_type = type;
    if (entry_type == NTFS_DT_REPARSE && wt_is_wof_regular_file(l->vol, l->dir_mft_no, ref))
        entry_type = NTFS_DT_REG;
    if (entry_type != NTFS_DT_DIR && entry_type != NTFS_DT_REG) {
        l->invalid = 1;
        return -1;
    }
    if (l->count == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        void *n = realloc(l->name, cap * sizeof *l->name), *t = n ? realloc(l->type, cap * sizeof *l->type) : NULL;
        if (n)
            l->name = n;
        if (!n || !t) {
            l->invalid = 1;
            return -1;
        }
        l->type = t;
        l->cap = cap;
    }
    memcpy(l->name[l->count], label, (size_t)len + 1);
    l->type[l->count++] = entry_type;
    return 0;
}
// Post-order: every entry before the directory that holds it.
static int plan_tree(ntfs_volume *v, const char *path, int depth, struct tree_plan *p) {
    if (depth > 32 || p->count > 200000) {
        errno = ELOOP;
        return -1;
    }
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, path);
    if (!d)
        return -1;
    if (!(d->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (d->flags & FILE_ATTR_REPARSE_POINT)) {
        ntfs_inode_close(d);
        errno = EINVAL;
        return -1;
    }
    struct tree_names l = {0};
    l.vol = v;
    l.dir_mft_no = d->mft_no;
    s64 pos = 0;
    int rc = ntfs_readdir(d, &pos, &l, collect_tree_entry), saved = errno;
    if (ntfs_inode_close(d) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (l.invalid) {
        rc = -1;
        saved = EINVAL;
    }
    char child[4096];
    for (size_t i = 0; !rc && i < l.count; ++i) {
        if (snprintf(child, sizeof child, "%s/%s", path, l.name[i]) >= (int)sizeof child) {
            saved = ENAMETOOLONG;
            rc = -1;
        } else if (l.type[i] == NTFS_DT_DIR) {
            rc = plan_tree(v, child, depth + 1, p);
            if (rc)
                saved = errno;
        } else {
            rc = plan_push(p, child);
            if (rc)
                saved = errno;
        }
    }
    free(l.name);
    free(l.type);
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    return plan_push(p, path);
}
int wt_remove_appx_dir(const char *name) {
    size_t n = name ? strlen(name) : 0;
    if (wt_readonly() || !n || n > 200 || !strcmp(name, ".") || !strcmp(name, "..") ||
        strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-") != n) {
        errno = EINVAL;
        return -1;
    }
    char path[300];
    snprintf(path, sizeof path, "/Program Files/WindowsApps/%s", name);
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    struct tree_plan plan = {0};
    int rc = plan_tree(v, path, 0, &plan), saved = errno;
    char dir[4096];
    for (size_t i = 0; !rc && i < plan.count; ++i) {
        const char *slash = strrchr(plan.path[i], '/');
        size_t len = (size_t)(slash - plan.path[i]);
        memcpy(dir, plan.path[i], len);
        dir[len] = 0;
        if (delete_repo_entry(v, dir, slash + 1))
            rc = -1, saved = errno;
    }
    for (size_t i = 0; i < plan.count; ++i)
        free(plan.path[i]);
    free(plan.path);
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}

// Materialize the file, then project the *same inode* into the live namespace.
// Caller owns a private transaction; any failure invalidates the entire layer.
// WinSxS component directories created through projection_dir, in order.
// The C++ basis search keeps a cached WinSxS listing and appends these
// instead of enumerating the whole store again for every file.
static char **sxs_created;
static size_t sxs_created_count, sxs_created_cap;
static int sxs_created_lost;
static void note_sxs_dir(const char *name) {
    if (sxs_created_count == sxs_created_cap) {
        size_t cap = sxs_created_cap ? sxs_created_cap * 2 : 256;
        char **grown = realloc(sxs_created, cap * sizeof *grown);
        if (!grown)
        {
            sxs_created_lost = 1; // the C++ cache then enumerates the store again
            return;
        }
        sxs_created = grown;
        sxs_created_cap = cap;
    }
    char *copy = strdup(name);
    if (copy)
        sxs_created[sxs_created_count++] = copy;
    else
        sxs_created_lost = 1;
}
size_t wt_sxs_created(const char *const **names) {
    *names = (const char *const *)sxs_created;
    return sxs_created_lost ? (size_t)-1 : sxs_created_count;
}
/* A new file or directory belongs to SYSTEM and has what its parent propagates,
 * not a copy of the parent's own descriptor: with \Windows' copy, in which SYSTEM
 * may not change permissions, ServiceProfiles\LocalService never became usable
 * for its account at first boot, and CDPSvc failed. */
static int inherit_security(ntfs_volume *v, ntfs_inode *parent, ntfs_inode *node, int directory) {
    struct SECURITY_CONTEXT ctx = {.vol = v};
    enum { limit = 65536 };
    char *buf = malloc(2 * limit);
    if (!buf)
        return -1;
    int rc = -1, n = ntfs_get_ntfs_acl(&ctx, parent, buf, limit);
    if (n > 0 && n <= limit) {
        int m = wt_inherited_security(buf, (size_t)n, directory, buf + limit, limit);
        if (m > 0)
            rc = ntfs_set_ntfs_acl(&ctx, node, buf + limit, (size_t)m, 0);
        else
            errno = EINVAL;
    }
    int saved = errno;
    free(buf);
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
/* A file or directory that the user adds. If the parent's descriptor cannot be
 * propagated, the new one keeps a copy of it. */
static ntfs_inode *create_inheriting(ntfs_volume *v, ntfs_inode *parent, const ntfschar *name, u8 len, mode_t type) {
    ntfs_inode *node = ntfs_create(parent, parent->security_id, name, len, type);
    if (node)
        (void)inherit_security(v, parent, node, type == S_IFDIR);
    return node;
}
static ntfs_inode *projection_dir(ntfs_volume *v, const char *path, int create) {
    if (!path || *path != '/') {
        errno = EINVAL;
        return NULL;
    }
    size_t plen = strlen(path);
    uint32_t phash = 0;
    if (wt_ntfs_cache_depth > 0 && v == wt_cached_vol && plen > 0 && plen < sizeof(wt_dir_cache[0].path)) {
        phash = wt_dir_path_hash(path);
        struct wt_dir_cache_slot *slot = &wt_dir_cache[phash & (WT_DIR_CACHE_SLOTS - 1)];
        if (slot->mft_no && slot->hash == phash && !strcasecmp(slot->path, path)) {
            ntfs_inode *hit = ntfs_inode_open(v, slot->mft_no);
            if (hit) {
                if ((hit->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(hit->flags & FILE_ATTR_REPARSE_POINT))
                    return hit;
                ntfs_inode_close(hit);
            }
            slot->mft_no = 0;
        }
    }
    ntfs_inode *cur = NULL;
    const char *s = path + 1;
    if (wt_ntfs_cache_depth > 0 && v == wt_cached_vol) {
        /* Try parent-prefix hit so /Windows/WinSxS/<comp>[/r] skips walking from root. */
        const char *last = strrchr(path, '/');
        if (last && last > path) {
            size_t parent_len = (size_t)(last - path);
            if (parent_len < sizeof(wt_dir_cache[0].path)) {
                char pbuf[256];
                memcpy(pbuf, path, parent_len);
                pbuf[parent_len] = 0;
                uint32_t hh = wt_dir_path_hash(pbuf);
                struct wt_dir_cache_slot *pslot = &wt_dir_cache[hh & (WT_DIR_CACHE_SLOTS - 1)];
                if (pslot->mft_no && pslot->hash == hh && !strcasecmp(pslot->path, pbuf)) {
                    ntfs_inode *phit = ntfs_inode_open(v, pslot->mft_no);
                    if (phit && (phit->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
                        !(phit->flags & FILE_ATTR_REPARSE_POINT)) {
                        cur = phit;
                        s = last + 1;
                    } else {
                        if (phit)
                            ntfs_inode_close(phit);
                        pslot->mft_no = 0;
                    }
                }
            }
        }
    }
    if (!cur) {
        errno = 0;
        cur = ntfs_inode_open(v, FILE_root);
        if (!cur) {
            if (!errno)
                errno = EIO;
            return NULL;
        }
    }
    for (; *s;) {
        const char *end = strchr(s, '/');
        size_t n = end ? (size_t)(end - s) : strlen(s);
        char part[256];
        if (!n || n > 255 || (n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.'))
            goto invalid;
        memcpy(part, s, n);
        part[n] = 0;
        u64 ref = ntfs_inode_lookup_by_mbsname(cur, part);
        ntfs_inode *next = NULL;
        if (ref != (u64)-1)
            next = ntfs_inode_open(v, ref);
        else if (create && errno == ENOENT) {
            ntfschar *u = NULL;
            int l = ntfs_mbstoucs(part, &u);
            if (l > 0 && l <= 255)
                next = ntfs_create(cur, cur->security_id, u, (u8)l, S_IFDIR);
            /* The component store's folders are given their security by the caller. */
            if (next && strncasecmp(path, "/Windows/WinSxS/", 16) && inherit_security(v, cur, next, 1)) {
                int saved = errno;
                ntfs_inode_close(next);
                ntfs_inode_close(cur);
                free(u);
                errno = saved;
                return NULL;
            }
            if (next) {
                ntfs_inode_update_mbsname(cur, part, next->mft_no);
                if (s - path == 16 && !strncasecmp(path, "/Windows/WinSxS/", 16))
                    note_sxs_dir(part);
            }
            free(u);
        }
        if (!next) {
            int saved = errno;
            ntfs_inode_close(cur);
            errno = saved;
            return NULL;
        }
        if (!(next->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
            ntfs_inode_close(next);
            ntfs_inode_close(cur);
            errno = ENOTDIR;
            return NULL;
        }
        if (next->flags & FILE_ATTR_REPARSE_POINT) {
            ntfs_inode_close(next);
            goto invalid;
        }
        if (ntfs_inode_close(cur)) {
            ntfs_inode_close(next);
            return NULL;
        }
        cur = next;
        if (!end)
            break;
        s = end + 1;
    }
    if (wt_ntfs_cache_depth > 0 && v == wt_cached_vol && plen > 0 && plen < sizeof(wt_dir_cache[0].path)) {
        struct wt_dir_cache_slot *slot = &wt_dir_cache[phash & (WT_DIR_CACHE_SLOTS - 1)];
        slot->mft_no = cur->mft_no;
        slot->hash = phash;
        memcpy(slot->path, path, plen + 1);
    }
    return cur;
invalid:
    ntfs_inode_close(cur);
    errno = EINVAL;
    return NULL;
}
/* Distinguish an absent queue from an unreadable WinSxS directory. A
 * reparse point or another object named pending.xml is still a conflict. */
int wt_pending_servicing_xml(void) {
    if (!wt_readonly())
        return -1;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int result = -1;
    ntfs_inode *dir = projection_dir(v, "/Windows/WinSxS", 0);
    if (dir) {
        errno = 0;
        if (ntfs_inode_lookup_by_mbsname(dir, "pending.xml") != (u64)-1)
            result = 1;
        else if (errno == ENOENT)
            result = 0;
        if (ntfs_inode_close(dir))
            result = -1;
    }
    if (wt_umount_windows(v))
        result = -1;
    return result;
}
/* Optional driver projections may have missing parent directories. An I/O
 * error, non-directory parent, or a reparse point is never proof of absence. */
int wt_regular_file_state(const char *parent, const char *leaf) {
    if (!wt_readonly() || !parent || !leaf || !*leaf || !strcmp(leaf, ".") || !strcmp(leaf, "..") ||
        strchr(leaf, '/') || strchr(leaf, '\\'))
        return -1;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int state = -1;
    errno = 0;
    ntfs_inode *d = projection_dir(v, parent, 0);
    if (!d) {
        if (errno == ENOENT)
            state = 0;
    } else {
        errno = 0;
        u64 ref = ntfs_inode_lookup_by_mbsname(d, leaf);
        if (ref == (u64)-1) {
            if (errno == ENOENT)
                state = 0;
        } else {
            ntfs_inode *file = ntfs_inode_open(v, ref);
            if (file) {
                if (!(file->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
                    !(file->flags & FILE_ATTR_REPARSE_POINT))
                    state = 1;
                if (ntfs_inode_close(file))
                    state = -1;
            }
        }
        if (ntfs_inode_close(d))
            state = -1;
    }
    if (wt_umount_windows(v))
        state = -1;
    return state;
}
int wt_csi_file_attributes(const char *path, uint32_t *flags, int set) {
    if (!path || !flags || (set ? (wt_readonly() || (*flags & ~7U)) : !wt_readonly()))
        return -1;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *file = ntfs_pathname_to_inode(v, NULL, path);
    int rc = -1;
    if (file) {
        if (!(file->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(file->flags & FILE_ATTR_REPARSE_POINT)) {
            uint32_t prior = le32_to_cpu(file->flags);
            rc = 0;
            if (!set)
                *flags = prior;
            else if ((prior & 7U) != *flags) {
                uint32_t next = (prior & ~7U) | *flags;
                rc = ntfs_set_ntfs_attrib(file, (const char *)&next, sizeof next, 0);
            }
        }
        if (ntfs_inode_close(file))
            rc = -1;
    }
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}
struct wt_boot_visit {
    ntfs_volume *vol;
    int (*visit)(const char *, int, void *);
    void *ctx;
};
static int boot_entry(void *opaque, const ntfschar *name, int len, int name_type, s64 pos, MFT_REF ref,
                      unsigned type) {
    (void)pos;
    if (name_type == FILE_NAME_DOS)
        return 0;
    if ((len == 1 || len == 2) && le16_to_cpu(name[0]) == '.' &&
        (len == 1 || le16_to_cpu(name[1]) == '.'))
        return 0;
    if (len <= 0 || len > 255 || (type != NTFS_DT_DIR && type != NTFS_DT_REG)) {
        errno = EINVAL;
        return -1;
    }
    char local[256];
    for (int i = 0; i < len; ++i) {
        unsigned c = le16_to_cpu(name[i]);
        if (c < 32 || c >= 127 || strchr("/\\:*?\"<>|", (int)c)) {
            errno = EINVAL;
            return -1;
        }
        local[i] = (char)c;
    }
    if (local[len - 1] == '.' || local[len - 1] == ' ') {
        errno = EINVAL;
        return -1;
    }
    local[len] = 0;
    struct wt_boot_visit *b = opaque;
    ntfs_inode *inode = ntfs_inode_open(b->vol, ref);
    if (!inode)
        return -1;
    int valid = !(inode->flags & FILE_ATTR_REPARSE_POINT) &&
                (!!(inode->mrec->flags & MFT_RECORD_IS_DIRECTORY) == (type == NTFS_DT_DIR));
    if (ntfs_inode_close(inode))
        return -1;
    if (!valid) {
        errno = EINVAL;
        return -1;
    }
    return b->visit(local, type == NTFS_DT_DIR, b->ctx);
}
int wt_visit_boot_dir(const char *path, int (*visit)(const char *, int, void *), void *ctx) {
    ntfs_volume *vol = wt_mount_windows();
    if (!vol)
        return -1;
    ntfs_inode *dir = projection_dir(vol, path, 0);
    s64 pos = 0;
    struct wt_boot_visit visitor = {vol, visit, ctx};
    int ret = dir ? ntfs_readdir(dir, &pos, &visitor, boot_entry) : -1;
    int saved = ret ? errno : 0;
    if (dir && ntfs_inode_close(dir) && !ret) {
        ret = -1;
        saved = errno;
    }
    if (wt_umount_windows(vol) && !ret) {
        ret = -1;
        saved = errno;
    }
    if (ret)
        errno = saved ? saved : EIO;
    return ret;
}
// Names of an inode other than DOS 8.3 aliases (which NTFS counts as links).
static int long_name_links(ntfs_inode *ni) {
    ntfs_attr_search_ctx *ctx = ntfs_attr_get_search_ctx(ni, NULL);
    int n = 0;
    if (!ctx)
        return -1;
    while (!ntfs_attr_lookup(AT_FILE_NAME, NULL, 0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
        const FILE_NAME_ATTR *fn =
            (const FILE_NAME_ATTR *)((const u8 *)ctx->attr + le16_to_cpu(ctx->attr->value_offset));
        if (fn->file_name_type != FILE_NAME_DOS)
            ++n;
    }
    ntfs_attr_put_search_ctx(ctx);
    return n;
}
struct walk_entry {
    char *name;
    MFT_REF ref;
    unsigned type;
};
struct walk_list {
    struct walk_entry *e;
    size_t n, cap;
    int failed;
};
static int collect_walk_entry(void *opaque, const ntfschar *name, const int len, const int name_type,
                              const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct walk_list *l = opaque;
    if (name_type == FILE_NAME_DOS)
        return 0;
    if ((len == 1 && le16_to_cpu(name[0]) == '.') ||
        (len == 2 && le16_to_cpu(name[0]) == '.' && le16_to_cpu(name[1]) == '.'))
        return 0;
    char *u = NULL;
    if (len <= 0 || len > 255 || ntfs_ucstombs(name, len, &u, 0) < 0 || strchr(u, '/')) {
        free(u);
        return -1;
    }
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        struct walk_entry *p = realloc(l->e, cap * sizeof *p);
        if (!p) {
            free(u);
                return -1;
        }
        l->e = p;
        l->cap = cap;
    }
    l->e[l->n++] = (struct walk_entry){u, ref, type};
    return 0;
}
static int walk_tree(ntfs_volume *v, u64 dir, const char *rel, int depth,
                     int (*visit)(const char *, uint64_t, unsigned, uint64_t, void *), void *ctx) {
    if (depth > 64) {
        errno = ELOOP;
        return -1;
    }
    ntfs_inode *d = ntfs_inode_open(v, dir);
    if (!d)
        return -1;
    struct walk_list l = {0};
    s64 pos = 0;
    int rc = ntfs_readdir(d, &pos, &l, collect_walk_entry);
    if (ntfs_inode_close(d))
        rc = -1;
    if (!rc && l.failed) {
        errno = EINVAL;
        rc = -1;
    }
    for (size_t i = 0; !rc && i < l.n; ++i) {
        size_t need = strlen(rel) + strlen(l.e[i].name) + 2;
        char *child = malloc(need);
        if (!child) {
            rc = -1;
            break;
        }
        snprintf(child, need, "%s/%s", rel, l.e[i].name);
        if (l.e[i].type == NTFS_DT_DIR) {
            rc = walk_tree(v, MREF(l.e[i].ref), child, depth + 1, visit, ctx);
        } else if (l.e[i].type == NTFS_DT_REG) {
            ntfs_inode *ni = ntfs_inode_open(v, MREF(l.e[i].ref));
            ntfs_attr *a = ni ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0) : NULL;
            int links = ni ? long_name_links(ni) : -1;
            if (!ni || !a || links < 1 || a->data_size < 0) {
                if (ni && a)
                    errno = EINVAL;
                rc = -1;
            } else {
                rc = visit(child, (uint64_t)MREF(l.e[i].ref), (unsigned)links, (uint64_t)a->data_size, ctx);
            }
            if (a)
                ntfs_attr_close(a);
            if (ni && ntfs_inode_close(ni))
                rc = -1;
        } else {
            errno = EINVAL;
            rc = -1;
        }
        free(child);
    }
    for (size_t i = 0; i < l.n; ++i)
        free(l.e[i].name);
    free(l.e);
    return rc;
}
int wt_walk_files(const char *path,
                  int (*visit)(const char *rel, uint64_t id, unsigned links, uint64_t size, void *ctx),
                  void *ctx) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, path);
    int rc = -1;
    if (d) {
        u64 mft = d->mft_no;
        rc = ntfs_inode_close(d) ? -1 : walk_tree(v, mft, "", 0, visit, ctx);
    }
    int saved = rc ? errno : 0;
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_expand_store_file(const char *store_dir, const char *file, const void *packed, size_t packed_size,
                         const void *data, size_t size, const void *security, size_t security_size) {
    if (wt_readonly() || !file || !*file || strchr(file, '/') || strchr(file, '\\') || !strcmp(file, ".") ||
        !strcmp(file, "..")) {
        errno = EINVAL;
        return -1;
    }
    int rc = -1, saved = 0, l;
    ntfs_volume *v = wt_mount_windows();
    ntfs_inode *dir = NULL, *ni = NULL;
    ntfs_attr *attr = NULL;
    ntfschar *u = NULL;
    if (!v)
        return -1;
    l = ntfs_mbstoucs(file, &u);
    if (l <= 0 || l > 255)
        goto done;
    dir = projection_dir(v, store_dir, 0);
    if (!dir)
        goto done;
    u64 ref = ntfs_inode_lookup_by_mbsname(dir, file);
    if (ref == (u64)-1)
        goto done;
    ni = ntfs_inode_open(v, ref);
    if (!ni || (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (ni->flags & FILE_ATTR_REPARSE_POINT) ||
        long_name_links(ni) != 1) {
        errno = EEXIST;
        goto done;
    }
    attr = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
    if (!attr || attr->data_size != (s64)packed_size) {
        errno = EEXIST;
        goto done;
    }
    char buf[4096];
    for (size_t pos = 0; pos < packed_size;) {
        size_t n = packed_size - pos < sizeof buf ? packed_size - pos : sizeof buf;
        if (ntfs_attr_pread(attr, pos, n, buf) != (s64)n || memcmp(buf, (const char *)packed + pos, n)) {
            errno = EEXIST;
            goto done;
        }
        pos += n;
    }
    if (ntfs_attr_truncate(attr, size))
        goto done;
    for (size_t written = 0; written < size;) {
        s64 n = ntfs_attr_pwrite(attr, written, size - written, (const char *)data + written);
        if (n <= 0)
            goto done;
        written += n;
    }
    if (security_size) {
        struct SECURITY_CONTEXT ctx = {.vol = v};
        if (!security || security_size > 65536 || ntfs_set_ntfs_acl(&ctx, ni, security, security_size, 0))
            goto done;
    }
    rc = 0;
done:
    if (rc)
        saved = errno;
    if (attr)
        ntfs_attr_close(attr);
    if (ni && ntfs_inode_close(ni) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (dir && ntfs_inode_close(dir) && !rc) {
        rc = -1;
        saved = errno;
    }
    free(u);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved;
    return rc;
}
int wt_project_file(const char *store_dir, const char *file, const char *dest_dir, const char *dest_name,
                    const void *data, size_t size, const void *security, size_t security_size,
                    const char **step) {
    *step = "validate";
    if (wt_readonly() || !file || !*file || strchr(file, '/') || strchr(file, '\\') ||
        !strcmp(file, ".") || !strcmp(file, "..") || !dest_name || !*dest_name ||
        strchr(dest_name, '/') || strchr(dest_name, '\\') || !strcmp(dest_name, ".") ||
        !strcmp(dest_name, "..")) {
        errno = EINVAL;
        return -1;
    }
    int rc = -1, l, dl;
    *step = "mount";
    int saved = 0;
    ntfs_volume *v = wt_mount_windows();
    ntfs_inode *dir = NULL, *dest = NULL, *old = NULL, *fresh = NULL;
    ntfs_attr *attr = NULL;
    ntfschar *u = NULL, *du = NULL;
    if (!v)
        return -1;
    l = ntfs_mbstoucs(file, &u);
    dl = ntfs_mbstoucs(dest_name, &du);
    if (l <= 0 || l > 255 || dl <= 0 || dl > 255)
        goto done;
    *step = "store directory";
    dir = projection_dir(v, store_dir, 1);
    if (!dir)
        goto done;
    *step = "projection directory";
    dest = projection_dir(v, dest_dir, 1);
    if (!dest)
        goto done;
    *step = "previous inode";
    u64 ref = ntfs_inode_lookup_by_mbsname(dest, dest_name);
    if (ref != (u64)-1) {
        old = ntfs_inode_open(v, ref);
        if (!old || (old->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
            (old->flags & FILE_ATTR_REPARSE_POINT))
            goto done;
    } else if (errno != ENOENT)
        goto done;
    *step = "open versioned inode";
    u64 stored_ref = ntfs_inode_lookup_by_mbsname(dir, file);
    int stored = stored_ref != (u64)-1;
    if (stored) {
        fresh = ntfs_inode_open(v, stored_ref);
        if (!fresh || (fresh->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
            (fresh->flags & FILE_ATTR_REPARSE_POINT)) {
            errno = EINVAL;
            goto done;
        }
    } else if (errno == ENOENT) {
        fresh = ntfs_create(dir, old ? old->security_id : dest->security_id, u, (u8)l, S_IFREG);
        if (fresh)
            ntfs_inode_update_mbsname(dir, file, fresh->mft_no);
    }
    if (!fresh)
        goto done;
    *step = "verify immutable component stream";
    if (stored) {
        attr = ntfs_attr_open(fresh, AT_DATA, AT_UNNAMED, 0);
        if (!attr || attr->data_size != (s64)size) {
            errno = EEXIST;
            goto done;
        }
        char buf[4096];
        for (size_t pos = 0; pos < size;) {
            size_t n = size - pos < sizeof buf ? size - pos : sizeof buf;
            if (ntfs_attr_pread(attr, pos, n, buf) != (s64)n ||
                memcmp(buf, (const char *)data + pos, n)) {
                errno = EEXIST;
                goto done;
            }
            pos += n;
        }
        ntfs_attr_close(attr);
        attr = NULL;
    }
    // An existing versioned inode can have other live names. Its descriptor
    // is immutable; the caller checks it before and after adding the new link.
    if (!stored && security_size) {
        *step = "set manifest file security";
        struct SECURITY_CONTEXT ctx = {.vol = v};
        if (!security || security_size > 65536 ||
            ntfs_set_ntfs_acl(&ctx, fresh, security, security_size, 0))
            goto done;
    }
    if (!stored) {
        *step = "allocate data";
        attr = ntfs_attr_open(fresh, AT_DATA, AT_UNNAMED, 0);
        if (!attr || ntfs_attr_truncate(attr, size))
            goto done;
        *step = "write data";
        for (size_t written = 0; written < size;) {
            s64 n = ntfs_attr_pwrite(attr, written, size - written, (const char *)data + written);
            if (n <= 0)
                goto done;
            written += n;
        }
        ntfs_attr_close(attr);
        attr = NULL;
    }
    if (old) {
        *step = "unlink old projection";
        int err = ntfs_delete(v, NULL, old, dest, du, (u8)dl);
        old = dest = NULL;
        if (err)
            goto done;
        *step = "projection directory";
        dest = projection_dir(v, dest_dir, 0);
        if (!dest)
            goto done;
    }
    *step = "create hardlink";
    if (ntfs_link(fresh, dest, du, (u8)dl))
        goto done;
    ntfs_inode_update_mbsname(dest, dest_name, fresh->mft_no);
    rc = 0;
done:
    if (rc)
        saved = errno;
    else
        *step = "close volume";
    if (attr)
        ntfs_attr_close(attr);
    // Flush directory indexes before inode_close updates FILE_NAME metadata
    // in every parent of the newly created hardlinked file.
    if (dest && ntfs_inode_close(dest) && !rc) {
        *step = "close destination directory";
        rc = -1;
        saved = errno;
    }
    if (dir && ntfs_inode_close(dir) && !rc) {
        *step = "close WinSxS directory";
        rc = -1;
        saved = errno;
    }
    if (fresh && ntfs_inode_close(fresh) && !rc) {
        *step = "close file";
        rc = -1;
        saved = errno;
    }
    if (old && ntfs_inode_close(old) && !rc) {
        *step = "close previous inode";
        rc = -1;
        saved = errno;
    }
    free(du);
    free(u);
    if (wt_umount_windows(v) && !rc) {
        *step = "unmount";
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_project_file_cb(const char *store_dir, const char *file, const char *dest_dir, const char *dest_name,
                       wt_read_cb src_cb, void *src_ctx, size_t size, const void *security, size_t security_size,
                       const char **step) {
    *step = "validate";
    if (wt_readonly() || !file || !*file || strchr(file, '/') || strchr(file, '\\') ||
        !strcmp(file, ".") || !strcmp(file, "..") || !dest_name || !*dest_name ||
        strchr(dest_name, '/') || strchr(dest_name, '\\') || !strcmp(dest_name, ".") ||
        !strcmp(dest_name, "..") || !src_cb) {
        errno = EINVAL;
        return -1;
    }
    int rc = -1, l, dl;
    *step = "mount";
    int saved = 0;
    ntfs_volume *v = wt_mount_windows();
    ntfs_inode *dir = NULL, *dest = NULL, *old = NULL, *fresh = NULL;
    ntfs_attr *attr = NULL;
    ntfschar *u = NULL, *du = NULL;
    const size_t chunk = 262144;
    char *buf1 = malloc(chunk), *buf2 = malloc(chunk);
    if (!v || !buf1 || !buf2) {
        if (!v) {
            free(buf1);
            free(buf2);
            return -1;
        }
        errno = ENOMEM;
        goto done;
    }
    l = ntfs_mbstoucs(file, &u);
    dl = ntfs_mbstoucs(dest_name, &du);
    if (l <= 0 || l > 255 || dl <= 0 || dl > 255)
        goto done;
    *step = "store directory";
    dir = projection_dir(v, store_dir, 1);
    if (!dir)
        goto done;
    *step = "projection directory";
    dest = projection_dir(v, dest_dir, 1);
    if (!dest)
        goto done;
    *step = "previous inode";
    u64 ref = ntfs_inode_lookup_by_mbsname(dest, dest_name);
    if (ref != (u64)-1) {
        old = ntfs_inode_open(v, ref);
        if (!old || (old->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
            (old->flags & FILE_ATTR_REPARSE_POINT))
            goto done;
    } else if (errno != ENOENT)
        goto done;
    *step = "open versioned inode";
    u64 stored_ref = ntfs_inode_lookup_by_mbsname(dir, file);
    int stored = stored_ref != (u64)-1;
    if (stored) {
        fresh = ntfs_inode_open(v, stored_ref);
        if (!fresh || (fresh->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
            (fresh->flags & FILE_ATTR_REPARSE_POINT)) {
            errno = EINVAL;
            goto done;
        }
    } else if (errno == ENOENT) {
        fresh = ntfs_create(dir, old ? old->security_id : dest->security_id, u, (u8)l, S_IFREG);
        if (fresh)
            ntfs_inode_update_mbsname(dir, file, fresh->mft_no);
    }
    if (!fresh)
        goto done;
    *step = "verify immutable component stream";
    if (stored) {
        attr = ntfs_attr_open(fresh, AT_DATA, AT_UNNAMED, 0);
        if (!attr || attr->data_size != (s64)size) {
            errno = EEXIST;
            goto done;
        }
        for (size_t pos = 0; pos < size;) {
            size_t n = size - pos < chunk ? size - pos : chunk;
            if (src_cb(src_ctx, pos, buf1, n) ||
                ntfs_attr_pread(attr, (s64)pos, (s64)n, buf2) != (s64)n ||
                memcmp(buf1, buf2, n)) {
                errno = EEXIST;
                goto done;
            }
            pos += n;
        }
        ntfs_attr_close(attr);
        attr = NULL;
    }
    if (!stored && security_size) {
        *step = "set manifest file security";
        struct SECURITY_CONTEXT ctx = {.vol = v};
        if (!security || security_size > 65536 ||
            ntfs_set_ntfs_acl(&ctx, fresh, security, security_size, 0))
            goto done;
    }
    if (!stored) {
        *step = "allocate data";
        attr = ntfs_attr_open(fresh, AT_DATA, AT_UNNAMED, 0);
        if (!attr || ntfs_attr_truncate(attr, (s64)size))
            goto done;
        *step = "write data";
        for (size_t pos = 0; pos < size;) {
            size_t n = size - pos < chunk ? size - pos : chunk;
            if (src_cb(src_ctx, pos, buf1, n))
                goto done;
            for (size_t written = 0; written < n;) {
                s64 w = ntfs_attr_pwrite(attr, (s64)(pos + written), (s64)(n - written), buf1 + written);
                if (w <= 0)
                    goto done;
                written += (size_t)w;
            }
            pos += n;
        }
        ntfs_attr_close(attr);
        attr = NULL;
    }
    if (old) {
        *step = "unlink old projection";
        int err = ntfs_delete(v, NULL, old, dest, du, (u8)dl);
        old = dest = NULL;
        if (err)
            goto done;
        *step = "projection directory";
        dest = projection_dir(v, dest_dir, 0);
        if (!dest)
            goto done;
    }
    *step = "create hardlink";
    if (ntfs_link(fresh, dest, du, (u8)dl))
        goto done;
    ntfs_inode_update_mbsname(dest, dest_name, fresh->mft_no);
    rc = 0;
done:
    if (rc)
        saved = errno;
    else
        *step = "close volume";
    free(buf1);
    free(buf2);
    if (attr)
        ntfs_attr_close(attr);
    if (dest && ntfs_inode_close(dest) && !rc) {
        *step = "close destination directory";
        rc = -1;
        saved = errno;
    }
    if (dir && ntfs_inode_close(dir) && !rc) {
        *step = "close WinSxS directory";
        rc = -1;
        saved = errno;
    }
    if (fresh && ntfs_inode_close(fresh) && !rc) {
        *step = "close file";
        rc = -1;
        saved = errno;
    }
    if (old && ntfs_inode_close(old) && !rc) {
        *step = "close previous inode";
        rc = -1;
        saved = errno;
    }
    free(du);
    free(u);
    if (wt_umount_windows(v) && !rc) {
        *step = "unmount";
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_check_csi_dir(const char *path, int uncompressed, uint32_t attributes) {
    if (!wt_readonly() || !path || (attributes & ~0x2007u)) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *dir = projection_dir(v, path, 0);
    int rc = dir ? 0 : -1, saved = rc ? errno : 0;
    if (dir && ((uncompressed && (dir->flags & FILE_ATTR_COMPRESSED)) ||
                ((le32_to_cpu(dir->flags) & attributes) != attributes))) {
        rc = -1;
        saved = ENOTSUP;
    }
    if (dir && ntfs_inode_close(dir) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_make_csi_dir(const char *path, const void *security, size_t size, int uncompressed,
                    uint32_t attributes) {
    if (wt_readonly() || !path || (attributes & ~0x2007u) || (size && !security) || size > 65536) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *dir = projection_dir(v, path, 1);
    int rc = dir ? 0 : -1;
    if (dir) {
        le32 flags = dir->flags;
        if (uncompressed)
            flags &= ~FILE_ATTR_COMPRESSED;
        flags |= cpu_to_le32(attributes);
        // DISM's microsoft.system.package.metadata folder is Hidden|System only.
        if (!strncmp(path, "/Program Files/WindowsApps/", 27))
            flags &= ~FILE_ATTR_ARCHIVE;
        if (flags != dir->flags) {
            u32 attrib = le32_to_cpu(flags);
            rc = ntfs_set_ntfs_attrib(dir, (const char *)&attrib, sizeof attrib, 0);
        }
    }
    if (dir && size && !rc) {
        struct SECURITY_CONTEXT ctx = {.vol = v};
        rc = ntfs_set_ntfs_acl(&ctx, dir, security, size, 0);
    }
    int saved = rc ? errno : 0;
    if (dir && ntfs_inode_close(dir) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_set_store_file_security(const char *path, const void *security, size_t size) {
    if (wt_readonly() || !security || !size || size > 65536) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0;
    ntfs_inode *i = wt_open_path(v, path);
    if (i) {
        struct SECURITY_CONTEXT ctx = {.vol = v};
        if ((i->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (i->flags & FILE_ATTR_REPARSE_POINT) ||
            long_name_links(i) != 1)
            errno = EEXIST;
        else if (!ntfs_set_ntfs_acl(&ctx, i, security, size, 0))
            rc = 0;
    }
    if (rc)
        saved = errno;
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved;
    return rc;
}
int wt_file_descriptor(const char *path, void *buf, size_t limit) {
    if (!wt_readonly() || !buf || !limit) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1;
    ntfs_inode *i = wt_open_path(v, path);
    if (i) {
        struct SECURITY_CONTEXT ctx = {.vol = v};
        rc = ntfs_get_ntfs_acl(&ctx, i, buf, limit);
        if (rc <= 0 || (size_t)rc > limit)
            rc = -1;
        if (ntfs_inode_close(i))
            rc = -1;
    }
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}
// Uncompacted installations keep a complete recovery file in WinSxS. An
// externally backed file needs another installer. A WinSxS\Backup directory
// (x64 26200.8037: compressed copies of boot files, flagged 0x40 in their
// COMPONENTS file records) may exist beside it; the WinSxS file itself must
// still be complete.
int wt_check_recovery_stream(const char *path, size_t size) {
    if (!wt_readonly()) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_attr *a = NULL;
    int rc = -1, saved;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, path);
    if (!i)
        goto done;
    if ((i->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
        (i->flags & (FILE_ATTR_REPARSE_POINT | FILE_ATTR_ENCRYPTED | FILE_ATTR_COMPRESSED |
                     FILE_ATTR_SPARSE_FILE))) {
        errno = ENOTSUP;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (a && a->data_size == (s64)size &&
        !(a->data_flags & (ATTR_COMPRESSION_MASK | ATTR_IS_ENCRYPTED | ATTR_IS_SPARSE)))
        rc = 0;
    else if (a)
        errno = ENOTSUP;
done:
    saved = rc ? errno : 0;
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
// Immutable metadata can acquire another name; never replace an existing
// name, even if its bytes happen to equal the proposed source.
int wt_link_metadata(const char *source_dir, const char *source_name, const char *dest_dir,
                     const char *dest_name) {
    if (wt_readonly() || !source_name || !*source_name || !dest_name || !*dest_name ||
        strpbrk(source_name, "/\\:") || strpbrk(dest_name, "/\\:") || !strcmp(source_name, ".") ||
        !strcmp(source_name, "..") || !strcmp(dest_name, ".") || !strcmp(dest_name, "..")) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *src = projection_dir(v, source_dir, 0), *dst = NULL, *file = NULL;
    ntfschar *name = NULL;
    int rc = -1, saved;
    if (!src)
        goto done;
    u64 ref = ntfs_inode_lookup_by_mbsname(src, source_name);
    if (ref == (u64)-1 || !(file = ntfs_inode_open(v, ref)))
        goto done;
    if ((file->mrec->flags & MFT_RECORD_IS_DIRECTORY) || (file->flags & FILE_ATTR_REPARSE_POINT)) {
        errno = EINVAL;
        goto done;
    }
    dst = projection_dir(v, dest_dir, 1);
    if (!dst)
        goto done;
    u64 prior = ntfs_inode_lookup_by_mbsname(dst, dest_name);
    if (prior != (u64)-1) {
        if (prior == ref)
            rc = 0;
        else
            errno = EEXIST;
        goto done;
    }
    if (errno != ENOENT)
        goto done;
    int len = ntfs_mbstoucs(dest_name, &name);
    if (len > 0 && len <= 255) {
        rc = ntfs_link(file, dst, name, (u8)len);
        if (!rc)
            ntfs_inode_update_mbsname(dst, dest_name, file->mft_no);
    } else
        errno = EINVAL;
done:
    saved = rc ? errno : 0;
    if (dst && ntfs_inode_close(dst) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (src && ntfs_inode_close(src) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (file && ntfs_inode_close(file) && !rc) {
        rc = -1;
        saved = errno;
    }
    free(name);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
// DISM /Optimize-ProvisionedAppxPackages: among the given files (in DISM's
// order) every later name whose bytes equal an earlier file's becomes another
// hardlink of that earlier file; the first file of each content wins.
struct same_file {
    u64 mft;
    s64 size;
    size_t order;
};
struct same_cache {
    u64 mft, hash;
    void *data;
    int rep;
};
static int same_file_order(const void *x, const void *y) {
    const struct same_file *a = x, *b = y;
    if (a->size != b->size)
        return a->size < b->size ? -1 : 1;
    return a->order < b->order ? -1 : a->order > b->order;
}
static int read_whole_inode(ntfs_volume *v, u64 mft, s64 size, void **out) {
    ntfs_inode *ni = ntfs_inode_open(v, mft);
    ntfs_attr *a = ni ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0) : NULL;
    void *b = a && a->data_size == size ? malloc(size ? (size_t)size : 1) : NULL;
    int rc = b && ntfs_attr_pread(a, 0, size, b) == size ? 0 : -1;
    int saved = rc ? (errno ? errno : EIO) : 0;
    if (a)
        ntfs_attr_close(a);
    if (ni && ntfs_inode_close(ni) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc) {
        free(b);
        errno = saved;
        return -1;
    }
    *out = b;
    return 0;
}
// Replace the name `leaf` of the file in `path` (its parent directory) by a
// hardlink of inode `keep`, keeping the name exactly as it is spelled on disk.
static int relink_name(ntfs_volume *v, const char *path, u64 keep, int *freed) {
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path || !slash[1]) {
        errno = EINVAL;
        return -1;
    }
    char *dir = strndup(path, (size_t)(slash - path));
    ntfschar *want = NULL, name[256];
    int want_len = dir ? ntfs_mbstoucs(slash + 1, &want) : -1, len = 0, rc = -1;
    // Open the file before its directory: resolving the path opens the
    // directory as a second ntfs_inode, and closing that one after ours would
    // leave its stale index in the inode cache for the ntfs_link below.
    ntfs_inode *ni = dir && want_len > 0 ? ntfs_pathname_to_inode(v, NULL, path) : NULL;
    ntfs_inode *d = ni ? ntfs_pathname_to_inode(v, NULL, dir) : NULL;
    if (ni && d) {
        ntfs_attr_search_ctx *ctx = ntfs_attr_get_search_ctx(ni, NULL);
        while (ctx && !ntfs_attr_lookup(AT_FILE_NAME, NULL, 0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
            const FILE_NAME_ATTR *fn =
                (const FILE_NAME_ATTR *)((const u8 *)ctx->attr + le16_to_cpu(ctx->attr->value_offset));
            if (fn->file_name_type == FILE_NAME_DOS || MREF_LE(fn->parent_directory) != d->mft_no)
                continue;
            memcpy(name, (const u8 *)fn + offsetof(FILE_NAME_ATTR, file_name),
                   (size_t)fn->file_name_length * sizeof(ntfschar));
            if (ntfs_names_are_equal(name, fn->file_name_length, want, (u32)want_len, IGNORE_CASE, v->upcase,
                                     v->upcase_len)) {
                len = fn->file_name_length;
                break;
            }
        }
        if (ctx)
            ntfs_attr_put_search_ctx(ctx);
    }
    if (!ni || !len || ni->mft_no == keep || (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
        (ni->flags & FILE_ATTR_REPARSE_POINT)) {
        int saved = ni ? EINVAL : (errno ? errno : ENOENT);
        if (ni)
            ntfs_inode_close(ni);
        if (d)
            ntfs_inode_close(d);
        free(dir);
        free(want);
        errno = saved;
        return -1;
    }
    u64 dir_mft = d->mft_no;
    *freed = long_name_links(ni) == 1;
    if (!ntfs_delete(v, NULL, ni, d, name, (u8)len)) { // closes both inodes
        ntfs_inode *nd = ntfs_inode_open(v, dir_mft), *k = nd ? ntfs_inode_open(v, keep) : NULL;
        rc = k ? ntfs_link(k, nd, name, (u8)len) : -1;
        if (!rc)
            wt_invalidate_name_caches(v);
        int saved = rc ? errno : 0;
        // Flush the directory index before closing the file updates the
        // FILE_NAME copies in all of its parents (as wt_project_file does).
        if (nd && ntfs_inode_close(nd) && !rc) {
            rc = -1;
            saved = errno;
        }
        if (k && ntfs_inode_close(k) && !rc) {
            rc = -1;
            saved = errno;
        }
        if (rc)
            errno = saved ? saved : EIO;
    }
    free(dir);
    free(want);
    return rc;
}
int wt_link_identical_files(const char *const *paths, size_t count, uint64_t *relinked, uint64_t *freed_bytes,
                            size_t *failed_at) {
    if (wt_readonly() || (count && !paths) || !relinked || !freed_bytes || !failed_at) {
        errno = EINVAL;
        return -1;
    }
    *relinked = *freed_bytes = 0;
    *failed_at = count;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    struct same_file *f = calloc(count ? count : 1, sizeof *f);
    struct same_cache *c = calloc(count ? count : 1, sizeof *c);
    int rc = f && c ? 0 : -1, saved = rc ? ENOMEM : 0;
    for (size_t i = 0; !rc && i < count; ++i) {
        ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, paths[i]);
        ntfs_attr *a = ni && !(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(ni->flags & FILE_ATTR_REPARSE_POINT)
                           ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0)
                           : NULL;
        if (a && a->data_size >= 0)
            f[i] = (struct same_file){ni->mft_no, a->data_size, i};
        else {
            rc = -1;
            saved = ni ? EINVAL : (errno ? errno : ENOENT);
            *failed_at = i;
        }
        if (a)
            ntfs_attr_close(a);
        if (ni)
            ntfs_inode_close(ni);
    }
    if (!rc)
        qsort(f, count, sizeof *f, same_file_order);
    for (size_t at = 0; !rc && at < count;) {
        size_t end = at + 1;
        while (end < count && f[end].size == f[at].size)
            ++end;
        size_t cached = 0;
        // DISM leaves empty files alone (17 single-link ones after its run).
        for (size_t i = at; !rc && end - at > 1 && f[at].size > 0 && i < end; ++i) {
            struct same_cache *e = NULL;
            for (size_t k = 0; k < cached && !e; ++k)
                if (c[k].mft == f[i].mft)
                    e = &c[k];
            if (!e) {
                e = &c[cached];
                *e = (struct same_cache){f[i].mft, 0xcbf29ce484222325ULL, NULL, 0};
                if (read_whole_inode(v, f[i].mft, f[i].size, &e->data)) {
                    rc = -1;
                    saved = errno;
                    *failed_at = f[i].order;
                    break;
                }
                ++cached;
                for (s64 b = 0; b < f[i].size; ++b)
                    e->hash = (e->hash ^ ((const u8 *)e->data)[b]) * 0x100000001b3ULL;
            }
            if (e->rep)
                continue;
            struct same_cache *keep = NULL;
            for (size_t k = 0; k < cached && !keep; ++k)
                if (c[k].rep && c[k].hash == e->hash && !memcmp(c[k].data, e->data, (size_t)f[i].size))
                    keep = &c[k];
            if (!keep) {
                e->rep = 1;
                continue;
            }
            int freed = 0;
            if (relink_name(v, paths[f[i].order], keep->mft, &freed)) {
                rc = -1;
                saved = errno;
                *failed_at = f[i].order;
                break;
            }
            ++*relinked;
            if (freed)
                *freed_bytes += (uint64_t)f[i].size;
        }
        for (size_t k = 0; k < cached; ++k)
            free(c[k].data);
        at = end;
    }
    free(f);
    free(c);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
// Read many files in one mount: visit(i, data, size, err) for each path in
// order, err 0 with the unnamed data stream or an errno (ENOENT for a missing
// name, EFBIG over `limit`). A nonzero return from visit stops the walk.
int wt_read_files(const char *const *paths, size_t count, size_t limit,
                  int (*visit)(size_t i, const void *data, size_t size, int err, void *ctx), void *ctx) {
    if ((count && !paths) || !visit) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = 0, saved = 0;
    void *buf = NULL;
    size_t cap = 0;
    for (size_t i = 0; !rc && i < count; ++i) {
        errno = 0;
        ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, paths[i]);
        ntfs_attr *a = ni && !(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(ni->flags & FILE_ATTR_REPARSE_POINT)
                           ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0)
                           : NULL;
        int err = 0;
        size_t size = 0;
        if (!a)
            err = ni ? EINVAL : (errno ? errno : ENOENT);
        else if (a->data_size < 0 || (uint64_t)a->data_size > limit)
            err = EFBIG;
        else {
            size = (size_t)a->data_size;
            if (size > cap) {
                void *p = realloc(buf, size);
                if (!p)
                    err = ENOMEM;
                else {
                    buf = p;
                    cap = size;
                }
            }
            if (!err && size && ntfs_attr_pread(a, 0, (s64)size, buf) != (s64)size)
                err = errno ? errno : EIO;
        }
        if (a)
            ntfs_attr_close(a);
        if (ni)
            ntfs_inode_close(ni);
        if (err == ENOMEM) {
            rc = -1;
            saved = err;
            break;
        }
        if (visit(i, err ? NULL : buf, err ? 0 : size, err, ctx)) {
            rc = -1;
            saved = errno ? errno : ECANCELED;
        }
    }
    free(buf);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

struct suffix_entry {
    u64 mft_no;
    char *name;
};
struct suffix_list {
    const char *suffix;
    size_t suffix_len;
    struct suffix_entry *items;
    size_t count;
    size_t cap;
    int err;
};
static int collect_suffix_entry(void *opaque, const ntfschar *name, const int len, const int name_type,
                                const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct suffix_list *l = opaque;
    if (type != NTFS_DT_REG || name_type == FILE_NAME_DOS || len <= 0 || len > 255)
        return 0;
    char label[256];
    for (int i = 0; i < len; ++i) {
        unsigned c = le16_to_cpu(name[i]);
        if (c < 32 || c >= 127 || c == '/' || c == '\\')
            return 0;
        label[i] = (char)c;
    }
    label[len] = 0;
    if (l->suffix_len > 0) {
        if ((size_t)len < l->suffix_len ||
            strncasecmp(label + len - l->suffix_len, l->suffix, l->suffix_len) != 0)
            return 0;
    }
    if (l->count == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 1024;
        struct suffix_entry *p = realloc(l->items, ncap * sizeof(*p));
        if (!p) {
            l->err = ENOMEM;
            return -1;
        }
        l->items = p;
        l->cap = ncap;
    }
    char *dup = malloc((size_t)len + 1);
    if (!dup) {
        l->err = ENOMEM;
        return -1;
    }
    memcpy(dup, label, (size_t)len + 1);
    l->items[l->count].mft_no = MREF(ref);
    l->items[l->count].name = dup;
    l->count++;
    return 0;
}
static int cmp_suffix_entry(const void *a, const void *b) {
    u64 ma = ((const struct suffix_entry *)a)->mft_no;
    u64 mb = ((const struct suffix_entry *)b)->mft_no;
    return (ma > mb) - (ma < mb);
}
int wt_read_dir_files_by_suffix(const char *dir, const char *suffix, size_t limit,
                                int (*visit)(const char *name, const void *data, size_t size, void *ctx),
                                void *ctx) {
    if (!dir || !visit) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = 0, saved = 0;
    struct suffix_list list = {suffix ? suffix : "", suffix ? strlen(suffix) : 0, NULL, 0, 0, 0};
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, dir);
    if (!d) {
        rc = -1;
        saved = errno ? errno : ENOENT;
    } else {
        s64 pos = 0;
        if (ntfs_readdir(d, &pos, &list, collect_suffix_entry)) {
            rc = -1;
            saved = list.err ? list.err : (errno ? errno : EIO);
        }
        if (ntfs_inode_close(d) && !rc) {
            rc = -1;
            saved = errno;
        }
    }
    if (!rc && list.count > 1)
        qsort(list.items, list.count, sizeof(*list.items), cmp_suffix_entry);
    void *buf = NULL;
    size_t cap = 0;
    for (size_t i = 0; !rc && i < list.count; ++i) {
        ntfs_inode *ni = ntfs_inode_open(v, list.items[i].mft_no);
        if (!ni)
            continue;
        ntfs_attr *a = !(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) && !(ni->flags & FILE_ATTR_REPARSE_POINT)
                           ? ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0)
                           : NULL;
        if (a && a->data_size >= 0 && (uint64_t)a->data_size <= limit) {
            size_t size = (size_t)a->data_size;
            if (size > cap) {
                void *p = realloc(buf, size);
                if (!p) {
                    rc = -1;
                    saved = ENOMEM;
                } else {
                    buf = p;
                    cap = size;
                }
            }
            if (!rc && (!size || ntfs_attr_pread(a, 0, (s64)size, buf) == (s64)size)) {
                if (visit(list.items[i].name, size ? buf : "", size, ctx)) {
                    rc = -1;
                    saved = errno ? errno : ECANCELED;
                }
            }
        }
        if (a)
            ntfs_attr_close(a);
        ntfs_inode_close(ni);
    }
    free(buf);
    for (size_t i = 0; i < list.count; ++i)
        free(list.items[i].name);
    free(list.items);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_same_ntfs_inode(const char *a, const char *b) {
    ntfs_volume *v = wt_mount_windows();
    int rc = -1;
    if (!v)
        return -1;
    ntfs_inode *x = wt_open_path(v, a);
    if (x) {
        if (!strcmp(a, b)) {
            rc = le16_to_cpu(x->mrec->link_count) >= 2 ? 0 : -1;
            if (ntfs_inode_close(x))
                rc = -1;
        } else {
            u64 ino = x->mft_no;
            if (!ntfs_inode_close(x)) {
                ntfs_inode *y = wt_open_path(v, b);
                if (y) {
                    rc = (ino == y->mft_no && le16_to_cpu(y->mrec->link_count) >= 2) ? 0 : -1;
                    if (ntfs_inode_close(y))
                        rc = -1;
                }
            }
        }
    }
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}
// 1 when a file has one name, 0 when it has hard links, -1 on error. NTFS counts
// the DOS name of a long one as a link too; this does not.
int wt_single_named_file(const char *path) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0;
    ntfs_inode *x = wt_open_path(v, path);
    if (x) {
        const int names = ntfs_dir_link_cnt(x);
        if (names > 0)
            rc = names == 1;
        else
            saved = errno;
        if (ntfs_inode_close(x) && rc >= 0) {
            saved = errno;
            rc = -1;
        }
    } else
        saved = errno;
    if (wt_umount_windows(v) && rc >= 0) {
        saved = errno;
        rc = -1;
    }
    if (rc < 0)
        errno = saved ? saved : EIO;
    return rc;
}

// Remove dir/name when it is another link of the store file, or with copy a
// separate plain file (the caller compared its bytes); 1 when the name does
// not exist.
int wt_unlink_projection(const char *store, const char *dir, const char *name, int copy) {
    if (wt_readonly() || !store || !dir || !name || !*name || strchr(name, '/') || strchr(name, '\\')) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0;
    ntfs_inode *x = ntfs_pathname_to_inode(v, NULL, store), *d = NULL;
    u64 ino = x ? x->mft_no : (u64)-1;
    if (x && !ntfs_inode_close(x)) {
        d = ntfs_pathname_to_inode(v, NULL, dir);
        u64 ref = d ? ntfs_inode_lookup_by_mbsname(d, name) : (u64)-1;
        if (d)
            ntfs_inode_close(d);
        if (!d && errno == ENOENT)
            rc = 1;
        else if (d && ref == (u64)-1)
            rc = 1;
        else if (d) {
            ntfs_inode *y = ntfs_inode_open(v, ref);
            int same = y && (copy ? y->mft_no != ino && ntfs_dir_link_cnt(y) == 1 &&
                                        !(y->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
                                        !(y->flags & FILE_ATTR_REPARSE_POINT)
                                  : y->mft_no == ino && le16_to_cpu(y->mrec->link_count) >= 2);
            if (y)
                ntfs_inode_close(y);
            if (!same)
                errno = EEXIST;
            else
                rc = delete_repo_entry(v, dir, name);
        }
    }
    saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// A writable working copy may have been changed or removed by the machine.
// Its versioned template must be a separate, unshared ordinary file.
int wt_check_mutable_template(const char *source, const char *working) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1;
    ntfs_inode *x = ntfs_pathname_to_inode(v, NULL, source);
    if (x) {
        u64 ino = x->mft_no;
        /* Official WIMs can single-instance identical amd64/wow64 WinSxS store
         * copies (e.g. PackageManagementDscUtilities.strings.psd1 on 25H2 zh-CN),
         * so link count may exceed 1 as long as the working copy is a separate inode. */
        int valid = !(x->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
                    !(x->flags & FILE_ATTR_REPARSE_POINT) && ntfs_dir_link_cnt(x) >= 1;
        if (!ntfs_inode_close(x) && valid) {
            errno = 0;
            ntfs_inode *y = ntfs_pathname_to_inode(v, NULL, working);
            if (!y)
                rc = errno == ENOENT ? 0 : -1;
            else {
                rc = (y->mft_no != ino && !(y->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
                      !(y->flags & FILE_ATTR_REPARSE_POINT)) ? 0 : -1;
                if (ntfs_inode_close(y))
                    rc = -1;
            }
        }
    }
    if (wt_umount_windows(v))
        rc = -1;
    return rc;
}

// An unpublished disk transaction owns the whole volume. Preserve the hive's
// inode/security/streams and touch only changed pages in its unnamed DATA.
static int wt_replace_checked_file(const char *path, const void *before, size_t old_size,
                                   const void *after, size_t new_size) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    int rc = -1, saved = 0;
    char page[4096];
    if (!i)
        goto done;
    if ((i->flags & FILE_ATTR_REPARSE_POINT) || (i->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    // NTFS counts a separate DOS 8.3 name in the MFT record. It refers to
    // the same directory entry; any second non-DOS name is a real hardlink.
    int names = ntfs_dir_link_cnt(i);
    if (names != 1) {
        if (names > 1)
            errno = EMLINK;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)old_size) {
        errno = ESTALE;
        goto done;
    }
    for (size_t pos = 0; pos < old_size;) {
        size_t n = old_size - pos < sizeof page ? old_size - pos : sizeof page;
        if (ntfs_attr_pread(a, pos, n, page) != (s64)n || memcmp(page, (const char *)before + pos, n)) {
            errno = ESTALE;
            goto done;
        }
        pos += n;
    }
    if (new_size > old_size && ntfs_attr_truncate(a, new_size))
        goto done;
    for (size_t pos = 0; pos < new_size;) {
        size_t n = new_size - pos < sizeof page ? new_size - pos : sizeof page;
        if (pos + n > old_size || memcmp((const char *)before + pos, (const char *)after + pos, n)) {
            if (ntfs_attr_pwrite(a, pos, n, (const char *)after + pos) != (s64)n)
                goto done;
        }
        pos += n;
    }
    if (new_size < old_size && ntfs_attr_truncate(a, new_size))
        goto done;
    rc = 0;
done:
    if (rc)
        saved = errno;
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_catalog_times(const char *path, uint64_t *created, uint64_t *modified) {
    if (!wt_readonly() || !path || !created || !modified) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *vol = wt_mount_windows();
    if (!vol)
        return -1;
    ntfs_inode *f = wt_open_path(vol, path);
    int rc = -1;
    if (f && !(f->flags & FILE_ATTR_REPARSE_POINT) && !(f->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        *created = sle64_to_cpu(f->creation_time);
        *modified = sle64_to_cpu(f->last_data_change_time);
        rc = 0;
    }
    int saved = rc ? errno : 0;
    if (f && ntfs_inode_close(f) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(vol) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_replace_catalog_db(int map, const void *before, size_t old_size, const void *after,
                          size_t new_size) {
    const char *path =
        map ? "/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb.jfm"
            : "/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb";
    if (wt_readonly() || !before || !after || old_size < 8192 || old_size > (256U << 20) ||
        new_size < old_size || new_size > (256U << 20)) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
// An archived ESE log of CatRoot2: edb, 5 to 8 hex digits, .log.
static int catroot2_archived_log(const char *name) {
    size_t n = strlen(name);
    return n >= 12 && n <= 15 && !strncmp(name, "edb", 3) && !strcmp(name + n - 4, ".log") &&
           strspn(name + 3, "0123456789ABCDEFabcdef") == n - 7;
}
// A CatRoot2 file an imported ESE recovery rewrites: either catalog database
// or its flush map, the log, the checkpoint, or an archived log.
int wt_replace_catroot2_file(const char *rel, const void *before, size_t old_size, const void *after,
                             size_t new_size) {
    static const char *const fixed[] = {
        "{127D0A1D-4EF2-11D1-8608-00C04FC295EE}/catdb", "{127D0A1D-4EF2-11D1-8608-00C04FC295EE}/catdb.jfm",
        "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb.jfm",
        "edb.log", "edb.chk"};
    int known = rel && catroot2_archived_log(rel);
    for (size_t i = 0; rel && i < sizeof fixed / sizeof fixed[0]; i++)
        known |= !strcmp(rel, fixed[i]);
    if (wt_readonly() || !known || !before || !after || !old_size || !new_size || old_size > (256U << 20) ||
        new_size > (256U << 20)) {
        errno = EINVAL;
        return -1;
    }
    char path[128];
    snprintf(path, sizeof path, "/Windows/System32/catroot2/%s", rel);
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
// Remove an archived CatRoot2 log (rolling back an imported recovery).
int wt_remove_catroot2_log(const char *name) {
    if (wt_readonly() || !name || !catroot2_archived_log(name)) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = delete_repo_entry(v, "/Windows/System32/catroot2", name), saved = errno;
    if (wt_umount_windows(v))
        rc = -1;
    else
        errno = saved;
    return rc;
}
// The file of a hive wintool reads and writes, by its name or, for a user, by
// the path wt_visit_user_profiles() gives. Fails for any other name.
int wt_hive_path(const char *name, char *path, size_t size) {
    static const char *const config[] = {"COMPONENTS", "SOFTWARE", "SYSTEM", "DRIVERS",
                                         "DEFAULT",    "SAM",      "SECURITY"};
    int n = -1;
    if (name && !strncmp(name, "/Users/", 7))
        n = snprintf(path, size, "%s", name);
    else if (name && !strcmp(name, "SCHEMA"))
        n = snprintf(path, size, "/Windows/System32/SMI/Store/Machine/SCHEMA.DAT");
    else if (name && !strcmp(name, "NTUSER"))
        n = snprintf(path, size, "/Users/Default/NTUSER.DAT"); // the default user profile
    for (size_t i = 0; name && n < 0 && i < sizeof config / sizeof config[0]; i++)
        if (!strcmp(name, config[i]))
            n = snprintf(path, size, "/Windows/System32/config/%s", name);
    if (n >= 0 && (size_t)n < size)
        return 0;
    errno = EINVAL;
    return -1;
}
int wt_replace_hive(const char *name, const void *before, size_t old_size, const void *after,
                    size_t new_size) {
    char path[1100];
    if (wt_hive_path(name, path, sizeof path))
        return -1;
    if (wt_readonly() || !before || !after || old_size < 4096 || new_size < 4096 || old_size > 256U << 20 ||
        new_size > 256U << 20) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
static int pread_exact_fd(int fd, off_t off, void *buf, size_t n) {
    char *p = (char *)buf;
    while (n) {
        ssize_t r = pread(fd, p, n, off);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        p += (size_t)r;
        off += (off_t)r;
        n -= (size_t)r;
    }
    return 0;
}
struct wt_fd_slice_ctx {
    int fd;
    uint64_t off;
};
static int wt_fd_slice_read_cb(void *ctx, uint64_t off, void *dst, size_t n) {
    struct wt_fd_slice_ctx *s = ctx;
    return pread_exact_fd(s->fd, (off_t)(s->off + off), dst, n);
}
int wt_replace_hive_cb(const char *name, wt_read_cb before_cb, void *before_ctx, size_t old_size,
                       wt_read_cb after_cb, void *after_ctx, size_t new_size) {
    char path[1100];
    if (wt_hive_path(name, path, sizeof path))
        return -1;
    if (wt_readonly() || !before_cb || !after_cb || old_size < 4096 || new_size < 4096 || old_size > (256U << 20) ||
        new_size > (256U << 20)) {
        errno = EINVAL;
        return -1;
    }

    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    int rc = -1, saved = 0;
    const size_t chunk = 65536;
    char *disk_buf = malloc(chunk);
    char *before_buf = malloc(chunk);
    char *after_buf = malloc(chunk);
    if (!disk_buf || !before_buf || !after_buf) {
        errno = ENOMEM;
        goto done;
    }
    if (!i)
        goto done;
    if ((i->flags & FILE_ATTR_REPARSE_POINT) || (i->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    int names = ntfs_dir_link_cnt(i);
    if (names != 1) {
        if (names > 1)
            errno = EMLINK;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)old_size) {
        errno = ESTALE;
        goto done;
    }
    for (size_t pos = 0; pos < old_size;) {
        size_t n = old_size - pos < chunk ? old_size - pos : chunk;
        if (before_cb(before_ctx, pos, before_buf, n) ||
            ntfs_attr_pread(a, (s64)pos, (s64)n, disk_buf) != (s64)n ||
            memcmp(disk_buf, before_buf, n)) {
            errno = ESTALE;
            goto done;
        }
        pos += n;
    }
    if (new_size > old_size && ntfs_attr_truncate(a, (s64)new_size))
        goto done;
    for (size_t pos = 0; pos < new_size;) {
        size_t n = new_size - pos < chunk ? new_size - pos : chunk;
        if (after_cb(after_ctx, pos, after_buf, n)) {
            errno = EIO;
            goto done;
        }
        int need_write = 1;
        if (pos + n <= old_size && !before_cb(before_ctx, pos, before_buf, n) &&
            !memcmp(before_buf, after_buf, n)) {
            need_write = 0;
        }
        if (need_write && ntfs_attr_pwrite(a, (s64)pos, (s64)n, after_buf) != (s64)n)
            goto done;
        pos += n;
    }
    if (new_size < old_size && ntfs_attr_truncate(a, (s64)new_size))
        goto done;
    rc = 0;
done:
    if (rc)
        saved = errno;
    free(disk_buf);
    free(before_buf);
    free(after_buf);
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
static int wt_replace_path_checked_cb(const char *path, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                                      int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                                      size_t new_size) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = wt_open_path(v, path);
    ntfs_attr *a = NULL;
    int rc = -1, saved = 0;
    const size_t chunk = 65536;
    char *disk_buf = malloc(chunk);
    char *after_buf = malloc(chunk);
    if (!disk_buf || !after_buf) {
        errno = ENOMEM;
        goto done;
    }
    if (!i)
        goto done;
    if ((i->flags & FILE_ATTR_REPARSE_POINT) || (i->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    int names = ntfs_dir_link_cnt(i);
    if (names != 1) {
        if (names > 1)
            errno = EMLINK;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)old_size) {
        errno = ESTALE;
        goto done;
    }
    for (size_t pos = 0; pos < old_size;) {
        size_t n = old_size - pos < chunk ? old_size - pos : chunk;
        if (ntfs_attr_pread(a, (s64)pos, (s64)n, disk_buf) != (s64)n ||
            verify_cb(verify_ctx, disk_buf, n)) {
            errno = ESTALE;
            goto done;
        }
        pos += n;
    }
    if (verify_done(verify_ctx)) {
        errno = ESTALE;
        goto done;
    }
    if (new_size > old_size && ntfs_attr_truncate(a, (s64)new_size))
        goto done;
    for (size_t pos = 0; pos < new_size;) {
        size_t n = new_size - pos < chunk ? new_size - pos : chunk;
        if (after_cb(after_ctx, pos, after_buf, n)) {
            errno = EIO;
            goto done;
        }
        int need_write = 1;
        if (pos + n <= old_size && ntfs_attr_pread(a, (s64)pos, (s64)n, disk_buf) == (s64)n &&
            !memcmp(disk_buf, after_buf, n)) {
            need_write = 0;
        }
        if (need_write && ntfs_attr_pwrite(a, (s64)pos, (s64)n, after_buf) != (s64)n)
            goto done;
        pos += n;
    }
    if (new_size < old_size && ntfs_attr_truncate(a, (s64)new_size))
        goto done;
    rc = 0;
done:
    if (rc)
        saved = errno;
    free(disk_buf);
    free(after_buf);
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_replace_catalog_db_checked_cb(int map, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                                     int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                                     size_t new_size) {
    const char *path =
        map ? "/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb.jfm"
            : "/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb";
    if (wt_readonly() || !verify_cb || !verify_done || !after_cb || old_size < 8192 || old_size > (256U << 20) ||
        new_size < old_size || new_size > (256U << 20)) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_path_checked_cb(path, old_size, verify_cb, verify_ctx, verify_done, after_cb, after_ctx,
                                      new_size);
}
int wt_replace_hive_checked_cb(const char *name, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                               int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                               size_t new_size) {
    char path[1100];
    if (wt_hive_path(name, path, sizeof path))
        return -1;
    if (wt_readonly() || !verify_cb || !verify_done || !after_cb || old_size < 4096 || new_size < 4096 ||
        old_size > (256U << 20) || new_size > (256U << 20)) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_path_checked_cb(path, old_size, verify_cb, verify_ctx, verify_done, after_cb, after_ctx,
                                      new_size);
}
int wt_verify_ntfs_file_cb(const char *path, wt_read_cb expected_cb, void *expected_ctx, size_t expected_size) {
    if (!path || !expected_cb || expected_size > (1U << 30)) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    int rc = -1, saved = 0;
    const size_t chunk = 65536;
    char *disk_buf = malloc(chunk);
    char *exp_buf = malloc(chunk);
    if (!disk_buf || !exp_buf) {
        errno = ENOMEM;
        goto done;
    }
    if (!i || (i->flags & FILE_ATTR_REPARSE_POINT) || (i->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)expected_size) {
        errno = EIO;
        goto done;
    }
    for (size_t pos = 0; pos < expected_size;) {
        size_t n = expected_size - pos < chunk ? expected_size - pos : chunk;
        if (expected_cb(expected_ctx, pos, exp_buf, n) ||
            ntfs_attr_pread(a, (s64)pos, (s64)n, disk_buf) != (s64)n ||
            memcmp(disk_buf, exp_buf, n)) {
            errno = EIO;
            goto done;
        }
        pos += n;
    }
    rc = 0;
done:
    if (rc)
        saved = errno;
    free(disk_buf);
    free(exp_buf);
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_verify_ntfs_file_range(const char *path, int expected_fd, uint64_t expected_off, size_t expected_size) {
    if (expected_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    struct wt_fd_slice_ctx ctx = {.fd = expected_fd, .off = expected_off};
    return wt_verify_ntfs_file_cb(path, wt_fd_slice_read_cb, &ctx, expected_size);
}
int wt_verify_ntfs_file_mem(const char *path, const void *expected, size_t expected_size) {
    if (!path || (!expected && expected_size) || expected_size > (1U << 30)) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    int rc = -1, saved = 0;
    const size_t chunk = 262144;
    char *disk_buf = expected_size ? malloc(chunk) : NULL;
    if (expected_size && !disk_buf) {
        errno = ENOMEM;
        goto done;
    }
    if (!i) {
        saved = errno ? errno : ENOENT;
        errno = saved;
        goto done;
    }
    if ((i->flags & FILE_ATTR_REPARSE_POINT) || (i->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    a = ntfs_attr_open(i, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)expected_size) {
        errno = EIO;
        goto done;
    }
    const char *exp = (const char *)expected;
    for (size_t pos = 0; pos < expected_size;) {
        size_t n = expected_size - pos < chunk ? expected_size - pos : chunk;
        if (ntfs_attr_pread(a, (s64)pos, (s64)n, disk_buf) != (s64)n ||
            memcmp(disk_buf, exp + pos, n)) {
            errno = EIO;
            goto done;
        }
        pos += n;
    }
    rc = 0;
done:
    if (rc)
        saved = errno;
    free(disk_buf);
    if (a)
        ntfs_attr_close(a);
    if (i && ntfs_inode_close(i) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_replace_wmi(const char *leaf, const void *before, size_t old_size, const void *after,
                   size_t new_size) {
    if (wt_readonly() || !leaf ||
        (strcmp(leaf, "INDEX.BTR") && strcmp(leaf, "OBJECTS.DATA") && strcmp(leaf, "MAPPING1.MAP") &&
         strcmp(leaf, "MAPPING2.MAP") && strcmp(leaf, "MAPPING3.MAP")) ||
        !before || !after || !old_size || !new_size || old_size > 256U << 20 || new_size > 256U << 20) {
        errno = EINVAL;
        return -1;
    }
    char path[96];
    snprintf(path, sizeof path, "/Windows/System32/wbem/Repository/%s", leaf);
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
int wt_replace_wmi_checked_cb(const char *leaf, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                              int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                              size_t new_size) {
    if (wt_readonly() || !leaf ||
        (strcmp(leaf, "INDEX.BTR") && strcmp(leaf, "OBJECTS.DATA") && strcmp(leaf, "MAPPING1.MAP") &&
         strcmp(leaf, "MAPPING2.MAP") && strcmp(leaf, "MAPPING3.MAP")) ||
        !verify_cb || !verify_done || !after_cb || !old_size || !new_size || old_size > 256U << 20 ||
        new_size > 256U << 20) {
        errno = EINVAL;
        return -1;
    }
    char path[96];
    snprintf(path, sizeof path, "/Windows/System32/wbem/Repository/%s", leaf);
    return wt_replace_path_checked_cb(path, old_size, verify_cb, verify_ctx, verify_done, after_cb, after_ctx,
                                      new_size);
}
// A machine-wide Start Menu shortcut or its folder's desktop.ini, below
// ProgramData\Microsoft\Windows\Start Menu\Programs (no "." or ".." segments).
int wt_replace_start_menu(const char *relative, const void *before, size_t old_size, const void *after,
                          size_t new_size) {
    static const char root[] = "/ProgramData/Microsoft/Windows/Start Menu/Programs/";
    if (wt_readonly() || !relative || !before || !after || !old_size || !new_size || old_size > (1U << 20) ||
        new_size > (1U << 20) || strlen(relative) > 512 || relative[0] == '/' || strstr(relative, "//") ||
        strstr(relative, "\\") || !strcmp(relative, ".") || !strncmp(relative, "./", 2) ||
        !strncmp(relative, "../", 3) || strstr(relative, "/./") || strstr(relative, "/../")) {
        errno = EINVAL;
        return -1;
    }
    const char *leaf = strrchr(relative, '/');
    leaf = leaf ? leaf + 1 : relative;
    size_t n = strlen(leaf);
    if (!(n > 4 && !strcasecmp(leaf + n - 4, ".lnk")) && strcasecmp(leaf, "desktop.ini")) {
        errno = EINVAL;
        return -1;
    }
    char path[600];
    snprintf(path, sizeof path, "%s%s", root, relative);
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
int wt_replace_sysprep(const char *stage,const void *before, size_t old_size, const void *after, size_t new_size) {
    if (wt_readonly() || !stage || !before || !after || !old_size || !new_size || old_size > 4U << 20 ||
        new_size > 4U << 20) {
        errno = EINVAL;
        return -1;
    }
    const char *path = !strcmp(stage,"Specialize")?"/Windows/System32/Sysprep/ActionFiles/Specialize.xml":
                       !strcmp(stage,"Generalize")?"/Windows/System32/Sysprep/ActionFiles/Generalize.xml":
                       !strcmp(stage,"Cleanup")?"/Windows/System32/Sysprep/ActionFiles/Cleanup.xml":
                       !strcmp(stage,"Respecialize")?"/Windows/System32/Sysprep/ActionFiles/Respecialize.xml":NULL;
    if(!path){errno=EINVAL;return -1;}
    return wt_replace_checked_file(path,before,old_size,after,new_size);
}
// Setup's implicit answer file for the first boot, %WINDIR%\Panther\unattend.xml.
// AppX provisioning state DISM rewrites: ProgramData\Microsoft\Windows\
// AppxProvisioning.xml and a package family's license in ClipSVC\Install\Apps.
int wt_replace_appx_state(const char *path, const void *before, size_t old_size, const void *after,
                          size_t new_size) {
    static const char apps[] = "/ProgramData/Microsoft/Windows/ClipSVC/Install/Apps/";
    const int license = path && !strncmp(path, apps, sizeof apps - 1) && !strchr(path + sizeof apps - 1, '/') &&
                        strlen(path) > sizeof apps + 3 && !strcmp(path + strlen(path) - 4, ".xml");
    if (wt_readonly() || !path || !before || !after || !old_size || !new_size || old_size > 16U << 20 ||
        new_size > 16U << 20 ||
        (strcmp(path, "/ProgramData/Microsoft/Windows/AppxProvisioning.xml") && !license)) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
// The live copy of a writable component template (the caller compared its bytes).
int wt_replace_working_copy(const char *path, const void *before, size_t old_size, const void *after,
                            size_t new_size) {
    if (wt_readonly() || !path || *path != '/' || strstr(path, "/../") || !before || !after || !old_size ||
        !new_size || old_size > 1U << 30 || new_size > 1U << 30) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file(path, before, old_size, after, new_size);
}
// Replace a hardlinked file (link count > 1) without mutating its shared inode:
// verify the target matches `before`, stage `after` with `security` into a unique
// sibling temporary file in `dir`, read back and verify it, swap the target name
// onto the new inode via relink_name(), and unlink the temporary name.
int wt_replace_hardlinked_file(const char *dir, const char *name, const void *before, size_t old_size,
                               const void *after, size_t new_size, const void *security, size_t security_size) {
    if (wt_readonly() || !dir || dir[0] != '/' || strstr(dir, "/../") || !name || !*name || strlen(name) > 255 ||
        strchr(name, '/') || strchr(name, '\\') || !strcmp(name, ".") || !strcmp(name, "..") || !before || !after ||
        !old_size || !new_size || old_size > (1U << 30) || new_size > (1U << 30) || security_size > 65536 ||
        (security_size && !security)) {
        errno = EINVAL;
        return -1;
    }
    char target_path[1024];
    int path_len = strcmp(dir, "/") == 0 ? snprintf(target_path, sizeof target_path, "/%s", name)
                                         : snprintf(target_path, sizeof target_path, "%s/%s", dir, name);
    if (path_len <= 0 || (size_t)path_len >= sizeof target_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *orig = NULL, *parent = NULL, *tmp_ni = NULL;
    ntfs_attr *a = NULL;
    ntfschar *tmp_u = NULL;
    char tmp_name[64] = {0};
    int tmp_created = 0, relinked = 0, rc = -1, saved = 0;
    u64 new_mft = 0;
    char buf[4096];

    orig = ntfs_pathname_to_inode(v, NULL, target_path);
    if (!orig)
        goto done;
    if ((orig->flags & FILE_ATTR_REPARSE_POINT) || (orig->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        errno = EINVAL;
        goto done;
    }
    if (ntfs_dir_link_cnt(orig) <= 1) {
        errno = EINVAL;
        goto done;
    }
    a = ntfs_attr_open(orig, AT_DATA, AT_UNNAMED, 0);
    if (!a || a->data_size != (s64)old_size) {
        errno = ESTALE;
        goto done;
    }
    for (size_t pos = 0; pos < old_size;) {
        size_t n = old_size - pos < sizeof buf ? old_size - pos : sizeof buf;
        if (ntfs_attr_pread(a, pos, n, buf) != (s64)n || memcmp(buf, (const char *)before + pos, n)) {
            errno = ESTALE;
            goto done;
        }
        pos += n;
    }
    ntfs_attr_close(a);
    a = NULL;
    if (ntfs_inode_close(orig)) {
        orig = NULL;
        goto done;
    }
    orig = NULL;

    parent = projection_dir(v, dir, 0);
    if (!parent)
        goto done;
    int tmp_len = -1;
    for (unsigned attempt = 0; attempt < 1000; ++attempt) {
        snprintf(tmp_name, sizeof tmp_name, ".wt-replace-%08x.tmp", attempt);
        if (ntfs_inode_lookup_by_mbsname(parent, tmp_name) == (u64)-1) {
            if (errno != ENOENT)
                goto done;
            tmp_len = ntfs_mbstoucs(tmp_name, &tmp_u);
            break;
        }
    }
    if (tmp_len <= 0 || tmp_len > 255) {
        errno = tmp_len < 0 ? EEXIST : EINVAL;
        goto done;
    }
    tmp_ni = ntfs_create(parent, parent->security_id, tmp_u, (u8)tmp_len, S_IFREG);
    if (!tmp_ni)
        goto done;
    ntfs_inode_update_mbsname(parent, tmp_name, tmp_ni->mft_no);
    new_mft = tmp_ni->mft_no;
    tmp_created = 1;

    if (security_size) {
        struct SECURITY_CONTEXT ctx = {.vol = v};
        if (ntfs_set_ntfs_acl(&ctx, tmp_ni, security, security_size, 0))
            goto done;
    }
    a = ntfs_attr_open(tmp_ni, AT_DATA, AT_UNNAMED, 0);
    if (!a || ntfs_attr_truncate(a, new_size))
        goto done;
    for (size_t off = 0; off < new_size;) {
        s64 n = ntfs_attr_pwrite(a, off, new_size - off, (const char *)after + off);
        if (n <= 0)
            goto done;
        off += (size_t)n;
    }
    for (size_t off = 0; off < new_size;) {
        size_t n = new_size - off < sizeof buf ? new_size - off : sizeof buf;
        if (ntfs_attr_pread(a, off, n, buf) != (s64)n || memcmp(buf, (const char *)after + off, n)) {
            errno = EIO;
            goto done;
        }
        off += n;
    }
    ntfs_attr_close(a);
    a = NULL;
    if (ntfs_inode_close_in_dir(tmp_ni, parent)) {
        tmp_ni = NULL;
        goto done;
    }
    tmp_ni = NULL;
    if (ntfs_inode_close(parent)) {
        parent = NULL;
        goto done;
    }
    parent = NULL;
    wt_invalidate_name_caches(v);

    int freed = 0;
    if (relink_name(v, target_path, new_mft, &freed))
        goto done;
    relinked = 1;
    if (delete_repo_entry(v, dir, tmp_name))
        goto done;
    tmp_created = 0;
    rc = 0;
done:
    if (rc)
        saved = errno;
    if (a)
        ntfs_attr_close(a);
    if (orig)
        (void)ntfs_inode_close(orig);
    if (tmp_ni && parent)
        (void)ntfs_inode_close_in_dir(tmp_ni, parent);
    else if (tmp_ni)
        (void)ntfs_inode_close(tmp_ni);
    if (parent)
        (void)ntfs_inode_close(parent);
    if (rc && tmp_created && !relinked)
        (void)delete_repo_entry(v, dir, tmp_name);
    free(tmp_u);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}
int wt_replace_unattend(const void *before, size_t old_size, const void *after, size_t new_size) {
    if (wt_readonly() || !before || !after || !old_size || !new_size || old_size > 4U << 20 ||
        new_size > 4U << 20) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file("/Windows/Panther/unattend.xml", before, old_size, after, new_size);
}
// CBS's list of installed manifests with migration rules, WinSxS\migration.xml.
int wt_replace_migration_list(const void *before, size_t old_size, const void *after, size_t new_size) {
    if (wt_readonly() || !before || !after || !old_size || !new_size || old_size > 16U << 20 ||
        new_size > 16U << 20) {
        errno = EINVAL;
        return -1;
    }
    return wt_replace_checked_file("/Windows/WinSxS/migration.xml", before, old_size, after, new_size);
}

// Version-addressed metadata is immutable. Reuse an existing identical blob;
// never truncate or repair an existing manifest or package catalog in place.
int wt_store_metadata(const char *dir, const char *name, const void *data, size_t size,
                      int component_delta, const void *security, size_t security_size) {
    // An empty file only as an AppX package's custom data (DISM
    // /Set-ProvisionedAppxDataFile copies an empty file as it is).
    const int appx_metadata = !strncmp(dir ? dir : "", "/Program Files/WindowsApps/", 27);
    const int large_package_dir = dir && (!strcmp(dir, "/Windows/servicing/MumX") ||
                                          !strncmp(dir, "/Windows/System32/DriverStore/", 30) ||
                                          !strcmp(dir, "/Windows/System32/drivers") ||
                                          !strcmp(dir, "/Windows/System32"));
    if (wt_readonly() || !dir || !name || !*name || strchr(name, '/') || strchr(name, '\\') ||
        (!data && size) || (!size && !component_delta && !appx_metadata) || security_size > 65536 ||
        (security_size && !security) ||
        size > (component_delta     ? ((512U << 20) + 65536)
                : large_package_dir ? (1U << 30)
                                    : (64U << 20))) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *parent = projection_dir(v, dir, component_delta), *file = NULL;
    ntfs_attr *a = NULL;
    ntfschar *u = NULL;
    int rc = -1, saved = 0;
    if (!parent)
        goto done;
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, name);
    int existing = ref != (u64)-1;
    if (existing)
        file = ntfs_inode_open(v, ref);
    else if (errno == ENOENT) {
        int len = ntfs_mbstoucs(name, &u);
        if (len > 0 && len <= 255) {
            file = ntfs_create(parent, parent->security_id, u, (u8)len, S_IFREG);
            if (file)
                ntfs_inode_update_mbsname(parent, name, file->mft_no);
        }
    }
    if (!file || (file->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
        (file->flags & FILE_ATTR_REPARSE_POINT))
        goto done;
    a = ntfs_attr_open(file, AT_DATA, AT_UNNAMED, 0);
    if (!a)
        goto done;
    if (existing) {
        if (a->data_size != (s64)size) {
            errno = EEXIST;
            goto done;
        }
        char buf[4096];
        for (size_t off = 0; off < size;) {
            size_t n = size - off < sizeof buf ? size - off : sizeof buf;
            if (ntfs_attr_pread(a, off, n, buf) != (s64)n || memcmp(buf, (const char *)data + off, n)) {
                errno = EEXIST;
                goto done;
            }
            off += n;
        }
    } else {
        if (security_size) {
            struct SECURITY_CONTEXT ctx = {.vol = v};
            if (ntfs_set_ntfs_acl(&ctx, file, security, security_size, 0))
                goto done;
        }
        if (ntfs_attr_truncate(a, size))
            goto done;
        for (size_t off = 0; off < size;) {
            s64 n = ntfs_attr_pwrite(a, off, size - off, (const char *)data + off);
            if (n <= 0)
                goto done;
            off += n;
        }
    }
    rc = 0;
done:
    if (rc)
        saved = errno;
    if (a)
        ntfs_attr_close(a);
    if (file && ntfs_inode_close_in_dir(file, parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (parent && ntfs_inode_close(parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    free(u);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

int wt_store_metadata_cb_sec(const char *dir, const char *name, wt_read_cb src_cb, void *src_ctx, size_t size,
                             int create_parents, const void *security, size_t security_size) {
    if (wt_readonly() || !dir || !name || !*name || strchr(name, '/') || strchr(name, '\\') ||
        !src_cb || size > (1U << 30) || (security_size && (!security || security_size > 65536))) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *parent = projection_dir(v, dir, create_parents), *file = NULL;
    ntfs_attr *a = NULL;
    ntfschar *u = NULL;
    const size_t chunk = 262144;
    char *buf1 = malloc(chunk), *buf2 = malloc(chunk);
    int rc = -1, saved = 0;
    if (!buf1 || !buf2) {
        errno = ENOMEM;
        goto done;
    }
    if (!parent)
        goto done;
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, name);
    int existing = ref != (u64)-1;
    if (existing)
        file = ntfs_inode_open(v, ref);
    else if (errno == ENOENT) {
        int len = ntfs_mbstoucs(name, &u);
        if (len > 0 && len <= 255) {
            file = ntfs_create(parent, parent->security_id, u, (u8)len, S_IFREG);
            if (file)
                ntfs_inode_update_mbsname(parent, name, file->mft_no);
        }
    }
    if (!file || (file->mrec->flags & MFT_RECORD_IS_DIRECTORY) ||
        (file->flags & FILE_ATTR_REPARSE_POINT))
        goto done;
    a = ntfs_attr_open(file, AT_DATA, AT_UNNAMED, 0);
    if (!a)
        goto done;
    if (existing) {
        if (a->data_size != (s64)size) {
            errno = EEXIST;
            goto done;
        }
        for (size_t off = 0; off < size;) {
            size_t n = size - off < chunk ? size - off : chunk;
            if (src_cb(src_ctx, off, buf1, n) ||
                ntfs_attr_pread(a, (s64)off, (s64)n, buf2) != (s64)n ||
                memcmp(buf1, buf2, n)) {
                errno = EEXIST;
                goto done;
            }
            off += n;
        }
    } else {
        if (security_size) {
            struct SECURITY_CONTEXT ctx = {.vol = v};
            if (ntfs_set_ntfs_acl(&ctx, file, security, security_size, 0))
                goto done;
        }
        if (ntfs_attr_truncate(a, (s64)size))
            goto done;
        for (size_t off = 0; off < size;) {
            size_t n = size - off < chunk ? size - off : chunk;
            if (src_cb(src_ctx, off, buf1, n))
                goto done;
            for (size_t written = 0; written < n;) {
                s64 w = ntfs_attr_pwrite(a, (s64)(off + written), (s64)(n - written), buf1 + written);
                if (w <= 0)
                    goto done;
                written += (size_t)w;
            }
            off += n;
        }
    }
    rc = 0;
done:
    if (rc)
        saved = errno;
    free(buf1);
    free(buf2);
    if (a)
        ntfs_attr_close(a);
    if (file && ntfs_inode_close_in_dir(file, parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (parent && ntfs_inode_close(parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    free(u);
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

int wt_store_metadata_fd(const char *dir, const char *name, int src_fd, uint64_t src_off, size_t size) {
    if (!dir || src_fd < 0 || !size || size > (strcmp(dir, "/Windows/servicing/MumX") ? (64U << 20) : (1U << 30))) {
        errno = EINVAL;
        return -1;
    }
    struct wt_fd_slice_ctx ctx = {.fd = src_fd, .off = src_off};
    return wt_store_metadata_cb_sec(dir, name, wt_fd_slice_read_cb, &ctx, size, 0, NULL, 0);
}

static int ntfs_write_all_fd(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return errno ? errno : EIO;
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int ntfs_split_parent_leaf(const char *path, char *parent_out, size_t parent_sz,
                                  const char **leaf_out) {
    if (!path || path[0] != '/' || !path[1])
        return EINVAL;
    const char *slash = strrchr(path, '/');
    if (!slash || !slash[1])
        return EINVAL;
    size_t plen = (slash == path) ? 1 : (size_t)(slash - path);
    if (plen >= parent_sz)
        return ENAMETOOLONG;
    memcpy(parent_out, path, plen);
    parent_out[plen] = 0;
    *leaf_out = slash + 1;
    return 0;
}

struct ntfs_fs_ls_ctx {
    ntfs_volume *v;
    wt_fs_entry_cb cb;
    void *ctx;
    int err;
};

static int ntfs_fs_ls_visit(void *opaque, const ntfschar *name, const int len, const int name_type,
                            const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    struct ntfs_fs_ls_ctx *c = opaque;
    if (name_type == FILE_NAME_DOS || len <= 0 || len > 255)
        return 0;
    if (MREF(ref) < FILE_first_user)
        return 0;
    char *mbs = NULL;
    if (ntfs_ucstombs(name, len, &mbs, 0) < 0 || !mbs) {
        free(mbs);
        return 0;
    }
    if (!strcmp(mbs, ".") || !strcmp(mbs, "..")) {
        free(mbs);
        return 0;
    }
    int is_dir = (type == NTFS_DT_DIR) ? 1 : 0;
    uint64_t sz = 0, mt = 0;
    uint32_t attributes = 0;
    ntfs_inode *ni = ntfs_inode_open(c->v, ref);
    if (ni) {
        attributes = le32_to_cpu(ni->flags);
        is_dir = (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) ? 1 : 0;
        if (!is_dir && ni->data_size > 0)
            sz = (uint64_t)ni->data_size;
        struct timespec ts = ntfs2timespec(ni->last_data_change_time);
        if (ts.tv_sec > 0)
            mt = (uint64_t)ts.tv_sec;
        ntfs_inode_close(ni);
    }
    int rc = c->cb ? c->cb(mbs, is_dir, sz, mt, attributes, c->ctx) : 0;
    free(mbs);
    if (rc) {
        c->err = errno ? errno : EINTR;
        return -1;
    }
    return 0;
}

int wt_ntfs_fs_ls(const char *path, wt_fs_entry_cb cb, void *ctx) {
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *d = ntfs_pathname_to_inode(v, NULL, (path && *path) ? path : "/");
    int rc = -1, saved = 0;
    if (!d) {
        saved = errno ? errno : ENOENT;
    } else if (!(d->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        saved = ENOTDIR;
    } else {
        struct ntfs_fs_ls_ctx c = {v, cb, ctx, 0};
        s64 pos = 0;
        NVolSetCaseSensitive(v);
        rc = ntfs_readdir(d, &pos, &c, ntfs_fs_ls_visit);
        NVolClearCaseSensitive(v);
        if (rc)
            saved = c.err ? c.err : (errno ? errno : EIO);
    }
    if (d && ntfs_inode_close(d) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

static int wt_ntfs_write_fd_cb(void *ctx, const void *src, size_t n) {
    int out_fd = *(const int *)ctx;
    int werr = ntfs_write_all_fd(out_fd, src, n);
    if (werr) {
        errno = werr;
        return -1;
    }
    return 0;
}

int wt_ntfs_fs_get_cb(const char *path, wt_write_cb cb, void *ctx, uint64_t *bytes_out) {
    if (!path || path[0] != '/' || !cb) {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    uint8_t *buf = NULL;
    int rc = -1, saved = 0;
    uint64_t total = 0;
    if (!ni) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
        saved = EISDIR;
        goto done;
    }
    a = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
    if (!a) {
        saved = errno ? errno : EIO;
        goto done;
    }
    const size_t chunk = 262144;
    buf = malloc(chunk);
    if (!buf) {
        saved = ENOMEM;
        goto done;
    }
    for (s64 off = 0; off < a->data_size;) {
        s64 want = a->data_size - off < (s64)chunk ? a->data_size - off : (s64)chunk;
        s64 got = ntfs_attr_pread(a, off, want, buf);
        if (got <= 0) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (cb(ctx, buf, (size_t)got)) {
            saved = errno ? errno : EIO;
            goto done;
        }
        off += got;
        total += (uint64_t)got;
    }
    rc = 0;
done:
    free(buf);
    if (a)
        ntfs_attr_close(a);
    if (ni && ntfs_inode_close(ni) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && bytes_out)
        *bytes_out = total;
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

int wt_ntfs_fs_get(const char *path, int out_fd, uint64_t *bytes_out) {
    return wt_ntfs_fs_get_cb(path, wt_ntfs_write_fd_cb, &out_fd, bytes_out);
}

int wt_ntfs_fs_pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out) {
    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, path);
    ntfs_attr *a = NULL;
    uint8_t *buf = NULL;
    int rc = -1, saved = 0;
    uint64_t total = 0;
    if (!ni) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
        saved = EISDIR;
        goto done;
    }
    a = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
    if (!a) {
        saved = errno ? errno : EIO;
        goto done;
    }
    if (offset >= (uint64_t)a->data_size || length == 0) {
        rc = 0;
        goto done;
    }
    uint64_t remain = (uint64_t)a->data_size - offset;
    if (length < remain) remain = length;
    const size_t chunk = 262144;
    buf = malloc(chunk);
    if (!buf) {
        saved = ENOMEM;
        goto done;
    }
    s64 off = (s64)offset;
    while (remain > 0) {
        s64 want = remain < (uint64_t)chunk ? (s64)remain : (s64)chunk;
        s64 got = ntfs_attr_pread(a, off, want, buf);
        if (got <= 0) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (wt_ntfs_write_fd_cb(&out_fd, buf, (size_t)got)) {
            saved = errno ? errno : EIO;
            goto done;
        }
        off += got;
        total += (uint64_t)got;
        remain -= (uint64_t)got;
    }
    rc = 0;
done:
    free(buf);
    if (a)
        ntfs_attr_close(a);
    if (ni && ntfs_inode_close(ni) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && bytes_out)
        *bytes_out = total;
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

static int ntfs_check_mutable_regular(const ntfs_inode *file) {
    if (file->mrec->flags & MFT_RECORD_IS_DIRECTORY) return EISDIR;
    if (file->flags & (FILE_ATTR_ENCRYPTED | FILE_ATTR_REPARSE_POINT)) return EOPNOTSUPP;
    return 0;
}

int wt_ntfs_fs_put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char parent_path[2048];
    const char *leaf = NULL;
    int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
    if (err) {
        errno = err;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    ntfs_inode *parent = ntfs_pathname_to_inode(v, NULL, parent_path);
    ntfs_inode *file = NULL;
    ntfs_attr *a = NULL;
    ntfschar *u = NULL;
    uint8_t *buf = NULL;
    int rc = -1, saved = 0, existed = 0;
    uint64_t total = 0;
    if (!parent) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if (!(parent->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        saved = ENOTDIR;
        goto done;
    }
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, leaf);
    if (ref != (u64)-1) {
        if (!overwrite) {
            saved = EEXIST;
            goto done;
        }
        file = ntfs_inode_open(v, ref);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        int mut_err = ntfs_check_mutable_regular(file);
        if (mut_err) {
            saved = mut_err;
            goto done;
        }
        existed = 1;
    } else if (errno == ENOENT) {
        int ulen = ntfs_mbstoucs(leaf, &u);
        if (ulen <= 0 || ulen > 255) {
            saved = EINVAL;
            goto done;
        }
        file = create_inheriting(v, parent, u, (u8)ulen, S_IFREG);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        ntfs_inode_update_mbsname(parent, leaf, file->mft_no);
    } else {
        saved = errno ? errno : EIO;
        goto done;
    }
    a = ntfs_attr_open(file, AT_DATA, AT_UNNAMED, 0);
    if (!a) {
        saved = errno ? errno : EIO;
        goto done;
    }
    if (existed && ntfs_attr_truncate(a, 0)) {
        saved = errno ? errno : EIO;
        goto done;
    }
    const size_t chunk = 262144;
    buf = malloc(chunk);
    if (!buf) {
        saved = ENOMEM;
        goto done;
    }
    for (;;) {
        ssize_t n = read(in_fd, buf, chunk);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (n == 0)
            break;
        size_t off = 0;
        while (off < (size_t)n) {
            s64 w = ntfs_attr_pwrite(a, (s64)total, (s64)((size_t)n - off), buf + off);
            if (w <= 0) {
                saved = errno ? errno : EIO;
                goto done;
            }
            off += (size_t)w;
            total += (uint64_t)w;
        }
    }
    rc = 0;
done:
    free(buf);
    free(u);
    if (a)
        ntfs_attr_close(a);
    if (file && ntfs_inode_close_in_dir(file, parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (parent && ntfs_inode_close(parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (!rc) {
        if (overwritten_out)
            *overwritten_out = existed;
        if (bytes_out)
            *bytes_out = total;
    } else
        errno = saved ? saved : EIO;
    return rc;
}

int wt_ntfs_fs_df(uint64_t *total_out, uint64_t *free_out) {
    ntfs_volume *v = wt_mount_windows();
    if (!v) return -1;
    int rc = ntfs_volume_get_free_space(v);
    int saved = rc ? (errno ? errno : EIO) : 0;
    uint64_t total_bytes = 0, free_bytes = 0;
    if (!rc) {
        total_bytes = (uint64_t)v->nr_clusters * (uint64_t)v->cluster_size;
        free_bytes = (v->free_clusters > 0 ? (uint64_t)v->free_clusters : 0ULL) * (uint64_t)v->cluster_size;
    }
    wt_umount_windows(v);
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    if (total_out) *total_out = total_bytes;
    if (free_out) *free_out = free_bytes;
    return 0;
}

int wt_ntfs_fs_pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char parent_path[2048];
    const char *leaf = NULL;
    int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
    if (err) {
        errno = err;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v) return -1;
    ntfs_inode *parent = ntfs_pathname_to_inode(v, NULL, parent_path);
    ntfs_inode *file = NULL;
    ntfs_attr *a = NULL;
    ntfschar *u = NULL;
    uint8_t *buf = NULL;
    int rc = -1, saved = 0;
    uint64_t total = 0, final_size = 0;
    if (!parent) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if (!(parent->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        saved = ENOTDIR;
        goto done;
    }
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, leaf);
    if (ref != (u64)-1) {
        file = ntfs_inode_open(v, ref);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        int mut_err = ntfs_check_mutable_regular(file);
        if (mut_err) {
            saved = mut_err;
            goto done;
        }
    } else if (errno == ENOENT) {
        int ulen = ntfs_mbstoucs(leaf, &u);
        if (ulen <= 0 || ulen > 255) {
            saved = EINVAL;
            goto done;
        }
        file = create_inheriting(v, parent, u, (u8)ulen, S_IFREG);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        ntfs_inode_update_mbsname(parent, leaf, file->mft_no);
    } else {
        saved = errno ? errno : EIO;
        goto done;
    }
    a = ntfs_attr_open(file, AT_DATA, AT_UNNAMED, 0);
    if (!a) {
        saved = errno ? errno : EIO;
        goto done;
    }
    const size_t chunk = 262144;
    buf = malloc(chunk);
    if (!buf) {
        saved = ENOMEM;
        goto done;
    }
    for (;;) {
        ssize_t n = read(in_fd, buf, chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            saved = errno ? errno : EIO;
            goto done;
        }
        if (n == 0) break;
        size_t off = 0;
        while (off < (size_t)n) {
            s64 w = ntfs_attr_pwrite(a, (s64)(offset + total), (s64)((size_t)n - off), buf + off);
            if (w <= 0) {
                saved = errno ? errno : EIO;
                goto done;
            }
            off += (size_t)w;
            total += (uint64_t)w;
        }
    }
    final_size = a->data_size > 0 ? (uint64_t)a->data_size : 0ULL;
    rc = 0;
done:
    free(buf);
    free(u);
    if (a) ntfs_attr_close(a);
    if (file && ntfs_inode_close_in_dir(file, parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (parent && ntfs_inode_close(parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (!rc) {
        if (bytes_out) *bytes_out = total;
        if (size_out) *size_out = final_size;
    } else {
        errno = saved ? saved : EIO;
    }
    return rc;
}

int wt_ntfs_fs_truncate(const char *path, uint64_t new_size, uint64_t *size_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char parent_path[2048];
    const char *leaf = NULL;
    int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
    if (err) {
        errno = err;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v) return -1;
    ntfs_inode *parent = ntfs_pathname_to_inode(v, NULL, parent_path);
    ntfs_inode *file = NULL;
    ntfs_attr *a = NULL;
    ntfschar *u = NULL;
    int rc = -1, saved = 0;
    uint64_t final_size = 0;
    if (!parent) {
        saved = errno ? errno : ENOENT;
        goto done;
    }
    if (!(parent->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        saved = ENOTDIR;
        goto done;
    }
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, leaf);
    if (ref != (u64)-1) {
        file = ntfs_inode_open(v, ref);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        int mut_err = ntfs_check_mutable_regular(file);
        if (mut_err) {
            saved = mut_err;
            goto done;
        }
    } else if (errno == ENOENT) {
        int ulen = ntfs_mbstoucs(leaf, &u);
        if (ulen <= 0 || ulen > 255) {
            saved = EINVAL;
            goto done;
        }
        file = create_inheriting(v, parent, u, (u8)ulen, S_IFREG);
        if (!file) {
            saved = errno ? errno : EIO;
            goto done;
        }
        ntfs_inode_update_mbsname(parent, leaf, file->mft_no);
    } else {
        saved = errno ? errno : EIO;
        goto done;
    }
    a = ntfs_attr_open(file, AT_DATA, AT_UNNAMED, 0);
    if (!a) {
        saved = errno ? errno : EIO;
        goto done;
    }
    if (ntfs_attr_truncate(a, (s64)new_size)) {
        saved = errno ? errno : EIO;
        goto done;
    }
    final_size = a->data_size > 0 ? (uint64_t)a->data_size : 0ULL;
    rc = 0;
done:
    free(u);
    if (a) ntfs_attr_close(a);
    if (file && ntfs_inode_close_in_dir(file, parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (parent && ntfs_inode_close(parent) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (!rc) {
        if (size_out) *size_out = final_size;
    } else {
        errno = saved ? saved : EIO;
    }
    return rc;
}

int wt_ntfs_fs_mkdir(const char *path, int parents, int *created_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    if (!path[1]) {
        if (parents) {
            if (created_out)
                *created_out = 0;
            return 0;
        }
        errno = EEXIST;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = -1, saved = 0, created = 0;
    if (!parents) {
        char parent_path[2048];
        const char *leaf = NULL;
        int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
        if (err) {
            saved = err;
        } else {
            ntfs_inode *parent = ntfs_pathname_to_inode(v, NULL, parent_path);
            if (!parent) {
                saved = errno ? errno : ENOENT;
            } else if (!(parent->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
                saved = ENOTDIR;
                ntfs_inode_close(parent);
            } else {
                u64 ref = ntfs_inode_lookup_by_mbsname(parent, leaf);
                if (ref != (u64)-1) {
                    saved = EEXIST;
                } else if (errno != ENOENT) {
                    saved = errno ? errno : EIO;
                } else {
                    ntfschar *u = NULL;
                    int ulen = ntfs_mbstoucs(leaf, &u);
                    if (ulen <= 0 || ulen > 255) {
                        saved = EINVAL;
                    } else {
                        ntfs_inode *dir = create_inheriting(v, parent, u, (u8)ulen, S_IFDIR);
                        if (!dir) {
                            saved = errno ? errno : EIO;
                        } else {
                            ntfs_inode_update_mbsname(parent, leaf, dir->mft_no);
                            if (ntfs_inode_close_in_dir(dir, parent))
                                saved = errno ? errno : EIO;
                            else {
                                created = 1;
                                rc = 0;
                            }
                        }
                    }
                    free(u);
                }
                if (ntfs_inode_close(parent) && !rc) {
                    rc = -1;
                    saved = errno ? errno : EIO;
                }
            }
        }
    } else {
        ntfs_inode *cur = ntfs_inode_open(v, FILE_root);
        if (!cur) {
            saved = errno ? errno : EIO;
        } else {
            const char *p = path + 1;
            rc = 0;
            while (*p && !rc) {
                const char *slash = strchr(p, '/');
                size_t len = slash ? (size_t)(slash - p) : strlen(p);
                char part[512];
                if (!len || len >= sizeof part) {
                    saved = len ? ENAMETOOLONG : EINVAL;
                    rc = -1;
                    break;
                }
                memcpy(part, p, len);
                part[len] = 0;
                u64 ref = ntfs_inode_lookup_by_mbsname(cur, part);
                ntfs_inode *next = NULL;
                if (ref != (u64)-1) {
                    next = ntfs_inode_open(v, ref);
                    if (!next) {
                        saved = errno ? errno : EIO;
                        rc = -1;
                        break;
                    }
                    if (!(next->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
                        ntfs_inode_close(next);
                        saved = ENOTDIR;
                        rc = -1;
                        break;
                    }
                    if (ntfs_inode_close(cur)) {
                        ntfs_inode_close(next);
                        saved = errno ? errno : EIO;
                        rc = -1;
                        break;
                    }
                    cur = next;
                } else if (errno == ENOENT) {
                    ntfschar *u = NULL;
                    int ulen = ntfs_mbstoucs(part, &u);
                    if (ulen <= 0 || ulen > 255) {
                        free(u);
                        saved = EINVAL;
                        rc = -1;
                        break;
                    }
                    next = create_inheriting(v, cur, u, (u8)ulen, S_IFDIR);
                    free(u);
                    if (!next) {
                        saved = errno ? errno : EIO;
                        rc = -1;
                        break;
                    }
                    ntfs_inode_update_mbsname(cur, part, next->mft_no);
                    created = 1;
                    if (ntfs_inode_close(cur)) {
                        ntfs_inode_close(next);
                        saved = errno ? errno : EIO;
                        rc = -1;
                        break;
                    }
                    cur = next;
                } else {
                    saved = errno ? errno : EIO;
                    rc = -1;
                    break;
                }
                p = slash ? slash + 1 : p + len;
            }
            if (cur && ntfs_inode_close(cur) && !rc) {
                rc = -1;
                saved = errno ? errno : EIO;
            }
        }
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && created && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (!rc && created_out)
        *created_out = created;
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

struct ntfs_fs_names {
    char **names;
    int *is_dir;
    size_t count, cap;
    int err;
};

static int ntfs_fs_collect_child(void *opaque, const ntfschar *name, const int len, const int name_type,
                                 const s64 pos, const MFT_REF ref, const unsigned type) {
    (void)pos;
    (void)ref;
    struct ntfs_fs_names *l = opaque;
    if (name_type == FILE_NAME_DOS || len <= 0 || len > 255)
        return 0;
    char *mbs = NULL;
    if (ntfs_ucstombs(name, len, &mbs, 0) < 0 || !mbs) {
        free(mbs);
        l->err = EILSEQ;
        return -1;
    }
    if (!strcmp(mbs, ".") || !strcmp(mbs, "..")) {
        free(mbs);
        return 0;
    }
    if (l->count == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 32;
        char **nn = realloc(l->names, ncap * sizeof *nn);
        int *nd = realloc(l->is_dir, ncap * sizeof *nd);
        if (!nn || !nd) {
            if (nn) l->names = nn;
            if (nd) l->is_dir = nd;
            free(mbs);
            l->err = ENOMEM;
            return -1;
        }
        l->names = nn;
        l->is_dir = nd;
        l->cap = ncap;
    }
    l->names[l->count] = mbs;
    l->is_dir[l->count] = (type == NTFS_DT_DIR) ? 1 : 0;
    ++l->count;
    return 0;
}

static int ntfs_fs_delete_entry(ntfs_volume *v, const char *parent_path, const char *leaf) {
    ntfs_inode *parent = ntfs_pathname_to_inode(v, NULL, parent_path);
    if (!parent)
        return -1;
    u64 ref = ntfs_inode_lookup_by_mbsname(parent, leaf);
    ntfs_inode *ni = (ref == (u64)-1) ? NULL : ntfs_inode_open(v, ref);
    ntfschar *u = NULL;
    int ulen = ni ? ntfs_mbstoucs(leaf, &u) : -1;
    if (!ni || ulen <= 0 || ulen > 255) {
        int saved = ni ? EINVAL : (errno ? errno : ENOENT);
        if (ni)
            ntfs_inode_close(ni);
        ntfs_inode_close(parent);
        free(u);
        errno = saved;
        return -1;
    }
    int rc = ntfs_delete(v, NULL, ni, parent, u, (u8)ulen);
    wt_dir_cache_clear();
    free(u);
    return rc;
}

static int ntfs_fs_rm_tree(ntfs_volume *v, const char *path, int depth, uint64_t *removed) {
    if (depth > 64) {
        errno = ELOOP;
        return -1;
    }
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, path);
    if (!ni)
        return -1;
    int is_dir = (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) ? 1 : 0;
    int is_reparse = (ni->flags & FILE_ATTR_REPARSE_POINT) ? 1 : 0;
    if (is_dir && !is_reparse) {
        struct ntfs_fs_names l = {0};
        s64 pos = 0;
        int rc = ntfs_readdir(ni, &pos, &l, ntfs_fs_collect_child);
        int saved = l.err ? l.err : errno;
        if (ntfs_inode_close(ni) && !rc) {
            rc = -1;
            saved = errno;
        }
        for (size_t i = 0; !rc && i < l.count; ++i) {
            char child[4096];
            if (snprintf(child, sizeof child, "%s/%s", path, l.names[i]) >= (int)sizeof child) {
                saved = ENAMETOOLONG;
                rc = -1;
            } else if (l.is_dir[i]) {
                rc = ntfs_fs_rm_tree(v, child, depth + 1, removed);
                if (rc)
                    saved = errno;
            } else {
                rc = ntfs_fs_delete_entry(v, path, l.names[i]);
                if (rc)
                    saved = errno;
                else
                    ++(*removed);
            }
        }
        for (size_t i = 0; i < l.count; ++i)
            free(l.names[i]);
        free(l.names);
        free(l.is_dir);
        if (rc) {
            errno = saved ? saved : EIO;
            return -1;
        }
    } else {
        if (ntfs_inode_close(ni))
            return -1;
    }
    char parent_path[2048];
    const char *leaf = NULL;
    int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
    if (err) {
        errno = err;
        return -1;
    }
    if (ntfs_fs_delete_entry(v, parent_path, leaf))
        return -1;
    ++(*removed);
    return 0;
}

int wt_ntfs_fs_rm(const char *path, int recursive, uint64_t *removed_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    if (!path || path[0] != '/' || !path[1]) {
        errno = EBUSY;
        return -1;
    }
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    uint64_t removed = 0;
    int rc = 0, saved = 0;
    if (recursive) {
        rc = ntfs_fs_rm_tree(v, path, 0, &removed);
        if (rc)
            saved = errno;
    } else {
        char parent_path[2048];
        const char *leaf = NULL;
        int err = ntfs_split_parent_leaf(path, parent_path, sizeof parent_path, &leaf);
        if (err) {
            rc = -1;
            saved = err;
        } else {
            rc = ntfs_fs_delete_entry(v, parent_path, leaf);
            if (rc)
                saved = errno;
            else
                removed = 1;
        }
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (!rc && removed_out)
        *removed_out = removed;
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}

static int ntfs_fs_link_and_unlink(ntfs_volume *v, const char *src_parent_path, const char *src_leaf,
                                   const char *dst_parent_path, const char *dst_leaf) {
    ntfs_inode *src_parent = ntfs_pathname_to_inode(v, NULL, src_parent_path);
    if (!src_parent)
        return -1;
    u64 src_ref = ntfs_inode_lookup_by_mbsname(src_parent, src_leaf);
    if (src_ref == (u64)-1) {
        int saved = errno ? errno : ENOENT;
        ntfs_inode_close(src_parent);
        errno = saved;
        return -1;
    }
    ntfs_inode_close(src_parent);

    ntfs_inode *dst_parent = ntfs_pathname_to_inode(v, NULL, dst_parent_path);
    if (!dst_parent)
        return -1;
    if (!(dst_parent->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
        ntfs_inode_close(dst_parent);
        errno = ENOTDIR;
        return -1;
    }
    u64 existing = ntfs_inode_lookup_by_mbsname(dst_parent, dst_leaf);
    if (existing != (u64)-1) {
        ntfs_inode_close(dst_parent);
        errno = EEXIST;
        return -1;
    }
    ntfs_inode *ni = ntfs_inode_open(v, src_ref);
    ntfschar *du = NULL;
    int dlen = ni ? ntfs_mbstoucs(dst_leaf, &du) : -1;
    if (!ni || dlen <= 0 || dlen > 255) {
        int saved = ni ? EINVAL : (errno ? errno : EIO);
        if (ni)
            ntfs_inode_close(ni);
        ntfs_inode_close(dst_parent);
        free(du);
        errno = saved;
        return -1;
    }
    int rc = ntfs_link(ni, dst_parent, du, (u8)dlen);
    int saved = errno;
    free(du);
    if (!rc)
        ntfs_inode_update_mbsname(dst_parent, dst_leaf, ni->mft_no);
    if (ntfs_inode_close_in_dir(ni, dst_parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (ntfs_inode_close(dst_parent) && !rc) {
        rc = -1;
        saved = errno;
    }
    if (rc) {
        errno = saved ? saved : EIO;
        return -1;
    }
    if (ntfs_fs_delete_entry(v, src_parent_path, src_leaf)) {
        saved = errno;
        (void)ntfs_fs_delete_entry(v, dst_parent_path, dst_leaf);
        errno = saved ? saved : EIO;
        return -1;
    }
    return 0;
}

int wt_ntfs_fs_mv(const char *src, const char *dst) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char sp[2048], dp[2048];
    const char *sl = NULL, *dl = NULL;
    int err = ntfs_split_parent_leaf(src, sp, sizeof sp, &sl);
    if (!err)
        err = ntfs_split_parent_leaf(dst, dp, sizeof dp, &dl);
    if (err) {
        errno = err;
        return -1;
    }
    if (!strcmp(src, dst))
        return 0;
    ntfs_volume *v = wt_mount_windows();
    if (!v)
        return -1;
    int rc = 0, saved = 0;
    if (!strcasecmp(sp, dp) && !strcasecmp(sl, dl)) {
        char tmp_leaf[128];
        snprintf(tmp_leaf, sizeof tmp_leaf, ".wt-mv-%lx-%lx", (unsigned long)getpid(), (unsigned long)time(NULL));
        rc = ntfs_fs_link_and_unlink(v, sp, sl, sp, tmp_leaf);
        if (!rc) {
            rc = ntfs_fs_link_and_unlink(v, sp, tmp_leaf, dp, dl);
            if (rc) {
                saved = errno;
                (void)ntfs_fs_link_and_unlink(v, sp, tmp_leaf, sp, sl);
            }
        } else {
            saved = errno;
        }
    } else {
        rc = ntfs_fs_link_and_unlink(v, sp, sl, dp, dl);
        if (rc)
            saved = errno;
    }
    if (wt_umount_windows(v) && !rc) {
        rc = -1;
        saved = errno ? errno : EIO;
    }
    if (!rc && wt_sync()) {
        rc = -1;
        saved = EIO;
    }
    if (rc)
        errno = saved ? saved : EIO;
    return rc;
}


int wt_ntfs_zero_free(uint64_t *clusters_zeroed, uint64_t *bytes_zeroed, int (*stop)(void)) {
    wt_ntfs_bcache_invalidate();
    if (clusters_zeroed) *clusters_zeroed = 0;
    if (bytes_zeroed) *bytes_zeroed = 0;
    ntfs_volume *v = wt_mount_target();
    if (!v) return -1;
    if (!v->lcnbmp_na || v->cluster_size == 0) {
        (void)wt_umount_windows(v);
        errno = EINVAL;
        return -1;
    }
    const uint64_t csize = (uint64_t)v->cluster_size;
    const uint64_t nr_clusters = (uint64_t)v->nr_clusters;
    const uint64_t bmp_bytes = (nr_clusters + 7) / 8;
    uint8_t *bmp = (uint8_t *)malloc(65536);
    uint8_t *buf = (uint8_t *)malloc((size_t)csize);
    uint8_t *zeros = (uint8_t *)calloc(1, (size_t)csize);
    if (!bmp || !buf || !zeros) {
        free(bmp); free(buf); free(zeros);
        (void)wt_umount_windows(v);
        errno = ENOMEM;
        return -1;
    }
    uint64_t zeroed_c = 0, zeroed_b = 0;
    int rc = 0;
    uint64_t pos = 0;
    while (pos < bmp_bytes && rc == 0) {
        size_t chunk = (size_t)((bmp_bytes - pos > 65536) ? 65536 : (bmp_bytes - pos));
        s64 got = ntfs_attr_pread(v->lcnbmp_na, (s64)pos, (s64)chunk, bmp);
        if (got <= 0) { rc = -1; break; }
        for (s64 i = 0; i < got && rc == 0; ++i) {
            uint8_t b = bmp[i];
            if (b == 0xFF) continue;
            for (int bit = 0; bit < 8; ++bit) {
                if (b & (1u << bit)) continue;
                uint64_t lcn = (pos + (uint64_t)i) * 8u + (uint64_t)bit;
                if (lcn >= nr_clusters) break;
                uint64_t off = lcn * csize;
                if (wt_read(WT_NTFS, off, buf, (size_t)csize) != 0) { rc = -1; break; }
                int nonzero = 0;
                for (uint64_t k = 0; k < csize; ++k) {
                    if (buf[k] != 0) { nonzero = 1; break; }
                }
                if (!nonzero) continue;
                if (stop && stop()) { errno = EINTR; rc = -1; break; }
                if (wt_write(WT_NTFS, off, zeros, (size_t)csize) != 0) { rc = -1; break; }
                zeroed_c++;
                zeroed_b += csize;
            }
        }
        pos += (uint64_t)got;
    }
    free(bmp);
    free(buf);
    free(zeros);
    if (wt_umount_windows(v) && rc == 0) rc = -1;
    if (rc == 0 && wt_sync()) rc = -1;
    wt_ntfs_bcache_invalidate();
    if (clusters_zeroed) *clusters_zeroed = zeroed_c;
    if (bytes_zeroed) *bytes_zeroed = zeroed_b;
    return rc;
}

int wt_ntfs_read_bitmap(uint32_t *cluster_size, uint64_t *nr_clusters,
                        uint8_t **bitmap_out, size_t *bitmap_len_out) {
    if (cluster_size) *cluster_size = 0;
    if (nr_clusters) *nr_clusters = 0;
    if (bitmap_out) *bitmap_out = NULL;
    if (bitmap_len_out) *bitmap_len_out = 0;
    if (!cluster_size || !nr_clusters || !bitmap_out || !bitmap_len_out) {
        errno = EINVAL;
        return -1;
    }
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return -1;
    ntfs_volume *v = ntfs_device_mount(d, NTFS_MNT_RDONLY);
    if (!v) {
        int saved = errno ? errno : EIO;
        ntfs_device_free(d);
        errno = saved;
        return -1;
    }
    int rc = -1;
    int saved = EIO;
    if (v->lcnbmp_na && v->cluster_size > 0 && v->nr_clusters > 0) {
        const uint64_t ncl = (uint64_t)v->nr_clusters;
        const uint64_t bmp_bytes = (ncl + 7u) / 8u;
        if (bmp_bytes > 0 && bmp_bytes <= (64ULL << 20)) {
            uint8_t *buf = (uint8_t *)malloc((size_t)bmp_bytes);
            if (!buf) {
                saved = ENOMEM;
            } else {
                uint64_t pos = 0;
                int ok = 1;
                g_probe_read_fault = 0;
                while (pos < bmp_bytes) {
                    const uint64_t want = (bmp_bytes - pos > 65536u) ? 65536u : (bmp_bytes - pos);
                    errno = 0;
                    s64 got = ntfs_attr_pread(v->lcnbmp_na, (s64)pos, (s64)want, buf + pos);
                    if (g_probe_read_fault || got <= 0) {
                        saved = errno ? errno : EIO;
                        ok = 0;
                        break;
                    }
                    pos += (uint64_t)got;
                }
                if (ok) {
                    *cluster_size = (uint32_t)v->cluster_size;
                    *nr_clusters = ncl;
                    *bitmap_out = buf;
                    *bitmap_len_out = (size_t)bmp_bytes;
                    rc = 0;
                } else {
                    free(buf);
                }
            }
        } else {
            saved = ERANGE;
        }
    } else {
        saved = EINVAL;
    }
    (void)ntfs_umount(v, FALSE);
    if (rc != 0)
        errno = saved;
    return rc;
}
