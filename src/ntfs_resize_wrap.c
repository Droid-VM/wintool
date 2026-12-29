// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * In-process library wrapper around libs/ntfs-3g/ntfsprogs/ntfsresize.c.
 * Redirects ntfs_mount() to wintool's virtual partition device (wt_ntfs_device),
 * traps exit() via siglongjmp so errors never terminate wintool, redirects
 * stdout prose to stderr, and captures used/min size + dirty/hibernated flags.
 */
#include "config.h"
#include "volumes.h"
#include "volume.h"
#include "device.h"
#include "logging.h"

#include <errno.h>
#include <getopt.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern struct ntfs_device *wt_ntfs_device(void);

static sigjmp_buf wt_nr_jmp;
static int wt_nr_active = 0;
static int wt_nr_rc = 0;
static ntfs_volume *wt_nr_vol = NULL;
static int64_t wt_nr_used_bytes = -1;
static int64_t wt_nr_min_bytes = -1;
static int wt_nr_dirty = 0;
static int wt_nr_hibernated = 0;
static char wt_nr_err[512];

static void wt_nr_record_err(const char *msg) {
    if (!msg || !*msg) return;
    if (wt_nr_err[0] != '\0') return;
    size_t len = strlen(msg);
    while (len > 0 && (msg[len - 1] == '\n' || msg[len - 1] == '\r')) len--;
    if (len >= sizeof(wt_nr_err)) len = sizeof(wt_nr_err) - 1;
    memcpy(wt_nr_err, msg, len);
    wt_nr_err[len] = '\0';
}

static __attribute__((noreturn)) void wt_nr_exit(int code) {
    if (wt_nr_active) {
        wt_nr_rc = code;
        siglongjmp(wt_nr_jmp, 1);
    }
    _exit(code);
}

static ntfs_volume *wt_nr_mount(const char *name, unsigned long flags) {
    (void)name;
    struct ntfs_device *dev = wt_ntfs_device();
    if (!dev) {
        errno = ENOMEM;
        return NULL;
    }
    ntfs_volume *v = ntfs_device_mount(dev, flags);
    if (!v) {
        int saved = errno;
        ntfs_device_free(dev);
        if (saved == EPERM) {
            wt_nr_hibernated = 1;
            wt_nr_record_err("NTFS volume is hibernated (fast startup); shut down Windows cleanly first");
        } else if (saved == EOPNOTSUPP) {
            wt_nr_dirty = 1;
            wt_nr_record_err("NTFS journal is unclean; run chkdsk /f in Windows first");
        }
        errno = saved;
        return NULL;
    }
    if (v->flags & VOLUME_IS_DIRTY) {
        wt_nr_dirty = 1;
    }
    wt_nr_vol = v;
    return v;
}

static int wt_nr_umount(ntfs_volume *v, const BOOL force) {
    if (v == wt_nr_vol) wt_nr_vol = NULL;
    return ntfs_umount(v, force);
}

void (*wt_ntfs_resize_progress)(const char *phase, unsigned done) = NULL;
static const char *wt_nr_phase = "check_file_system";

/* What ntfsresize prints tells how far it is. Returns 1 for text that says nothing else. */
static int wt_nr_tell(const char *text) {
    static const struct { const char *text, *phase; } steps[] = {
        {"Checking filesystem consistency", "check_file_system"},
        {"Relocating needed data", "move_files"},
        {"Updating $Bitmap", "write_file_system"},
    };
    float percent = 0;
    if (sscanf(text, "%f percent completed", &percent) == 1) {
        if (wt_ntfs_resize_progress)
            wt_ntfs_resize_progress(wt_nr_phase, percent < 0 ? 0 : percent > 100 ? 10000 : (unsigned)(percent * 100));
        return 1;
    }
    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); i++)
        if (strstr(text, steps[i].text)) {
            wt_nr_phase = steps[i].phase;
            if (wt_ntfs_resize_progress)
                wt_ntfs_resize_progress(wt_nr_phase, 0);
        }
    return 0;
}

static int wt_nr_printf(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (wt_nr_tell(buf)) return n;

    long long bytes = 0;
    if (sscanf(buf, "You might resize at %lld bytes", &bytes) == 1 && bytes > 0) {
        wt_nr_min_bytes = (int64_t)bytes;
    } else if (strstr(buf, "Volume is scheduled for check")) {
        wt_nr_dirty = 1;
        wt_nr_record_err("NTFS volume is dirty (scheduled for chkdsk); run chkdsk /f in Windows first");
    } else if (strstr(buf, "ERROR:") || strstr(buf, "hibernated") || strstr(buf, "New size can't be")) {
        wt_nr_record_err(buf);
    }
    if (n > 0) fputs(buf, stderr);
    return n;
}

static int wt_nr_vprintf(const char *fmt, va_list ap) {
    char buf[1024];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (strstr(buf, "Volume is scheduled for check")) {
        wt_nr_dirty = 1;
        wt_nr_record_err("NTFS volume is dirty (scheduled for chkdsk); run chkdsk /f in Windows first");
    } else if (strstr(buf, "ERROR:") || strstr(buf, "hibernated") || strstr(buf, "New size can't be")) {
        wt_nr_record_err(buf);
    }
    if (n > 0) fputs(buf, stderr);
    return n;
}

static int wt_nr_puts(const char *s) {
    if (!s) return 0;
    if (strstr(s, "Volume is scheduled for check")) {
        wt_nr_dirty = 1;
        wt_nr_record_err("NTFS volume is dirty (scheduled for chkdsk); run chkdsk /f in Windows first");
    } else if (strstr(s, "ERROR:") || strstr(s, "hibernated")) {
        wt_nr_record_err(s);
    }
    fputs(s, stderr);
    fputc('\n', stderr);
    return 0;
}

static int wt_nr_check_mounted(const char *name, unsigned long *flags) {
    (void)name;
    if (flags) *flags = 0;
    return 0;
}

/* Intercept ntfsresize.c's entry point, I/O, mount, and exit calls. */
#define main wt_ntfsresize_main
#define exit(c) wt_nr_exit(c)
#define printf(...) wt_nr_printf(__VA_ARGS__)
#define vprintf(f, a) wt_nr_vprintf(f, a)
#define puts(s) wt_nr_puts(s)
#define putchar(c) fputc((c), stderr)
#define fflush(f) fflush(((f) == stdout) ? stderr : (f))
#define ntfs_mount(p, f) wt_nr_mount(p, f)
#define ntfs_umount(v, f) wt_nr_umount(v, f)
#define ntfs_check_if_mounted(p, f) wt_nr_check_mounted(p, f)

#include "ntfsresize.c"

#undef main
#undef exit
#undef printf
#undef vprintf
#undef puts
#undef putchar
#undef fflush
#undef ntfs_mount
#undef ntfs_umount
#undef ntfs_check_if_mounted

static int wt_nr_invoke(int argc, char **argv) {
    memset(&opt, 0, sizeof(opt));
    max_free_cluster_range = 0;
    optind = 1;
#ifdef __GLIBC__
    optind = 0;
#endif
    wt_nr_rc = 0;
    wt_nr_vol = NULL;
    wt_nr_used_bytes = -1;
    wt_nr_min_bytes = -1;
    wt_nr_dirty = 0;
    wt_nr_hibernated = 0;
    wt_nr_err[0] = '\0';

    fflush(stdout);
    fflush(stderr);
    int saved_out = dup(STDOUT_FILENO);
    int saved_err = dup(STDERR_FILENO);
    if (saved_out >= 0 && saved_err >= 0) {
        dup2(saved_err, STDOUT_FILENO);
    }

    wt_nr_active = 1;
    int rc;
    if (sigsetjmp(wt_nr_jmp, 1) == 0) {
        rc = wt_ntfsresize_main(argc, argv);
    } else {
        rc = wt_nr_rc;
    }
    wt_nr_active = 0;

    fflush(stdout);
    fflush(stderr);
    if (saved_out >= 0) {
        dup2(saved_out, STDOUT_FILENO);
        close(saved_out);
    }
    if (saved_err >= 0) {
        dup2(saved_err, STDERR_FILENO);
        close(saved_err);
    }
    if (wt_nr_vol) {
        if (wt_nr_used_bytes < 0 && wt_nr_vol->nr_clusters > 0 && wt_nr_vol->free_clusters >= 0) {
            int64_t used_clusters = wt_nr_vol->nr_clusters - wt_nr_vol->free_clusters;
            if (used_clusters >= 0) {
                wt_nr_used_bytes = used_clusters * (int64_t)wt_nr_vol->cluster_size;
            }
        }
        ntfs_umount(wt_nr_vol, FALSE);
        wt_nr_vol = NULL;
    }
    return rc;
}

int wt_ntfs_resize_info(int64_t *used_bytes, int64_t *min_bytes,
                        int *is_dirty, int *is_hibernated,
                        char *err, size_t err_cap) {
    char *args[] = {"ntfsresize", "-i", "-P", "wintool:windows", NULL};
    int rc = wt_nr_invoke(4, args);
    /* ntfsresize looks at the dirty flag only, and resizing empties the journal. */
    const int st = wt_ntfs_in_use();
    if (st & WT_NTFS_UNKNOWN) {
        wt_nr_dirty = 1;
        wt_nr_record_err("NTFS state could not be verified safely (read-only probe failed)");
    }
    if (st & WT_NTFS_HIBERNATED)
        wt_nr_hibernated = 1;
    if (st & (WT_NTFS_JOURNAL_OPEN | WT_NTFS_CACHED_LFS2))
        wt_nr_dirty = 1;
    if (used_bytes) *used_bytes = wt_nr_used_bytes;
    if (min_bytes) *min_bytes = wt_nr_min_bytes;
    if (is_dirty) *is_dirty = wt_nr_dirty;
    if (is_hibernated) *is_hibernated = wt_nr_hibernated;
    if (err && err_cap > 0) {
        snprintf(err, err_cap, "%s", wt_nr_err);
    }
    return rc;
}

int wt_ntfs_resize(uint64_t new_bytes, char *err, size_t err_cap) {
    wt_ntfs_bcache_invalidate();
    /* First run read-only --info WITHOUT -f to enforce dirty/hibernation/min-size safety. */
    int64_t used = -1, min_b = -1;
    int dirty = 0, hib = 0;
    char probe_err[512] = {0};
    int prc = wt_ntfs_resize_info(&used, &min_b, &dirty, &hib, probe_err, sizeof(probe_err));
    if (hib) {
        if (err && err_cap > 0)
            snprintf(err, err_cap, "NTFS volume is hibernated (fast startup); shut down Windows cleanly first");
        return -1;
    }
    if (dirty) {
        if (err && err_cap > 0)
            snprintf(err, err_cap, "NTFS volume is dirty or was still in use when Windows stopped; "
                     "shut Windows down fully (or run chkdsk /f in it) before resizing");
        return -1;
    }
    if (prc != 0) {
        if (err && err_cap > 0)
            snprintf(err, err_cap, "%s", probe_err[0] ? probe_err : "ntfsresize pre-check failed");
        return -1;
    }
    if (min_b > 0 && new_bytes < (uint64_t)min_b) {
        if (err && err_cap > 0)
            snprintf(err, err_cap, "target size (%llu bytes) is below minimum NTFS size (%lld bytes)",
                     (unsigned long long)new_bytes, (long long)min_b);
        return -1;
    }

    char size_arg[64];
    snprintf(size_arg, sizeof(size_arg), "%llu", (unsigned long long)new_bytes);
    char *args[] = {"ntfsresize", "-f", "-s", size_arg, "wintool:windows", "-P", NULL};
    int rc = wt_nr_invoke(wt_ntfs_resize_progress ? 5 : 6, args); /* -P: does not count the percent */
    wt_ntfs_bcache_invalidate();
    if (rc != 0 && err && err_cap > 0) {
        snprintf(err, err_cap, "%s", wt_nr_err[0] ? wt_nr_err : "ntfsresize failed");
    }
    return rc;
}
