// User-space NTFS partition view. None of these operations touches a host block device.
#include "volumes.h"
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>
#include <ntfs-3g/volume.h>
#include <ntfs-3g/device.h>
#include <ntfs-3g/cache.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/attrib.h>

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
static s64 part_pread(struct ntfs_device *d, void *p, s64 n, s64 o) {
    (void)d;
    if (n < 0 || o < 0) {
        errno = EINVAL;
        return -1;
    }
    uint64_t size = wt_size(WT_NTFS);
    if ((uint64_t)o >= size)
        return 0;
    if ((uint64_t)n > size - o)
        n = size - o;
    return wt_read(WT_NTFS, o, p, n) ? -1 : n;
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
        *(int *)p = 512;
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
    return wt_sync();
}
static struct ntfs_device_operations ops = {part_open,  part_close,  part_seek, part_read, part_write,
                                            part_pread, part_pwrite, part_sync, part_stat, part_ioctl};
struct ntfs_device *wt_ntfs_device(void) {
    return ntfs_device_alloc("wintool:windows", 0, &ops, NULL);
}
ntfs_volume *wt_mount_target(void) {
    struct ntfs_device *d = wt_ntfs_device();
    if (!d)
        return NULL;
    ntfs_volume *v = ntfs_device_mount(d, wt_readonly() ? NTFS_MNT_RDONLY : 0);
    if (!v) {
        int saved = errno;
        ntfs_device_free(d);
        errno = saved;
    } else
        ntfs_create_lru_caches(v);
    return v;
}
extern int wt_mkntfs(int argc, char **argv);
int wt_format_ntfs(void) {
    char sectors[32], start[32];
    snprintf(sectors, sizeof sectors, "%llu", (unsigned long long)(wt_size(WT_NTFS) / 512));
    snprintf(start, sizeof start, "%llu", (unsigned long long)(wt_start(WT_NTFS) / 512));
    // mkntfs has process-global state. Each job execs a fresh worker, exactly once.
    char *args[] = {"mkntfs",
                    "-Q",
                    "-F",
                    "-q",
                    "-s",
                    "512",
                    "-c",
                    "4096",
                    "-H",
                    "255",
                    "-S",
                    "63",
                    "-p",
                    start,
                    "-L",
                    "Windows",
                    "wintool:windows",
                    sectors,
                    NULL};
    return wt_mkntfs((int)(sizeof(args) / sizeof(args[0])) - 1, args);
}
int wt_get_ntfs_file(const char *name, void **data, size_t *size, size_t limit) {
    int ret = -1;
    ntfs_volume *v = wt_mount_target();
    if (!v)
        return -1;
    ntfs_inode *i = ntfs_pathname_to_inode(v, NULL, name);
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
    if (ntfs_umount(v, FALSE))
        ret = -1;
    return ret;
}
