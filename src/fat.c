#include "volumes.h"
#include "ff.h"
#include "diskio.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static FATFS fs;
DSTATUS disk_initialize(BYTE drive) {
    return drive ? STA_NOINIT : 0;
}
DSTATUS disk_status(BYTE drive) {
    return disk_initialize(drive);
}
/* FatFs sectors are the disk's logical sectors (512, or 4096 on a 4Kn disk);
   it checks the BPB's bytes per sector against GET_SECTOR_SIZE on mount. */
DRESULT disk_read(BYTE drive, BYTE *p, LBA_t sector, UINT n) {
    const uint64_t ss = wt_sector_size();
    return drive || !n                                                ? RES_PARERR
           : wt_read(WT_ESP, (uint64_t)sector * ss, p, (size_t)n * ss) ? RES_ERROR
                                                                       : RES_OK;
}
DRESULT disk_write(BYTE drive, const BYTE *p, LBA_t sector, UINT n) {
    const uint64_t ss = wt_sector_size();
    return drive || !n                                                 ? RES_PARERR
           : wt_write(WT_ESP, (uint64_t)sector * ss, p, (size_t)n * ss) ? RES_ERROR
                                                                        : RES_OK;
}
DRESULT disk_ioctl(BYTE drive, BYTE cmd, void *b) {
    if (drive)
        return RES_PARERR;
    switch (cmd) {
    case CTRL_SYNC:
        return wt_sync() ? RES_ERROR : RES_OK;
    case GET_SECTOR_COUNT:
        *(LBA_t *)b = wt_size(WT_ESP) / wt_sector_size();
        return RES_OK;
    case GET_BLOCK_SIZE:
        *(DWORD *)b = 1;
        return RES_OK;
    case GET_SECTOR_SIZE:
        *(WORD *)b = (WORD)wt_sector_size();
        return RES_OK;
    default:
        return RES_PARERR;
    }
}
int wt_format_esp(void) {
    MKFS_PARM opts = {0};
    opts.fmt = FM_FAT32 | FM_SFD;
    opts.n_fat = 2;
    /* 2 KiB clusters, or one 4 KiB sector: 260 MiB stays FAT32 either way. */
    opts.au_size = wt_sector_size() > 2048 ? wt_sector_size() : 2048;
    BYTE work[16384];
    return f_mkfs("0:", &opts, work, sizeof work);
}
int wt_format_fat(void) {
    MKFS_PARM opts = {0};
    opts.fmt = FM_FAT32 | FM_SFD;
    opts.n_fat = 2;
    opts.au_size = 0;
    BYTE work[16384];
    FRESULT r = f_mkfs("0:", &opts, work, sizeof work);
    if (r == FR_MKFS_ABORTED) {
        opts.fmt = FM_FAT | FM_SFD;
        r = f_mkfs("0:", &opts, work, sizeof work);
    }
    return r;
}
int wt_fat_open(void) {
    return f_mount(&fs, "0:", 1);
}
int wt_fat_close(void) {
    return f_mount(NULL, "0:", 0);
}
int wt_fat_dir(const char *name) {
    FRESULT r = f_mkdir(name);
    return r == FR_EXIST ? 0 : r;
}
static int put_file(const char *name, const void *data, size_t size, BYTE create_mode) {
    FIL file;
    FRESULT r = f_open(&file, name, FA_WRITE | create_mode);
    if (r)
        return r;
    const BYTE *p = data;
    while (size) {
        UINT n = size > 65536 ? 65536 : (UINT)size, w = 0;
        r = f_write(&file, p, n, &w);
        if (r || w != n) {
            if (!r)
                r = FR_DISK_ERR;
            break;
        }
        p += n;
        size -= n;
    }
    FRESULT close = f_close(&file);
    return r ? r : close;
}
int wt_fat_put(const char *name,const void *data,size_t size) {
    return put_file(name,data,size,FA_CREATE_NEW);
}
#include <stdlib.h>
int wt_fat_get(const char *name, void **data, size_t *size, size_t limit) {
    FIL f;
    FRESULT r = f_open(&f, name, FA_READ);
    if (r)
        return r;
    FSIZE_t n = f_size(&f);
    if (n > limit) {
        f_close(&f);
        return FR_INVALID_PARAMETER;
    }
    BYTE *p = malloc(n ? n : 1);
    if (!p) {
        f_close(&f);
        return FR_NOT_ENOUGH_CORE;
    }
    UINT got = 0;
    r = f_read(&f, p, (UINT)n, &got);
    FRESULT closed = f_close(&f);
    if (r || closed || got != n) {
        free(p);
        return r ? r : FR_DISK_ERR;
    }
    *data = p;
    *size = n;
    return 0;
}

// Bring one boot file on an existing ESP up to date (the boot file servicing
// action). Identical files are left untouched; the result is read back.
int wt_fat_sync(const char *name, const void *data, size_t size) {
    if (wt_readonly() || !name || (!data && size) || size > (64U << 20))
        return FR_INVALID_PARAMETER;
    void *old = NULL;
    size_t old_len = 0;
    int rc = wt_fat_get(name, &old, &old_len, 64U << 20);
    if (!rc && old_len == size && (!size || !memcmp(old, data, size))) {
        free(old);
        return 0;
    }
    free(old);
    if (rc && rc != FR_NO_FILE)
        return rc;
    rc = put_file(name, data, size, FA_CREATE_ALWAYS);
    if (rc)
        return rc;
    void *check = NULL;
    size_t check_len = 0;
    rc = wt_fat_get(name, &check, &check_len, 64U << 20);
    if (!rc && (check_len != size || (size && memcmp(check, data, size))))
        rc = FR_DISK_ERR;
    free(check);
    return rc;
}

// Refresh only a declared transport in an existing private disk overlay.
// Refuse to overwrite a third-party boot file. The BCD is never opened for writing.
int wt_fat_refresh_transport(const char *file, const void *previous, size_t old_size, const void *image,
                             size_t size) {
    const char *prefix = "EFI/Microsoft/Boot/";
    char path[300];
    size_t n = file ? strlen(file) : 0;
    if (wt_readonly() || !previous || !image || !old_size || !size || old_size > (16U << 20) ||
        size > (16U << 20) || n < 7 || n > 255 || strncmp(file, "kd", 2) ||
        strcmp(file + n - 4, ".dll") || strspn(file, "abcdefghijklmnopqrstuvwxyz0123456789._-") != n)
        return FR_INVALID_PARAMETER;
    memcpy(path, prefix, strlen(prefix));
    memcpy(path + strlen(prefix), file, n + 1);
    int rc = wt_fat_open();
    if (rc)
        return rc;
    void *bcd = NULL, *old = NULL, *check = NULL;
    size_t bcd_size = 0, old_len = 0, check_len = 0;
    rc = wt_fat_get("EFI/Microsoft/Boot/BCD", &bcd, &bcd_size, 32U << 20);
    if (!rc && (bcd_size < 4096 || memcmp(bcd, "regf", 4)))
        rc = FR_INVALID_OBJECT;
    if (!rc) {
        rc = wt_fat_get(path, &old, &old_len, 16U << 20);
        if (rc == FR_NO_FILE)
            rc = wt_fat_put(path, image, size);
        else if (!rc && !(old_len == size && !memcmp(old, image, size))) {
            if (old_len != old_size || memcmp(old, previous, old_size))
                rc = FR_DENIED;
            else
                rc = put_file(path, image, size, FA_CREATE_ALWAYS);
        }
    }
    if (!rc)
        rc = wt_fat_get(path, &check, &check_len, 16U << 20);
    if (!rc && (check_len != size || memcmp(check, image, size)))
        rc = FR_DISK_ERR;
    free(check);
    check = NULL;
    if (!rc)
        rc = wt_fat_get("EFI/Microsoft/Boot/BCD", &check, &check_len, 32U << 20);
    if (!rc && (check_len != bcd_size || memcmp(check, bcd, bcd_size)))
        rc = FR_DISK_ERR;
    free(bcd);
    free(old);
    free(check);
    int close = wt_fat_close();
    return rc ? rc : close;
}

static int fat_to_errno(FRESULT r) {
    switch (r) {
    case FR_OK: return 0;
    case FR_NO_FILE:
    case FR_NO_PATH: return ENOENT;
    case FR_INVALID_NAME:
    case FR_INVALID_PARAMETER: return EINVAL;
    case FR_DENIED: return EACCES;
    case FR_EXIST: return EEXIST;
    case FR_WRITE_PROTECTED: return EROFS;
    case FR_NOT_ENOUGH_CORE: return ENOMEM;
    case FR_TOO_MANY_OPEN_FILES: return EMFILE;
    default: return EIO;
    }
}

#if FF_FS_NORTC
#error "libs/fatfs has an old patch: git -C libs/fatfs checkout source/ffconf.h"
#endif

DWORD get_fattime(void) {
    time_t now = time(NULL);
    struct tm tm;
    if (!localtime_r(&now, &tm) || tm.tm_year < 80 || tm.tm_year > 207)
        return (DWORD)(1u << 21 | 1u << 16); /* 1980-01-01 */
    return (DWORD)(tm.tm_year - 80) << 25 | (DWORD)(tm.tm_mon + 1) << 21 | (DWORD)tm.tm_mday << 16
        | (DWORD)tm.tm_hour << 11 | (DWORD)tm.tm_min << 5 | (DWORD)(tm.tm_sec > 59 ? 59 : tm.tm_sec) >> 1;
}

static uint64_t fat_mtime_epoch(WORD fdate, WORD ftime) {
    if (!fdate)
        return 0;
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = ((fdate >> 9) & 0x7f) + 80;
    tm.tm_mon = ((fdate >> 5) & 0x0f) - 1;
    tm.tm_mday = fdate & 0x1f;
    tm.tm_hour = (ftime >> 11) & 0x1f;
    tm.tm_min = (ftime >> 5) & 0x3f;
    tm.tm_sec = (ftime & 0x1f) * 2;
    /* FAT keeps local time; get_fattime() below writes it. */
    tm.tm_isdst = -1;
    time_t t = mktime(&tm);
    return t > 0 ? (uint64_t)t : 0;
}

static int fat_make_path(const char *path, char *out, size_t out_sz) {
    if (!path || !*path || !strcmp(path, "/")) {
        if (out_sz < 4)
            return ENAMETOOLONG;
        strcpy(out, "0:/");
        return 0;
    }
    const char *p = path;
    while (*p == '/')
        ++p;
    if (snprintf(out, out_sz, "0:/%s", p) >= (int)out_sz)
        return ENAMETOOLONG;
    return 0;
}

static int write_all_fd(int fd, const void *buf, size_t n) {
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

int wt_fat_fs_ls(const char *path, wt_fs_entry_cb cb, void *ctx) {
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    DIR dir;
    r = f_opendir(&dir, fp);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    int rc = 0;
    for (;;) {
        r = f_readdir(&dir, &fi);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
            break;
        }
        if (!fi.fname[0])
            break;
        if (!strcmp(fi.fname, ".") || !strcmp(fi.fname, ".."))
            continue;
        if (fi.fattrib & 0x08) /* AM_VOL (volume label) */
            continue;
        int is_dir = (fi.fattrib & AM_DIR) ? 1 : 0;
        uint64_t sz = is_dir ? 0 : (uint64_t)fi.fsize;
        uint64_t mt = fat_mtime_epoch(fi.fdate, fi.ftime);
        if (cb && cb(fi.fname, is_dir, sz, mt, fi.fattrib, ctx)) {
            err = errno ? errno : EINTR;
            rc = -1;
            break;
        }
    }
    f_closedir(&dir);
    wt_fat_close();
    if (rc)
        errno = err ? err : EIO;
    return rc;
}

int wt_fat_fs_get(const char *path, int out_fd, uint64_t *bytes_out) {
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    r = f_stat(fp, &fi);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    if (fi.fattrib & AM_DIR) {
        wt_fat_close();
        errno = EISDIR;
        return -1;
    }
    FIL f;
    r = f_open(&f, fp, FA_READ);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    BYTE *buf = malloc(65536);
    if (!buf) {
        f_close(&f);
        wt_fat_close();
        errno = ENOMEM;
        return -1;
    }
    uint64_t total = 0;
    int rc = 0;
    for (;;) {
        UINT got = 0;
        r = f_read(&f, buf, 65536, &got);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
            break;
        }
        if (!got)
            break;
        err = write_all_fd(out_fd, buf, got);
        if (err) {
            rc = -1;
            break;
        }
        total += got;
    }
    free(buf);
    FRESULT cr = f_close(&f);
    wt_fat_close();
    if (!rc && cr) {
        err = fat_to_errno(cr);
        rc = -1;
    }
    if (!rc && bytes_out)
        *bytes_out = total;
    if (rc)
        errno = err ? err : EIO;
    return rc;
}

int wt_fat_fs_pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out) {
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    r = f_stat(fp, &fi);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    if (fi.fattrib & AM_DIR) {
        wt_fat_close();
        errno = EISDIR;
        return -1;
    }
    if (offset >= (uint64_t)fi.fsize || length == 0) {
        wt_fat_close();
        if (bytes_out) *bytes_out = 0;
        return 0;
    }
    uint64_t remain = (uint64_t)fi.fsize - offset;
    if (length < remain) remain = length;
    FIL f;
    r = f_open(&f, fp, FA_READ);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    r = f_lseek(&f, (FSIZE_t)offset);
    if (r) {
        f_close(&f);
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    BYTE *buf = malloc(65536);
    if (!buf) {
        f_close(&f);
        wt_fat_close();
        errno = ENOMEM;
        return -1;
    }
    uint64_t total = 0;
    int rc = 0;
    while (remain > 0) {
        UINT want = remain < 65536u ? (UINT)remain : 65536u;
        UINT got = 0;
        r = f_read(&f, buf, want, &got);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
            break;
        }
        if (got == 0) break;
        size_t off = 0;
        while (off < got) {
            ssize_t w = write(out_fd, buf + off, got - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                err = errno;
                rc = -1;
                break;
            }
            off += (size_t)w;
        }
        if (rc) break;
        total += got;
        remain -= got;
    }
    free(buf);
    f_close(&f);
    wt_fat_close();
    if (!rc && bytes_out) *bytes_out = total;
    if (rc) errno = err ? err : EIO;
    return rc;
}

int wt_fat_fs_put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    int existed = 0;
    FILINFO fi;
    r = f_stat(fp, &fi);
    if (r == FR_OK) {
        if (fi.fattrib & AM_DIR) {
            wt_fat_close();
            errno = EISDIR;
            return -1;
        }
        if (!overwrite) {
            wt_fat_close();
            errno = EEXIST;
            return -1;
        }
        existed = 1;
    } else if (r != FR_NO_FILE) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    FIL f;
    r = f_open(&f, fp, FA_WRITE | (overwrite ? FA_CREATE_ALWAYS : FA_CREATE_NEW));
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    BYTE *buf = malloc(65536);
    if (!buf) {
        f_close(&f);
        wt_fat_close();
        errno = ENOMEM;
        return -1;
    }
    uint64_t total = 0;
    int rc = 0;
    for (;;) {
        ssize_t n = read(in_fd, buf, 65536);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            err = errno ? errno : EIO;
            rc = -1;
            break;
        }
        if (n == 0)
            break;
        UINT written = 0;
        r = f_write(&f, buf, (UINT)n, &written);
        if (r || written != (UINT)n) {
            err = r ? fat_to_errno(r) : ENOSPC;
            rc = -1;
            break;
        }
        total += (uint64_t)written;
    }
    free(buf);
    FRESULT cr = f_close(&f);
    FRESULT ur = wt_fat_close();
    if (!rc && cr) {
        err = fat_to_errno(cr);
        rc = -1;
    }
    if (!rc && ur) {
        err = fat_to_errno(ur);
        rc = -1;
    }
    if (!rc && wt_sync()) {
        err = EIO;
        rc = -1;
    }
    if (!rc) {
        if (overwritten_out)
            *overwritten_out = existed;
        if (bytes_out)
            *bytes_out = total;
    } else
        errno = err ? err : EIO;
    return rc;
}

int wt_fat_fs_df(uint64_t *total_out, uint64_t *free_out) {
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    DWORD free_clust = 0;
    FATFS *fs = NULL;
    r = f_getfree("0:", &free_clust, &fs);
    int err = r ? fat_to_errno(r) : 0;
    uint64_t total_bytes = 0, free_bytes = 0;
    if (!r && fs && fs->n_fatent >= 2) {
        uint64_t clust_bytes = (uint64_t)fs->csize * wt_sector_size();
        total_bytes = (uint64_t)(fs->n_fatent - 2) * clust_bytes;
        free_bytes = (uint64_t)free_clust * clust_bytes;
    }
    wt_fat_close();
    if (r) {
        errno = err ? err : EIO;
        return -1;
    }
    if (total_out) *total_out = total_bytes;
    if (free_out) *free_out = free_bytes;
    return 0;
}

static int fat_zero_extend(FIL *f, uint64_t target_size) {
    uint64_t cur = (uint64_t)f_size(f);
    if (target_size <= cur) return 0;
    FRESULT r = f_lseek(f, (FSIZE_t)cur);
    if (r) return fat_to_errno(r);
    static const BYTE zeros[16384] = {0};
    while (cur < target_size) {
        uint64_t rem = target_size - cur;
        UINT chunk = (UINT)(rem > sizeof(zeros) ? sizeof(zeros) : rem);
        UINT written = 0;
        r = f_write(f, zeros, chunk, &written);
        if (r || written != chunk) return r ? fat_to_errno(r) : ENOSPC;
        cur += written;
    }
    return 0;
}

int wt_fat_fs_pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    r = f_stat(fp, &fi);
    if (r == FR_OK && (fi.fattrib & AM_DIR)) {
        wt_fat_close();
        errno = EISDIR;
        return -1;
    }
    FIL f;
    r = f_open(&f, fp, FA_READ | FA_WRITE | FA_OPEN_ALWAYS);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    int rc = 0;
    err = fat_zero_extend(&f, offset);
    if (err) {
        rc = -1;
    } else {
        r = f_lseek(&f, (FSIZE_t)offset);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
        }
    }
    BYTE *buf = rc ? NULL : malloc(65536);
    if (!rc && !buf) {
        err = ENOMEM;
        rc = -1;
    }
    uint64_t total = 0;
    while (!rc) {
        ssize_t n = read(in_fd, buf, 65536);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            err = errno ? errno : EIO;
            rc = -1;
            break;
        }
        if (n == 0) break;
        UINT written = 0;
        r = f_write(&f, buf, (UINT)n, &written);
        if (r || written != (UINT)n) {
            err = r ? fat_to_errno(r) : ENOSPC;
            rc = -1;
            break;
        }
        total += (uint64_t)written;
    }
    uint64_t final_size = rc ? 0 : (uint64_t)f_size(&f);
    free(buf);
    FRESULT cr = f_close(&f);
    FRESULT ur = wt_fat_close();
    if (!rc && cr) { err = fat_to_errno(cr); rc = -1; }
    if (!rc && ur) { err = fat_to_errno(ur); rc = -1; }
    if (!rc && wt_sync()) { err = EIO; rc = -1; }
    if (!rc) {
        if (bytes_out) *bytes_out = total;
        if (size_out) *size_out = final_size;
    } else {
        errno = err ? err : EIO;
    }
    return rc;
}

int wt_fat_fs_truncate(const char *path, uint64_t new_size, uint64_t *size_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    r = f_stat(fp, &fi);
    if (r == FR_OK && (fi.fattrib & AM_DIR)) {
        wt_fat_close();
        errno = EISDIR;
        return -1;
    }
    FIL f;
    r = f_open(&f, fp, FA_READ | FA_WRITE | FA_OPEN_ALWAYS);
    if (r) {
        wt_fat_close();
        errno = fat_to_errno(r);
        return -1;
    }
    int rc = 0;
    uint64_t cur = (uint64_t)f_size(&f);
    if (new_size < cur) {
        r = f_lseek(&f, (FSIZE_t)new_size);
        if (!r) r = f_truncate(&f);
        if (r) { err = fat_to_errno(r); rc = -1; }
    } else if (new_size > cur) {
        err = fat_zero_extend(&f, new_size);
        if (err) rc = -1;
    }
    uint64_t final_size = rc ? 0 : (uint64_t)f_size(&f);
    FRESULT cr = f_close(&f);
    FRESULT ur = wt_fat_close();
    if (!rc && cr) { err = fat_to_errno(cr); rc = -1; }
    if (!rc && ur) { err = fat_to_errno(ur); rc = -1; }
    if (!rc && wt_sync()) { err = EIO; rc = -1; }
    if (!rc) {
        if (size_out) *size_out = final_size;
    } else {
        errno = err ? err : EIO;
    }
    return rc;
}

int wt_fat_fs_mkdir(const char *path, int parents, int *created_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    if (!path || !*path || !strcmp(path, "/")) {
        errno = parents ? 0 : EEXIST;
        if (parents) {
            if (created_out)
                *created_out = 0;
            return 0;
        }
        return -1;
    }
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    int created = 0;
    int rc = 0;
    if (!parents) {
        r = f_mkdir(fp);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
        } else
            created = 1;
    } else {
        char cur[1024];
        size_t len = strlen(fp);
        memcpy(cur, fp, len + 1);
        for (char *p = cur + 3; *p; ++p) {
            if (*p != '/')
                continue;
            *p = 0;
            FILINFO fi;
            FRESULT sr = f_stat(cur, &fi);
            if (sr == FR_OK) {
                if (!(fi.fattrib & AM_DIR)) {
                    err = ENOTDIR;
                    rc = -1;
                    break;
                }
            } else if (sr == FR_NO_FILE || sr == FR_NO_PATH) {
                r = f_mkdir(cur);
                if (r) {
                    err = fat_to_errno(r);
                    rc = -1;
                    break;
                }
                created = 1;
            } else {
                err = fat_to_errno(sr);
                rc = -1;
                break;
            }
            *p = '/';
        }
        if (!rc) {
            FILINFO fi;
            FRESULT sr = f_stat(cur, &fi);
            if (sr == FR_OK) {
                if (!(fi.fattrib & AM_DIR)) {
                    err = ENOTDIR;
                    rc = -1;
                }
            } else if (sr == FR_NO_FILE || sr == FR_NO_PATH) {
                r = f_mkdir(cur);
                if (r) {
                    err = fat_to_errno(r);
                    rc = -1;
                } else
                    created = 1;
            } else {
                err = fat_to_errno(sr);
                rc = -1;
            }
        }
    }
    FRESULT ur = wt_fat_close();
    if (!rc && ur) {
        err = fat_to_errno(ur);
        rc = -1;
    }
    if (!rc && created && wt_sync()) {
        err = EIO;
        rc = -1;
    }
    if (!rc && created_out)
        *created_out = created;
    if (rc)
        errno = err ? err : EIO;
    return rc;
}

static int fat_rm_recursive(const char *fp, int depth, uint64_t *removed, int *err_out) {
    if (depth > 64) {
        *err_out = ELOOP;
        return -1;
    }
    FILINFO fi;
    FRESULT r = f_stat(fp, &fi);
    if (r) {
        *err_out = fat_to_errno(r);
        return -1;
    }
    if (fi.fattrib & AM_DIR) {
        DIR dir;
        r = f_opendir(&dir, fp);
        if (r) {
            *err_out = fat_to_errno(r);
            return -1;
        }
        char **names = NULL;
        size_t count = 0, cap = 0;
        int rc = 0;
        for (;;) {
            FILINFO child;
            r = f_readdir(&dir, &child);
            if (r) {
                *err_out = fat_to_errno(r);
                rc = -1;
                break;
            }
            if (!child.fname[0])
                break;
            if (!strcmp(child.fname, ".") || !strcmp(child.fname, ".."))
                continue;
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 32;
                char **nn = realloc(names, ncap * sizeof *nn);
                if (!nn) {
                    *err_out = ENOMEM;
                    rc = -1;
                    break;
                }
                names = nn;
                cap = ncap;
            }
            names[count] = strdup(child.fname);
            if (!names[count]) {
                *err_out = ENOMEM;
                rc = -1;
                break;
            }
            ++count;
        }
        f_closedir(&dir);
        for (size_t i = 0; !rc && i < count; ++i) {
            char sub[1024];
            if (snprintf(sub, sizeof sub, "%s/%s", fp, names[i]) >= (int)sizeof sub) {
                *err_out = ENAMETOOLONG;
                rc = -1;
            } else {
                rc = fat_rm_recursive(sub, depth + 1, removed, err_out);
            }
        }
        for (size_t i = 0; i < count; ++i)
            free(names[i]);
        free(names);
        if (rc)
            return -1;
    }
#if FF_USE_CHMOD
    if (fi.fattrib & AM_RDO)
        (void)f_chmod(fp, 0, AM_RDO);
#endif
    r = f_unlink(fp);
    if (r) {
        *err_out = fat_to_errno(r);
        return -1;
    }
    ++(*removed);
    return 0;
}

int wt_fat_fs_rm(const char *path, int recursive, uint64_t *removed_out) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    if (!path || !*path || !strcmp(path, "/")) {
        errno = EBUSY;
        return -1;
    }
    char fp[1024];
    int err = fat_make_path(path, fp, sizeof fp);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    uint64_t removed = 0;
    int rc = 0;
    if (recursive) {
        rc = fat_rm_recursive(fp, 0, &removed, &err);
    } else {
        FILINFO fi;
        r = f_stat(fp, &fi);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
        } else {
#if FF_USE_CHMOD
            if (fi.fattrib & AM_RDO)
                (void)f_chmod(fp, 0, AM_RDO);
#endif
            r = f_unlink(fp);
            if (r) {
                err = (r == FR_DENIED && (fi.fattrib & AM_DIR)) ? ENOTEMPTY : fat_to_errno(r);
                rc = -1;
            } else
                removed = 1;
        }
    }
    FRESULT ur = wt_fat_close();
    if (!rc && ur) {
        err = fat_to_errno(ur);
        rc = -1;
    }
    if (!rc && wt_sync()) {
        err = EIO;
        rc = -1;
    }
    if (!rc && removed_out)
        *removed_out = removed;
    if (rc)
        errno = err ? err : EIO;
    return rc;
}

int wt_fat_fs_mv(const char *src, const char *dst) {
    if (wt_readonly()) {
        errno = EROFS;
        return -1;
    }
    if (!src || !*src || !strcmp(src, "/") || !dst || !*dst || !strcmp(dst, "/")) {
        errno = EINVAL;
        return -1;
    }
    char fs_src[1024], fs_dst[1024];
    int err = fat_make_path(src, fs_src, sizeof fs_src);
    if (!err)
        err = fat_make_path(dst, fs_dst, sizeof fs_dst);
    if (err) {
        errno = err;
        return -1;
    }
    FRESULT r = wt_fat_open();
    if (r) {
        errno = fat_to_errno(r);
        return -1;
    }
    FILINFO fi;
    int rc = 0;
    r = f_stat(fs_src, &fi);
    if (r) {
        err = fat_to_errno(r);
        rc = -1;
    } else {
        r = f_rename(fs_src, fs_dst);
        if (r) {
            err = fat_to_errno(r);
            rc = -1;
        }
    }
    FRESULT ur = wt_fat_close();
    if (!rc && ur) {
        err = fat_to_errno(ur);
        rc = -1;
    }
    if (!rc && wt_sync()) {
        err = EIO;
        rc = -1;
    }
    if (rc)
        errno = err ? err : EIO;
    return rc;
}
