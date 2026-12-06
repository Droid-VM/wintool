#include "volumes.h"
#include "ff.h"
#include "diskio.h"
#include <string.h>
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
