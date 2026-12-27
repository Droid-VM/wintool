/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared by the format readers; not for users of the library. */
#ifndef WVD_INT_H
#define WVD_INT_H

#include <string.h>
#include "wvd.h"

/* Supplied by the platform (plat_user.c, plat_km.c). Memory is zeroed. */
void *wvd_alloc(size_t size);
void wvd_free(void *p);
void wvd_random(void *buf, size_t len);          /* for GUIDs */
/* Returns what fn does, or WVD_ENOMEM without calling it. The writers of fs/ need more stack than a thread of a kernel may have left. */
int wvd_on_large_stack(int (*fn)(void *arg), void *arg);

#define WVD_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define WVD_MIN(a, b) ((a) < (b) ? (a) : (b))
#define WVD_MAX(a, b) ((a) > (b) ? (a) : (b))
/* Fuzzing has to get past the checksums, as an image made to attack us would. */
#ifdef WVD_TESTING
extern bool wvd_ignore_checksums;
#define WVD_SUM_OK(ok) ((ok) || wvd_ignore_checksums)
#else
#define WVD_SUM_OK(ok) (ok)
#endif
#define WVD_MAX_DEPTH 16u

typedef enum wvd_map_type {
    WVD_MAP_NONE,                       /* not in this image: the parent, or zeros */
    WVD_MAP_ZERO,
    WVD_MAP_DATA,
    WVD_MAP_INDIRECT,
} wvd_map_type;

typedef struct wvd_map_result {
    wvd_map_type type;
    uint64_t length;                    /* in: wanted, out: 1 .. wanted */
    uint64_t offset;                    /* DATA: in the image file */
} wvd_map_result;

typedef struct wvd_format {
    const char *name;
    bool (*probe)(wvd_source *src);     /* NULL: never detected */
    int (*open)(wvd_image *img);        /* on failure close is still called */
    void (*close)(wvd_image *img);
    int (*map)(wvd_image *img, uint64_t offset, wvd_map_result *m);
    int (*read)(wvd_image *img, uint64_t offset, void *buf, size_t len);     /* INDIRECT ranges */
    /* Write the first *len bytes or fewer, and say how many. Only for images opened writable. */
    int (*write)(wvd_image *img, uint64_t offset, const void *buf, size_t *len);
    int (*flush)(wvd_image *img);       /* NULL: flushing the file is enough */
    /* As map, for wvd_map_write: DATA only when write would do no more than write there */
    int (*in_place)(wvd_image *img, uint64_t offset, wvd_map_result *m);
} wvd_format;

struct wvd_image {
    const wvd_format *fmt;
    wvd_source *src;
    void *priv;
    uint64_t size;
    uint32_t sector_size;
    uint32_t physical_sector_size;
    uint32_t block_size;
    bool dirty;
    bool writable;                      /* set before open is called, which may refuse */

    char *parent_path;                  /* from wvd_alloc; NULL: no parent */
    char parent_format[16];             /* empty: detect */
    uint8_t id[16], parent_id[16];      /* what the child must name; zeros in parent_id: nothing to check */
    wvd_image *parent;
    bool owns_source;
    bool keep_id;                       /* wintool: writing leaves the ID that a child asks for */
};

extern const wvd_format wvd_format_raw;
extern const wvd_format wvd_format_vhd;
extern const wvd_format wvd_format_vhdx;
extern const wvd_format wvd_format_qcow2;
/* wintool: the last write to a VHDX, which has this ID from then on */
int wvd_vhdx_become(wvd_image *img, const uint8_t *id);

/* For wvd_create; buf: 64 KiB of zeros */
int wvd_vhdx_create(wvd_source *src, uint64_t size, uint32_t sector_size, uint8_t *buf);

/* Read [offset, offset + len), WVD_ECORRUPT when it is not inside the file: for metadata. */
int wvd_src_read(wvd_source *src, uint64_t offset, void *buf, size_t len);
int wvd_src_write(wvd_source *src, uint64_t offset, const void *buf, size_t len);
int wvd_src_grow(wvd_source *src, uint64_t size);
bool wvd_ascii_equal(const char *a, const char *b);
/*
 * Set parent_path from n UTF-16 units of a Windows path, big-endian or not. Only a relative path is kept as it is; of
 * others the last part, as the parent may have been moved along with the child. The parent is known by its ID.
 */
int wvd_set_parent_path(wvd_image *img, const uint8_t *units, uint32_t n, bool big_endian, bool relative);
/* CRC-32C as in VHDX. Start with 0 and chain calls. */
uint32_t wvd_crc32c(uint32_t crc, const void *data, size_t len);

/*
 * Recently used pieces of an on-disk table, so that tables of any size work in fixed memory.
 * read fetches unit bytes at an offset that is a multiple of unit.
 */
#define WVD_CACHE_SLOTS 16u
typedef struct wvd_cache {
    int (*read)(wvd_image *img, uint64_t offset, void *buf, size_t len);
    wvd_image *img;
    uint8_t *data;
    uint32_t unit;
    uint32_t clock;
    struct { uint64_t offset; uint32_t used; } slot[WVD_CACHE_SLOTS];   /* used 0: empty */
} wvd_cache;

int wvd_cache_init(wvd_cache *c, wvd_image *img, uint32_t unit,
                   int (*read)(wvd_image *img, uint64_t offset, void *buf, size_t len));
void wvd_cache_free(wvd_cache *c);
/* The len bytes at offset, which must not cross a unit; valid until the next call. */
int wvd_cache_get(wvd_cache *c, uint64_t offset, uint32_t len, const uint8_t **out);
/* The table was changed on disk: change the cached pieces, if any, too. */
void wvd_cache_update(wvd_cache *c, uint64_t offset, const void *data, size_t len);

/* decompress.c: fill out exactly, or WVD_ECORRUPT; in may have trailing bytes after the stream. */
int wvd_inflate_raw(const void *in, size_t in_len, void *out, size_t out_len);
int wvd_zstd(const void *in, size_t in_len, void *out, size_t out_len);

static inline uint16_t rd_le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t rd_le64(const uint8_t *p) { return rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32); }
static inline uint16_t rd_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t rd_be64(const uint8_t *p) { return ((uint64_t)rd_be32(p) << 32) | rd_be32(p + 4); }
static inline void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24);
}
static inline void wr_le64(uint8_t *p, uint64_t v) { wr_le32(p, (uint32_t)v), wr_le32(p + 4, (uint32_t)(v >> 32)); }
static inline void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v; }
static inline void wr_be32(uint8_t *p, uint32_t v) { wr_be16(p, (uint16_t)(v >> 16)), wr_be16(p + 2, (uint16_t)v); }
static inline void wr_be64(uint8_t *p, uint64_t v) { wr_be32(p, (uint32_t)(v >> 32)), wr_be32(p + 4, (uint32_t)v); }
static inline bool is_pow2(uint64_t v) { return v && !(v & (v - 1)); }
/* [offset, offset + len) inside size, without overflow */
static inline bool in_range(uint64_t offset, uint64_t len, uint64_t size)
{
    return offset <= size && len <= size - offset;
}

#endif
