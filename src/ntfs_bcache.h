/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WT_BCACHE_BLK_SIZE 4096U
#define WT_BCACHE_SETS 512U
#define WT_BCACHE_WAYS 4U
#define WT_BCACHE_SLOTS (WT_BCACHE_SETS * WT_BCACHE_WAYS) /* 2048 * 4 KiB = 8 MiB */
#define WT_BCACHE_MAX_READ 16384U

typedef int (*wt_bcache_read_fn)(void *ctx, uint64_t offset, void *buf, size_t n);
typedef int (*wt_bcache_write_fn)(void *ctx, uint64_t offset, const void *buf, size_t n);

struct wt_bcache_slot {
    uint64_t blk;
    uint64_t lru;
    uint16_t valid_len;
    uint8_t valid;
};

struct wt_bcache_stats {
    uint64_t hits;
    uint64_t misses;
    uint64_t writes;
    uint64_t invalidations;
    uint64_t bypass_reads;
};

struct wt_ntfs_bcache {
    pthread_mutex_t mu;
    int enabled;
    uint64_t part_size;
    uint64_t clock;
    struct wt_bcache_slot *slots;
    uint8_t *pool;
    struct wt_bcache_stats stats;
};

void wt_bcache_init(struct wt_ntfs_bcache *bc);
void wt_bcache_destroy(struct wt_ntfs_bcache *bc);
void wt_bcache_set_enabled(struct wt_ntfs_bcache *bc, int enabled);
void wt_bcache_invalidate(struct wt_ntfs_bcache *bc, int release_mem);
int wt_bcache_read(struct wt_ntfs_bcache *bc, uint64_t part_size, uint64_t offset, void *buf, size_t n,
                   wt_bcache_read_fn raw_read, void *ctx);
int wt_bcache_write(struct wt_ntfs_bcache *bc, uint64_t offset, const void *buf, size_t n,
                    wt_bcache_write_fn raw_write, void *ctx);
void wt_bcache_get_stats(struct wt_ntfs_bcache *bc, struct wt_bcache_stats *out);

/* Global NTFS partition metadata block cache (bound to the active WT_NTFS target). */
void wt_ntfs_bcache_set_enabled(int enabled);
void wt_ntfs_bcache_reset(int release_mem);
void wt_ntfs_bcache_invalidate(void);
int wt_ntfs_bcache_pread(uint64_t part_size, uint64_t offset, void *buf, size_t n,
                         wt_bcache_read_fn raw_read, void *ctx);
int wt_ntfs_bcache_pwrite(uint64_t offset, const void *buf, size_t n,
                          wt_bcache_write_fn raw_write, void *ctx);

#ifdef __cplusplus
}
#endif
