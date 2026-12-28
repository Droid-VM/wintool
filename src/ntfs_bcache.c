/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "ntfs_bcache.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t bcache_set_index(uint64_t blk) {
    /* Fibonacci hash spreads sequential and power-of-2 strided NTFS clusters evenly. */
    return (uint32_t)(((blk * 11400714819323198485ULL) >> 55) & (WT_BCACHE_SETS - 1U));
}

static void bcache_invalidate_locked(struct wt_ntfs_bcache *bc, int release_mem) {
    if (bc->slots)
        memset(bc->slots, 0, WT_BCACHE_SLOTS * sizeof(*bc->slots));
    bc->part_size = 0;
    bc->clock = 0;
    bc->stats.invalidations++;
    if (release_mem) {
        free(bc->slots);
        free(bc->pool);
        bc->slots = NULL;
        bc->pool = NULL;
    }
}

static int bcache_ensure_alloc_locked(struct wt_ntfs_bcache *bc) {
    if (bc->slots && bc->pool)
        return 0;
    struct wt_bcache_slot *slots = (struct wt_bcache_slot *)calloc(WT_BCACHE_SLOTS, sizeof(*slots));
    uint8_t *pool = (uint8_t *)malloc((size_t)WT_BCACHE_SLOTS * WT_BCACHE_BLK_SIZE);
    if (!slots || !pool) {
        free(slots);
        free(pool);
        return -1;
    }
    bc->slots = slots;
    bc->pool = pool;
    return 0;
}

void wt_bcache_init(struct wt_ntfs_bcache *bc) {
    memset(bc, 0, sizeof(*bc));
    pthread_mutex_init(&bc->mu, NULL);
}

void wt_bcache_destroy(struct wt_ntfs_bcache *bc) {
    pthread_mutex_lock(&bc->mu);
    bc->enabled = 0;
    bcache_invalidate_locked(bc, 1);
    pthread_mutex_unlock(&bc->mu);
    pthread_mutex_destroy(&bc->mu);
}

void wt_bcache_set_enabled(struct wt_ntfs_bcache *bc, int enabled) {
    pthread_mutex_lock(&bc->mu);
    if (enabled) {
        bc->enabled = 1;
    } else {
        bc->enabled = 0;
        bcache_invalidate_locked(bc, 1);
    }
    pthread_mutex_unlock(&bc->mu);
}

void wt_bcache_invalidate(struct wt_ntfs_bcache *bc, int release_mem) {
    pthread_mutex_lock(&bc->mu);
    bcache_invalidate_locked(bc, release_mem);
    pthread_mutex_unlock(&bc->mu);
}

int wt_bcache_read(struct wt_ntfs_bcache *bc, uint64_t part_size, uint64_t offset, void *buf, size_t n,
                   wt_bcache_read_fn raw_read, void *ctx) {
    if (n == 0)
        return 0;
    if (offset >= part_size || n > part_size - offset) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&bc->mu);

    if (bc->part_size && bc->part_size != part_size)
        bcache_invalidate_locked(bc, 0);
    bc->part_size = part_size;

    if (!bc->enabled || n > WT_BCACHE_MAX_READ || bcache_ensure_alloc_locked(bc) != 0) {
        bc->stats.bypass_reads++;
        int rc = raw_read(ctx, offset, buf, n);
        if (rc != 0)
            bcache_invalidate_locked(bc, 0);
        pthread_mutex_unlock(&bc->mu);
        return rc;
    }

    uint8_t *dst = (uint8_t *)buf;
    uint64_t cur = offset;
    size_t rem = n;
    while (rem > 0) {
        const uint64_t blk = cur / WT_BCACHE_BLK_SIZE;
        const size_t boff = (size_t)(cur % WT_BCACHE_BLK_SIZE);
        const size_t avail_in_blk = WT_BCACHE_BLK_SIZE - boff;
        const size_t take = rem < avail_in_blk ? rem : avail_in_blk;
        const uint32_t set = bcache_set_index(blk);
        const size_t base_idx = (size_t)set * WT_BCACHE_WAYS;

        int hit = -1;
        int victim = 0;
        uint64_t oldest_lru = UINT64_MAX;
        for (int w = 0; w < (int)WT_BCACHE_WAYS; ++w) {
            const struct wt_bcache_slot *s = &bc->slots[base_idx + (size_t)w];
            if (s->valid && s->blk == blk) {
                if ((size_t)s->valid_len >= boff + take) {
                    hit = w;
                    break;
                }
                /* Same block but shorter tail than now requested: reuse this way. */
                victim = w;
                oldest_lru = 0;
                break;
            }
            if (!s->valid) {
                victim = w;
                oldest_lru = 0;
            } else if (s->lru < oldest_lru) {
                oldest_lru = s->lru;
                victim = w;
            }
        }

        if (hit >= 0) {
            const size_t idx = base_idx + (size_t)hit;
            bc->slots[idx].lru = ++bc->clock;
            bc->stats.hits++;
            memcpy(dst, bc->pool + idx * WT_BCACHE_BLK_SIZE + boff, take);
        } else {
            const uint64_t blk_off = blk * WT_BCACHE_BLK_SIZE;
            const uint64_t left = part_size - blk_off;
            const size_t read_len = left >= WT_BCACHE_BLK_SIZE ? WT_BCACHE_BLK_SIZE : (size_t)left;
            uint8_t tmp[WT_BCACHE_BLK_SIZE];
            int rc = raw_read(ctx, blk_off, tmp, read_len);
            if (rc != 0) {
                int saved = errno;
                bcache_invalidate_locked(bc, 0);
                pthread_mutex_unlock(&bc->mu);
                errno = saved ? saved : EIO;
                return rc;
            }
            const size_t idx = base_idx + (size_t)victim;
            memcpy(bc->pool + idx * WT_BCACHE_BLK_SIZE, tmp, read_len);
            bc->slots[idx].blk = blk;
            bc->slots[idx].valid_len = (uint16_t)read_len;
            bc->slots[idx].valid = 1;
            bc->slots[idx].lru = ++bc->clock;
            bc->stats.misses++;
            memcpy(dst, tmp + boff, take);
        }

        cur += take;
        dst += take;
        rem -= take;
    }

    pthread_mutex_unlock(&bc->mu);
    return 0;
}

int wt_bcache_write(struct wt_ntfs_bcache *bc, uint64_t offset, const void *buf, size_t n,
                    wt_bcache_write_fn raw_write, void *ctx) {
    pthread_mutex_lock(&bc->mu);
    int rc = raw_write(ctx, offset, buf, n);
    if (rc != 0) {
        int saved = errno;
        bcache_invalidate_locked(bc, 0);
        pthread_mutex_unlock(&bc->mu);
        errno = saved ? saved : EIO;
        return rc;
    }
    if (bc->slots && bc->pool && n > 0) {
        bc->stats.writes++;
        const uint8_t *src = (const uint8_t *)buf;
        uint64_t cur = offset;
        size_t rem = n;
        while (rem > 0) {
            const uint64_t blk = cur / WT_BCACHE_BLK_SIZE;
            const size_t boff = (size_t)(cur % WT_BCACHE_BLK_SIZE);
            const size_t avail_in_blk = WT_BCACHE_BLK_SIZE - boff;
            const size_t take = rem < avail_in_blk ? rem : avail_in_blk;
            const uint32_t set = bcache_set_index(blk);
            const size_t base_idx = (size_t)set * WT_BCACHE_WAYS;

            for (int w = 0; w < (int)WT_BCACHE_WAYS; ++w) {
                const size_t idx = base_idx + (size_t)w;
                struct wt_bcache_slot *s = &bc->slots[idx];
                if (s->valid && s->blk == blk) {
                    if (boff <= (size_t)s->valid_len) {
                        memcpy(bc->pool + idx * WT_BCACHE_BLK_SIZE + boff, src, take);
                        if (boff + take > (size_t)s->valid_len)
                            s->valid_len = (uint16_t)(boff + take);
                        s->lru = ++bc->clock;
                    } else {
                        s->valid = 0;
                    }
                    break;
                }
            }

            cur += take;
            src += take;
            rem -= take;
        }
    }
    pthread_mutex_unlock(&bc->mu);
    return 0;
}

void wt_bcache_get_stats(struct wt_ntfs_bcache *bc, struct wt_bcache_stats *out) {
    pthread_mutex_lock(&bc->mu);
    *out = bc->stats;
    pthread_mutex_unlock(&bc->mu);
}

static struct wt_ntfs_bcache g_ntfs_bcache = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .enabled = 0,
    .part_size = 0,
    .clock = 0,
    .slots = NULL,
    .pool = NULL,
    .stats = {0, 0, 0, 0, 0},
};

static void ntfs_bcache_log_prof_locked(void) {
    const char *p = getenv("WINTOOL_PROFILE");
    if (!p || !*p || *p == '0')
        return;
    const uint64_t total = g_ntfs_bcache.stats.hits + g_ntfs_bcache.stats.misses;
    if (!total)
        return;
    const double rate = 100.0 * (double)g_ntfs_bcache.stats.hits / (double)total;
    fprintf(stderr,
            "[prof] ntfs_bcache hits=%llu misses=%llu hit_rate=%.1f%% writes=%llu inv=%llu bypass=%llu\n",
            (unsigned long long)g_ntfs_bcache.stats.hits,
            (unsigned long long)g_ntfs_bcache.stats.misses, rate,
            (unsigned long long)g_ntfs_bcache.stats.writes,
            (unsigned long long)g_ntfs_bcache.stats.invalidations,
            (unsigned long long)g_ntfs_bcache.stats.bypass_reads);
    memset(&g_ntfs_bcache.stats, 0, sizeof(g_ntfs_bcache.stats));
}

void wt_ntfs_bcache_set_enabled(int enabled) {
    pthread_mutex_lock(&g_ntfs_bcache.mu);
    if (enabled) {
        g_ntfs_bcache.enabled = 1;
    } else {
        ntfs_bcache_log_prof_locked();
        g_ntfs_bcache.enabled = 0;
        bcache_invalidate_locked(&g_ntfs_bcache, 1);
    }
    pthread_mutex_unlock(&g_ntfs_bcache.mu);
}

void wt_ntfs_bcache_reset(int release_mem) {
    pthread_mutex_lock(&g_ntfs_bcache.mu);
    if (release_mem)
        ntfs_bcache_log_prof_locked();
    bcache_invalidate_locked(&g_ntfs_bcache, release_mem);
    pthread_mutex_unlock(&g_ntfs_bcache.mu);
}

void wt_ntfs_bcache_invalidate(void) {
    wt_bcache_invalidate(&g_ntfs_bcache, 0);
}

int wt_ntfs_bcache_pread(uint64_t part_size, uint64_t offset, void *buf, size_t n,
                         wt_bcache_read_fn raw_read, void *ctx) {
    return wt_bcache_read(&g_ntfs_bcache, part_size, offset, buf, n, raw_read, ctx);
}

int wt_ntfs_bcache_pwrite(uint64_t offset, const void *buf, size_t n,
                          wt_bcache_write_fn raw_write, void *ctx) {
    return wt_bcache_write(&g_ntfs_bcache, offset, buf, n, raw_write, ctx);
}
