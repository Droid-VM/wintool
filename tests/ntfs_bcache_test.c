/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "ntfs_bcache.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);                  \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

struct mock_disk {
    pthread_mutex_t mu;
    uint8_t *data;
    size_t size;
    int fail_next_read;
    int fail_next_write;
    int partial_corrupt_on_write_fail;
    uint64_t read_calls;
    uint64_t write_calls;
};

static int mock_raw_read(void *ctx, uint64_t off, void *buf, size_t n) {
    struct mock_disk *d = (struct mock_disk *)ctx;
    pthread_mutex_lock(&d->mu);
    d->read_calls++;
    if (d->fail_next_read > 0) {
        d->fail_next_read--;
        pthread_mutex_unlock(&d->mu);
        errno = EIO;
        return -1;
    }
    if (off > d->size || n > d->size - off) {
        pthread_mutex_unlock(&d->mu);
        errno = EINVAL;
        return -1;
    }
    memcpy(buf, d->data + off, n);
    pthread_mutex_unlock(&d->mu);
    return 0;
}

static int mock_raw_write(void *ctx, uint64_t off, const void *buf, size_t n) {
    struct mock_disk *d = (struct mock_disk *)ctx;
    pthread_mutex_lock(&d->mu);
    d->write_calls++;
    if (off > d->size || n > d->size - off) {
        pthread_mutex_unlock(&d->mu);
        errno = EINVAL;
        return -1;
    }
    if (d->fail_next_write > 0) {
        d->fail_next_write--;
        if (d->partial_corrupt_on_write_fail && n > 1) {
            /* Simulate a partial write followed by rollback or half-applied bytes on disk. */
            memcpy(d->data + off, buf, n / 2);
        }
        pthread_mutex_unlock(&d->mu);
        errno = ENOSPC;
        return -1;
    }
    memcpy(d->data + off, buf, n);
    pthread_mutex_unlock(&d->mu);
    return 0;
}

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return *s = x;
}

/* Test 1: Randomized aligned/unaligned read/write byte-for-byte parity vs uncached shadow disk. */
static void test_random_parity(void) {
    /* Non-multiple of 4096 to exercise tail-block boundary handling. */
    const size_t sz = (2U << 20) + 1234U;
    struct mock_disk disk;
    memset(&disk, 0, sizeof(disk));
    pthread_mutex_init(&disk.mu, NULL);
    disk.size = sz;
    disk.data = (uint8_t *)malloc(sz);
    uint8_t *shadow = (uint8_t *)malloc(sz);
    CHECK(disk.data && shadow);

    uint64_t rng = 0x123456789abcdef0ULL;
    for (size_t i = 0; i < sz; ++i) {
        uint8_t v = (uint8_t)(xorshift64(&rng) & 0xffU);
        disk.data[i] = v;
        shadow[i] = v;
    }

    struct wt_ntfs_bcache bc;
    wt_bcache_init(&bc);
    wt_bcache_set_enabled(&bc, 1);

    uint8_t rbuf[32768], wbuf[32768];
    for (int iter = 0; iter < 50000; ++iter) {
        uint64_t r = xorshift64(&rng);
        /* Mix hot metadata blocks (first 256 KiB), random blocks, and tail EOF boundary. */
        uint64_t off;
        size_t len;
        unsigned mode = (unsigned)(r % 10U);
        if (mode < 5U) {
            /* Hot metadata region: aligned 1 KiB / 4 KiB / unaligned small ops */
            off = (xorshift64(&rng) % (256U << 10));
            len = (size_t)(1U + (xorshift64(&rng) % 8192U));
        } else if (mode < 8U) {
            /* Full disk range including large bypass (> 16 KiB) */
            off = xorshift64(&rng) % sz;
            len = (size_t)(1U + (xorshift64(&rng) % 24576U));
        } else {
            /* Tail boundary near non-aligned EOF */
            off = sz - 8192U + (xorshift64(&rng) % 8192U);
            len = (size_t)(1U + (xorshift64(&rng) % 4096U));
        }
        if (off + len > sz)
            len = sz - (size_t)off;
        if (len == 0)
            continue;

        if ((r >> 8) & 3U) {
            /* 75% reads */
            CHECK(wt_bcache_read(&bc, sz, off, rbuf, len, mock_raw_read, &disk) == 0);
            CHECK(memcmp(rbuf, shadow + off, len) == 0);
        } else {
            /* 25% writes */
            for (size_t j = 0; j < len; ++j)
                wbuf[j] = (uint8_t)((iter + j * 131U) & 0xffU);
            CHECK(wt_bcache_write(&bc, off, wbuf, len, mock_raw_write, &disk) == 0);
            memcpy(shadow + off, wbuf, len);
        }
    }

    CHECK(memcmp(disk.data, shadow, sz) == 0);

    struct wt_bcache_stats st;
    wt_bcache_get_stats(&bc, &st);
    CHECK(st.hits > 15000);
    CHECK(st.bypass_reads > 0);
    CHECK(st.writes > 5000);

    /* Disabling releases pool and slots completely. */
    wt_bcache_set_enabled(&bc, 0);
    CHECK(bc.pool == NULL && bc.slots == NULL);

    wt_bcache_destroy(&bc);
    pthread_mutex_destroy(&disk.mu);
    free(disk.data);
    free(shadow);
}

/* Test 2: Out-of-band direct mutation + invalidate, and mid-operation read/write error invalidation. */
static void test_failure_and_invalidation(void) {
    const size_t sz = 256U << 10;
    struct mock_disk disk;
    memset(&disk, 0, sizeof(disk));
    pthread_mutex_init(&disk.mu, NULL);
    disk.size = sz;
    disk.data = (uint8_t *)calloc(1, sz);
    CHECK(disk.data != NULL);
    memset(disk.data, 0xAA, sz);

    struct wt_ntfs_bcache bc;
    wt_bcache_init(&bc);
    wt_bcache_set_enabled(&bc, 1);

    uint8_t buf[4096], wbuf[4096];
    /* Prime block 0 and block 1 in cache. */
    CHECK(wt_bcache_read(&bc, sz, 0, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(buf[0] == 0xAA && buf[4095] == 0xAA);
    CHECK(wt_bcache_read(&bc, sz, 4096, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(buf[0] == 0xAA);

    /* Simulate out-of-band disk write (e.g. direct zero/discard/format) + invalidate. */
    memset(disk.data + 4096, 0x55, 4096);
    wt_bcache_invalidate(&bc, 0);
    CHECK(wt_bcache_read(&bc, sz, 4096, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(buf[0] == 0x55 && buf[4095] == 0x55);

    /* Mid-operation partial write failure: disk gets half overwritten, then fails ENOSPC.
     * Cache MUST invalidate completely so subsequent read sees exact disk bytes, not stale 0x55. */
    memset(wbuf, 0xCC, sizeof(wbuf));
    disk.fail_next_write = 1;
    disk.partial_corrupt_on_write_fail = 1;
    CHECK(wt_bcache_write(&bc, 4096, wbuf, 4096, mock_raw_write, &disk) != 0);
    CHECK(errno == ENOSPC);
    CHECK(wt_bcache_read(&bc, sz, 4096, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(memcmp(buf, disk.data + 4096, 4096) == 0);
    CHECK(buf[0] == 0xCC && buf[2047] == 0xCC && buf[2048] == 0x55 && buf[4095] == 0x55);

    /* Rollback simulation after write failure: restore disk and inject read failure on another block. */
    CHECK(wt_bcache_read(&bc, sz, 0, buf, 4096, mock_raw_read, &disk) == 0);
    memset(disk.data, 0x77, 4096); /* rolled back out-of-band */
    disk.fail_next_read = 1;
    CHECK(wt_bcache_read(&bc, sz, 8192, buf, 4096, mock_raw_read, &disk) != 0);
    CHECK(errno == EIO);
    /* Failed read must have invalidated block 0 too! */
    CHECK(wt_bcache_read(&bc, sz, 0, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(buf[0] == 0x77 && buf[4095] == 0x77);

    /* Partition size change invalidates cache automatically. */
    memset(disk.data, 0x99, 4096);
    CHECK(wt_bcache_read(&bc, sz - 4096, 0, buf, 4096, mock_raw_read, &disk) == 0);
    CHECK(buf[0] == 0x99 && buf[4095] == 0x99);

    wt_bcache_destroy(&bc);
    pthread_mutex_destroy(&disk.mu);
    free(disk.data);
}

/* Test 3: Multi-threaded concurrent reads, writes, and invalidations remain linearizable. */
struct mt_ctx {
    struct wt_ntfs_bcache *bc;
    struct mock_disk *disk;
    unsigned tid;
};

static void *mt_worker(void *arg) {
    struct mt_ctx *c = (struct mt_ctx *)arg;
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(c->tid + 1U) * 0xbf58476d1ce4e5b9ULL);
    uint8_t buf[4096];
    for (int i = 0; i < 8000; ++i) {
        uint64_t r = xorshift64(&rng);
        uint64_t blk = r % 32U; /* 32 hot 4 KiB blocks */
        uint64_t off = blk * 4096U;
        unsigned op = (unsigned)((r >> 16) % 20U);
        if (op == 0) {
            wt_bcache_invalidate(c->bc, 0);
        } else if (op < 5) {
            /* Write a self-consistent stamped 4 KiB block: all 512 u64 words identical. */
            uint64_t stamp = ((uint64_t)c->tid << 48) | ((uint64_t)blk << 32) | (uint64_t)i;
            uint64_t *w = (uint64_t *)buf;
            for (size_t k = 0; k < 512; ++k)
                w[k] = stamp;
            CHECK(wt_bcache_write(c->bc, off, buf, 4096, mock_raw_write, c->disk) == 0);
        } else {
            /* Read a whole 4 KiB block and verify it is NOT torn (all 512 u64 words match). */
            CHECK(wt_bcache_read(c->bc, c->disk->size, off, buf, 4096, mock_raw_read, c->disk) == 0);
            const uint64_t *w = (const uint64_t *)buf;
            uint64_t first = w[0];
            for (size_t k = 1; k < 512; ++k)
                CHECK(w[k] == first);
        }
    }
    return NULL;
}

static void test_multithreaded_linearizability(void) {
    const size_t sz = 32U * 4096U;
    struct mock_disk disk;
    memset(&disk, 0, sizeof(disk));
    pthread_mutex_init(&disk.mu, NULL);
    disk.size = sz;
    disk.data = (uint8_t *)calloc(1, sz);
    CHECK(disk.data != NULL);

    struct wt_ntfs_bcache bc;
    wt_bcache_init(&bc);
    wt_bcache_set_enabled(&bc, 1);

    pthread_t th[4];
    struct mt_ctx ctx[4];
    for (unsigned t = 0; t < 4; ++t) {
        ctx[t].bc = &bc;
        ctx[t].disk = &disk;
        ctx[t].tid = t;
        CHECK(pthread_create(&th[t], NULL, mt_worker, &ctx[t]) == 0);
    }
    for (unsigned t = 0; t < 4; ++t)
        CHECK(pthread_join(th[t], NULL) == 0);

    /* Final cached view must match raw disk byte-for-byte. */
    uint8_t buf[4096];
    for (size_t off = 0; off < sz; off += 4096) {
        CHECK(wt_bcache_read(&bc, sz, off, buf, 4096, mock_raw_read, &disk) == 0);
        CHECK(memcmp(buf, disk.data + off, 4096) == 0);
    }

    wt_bcache_destroy(&bc);
    pthread_mutex_destroy(&disk.mu);
    free(disk.data);
}

int main(void) {
    test_random_parity();
    test_failure_and_invalidation();
    test_multithreaded_linearizability();
    puts("ntfs_bcache_test: OK");
    return 0;
}
