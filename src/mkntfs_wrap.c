/* SPDX-License-Identifier: GPL-2.0-or-later
 * In-process wrapper around libs/ntfs-3g/ntfsprogs/mkntfs.c.
 *
 * mkntfs keeps its state in file-scope variables and expects one run per
 * process. A partition batch may format several NTFS volumes, so put every
 * variable back to its initial value before each run.
 */
#include <stdlib.h>
#include <strings.h> /* ffs() on Android */
#include <sys/random.h>
#include <time.h>

/* mkntfs seeds from the clock in seconds and draws the volume serial number from that, so
 * two volumes of one batch would share a serial number, and with it their UUID. */
static void wt_seed_random(unsigned clock_seed) {
    unsigned seed;
    if (getrandom(&seed, sizeof seed, 0) != (ssize_t)sizeof seed) {
        struct timespec now = {0};
        clock_gettime(CLOCK_MONOTONIC, &now);
        seed = clock_seed ^ (unsigned)now.tv_nsec;
    }
    srandom(seed);
}

#define srandom(seed) wt_seed_random((unsigned)(seed))
#define wt_mkntfs wt_mkntfs_once
#include "mkntfs.c"
#undef wt_mkntfs
#undef srandom

int wt_mkntfs(int argc, char **argv) {
    /* mkntfs_cleanup() frees these lists but leaves the pointers behind. */
    g_allocation = NULL;
    free(g_upcaseinfo);
    g_upcaseinfo = NULL;
    g_mft_bitmap_byte_size = 0;
    g_lcn_bitmap_byte_size = 0;
    g_dynamic_buf_size = 0;
    g_mft_size = 0;
    g_mft_lcn = 0;
    g_mftmirr_lcn = 0;
    g_logfile_lcn = 0;
    g_logfile_size = 0;
    g_mft_zone_end = 0;
    g_num_bad_blocks = 0;
#ifdef __GLIBC__
    optind = 0; /* also makes glibc rescan its option string */
#else
    optind = 1;
#endif
    return wt_mkntfs_once(argc, argv);
}
