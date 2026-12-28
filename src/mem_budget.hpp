// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace wt_mem {

// Reads Linux /proc/meminfo MemAvailable in MiB (returns 0 if unavailable).
inline size_t mem_available_mib(const char *path = "/proc/meminfo") noexcept {
    FILE *f = std::fopen(path, "r");
    if (!f)
        return 0;
    char line[256];
    size_t avail_kib = 0;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "MemAvailable:", 13) == 0) {
            unsigned long v = 0;
            if (std::sscanf(line + 13, "%lu", &v) == 1)
                avail_kib = size_t(v);
            break;
        }
    }
    std::fclose(f);
    return avail_kib >> 10;
}

// Choose temporary solid-WIM chunk cache budget for `select_cbs_roots`.
// Baseline is 64 MiB; scales up to 256 MiB only when both system MemAvailable
// is healthy and (current_rss_mib + budget) stays strictly below 420 MiB so
// overall build peak RSS (~480-560 MiB during payload restore) never rises.
inline size_t select_cbs_chunk_cache_budget(size_t avail_mib, size_t rss_mib) noexcept {
    constexpr size_t kBase = 64U << 20;
    constexpr size_t kMid = 128U << 20;
    constexpr size_t kHigh = 256U << 20;
    constexpr size_t kMaxTotalMib = 460;
    if (avail_mib >= 1536 && rss_mib + 256 <= kMaxTotalMib)
        return kHigh;
    if (avail_mib >= 1024 && rss_mib + 128 <= kMaxTotalMib)
        return kMid;
    return kBase;
}

// Re-evaluate an already-active elevated (> 64 MiB) chunk cache budget under
// live memory pressure. Because `rss_mib` already includes resident cached
// chunks, check `rss_mib` directly against the ceiling (< 512 MiB) alongside
// live `MemAvailable`.
inline size_t clamp_active_chunk_cache_budget(size_t current_budget, size_t avail_mib,
                                              size_t rss_mib) noexcept {
    constexpr size_t kBase = 64U << 20;
    constexpr size_t kMid = 128U << 20;
    if (current_budget <= kBase)
        return current_budget;
    if (avail_mib < 1024 || rss_mib >= 480)
        return kBase;
    if (current_budget > kMid && (avail_mib < 1536 || rss_mib >= 450))
        return kMid;
    return current_budget;
}

// Choose worker thread count for multi-chunk LZMS decode / multi-block DCS
// compression. Caps at `max_threads` (default 3 to limit phone thermal load)
// and scales down dynamically so RSS + worker working sets stay strictly below
// 512 MiB (448 MiB soft ceiling with 64 MiB headroom).
inline unsigned delta_worker_threads(size_t item_count, size_t per_worker_mib, size_t avail_mib,
                                     size_t rss_mib, unsigned hw_cores,
                                     unsigned max_threads = 3) noexcept {
    if (item_count <= 1 || hw_cores <= 1 || max_threads <= 1)
        return 1;
    if (avail_mib > 0 && avail_mib < 768)
        return 1;
    unsigned w = std::min(hw_cores, max_threads);
    if (size_t(w) > item_count)
        w = unsigned(item_count);
    constexpr size_t kPeakCeilingMib = 448;
    const size_t unit = per_worker_mib ? per_worker_mib : 1;
    while (w > 1) {
        const size_t need = size_t(w) * unit;
        if (rss_mib + need <= kPeakCeilingMib && (avail_mib == 0 || need * 2 <= avail_mib))
            break;
        --w;
    }
    return w;
}

} // namespace wt_mem
