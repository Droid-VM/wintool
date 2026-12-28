// SPDX-License-Identifier: GPL-3.0-or-later
#include "mem_budget.hpp"
#include "update_metadata.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <unistd.h>
#include <vector>

#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);                                      \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

namespace {
class MockMeta final : public PackageMetadata {
  public:
    mutable std::vector<size_t> budget_calls;
    void set_chunk_cache_budget(size_t b) const override { budget_calls.push_back(b); }
    std::string exact_manifest(const std::string &) const override { return {}; }
    std::vector<std::string> names(const std::string &) const override { return {}; }
    bool contains(const std::string &) const override { return false; }
    std::vector<uint8_t> read(const std::string &, size_t) const override { return {}; }
};
} // namespace

int main() {
    constexpr size_t k64 = 64U << 20;
    constexpr size_t k128 = 128U << 20;
    constexpr size_t k256 = 256U << 20;

    // 1. /proc/meminfo parsing
    {
        char path[] = "/tmp/wt-meminfo-XXXXXX";
        int fd = mkstemp(path);
        CHECK(fd >= 0);
        close(fd);
        {
            std::ofstream f(path);
            f << "MemTotal:        8000000 kB\n"
                 "MemFree:          500000 kB\n"
                 "MemAvailable:    2097152 kB\n";
        }
        CHECK(wt_mem::mem_available_mib(path) == 2048);
        {
            std::ofstream f(path);
            f << "MemTotal:        4000000 kB\n"
                 "MemAvailable:     524288 kB\n";
        }
        CHECK(wt_mem::mem_available_mib(path) == 512);
        unlink(path);
        CHECK(wt_mem::mem_available_mib("/nonexistent/meminfo") == 0);
    }

    // 2. Budget selection with low-RAM fallback and 460 MiB total ceiling
    CHECK(wt_mem::select_cbs_chunk_cache_budget(4096, 120) == k256);
    CHECK(wt_mem::select_cbs_chunk_cache_budget(1536, 204) == k256); // 204 + 256 = 460
    CHECK(wt_mem::select_cbs_chunk_cache_budget(1536, 205) == k128); // 205 + 256 > 460 -> 128
    CHECK(wt_mem::select_cbs_chunk_cache_budget(1200, 120) == k128); // mid RAM
    CHECK(wt_mem::select_cbs_chunk_cache_budget(1023, 100) == k64);  // low RAM phone fallback
    CHECK(wt_mem::select_cbs_chunk_cache_budget(0, 100) == k64);     // unknown RAM -> safe 64 MiB
    CHECK(wt_mem::select_cbs_chunk_cache_budget(4096, 340) == k64);  // high current RSS -> safe 64 MiB

    // 2b. Live memory-pressure shrink-back while elevated budget is active
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k256, 3072, 410) == k256); // healthy -> stay 256
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k256, 1400, 340) == k128); // MemAvailable dropped -> 128
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k256, 3072, 455) == k128); // RSS >= 450 -> 128
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k256, 900, 300) == k64);   // phone low RAM -> 64
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k128, 3072, 480) == k64);  // RSS >= 480 -> 64
    CHECK(wt_mem::clamp_active_chunk_cache_budget(k64, 512, 490) == k64);    // already baseline -> unchanged

    // 3. ScopedChunkCacheBudget normal & exception restoration
    {
        MockMeta m;
        {
            PackageMetadata::ScopedChunkCacheBudget s(m, k256);
            CHECK(m.budget_calls.size() == 1 && m.budget_calls[0] == k256);
        }
        CHECK(m.budget_calls.size() == 2 && m.budget_calls[1] == k64);

        // No-op when budget equals default 64 MiB
        m.budget_calls.clear();
        {
            PackageMetadata::ScopedChunkCacheBudget s(m, k64);
            CHECK(m.budget_calls.empty());
        }
        CHECK(m.budget_calls.empty());

        // Exception safety: restores 64 MiB when select_cbs_roots throws
        bool caught = false;
        try {
            PackageMetadata::ScopedChunkCacheBudget s(m, k256);
            throw std::runtime_error("simulated select_cbs_roots failure");
        } catch (const std::runtime_error &) {
            caught = true;
        }
        CHECK(caught);
        CHECK(m.budget_calls.size() == 2 && m.budget_calls[0] == k256 && m.budget_calls[1] == k64);
    }

    // 4. Hive compaction extra-RSS estimates across hive sizes
    CHECK(wt_mem::hive_compact_extra_mib(0, true, true) == 0);
    CHECK(wt_mem::hive_compact_extra_mib(16U << 20, true, true) == 11);
    CHECK(wt_mem::hive_compact_extra_mib(128U << 20, true, true) == 28);
    CHECK(wt_mem::hive_compact_extra_mib(128U << 20, true, false) == 104);
    CHECK(wt_mem::hive_compact_extra_mib(160U << 20, true, true) <
          wt_mem::hive_compact_extra_mib(160U << 20, true, false));

    puts("mem_budget_test: OK");
    return 0;
}
