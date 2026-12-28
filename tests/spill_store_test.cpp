// SPDX-License-Identifier: GPL-3.0-or-later
// The same bytes are equal however a blob got them; others are not.
#include "spill_store.hpp"
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <sys/resource.h>
#include <vector>

#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);                                      \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

int main() {
    for (const size_t size : {size_t(1), size_t(4096), size_t(262144), size_t(262145), size_t(1000003)}) {
        std::vector<uint8_t> bytes(size);
        for (size_t i = 0; i < size; ++i)
            bytes[i] = uint8_t(i * 7 + (i >> 9));
        const std::span<const uint8_t> all(bytes);
        const wt_spill::SpillBlob whole(all);
        wt_spill::SpillFile file;
        (void)file.append(all.first(size / 3));
        (void)file.append(all.subspan(size / 3));
        const auto read = wt_spill::SpillBlob::from_file(std::move(file));
        CHECK(read->equals(all) && whole.equals(all));
        CHECK(read->equals(whole) && whole.equals(*read));
        const auto rel = wt_spill::SpillBlob::from_span_releasing(all, false);
        const auto tmp = wt_spill::SpillBlob::from_temp_or_mem(all, false);
        CHECK(rel->equals(all) && rel->equals(whole));
        CHECK(tmp->equals(all) && tmp->equals(whole) && whole.equals(*tmp));
        bytes[size - 1] ^= 1;
        CHECK(!read->equals(all) && !whole.equals(all));
        CHECK(!rel->equals(all) && !tmp->equals(all));
        CHECK(!read->equals(wt_spill::SpillBlob(all)));
    }
    {
        // The storage is full in the middle: nothing of the source may be given away by then, as it is needed again.
        const std::vector<uint8_t> original = [] {
            std::vector<uint8_t> v(16U << 20);
            uint32_t x = 2463534242U;
            for (auto &b : v) {
                x ^= x << 13, x ^= x >> 17, x ^= x << 5;
                b = uint8_t(x);
            }
            return v;
        }();
        std::signal(SIGXFSZ, SIG_IGN);
        rlimit before{};
        CHECK(getrlimit(RLIMIT_FSIZE, &before) == 0);
        const rlimit full{6U << 20, before.rlim_max};
        CHECK(setrlimit(RLIMIT_FSIZE, &full) == 0);
        auto source = original;
        const auto blob = wt_spill::SpillBlob::from_temp_or_mem(source, true);
        CHECK(setrlimit(RLIMIT_FSIZE, &before) == 0);
        CHECK(blob->equals(original) && blob->read_all() == original);
        auto again = original;
        const auto stored = wt_spill::SpillBlob::from_temp_or_mem(again, true);
        CHECK(stored->equals(original) && stored->read_all() == original);
    }
    puts("spill_store_test: OK");
    return 0;
}
