// SPDX-License-Identifier: GPL-3.0-or-later
// The same bytes are equal however a blob got them; others are not.
#include "spill_store.hpp"
#include <cstdio>
#include <cstdlib>
#include <span>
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
        bytes[size - 1] ^= 1;
        CHECK(!read->equals(all) && !whole.equals(all));
        CHECK(!read->equals(wt_spill::SpillBlob(all)));
    }
    puts("spill_store_test: OK");
    return 0;
}
