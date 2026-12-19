#pragma once
#include "delta_bits.hpp"
#include <utility>

namespace psfx::detail {
// Map a target file offset to the corresponding offset in the old image.
// Each run maps linearly until the next boundary.
class OffsetMap {
    std::vector<std::pair<int64_t, int64_t>> runs;
    size_t limit = 1U << 20;

  public:
    const auto &entries() const {
        return runs;
    }
    void add(int64_t position, int64_t delta);
    void order();
    int64_t delta(int64_t position) const;
    int64_t next(int64_t position) const;
    int64_t map(int64_t position) const;
    // A PE rift table has at most 2^20 entries; a PRSM reversal section may
    // hold one per byte of its output and passes a larger limit.
    static OffsetMap read(Bits &, size_t limit = 1U << 20);
    static OffsetMap window(const OffsetMap &from, const OffsetMap &changes, const OffsetMap &to);
};
struct PreparedPE {
    Bytes bytes;
    OffsetMap target_to_source;
};
PreparedPE prepare_pe(View source, View instructions, uint64_t type, uint64_t flags, size_t target_size);
PreparedPE prepare_pe_inplace(Bytes &&source, View instructions, uint64_t type, uint64_t flags, size_t target_size);
} // namespace psfx::detail
