#pragma once
#include "delta_bits.hpp"
#include <utility>

namespace psfx::detail {
// Map a target file offset to the corresponding offset in the old image.
// Each run maps linearly until the next boundary.
class OffsetMap {
    std::vector<std::pair<int64_t, int64_t>> runs;

  public:
    const auto &entries() const {
        return runs;
    }
    void add(int64_t position, int64_t delta);
    void order();
    int64_t delta(int64_t position) const;
    int64_t next(int64_t position) const;
    int64_t map(int64_t position) const;
    static OffsetMap read(Bits &);
    static OffsetMap window(const OffsetMap &from, const OffsetMap &changes, const OffsetMap &to);
};
struct PreparedPE {
    Bytes bytes;
    OffsetMap target_to_source;
};
PreparedPE prepare_pe(View source, View instructions, uint64_t type, uint64_t flags, size_t target_size);
} // namespace psfx::detail
