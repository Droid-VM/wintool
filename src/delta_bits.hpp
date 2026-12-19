#pragma once
#include "delta.hpp"
#include "spill_store.hpp"
#include <stdexcept>
namespace psfx::detail {
using View = std::span<const uint8_t>;
using Bytes = std::vector<uint8_t>;
inline void need(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
class Bits {
    View v;
    size_t pos = 3, end;

  public:
    uint64_t bits(unsigned n) {
        need(n <= end - pos, "truncated PA31 header");
        uint64_t result = 0;
        for (unsigned i = 0; i < n; ++i, ++pos)
            result |= uint64_t((v[pos / 8] >> (pos % 8)) & 1) << i;
        return result;
    }

    explicit Bits(View b) : v(b), end(b.size() * 8) {
        need(!v.empty() && end >= 3U + (v.front() & 7U), "invalid PA31 bitstream");
        end -= v.front() & 7;
    }
    uint64_t number() {
        unsigned n = 1;
        while (!bits(1))
            need(++n <= 16, "oversized PA31 number");
        return bits(n * 4);
    }
    View buffer() {
        auto n = number();
        auto skip = (8 - pos % 8) % 8;
        need(!bits(skip), "invalid PA31 alignment");
        need(n <= (end - pos) / 8, "truncated PA31 buffer");
        size_t first = pos / 8;
        pos += 8 * n;
        return v.subspan(first, n);
    }
    size_t remaining() const {
        return end - pos;
    }
    void finish() const {
        need(pos == end, "unexpected PA31 trailing data");
    }
};
class OffsetMap;
Bytes pseudo_lzx(View source, View patch, size_t size, const OffsetMap *mapping = nullptr);
Bytes pseudo_lzx_paged(const wt_spill::SpillFile &src_file, size_t src_size, View patch, size_t size,
                       const OffsetMap *mapping = nullptr);
} // namespace psfx::detail
