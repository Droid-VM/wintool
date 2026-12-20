#pragma once
#include "delta_bits.hpp"
#include <array>
namespace psfx::detail {
// Unlike DEFLATE, longer codes occupy the low end of the code space.
struct Tree {
    static constexpr unsigned kFastBits = 10;
    static constexpr unsigned kFastSize = 1U << kFastBits;
    std::array<unsigned, 17> first{}, count{}, index{};
    std::vector<uint16_t> symbols;
    std::array<uint32_t, kFastSize> fast{};
    explicit Tree(View lengths) {
        for (auto len : lengths) {
            need(len <= 16, "invalid Huffman length");
            ++count[len];
        }
        unsigned next = 0, used = 0;
        for (int len = 16; len; --len) {
            first[len] = next;
            index[len] = used;
            used += count[len];
            next += count[len];
            need(next <= 1U << len, "oversubscribed Huffman tree");
            next >>= 1;
        }
        unsigned space = 0;
        for (unsigned len = 1; len <= 16; ++len)
            space += count[len] << (16 - len);
        need(!used || (used == 1 && count[1] == 1) || space == 65536, "incomplete Huffman tree");
        symbols.resize(used);
        auto slot = index;
        for (size_t i = 0; i < lengths.size(); ++i)
            if (lengths[i])
                symbols[slot[lengths[i]]++] = uint16_t(i);
        for (unsigned len = 1; len <= kFastBits; ++len) {
            const unsigned base = first[len];
            const unsigned cnt = count[len];
            const unsigned idx0 = index[len];
            const unsigned step = 1U << len;
            for (unsigned k = 0; k < cnt; ++k) {
                unsigned code = base + k;
                unsigned rev = 0;
                for (unsigned j = 0; j < len; ++j)
                    rev = (rev << 1) | ((code >> j) & 1U);
                const uint32_t entry = (uint32_t(symbols[idx0 + k]) << 8) | len;
                for (unsigned pos = rev; pos < kFastSize; pos += step)
                    fast[pos] = entry;
            }
        }
    }
    unsigned read(Bits &b) const {
        uint32_t peek = 0;
        if (b.peek10(peek)) {
            const uint32_t entry = fast[peek];
            if (entry) {
                b.skip(entry & 0xffU);
                return entry >> 8;
            }
        }
        unsigned code = 0;
        for (unsigned len = 1; len <= 16; ++len) {
            code = (code << 1) | unsigned(b.bits(1));
            if (code >= first[len] && code - first[len] < count[len])
                return symbols[index[len] + code - first[len]];
        }
        throw std::runtime_error("invalid pseudo-LZX Huffman code");
    }
};
} // namespace psfx::detail
