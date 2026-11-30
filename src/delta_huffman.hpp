#pragma once
#include "delta_bits.hpp"
#include <array>
namespace psfx::detail {
// Unlike DEFLATE, longer codes occupy the low end of the code space.
struct Tree {
    std::array<unsigned, 17> first{}, count{}, index{};
    std::vector<uint16_t> symbols;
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
                symbols[slot[lengths[i]]++] = i;
    }
    unsigned read(Bits &b) const {
        unsigned code = 0;
        for (unsigned len = 1; len <= 16; ++len) {
            code = (code << 1) | b.bits(1);
            if (code >= first[len] && code - first[len] < count[len])
                return symbols[index[len] + code - first[len]];
        }
        throw std::runtime_error("invalid pseudo-LZX Huffman code");
    }
};
} // namespace psfx::detail
