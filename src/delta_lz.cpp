#include "delta_bits.hpp"
#include "delta_huffman.hpp"
#include "delta_pe.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <limits>

namespace psfx::detail {
namespace {
using Lengths = std::array<uint8_t, 872>;
struct Block {
    uint64_t start = 0;
    Lengths lens{};
};
std::vector<Block> tables(Bits &b) {
    if (b.bits(1)) {
        Block v;
        unsigned i = 0;
        for (unsigned n : {600, 256, 16}) {
            auto len = std::bit_width(n - 1);
            for (unsigned j = 0; j < n; ++j)
                v.lens[i++] = len - (j < ((1U << len) - n));
        }
        return {v};
    }
    auto n = b.number();
    need(n && n <= 8192, "invalid pseudo-LZX table count");
    std::vector<Block> blocks(n);
    uint64_t offset = 0;
    for (auto &v : blocks) {
        auto d = b.number();
        need(d <= UINT64_MAX - offset, "pseudo-LZX block offset overflow");
        v.start = (offset += d);
    }
    std::array<uint8_t, 39> lengths;
    for (auto &v : lengths)
        v = b.bits(4);
    Tree pre(lengths);
    Lengths zeros{};
    const Lengths *previous = &zeros;
    for (auto &block : blocks) {
        auto &lens = block.lens;
        for (size_t i = 0; i < lens.size();) {
            auto s = pre.read(b);
            if (s <= 22) {
                int len = s <= 16 ? int(s) : int((*previous)[i]) + (s <= 19 ? int(s) - 16 : 19 - int(s));
                need(len >= 0 && len <= 16, "invalid pseudo-LZX code length");
                lens[i++] = len;
            } else {
                unsigned slot = (s - 23) % 8;
                size_t run = slot < 3 ? slot + 1 : (1U << (slot - 1)) + b.bits(slot - 1);
                need(run <= lens.size() - i && (s >= 31 || i), "invalid pseudo-LZX code length run");
                if (s >= 31)
                    std::copy_n(previous->begin() + i, run, lens.begin() + i);
                else
                    std::fill_n(lens.begin() + i, run, lens[i - 1]);
                i += run;
            }
        }
        previous = &lens;
    }
    return blocks;
}
} // namespace
Bytes pseudo_lzx(View src, View patch, size_t size, const OffsetMap *mapping) {
    if (!size && patch.empty())
        return {};
    Bits b(patch);
    need(!b.bits(1), "pseudo-LZX basis rift tables not supported");
    auto blocks = tables(b);
    need(blocks.front().start <= src.size(), "missing initial pseudo-LZX tables");
    Bytes out(size);
    size_t pos = 0, block = 0;
    std::array<uint64_t, 3> recent{};
    while (pos < size) {
        while (block + 1 < blocks.size() && blocks[block + 1].start <= src.size() + pos)
            ++block;
        View lens = blocks[block].lens;
        Tree main(lens.first(600)), lengths(lens.subspan(600, 256)), aligned(lens.last(16));
        auto limit = block + 1 < blocks.size() ? blocks[block + 1].start : UINT64_MAX;
        while (pos < size && src.size() + pos < limit) {
            unsigned sym = main.read(b);
            if (sym < 256) {
                out[pos++] = sym;
                continue;
            }
            unsigned slot = (sym - 256) >> 3;
            uint64_t distance;
            if (slot < 3) {
                unsigned width = 14 + 2 * slot;
                int64_t delta = int64_t(b.bits(width)) - (1LL << (width - 1));
                auto base = slot == 2 ? 0xa000 : slot == 1 ? 0x2000 : 0;
                delta += delta < 0 ? -base : base;
                distance = uint64_t(int64_t(src.size()) - (mapping ? mapping->delta(pos) : 0) + delta);
            } else if (slot == 3)
                distance = uint64_t(int64_t(src.size()) - (mapping ? mapping->delta(pos) : 0));
            else if (slot <= 6)
                distance = recent[slot - 4];
            else {
                if (slot == 7)
                    slot = !b.bits(1) ? 43 + b.bits(2) : !b.bits(1) ? 47 + b.bits(3) : 55 + b.bits(4);
                if (slot <= 10)
                    distance = slot - 7;
                else {
                    unsigned width = (slot - 9) / 2;
                    uint64_t top = 2 + ((slot - 11) % 2);
                    distance = top << width;
                    if (width < 4)
                        distance |= b.bits(width);
                    else {
                        distance |= b.bits(width - 4) << 4;
                        distance |= aligned.read(b);
                    }
                }
            }
            uint64_t len = ((sym - 256) & 7) + 1;
            if (len == 1) {
                len = lengths.read(b);
                if (!len) {
                    unsigned width = 8;
                    while (!b.bits(1))
                        need(++width < 32, "invalid pseudo-LZX match length");
                    len = (1ULL << width) + b.bits(width);
                }
                len += 8;
            }
            need(distance && distance <= src.size() + pos && len <= size - pos,
                 "pseudo-LZX match out of bounds");
            if (distance != recent[0]) {
                if (distance != recent[1])
                    recent[2] = recent[1];
                recent[1] = recent[0];
                recent[0] = distance;
            }
            while (len) {
                auto count = len;
                if (slot == 3 && mapping) {
                    count = std::min<uint64_t>(count, mapping->next(pos) - int64_t(pos));
                    distance = uint64_t(int64_t(src.size()) - mapping->delta(pos));
                    need(distance && distance <= src.size() + pos,
                         "pseudo-LZX mapped range out of bounds");
                }
                auto from = src.size() + pos - distance;
                size_t rem = size_t(count);
                if (from < src.size()) {
                    size_t take = std::min(rem, src.size() - size_t(from));
                    std::memcpy(out.data() + pos, src.data() + from, take);
                    from += take;
                    pos += take;
                    rem -= take;
                }
                if (rem) {
                    size_t ofrom = size_t(from - src.size());
                    size_t dist = pos - ofrom;
                    if (dist >= rem) {
                        std::memcpy(out.data() + pos, out.data() + ofrom, rem);
                        pos += rem;
                    } else if (dist == 1) {
                        std::memset(out.data() + pos, out[ofrom], rem);
                        pos += rem;
                    } else {
                        for (size_t j = 0; j < rem; ++j, ++ofrom, ++pos)
                            out[pos] = out[ofrom];
                    }
                }
                len -= count;
            }
        }
    }
    b.finish();
    return out;
}
Bytes pseudo_lzx_paged(const wt_spill::SpillFile &src_file, size_t src_size, View patch, size_t size,
                       const OffsetMap *mapping) {
    if (!size && patch.empty())
        return {};
    Bits b(patch);
    need(!b.bits(1), "pseudo-LZX basis rift tables not supported");
    auto blocks = tables(b);
    need(blocks.front().start <= src_size, "missing initial pseudo-LZX tables");
    Bytes out(size);
    // 4 MiB 2-way set-associative 64 KiB page cache (exact 1:1 match with
    // SpillFile::kChunkShift = 16 so every miss inflates only 1 chunk, not 32).
    constexpr size_t kPageShift = 16; // 64 KiB
    constexpr size_t kPageSize = size_t(1) << kPageShift;
    constexpr size_t kSets = 32;
    constexpr size_t kSlots = kSets * 2; // 64 slots = 4 MiB
    std::array<std::vector<uint8_t>, kSlots> pages;
    std::array<uint64_t, kSlots> page_ids;
    page_ids.fill(UINT64_MAX);
    std::array<uint8_t, kSets> set_lru{};
    auto fetch_page = [&](uint64_t pid) -> const uint8_t * {
        const size_t set = size_t(pid & (kSets - 1));
        const size_t s0 = set * 2;
        const size_t s1 = s0 + 1;
        size_t slot;
        if (page_ids[s0] == pid) {
            set_lru[set] = 0;
            return pages[s0].data();
        }
        if (page_ids[s1] == pid) {
            set_lru[set] = 1;
            return pages[s1].data();
        }
        slot = set_lru[set] ? s0 : s1;
        if (pages[slot].size() != kPageSize)
            pages[slot].resize(kPageSize);
        const size_t base = size_t(pid << kPageShift);
        const size_t want = std::min(kPageSize, src_size - base);
        src_file.pread_exact(base, pages[slot].data(), want);
        page_ids[slot] = pid;
        set_lru[set] = uint8_t(slot & 1);
        return pages[slot].data();
    };
    size_t pos = 0, block = 0;
    std::array<uint64_t, 3> recent{};
    while (pos < size) {
        while (block + 1 < blocks.size() && blocks[block + 1].start <= src_size + pos)
            ++block;
        View lens = blocks[block].lens;
        Tree main(lens.first(600)), lengths(lens.subspan(600, 256)), aligned(lens.last(16));
        auto limit = block + 1 < blocks.size() ? blocks[block + 1].start : UINT64_MAX;
        while (pos < size && src_size + pos < limit) {
            unsigned sym = main.read(b);
            if (sym < 256) {
                out[pos++] = sym;
                continue;
            }
            unsigned slot = (sym - 256) >> 3;
            uint64_t distance;
            if (slot < 3) {
                unsigned width = 14 + 2 * slot;
                int64_t delta = int64_t(b.bits(width)) - (1LL << (width - 1));
                auto base = slot == 2 ? 0xa000 : slot == 1 ? 0x2000 : 0;
                delta += delta < 0 ? -base : base;
                distance = uint64_t(int64_t(src_size) - (mapping ? mapping->delta(pos) : 0) + delta);
            } else if (slot == 3)
                distance = uint64_t(int64_t(src_size) - (mapping ? mapping->delta(pos) : 0));
            else if (slot <= 6)
                distance = recent[slot - 4];
            else {
                if (slot == 7)
                    slot = !b.bits(1) ? 43 + b.bits(2) : !b.bits(1) ? 47 + b.bits(3) : 55 + b.bits(4);
                if (slot <= 10)
                    distance = slot - 7;
                else {
                    unsigned width = (slot - 9) / 2;
                    uint64_t top = 2 + ((slot - 11) % 2);
                    distance = top << width;
                    if (width < 4)
                        distance |= b.bits(width);
                    else {
                        distance |= b.bits(width - 4) << 4;
                        distance |= aligned.read(b);
                    }
                }
            }
            uint64_t len = ((sym - 256) & 7) + 1;
            if (len == 1) {
                len = lengths.read(b);
                if (!len) {
                    unsigned width = 8;
                    while (!b.bits(1))
                        need(++width < 32, "invalid pseudo-LZX match length");
                    len = (1ULL << width) + b.bits(width);
                }
                len += 8;
            }
            need(distance && distance <= src_size + pos && len <= size - pos,
                 "pseudo-LZX match out of bounds");
            if (distance != recent[0]) {
                if (distance != recent[1])
                    recent[2] = recent[1];
                recent[1] = recent[0];
                recent[0] = distance;
            }
            while (len) {
                auto count = len;
                if (slot == 3 && mapping) {
                    count = std::min<uint64_t>(count, mapping->next(pos) - int64_t(pos));
                    distance = uint64_t(int64_t(src_size) - mapping->delta(pos));
                    need(distance && distance <= src_size + pos,
                         "pseudo-LZX mapped range out of bounds");
                }
                auto from = src_size + pos - distance;
                size_t rem = size_t(count);
                while (rem && from < src_size) {
                    const uint64_t pid = uint64_t(from) >> kPageShift;
                    const size_t in_page = size_t(from & (kPageSize - 1));
                    const size_t take = std::min({rem, src_size - size_t(from), kPageSize - in_page});
                    const uint8_t *pg = fetch_page(pid);
                    std::memcpy(out.data() + pos, pg + in_page, take);
                    from += take;
                    pos += take;
                    rem -= take;
                }
                if (rem) {
                    size_t ofrom = size_t(from - src_size);
                    size_t dist = pos - ofrom;
                    if (dist >= rem) {
                        std::memcpy(out.data() + pos, out.data() + ofrom, rem);
                        pos += rem;
                    } else if (dist == 1) {
                        std::memset(out.data() + pos, out[ofrom], rem);
                        pos += rem;
                    } else {
                        for (size_t j = 0; j < rem; ++j, ++ofrom, ++pos)
                            out[pos] = out[ofrom];
                    }
                }
                len -= count;
            }
        }
    }
    b.finish();
    return out;
}
} // namespace psfx::detail
