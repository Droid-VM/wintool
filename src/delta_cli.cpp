#include "delta_cli.hpp"
#include <vector>
#include <climits>
#include <algorithm>
#include <bit>
#include <map>
#include <string>

namespace psfx::detail {
std::optional<CliLayout> CliLayout::read(Bits &b) {
    if (!b.bits(1))
        return {};
    CliLayout layout;
    for (auto &v : layout.directory)
        v = uint32_t(b.bits(32));
    layout.heap_widths = uint32_t(b.bits(3));
    layout.valid = b.bits(64);
    for (unsigned i = 0; i < 64; ++i)
        if ((layout.valid >> i) & 1)
            layout.rows[i] = uint32_t(b.bits(32));
    return layout;
}
CliLayout CliLayout::of(const Bytes &image, size_t start, size_t length) {
    need(start <= image.size() && length <= image.size() - start && length >= 24, "truncated CLR metadata");
    auto get = [&](size_t pos, unsigned width) {
        need(pos <= length && width <= length - pos, "truncated CLR metadata");
        uint32_t value = 0;
        for (unsigned i = 0; i < width; ++i)
            value |= uint32_t(image[start + pos + i]) << (i * 8);
        return value;
    };
    CliLayout layout;
    size_t p = 16 + size_t(get(12, 4)), tables = 0;
    layout.directory[0] = uint32_t(start);
    layout.directory[1] = uint32_t(length);
    layout.directory[3] = get(p + 2, 2);
    layout.directory[4] = uint32_t(start + p + 4);
    p += 4;
    for (unsigned i = 0; i < layout.directory[3] && i < 8; ++i) {
        const auto off = get(p, 4), size = get(p + 4, 4);
        p += 8;
        std::string name;
        while (auto ch = get(p++, 1))
            name += char(ch);
        p = (p + 3) & ~size_t(3);
        const unsigned slot = name == "#Strings" ? 5
                              : name == "#US"    ? 7
                              : name == "#Blob"  ? 9
                              : name == "#GUID"  ? 11
                              : name == "#~"     ? 13
                                                 : 0;
        need(slot, "unsupported CLR stream");
        layout.directory[slot] = uint32_t(start + off);
        layout.directory[slot + 1] = size;
        if (slot == 13)
            tables = off;
    }
    need(tables, "missing compressed CLR tables");
    layout.heap_widths = get(tables + 6, 1);
    layout.valid = get(tables + 8, 4) | uint64_t(get(tables + 12, 4)) << 32;
    size_t at = tables + 24;
    for (unsigned i = 0; i < 64; ++i)
        if ((layout.valid >> i) & 1) {
            layout.rows[i] = get(at, 4);
            at += 4;
        }
    return layout;
}
namespace {
// PA31 normalizes signature blobs in place. This is the codec's prefix
// traversal, not a CLR signature rewriter: it retains the source encoding
// length and does not visit generic arguments or instantiate any types.
// A traversal that reaches the end of its blob stops there; the bytes it already
// mapped stay mapped. An inferred i386 relocation can rewrite signature bytes
// before this runs (Windows.ApplicationModel.winmd 9278), and MSDelta then
// normalizes the blob only as far as it reaches.
struct BlobEnd {};
class Signature {
    std::span<uint8_t> bytes;
    const std::array<OffsetMap, 68> &maps;
    size_t pos = 0;
    uint64_t &budget;
    uint8_t next() {
        if (pos >= bytes.size())
            throw BlobEnd{};
        need(budget, "excessive CLR signature traversal");
        --budget;
        return bytes[pos++];
    }
    uint32_t integer() {
        auto a = next();
        if (a < 0x80)
            return a;
        if (a < 0xc0)
            return uint32_t(a & 0x3f) << 8 | next();
        // An invalid lead byte (an inferred relocation can write one) ends the
        // traversal too (Windows.ApplicationModel.winmd 1591, checked with ApplyDeltaB).
        if (a >= 0xe0 || bytes.size() - pos < 3)
            throw BlobEnd{};
        const uint32_t v = uint32_t(a & 0x1f) << 24 | uint32_t(bytes[pos]) << 16 |
                           uint32_t(bytes[pos + 1]) << 8 | bytes[pos + 2];
        // MSDelta adds 3 to the byte after the lead byte where it should have
        // advanced by 3, and goes on reading at that byte (disassembly of
        // UpdateCompression.dll; DocumentFormat.OpenXml 28000.2134, whose type
        // references are past row 0xfff).
        bytes[pos] = uint8_t(bytes[pos] + 3);
        return v;
    }
    void type_token() {
        size_t start = pos;
        uint32_t v = integer(), tag = v & 3;
        // MSDelta maps both packed TypeDef and TypeRef signature tags via
        // the TypeDef rift. Ordinary metadata columns use their actual tags.
        if (tag != 3)
            v = uint32_t(maps[tag == 2 ? 31 : 6].map(v >> 2)) * 4 + tag;
        // Only an encoding that fits what was read is written. Nothing read
        // counts as 4 bytes (see integer), so a 4-byte token stays.
        if (v < 0x80) {
            bytes[start] = uint8_t(v);
        } else if (v < 0x4000 && pos - start >= 2) {
            bytes[start] = uint8_t(0x80 | v >> 8);
            bytes[start + 1] = uint8_t(v);
        }
    }
    void modifiers() {
        while (pos < bytes.size()) {
            auto k = bytes[pos];
            if ((k & 0xf0) == 0x40)
                next();
            else if (k == 0x1f || k == 0x20) {
                next();
                type_token();
            } else
                return;
        }
    }
    bool type() {
        size_t arrays = 0;
        bool generic = false;
        while (pos < bytes.size()) {
            auto k = next();
            if (k == 0x15) {
                generic = true;
                continue;
            }
            if (k == 0x14) {
                ++arrays;
                continue;
            }
            if (k == 0x0f || k == 0x1d) {
                modifiers();
                continue;
            }
            if (k == 0x11 || k == 0x12)
                type_token();
            else if (k == 0x13 || k == 0x1e)
                integer();
            else if (!((k >= 1 && k <= 14) || k == 0x18 || k == 0x19 || k == 0x1c))
                return false;
            while (!generic && arrays) {
                --arrays;
                integer();
                for (unsigned group = 0; group < 2; ++group) {
                    auto count = integer(); // too large a count stops at the blob's end
                    for (uint32_t i = 0; i < count; ++i)
                        integer();
                }
            }
            return true;
        }
        return false;
    }
    bool param() {
        modifiers();
        if (pos < bytes.size()) {
            if (bytes[pos] == 1 || bytes[pos] == 0x16)
                return true;
            if (bytes[pos] == 0x10)
                next();
        }
        return type();
    }

  public:
    Signature(std::span<uint8_t> heap, const std::array<OffsetMap, 68> &m, uint64_t &limit)
        : bytes(heap), maps(m), budget(limit) {
        // A size running past the heap leaves no blob to visit
        // (Microsoft.Management.Infrastructure.Native 9818; stopping the whole
        // pass or cutting the blob at the heap end gives the same output there).
        uint32_t n = next();
        if (n >= 0xe0)
            throw BlobEnd{};
        const unsigned more = n < 0x80 ? 0 : n < 0xc0 ? 1 : 3;
        n &= more == 3 ? 0x1f : more ? 0x3f : 0x7f;
        for (unsigned i = 0; i < more; ++i)
            n = n << 8 | next();
        bytes = n <= bytes.size() - pos ? bytes.subspan(pos, n) : std::span<uint8_t>{};
        pos = 0;
    }
    void apply(unsigned table) {
        if (bytes.empty())
            return;
        if (table == 27) {
            type();
            return;
        }
        auto kind = next();
        if (table == 17 && kind == 7) {
            integer();
            while (pos < bytes.size() && (bytes[pos] & 0xf0) == 0x40)
                next();
            if (pos < bytes.size() && bytes[pos] == 0x10)
                next();
            type();
            return;
        }
        if (table == 4 || kind == 6) {
            modifiers();
            type();
            return;
        }
        // A parameter count rewritten by an inferred relocation can be huge
        // (Windows.Devices.winmd 9278); the traversal still stops at the blob end.
        unsigned n = integer();
        if (table == 23 ? !type() : !param())
            return;
        // A VOID or TYPEDBYREF parameter is not consumed: once a parameter leaves
        // the position unchanged, the remaining ones would only repeat it (a huge
        // relocated count in Windows.Devices.winmd 9278).
        for (size_t before = pos; n-- && param() && pos != before; before = pos) {
            need(budget, "excessive CLR parameter traversal");
            --budget;
        }
    }
};
void normalize_signatures(std::span<uint8_t> heap, const std::map<uint32_t, unsigned> &list,
                          const std::array<OffsetMap, 68> &maps) {
    uint64_t budget = 8 * uint64_t(heap.size()) + 1024;
    for (auto [offset, table] : list) {
        // A blob index rewritten by an inferred relocation can point past the heap
        // (Microsoft.Management.Infrastructure.Native 9278): there is no blob to visit.
        if (offset >= heap.size())
            continue;
        try {
            Signature(heap.subspan(offset), maps, budget).apply(table);
        } catch (const BlobEnd &) {
        }
    }
}
void map_il(Bytes &image, uint32_t va, const std::function<size_t(uint32_t, size_t)> &locate,
            const std::array<OffsetMap, 68> &maps, uint64_t &budget) {
    auto head = locate(va, 1);
    size_t header, size;
    if ((image[head] & 3) == 2) {
        header = 1;
        size = image[head] >> 2;
    } else {
        head = locate(va, 12);
        need((image[head] & 3) == 3, "invalid IL method header");
        header = 4 * (image[head + 1] >> 4);
        need(header >= 12, "invalid IL method header length");
        size = 0;
        for (unsigned j = 0; j < 4; ++j)
            size |= size_t(image[head + 4 + j]) << (j * 8);
    }
    need(size <= budget && size <= image.size() && header <= image.size() - size,
         "excessive or invalid managed method span");
    budget -= size;
    head = locate(va, header + size);
    const auto end = head + header + size;
    for (size_t p = head + header; p < end;) {
        unsigned op = image[p++], bytes = 0;
        bool token = false;
        if (op == 0xfe) {
            need(p < end, "truncated two-byte IL instruction");
            op = 0x100 + image[p++];
        }
        if (op == 0x27 || op == 0x28 || op == 0x6f || (op >= 0x70 && op <= 0x75) || op == 0x79 ||
            (op >= 0x7b && op <= 0x81) || op == 0x8c || op == 0x8d || op == 0x8f ||
            (op >= 0xa3 && op <= 0xa5) || op == 0xc2 || op == 0xc6 || op == 0xd0 || op == 0x106 ||
            op == 0x107 || op == 0x115 || op == 0x116 || op == 0x11c) {
            token = true;
            bytes = 4;
        } else if (op == 0x20 || op == 0x22 || op == 0x29 || (op >= 0x38 && op <= 0x45) || op == 0xdd)
            bytes = 4;
        else if (op == 0x21 || op == 0x23)
            bytes = 8;
        else if (op >= 0x109 && op <= 0x10e)
            bytes = 2;
        else if ((op >= 0x0e && op <= 0x13) || op == 0x1f || (op >= 0x2b && op <= 0x37) || op == 0xde ||
                 op == 0x112 || op == 0x119)
            bytes = 1;
        need(bytes <= end - p, "truncated IL operand");
        if (token && (image[p + 3] < 64 || image[p + 3] == 0x70)) {
            unsigned table = image[p + 3];
            auto rid = image[p] | uint32_t(image[p + 1]) << 8 | uint32_t(image[p + 2]) << 16;
            auto value = maps[table == 0x70 ? 1 : 4 + table].map(rid);
            need(value >= 0 && value <= 0xffffff, "invalid mapped IL token");
            for (unsigned j = 0; j < 3; ++j)
                image[p + j] = uint8_t(uint32_t(value) >> (j * 8));
        }
        if (op == 0x45) {
            uint32_t count = 0;
            for (unsigned j = 0; j < 4; ++j)
                count |= uint32_t(image[p + j]) << (j * 8);
            need(count <= (end - p - 4) / 4, "invalid IL switch extent");
            p += size_t(count) * 4;
        }
        p += bytes;
    }
}
} // namespace
void CliLayout::normalize_tables(Bytes &image, size_t start, size_t length, const OffsetMap &rvas,
                                 const std::function<size_t(uint32_t, size_t)> &locate,
                                 OffsetMap &window, std::vector<std::tuple<size_t, size_t, uint8_t>> *bodies,
                                 std::vector<std::pair<int64_t, int64_t>> *gaps) const {
    size_t anchor_budget = 1U << 20;
    auto add = [&](int64_t src, int64_t dst) {
        need(anchor_budget > 0, "excessive managed file offset map");
        --anchor_budget;
        window.add(dst, src - dst);
    };
    uint64_t il_budget = uint64_t(image.size()) * 4;
    // LZX slot 3 follows correspondence between file offsets. Token rifts
    // are indexed by source RID, while this map is indexed by target byte.
    bool anchor_layout = mapped;
    auto anchor = [&](int64_t src, int64_t target, unsigned unit, int first, const OffsetMap &indices) {
        if (!anchor_layout)
            return;

        add(src, target + unit * indices.delta(first));
        for (const auto &[pos, delta] : indices.entries()) {
            if (pos > first)
                add(src + (pos - first) * unit, target + (pos - first + delta) * unit);
        }
    };
    // Target bytes between two heap runs (new heap data) belong to no CLR run:
    // a section rift there still counts (see prepare_pe).
    auto heap_gaps = [&](int64_t target, int64_t size, const OffsetMap &indices) {
        if (!mapped || !gaps)
            return;
        std::vector<std::pair<int64_t, int64_t>> points{{0, indices.delta(0)}};
        for (const auto &[pos, delta] : indices.entries())
            if (pos > 0 && pos < size)
                points.emplace_back(pos, delta);
        std::vector<std::pair<int64_t, int64_t>> runs; // target start, end
        for (size_t i = 0; i < points.size(); ++i) {
            const int64_t end = i + 1 < points.size() ? points[i + 1].first : size;
            if (end > points[i].first)
                runs.emplace_back(points[i].first + points[i].second, end + points[i].second);
        }
        std::sort(runs.begin(), runs.end());
        int64_t reach = INT64_MIN;
        for (size_t i = 0; i + 1 < runs.size(); ++i) {
            reach = std::max(reach, runs[i].second);
            if (reach >= 0 && reach < runs[i + 1].first)
                gaps->emplace_back(target + reach, target + runs[i + 1].first);
        }
    };
    if (!(!directory[2] && uint64_t(directory[0]) + directory[1] <= max_file && directory[1] >= 24 &&
          start <= image.size() && length <= image.size() - start && length >= 24)) {
        char detail[160];
        snprintf(detail, sizeof detail, " (target root %lld size %lld flag %lld, source length %zu, mapped %d)",
                 (long long)directory[0], (long long)directory[1], (long long)directory[2], length, int(mapped));
        throw std::runtime_error(std::string("incompatible CLR metadata extent") + detail);
    }
    auto get = [&](size_t pos, unsigned width) {
        need(pos <= length && width <= length - pos, "truncated CLR metadata");
        uint32_t value = 0;
        for (unsigned i = 0; i < width; ++i)
            value |= uint32_t(image[start + pos + i]) << (i * 8);
        return value;
    };
    need(get(0, 4) == 0x424a5342, "missing CLR metadata signature");
    size_t vers = get(12, 4);
    need(vers > 0 && vers <= length - 20 && vers % 4 == 0, "invalid CLR version header");
    size_t p = 16 + vers;
    auto count = get(p + 2, 2);
    const int64_t header_shift = int64_t(directory[4]) - int64_t(directory[0] + p + 4);
    const bool pure_header_shift =
        !mapped && header_shift != 0 && int64_t(directory[1]) - int64_t(length) == header_shift;
    need(count == directory[3] && count <= 8 && (pure_header_shift || !header_shift),
         "incompatible CLR stream header");
    // An unmapped layout whose metadata version string changed length ("v2.0"
    // to "v4.0.30319") moves the stream headers and every stream by the same
    // amount. ApplyDeltaB anchors each heap stream at its target offset, not
    // the stream headers or #~ (IIS web.management resources satellite 8115
    // en-us: an anchor at the headers mismatches, stream anchors match).
    // An unmapped layout whose streams or tables resized/dropped (e.g.
    // Appx.PackageManager.Commands.Resources 28020.2207 zh-cn, 1288 -> 608
    // bytes with empty index maps) still anchors each heap stream and surviving
    // metadata table at its target offset.
    bool layout_changed = !mapped && !pure_header_shift && length != directory[1];
    p += 4;
    const std::map<std::string, unsigned> slots{
        {"#Strings", 5}, {"#US", 7}, {"#Blob", 9}, {"#GUID", 11}, {"#~", 13}};
    std::map<std::string, std::pair<size_t, size_t>> streams;
    for (unsigned i = 0; i < count; ++i) {
        size_t off = get(p, 4), size = get(p + 4, 4);
        p += 8;
        std::string name;
        while (auto ch = get(p++, 1)) {
            need(name.size() < 32, "invalid CLR stream name");
            name += char(ch);
        }
        p = (p + 3) & ~size_t(3);
        auto slot = slots.find(name);
        need(slot != slots.end() && off <= length && size <= length - off &&
                 directory[slot->second] >= directory[0] &&
                 uint64_t(directory[slot->second]) + directory[slot->second + 1] <=
                     uint64_t(directory[0]) + directory[1] &&
                 streams.emplace(name, std::pair{off, size}).second,
             "changed or unsupported CLR stream layout");
        const bool stream_same =
            int64_t(directory[0] + off) + header_shift == int64_t(directory[slot->second]) &&
            size == directory[slot->second + 1];
        if (!mapped && !stream_same) {
            need(!pure_header_shift, "changed or unsupported CLR stream layout");
            layout_changed = true;
        }
    }
    need(streams.contains("#~"), "missing compressed CLR tables");
    for (const auto &[name, span] : streams) {
        need(span.first >= p, "CLR stream overlaps its headers");
        auto slot = slots.at(name);
        need(directory[slot] >= uint64_t(directory[0]) + p, "target CLR stream overlaps its headers");
        for (const auto &[other, s] : streams) {
            need(other == name || span.first + span.second <= s.first ||
                     s.first + s.second <= span.first,
                 "overlapping CLR streams");
            auto k = slots.at(other);
            need(name == other || uint64_t(directory[slot]) + directory[slot+1] <= directory[k] ||
                     uint64_t(directory[k]) + directory[k+1] <= directory[slot],
                 "overlapping target CLR streams");
        }
    }
    auto [tables, size] = streams.at("#~");
    need(size >= 24, "truncated CLR tables");
    auto old_widths = get(tables + 6, 1);
    auto source_valid = get(tables + 8, 4) | (uint64_t(get(tables + 12, 4)) << 32);
    need(old_widths <= 7, "incompatible CLR table header");
    if (!mapped && (old_widths != heap_widths || source_valid != valid)) {
        need(!pure_header_shift, "incompatible CLR table header");
        layout_changed = true;
    }
    size_t at = tables + 24, end = tables + size;
    std::array<uint32_t, 64> before{};
    for (unsigned i = 0; i < 64; ++i)
        if ((source_valid >> i) & 1) {
            need(at <= end && end - at >= 4, "truncated CLR row counts");
            before[i] = get(at, 4);
            at += 4;
            if (!mapped && before[i] != rows[i]) {
                need(!pure_header_shift, "changed CLR table row count");
                layout_changed = true;
            }
        }
    anchor_layout = mapped || layout_changed;
    for (const auto &[name, span] : streams) {
        if (name == "#~")
            continue;
        unsigned slot = (slots.at(name) - 5) / 2;
        if (header_shift && !anchor_layout)
            add(int64_t(start + span.first), int64_t(directory[slots.at(name)]));
        anchor(start + span.first, directory[slots.at(name)], slot == 3 ? 16 : 1, slot == 3,
               indices[slot]);
        if (slot != 3)
            heap_gaps(directory[slots.at(name)], span.second, indices[slot]);
    }
    // Column numbers below 64 are simple table indices. Named columns are
    // fixed fields, heap offsets, or tagged (coded) table indices, ECMA-335 II.22.
    enum : unsigned {
        W = 64,
        D,
        RVA,
        Str,
        Guid,
        Blob,
        TypeRef,
        Constant,
        Attribute,
        Marshal,
        Security,
        MemberParent,
        Semantics,
        Method,
        Forwarded,
        Impl,
        AttrType,
        Scope,
        Owner
    };
    std::vector<std::vector<unsigned>> columns{{W, Str, Guid, Guid, Guid},
                                                            {Scope, Str, Str},
                                                            {D, Str, Str, TypeRef, 4, 6},
                                                            {4},
                                                            {W, Str, Blob},
                                                            {6},
                                                            {RVA, W, W, Str, Blob, 8},
                                                            {8},
                                                            {W, W, Str},
                                                            {2, TypeRef},
                                                            {MemberParent, Str, Blob},
                                                            {W, Constant, Blob},
                                                            {Attribute, AttrType, Blob},
                                                            {Marshal, Blob},
                                                            {W, Security, Blob},
                                                            {W, D, 2},
                                                            {D, 4},
                                                            {Blob},
                                                            {2, 20},
                                                            {20},
                                                            {W, Str, TypeRef},
                                                            {2, 23},
                                                            {23},
                                                            {W, Str, Blob},
                                                            {W, 6, Semantics},
                                                            {2, Method, Method},
                                                            {Str},
                                                            {Blob},
                                                            {W, Forwarded, Str, 26},
                                                            {RVA, 4},
                                                            {D, D},
                                                            {D},
                                                            {D, W, W, W, W, D, Blob, Str, Str},
                                                            {D},
                                                            {D, D, D},
                                                            {W, W, W, W, D, Blob, Str, Str, Blob},
                                                            {D, 35},
                                                            {D, D, D, 35},
                                                            {D, Str, Blob},
                                                            {D, D, Str, Str, Impl},
                                                            {D, D, Str, Impl},
                                                            {2, 2},
                                                            {W, W, Owner, Str},
                                                            {Method, Blob},
                                                            {42, TypeRef}};
    if (generic_kind)
        columns[42].push_back(TypeRef);
    struct Coded {
        unsigned bits;
        std::vector<unsigned> tables;
    };
    static const Coded coded[] = {
        {2, {2, 1, 27}},
        {2, {4, 8, 23}},
        {5, {6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43}},
        {1, {4, 8}},
        {2, {2, 6, 32}},
        {3, {2, 1, 26, 6, 27}},
        {1, {20, 23}},
        {1, {6, 10}},
        {1, {4, 6}},
        {2, {38, 35, 39}},
        {3, {64, 64, 6, 10}},
        {2, {0, 26, 35, 1}},
        {1, {2, 6}}};
    auto width = [&](unsigned c, const auto &counts, unsigned heaps) -> unsigned {
        if (c < W)
            return counts[c] >= 65536 ? 4 : 2;
        if (c == W)
            return 2;
        if (c == D || c == RVA)
            return 4;
        if (c == Str || c == Guid || c == Blob)
            return (heaps & (1U << (c - Str))) ? 4 : 2;
        const auto &kind = coded[c - TypeRef];
        for (auto t : kind.tables)
            if (t < 64 && counts[t] >= (65536U >> kind.bits))
                return 4;
        return 2;
    };
    need(!((source_valid | valid) >> columns.size()), "unsupported managed metadata table");
    std::map<uint32_t, unsigned> signatures;
    size_t dest_at = size_t(directory[13]) + 24 + 4 * std::popcount(valid);
    const uint64_t dest_end = uint64_t(directory[13]) + directory[14];
    const std::array<uint8_t, 2> zeros{};
    auto zero = std::search(image.begin(), image.end(), zeros.begin(), zeros.end()) - image.begin();
    for (size_t t = 0; t < columns.size(); ++t) {
        size_t stride = 0, dst_stride = 0;
        bool equal = true;
        for (auto c : columns[t]) {
            auto a = width(c, before, old_widths), b = width(c, rows, heap_widths);
            equal &= a == b;
            stride += a;
            dst_stride += b;
        }
        need(at <= end && before[t] <= (end - at) / stride, "invalid CLR table extent");
        need(dest_at <= dest_end && rows[t] <= (dest_end - dest_at) / dst_stride,
             "invalid target CLR table extent");
        auto &map = indices[4 + t];
        auto positions = [&](uint32_t row) {
            int64_t src = int64_t(start + at) + int64_t(row - 1) * int64_t(stride);
            int64_t dst = int64_t(dest_at) + (map.map(row) - 1) * int64_t(dst_stride);
            return std::pair{src, dst};
        };
        const bool anchors = anchor_layout && before[t] && rows[t];
        if (anchors && equal)
            anchor(start + at, dest_at, stride, 1, map);
        if (anchors && !equal)
            for (uint32_t r = 1; r < before[t]; ++r) {
                auto [src, dst] = positions(r);
                add(src, dst);
            }
        size_t field = 0, dst_field = 0;
        for (size_t col = 0; col < columns[t].size(); ++col) {
            unsigned c = columns[t][col], bytes = width(c, before, old_widths),
                     new_bytes = width(c, rows, heap_widths);
            bool last = col + 1 == columns[t].size();
            if (anchors && bytes != new_bytes) {
                need(size_t(zero) + 2 <= image.size(), "managed widening needs a zero word");
                for (uint32_t r = 1; r < before[t]; ++r) {
                    auto [src, dst] = positions(r);
                    src += field;
                    dst += dst_field;
                    if (bytes < new_bytes) {
                        add(zero, dst + 2);
                        if (!last)
                            add(src + 2, dst + 4);
                    } else if (!last)
                        add(src + 4, dst + 2);
                }
            }
            // MSDelta leaves the body of the last MethodDef row untouched: the
            // final .cctor of Appx.PackageManager.Commands.dll keeps its source
            // tokens. Skipping the body at the highest RVA instead breaks
            // vmconnect.exe, whose last row is not the highest.
            if (c != W && c != D)
                for (size_t row = 0; row < before[t]; ++row) {
                    auto pos = at + row * stride + field;
                    auto v = get(pos, bytes);
                    if (!v)
                        continue;
                    int64_t next = v;
                    if (c == RVA) {
                        // ApplyDeltaB reads machine code as a method body too: a native
                        // method that starts with 6a 08 (_EH_prolog3, push 8) has a tiny
                        // header of 26 bytes, whose CALLs keep their rel32
                        // (microsoft.appv.appvclientcomconsumer.dll wow64 28000.2134).
                        // A fat header counts when it has 12 bytes or more and the
                        // body lies in the section (tried with ApplyDeltaB).
                        if (t == 6 && field == 0 && bodies && (get(at + row * stride + 4, 2) & 3)) {
                            auto head = locate(uint32_t(v), 1);
                            size_t span = 0;
                            if ((image[head] & 3) == 2)
                                span = 1 + (image[head] >> 2);
                            else if ((image[head] & 3) == 3 && image.size() - head >= 12 &&
                                     (image[head + 1] >> 4) >= 3)
                                span = 4 * size_t(image[head + 1] >> 4) +
                                       (image[head + 4] | size_t(image[head + 5]) << 8 |
                                        size_t(image[head + 6]) << 16 | size_t(image[head + 7]) << 24);
                            if (span && span <= image.size() - head)
                                try {
                                    locate(uint32_t(v), span);
                                    bodies->emplace_back(head, span, 1);
                                } catch (const std::runtime_error &) {
                                }
                        }
                        // The file extent of each IL body (header and code, not its
                        // EH sections): data for the E8 transform of an IL-only image.
                        if (t == 6 && field == 0 && bodies && !(get(at + row * stride + 4, 2) & 3)) {
                            auto head = locate(uint32_t(v), 1);
                            if ((image[head] & 3) == 2)
                                bodies->emplace_back(head, 1 + (image[head] >> 2), 1);
                            else {
                                head = locate(uint32_t(v), 12);
                                size_t code = image[head + 4] | size_t(image[head + 5]) << 8 |
                                              size_t(image[head + 6]) << 16 | size_t(image[head + 7]) << 24;
                                bodies->emplace_back(head, 4 * size_t(image[head + 1] >> 4) + code, 1);
                            // Catch clause class tokens in the EH sections are data as
                            // well (System.Management.Automation 1591); a finally
                            // clause holds no token (iisclient.dll's E8 bytes there
                            // do take the transform).
                            if ((image[head] & 3) == 3 && (image[head] & 8)) {
                                uint32_t at = (uint32_t(v) + 4 * uint32_t(image[head + 1] >> 4) + uint32_t(code) + 3) & ~3U;
                                for (unsigned guard = 0; guard < 64; ++guard) {
                                    auto sec = locate(at, 4);
                                    const unsigned kind = image[sec];
                                    const bool fat = kind & 0x40;
                                    const size_t span = fat ? (image[sec + 1] | size_t(image[sec + 2]) << 8 |
                                                               size_t(image[sec + 3]) << 16)
                                                            : image[sec + 1];
                                    if (!(kind & 1) || span < 4)
                                        break;
                                    const size_t clause = fat ? 24 : 12, token = fat ? 20 : 8;
                                    sec = locate(at, span);
                                    for (size_t c = 0; c + clause <= span - 4; c += clause) {
                                        auto p = sec + 4 + c;
                                        size_t flags = fat ? (image[p] | size_t(image[p + 1]) << 8 |
                                                              size_t(image[p + 2]) << 16 | size_t(image[p + 3]) << 24)
                                                           : (image[p] | size_t(image[p + 1]) << 8);
                                        // A catch token keeps an E8 CALL out, but not the rel32 of an
                                        // E9 or Jcc byte before it (S.M.A 9457: "0f 81" made of
                                        // TryLength 15 and HandlerOffset 0x81; checked with ApplyDeltaB).
                                        if (flags == 0)
                                            bodies->emplace_back(p + token, 4, 8);
                                    }
                                    if (!(kind & 0x80))
                                        break;
                                    at = (at + uint32_t(span) + 3) & ~3U;
                                }
                            }
                            }
                        }
                        // Only IL bodies: a mixed-mode image has native methods
                        // (ImplFlags CodeType 1) whose RVA points at machine code.
                        // MSDelta goes by row: a body that two rows share (the linker
                        // folds equal C++/CLI methods, filehistory.exe amd64 9278 has
                        // ~Brush and ~SolidBrush at one RVA) has its tokens mapped twice.
                        if (t == 6 && mapped && row + 1 < before[t] &&
                            !(field == 0 && (get(at + row * stride + 4, 2) & 3)))
                            map_il(image, v, locate, indices, il_budget);
                        if (map_rvas)
                            next = rvas.map(v);
                    } else if (c < W)
                        next = indices[4 + c].map(v);
                    else if (c == Str || c == Guid || c == Blob) {
                        auto slot = c == Str ? 0 : c == Blob ? 2 : 3;
                        if (c == Blob && (t == 4 || t == 6 || t == 10 || t == 17 || t == 23 || t == 27))
                            signatures.try_emplace(v, unsigned(t));
                        next = indices[slot].map(v);
                    } else {
                        const auto &kind = coded[c - TypeRef];
                        auto tag = v & ((1U << kind.bits) - 1);
                        // A tag with no table (an inferred relocation can write one:
                        // Windows.UI 9278) keeps its value, as in MSDelta's coded-index
                        // mapper (UpdateCompression.dll: tag >= count or table 0x40).
                        if (tag < kind.tables.size() && kind.tables[tag] < 64)
                            next = indices[4 + kind.tables[tag]].map(v >> kind.bits) * (1U << kind.bits) + tag;
                    }
                    // The transform writes the source field width, even when the target column grows.
                    for (unsigned j = 0; j < bytes; ++j)
                        image[start + pos + j] = uint8_t(uint32_t(next) >> (8 * j));
                }
            field += bytes;
            dst_field += new_bytes;
        }
        at += stride * before[t];
        dest_at += dst_stride * rows[t];
    }
    need(end - at <= 4 && dest_end - dest_at <= 4, "unrecognized CLR table padding");
    // Also without TypeDef and TypeRef rifts, or any index map: reading a 4-byte
    // token changes it.
    if (auto blob = streams.find("#Blob"); map_signatures && blob != streams.end()) {
        auto [off, bytes] = blob->second;
        normalize_signatures(std::span<uint8_t>(image).subspan(start + off, bytes), signatures, indices);
    }
}
} // namespace psfx::detail
