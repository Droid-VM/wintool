#include "delta_pe.hpp"
#include "delta_cli.hpp"
#include "delta_huffman.hpp"
#include <algorithm>
#include <memory>
#include <optional>
#include <bit>
#include <array>
#include <limits>
#include <string>
#include <cstring>
#include <set>

namespace psfx::detail {
namespace {
int64_t plus(int64_t a, int64_t b) {
    int64_t r;
    need(!__builtin_add_overflow(a, b, &r), "rift address overflow");
    return r;
}
Tree int_tree(Bits &b) {
    size_t p = b.bits(8), m = b.bits(8), run = b.bits(8);
    need(p <= 126 && m <= 126 && run <= 252 - p - m, "invalid rift integer table");
    std::array<uint8_t, 252> lens{};
    for (size_t i = 0; i < p; ++i)
        lens[i] = b.bits(4) + 1;
    for (size_t i = 0; i < m; ++i)
        lens[126 + i] = b.bits(4) + 1;
    unsigned fallback = b.bits(4) + 1;
    for (size_t i = 0; i < lens.size(); ++i)
        if (!lens[i]) {
            if (!run) {
                need(fallback > 1, "invalid rift code length");
                --fallback;
                run = 252;
            }
            lens[i] = fallback;
            --run;
        }
    return Tree(lens);
}
int64_t integer(const Tree &tree, Bits &b) {
    unsigned symbol = tree.read(b), slot = symbol % 126;
    uint64_t value = slot;
    if (slot >= 4) {
        unsigned n = slot / 2 - 1;
        value = (uint64_t(2 + (slot & 1)) << n) | b.bits(n);
    }
    return symbol >= 126 ? ~int64_t(value) : int64_t(value);
}
} // namespace
void OffsetMap::add(int64_t pos, int64_t delta) {
    need(runs.size() <= limit, "excessive rift table");
    runs.emplace_back(pos, delta);
}
void OffsetMap::order() {
    std::stable_sort(runs.begin(), runs.end(), [](auto a, auto b) { return a.first < b.first; });
}
int64_t OffsetMap::delta(int64_t p) const {
    if (runs.empty())
        return 0;
    auto it = std::upper_bound(runs.begin(), runs.end(), p,
                               [](auto x, auto entry) { return x < entry.first; });
    return (it == runs.begin() ? runs.back() : *std::prev(it)).second;
}
int64_t OffsetMap::next(int64_t p) const {
    auto it = std::upper_bound(runs.begin(), runs.end(), p,
                               [](auto x, auto entry) { return x < entry.first; });
    return it == runs.end() ? INT64_MAX : it->first;
}
int64_t OffsetMap::map(int64_t p) const {
    return plus(p, delta(p));
}
OffsetMap OffsetMap::read(Bits &b, size_t limit) {
    OffsetMap out;
    out.limit = limit;
    if (b.bits(1)) {
        auto lt = int_tree(b), dt = int_tree(b);
        auto count = b.number();
        need(count <= limit, "excessive rift entry count");
        int64_t left = 0, d = 0;
        for (size_t i = 0; i < count; ++i) {
            left = plus(left, integer(lt, b));
            d = plus(d, integer(dt, b));
            need(left >= INT32_MIN && left <= UINT32_MAX && d >= -int64_t(UINT32_MAX) && d <= UINT32_MAX,
                 "unsupported PE rift address");
            out.add(left, d);
        }
        out.order();
    }
    return out;
}
OffsetMap OffsetMap::window(const OffsetMap &from, const OffsetMap &changes, const OffsetMap &to) {
    // Source offset -> RVA -> target RVA -> target offset. Invert in MSDelta
    // order: spans starting at zero first, then the negative half-axis. A
    // negative source span can fill a positive gap for unrelated PE images.
    // All table keys/offsets are at most 32 bits; beyond this bound even
    // three successive shifts cannot reach the decoder's 32-bit window.
    constexpr int64_t bound = 1LL << 36;
    std::vector<int64_t> shifts(1);
    std::vector<std::pair<int64_t, int>> events;
    OffsetMap result;
    unsigned count = 0;
    for (auto [start, stop] : {std::pair<int64_t, int64_t>{0, bound}, {-bound, 0}}) {
        for (auto pos = start; pos < stop;) {
            auto a = from.map(pos), b = changes.map(a), low = to.map(b);
            auto boundary = [&](int64_t next, int64_t cur) {
                return next == INT64_MAX ? stop : pos + (next - cur);
            };
            auto end =
                std::min({stop, from.next(pos), boundary(changes.next(a), a), boundary(to.next(b), b)});
            need(end > pos && ++count <= (1U << 20), "invalid composed rift");
            auto high = plus(low, end - pos), shift = pos - low;
            int id = static_cast<int>(shifts.size());
            shifts.push_back(shift);
            events.emplace_back(low, id);
            events.emplace_back(high, -id);
            pos = end;
        }
    }
    // Invert the piecewise mapping point by point. A later span can fill
    // internal holes between earlier spans, even when their union overlaps
    // both ends. Keep the first source span covering each target interval.
    std::sort(events.begin(), events.end());
    std::set<int> active;
    int current_id = -1;
    for (size_t i = 0; i < events.size();) {
        auto at = events[i].first;
        do {
            int id = events[i++].second;
            if (id < 0)
                active.erase(-id);
            else
                active.insert(id);
        } while (i < events.size() && events[i].first == at);
        if (!active.empty()) {
            const int id = *active.begin();
            if (id != current_id) {
                result.add(at, shifts[id]);
                current_id = id;
            }
        } else {
            current_id = -1;
        }
    }
    result.order();
    return result;
}
namespace {
// One AMD64 instruction at code[0..n): its length, and the offset of a RIP-relative
// disp32 (0 when it has none). Returns 0 for an encoding this decoder does not
// know, so a linear sweep can resynchronize. Covers legacy prefixes, REX,
// one- and two-byte opcodes, as ApplyDeltaB's own table has them (no VEX/EVEX).
struct X64Insn {
    size_t length = 0, rip_disp = 0;
    bool rel32 = false; // CALL, JMP or Jcc rel32, prefixed or not
};
X64Insn x64_decode(const uint8_t *code, size_t n) {
    size_t p = 0;
    bool opsize = false, addrsize = false, rex_w = false;
    auto byte = [&](size_t i) -> int { return i < n ? code[i] : -1; };
    for (;;) {
        int c = byte(p);
        if (c == 0x66) {
            opsize = true;
            ++p;
        } else if (c == 0x67 || c == 0xf0 || c == 0xf2 || c == 0xf3 || c == 0x2e || c == 0x36 || c == 0x3e ||
                   c == 0x26 || c == 0x64 || c == 0x65) {
            addrsize |= c == 0x67;
            ++p;
        }
        else
            break;
        if (p > 14)
            return {};
    }
    if (int c = byte(p); c >= 0x40 && c <= 0x4f) {
        rex_w = c & 8;
        ++p;
    }
    int op = byte(p++);
    if (op < 0)
        return {};
    // map: 0 one-byte, 1 0F
    int map = 0;
    // 62 (EVEX), 82, C4 and C5 (VEX) are not in ApplyDeltaB's table; the sweep
    // resyncs on the next byte. activationvdev.dll 9818 has encrypted code
    // where 62 33 c3 3a 0d ... resyncs to cmp cl,[rip+disp32], 82 e8 ... and
    // c5 59 e8 ... to a CALL, all mapped, while c5 b5 09 97 65 6f 44 e3 21 3d
    // resyncs to mov ch,9 ... jrcxz; cmp eax,imm32 and its 3d is not a RIP
    // operand. hostnetsvc.dll 10248: the E9 of c5 e9 61 d2 is a mapped JMP rel32.
    // hypervsysprepprovider.dll 9278: c4 e2 f1 a9 1d (vfmadd213sd xmm,[rip+d])
    // is loop; test eax,imm32 with its disp32 left alone, and c4 e2 c9 ab e9
    // ends in a mapped JMP rel32. All checked against ApplyDeltaB.
    if (op == 0x62 || op == 0x82 || op == 0xc4 || op == 0xc5)
        return {};
    // ApplyDeltaB has no three-byte opcode tables: 0F 38 and 0F 3A are opcodes
    // of their own without ModRM. msmpeg2enc.dll 10068 has 66 0f 3a 42 c6 05
    // (mpsadbw xmm0,xmm6,5), where it maps 42 c6 05 ... as a REX mov byte
    // [rip+disp32],imm8. d3dcompiler_47.dll 26100.10248 has 66 41 0f 38 3d e6
    // 66 41 0f 38 3d ee 66 0f 38 (pmaxsd twice): 3d e6 66 41 0f is cmp
    // eax,imm32 and 38 3d ee 66 0f 38 a cmp [rip+disp32],bh it maps; ptest
    // xmm3,[rip+d] (66 0f 38 17 1d) keeps its disp32 (17 does not decode,
    // then sbb eax,imm32). Both checked against ApplyDeltaB.
    if (op == 0x0f) {
        map = 1;
        op = byte(p++);
        if (op < 0)
            return {};
    }
    bool modrm = false;
    size_t imm = 0;
    const size_t imm_z = opsize && !rex_w ? 2 : 4; // REX.W wins over 66
    if (map == 0) {
        if (op < 0x40 && (op & 7) < 4)
            modrm = true;
        else if (op < 0x40 && (op & 7) == 4)
            imm = 1;
        else if (op < 0x40 && (op & 7) == 5)
            imm = imm_z;
        else if (op < 0x40)
            return {}; // segment pushes, BCD: invalid in 64-bit mode
        else if (op >= 0x50 && op <= 0x5f)
            ;
        else if (op == 0x63)
            modrm = true;
        else if (op == 0x68)
            imm = imm_z;
        else if (op == 0x69)
            modrm = true, imm = imm_z;
        else if (op == 0x6a)
            imm = 1;
        else if (op == 0x6b)
            modrm = true, imm = 1;
        else if (op >= 0x6c && op <= 0x6f)
            ;
        else if (op >= 0x70 && op <= 0x7f)
            imm = 1;
        else if (op == 0x80 || op == 0x83)
            modrm = true, imm = 1;
        else if (op == 0x81)
            modrm = true, imm = imm_z;
        else if (op >= 0x84 && op <= 0x8f)
            modrm = true;
        else if (op >= 0x90 && op <= 0x99)
            ;
        else if (op >= 0x9b && op <= 0x9f)
            ;
        else if (op >= 0xa0 && op <= 0xa3)
            imm = addrsize ? 4 : 8; // moffs
        else if (op >= 0xa4 && op <= 0xa7)
            ;
        else if (op == 0xa8)
            imm = 1;
        else if (op == 0xa9)
            imm = imm_z;
        else if (op >= 0xaa && op <= 0xaf)
            ;
        else if (op >= 0xb0 && op <= 0xb7)
            imm = 1;
        else if (op >= 0xb8 && op <= 0xbf)
            imm = rex_w ? 8 : imm_z;
        else if (op == 0xc0 || op == 0xc1 || op == 0xc6)
            modrm = true, imm = 1;
        else if (op == 0xc2 || op == 0xca)
            imm = 2;
        else if (op == 0xc3 || op == 0xc9 || op == 0xcb || op == 0xcc || op == 0xcf)
            ;
        else if (op == 0xc7)
            modrm = true, imm = imm_z;
        else if (op == 0xc8)
            imm = 3;
        else if (op == 0xcd)
            imm = 1;
        else if (op >= 0xd0 && op <= 0xd3)
            modrm = true;
        else if (op >= 0xd8 && op <= 0xdf)
            modrm = true;
        else if (op >= 0xe0 && op <= 0xe7)
            imm = 1;
        else if (op == 0xe8 || op == 0xe9)
            imm = 4;
        else if (op == 0xeb)
            imm = 1;
        else if (op >= 0xec && op <= 0xef)
            ;
        else if (op == 0xf1 || op == 0xf4 || op == 0xf5 || (op >= 0xf8 && op <= 0xfd))
            ;
        else if (op == 0xf6 || op == 0xf7) {
            modrm = true;
            int m = byte(p);
            if (m < 0)
                return {};
            if (((m >> 3) & 7) < 2)
                imm = op == 0xf6 ? 1 : imm_z;
        } else if (op == 0xfe || op == 0xff)
            modrm = true;
        else
            return {};
    } else if (map == 1) {
        if (op == 0x05 || op == 0x06 || op == 0x07 || op == 0x08 || op == 0x09 || op == 0x0b || op == 0x0e ||
            op == 0x30 || op == 0x31 || op == 0x32 || op == 0x33 || op == 0x34 || op == 0x35 || op == 0x37 || op == 0x38 ||
            op == 0x3a ||
            op == 0x77 || op == 0xa0 || op == 0xa1 || op == 0xa2 || op == 0xa8 || op == 0xa9 || op == 0xaa ||
            op == 0xb8 ||
            (op >= 0xc8 && op <= 0xcf))
            // 0F B8 (POPCNT under F3) predates SSE4.2 in ApplyDeltaB's table and
            // takes no ModRM (mpssvc.dll 26100.10248: f3 0f b8 c2 ... 0f 85).
            ;
        else if (op == 0x0a || op == 0x0c || op == 0x04 || op == 0x36 || op == 0x39 || op == 0x3b ||
                 op == 0x3c || op == 0x3d || op == 0x3e || op == 0x3f || op == 0xff ||
                 (op >= 0x19 && op <= 0x1f) || (op >= 0x24 && op <= 0x27) || (op >= 0x78 && op <= 0x7d) ||
                 op == 0xa6 || op == 0xa7 || op == 0xd0 || op == 0xf0)
            // Two-byte opcodes that are not in ApplyDeltaB's table are two bytes long
            // for it, without ModRM; the sweep does not resync inside them. All
            // checked against ApplyDeltaB on Windows, amd64 files of KB5043080:
            // - 0F FF: 48 8b 0f ff 15 <disp32> after a 0f 1f 00 (2036458c...) leaves
            //   0f ff together, so 15 <imm32> is adc and its bytes stay as they are;
            // - 0F 3B: a jump table of microsoft.ui.xaml.dll has 0f 3b 00 22 6b 1d
            //   <disp32> 11, where imul ebx,[rip+disp32],imm8 is mapped;
            // - 0F 1D and 0F A6: encrypted code of msmpeg2vdec.dll has 0f 1d f6 fe 0a
            //   d1 4c e8 <rel32> with a mapped CALL and 4f 0f a6 25 <disp32> (and
            //   eax,imm32) with its disp32 left alone;
            // - 0F 1F: provprovider.dll 10248 has 0f 1f 40 00 48 8b 01 48 ff c0 48 89
            //   69 08 48 d1 e8, and the E8 of shr rax,1 is mapped as a CALL;
            // - 0F 78 and 0F 79 (VMREAD, VMWRITE): hvix64.exe 28000.2206 has 0f 78 d1
            //   8b 05 <disp32>, where d1 8b <disp32> takes the bytes of the MOV and
            //   its disp32 stays as it is;
            // - 0F 7C and 0F F0 (HADDPD, LDDQU; SSE3 like 7D and D0): msedge.dll
            //   28000.2134 has 66 0f 7c c0 f2 0f 59 05 <disp32>, not mapped either.
            // The whole table was checked with random code in place of
            // securekernel.exe's functions, transformed by ApplyDeltaB and by this one.
            ;
        else if (op >= 0x80 && op <= 0x8f)
            imm = 4;
        else if ((op >= 0x70 && op <= 0x73) || op == 0xa4 || op == 0xac || op == 0xba || op == 0xc2 ||
                 (op >= 0xc4 && op <= 0xc6) || op == 0x0f)
            // 0F 0F is 3DNow! (ModRM, then the imm8 suffix): d3dcompiler_47.dll
            // 26100.10248 has 0f 0f 05 0f 0f 06 07 08 in a byte table, and
            // ApplyDeltaB maps its disp32 (checked on Windows).
            modrm = true, imm = 1;
        else
            modrm = true;
    }
    size_t rip = 0;
    if (modrm) {
        int m = byte(p++);
        if (m < 0)
            return {};
        int mod = m >> 6, rm = m & 7;
        if (mod != 3 && rm == 4) {
            int sib = byte(p++);
            if (sib < 0)
                return {};
            if (mod == 0 && (sib & 7) == 5)
                p += 4;
        }
        if (mod == 0 && rm == 5) {
            rip = p;
            p += 4;
        } else if (mod == 1)
            p += 1;
        else if (mod == 2)
            p += 4;
    }
    p += imm;
    if (p > n || p > 15)
        return {};
    // Prefixes do not matter: with REX, 2E, F0, F2 or 66 (66 e9 still takes a
    // rel32 here) it is mapped like a bare E8/E9/0F 8x (activationvdev.dll 9818).
    bool rel32 = (map == 0 && (op == 0xe8 || op == 0xe9)) || (map == 1 && op >= 0x80 && op <= 0x8f);
    return {p, rip, rel32};
}
// Sparse 4-bit-per-byte disassembly hint array (2 KiB per non-zero 4 KiB page).
// Saves ~250+ MiB over a flat 1-byte/byte vector on large DLLs such as msedge.dll.
class SparseHint {
    static constexpr size_t kPageShift = 12; // 4096 source bytes per page
    static constexpr size_t kPageMask = (size_t(1) << kPageShift) - 1;
    static constexpr size_t kPageBytes = size_t(1) << (kPageShift - 1); // 2048 bytes (4 bits each)
    size_t len_ = 0;
    std::vector<std::unique_ptr<uint8_t[]>> pages_;

    uint8_t *ensure_page(size_t pg) {
        auto &p = pages_[pg];
        if (!p)
            p = std::make_unique<uint8_t[]>(kPageBytes);
        return p.get();
    }

  public:
    explicit SparseHint(size_t n) : len_(n), pages_((n + kPageMask) >> kPageShift) {}
    size_t size() const noexcept { return len_; }
    uint8_t get(size_t i) const noexcept {
        const auto &p = pages_[i >> kPageShift];
        if (!p)
            return 0;
        size_t off = i & kPageMask;
        uint8_t byte = p[off >> 1];
        return (off & 1) ? (byte >> 4) : (byte & 0x0f);
    }
    void set(size_t i, uint8_t v) {
        v &= 0x0f;
        size_t pg = i >> kPageShift;
        if (!v && !pages_[pg])
            return;
        uint8_t *p = ensure_page(pg);
        size_t off = i & kPageMask;
        uint8_t &byte = p[off >> 1];
        if (off & 1)
            byte = uint8_t((byte & 0x0f) | (v << 4));
        else
            byte = uint8_t((byte & 0xf0) | v);
    }
    void or_at(size_t i, uint8_t bits) {
        bits &= 0x0f;
        if (!bits)
            return;
        uint8_t *p = ensure_page(i >> kPageShift);
        size_t off = i & kPageMask;
        p[off >> 1] |= uint8_t((off & 1) ? (bits << 4) : bits);
    }
    void fill(size_t pos, size_t count, uint8_t v) {
        v &= 0x0f;
        const uint8_t packed = uint8_t(v | (v << 4));
        size_t end = pos + count;
        while (pos < end) {
            size_t pg = pos >> kPageShift;
            size_t off = pos & kPageMask;
            size_t take = std::min(end - pos, (size_t(1) << kPageShift) - off);
            if (!v && !pages_[pg]) {
                pos += take;
                continue;
            }
            if (!v && off == 0 && take == (size_t(1) << kPageShift)) {
                pages_[pg].reset();
                pos += take;
                continue;
            }
            uint8_t *p = ensure_page(pg);
            if ((off & 1) && take) {
                p[off >> 1] = uint8_t((p[off >> 1] & 0x0f) | (v << 4));
                ++off;
                ++pos;
                --take;
            }
            size_t pairs = take >> 1;
            if (pairs) {
                memset(p + (off >> 1), packed, pairs);
                off += pairs * 2;
                pos += pairs * 2;
                take -= pairs * 2;
            }
            if (take) {
                p[off >> 1] = uint8_t((p[off >> 1] & 0xf0) | v);
                ++pos;
            }
        }
    }
    bool any_mask(size_t pos, size_t count, uint8_t mask) const noexcept {
        for (size_t i = 0; i < count; ++i)
            if (get(pos + i) & mask)
                return true;
        return false;
    }
    bool span_empty(size_t pos, size_t count) const noexcept {
        if (!count)
            return true;
        size_t first_pg = pos >> kPageShift;
        size_t last_pg = (pos + count - 1) >> kPageShift;
        for (size_t pg = first_pg; pg <= last_pg && pg < pages_.size(); ++pg)
            if (pages_[pg])
                return false;
        return true;
    }
};

struct PE {
    Bytes b;
    SparseHint hint;
    size_t nt, opt, dirs;
    bool wide;
    struct Section {
        uint32_t rva, off, size, flags;
        size_t header{};
        std::string tag;
    };
    std::vector<Section> sections;
    uint64_t get(size_t off, unsigned n) const {
        need(off <= b.size() && n <= b.size() - off, "truncated PE field");
        uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i)
            v |= uint64_t(b[off + i]) << (8 * i);
        return v;
    }
    void put(size_t off, unsigned n, uint64_t v) {
        need(off <= b.size() && n <= b.size() - off, "PE write outside image");
        for (unsigned i = 0; i < n; ++i)
            b[off + i] = v >> (8 * i);
    }
    explicit PE(Bytes &&src) : b(std::move(src)), hint(b.size()) { init(); }
    explicit PE(View src) : b(src.begin(), src.end()), hint(src.size()) { init(); }
    void init() {
        need(get(0, 2) == 0x5a4d, "invalid PE DOS image");
        nt = get(60, 4);
        need(get(nt, 4) == 0x4550, "invalid PE signature");
        opt = nt + 24;
        auto magic = get(opt, 2);
        need(magic == 0x10b || magic == 0x20b, "unknown PE optional header");
        wide = magic == 0x20b;
        dirs = opt + (wide ? 112 : 96);
        auto len = get(nt + 20, 2);
        need(get(dirs - 4, 4) == 16 && dirs - opt + 128 <= len, "unsupported PE directory layout");
        auto count = get(nt + 6, 2);
        need(count && count <= 96, "invalid PE section count");
        for (size_t i = 0; i < count; ++i) {
            auto p = opt + len + i * 40;
            Section s{uint32_t(get(p + 12, 4)), uint32_t(get(p + 20, 4)), uint32_t(get(p + 16, 4)),
                      uint32_t(get(p + 36, 4))};
            need(!s.size || uint64_t(s.off) + s.size <= b.size(), "PE section outside image");
            s.header = p;
            for (size_t j = 0; j < 8 && b[p + j]; ++j) {
                auto c = b[p + j];
                s.tag += char(c >= 'A' && c <= 'Z' ? c + 32 : c);
            }
            sections.push_back(std::move(s));
        }
    }
    size_t offset(uint32_t rva, size_t bytes) const {
        for (auto &s : sections)
            if (rva >= s.rva && rva - s.rva < s.size && bytes <= s.size - (rva - s.rva))
                return size_t(s.off) + (rva - s.rva);
        throw std::runtime_error("unmapped PE RVA");
    }
    std::pair<size_t, size_t> extent(uint32_t rva) const {
        for (auto &s : sections)
            if (rva >= s.rva && rva - s.rva < s.size)
                return {size_t(s.off) + (rva - s.rva), s.size - (rva - s.rva)};
        return {0, 0};
    }
    void imports(const OffsetMap &m) {
        auto bound = get(dirs + 8 * 11, 4), size = get(dirs + 8 * 11 + 4, 4);
        if (bound && size) {
            auto off = offset(bound, size);
            std::fill_n(b.begin() + off, size, 0);
            put(dirs + 8 * 11, 8, 0);
        }
        for (auto &s : sections)
            if (s.tag == ".idata")
                put(s.header + 36, 4, s.flags | 0xc0000000U);
        uint32_t rva = get(dirs + 8, 4);
        if (!rva)
            return;
        auto [h, room] = extent(rva);
        unsigned width = wide ? 8 : 4;
        // A terminating all-zero descriptor is outside the directory's logical
        // size in some PEs, but must still fit in its physical section.
        for (size_t j = 0; j < 65536 && j * 20 + 20 <= room; ++j) {
            auto d = h + j * 20;
            uint32_t lookup = get(d, 4), before = get(d + 4, 4), name = get(d + 12, 4),
                     iat = get(d + 16, 4);
            if (!name && !iat)
                return;
            need(name && iat, "invalid PE import descriptor");
            auto [lo, lmax] = extent(lookup);
            auto [addr, amax] = extent(iat);
            if (before) {
                need(lmax && amax, "unsupported bound import without lookup table");
                for (size_t i = 0; i + width <= std::min(lmax, amax); i += width) {
                    auto v = get(lo + i, width);
                    put(addr + i, width, v);
                    if (!v)
                        break;
                }
                put(d + 4, 4, 0);
                put(d + 8, 4, 0);
            }
            const uint64_t ordinal = uint64_t(1) << (8 * width - 1);
            for (bool lookup_table : {true, false}) {
                auto [p, len] = lookup_table ? std::pair{lo, lmax} : std::pair{addr, amax};
                // The MSDelta transform tests the lookup table's first thunk
                // for an ordinal on every iteration. The address table, in
                // contrast, tests each thunk. Mixed imports can differ here.
                if (len < width || (lookup_table && (get(p, width) & ordinal)))
                    continue;
                for (size_t i = 0; i + width <= len; i += width) {
                    uint64_t v = get(p + i, width);
                    if (!v)
                        break;
                    if (v & ordinal)
                        continue;
                    auto [str, n] = extent(uint32_t(v));
                    if (n >= 4) {
                        if (auto *nul = static_cast<const uint8_t *>(memchr(b.data() + str + 2, 0, n - 2))) {
                            mark(str, size_t(nul - (b.data() + str)) + 1, 3);
                            put(p + i, 4, m.map(uint32_t(v)));
                        }
                    }
                }
            }
            for (auto field : {0, 12, 16})
                put(d + field, 4, m.map(get(d + field, 4)));
        }
        throw std::runtime_error("unterminated PE import table");
    }
    void mark(size_t pos, size_t len, uint8_t value) {
        need(pos <= hint.size() && len <= hint.size() - pos, "PE hint range outside file");
        hint.fill(pos, len, value);
    }
    // The file span of each data directory as MSDelta reads it. These are
    // MSDelta disassembly hints, not PE loader mappings. It tries an RVA
    // translation for every directory, including the certificate table (whose
    // address is a file offset), then falls back to a physical file offset.
    // The span is clipped to the file, not to the starting section.
    std::vector<std::pair<size_t, size_t>> directory_spans() const {
        std::vector<std::pair<size_t, size_t>> out;
        for (unsigned i = 0; i < 16; ++i) {
            auto va = get(dirs + 8 * i, 4), n = get(dirs + 8 * i + 4, 4);
            if (!va || !n)
                continue;
            auto [p, z] = extent(va);
            auto start = z ? p : size_t(va);
            if (start < b.size())
                out.emplace_back(start, start + std::min<uint64_t>(n, b.size() - start));
        }
        return out;
    }
    void mark_data() {
        for (auto &s : sections)
            if (s.size && !(s.flags & 0x20000000U))
                mark(s.off, s.size, 1);
        mark(0, std::min<uint64_t>(b.size(), get(opt + 60, 4)), 3);
        for (auto [from, to] : directory_spans())
            mark(from, to - from, 3);
    }
    // ARM64EC (machine AMD64 with CHPE metadata): the code map in the load
    // config tells AMD64 code from ARM64 code. Returns whether it holds AMD64
    // ranges.
    std::vector<std::pair<uint32_t, uint32_t>> amd64_ranges;
    bool read_arm64ec_code_map() {
        uint32_t lc_rva = get(dirs + 80, 4), lc_size = get(dirs + 84, 4);
        if (!lc_rva || lc_size < 0xd0)
            return false;
        auto lc = offset(lc_rva, 0xd0);
        if (get(lc, 4) < 0xd0)
            return false;
        uint64_t va = get(lc + 0xc8, 8), base = get(opt + 24, 8);
        if (!va)
            return false;
        need(va > base && va - base < get(opt + 56, 4), "invalid CHPE metadata pointer");
        auto meta = offset(uint32_t(va - base), 12);
        uint32_t map = get(meta + 4, 4), count = get(meta + 8, 4);
        need(count <= 4096, "invalid ARM64EC code map");
        auto e = offset(map, 8 * size_t(count));
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t start = get(e + 8 * i, 4), length = get(e + 8 * i + 4, 4);
            if ((start & 3) == 2)
                amd64_ranges.push_back({start & ~3U, (start & ~3U) + length});
        }
        return !amd64_ranges.empty();
    }
    // A plain AMD64 image: all of its executable or code sections hold AMD64
    // code. ntoskrnl.exe 26100.10248's INITDATA (0xc2000020: code, not
    // executable) has functions in .pdata, and ApplyDeltaB maps their unwind
    // handlers (checked against ApplyDeltaB on Windows).
    bool mark_all_amd64() {
        for (const auto &s : sections)
            if (s.size && (s.flags & 0x20000020U))
                amd64_ranges.push_back({s.rva, s.rva + uint32_t(std::min<uint64_t>(s.size, get(s.header + 8, 4)))});
        return !amd64_ranges.empty();
    }
    bool amd64_at(uint32_t rva) const {
        return std::any_of(amd64_ranges.begin(), amd64_ranges.end(),
                           [&](const auto &r) { return rva >= r.first && rva < r.second; });
    }
    // MSDelta's AMD64 code transform, verified against Microsoft-serviced ARM64EC
    // targets (mscoree.dll 1150, dpnet.dll 1591) and against ApplyDeltaB output
    // (mscoree 9278, DirectML, Windows.AI.MachineLearning, onnxruntime_x64 9444):
    // inside the x64 functions, every RIP-relative operand and every E8 call
    // displacement follows the RVA map. ARM64 code is left alone.
    // skip_imports: ARM64EC images keep operands that address an import slot.
    void x64_code(const OffsetMap &m, bool skip_imports) {
        // The source's x64 functions, read before .pdata itself is mapped below.
        std::vector<std::pair<uint32_t, uint32_t>> functions;
        if (uint32_t va = get(dirs + 24, 4), size = get(dirs + 28, 4); va && size && size % 12 == 0) {
            auto at = offset(va, size);
            for (size_t i = 0; i < size; i += 12)
                if (uint32_t f = get(at + i, 4), e = get(at + i + 4, 4); f && e > f && amd64_at(f))
                    functions.push_back({f, e});
        }
        uint32_t image_size = get(opt + 56, 4);
        // Each function's UNWIND_INFO: an exception or termination handler RVA, or a
        // chained RUNTIME_FUNCTION's begin, follows the map too (azureattestnormal_x64
        // 9278; checked against ApplyDeltaB). The chained entry's end and its own
        // UNWIND_INFO RVA stay as they are (wcp.dll 26100.10248 SSU; dwmcore.dll
        // 26100.10248, a bsdiff delta whose diff bytes show MSDelta's source value).
        // MSDelta walks the exception directory entry by entry: unwind data shared
        // by several functions is mapped once per entry (perfcounterinstaller.dll
        // 26100.10248, a handler shared by two functions, mapped twice). Both
        // checked against ApplyDeltaB on Windows.
        if (uint32_t va = get(dirs + 24, 4), size = get(dirs + 28, 4); va && size && size % 12 == 0) {
            auto at = offset(va, size);
            for (size_t i = 0; i < size; i += 12) {
                uint32_t f = get(at + i, 4), u = get(at + i + 8, 4);
                if (!f || !amd64_at(f) || (u & 1))
                    continue;
                auto [ui, avail] = extent(u);
                if (avail < 4)
                    continue;
                unsigned flags = b[ui] >> 3, codes = b[ui + 2];
                size_t tail = 4 + 2 * ((codes + 1) & ~1U);
                if ((flags & 4) && avail >= tail + 12) {
                    if (auto v = get(ui + tail, 4))
                        put(ui + tail, 4, m.map(v));
                } else if ((flags & 3) && avail >= tail + 4)
                    if (auto v = get(ui + tail, 4))
                        put(ui + tail, 4, m.map(v));
            }
        }
        // The exception directory holds x64 RUNTIME_FUNCTIONs (begin, end,
        // unwind info): their RVAs follow the map (dfshim.dll 1591).
        if (uint32_t va = get(dirs + 24, 4), size = get(dirs + 28, 4); va && size) {
            need(size % 12 == 0 && size <= b.size(), "invalid AMD64 exception directory");
            auto at = offset(va, size);
            for (size_t i = 0; i < size; i += 4)
                if (auto v = get(at + i, 4))
                    put(at + i, 4, m.map(v));
        }
        // In an ARM64EC image, import slots (the IAT and each delay-load IAT) are left to the import
        // transform: an operand addressing one keeps its displacement. A plain AMD64 image maps them
        // like any other target (azureattestmanager_x64 9278, checked against ApplyDeltaB).
        std::vector<std::pair<uint32_t, uint32_t>> iats;
        if (uint32_t va = get(dirs + 96, 4), size = get(dirs + 100, 4); va && size)
            iats.push_back({va, va + size});
        if (uint32_t va = get(dirs + 104, 4), size = get(dirs + 108, 4); va && size) {
            auto [d, n] = extent(va);
            for (size_t i = 0; i + 32 <= std::min<size_t>(n, size); i += 32) {
                uint32_t iat = get(d + i + 12, 4);
                if (!get(d + i + 4, 4) || !iat)
                    break;
                auto [q, left] = extent(iat);
                uint32_t slots = 0;
                while ((slots + 1) * 8 <= left && slots < 65536 && get(q + slots * 8, 8))
                    ++slots;
                iats.push_back({iat, iat + slots * 8});
            }
        }
        // Each function is decoded instruction by instruction; every RIP-relative
        // operand follows the map, whatever the instruction and wherever its target
        // lies in the image (uninitialized data included). Code outside the functions
        // (leaf code without unwind data) is left alone.
        // Nor does an operand inside a data directory span as MSDelta reads it
        // (directory_spans) follow the map. That matters for the certificate table:
        // its file offset, read as an RVA, can land in code. ntoskrnl.exe 26100.10248
        // (certificate at 0xc20000, 0x25b8 bytes) keeps every operand of the INIT
        // code at RVA 0xc20000..0xc225b8 as it is, and so does amdk8.sys in the
        // 26100.10253 LCU (two deltas: certificate 0x25a0 bytes at 0x3e000 and at
        // 0x40000). Checked operand by operand against ApplyDeltaB on Windows; an
        // RVA rift on a page boundary at the same spot without a directory there
        // (ntoskrnl 0xa0e000) changes nothing.
        const auto spans = directory_spans();
        auto in_directory = [&](size_t pos) {
            return std::any_of(spans.begin(), spans.end(),
                               [&](const auto &s) { return pos + 4 > s.first && pos < s.second; });
        };
        // Code in a section that is not executable is data here, although its unwind
        // data is mapped above: securekernel.exe 28000.2206 has a function in TRNS
        // (0xc0000020: code, writable) whose lea r12,[__ImageBase] ApplyDeltaB
        // leaves as it is (checked against ApplyDeltaB on Windows).
        auto executable = [&](uint32_t rva) {
            return std::any_of(sections.begin(), sections.end(), [&](const auto &s) {
                return (s.flags & 0x20000000U) && rva >= s.rva && rva - s.rva < s.size;
            });
        };
        for (auto [lo, hi] : functions) {
            if (!executable(lo))
                continue;
            auto [at, avail] = extent(lo);
            size_t end = at + std::min<size_t>(avail, hi - lo);
            for (size_t p = at; p < end;) {
                // The bytes of a span are not decoded at all; decoding goes on right
                // behind it, even inside an instruction: amdk8.sys 26100.1 (certificate
                // 0x2540 bytes at 0x3e000) ends its span at c4 49 fd ff, the operand of
                // 89 3d. From there ff 8b 41 3c 89 05 hides the next 89 05 <disp32>,
                // which keeps its disp32, and the c7 05 after it is mapped again
                // (checked against ApplyDeltaB on Windows).
                if (auto s = std::ranges::find_if(spans, [&](const auto &r) { return p >= r.first && p < r.second; });
                    s != spans.end()) {
                    p = s->second;
                    continue;
                }
                auto insn = x64_decode(b.data() + p, end - p);
                if (!insn.length) {
                    ++p;
                    continue;
                }
                // CALL, JMP and Jcc rel32 inside a function follow the map as decoded
                // instructions; the byte scan below skips function code, where an E8
                // byte can be a ModRM (cmovle ebp,eax; mov r13d,eax)
                // (provpackageapi.dll 9278, a mixed AMD64 C++/CLI image; checked
                // against ApplyDeltaB on Windows).
                if (insn.rel32 && !in_directory(p + insn.length - 4)) {
                    uint32_t next = lo + uint32_t(p - at + insn.length);
                    int32_t old = std::bit_cast<int32_t>(uint32_t(get(p + insn.length - 4, 4)));
                    uint32_t target = next + uint32_t(old);
                    // Wherever it points, past the image too (provprovider.dll 10248).
                    put(p + insn.length - 4, 4, uint32_t(m.map(target) - m.map(next)));
                }
                // A RIP-relative operand follows the map wherever it points, past the
                // image too: unionfsapi.dll 26100.10068 has a switch table at the end
                // of a function whose bytes decode as sbb [rip+disp32] with targets
                // beyond SizeOfImage, and ApplyDeltaB maps them.
                if (insn.rip_disp && !in_directory(p + insn.rip_disp)) {
                    uint32_t next = lo + uint32_t(p - at + insn.length);
                    int32_t old = std::bit_cast<int32_t>(uint32_t(get(p + insn.rip_disp, 4)));
                    uint32_t target = next + uint32_t(old);
                    if ((!skip_imports || std::none_of(iats.begin(), iats.end(), [&](const auto &r) {
                            return target >= r.first && target < r.second;
                        })))
                        put(p + insn.rip_disp, 4, uint32_t(m.map(target) - m.map(next)));
                }
                p += insn.length;
            }
        }
        // ARM64EC only (mscoree.dll 1150, dpnet.dll 1591): an E8 byte in AMD64 code
        // outside the functions is taken for a CALL. A plain AMD64 image leaves code
        // without unwind data alone: dwmcore.dll 26100.10248 has a jmp short (EB E8)
        // between functions whose E8 ApplyDeltaB does not touch.
        for (auto &s : sections) {
            if (!skip_imports || !(s.flags & 0x20000000U))
                continue;
            auto len = std::min<uint64_t>(s.size, get(s.header + 8, 4));
            if (len <= 5)
                continue;
            auto end = s.off + len - 5;
            for (size_t p = s.off; p < end;) {
                const uint32_t here = s.rva + uint32_t(p - s.off);
                if (b[p] != 0xe8 || !amd64_at(here) ||
                    std::any_of(functions.begin(), functions.end(),
                                [&](const auto &f) { return here >= f.first && here < f.second; }) ||
                    hint.any_mask(p, 5, 1)) {
                    ++p;
                    continue;
                }
                int32_t old = std::bit_cast<int32_t>(uint32_t(get(p + 1, 4)));
                uint32_t next = s.rva + uint32_t(p - s.off) + 5, target = next + uint32_t(old);
                auto [pos, remain] = extent(target);
                if (target >= image_size || !remain || (hint.get(pos) & 1)) {
                    ++p;
                    continue;
                }
                put(p + 1, 4, uint32_t(m.map(target) - m.map(next)));
                p += 5;
            }
        }
    }
    // position_mask: hint bits that keep a CALL/JMP opcode itself from the
    // transform; a target is only checked against data (bit 0).
    void x86_code(const OffsetMap &m, bool calls_only = false, uint8_t position_mask = 1,
                  uint8_t call_mask = 0) {
        uint32_t base = get(opt + 28, 4), image_size = get(opt + 56, 4);
        auto [cfg, z] = extent(get(dirs + 80, 4));
        if (z >= 36 && get(cfg + 32, 4)) {
            auto [pos, n] = extent(uint32_t(get(cfg + 32, 4)) - base);
            for (size_t i = 0; i + 4 <= n; i += 4) {
                auto a = get(pos + i, 4);
                if (!a)
                    break;
                auto [f, k] = extent(uint32_t(a) - base);
                if (k)
                    b[f] = 0xf0;
            }
        }
        for (bool calls : {false, true})
            if (!calls_only || calls)
            for (auto &s : sections) {
                if (!(s.flags & 0x20000000U))
                    continue;
                auto len = std::min<uint64_t>(s.size, get(s.header + 8, 4));
                if (len <= 5)
                    continue;
                auto end = s.off + len - 5;
                for (size_t p = s.off; p < end;) {
                    bool jcc = !calls && b[p] == 15 && p + 1 < end && (b[p + 1] & 0xf0) == 0x80;
                    if (!jcc && b[p] != (calls ? 0xe8 : 0xe9)) {
                        ++p;
                        continue;
                    }
                    if (jcc && (hint.get(p++) & 1))
                        continue;
                    const uint8_t mask = position_mask | (calls ? call_mask : 0);
                    if (hint.any_mask(p, 5, mask)) {
                        ++p;
                        continue;
                    }
                    int32_t old = std::bit_cast<int32_t>(uint32_t(get(p + 1, 4)));
                    if (!calls && old >= -128 && old <= 127) {
                        ++p;
                        continue;
                    }
                    uint32_t next = s.rva + uint32_t(p - s.off) + 5, target = next + uint32_t(old);
                    auto [pos, remain] = extent(target);
                    if (target >= image_size || !remain || (hint.get(pos) & 1)) {
                        ++p;
                        continue;
                    }
                    auto relative = std::bit_cast<int32_t>(uint32_t(m.map(target) - m.map(next)));
                    if (!calls && relative >= -128 && relative <= 127) {
                        if (jcc) {
                            b[p - 1] = 0x70 | (b[p] & 15);
                            b[p] = uint8_t(relative);
                        } else {
                            b[p] = 0xeb;
                            b[p + 1] = uint8_t(relative);
                        }
                    } else
                        put(p + 1, 4, uint32_t(relative));
                    p += 5;
                }
            }
    }
    void exports(const OffsetMap &m) {
        uint32_t va = get(dirs, 4), size = get(dirs + 4, 4);
        if (!size)
            return;
        auto h = offset(va, 40);
        for (auto [field, counter] : {std::pair{28, 20}, {32, 24}}) {
            auto n = get(h + counter, 4);
            if (!n)
                continue;
            need(n <= b.size() / 4, "invalid PE export table");
            auto p = offset(get(h + field, 4), 4 * n);
            mark(p, 4 * n, 3);
            for (uint64_t i = 0; i < n; ++i)
                put(p + 4 * i, 4, m.map(get(p + 4 * i, 4)));
        }
        for (auto dx : {12, 28, 32, 36})
            put(h + dx, 4, m.map(get(h + dx, 4)));
    }
    void relocations(const OffsetMap &m, uint64_t oldbase, uint64_t newbase) {
        uint32_t va = get(dirs + 40, 4), size = get(dirs + 44, 4);

        if (!size)
            return;
        auto h = offset(va, size);
        std::vector<std::pair<uint32_t, unsigned>> entries;
        for (size_t pos = 0; pos < size;) {
            need(size - pos >= 8, "truncated PE relocation block");
            auto page = get(h + pos, 4), length = get(h + pos + 4, 4);
            need(length >= 8 && length <= size - pos && !(length & 1), "invalid PE relocation block");
            for (size_t i = 8; i < length; i += 2) {
                auto w = get(h + pos + i, 2);
                unsigned type = w >> 12;
                if (!type)
                    break;
                need(type == 3 || type == 10 || (type == 7 && get(nt + 4, 2) == 0x1c4),
                     "unsupported PE relocation type");
                if (type == 7) {
                    // IMAGE_REL_BASED_THUMB_MOV32: MSDelta's generic relocation pass emits
                    // type nibble 0 in the normalized .reloc table; only MOVW/MOVT pairs
                    // inside .pdata function spans are rewritten by the ARM32 code pass
                    // (leaf import/delay-load thunks and out-of-.pdata stubs stay untouched).
                    auto rva7 = uint32_t(page + (w & 4095));
                    auto at = offset(rva7, 8);
                    mark(at, 8, 3);
                    thumb_mov32_rvas.insert(rva7);
                    entries.emplace_back(uint32_t(m.map(rva7)), 0U);
                    continue;
                }
                auto rva = uint32_t(page + (w & 4095));
                unsigned n = type == 10 ? 8 : 4;
                auto dest = offset(rva, n);
                mark(dest, n, 3);
                auto value = get(dest, n) - oldbase;
                // MSDelta maps a relocated word as a 32-bit RVA, DIR64 included:
                // the upper half of value - base is dropped (ClipUp.exe .rdata holds
                // encrypted words under DIR64 relocations; the reference has
                // base + map(uint32(v - base)) there).
                value = uint32_t(value);
                auto mapped = m.map(std::bit_cast<int64_t>(value));
                put(dest, n, newbase + uint64_t(mapped));
                entries.emplace_back(uint32_t(m.map(rva)), type);
            }
            pos += length;
        }
        std::stable_sort(entries.begin(), entries.end(),
                         [](auto a, auto b) { return a.first < b.first; });
        size_t end = h + size; // A relocation table can grow into its section's zero padding.
        for (auto &s : sections)
            if (s.tag == ".reloc" && h >= s.off && h < uint64_t(s.off) + s.size) {
                end = s.off + s.size;
                break;
            }
        size_t p = h;
        for (size_t i = 0; i < entries.size() && p + 8 <= end;) {
            auto base = entries[i].first & ~4095U;
            auto start = p;
            put(p, 4, base);
            p += 8;
            while (i < entries.size() && (entries[i].first & ~4095U) == base && p + 2 <= end) {
                put(p, 2, (entries[i].second << 12) | (entries[i].first & 4095));
                ++i;
                p += 2;
            }
            if ((p - start) % 4 && p + 2 <= end) {
                put(p, 2, 0);
                p += 2;
            }
            put(start + 4, 4, p - start);
        }
    }
    static int64_t signed_bits(uint32_t n, unsigned width) {
        uint32_t half = uint32_t(1) << (width - 1);
        return int64_t(n ^ half) - half;
    }
    static uint32_t address_word(uint32_t w, int64_t pc, int64_t target) {
        auto v = (w >> 31) ? ((target >> 12) - (pc >> 12)) : target - pc;
        return (w & ~((3U << 29) | (0x7ffffU << 5))) | ((uint32_t(v) & 3) << 29) |
               (((uint32_t(v) >> 2) & 0x7ffffU) << 5);
    }
    void arm_function(uint32_t start, size_t p, size_t length, const OffsetMap &m) {
        if (length < 4)
            return;
        need(p <= b.size() && length <= b.size() - p, "ARM64 normalization span exceeds file");
        struct Page {
            size_t pos;
            uint32_t pc, word;
            int64_t va;
        };
        std::array<std::optional<Page>, 32> pending{};
        std::array<bool, 32> paired{};
        uint8_t *raw = b.data();
        auto rd32 = [raw](size_t off) noexcept -> uint32_t {
            uint32_t v;
            memcpy(&v, raw + off, 4);
            return v;
        };
        auto wr32 = [raw](size_t off, uint32_t v) noexcept { memcpy(raw + off, &v, 4); };
        const auto &runs = m.entries();
        const size_t nruns = runs.size();
        size_t pc_idx = 0;
        int64_t pc_lo = INT64_MAX, pc_hi = INT64_MIN, pc_d = 0;
        if (nruns) {
            auto it = std::upper_bound(runs.begin(), runs.end(), int64_t(start),
                                       [](int64_t x, const std::pair<int64_t, int64_t> &e) { return x < e.first; });
            if (it != runs.begin()) {
                pc_idx = size_t(std::prev(it) - runs.begin());
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
            }
        }
        auto map_pc = [&](int64_t q) -> int64_t {
            if (!nruns)
                return q;
            if (q >= pc_lo && q < pc_hi)
                return plus(q, pc_d);
            if (pc_idx + 1 < nruns && runs[pc_idx + 1].first <= q &&
                (pc_idx + 2 == nruns || q < runs[pc_idx + 2].first)) {
                ++pc_idx;
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
                return plus(q, pc_d);
            }
            auto it = std::upper_bound(runs.begin(), runs.end(), q,
                                       [](int64_t x, const std::pair<int64_t, int64_t> &e) { return x < e.first; });
            if (it != runs.begin()) {
                pc_idx = size_t(std::prev(it) - runs.begin());
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
                return plus(q, pc_d);
            }
            return plus(q, runs.back().second);
        };
        auto map_any = [&](int64_t q) -> int64_t {
            if (!nruns)
                return q;
            if (q >= pc_lo && q < pc_hi)
                return plus(q, pc_d);
            return m.map(q);
        };
        const bool no_hints = hint.span_empty(p, length);
        for (size_t i = 0; i + 4 <= length;) {
            auto at = p + i;
            if (!no_hints && (hint.get(at) & 3)) {
                i += 2;
                continue;
            }
            uint32_t pc = start + i;
            i += 4;
            if (!no_hints && ((hint.get(at + 1) | hint.get(at + 2) | hint.get(at + 3)) & 2))
                continue;
            uint32_t w = rd32(at), rd = w & 31, rn = (w >> 5) & 31;
            unsigned width = 0, shift = 5;
            if ((w & 0x7c000000) == 0x14000000) {
                width = 26;
                shift = 0;
            } else if ((w & 0xff000010) == 0x54000000 || (w & 0x7e000000) == 0x34000000)
                width = 19;
            else if ((w & 0x7e000000) == 0x36000000)
                width = 14;
            if (width) {
                uint32_t mask = (1U << width) - 1;
                int64_t target = pc + 4 + 4 * signed_bits((w >> shift) & mask, width);
                auto value = (map_any(target) - map_pc(pc) - 4) >> 2;
                wr32(at, (w & ~(mask << shift)) | ((uint32_t(value) & mask) << shift));
                continue;
            }
            if ((w & 0x1f000000) == 0x10000000) {
                paired[rd] = false;
                auto imm = signed_bits(((w >> 29) & 3) | (((w >> 5) & 0x7ffff) << 2), 21);
                if (w >> 31)
                    pending[rd] = Page{at, pc, w, int64_t(pc & ~4095U) + imm * 4096};
                else {
                    wr32(at, address_word(w, map_pc(pc), map_any(int64_t(pc) + imm)));
                    pending[rd].reset();
                }
                continue;
            }
            auto mode = (w >> 22) & 3, kind = (w >> 24) & 63;
            bool add = (w & 0x1f000000) == 0x11000000 && mode < 2;
            bool scaled = (w >> 30) >= 2 && kind == 57 && mode < 2;
            bool indexed =
                (w >> 30) >= 2 && kind == 56 && mode < 2 && !(w & (1U << 21)) && (w & (1U << 10));
            if (!add && !scaled && !indexed)
                continue;
            if (rn != 31 && pending[rn]) {
                auto page = *pending[rn];
                int64_t disp = indexed
                                   ? signed_bits((w >> 12) & 511, 9)
                                   : int64_t((w >> 10) & 4095) << (add ? (mode ? 12 : 0) : (w >> 30));
                // Overlapping ARM64 unwind ranges can revisit an already adjusted
                // ADRP. Keep intermediate addresses signed when applying the rift.
                // The pair transform passes mapped RVAs back to the encoder
                // as DWORDs. A negative map result wraps before page subtraction.
                uint32_t target = uint32_t(map_any(page.va + disp));
                wr32(page.pos, address_word(page.word, uint32_t(map_any(page.pc)), target));
                uint32_t low = target & 4095;
                if (add)
                    wr32(at, (w & ~((4095U << 10) | (3U << 22))) | (low << 10));
                else if (scaled)
                    wr32(at, (w & ~(4095U << 10)) | ((low >> (w >> 30)) << 10));
                else
                    wr32(at, (w & ~(511U << 12)) | ((low & 511) << 12));
                pending[rn].reset();
                paired[rn] = true;
            } else if (rn != 31 && paired[rn] && add && mode == 1 && !((w >> 10) & 4095)) {
                // Reusing an already adjusted base retains the displacement.
                // ADD #0 has two encodings; MSDelta emits the unshifted one.
                wr32(at, w & ~(1U << 22));
            }
            const auto clobbered = (add || mode == 1) ? rd : rn;
            pending[clobbered].reset();
            paired[clobbered] = false;
        }
    }
    void arm_unwind(const OffsetMap &m) {
        uint32_t va = get(dirs + 24, 4), len = get(dirs + 28, 4);
        if (!len)
            return;
        need(!(len % 8), "invalid ARM64 exception table");
        size_t pos = offset(va, len);
        uint64_t visited = 0;
        for (uint32_t i = 0; i < len; i += 8) {
            uint32_t start = get(pos + i, 4), unwind = get(pos + i + 4, 4);
            uint32_t units = (unwind & 3) ? (unwind >> 2) & 0x7ff : get(offset(unwind, 4), 4) & 0x3ffff;
            // MSDelta's disassembly span uses halfwords (not the OS's full function size),
            // including chained (.pdata flag 3) records whose low bits are an RVA; large
            // ARM64 drivers (e.g. 21H2 dxgkrnl.sys with 10k+ chained records) exceed 5x.
            visited += 2 * units;
            need(visited <= uint64_t(b.size()) * 16, "excessive ARM64 unwind spans");
            const auto span = 2 * units;
            auto referred = unwind & ~3U;
            bool chained = (unwind & 3) == 3 && referred >= va && referred - va < len &&
                           !((referred - va) % 8);
            auto room = extent(start).second;
            // For a chained range crossing a raw section boundary, MSDelta's
            // point and range translations differ. Its normalizer then uses
            // file offset 1 with the original RVA as the virtual PC. These
            // bytes are predicted source data, not executable instructions.
            if (span >= 4)
                arm_function(start, chained && room && span > room ? 1 : offset(start, span), span, m);
            put(pos + i, 4, m.map(start));
        }
    }
    void arm32_function(uint32_t start, size_t p, size_t length, const OffsetMap &m) {
        if (length < 2)
            return;
        need(p <= b.size() && length <= b.size() - p, "ARM32 normalization span exceeds file");
        uint8_t *raw = b.data();
        auto rd16 = [raw](size_t off) noexcept -> uint16_t {
            uint16_t v;
            memcpy(&v, raw + off, 2);
            return v;
        };
        auto wr16 = [raw](size_t off, uint16_t v) noexcept { memcpy(raw + off, &v, 2); };
        const auto &runs = m.entries();
        const size_t nruns = runs.size();
        size_t pc_idx = 0;
        int64_t pc_lo = INT64_MAX, pc_hi = INT64_MIN, pc_d = 0;
        if (nruns) {
            auto it = std::upper_bound(runs.begin(), runs.end(), int64_t(start),
                                       [](int64_t x, const std::pair<int64_t, int64_t> &e) { return x < e.first; });
            if (it != runs.begin()) {
                pc_idx = size_t(std::prev(it) - runs.begin());
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
            }
        }
        auto map_pc = [&](int64_t q) -> int64_t {
            if (!nruns)
                return q;
            if (q >= pc_lo && q < pc_hi)
                return plus(q, pc_d);
            if (pc_idx + 1 < nruns && runs[pc_idx + 1].first <= q &&
                (pc_idx + 2 == nruns || q < runs[pc_idx + 2].first)) {
                ++pc_idx;
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
                return plus(q, pc_d);
            }
            auto it = std::upper_bound(runs.begin(), runs.end(), q,
                                       [](int64_t x, const std::pair<int64_t, int64_t> &e) { return x < e.first; });
            if (it != runs.begin()) {
                pc_idx = size_t(std::prev(it) - runs.begin());
                pc_lo = runs[pc_idx].first;
                pc_hi = (pc_idx + 1 < nruns) ? runs[pc_idx + 1].first : INT64_MAX;
                pc_d = runs[pc_idx].second;
                return plus(q, pc_d);
            }
            return plus(q, runs.back().second);
        };
        auto map_any = [&](int64_t q) -> int64_t {
            if (!nruns)
                return q;
            if (q >= pc_lo && q < pc_hi)
                return plus(q, pc_d);
            return m.map(q);
        };
        const uint64_t image_size = get(opt + 56, 4);
        const bool no_hints = hint.span_empty(p, length);
        for (size_t i = 0; i + 2 <= length;) {
            auto at = p + i;
            if (!no_hints && (hint.get(at) & 3)) {
                i += 2;
                continue;
            }
            uint32_t pc = start + uint32_t(i);
            uint16_t hw1 = rd16(at);
            const bool thumb32 = (hw1 & 0xe000) == 0xe000 && (hw1 & 0x1800) != 0;
            if (!thumb32 || i + 4 > length) {
                i += 2;
                continue;
            }
            i += 4;
            if (!no_hints && ((hint.get(at + 1) | hint.get(at + 2) | hint.get(at + 3)) & 2))
                continue;
            uint16_t hw2 = rd16(at + 2);
            if ((hw1 & 0xf800) == 0xf000 && (hw2 & 0xf800) == 0xf800) {
                // MSDelta's ARM32 normalizer matches only the 22-bit Thumb BL encoding
                // (J1=1, J2=1, +-4 MiB range; long >4 MiB Thumb-2 BLs in e.g. 12 MiB
                // Windows.UI.Xaml.dll are left untouched). Guard against TBB/TBH
                // jump-table data bytes whose decoded target falls outside the image.
                const uint32_t s = (hw1 >> 10) & 1U;
                const uint32_t j1 = (hw2 >> 13) & 1U;
                const uint32_t j2 = (hw2 >> 11) & 1U;
                const uint32_t i1 = (~(j1 ^ s)) & 1U;
                const uint32_t i2 = (~(j2 ^ s)) & 1U;
                const uint32_t imm24 = (s << 23) | (i1 << 22) | (i2 << 21) |
                                       (uint32_t(hw1 & 0x3ffU) << 11) | uint32_t(hw2 & 0x7ffU);
                const int64_t target = int64_t(pc) + 4 + 2 * signed_bits(imm24, 24);
                if (target >= 0 && uint64_t(target) < image_size) {
                    const uint32_t v = uint32_t((map_any(target) - map_pc(int64_t(pc) + 4)) >> 1);
                    const uint32_t ns = (v >> 23) & 1U;
                    const uint32_t nj1 = (~(((v >> 22) & 1U) ^ ns)) & 1U;
                    const uint32_t nj2 = (~(((v >> 21) & 1U) ^ ns)) & 1U;
                    wr16(at, uint16_t((hw1 & ~0x07ffU) | (ns << 10) | ((v >> 11) & 0x3ffU)));
                    wr16(at + 2, uint16_t((hw2 & ~0x2fffU) | (nj1 << 13) | (nj2 << 11) | (v & 0x7ffU)));
                }
            }
        }
    }
    std::set<uint32_t> thumb_mov32_rvas;
    void arm32_unwind(const OffsetMap &m, uint64_t oldbase, uint64_t newbase) {
        uint32_t va = get(dirs + 24, 4), len = get(dirs + 28, 4);
        if (!len)
            return;
        need(!(len % 8), "invalid ARM32 exception table");
        size_t pos = offset(va, len);
        uint64_t visited = 0;
        auto is_mov = [&](size_t p, uint32_t opcode) {
            uint32_t hw1 = uint32_t(get(p, 2)), hw2 = uint32_t(get(p + 2, 2));
            return (hw1 & 0xfbf0) == opcode && !(hw2 & 0x8000);
        };
        auto imm16 = [&](size_t p) {
            uint32_t hw1 = uint32_t(get(p, 2)), hw2 = uint32_t(get(p + 2, 2));
            return (hw1 & 0xf) << 12 | ((hw1 >> 10) & 1) << 11 | ((hw2 >> 12) & 7) << 8 | (hw2 & 0xff);
        };
        auto set16 = [&](size_t p, uint32_t v) {
            uint32_t hw1 = uint32_t(get(p, 2)), hw2 = uint32_t(get(p + 2, 2));
            hw1 = (hw1 & ~0x040fU) | (v >> 12) | ((v >> 11) & 1) << 10;
            hw2 = (hw2 & ~0x70ffU) | ((v >> 8) & 7) << 12 | (v & 0xff);
            put(p, 2, hw1);
            put(p + 2, 2, hw2);
        };
        for (uint32_t i = 0; i < len; i += 8) {
            uint32_t begin = get(pos + i, 4), unwind = get(pos + i + 4, 4);
            uint32_t start = begin & ~1U;
            uint32_t units = (unwind & 3) ? (unwind >> 2) & 0x7ff : get(offset(unwind, 4), 4) & 0x3ffff;
            const auto span = 2 * units;
            visited += span;
            need(visited <= uint64_t(b.size()) * 16, "excessive ARM32 unwind spans");
            if (span >= 2) {
                const size_t fn_off = offset(start, span);
                if (!thumb_mov32_rvas.empty() && span >= 8) {
                    const uint64_t fn_end = uint64_t(start) + span - 8;
                    for (auto it = thumb_mov32_rvas.lower_bound(start);
                         it != thumb_mov32_rvas.end() && *it <= fn_end;) {
                        const size_t at = fn_off + (*it - start);
                        if (is_mov(at, 0xf240) && is_mov(at + 4, 0xf2c0)) {
                            uint32_t value = (imm16(at + 4) << 16 | imm16(at)) - uint32_t(oldbase);
                            auto mapped =
                                uint32_t(newbase + uint64_t(m.map(std::bit_cast<int64_t>(uint64_t(value)))));
                            set16(at, mapped & 0xffff);
                            set16(at + 4, mapped >> 16);
                        }
                        it = thumb_mov32_rvas.erase(it);
                    }
                }
                arm32_function(start, fn_off, span, m);
            }
            put(pos + i, 4, uint32_t(m.map(begin)));
        }
    }
    void resources(const OffsetMap &map) {
        uint32_t base = get(dirs + 16, 4), size = get(dirs + 20, 4);
        if (!size)
            return;
        size_t off = offset(base, size);
        auto rel = [&](uint32_t x) { return uint32_t(map.map(uint32_t(base + x)) - map.map(base)); };
        std::vector<size_t> todo{0};
        std::set<size_t> visited;
        while (!todo.empty()) {
            auto d = todo.back();
            todo.pop_back();
            need(visited.size() < 65536 && visited.insert(d).second && d <= size && size - d >= 16,
                 "invalid PE resource directory");
            auto count = get(off + d + 12, 2) + get(off + d + 14, 2);
            need(count <= (size - d - 16) / 8, "invalid PE resource count");
            for (size_t j = 0; j < count; ++j) {
                size_t p = off + d + 16 + 8 * j;
                uint32_t name = get(p, 4), link = get(p + 4, 4);
                if (name >> 31)
                    put(p, 4, 0x80000000U | (rel(name & 0x7fffffffU) & 0x7fffffff));
                if (link >> 31) {
                    todo.push_back(link & 0x7fffffffU);
                    put(p + 4, 4, 0x80000000U | (rel(link & 0x7fffffffU) & 0x7fffffff));
                } else {
                    need(link <= size && size - link >= 16, "invalid PE resource data entry");
                    put(off + link, 4, rel(get(off + link, 4)));
                }
            }
        }
    }
};
} // namespace
static PreparedPE prepare_pe_impl(PE &pe, View pre, uint64_t type, uint64_t flags, size_t target_size) {
    Bits b(pre);
    auto base = b.bits(64), gp = b.bits(32), timestamp = b.bits(32);
    auto to = OffsetMap::read(b);
    auto cli = CliLayout::read(b);
    auto changes = OffsetMap::read(b);
    if (b.bits(1)) {
        need(cli.has_value(), "CLI map without managed metadata");
        auto hl = int_tree(b), hd = int_tree(b), tl = int_tree(b), td = int_tree(b);
        cli->mapped = true;
        size_t total_entries = 0;
        // Strings, user strings, blobs, GUIDs, then the 64 metadata tables.
        // The first three use the heap Huffman pair; the remainder use the
        // table pair. The counts themselves are ordinary PA31 integers.
        for (unsigned i = 0; i < 68; ++i) {
            auto n = b.number();
            need(n <= (1U << 20) - total_entries, "excessive CLR map");
            total_entries += n;
            int64_t pos = 0, d = 0;
            for (size_t j = 0; j < n; ++j) {
                pos = plus(pos, integer(i < 3 ? hl : tl, b));
                d = plus(d, integer(i < 3 ? hd : td, b));
                need(pos >= 0 && pos <= UINT32_MAX && d >= -int64_t(UINT32_MAX) && d <= UINT32_MAX,
                     "invalid CLR heap mapping");
                cli->indices[i].add(pos, d);
            }
        }
        for (auto &map : cli->indices)
            map.order();
    }
    b.finish();
    // 2 and 8: the i386 and AMD64 types of a PA30 (the .NET Framework updates),
    // whose CLR transforms are older. All checked on the 582 image deltas of
    // KB5137299 against ApplyDeltaB:
    // - a layout without index maps changes nothing, not even RVAs, and gives the
    //   window no CLR anchors;
    // - without a layout the RVA columns of v4.0.30319 metadata are mapped all
    //   the same, those of v2.0.50727 metadata are not (system.data.dll);
    // - a layout for a source without CLR metadata counts for nothing
    //   (microsoft.visualc.dll).
    const bool older = type == 2 || type == 8;
    if (older)
        type = type == 2 ? 16 : 32;
    if (older && !pe.get(pe.dirs + 14 * 8, 4))
        cli.reset();
    const bool older_unmapped = older && cli && !cli->mapped;
    bool older_absent = false;
    if (older && !cli && pe.get(pe.dirs + 14 * 8, 4)) {
        auto header = pe.offset(pe.get(pe.dirs + 14 * 8, 4), 72);
        auto md = uint32_t(pe.get(header + 8, 4)), size = uint32_t(pe.get(header + 12, 4));
        // A native image (system.core.ni.dll) has streams of its own.
        try {
            const auto at = pe.offset(md, size);
            if (size >= 20 && !std::memcmp(pe.b.data() + at + 16, "v4.0", 4)) {
                cli = CliLayout::of(pe.b, at, size);
                older_absent = true;
            }
        } catch (const std::runtime_error &) {
        }
    }
    if (older_unmapped)
        cli->map_rvas = cli->map_signatures = false;
    if (older_absent)
        cli->map_signatures = false;
    // The rows of MethodSpec and GenericParamConstraint are read two bytes late for each
    // GenericParam row, whatever the format of the metadata (smsvchost.exe).
    if (older && cli && cli->mapped)
        cli->generic_kind = true;
    need(type == 16 || type == 32 || type == 64 || type == 128, "unsupported PE image type");
    // Native code profiles are selected by source machine; unhandled code
    // must not fall back to a raw diff.
    const bool arm = type == 128 && pe.wide && pe.get(pe.nt + 4, 2) == 0xaa64;
    bool has_code = std::any_of(pe.sections.begin(), pe.sections.end(),
                                [](const auto &s) { return s.size && (s.flags & 0x20000000U); });
    // Metadata-only WinMDs are i386 PEs too: their .text can have CNT_CODE
    // without MEM_EXECUTE and their entry point is zero. Apply the PE/CLR
    // transforms; x86_code itself only visits executable sections.
    const bool x86 =
        type == 16 && !pe.wide && pe.get(pe.nt + 4, 2) == 0x14c && (has_code || !pe.get(pe.opt + 16, 4));
    // AMD64 RIP-relative operands and .pdata RVAs need no rewriting when
    // every RVA maps to itself. Still apply the regular PE transforms and
    // verify both the PA31 target digest and the owning CBS manifest.
    const bool identity_x64 = type == 32 && pe.wide && pe.get(pe.nt + 4, 2) == 0x8664 &&
                              std::all_of(changes.entries().begin(), changes.entries().end(),
                                          [](const auto &r) { return r.second == 0; });
    const bool arm64ec = type == 32 && pe.wide && pe.get(pe.nt + 4, 2) == 0x8664 && !identity_x64 &&
                         pe.read_arm64ec_code_map();
    // A plain AMD64 image (azureattestmanager_x64.dll beside its ARM64 build): every
    // executable section is AMD64 code (checked against ApplyDeltaB on Windows).
    // An AMD64 image without code (apisetschema.dll 10068: .rdata, .data, .apiset,
    // .rsrc and an export table) takes the same table transforms; there is no
    // code for the AMD64 transform to visit.
    const bool plain_x64 = type == 32 && pe.wide && pe.get(pe.nt + 4, 2) == 0x8664 && !identity_x64 && !arm64ec &&
                           (pe.mark_all_amd64() || !has_code);
    // A 32-bit ARM (Thumb-2) image whose RVAs all map to themselves
    // (sendtoonenotefilter.dll 9457, unchanged from its basis: ApplyDeltaB on Windows
    // returns the basis bytes) needs no ARM_DISASM or ARM_PDATA rewriting. The PE
    // tables still take their transforms; the target digest decides.
    const bool arm32 = type == 64 && !pe.wide && pe.get(pe.nt + 4, 2) == 0x1c4;
    const bool identity_arm32 = arm32 && std::all_of(changes.entries().begin(), changes.entries().end(),
                                                     [](const auto &r) { return r.second == 0; });
    const bool native_tables = arm || arm32 || x86 || identity_x64 || arm64ec || plain_x64;
    OffsetMap from;
    from.add(0, 0);
    for (auto &s : pe.sections) {
        need(native_tables || !s.size || !(s.flags & (0x20U | 0x20000000U)),
             "executable PE section requires architecture transforms");
        if (s.size)
            from.add(s.off, int64_t(s.rva) - s.off);
    }
    from.order();
    bool il_only = false;
    bool metadata_only = false;
    OffsetMap cli_window;
    std::vector<std::pair<int64_t, int64_t>> heap_gaps;
    // Data for the E8 transform of an IL-only image: IL bodies, the metadata,
    // the managed resources and the strong-name signature (file extents).
    std::vector<std::tuple<size_t, size_t, uint8_t>> il_data; // (offset, length, x86 hint bits)
    // An i386 image without relocations (the .mun resource images of shell32 and
    // wininet 9444): MSDelta maps every dword that holds a VA inside the image, at
    // any byte position, outside the resources and the data directories themselves
    // (the POGO debug data, not the debug directory). Checked against ApplyDeltaB.
    // Managed images without relocations take it too, before the CLI tables are
    // transformed (MSDelta's TransformRelocations runs before TransformCli4Metadata):
    // in Windows.ApplicationModel.winmd 9278 the bytes 00 83 4b 00 across two
    // CustomAttribute rows read as VA 0x4b8300 and are relocated, so the next
    // Parent becomes 0x4b93 (GenericParam[604]) before its coded index is mapped
    // (found with a cdb write watchpoint in UpdateCompression.dll).
    // The import pass comes first: it marks the imported names as data, and a dword
    // with a marked byte is no VA. The old InstallShield setup.exe (wow64 9278,
    // image base 0x400000) imports GetModuleFileNameA: 6d 65 41 00 there is not 0x41656d.
    const bool infer_relocations = x86 && !pe.get(pe.dirs + 5 * 8, 4);
    auto mark_tables = [&] {
        pe.mark_data();
        pe.imports(changes);
        pe.exports(changes);
    };
    if (infer_relocations) {
        mark_tables();
        const uint64_t imagebase = pe.get(pe.opt + 28, 4), image = pe.get(pe.opt + 56, 4);
        const uint32_t rsrc = pe.get(pe.dirs + 2 * 8, 4);
        auto in_directory = [&](uint32_t rva) {
            for (unsigned k = 0; k < 16; ++k)
                if (uint32_t va = pe.get(pe.dirs + 8 * k, 4), n = pe.get(pe.dirs + 8 * k + 4, 4);
                    va && rva + 4 > va && rva < va + n)
                    return true;
            return false;
        };
        for (auto &s : pe.sections) {
            if (!s.size || s.rva == rsrc)
                continue;
            for (size_t p = s.off; p + 4 <= s.off + s.size;) {
                uint32_t v = pe.get(p, 4);
                if (v >= imagebase && v < imagebase + image && !pe.hint.any_mask(p, 4, 2) &&
                    !in_directory(s.rva + uint32_t(p - s.off))) {
                    pe.put(p, 4, uint32_t(imagebase + changes.map(v - imagebase)));
                    p += 4;
                } else
                    ++p;
            }
        }
    }
    if (cli) {
        auto header = pe.offset(pe.get(pe.dirs + 14 * 8, 4), 72);
        need(pe.get(pe.dirs + 14 * 8 + 4, 4) >= 72 && pe.get(header, 4) == 72,
             "invalid CLR runtime header");
        auto md = uint32_t(pe.get(header + 8, 4)), size = uint32_t(pe.get(header + 12, 4));
        // The older layout of an NGEN image (system.core.ni.dll of KB5137299) is that of
        // its manifest metadata, which the native image header names at 0x58; the field
        // after it stands where a CLR layout has zero.
        if (older && cli->directory[2]) {
            const auto native = uint32_t(pe.get(header + 64, 4));
            need(native && pe.get(header + 68, 4) >= 0x60, "managed layout of an unknown kind");
            const auto at = pe.offset(native, 0x60);
            need(pe.get(at, 4) == 0x45474e, "invalid native image header"); // "NGE"
            md = uint32_t(pe.get(at + 0x58, 4));
            size = uint32_t(pe.get(at + 0x5c, 4));
            cli->directory[2] = 0;
        }
        // Nonlinear table/heap moves have their own signed target file offsets;
        // the native section rift alone need not map the old metadata root.
        need(size && (older_absent || uint64_t(cli->directory[0]) + cli->directory[1] <= target_size),
             "incompatible managed PE mapping");
        // An unmapped layout whose metadata root moved apart from the section
        // rift (a satellite assembly whose managed resources grew): the window
        // follows the metadata root itself (verified by the target digest).
        if (!cli->mapped && to.map(changes.map(md)) != cli->directory[0]) {
            const int64_t at = cli->directory[0];
            // The anchor takes effect one byte into the root; the root's own byte keeps
            // the preceding shift (PowerShell Commands.Management.Resources zh-CN 8972
            // starts a match there; checked against ApplyDeltaB on Windows).
            cli_window.add(at + 1, int64_t(pe.offset(md, size)) - at);
        }
        const auto cli_flags = pe.get(header + 16, 4);
        metadata_only = !has_code && !pe.get(pe.opt + 16, 4) && !(cli_flags & 0x10) &&
                        !pe.get(header + 20, 4) && !pe.get(header + 64, 8);
        il_only = (x86 || arm || arm32) && ((cli_flags & 0x11) == 1 || metadata_only);
        if (il_only) {
            // An IL-only image may carry the native mscoree import thunk.
            // The PE import/relocation passes handle it; only E8 calls take an
            // x86 transform (below).
            auto entry = pe.get(pe.opt + 16, 4);
            need(!entry || (x86 && pe.get(pe.offset(entry, 6), 2) == 0x25ff),
                 "unrecognized managed entry stub");
        } else
            // A mixed-mode ARM64 or x86 image (iediagcmd.exe, napcrypt.dll): native code takes the
            // architecture transforms, IL bodies the CLR ones. The target digest
            // checks the result.
            need(arm || arm32 || x86 || arm64ec || plain_x64 || identity_x64,
                 "mixed native/managed image of an unsupported architecture");
        cli->normalize_tables(
            pe.b, pe.offset(md, size), size, changes,
            [&](uint32_t va, size_t len) { return pe.offset(va, len); }, cli_window, &il_data, &heap_gaps);
        if (older_unmapped || older_absent)
            cli_window = {};
        il_data.emplace_back(pe.offset(md, size), size, 4);
        for (unsigned at : {24U, 32U}) // managed resources, strong-name signature
            if (auto va = uint32_t(pe.get(header + at, 4)), n = uint32_t(pe.get(header + at + 4, 4)); va && n)
                il_data.emplace_back(pe.offset(va, n), n, 4);
    }
    for (unsigned n = 0; n < 16; ++n)
        // Without CLR transforms in the delta the managed metadata is copied
        // as is (powershell_ise.exe); the target digest still decides.
        if (n != 14 && n != 2 && n != 4 && n != 6 && n != 8 &&
            !(native_tables && (n == 0 || n == 1 || n == 3 || n == 5 || n == 9 || n == 10 || n == 11 ||
                               n == 12 || n == 13)))
            if (pe.get(pe.dirs + n * 8, 4) || pe.get(pe.dirs + n * 8 + 4, 4))
                throw std::runtime_error("PE directory requires additional transforms: " + std::to_string(n) +
                                         " (type " + std::to_string(type) + ")");
    if (native_tables && !infer_relocations)
        mark_tables();
    if (flags & 16)
        pe.resources(changes);
    if (native_tables)
        pe.relocations(changes, pe.get(pe.opt + (pe.wide ? 24 : 28), pe.wide ? 8 : 4), base);
    if (arm && !il_only)
        pe.arm_unwind(changes);
    if (arm32 && (!identity_arm32 || pe.get(pe.opt + 28, 4) != base) && !il_only)
        pe.arm32_unwind(changes, pe.get(pe.opt + 28, 4), base);
    // An IL-only i386 image still takes MSDelta's x86 CALL and JMP/Jcc rel32
    // transforms. The IL code, metadata, managed resources and strong-name
    // signature are data; method EH sections are not (iisclient.dll 1591 has
    // E8 bytes there; verified against the 26100.1742 LTSC image's copy). The
    // jumps count too: Virtualization.Client.Wizards 9278 has an E9 in IL data
    // whose rel32 ApplyDeltaB maps (checked against it on Windows).
    // A mixed (C++/CLI) i386 image keeps its managed data out the same way: the
    // IL of microsoft.appv.appvclientcomconsumer.dll (wow64, 26200.10253) has a
    // bne.un.s offset 0xe8 whose next four bytes ApplyDeltaB leaves alone.
    if (x86 && cli) {
        if (!native_tables)
            pe.mark_data();
        // IL code is data for the CALL and its target; the metadata and other
        // managed data only keep a CALL out (a target there still counts).
        // A catch clause's class token (8) keeps out only a CALL.
        for (auto [pos, n, bits] : il_data)
            for (size_t i = pos; i < std::min(pe.b.size(), pos + n); ++i)
                pe.hint.or_at(i, bits);
        pe.x86_code(changes, false, 1 | 4, 8);
    } else if (x86)
        pe.x86_code(changes);
    if (arm64ec || plain_x64)
        pe.x64_code(changes, arm64ec);
    pe.put(pe.opt + (pe.wide ? 24 : 28), pe.wide ? 8 : 4, base);
    pe.put(pe.nt + 8, 4, timestamp);
    pe.put(pe.dirs + 8 * 8, 4, gp);
    pe.put(pe.opt + 64, 4, 0);
    auto window = OffsetMap::window(from, changes, to);
    if (!cli_window.entries().empty()) {
        // MSDelta's combined rift (verified against Microsoft-serviced targets:
        // WinMDs and an IL assembly): inside the target metadata only the CLR
        // window counts, so section rifts there are dropped. Outside it, a rift
        // stays when its shift changes or when it starts a target section (e.g.
        // .rsrc after the metadata, which ends the CLR window's last shift);
        // an RVA-rift boundary inside a section that repeats the previous shift
        // is no rift at all.
        const int64_t first = cli->directory[0], last = first + int64_t(cli->directory[1]);
        // Only ARM64 images do. An IL-only i386 assembly (MultiPoint objectmodel and its
        // sibling 1591, whose debug directory follows the strong-name signature) keeps
        // comparing with the last kept section rift (checked against ApplyDeltaB on Windows).
        std::set<int64_t> section_starts;
        for (auto [rva, d] : to.entries())
            section_starts.insert(rva + d);
        OffsetMap merged;
        std::optional<int64_t> previous, raw_previous;
        bool in_window = true;
        // In an older image a section rift past the last CLR run counts inside the
        // metadata as well (system.servicemodel.servicemoniker40.dll of KB5137299).
        const int64_t last_run =
            std::ranges::max(cli_window.entries(), {}, [](const auto &e) { return e.first; }).first;
        for (auto [pos, d] : window.entries()) {
            const auto prev_raw = raw_previous;
            raw_previous = d;
            // After the metadata the CLR window's last shift is in force, not the last
            // kept section rift: the next section rift is kept when it differs from it
            // (the mixed ARM64 assemblies msmq.runtime.interop, wms.controls, napcrypt and
            // AdmTmplEditor 9278 keep their debug data in place; checked against ApplyDeltaB).
            // So does a mixed AMD64 image: iediagcmd.exe (KB5043080) ends its metadata with
            // shift 14, and .rsrc and .reloc are back at the 0 of the sections before it.
            // The entries are in the order they were found, not sorted: the last shift is
            // the one with the greatest position.
            if (pos >= last && in_window && (arm || ((plain_x64 || identity_x64) && !il_only))) {
                previous = std::ranges::max(cli_window.entries(), {}, [](const auto &e) { return e.first; }).second;
                in_window = false;
            }
            // Except between two heap runs, where the target holds new heap data
            // that no CLR run covers: a section rift there takes effect up to the
            // next run (Windows.Devices.winmd 9818: a slot 3 match on the zero
            // before a blob that moved down, 0xc43 new bytes after the previous
            // run; checked with ApplyDeltaB). Extending the previous run instead
            // reads past the source metadata there. A rift there that repeats the
            // last kept shift is none (Microsoft.Virtualization.Client 9818).
            bool in_gap = older && pos > last_run;
            for (auto [from, to] : heap_gaps)
                in_gap |= pos > from && pos < to;
            // Only ARM64 keeps a repeated shift that starts a target section. Elsewhere it
            // is no rift either (microsoft.appv.appvclientpowershell.dll 26200.10253, an
            // IL-only AMD64 image: the tail of the source .text maps across the target
            // .rsrc start with the last section shift, and ApplyDeltaB keeps the CLR
            // window's last shift there up to the .rsrc rift itself; and
            // microsoft.windows.appx.packagemanager.commands.dll 26100.10248, an IL-only
            // i386 assembly whose shift changed inside the dropped metadata span and then
            // repeats identically at the debug directory after the metadata).
            // A section rift at the very start of the metadata is not inside it: it stays
            // and ends a match that began in the IL before the metadata
            // (microsoft.identitymodel.windowstokenservice.dll 26100.5074, whose last
            // method body moved apart from the metadata; checked with ApplyDeltaB).
            if ((pos > first && pos < last && !in_gap) ||
                ((previous == d || (x86 && !metadata_only && prev_raw == d)) &&
                 (!(arm || metadata_only || older) || !section_starts.contains(pos))))
                continue;
            merged.add(pos, d);
            previous = d;
        }
        for (auto [pos, d] : cli_window.entries()) // metadata and IL method body anchors
            merged.add(pos, d);
        // A mixed i386 or AMD64 C++/CLI image (KeyDistributionService.Cmdlets 9818,
        // dnscmmc.dll 9818) keeps the CLR window's last shift past the metadata up to
        // the next RVA rift, where its section's own shift resumes (the SafeSEH and
        // volatile metadata tables that follow stay in place; checked against
        // ApplyDeltaB on Windows). That shift may repeat the one before the metadata,
        // so the combined rift has no boundary of its own there. In an older image it
        // holds up to the next section rift (custommarshalers.dll of KB5137299).
        if (x86 && !il_only && !older && !cli_window.entries().empty()) {
            // The shift resumes at the RVA rift itself: the source file offset of
            // its RVA against the target one. The combined window can show a few
            // bytes of another shift there (CertificateServices.PKIClient.Cmdlets
            // 9974: -4 for four bytes), which MSDelta does not apply.
            std::optional<int64_t> resume_at;
            int64_t resume = 0;
            for (auto [rva, d] : changes.entries()) {
                const int64_t at = to.map(changes.map(rva));
                if (at < last || (resume_at && at >= *resume_at))
                    continue;
                for (const auto &sec : pe.sections)
                    if (sec.size && rva >= int64_t(sec.rva) && rva < int64_t(sec.rva) + int64_t(sec.size)) {
                        resume_at = at;
                        resume = rva - int64_t(sec.rva) + int64_t(sec.off) - at;
                    }
            }
            if (resume_at) {
                bool bounded = false;
                for (auto [pos, d] : merged.entries())
                    bounded |= pos == *resume_at;
                if (!bounded)
                    merged.add(*resume_at, resume);
            }
        }
        merged.order();
        window = std::move(merged);
    }
    return {std::move(pe.b), std::move(window)};
}
PreparedPE prepare_pe(View source, View pre, uint64_t type, uint64_t flags, size_t target_size) {
    PE pe(source);
    return prepare_pe_impl(pe, pre, type, flags, target_size);
}
PreparedPE prepare_pe_inplace(Bytes &&source, View pre, uint64_t type, uint64_t flags, size_t target_size) {
    PE pe(std::move(source));
    return prepare_pe_impl(pe, pre, type, flags, target_size);
}
} // namespace psfx::detail
