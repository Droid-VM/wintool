#include "reversal.hpp"
#include "crc32.hpp"
#include "delta_pe.hpp"
#include "delta_huffman.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <unordered_map>
#include <wimlib.h>
#include <memory>

namespace psfx {
namespace {
using namespace detail;
using Digest = std::array<uint8_t, 32>;
Digest sha(View v) {
    Digest d;
    unsigned n = 0;
    need(EVP_Digest(v.data(), v.size(), d.data(), &n, EVP_sha256(), nullptr) && n == d.size(),
         "cannot hash reversal");
    return d;
}
Digest sha_blob(const wt_spill::SpillBlob &b) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    need(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "cannot init reversal hash");
    std::vector<uint8_t> buf(std::min<size_t>(b.size(), 262144));
    for (size_t off = 0; off < b.size();) {
        size_t take = std::min(buf.size(), b.size() - off);
        b.pread_exact(off, buf.data(), take);
        need(EVP_DigestUpdate(ctx.get(), buf.data(), take) == 1, "cannot update reversal hash");
        off += take;
    }
    Digest d;
    unsigned n = 0;
    need(EVP_DigestFinal_ex(ctx.get(), d.data(), &n) == 1 && n == d.size(), "cannot finalize reversal hash");
    return d;
}

// Forward-sliding 4 MiB byte source over either an in-memory View or a SpillBlob (0 extra RAM).
class BasisSource {
    View span_{};
    const wt_spill::SpillBlob *blob_ = nullptr;
    size_t len_ = 0;
    static constexpr size_t kWin = 4U << 20;
    mutable size_t win_off_ = 0;
    mutable size_t win_len_ = 0;
    mutable std::vector<uint8_t> win_;

    void ensure(size_t pos, size_t need_len) const {
        if (!blob_)
            return;
        if (pos >= win_off_ && pos + need_len <= win_off_ + win_len_)
            return;
        if (win_.size() < kWin)
            win_.resize(kWin);
        win_off_ = pos;
        win_len_ = std::min(kWin, len_ - pos);
        if (win_len_)
            blob_->pread_exact(win_off_, win_.data(), win_len_);
    }

  public:
    explicit BasisSource(View v) : span_(v), len_(v.size()) {}
    explicit BasisSource(const wt_spill::SpillBlob &b) : blob_(&b), len_(b.size()) {}
    size_t size() const noexcept { return len_; }
    Digest digest() const { return blob_ ? sha_blob(*blob_) : sha(span_); }
    uint8_t at(size_t pos) const {
        if (!blob_)
            return span_[pos];
        ensure(pos, 1);
        return win_[pos - win_off_];
    }
    void read_exact(size_t pos, uint8_t *dst, size_t n) const {
        if (!n)
            return;
        if (!blob_) {
            memcpy(dst, span_.data() + pos, n);
            return;
        }
        while (n) {
            ensure(pos, 1);
            size_t avail = (win_off_ + win_len_) - pos;
            size_t take = std::min(n, avail);
            memcpy(dst, win_.data() + (pos - win_off_), take);
            dst += take;
            pos += take;
            n -= take;
        }
    }
    bool equals(size_t pos, const uint8_t *other, size_t n) const {
        if (!n)
            return true;
        if (!blob_)
            return memcmp(span_.data() + pos, other, n) == 0;
        while (n) {
            ensure(pos, 1);
            size_t avail = (win_off_ + win_len_) - pos;
            size_t take = std::min(n, avail);
            if (memcmp(win_.data() + (pos - win_off_), other, take) != 0)
                return false;
            other += take;
            pos += take;
            n -= take;
        }
        return true;
    }
    size_t common_prefix(size_t pos, const uint8_t *inst, size_t bound) const {
        if (!blob_) {
            size_t n = 0;
            const uint8_t *bp = span_.data() + pos;
            while (n + 16 <= bound && !memcmp(inst + n, bp + n, 16))
                n += 16;
            while (n < bound && inst[n] == bp[n])
                ++n;
            return n;
        }
        size_t n = 0;
        while (n < bound) {
            ensure(pos + n, 1);
            size_t avail = std::min(bound - n, (win_off_ + win_len_) - (pos + n));
            const uint8_t *bp = win_.data() + ((pos + n) - win_off_);
            size_t m = 0;
            while (m + 16 <= avail && !memcmp(inst + n + m, bp + m, 16))
                m += 16;
            while (m < avail && inst[n + m] == bp[m])
                ++m;
            n += m;
            if (m < avail)
                break;
        }
        return n;
    }
};
uint64_t le(View b) {
    uint64_t v = 0;
    for (size_t i = 0; i < b.size(); ++i)
        v |= uint64_t(b[i]) << (8 * i);
    return v;
}
void append(Bytes &out, uint64_t v, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out.push_back(uint8_t(v >> (8 * i)));
}
class Writer {
    Bytes data;
    size_t pos = 3;
    uint64_t acc = 0;
    unsigned acc_bits = 3;

    void flush_bytes() {
        while (acc_bits >= 8) {
            data.push_back(uint8_t(acc & 0xffU));
            acc >>= 8;
            acc_bits -= 8;
        }
    }

  public:
    void bits(uint64_t x, unsigned n) {
        if (!n)
            return;
        need(n <= 64 && pos + size_t(n) <= (max_file + 65536) * 8ULL, "reverse stream too large");
        pos += n;
        if (n < 64)
            x &= (uint64_t(1) << n) - 1;
        if (acc_bits == 0 && n == 64) {
            uint8_t tmp[8];
            memcpy(tmp, &x, 8);
            data.insert(data.end(), tmp, tmp + 8);
        } else if (acc_bits + n < 64) {
            acc |= x << acc_bits;
            acc_bits += n;
        } else {
            unsigned take = 64 - acc_bits;
            acc |= x << acc_bits;
            uint8_t tmp[8];
            memcpy(tmp, &acc, 8);
            data.insert(data.end(), tmp, tmp + 8);
            acc = (take < n) ? (x >> take) : 0;
            acc_bits = n - take;
        }
    }
    void number(uint64_t x) {
        unsigned k = std::max<unsigned>(1, (std::bit_width(x) + 3) / 4);
        bits(1ULL << (k - 1), k);
        bits(x, k * 4);
    }
    void buffer(View b) {
        number(b.size());
        bits(0, (8 - pos % 8) % 8);
        flush_bytes();
        need(b.size() <= max_file + 65536 - data.size(), "reverse buffer too large");
        data.insert(data.end(), b.begin(), b.end());
        pos += 8 * b.size();
    }
    Bytes finish() {
        flush_bytes();
        if (acc_bits > 0) {
            data.push_back(uint8_t(acc & 0xffU));
            acc = 0;
            acc_bits = 0;
        }
        if (data.empty())
            data.push_back(0);
        data[0] |= uint8_t((8 - pos % 8) % 8);
        return std::move(data);
    }
};
struct Run {
    uint32_t dest, from, length;
};
void write_int(Writer &w, int64_t x) {
    uint64_t v = x < 0 ? uint64_t(~x) : uint64_t(x);
    unsigned extra = 0, symbol;
    if (v < 4)
        symbol = v;
    else {
        extra = std::bit_width(v) - 2;
        symbol = 2 * (extra + 1) + ((v >> extra) & 1);
    }
    if (x < 0)
        symbol += 126;
    unsigned width = symbol < 4 ? 7 : 8, code = symbol < 4 ? 124 + symbol : symbol - 4;
    for (unsigned i = width; i; i--)
        w.bits((code >> (i - 1)) & 1, 1);
    w.bits(v, extra);
}
void int_format(Writer &w) {
    // Four 7-bit codes followed by 248 8-bit codes.
    w.bits(4, 8);
    w.bits(0, 8);
    w.bits(248, 8);
    for (int i = 0; i < 4; ++i)
        w.bits(6, 4);
    w.bits(7, 4);
}
void table(Writer &w, const std::vector<Run> &runs, bool copies) {
    w.bits(!runs.empty(), 1);
    if (runs.empty())
        return;
    int_format(w);
    int_format(w);
    w.number(runs.size());
    int64_t last = 0, previous = 0;
    for (auto &r : runs) {
        int64_t dest = r.dest, offset = int64_t(copies ? r.from : r.length) - dest;
        write_int(w, dest - last);
        write_int(w, offset - previous);
        last = dest;
        previous = offset;
    }
}
// Greedy anchors in the new file, plus the aligned run at the current offset.
// Literal bytes are used whenever a verified equal span cannot be located.
void split(View installed, const BasisSource &basis, std::vector<Run> &copies, std::vector<Run> &literals,
           Bytes &deleted) {
    constexpr size_t smallest_match = 16, max_runs = 1U << 20;
    size_t minimum = smallest_match;
    size_t stride = std::max<size_t>(256, (installed.size() + 524287) / 524288);
    auto key = [](const uint8_t *p) {
        uint64_t v;
        memcpy(&v, p, 8);
        return v;
    };
    // Flat open-addressed anchor table: thread_local reusable buffer with fast
    // memset(0xff) clear (eliminates per-file malloc/free contention & scalar
    // constructor storm) plus bit filter over anchor keys to skip misses.
    const size_t wanted = installed.size() / stride + 1;
    size_t cap = 64;
    while (cap < wanted * 2)
        cap <<= 1;
    const size_t mask = cap - 1;
    struct AnchorSlot {
        uint64_t key;
        uint32_t pos;
        uint32_t pad;
    };
    static_assert(sizeof(AnchorSlot) == 16);
    thread_local std::vector<AnchorSlot> tl_anchors;
    thread_local std::vector<uint64_t> tl_filter;
    struct ShrinkLarge {
        std::vector<AnchorSlot> &a;
        std::vector<uint64_t> &f;
        ~ShrinkLarge() {
            if (a.capacity() > 65536) {
                a.clear();
                a.shrink_to_fit();
            }
            if (f.capacity() > 65536) {
                f.clear();
                f.shrink_to_fit();
            }
        }
    } shrink_guard{tl_anchors, tl_filter};
    if (tl_anchors.size() < cap)
        tl_anchors.resize(cap);
    AnchorSlot *anchors = tl_anchors.data();
    memset(anchors, 0xff, cap * sizeof(AnchorSlot));
    auto anchor_hash = [](uint64_t v) noexcept -> size_t {
        v ^= v >> 33;
        v *= 0xff51afd7ed558ccdULL;
        v ^= v >> 33;
        return size_t(v);
    };
    auto anchor_insert = [&](uint64_t v, uint32_t pos) noexcept {
        size_t idx = anchor_hash(v) & mask;
        while (anchors[idx].pos != UINT32_MAX) {
            if (anchors[idx].key == v)
                return;
            idx = (idx + 1) & mask;
        }
        anchors[idx] = {v, pos, 0};
    };
    auto anchor_find = [&](uint64_t v) noexcept -> uint32_t {
        size_t idx = anchor_hash(v) & mask;
        while (anchors[idx].pos != UINT32_MAX) {
            if (anchors[idx].key == v)
                return anchors[idx].pos;
            idx = (idx + 1) & mask;
        }
        return UINT32_MAX;
    };
    unsigned bits = 12;
    while ((size_t(1) << bits) < wanted * 16 && bits < 26)
        ++bits;
    const size_t fwords = size_t(1) << (bits - 6);
    if (tl_filter.size() < fwords)
        tl_filter.resize(fwords);
    uint64_t *filter = tl_filter.data();
    memset(filter, 0, fwords * sizeof(uint64_t));
    auto slot = [bits](uint64_t v) { return (v * 0x9E3779B97F4A7C15ULL) >> (64 - bits); };
    for (size_t i = 0; i + smallest_match <= installed.size(); i += stride) {
        auto v = key(installed.data() + i);
        anchor_insert(v, uint32_t(i));
        auto s = slot(v);
        filter[s >> 6] |= uint64_t(1) << (s & 63);
    }
    auto literal = [&](size_t start, size_t end) {
        if (end == start)
            return;
        size_t len = end - start;
        literals.push_back({uint32_t(start), 0, uint32_t(len)});
        size_t old_sz = deleted.size();
        deleted.resize(old_sz + len);
        basis.read_exact(start, deleted.data() + old_sz, len);
    };
    int64_t shift = 0;
    size_t start = 0;
    for (size_t pos = 0; pos < basis.size();) {
        size_t count = 0, where = 0;
        auto probe = [&](int64_t from) {
            if (from < 0 || uint64_t(from) >= installed.size())
                return;
            size_t bound = std::min(installed.size() - size_t(from), basis.size() - pos);
            if (bound < minimum || !basis.equals(pos, installed.data() + from, minimum))
                return;
            size_t n = minimum + basis.common_prefix(pos + minimum, installed.data() + from + minimum, bound - minimum);
            if (n > count) {
                count = n;
                where = from;
            }
        };
        probe(int64_t(pos) + shift);
        if (!count && pos + minimum <= basis.size()) {
            uint8_t kbuf[8];
            basis.read_exact(pos, kbuf, 8);
            auto v = key(kbuf);
            auto s = slot(v);
            if (filter[s >> 6] >> (s & 63) & 1)
                if (uint32_t found = anchor_find(v); found != UINT32_MAX)
                    probe(found);
        }
        if (!count) {
            size_t miss = pos - start;
            size_t step = miss >= 128 ? 16 : (miss >= 32 ? 4 : 1);
            pos = std::min(basis.size(), pos + step);
            continue;
        }
        literal(start, pos);
        copies.push_back({uint32_t(pos), uint32_t(where), uint32_t(count)});
        shift = int64_t(where) - int64_t(pos);
        start = pos += count;
        // Fragmented large DLLs can contain over a million short matches.
        // Keep the decoder's hard table bound: reserve one final literal and
        // spend the remaining records on longer verified matches. Unmatched
        // bytes are always emitted, including any tail when the budget ends.
        auto used = copies.size() + literals.size();
        if (used >= max_runs / 2) {
            if (used >= max_runs - 2)
                break;
            auto slots = (max_runs - used - 1) / 2;
            minimum = std::max(smallest_match, (basis.size() - pos + slots - 1) / slots);
        }
    }
    literal(start, basis.size());
}
Bytes pack_literals(View bytes) {
    // Store reverse-delta literals uncompressed (standard PA31 fallback, same
    // layout used for <512 B or incompressible runs): avoids XPRESS greedy CPU
    // while remaining 100% compatible with Windows ApplyDeltaB and restore_reverse.
    (void)bytes;
    return {};
}
// MS-XCA LZ77+Huffman for chunks wimlib refuses (> 64 KiB).  The stream is a
// sequence of 64 KiB blocks, each led by a 256-byte table of 4-bit code
// lengths; the bit reader restarts after every table and matches may reach
// back into earlier blocks.  Microsoft writes one chunk for the whole file
// (dwmcore.dll 26100.10248 reverse delta, 1189394 bytes).
void xpress_huffman(View in, uint8_t *out, size_t n) {
    size_t at = 0, o = 0;
    auto word = [&] {
        uint32_t w = at + 1 < in.size() ? uint32_t(in[at] | in[at + 1] << 8) : 0;
        at += 2;
        return w;
    };
    while (o < n) {
        need(at + 256 <= in.size(), "truncated reverse XPRESS table");
        std::array<uint8_t, 512> lens;
        for (size_t i = 0; i < 256; ++i) {
            lens[2 * i] = in[at + i] & 15;
            lens[2 * i + 1] = in[at + i] >> 4;
        }
        at += 256;
        std::vector<uint16_t> table(1u << 15, 0xffff);
        uint32_t code = 0;
        for (unsigned l = 1; l <= 15; ++l) {
            for (unsigned s = 0; s < 512; ++s) {
                if (lens[s] != l)
                    continue;
                auto first = size_t(code) << (15 - l), span = size_t(1) << (15 - l);
                need(first + span <= table.size(), "invalid reverse XPRESS code lengths");
                std::fill_n(table.begin() + first, span, uint16_t(s));
                ++code;
            }
            code <<= 1;
        }
        uint32_t bits = word() << 16;
        bits |= word();
        int extra = 16;
        auto consume = [&](unsigned k) {
            if (!k)
                return;
            bits <<= k;
            extra -= int(k);
            if (extra < 0) {
                bits |= word() << -extra;
                extra += 16;
            }
        };
        for (size_t end = o + 65536; o < end && o < n;) {
            auto sym = table[bits >> 17];
            need(sym != 0xffff, "invalid reverse XPRESS symbol");
            consume(lens[sym]);
            if (sym < 256) {
                out[o++] = uint8_t(sym);
                continue;
            }
            sym -= 256;
            size_t len = sym & 15;
            unsigned offbits = sym >> 4;
            if (len == 15) {
                need(at < in.size(), "truncated reverse XPRESS length");
                len = in[at++];
                if (len == 255) {
                    need(at + 2 <= in.size(), "truncated reverse XPRESS length");
                    len = in[at] | in[at + 1] << 8;
                    at += 2;
                    if (!len) {
                        need(at + 4 <= in.size(), "truncated reverse XPRESS length");
                        len = size_t(le(in.subspan(at, 4)));
                        at += 4;
                    }
                    need(len >= 15, "invalid reverse XPRESS length");
                    len -= 15;
                }
                len += 15;
            }
            len += 3;
            size_t off = (offbits ? bits >> (32 - offbits) : 0) + (size_t(1) << offbits);
            consume(offbits);
            need(off <= o && len <= n - o, "invalid reverse XPRESS match");
            for (size_t i = 0; i < len; ++i, ++o)
                out[o] = out[o - off];
        }
    }
}
Bytes unpack_literals(View b) {
    need(b.size() >= 24 && le(b.first(4)) == 0xc0e5510a && le(b.subspan(4, 2)) == 24 && b[7] == 4 &&
             le(b.subspan(20, 4)) == 0 &&
             uint8_t(ieee_crc32(b.data() + 7, 17, ieee_crc32(b.data(), 6))) == b[6],
         "invalid reverse XPRESS header");
    auto n = le(b.subspan(8, 8)), block = le(b.subspan(16, 4));
    b = b.subspan(24);
    need(n <= max_file && block, "invalid reverse XPRESS block size");
    if (block > 65536) {
        Bytes out(n);
        for (size_t p = 0; p < n;) {
            need(b.size() >= 4, "truncated reverse XPRESS chunk");
            auto stored = le(b.first(4));
            b = b.subspan(4);
            auto count = std::min<uint64_t>(block, n - p);
            need(stored && stored <= count && stored <= b.size(), "invalid reverse XPRESS chunk");
            if (stored == count)
                memcpy(out.data() + p, b.data(), count);
            else
                xpress_huffman(b.first(stored), out.data() + p, count);
            p += count;
            b = b.subspan(stored);
        }
        need(b.empty(), "trailing reverse XPRESS bytes");
        return out;
    }
    wimlib_decompressor *raw = nullptr;
    need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_XPRESS, block, &raw),
         "cannot create reverse XPRESS decoder");
    std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> hold(
        raw, wimlib_free_decompressor);
    Bytes out(n);
    for (size_t p = 0; p < n;) {
        need(b.size() >= 4, "truncated reverse XPRESS chunk");
        auto stored = le(b.first(4));
        b = b.subspan(4);
        auto count = std::min<uint64_t>(block, n - p);
        need(stored && stored <= count && stored <= b.size(), "invalid reverse XPRESS chunk");
        if (stored == count)
            memcpy(out.data() + p, b.data(), count);
        else
            need(!wimlib_decompress(b.data(), stored, out.data() + p, count, raw),
                 "invalid reverse XPRESS stream");
        p += count;
        b = b.subspan(stored);
    }
    need(b.empty(), "trailing reverse XPRESS bytes");
    return out;
}
int64_t read_length(Bits &b) {
    static const Tree tree([] {
        std::array<uint8_t, 252> lens;
        lens.fill(8);
        std::fill_n(lens.begin(), 4, 7);
        return lens;
    }());
    auto sym = tree.read(b), slot = sym % 126;
    uint64_t value = slot;
    if (slot >= 4) {
        unsigned extra = slot / 2 - 1;
        value = (uint64_t(2 + (slot & 1)) << extra) | b.bits(extra);
    }
    return sym >= 126 ? ~int64_t(value) : int64_t(value);
}
struct Header {
    uint64_t size;
    View source_hash, dest_hash, body;
};
Header reverse_header(View rev);

// Streaming verification of a freshly constructed PRSM reversal against `basis`
// without allocating a full-size `out` buffer (0 MiB vs 295 MiB on msedge.dll).
void verify_reverse_streaming(View installed, View rev, const BasisSource &basis) {
    need(installed.size() <= max_file, "oversized reversal input");
    auto [size, source_hash, dest_hash, patch] = reverse_header(rev);
    need(size == basis.size(), "reverse output size mismatch");
    need(std::ranges::equal(source_hash, sha(installed)), "reverse input SHA-256 mismatch");
    need(std::ranges::equal(dest_hash, basis.digest()), "reverse target SHA-256 mismatch");
    Bits body(patch);
    need(body.bits(32) == 0x4d535250 && body.bits(32) == 1, "unsupported PRSM stream");
    std::vector<std::pair<uint32_t, uint32_t>> spans;
    unsigned sections = 0;
    while (body.remaining()) {
        need(++sections <= 16, "excessive reversal sections");
        Bits s(body.buffer());
        auto kind = s.bits(32);
        need(s.bits(32) == 1, "unsupported reversal section");
        bool compressed = false;
        if (kind == 1)
            compressed = s.bits(32) != 0;
        auto pairs = OffsetMap::read(s, std::max<size_t>(1U << 20, size_t(size) + 1));
        Bytes plain;
        View data;
        if (kind == 1) {
            data = s.buffer();
            if (compressed) {
                plain = unpack_literals(data);
                data = plain;
            }
        }
        size_t cursor = 0;
        const auto &list = pairs.entries();
        if (kind == 0) {
            for (auto [at, shift] : list) {
                auto n = read_length(s);
                int64_t ref = at + shift;
                if (n <= 0 || at < 0 || ref < 0 || uint64_t(at) >= size || uint64_t(ref) >= installed.size())
                    continue;
                auto count = std::min({uint64_t(n), size - uint64_t(at), uint64_t(installed.size()) - uint64_t(ref)});
                need(basis.equals(size_t(at), installed.data() + ref, size_t(count)),
                     "reverse delta copy mismatch");
                spans.emplace_back(uint32_t(at), uint32_t(at + count));
            }
        } else if (kind == 1) {
            for (auto [at, shift] : list) {
                int64_t ref = at + shift;
                need(at >= 0 && uint64_t(at) <= size && ref >= 0 && uint64_t(ref) <= size - at &&
                         uint64_t(ref) <= data.size() - cursor,
                     "invalid reversal literal");
                if (ref) {
                    need(basis.equals(size_t(at), data.data() + cursor, size_t(ref)),
                         "reverse delta literal mismatch");
                    spans.emplace_back(uint32_t(at), uint32_t(at + ref));
                }
                cursor += size_t(ref);
            }
        } else {
            need(kind == 2 && list.empty(), "unexpected reversal byte patch");
        }
        need(cursor == data.size(), "unused reversal literals");
        s.finish();
    }
    body.finish();
    std::sort(spans.begin(), spans.end());
    uint64_t covered = 0;
    for (auto [a, b] : spans) {
        need(a == covered && b >= a, "reverse delta coverage gap or overlap");
        covered = b;
    }
    need(covered == size, "reverse delta did not cover basis");
}

std::vector<uint8_t> make_reverse_impl(View installed, const BasisSource &basis, uint64_t types, uint64_t type,
                                       uint64_t flags, View known_installed_sha, View known_basis_sha) {
    need(installed.size() <= max_file && basis.size() <= max_file, "oversized reversal input");
    std::vector<Run> copies, literals;
    Bytes deleted;
    split(installed, basis, copies, literals, deleted);
    Writer body;
    body.bits(0x4d535250, 32);
    body.bits(1, 32);
    {
        Writer copy;
        copy.bits(0, 32);
        copy.bits(1, 32);
        table(copy, copies, true);
        for (auto &r : copies)
            write_int(copy, r.length);
        copies.clear();
        copies.shrink_to_fit();
        body.buffer(copy.finish());
    }
    {
        auto packed = pack_literals(deleted);
        if (!packed.empty()) {
            deleted.clear();
            deleted.shrink_to_fit();
        }
        Writer insert;
        insert.bits(1, 32);
        insert.bits(1, 32);
        insert.bits(!packed.empty(), 32);
        table(insert, literals, false);
        literals.clear();
        literals.shrink_to_fit();
        insert.buffer(packed.empty() ? View(deleted) : View(packed));
        deleted.clear();
        deleted.shrink_to_fit();
        packed.clear();
        packed.shrink_to_fit();
        body.buffer(insert.finish());
    }
    {
        Writer patches;
        patches.bits(2, 32);
        patches.bits(1, 32);
        patches.bits(0, 1);
        body.buffer(patches.finish());
    }
    Bytes encoded;
    {
        Digest basis_d{}, inst_d{};
        View b_hash = known_basis_sha.size() == 32 ? known_basis_sha : View(basis_d = basis.digest());
        View i_hash = known_installed_sha.size() == 32 ? known_installed_sha : View(inst_d = sha(installed));
        Writer h;
        h.number(types | 0x100);
        h.number(type);
        h.number(flags);
        h.number(basis.size());
        h.number(0x800c);
        h.buffer(b_hash);
        h.number(136);
        h.number(1);
        h.number(0);
        h.buffer(i_hash);
        Writer outer;
        outer.buffer(h.finish());
        outer.buffer(body.finish());
        encoded = outer.finish();
    }
    Bytes result;
    result.reserve(16 + encoded.size());
    const uint8_t prefix[16] = {0, 0, 0, 0, 'P', 'A', '3', '1', 0, 0, 0, 0, 0, 0, 0, 0};
    result.insert(result.end(), prefix, prefix + 16);
    result.insert(result.end(), encoded.begin(), encoded.end());
    encoded.clear();
    encoded.shrink_to_fit();
    uint32_t crc = ieee_crc32(result.data() + 4, result.size() - 4);
    for (unsigned i = 0; i < 4; ++i)
        result[i] = uint8_t(crc >> (8 * i));
    if (const char *v = getenv("WINTOOL_VERIFY_REVERSE"); v && *v && *v != '0')
        verify_reverse_streaming(installed, result, basis);
    return result;
}
} // namespace
std::vector<uint8_t> make_reverse(View installed, View basis, uint64_t types, uint64_t type,
                                  uint64_t flags, View known_installed_sha, View known_basis_sha) {
    BasisSource src(basis);
    return make_reverse_impl(installed, src, types, type, flags, known_installed_sha, known_basis_sha);
}
std::vector<uint8_t> make_reverse_blob(View installed, const wt_spill::SpillBlob &basis, uint64_t types,
                                       uint64_t type, uint64_t flags, View known_installed_sha,
                                       View known_basis_sha) {
    BasisSource src(basis);
    return make_reverse_impl(installed, src, types, type, flags, known_installed_sha, known_basis_sha);
}
namespace {
Header reverse_header(View rev) {
    need(rev.size() >= 17 && rev.size() <= max_file + 65536, "invalid reversal size");
    need(le(rev.first(4)) == ieee_crc32(rev.data() + 4, rev.size() - 4) &&
             !memcmp(rev.data() + 4, "PA31", 4),
         "invalid PSFX reversal header");
    Bits outer(rev.subspan(16));
    Bits h(outer.buffer());
    auto types = h.number(), type = h.number(), flags = h.number(), size = h.number(), alg = h.number();
    // MSDelta retains the originating PE/RAW profile flags on PRSM output.
    // PRSM copies already describe original bytes: do not run PE transforms here.
    need((types & 0x100) && (type == 1 || type == 16 || type == 32 || type == 64 || type == 128) &&
             (flags & 0x10000000) && size <= max_file && alg == 0x800c,
         "unsupported reversal profile");
    auto dest_hash = h.buffer();
    need(h.number() == 136 && h.number() == 1 && h.number() <= 1, "unsupported reversal client");
    auto source_hash = h.buffer();
    h.finish();
    need(source_hash.size() == 32 && dest_hash.size() == 32, "missing reversal SHA-256");
    auto body = outer.buffer();
    outer.finish();
    return {size, source_hash, dest_hash, body};
}
} // namespace
bool reverse_matches(View rev, View wanted) {
    return std::ranges::equal(reverse_header(rev).dest_hash, wanted);
}
std::vector<uint8_t> restore_reverse(View installed, View rev) {
    using namespace detail;
    need(installed.size() <= max_file, "oversized reversal input");
    auto [size, source_hash, dest_hash, patch] = reverse_header(rev);
    need(std::ranges::equal(source_hash, sha(installed)), "reverse input SHA-256 mismatch");
    Bits body(patch);
    need(body.bits(32) == 0x4d535250 && body.bits(32) == 1, "unsupported PRSM stream");
    Bytes out(size);
    unsigned sections = 0;
    while (body.remaining()) {
        need(++sections <= 16, "excessive reversal sections");
        Bits s(body.buffer());
        auto kind = s.bits(32);
        need(s.bits(32) == 1, "unsupported reversal section");
        bool compressed = false;
        if (kind == 1)
            compressed = s.bits(32) != 0;
        // Byte patches and copies each cover at least one byte of the output:
        // wow64 windows.storage.dll 26100.8036 (7260016 bytes) restores from
        // a reversal with more than 2^20 of them.
        auto pairs = OffsetMap::read(s, std::max<size_t>(1U << 20, size_t(size) + 1));
        Bytes plain;
        View data;
        if (kind == 1) {
            data = s.buffer();
            if (compressed) {
                plain = unpack_literals(data);
                data = plain;
            }
        }
        size_t cursor = 0;
        auto run = [&](auto entry) {
            auto [at, shift] = entry;
            int64_t ref = at + shift;
            if (kind == 0) {
                auto n = read_length(s);
                // PRSM copy hints can extend beyond the old PE (e.g. the
                // signing overlay). Consume every length but copy only the
                // span present in both files. The digest covers the result.
                if (n <= 0 || at < 0 || ref < 0 || uint64_t(at) >= size ||
                    uint64_t(ref) >= installed.size())
                    return;
                auto count = std::min(
                    {uint64_t(n), size - uint64_t(at), uint64_t(installed.size()) - uint64_t(ref)});
                memcpy(out.data() + at, installed.data() + ref, count);
            } else if (kind == 1) {
                need(at >= 0 && uint64_t(at) <= size && ref >= 0 && uint64_t(ref) <= size - at &&
                         uint64_t(ref) <= data.size() - cursor,
                     "invalid reversal literal");
                if (ref)
                    memcpy(out.data() + at, data.data() + cursor, ref);
                cursor += ref;
            } else {
                need(kind == 2 && uint64_t(at) < size && ref >= 0 && ref <= 255,
                     "invalid reversal byte patch");
                out[at] = ref;
            }
        };
        const auto &list = pairs.entries();
        if (kind == 2)
            std::for_each(list.rbegin(), list.rend(), run);
        else {
            need(kind == 0 || kind == 1, "unknown reversal section");
            std::for_each(list.begin(), list.end(), run);
        }
        need(cursor == data.size(), "unused reversal literals");
        s.finish();
    }
    body.finish();
    need(std::ranges::equal(dest_hash, sha(out)), "reverse output SHA-256 mismatch");
    return out;
}
} // namespace psfx
