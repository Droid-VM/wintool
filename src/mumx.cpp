#include "mumx.hpp"
#include "delta.hpp"
#include "spill_store.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <stdexcept>
#include <utility>

namespace {
using Bytes = std::vector<uint8_t>;
using u64 = uint64_t;
void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(std::string("invalid MumX container: ") + what);
}
uint32_t be32(const Bytes &b, size_t o) {
    need(o <= b.size() && b.size() - o >= 4, "truncated field");
    return uint32_t(b[o]) << 24 | uint32_t(b[o + 1]) << 16 | uint32_t(b[o + 2]) << 8 | b[o + 3];
}
u64 be64(const Bytes &b, size_t o) {
    return u64(be32(b, o)) << 32 | be32(b, o + 4);
}
u64 leb(const Bytes &b, size_t &p) {
    u64 v = 0;
    for (int s = 0;; s += 7) {
        need(p < b.size() && s <= 63, "LEB128 value");
        uint8_t x = b[p++];
        v |= u64(x & 0x7f) << s;
        if (!(x & 0x80))
            return v;
    }
}
std::string fold(std::string s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
// MS-XCA plain LZ77 (COMPRESSION_FORMAT_XPRESS).
void lz77(const uint8_t *in, size_t n, uint8_t *out, size_t m) {
    size_t ip = 0, op = 0, half = 0;
    uint32_t flags = 0;
    int count = 0;
    while (op < m) {
        if (!count) {
            need(ip + 4 <= n, "LZ77 flags");
            flags = in[ip] | in[ip + 1] << 8 | in[ip + 2] << 16 | uint32_t(in[ip + 3]) << 24;
            ip += 4;
            count = 32;
        }
        --count;
        if (!(flags & (1u << count))) {
            need(ip < n, "LZ77 literal");
            out[op++] = in[ip++];
            continue;
        }
        need(ip + 2 <= n, "LZ77 match");
        unsigned mb = in[ip] | in[ip + 1] << 8;
        ip += 2;
        size_t len = mb & 7, off = (mb >> 3) + 1;
        if (len == 7) {
            if (!half) {
                need(ip < n, "LZ77 length");
                len = in[ip] & 15;
                half = ip++;
            } else {
                len = in[half] >> 4;
                half = 0;
            }
            if (len == 15) {
                need(ip < n, "LZ77 length");
                len = in[ip++];
                if (len == 255) {
                    need(ip + 2 <= n, "LZ77 length");
                    len = in[ip] | in[ip + 1] << 8;
                    ip += 2;
                    if (!len) {
                        need(ip + 4 <= n, "LZ77 length");
                        len = in[ip] | in[ip + 1] << 8 | in[ip + 2] << 16 | uint32_t(in[ip + 3]) << 24;
                        ip += 4;
                    }
                    need(len >= 22, "LZ77 length");
                    len -= 22;
                }
                len += 15;
            }
            len += 7;
        }
        len += 3;
        need(off <= op && len <= m - op, "LZ77 copy");
        for (size_t i = 0; i < len; i++, op++)
            out[op] = out[op - off];
    }
}
struct Pool {
    u64 type = 0, payload = 0;
    uint32_t alg = 0;
    u64 usize = 0, index_size = 0;
    uint64_t data = 0; // payload offset
};
uint32_t blob_be32(const wt_spill::SpillBlob &f, uint64_t o) {
    need(o <= f.size() && f.size() - o >= 4, "truncated field");
    uint8_t b[4];
    f.pread_exact(o, b, 4);
    return uint32_t(b[0]) << 24 | uint32_t(b[1]) << 16 | uint32_t(b[2]) << 8 | b[3];
}
u64 blob_be64(const wt_spill::SpillBlob &f, uint64_t o) {
    return u64(blob_be32(f, o)) << 32 | blob_be32(f, o + 4);
}
Pool pool_header_blob(const wt_spill::SpillBlob &f, uint64_t o) {
    Pool p;
    auto version = blob_be32(f, o);
    need(version == 1 || version == 2, "section header version");
    p.type = blob_be64(f, o + 4);
    p.payload = blob_be64(f, o + 12);
    uint64_t header = version >= 2 ? 52 : 28;
    if (version >= 2) {
        p.alg = blob_be32(f, o + 28);
        p.usize = blob_be64(f, o + 36);
        p.index_size = blob_be64(f, o + 44);
    }
    need(o <= f.size() && f.size() - o >= header && p.payload <= f.size() - o - header,
         "section out of range");
    p.data = o + header;
    return p;
}
// On-demand random-access reader over a MumX section (alg=0 uncompressed or
// alg=2 block-indexed LZ77). Keeps only the tiny block index + a 4-slot LRU
// cache of decompressed blocks in RAM instead of expanding 220+ MiB upfront!
class MumxSectionReader {
    static constexpr size_t kSlots = 2;
    struct Slot {
        size_t block_idx = SIZE_MAX;
        uint64_t tick = 0;
        Bytes data;
    };
    const wt_spill::SpillBlob *backing_ = nullptr;
    uint64_t data_off_ = 0;
    uint64_t len_ = 0;
    uint32_t alg_ = 0;
    uint64_t stream_len_ = 0;
    uint64_t last_u_ = 0;
    uint64_t last_c_ = 0;
    std::vector<std::pair<u64, u64>> blocks_; // (uncompressed_off, compressed_off)
    mutable std::array<Slot, kSlots> slots_{};
    mutable uint64_t clock_ = 0;

    const Bytes &load_block(size_t bi) const {
        for (auto &s : slots_) {
            if (s.block_idx == bi) {
                s.tick = ++clock_;
                return s.data;
            }
        }
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < kSlots; ++i) {
            if (slots_[i].block_idx == SIZE_MAX) {
                victim = i;
                break;
            }
            if (slots_[i].tick < oldest) {
                oldest = slots_[i].tick;
                victim = i;
            }
        }
        Slot &s = slots_[victim];
        auto [uo, co] = blocks_[bi];
        u64 us = bi + 1 < blocks_.size() ? blocks_[bi + 1].first - uo : last_u_;
        u64 cs = bi + 1 < blocks_.size() ? blocks_[bi + 1].second - co : last_c_;
        s.data.resize(size_t(us));
        if (cs >= us) {
            if (us)
                backing_->pread_exact(data_off_ + co, s.data.data(), size_t(us));
        } else {
            Bytes cbuf(static_cast<size_t>(cs));
            if (cs)
                backing_->pread_exact(data_off_ + co, cbuf.data(), size_t(cs));
            lz77(cbuf.data(), size_t(cs), s.data.data(), size_t(us));
        }
        s.block_idx = bi;
        s.tick = ++clock_;
        return s.data;
    }

  public:
    MumxSectionReader() = default;
    void reset(const wt_spill::SpillBlob *backing, const Pool &p) {
        backing_ = backing;
        data_off_ = p.data;
        alg_ = p.alg;
        blocks_.clear();
        for (auto &s : slots_) {
            s.block_idx = SIZE_MAX;
            s.tick = 0;
            s.data.clear();
        }
        if (!p.alg) {
            len_ = p.payload;
            return;
        }
        need(p.alg == 2, "unsupported section compression");
        need(p.index_size >= 28 && p.index_size <= p.payload && p.usize <= (1U << 30), "block index");
        Bytes idx(static_cast<size_t>(p.index_size));
        backing_->pread_exact(p.data + p.payload - p.index_size, idx.data(), idx.size());
        need(be32(idx, 0) == 1, "block index version");
        u64 count = be64(idx, 8);
        last_u_ = be32(idx, 16);
        last_c_ = be32(idx, 20);
        size_t q = 28;
        blocks_.reserve(size_t(count));
        for (u64 i = 0; i < count; i++) {
            u64 u = leb(idx, q), c = leb(idx, q);
            need(blocks_.empty() || (u >= blocks_.back().first && c >= blocks_.back().second), "block order");
            blocks_.emplace_back(u, c);
        }
        stream_len_ = p.payload - p.index_size;
        u64 total_u = 0;
        for (size_t i = 0; i < blocks_.size(); ++i) {
            auto [uo, co] = blocks_[i];
            u64 us = i + 1 < blocks_.size() ? blocks_[i + 1].first - uo : last_u_;
            u64 cs = i + 1 < blocks_.size() ? blocks_[i + 1].second - co : last_c_;
            need(uo == total_u && uo <= p.usize && us <= p.usize - uo && co <= stream_len_ &&
                     cs <= stream_len_ - co,
                 "block out of range");
            total_u += us;
        }
        need(total_u == p.usize, "expanded section size mismatch");
        len_ = p.usize;
    }
    uint64_t size() const noexcept { return len_; }
    void read(uint64_t off, void *dst, size_t n) const {
        need(off <= len_ && n <= len_ - off, "section read out of range");
        if (!n)
            return;
        if (!alg_) {
            backing_->pread_exact(data_off_ + off, dst, n);
            return;
        }
        auto *out = static_cast<uint8_t *>(dst);
        while (n) {
            auto it = std::upper_bound(blocks_.begin(), blocks_.end(), off,
                                       [](uint64_t o, const std::pair<u64, u64> &b) { return o < b.first; });
            need(it != blocks_.begin(), "block lookup failed");
            size_t bi = size_t((it - blocks_.begin()) - 1);
            const auto &blk = load_block(bi);
            size_t in_blk = size_t(off - blocks_[bi].first);
            size_t take = std::min(n, blk.size() - in_blk);
            memcpy(out, blk.data() + in_blk, take);
            out += take;
            off += take;
            n -= take;
        }
    }
    uint8_t at(uint64_t off) const {
        uint8_t b = 0;
        read(off, &b, 1);
        return b;
    }
};
Bytes expand_small(const wt_spill::SpillBlob &src, const Pool &p) {
    MumxSectionReader r;
    r.reset(&src, p);
    Bytes out(static_cast<size_t>(r.size()));
    if (!out.empty())
        r.read(0, out.data(), out.size());
    return out;
}
u64 leb_paged(const MumxSectionReader &r, uint64_t &p) {
    u64 v = 0;
    for (int s = 0;; s += 7) {
        need(p < r.size() && s <= 63, "LEB128 value");
        uint8_t x = r.at(p++);
        v |= u64(x & 0x7f) << s;
        if (!(x & 0x80))
            return v;
    }
}
struct Node {
    std::string tag;
    std::vector<std::pair<std::string, std::string>> attrs;
    std::vector<Node> kids;
    u64 flags = 0, decl = 0, size = 0;
    Bytes hash, patch;
};
struct Asn {
    u64 flags = 0, buffer = 0, size = 0, size2 = 0;
    Bytes hash;
    std::vector<Asn> kids;
};
} // namespace

struct MumxCollection::Impl {
    std::shared_ptr<const wt_spill::SpillBlob> backing;
    MumxSectionReader strings;
    struct Section {
        bool asn1;
        std::unique_ptr<MumxSectionReader> trees;
    };
    std::vector<Section> sections;
    struct Entry {
        uint32_t name_off = 0;
        uint16_t name_len = 0;
        uint16_t section = 0;
        u64 offset = 0;
    };
    std::string name_arena; // original-case names packed contiguously
    std::vector<Entry> entries; // sorted by lowercase name

    std::string_view entry_name(const Entry &e) const {
        return std::string_view(name_arena.data() + e.name_off, e.name_len);
    }
    static int cmp_ci(std::string_view a, std::string_view b) {
        size_t n = std::min(a.size(), b.size());
        for (size_t i = 0; i < n; ++i) {
            unsigned char ca = static_cast<unsigned char>(a[i]);
            unsigned char cb = static_cast<unsigned char>(b[i]);
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb)
                return ca < cb ? -1 : 1;
        }
        return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
    }
    const Entry *find_entry(std::string_view key) const {
        auto it = std::lower_bound(entries.begin(), entries.end(), key, [&](const Entry &e, std::string_view k) {
            return cmp_ci(entry_name(e), k) < 0;
        });
        if (it == entries.end() || cmp_ci(entry_name(*it), key) != 0)
            return nullptr;
        return &*it;
    }

    std::string str(u64 off) const {
        uint64_t p = off;
        u64 n = leb_paged(strings, p);
        need(p <= strings.size() && n <= strings.size() - p, "string out of range");
        std::string s(size_t(n), '\0');
        if (n)
            strings.read(p, s.data(), size_t(n));
        return s;
    }
    Node node(const MumxSectionReader &t, uint64_t &c, int depth = 0) const {
        need(depth < 512, "element depth");
        if (u64 ref = leb_paged(t, c)) {
            uint64_t r = ref;
            return node(t, r, depth + 1);
        }
        Node n;
        n.flags = leb_paged(t, c);
        if (n.flags & 2) {
            n.decl = leb_paged(t, c);
            u64 h = leb_paged(t, c);
            need(c <= t.size() && h <= t.size() - c, "element hash");
            n.hash.resize(size_t(h));
            if (h)
                t.read(c, n.hash.data(), size_t(h));
            c += h;
            (void)leb_paged(t, c);
            n.size = leb_paged(t, c);
            if (n.flags & 0x40) {
                u64 h2 = leb_paged(t, c);
                need(c <= t.size() && h2 <= t.size() - c, "element patch");
                n.patch.resize(size_t(h2));
                if (h2)
                    t.read(c, n.patch.data(), size_t(h2));
                c += h2;
            }
        }
        n.tag = str(leb_paged(t, c));
        u64 ac = leb_paged(t, c);
        need(ac < 4096, "attribute count");
        for (u64 i = 0; i < ac; i++) {
            auto k = str(leb_paged(t, c));
            n.attrs.emplace_back(std::move(k), str(leb_paged(t, c)));
        }
        u64 cc = leb_paged(t, c);
        need(cc < 4000000, "child count");
        for (u64 i = 0; i < cc; i++)
            n.kids.push_back(node(t, c, depth + 1));
        return n;
    }
    Asn asn(const MumxSectionReader &t, uint64_t &c, int depth = 0) const {
        need(depth < 512, "DER depth");
        if (u64 ref = leb_paged(t, c)) {
            uint64_t r = ref;
            return asn(t, r, depth + 1);
        }
        Asn a;
        a.flags = leb_paged(t, c);
        if (a.flags & 2) {
            (void)leb_paged(t, c);
            u64 h = leb_paged(t, c);
            need(h <= 64 && c <= t.size() && h <= t.size() - c, "DER hash");
            a.hash.resize(size_t(h));
            if (h)
                t.read(c, a.hash.data(), size_t(h));
            c += h;
            (void)leb_paged(t, c);
            a.size2 = leb_paged(t, c);
        }
        a.buffer = leb_paged(t, c);
        a.size = leb_paged(t, c);
        if (a.flags & 8) {
            u64 cc = leb_paged(t, c);
            need(cc < 4000000, "DER child count");
            for (u64 i = 0; i < cc; i++)
                a.kids.push_back(asn(t, c, depth + 1));
        }
        return a;
    }
    static void escape(std::string &o, const std::string &s, bool attr) {
        char prev = 0;
        for (char ch : s) {
            switch (ch) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += attr ? "&quot;" : "\""; break;
            case '\r': o += attr ? "&#xD;" : "\r"; break;
            case '\n':
                if (attr)
                    o += "&#xA;";
                else {
                    if (prev != '\r')
                        o += '\r';
                    o += '\n';
                }
                break;
            case '\t': o += attr ? "&#x9;" : "\t"; break;
            default: o += ch;
            }
            prev = ch;
        }
    }
    static bool ends_crlf(const std::string &o) {
        return o.size() >= 2 && o[o.size() - 2] == '\r' && o.back() == '\n';
    }
    // CBS writes a .mum with two-space indentation and CRLF line ends; text
    // content keeps its element inline.
    void xml(const Node &n, std::string &o, int depth, bool inl) const {
        if (n.tag.starts_with("<?xml")) {
            o += n.tag + "\r\n";
            for (auto &k : n.kids)
                xml(k, o, 0, false);
            return;
        }
        if (n.tag.empty()) {
            if (!n.attrs.empty())
                escape(o, n.attrs[0].second, false);
            return;
        }
        bool formatted = !inl, text = false;
        for (auto &k : n.kids)
            text |= k.tag.empty();
        std::string indent = inl ? "" : std::string(2 * depth, ' ');
        o += indent + "<" + n.tag;
        for (auto &[k, v] : n.attrs) {
            o += " " + k + "=\"";
            escape(o, v, true);
            o += "\"";
        }
        if (n.kids.empty()) {
            o += (n.flags & 0x10) ? "></" + n.tag + ">" : " />";
            if (formatted)
                o += "\r\n";
            return;
        }
        o += ">";
        bool breaks = formatted && !text;
        for (auto &k : n.kids) {
            if (breaks && !ends_crlf(o))
                o += "\r\n";
            xml(k, o, depth + 1, inl || text);
        }
        if (breaks) {
            if (!ends_crlf(o))
                o += "\r\n";
            o += indent;
        }
        o += "</" + n.tag + ">";
        if (formatted)
            o += "\r\n";
    }
    void der(const Asn &a, Bytes &o) const {
        if (a.size) {
            need(a.buffer <= strings.size() && a.size <= strings.size() - a.buffer, "DER buffer");
            size_t base = o.size();
            o.resize(base + size_t(a.size));
            strings.read(a.buffer, o.data() + base, size_t(a.size));
        }
        for (auto &k : a.kids)
            der(k, o);
    }
    Bytes get(const Entry &e, Bytes &hash, u64 &size) const {
        const auto &s = sections[e.section];
        uint64_t c = e.offset;
        if (s.asn1) {
            auto a = asn(*s.trees, c);
            Bytes o;
            der(a, o);
            hash = a.hash;
            size = a.size2;
            return o;
        }
        auto n = node(*s.trees, c);
        hash = n.hash;
        size = n.size;
        if (n.decl)
            n.tag = str(n.decl);
        std::string o;
        if (n.flags & 0x20)
            o += "\xEF\xBB\xBF";
        xml(n, o, 0, false);
        while (ends_crlf(o))
            o.resize(o.size() - 2);
        if (n.flags & 8)
            o += "\r\n";
        Bytes out(o.begin(), o.end());
        if (!n.patch.empty()) {
            // The recorded size is the canonical rendering's (885 there); the
            // patched file is the real one (874 bytes with LF line ends), and
            // the recorded SHA-256 is the real file's.
            need(out.size() == size, "MumX rendering size");
            out = psfx::apply_raw_delta(out, n.patch);
            size = out.size();
        }
        return out;
    }
};

MumxCollection::MumxCollection(Bytes file)
    : MumxCollection(std::make_shared<const wt_spill::SpillBlob>(file, "wt-mumx-in")) {}
MumxCollection::MumxCollection(wt_spill::SpillFile file)
    : MumxCollection(wt_spill::SpillBlob::from_file(std::move(file))) {}
MumxCollection::MumxCollection(std::shared_ptr<const wt_spill::SpillBlob> backing)
    : impl(std::make_unique<Impl>()) {
    need(backing && backing->size() >= 12, "signature");
    impl->backing = std::move(backing);
    const auto &file = *impl->backing;
    uint8_t sig[4];
    file.pread_exact(0, sig, 4);
    need(!memcmp(sig, "MUMX", 4), "signature");
    auto version = blob_be32(file, 4);
    need(version == 1 || version == 2, "version");
    u64 count = blob_be32(file, 8);
    need(count < 4096, "section count");
    uint64_t cur = 12;
    if (version >= 2) {
        auto extra = blob_be32(file, 16);
        need(extra <= file.size(), "header extension");
        cur += 8 + uint64_t(extra) + 8;
    }
    std::vector<Pool> pools;
    for (u64 i = 0; i < count; i++) {
        auto p = pool_header_blob(file, cur);
        pools.push_back(p);
        cur = p.data + p.payload;
    }
    need(cur == file.size(), "trailing data");
    for (auto &p : pools)
        if (p.type == 0 && !impl->strings.size())
            impl->strings.reset(impl->backing.get(), p);
    struct IdMap {
        u64 id;
        uint16_t section;
        u64 off;
    };
    std::vector<IdMap> by_id;
    for (auto &p : pools) {
        if (p.type != 1 && p.type != 2)
            continue;
        auto trees = pool_header_blob(file, p.data);
        need(trees.data + trees.payload <= p.data + p.payload, "tree section");
        {
            auto r = std::make_unique<MumxSectionReader>();
            r->reset(impl->backing.get(), trees);
            impl->sections.push_back({p.type == 2, std::move(r)});
        }
        uint16_t sec_idx = uint16_t(impl->sections.size() - 1);
        auto ids = pool_header_blob(file, trees.data + trees.payload);
        need(ids.data + ids.payload <= p.data + p.payload, "identifier section");
        Bytes table = expand_small(file, ids);
        for (size_t q = 0; q < table.size();) {
            u64 id = leb(table, q), off = leb(table, q);
            by_id.push_back({id, sec_idx, off});
        }
    }
    std::sort(by_id.begin(), by_id.end(), [](const IdMap &a, const IdMap &b) { return a.id < b.id; });
    for (auto &p : pools) {
        if (p.type != 3 && p.type != 4)
            continue;
        Bytes names = expand_small(file, p);
        for (size_t q = 0; q < names.size();) {
            size_t record = q;
            u64 n = leb(names, q);
            if (!n || q > names.size() || n >= names.size() - q || names[q + n])
                break;
            std::string name(names.begin() + q, names.begin() + q + n);
            q += n + 1;
            auto key = fold(name);
            if (!key.ends_with(".mum") && !key.ends_with(".cat"))
                continue;
            auto it = std::lower_bound(by_id.begin(), by_id.end(), u64(record),
                                       [](const IdMap &m, u64 r) { return m.id < r; });
            if (it != by_id.end() && it->id == u64(record)) {
                need(name.size() <= UINT16_MAX && impl->name_arena.size() <= UINT32_MAX - name.size(),
                     "MumX name table overflow");
                uint32_t noff = uint32_t(impl->name_arena.size());
                impl->name_arena.append(name);
                impl->entries.push_back({noff, uint16_t(name.size()), it->section, it->off});
            }
        }
    }
    by_id.clear();
    by_id.shrink_to_fit();
    std::sort(impl->entries.begin(), impl->entries.end(), [&](const Impl::Entry &a, const Impl::Entry &b) {
        return Impl::cmp_ci(impl->entry_name(a), impl->entry_name(b)) < 0;
    });
    for (size_t i = 1; i < impl->entries.size(); ++i)
        need(Impl::cmp_ci(impl->entry_name(impl->entries[i - 1]), impl->entry_name(impl->entries[i])) != 0,
             "duplicate member");
    impl->entries.shrink_to_fit();
    impl->name_arena.shrink_to_fit();
    need(!impl->entries.empty(), "no package metadata");
    wt_spill::trim_heap();
}
MumxCollection::~MumxCollection() = default;
bool MumxCollection::contains(const std::string &name) const {
    return impl->find_entry(name) != nullptr;
}
std::string MumxCollection::spelled(const std::string &name) const {
    const auto *e = impl->find_entry(name);
    return e ? std::string(impl->entry_name(*e)) : std::string();
}
std::vector<uint8_t> MumxCollection::read(const std::string &name, size_t limit) const {
    const auto *e = impl->find_entry(name);
    if (!e)
        throw std::runtime_error("missing MumX metadata: " + name);
    Bytes hash;
    u64 size = 0;
    auto bytes = impl->get(*e, hash, size);
    if (bytes.size() > limit)
        throw std::runtime_error("oversized MumX metadata: " + name);
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    if (!EVP_Digest(bytes.data(), bytes.size(), digest, &n, EVP_sha256(), nullptr) || n != 32 ||
        hash.size() != 32 || memcmp(digest, hash.data(), 32) || size != bytes.size())
        throw std::runtime_error("damaged MumX metadata: " + name);
    return bytes;
}
std::vector<std::string> MumxCollection::names(const std::string &suffix) const {
    std::vector<std::string> out;
    for (const auto &e : impl->entries) {
        auto folded = fold(std::string(impl->entry_name(e)));
        if (folded.ends_with(suffix))
            out.push_back(std::move(folded));
    }
    return out;
}
