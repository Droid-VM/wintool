#include "catdb.hpp"
#include "catalog.hpp"
#include "spill_store.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>

namespace {
using B = CatalogDatabase::Bytes;
using V = std::span<const uint8_t>;
using W = std::span<uint8_t>;
using S = std::string;
constexpr size_t pg = 4096, fm = 8192, hdr = 40;
void need(bool b, const char *s) {
    if (!b)
        throw std::runtime_error(S("CatRoot2: ") + s);
}
uint32_t get(V a, size_t o, unsigned n = 4) {
    need(n <= 4 && o <= a.size() && n <= a.size() - o, "field outside record");
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v |= uint32_t(a[o + i]) << (8 * i);
    return v;
}
uint64_t u64(V a, size_t o) {
    return get(a, o) | (uint64_t(get(a, o + 4)) << 32);
}
void put(W a, size_t o, uint64_t v, unsigned n = 4) {
    need(o <= a.size() && n <= a.size() - o, "field outside output");
    for (unsigned i = 0; i < n; i++) {
        a[o + i] = uint8_t(v);
        v >>= 8;
    }
    need(!v, "integer overflow");
}
void append(B &out, V v) {
    out.insert(out.end(), v.begin(), v.end());
}
B copy(V v) {
    return {v.begin(), v.end()};
}
bool same(V a, V b) {
    return std::ranges::equal(a, b);
}
bool key_less(V a, V b) {
    need(a.size() <= pg && b.size() <= pg, "oversize ESE key");
    size_t n = std::min(a.size(), b.size());
    int order = n ? std::memcmp(a.data(), b.data(), n) : 0;
    return order < 0 || (!order && a.size() < b.size());
}
size_t common(V a, V b) {
    size_t n = 0;
    while (n < std::min(a.size(), b.size()) && a[n] == b[n])
        ++n;
    return n;
}
uint32_t header_sum(V a) {
    uint32_t sum = 0x89abcdef;
    for (size_t i = 4; i < a.size(); i += 4)
        sum ^= get(a, i);
    return sum;
}
// Each one-bit contributes its bit address and the complement of that address
// to the two halves of ESE's ECC. The low dword binds the XOR to the page number.
uint64_t page_sum(V page, uint32_t id) {
    uint32_t words = 0, rows = 0;
    for (size_t i = 8; i < page.size(); i += 4) {
        auto val = get(page, i);
        words ^= val;
        if (std::popcount(val) & 1)
            rows ^= i / 4;
    }
    uint32_t bits = 0;
    for (unsigned i = 0; i < 32; i++)
        if (words & (uint32_t(1) << i))
            bits ^= i;
    uint32_t lo = (rows << 5) | bits,
             hi = lo ^ ((std::popcount(words) & 1) ? uint32_t(page.size() * 8 - 1) : 0);
    return (uint64_t((hi << 16) | lo) << 32) | (words ^ id);
}
// A clean-shutdown native 4 KiB database (header and its shadow) and its
// matching flush map; returns the database time. No page is read.
uint64_t closed_database(V db, V map) {
    need(db.size() >= pg * 8 && db.size() <= 256U << 20 && !(db.size() % pg) && map.size() >= 2 * fm &&
             !(map.size() % fm),
         "invalid store length");
    auto header = db.first(pg), shadow = db.subspan(pg, pg), mh = map.first(fm);
    need(same(header, shadow) && get(header, 0) == header_sum(header) && get(header, 4) == 0x89abcdef &&
             get(header, 8) == 0x620 && get(header, 52) == 3 && get(header, 236) == pg &&
             get(header, 667) == 1 && !get(header, 296) && !get(header, 300),
         "requires clean native 4 KiB database and matching shadow");
    const uint64_t time = u64(header, 16);
    need(time && time < INT64_MAX, "invalid database time");
    need(get(mh, 0) == header_sum(mh) && get(mh, 4) == 3 && get(mh, 36) == 1 && !get(mh, 64) && !get(mh, 68) &&
             get(mh, 667) == 7 &&
             (same(header.subspan(584, 28), mh.subspan(88, 28)) ||
              same(header.subspan(612, 28), mh.subspan(116, 28))) &&
             std::any_of(mh.begin() + 116, mh.begin() + 144, [](auto x) { return x != 0; }),
         "unrelated or dirty flush map");
    size_t maps = (db.size() / pg - 2) / ((fm - 64) * 4) + 1;
    need(maps < map.size() / fm, "short flush map");
    for (size_t i = 0; i < maps; i++) {
        auto v = map.subspan((i + 1) * fm, fm);
        need(get(v, 16) == i && get(v, 36) == 0x2000 && u64(v, 0) == page_sum(v, i), "bad flush-map data checksum");
    }
    return time;
}
struct Node {
    B key, data;
    unsigned flags = 0;
    unsigned length_flags = 0;
};
struct Page {
    uint32_t id, owner, flags, prev, next;
    B external;
    std::vector<Node> nodes;
    unsigned reserved = 0;
    bool leaf() const {
        return flags & 2;
    }
    bool root() const {
        return flags & 1;
    }
};
struct Table {
    uint32_t id = 0, root = 0, width = 0, parent = 1;
};
V variable(V row, unsigned id) {
    need(row.size() >= 4 && id >= 128, "invalid schema record");
    unsigned last = row[1];
    if (last < id)
        return {};
    size_t off = get(row, 2, 2), count = last - 127, start = off + 2 * count;
    need(start <= row.size(), "invalid schema field table");
    unsigned idx = id - 128;
    auto end = get(row, off + 2 * idx, 2);
    if (end & 0x8000)
        return {};
    auto begin = idx ? (get(row, off + (idx - 1) * 2, 2) & 0x7fff) : 0;
    need(begin <= end && end <= row.size() - start, "invalid schema field");
    return row.subspan(start + begin, end - begin);
}
struct Store {
    B db, map;
    std::array<Table, 3> tables{};
    std::array<Table, 2> lvs{};
    std::set<uint32_t> modified;
    std::set<uint32_t> fm_dirty;
    bool defer_checksums = false;
    std::set<uint32_t> checksum_dirty;
    std::set<S> batch_seen_names;
    std::array<std::vector<std::pair<B, S>>, 2> batch_hashes;
    std::vector<std::pair<B, B>> batch_names;
    mutable std::vector<uint8_t> verified_pages;
    uint64_t time;
    bool page_verified(uint32_t id) const noexcept {
        return id < verified_pages.size() && verified_pages[id] != 0;
    }
    void mark_verified(uint32_t id) const {
        if (id >= verified_pages.size())
            verified_pages.resize(size_t(id) + 256, 0);
        verified_pages[id] = 1;
    }
    struct Before {
        size_t length;
        uint64_t time;
        B headers, flush;
        std::map<uint32_t, B> pages;
        std::set<uint32_t> added;
    };
    Before *before = nullptr;
    template <class F> void atomic(F action) {
        need(!before && fm_dirty.empty(), "nested or incomplete enrollment");
        Before log{db.size(), time, copy(V(db).first(2 * pg)), map, {}, {}};
        before = &log;
        try {
            action();
        } catch (...) {
            before = nullptr;
            verified_pages.clear();
            db.resize(log.length);
            for (auto &[id, raw] : log.pages)
                std::copy(raw.begin(), raw.end(), db.begin() + page_offset(id));
            for (auto id : log.added)
                modified.erase(id);
            std::copy(log.headers.begin(), log.headers.end(), db.begin());
            map.swap(log.flush);
            fm_dirty.clear();
            time = log.time;
            throw;
        }
        before = nullptr;
    }
    explicit Store(B d, B f) : db(std::move(d)), map(std::move(f)), time(closed_database(db, map)) {
        schema();
    }
    size_t page_offset(uint32_t id) const {
        need(id && id <= db.size() / pg - 2, "invalid child page");
        return (size_t(id) + 1) * pg;
    }
    Page read(uint32_t id, uint32_t owner, bool space = false) const {
        auto v = V(db).subspan(page_offset(id), pg);
        uint32_t flags = get(v, 36), count = get(v, 34, 2);
        const bool already_ok = page_verified(id);
        need(get(v, 24) == owner && (already_ok || u64(v, 0) == page_sum(v, id)) && u64(v, 8) <= time &&
                 (flags & 0x2800) == 0x2800 && !(flags & ~0x1a8a7U) && bool(flags & 0x20) == space &&
                 count && count < pg / 4 && get(v, 30, 2) <= get(v, 28, 2),
             "invalid catalog tree page");
        if (!already_ok) {
            const auto fmoff = id / ((fm - 64) * 4);
            auto mb = V(map).subspan((fmoff + 1) * fm, fm);
            unsigned slot = id % ((fm - 64) * 4), ft = (mb[64 + slot / 4] >> (6 - 2 * (slot % 4))) & 3;
            need(!ft || ft == ((flags >> 15) & 3), "page disagrees with flush map");
        }
        Page p{id, owner, flags, get(v, 16), get(v, 20), {}, {}};
        p.reserved = get(v, 30, 2);
        size_t end = get(v, 32, 2), occupied = 0;
        std::vector<std::pair<unsigned, unsigned>> extents;
        if (!already_ok)
            extents.reserve(count);
        need(hdr + end + 4 * count <= pg, "invalid data extent");
        p.nodes.reserve(count > 0 ? count - 1 : 0);
        for (unsigned i = 0; i < count; i++) {
            auto z = pg - 4 * (i + 1);
            unsigned cb = get(v, z, 2), size = cb & 0x1fff, raw = get(v, z + 2, 2), pos = raw & 0x1fff;
            need(pos <= end && size <= end - pos, "invalid page tag");
            if (size) {
                if (!already_ok)
                    extents.emplace_back(pos, pos + size);
                occupied += size;
            }
            auto val = v.subspan(hdr + pos, size);
            unsigned nf = raw >> 13;
            if (!i) {
                need(!nf && cb == size, "invalid external header");
                p.external = copy(val);
                continue;
            }
            need(space || !(nf & 2), "deleted node needs version-store cleanup");
            Node n;
            n.flags = nf & 3;
            n.length_flags = cb & 0xe000;
            if (nf & 4) {
                auto len = get(val, 0, 2);
                need(!p.root() && len <= p.external.size(), "invalid key prefix");
                append(n.key, V(p.external).first(len));
                val = val.subspan(2);
            }
            size_t len = get(val, 0, 2);
            need(len <= val.size() - 2, "invalid key suffix");
            append(n.key, val.subspan(2, len));
            n.data = copy(val.subspan(2 + len));
            need(!n.key.empty() || (!p.leaf() && i + 1 == count), "unexpected empty tree key");
            need(p.nodes.empty() || n.key.empty() || key_less(p.nodes.back().key, n.key),
                 "unordered tree keys");
            p.nodes.push_back(std::move(n));
        }
        if (!already_ok) {
            std::sort(extents.begin(), extents.end());
            for (size_t i = 1; i < extents.size(); i++)
                need(extents[i - 1].second <= extents[i].first, "overlapping tags");
            mark_verified(id);
        }
        need(occupied + get(v, 28, 2) + hdr + 4 * count == pg, "invalid free space count");
        return p;
    }
    void schema() {
        std::vector<B> rows;
        std::set<uint32_t> seen;
        auto visit = [&](auto &self, uint32_t id, unsigned depth) -> void {
            need(depth < 10 && seen.insert(id).second && seen.size() <= 4096, "cyclic system catalog");
            Page p = read(id, 2);
            for (const auto &n : p.nodes) {
                if (p.leaf())
                    rows.push_back(n.data);
                else {
                    need(n.data.size() == 4, "invalid schema branch");
                    self(self, get(n.data, 0), depth + 1);
                }
            }
        };
        visit(visit, 4, 0);
        const std::array<S, 3> names = {"HashCatNameTableSHA1", "HashCatNameTableSHA256",
                                        "CatNameAttrTable"};
        for (unsigned i = 0; i < 3; i++) {
            Table &t = tables[i];
            t.width = i == 0 ? 20 : i == 1 ? 32 : 64;
            auto text = [](V v) { return S(v.begin(), v.end()); };
            for (auto &r : rows)
                if (get(r, 8, 2) == 1 && text(variable(r, 128)) == names[i]) {
                    need(!t.id, "duplicate catalog table");
                    t.id = get(r, 4);
                    t.root = get(r, 14);
                    need(t.id == get(r, 10) && get(r, 22) == 0, "unexpected table definition");
                }
            need(t.id && read(t.root, t.id).root(), "missing catalog table");
            unsigned cols = 0, indexes = 0;
            for (auto &r : rows)
                if (get(r, 4) == t.id) {
                    auto kind = get(r, 8, 2), id = get(r, 10), typ = get(r, 14);
                    auto name = text(variable(r, 128));
                    if (kind == 2) {
                        bool ok =
                            id == 1 && typ == 9 && get(r, 18) == t.width && get(r, 31, 2) == 4 &&
                            name == (i == 2 ? "CatNameAttrTable_AttrCol" : "HashCatNameTable_HashCol");
                        ok |= id == 256 && typ == 11 &&
                              name == (i == 2 ? "CatNameAttrTable_CatNameCol"
                                              : "HashCatNameTable_CatNameCol");
                        ok |= i == 2 && id == 257 && typ == 12 &&
                              name == "CatNameAttrTable_CatFileNameCol";
                        need(ok, "unexpected catalog column");
                        cols++;
                    } else if (kind == 3) {
                        auto fld = variable(r, 132);
                        need(id == t.id && typ == t.root && get(r, 22) == (i == 2 ? 81967 : 65583) &&
                                 get(r, 37, 2) == (i == 2 ? 512 : t.width + 1) && fld.size() == 4 &&
                                 get(fld, 0) == (i == 2 ? 0x1000000 : 0x10000),
                             "unsupported primary index");
                        indexes++;
                    } else if (kind == 4 && i < 2) {
                        need(!lvs[i].id && name == "LV" && id != t.id && !get(r, 22),
                             "invalid catalog LV table");
                        lvs[i] = {id, typ, 0, t.root};
                        auto lp = read(typ, id);
                        need(lp.root() && (lp.flags & 0x80), "missing catalog LV tree");
                    } else
                        need(kind == 1 || (kind == 4 && i == 2), "additional catalog schema action");
                }
            need(cols == (i == 2 ? 3U : 2U) && indexes == 1, "incomplete catalog schema");
        }
    }
    size_t choose(const Page &p, const B &key) const {
        for (size_t i = 0; i < p.nodes.size(); i++)
            if (p.nodes[i].key.empty() || key_less(key, p.nodes[i].key))
                return i;
        throw std::runtime_error("CatRoot2: key outside branch bounds");
    }
    std::vector<Page> route(const Table &t, const B &key) const {
        std::vector<Page> path;
        uint32_t id = t.root;
        for (unsigned d = 0; d < 10; d++) {
            auto p = read(id, t.id);
            need((d == 0) == p.root() && bool(p.flags & 0x80) == (t.parent != 1),
                 "invalid root or LV flag");
            path.push_back(std::move(p));
            const Page &last = path.back();
            if (last.leaf())
                return path;
            auto &n = last.nodes[choose(last, key)];
            need(n.data.size() == 4, "invalid branch");
            id = get(n.data, 0);
        }
        throw std::runtime_error("CatRoot2: excessive tree depth");
    }
    std::optional<B> lookup(const Table &t, const B &key) const {
        // Zero-allocation B-tree probe directly over the raw 4 KiB page tags.
        uint32_t id = t.root;
        for (unsigned d = 0; d < 10; ++d) {
            auto v = V(db).subspan(page_offset(id), pg);
            uint32_t flags = get(v, 36), count = get(v, 34, 2);
            if (!page_verified(id)) {
                (void)read(id, t.id); // first-touch full structural & ECC validation
            } else {
                need(get(v, 24) == t.id && count && count < pg / 4, "invalid catalog tree page");
            }
            const bool is_root = (flags & 1) != 0;
            const bool is_leaf = (flags & 2) != 0;
            need((d == 0) == is_root && bool(flags & 0x80) == (t.parent != 1),
                 "invalid root or LV flag");
            // Tag 0 = external header (prefix pool for non-root pages).
            unsigned cb0 = get(v, pg - 4, 2), sz0 = cb0 & 0x1fff, raw0 = get(v, pg - 2, 2), pos0 = raw0 & 0x1fff;
            auto ext = v.subspan(hdr + pos0, sz0);
            const unsigned nkeys = count - 1;
            auto compare_tag = [&](unsigned idx, V &data_out) -> int {
                auto z = pg - 4 * (idx + 2);
                unsigned cb = get(v, z, 2), sz = cb & 0x1fff, raw = get(v, z + 2, 2), pos = raw & 0x1fff;
                auto val = v.subspan(hdr + pos, sz);
                unsigned nf = raw >> 13;
                V pref{};
                if (nf & 4) {
                    auto plen = get(val, 0, 2);
                    pref = ext.first(plen);
                    val = val.subspan(2);
                }
                size_t slen = get(val, 0, 2);
                V suff = val.subspan(2, slen);
                data_out = val.subspan(2 + slen);
                const size_t tlen = pref.size() + suff.size();
                if (!tlen)
                    return -1; // empty rightmost branch sentinel: key < empty
                // Compare `key` against `pref || suff`.
                size_t cmp1 = std::min(key.size(), pref.size());
                if (cmp1) {
                    int c = std::memcmp(key.data(), pref.data(), cmp1);
                    if (c != 0)
                        return c;
                }
                if (key.size() < pref.size())
                    return -1;
                size_t rem_k = key.size() - pref.size();
                size_t cmp2 = std::min(rem_k, suff.size());
                if (cmp2) {
                    int c = std::memcmp(key.data() + pref.size(), suff.data(), cmp2);
                    if (c != 0)
                        return c;
                }
                return key.size() < tlen ? -1 : (key.size() > tlen ? 1 : 0);
            };
            if (is_leaf) {
                unsigned lo = 0, hi = nkeys;
                while (lo < hi) {
                    unsigned mid = lo + (hi - lo) / 2;
                    V data;
                    int c = compare_tag(mid, data);
                    if (c == 0)
                        return copy(data);
                    if (c < 0)
                        hi = mid;
                    else
                        lo = mid + 1;
                }
                return {};
            }
            // Internal node: find first idx where key < tag[idx] (or empty sentinel).
            unsigned lo = 0, hi = nkeys;
            while (lo < hi) {
                unsigned mid = lo + (hi - lo) / 2;
                V data;
                int c = compare_tag(mid, data);
                if (c < 0)
                    hi = mid;
                else
                    lo = mid + 1;
            }
            need(lo < nkeys, "key outside branch bounds");
            V branch_data;
            (void)compare_tag(lo, branch_data);
            need(branch_data.size() == 4, "invalid branch");
            id = get(branch_data, 0);
        }
        throw std::runtime_error("CatRoot2: excessive tree depth");
    }
    std::optional<B> pack_with_prefix(const Page &p, const B &ex) const {
        size_t count = 1 + p.nodes.size();
        B out = copy(V(db).subspan(page_offset(p.id), pg));
        put(out, 16, p.prev);
        put(out, 20, p.next);
        put(out, 24, p.owner);
        put(out, 30, p.reserved, 2);
        put(out, 36, p.flags);
        std::fill(out.begin() + hdr, out.end(), 0);
        size_t at = 0;
        auto tag = [&](unsigned idx, V bytes, unsigned flags, unsigned length_flags) {
            if (bytes.size() + at + hdr + count * 4 + p.reserved > pg)
                return false;
            std::copy(bytes.begin(), bytes.end(), out.begin() + hdr + at);
            auto z = pg - (idx + 1) * 4;
            put(out, z, bytes.size() | length_flags, 2);
            put(out, z + 2, at | (flags << 13), 2);
            at += bytes.size();
            return true;
        };
        if (!tag(0, ex, 0, 0))
            return {};
        B enc;
        for (size_t i = 0; i < p.nodes.size(); i++) {
            auto &n = p.nodes[i];
            size_t prefix = (p.root() || ex.empty()) ? 0 : common(ex, n.key);
            if (prefix <= 2)
                prefix = 0;
            enc.resize(prefix ? 4 : 2);
            if (prefix)
                put(enc, 0, prefix, 2);
            put(enc, prefix ? 2 : 0, n.key.size() - prefix, 2);
            append(enc, V(n.key).subspan(prefix));
            append(enc, n.data);
            if (!tag(i + 1, enc, n.flags | (prefix ? 4 : 0), n.length_flags))
                return {};
        }
        put(out, 28, pg - hdr - 4 * count - at, 2);
        put(out, 32, at, 2);
        put(out, 34, count, 2);
        return out;
    }
    std::optional<B> pack(const Page &p) const {
        size_t count = 1 + p.nodes.size();
        if (count >= pg / 4)
            return {};
        if (p.root())
            return pack_with_prefix(p, p.external);
        // Fast path: reuse existing prefix (or empty prefix on hash tables).
        // Fall back to O(N^2) prefix search only if the page wouldn't fit.
        if (auto fast = pack_with_prefix(p, p.external); fast.has_value())
            return fast;
        B ex;
        size_t best = 0;
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            auto &key = p.nodes[i].key;
            size_t len = 0;
            if (i)
                len = common(key, p.nodes[i - 1].key);
            if (i + 1 < p.nodes.size())
                len = std::max(len, common(key, p.nodes[i + 1].key));
            if (len <= 2)
                continue;
            auto prefix = V(key).first(len);
            size_t saved = 0;
            for (const auto &n : p.nodes) {
                auto shared = common(prefix, n.key);
                if (shared > 2)
                    saved += shared - 2;
            }
            if (saved > len + best) {
                best = saved - len;
                ex = copy(prefix);
            }
        }
        return pack_with_prefix(p, ex);
    }
    void store(uint32_t id, B data) {
        if (before) {
            size_t offset = page_offset(id);
            if (offset < before->length && !before->pages.contains(id))
                before->pages.emplace(id, copy(V(db).subspan(offset, pg)));
            if (!modified.contains(id))
                before->added.insert(id);
        }
        need(time < INT64_MAX, "database time exhausted");
        ++time;
        put(data, 8, time, 8);
        auto flags = get(data, 36);
        unsigned next = 1 + ((flags >> 15) & 3) % 3;
        put(data, 36, (flags & ~0x18000U) | (next << 15));
        if (defer_checksums) {
            checksum_dirty.insert(id);
        } else {
            put(data, 0, page_sum(data, id), 8);
        }
        std::copy(data.begin(), data.end(), db.begin() + page_offset(id));
        mark_verified(id);
        modified.insert(id);
        uint32_t mi = id / ((fm - 64) * 4), slot = id % ((fm - 64) * 4);
        auto v = W(map).subspan((mi + 1) * fm, fm);
        unsigned shift = 6 - 2 * (slot % 4);
        auto &byte = v[64 + slot / 4];
        byte = uint8_t((byte & ~(3 << shift)) | (next << shift));
        put(v, 8, time, 8);
        fm_dirty.insert(mi);
    }
    uint32_t allocate(const Table &t) {
        auto root = read(t.root, t.id);
        need(root.external.size() == 16 && get(root.external, 4) == t.parent &&
                 (get(root.external, 8) & 1),
             "unsupported catalog space root");
        auto oeid = get(root.external, 12);
        auto oe = read(oeid, t.id, true), ae = read(oeid + 1, t.id, true);
        need(oe.root() && oe.leaf() && ae.root() && ae.leaf(), "multilevel catalog space tree");
        auto last = [](const Node &n) {
            need(n.key.size() == 4 && n.data.size() == 4, "unsupported catalog extent pool");
            return (uint32_t(n.key[0]) << 24) | (uint32_t(n.key[1]) << 16) | (uint32_t(n.key[2]) << 8) |
                   n.key[3];
        };
        for (auto it = ae.nodes.begin(); it != ae.nodes.end(); ++it) {
            if (it->flags & 2 || it->key.size() != 4)
                continue;
            auto end = last(*it), count = get(it->data, 0);
            need(count && end >= count, "invalid available extent");
            auto id = end - count + 1;
            unsigned owned = 0;
            for (const auto &n : oe.nodes)
                if (!(n.flags & 2)) {
                    auto oe_end = last(n), oe_count = get(n.data, 0);
                    need(oe_count && oe_end >= oe_count, "invalid owned extent");
                    if (id > oe_end - oe_count && end <= oe_end)
                        ++owned;
                }
            need(owned == 1, "available extent not owned by this table");
            auto free = V(db).subspan(page_offset(id), pg);
            if (!std::all_of(free.begin(), free.end(), [](uint8_t x) { return !x; }))
                continue;
            if (count == 1)
                ae.nodes.erase(it);
            else
                put(it->data, 0, count - 1);
            auto bytes = pack(ae);
            need(bytes.has_value(), "invalid available-extent page");
            store(ae.id, std::move(*bytes));
            return id;
        }
        // Acquire a secondary extent from the database's own available pool.
        // Only previously uninitialized pages can be claimed by this offline writer.
        auto dbroot = read(1, 1);
        need(dbroot.external.size() == 16 && get(dbroot.external, 4) == 0 &&
                 (get(dbroot.external, 8) & 1),
             "unsupported database space root");
        uint32_t master = get(dbroot.external, 12);
        auto dbo = read(master, 1, true), dba = read(master + 1, 1, true);
        for (const auto *page : {&dbo, &dba})
            need(page->root() && page->leaf(), "multilevel database space tree");
        auto extent_node = [](uint32_t end, uint32_t count) {
            B key(4), data(4);
            for (unsigned i = 0; i < 4; i++)
                key[3 - i] = end >> (8 * i);
            put(data, 0, count);
            return Node{key, data};
        };
        auto add_extent = [&](Page &page, uint32_t end, uint32_t count) {
            auto entry = extent_node(end, count);
            for (auto &n : page.nodes)
                if (!(n.flags & 2) && n.key.size() == 4) {
                    auto e = last(n), sz = get(n.data, 0);
                    need(sz && e >= sz, "invalid neighboring extent");
                    need(e <= end - count || end <= e - sz, "overlapping space grant");
                }
            auto at = std::lower_bound(page.nodes.begin(), page.nodes.end(), entry.key,
                                       [](auto &n, const B &key) { return key_less(n.key, key); });
            if (at != page.nodes.end() && at->key == entry.key) {
                need(at->flags & 2, "duplicate extent");
                *at = std::move(entry);
            } else
                page.nodes.insert(at, std::move(entry));
        };
        if (t.parent != 1) {
            auto parent = std::find_if(tables.begin(), tables.end(),
                                       [&](const Table &p) { return p.root == t.parent; });
            need(parent != tables.end(), "unknown parent of LV space");
            auto id = allocate(*parent);
            add_extent(oe, id, 1);
            auto owned = pack(oe);
            need(owned.has_value(), "LV owned-extent tree needs split");
            store(oe.id, std::move(*owned));
            put(root.external, 0, 1);
            put(root.external, 8, 5);
            auto meta = pack(root);
            need(meta.has_value(), "cannot update LV space root");
            store(root.id, std::move(*meta));
            return id;
        }
        uint32_t start = 0, count = 0;
        // Keep separate extents at or below the ESE database extension size.
        constexpr uint32_t grant = 128, extension = 256;
        auto blank = [&](uint32_t first, uint32_t n) {
            auto offset = page_offset(first);
            page_offset(first + n - 1);
            auto buf = V(db).subspan(offset, size_t(n) * pg);
            return std::all_of(buf.begin(), buf.end(), [](uint8_t x) { return x == 0; });
        };
        for (auto it = dba.nodes.begin(); it != dba.nodes.end(); ++it) {
            if (it->flags & 2 || it->key.size() != 4)
                continue;
            auto e = last(*it), n = get(it->data, 0);
            need(n && e >= n, "invalid free database extent");
            auto first = e - n + 1, take = std::min(n, grant);
            if (!blank(first, take))
                continue;
            unsigned owners = 0;
            for (const auto &o : dbo.nodes)
                if (!(o.flags & 2)) {
                    auto lastpg = last(o), len = get(o.data, 0);
                    need(len && lastpg >= len, "invalid database owned extent");
                    if (first > lastpg - len && e <= lastpg)
                        ++owners;
                }
            need(owners == 1, "unowned free database range");
            start = first;
            count = take;
            if (take == n)
                dba.nodes.erase(it);
            else
                put(it->data, 0, n - take);
            break;
        }
        if (!count) {
            uint32_t max = 0;
            for (auto &n : dbo.nodes)
                if (!(n.flags & 2)) {
                    auto e = last(n), len = get(n.data, 0);
                    need(len && e >= len && e - len == max, "noncontiguous database owned space");
                    max = e;
                }
            need(max && max < (256U << 20) / pg - extension - 2, "catalog database exceeds size limit");
            auto end = max + extension;
            size_t bytes = (size_t(end) + 2) * pg;
            need(end / ((fm - 64) * 4) + 1 < map.size() / fm,
                 "new catalog extent needs more flush-map coverage");
            if (db.size() < bytes)
                db.resize(bytes, 0);
            need(blank(max + 1, extension), "unowned file tail is not empty");
            add_extent(dbo, end, extension);
            add_extent(dba, end, extension - grant);
            start = max + 1;
            count = grant;
            auto raw = pack(dbo);
            need(raw.has_value(), "database owned-extent tree needs split");
            store(dbo.id, std::move(*raw));
        }
        add_extent(oe, start + count - 1, count);
        if (count > 1)
            add_extent(ae, start + count - 1, count - 1); // the caller consumes the first page
        put(root.external, 0, count);
        put(root.external, 8, 5);
        for (const auto *page : {&dba, &oe, &ae, &root}) {
            auto raw = pack(*page);
            need(raw.has_value(), "catalog space-tree node needs split");
            store(page->id, std::move(*raw));
        }
        return start;
    }
    void upsert(const Table &t, const B &key, B data) {
        auto path = route(t, key);
        auto &leaf = path.back();
        auto it = std::lower_bound(leaf.nodes.begin(), leaf.nodes.end(), key,
                                   [](auto &n, const B &k) { return key_less(n.key, k); });
        if (it != leaf.nodes.end() && it->key == key) {
            if (it->data == data)
                return;
            it->data = std::move(data);
        } else
            leaf.nodes.insert(it, {key, std::move(data), 0});
        if (auto raw = pack(leaf)) {
            store(leaf.id, std::move(*raw));
            return;
        }
        need(path.size() > 1, "catalog root needs allocation");
        auto &parent = path[path.size() - 2];
        size_t which = choose(parent, key);
        need(parent.flags & 4, "invalid leaf parent");
        for (unsigned direction = 0; direction < 2; direction++) {
            if ((direction && !which) || (!direction && which + 1 >= parent.nodes.size()))
                continue;
            size_t left = direction ? which - 1 : which;
            auto sibling = read(get(parent.nodes[direction ? left : left + 1].data, 0), t.id);
            Page a = direction ? sibling : leaf, b = direction ? leaf : sibling;
            need(a.leaf() && b.leaf() && a.next == b.id && b.prev == a.id, "broken leaf chain");
            auto nodes = std::move(a.nodes);
            nodes.insert(nodes.end(), b.nodes.begin(), b.nodes.end());
            for (size_t i = 1; i < nodes.size(); i++)
                need(key_less(nodes[i - 1].key, nodes[i].key), "overlapping leaf ranges");
            for (size_t i = 0; i < nodes.size(); i++) {
                // Try the middle first, then both sides (records have variable sizes).
                size_t cut = i % 2 ? nodes.size() / 2 + (i + 1) / 2 : nodes.size() / 2 - i / 2;
                if (!cut || cut >= nodes.size())
                    continue;
                a.nodes.assign(nodes.begin(), nodes.begin() + cut);
                b.nodes.assign(nodes.begin() + cut, nodes.end());
                auto x = pack(a), y = pack(b);
                if (!x || !y)
                    continue;
                auto sep = copy(
                    V(b.nodes.front().key).first(common(a.nodes.back().key, b.nodes.front().key) + 1));
                auto pp = parent;
                pp.nodes[left].key = sep;
                if (left && !(key_less(pp.nodes[left - 1].key, sep)))
                    continue;
                if (!pp.nodes[left + 1].key.empty() && !(key_less(sep, pp.nodes[left + 1].key)))
                    continue;
                auto z = pack(pp);
                if (!z)
                    continue;
                store(a.id, std::move(*x));
                store(b.id, std::move(*y));
                store(pp.id, std::move(*z));
                return;
            }
        }
        split(t, path, path.size() - 1);
    }
    void split(const Table &t, std::vector<Page> &path, size_t depth) {
        const auto &page = path[depth];
        Page a = page, b = page;
        if (page.root()) {
            need(!depth && !page.prev && !page.next, "unexpected root links");
            a.id = allocate(t);
            a.reserved = 0;
            a.flags &= ~(1U | 0x18000U);
            a.external.clear();
        }
        b.id = allocate(t);
        b.flags &= ~(1U | 0x18000U);
        b.reserved = 0;
        b.external.clear();
        if (page.leaf()) {
            a.next = b.id;
            b.prev = a.id;
        } else
            need(!a.next && !a.prev, "linked internal catalog pages");
        for (size_t i = 0; i < page.nodes.size(); i++) {
            size_t cut = i % 2 ? page.nodes.size() / 2 + (i + 1) / 2 : page.nodes.size() / 2 - i / 2;
            if (!cut || cut >= page.nodes.size())
                continue;
            a.nodes.assign(page.nodes.begin(), page.nodes.begin() + cut);
            b.nodes.assign(page.nodes.begin() + cut, page.nodes.end());
            auto x = pack(a), y = pack(b);
            if (!x || !y)
                continue;
            B sep = a.leaf() ? copy(V(b.nodes.front().key)
                                        .first(common(a.nodes.back().key, b.nodes.front().key) + 1))
                             : a.nodes.back().key;
            need(!sep.empty(), "invalid internal split boundary");
            if (b.next) {
                auto next = read(b.next, t.id);
                need(next.leaf() && next.prev == page.id, "invalid successor during catalog split");
                B raw = copy(V(db).subspan(page_offset(next.id), pg));
                put(raw, 16, b.id);
                store(next.id, std::move(raw));
            }
            store(a.id, std::move(*x));
            store(b.id, std::move(*y));
            if (!depth) {
                auto head = read(t.root, t.id);
                head.flags = (head.flags & ~6U) | (page.leaf() ? 4 : 0);
                head.reserved = 0;
                head.nodes = {{sep, B(4)}, {B{}, B(4)}};
                put(head.nodes[0].data, 0, a.id);
                put(head.nodes[1].data, 0, b.id);
                auto z = pack(head);
                need(z.has_value(), "cannot rebuild catalog root");
                store(head.id, std::move(*z));
                return;
            }
            auto &parent = path[depth - 1];
            auto ptr = std::find_if(parent.nodes.begin(), parent.nodes.end(), [&](auto &n) {
                return n.data.size() == 4 && get(n.data, 0) == page.id;
            });
            need(ptr != parent.nodes.end(), "missing parent of split page");
            put(ptr->data, 0, b.id);
            Node left{std::move(sep), B(4)};
            put(left.data, 0, a.id);
            parent.nodes.insert(ptr, std::move(left));
            if (parent.root())
                parent.external = read(parent.id, parent.owner).external;
            if (auto z = pack(parent))
                store(parent.id, std::move(*z));
            else
                split(t, path, depth - 1);
            return;
        }
        throw std::runtime_error("CatRoot2: record cannot fit on a catalog page");
    }
    void checkpoint() {
        if (fm_dirty.empty())
            return;
        for (auto mi : fm_dirty) {
            auto v = W(map).subspan((mi + 1) * fm, fm);
            put(v, 0, page_sum(v, mi), 8);
        }
        fm_dirty.clear();
        auto h = W(db).first(pg), m = W(map).first(fm);
        put(h, 16, time, 8);
        for (auto [dbpos, fmpos] : {std::pair{584, 88}, {612, 116}}) {
            auto sig = h.subspan(dbpos, 28);
            need(RAND_bytes(sig.data(), 4) == 1, "cannot stamp paired headers");
            std::copy(sig.begin(), sig.end(), m.begin() + fmpos);
        }
        put(h, 0, header_sum(h));
        put(m, 0, header_sum(m));
        std::copy(h.begin(), h.end(), db.begin() + pg);
    }
};
S fold(S s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return s;
}
B wide(const S &s, bool upper) {
    B b;
    for (uint8_t c : s) {
        if (upper && c >= 'a' && c <= 'z')
            c -= 'a' - 'A';
        b.push_back(c);
        b.push_back(0);
    }
    return b;
}
B hashkey(V h) {
    B key{0x7f};
    append(key, h);
    return key;
}
B namekey(V n) {
    B key{0x7f};
    for (size_t i = 0; i < n.size(); i += 8) {
        auto len = std::min<size_t>(8, n.size() - i);
        append(key, n.subspan(i, len));
        key.resize(key.size() + 8 - len, 0);
        key.push_back(i + len < n.size() ? 9 : len);
    }
    need(key.size() <= 512, "truncated catalog name index not supported");
    return key;
}
std::vector<B> fields(V rec, V fixed, unsigned n, bool *external = nullptr) {
    auto start = fixed.size() + 5;
    need(rec.size() >= start + 4 * n && rec[0] == 1 && rec[1] == 127 && get(rec, 2, 2) == start &&
             same(rec.subspan(4, fixed.size()), fixed) && rec[start - 1] == 0xfe,
         "different fixed catalog record");
    V tags = rec.subspan(start);
    std::vector<B> out;
    for (unsigned i = 0; i < n; i++) {
        auto col = get(tags, i * 4, 2), field = get(tags, i * 4 + 2, 2), off = field & 0x3fffU;
        auto end = i + 1 < n ? get(tags, i * 4 + 6, 2) & 0x3fffU : tags.size();
        need(col == 256 + i && (field & 0xc000) == 0x4000 && off < end && end <= tags.size() &&
                 (i || off == n * 4) && (tags[off] == 1 || (n == 1 && external && tags[off] == 5)),
             "unsupported catalog long-value storage");
        if (external)
            *external = tags[off] == 5;
        out.push_back(copy(tags.subspan(off + 1, end - off - 1)));
    }
    return out;
}
B record(V fixed, std::initializer_list<V> vals, bool external = false) {
    size_t start = 5 + fixed.size();
    B r(start + 4 * vals.size());
    r[0] = 1;
    r[1] = 127;
    put(r, 2, start, 2);
    std::copy(fixed.begin(), fixed.end(), r.begin() + 4);
    r[start - 1] = 0xfe;
    size_t j = 0;
    for (auto v : vals) {
        need(r.size() - start < 0x4000, "catalog long value too large");
        put(r, start + j * 4, 256 + j, 2);
        put(r, start + j * 4 + 2, 0x4000 | (r.size() - start), 2);
        r.push_back(external ? 5 : 1);
        append(r, v);
        j++;
    }
    return r;
}
struct Enrollment {
    S name;
    B pname, wname, key, attrs;
    std::set<B> members;
    Enrollment(const S &n, V cat, uint64_t created, uint64_t modified) : name(n), attrs(64, 0) {
        need(!n.empty() && n.size() <= 255 && fold(n).ends_with(".cat") &&
                 n.find_first_of("/\\:*?\"<>|") == n.npos &&
                 std::all_of(n.begin(), n.end(), [](uint8_t c) { return c >= 32 && c < 127; }) &&
                 !cat.empty() && cat.size() <= 64U << 20 && created && modified,
             "invalid catalog identity");
        pname = wide(n, true);
        wname = wide(n, false);
        key = namekey(pname);
        put(attrs, 8, created, 8);
        put(attrs, 16, modified, 8);
        put(attrs, 28, cat.size());
        unsigned size = 0;
        need(EVP_Digest(cat.data(), cat.size(), attrs.data() + 32, &size, EVP_sha256(), nullptr) &&
                 size == 32,
             "catalog digest failed");
        members = catalog_index_members(cat);
    }
};
bool owns(V list, const S &name) {
    need(!list.empty() && list.size() <= 8U << 20 && list.back() == '|', "invalid member owner list");
    std::string_view owners(reinterpret_cast<const char *>(list.data()), list.size());
    bool found = false;
    auto wanted = fold(name);
    for (size_t start = 0; start < owners.size();) {
        auto end = owners.find('|', start);
        need(end != owners.npos && end > start && end - start <= 255, "invalid member owner name");
        if (fold(S(owners.substr(start, end - start))) == wanted) {
            need(!found, "duplicate owner");
            found = true;
        }
        start = end + 1;
    }
    return found;
}
B be(uint32_t v) {
    return B{uint8_t(v >> 24), uint8_t(v >> 16), uint8_t(v >> 8), uint8_t(v)};
}
uint32_t from_be(V b) {
    need(b.size() >= 4, "short LV key");
    return uint32_t(b[0]) << 24 | uint32_t(b[1]) << 16 | uint32_t(b[2]) << 8 | b[3];
}
constexpr size_t chunk_size = pg - 40 - 42;
struct Owners {
    B names;
    uint32_t lid = 0, refs = 0;
};
Owners read_owners(const Store &s, V rec, V digest) {
    bool external = false;
    auto v = fields(rec, digest, 1, &external);
    if (!external)
        return {std::move(v[0])};
    auto &t = s.lvs[digest.size() == 20 ? 0 : 1];
    need(t.id && v[0].size() == 4, "unsupported catalog LID");
    auto lid = get(v[0], 0);
    need(lid && !(lid >> 31), "invalid catalog LID");
    auto key = be(lid);
    auto head = s.lookup(t, key);
    need(head && head->size() == 8, "missing catalog LV header");
    auto refs = get(*head, 0), size = get(*head, 4);
    need(refs && size && size <= 8U << 20, "invalid catalog LV size or ownership");
    B names;
    names.reserve(size);
    for (size_t pos = 0; pos < size; pos += chunk_size) {
        auto k = key;
        append(k, be(pos));
        auto chunk = s.lookup(t, k);
        need(chunk && chunk->size() == std::min<size_t>(chunk_size, size - pos),
             "compressed or missing catalog LV chunk");
        append(names, *chunk);
    }
    return {std::move(names), lid, refs};
}
B save_owners(Store &s, const Owners &owners, V dg) {
    auto &t = s.lvs[dg.size() == 20 ? 0 : 1];
    if (!owners.lid && owners.names.size() <= 1024)
        return record(dg, {owners.names});
    need(t.id && owners.names.size() <= 8U << 20 && owners.refs <= 1,
         "shared or unsupported catalog long value");
    uint32_t lid = owners.lid;
    if (!lid) {
        Page p = s.read(t.root, t.id);
        for (unsigned d = 0; !p.leaf(); ++d) {
            need(d < 10 && !p.nodes.empty() && p.nodes.back().key.empty(),
                 "invalid rightmost LV branch");
            p = s.read(get(p.nodes.back().data, 0), t.id);
        }
        lid = p.nodes.empty() ? 1 : from_be(p.nodes.back().key) + 1;
        need(lid && !(lid >> 31), "LID space exhausted");
    }
    auto key = be(lid);
    B head(8);
    put(head, 0, 1);
    put(head, 4, owners.names.size());
    s.upsert(t, key, std::move(head));
    for (size_t pos = 0; pos < owners.names.size(); pos += chunk_size) {
        auto k = key;
        append(k, be(pos));
        s.upsert(t, k,
                 copy(V(owners.names).subspan(pos, std::min(chunk_size, owners.names.size() - pos))));
    }
    B ref(4);
    put(ref, 0, lid);
    return record(dg, {ref}, true);
}
void check_registration(const Store &store, const Enrollment &e) {
    auto row = store.lookup(store.tables[2], e.key);
    need(row.has_value(), "missing catalog attributes");
    auto vals = fields(*row, e.attrs, 2);
    auto normalized = vals[1];
    for (size_t i = 0; i < normalized.size(); i += 2)
        if (normalized[i] >= 'a' && normalized[i] <= 'z')
            normalized[i] -= 'a' - 'A';
    need(vals[0] == e.pname && normalized == e.pname, "catalog attribute names do not match");
    for (const auto &h : e.members) {
        auto r = store.lookup(store.tables[h.size() == 20 ? 0 : 1], hashkey(h));
        need(r && owns(read_owners(store, *r, h).names, e.name), "missing catalog owner");
    }
}
} // namespace
struct CatalogDatabase::Impl : Store {
    using Store::Store;
};
std::vector<S> check_catroot2_recovery(const CatRoot2Files &before, const CatRoot2Files &after) {
    auto fail = [](const S &what, const S &name) { throw std::runtime_error("CatRoot2 recovery: " + what + ": " + name); };
    const S aux = "{127D0A1D-4EF2-11D1-8608-00C04FC295EE}/catdb", cat = "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/catdb";
    const std::set<S> recovered{aux, aux + ".jfm", cat, cat + ".jfm", "edb.log", "edb.chk"};
    // An archived log, edb<generation in hex>.log, and its generation.
    auto archived = [](const S &name) -> std::optional<uint32_t> {
        if (name.size() < 12 || name.size() > 15 || !name.starts_with("edb") || !name.ends_with(".log"))
            return std::nullopt;
        uint32_t generation = 0;
        for (char c : name.substr(3, name.size() - 7)) {
            if (!std::isxdigit(static_cast<unsigned char>(c)))
                return std::nullopt;
            generation = generation * 16 + uint32_t(std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
                                                                                              : (c | 0x20) - 'a' + 10);
        }
        return generation;
    };
    for (const auto &name : recovered)
        if (!before.count(name) || !after.count(name))
            fail("missing recovery file", name);
    for (const auto &[name, data] : before) {
        auto a = after.find(name);
        if (a == after.end())
            fail("the recovery removed a file", name);
        if (a->second != data && !recovered.count(name))
            fail("the recovery changed a file outside the databases, flush maps, log and checkpoint", name);
    }
    std::vector<S> added;
    for (const auto &[name, data] : after)
        if (!before.count(name)) {
            if (!archived(name))
                fail("the recovery added a file other than an archived log", name);
            added.push_back(name);
        }
    // Both databases clean, with the signature, size and every data page they
    // had: only their headers and flush maps may change.
    std::optional<B> stream;
    std::vector<uint32_t> consistent;
    for (const S &db : {aux, cat}) {
        const auto &b = before.at(db), &a = after.at(db);
        closed_database(a, after.at(db + ".jfm"));
        if (a.size() != b.size() || !same(V(a).subspan(24, 28), V(b).subspan(24, 28)))
            fail("database signature or size changed", db);
        if (!std::equal(a.begin() + 2 * pg, a.end(), b.begin() + 2 * pg))
            fail("the recovery changed data pages (only a header-only recovery is accepted)", db);
        auto sign = copy(V(a).subspan(108, 28));
        if (stream && *stream != sign)
            fail("the databases are attached to different log streams", db);
        stream = sign;
        consistent.push_back(get(a, 60));
        if (!consistent.back())
            fail("clean database without a consistent log position", db);
    }
    const V sign_log(*stream);
    if (std::all_of(sign_log.begin(), sign_log.end(), [](auto x) { return !x; }))
        fail("no log stream signature", cat);
    const auto &chk = after.at("edb.chk");
    if (chk.size() != 2 * pg || !same(V(chk).first(pg), V(chk).subspan(pg, pg)) ||
        get(chk, 0) != header_sum(V(chk).first(pg)) || !same(V(chk).subspan(20, 28), sign_log))
        fail("invalid checkpoint, or one of another log stream", "edb.chk");
    auto log_generation = [&](const S &name) {
        const auto &log = after.at(name);
        if (log.size() < 2 * pg || log.size() % pg || get(log, 0) != header_sum(V(log).first(pg)) ||
            !same(V(log).subspan(44, 28), sign_log))
            fail("invalid log header, or a log of another stream", name);
        return get(log, 4);
    };
    const uint32_t current = log_generation("edb.log"), checkpoint = get(chk, 16);
    if (!current || checkpoint != current)
        fail("the checkpoint is not at the current log generation", "edb.chk");
    for (auto g : consistent)
        if (g > current)
            fail("a database is consistent past the current log", "edb.log");
    for (const auto &name : added)
        if (log_generation(name) != *archived(name) || *archived(name) >= current)
            fail("archived log generation does not match its name", name);
    // New archived logs first, then each flush map before its database, the
    // log, and the checkpoint last.
    std::vector<S> order = added;
    for (const S &name : {aux + ".jfm", aux, cat + ".jfm", cat, S("edb.log"), S("edb.chk")})
        if (before.at(name) != after.at(name))
            order.push_back(name);
    return order;
}
CatalogDatabase::CatalogDatabase(B db, B fm)
    : impl(std::make_unique<Impl>(std::move(db), std::move(fm))) {}
CatalogDatabase::~CatalogDatabase() = default;
void CatalogDatabase::enroll(const S &filename, V cat, uint64_t created, uint64_t modified, bool verify_after) {
    Enrollment e(filename, cat, created, modified);
    auto &s = *impl;
    if (s.lookup(s.tables[2], e.key)) {
        if (verify_after)
            check_registration(s, e);
        return;
    }
    s.atomic([&] {
        for (const auto &h : e.members) {
            auto &table = s.tables[h.size() == 20 ? 0 : 1];
            auto key = hashkey(h);
            auto r = s.lookup(table, key);
            Owners owners;
            if (r) {
                owners = read_owners(s, *r, h);
                if (owns(owners.names, e.name))
                    continue;
            }
            owners.names.insert(owners.names.end(), e.name.begin(), e.name.end());
            owners.names.push_back('|');
            s.upsert(table, key, save_owners(s, owners, h));
        }
        s.upsert(s.tables[2], e.key, record(e.attrs, {e.pname, e.wname}));
        s.checkpoint();
        if (verify_after)
            check_registration(s, e);
    });
}
void CatalogDatabase::enroll_batch(std::span<const BatchItem> items, bool final_checkpoint) {
    if (items.empty()) {
        if (final_checkpoint)
            finalize_batch();
        return;
    }
    auto &s = *impl;
    std::vector<std::optional<Enrollment>> parsed(items.size());
    std::exception_ptr first_err;
    std::mutex err_mu;
    const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 6U);
    wt_spill::parallel_for(items.size(), threads, [&](size_t i) {
        try {
            parsed[i].emplace(items[i].filename, items[i].cat, items[i].creation_time, items[i].write_time);
        } catch (...) {
            std::lock_guard g(err_mu);
            if (!first_err)
                first_err = std::current_exception();
        }
    });
    if (first_err)
        std::rethrow_exception(first_err);
    for (size_t i = 0; i < parsed.size(); ++i) {
        auto &e = *parsed[i];
        auto folded_name = fold(e.name);
        if (s.batch_seen_names.contains(folded_name) || s.lookup(s.tables[2], e.key)) {
            parsed[i].reset();
            continue;
        }
        s.batch_seen_names.insert(std::move(folded_name));
        for (const auto &h : e.members)
            s.batch_hashes[h.size() == 20 ? 0 : 1].emplace_back(h, e.name);
        s.batch_names.emplace_back(std::move(e.key), record(e.attrs, {e.pname, e.wname}));
        parsed[i].reset();
    }
    if (final_checkpoint)
        finalize_batch();
}
void CatalogDatabase::finalize_batch() {
    auto &s = *impl;
    s.defer_checksums = true;
    auto node_packed_bytes = [](const Page &p, const B &k, size_t data_len) -> size_t {
        size_t prefix = (p.root() || p.external.empty()) ? 0 : common(p.external, k);
        if (prefix <= 2)
            prefix = 0;
        return 4 + (prefix ? 4 : 2) + (k.size() - prefix) + data_len;
    };
    auto leaf_packed_bytes = [&](const Page &p) -> size_t {
        size_t used = hdr + 4 + p.external.size() + p.reserved;
        for (const auto &n : p.nodes)
            used += node_packed_bytes(p, n.key, n.data.size());
        return used;
    };
    for (size_t ti = 0; ti < 2; ++ti) {
        auto &entries = s.batch_hashes[ti];
        if (entries.empty())
            continue;
        auto &table = s.tables[ti];
        // Stable sort by hash key so identical hashes group together in ascending
        // B-tree key order while preserving catalog enrollment order within a hash.
        std::stable_sort(entries.begin(), entries.end(),
                         [](const auto &a, const auto &b) { return key_less(a.first, b.first); });
        std::optional<Page> cur_leaf;
        B cur_upper;
        size_t cur_used = 0;
        bool cur_dirty = false;
        auto flush_leaf = [&]() {
            if (cur_leaf && cur_dirty) {
                auto raw = s.pack(*cur_leaf);
                need(raw.has_value(), "catalog batched leaf pack failed");
                s.store(cur_leaf->id, std::move(*raw));
                cur_dirty = false;
            }
            cur_leaf.reset();
            cur_upper.clear();
            cur_used = 0;
        };
        for (size_t i = 0; i < entries.size();) {
            size_t j = i + 1;
            while (j < entries.size() && entries[j].first == entries[i].first)
                ++j;
            const B &h = entries[i].first;
            B key = hashkey(h);
            if (cur_leaf && !cur_upper.empty() && !key_less(key, cur_upper))
                flush_leaf();
            if (!cur_leaf) {
                auto path = s.route(table, key);
                cur_upper.clear();
                for (size_t d = path.size() - 1; d-- > 0;) {
                    const auto &anc = path[d];
                    size_t idx = s.choose(anc, key);
                    if (!anc.nodes[idx].key.empty()) {
                        cur_upper = anc.nodes[idx].key;
                        break;
                    }
                }
                cur_leaf = std::move(path.back());
                cur_used = leaf_packed_bytes(*cur_leaf);
                cur_dirty = false;
            }
            auto &nodes = cur_leaf->nodes;
            auto it = std::lower_bound(nodes.begin(), nodes.end(), key,
                                       [](const Node &n, const B &k) { return key_less(n.key, k); });
            const bool exists = (it != nodes.end() && it->key == key);
            Owners owners;
            if (exists)
                owners = read_owners(s, it->data, h);
            bool any_added = false;
            for (size_t k = i; k < j; ++k) {
                const S &cname = entries[k].second;
                if (!owners.names.empty() && owns(owners.names, cname))
                    continue;
                owners.names.insert(owners.names.end(), cname.begin(), cname.end());
                owners.names.push_back('|');
                any_added = true;
            }
            if (any_added) {
                B val = save_owners(s, owners, h);
                size_t new_used = exists ? (cur_used - it->data.size() + val.size())
                                         : (cur_used + node_packed_bytes(*cur_leaf, key, val.size()));
                size_t new_count = 1 + nodes.size() + (exists ? 0 : 1);
                if (new_used <= pg && new_count < pg / 4 && !cur_leaf->root()) {
                    if (exists) {
                        if (it->data != val) {
                            it->data = std::move(val);
                            cur_used = new_used;
                            cur_dirty = true;
                        }
                    } else {
                        nodes.insert(it, {std::move(key), std::move(val), 0});
                        cur_used = new_used;
                        cur_dirty = true;
                    }
                } else {
                    flush_leaf();
                    s.upsert(table, key, std::move(val));
                }
            }
            i = j;
        }
        flush_leaf();
        entries.clear();
        entries.shrink_to_fit();
    }
    if (!s.batch_names.empty()) {
        std::stable_sort(s.batch_names.begin(), s.batch_names.end(),
                         [](const auto &a, const auto &b) { return key_less(a.first, b.first); });
        for (auto &[k, v] : s.batch_names)
            s.upsert(s.tables[2], k, std::move(v));
        s.batch_names.clear();
        s.batch_names.shrink_to_fit();
    }
    s.batch_seen_names.clear();
    if (!s.checksum_dirty.empty()) {
        std::vector<uint32_t> ids(s.checksum_dirty.begin(), s.checksum_dirty.end());
        s.checksum_dirty.clear();
        const unsigned threads = std::clamp(std::thread::hardware_concurrency(), 1U, 6U);
        wt_spill::parallel_for(ids.size(), threads, [&](size_t i) {
            uint32_t id = ids[i];
            auto page = W(s.db).subspan(s.page_offset(id), pg);
            put(page, 0, page_sum(page, id), 8);
        });
    }
    s.defer_checksums = false;
    s.checkpoint();
}
void CatalogDatabase::verify(const S &n, V cat, uint64_t created, uint64_t modified) const {
    check_registration(*impl, Enrollment(n, cat, created, modified));
}
const B &CatalogDatabase::database() const {
    return impl->db;
}
const B &CatalogDatabase::flush_map() const {
    return impl->map;
}
size_t CatalogDatabase::changed_pages() const {
    return impl->modified.size();
}
