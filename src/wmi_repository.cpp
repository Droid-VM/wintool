#include "wmi_repository.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>

namespace {
using View = std::span<const uint8_t>;
using S = std::string;
constexpr size_t block = 8192;
void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(S("WMI repository: ") + what);
}
View slice(View v, size_t p, size_t n) {
    need(p <= v.size() && n <= v.size() - p, "invalid record extent");
    return v.subspan(p, n);
}
uint32_t u16(View v, size_t p) {
    auto b = slice(v, p, 2);
    return uint32_t(b[0]) | uint32_t(b[1]) << 8;
}
uint32_t u32(View v, size_t p) {
    auto b = slice(v, p, 4);
    return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
}
S hash_name(const S &s) {
    need(!s.empty() && s.size() <= 256, "invalid class or namespace");
    WmiBytes utf;
    for (unsigned char c : s) {
        need(c >= 32 && c < 127, "non-ASCII lookup not supported");
        utf.push_back(c >= 'a' && c <= 'z' ? c - 32 : c);
        utf.push_back(0);
    }
    uint8_t h[32];
    unsigned n = 0;
    need(EVP_Digest(utf.data(), utf.size(), h, &n, EVP_sha256(), nullptr) && n == 32, "class name hash");
    S out;
    for (auto b : h) {
        out += "0123456789ABCDEF"[b >> 4];
        out += "0123456789ABCDEF"[b & 15];
    }
    return out;
}
struct Table {
    View entries;
    uint32_t pages{};
    uint32_t entry(uint32_t logical, size_t field) const {
        need(logical < entries.size() / 24, "unmapped logical page");
        return u32(entries, size_t(logical) * 24 + 4 * field);
    }
    WmiPage page(const WmiPageReader &read, WmiFile file, uint32_t logical) const {
        uint32_t physical = entry(logical, 0) & 0x3fffffff;
        need(physical < pages, "invalid physical page");
        // The map may count free pages past the file end (the 26100.1 arm64
        // base: INDEX.BTR two pages short), so only the page read must exist.
        return read(file, physical, physical + 1);
    }
};
struct Generation {
    uint32_t version;
    Table data, index;
};
Generation generation(View map) {
    size_t pos = 0;
    Generation g{};
    uint32_t id = 0, prev = 0;
    for (auto t : {&g.data, &g.index}) {
        need(u32(map, pos) == 0xabcd, "unsupported mapping header");
        uint32_t v = u32(map, pos + 4);
        if (t == &g.data) {
            g.version = v;
            id = u32(map, pos + 8);
            prev = u32(map, pos + 12);
        }
        need(v && v == g.version && u32(map, pos + 8) == id && u32(map, pos + 12) == prev,
             "mixed mapping generations");
        t->pages = u32(map, pos + 16);
        auto n = u32(map, pos + 20);
        need(n && n <= 1U << 20 && t->pages <= 1U << 20, "oversized page map");
        t->entries = slice(map, pos + 24, 24U * n);
        pos += 24 + 24U * n;
        uint32_t free_words = u32(map, pos);
        need(free_words <= 1U << 20, "oversized mapped free list");
        pos += 4;
        (void)slice(map, pos, size_t(4) * free_words);
        pos += 4U * free_words;
        need(u32(map, pos) == 0xdcba, "bad mapping footer");
        pos += 4;
    }
    need(pos == map.size() || map.size() - pos == 4, "unexpected mapping trailer");
    return g;
}
struct Page {
    std::vector<uint32_t> children;
    std::vector<S> keys;
    explicit Page(View bytes, uint32_t logical) {
        need(u32(bytes, 0) == 0xaccc && u32(bytes, 4) == logical, "wrong active index page");
        uint32_t n = u32(bytes, 16);
        need(n > 0 && n <= block / 10, "invalid key count");
        size_t p = 20 + 4 * n;
        for (uint32_t i = 0; i <= n; i++, p += 4)
            children.push_back(u32(bytes, p));
        auto refs = slice(bytes, p, 2 * n);
        p += 2 * n;
        auto ndefs = u16(bytes, p);
        auto defs = slice(bytes, p + 2, 2 * ndefs);
        p += 2 + 2 * ndefs;
        auto nstr = u16(bytes, p);
        auto offsets = slice(bytes, p + 2, 2 * (nstr + 1));
        p += 2 + offsets.size();
        auto data = bytes.subspan(p);
        for (uint32_t i = 0; i < n; i++) {
            auto def = u16(refs, 2 * i);
            uint32_t parts = u16(defs, 2 * def);
            need(parts && parts <= 64 && def + 1 + parts <= ndefs, "bad index definition");
            S key;
            for (uint32_t j = 0; j < parts; j++) {
                auto part = u16(defs, 2 * (def + 1 + j));
                need(part < nstr, "invalid index string reference");
                auto off = u16(offsets, 2 * part);
                need(off < data.size(), "key outside string table");
                auto rest = data.subspan(off);
                auto end = std::find(rest.begin(), rest.end(), 0);
                need(end != rest.end() && end != rest.begin() &&
                         key.size() + size_t(end - rest.begin()) < block,
                     "unterminated index key");
                if (j)
                    key += '/';
                key.append(rest.begin(), end);
            }
            need(keys.empty() || keys.back() < key, "unsorted or duplicate index key");
            keys.push_back(std::move(key));
        }
    }
};
uint32_t decimal(std::string_view s) {
    uint32_t n = 0;
    auto [end, e] = std::from_chars(s.data(), s.data() + s.size(), n);
    need(!s.empty() && e == std::errc{} && end == s.data() + s.size() && std::to_string(n) == s,
         "invalid object reference");
    return n;
}
WmiBytes class_record(const Table &map, const WmiPageReader &read, std::string_view address) {
    auto split = [&]() {
        auto sep = address.find('.');
        need(sep != address.npos, "incomplete data reference");
        auto s = address.substr(0, sep);
        address.remove_prefix(sep + 1);
        return decimal(s);
    };
    auto logical = split(), record = split(), bytes = decimal(address);
    need(record && bytes && bytes <= 4U << 20, "unsupported class record size");
    auto pg = map.page(read, WmiFile::objects, logical);
    size_t p = 0, off = 0;
    std::set<uint32_t> seen;
    std::vector<std::pair<size_t, size_t>> extents;
    for (;; p += 16) {
        uint32_t id = u32(pg, p), at = u32(pg, p + 4), n = u32(pg, p + 8), crc = u32(pg, p + 12);
        if (!(id | at | n | crc))
            break;
        need(id && seen.insert(id).second && at >= 16 && at < block && n, "bad object table");
        extents.emplace_back(at, at + std::min<size_t>(n, block - at));
        if (id == record) {
            need(n == bytes, "class definition length differs");
            off = at;
        }
    }
    need(off >= p + 16, "class definition missing or overlaps its table");
    std::sort(extents.begin(), extents.end());
    size_t end = p + 16;
    for (auto [start, stop] : extents) {
        need(start >= end, "overlapping WMI object extents");
        end = stop;
    }
    // Only the first logical page carries an object table. The remainder is
    // stored in consecutive *logical* pages of this generation; their physical
    // positions need not be adjacent.
    WmiBytes result;
    result.reserve(bytes);
    auto first = slice(pg, off, std::min<size_t>(bytes, block - off));
    result.insert(result.end(), first.begin(), first.end());
    std::set<uint32_t> physical{map.entry(logical, 0) & 0x3fffffff};
    while (result.size() != bytes) {
        need(logical != UINT32_MAX, "overflowing WMI continuation");
        ++logical;
        need(physical.insert(map.entry(logical, 0) & 0x3fffffff).second,
             "aliased WMI continuation page");
        auto part = map.page(read, WmiFile::objects, logical);
        auto len = std::min<size_t>(bytes - result.size(), block);
        result.insert(result.end(), part.begin(), part.begin() + len);
    }
    return result;
}
} // namespace
std::map<S, WmiBytes> read_wmi_classes(const std::vector<WmiBytes> &maps, View index, View objects,
                                       const S &name_space, const std::vector<S> &names) {
    return read_wmi_classes(maps, wmi_buffer_reader(index, objects), name_space, names);
}
WmiPageReader wmi_buffer_reader(View index, View objects) {
    return [=](WmiFile type, uint32_t physical, uint32_t minimum_pages) {
        auto data = type == WmiFile::index ? index : objects;
        need(data.size() % block == 0 && data.size() / block >= minimum_pages &&
                 physical < data.size() / block,
             "buffer does not contain mapped pages");
        auto b = slice(data, size_t(physical) * block, block);
        WmiPage page{};
        std::copy(b.begin(), b.end(), page.begin());
        return page;
    };
}
namespace {
Generation selected_generation(const std::vector<WmiBytes> &maps) {
    need(!maps.empty() && maps.size() <= 3, "invalid WMI generation inventory");
    Generation current{};
    std::set<uint32_t> generations;
    for (const auto &m : maps) {
        auto g = generation(m);
        need(generations.insert(g.version).second, "ambiguous mapping version");
        if (g.version > current.version)
            current = g;
    }
    return current;
}
template <class Visitor>
void lookup_records(const Generation &current, const WmiPageReader &read, const S &prefix,
                    Visitor accept) {
    need(bool(read) && !prefix.empty(), "invalid WMI record query");
    auto root = current.index.entry(0, 3);
    need(root && root != UINT32_MAX, "missing current index root");
    S upper = prefix;
    ++upper.back();
    std::set<uint32_t> visited;
    auto visit = [&](auto &self, uint32_t lp, unsigned depth) -> void {
        need(depth < 32 && visited.size() < 4096 && visited.insert(lp).second,
             "cycle or excessive index depth");
        Page page(current.index.page(read, WmiFile::index, lp), lp);
        for (size_t i = 0; i <= page.keys.size(); i++) {
            auto child = page.children[i];
            if (child && child != UINT32_MAX && (!i || page.keys[i - 1] < upper) &&
                (i == page.keys.size() || page.keys[i] >= prefix))
                self(self, child, depth + 1);
            if (i < page.keys.size() && page.keys[i].starts_with(prefix))
                accept(std::string_view(page.keys[i]).substr(prefix.size()));
        }
    };
    visit(visit, root, 0);
}
} // namespace
std::map<S, WmiBytes> read_wmi_classes(const std::vector<WmiBytes> &maps, const WmiPageReader &read,
                                       const S &name_space, const std::vector<S> &names) {
    need(!names.empty() && names.size() <= 128, "invalid class query");
    auto g = selected_generation(maps);
    auto ns = "NS_" + hash_name(name_space);
    std::map<S, WmiBytes> result;
    size_t total = 0;
    for (const auto &name : names) {
        lookup_records(g, read, ns + "/CD_" + hash_name(name) + ".", [&](auto address) {
            need(!result.contains(name), "ambiguous active class");
            auto b = class_record(g.data, read, address);
            total += b.size();
            need(total <= 32U << 20, "excessive class data");
            result.emplace(name, std::move(b));
        });
        if (!result.contains(name))
            throw std::runtime_error("WMI repository: active class not found: " + name);
    }
    return result;
}
std::map<S, WmiBytes> read_wmi_instances(const std::vector<WmiBytes> &maps, const WmiPageReader &read,
                                         const S &name_space, const S &class_name) {
    auto g = selected_generation(maps);
    std::map<S, WmiBytes> result;
    size_t total = 0;
    lookup_records(
        g, read, "NS_" + hash_name(name_space) + "/CI_" + hash_name(class_name) + "/IL_",
        [&](std::string_view suffix) {
            need(suffix.size() > 65 && suffix[64] == '.' &&
                     suffix.substr(0, 64).find_first_not_of("0123456789ABCDEF") == suffix.npos,
                 "invalid WMI instance index");
            auto key = S(suffix.substr(0, 64));
            need(result.size() < 1024 && !result.contains(key), "duplicate or excessive WMI instances");
            auto bytes = class_record(g.data, read, suffix.substr(65));
            total += bytes.size();
            need(total <= 32U << 20, "excessive instance data");
            result.emplace(std::move(key), std::move(bytes));
        });
    return result;
}
