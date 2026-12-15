#include "mumx.hpp"
#include "delta.hpp"
#include <openssl/evp.h>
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
    size_t data = 0; // payload offset
};
Pool pool_header(const Bytes &b, size_t o) {
    Pool p;
    auto version = be32(b, o);
    need(version == 1 || version == 2, "section header version");
    p.type = be64(b, o + 4);
    p.payload = be64(b, o + 12);
    size_t header = version >= 2 ? 52 : 28;
    if (version >= 2) {
        p.alg = be32(b, o + 28);
        p.usize = be64(b, o + 36);
        p.index_size = be64(b, o + 44);
    }
    need(o <= b.size() && b.size() - o >= header && p.payload <= b.size() - o - header,
         "section out of range");
    p.data = o + header;
    return p;
}
Bytes expand(const Bytes &b, const Pool &p) {
    const uint8_t *s = b.data() + p.data;
    if (!p.alg)
        return Bytes(s, s + p.payload);
    need(p.alg == 2, "unsupported section compression");
    need(p.index_size >= 28 && p.index_size <= p.payload && p.usize <= (1U << 30), "block index");
    Bytes idx(s + p.payload - p.index_size, s + p.payload);
    need(be32(idx, 0) == 1, "block index version");
    u64 count = be64(idx, 8), last_u = be32(idx, 16), last_c = be32(idx, 20);
    size_t q = 28;
    std::vector<std::pair<u64, u64>> blocks;
    for (u64 i = 0; i < count; i++) {
        u64 u = leb(idx, q), c = leb(idx, q);
        need(blocks.empty() || (u >= blocks.back().first && c >= blocks.back().second), "block order");
        blocks.emplace_back(u, c);
    }
    const u64 stream = p.payload - p.index_size;
    Bytes out(p.usize);
    for (size_t i = 0; i < blocks.size(); i++) {
        auto [uo, co] = blocks[i];
        u64 us = i + 1 < blocks.size() ? blocks[i + 1].first - uo : last_u;
        u64 cs = i + 1 < blocks.size() ? blocks[i + 1].second - co : last_c;
        need(uo <= out.size() && us <= out.size() - uo && co <= stream && cs <= stream - co,
             "block out of range");
        if (cs >= us)
            memcpy(out.data() + uo, s + co, us);
        else
            lz77(s + co, cs, out.data() + uo, us);
    }
    return out;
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
    Bytes strings;
    struct Section {
        bool asn1;
        Bytes trees;
    };
    std::vector<Section> sections;
    struct Entry {
        size_t section;
        u64 offset;
        std::string spelled;
    };
    std::map<std::string, Entry> entries; // lowercase .mum/.cat name

    std::string str(u64 off) const {
        size_t p = off;
        u64 n = leb(strings, p);
        need(p <= strings.size() && n <= strings.size() - p, "string out of range");
        return std::string(strings.begin() + p, strings.begin() + p + n);
    }
    Node node(const Bytes &t, size_t &c, int depth = 0) const {
        need(depth < 512, "element depth");
        if (u64 ref = leb(t, c)) {
            size_t r = ref;
            return node(t, r, depth + 1);
        }
        Node n;
        n.flags = leb(t, c);
        if (n.flags & 2) {
            n.decl = leb(t, c);
            u64 h = leb(t, c);
            need(c <= t.size() && h <= t.size() - c, "element hash");
            n.hash.assign(t.begin() + c, t.begin() + c + h);
            c += h;
            (void)leb(t, c);
            n.size = leb(t, c);
            if (n.flags & 0x40) {
                // A bare PA30 delta (SHA-1 target hash) from the canonical
                // rendering to the real file: KB5143899's IsolatedUserMode-
                // merged 10253 .mum, the only one in its MumX, has LF line ends.
                u64 h2 = leb(t, c);
                need(c <= t.size() && h2 <= t.size() - c, "element patch");
                n.patch.assign(t.begin() + c, t.begin() + c + h2);
                c += h2;
            }
        }
        n.tag = str(leb(t, c));
        u64 ac = leb(t, c);
        need(ac < 4096, "attribute count");
        for (u64 i = 0; i < ac; i++) {
            auto k = str(leb(t, c));
            n.attrs.emplace_back(std::move(k), str(leb(t, c)));
        }
        u64 cc = leb(t, c);
        need(cc < 4000000, "child count");
        for (u64 i = 0; i < cc; i++)
            n.kids.push_back(node(t, c, depth + 1));
        return n;
    }
    Asn asn(const Bytes &t, size_t &c, int depth = 0) const {
        need(depth < 512, "DER depth");
        if (u64 ref = leb(t, c)) {
            size_t r = ref;
            return asn(t, r, depth + 1);
        }
        Asn a;
        a.flags = leb(t, c);
        if (a.flags & 2) {
            (void)leb(t, c);
            u64 h = leb(t, c);
            need(h <= 64 && c <= t.size() && h <= t.size() - c, "DER hash");
            a.hash.assign(t.begin() + c, t.begin() + c + h);
            c += h;
            (void)leb(t, c);
            a.size2 = leb(t, c);
        }
        a.buffer = leb(t, c);
        a.size = leb(t, c);
        if (a.flags & 8) {
            u64 cc = leb(t, c);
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
            o.insert(o.end(), strings.begin() + a.buffer, strings.begin() + a.buffer + a.size);
        }
        for (auto &k : a.kids)
            der(k, o);
    }
    Bytes get(const Entry &e, Bytes &hash, u64 &size) const {
        const auto &s = sections[e.section];
        size_t c = e.offset;
        if (s.asn1) {
            auto a = asn(s.trees, c);
            Bytes o;
            der(a, o);
            hash = a.hash;
            size = a.size2;
            return o;
        }
        auto n = node(s.trees, c);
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

MumxCollection::MumxCollection(Bytes file) : impl(std::make_unique<Impl>()) {
    need(file.size() >= 12 && !memcmp(file.data(), "MUMX", 4), "signature");
    auto version = be32(file, 4);
    need(version == 1 || version == 2, "version");
    u64 count = be32(file, 8);
    need(count < 4096, "section count");
    size_t cur = 12;
    if (version >= 2) {
        auto extra = be32(file, 16);
        need(extra <= file.size(), "header extension");
        cur += 8 + size_t(extra) + 8;
    }
    std::vector<Pool> pools;
    for (u64 i = 0; i < count; i++) {
        auto p = pool_header(file, cur);
        pools.push_back(p);
        cur = p.data + p.payload;
    }
    need(cur == file.size(), "trailing data");
    for (auto &p : pools)
        if (p.type == 0 && impl->strings.empty())
            impl->strings = expand(file, p);
    std::map<u64, std::pair<size_t, u64>> by_id;
    for (auto &p : pools) {
        if (p.type != 1 && p.type != 2)
            continue;
        auto trees = pool_header(file, p.data);
        need(trees.data + trees.payload <= p.data + p.payload, "tree section");
        Impl::Section s{p.type == 2, expand(file, trees)};
        auto ids = pool_header(file, trees.data + trees.payload);
        need(ids.data + ids.payload <= p.data + p.payload, "identifier section");
        Bytes table = expand(file, ids);
        for (size_t q = 0; q < table.size();) {
            u64 id = leb(table, q), off = leb(table, q);
            by_id.emplace(id, std::make_pair(impl->sections.size(), off));
        }
        impl->sections.push_back(std::move(s));
    }
    for (auto &p : pools) {
        if (p.type != 3 && p.type != 4)
            continue;
        Bytes names = expand(file, p);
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
            if (auto it = by_id.find(record); it != by_id.end())
                need(impl->entries.emplace(key, Impl::Entry{it->second.first, it->second.second, name}).second,
                     "duplicate member");
        }
    }
    need(!impl->entries.empty(), "no package metadata");
}
MumxCollection::~MumxCollection() = default;
bool MumxCollection::contains(const std::string &name) const {
    return impl->entries.contains(fold(name));
}
std::string MumxCollection::spelled(const std::string &name) const {
    auto it = impl->entries.find(fold(name));
    return it == impl->entries.end() ? std::string() : it->second.spelled;
}
std::vector<uint8_t> MumxCollection::read(const std::string &name, size_t limit) const {
    auto it = impl->entries.find(fold(name));
    if (it == impl->entries.end())
        throw std::runtime_error("missing MumX metadata: " + name);
    Bytes hash;
    u64 size = 0;
    auto bytes = impl->get(it->second, hash, size);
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
    for (const auto &[name, _] : impl->entries)
        if (name.ends_with(suffix))
            out.push_back(name);
    return out;
}
