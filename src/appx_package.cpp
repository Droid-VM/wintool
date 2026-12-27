#include "appx_package.hpp"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <memory>
#include <openssl/evp.h>
#include <stdexcept>

namespace {
using B = std::vector<uint8_t>;
void need(bool ok, const std::string &what) {
    if (!ok)
        throw std::runtime_error(what);
}
B sha256(std::span<const uint8_t> data) {
    B out(32);
    unsigned n = 0;
    need(EVP_Digest(data.data(), data.size(), out.data(), &n, EVP_sha256(), nullptr) == 1 && n == 32, "SHA-256");
    return out;
}
// UTF-8 to UTF-16LE bytes (BMP and surrogate pairs).
B utf16le(std::string_view s) {
    B out;
    for (size_t i = 0; i < s.size();) {
        const auto c = uint8_t(s[i]);
        uint32_t cp = 0;
        size_t n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        need(n && i + n <= s.size(), "invalid UTF-8 in package identity");
        cp = n == 1 ? c : c & (0xff >> (n + 1));
        for (size_t k = 1; k < n; ++k) {
            need((uint8_t(s[i + k]) & 0xc0) == 0x80, "invalid UTF-8 in package identity");
            cp = cp << 6 | (uint8_t(s[i + k]) & 0x3f);
        }
        i += n;
        auto unit = [&](uint32_t u) {
            out.push_back(uint8_t(u));
            out.push_back(uint8_t(u >> 8));
        };
        if (cp >= 0x10000) {
            cp -= 0x10000;
            unit(0xd800 | (cp >> 10));
            unit(0xdc00 | (cp & 0x3ff));
        } else
            unit(cp);
    }
    return out;
}
std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (auto &c : out)
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    return out;
}
B capability_sid_bytes(std::string_view family) {
    const auto h = sha256(utf16le(lower_ascii(family)));
    B sid{1, 8, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0};
    sid.insert(sid.end(), h.begin(), h.begin() + 28);
    return sid;
}
uint32_t u32(std::span<const uint8_t> b, size_t at) {
    need(at + 4 <= b.size(), "truncated security descriptor");
    return uint32_t(b[at]) | uint32_t(b[at + 1]) << 8 | uint32_t(b[at + 2]) << 16 | uint32_t(b[at + 3]) << 24;
}
void put16(B &b, size_t at, size_t v) {
    b[at] = uint8_t(v);
    b[at + 1] = uint8_t(v >> 8);
}
void put32(B &b, size_t at, size_t v) {
    for (int i = 0; i < 4; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}
} // namespace

std::string appx_publisher_id(std::string_view publisher) {
    const auto h = sha256(utf16le(publisher));
    static const char alphabet[] = "0123456789abcdefghjkmnpqrstvwxyz";
    uint64_t bits = 0;
    for (int i = 0; i < 8; ++i)
        bits = bits << 8 | h[i];
    std::string out;
    // 64 bits plus one zero bit: 13 groups of 5.
    for (int g = 0; g < 13; ++g) {
        const int shift = 64 - 5 * (g + 1); // the last group takes the low 4 bits and the pad
        const uint64_t v = shift >= 0 ? (bits >> shift) & 31 : (bits << -shift) & 31;
        out += alphabet[v];
    }
    return out;
}
std::string appx_capability_sid(std::string_view family) {
    const auto sid = capability_sid_bytes(family);
    std::string out = "S-1-15-3";
    for (size_t at = 12; at < sid.size(); at += 4)
        out += "-" + std::to_string(u32(sid, at));
    return out;
}
std::vector<uint8_t> appx_sysappid_condition(std::string_view family) {
    B out{'a', 'r', 't', 'x'};
    auto token = [&](uint8_t type, const B &text) {
        out.push_back(type);
        const size_t n = text.size();
        out.push_back(uint8_t(n));
        out.push_back(uint8_t(n >> 8));
        out.push_back(uint8_t(n >> 16));
        out.push_back(uint8_t(n >> 24));
        out.insert(out.end(), text.begin(), text.end());
    };
    token(0xf8, utf16le("WIN://SYSAPPID")); // local attribute
    token(0x10, utf16le(family));          // Unicode string literal
    out.push_back(0x86);                    // Contains
    while (out.size() % 4)
        out.push_back(0);
    return out;
}
namespace {
constexpr uint8_t object_inherit = 1, container_inherit = 2, inherited = 16;
constexpr uint32_t full = 0x1f01ff, modify = 0x13019f, read_execute = 0x1200a9, read_only = 0x120089;
struct Dacl {
    B bytes = B(8);
    uint16_t count = 0;
    void ace(uint8_t flags, uint32_t mask, const B &sid, const B &condition = {}) {
        B a(8);
        a[0] = condition.empty() ? 0 : 9; // allowed, or allowed callback
        a[1] = flags;
        put32(a, 4, mask);
        a.insert(a.end(), sid.begin(), sid.end());
        a.insert(a.end(), condition.begin(), condition.end());
        put16(a, 2, a.size());
        bytes.insert(bytes.end(), a.begin(), a.end());
        ++count;
    }
};
B sid(uint8_t authority, std::initializer_list<uint32_t> rids) {
    B s{1, uint8_t(rids.size()), 0, 0, 0, 0, 0, authority};
    for (auto r : rids) {
        s.resize(s.size() + 4);
        put32(s, s.size() - 4, r);
    }
    return s;
}
const B system_sid = sid(5, {18}), admins = sid(5, {32, 544}), users = sid(5, {32, 545}), everyone = sid(1, {0}),
        clip_service = sid(5, {80, 65843127, 2189646064, 2697706863, 2125155322, 3141006483});
B descriptor(Dacl &dacl, uint16_t control) {
    dacl.bytes[0] = 2;
    put16(dacl.bytes, 2, dacl.bytes.size());
    put16(dacl.bytes, 4, dacl.count);
    B out(20);
    out[0] = 1;
    put16(out, 2, 0x8004 | control);
    for (auto [at, bytes] : {std::pair<size_t, const B *>{4, &admins}, {8, &system_sid}, {16, &dacl.bytes}}) {
        put32(out, at, out.size());
        out.insert(out.end(), bytes->begin(), bytes->end());
    }
    return out;
}
constexpr uint16_t auto_inherited = 0x0400, protected_dacl = 0x1000;
} // namespace
std::vector<uint8_t> appx_security(std::string_view family, bool framework, AppxLevel level) {
    const uint8_t deep = level == AppxLevel::file ? 0 : object_inherit | container_inherit;
    const uint8_t own = level == AppxLevel::package ? deep : uint8_t(deep | inherited), passed = deep | inherited;
    Dacl d;
    if (framework) {
        const B packages = sid(15, {2, 1}), restricted = sid(15, {2, 2});
        if (level == AppxLevel::package)
            d.ace(own, read_execute, users);
        d.ace(own, read_execute, packages);
        d.ace(own, read_execute, restricted);
        if (level != AppxLevel::package)
            d.ace(own, read_execute, users);
    } else {
        d.ace(own, read_execute, users, appx_sysappid_condition(family));
        if (level == AppxLevel::package)
            d.ace(own, read_only, users);
        d.ace(own, read_execute, capability_sid_bytes(family));
        if (level != AppxLevel::package)
            d.ace(own, read_only, users);
    }
    d.ace(passed, full, sid(5, {80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464})); // TrustedInstaller
    d.ace(passed, read_execute,
          sid(15, {3, 1024, 3635283841, 2530182609, 996808640, 1887759898, 3848208603, 3313616867, 983405619, 2501854204}));
    d.ace(passed, full, system_sid);
    if (level != AppxLevel::file)
        d.ace(container_inherit | inherited, read_execute, admins);
    for (uint32_t account : {19, 20, 12}) // LOCAL SERVICE, NETWORK SERVICE, RESTRICTED
        d.ace(passed, read_execute, sid(5, {account}));
    return descriptor(d, auto_inherited);
}
std::vector<uint8_t> appx_license_security() {
    constexpr uint8_t deep = object_inherit | container_inherit;
    Dacl d;
    d.ace(deep, read_only, everyone);
    d.ace(deep, full, system_sid);
    d.ace(deep, full, admins);
    d.ace(deep, modify, clip_service);
    return descriptor(d, protected_dacl);
}
std::vector<uint8_t> appx_provisioning_security() {
    Dacl d;
    d.ace(inherited, full, system_sid);
    d.ace(inherited, full, admins);
    d.ace(inherited, read_execute, users);
    d.ace(inherited, read_execute, everyone);
    return descriptor(d, auto_inherited);
}
std::map<std::string, AppxBlockMapFile> appx_block_map(std::span<const uint8_t> xml) {
    std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(reinterpret_cast<const char *>(xml.data()), int(xml.size()), nullptr, nullptr,
                      XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_NOWARNING | XML_PARSE_NOERROR),
        xmlFreeDoc);
    auto root = doc ? xmlDocGetRootElement(doc.get()) : nullptr;
    need(root && xmlStrEqual(root->name, BAD_CAST "BlockMap"), "invalid AppxBlockMap.xml");
    auto prop = [](xmlNodePtr n, const char *name) {
        auto v = xmlGetProp(n, BAD_CAST name);
        std::string s = v ? reinterpret_cast<const char *>(v) : "";
        xmlFree(v);
        return s;
    };
    need(prop(root, "HashMethod") == "http://www.w3.org/2001/04/xmlenc#sha256", "unsupported block map hash method");
    std::map<std::string, AppxBlockMapFile> out;
    for (auto f = xmlFirstElementChild(root); f; f = xmlNextElementSibling(f)) {
        if (!xmlStrEqual(f->name, BAD_CAST "File"))
            continue;
        AppxBlockMapFile file;
        const auto name = prop(f, "Name"), size = prop(f, "Size");
        need(!name.empty() && !size.empty() && size.find_first_not_of("0123456789") == std::string::npos &&
                 size.size() < 20,
             "invalid block map file entry");
        file.size = std::stoull(size);
        for (auto b = xmlFirstElementChild(f); b; b = xmlNextElementSibling(b)) {
            if (!xmlStrEqual(b->name, BAD_CAST "Block"))
                continue;
            const auto hash = prop(b, "Hash");
            B raw(36);
            need(hash.size() == 44 &&
                     EVP_DecodeBlock(raw.data(), reinterpret_cast<const uint8_t *>(hash.data()), 44) == 33,
                 "invalid block hash in " + name);
            raw.resize(32);
            file.blocks.push_back(std::move(raw));
        }
        need(file.blocks.size() == (file.size + 65535) / 65536, "block count does not match the size of " + name);
        need(out.emplace(name, std::move(file)).second, "duplicate block map entry " + name);
    }
    return out;
}
bool appx_blocks_match(const AppxBlockMapFile &file, std::span<const uint8_t> data) {
    if (data.size() != file.size)
        return false;
    for (size_t i = 0; i < file.blocks.size(); ++i) {
        const size_t at = i * 65536, n = std::min<size_t>(65536, data.size() - at);
        if (sha256(data.subspan(at, n)) != file.blocks[i])
            return false;
    }
    return true;
}
