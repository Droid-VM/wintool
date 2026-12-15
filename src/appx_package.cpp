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
uint16_t u16(std::span<const uint8_t> b, size_t at) {
    need(at + 2 <= b.size(), "truncated security descriptor");
    return uint16_t(b[at] | b[at + 1] << 8);
}
void put16(B &b, size_t at, size_t v) {
    b[at] = uint8_t(v);
    b[at + 1] = uint8_t(v >> 8);
}
void put32(B &b, size_t at, size_t v) {
    for (int i = 0; i < 4; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}
B sid_at(std::span<const uint8_t> b, size_t at) {
    need(at + 8 <= b.size(), "truncated SID");
    const size_t len = 8 + 4 * size_t(b[at + 1]);
    need(b[at] == 1 && at + len <= b.size(), "invalid SID");
    return B(b.begin() + at, b.begin() + at + len);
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
std::vector<uint8_t> appx_family_security(std::span<const uint8_t> tmpl, std::string_view template_family,
                                          std::string_view family) {
    need(tmpl.size() >= 20 && tmpl[0] == 1 && (u16(tmpl, 2) & 0x8000), "invalid template descriptor");
    const auto owner_at = u32(tmpl, 4), group_at = u32(tmpl, 8), sacl_at = u32(tmpl, 12), dacl_at = u32(tmpl, 16);
    need(owner_at && group_at && !sacl_at && dacl_at, "unsupported template descriptor layout");
    const auto owner = sid_at(tmpl, owner_at), group = sid_at(tmpl, group_at);
    const auto old_cond = appx_sysappid_condition(template_family), new_cond = appx_sysappid_condition(family);
    const auto old_cap = capability_sid_bytes(template_family), new_cap = capability_sid_bytes(family);
    const auto count = u16(tmpl, dacl_at + 4);
    B acl(8);
    acl[0] = tmpl[dacl_at];
    size_t at = dacl_at + 8;
    unsigned conditions = 0, capabilities = 0;
    // The family's three ACEs come first in DISM's order: on a package folder
    // the callback ACE, Users read, the capability SID; below it (inherited)
    // the callback ACE, the capability SID, Users read. Templates made by
    // setup may hold them in another order.
    B condition_ace, capability_ace, users_ace, rest;
    const B users{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0};
    bool inherited = false;
    for (unsigned i = 0; i < count; ++i) {
        const auto type = tmpl[at], flags = tmpl[at + 1];
        const size_t size = u16(tmpl, at + 2);
        need(size >= 16 && at + size <= tmpl.size(), "invalid template ACE");
        const auto mask = u32(tmpl, at + 4);
        auto sid = sid_at(tmpl, at + 8);
        B extra(tmpl.begin() + at + 8 + sid.size(), tmpl.begin() + at + size);
        need(type == 0 || type == 9, "unsupported template ACE type");
        B *slot = &rest;
        if (type == 9) {
            need(extra == old_cond, "template callback ACE is not its package's SYSAPPID condition");
            extra = new_cond;
            ++conditions;
            slot = &condition_ace;
            inherited = flags & 0x10;
        } else {
            need(extra.empty(), "unexpected data after an allowed ACE");
            if (sid == old_cap) {
                sid = new_cap;
                ++capabilities;
                slot = &capability_ace;
            } else if (sid == users && mask == 0x120089 && users_ace.empty())
                slot = &users_ace;
        }
        B ace(8);
        ace[0] = type;
        ace[1] = flags;
        put32(ace, 4, mask);
        ace.insert(ace.end(), sid.begin(), sid.end());
        ace.insert(ace.end(), extra.begin(), extra.end());
        put16(ace, 2, ace.size());
        slot->insert(slot->end(), ace.begin(), ace.end());
        at += size;
    }
    need(conditions == 1 && capabilities == 1 && !users_ace.empty(), "template descriptor lacks its package's ACEs");
    const B *order[3] = {&condition_ace, inherited ? &capability_ace : &users_ace,
                         inherited ? &users_ace : &capability_ace};
    for (const B *ace : order)
        acl.insert(acl.end(), ace->begin(), ace->end());
    acl.insert(acl.end(), rest.begin(), rest.end());
    put16(acl, 2, acl.size());
    put16(acl, 4, count);
    B out(20);
    out[0] = 1;
    // No SACL is written: drop SACL present / auto-inherited (DISM: 0x8404).
    put16(out, 2, u16(tmpl, 2) & ~0x0810);
    put32(out, 4, out.size());
    out.insert(out.end(), owner.begin(), owner.end());
    put32(out, 8, out.size());
    out.insert(out.end(), group.begin(), group.end());
    put32(out, 16, out.size());
    out.insert(out.end(), acl.begin(), acl.end());
    return out;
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
