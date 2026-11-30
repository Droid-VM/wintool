#include "file_security.hpp"
#include <array>
#include <algorithm>
#include <charconv>
#include <map>
#include <stdexcept>
#include <string>

namespace {
using S = std::string_view;
using B = std::vector<uint8_t>;
void need(bool v, const char *why) {
    if (!v)
        throw std::runtime_error(why);
}
void put(B &b, size_t offset, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; ++i)
        b.at(offset + i) = uint8_t(v >> (8 * i));
}
void append(B &b, uint64_t v, unsigned n) {
    auto p = b.size();
    b.resize(p + n);
    put(b, p, v, n);
}
uint64_t num(S s, uint64_t max) {
    int base = 10;
    if (s.starts_with("0x") || s.starts_with("0X")) {
        base = 16;
        s.remove_prefix(2);
    }
    uint64_t n = 0;
    auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), n, base);
    need(!s.empty() && e == std::errc{} && p == s.data() + s.size() && n <= max, "invalid SDDL integer");
    return n;
}
B sid(S s) {
    static const std::map<S, S> aliases = {{"WD", "S-1-1-0"},
                                           {"SY", "S-1-5-18"},
                                           {"BA", "S-1-5-32-544"},
                                           {"BU", "S-1-5-32-545"},
                                           {"AU", "S-1-5-11"},
                                           {"AC", "S-1-15-2-1"},
                                           {"SU", "S-1-5-6"},
                                           {"IU", "S-1-5-4"},
                                           {"LS", "S-1-5-19"},
                                           {"NS", "S-1-5-20"},
                                           {"CO", "S-1-3-0"},
                                           {"CG", "S-1-3-1"},
                                           {"OW", "S-1-3-4"},
                                           {"RC", "S-1-5-12"},
                                           {"AN", "S-1-5-7"},
                                           {"BG", "S-1-5-32-546"},
                                           {"NO", "S-1-5-32-556"},
                                           {"PS", "S-1-5-10"},
                                           {"LW", "S-1-16-4096"},
                                           {"ME", "S-1-16-8192"},
                                           {"HI", "S-1-16-12288"},
                                           {"SI", "S-1-16-16384"},
                                           {"UD", "S-1-5-84-0-0-0-0-0"},
                                           {"SO", "S-1-5-32-549"},
                                           {"BO", "S-1-5-32-551"},
                                           {"LU", "S-1-5-32-559"},
                                           {"IS", "S-1-5-32-568"},
                                           {"HA", "S-1-5-32-578"}};
    if (auto k = aliases.find(s); k != aliases.end())
        s = k->second;
    if (!s.starts_with("S-1-")) {
        if (s.size() == 2 && s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == S::npos)
            throw std::runtime_error("unknown SDDL SID alias: " + std::string(s));
        throw std::runtime_error("invalid SDDL trustee");
    }
    s.remove_prefix(4);
    auto sep = s.find('-');
    need(sep != s.npos, "missing SID subauthority");
    auto auth = num(s.substr(0, sep), 0xffffffffffffULL);
    B out(8);
    out[0] = 1;
    for (unsigned i = 0; i < 6; ++i)
        out[7 - i] = uint8_t(auth >> (8 * i));
    s.remove_prefix(sep + 1);
    for (;;) {
        sep = s.find('-');
        need(out[1] < 15, "too many SID subauthorities");
        append(out, num(s.substr(0, sep), UINT32_MAX), 4);
        ++out[1];
        if (sep == s.npos)
            break;
        s.remove_prefix(sep + 1);
    }
    return out;
}
uint32_t values(S s, const std::map<S, uint32_t> &table) {
    uint32_t result = 0;
    while (!s.empty()) {
        need(s.size() >= 2, "truncated SDDL flag");
        auto k = table.find(s.substr(0, 2));
        need(k != table.end(), "unsupported SDDL flag");
        result |= k->second;
        s.remove_prefix(2);
    }
    return result;
}
uint32_t rights(S s, bool registry, bool service, bool keep_generic = false) {
    static const std::map<S, uint32_t> masks = {
        {"CC", 1},          {"DC", 2},        {"LC", 4},          {"SW", 8},          {"RP", 16},
        {"WP", 32},         {"DT", 64},       {"LO", 128},        {"CR", 256},        {"KA", 0xf003f},
        {"KR", 0x20019},    {"KW", 0x20006},  {"KX", 0x20019},    {"FA", 0x1f01ff},   {"FR", 0x120089},
        {"FW", 0x120116},   {"FX", 0x1200a0}, {"GA", 0x10000000}, {"GR", 0x80000000}, {"GW", 0x40000000},
        {"GX", 0x20000000}, {"RC", 0x20000},  {"SD", 0x10000},    {"WD", 0x40000},    {"WO", 0x80000},
        {"NW", 1},          {"NR", 2},        {"NX", 4}};
    uint32_t m =
        s.starts_with("0x") || s.starts_with("0X") ? uint32_t(num(s, UINT32_MAX)) : values(s, masks);
    if (keep_generic)
        return m;
    uint32_t mapped = m & 0x0fffffff;
    if (m & 0x10000000)
        mapped |= service ? 0xf01ff : registry ? 0xf003f : 0x1f01ff;
    if (m & 0x80000000)
        mapped |= service ? 0x2008d : registry ? 0x20019 : 0x120089;
    if (m & 0x40000000)
        mapped |= service ? 0x20002 : registry ? 0x20006 : 0x120116;
    if (m & 0x20000000)
        mapped |= service ? 0x20170 : registry ? 0x20019 : 0x1200a0;
    return mapped;
}
B acl(S s, bool audit, uint16_t &control, bool registry, bool service, bool directory) {
    static const std::map<S, uint32_t> aceflags = {{"OI", 1},  {"CI", 2},  {"NP", 4},  {"IO", 8},
                                                   {"ID", 16}, {"SA", 64}, {"FA", 128}};
    control |= audit ? 0x10 : 4;
    while (!s.empty() && s[0] != '(') {
        if (s.starts_with("P")) {
            control |= audit ? 0x2000 : 0x1000;
            s.remove_prefix(1);
        } else if (s.starts_with("AR")) {
            control |= audit ? 0x200 : 0x100;
            s.remove_prefix(2);
        } else if (s.starts_with("AI")) {
            control |= audit ? 0x800 : 0x400;
            s.remove_prefix(2);
        } else
            throw std::runtime_error("unsupported SDDL ACL mode");
    }
    B result(8);
    result[0] = 2;
    unsigned count = 0;
    while (!s.empty()) {
        auto end = s.find(')');
        need(s[0] == '(' && end != s.npos, "invalid SDDL ACE");
        auto a = s.substr(1, end - 1);
        s.remove_prefix(end + 1);
        std::array<S, 6> f;
        for (size_t i = 0; i < 5; ++i) {
            auto p = a.find(';');
            need(p != a.npos, "truncated SDDL ACE");
            f[i] = a.substr(0, p);
            a.remove_prefix(p + 1);
        }
        f[5] = a;
        need(f[3].empty() && f[4].empty() && a.find_first_of("();") == a.npos,
             "unsupported object or conditional ACE");
        unsigned type;
        if (!audit && f[0] == "A")
            type = 0;
        else if (!audit && f[0] == "D")
            type = 1;
        else if (audit && f[0] == "AU")
            type = 2;
        else if (audit && f[0] == "ML")
            type = 17;
        else
            throw std::runtime_error("unsupported SDDL ACE kind");
        auto trustee = sid(f[5]);
        auto ace = [&](unsigned flags, uint32_t mask) {
            append(result, type, 1);
            append(result, flags, 1);
            append(result, 8 + trustee.size(), 2);
            append(result, mask, 4);
            result.insert(result.end(), trustee.begin(), trustee.end());
            need(result.size() <= 65535 && ++count <= 4096, "excessive SDDL ACL");
        };
        auto flags = values(f[1], aceflags), mask = rights(f[2], registry, service),
             generic = rights(f[2], registry, service, true);
        if ((directory || (registry && !audit && (control & 0x1000))) && (flags & 3) && mask != generic) {
            // Windows splits a protected container's generic ACE: concrete
            // rights apply to this key/directory, while child objects inherit
            // the original generic rights through an inherit-only ACE.
            need(!audit && (control & 0x1000) && !(flags & ~(1 | 2 | 8)) && (type == 0 || type == 1),
                 "unsupported directory ACL inheritance form");
            if (!(flags & 8))
                ace(0, mask);
            ace(flags | 8, generic);
            control |= 0x0400;
        } else
            ace(flags, mask);
    }
    put(result, 2, result.size(), 2);
    put(result, 4, count, 2);
    return result;
}
} // namespace
static auto sd_piece(std::span<const uint8_t> v, int field) {
    uint32_t off = 0;
    for (unsigned i = 0; i < 4; ++i)
        off |= uint32_t(v[field + i]) << (8 * i);
    if (!off)
        return std::span<const uint8_t>{};
    need(off >= 20 && off <= v.size() && v.size() - off >= 8, "invalid self-relative descriptor offset");
    size_t size = field < 12 ? 8U + 4U * v[off + 1] : v[off + 2] + (unsigned(v[off + 3]) << 8);
    need(size >= 8 && size <= v.size() - off, "invalid self-relative descriptor length");
    return v.subspan(off, size);
}
static B descriptor(S text, bool registry, std::span<const uint8_t> original, bool service = false,
                    bool directory = false) {
    need(!text.empty() && text.size() <= 65536, "invalid file SDDL length");
    std::map<char, S> fields;
    size_t pos = 0;
    while (pos < text.size()) {
        need(pos + 2 <= text.size() && text[pos + 1] == ':' && S("OGDS").find(text[pos]) != S::npos,
             "invalid SDDL section");
        char key = text[pos];
        auto start = pos + 2;
        pos = start;
        while (pos < text.size() &&
               !(pos + 1 < text.size() && text[pos + 1] == ':' && S("OGDS").find(text[pos]) != S::npos))
            ++pos;
        need(fields.emplace(key, text.substr(start, pos - start)).second, "duplicate SDDL section");
    }
    bool inherit = registry || ((service || directory) && !original.empty());
    if (!inherit)
        need(fields.contains('O') && fields.contains('G') && fields.contains('D'),
             "file SDDL requires owner, group and DACL");
    if (inherit)
        need(original.size() >= 20 && original[0] == 1 && (original[3] & 0x80),
             "invalid inherited registry descriptor");
    uint16_t control = inherit ? uint16_t(original[2] | (uint16_t(original[3]) << 8)) : uint16_t(0x8000);
    B out(20);
    out[0] = 1;
    if (inherit)
        out[1] = original[1];
    for (auto [key, field] : {std::pair{'O', 4}, {'G', 8}, {'S', 12}, {'D', 16}}) {
        auto it = fields.find(key);
        B encoded;
        std::span<const uint8_t> part;
        if (it != fields.end()) {
            control &= ~(key == 'O' ? 0x0001 : key == 'G' ? 0x0002 : key == 'D' ? 0x150c : 0x2a30);
            encoded = (key == 'O' || key == 'G')
                          ? sid(it->second)
                          : acl(it->second, key == 'S', control, registry, service, directory);
            part = encoded;
            if (directory && inherit && (key == 'D' || key == 'S')) {
                // Windows records AUTO_INHERITED after applying inheritance,
                // even on a protected DACL with no inherited ACEs. Preserve
                // that status; protection, trustees, order and masks must match.
                uint16_t prior = original[2] | (uint16_t(original[3]) << 8);
                control |= prior & (key == 'D' ? 0x0400 : 0x0800);
            }
        } else if (inherit)
            part = sd_piece(original, field);
        if (part.empty())
            continue;
        put(out, field, out.size(), 4);
        out.insert(out.end(), part.begin(), part.end());
    }
    put(out, 2, control, 2);
    return out;
}
std::vector<uint8_t> file_security_descriptor(S text) {
    return descriptor(text, false, {});
}
std::vector<uint8_t> borrowed_directory_security_descriptor(S text) {
    return descriptor(text, false, {}, false, true);
}
std::vector<uint8_t> existing_directory_security_descriptor(S text, std::span<const uint8_t> previous) {
    // An owner/group-only descriptor keeps the directory's existing DACL.
    need(!previous.empty() &&
             (text.find("D:") != text.npos || text.starts_with("O:") || text.starts_with("G:")),
         "expected an existing directory DACL");
    return descriptor(text, false, previous, false, true);
}
std::vector<uint8_t> service_security_descriptor(S text, std::span<const uint8_t> previous) {
    return descriptor(text, false, previous, true);
}
std::vector<uint8_t> registry_security_descriptor(S text, std::span<const uint8_t> inherited) {
    return descriptor(text, true, inherited);
}
bool matches_protected_registry_dacl(S sddl, std::span<const uint8_t> actual) {
    if (!sddl.starts_with("D:P(") || sddl.find(':', 2) != sddl.npos || actual.size() < 20 ||
        actual[0] != 1 || !(actual[2] & 4) || (actual[3] & 0x90) != 0x90)
        return false;
    uint16_t flags = 0;
    auto expected = acl(sddl.substr(2), false, flags, true, false, false);
    return (flags & 0x1000) && std::ranges::equal(sd_piece(actual, 16), expected);
}
bool same_file_security(std::span<const uint8_t> a, std::span<const uint8_t> b) {
    // Relative offsets (and therefore byte order of the four pieces) are
    // not part of access semantics. Preserve control flags and ACE order.
    if (a.size() < 20 || b.size() < 20 || a[0] != 1 || b[0] != 1 || a[2] != b[2] || a[3] != b[3])
        return false;
    for (int f : {4, 8, 12, 16})
        if (!std::ranges::equal(sd_piece(a, f), sd_piece(b, f)))
            return false;
    return true;
}
bool matches_existing_local_admin_dacl(S text, std::span<const uint8_t> actual) {
    // A generalized install image can have an empty SAM/LSA domain and still
    // retain the original machine-relative Administrator trustee in its DACL.
    // Verify the already-resolved explicit ACEs. Never construct a new grant
    // from this SID, nor discard inherited ACEs on the target key.
    auto alias = text.find(";;;LA)");
    if (!text.starts_with("D:(") || text.find(':', 2) != S::npos || alias == S::npos ||
        text.find(";;;LA)", alias + 6) != S::npos || actual.size() < 20 || actual[0] != 1 ||
        !(actual[2] & 4) || !(actual[3] & 0x80) || (actual[3] & 0x10))
        return false;
    auto bytes = sd_piece(actual, 16);
    if (bytes.size() < 8 || bytes[0] != 2)
        return false;
    const unsigned count = bytes[4] | (unsigned(bytes[5]) << 8);
    size_t pos = 8;
    unsigned explicit_count = 0;
    bool inherited = false;
    std::string trustee;
    for (unsigned i = 0; i < count; i++) {
        if (bytes.size() - pos < 4)
            return false;
        auto ace = bytes.subspan(pos);
        size_t len = ace[2] | (unsigned(ace[3]) << 8);
        if (len < 8 || len % 4 || len > ace.size())
            return false;
        if (ace[1] & 0x10)
            inherited = true;
        else {
            if (inherited || ace[0] != 0 || len < 16)
                return false;
            ++explicit_count;
            auto id = ace.subspan(8, len - 8);
            if (id[0] != 1 || id.size() != 8 + 4u * id[1])
                return false;
            if (id.size() == 28 && id[1] == 5 &&
                std::ranges::equal(id.subspan(2, 6), std::array<uint8_t, 6>{0, 0, 0, 0, 0, 5})) {
                auto word = [&](size_t n) {
                    return id[n] | uint32_t(id[n + 1]) << 8 | uint32_t(id[n + 2]) << 16 |
                           uint32_t(id[n + 3]) << 24;
                };
                if (word(8) == 21 && word(24) == 500) {
                    if (!trustee.empty())
                        return false;
                    trustee = "S-1-5-21-" + std::to_string(word(12)) + "-" + std::to_string(word(16)) +
                              "-" + std::to_string(word(20)) + "-500";
                }
            }
        }
        pos += len;
    }
    if (pos != bytes.size() || trustee.empty())
        return false;
    std::string resolved(text);
    resolved.replace(alias + 3, 2, trustee);
    uint16_t ctl = 0;
    auto declared = acl(S(resolved).substr(2), false, ctl, true, false, false);
    return ctl == 4 && explicit_count == (declared[4] | (unsigned(declared[5]) << 8)) &&
           declared.size() <= bytes.size() &&
           std::equal(declared.begin() + 8, declared.end(), bytes.begin() + 8);
}
bool matches_task_dacl(std::string_view sddl, std::span<const uint8_t> actual,
                       std::span<const uint8_t> parent) {
    // Some Setup tasks explicitly assign Administrators as both owner and
    // group. Check those SIDs before comparing the protected task DACL.
    if (sddl.starts_with("O:BAG:BAD:P(")) {
        if (actual.size() < 20 || !std::ranges::equal(sd_piece(actual, 4), sid("BA")) ||
            !std::ranges::equal(sd_piece(actual, 8), sid("BA")) || !sd_piece(actual, 12).empty())
            return false;
        sddl.remove_prefix(8);
    }
    if (!sddl.starts_with("D:") || sddl.find(':', 2) != sddl.npos || actual.size() < 20 ||
        actual[0] != 1 || !(actual[3] & 0x80))
        return false;
    uint16_t expected_control = 0;
    auto expected = acl(sddl.substr(2), false, expected_control, false, false, false);
    if (!parent.empty()) {
        // A task is a leaf. Only object-inheritable entries apply; CREATOR
        // OWNER/GROUP are resolved against the child, not against the host.
        if (parent.size() < 20 || parent[0] != 1 || (parent[3] & 0x80) == 0 || !(parent[2] & 4) ||
            (actual[3] & 0x14) != 4 || (expected_control & 0x1000))
            return false;
        auto list = sd_piece(parent, 16);
        if (list.size() < 8 || list[0] != 2)
            return false;
        unsigned count = expected[4] | (unsigned(expected[5]) << 8);
        size_t pos = 8;
        unsigned n = list[4] | (unsigned(list[5]) << 8);
        const auto co = sid("CO"), cg = sid("CG");
        for (unsigned i = 0; i < n; i++) {
            if (list.size() - pos < 8)
                return false;
            auto ace = list.subspan(pos);
            size_t len = ace[2] | (unsigned(ace[3]) << 8);
            if (len < 16 || len > ace.size() || len % 4 || ace[0] > 1 || (ace[1] & ~0x1fu))
                return false;
            pos += len;
            if (!(ace[1] & 1))
                continue;
            auto trustee = ace.subspan(8, len - 8);
            if (trustee[0] != 1 || trustee.size() != 8 + 4u * trustee[1] || (ace[7] & 0xf0))
                return false;
            if (std::ranges::equal(trustee, co))
                trustee = sd_piece(actual, 4);
            else if (std::ranges::equal(trustee, cg))
                trustee = sd_piece(actual, 8);
            if (trustee.empty() || expected.size() + 8 + trustee.size() > 65535 || ++count > 4096)
                return false;
            append(expected, ace[0], 1);
            append(expected, 0x10, 1);
            append(expected, 8 + trustee.size(), 2);
            expected.insert(expected.end(), ace.begin() + 4, ace.begin() + 8);
            expected.insert(expected.end(), trustee.begin(), trustee.end());
        }
        if (pos != list.size())
            return false;
        put(expected, 2, expected.size(), 2);
        put(expected, 4, count, 2);
    }
    // TaskCache supplies machine-specific owner/group SIDs. The task's D:
    // declaration controls the access list, not those inherited identities.
    return (actual[2] & 4) && ((actual[3] ^ (expected_control >> 8)) & 0x10) == 0 &&
           std::ranges::equal(sd_piece(actual, 16), expected);
}
