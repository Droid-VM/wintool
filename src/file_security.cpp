#include "file_security.hpp"
#include "volumes.h"
#include <array>
#include <algorithm>
#include <charconv>
#include <functional>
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
thread_local std::string account_domain;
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
                                           {"HA", "S-1-5-32-578"},
                                           // Fixed builtin aliases (cryptoconfig 8737: CY).
                                           {"CY", "S-1-5-32-569"},
                                           {"ER", "S-1-5-32-573"},
                                           {"PU", "S-1-5-32-547"},
                                           {"AO", "S-1-5-32-548"},
                                           {"RU", "S-1-5-32-554"},
                                           {"RD", "S-1-5-32-555"},
                                           {"MU", "S-1-5-32-558"},
                                           {"AA", "S-1-5-32-579"},
                                           {"RM", "S-1-5-32-580"},
                                           {"NU", "S-1-5-2"}};
    std::string relative;
    if ((s == "LG" || s == "LA") && !account_domain.empty()) {
        relative = account_domain + (s == "LG" ? "-501" : "-500");
        s = relative;
    }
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
        s.starts_with("0x") || s.starts_with("0X") ||
                (!s.empty() && s.find_first_not_of("0123456789") == S::npos) // decimal: (ML;CIOIIO;1;;;LW)
            ? uint32_t(num(s, UINT32_MAX))
            : s.find("0x") != S::npos // mnemonics, then extra bits (Sense audit: WDWOSD0x1000000)
                  ? values(s.substr(0, s.find("0x")), masks) | uint32_t(num(s.substr(s.find("0x")), UINT32_MAX))
                  : values(s, masks);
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
B acl(S s, bool audit, uint16_t &control, bool registry, bool service, bool directory,
      std::span<const uint8_t> owner = {}, std::span<const uint8_t> group = {}, bool split_generic = true) {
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
        // An ACE ends at its matching parenthesis; a conditional ACE nests a
        // parenthesized expression that may quote any character.
        size_t end = 0;
        {
            int depth = 0;
            bool quoted = false;
            for (size_t i = 0; i < s.size(); ++i) {
                char ch = s[i];
                if (quoted) {
                    quoted = ch != '"';
                    continue;
                }
                if (ch == '"')
                    quoted = true;
                else if (ch == '(')
                    ++depth;
                else if (ch == ')' && --depth == 0) {
                    end = i;
                    break;
                }
            }
        }
        need(s[0] == '(' && end, "invalid SDDL ACE");
        auto a = s.substr(1, end - 1);
        s.remove_prefix(end + 1);
        std::array<S, 6> f;
        for (size_t i = 0; i < 5; ++i) {
            auto p = a.find(';');
            need(p != a.npos, "truncated SDDL ACE");
            f[i] = a.substr(0, p);
            a.remove_prefix(p + 1);
        }
        B condition;
        if (f[0] == "XA" && !audit) {
            // ACCESS_ALLOWED_CALLBACK: SID;(ATTRIBUTE Contains "literal") only,
            // encoded as MS-DTYP conditional ACE application data ("artx",
            // local attribute 0xF8, Unicode literal 0x10, Contains 0x86).
            auto semi = a.find(';');
            need(semi != a.npos, "conditional ACE without a condition");
            S cond = a.substr(semi + 1);
            a = a.substr(0, semi);
            need(cond.size() >= 2 && cond.front() == '(' && cond.back() == ')', "invalid ACE condition");
            // Grammar (verified encodings): E := "(" E ")" | "!" E | ATTR | ATTR Contains "literal".
            // Postfix tokens: local attribute 0xF8, Unicode literal 0x10,
            // Contains 0x86, logical NOT 0xA2 (MS-DTYP 2.4.4.17).
            auto utf16 = [&](uint8_t token, S text) {
                append(condition, token, 1);
                append(condition, uint32_t(text.size() * 2), 4);
                for (char ch : text)
                    append(condition, uint8_t(ch), 2);
            };
            condition = {'a', 'r', 't', 'x'};
            unsigned depth = 0;
            std::function<void(S)> expr = [&](S e) {
                need(++depth <= 16 && !e.empty(), "unsupported object or conditional ACE");
                if (e.front() == '(' && e.back() == ')')
                    expr(e.substr(1, e.size() - 2));
                else if (e.front() == '!') {
                    expr(e.substr(1));
                    append(condition, 0xa2, 1);
                } else if (e.starts_with("exists ") || e.starts_with("Exists ")) {
                    // Unary Exists 0x87 on a local attribute.
                    S attribute = e.substr(7);
                    need(!attribute.empty() &&
                             attribute.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                                         "0123456789:/._") == S::npos,
                         "unsupported object or conditional ACE");
                    utf16(0xf8, attribute);
                    append(condition, 0x87, 1);
                } else {
                    constexpr std::string_view op = " Contains \"";
                    auto at = e.find(op);
                    S attribute = at == S::npos ? e : e.substr(0, at);
                    need(!attribute.empty() &&
                             attribute.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                                         "0123456789:/._") == S::npos,
                         "unsupported object or conditional ACE");
                    utf16(0xf8, attribute);
                    if (at != S::npos) {
                        S literal = e.substr(at + op.size());
                        need(literal.ends_with('"'), "unsupported object or conditional ACE");
                        literal.remove_suffix(1);
                        need(!literal.empty() && literal.size() <= 1024 && literal.find('"') == S::npos &&
                                 std::all_of(literal.begin(), literal.end(),
                                             [](char ch) { return ch >= 0x20 && ch < 0x7f; }),
                             "unsupported object or conditional ACE");
                        utf16(0x10, literal);
                        append(condition, 0x86, 1);
                    }
                }
                --depth;
            };
            expr(cond);
            condition.resize((condition.size() + 3) & ~size_t(3));
        }
        f[5] = a;
        need(f[3].empty() && f[4].empty() && a.find_first_of("();") == a.npos,
             "unsupported object or conditional ACE");
        unsigned type;
        if (!condition.empty())
            type = 9;
        else if (!audit && f[0] == "A")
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
        auto ace = [&](unsigned flags, uint32_t mask, std::span<const uint8_t> who = {}) {
            if (who.empty())
                who = trustee;
            append(result, type, 1);
            append(result, flags, 1);
            append(result, 8 + who.size() + condition.size(), 2);
            append(result, mask, 4);
            result.insert(result.end(), who.begin(), who.end());
            result.insert(result.end(), condition.begin(), condition.end());
            need(result.size() <= 65535 && ++count <= 4096, "excessive SDDL ACL");
        };
        auto flags = values(f[1], aceflags), mask = rights(f[2], registry, service),
             generic = rights(f[2], registry, service, true);
        need(condition.empty() || mask == generic, "unsupported conditional ACE with generic rights");
        if ((directory || (registry && !audit && (control & 0x1000))) && (flags & 3) && (flags & 8) &&
            mask != generic && (type == 0 || type == 1) && !audit &&
            (!(control & 0x1000) || (flags & ~(1 | 2 | 8)))) {
            // Already inherit-only (e.g. a copied "(A;CIIOID;GA;;;SY)"): it never
            // applies to this container, so it keeps the generic rights, exactly
            // like the inherit-only half of a split ACE.
            ace(flags, generic);
        } else if ((directory || (registry && !audit && (control & 0x1000) && split_generic)) && (flags & 3) &&
                   mask != generic) {
            // Windows splits a protected container's generic ACE: concrete
            // rights apply to this key/directory, while child objects inherit
            // the original generic rights through an inherit-only ACE.
            need(!audit && (directory || (control & 0x1000)) && !(flags & ~(1 | 2 | 8)) &&
                     (type == 0 || type == 1),
                 "unsupported directory ACL inheritance form");
            // The effective half of a CREATOR OWNER/GROUP ACE names the object's
            // owner/group (the base Wow6432Node\Microsoft\WBEM\Scripting key holds SY
            // for its (A;CI;GA;;;CO)); the reference hives hold almost no effective
            // creator ACE.
            const B creator_owner = sid("S-1-3-0"), creator_group = sid("S-1-3-1");
            std::span<const uint8_t> effective = trustee == creator_owner ? owner
                                                : trustee == creator_group ? group
                                                                           : std::span<const uint8_t>{};
            if (!(flags & 8))
                ace(0, mask, effective);
            ace(flags | 8, generic);
            control |= 0x0400;
        } else if (registry && !audit && (control & 0x1000) && !split_generic && (flags & 3) && mask != generic) {
            // 28000 keeps the generic container ACE whole, mapped to concrete
            // rights, and still records the DACL as auto-inherited (0x9404 on
            // SoftwareProtectionPlatform and the refsdedupsvc task class).
            ace(flags, mask);
            control |= 0x0400;
        } else if (directory && flags == 4)
            // NO_PROPAGATE_INHERIT without OI/CI has nothing to stop: NTFS
            // stores the ACE without it ($Recycle.Bin's (A;NP;0x1201AD;;;BU)).
            ace(0, mask);
        else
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
// explicit_acl: an encoded ACL; existing: the directory's current DACL. Returns the
// non-inherited ACEs of explicit_acl followed by the INHERITED_ACE entries of existing.
static B inherit_existing_aces(const B &explicit_acl, std::span<const uint8_t> existing) {
    auto each = [](std::span<const uint8_t> list, auto &&visit) {
        need(list.size() >= 8, "invalid ACL");
        const unsigned count = list[4] | (unsigned(list[5]) << 8);
        size_t pos = 8;
        for (unsigned i = 0; i < count; ++i) {
            need(list.size() - pos >= 4, "truncated ACE");
            const size_t size = list[pos + 2] | (size_t(list[pos + 3]) << 8);
            need(size >= 8 && size <= list.size() - pos, "invalid ACE size");
            visit(list.subspan(pos, size));
            pos += size;
        }
    };
    B out(explicit_acl.begin(), explicit_acl.begin() + 8);
    unsigned count = 0;
    auto keep = [&](std::span<const uint8_t> ace, bool inherited) {
        if (bool(ace[1] & 0x10) != inherited)
            return;
        out.insert(out.end(), ace.begin(), ace.end());
        ++count;
    };
    each(std::span<const uint8_t>(explicit_acl), [&](auto ace) { keep(ace, false); });
    if (!existing.empty())
        each(existing, [&](auto ace) { keep(ace, true); });
    need(out.size() <= 65535, "excessive SDDL ACL");
    put(out, 2, out.size(), 2);
    put(out, 4, count, 2);
    return out;
}
// The ACEs a parent directory's ACL gives a new child directory under NTFS
// automatic inheritance. Checked against the reference 1742 image: 200 of the
// 201 inheriting directories under spool, ProgramData\Microsoft, ServiceState
// and System32\Tasks match (the other is a Task Scheduler folder, which merges
// redundant ACEs itself).
// - Container-inherit: kept with INHERIT_ONLY cleared; generic rights split into
//   an effective copy with file rights and an inherit-only generic copy, unless
//   an earlier effective ACE already grants the same. NO_PROPAGATE: effective only.
// - Object-inherit only: an inherit-only copy (none with NO_PROPAGATE).
// - CREATOR OWNER/GROUP: only the inherit-only copy.
// - A plain copy equal to an earlier one appears once (a SACL that holds an
//   explicit and an inherited copy of one audit ACE).
static B inherited_for_directory(std::span<const uint8_t> parent, bool registry = false) {
    struct Ace {
        uint8_t type, flags;
        uint32_t mask;
        B sid;
        bool operator==(const Ace &) const = default;
    };
    std::vector<Ace> out;
    auto file_rights = [registry](uint32_t m) {
        uint32_t r = m & 0x0FFFFFFF;
        if (m & 0x10000000)
            r |= registry ? 0xF003F : 0x1F01FF;
        if (m & 0x80000000)
            r |= registry ? 0x20019 : 0x120089;
        if (m & 0x40000000)
            r |= registry ? 0x20006 : 0x120116;
        if (m & 0x20000000)
            r |= registry ? 0x20019 : 0x1200A0;
        return r;
    };
    const B creator_owner = sid("S-1-3-0"), creator_group = sid("S-1-3-1");
    if (parent.size() >= 8) {
        const unsigned count = parent[4] | (unsigned(parent[5]) << 8);
        size_t pos = 8;
        for (unsigned i = 0; i < count; ++i) {
            need(parent.size() - pos >= 8, "truncated ACE");
            const size_t size = parent[pos + 2] | (size_t(parent[pos + 3]) << 8);
            need(size >= 12 && size <= parent.size() - pos, "invalid ACE size");
            const uint8_t type = parent[pos], flags = parent[pos + 1];
            const uint32_t mask = parent[pos + 4] | (uint32_t(parent[pos + 5]) << 8) |
                                  (uint32_t(parent[pos + 6]) << 16) | (uint32_t(parent[pos + 7]) << 24);
            const B id(parent.begin() + pos + 8, parent.begin() + pos + size);
            pos += size;
            if (!(flags & 0x03))
                continue;
            // 9: an allowed callback (conditional) ACE, its SID followed by the
            // condition, which `id` carries along (a WindowsApps package folder's
            // "(XA;OICI;0x1200a9;;;BU;(WIN://SYSAPPID Contains ...))").
            need(type <= 2 || (type == 9 && !(mask & 0xF0000000)), "unsupported inheritable ACE type");
            const bool creator = id == creator_owner || id == creator_group;
            if (flags & 0x02) {
                if (flags & 0x04) {
                    need(!creator, "unsupported non-propagating creator ACE");
                    out.push_back({type, uint8_t((flags & 0xC0) | 0x10), file_rights(mask), id});
                    continue;
                }
                const uint8_t inherit = uint8_t((flags & ~0x08) | 0x10);
                if (creator) {
                    out.push_back({type, uint8_t(inherit | 0x08), mask, id});
                } else if (mask & 0xF0000000) {
                    Ace effective{type, uint8_t((flags & 0xC0) | 0x10), file_rights(mask), id};
                    if (std::none_of(out.begin(), out.end(), [&](const Ace &o) {
                            return o.type == type && o.mask == effective.mask && o.sid == id && !(o.flags & 0x08);
                        }))
                        out.push_back(effective);
                    out.push_back({type, uint8_t(inherit | 0x08), mask, id});
                } else {
                    Ace plain{type, inherit, mask, id};
                    if (std::find(out.begin(), out.end(), plain) == out.end())
                        out.push_back(plain);
                }
            } else if (!(flags & 0x04)) {
                out.push_back({type, uint8_t(flags | 0x08 | 0x10), mask, id});
            }
        }
    }
    B acl(8);
    acl[0] = parent.size() >= 8 ? parent[0] : 2;
    for (const auto &a : out) {
        append(acl, a.type, 1);
        append(acl, a.flags, 1);
        append(acl, 8 + a.sid.size(), 2);
        append(acl, a.mask, 4);
        acl.insert(acl.end(), a.sid.begin(), a.sid.end());
    }
    need(acl.size() <= 65535, "excessive inherited ACL");
    put(acl, 2, acl.size(), 2);
    put(acl, 4, out.size(), 2);
    return acl;
}
// What a new file inherits: the parent's object-inherit ACEs, marked inherited
// (generic rights mapped to file rights), without inheritance flags.
static B inherited_for_file(std::span<const uint8_t> parent, const B &owner, const B &group) {
    auto file_rights = [](uint32_t m) {
        uint32_t r = m & 0x0FFFFFFF;
        if (m & 0x10000000)
            r |= 0x1F01FF;
        if (m & 0x80000000)
            r |= 0x120089;
        if (m & 0x40000000)
            r |= 0x120116;
        if (m & 0x20000000)
            r |= 0x1200A0;
        return r;
    };
    const B creator_owner = sid("S-1-3-0"), creator_group = sid("S-1-3-1");
    B acl(8);
    acl[0] = parent.size() >= 8 ? parent[0] : 2;
    unsigned count_out = 0;
    if (parent.size() >= 8) {
        const unsigned count = parent[4] | (unsigned(parent[5]) << 8);
        size_t pos = 8;
        for (unsigned i = 0; i < count; ++i) {
            need(parent.size() - pos >= 8, "truncated ACE");
            const size_t size = parent[pos + 2] | (size_t(parent[pos + 3]) << 8);
            need(size >= 12 && size <= parent.size() - pos, "invalid ACE size");
            const uint8_t type = parent[pos], flags = parent[pos + 1];
            const uint32_t mask = parent[pos + 4] | (uint32_t(parent[pos + 5]) << 8) |
                                  (uint32_t(parent[pos + 6]) << 16) | (uint32_t(parent[pos + 7]) << 24);
            const B id(parent.begin() + pos + 8, parent.begin() + pos + size);
            pos += size;
            if (!(flags & 0x01))
                continue;
            need(type <= 2 || (type == 9 && !(mask & 0xF0000000)), "unsupported inheritable ACE type");
            // CREATOR OWNER/GROUP name the new file's owner and group.
            const B &who = id == creator_owner ? owner : id == creator_group ? group : id;
            append(acl, type, 1);
            append(acl, uint8_t((flags & 0xC0) | 0x10), 1);
            append(acl, 8 + who.size(), 2);
            append(acl, file_rights(mask), 4);
            acl.insert(acl.end(), who.begin(), who.end());
            ++count_out;
        }
    }
    need(acl.size() <= 65535, "excessive inherited ACL");
    put(acl, 2, acl.size(), 2);
    put(acl, 4, count_out, 2);
    return acl;
}
// The ACEs of an SDDL ACL body ("(A;..)(A;..)") without those flagged ID: a
// manifest's copied inherited entries (heatcore's WRP_REGKEY_DWM_ACCESS
// "(A;CIIOID;GA;;;SY)") are not written; the key's real inherited ACEs follow.
static std::string without_inherited_aces(S body) {
    std::string out;
    for (size_t i = 0; i < body.size();) {
        need(body[i] == '(', "invalid SDDL ACE");
        size_t j = i;
        int depth = 0;
        bool quoted = false;
        for (; j < body.size(); ++j) {
            const char ch = body[j];
            if (quoted)
                quoted = ch != '"';
            else if (ch == '"')
                quoted = true;
            else if (ch == '(')
                ++depth;
            else if (ch == ')' && --depth == 0)
                break;
        }
        need(j < body.size(), "invalid SDDL ACE");
        const S ace = body.substr(i, j - i + 1);
        const auto f1 = ace.find(';'), f2 = f1 == S::npos ? S::npos : ace.find(';', f1 + 1);
        need(f2 != S::npos, "truncated SDDL ACE");
        const S flags = ace.substr(f1 + 1, f2 - f1 - 1);
        bool inherited = false;
        for (size_t k = 0; k + 1 < flags.size(); k += 2)
            inherited |= flags.substr(k, 2) == "ID";
        if (!inherited)
            out += ace;
        i = j + 1;
    }
    return out;
}
static B descriptor(S text, bool registry, std::span<const uint8_t> original, bool service = false,
                    bool directory = false, bool new_directory = false,
                    std::span<const uint8_t> new_key_parent = {}, bool split_generic = true) {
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
    // A protected file DACL without owner and group (IAS dnary.xsd:
    // "D:P(...)") is written by TrustedInstaller, running as SYSTEM: the
    // reference stores O:SY G:SY.
    if (!inherit && !fields.contains('O') && !fields.contains('G') && fields.contains('D') &&
        fields['D'].starts_with("P")) {
        fields['O'] = "SY";
        fields['G'] = "SY";
    }
    if (!inherit)
        need(fields.contains('O') && fields.contains('G') && fields.contains('D'),
             "file SDDL requires owner, group and DACL");
    if (inherit)
        need(original.size() >= 20 && original[0] == 1 && (original[3] & 0x80),
             "invalid inherited registry descriptor");
    // The descriptor's owner and group, for the effective half of creator ACEs.
    B owner_sid, group_sid;
    if (fields.contains('O'))
        owner_sid = sid(fields['O']);
    else if (inherit)
        if (auto p = sd_piece(original, 4); !p.empty())
            owner_sid.assign(p.begin(), p.end());
    if (fields.contains('G'))
        group_sid = sid(fields['G']);
    else if (inherit)
        if (auto p = sd_piece(original, 8); !p.empty())
            group_sid.assign(p.begin(), p.end());
    uint16_t control = inherit ? uint16_t(original[2] | (uint16_t(original[3]) << 8)) : uint16_t(0x8000);
    B out(20);
    out[0] = 1;
    if (inherit)
        out[1] = original[1];
    // SCM stores a service's descriptor with the access lists first, then owner
    // and group (MSDTC, icssvc in an arm64 26100 image: SACL at 0x14, DACL, O, G).
    using Piece = std::pair<char, int>;
    const std::array<Piece, 4> order =
        service ? std::array<Piece, 4>{Piece{'S', 12}, {'D', 16}, {'O', 4}, {'G', 8}}
                : std::array<Piece, 4>{Piece{'O', 4}, {'G', 8}, {'S', 12}, {'D', 16}};
    for (auto [key, field] : order) {
        auto it = fields.find(key);
        B encoded;
        std::span<const uint8_t> part;
        if (it != fields.end()) {
            control &= ~(key == 'O' ? 0x0001 : key == 'G' ? 0x0002 : key == 'D' ? 0x150c : 0x2a30);
            encoded = (key == 'O' || key == 'G')
                          ? sid(it->second)
                          : acl(it->second, key == 'S', control, registry, service, directory, owner_sid, group_sid,
                                split_generic);
            if (registry && inherit && key == 'D' && !(control & 0x1000)) {
                // An unprotected key DACL ("D:AI(...)", "D:(...)", or "D:AI"
                // alone): CSI stores the declared ACEs split like a protected
                // container's (concrete rights, then the inherit-only generic
                // half), followed by what the parent key propagates -- see
                // matches_unprotected_registry_dacl. Writing the declared ACEs
                // alone dropped SYSTEM from Session Manager\Memory Management
                // (smss then fails with STATUS_ACCESS_DENIED, bug check
                // 0xC000021A) and left the MMC NodeTypes keys an empty DACL.
                // An existing key keeps its own inherited ACEs; a key new to
                // the image inherits from its parent.
                const auto open = it->second.find('(');
                uint16_t split_control = 0;
                // 28000 keeps them whole (see matches_unprotected_registry_dacl).
                const std::string declared =
                    (split_generic ? "PAI" : "AI") +
                    without_inherited_aces(open == S::npos ? S() : it->second.substr(open));
                B split = acl(declared, false, split_control, true, service, false, owner_sid, group_sid);
                B parent_aces = new_key_parent.empty() ? B()
                                                       : inherited_for_directory(sd_piece(new_key_parent, 16), true);
                encoded = inherit_existing_aces(
                    split, new_key_parent.empty() ? sd_piece(original, 16) : std::span<const uint8_t>(parent_aces));
                // Inheritance was applied; the *_AUTO_INHERIT_REQ bits are not stored.
                control = uint16_t((control | 0x0400) & ~0x0300);
            }
            if (directory && inherit && key == 'D' && !(control & 0x1000)) {
                // An unprotected directory DACL: Windows stores the explicit
                // ACEs followed by what the parent actually propagates. The
                // (ID) entries a manifest copied from some build are not
                // written; the existing directory's inherited ACEs stay.
                encoded = inherit_existing_aces(encoded, sd_piece(original, 16));
            }
            // A new directory also inherits audit ACEs through an unprotected SACL
            // (the reference Sense Cache folder holds its parent's audit entry).
            if (new_directory && key == 'S' && !(control & 0x2000))
                encoded = inherit_existing_aces(encoded, sd_piece(original, 12));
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
std::vector<uint8_t> inherited_file_security_descriptor(S text, std::span<const uint8_t> parent) {
    B declared = descriptor(text, false, {});
    const uint16_t control = declared[2] | (uint16_t(declared[3]) << 8);
    if (control & 0x1000)
        return declared;
    // An unprotected file DACL (SHORTCUT_FILE_DEFAULT_SDDL "O:SYG:SYD:AIS:AI")
    // holds its explicit ACEs followed by what the destination directory
    // propagates to files. The base Start Menu shortcuts carry the four ACEs
    // inherited from their folder, control 0x8004 and no SACL; writing the
    // declaration alone left 127 component files with an empty DACL.
    need(parent.size() >= 20 && parent[0] == 1 && (parent[3] & 0x80), "invalid parent directory descriptor");
    const B owner(sd_piece(declared, 4).begin(), sd_piece(declared, 4).end());
    const B group(sd_piece(declared, 8).begin(), sd_piece(declared, 8).end());
    const B explicit_dacl(sd_piece(declared, 16).begin(), sd_piece(declared, 16).end());
    const B dacl = inherit_existing_aces(explicit_dacl, inherited_for_file(sd_piece(parent, 16), owner, group));
    auto sacl = sd_piece(declared, 12);
    const bool audit = sacl.size() >= 8 && (sacl[4] || sacl[5]);
    B out(20);
    out[0] = 1;
    put(out, 2, 0x8004 | (audit ? (control & 0x2810) : 0), 2);
    for (auto [field, piece] : {std::pair{4, std::span<const uint8_t>(owner)}, {8, std::span<const uint8_t>(group)},
                                {12, audit ? sacl : std::span<const uint8_t>{}},
                                {16, std::span<const uint8_t>(dacl)}}) {
        if (piece.empty())
            continue;
        put(out, field, out.size(), 4);
        out.insert(out.end(), piece.begin(), piece.end());
    }
    return out;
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
std::vector<uint8_t> new_directory_security_descriptor(S text, std::span<const uint8_t> parent) {
    // A missing directory whose declaration relies on inheritance (spool\V4Dirs:
    // "D:AI(...)"; Sense's Task folder: "D:P(...)S:(...)" without owner) is created
    // with what its parent propagates. TrustedInstaller creates it as SYSTEM, so an
    // undeclared owner and group are SY (the reference Sense Cache folder).
    need(parent.size() >= 20 && parent[0] == 1 && (parent[3] & 0x80), "invalid parent directory descriptor");
    B dacl = inherited_for_directory(sd_piece(parent, 16)), sacl = inherited_for_directory(sd_piece(parent, 12));
    B owner = sid("SY"), group = sid("SY");
    const bool audit = sacl[4] || sacl[5];
    uint16_t control = 0x8000 | 0x0004 | 0x0400 | (audit ? 0x0810 : 0);
    B synth(20);
    synth[0] = 1;
    for (auto [field, piece] : {std::pair{4, &owner}, {8, &group}, {12, &sacl}, {16, &dacl}}) {
        if (field == 12 && !audit)
            continue;
        put(synth, field, synth.size(), 4);
        synth.insert(synth.end(), piece->begin(), piece->end());
    }
    put(synth, 2, control, 2);
    return descriptor(text, false, synth, false, true, true);
}
std::vector<uint8_t> service_security_descriptor(S text, std::span<const uint8_t> previous) {
    return descriptor(text, false, previous, true);
}
std::vector<uint8_t> registry_security_descriptor(S text, std::span<const uint8_t> inherited,
                                                  std::span<const uint8_t> new_key_parent, bool split_generic) {
    return descriptor(text, true, inherited, false, false, false, new_key_parent, split_generic);
}
bool matches_protected_registry_dacl(S sddl, std::span<const uint8_t> actual) {
    if (!sddl.starts_with("D:P(") || sddl.find(':', 2) != sddl.npos || actual.size() < 20 ||
        actual[0] != 1 || !(actual[2] & 4) || (actual[3] & 0x90) != 0x90)
        return false;
    uint16_t flags = 0;
    auto expected = acl(sddl.substr(2), false, flags, true, false, false);
    if ((flags & 0x1000) && std::ranges::equal(sd_piece(actual, 16), expected))
        return true;
    // The 28000 install.wim keeps each generic container ACE whole, mapped to
    // concrete rights with its inheritance flags (SoftwareProtectionPlatform:
    // (A;CI;GA;;;TI) is stored as (A;CI;KA;;;TI), not split into KA plus CIIO GA).
    uint16_t whole_flags = 0;
    auto whole = acl("AI" + std::string(sddl.substr(3)), false, whole_flags, true, false, false);
    return std::ranges::equal(sd_piece(actual, 16), whole);
}
bool matches_unprotected_registry_dacl(S sddl, std::span<const uint8_t> actual) {
    // An offline, unprotected declaration (mpssvc's "D:AI(...)" on the
    // FirewallPolicy keys): the existing key holds the declared ACEs first,
    // split like a protected container's (concrete rights, then the generic
    // inherit-only half), followed only by ACEs inherited from its parent.
    const auto open = sddl.find('(');
    if (!(sddl.starts_with("D:AI(") || sddl.starts_with("D:(")) || sddl.find(':', 2) != sddl.npos ||
        actual.size() < 20 || actual[0] != 1 || !(actual[2] & 4) || (actual[3] & 0x90) != 0x80)
        return false;
    auto list = sd_piece(actual, 16);
    // 26100 stores the declared ACEs split. The 28000 install.wim stores them
    // as one concrete-rights ACE each, keeping OI|CI (FirewallPolicy:
    // (A;OICI;0x3003f;;;mpssvc) for SDGRGWGXWP).
    for (const char *mode : {"PAI", "AI"}) {
        uint16_t flags = 0;
        const std::string declared = mode + std::string(sddl.substr(open));
        auto expected = acl(declared, false, flags, true, false, false);
        if (list.size() < 8 || expected.size() < 8 || list.size() < expected.size() ||
            !std::equal(expected.begin() + 8, expected.end(), list.begin() + 8))
            continue;
        bool inherited = true;
        for (size_t pos = expected.size(); pos < list.size();) {
            size_t len = list.size() - pos < 8 ? 0 : list[pos + 2] | (size_t(list[pos + 3]) << 8);
            if (len < 8 || len > list.size() - pos || !(list[pos + 1] & 0x10)) {
                inherited = false;
                break;
            }
            pos += len;
        }
        if (inherited)
            return true;
    }
    return false;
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
bool staged_file_security(std::span<const uint8_t> stored, std::span<const uint8_t> declared) {
    // SE_SACL_PRESENT; the other two SACL bits are SE_SACL_AUTO_INHERITED and _PROTECTED.
    if (stored.size() < 20 || declared.size() < 20 || stored[0] != 1 || declared[0] != 1 ||
        (stored[2] & 0x10) || !(declared[2] & 0x10) || !sd_piece(stored, 12).empty() ||
        stored[2] != (declared[2] & ~0x10) || (stored[3] & ~0x28) != (declared[3] & ~0x28))
        return false;
    for (int f : {4, 8, 16})
        if (!std::ranges::equal(sd_piece(stored, f), sd_piece(declared, f)))
            return false;
    return true;
}
bool stored_directory_security(std::span<const uint8_t> written, std::span<const uint8_t> stored) {
    const auto &a = written;
    const auto &b = stored;
    if (a.size() < 20 || b.size() < 20 || a[0] != 1 || b[0] != 1)
        return false;
    // The *_AUTO_INHERIT_REQ bits (0x0100, 0x0200) only request propagation
    // and are never stored, so they are not compared. An empty SACL ("S:AIAR",
    // "S:PAI") is not stored either: the base spool directory has none.
    auto sacl_a = sd_piece(a, 12), sacl_b = sd_piece(b, 12);
    auto empty_acl = [](std::span<const uint8_t> acl) { return acl.size() >= 8 && !acl[4] && !acl[5]; };
    uint16_t control_a = a[2] | (a[3] << 8), control_b = b[2] | (b[3] << 8);
    control_a &= ~0x0300;
    control_b &= ~0x0300;
    if (empty_acl(sacl_a) && sacl_b.empty()) {
        control_a &= ~(0x0010 | 0x0800 | 0x2000);
        sacl_a = {};
    }
    if (control_a != control_b)
        return false;
    for (int f : {4, 8})
        if (!std::ranges::equal(sd_piece(a, f), sd_piece(b, f)))
            return false;
    if (!std::ranges::equal(sacl_a, sacl_b))
        return false;
    auto da = sd_piece(a, 16), db = sd_piece(b, 16);
    if (std::ranges::equal(da, db))
        return true;
    // An unprotected DACL inherits from its parent: the stored list is the
    // written ACEs followed by inherited (ID) ACEs that NTFS appends.
    const bool is_protected = a[3] & 0x10;
    if (is_protected || da.size() < 8 || db.size() < 8 || da[0] != db[0])
        return false;
    auto aces = [](std::span<const uint8_t> acl) {
        std::vector<std::span<const uint8_t>> out;
        const unsigned count = acl[4] | (unsigned(acl[5]) << 8);
        size_t pos = 8;
        for (unsigned i = 0; i < count; ++i) {
            if (acl.size() - pos < 4)
                return std::vector<std::span<const uint8_t>>{};
            const size_t size = acl[pos + 2] | (size_t(acl[pos + 3]) << 8);
            if (size < 4 || size > acl.size() - pos)
                return std::vector<std::span<const uint8_t>>{};
            out.push_back(acl.subspan(pos, size));
            pos += size;
        }
        return out;
    };
    auto written_aces = aces(da), stored_aces = aces(db);
    if (written_aces.empty() || stored_aces.size() < written_aces.size())
        return false;
    for (size_t i = 0; i < stored_aces.size(); ++i) {
        if (i < written_aces.size()) {
            if (!std::ranges::equal(written_aces[i], stored_aces[i]))
                return false;
        } else if (!(stored_aces[i][1] & 0x10)) // INHERITED_ACE
            return false;
    }
    return true;
}
bool matches_existing_local_admin_dacl(S text, std::span<const uint8_t> actual) {
    std::string normalized; // owns text when the flags are stripped
    // Inheritance flags before the ACEs (EapHost 9278: "D:ARAI("). AR is a
    // request that is never stored; AI must be set on the key (0x400).
    if (text.starts_with("D:") && text.size() > 2 && text[2] != '(' && text[2] != 'P') {
        const auto open = text.find('(');
        if (open == S::npos)
            return false;
        const auto flags = text.substr(2, open - 2);
        if (flags != "AI" && flags != "ARAI" && flags != "AIAR")
            return false;
        if (actual.size() < 4 || !(actual[3] & 0x04))
            return false;
        normalized = "D:" + std::string(text.substr(open));
        text = normalized;
    }
    // A generalized install image can have an empty SAM/LSA domain and still
    // retain the original machine-relative Administrator trustee in its DACL.
    // Verify the already-resolved explicit ACEs. Never construct a new grant
    // from this SID, nor discard inherited ACEs on the target key.
    auto alias = text.find(";;;LA)");
    // A protected declaration (SimAuth's REGKEY_IDENTITIES_SDDL "D:P(...)") is
    // stored as declared, split like any protected container.
    const bool protect = text.starts_with("D:P(");
    if (!(text.starts_with("D:(") || protect) || text.find(':', 2) != S::npos || alias == S::npos ||
        text.find(";;;LA)", alias + 6) != S::npos || actual.size() < 20 || actual[0] != 1 ||
        !(actual[2] & 4) || !(actual[3] & 0x80) || bool(actual[3] & 0x10) != protect)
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
                    // The split halves of one grant name it twice (ESCPOS2).
                    auto sid = "S-1-5-21-" + std::to_string(word(12)) + "-" + std::to_string(word(16)) + "-" +
                               std::to_string(word(20)) + "-500";
                    if (!trustee.empty() && trustee != sid)
                        return false;
                    trustee = std::move(sid);
                }
            }
        }
        pos += len;
    }
    if (pos != bytes.size() || trustee.empty())
        return false;
    std::string resolved(text);
    resolved.replace(alias + 3, 2, trustee);
    if (protect) {
        // A creator-owner grant on a container is stored as an effective copy
        // for the key's owner plus the inherit-only CO half (SimAuth: SY owns
        // EAPSIMMethods\*\Identities): "(A;OICI;KA;;;CO)" becomes
        // "(A;;KA;;;<owner>)(A;OICIIO;KA;;;CO)".
        auto owner = sd_piece(actual, 4);
        if (owner.size() < 8 || owner[0] != 1 || owner.size() != 8 + 4u * owner[1])
            return false;
        uint64_t authority = 0;
        for (int i = 2; i < 8; i++)
            authority = authority << 8 | owner[i];
        std::string owner_sid = "S-1-" + std::to_string(authority);
        for (unsigned i = 0; i < owner[1]; i++)
            owner_sid += "-" + std::to_string(owner[8 + 4 * i] | uint32_t(owner[9 + 4 * i]) << 8 |
                                              uint32_t(owner[10 + 4 * i]) << 16 |
                                              uint32_t(owner[11 + 4 * i]) << 24);
        for (size_t at = 0; (at = resolved.find("(A;OICI;", at)) != S::npos;) {
            auto end = resolved.find(')', at);
            if (end == S::npos)
                return false;
            auto ace = resolved.substr(at + 1, end - at - 1); // A;OICI;KA;;;CO
            if (!ace.ends_with(";;;CO")) {
                at = end;
                continue;
            }
            auto rights = ace.substr(7, ace.size() - 7 - 5);
            if (rights.empty() || rights.starts_with("G") || rights.find(';') != S::npos)
                return false; // generic rights would be mapped; not modelled here
            auto split = "(A;;" + rights + ";;;" + owner_sid + ")(A;OICIIO;" + rights + ";;;CO)";
            resolved.replace(at, end - at + 1, split);
            at += split.size();
        }
        return matches_protected_registry_dacl(resolved, actual);
    }
    uint16_t ctl = 0;
    auto declared = acl(S(resolved).substr(2), false, ctl, true, false, false);
    if (ctl == 4 && explicit_count == (declared[4] | (unsigned(declared[5]) << 8)) &&
        declared.size() <= bytes.size() && std::equal(declared.begin() + 8, declared.end(), bytes.begin() + 8))
        return true;
    // Generic container rights are stored split, as for the other unprotected
    // offline declarations (POSPrinter\ESCPOS2 "D:AI(A;CI;GA;;;LS)(A;CI;GA;;;LA)":
    // KA for the key, then the inherit-only GA half of each).
    uint16_t split_ctl = 0;
    auto split = acl("PAI" + resolved.substr(resolved.find('(')), false, split_ctl, true, false, false);
    return explicit_count == (split[4] | (unsigned(split[5]) << 8)) && split.size() <= bytes.size() &&
           std::equal(split.begin() + 8, split.end(), bytes.begin() + 8);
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
std::string account_domain_in(std::span<const uint8_t> sd) {
    // S-1-5-21-a-b-c-<500|501>: revision 1, five subauthorities, NT authority.
    static const uint8_t head[] = {1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0};
    std::string found;
    for (size_t i = 0; i + 28 <= sd.size(); ++i) {
        if (!std::equal(std::begin(head), std::end(head), sd.begin() + i))
            continue;
        auto u32 = [&](size_t at) {
            return uint32_t(sd[at]) | uint32_t(sd[at + 1]) << 8 | uint32_t(sd[at + 2]) << 16 |
                   uint32_t(sd[at + 3]) << 24;
        };
        const auto rid = u32(i + 24);
        if (rid != 500 && rid != 501)
            continue;
        auto domain = "S-1-5-21-" + std::to_string(u32(i + 12)) + "-" + std::to_string(u32(i + 16)) + "-" +
                      std::to_string(u32(i + 20));
        if (!found.empty() && found != domain)
            throw std::runtime_error("descriptor names two account domains");
        found = domain;
    }
    return found;
}
AccountDomainScope::AccountDomainScope(std::string domain) : previous_(std::move(account_domain)) {
    account_domain = std::move(domain);
}
AccountDomainScope::~AccountDomainScope() { account_domain = std::move(previous_); }
std::vector<uint8_t> inherited_security_descriptor(std::span<const uint8_t> parent, bool directory,
                                                  std::string_view owner_sid) {
    need(parent.size() >= 20 && parent[0] == 1 && (parent[3] & 0x80), "invalid parent descriptor");
    // A driver store package as offline DISM creates it: owned by BA, with only
    // what the parent propagates (DACL auto-inherited). DISM's group is the
    // servicing host's own domain users group; SY stands in for it.
    B owner = sid(S(owner_sid)), group = sid("SY");
    B dacl = directory ? inherited_for_directory(sd_piece(parent, 16))
                       : inherited_for_file(sd_piece(parent, 16), owner, group);
    B out(20);
    out[0] = 1;
    put(out, 2, 0x8404, 2);
    put(out, 16, out.size(), 4);
    out.insert(out.end(), dacl.begin(), dacl.end());
    put(out, 4, out.size(), 4);
    out.insert(out.end(), owner.begin(), owner.end());
    put(out, 8, out.size(), 4);
    out.insert(out.end(), group.begin(), group.end());
    return out;
}
int wt_inherited_security(const void *parent, size_t size, int directory, void *out, size_t limit) {
    try {
        const auto d = inherited_security_descriptor({static_cast<const uint8_t *>(parent), size}, directory, "SY");
        if (d.size() > limit)
            return -1;
        std::copy(d.begin(), d.end(), static_cast<uint8_t *>(out));
        return int(d.size());
    } catch (const std::exception &) {
        return -1; // the caller, in C, reports the directory
    }
}
std::vector<uint8_t> device_security_descriptor(std::string_view text) {
    // A device's DEVPKEY_Device_Security as PnP stores it from an INF's
    // "HKR,,Security" SDDL: a DACL only, generic rights kept as written
    // (qcRng8750 "D:P(A;;GA;;;BA)(A;;GA;;;SY)" is control 0x9004, GA ACEs).
    static const std::map<S, uint32_t> aceflags = {{"OI", 1},  {"CI", 2},  {"NP", 4},  {"IO", 8},
                                                   {"ID", 16}, {"SA", 64}, {"FA", 128}};
    need(text.starts_with("D:"), "device security must be a DACL");
    S s = text.substr(2);
    uint16_t control = 0x8004;
    while (!s.empty() && s[0] != '(') {
        if (s.starts_with("P")) {
            control |= 0x1000;
            s.remove_prefix(1);
        } else if (s.starts_with("AI")) {
            control |= 0x0400;
            s.remove_prefix(2);
        } else if (s.starts_with("AR")) {
            control |= 0x0100;
            s.remove_prefix(2);
        } else
            throw std::runtime_error("unsupported device DACL flags");
    }
    B acl(8);
    acl[0] = 2;
    unsigned count = 0;
    while (!s.empty()) {
        need(s[0] == '(', "invalid device DACL");
        auto close = s.find(')');
        need(close != S::npos, "unterminated device ACE");
        S ace = s.substr(1, close - 1);
        s.remove_prefix(close + 1);
        std::vector<S> f;
        size_t pos = 0;
        while (true) {
            auto semi = ace.find(';', pos);
            f.push_back(ace.substr(pos, semi == S::npos ? S::npos : semi - pos));
            if (semi == S::npos)
                break;
            pos = semi + 1;
        }
        need(f.size() == 6 && f[3].empty() && f[4].empty() && (f[0] == "A" || f[0] == "D"),
             "unsupported device ACE");
        auto who = sid(f[5]);
        append(acl, f[0] == "A" ? 0 : 1, 1);
        append(acl, values(f[1], aceflags), 1);
        append(acl, 8 + who.size(), 2);
        append(acl, rights(f[2], false, false, true), 4);
        acl.insert(acl.end(), who.begin(), who.end());
        ++count;
    }
    need(acl.size() <= 65535, "excessive device DACL");
    put(acl, 2, acl.size(), 2);
    put(acl, 4, count, 2);
    B out(20);
    out[0] = 1;
    put(out, 2, control, 2);
    put(out, 16, 20, 4);
    out.insert(out.end(), acl.begin(), acl.end());
    return out;
}
