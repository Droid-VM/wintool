#include "pe_version.hpp"
#include "hive_edit.hpp"
#include <array>
#include <algorithm>
#include <cstdio>
#include <set>
#include <limits>
#include <stdexcept>
#include <vector>
namespace {
using View = std::span<const uint8_t>;
using S = std::string;
void need_at(bool ok, int line) {
    if (!ok)
        throw std::runtime_error("invalid PE resource (check " + std::to_string(line) + ")");
}
#define need(ok) need_at((ok), __LINE__)
View slice(View a, size_t pos, size_t n) {
    need(pos <= a.size() && n <= a.size() - pos);
    return a.subspan(pos, n);
}
uint32_t word(View a, size_t pos) {
    auto b = slice(a, pos, 2);
    return b[0] | (uint32_t(b[1]) << 8);
}
uint32_t dword(View a, size_t pos) {
    return word(a, pos) | (word(a, pos + 2) << 16);
}
size_t align4(size_t n) {
    return (n + 3) & ~size_t(3);
}
S ascii(View bytes) {
    S s;
    need(bytes.size() % 2 == 0);
    for (size_t i = 0; i < bytes.size(); i += 2) {
        auto c = word(bytes, i);
        if (!c) {
            need(i + 2 == bytes.size());
            break;
        }
        need(c >= 32 && c < 127);
        s += char(c);
    }
    return s;
}
struct Block {
    S key;
    View val, children;
    uint32_t type;
    size_t length;
};
Block block(View raw) {
    auto len = word(raw, 0), vn = word(raw, 2), type = word(raw, 4);
    need(len >= 8 && type <= 1);
    auto a = slice(raw, 0, len);
    size_t end = 6;
    while (word(a, end))
        end += 2;
    auto key = ascii(slice(a, 6, end + 2 - 6));
    auto off = align4(end + 2);
    size_t size = vn * (type ? 2 : 1);
    if (!size && off > len)
        off = len;
    auto val = slice(a, off, size);
    auto child = align4(off + size);
    return {key, val, child < len ? a.subspan(child) : View{}, type, len};
}
template <class F> void walk(View stream, F f) {
    for (size_t n = 0; !stream.empty(); ++n) {
        need(n < 4096);
        auto b = block(stream);
        f(b);
        auto skip = align4(b.length);
        if (skip >= stream.size())
            break;
        stream = stream.subspan(skip);
    }
}
template <class Select, class Visit>
void visit_resources(View file, Select select, Visit visit, bool required = true) {
    need(word(file, 0) == 0x5a4d);
    size_t pe = dword(file, 0x3c);
    need(dword(file, pe) == 0x4550);
    auto count = word(file, pe + 6), opt_size = word(file, pe + 20);
    auto opt = slice(file, pe + 24, opt_size);
    bool wide = word(opt, 0) == 0x20b;
    need(wide || word(opt, 0) == 0x10b);
    auto data = wide ? 112U : 96U;
    need(dword(opt, data - 4) >= 3);
    auto rva = dword(opt, data + 16), rs = dword(opt, data + 20);
    need(count && count <= 96 && rs >= 16 && rs <= 16U << 20);
    auto sections = slice(file, pe + 24 + opt_size, 40 * count);
    auto at = [&](uint32_t addr, uint32_t bytes) {
        for (size_t pos = 0; pos < sections.size(); pos += 40) {
            auto base = dword(sections, pos + 12), size = dword(sections, pos + 16);
            if (addr >= base && addr - base <= size && bytes <= size - (addr - base))
                return slice(file, size_t(dword(sections, pos + 20)) + (addr - base), bytes);
        }
        throw std::runtime_error("resource outside PE sections");
    };
    auto tree = at(rva, rs);
    auto entries = [&](size_t off) {
        auto n = word(tree, off + 12) + word(tree, off + 14);
        need(n && n <= 8192);
        return slice(tree, off + 16, n * 8);
    };
    auto roots = entries(0);
    unsigned found = 0;
    for (size_t i = 0; i < roots.size(); i += 8) {
        if (!select(tree, dword(roots, i)))
            continue;
        need(++found == 1);
        auto dir = dword(roots, i + 4);
        need(dir >> 31);
        auto ids = entries(dir & 0x7fffffff);
        for (size_t k = 0; k < ids.size(); k += 8) {
            auto langdir = dword(ids, k + 4);
            need(langdir >> 31);
            auto langs = entries(langdir & 0x7fffffff);
            for (size_t j = 0; j < langs.size(); j += 8) {
                auto l = dword(langs, j + 4);
                need(!(l >> 31));
                visit(dword(ids, k), dword(langs, j), at(dword(tree, l), dword(tree, l + 4)));
            }
        }
    }
    need(!required || found == 1);
}
} // namespace
std::string stack_engine_version(View file, const S &expected) {
    S result;
    visit_resources(
        file, [](View, uint32_t type) { return type == 16; },
        [&](uint32_t, uint32_t, View resource) {
            auto vs = block(resource);

            need(vs.key == "VS_VERSION_INFO" && !vs.type && vs.val.size() >= 52 &&
                 dword(vs.val, 0) == 0xfeef04bd);
            auto ms = dword(vs.val, 8), ls = dword(vs.val, 12);
            need(std::to_string(ms >> 16) + "." + std::to_string(ms & 65535) + "." +
                     std::to_string(ls >> 16) + "." + std::to_string(ls & 65535) ==
                 expected);
            walk(vs.children, [&](const Block &info) {
                if (info.key != "StringFileInfo")
                    return;
                walk(info.children, [&](const Block &table) {
                    walk(table.children, [&](const Block &v) {
                        if (v.key != "FileVersion")
                            return;
                        need(v.type == 1 && v.val.size() <= 256 && v.val.size() >= 4 &&
                             !word(v.val, v.val.size() - 2));
                        auto stamp = ascii(v.val);
                        need(stamp.starts_with(expected + " (") && stamp.ends_with(")") &&
                             stamp.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
                                                     "klmnopqrstuvwxyz. ()-_") == S::npos &&
                             (result.empty() || result == stamp));
                        result = stamp;
                    });
                });
            });
        });
    need(!result.empty());
    return result;
}

static void check_event_texts(View file, uint32_t lcid, const std::map<uint32_t, S> &texts,
                              bool match_text) {
    need(lcid && lcid <= 65535 && !texts.empty() && texts.size() <= 256);
    std::set<uint32_t> found;
    visit_resources(
        file, [](View, uint32_t type) { return type == 11; },
        [&](uint32_t id, uint32_t lang, View table) {
            if (id != 1 || lang != lcid)
                return;
            auto count = dword(table, 0);
            need(count && count <= 4096);
            auto blocks = slice(table, 4, count * 12);
            for (size_t i = 0; i < blocks.size(); i += 12) {
                auto low = dword(blocks, i), high = dword(blocks, i + 4);
                size_t pos = dword(blocks, i + 8);
                need(low <= high && pos >= 4 + blocks.size() && pos < table.size());
                auto wanted = texts.lower_bound(low);
                if (wanted == texts.end() || wanted->first > high)
                    continue;
                for (uint32_t msg = low;; msg++) {
                    auto length = word(table, pos);
                    need(length >= 4 && !(length % 4));
                    auto raw = slice(table, pos, length);
                    pos += length;
                    if (msg == wanted->first) {
                        auto body = raw.subspan(4);
                        need(word(raw, 2) == 1 && body.size() >= 4 && !(body.size() % 2) &&
                             word(body, 0) && !word(body, body.size() - 2) && found.insert(msg).second);
                        if (match_text) {
                            auto expected = reg_utf16(wanted->second + "\r\n");
                            need(body.size() >= expected.size() && body.size() - expected.size() < 4 &&
                                 std::ranges::equal(body.first(expected.size()), expected) &&
                                 std::ranges::all_of(body.subspan(expected.size()),
                                                     [](uint8_t v) { return !v; }));
                        } else {
                            if (!word(body, body.size() - 4))
                                body = body.first(body.size() - 2);
                            (void)reg_text({1, {body.begin(), body.end()}});
                        }
                        if (++wanted == texts.end() || wanted->first > high)
                            break;
                    }
                    if (msg == high)
                        break;
                }
            }
        });
    need(found.size() == texts.size());
}
void verify_event_texts(View file, uint32_t lcid, const std::map<uint32_t, S> &texts) {
    check_event_texts(file, lcid, texts, true);
}
void verify_event_ids(View file, uint32_t lcid, const std::set<uint32_t> &ids) {
    std::map<uint32_t, S> keys;
    for (auto id : ids)
        keys.emplace(id, "");
    check_event_texts(file, lcid, keys, false);
}
static void verify_native_arm64_image(View file, bool dll) {
    need(word(file, 0) == 0x5a4d);
    const size_t nt = dword(file, 60);
    const auto machine = word(file, nt + 4);
    const bool amd64 = machine == 0x8664;        // an x64 image's own programs
    const bool pe32 = !dll && machine == 0x14c;  // AnyCPU managed executable (21H2 tzsync.exe)
    need(dword(file, nt) == 0x4550 && (machine == 0xaa64 || amd64 || pe32) && word(file, nt + 6) &&
         word(file, nt + 6) <= 96 && (word(file, nt + 22) & 0x2002) == (dll ? 0x2002 : 0x0002));
    auto opt = slice(file, nt + 24, word(file, nt + 20));
    const size_t dd_off = pe32 ? 96 : 112;
    auto count = dword(opt, dd_off - 4);
    need(word(opt, 0) == (pe32 ? 0x10bU : 0x20bU) && opt.size() >= dd_off && count <= (opt.size() - dd_off) / 8);
    // A task program may be a managed ARM64 or AnyCPU executable (tzsync.exe).
    need(!dll || count <= 14 || (!dword(opt, dd_off + 14 * 8) && !dword(opt, dd_off + 14 * 8 + 4)));
    // A managed executable starts through its CLR header (PE32+ has ep=0; PE32 AnyCPU has _CorExeMain stub).
    const bool managed = count > 14 && dword(opt, dd_off + 14 * 8) && dword(opt, dd_off + 14 * 8 + 4);
    need(!pe32 || managed);
    if (!dll && managed)
        need((pe32 || !dword(opt, 16)) && (word(opt, 68) == 2 || word(opt, 68) == 3));
    else if (!dll) {
        const auto entry = dword(opt, 16);
        const auto sections = slice(file, nt + 24 + opt.size(), 40 * word(file, nt + 6));
        need(entry && (amd64 || !(entry % 4)) && (word(opt, 68) == 2 || word(opt, 68) == 3));
        unsigned matches = 0;
        for (size_t i = 0; i < sections.size(); i += 40) {
            auto addr = dword(sections, i + 12), size = dword(sections, i + 16);
            if (entry < addr || entry - addr >= dword(sections, i + 8) || entry - addr >= size)
                continue;
            (void)slice(file, dword(sections, i + 20), size);
            need((dword(sections, i + 36) & 0x20000020) == 0x20000020);
            ++matches;
        }
        need(matches == 1);
    }
}
void verify_native_arm64_dll(View file) {
    verify_native_arm64_image(file, true);
}
void verify_native_arm64_executable(View file) {
    verify_native_arm64_image(file, false);
}
void verify_setup_exports(View file, const std::set<S> &wanted, bool wow_x86) {
    need(!wanted.empty() && wanted.size() <= 128 && word(file, 0) == 0x5a4d);
    size_t nt = dword(file, 60);
    // A native module is ARM64 or AMD64 (cmcleanup.dll, CmCleanup's handler on x64).
    // WOW modules on ARM64 can be x86 (0x14c) or ARM32 Thumb-2 (0x1c4, e.g. 21H2 mssrch.dll).
    need(dword(file, nt) == 0x4550 &&
         (wow_x86 ? (word(file, nt + 4) == 0x14cU || word(file, nt + 4) == 0x1c4U)
                  : (word(file, nt + 4) == 0xaa64U || word(file, nt + 4) == 0x8664U)));
    auto count = word(file, nt + 6), opt_size = word(file, nt + 20);
    need(count && count <= 96);
    auto opt = slice(file, nt + 24, opt_size);
    const size_t directories = wow_x86 ? 96 : 112;
    need(word(opt, 0) == (wow_x86 ? 0x10bU : 0x20bU) && dword(opt, directories - 4) >= 1);
    auto start = dword(opt, directories), size = dword(opt, directories + 4);
    need(start && size >= 40 && size <= 16U << 20);
    auto sections = slice(file, nt + 24 + opt_size, 40 * count);
    auto at = [&](uint32_t rva, bool executable = false) {
        for (size_t i = 0; i < sections.size(); i += 40) {
            auto base = dword(sections, i + 12), raw = dword(sections, i + 16);
            if (rva >= base && rva - base < raw) {
                need(!executable || (dword(sections, i + 36) & 0x20000000u));
                return slice(file, size_t(dword(sections, i + 20)) + (rva - base), raw - (rva - base));
            }
        }
        throw std::runtime_error("setup export RVA outside PE sections");
    };
    auto dir = slice(at(start), 0, size);
    auto functions = dword(dir, 20), names = dword(dir, 24);
    need(functions && functions <= 65536 && names && names <= 65536);
    auto func = slice(at(dword(dir, 28)), 0, 4 * functions),
         table = slice(at(dword(dir, 32)), 0, 4 * names), ord = slice(at(dword(dir, 36)), 0, 2 * names);
    auto export_name = [&](size_t i) {
        auto name = at(dword(table, 4 * i));
        name = name.first(std::min<size_t>(name.size(), 4096));
        auto end = std::find(name.begin(), name.end(), 0);
        need(end != name.end());
        return S(name.begin(), end);
    };
    std::set<S> exact;
    for (size_t i = 0; i < names; i++)
        exact.insert(export_name(i));
    std::set<S> found;
    for (size_t i = 0; i < names; i++) {
        S label = export_name(i);
        // rundll32 calls the Unicode entry point NameW for "dll,Name" when
        // there is no plain Name export (mpssvc's "cmifw.dll,unattend" runs
        // unattendW; SensorsApi.dll exports both spellings).
        if (!wanted.contains(label) && label.ends_with('W') && wanted.contains(label.substr(0, label.size() - 1)) &&
            !exact.contains(label.substr(0, label.size() - 1)))
            label.pop_back();
        if (!wanted.contains(label))
            continue;
        auto index = word(ord, 2 * i);
        need(index < functions && found.insert(label).second);
        auto addr = dword(func, 4 * index);
        need(addr && !(addr >= start && addr - start < size));
        (void)at(addr, true);
    }
    if (found != wanted) {
        S missing;
        for (const auto &w : wanted)
            if (!found.contains(w))
                missing += (missing.empty() ? "" : ", ") + w;
        throw std::runtime_error("setup export not found: " + missing);
    }
}
void verify_perf_strings(View file, uint32_t lcid, const std::map<uint32_t, S> &texts,
                         bool compare_text) {
    need(lcid && lcid <= 65535 && !texts.empty() && texts.size() <= 32768);
    std::set<uint32_t> found;
    visit_resources(
        file, [](View, uint32_t type) { return type == 6; },
        [&](uint32_t block, uint32_t lang, View data) {
            if (lang != lcid || !block || block > 4096)
                return;
            size_t pos = 0;
            for (unsigned slot = 0; slot < 16; slot++) {
                auto units = word(data, pos);
                pos += 2;
                auto value = slice(data, pos, 2 * units);
                pos += value.size();
                auto id = (block - 1) * 16 + slot;
                auto want = texts.find(id);
                if (want == texts.end())
                    continue;
                need(units && found.insert(id).second);
                std::vector<uint8_t> raw(value.begin(), value.end());
                raw.resize(raw.size() + 2);
                auto decoded = reg_text({1, std::move(raw)});
                need(!decoded.empty());
                if (compare_text)
                    need(decoded == want->second);
            }
            need(pos == data.size() ||
                 (data.size() - pos <= 3 &&
                  std::ranges::all_of(data.subspan(pos), [](uint8_t v) { return !v; })));
        });
    need(found.size() == texts.size());
}
static bool resource_named(View tree, uint32_t id, std::string_view wanted) {
    if (!(id >> 31))
        return false;
    size_t pos = id & 0x7fffffff;
    auto len = word(tree, pos);
    if (len != wanted.size())
        return false;
    auto chars = slice(tree, pos + 2, 2 * len);
    for (size_t i = 0; i < len; i++)
        if (word(chars, 2 * i) != wanted[i])
            return false;
    return true;
}
static bool event_resource_name(View tree, uint32_t id) {
    return resource_named(tree, id, "WEVT_TEMPLATE");
}
S pe_brand_name(View file, uint32_t product) {
    // Rows of 18 bytes: the product, then the numbers of its strings and pictures. The fourth
    // string is the name that does not depend on the language.
    constexpr size_t row = 18, name_at = 10;
    uint32_t wanted = 0;
    visit_resources(
        file, [](View tree, uint32_t type) { return resource_named(tree, type, "BRANDING_REQUIRED_RESOURCEID_MAP"); },
        [&](uint32_t, uint32_t, View map) {
            if (map.size() % row)
                return;
            for (size_t at = 0; at < map.size(); at += row)
                if (dword(map, at) == product)
                    wanted = word(map, at + name_at);
        },
        false);
    S name;
    if (!wanted)
        return name;
    // Those names: a number and a string ended by a zero, one after the other.
    visit_resources(
        file, [](View, uint32_t type) { return type == 10; },
        [&](uint32_t id, uint32_t, View list) {
            if (id != 1)
                return;
            for (size_t at = 0; at + 4 <= list.size() && word(list, at);) {
                const auto number = word(list, at);
                S text;
                for (at += 2; at + 2 <= list.size(); at += 2) {
                    const auto c = word(list, at);
                    if (!c)
                        break;
                    text += c < 127 && c >= 32 ? char(c) : '?';
                }
                at += 2;
                if (number == wanted && text.find('?') == S::npos)
                    name = text;
            }
        },
        false);
    return name;
}
bool has_string_table(View file) {
    bool found = false;
    visit_resources(file, [](View, uint32_t type) { return type == 6; }, [&](uint32_t, uint32_t, View) { found = true; },
                    false);
    return found;
}
bool has_event_template(View file) {
    bool found = false;
    visit_resources(file, event_resource_name, [&](uint32_t, uint32_t, View) { found = true; }, false);
    return found;
}
static S event_guid(const uint8_t *g) {
    char name[40]{};
    std::snprintf(name, sizeof name,
                  "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}", g[3], g[2],
                  g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14],
                  g[15]);
    return name;
}

EventTemplateIndex event_template_index(View file) {
    EventTemplateIndex result;
    visit_resources(file, event_resource_name, [&](uint32_t id, uint32_t lang, View raw) {
        need(id && id <= UINT16_MAX && lang <= UINT16_MAX && result.size() < 1024 &&
             dword(raw, 0) == 0x4d495243 && word(raw, 8) == 5 && word(raw, 10) == 1);
        auto r = slice(raw, 0, dword(raw, 4));
        auto n = dword(r, 12);
        need(n && n <= 1024);
        auto table = slice(r, 16, 20 * n);
        auto [it, added] = result.try_emplace(std::make_pair(id, lang));
        need(added);
        for (size_t i = 0; i < table.size(); i += 20) {
            auto start = dword(table, i + 16);
            need(start >= 16 + table.size() && dword(r, start) == 0x54564557);
            auto sec = slice(r, start, dword(r, start + 4));
            auto blocks = dword(sec, 12);
            need(blocks <= 128);
            (void)slice(sec, 20, 8 * blocks);
            need(it->second.insert(event_guid(table.data() + i)).second);
        }
    });
    need(!result.empty());
    return result;
}
static std::map<std::string, CompiledChannel>
event_channels(View file, const S &guid, bool require_message, const std::set<S> &sites,
               EventMessageBindings *bindings, bool allow_empty) {
    std::map<S, CompiledChannel> result;
    std::map<uint32_t, uint32_t> messages;
    bool seen = false;
    visit_resources(file, event_resource_name, [&](uint32_t id, uint32_t lang, View bytes) {
        if (id != 1)
            return;
        need(dword(bytes, 0) == 0x4d495243 && word(bytes, 8) == 5 && word(bytes, 10) == 1);
        const auto file_size = dword(bytes, 4);
        auto r = slice(bytes, 0, file_size);
        uint32_t count = dword(r, 12);
        need(count && count <= 1024);
        auto entries = slice(r, 16, 20 * count);
        bool matched = false;
        for (size_t i = 0; i < entries.size(); i += 20) {
            auto name=event_guid(entries.data()+i);
            if (guid != name)
                continue;
            need(!matched);
            matched = true;
            size_t base = dword(entries, i + 16);
            need(base >= 16 + entries.size() && dword(r, base) == 0x54564557);
            auto section = slice(r, base, dword(r, base + 4));
            std::map<S, uint32_t> links;
            if (sites.contains(""))
                links.emplace("", dword(section, 8));
            if (require_message) {
                auto msg = dword(section, 8);
                need(lang <= UINT16_MAX && msg && msg != UINT32_MAX &&
                     messages.emplace(lang, msg).second);
            }
            auto num = dword(section, 12);
            need(num <= 128);
            auto table = slice(section, 20, 8 * num);
            std::map<S, CompiledChannel> channels;
            std::set<uint32_t> numbers;
            bool have = false;
            for (size_t k = 0; k < table.size(); k += 8) {
                size_t offset = dword(table, k);
                need(offset >= base && offset + 8 <= base + section.size());
                if (dword(r, offset) != 0x4e414843)
                    continue;
                need(!have);
                have = true;
                auto sub = slice(section, offset - base, dword(r, offset + 4));
                auto rows = dword(sub, 8);
                need(rows && rows <= 256);
                auto rr = slice(sub, 12, 16 * rows);
                for (size_t n = 0; n < rr.size(); n += 16) {
                    auto flags = dword(rr, n), str = dword(rr, n + 4), index = dword(rr, n + 8);
                    need(flags <= 1 && index <= 255 && numbers.insert(index).second &&
                         str >= offset + 12 + rr.size() && str < offset + sub.size());
                    size_t len = dword(r, str);
                    need(len >= 6 && len <= 1024 && !(len % 2));
                    auto label = slice(sub, str + 4 - offset, len - 4);
                    S decoded;
                    bool end = false;
                    for (size_t j = 0; j < label.size(); j += 2) {
                        auto u = word(label, j);
                        if (!u) {
                            end = true;
                            continue;
                        }
                        need(!end && u >= 32 && u < 127);
                        decoded += char(u);
                    }
                    need(end && !decoded.empty() &&
                         channels.emplace(decoded, CompiledChannel{index, flags == 1}).second);
                    if (sites.contains(decoded))
                        links.emplace(decoded, dword(rr, n + 12));
                }
            }
            need((have || (allow_empty && channels.empty())) && (!seen || channels == result));
            if (bindings) {
                need(lang <= UINT16_MAX && links.size() == sites.size() && bindings->sites.size() < 256);
                for (const auto &[site, id] : links)
                    need(id && id != UINT32_MAX);
                need(bindings->sites.emplace(lang, std::move(links)).second);
            }
            result = std::move(channels);
            seen = true;
        }
    });
    need(seen);
    if (require_message) {
        std::set<uint32_t> found;
        visit_resources(
            file, [](View, uint32_t type) { return type == 11; },
            [&](uint32_t, uint32_t lang, View table) {
                auto want = messages.find(lang);
                if (want == messages.end())
                    return;
                auto count = dword(table, 0);
                need(count && count <= 4096);
                auto groups = slice(table, 4, 12 * count);
                for (size_t i = 0; i < groups.size(); i += 12) {
                    auto low = dword(groups, i), high = dword(groups, i + 4);
                    size_t pos = dword(groups, i + 8);
                    need(low <= high && pos >= 4 + groups.size() && pos < table.size());
                    if (want->second < low || want->second > high)
                        continue;
                    need(want->second - low < (table.size() - pos) / 4);
                    for (uint32_t n = low;; ++n) {
                        auto length = word(table, pos);
                        need(length >= 4 && !(length % 4));
                        auto entry = slice(table, pos, length);
                        if (n == want->second) {
                            need(word(entry, 2) == 1 && length >= 8 && word(entry, 4) != 0);
                            bool terminated = false;
                            for (size_t j = 6; j + 2 <= entry.size(); j += 2)
                                if (!word(entry, j)) {
                                    terminated = true;
                                    break;
                                }
                            need(terminated && found.insert(lang).second);
                            break;
                        }
                        pos += length;
                    }
                }
            });
        need(!messages.empty() && found.size() == messages.size());
    }
    return result;
}
std::map<std::string, CompiledChannel> pe_event_channels(View file, const S &guid, bool require_message,
                                                         bool allow_empty_channels) {
    return event_channels(file, guid, require_message, {}, nullptr, allow_empty_channels);
}
EventMessageBindings pe_event_message_bindings(View file, const S &guid, const std::set<S> &sites) {
    need(!sites.empty() && sites.size() <= 257);
    EventMessageBindings bindings;
    (void)event_channels(file, guid, false, sites, &bindings, sites == std::set<S>{""});
    std::set<uint32_t> ids;
    for (const auto &[lang, refs] : bindings.sites)
        for (const auto &[name, id] : refs)
            ids.insert(id);
    // Some manifests reference a message ID only in WEVT_TEMPLATE. The text
    // is serviced separately when a satellite exists. Preserve the difference
    // between an embedded string and an external/unmaterialized one.
    visit_resources(
        file, [](View, uint32_t type) { return type == 11; },
        [&](uint32_t name, uint32_t lang, View table) {
            if (name != 1)
                return;
            need(lang <= UINT16_MAX);
            auto count = dword(table, 0);
            need(count && count <= 4096);
            auto blocks = slice(table, 4, 12 * count);
            for (size_t i = 0; i < blocks.size(); i += 12) {
                auto lo = dword(blocks, i), hi = dword(blocks, i + 4);
                size_t pos = dword(blocks, i + 8);
                need(lo <= hi && pos >= 4 + blocks.size() && pos < table.size());
                auto want = ids.lower_bound(lo);
                if (want == ids.end() || *want > hi)
                    continue;
                for (uint32_t id = lo;; id++) {
                    auto len = word(table, pos);
                    need(len >= 4 && !(len % 4));
                    auto record = slice(table, pos, len);
                    pos += len;
                    if (id == *want) {
                        need(len >= 8 && word(record, 2) == 1 && word(record, 4) != 0);
                        bool end = false;
                        for (size_t j = 6; j + 2 <= len; j += 2)
                            if (!word(record, j)) {
                                end = true;
                                break;
                            }
                        need(end && bindings.embedded.size() < 4096 &&
                             bindings.embedded
                                 .emplace(std::make_pair(lang, id),
                                          std::vector<uint8_t>(record.begin(), record.end()))
                                 .second);
                        if (++want == ids.end() || *want > hi)
                            break;
                    }
                    if (id == hi)
                        break;
                }
            }
        },
        false);
    return bindings;
}
std::map<uint32_t, S> pe_string_table(View file, uint32_t lcid) {
    need(lcid && lcid <= 65535);
    std::map<uint32_t, S> out;
    visit_resources(
        file, [](View, uint32_t type) { return type == 6; },
        [&](uint32_t block, uint32_t lang, View data) {
            if (lang != lcid || !block || block > 4096)
                return;
            size_t pos = 0;
            for (unsigned slot = 0; slot < 16; slot++) {
                auto units = word(data, pos);
                pos += 2;
                auto value = slice(data, pos, 2 * units);
                pos += value.size();
                if (!units)
                    continue;
                std::vector<uint8_t> raw(value.begin(), value.end());
                // An entry may carry its own NUL (zh-CN netcfgx.dll.mui 1502,
                // "网络适配器\0"); the text ends there, as LoadString's does.
                for (size_t i = 0; i + 1 < raw.size(); i += 2)
                    if (!raw[i] && !raw[i + 1]) {
                        raw.resize(i);
                        break;
                    }
                raw.resize(raw.size() + 2);
                need(out.emplace((block - 1) * 16 + slot, reg_text({1, std::move(raw)})).second);
            }
        },
        false);
    return out;
}
