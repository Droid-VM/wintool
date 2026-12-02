#include "perf_ini.hpp"
#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>
namespace {
using S = std::string;
using View = std::span<const uint8_t>;
void need(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(S("classic Perflib: ") + message);
}
bool token(const S &s) {
    return !s.empty() && s.size() <= 255 &&
           s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") ==
               S::npos;
}
// lodctr reads INI keys and header symbols without regard to case (ESENT's
// OLDTasksRunning and OLDTasksRunning_009_Name).
S upper(S s) {
    for (auto &c : s)
        if (c >= 'a' && c <= 'z')
            c -= 32;
    return s;
}
S trim(S s) {
    auto start = s.find_first_not_of(" \r\t");
    return start == S::npos ? S{} : s.substr(start, s.find_last_not_of(" \r\t") - start + 1);
}
uint32_t number(const S &s) {
    uint32_t n;
    auto [p, e] = std::from_chars(s.data(), s.data() + s.size(), n);
    need(!s.empty() && e == std::errc{} && p == s.data() + s.size(), "invalid counter offset");
    return n;
}
template <class F> void lines(View b, F visit) {
    need(!b.empty() && b.size() <= 1U << 20, "invalid text length");
    S text;
    if (b.size() >= 2 && b[0] == 0xff && b[1] == 0xfe) {
        need(b.size() % 2 == 0, "invalid UTF-16 INI");
        // Decode line by line: a registry string is at most 64 KiB, and ESENT's
        // UTF-16 esentprf.ini is 871 KiB.
        for (size_t i = 2; i < b.size();) {
            size_t j = i;
            while (j < b.size() && !(b[j] == '\n' && !b[j + 1]))
                j += 2;
            need(j - i <= 2 * 8192, "line exceeds limit");
            HiveValue value{1, {b.begin() + i, b.begin() + j}};
            value.bytes.resize(value.bytes.size() + 2);
            text += reg_text(value);
            text += '\n';
            i = j + 2;
        }
    } else {
        need(std::all_of(b.begin(), b.end(),
                         [](uint8_t c) { return c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127); }),
             "unsupported text encoding");
        text.assign(b.begin(), b.end());
    }
    size_t pos = 0;
    while (pos < text.size()) {
        auto end = text.find('\n', pos);
        auto line = trim(text.substr(pos, end - pos));
        need(line.size() <= 8192, "line exceeds limit");
        if (!line.empty() && !line.starts_with("//") && line[0] != ';')
            visit(line);
        if (end == S::npos)
            break;
        pos = end + 1;
    }
}
} // namespace
ClassicCounters parse_classic_counters(View ini, View header) {
    std::map<S, std::map<S, S>> fields;
    S section;
    lines(ini, [&](const S &s) {
        if (s.starts_with('[')) {
            need(s.ends_with(']'), "bad section");
            section = s.substr(1, s.size() - 2);
            need((section == "info" || section == "languages" || section == "objects" ||
                  section == "text") &&
                     fields.try_emplace(section).second,
                 "unexpected or duplicate section");
            return;
        }
        // lodctr reads the INI through the profile API, which ignores
        // everything before the first section (rasctrs.ini starts with a
        // /*++ ... --*/ copyright block).
        if (section.empty())
            return;
        auto eq = s.find('=');
        need(eq != S::npos, "bad assignment");
        auto k = trim(s.substr(0, eq));
        if (section == "objects" || section == "text")
            k = upper(k);
        need(token(k) && fields[section].size() < 8192 &&
                 fields[section].emplace(k, trim(s.substr(eq + 1))).second,
             "duplicate or invalid item");
    });
    ClassicCounters out;
    // [objects] is optional: tapiperf.ini (TAPISRV) has only [info],
    // [languages] and [text], and the base image registers its counters.
    const bool listed_objects = fields.contains("objects");
    auto &info = fields["info"];
    // "trusted=" is optional (rasctrs.ini omits it); nothing else may appear.
    const bool trusted = info.contains("trusted");
    need(fields.size() == (listed_objects ? 4U : 3U) && info.size() == (trusted ? 3U : 2U) &&
             info.contains("drivername") &&
             info.contains("symbolfile") && (!trusted || info.at("trusted").empty()),
         "unsupported driver info");
    out.service = info.at("drivername");
    out.header = info.at("symbolfile");
    // ESENT names an .hxx symbol file (esentprf.hxx).
    const size_t ext = out.header.ends_with(".hxx") ? 4 : out.header.ends_with(".h") ? 2 : 0;
    need(token(out.service) && ext &&
             token(out.header.substr(0, out.header.size() - ext)),
         "invalid driver or header name");
    std::map<S, uint32_t> offsets;
    std::set<uint32_t> ids;
    S guard;
    // rasctrnm.h opens with a /*++ ... --*/ block and has no include guard.
    bool define = false, closed = false, guardless = false, comment = false;
    lines(header, [&](const S &s) {
        if (comment) {
            comment = s.find("*/") == S::npos;
            return;
        }
        if (s.starts_with("/*")) {
            comment = s.find("*/", 2) == S::npos;
            return;
        }
        if (guard.empty() && !guardless) {
            if (s.starts_with("#ifndef ")) {
                need(token(trim(s.substr(8))), "bad header guard");
                guard = trim(s.substr(8));
                return;
            }
            need(s.starts_with("#define "), "bad header guard");
            guardless = define = true;
        }
        if (!define) {
            need(s == "#define " + guard, "wrong header guard");
            define = true;
            return;
        }
        need(!closed, "data after header guard");
        if (s == "#endif" && !guardless) {
            closed = true;
            return;
        }
        need(s.starts_with("#define "), "unsupported symbol directive");
        auto body = trim(s.substr(8));
        auto sp = body.find_first_of(" \t");
        need(sp != S::npos, "missing symbol offset");
        S key = upper(body.substr(0, sp)), v = upper(trim(body.substr(sp + 1)));
        need(token(key) && !offsets.contains(key) && offsets.size() < 4096, "ambiguous counter symbol");
        if (!v.empty() && v.find_first_not_of("0123456789") == S::npos) {
            auto offset = number(v);
            // A repeated value is an alias (ReadyBoost: SM_FIRST_COUNTER_INDEX
            // and SM_PERF_COUNTER_MAX); only symbols with [text] are loaded, and
            // two texts for one offset are rejected below.
            need(offset <= 65534 && !(offset & 1), "invalid or duplicate counter offset");
            ids.insert(offset);
            offsets[key] = offset;
        } else if (v.starts_with('(') && v.ends_with(')')) {
            // A computed constant (idxcntrs.h: NUM_OBJECT_INDEXER_PLUGIN
            // (1 + (MAX - MIN) / 2)) is no counter offset. A symbol with
            // [text] still needs a numeric offset below.
        } else {
            need(key.starts_with("LAST_") && offsets.contains(v), "unsupported counter symbol alias");
            offsets[key] = offsets.at(v);
        }
    });
    need((closed || guardless) && !comment && !ids.empty() && ids.contains(0),
         "missing header or first counter");
    const auto &langs = fields["languages"];
    const auto &objects = fields["objects"];
    const auto &texts = fields["text"];
    size_t text_count = 0;
    need(!langs.empty() && langs.size() <= 128 && (!listed_objects || !objects.empty()),
         "missing languages or objects");
    for (auto &[lang, language] : langs) {
        need(lang.size() >= 3 && lang.size() <= 4 &&
                 lang.find_first_not_of("0123456789abcdefABCDEF") == S::npos && !language.empty(),
             "invalid language identifier");
        auto &rows = out.localized[lang];
        // [objects] lists only the performance objects (lodctr reads its keys;
        // a value, as rasctrs.ini repeats the object name, is ignored). Every
        // object and counter has its name and help in [text].
        for (auto &[key, unused] : objects) {
            (void)unused;
            if (key.ends_with("_" + upper(lang) + "_NAME"))
                need(texts.contains(key), "object without text");
        }
        for (auto &[key, unused] : texts) {
            auto tail = "_" + upper(lang) + "_NAME";
            if (!key.ends_with(tail))
                continue;
            auto symbol = key.substr(0, key.size() - tail.size()), help = symbol + "_" + upper(lang) + "_HELP";
            (void)unused;
            need(offsets.contains(symbol) && !symbol.starts_with("LAST_") &&
                     texts.contains(key) && texts.contains(help) && !texts.at(key).empty() &&
                     !texts.at(help).empty() &&
                     rows.emplace(offsets.at(symbol), std::make_pair(texts.at(key), texts.at(help)))
                         .second,
                 "unresolved object name or help");
        }
        need(rows.size() == ids.size(), "not all declared symbols have localized strings");
        text_count += rows.size();
    }
    need((!listed_objects || !objects.empty()) && objects.size() <= text_count &&
             texts.size() == 2 * text_count,
         "unexpected Perflib text assignments");
    return out;
}
void verify_classic_counter_text(View table, const std::map<uint32_t, S> &expected) {
    need(!table.empty() && table.size() % 2 == 0 && table.size() <= 32U << 20 && !expected.empty(),
         "invalid counter text file");
    size_t pos = table.size() >= 2 && table[0] == 0xff && table[1] == 0xfe ? 2 : 0;
    std::set<uint32_t> found;
    auto string = [&]() {
        auto start = pos;
        while (pos + 1 < table.size() && (table[pos] || table[pos + 1]))
            pos += 2;
        need(pos + 1 < table.size(), "unterminated counter text");
        auto v = table.subspan(start, pos + 2 - start);
        pos += 2;
        return v;
    };
    while (pos < table.size()) {
        auto id = string();
        if (id.size() == 2) {
            need(std::all_of(table.begin() + pos, table.end(), [](uint8_t v) { return v == 0; }),
                 "premature end of counter table");
            break;
        }
        auto n = number(reg_text({1, {id.begin(), id.end()}}));
        auto v = string();
        auto i = expected.find(n);
        if (i != expected.end())
            need(found.insert(n).second && std::ranges::equal(v, reg_utf16(i->second)),
                 "duplicate or incorrect counter text");
    }
    need(found.size() == expected.size(), "missing registered counter text");
}
void verify_classic_registration(const ClassicCounters &c, const S &ini_name, const HiveEdit &system,
                                 const HiveEdit &software, const S &control,
                                 const std::function<std::vector<uint8_t>(const S &)> &read_table) {
    const S perf = control + "\\Services\\" + c.service + "\\Performance",
            global = "Microsoft\\Windows NT\\CurrentVersion\\Perflib";
    auto index = [](const HiveEdit &h, const S &key, const char *name) {
        auto v = h.read(key, name);
        need(v && v->type == 4 && v->bytes.size() == 4, "missing counter-range DWORD");
        const auto &b = v->bytes;
        return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
    };
    auto first = index(system, perf, "First Counter"), last = index(system, perf, "Last Counter");
    need(first && !(first & 1) && first <= last && last < UINT32_MAX &&
             index(system, perf, "First Help") == first + 1 &&
             index(system, perf, "Last Help") == last + 1 &&
             index(software, global, "Last Counter") >= last &&
             index(software, global, "Last Help") >= last + 1,
         "installed counter ranges differ");
    // lodctr records the INI name as spelled (ReadyBoostPerfCounters.ini);
    // the manifest file name is compared case-insensitively.
    auto recorded = system.read(perf, "PerfIniFile");
    auto folded = [](S s) {
        for (auto &ch : s)
            if (ch >= 'A' && ch <= 'Z')
                ch += 32;
        return s;
    };
    need(recorded && recorded->type == 1 && folded(reg_text(*recorded)) == folded(ini_name),
         "installed counter INI name differs");
    need(system.read(perf, "InstallType") == reg_dword(1), "installed counter install type differs");
    for (const auto &[lang, rows] : c.localized) {
        // 000 (Neutral) has no perfc000.dat table: the Windows Search INIs
        // repeat their English text as 000, which only the 009 table holds.
        if (lang == "000") {
            auto english = c.localized.find("009");
            need(english != c.localized.end() && english->second == rows,
                 "neutral counter text differs from English");
            continue;
        }
        // The highest symbol ends the registered range; a header may leave
        // unused offsets inside it (each present text is still compared).
        need(!rows.empty() && rows.rbegin()->first == last - first &&
                 rows.size() <= size_t(last - first) / 2 + 1,
             "signed symbols do not cover registered range");
        std::map<uint32_t, S> names, help;
        for (const auto &[offset, pair] : rows) {
            need(offset <= last - first, "offset outside assigned range");
            names[first + offset] = pair.first;
            help[first + offset + 1] = pair.second;
        }
        verify_classic_counter_text(read_table("perfc" + lang + ".dat"), names);
        verify_classic_counter_text(read_table("perfh" + lang + ".dat"), help);
    }
}
