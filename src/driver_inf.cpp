#include "driver_inf.hpp"
#include <cctype>
#include <stdexcept>

namespace {
using S = std::string;
void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(S("driver INF: ") + what);
}
// INF text as ASCII: UTF-16LE with a BOM is narrowed (non-ASCII becomes 0x7f;
// [Version] keys and values that matter here are ASCII).
S inf_text(std::span<const uint8_t> inf) {
    need(inf.size() <= (16U << 20), "INF too large");
    if (inf.size() >= 2 && inf[0] == 0xFF && inf[1] == 0xFE) {
        need(inf.size() % 2 == 0, "odd UTF-16 INF length");
        S out;
        out.reserve(inf.size() / 2);
        for (size_t i = 2; i < inf.size(); i += 2) {
            uint16_t ch = uint16_t(inf[i] | inf[i + 1] << 8);
            out.push_back(ch < 0x80 ? char(ch) : '\x7f');
        }
        return out;
    }
    size_t skip = inf.size() >= 3 && inf[0] == 0xEF && inf[1] == 0xBB && inf[2] == 0xBF ? 3 : 0;
    return S(reinterpret_cast<const char *>(inf.data()) + skip, inf.size() - skip);
}
S trim(const S &s) {
    size_t b = s.find_first_not_of(" \t\r"), e = s.find_last_not_of(" \t\r");
    return b == S::npos ? S{} : s.substr(b, e - b + 1);
}
S lower(S s) {
    for (auto &c : s)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
uint16_t number(const S &s, unsigned max) {
    need(!s.empty() && s.size() <= 5 && s.find_first_not_of("0123456789") == S::npos, "bad number");
    unsigned v = unsigned(std::stoul(s));
    need(v <= max, "number out of range");
    return uint16_t(v);
}
// Days from 1601-01-01 to a civil date (proleptic Gregorian).
int64_t days_since_1601(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = unsigned(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t unix_days = era * 146097 + int64_t(doe) - 719468;
    return unix_days + 134774; // 1601-01-01 .. 1970-01-01
}
} // namespace

DriverInfVersion driver_inf_version(std::span<const uint8_t> bytes) {
    const S text = inf_text(bytes);
    DriverInfVersion out;
    bool in_version = false, seen_class = false, seen_ver = false;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        S line = text.substr(pos, nl == S::npos ? S::npos : nl - pos);
        pos = nl == S::npos ? text.size() + 1 : nl + 1;
        if (auto semi = line.find(';'); semi != S::npos)
            line.erase(semi);
        line = trim(line);
        if (line.empty())
            continue;
        if (line.front() == '[') {
            need(line.back() == ']', "malformed section header");
            in_version = lower(trim(line.substr(1, line.size() - 2))) == "version";
            continue;
        }
        if (!in_version)
            continue;
        auto eq = line.find('=');
        if (eq == S::npos)
            continue;
        auto key = lower(trim(line.substr(0, eq))), value = trim(line.substr(eq + 1));
        if (key == "classguid") {
            need(!seen_class, "duplicate ClassGUID");
            seen_class = true;
            need(value.size() == 38 && value.front() == '{' && value.back() == '}', "malformed ClassGUID");
            for (size_t i = 1; i < 37; ++i)
                need((i == 9 || i == 14 || i == 19 || i == 24)
                         ? value[i] == '-'
                         : std::isxdigit(static_cast<unsigned char>(value[i])) != 0,
                     "malformed ClassGUID");
            out.class_guid = value;
        } else if (key == "driverver") {
            need(!seen_ver, "duplicate DriverVer");
            seen_ver = true;
            auto comma = value.find(',');
            need(comma != S::npos, "DriverVer has no version");
            auto date = trim(value.substr(0, comma)), ver = trim(value.substr(comma + 1));
            auto s1 = date.find('/');
            need(s1 != S::npos, "malformed DriverVer date");
            auto s2 = date.find('/', s1 + 1);
            need(s2 != S::npos && date.find('/', s2 + 1) == S::npos, "malformed DriverVer date");
            out.date_month = number(date.substr(0, s1), 12);
            out.date_day = number(date.substr(s1 + 1, s2 - s1 - 1), 31);
            out.date_year = number(date.substr(s2 + 1), 9999);
            need(out.date_month >= 1 && out.date_day >= 1 && out.date_year >= 1601, "DriverVer date out of range");
            unsigned part = 0;
            size_t start = 0;
            while (true) {
                need(part < 4, "DriverVer version has too many parts");
                auto dot = ver.find('.', start);
                out.version[part++] = number(ver.substr(start, dot == S::npos ? S::npos : dot - start), 65535);
                if (dot == S::npos)
                    break;
                start = dot + 1;
            }
        }
    }
    need(seen_class && seen_ver, "missing ClassGUID or DriverVer");
    return out;
}

std::vector<uint8_t> driver_package_version(const DriverInfVersion &inf, uint16_t arch) {
    std::vector<uint8_t> v(48, 0);
    v[0] = v[1] = 0xFF;
    v[2] = uint8_t(arch), v[3] = uint8_t(arch >> 8);
    const S &g = inf.class_guid;
    // GUID layout: Data1 (LE u32), Data2 (LE u16), Data3 (LE u16), Data4 (8 bytes in order).
    uint32_t d1 = uint32_t(std::stoul(g.substr(1, 8), nullptr, 16));
    uint16_t d2 = uint16_t(std::stoul(g.substr(10, 4), nullptr, 16)),
             d3 = uint16_t(std::stoul(g.substr(15, 4), nullptr, 16));
    for (unsigned i = 0; i < 4; ++i)
        v[8 + i] = uint8_t(d1 >> (8 * i));
    for (unsigned i = 0; i < 2; ++i)
        v[12 + i] = uint8_t(d2 >> (8 * i)), v[14 + i] = uint8_t(d3 >> (8 * i));
    const S tail = g.substr(20, 4) + g.substr(25, 12);
    for (unsigned i = 0; i < 8; ++i)
        v[16 + i] = uint8_t(std::stoul(tail.substr(2 * i, 2), nullptr, 16));
    uint64_t filetime = uint64_t(days_since_1601(inf.date_year, inf.date_month, inf.date_day)) * 864000000000ULL;
    uint64_t version = uint64_t(inf.version[0]) << 48 | uint64_t(inf.version[1]) << 32 |
                       uint64_t(inf.version[2]) << 16 | inf.version[3];
    for (unsigned i = 0; i < 8; ++i)
        v[24 + i] = uint8_t(filetime >> (8 * i)), v[32 + i] = uint8_t(version >> (8 * i));
    return v;
}

uint16_t driver_processor_architecture(const std::string &a) {
    if (a == "arm64")
        return 12;
    if (a == "amd64")
        return 9;
    if (a == "x86")
        return 0;
    throw std::runtime_error("driver INF: unsupported architecture " + a);
}
