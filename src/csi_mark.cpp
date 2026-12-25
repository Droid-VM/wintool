#include "csi_mark.hpp"
#include "csi_identity.hpp"
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace {
using S = std::string;
S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
S token(const S &s) {
    if (s.size() <= 60)
        throw std::runtime_error("short CSI provider mark not supported");
    S out;
    // A run of separators becomes one '_' ("Product-onecore__Microsoft-..."
    // is keyed "product-onecore_microsoft-..."; all 2455 base marks agree).
    bool separator = false;
    for (const unsigned char c : lower(s)) {
        if (out.size() == 60)
            break;
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '~') {
            out += char(c);
            separator = false;
        } else if (c == '/' || c == '\\' || c == '_') {
            if (!separator)
                out += '_';
            separator = true;
        } else
            throw std::runtime_error("unsupported CSI provider key character");
    }
    return out;
}
uint32_t get32(const std::vector<uint8_t> &b, size_t p) {
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i)
        v |= uint32_t(b[p + i]) << (8 * i);
    return v;
}
} // namespace
std::string CbsSourceMark::key() const {
    S source = package + separator + update;
    auto hash = csi_string_hash(source);
    S hex(16, '0');
    for (size_t i = 16; i;) {
        hex[--i] = "0123456789abcdef"[hash & 15];
        hash >>= 4;
    }
    return "s!CBS_" + token(source) + "_" + hex;
}
HiveValue CbsSourceMark::data() const {
    S source = package + separator + update;
    if (source.empty() || source.size() > 8192 || detail.size() > 1)
        throw std::runtime_error("invalid CBS source reference size");
    HiveValue r{3, std::vector<uint8_t>(8, 0)};
    for (unsigned i = 0; i < 4; ++i)
        r.bytes[i] = uint8_t(source.size() >> (i * 8));
    r.bytes[4] = uint8_t(detail.size());
    r.bytes.insert(r.bytes.end(), source.begin(), source.end());
    r.bytes.insert(r.bytes.end(), detail.begin(), detail.end());
    return r;
}
std::optional<CbsSourceMark> CbsSourceMark::parse(const S &key, const HiveValue &v) {
    if (!lower(key).starts_with("s!cbs_") || v.type != 3 || v.bytes.size() < 9 ||
        v.bytes.size() > 8201 || get32(v.bytes, 4) > 1 ||
        get32(v.bytes, 0) != v.bytes.size() - 8 - get32(v.bytes, 4))
        return {};
    const auto split = v.bytes.end() - get32(v.bytes, 4);
    S source(v.bytes.begin() + 8, split), detail(split, v.bytes.end());
    if (!detail.empty() && detail != "8" && detail != "9")
        return {};
    if (std::any_of(source.begin(), source.end(), [](unsigned char c) { return c < 32 || c >= 127; }))
        return {};
    size_t p = 0;
    for (int i = 0; i < 4; ++i) {
        auto end = source.find('~', p);
        if (end == source.npos)
            return {};
        p = end + 1;
    }
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t n = 0;
        auto [end, e] = std::from_chars(source.data() + p, source.data() + source.size(), n);
        if (e != std::errc{})
            return {};
        p = end - source.data();
        if (i < 3 && (p >= source.size() || source[p++] != '.'))
            return {};
    }
    if (p + 1 >= source.size() || std::string_view("~!:/\\;#|_@.").find(source[p]) == S::npos)
        return {};
    CbsSourceMark mark{source.substr(0, p), source.substr(p + 1), source.substr(p, 1), detail};
    if (mark.package.find_first_of("\\/:*?\"<>|") != S::npos || mark.package.size() > 250 ||
        mark.update.size() > 2048)
        return {};
    try {
        if (lower(mark.key()) != lower(key))
            return {};
    } catch (const std::runtime_error &) {
        return {};
    }
    return mark;
}
