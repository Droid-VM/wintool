#include "update_metadata.hpp"
#include "cabinet.hpp"
#include "delta_bits.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <unistd.h>

namespace {
using psfx::detail::Bytes;
using psfx::detail::need;
using psfx::detail::View;
View slice(View v, uint64_t pos, uint64_t len) {
    need(pos <= v.size() && len <= v.size() - pos, "out of range PE resource");
    return v.subspan(pos, len);
}
uint32_t word(View v, size_t pos, size_t width) {
    auto b = slice(v, pos, width);
    uint32_t n = 0;
    for (size_t i = 0; i < b.size(); ++i)
        n |= uint32_t(b[i]) << (8 * i);
    return n;
}
Bytes dictionary(View pe) {
    need(pe.size() >= 64 && !memcmp(pe.data(), "MZ", 2), "invalid deployment WCP image");
    auto h = slice(pe, word(pe, 60, 4), 24);
    need(!memcmp(h.data(), "PE\0\0", 4), "invalid deployment PE header");
    size_t off = h.data() - pe.data() + 24;
    auto opt = slice(pe, off, word(h, 20, 2));
    auto magic = word(opt, 0, 2);
    need(magic == 0x20b || magic == 0x10b, "unsupported WCP PE format");
    size_t dirs = magic == 0x20b ? 112 : 96;
    need(word(opt, dirs - 4, 4) > 2, "missing WCP resource directory");
    auto sections = slice(pe, off + opt.size(), 40ULL * word(h, 6, 2));
    auto rva = [&](uint32_t address, uint32_t len) {
        for (size_t i = 0; i < sections.size(); i += 40) {
            uint32_t va = word(sections, i + 12, 4), raw = word(sections, i + 16, 4);
            if (address >= va && address - va < raw && len <= raw - (address - va))
                return slice(pe, uint64_t(word(sections, i + 20, 4)) + (address - va), len);
        }
        throw std::runtime_error("unmapped WCP resource RVA");
    };
    auto resources = rva(word(opt, dirs + 16, 4), word(opt, dirs + 20, 4));
    size_t node = 0;
    // WCP uses numeric resource type 614, ID 1, English (US) for the DCM base.
    for (auto [id, is_dir] : {std::pair{614U, true}, {1U, true}, {1033U, false}}) {
        auto directory = slice(resources, node, 16);
        size_t count = word(directory, 12, 2) + word(directory, 14, 2);
        auto entries = slice(resources, node + 16, 8 * count);
        bool found = false;
        for (size_t i = 0; i < entries.size(); i += 8) {
            if (word(entries, i, 4) != id)
                continue;
            auto ptr = word(entries, i + 4, 4);
            need(!found && bool(ptr >> 31) == is_dir, "ambiguous WCP dictionary");
            node = ptr & 0x7fffffffU;
            found = true;
        }
        need(found, "WCP manifest dictionary not found");
    }
    auto desc = slice(resources, node, 16);
    auto base = rva(word(desc, 0, 4), word(desc, 4, 4));
    need(!base.empty() && base.size() <= (1U << 20), "invalid WCP dictionary size");
    return {base.begin(), base.end()};
}
} // namespace
std::vector<uint8_t> manifest_dictionary(int fd, UpdateRange r) {
    need(r.length && r.length <= 64U << 20, "missing or oversized deployment cabinet");
    Bytes cab(r.length);
    for (size_t pos = 0; pos < cab.size();) {
        auto n = pread(fd, cab.data() + pos, cab.size() - pos, r.offset + pos);
        if (n < 0 && errno == EINTR)
            continue;
        need(n > 0, "short deployment cabinet");
        pos += n;
    }
    Cabinet c(cab);
    return dictionary(c.member("wcp.dll", 32U << 20));
}
std::vector<uint8_t> wcp_manifest_dictionary(std::span<const uint8_t> wcp) {
    need(!wcp.empty() && wcp.size() <= 32U << 20, "missing or oversized wcp.dll");
    return dictionary(wcp);
}
std::vector<uint8_t> decode_manifest(View dictionary, View member) {
    need(member.size() > 16 && !memcmp(member.data(), "DCM\1PA30", 8), "unsupported DCM manifest");
    psfx::detail::Bits b(member.subspan(16));
    need(b.number() == 1 && b.number() == 1 && b.number() == 0x20000, "unsupported DCM delta flags");
    auto size = b.number();
    need(size && size <= (32U << 20), "invalid DCM output size");
    need(!b.number() && b.buffer().empty() && b.buffer().empty(),
         "unexpected DCM hash or preprocessing data");
    auto patch = b.buffer();
    b.finish();
    return psfx::detail::pseudo_lzx(dictionary, patch, size);
}
