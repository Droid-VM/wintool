#include "zip.hpp"
#include <algorithm>
#include <stdexcept>
#include <zlib.h>

namespace {
void need(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(std::string("invalid ZIP archive: ") + what);
}
uint64_t le(std::span<const uint8_t> d, uint64_t at, unsigned n) {
    need(at <= d.size() && n <= d.size() - at, "truncated record");
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i)
        v |= uint64_t(d[at + i]) << (8 * i);
    return v;
}
} // namespace

ZipArchive::ZipArchive(std::span<const uint8_t> data) : data_(data) {
    need(data.size() >= 22, "too small");
    // End of central directory: the last signature within the comment limit.
    uint64_t eocd = data.size() - 22;
    const uint64_t floor = data.size() > 22 + 65535 ? data.size() - 22 - 65535 : 0;
    while (le(data, eocd, 4) != 0x06054b50) {
        need(eocd > floor, "no end of central directory");
        --eocd;
    }
    need(le(data, eocd + 20, 2) == data.size() - eocd - 22, "trailing data after the archive");
    uint64_t count = le(data, eocd + 10, 2), cd_size = le(data, eocd + 12, 4), cd = le(data, eocd + 16, 4);
    if (eocd >= 20 && le(data, eocd - 20, 4) == 0x07064b50) {
        const uint64_t z64 = le(data, eocd - 12, 8);
        need(le(data, z64, 4) == 0x06064b50, "bad ZIP64 end of central directory");
        count = le(data, z64 + 32, 8);
        cd_size = le(data, z64 + 40, 8);
        cd = le(data, z64 + 48, 8);
    }
    need(cd <= data.size() && cd_size <= data.size() - cd && count <= cd_size / 46, "central directory out of range");
    uint64_t at = cd;
    for (uint64_t i = 0; i < count; ++i) {
        need(le(data, at, 4) == 0x02014b50, "bad central directory entry");
        ZipEntry e;
        const auto flags = le(data, at + 8, 2);
        need(!(flags & 1), "encrypted entry");
        e.method = uint16_t(le(data, at + 10, 2));
        e.crc = uint32_t(le(data, at + 16, 4));
        e.compressed = le(data, at + 20, 4);
        e.size = le(data, at + 24, 4);
        const auto name_len = le(data, at + 28, 2), extra_len = le(data, at + 30, 2), comment_len = le(data, at + 32, 2);
        e.header = le(data, at + 42, 4);
        need(name_len > 0 && at + 46 + name_len <= data.size(), "bad entry name");
        e.name.assign(reinterpret_cast<const char *>(data.data() + at + 46), name_len);
        // ZIP64 extended information: the 0xffffffff fields, in this order.
        for (uint64_t x = at + 46 + name_len, end = x + extra_len; x + 4 <= end;) {
            const auto id = le(data, x, 2), len = le(data, x + 2, 2);
            need(x + 4 + len <= end, "bad extra field");
            if (id == 1) {
                uint64_t f = x + 4;
                auto take = [&](uint64_t &v) {
                    if (v == 0xffffffffU) {
                        need(f + 8 <= x + 4 + len, "short ZIP64 field");
                        v = le(data, f, 8);
                        f += 8;
                    }
                };
                take(e.size);
                take(e.compressed);
                take(e.header);
            }
            x += 4 + len;
        }
        need(e.method == 0 || e.method == 8, "unsupported compression method");
        need(e.method != 0 || e.compressed == e.size, "stored entry with different sizes");
        entries_.push_back(std::move(e));
        at += 46 + name_len + extra_len + comment_len;
        need(at <= cd + cd_size, "central directory overrun");
    }
}
const ZipEntry *ZipArchive::find(std::string_view name) const {
    for (const auto &e : entries_)
        if (e.name == name)
            return &e;
    return nullptr;
}
std::span<const uint8_t> ZipArchive::stored(const ZipEntry &e) const {
    need(le(data_, e.header, 4) == 0x04034b50, "bad local header");
    const uint64_t start = e.header + 30 + le(data_, e.header + 26, 2) + le(data_, e.header + 28, 2);
    need(start <= data_.size() && e.compressed <= data_.size() - start, "entry data out of range");
    return data_.subspan(start, e.compressed);
}
std::vector<uint8_t> ZipArchive::read(const ZipEntry &e) const {
    need(e.size <= (uint64_t(4) << 30), "entry larger than 4 GiB");
    const auto in = stored(e);
    std::vector<uint8_t> out;
    if (e.method == 0)
        out.assign(in.begin(), in.end());
    else {
        // An empty file can be deflated too, and zlib refuses a null output.
        out.resize(std::max<uint64_t>(e.size, 1));
        z_stream z{};
        need(inflateInit2(&z, -MAX_WBITS) == Z_OK, "inflate init");
        z.next_in = const_cast<Bytef *>(in.data());
        z.avail_in = uInt(in.size());
        z.next_out = out.data();
        z.avail_out = uInt(out.size());
        const int rc = inflate(&z, Z_FINISH);
        const auto produced = z.total_out;
        inflateEnd(&z);
        need(rc == Z_STREAM_END && produced == e.size, "corrupt deflate stream");
        out.resize(e.size);
    }
    need(uint32_t(crc32(0, out.data(), uInt(out.size()))) == e.crc, "CRC mismatch");
    return out;
}
std::string opc_part_path(std::string_view name) {
    std::string out;
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] != '%') {
            out += name[i];
            continue;
        }
        auto hex = [&](char c) -> int {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            throw std::runtime_error("malformed OPC part name: " + std::string(name));
        };
        if (i + 2 >= name.size())
            throw std::runtime_error("malformed OPC part name: " + std::string(name));
        out += char(hex(name[i + 1]) * 16 + hex(name[i + 2]));
        i += 2;
    }
    return out;
}
