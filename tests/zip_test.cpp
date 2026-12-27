// SPDX-License-Identifier: GPL-3.0-or-later
// Reading deflated ZIP entries, among them an empty file (Microsoft's Solitaire
// package has one) and damaged ones.
#include "zip.hpp"
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <zlib.h>
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                                    \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)
using B = std::vector<uint8_t>;
static void put(B &b, uint64_t v, int n) {
    for (int i = 0; i < n; ++i)
        b.push_back(uint8_t(v >> (8 * i)));
}
static B deflated(const std::string &s) {
    B out(s.size() + 64);
    z_stream z{};
    CHECK(deflateInit2(&z, 9, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    z.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(s.data()));
    z.avail_in = uInt(s.size());
    z.next_out = out.data();
    z.avail_out = uInt(out.size());
    CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END);
    out.resize(z.total_out);
    deflateEnd(&z);
    return out;
}
// One deflated entry "f" said to hold `size` bytes.
static B archive(const std::string &content, uint32_t size) {
    const B data = deflated(content);
    const uint32_t crc = crc32(0, reinterpret_cast<const Bytef *>(content.data()), uInt(content.size()));
    auto common = [&](B &b) {
        put(b, 20, 2), put(b, 0, 2), put(b, 8, 2), put(b, 0, 4), put(b, crc, 4), put(b, data.size(), 4), put(b, size, 4);
        put(b, 1, 2), put(b, 0, 2);
    };
    B b;
    put(b, 0x04034b50, 4), common(b), b.push_back('f');
    b.insert(b.end(), data.begin(), data.end());
    const auto directory = b.size();
    put(b, 0x02014b50, 4), put(b, 20, 2), common(b), put(b, 0, 2), put(b, 0, 2), put(b, 0, 2), put(b, 0, 4), put(b, 0, 4);
    b.push_back('f');
    const auto end = b.size();
    put(b, 0x06054b50, 4), put(b, 0, 4), put(b, 1, 2), put(b, 1, 2), put(b, end - directory, 4), put(b, directory, 4), put(b, 0, 2);
    return b;
}
static std::string read(const B &bytes) {
    const ZipArchive zip(bytes);
    const auto *e = zip.find("f");
    CHECK(e != nullptr);
    const auto out = zip.read(*e);
    return {out.begin(), out.end()};
}
int main() {
    CHECK(read(archive("", 0)).empty());
    const std::string text(100000, 'x');
    CHECK(read(archive(text, 100000)) == text);
    for (const auto &[content, size] : {std::pair<std::string, uint32_t>{"", 1}, {"a", 0}, {text, 99999}}) {
        bool refused = false;
        try {
            (void)read(archive(content, size));
        } catch (const std::runtime_error &) {
            refused = true;
        }
        CHECK(refused);
    }
}
