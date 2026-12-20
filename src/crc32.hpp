#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <zlib.h>

inline uint32_t ieee_crc32(const uint8_t *data, size_t size, uint32_t seed = 0) {
    uLong crc = seed;
    while (size > 0) {
        uInt chunk = uInt(std::min<size_t>(size, 1U << 30));
        crc = ::crc32(crc, data, chunk);
        data += chunk;
        size -= chunk;
    }
    return uint32_t(crc);
}
