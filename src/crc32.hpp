#pragma once
#include <cstddef>
#include <cstdint>

inline uint32_t ieee_crc32(const uint8_t *data, size_t size, uint32_t seed = 0) {
    uint32_t crc = ~seed;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
    }
    return ~crc;
}
