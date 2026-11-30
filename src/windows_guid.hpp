#pragma once
#include <array>
#include <charconv>
#include <cstdint>
#include <string_view>

inline bool parse_windows_guid(std::string_view s, std::array<uint8_t, 16> &dest) {
    if (s.size() != 38 || s.front() != '{' || s.back() != '}')
        return false;
    unsigned i = 0;
    constexpr unsigned fields[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    for (unsigned j = 1; j < 37;) {
        if (j == 9 || j == 14 || j == 19 || j == 24) {
            if (s[j++] != '-')
                return false;
            continue;
        }
        unsigned b = 0;
        auto [end, e] = std::from_chars(s.data() + j, s.data() + j + 2, b, 16);
        if (e != std::errc{} || end != s.data() + j + 2 || i >= 16)
            return false;
        dest[fields[i++]] = b;
        j += 2;
    }
    return i == 16;
}
