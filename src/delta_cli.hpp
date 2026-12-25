#pragma once
#include "delta_pe.hpp"
#include <array>
#include <functional>
#include <optional>
#include <tuple>
#include <vector>

namespace psfx::detail {
// The preprocessing stream describes the target CLR metadata layout. The
// bytes to normalize still come exclusively from the verified source PE.
struct CliLayout {
    std::array<uint32_t, 15> directory{};
    uint32_t heap_widths{};
    uint64_t valid{};
    std::array<uint32_t, 64> rows{};
    // Four heaps (strings, user strings, blobs, GUIDs), then one map per ECMA table.
    std::array<OffsetMap, 68> indices;
    bool mapped = false;
    bool map_rvas = true;       // the RVA columns of MethodDef and FieldRVA
    bool map_signatures = true; // the tokens in signature blobs
    bool generic_kind = false;  // read GenericParam rows with the Kind column of format 1.1
    static std::optional<CliLayout> read(Bits &bits);
    // The layout an image has: nothing of its metadata moves.
    static CliLayout of(const Bytes &image, size_t start, size_t length);
    void normalize_tables(Bytes &image, size_t source_offset, size_t length, const OffsetMap &rvas,
                          const std::function<size_t(uint32_t, size_t)> &locate,
                          OffsetMap &window,
                          std::vector<std::tuple<size_t, size_t, uint8_t>> *bodies = nullptr,
                          std::vector<std::pair<int64_t, int64_t>> *gaps = nullptr) const;
    // bodies: (offset, length, x86 hint bits): 1 IL code, 8 a catch clause's class token
};
} // namespace psfx::detail
