#pragma once
#include "spill_store.hpp"
#include <cstdint>
#include <span>
#include <vector>

namespace psfx {
// WinSxS r/ entries are CRC-prefixed PA31 reversal streams. They recover
// the original forward basis from the installed file without Windows APIs.
std::vector<uint8_t> make_reverse(std::span<const uint8_t> installed, std::span<const uint8_t> basis,
                                  uint64_t forward_types = 1, uint64_t forward_type = 1,
                                  uint64_t forward_flags = 0x10000000,
                                  std::span<const uint8_t> known_installed_sha = {},
                                  std::span<const uint8_t> known_basis_sha = {});
std::vector<uint8_t> make_reverse_blob(std::span<const uint8_t> installed, const wt_spill::SpillBlob &basis,
                                       uint64_t forward_types = 1, uint64_t forward_type = 1,
                                       uint64_t forward_flags = 0x10000000,
                                       std::span<const uint8_t> known_installed_sha = {},
                                       std::span<const uint8_t> known_basis_sha = {});
bool reverse_matches(std::span<const uint8_t> reversal, std::span<const uint8_t> wanted_basis);
std::vector<uint8_t> restore_reverse(std::span<const uint8_t> installed,
                                     std::span<const uint8_t> reversal);
} // namespace psfx
