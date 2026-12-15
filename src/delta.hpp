#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <functional>
#include <vector>

namespace psfx {
// Edge-WebView 10248's msedge.dll is 355 MB.
constexpr size_t max_file = 512U << 20;
// Accept a CRC-prefixed PSFX f/ or n/ file. A baseless n/ entry must not
// declare a source hash. All outputs must pass the target SHA-256.
std::vector<uint8_t> apply_delta(std::span<const uint8_t> source, std::span<const uint8_t> delta,
                                 bool baseless);
// A bare PA30/PA31 stream (no CRC prefix) against a known source.
std::vector<uint8_t> apply_raw_delta(std::span<const uint8_t> source, std::span<const uint8_t> delta);
using BasisResolver = std::function<std::vector<uint8_t>(std::span<const uint8_t>)>;
std::vector<uint8_t> apply_from_store(std::span<const uint8_t> delta, const BasisResolver &resolve,
                                      std::vector<uint8_t> *reversal = nullptr);
// Unwrap a CIX Source of type PA30 (the envelope may carry a PA31 stream).
std::vector<uint8_t> unpack_cix(std::span<const uint8_t> delta);
// A named CAB CIX basis is another verified member of the same cabinet.
std::vector<uint8_t> unpack_cix(std::span<const uint8_t> basis, std::span<const uint8_t> delta);
// A file CBS keeps compressed in the component store while its component is
// only staged: "DCS\x01", the block count and the file size, then each block
// as its length, its expanded size and raw LZMS.
std::vector<uint8_t> unpack_dcs(std::span<const uint8_t> file);
bool is_dcs(std::span<const uint8_t> file);
// The same layout written with wimlib's LZMS in 1 MiB blocks (what CBS uses for
// WinSxS\Backup copies). The format and expanded content match Windows; the
// compressed bytes are wimlib's, not Microsoft's encoder's. Checked by
// expanding the result again.
std::vector<uint8_t> pack_dcs(std::span<const uint8_t> file);
} // namespace psfx
