#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>

// Offline recovery of a registry hive that Windows did not close cleanly, from
// its new-format (Windows 8.1+, "HvLE") transaction logs, as the kernel does
// when it loads the hive.
namespace hive_log {
// A "regf" primary whose base block has a bad checksum or unequal sequence
// numbers: its newest data is in .LOG1/.LOG2.
bool dirty(std::span<const uint8_t> primary);

struct Replay {
    std::vector<uint8_t> hive; // clean primary, sequence numbers past every applied entry
    uint32_t first = 0, last = 0;
    unsigned entries = 0;
    std::string logs; // "LOG1", "LOG2" or "LOG1+LOG2"
};
// Applies the log entries a dirty primary still needs. An absent or empty log
// is an empty span. Throws when the logs cannot recover the primary: old-format
// logs, no applicable entries, or hive bins that are invalid afterwards.
Replay replay(std::span<const uint8_t> primary, std::span<const uint8_t> log1, std::span<const uint8_t> log2);

uint64_t marvin32(std::span<const uint8_t> data, uint64_t seed);
} // namespace hive_log
