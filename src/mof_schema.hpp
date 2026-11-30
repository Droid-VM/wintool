#pragma once
#include "wmi_repository.hpp"

// Check an already registered, unchanged ETW MOF. This never executes a
// provider, changes the repository, or schedules recompilation on first boot.
void verify_etw_mof(std::span<const uint8_t> source, const std::vector<WmiBytes> &maps,
                    const WmiPageReader &read);
void verify_etw_mof(std::span<const uint8_t> source, const std::vector<WmiBytes> &maps,
                    std::span<const uint8_t> index, std::span<const uint8_t> objects);
