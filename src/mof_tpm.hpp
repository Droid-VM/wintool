#pragma once
#include "wmi_repository.hpp"
#include <string>

// Verify the TPM provider's active class and method signatures. The caller
// also checks the unchanged canonical repository and signed original MOF.
std::string verify_tpm_provider(std::span<const uint8_t> source, const std::vector<WmiBytes> &maps,
                                const WmiPageReader &pages);
