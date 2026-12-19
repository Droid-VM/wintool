#pragma once
#include "spill_store.hpp"
#include <cstdint>
#include <memory>
#include <string>
#include <span>
#include <vector>

// Stream the CIX XML from a nested WIM directly to a spill file (0 RAM).
std::shared_ptr<wt_spill::SpillFile> read_express_index_spill(int fd, uint64_t offset, uint64_t size);
struct ExpressPayload {
    std::shared_ptr<wt_spill::SpillFile> index_spill;
    uint64_t offset{}, length{};
};
ExpressPayload open_express_payload(int msu_fd);
std::vector<uint8_t> read_disk_basis(int fd, const std::string &path);
std::vector<uint8_t> find_store_basis(int fd, const std::string &label, std::span<const uint8_t> hash);
