#pragma once
#include <cstdint>
#include <string>
#include <span>
#include <vector>

// Read the CIX XML from a nested WIM without exporting either image.
std::string read_express_index(int fd, uint64_t offset, uint64_t size);
struct ExpressPayload {
    std::string index;
    uint64_t offset, length;
};
ExpressPayload open_express_payload(int msu_fd);
std::vector<uint8_t> read_disk_basis(int fd, const std::string &path);
std::vector<uint8_t> find_store_basis(int fd, const std::string &label, std::span<const uint8_t> hash);
