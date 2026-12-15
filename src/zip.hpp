#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// A read-only ZIP archive in memory (the OPC container of .appx/.msix packages
// and bundles): central directory with ZIP64 records, stored and deflated
// entries, CRC-32 checked on read.
struct ZipEntry {
    std::string name; // as stored (OPC part names are percent-encoded)
    uint16_t method = 0;
    uint32_t crc = 0;
    uint64_t compressed = 0, size = 0, header = 0;
};
class ZipArchive {
    std::span<const uint8_t> data_;
    std::vector<ZipEntry> entries_;

  public:
    explicit ZipArchive(std::span<const uint8_t> data);
    const std::vector<ZipEntry> &entries() const { return entries_; }
    // Exact (case-sensitive) name, or nullptr.
    const ZipEntry *find(std::string_view name) const;
    // The entry's bytes inside the archive: only for a stored entry.
    std::span<const uint8_t> stored(const ZipEntry &entry) const;
    std::vector<uint8_t> read(const ZipEntry &entry) const;
};
// An OPC part name decoded to a path: %XX escapes resolved; '/' separates
// components. Throws on a malformed escape.
std::string opc_part_path(std::string_view name);
