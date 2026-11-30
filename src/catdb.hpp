#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

// Closed ESE catalog database and its matching flush map on a private image.
// No host volumes, Windows services or transaction logs are opened.
class CatalogDatabase {
  public:
    using Bytes = std::vector<uint8_t>;
    CatalogDatabase(Bytes db, Bytes flush_map);
    ~CatalogDatabase();
    void enroll(const std::string &filename, std::span<const uint8_t> cat, uint64_t creation_time,
                uint64_t write_time);
    void verify(const std::string &filename, std::span<const uint8_t> cat, uint64_t creation_time,
                uint64_t write_time) const;
    const Bytes &database() const;
    const Bytes &flush_map() const;
    size_t changed_pages() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
