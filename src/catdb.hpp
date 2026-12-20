#pragma once
#include <cstdint>
#include <map>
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
                uint64_t write_time, bool verify_after = true);
    struct BatchItem {
        std::string filename;
        Bytes cat;
        uint64_t creation_time = 0;
        uint64_t write_time = 0;
    };
    void enroll_batch(std::span<const BatchItem> items, bool final_checkpoint = true);
    void finalize_batch();
    void verify(const std::string &filename, std::span<const uint8_t> cat, uint64_t creation_time,
                uint64_t write_time) const;
    const Bytes &database() const;
    const Bytes &flush_map() const;
    size_t changed_pages() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
// CatRoot2 relative paths (as on disk, '/'-separated) to contents.
using CatRoot2Files = std::map<std::string, CatalogDatabase::Bytes>;
// Check a recovery of the image's CatRoot2 that Windows' own ESE produced
// (JetInit with both catalog databases mapped, then JetTerm) on a copy of
// `before`, the image's files. `after` must leave both databases clean with
// unchanged signatures and data pages, keep one log stream across both
// databases, the checkpoint and every log, and may add only archived logs
// (edbNNNNN.log). Returns the paths to write, in the order to write them.
std::vector<std::string> check_catroot2_recovery(const CatRoot2Files &before, const CatRoot2Files &after);
