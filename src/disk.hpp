#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <string>

// One writer per job. All offsets here refer to virtual bytes, never container offsets.
class Disk {
  public:
    explicit Disk(uint64_t size) : size(size) {}
    const uint64_t size;
    virtual ~Disk() = default;
    virtual void read(uint64_t, void *, size_t) = 0;
    virtual void write(uint64_t, const void *, size_t) = 0;
    virtual void sync() = 0;
    // An image still being created in an unnamed temporary file needs no
    // intermediate durability: a crash discards it. Each sync() then only writes
    // buffered metadata, and the caller syncs once before publishing.
    bool deferred_durability = false;
};
struct Slice {
    Disk &disk;
    uint64_t start, size;
    void read(uint64_t off, void *p, size_t n) const;
    void write(uint64_t off, const void *p, size_t n) const;
};
struct Layout {
    Slice esp, windows;
    std::array<uint8_t, 16> disk_id, esp_id, os_id;
};
void range(uint64_t off, uint64_t len, uint64_t size);
std::unique_ptr<Disk> create_disk(int fd, uint64_t bytes, const std::string &format);
Layout partition_disk(Disk &d);
// Read-only inspection of local disks in the standalone format emitted by this tool.
std::unique_ptr<Disk> open_disk(int fd);
// In-place servicing of an existing raw or standalone QCOW2 v2/v3 image (DISM-style
// /Set-* operations, bcd edits). QCOW2 clusters are appended at the end of the file.
std::unique_ptr<Disk> open_writable_disk(int fd);
Layout read_layout(Disk &disk);
