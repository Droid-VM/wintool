#pragma once
#include <array>
#include <csignal>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

// One writer per job. All offsets here refer to virtual bytes, never container offsets.
// The kernel tells only once that it could not store what was written before, and the next fsync() succeeds without
// it. This one goes on failing: what is lost stays lost until the image is opened again.
class Stored {
    int error = 0;

  public:
    void sync(int fd, const char *what, bool data_only = false);
};
class Disk {
  public:
    explicit Disk(uint64_t size) : size(size) {}
    const uint64_t size;
    // Logical sector size of the block device the disk is (512 or 4096), or of
    // the disk being partitioned. 0 for an existing image file: read_layout
    // then takes it from where the primary GPT header sits.
    uint32_t logical_sector = 0;
    // Where the two partitions start that the user named (partition_nodes.hpp),
    // or 0: read_layout then takes the only ones of their kinds.
    uint64_t esp_start = 0, windows_start = 0;
    virtual ~Disk() = default;
    virtual void read(uint64_t, void *, size_t) = 0;
    virtual void write(uint64_t, const void *, size_t) = 0;
    virtual void sync() = 0;
    // An image still being created in an unnamed temporary file needs no
    // intermediate durability: a crash discards it. Each sync() then only writes
    // buffered metadata, and the caller syncs once before publishing.
    bool deferred_durability = false;
    // A disk in use for long, by somebody who may be cut off at any moment
    // (`disk serve`): whatever is lost then, the image stays one that is right
    // up to the last sync(), and a full file system refuses a write before
    // anything of the image has changed. Costs more syncs. Set before writing.
    bool careful = false;
    // Makes the bytes read as zeros.
    virtual void zero(uint64_t off, uint64_t n);
    // Nobody needs these bytes any more. True if discard() does something.
    virtual bool discards() const { return false; }
    virtual void discard(uint64_t, uint64_t) {}
    // From `off` on, where the next bytes are that something is stored for, or `size`: all before
    // it are zeros. `off` itself where that is not known.
    virtual uint64_t next_stored(uint64_t off) { return off; }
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
    uint32_t sector = 512; // logical sector size: 512, or 4096 (4Kn, e.g. UFS)
};
void range(uint64_t off, uint64_t len, uint64_t size);
// Gives the space of a file or block device back; it reads as zeros then, except
// that a device may keep anything after a `discard`. False if it cannot.
bool release_storage(int fd, uint64_t off, uint64_t n, bool discard);
// `format`: raw, qcow2, or vhdx: one with all its blocks written (see vhdx.hpp), which takes a while and
// calls `progress`. Only a VHDX records `sector`. `dynamic`: a VHDX that starts small and grows.
std::unique_ptr<Disk> create_disk(int fd, uint64_t bytes, const std::string &format, uint32_t sector = 512,
                                  const std::function<void(uint64_t done, uint64_t total)> &progress = {},
                                  bool dynamic = false);
// The largest disk that create_disk makes.
constexpr unsigned max_disk_mib(bool dynamic) { return dynamic ? 2U << 20 : 256U << 10; }
// A block device a build repartitions whole: claimed exclusively; its size and
// logical sector size are the disk's. Bytes the build does not write keep their
// old contents, as on any disk formatted in place: GPT, FAT and NTFS
// structures are written whole and nothing is read back as zero.
std::unique_ptr<Disk> create_device_disk(int fd);
// Reopens the block device exclusively in place of `fd`; its size and sector size.
// The device stays claimed for the whole process, which can open it again.
uint64_t claim_block_device(int fd, bool writable, uint32_t &sector);
void release_block_devices();
// One file system without a partition table: a partition's device node, claimed
// exclusively, or a plain file. A whole disk with partitions is refused.
std::unique_ptr<Disk> open_volume(int fd, bool writable);
// GPT with one ESP, MSR and Windows partition for `sector`-byte sectors (512 or 4096).
Layout partition_disk(Disk &d, uint32_t sector = 512);
// Read-only inspection of a raw or standalone QCOW2 image, or of a block device.
// A block device is reopened exclusively in place of `fd` (refused while mounted).
std::unique_ptr<Disk> open_disk(int fd);
// In-place servicing of an existing raw or standalone QCOW2 v2/v3 image, or of a
// block device holding a raw disk (DISM-style /Set-* operations, bcd edits).
// QCOW2 clusters are appended at the end of the file.
std::unique_ptr<Disk> open_writable_disk(int fd);
// For a command that changes a disk: once it has opened one for writing, SIGINT and SIGTERM do not end the program, nor
// the programs that it starts. It finishes, and is not cancelled then, or stop_if_asked() throws where the file systems
// are whole, with *cancelled set. begin_writing(): for one that changes the file before it opens it as a disk.
void finish_writes(volatile sig_atomic_t *cancelled);
void begin_writing();
void stop_if_asked();
// GPT with 512- or 4096-byte sectors, one EFI system partition and one basic
// data (Windows) partition; MSR, recovery and other partitions may be present.
// Of a disk with esp_start and windows_start, those two, whatever else it has.
Layout read_layout(Disk &disk);
