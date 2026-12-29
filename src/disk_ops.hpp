// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <string>

class Disk;

namespace wt_disk_ops {
struct NtfsResizeProbe {
    bool ok = false;
    int64_t used_bytes = -1;
    int64_t min_bytes = -1; // includes windows_free_bytes
    int64_t windows_free_bytes = 0; // free space kept because the volume holds Windows
    bool is_dirty = false;
    bool is_hibernated = false;
    std::string error;
};
struct PartitionSlice {
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t sector_size = 512;
    std::string fs;
};
bool resolve_partition_slice(Disk &disk, int index, PartitionSlice &out, std::string &err);
int disk_command(int argc, char **argv);
int volume_command(int argc, char **argv);
struct NtfsDescription {
    std::string label, refused; // `refused`: why it must not be written, or empty
    bool hibernated = false, journal_open = false, needs_check = false, probe_failed = false;
    uint32_t sector_size = 0, cluster_size = 0;
    uint64_t used_bytes = 0;
};
// Whether an NTFS or FAT volume has a file or a folder. Throws when the volume cannot be read.
bool slice_has(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size, bool fat, const char *path);
NtfsDescription describe_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size);
void label_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size, const std::string &label);
// `label` must have passed check_volume_label(); empty for none.
void format_slice_fat32(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size,
                        const std::string &label);
void format_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size,
                       const std::string &label);
NtfsResizeProbe probe_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size);
void resize_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t layout_size_bytes, uint64_t target_size_bytes, uint32_t sector_size);
bool update_reagent_xml_offset(Disk &disk, const std::string &work_dir, uint64_t ntfs_start, uint64_t ntfs_size,
                               uint32_t sector_size, uint64_t old_rec_offset, uint64_t new_rec_offset);
}
