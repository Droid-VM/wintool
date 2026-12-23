// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>

class Disk;

namespace wt_disk_ops {
int disk_command(int argc, char **argv);
void format_slice_fat32(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size);
void format_slice_ntfs(Disk &disk, uint64_t start_bytes, uint64_t size_bytes, uint32_t sector_size);
}
