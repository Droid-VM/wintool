// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <functional>

// VHDX files whose blocks are all present, in order and without a gap. What such a file holds is a raw
// disk that starts at `base`, so it is read and written in place like one and never grows. Drivers that
// know a file only by the blocks it had when they opened it, as winvdisks.sys does, need exactly that.
namespace wt_vhdx {
struct Extent {
    uint64_t base = 0, size = 0;
    uint32_t sector = 512;
};
using Progress = std::function<void(uint64_t done, uint64_t total)>; // may throw to give up

bool is_vhdx(int fd);
// Throws unless the file is a consistent VHDX of this kind with no log to replay.
Extent open(int fd);
// Of a dynamic one too, whose blocks get their places when they are written. grow() and shrink() take those as well:
// nothing is written for the new room then, and there is no `base`.
uint64_t virtual_size(int fd);
// Whether grow() and shrink() take it.
bool resizable(int fd);
// Makes the empty regular file such a VHDX of `bytes`, all zero. Every byte is written: a file system may
// report space that was only reserved as unwritten, and it cannot be used without the file system. On f2fs
// the file is pinned before it gets its blocks, so that cleaning never moves them.
Extent create(int fd, uint64_t bytes, uint32_t sector, const Progress &progress);
// Adds written zeros at the end of the disk. Until the last step the file is the disk it was.
Extent grow(int fd, uint64_t bytes, const Progress &progress);
// Takes away the end of the disk, and the blocks that only held that. Nothing may be there any more: neither a
// partition nor the second partition table.
Extent shrink(int fd, uint64_t bytes);
}
