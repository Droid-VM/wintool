// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "disk.hpp"
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// VHDX files that need more than vhdx.hpp: dynamic ones, ones with a log to replay, and above all
// differencing ones with their parents. The format itself is read and written by winvdisks/, the code of
// winvdisks.sys, so Windows and this tool agree on it.
//
// A parent is in the folder of its child, is named by its relative path alone, is no symbolic link, and is
// the very file the child was made for: its data write GUID says so. It is never written, but by merge().
//
// No object here is for more than one thread at a time: even reading changes the tables that winvdisks/ keeps.
//
// A snapshot is such a parent. DISK keeps its name, which the Windows on it has in its registry:
//     DISK -> DISK's latest snapshot -> ... -> the first one, which has everything
namespace wt_vhdx {
struct Layer {
    std::string name;         // the file, without its folder
    uint64_t size = 0;        // of the disk
    uint64_t file_size = 0;   // of the file
    uint64_t allocated = 0;   // what the file takes of the storage
};

// `owns`: close fd with the disk, and when this throws leave it open.
std::unique_ptr<Disk> open_chain(int fd, bool writable, bool owns);
// Makes the empty regular file a VHDX of `bytes` that has no blocks yet, and gets each with the first write to it.
void create_dynamic(int fd, uint64_t bytes, uint32_t sector);
// The file itself first, then its parents.
std::vector<Layer> chain(const std::string &path);

// Makes `child`, a new file, a disk that differs from `parent` in nothing yet. Nothing may write to the parent
// from now on. Both are in one folder. `prepare` gets the path of the new disk before it has its name: if that
// throws, or is cut off, there is no `child`.
void derive(const std::string &parent, const std::string &child, const std::function<void(const std::string &)> &prepare = {});
// Keeps what is on `disk` now as `frozen`, a new name in the same folder. A power cut leaves either the disk as
// it was, or the snapshot and the disk on top of it.
void snapshot(const std::string &disk, const std::string &frozen);
// Forgets what was written to `disk` since its latest snapshot, or goes on from `snapshot`, any other one of its
// family. An empty name is refused: it is a mistake, and the latest snapshot could be the wrong one.
void revert(const std::string &disk, const std::optional<std::string> &snapshot = {});
// Puts what `disk` has into `parent`, which takes the name of `disk`: that snapshot is no more, and everything else
// reads as before. `disk` may be a snapshot itself. Refused when another file in the folder has that parent, or could
// have. From the first change on the parent is no snapshot any more, so after a merge that was cut off all that would
// take it for one is refused, and only the same merge goes on. `disk` reads right meanwhile.
void merge(const std::string &disk, const std::string &parent,
           const std::function<void(uint64_t done, uint64_t total)> &progress = {});
}
