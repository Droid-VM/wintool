// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "disk.hpp"
#include <array>
#include <functional>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <vector>

// A Windows on two partitions of a disk that is in use, such as a phone's own
// storage: the disk cannot be claimed whole, and must not be writable whole.
// The view opened here has the size and the GPT of that disk, so everything
// made for a disk works on it, but only the two partitions can be written, each
// through its own device node, which is claimed exclusively. The rest is read
// from the disk's node, opened read-only.
namespace wt_parts {
// What the kernel says about a partition's device node, in bytes.
struct Node {
    bool partition = false; // false: a whole disk, or no block device at all
    bool partitioned = false; // a whole disk the kernel knows partitions of
    uint64_t start = 0, size = 0;
    std::string disk; // its disk's directory under /sys
};
Node node_of(const struct stat &st);

// From now on open_disk() and open_writable_disk() of the node `windows` give
// the view of the two partitions.
// With `reinstall` the Windows partition may hold anything, and with `format_esp`
// the other one too: they are formatted.
void name_pair(const std::string &esp, const std::string &windows, bool reinstall = false, bool format_esp = false);
// The GPT type the Windows partition is said to have (--windows-type GUID), and no
// other is taken then. Without it, it is basic data or recovery. Not every caller
// knows the disk as well as the one who made the partition, and it may be erased.
void expect_type(const std::string &guid);
const std::array<uint8_t, 16> *expected_type(); // as it is on the disk, or nullptr
bool pair_named();
struct Reinstall {
    std::string esp, windows;
    bool format_esp;
};
// The two while Windows is installed anew into them, else nullptr.
const Reinstall *reinstall();
// What this process has written to: "none", "windows", "esp" or "both".
const char *touched();
// Runs once, before the first write to the EFI system partition; if it throws, there is none.
void before_esp(std::function<void()> ask);
void ask_for_esp(); // now, unless it has been
bool is_named_windows(const struct stat &st);
std::unique_ptr<Disk> open_pair(int windows_fd, bool writable);

// A disk of its own made of partitions: an invented GPT, which names them as the
// real one does, and then each partition in turn. All that is not in one of them
// exists in memory only.
std::unique_ptr<Disk> open_set(const std::vector<std::string> &nodes, bool writable);
} // namespace wt_parts
