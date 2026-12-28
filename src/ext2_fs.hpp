// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>

class Disk;

extern "C" {
typedef int (*wt_fs_entry_cb)(const char *name, int is_dir, uint64_t size, uint64_t mtime, uint32_t attributes, void *ctx);
}

namespace wt_ext2_fs {

class Ext2Volume {
  public:
    Ext2Volume(Disk &disk, uint64_t part_offset, uint64_t part_size, bool writable, bool no_symlinks = false);
    ~Ext2Volume();

    Ext2Volume(const Ext2Volume &) = delete;
    Ext2Volume &operator=(const Ext2Volume &) = delete;

    int ls(const char *path, wt_fs_entry_cb cb, void *ctx);
    int get(const char *path, int out_fd, uint64_t *bytes_out);
    int pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out);
    int put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out);
    int mkdir(const char *path, int parents, int *created_out);
    int rm(const char *path, int recursive, uint64_t *removed_out);
    int mv(const char *src, const char *dst);
    int df(uint64_t *total_out, uint64_t *free_out);
    int pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out);
    int truncate(const char *path, uint64_t new_size, uint64_t *size_out);
    int setxattr(const char *path, const char *name, const void *value, size_t len, bool do_flush = true);
    int getxattr(const char *path, const char *name, std::string &value_out);
    int flush();

  private:
    struct Impl;
    Impl *impl_ = nullptr;
};

} // namespace wt_ext2_fs
