// SPDX-License-Identifier: GPL-3.0-or-later
#include "ext2_fs.hpp"
#include "disk.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

#ifdef WT_HAVE_EXT2FS
#include <ext2fs/ext2fs.h>
#include <ext2fs/ext2_ext_attr.h>
#include <ext2fs/ext2_io.h>
#endif

namespace wt_ext2_fs {

#ifndef WT_HAVE_EXT2FS

struct Ext2Volume::Impl {};

Ext2Volume::Ext2Volume(Disk &, uint64_t, uint64_t, bool, bool) {
    throw std::runtime_error("ext2/ext3/ext4 support was not compiled into wintool (missing libext2fs)");
}
Ext2Volume::~Ext2Volume() = default;
int Ext2Volume::ls(const char *, wt_fs_entry_cb, void *) { errno = ENOSYS; return -1; }
int Ext2Volume::get(const char *, int, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::pread(const char *, uint64_t, uint64_t, int, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::put(const char *, int, int, int *, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::mkdir(const char *, int, int *) { errno = ENOSYS; return -1; }
int Ext2Volume::rm(const char *, int, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::mv(const char *, const char *) { errno = ENOSYS; return -1; }
int Ext2Volume::df(uint64_t *, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::pwrite(const char *, uint64_t, int, uint64_t *, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::truncate(const char *, uint64_t, uint64_t *) { errno = ENOSYS; return -1; }
int Ext2Volume::setxattr(const char *, const char *, const void *, size_t, bool) { errno = ENOSYS; return -1; }
int Ext2Volume::getxattr(const char *, const char *, std::string &) { errno = ENOSYS; return -1; }
int Ext2Volume::flush() { errno = ENOSYS; return -1; }

#else

namespace {

struct WtIoContext {
    Disk *disk = nullptr;
    uint64_t part_offset = 0;
    uint64_t part_size = 0;
    bool writable = false;
};

// Thread-local handoff for ext2fs_open2's io_manager open callback.
thread_local WtIoContext g_pending_io{};
extern struct struct_io_manager g_wt_io_manager;

errcode_t wt_io_open(const char *name, int flags, io_channel *channel) {
    if (!g_pending_io.disk) return EINVAL;
    io_channel io = nullptr;
    errcode_t rc = ext2fs_get_mem(sizeof(struct struct_io_channel), &io);
    if (rc) return rc;
    std::memset(io, 0, sizeof(struct struct_io_channel));
    io->magic = EXT2_ET_MAGIC_IO_CHANNEL;
    io->manager = &g_wt_io_manager;
    io->block_size = 1024;
    io->flags = flags;
    size_t nlen = std::strlen(name) + 1;
    rc = ext2fs_get_mem(nlen, &io->name);
    if (rc) {
        ext2fs_free_mem(&io);
        return rc;
    }
    std::memcpy(io->name, name, nlen);
    auto *ctx = new WtIoContext(g_pending_io);
    io->private_data = ctx;
    *channel = io;
    return 0;
}

errcode_t wt_io_close(io_channel channel) {
    if (!channel) return 0;
    errcode_t sync_rc = 0;
    auto *ctx = static_cast<WtIoContext *>(channel->private_data);
    if (ctx) {
        if (ctx->writable && ctx->disk) {
            try {
                ctx->disk->sync();
            } catch (...) {
                sync_rc = EIO;
            }
        }
        delete ctx;
        channel->private_data = nullptr;
    }
    if (channel->name) ext2fs_free_mem(&channel->name);
    ext2fs_free_mem(&channel);
    return sync_rc;
}

errcode_t wt_io_set_blksize(io_channel channel, int blksize) {
    if (!channel || blksize <= 0) return EINVAL;
    channel->block_size = blksize;
    return 0;
}

errcode_t wt_io_read_blk64(io_channel channel, unsigned long long block, int count, void *data) {
    if (!channel || !channel->private_data) return EINVAL;
    auto *ctx = static_cast<WtIoContext *>(channel->private_data);
    const uint64_t bytes = (count < 0) ? uint64_t(-count) : uint64_t(count) * uint64_t(channel->block_size);
    const uint64_t off = uint64_t(block) * uint64_t(channel->block_size);
    if (off > ctx->part_size || bytes > ctx->part_size - off) return EXT2_ET_SHORT_READ;
    try {
        ctx->disk->read(ctx->part_offset + off, data, size_t(bytes));
    } catch (...) {
        return EIO;
    }
    return 0;
}

errcode_t wt_io_read_blk(io_channel channel, unsigned long block, int count, void *data) {
    return wt_io_read_blk64(channel, block, count, data);
}

errcode_t wt_io_write_blk64(io_channel channel, unsigned long long block, int count, const void *data) {
    if (!channel || !channel->private_data) return EINVAL;
    auto *ctx = static_cast<WtIoContext *>(channel->private_data);
    if (!ctx->writable) return EROFS;
    const uint64_t bytes = (count < 0) ? uint64_t(-count) : uint64_t(count) * uint64_t(channel->block_size);
    const uint64_t off = uint64_t(block) * uint64_t(channel->block_size);
    if (off > ctx->part_size || bytes > ctx->part_size - off) return EXT2_ET_SHORT_WRITE;
    try {
        ctx->disk->write(ctx->part_offset + off, data, size_t(bytes));
    } catch (...) {
        return EIO;
    }
    return 0;
}

errcode_t wt_io_write_blk(io_channel channel, unsigned long block, int count, const void *data) {
    return wt_io_write_blk64(channel, block, count, data);
}

errcode_t wt_io_flush(io_channel channel) {
    if (!channel || !channel->private_data) return 0;
    auto *ctx = static_cast<WtIoContext *>(channel->private_data);
    if (ctx->writable && ctx->disk) {
        try {
            ctx->disk->sync();
        } catch (...) {
            return EIO;
        }
    }
    return 0;
}

errcode_t wt_io_cache_readahead(io_channel, unsigned long long, unsigned long long) { return 0; }

struct struct_io_manager g_wt_io_manager = {
    .magic = EXT2_ET_MAGIC_IO_MANAGER,
    .name = "wintool-disk-io",
    .open = wt_io_open,
    .close = wt_io_close,
    .set_blksize = wt_io_set_blksize,
    .read_blk = wt_io_read_blk,
    .write_blk = wt_io_write_blk,
    .flush = wt_io_flush,
    .write_byte = nullptr,
    .set_option = nullptr,
    .get_stats = nullptr,
    .read_blk64 = wt_io_read_blk64,
    .write_blk64 = wt_io_write_blk64,
    .discard = nullptr,
    .cache_readahead = wt_io_cache_readahead,
    .zeroout = nullptr,
};

int errcode_to_errno(errcode_t rc) {
    if (rc == 0) return 0;
    if (rc == EXT2_ET_FILE_NOT_FOUND) return ENOENT;
    if (rc == EXT2_ET_FILE_EXISTS) return EEXIST;
    if (rc == EXT2_ET_NO_DIRECTORY) return ENOTDIR;
    if (rc == EXT2_ET_DIR_NO_SPACE || rc == EXT2_ET_BLOCK_ALLOC_FAIL || rc == EXT2_ET_INODE_ALLOC_FAIL) return ENOSPC;
    if (rc == EXT2_ET_RO_FILSYS) return EROFS;
    if (rc > 0 && rc < 256) return int(rc);
    return EIO;
}

int write_all_fd(int fd, const uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = ::write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += size_t(w);
    }
    return 0;
}

std::string strip_leading_slash(const char *p) {
    if (!p) return "";
    std::string s(p);
    while (!s.empty() && s.front() == '/') s.erase(s.begin());
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

void split_parent_leaf(const std::string &rel, std::string &parent, std::string &leaf) {
    auto pos = rel.rfind('/');
    if (pos == std::string::npos) {
        parent.clear();
        leaf = rel;
    } else {
        parent = rel.substr(0, pos);
        leaf = rel.substr(pos + 1);
    }
}

errcode_t resolve_path(ext2_filsys fs, const std::string &rel, ext2_ino_t *out_ino, bool no_symlinks) {
    if (rel.empty()) {
        *out_ino = EXT2_ROOT_INO;
        return 0;
    }
    if (!no_symlinks) {
        return ext2fs_namei(fs, EXT2_ROOT_INO, EXT2_ROOT_INO, rel.c_str(), out_ino);
    }
    ext2_ino_t cur = EXT2_ROOT_INO;
    size_t i = 0;
    while (i < rel.size()) {
        size_t j = rel.find('/', i);
        if (j == std::string::npos) j = rel.size();
        std::string seg = rel.substr(i, j - i);
        const bool has_more = (j < rel.size());
        i = j + 1;
        if (seg.empty() || seg == ".") continue;
        if (seg == "..") return EINVAL;
        ext2_ino_t next = 0;
        errcode_t rc = ext2fs_lookup(fs, cur, seg.c_str(), int(seg.size()), nullptr, &next);
        if (rc) return rc;
        struct ext2_inode st {};
        rc = ext2fs_read_inode(fs, next, &st);
        if (rc) return rc;
        if (LINUX_S_ISLNK(st.i_mode)) return ELOOP;
        if (has_more && !LINUX_S_ISDIR(st.i_mode)) return EXT2_ET_NO_DIRECTORY;
        cur = next;
    }
    *out_ino = cur;
    return 0;
}

errcode_t link_with_expand(ext2_filsys fs, ext2_ino_t dir, const char *name, ext2_ino_t ino, int flags) {
    // libext2fs keeps only the low byte of the length.
    if (std::strlen(name) > EXT2_NAME_LEN) return ENAMETOOLONG;
    errcode_t rc = ext2fs_link(fs, dir, name, ino, flags);
    if (rc == EXT2_ET_DIR_NO_SPACE) {
        rc = ext2fs_expand_dir(fs, dir);
        if (!rc) rc = ext2fs_link(fs, dir, name, ino, flags);
    }
    return rc;
}

errcode_t mkdir_with_expand(ext2_filsys fs, ext2_ino_t parent, const char *name) {
    if (std::strlen(name) > EXT2_NAME_LEN) return ENAMETOOLONG;
    errcode_t rc = ext2fs_mkdir(fs, parent, 0, name);
    if (rc == EXT2_ET_DIR_NO_SPACE) {
        rc = ext2fs_expand_dir(fs, parent);
        if (!rc) rc = ext2fs_mkdir(fs, parent, 0, name);
    }
    if (rc) return rc;
    // Inherit parent directory uid/gid (including high 16 bits) and setgid bit.
    struct ext2_inode p_in {}, c_in {};
    ext2_ino_t child_ino = 0;
    rc = ext2fs_lookup(fs, parent, name, int(std::strlen(name)), nullptr, &child_ino);
    if (rc) return rc;
    rc = ext2fs_read_inode(fs, parent, &p_in);
    if (!rc) rc = ext2fs_read_inode(fs, child_ino, &c_in);
    if (!rc) {
        c_in.i_uid = p_in.i_uid;
        c_in.i_gid = p_in.i_gid;
        c_in.osd2.linux2.l_i_uid_high = p_in.osd2.linux2.l_i_uid_high;
        c_in.osd2.linux2.l_i_gid_high = p_in.osd2.linux2.l_i_gid_high;
        if (p_in.i_mode & 02000) c_in.i_mode |= 02000;
        rc = ext2fs_write_inode(fs, child_ino, &c_in);
    }
    return rc;
}

int filetype_from_mode(uint16_t mode) {
    if (LINUX_S_ISREG(mode)) return EXT2_FT_REG_FILE;
    if (LINUX_S_ISDIR(mode)) return EXT2_FT_DIR;
    if (LINUX_S_ISLNK(mode)) return EXT2_FT_SYMLINK;
    if (LINUX_S_ISCHR(mode)) return EXT2_FT_CHRDEV;
    if (LINUX_S_ISBLK(mode)) return EXT2_FT_BLKDEV;
    if (LINUX_S_ISFIFO(mode)) return EXT2_FT_FIFO;
    if (LINUX_S_ISSOCK(mode)) return EXT2_FT_SOCK;
    return EXT2_FT_UNKNOWN;
}

// Release external xattr block (i_file_acl) if present on an inode being freed.
errcode_t release_inode_xattr_block(ext2_filsys fs, struct ext2_inode &inode) {
    blk64_t xattr_blk = ext2fs_file_acl_block(fs, &inode);
    if (xattr_blk == 0) return 0;

    std::vector<char> blk_buf(fs->blocksize);
    errcode_t rc = ext2fs_read_ext_attr3(fs, xattr_blk, blk_buf.data(), 0);
    if (rc) return rc;

    auto *hdr = reinterpret_cast<struct ext2_ext_attr_header *>(blk_buf.data());
    if (hdr->h_magic == EXT2_EXT_ATTR_MAGIC) {
        if (hdr->h_refcount > 1) {
            hdr->h_refcount--;
            rc = ext2fs_write_ext_attr3(fs, xattr_blk, blk_buf.data(), 0);
            if (rc) return rc;
        } else {
            ext2fs_block_alloc_stats2(fs, xattr_blk, -1);
        }
    }
    ext2fs_file_acl_block_set(fs, &inode, 0);
    // Decrement i_blocks for the released xattr block if accounted.
    unsigned int blk_sectors = fs->blocksize / 512;
    if (inode.i_blocks >= blk_sectors) {
        inode.i_blocks -= blk_sectors;
    }
    return 0;
}

// Safely free an inode's data blocks (ONLY when it actually owns blocks: never fast symlinks,
// device nodes, FIFOs, sockets, or inline_data files) plus any external xattr block.
errcode_t release_inode_resources(ext2_filsys fs, ext2_ino_t ino, struct ext2_inode &inode, bool is_dir) {
    errcode_t rc = release_inode_xattr_block(fs, inode);
    if (rc) return rc;

    const bool has_inline = (inode.i_flags & EXT4_INLINE_DATA_FL) != 0;
    if (!has_inline && ext2fs_inode_has_valid_blocks2(fs, &inode)) {
        rc = ext2fs_punch(fs, ino, &inode, nullptr, 0, ~0ULL);
        if (rc) return rc;
        // Re-read inode after punch so i_blocks / i_block updates are preserved.
        rc = ext2fs_read_inode(fs, ino, &inode);
        if (rc) return rc;
    }
    inode.i_links_count = 0;
    inode.i_dtime = uint32_t(std::time(nullptr));
    rc = ext2fs_write_inode(fs, ino, &inode);
    if (rc) return rc;
    ext2fs_inode_alloc_stats2(fs, ino, -1, is_dir ? 1 : 0);
    return 0;
}

errcode_t remove_inode_recursive(ext2_filsys fs, ext2_ino_t parent_ino, const std::string &name,
                                 ext2_ino_t ino, bool recursive, uint64_t *removed_out) {
    struct ext2_inode inode {};
    errcode_t rc = ext2fs_read_inode(fs, ino, &inode);
    if (rc) return rc;

    if (LINUX_S_ISDIR(inode.i_mode)) {
        struct Child {
            std::string name;
            ext2_ino_t ino;
        };
        std::vector<Child> children;
        auto cb = +[](ext2_ino_t, int, struct ext2_dir_entry *de, int, int, char *, void *priv) -> int {
            int nlen = ext2fs_dirent_name_len(de);
            if (nlen == 1 && de->name[0] == '.') return 0;
            if (nlen == 2 && de->name[0] == '.' && de->name[1] == '.') return 0;
            auto *list = static_cast<std::vector<Child> *>(priv);
            list->push_back({std::string(de->name, size_t(nlen)), de->inode});
            return 0;
        };
        rc = ext2fs_dir_iterate2(fs, ino, 0, nullptr, cb, &children);
        if (rc) return rc;
        if (!children.empty() && !recursive) return ENOTEMPTY;
        for (const auto &ch : children) {
            rc = remove_inode_recursive(fs, ino, ch.name, ch.ino, true, removed_out);
            if (rc) return rc;
        }
        rc = ext2fs_unlink(fs, parent_ino, name.c_str(), ino, 0);
        if (rc) return rc;
        struct ext2_inode p_inode {};
        rc = ext2fs_read_inode(fs, parent_ino, &p_inode);
        if (rc) return rc;
        if (p_inode.i_links_count > 1) {
            p_inode.i_links_count--;
            p_inode.i_mtime = p_inode.i_ctime = uint32_t(std::time(nullptr));
            rc = ext2fs_write_inode(fs, parent_ino, &p_inode);
            if (rc) return rc;
        }
        rc = release_inode_resources(fs, ino, inode, true);
        if (rc) return rc;
        if (removed_out) (*removed_out)++;
        return 0;
    }

    rc = ext2fs_unlink(fs, parent_ino, name.c_str(), ino, 0);
    if (rc) return rc;
    if (inode.i_links_count > 0) inode.i_links_count--;
    if (inode.i_links_count == 0) {
        rc = release_inode_resources(fs, ino, inode, false);
        if (rc) return rc;
    } else {
        inode.i_ctime = uint32_t(std::time(nullptr));
        rc = ext2fs_write_inode(fs, ino, &inode);
        if (rc) return rc;
    }
    if (removed_out) (*removed_out)++;
    return 0;
}

// Copy xattrs (both inline in-inode and external i_file_acl) from src_ino to dst_ino.
errcode_t copy_inode_xattrs(ext2_filsys fs, ext2_ino_t src_ino, ext2_ino_t dst_ino) {
    struct ext2_xattr_handle *src_h = nullptr;
    errcode_t rc = ext2fs_xattrs_open(fs, src_ino, &src_h);
    if (rc) return rc;
    rc = ext2fs_xattrs_read(src_h);
    if (rc) {
        ext2fs_xattrs_close(&src_h);
        return rc;
    }

    struct CopyCtx {
        ext2_filsys fs;
        ext2_ino_t dst_ino;
        struct ext2_xattr_handle *dst_h = nullptr;
        errcode_t err = 0;
        size_t count = 0;
    } cctx{fs, dst_ino, nullptr, 0, 0};

    auto iter = +[](char *name, char *value, size_t value_len, void *data) -> int {
        auto *st = static_cast<CopyCtx *>(data);
        if (!st->dst_h) {
            st->err = ext2fs_xattrs_open(st->fs, st->dst_ino, &st->dst_h);
            if (!st->err) st->err = ext2fs_xattrs_read(st->dst_h);
            if (st->err) return XATTR_ABORT;
        }
        st->err = ext2fs_xattr_set(st->dst_h, name, value, value_len);
        if (st->err) return XATTR_ABORT;
        st->count++;
        return 0;
    };

    rc = ext2fs_xattrs_iterate(src_h, iter, &cctx);
    ext2fs_xattrs_close(&src_h);
    if (cctx.err) rc = cctx.err;
    if (cctx.dst_h) {
        if (!rc && cctx.count > 0) {
            rc = ext2fs_xattrs_write(cctx.dst_h);
        }
        errcode_t crc = ext2fs_xattrs_close(&cctx.dst_h);
        if (!rc) rc = crc;
    }
    return rc;
}

// Read full inode (supports large inodes with crtime / extra fields).
errcode_t read_full_inode(ext2_filsys fs, ext2_ino_t ino, std::vector<uint8_t> &buf) {
    int isz = EXT2_INODE_SIZE(fs->super);
    if (isz < int(sizeof(struct ext2_inode))) isz = int(sizeof(struct ext2_inode));
    buf.assign(size_t(isz), 0);
    return ext2fs_read_inode_full(fs, ino, reinterpret_cast<struct ext2_inode *>(buf.data()), isz);
}

errcode_t write_full_inode(ext2_filsys fs, ext2_ino_t ino, std::vector<uint8_t> &buf) {
    return ext2fs_write_inode_full(fs, ino, reinterpret_cast<struct ext2_inode *>(buf.data()), int(buf.size()));
}

void copy_uid_gid(const struct ext2_inode &src, struct ext2_inode &dst) {
    dst.i_uid = src.i_uid;
    dst.i_gid = src.i_gid;
    dst.osd2.linux2.l_i_uid_high = src.osd2.linux2.l_i_uid_high;
    dst.osd2.linux2.l_i_gid_high = src.osd2.linux2.l_i_gid_high;
}

// Preserve mode, uid/gid (32-bit), crtime, and safe flags from old_buf onto new_buf.
void preserve_overwrite_metadata(ext2_filsys fs, const std::vector<uint8_t> &old_buf, std::vector<uint8_t> &new_buf) {
    const auto *old_in = reinterpret_cast<const struct ext2_inode_large *>(old_buf.data());
    auto *new_in = reinterpret_cast<struct ext2_inode_large *>(new_buf.data());
    new_in->i_mode = uint16_t(LINUX_S_IFREG | (old_in->i_mode & 07777));
    copy_uid_gid(*reinterpret_cast<const struct ext2_inode *>(old_in),
                 *reinterpret_cast<struct ext2_inode *>(new_in));
    constexpr uint32_t kPreservedFlags =
        EXT2_SYNC_FL | EXT2_NODUMP_FL | EXT2_NOATIME_FL | EXT2_DIRSYNC_FL | EXT4_PROJINHERIT_FL;
    new_in->i_flags = (new_in->i_flags & ~kPreservedFlags) | (old_in->i_flags & kPreservedFlags);

    const size_t crtime_end = offsetof(struct ext2_inode_large, i_crtime_extra) + sizeof(new_in->i_crtime_extra);
    if (old_buf.size() >= crtime_end && new_buf.size() >= crtime_end &&
        size_t(EXT2_GOOD_OLD_INODE_SIZE) + old_in->i_extra_isize >= crtime_end &&
        size_t(EXT2_GOOD_OLD_INODE_SIZE) + new_in->i_extra_isize >= crtime_end) {
        new_in->i_crtime = old_in->i_crtime;
        new_in->i_crtime_extra = old_in->i_crtime_extra;
    }
    (void)fs;
}

// Create a brand new regular file in `parent_ino` under `name`, stream `in_fd` into it, and
// clean up completely on any write/ENOSPC/flush error so nothing leaks.
errcode_t create_and_write_file(ext2_filsys fs, ext2_ino_t parent_ino, const std::string &name,
                                int in_fd, ext2_ino_t *out_ino, uint64_t *bytes_out) {
    struct ext2_inode parent_inode {};
    errcode_t rc = ext2fs_read_inode(fs, parent_ino, &parent_inode);
    if (rc) return rc;

    ext2_ino_t ino = 0;
    rc = ext2fs_new_inode(fs, parent_ino, LINUX_S_IFREG | 0644, nullptr, &ino);
    if (rc) return rc;

    struct ext2_inode inode {};
    inode.i_mode = LINUX_S_IFREG | 0644;
    inode.i_links_count = 1;
    copy_uid_gid(parent_inode, inode);
    uint32_t now = uint32_t(std::time(nullptr));
    inode.i_atime = inode.i_ctime = inode.i_mtime = now;
    if (ext2fs_has_feature_extents(fs->super)) {
        inode.i_flags |= EXT4_EXTENTS_FL;
        // Puts an empty extent tree in the inode. Without it an empty file is corrupt.
        ext2_extent_handle_t handle = nullptr;
        rc = ext2fs_extent_open2(fs, ino, &inode, &handle);
        if (rc) return rc;
        ext2fs_extent_free(handle);
    }
    rc = ext2fs_write_new_inode(fs, ino, &inode);
    if (rc) return rc;
    ext2fs_inode_alloc_stats2(fs, ino, +1, 0);

    rc = link_with_expand(fs, parent_ino, name.c_str(), ino, EXT2_FT_REG_FILE);
    if (rc) {
        ext2fs_inode_alloc_stats2(fs, ino, -1, 0);
        return rc;
    }

    auto cleanup_new_file = [&]() {
        (void)ext2fs_unlink(fs, parent_ino, name.c_str(), ino, 0);
        struct ext2_inode cur {};
        if (ext2fs_read_inode(fs, ino, &cur) == 0) {
            (void)release_inode_resources(fs, ino, cur, false);
        }
        (void)ext2fs_flush(fs);
    };

    ext2_file_t ef = nullptr;
    rc = ext2fs_file_open(fs, ino, EXT2_FILE_WRITE, &ef);
    if (rc) {
        cleanup_new_file();
        return rc;
    }

    std::vector<uint8_t> buf(65536);
    uint64_t total = 0;
    if (in_fd >= 0) for (;;) {
        ssize_t r = ::read(in_fd, buf.data(), buf.size());
        if (r < 0) {
            if (errno == EINTR) continue;
            errcode_t saved = errno;
            (void)ext2fs_file_close(ef);
            cleanup_new_file();
            return saved;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < size_t(r)) {
            unsigned int written = 0;
            rc = ext2fs_file_write(ef, buf.data() + off, static_cast<unsigned int>(size_t(r) - off), &written);
            if (rc) {
                (void)ext2fs_file_close(ef);
                cleanup_new_file();
                return rc;
            }
            if (written == 0) {
                (void)ext2fs_file_close(ef);
                cleanup_new_file();
                return ENOSPC;
            }
            off += written;
            total += written;
        }
    }
    rc = ext2fs_file_set_size2(ef, total);
    if (rc) {
        (void)ext2fs_file_close(ef);
        cleanup_new_file();
        return rc;
    }
    rc = ext2fs_file_close(ef);
    if (rc) {
        cleanup_new_file();
        return rc;
    }

    struct ext2_inode final_inode {};
    rc = ext2fs_read_inode(fs, ino, &final_inode);
    if (rc) {
        cleanup_new_file();
        return rc;
    }
    final_inode.i_mtime = final_inode.i_ctime = uint32_t(std::time(nullptr));
    rc = ext2fs_write_inode(fs, ino, &final_inode);
    if (rc) {
        cleanup_new_file();
        return rc;
    }
    if (out_ino) *out_ino = ino;
    if (bytes_out) *bytes_out = total;
    return 0;
}

} // namespace

struct Ext2Volume::Impl {
    ext2_filsys fs = nullptr;
    bool writable = false;
    bool no_symlinks = false;
};

Ext2Volume::Ext2Volume(Disk &disk, uint64_t part_offset, uint64_t part_size, bool writable, bool no_symlinks)
    : impl_(new Impl()) {
    impl_->writable = writable;
    impl_->no_symlinks = no_symlinks;
    g_pending_io = WtIoContext{&disk, part_offset, part_size, writable};
    int flags = EXT2_FLAG_64BITS | (writable ? EXT2_FLAG_RW : 0);
    errcode_t rc = ext2fs_open2("wt_ext2", nullptr, flags, 0, 0, &g_wt_io_manager, &impl_->fs);
    g_pending_io = WtIoContext{};
    if (rc) {
        delete impl_;
        impl_ = nullptr;
        throw std::runtime_error("failed to open ext2/3/4 filesystem (errcode " + std::to_string(rc) + ")");
    }
    if (writable) {
        auto *sb = impl_->fs->super;
        const bool needs_recovery = ext2fs_has_feature_journal_needs_recovery(sb);
        const bool not_clean = (sb->s_state & EXT2_VALID_FS) == 0;
        const bool has_errors = (sb->s_state & EXT2_ERROR_FS) != 0;
        if (needs_recovery || not_clean || has_errors) {
            // Do NOT flush or write anything: close cleanly so image bytes remain untouched.
            impl_->fs->flags &= ~EXT2_FLAG_DIRTY;
            ext2fs_free(impl_->fs);
            impl_->fs = nullptr;
            delete impl_;
            impl_ = nullptr;
            throw std::runtime_error(
                "ext2/3/4 filesystem is dirty or needs journal recovery; please boot and cleanly shut down the VM first");
        }
        rc = ext2fs_read_inode_bitmap(impl_->fs);
        if (!rc) rc = ext2fs_read_block_bitmap(impl_->fs);
        if (rc) {
            ext2fs_close_free(&impl_->fs);
            delete impl_;
            impl_ = nullptr;
            throw std::runtime_error("failed to load ext2/3/4 allocation bitmaps (errcode " + std::to_string(rc) + ")");
        }
    }
}

Ext2Volume::~Ext2Volume() {
    if (impl_) {
        if (impl_->fs) {
            ext2fs_close_free(&impl_->fs);
        }
        delete impl_;
        impl_ = nullptr;
    }
}

int Ext2Volume::ls(const char *path, wt_fs_entry_cb cb, void *ctx) {
    const std::string rel = strip_leading_slash(path);
    ext2_ino_t ino = 0;
    errcode_t rc = resolve_path(impl_->fs, rel, &ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    struct ext2_inode dir_inode {};
    rc = ext2fs_read_inode(impl_->fs, ino, &dir_inode);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (!LINUX_S_ISDIR(dir_inode.i_mode)) { errno = ENOTDIR; return -1; }

    struct LsCtx {
        ext2_filsys fs;
        wt_fs_entry_cb cb;
        void *ctx;
        int cb_rc = 0;
    } state{impl_->fs, cb, ctx, 0};

    auto iter = +[](ext2_ino_t, int, struct ext2_dir_entry *de, int, int, char *, void *priv) -> int {
        auto *st = static_cast<LsCtx *>(priv);
        int nlen = ext2fs_dirent_name_len(de);
        if (nlen <= 0) return 0;
        if (nlen == 1 && de->name[0] == '.') return 0;
        if (nlen == 2 && de->name[0] == '.' && de->name[1] == '.') return 0;
        std::string name(de->name, size_t(nlen));
        struct ext2_inode child {};
        if (ext2fs_read_inode(st->fs, de->inode, &child) != 0) return 0;
        int is_dir = LINUX_S_ISDIR(child.i_mode) ? 1 : 0;
        uint64_t size = is_dir ? 0 : uint64_t(EXT2_I_SIZE(&child));
        uint64_t mtime = uint64_t(child.i_mtime);
        int r = st->cb(name.c_str(), is_dir, size, mtime, LINUX_S_ISLNK(child.i_mode) ? 0x400 : 0, st->ctx);
        if (r != 0) {
            st->cb_rc = r;
            return DIRENT_ABORT;
        }
        return 0;
    };
    rc = ext2fs_dir_iterate2(impl_->fs, ino, 0, nullptr, iter, &state);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (state.cb_rc != 0) { errno = EIO; return -1; }
    return 0;
}

int Ext2Volume::get(const char *path, int out_fd, uint64_t *bytes_out) {
    if (bytes_out) *bytes_out = 0;
    const std::string rel = strip_leading_slash(path);
    ext2_ino_t ino = 0;
    errcode_t rc = resolve_path(impl_->fs, rel, &ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    struct ext2_inode inode {};
    rc = ext2fs_read_inode(impl_->fs, ino, &inode);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (LINUX_S_ISDIR(inode.i_mode)) { errno = EISDIR; return -1; }
    if (!LINUX_S_ISREG(inode.i_mode)) { errno = EINVAL; return -1; }

    ext2_file_t ef = nullptr;
    rc = ext2fs_file_open(impl_->fs, ino, 0, &ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    std::vector<uint8_t> buf(65536);
    uint64_t total = 0;
    for (;;) {
        unsigned int got = 0;
        rc = ext2fs_file_read(ef, buf.data(), static_cast<unsigned int>(buf.size()), &got);
        if (rc) {
            ext2fs_file_close(ef);
            errno = errcode_to_errno(rc);
            return -1;
        }
        if (got == 0) break;
        if (write_all_fd(out_fd, buf.data(), got) != 0) {
            int saved = errno;
            ext2fs_file_close(ef);
            errno = saved;
            return -1;
        }
        total += got;
    }
    rc = ext2fs_file_close(ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (bytes_out) *bytes_out = total;
    return 0;
}

int Ext2Volume::pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out) {
    if (bytes_out) *bytes_out = 0;
    const std::string rel = strip_leading_slash(path);
    ext2_ino_t ino = 0;
    errcode_t rc = resolve_path(impl_->fs, rel, &ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    struct ext2_inode inode {};
    rc = ext2fs_read_inode(impl_->fs, ino, &inode);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (LINUX_S_ISDIR(inode.i_mode)) { errno = EISDIR; return -1; }
    if (!LINUX_S_ISREG(inode.i_mode)) { errno = EINVAL; return -1; }

    const uint64_t fsize = uint64_t(EXT2_I_SIZE(&inode));
    if (offset >= fsize || length == 0) return 0;
    uint64_t remaining = std::min<uint64_t>(length, fsize - offset);

    ext2_file_t ef = nullptr;
    rc = ext2fs_file_open(impl_->fs, ino, 0, &ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_file_llseek(ef, offset, EXT2_SEEK_SET, nullptr);
    if (rc) {
        ext2fs_file_close(ef);
        errno = errcode_to_errno(rc);
        return -1;
    }

    std::vector<uint8_t> buf(65536);
    uint64_t total = 0;
    while (remaining > 0) {
        unsigned int want = static_cast<unsigned int>(std::min<uint64_t>(remaining, buf.size()));
        unsigned int got = 0;
        rc = ext2fs_file_read(ef, buf.data(), want, &got);
        if (rc) {
            ext2fs_file_close(ef);
            errno = errcode_to_errno(rc);
            return -1;
        }
        if (got == 0) break;
        if (write_all_fd(out_fd, buf.data(), got) != 0) {
            int saved = errno;
            ext2fs_file_close(ef);
            errno = saved;
            return -1;
        }
        total += got;
        remaining -= got;
    }
    rc = ext2fs_file_close(ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (bytes_out) *bytes_out = total;
    return 0;
}

int Ext2Volume::put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out) {
    if (overwritten_out) *overwritten_out = 0;
    if (bytes_out) *bytes_out = 0;
    if (!impl_->writable) { errno = EROFS; return -1; }

    const std::string rel = strip_leading_slash(path);
    if (rel.empty()) { errno = EISDIR; return -1; }
    std::string parent_rel, leaf;
    split_parent_leaf(rel, parent_rel, leaf);
    if (leaf.empty()) { errno = EINVAL; return -1; }

    ext2_ino_t parent_ino = 0;
    errcode_t rc = resolve_path(impl_->fs, parent_rel, &parent_ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    ext2_ino_t existing_ino = 0;
    errcode_t lrc = ext2fs_lookup(impl_->fs, parent_ino, leaf.c_str(), int(leaf.size()), nullptr, &existing_ino);
    bool existed = (lrc == 0);
    std::vector<uint8_t> old_full_buf;
    if (existed) {
        if (!overwrite) { errno = EEXIST; return -1; }
        rc = read_full_inode(impl_->fs, existing_ino, old_full_buf);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        const auto *existing = reinterpret_cast<const struct ext2_inode *>(old_full_buf.data());
        if (LINUX_S_ISDIR(existing->i_mode)) { errno = EISDIR; return -1; }
        if (!LINUX_S_ISREG(existing->i_mode)) {
            // Refuse to overwrite symlinks, device nodes, FIFOs, or sockets.
            errno = (impl_->no_symlinks && LINUX_S_ISLNK(existing->i_mode)) ? ELOOP : EINVAL;
            return -1;
        }
        if ((existing->i_flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0) {
            errno = EPERM;
            return -1;
        }
        if (existing->i_links_count > 1) {
            // Atomic replacement creates a new inode which would diverge other hard links.
            errno = EMLINK;
            return -1;
        }
    } else if (lrc != EXT2_ET_FILE_NOT_FOUND) {
        errno = errcode_to_errno(lrc);
        return -1;
    }

    if (!existed) {
        ext2_ino_t new_ino = 0;
        uint64_t written = 0;
        rc = create_and_write_file(impl_->fs, parent_ino, leaf, in_fd, &new_ino, &written);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        rc = ext2fs_flush(impl_->fs);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        if (bytes_out) *bytes_out = written;
        return 0;
    }

    // Atomic overwrite: write to sibling temp file first so ENOSPC / I/O errors leave old file intact.
    std::string tmp_name;
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::string cand = ".wt_tmp_" + std::to_string(getpid()) + "_" + std::to_string(attempt);
        ext2_ino_t dummy = 0;
        if (ext2fs_lookup(impl_->fs, parent_ino, cand.c_str(), int(cand.size()), nullptr, &dummy) == EXT2_ET_FILE_NOT_FOUND) {
            tmp_name = std::move(cand);
            break;
        }
    }
    if (tmp_name.empty()) { errno = EEXIST; return -1; }

    ext2_ino_t new_ino = 0;
    uint64_t written = 0;
    rc = create_and_write_file(impl_->fs, parent_ino, tmp_name, in_fd, &new_ino, &written);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    // Preserve old inode metadata (mode, 32-bit uid/gid, crtime, flags) and copy all xattrs
    // (both inline in-inode and external i_file_acl) BEFORE swapping the directory entry.
    std::vector<uint8_t> new_full_buf;
    rc = read_full_inode(impl_->fs, new_ino, new_full_buf);
    if (!rc) {
        preserve_overwrite_metadata(impl_->fs, old_full_buf, new_full_buf);
        rc = write_full_inode(impl_->fs, new_ino, new_full_buf);
    }
    if (!rc) {
        rc = copy_inode_xattrs(impl_->fs, existing_ino, new_ino);
    }
    if (rc) {
        (void)remove_inode_recursive(impl_->fs, parent_ino, tmp_name, new_ino, false, nullptr);
        (void)ext2fs_flush(impl_->fs);
        errno = errcode_to_errno(rc);
        return -1;
    }

    // Swap: unlink old target, link new inode at target, unlink temp name, then free old inode.
    rc = ext2fs_unlink(impl_->fs, parent_ino, leaf.c_str(), existing_ino, 0);
    if (rc) {
        (void)remove_inode_recursive(impl_->fs, parent_ino, tmp_name, new_ino, false, nullptr);
        (void)ext2fs_flush(impl_->fs);
        errno = errcode_to_errno(rc);
        return -1;
    }
    rc = link_with_expand(impl_->fs, parent_ino, leaf.c_str(), new_ino, EXT2_FT_REG_FILE);
    if (rc) {
        // Restore original link on failure.
        (void)link_with_expand(impl_->fs, parent_ino, leaf.c_str(), existing_ino, EXT2_FT_REG_FILE);
        (void)remove_inode_recursive(impl_->fs, parent_ino, tmp_name, new_ino, false, nullptr);
        (void)ext2fs_flush(impl_->fs);
        errno = errcode_to_errno(rc);
        return -1;
    }
    rc = ext2fs_unlink(impl_->fs, parent_ino, tmp_name.c_str(), new_ino, 0);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    struct ext2_inode old_inode {};
    rc = ext2fs_read_inode(impl_->fs, existing_ino, &old_inode);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (old_inode.i_links_count > 0) old_inode.i_links_count--;
    if (old_inode.i_links_count == 0) {
        rc = release_inode_resources(impl_->fs, existing_ino, old_inode, false);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    } else {
        old_inode.i_ctime = uint32_t(std::time(nullptr));
        rc = ext2fs_write_inode(impl_->fs, existing_ino, &old_inode);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    }

    rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (overwritten_out) *overwritten_out = 1;
    if (bytes_out) *bytes_out = written;
    return 0;
}

int Ext2Volume::mkdir(const char *path, int parents, int *created_out) {
    if (created_out) *created_out = 0;
    if (!impl_->writable) { errno = EROFS; return -1; }

    const std::string rel = strip_leading_slash(path);
    if (rel.empty()) {
        if (parents) return 0;
        errno = EEXIST;
        return -1;
    }

    if (!parents) {
        std::string parent_rel, leaf;
        split_parent_leaf(rel, parent_rel, leaf);
        ext2_ino_t parent_ino = 0;
        errcode_t rc = resolve_path(impl_->fs, parent_rel, &parent_ino, impl_->no_symlinks);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        ext2_ino_t existing = 0;
        if (ext2fs_lookup(impl_->fs, parent_ino, leaf.c_str(), int(leaf.size()), nullptr, &existing) == 0) {
            errno = EEXIST;
            return -1;
        }
        rc = mkdir_with_expand(impl_->fs, parent_ino, leaf.c_str());
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        rc = ext2fs_flush(impl_->fs);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        if (created_out) *created_out = 1;
        return 0;
    }

    ext2_ino_t cur = EXT2_ROOT_INO;
    size_t i = 0;
    int made_any = 0;
    while (i < rel.size()) {
        size_t j = rel.find('/', i);
        if (j == std::string::npos) j = rel.size();
        std::string seg = rel.substr(i, j - i);
        i = j + 1;
        if (seg.empty()) continue;
        ext2_ino_t next = 0;
        errcode_t rc = ext2fs_lookup(impl_->fs, cur, seg.c_str(), int(seg.size()), nullptr, &next);
        if (rc == 0) {
            struct ext2_inode st {};
            if (ext2fs_read_inode(impl_->fs, next, &st) != 0) {
                errno = EIO;
                return -1;
            }
            if (impl_->no_symlinks && LINUX_S_ISLNK(st.i_mode)) {
                errno = ELOOP;
                return -1;
            }
            if (!LINUX_S_ISDIR(st.i_mode)) {
                errno = ENOTDIR;
                return -1;
            }
            cur = next;
        } else if (rc == EXT2_ET_FILE_NOT_FOUND) {
            rc = mkdir_with_expand(impl_->fs, cur, seg.c_str());
            if (rc) { errno = errcode_to_errno(rc); return -1; }
            rc = ext2fs_lookup(impl_->fs, cur, seg.c_str(), int(seg.size()), nullptr, &next);
            if (rc) { errno = errcode_to_errno(rc); return -1; }
            cur = next;
            made_any = 1;
        } else {
            errno = errcode_to_errno(rc);
            return -1;
        }
    }
    if (made_any) {
        errcode_t rc = ext2fs_flush(impl_->fs);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    }
    if (created_out) *created_out = made_any;
    return 0;
}

int Ext2Volume::rm(const char *path, int recursive, uint64_t *removed_out) {
    if (removed_out) *removed_out = 0;
    if (!impl_->writable) { errno = EROFS; return -1; }

    const std::string rel = strip_leading_slash(path);
    if (rel.empty()) { errno = EINVAL; return -1; }
    std::string parent_rel, leaf;
    split_parent_leaf(rel, parent_rel, leaf);

    ext2_ino_t parent_ino = 0, target_ino = 0;
    errcode_t rc = resolve_path(impl_->fs, parent_rel, &parent_ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_lookup(impl_->fs, parent_ino, leaf.c_str(), int(leaf.size()), nullptr, &target_ino);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    rc = remove_inode_recursive(impl_->fs, parent_ino, leaf, target_ino, recursive != 0, removed_out);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    return 0;
}

int Ext2Volume::mv(const char *src, const char *dst) {
    if (!impl_->writable) { errno = EROFS; return -1; }
    const std::string srel = strip_leading_slash(src);
    const std::string drel = strip_leading_slash(dst);
    if (srel.empty() || drel.empty()) { errno = EINVAL; return -1; }
    if (srel == drel) return 0;

    std::string sparent_rel, sleaf, dparent_rel, dleaf;
    split_parent_leaf(srel, sparent_rel, sleaf);
    split_parent_leaf(drel, dparent_rel, dleaf);

    ext2_ino_t sparent = 0, dparent = 0, sino = 0, existing = 0;
    errcode_t rc = resolve_path(impl_->fs, sparent_rel, &sparent, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = resolve_path(impl_->fs, dparent_rel, &dparent, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_lookup(impl_->fs, sparent, sleaf.c_str(), int(sleaf.size()), nullptr, &sino);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (ext2fs_lookup(impl_->fs, dparent, dleaf.c_str(), int(dleaf.size()), nullptr, &existing) == 0) {
        errno = EEXIST;
        return -1;
    }

    struct ext2_inode inode {};
    rc = ext2fs_read_inode(impl_->fs, sino, &inode);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    rc = link_with_expand(impl_->fs, dparent, dleaf.c_str(), sino, filetype_from_mode(inode.i_mode));
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_unlink(impl_->fs, sparent, sleaf.c_str(), sino, 0);
    if (rc) {
        (void)ext2fs_unlink(impl_->fs, dparent, dleaf.c_str(), sino, 0);
        errno = errcode_to_errno(rc);
        return -1;
    }

    if (LINUX_S_ISDIR(inode.i_mode) && sparent != dparent) {
        rc = ext2fs_unlink(impl_->fs, sino, "..", sparent, 0);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        rc = link_with_expand(impl_->fs, sino, "..", dparent, EXT2_FT_DIR);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        struct ext2_inode sp {}, dp {};
        rc = ext2fs_read_inode(impl_->fs, sparent, &sp);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        if (sp.i_links_count > 1) {
            sp.i_links_count--;
            rc = ext2fs_write_inode(impl_->fs, sparent, &sp);
            if (rc) { errno = errcode_to_errno(rc); return -1; }
        }
        rc = ext2fs_read_inode(impl_->fs, dparent, &dp);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        dp.i_links_count++;
        rc = ext2fs_write_inode(impl_->fs, dparent, &dp);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    }
    rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    return 0;
}

int Ext2Volume::df(uint64_t *total_out, uint64_t *free_out) {
    const uint64_t bsize = uint64_t(impl_->fs->blocksize);
    const uint64_t total_blocks = uint64_t(ext2fs_blocks_count(impl_->fs->super));
    const uint64_t free_blocks = uint64_t(ext2fs_free_blocks_count(impl_->fs->super));
    if (total_out) *total_out = total_blocks * bsize;
    if (free_out) *free_out = free_blocks * bsize;
    return 0;
}

int Ext2Volume::pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out) {
    if (bytes_out) *bytes_out = 0;
    if (size_out) *size_out = 0;
    if (!impl_->writable) { errno = EROFS; return -1; }

    const std::string rel = strip_leading_slash(path);
    if (rel.empty()) { errno = EISDIR; return -1; }
    std::string parent_rel, leaf;
    split_parent_leaf(rel, parent_rel, leaf);
    if (leaf.empty()) { errno = EINVAL; return -1; }

    ext2_ino_t parent_ino = 0;
    errcode_t rc = resolve_path(impl_->fs, parent_rel, &parent_ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    ext2_ino_t target_ino = 0;
    errcode_t lrc = ext2fs_lookup(impl_->fs, parent_ino, leaf.c_str(), int(leaf.size()), nullptr, &target_ino);
    if (lrc == EXT2_ET_FILE_NOT_FOUND) {
        rc = create_and_write_file(impl_->fs, parent_ino, leaf, -1, &target_ino, nullptr);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    } else if (lrc != 0) {
        errno = errcode_to_errno(lrc);
        return -1;
    } else {
        struct ext2_inode existing {};
        rc = ext2fs_read_inode(impl_->fs, target_ino, &existing);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        if (LINUX_S_ISDIR(existing.i_mode)) { errno = EISDIR; return -1; }
        if (!LINUX_S_ISREG(existing.i_mode)) {
            errno = (impl_->no_symlinks && LINUX_S_ISLNK(existing.i_mode)) ? ELOOP : EINVAL;
            return -1;
        }
        if ((existing.i_flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0) {
            errno = EPERM;
            return -1;
        }
    }

    ext2_file_t ef = nullptr;
    rc = ext2fs_file_open(impl_->fs, target_ino, EXT2_FILE_WRITE, &ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_file_llseek(ef, offset, EXT2_SEEK_SET, nullptr);
    if (rc) {
        ext2fs_file_close(ef);
        errno = errcode_to_errno(rc);
        return -1;
    }

    std::vector<uint8_t> buf(65536);
    uint64_t total = 0;
    for (;;) {
        ssize_t r = ::read(in_fd, buf.data(), buf.size());
        if (r < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            ext2fs_file_close(ef);
            errno = saved;
            return -1;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < size_t(r)) {
            unsigned int written = 0;
            rc = ext2fs_file_write(ef, buf.data() + off, static_cast<unsigned int>(size_t(r) - off), &written);
            if (rc) {
                ext2fs_file_close(ef);
                errno = errcode_to_errno(rc);
                return -1;
            }
            if (written == 0) {
                ext2fs_file_close(ef);
                errno = ENOSPC;
                return -1;
            }
            off += written;
            total += written;
        }
    }
    rc = ext2fs_file_close(ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    struct ext2_inode updated {};
    rc = ext2fs_read_inode(impl_->fs, target_ino, &updated);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    const uint32_t now = uint32_t(std::time(nullptr));
    updated.i_mtime = now;
    updated.i_ctime = now;
    rc = ext2fs_write_inode(impl_->fs, target_ino, &updated);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    if (bytes_out) *bytes_out = total;
    if (size_out) *size_out = uint64_t(EXT2_I_SIZE(&updated));
    return 0;
}

int Ext2Volume::truncate(const char *path, uint64_t new_size, uint64_t *size_out) {
    if (size_out) *size_out = 0;
    if (!impl_->writable) { errno = EROFS; return -1; }

    const std::string rel = strip_leading_slash(path);
    if (rel.empty()) { errno = EISDIR; return -1; }
    std::string parent_rel, leaf;
    split_parent_leaf(rel, parent_rel, leaf);
    if (leaf.empty()) { errno = EINVAL; return -1; }

    ext2_ino_t parent_ino = 0;
    errcode_t rc = resolve_path(impl_->fs, parent_rel, &parent_ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    ext2_ino_t target_ino = 0;
    errcode_t lrc = ext2fs_lookup(impl_->fs, parent_ino, leaf.c_str(), int(leaf.size()), nullptr, &target_ino);
    if (lrc == EXT2_ET_FILE_NOT_FOUND) {
        rc = create_and_write_file(impl_->fs, parent_ino, leaf, -1, &target_ino, nullptr);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    } else if (lrc != 0) {
        errno = errcode_to_errno(lrc);
        return -1;
    } else {
        struct ext2_inode existing {};
        rc = ext2fs_read_inode(impl_->fs, target_ino, &existing);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
        if (LINUX_S_ISDIR(existing.i_mode)) { errno = EISDIR; return -1; }
        if (!LINUX_S_ISREG(existing.i_mode)) {
            errno = (impl_->no_symlinks && LINUX_S_ISLNK(existing.i_mode)) ? ELOOP : EINVAL;
            return -1;
        }
        if ((existing.i_flags & (EXT2_IMMUTABLE_FL | EXT2_APPEND_FL)) != 0) {
            errno = EPERM;
            return -1;
        }
    }

    ext2_file_t ef = nullptr;
    rc = ext2fs_file_open(impl_->fs, target_ino, EXT2_FILE_WRITE, &ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_file_set_size2(ef, new_size);
    errcode_t crc = ext2fs_file_close(ef);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (crc) { errno = errcode_to_errno(crc); return -1; }

    struct ext2_inode updated {};
    rc = ext2fs_read_inode(impl_->fs, target_ino, &updated);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    const uint32_t now = uint32_t(std::time(nullptr));
    updated.i_mtime = now;
    updated.i_ctime = now;
    rc = ext2fs_write_inode(impl_->fs, target_ino, &updated);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    if (size_out) *size_out = uint64_t(EXT2_I_SIZE(&updated));
    return 0;
}

int Ext2Volume::setxattr(const char *path, const char *name, const void *value, size_t len, bool do_flush) {
    if (!impl_->writable) { errno = EROFS; return -1; }
    if (!path || !name || !*name) { errno = EINVAL; return -1; }
    const std::string rel = strip_leading_slash(path);
    ext2_ino_t ino = 0;
    errcode_t rc = rel.empty() ? (ino = EXT2_ROOT_INO, 0) : resolve_path(impl_->fs, rel, &ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    struct ext2_xattr_handle *h = nullptr;
    rc = ext2fs_xattrs_open(impl_->fs, ino, &h);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_xattrs_read(h);
    if (!rc) rc = ext2fs_xattr_set(h, name, value, len);
    if (!rc) rc = ext2fs_xattrs_write(h);
    errcode_t crc = ext2fs_xattrs_close(&h);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    if (crc) { errno = errcode_to_errno(crc); return -1; }
    if (do_flush) {
        rc = ext2fs_flush(impl_->fs);
        if (rc) { errno = errcode_to_errno(rc); return -1; }
    }
    return 0;
}

int Ext2Volume::getxattr(const char *path, const char *name, std::string &value_out) {
    value_out.clear();
    if (!path || !name || !*name) { errno = EINVAL; return -1; }
    const std::string rel = strip_leading_slash(path);
    ext2_ino_t ino = 0;
    errcode_t rc = rel.empty() ? (ino = EXT2_ROOT_INO, 0) : resolve_path(impl_->fs, rel, &ino, impl_->no_symlinks);
    if (rc) { errno = errcode_to_errno(rc); return -1; }

    struct ext2_xattr_handle *h = nullptr;
    rc = ext2fs_xattrs_open(impl_->fs, ino, &h);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    rc = ext2fs_xattrs_read(h);
    void *val = nullptr;
    size_t vlen = 0;
    if (!rc) rc = ext2fs_xattr_get(h, name, &val, &vlen);
    errcode_t crc = ext2fs_xattrs_close(&h);
    if (rc) {
        if (val) ext2fs_free_mem(&val);
        errno = (rc == EXT2_ET_EA_KEY_NOT_FOUND) ? ENODATA : errcode_to_errno(rc);
        return -1;
    }
    if (val && vlen > 0) value_out.assign(static_cast<const char *>(val), vlen);
    if (val) ext2fs_free_mem(&val);
    if (crc) { errno = errcode_to_errno(crc); return -1; }
    return 0;
}

int Ext2Volume::flush() {
    if (!impl_->writable) return 0;
    errcode_t rc = ext2fs_flush(impl_->fs);
    if (rc) { errno = errcode_to_errno(rc); return -1; }
    return 0;
}

#endif

} // namespace wt_ext2_fs
