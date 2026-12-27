// SPDX-License-Identifier: GPL-3.0-or-later
#include "image_lock.hpp"
#include "user_error.hpp"
#include <climits>
#include <fcntl.h>
#include <initializer_list>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

#ifndef F_OFD_GETLK // the C library may show them to _GNU_SOURCE only
#define F_OFD_GETLK 36
#define F_OFD_SETLK 37
#endif

namespace wt_lock {
namespace {
// As QEMU does it: a shared lock on one byte says "I do this", one on another
// byte "nobody else may do this". They never block each other; whoever took his
// looks for those that contradict him. Our bytes are far behind any image.
constexpr off_t reads = off_t(1) << 60, writes = reads + 1, no_readers = reads + 2, no_writers = reads + 3;
// QEMU's own, in the image: permission n at 100 + n, refusal of it at 200 + n.
constexpr off_t qemu_does = 100, qemu_refuses = 200;
constexpr int consistent_read = 0, write_data = 1, write_unchanged = 2, resize = 3;
bool serving = false;

// False where the file system has no such locks.
bool take(int fd, off_t byte) {
    struct flock l{};
    l.l_type = F_RDLCK;
    l.l_whence = SEEK_SET;
    l.l_start = byte;
    l.l_len = 1;
    if (!fcntl(fd, F_OFD_SETLK, &l))
        return true;
    if (errno == EACCES || errno == EAGAIN)
        return false; // exclusive locks: somebody else's, looked at below
    if (errno == EINVAL || errno == ENOLCK || errno == ENOSYS || errno == EOPNOTSUPP || errno == EBADF)
        return false;
    throw std::system_error(errno, std::generic_category(), "lock the image");
}
bool taken(int fd, off_t byte) {
    struct flock l{};
    l.l_type = F_WRLCK;
    l.l_whence = SEEK_SET;
    l.l_start = byte;
    l.l_len = 1;
    return !fcntl(fd, F_OFD_GETLK, &l) && l.l_type != F_UNLCK;
}
[[noreturn]] void in_use(int fd) {
    char link[PATH_MAX];
    const auto n = readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(), link, sizeof link);
    const std::string path = n > 0 ? std::string(link, size_t(n)) : "the image";
    throw UserError("disk_in_use", path + " is in use by another program", {{"path", path}});
}
} // namespace

void serve() { serving = true; }

void use(int fd, Use how) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode))
        return; // a block device is claimed instead
    const bool writing = how == Use::write;
    take(fd, reads);
    if (writing)
        take(fd, writes);
    if (serving) {
        take(fd, no_writers);
        if (writing)
            take(fd, no_readers);
        if (flock(fd, (writing ? LOCK_EX : LOCK_SH) | LOCK_NB) && errno == EWOULDBLOCK)
            in_use(fd);
        take(fd, qemu_does + consistent_read);
        for (const int p : {write_data, resize}) {
            take(fd, qemu_refuses + p);
            if (writing)
                take(fd, qemu_does + p);
        }
        if (writing)
            for (const int p : {consistent_read, write_unchanged})
                take(fd, qemu_refuses + p);
    }
    bool conflict = taken(fd, no_readers) || (writing && taken(fd, no_writers));
    if (serving) {
        conflict |= taken(fd, writes) || (writing && taken(fd, reads));
        conflict |= taken(fd, qemu_refuses + consistent_read) || taken(fd, qemu_does + write_data) || taken(fd, qemu_does + resize);
        if (writing)
            conflict |= taken(fd, qemu_refuses + write_data) || taken(fd, qemu_refuses + resize) || taken(fd, qemu_does + consistent_read);
    }
    if (conflict)
        in_use(fd);
}
} // namespace wt_lock
