// SPDX-License-Identifier: GPL-3.0-or-later
#include "partition_nodes.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <system_error>
#include <unistd.h>

namespace wt_parts {
namespace {
using S = std::string;
namespace fs = std::filesystem;
S esp_path, windows_path;

struct Fd {
    int n;
    explicit Fd(int v = -1) : n(v) {}
    Fd(Fd &&o) noexcept : n(std::exchange(o.n, -1)) {}
    Fd(const Fd &) = delete;
    Fd &operator=(Fd &&) = delete;
    ~Fd() {
        if (n >= 0)
            close(n);
    }
};
S first_line(const fs::path &p) {
    std::ifstream f(p);
    S line;
    std::getline(f, line);
    return line;
}
[[noreturn]] void unsupported(const S &path, const S &expected, const S &found) {
    throw UserError("disk_layout_unsupported", path + ": expected " + expected + ", found " + found,
                    {{"path", path}, {"expected", expected}, {"found", found}});
}
void transfer(int fd, uint64_t off, void *data, size_t n, bool wr) {
    auto *p = static_cast<uint8_t *>(data);
    while (n) {
        const ssize_t z = wr ? pwrite(fd, p, n, off_t(off)) : pread(fd, p, n, off_t(off));
        if (z < 0 && errno == EINTR)
            continue;
        if (z < 0)
            throw std::system_error(errno, std::generic_category(), wr ? "write partition" : "read partition");
        if (!z)
            throw std::runtime_error("short partition I/O");
        p += z, off += uint64_t(z), n -= size_t(z);
    }
}
// The disk's own node, read-only and not claimed: its other partitions are mounted.
Fd open_whole(const S &sys_dir) {
    const S number = first_line(fs::path(sys_dir) / "dev");
    unsigned major = 0, minor = 0;
    if (std::sscanf(number.c_str(), "%u:%u", &major, &minor) != 2)
        throw std::runtime_error("cannot find the disk of the partitions under " + sys_dir);
    S name = fs::path(sys_dir).filename().string();
    std::ifstream uevent(fs::path(sys_dir) / "uevent");
    for (S line; std::getline(uevent, line);)
        if (line.starts_with("DEVNAME="))
            name = line.substr(8);
    int error = ENOENT;
    S last;
    for (const S &path : {"/dev/block/" + name, "/dev/" + name, "/dev/block/" + number}) {
        Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        struct stat st{};
        if (fd.n >= 0 && !fstat(fd.n, &st) && S_ISBLK(st.st_mode) && st.st_rdev == makedev(major, minor))
            return fd;
        if (fd.n < 0 && errno != ENOENT)
            error = errno, last = path;
    }
    errno = error;
    file_unreadable(last.empty() ? "/dev/" + name : last);
}
class PairDisk final : public Disk {
    struct Part {
        int fd;
        uint64_t start, size;
    };
    Fd whole, esp;
    Part parts[2];
    bool writable;

  public:
    PairDisk(uint64_t bytes, uint32_t sector, Fd disk, Fd esp_fd, const Node &e, int windows_fd, const Node &w, bool wr)
        : Disk(bytes), whole(std::move(disk)), esp(std::move(esp_fd)),
          parts{{esp.n, e.start, e.size}, {windows_fd, w.start, w.size}}, writable(wr) {
        logical_sector = sector;
        esp_start = e.start, windows_start = w.start;
    }
    void read(uint64_t off, void *data, size_t n) override {
        range(off, n, size);
        auto *p = static_cast<uint8_t *>(data);
        while (n) {
            int fd = whole.n;
            uint64_t at = off, len = n;
            for (const auto &q : parts)
                if (off >= q.start && off < q.start + q.size)
                    fd = q.fd, at = off - q.start, len = std::min<uint64_t>(len, q.size - at);
                else if (off < q.start)
                    len = std::min<uint64_t>(len, q.start - off);
            transfer(fd, at, p, size_t(len), false);
            p += len, off += len, n -= size_t(len);
        }
    }
    // Only inside one of the two partitions, whatever the caller believes.
    void write(uint64_t off, const void *data, size_t n) override {
        range(off, n, size);
        if (!writable)
            throw std::runtime_error("the partitions were opened read-only");
        for (const auto &q : parts)
            if (off >= q.start && off - q.start <= q.size && n <= q.size - (off - q.start))
                return transfer(q.fd, off - q.start, const_cast<void *>(data), n, true);
        throw std::runtime_error("refused to write outside the two partitions, at byte " + std::to_string(off) + " of the disk");
    }
    void sync() override {
        for (const auto &q : parts)
            if (writable && !deferred_durability && fsync(q.fd))
                throw std::system_error(errno, std::generic_category(), "sync partition");
    }
};
Node partition_of(int fd, const S &path, const S &argument) {
    struct stat st{};
    if (fstat(fd, &st))
        file_unreadable(path);
    auto node = node_of(st);
    if (!node.partition)
        argument_invalid(argument, path, "the device node of a partition");
    return node;
}
} // namespace

Node node_of(const struct stat &st) {
    Node out;
    if (!S_ISBLK(st.st_mode))
        return out;
    const S link = "/sys/dev/block/" + std::to_string(major(st.st_rdev)) + ":" + std::to_string(minor(st.st_rdev));
    std::error_code ec;
    const auto dir = fs::canonical(link, ec);
    if (ec)
        return out;
    // The kernel counts in 512-byte units, whatever the disk's sectors are.
    auto blocks = [&](const char *name) { return std::strtoull(first_line(dir / name).c_str(), nullptr, 10) * 512; };
    if (fs::exists(dir / "partition", ec)) {
        out.partition = true;
        out.start = blocks("start"), out.size = blocks("size");
        out.disk = dir.parent_path().string();
        return out;
    }
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
        if (std::error_code e; fs::exists(it->path() / "partition", e))
            out.partitioned = true;
    out.size = blocks("size");
    out.disk = dir.string();
    return out;
}
void name_pair(const S &esp, const S &windows) {
    esp_path = esp, windows_path = windows;
}
bool pair_named() {
    return !windows_path.empty();
}
bool is_named_windows(const struct stat &st) {
    struct stat named{};
    return pair_named() && S_ISBLK(st.st_mode) && !stat(windows_path.c_str(), &named) && S_ISBLK(named.st_mode) &&
           named.st_rdev == st.st_rdev;
}
std::unique_ptr<Disk> open_pair(int windows_fd, bool writable) {
    const auto windows = partition_of(windows_fd, windows_path, "--windows");
    Fd esp_fd(open(esp_path.c_str(), (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NONBLOCK));
    check_open(esp_fd.n, esp_path, writable);
    const auto esp = partition_of(esp_fd.n, esp_path, "--esp");
    if (esp.disk != windows.disk)
        throw UserError("argument_invalid", esp_path + " and " + windows_path + " are partitions of different disks",
                        {{"name", "--esp"}, {"value", esp_path}, {"allowed", "a partition of the disk " + windows_path + " is on"}});
    if (esp.start == windows.start)
        argument_invalid("--esp", esp_path, "another partition than --windows");
    auto claim = [&](int fd, const S &path, const Node &node) {
        note_opened_disk(fd);
        uint32_t sector = 0;
        if (claim_block_device(fd, writable, sector) != node.size)
            unsupported(path, std::to_string(node.size) + " bytes", "a node of another size");
        return sector;
    };
    const auto sector = claim(windows_fd, windows_path, windows);
    claim(esp_fd.n, esp_path, esp);
    note_opened_disk(windows_fd);

    // The nodes must hold what they are taken for before anything is written.
    uint8_t boot[512];
    transfer(esp_fd.n, 0, boot, sizeof boot, false);
    if (memcmp(boot + 82, "FAT32", 5) && memcmp(boot + 54, "FAT", 3))
        unsupported(esp_path, "a FAT file system", "none");
    transfer(windows_fd, 0, boot, sizeof boot, false);
    const uint32_t bytes_per_sector = boot[11] | boot[12] << 8;
    if (!memcmp(boot + 3, "-FVE-FS-", 8))
        unsupported(windows_path, "an NTFS file system", "BitLocker (-FVE-FS-); turn it off in Windows first");
    if (memcmp(boot + 3, "NTFS    ", 8))
        unsupported(windows_path, "an NTFS file system", "none");
    if (bytes_per_sector != sector)
        unsupported(windows_path, "NTFS made for this disk's " + std::to_string(sector) + "-byte sectors",
                    "NTFS with " + std::to_string(bytes_per_sector) + "-byte sectors");

    Fd whole = open_whole(windows.disk);
    uint64_t bytes = 0;
    if (ioctl(whole.n, BLKGETSIZE64, &bytes) < 0)
        throw std::system_error(errno, std::generic_category(), "query the disk of the partitions");
    return std::make_unique<PairDisk>(bytes, sector, std::move(whole), std::move(esp_fd), esp, windows_fd, windows, writable);
}
} // namespace wt_parts
