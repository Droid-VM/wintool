// SPDX-License-Identifier: GPL-3.0-or-later
#include "partition_nodes.hpp"
#include "crc32.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <array>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/sysmacros.h>
#include <system_error>
#include <unistd.h>

namespace wt_parts {
namespace {
using S = std::string;
namespace fs = std::filesystem;
S esp_path, windows_path;
Reinstall anew{{}, {}, false};
bool written[2]; // the EFI system partition, the Windows one
std::function<void()> esp_question;
std::array<uint8_t, 16> windows_type{};
bool type_given = false;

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
            if (off >= q.start && off - q.start <= q.size && n <= q.size - (off - q.start)) {
                if (&q == parts)
                    ask_for_esp(); // whoever writes, and wherever the caller asked before
                written[&q - parts] = true;
                return transfer(q.fd, off - q.start, const_cast<void *>(data), n, true);
            }
        throw std::runtime_error("refused to write outside the two partitions, at byte " + std::to_string(off) + " of the disk");
    }
    void sync() override {
        for (const auto &q : parts)
            if (writable && !deferred_durability)
                stored.sync(q.fd, "sync partition");
    }
    Stored stored;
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
void name_pair(const S &esp, const S &windows, bool reinstall, bool format_esp) {
    esp_path = esp, windows_path = windows;
    if (reinstall)
        anew = {esp, windows, format_esp};
}
void expect_type(const S &guid) {
    // Its first three fields are little endian on the disk.
    static constexpr int order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    S digits;
    bool good = guid.size() == 36;
    for (size_t i = 0; good && i < guid.size(); i++)
        if (i == 8 || i == 13 || i == 18 || i == 23)
            good = guid[i] == '-';
        else if ((good = std::isxdigit(uint8_t(guid[i]))))
            digits += char(std::tolower(uint8_t(guid[i])));
    // The two that no Windows can be in, and the one of an entry that is not used.
    for (const char *other : {"c12a7328f81f11d2ba4b00a0c93ec93b", "e3c9e3160b5c4db8817df92df00215ae", "00000000000000000000000000000000"})
        good = good && digits != other;
    if (!good)
        argument_invalid("--windows-type", guid, "a partition type GUID, but not that of an EFI system or a Microsoft reserved partition");
    for (int i = 0; i < 16; i++)
        windows_type[size_t(order[i])] = uint8_t(std::stoi(digits.substr(size_t(i) * 2, 2), nullptr, 16));
    type_given = true;
}
const std::array<uint8_t, 16> *expected_type() { return type_given ? &windows_type : nullptr; }
const Reinstall *reinstall() { return anew.windows.empty() ? nullptr : &anew; }
const char *touched() { return written[0] ? written[1] ? "both" : "esp" : written[1] ? "windows" : "none"; }
void before_esp(std::function<void()> ask) { esp_question = std::move(ask); }
void ask_for_esp() {
    if (!esp_question)
        return;
    esp_question(); // stays until it has been answered with yes
    esp_question = nullptr;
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
    const bool fat = !memcmp(boot + 82, "FAT32", 5) || !memcmp(boot + 54, "FAT", 3);
    if (!fat && !(reinstall() && anew.format_esp))
        unsupported(esp_path, reinstall() ? "a FAT file system, or --format-esp to make one" : "a FAT file system", "none");
    if (!reinstall()) {
        transfer(windows_fd, 0, boot, sizeof boot, false);
        const uint32_t bytes_per_sector = boot[11] | boot[12] << 8;
        if (!memcmp(boot + 3, "-FVE-FS-", 8))
            unsupported(windows_path, "an NTFS file system", "BitLocker (-FVE-FS-); turn it off in Windows first");
        if (memcmp(boot + 3, "NTFS    ", 8))
            unsupported(windows_path, "an NTFS file system", "none");
        if (bytes_per_sector != sector)
            unsupported(windows_path, "NTFS made for this disk's " + std::to_string(sector) + "-byte sectors",
                        "NTFS with " + std::to_string(bytes_per_sector) + "-byte sectors");
    }

    Fd whole = open_whole(windows.disk);
    uint64_t bytes = 0;
    if (ioctl(whole.n, BLKGETSIZE64, &bytes) < 0)
        throw std::system_error(errno, std::generic_category(), "query the disk of the partitions");
    return std::make_unique<PairDisk>(bytes, sector, std::move(whole), std::move(esp_fd), esp, windows_fd, windows, writable);
}

namespace {
constexpr uint64_t MiB = 1 << 20;
void put(uint8_t *p, uint64_t v, int n) {
    for (; n--; v >>= 8)
        *p++ = uint8_t(v);
}
uint64_t get(const uint8_t *p, int n) {
    uint64_t v = 0;
    while (n--)
        v = v << 8 | p[n];
    return v;
}
// The entry of a partition in the primary GPT of its disk.
std::array<uint8_t, 128> gpt_entry(const S &path, const Node &node, uint32_t sector) {
    const Fd whole = open_whole(node.disk);
    std::vector<uint8_t> h(sector);
    transfer(whole.n, sector, h.data(), h.size(), false);
    const auto bytes = get(&h[12], 4), count = get(&h[80], 4), crc = get(&h[16], 4);
    if (memcmp(h.data(), "EFI PART", 8) || bytes < 92 || bytes > sector || get(&h[84], 4) != 128 || !count || count > 4096)
        unsupported(path, "a partition of a disk with a GPT", "a disk without");
    put(&h[16], 0, 4);
    std::vector<uint8_t> entries(count * 128);
    transfer(whole.n, get(&h[72], 8) * sector, entries.data(), entries.size(), false);
    if (ieee_crc32(h.data(), bytes) != crc || ieee_crc32(entries.data(), entries.size()) != get(&h[88], 4))
        unsupported(path, "a partition of a disk with a GPT", "one with a wrong checksum");
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *e = &entries[i * 128];
        if (get(e + 32, 8) * sector == node.start && (get(e + 40, 8) + 1) * sector == node.start + node.size) {
            std::array<uint8_t, 128> out;
            memcpy(out.data(), e, 128);
            return out;
        }
    }
    unsupported(path, "a partition as the GPT of its disk lists it", "another place or size; read the partition table again");
}
class SetDisk final : public Disk {
    struct Piece {
        uint64_t start, size;
        Fd fd; // or, below 0:
        std::vector<uint8_t> memory;
    };
    std::vector<Piece> pieces;
    bool writable;

    static uint64_t place(std::vector<Node> &nodes) {
        uint64_t at = MiB;
        for (auto &n : nodes) {
            n.start = at;
            at = (at + n.size + MiB - 1) / MiB * MiB;
        }
        return at + MiB; // for the backup GPT
    }
    template <class F> void each(uint64_t off, size_t n, F visit) {
        range(off, n, size);
        auto p = std::upper_bound(pieces.begin(), pieces.end(), off, [](uint64_t o, const Piece &q) { return o < q.start; }) - 1;
        for (size_t done = 0; done < n; ++p) {
            const uint64_t at = off + done - p->start;
            const auto len = size_t(std::min<uint64_t>(n - done, p->size - at));
            visit(*p, at, done, len);
            done += len;
        }
    }

  public:
    // `nodes`: with their sizes; they get their places here.
    SetDisk(std::vector<Node> nodes, std::vector<Fd> fds, const std::vector<std::array<uint8_t, 128>> &names, uint32_t sector, bool wr)
        : Disk(place(nodes)), writable(wr) {
        logical_sector = sector;
        auto gap = [&](uint64_t from, uint64_t to) {
            if (to > from)
                pieces.push_back({from, to - from, Fd(), std::vector<uint8_t>(size_t(to - from))});
        };
        uint64_t end = 0;
        for (size_t i = 0; i < nodes.size(); ++i) {
            gap(end, nodes[i].start);
            pieces.push_back({nodes[i].start, nodes[i].size, std::move(fds[i]), {}});
            end = nodes[i].start + nodes[i].size;
        }
        gap(end, size);

        const uint64_t last = size / sector - 1, table = 128 * 128 / sector;
        std::vector<uint8_t> entries(128 * 128), mbr(sector), id(16);
        for (size_t i = 0; i < nodes.size(); ++i) {
            memcpy(&entries[i * 128], names[i].data(), 128);
            put(&entries[i * 128 + 32], nodes[i].start / sector, 8);
            put(&entries[i * 128 + 40], (nodes[i].start + nodes[i].size) / sector - 1, 8);
        }
        if (getrandom(id.data(), id.size(), 0) != ssize_t(id.size()))
            throw std::system_error(errno, std::generic_category(), "random GUID");
        id[7] = (id[7] & 15) | 64, id[8] = (id[8] & 63) | 128;
        mbr[448] = 2, mbr[450] = 0xee, mbr[510] = 0x55, mbr[511] = 0xaa;
        memset(&mbr[451], 0xff, 3);
        put(&mbr[454], 1, 4);
        put(&mbr[458], std::min<uint64_t>(last, UINT32_MAX), 4);
        auto store = [&](uint64_t at, const std::vector<uint8_t> &b) {
            each(at, b.size(), [&](Piece &p, uint64_t from, size_t done, size_t len) { memcpy(&p.memory.at(from), &b[done], len); });
        };
        store(0, mbr);
        for (const bool primary : {true, false}) {
            std::vector<uint8_t> h(sector);
            const uint64_t here = primary ? 1 : last, there = primary ? 2 : last - table;
            memcpy(h.data(), "EFI PART", 8);
            put(&h[8], 0x10000, 4);
            put(&h[12], 92, 4);
            put(&h[24], here, 8);
            put(&h[32], primary ? last : 1, 8);
            put(&h[40], 2 + table, 8);
            put(&h[48], last - table - 1, 8);
            memcpy(&h[56], id.data(), 16);
            put(&h[72], there, 8);
            put(&h[80], 128, 4);
            put(&h[84], 128, 4);
            put(&h[88], ieee_crc32(entries.data(), entries.size()), 4);
            put(&h[16], ieee_crc32(h.data(), 92), 4);
            store(there * sector, entries);
            store(here * sector, h);
        }
    }
    void read(uint64_t off, void *data, size_t n) override {
        each(off, n, [&](Piece &p, uint64_t at, size_t done, size_t len) {
            auto *to = static_cast<uint8_t *>(data) + done;
            if (p.fd.n < 0)
                memcpy(to, &p.memory[at], len);
            else
                transfer(p.fd.n, at, to, len, false);
        });
    }
    void write(uint64_t off, const void *data, size_t n) override {
        if (!writable)
            throw std::runtime_error("the partitions were opened read-only");
        each(off, n, [&](Piece &p, uint64_t at, size_t done, size_t len) {
            auto *from = static_cast<const uint8_t *>(data) + done;
            if (p.fd.n < 0)
                memcpy(&p.memory[at], from, len);
            else
                transfer(p.fd.n, at, const_cast<uint8_t *>(from), len, true);
        });
    }
    bool discards() const override { return true; }
    void discard(uint64_t off, uint64_t n) override { clear(off, n, true); }
    void zero(uint64_t off, uint64_t n) override { clear(off, n, false); }
    void clear(uint64_t off, uint64_t n, bool discard) {
        if (!writable)
            throw std::runtime_error("the partitions were opened read-only");
        each(off, size_t(n), [&](Piece &p, uint64_t at, size_t done, size_t len) {
            if (p.fd.n < 0)
                memset(&p.memory[at], 0, len);
            else if (!release_storage(p.fd.n, at, len, discard) && !discard)
                Disk::zero(off + done, len);
        });
    }
    void sync() override {
        for (const auto &p : pieces)
            if (writable && p.fd.n >= 0)
                stored.sync(p.fd.n, "sync partition");
    }
    Stored stored;
};
} // namespace

std::unique_ptr<Disk> open_set(const std::vector<S> &paths, bool writable) {
    if (paths.empty() || paths.size() > 128)
        argument_invalid("--partitions", std::to_string(paths.size()) + " nodes", "1 to 128 device nodes of partitions, separated by commas");
    std::vector<Node> nodes;
    std::vector<Fd> fds;
    std::vector<std::array<uint8_t, 128>> names;
    uint32_t sector = 0;
    for (const auto &path : paths) {
        Fd fd(open(path.c_str(), (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NONBLOCK));
        check_open(fd.n, path, writable);
        auto node = partition_of(fd.n, path, "--partitions");
        for (const auto &o : nodes)
            if (o.disk == node.disk && o.start == node.start)
                argument_repeated(path);
        note_opened_disk(fd.n);
        uint32_t ss = 0;
        if (claim_block_device(fd.n, writable, ss) != node.size)
            unsupported(path, std::to_string(node.size) + " bytes", "a node of another size");
        if (sector && ss != sector)
            unsupported(path, std::to_string(sector) + "-byte sectors as on the first one", std::to_string(ss));
        sector = ss;
        names.push_back(gpt_entry(path, node, ss));
        nodes.push_back(node);
        fds.push_back(std::move(fd));
    }
    return std::make_unique<SetDisk>(std::move(nodes), std::move(fds), names, sector, writable);
}
} // namespace wt_parts
