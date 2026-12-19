#include "media.hpp"
#include "disk.hpp"
extern "C" {
#include "udfread.h"
}
#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

struct Extent {
    uint64_t offset, length;
};
struct Extents final : Reader {
    int fd;
    uint64_t limit;
    std::vector<Extent> parts;
    Extents(int f, uint64_t len) : fd(f), limit(len) {}
    void add(uint64_t off, uint64_t len) {
        range(off, len, limit);
        range(size, len, UINT64_MAX);
        parts.push_back({off, len});
        size += len;
    }
    void read(uint64_t off, void *data, size_t count) override {
        range(off, count, size);
        auto *b = static_cast<uint8_t *>(data);
        for (auto e : parts) {
            if (!count)
                break;
            if (off >= e.length) {
                off -= e.length;
                continue;
            }
            size_t n = std::min<uint64_t>(count, e.length - off);
            uint64_t pos = e.offset + off;
            while (n) {
                ssize_t got = pread(fd, b, n, pos);
                if (got < 0 && errno == EINTR)
                    continue;
                if (got <= 0)
                    throw std::runtime_error("short read in installation source");
                n -= got;
                count -= got;
                b += got;
                pos += got;
            }
            off = 0;
        }
    }
};
static std::string lower(std::string s) {
    for (char &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
using UDF = std::unique_ptr<udfread, decltype(&udfread_close)>;
using Dir = std::unique_ptr<UDFDIR, decltype(&udfread_closedir)>;
struct UdfFile final : Reader {
    UDF fs;
    std::unique_ptr<UDFFILE, decltype(&udfread_file_close)> file;
    std::mutex lock;
    UdfFile(UDF f, UDFFILE *p) : fs(std::move(f)), file(p, udfread_file_close) {
        auto n = udfread_file_size(file.get());
        if (n <= 0)
            throw std::runtime_error("empty UDF file");
        size = n;
    }
    void read(uint64_t off, void *data, size_t n) override {
        range(off, n, size);
        std::lock_guard g(lock);
        if (udfread_file_seek(file.get(), off, SEEK_SET) != static_cast<int64_t>(off))
            throw std::runtime_error("UDF seek failed");
        auto *p = static_cast<char *>(data);
        while (n) {
            auto got = udfread_file_read(file.get(), p, n);
            if (got <= 0)
                throw std::runtime_error("UDF file truncated");
            p += got;
            n -= got;
        }
    }
};
static std::string lookup(UDFDIR *d, const std::string &name) {
    if (!d)
        return {};
    udfread_rewinddir(d);
    udfread_dirent e;
    while (udfread_readdir(d, &e))
        if (lower(e.d_name) == name)
            return e.d_name;
    return {};
}
static uint32_t le(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static std::unique_ptr<Extents> iso_lookup(Extents &all, Extents &dir, const std::string &wanted,
                                           bool directory) {
    if (dir.size > 64U << 20)
        throw std::runtime_error("ISO directory too large");
    std::vector<uint8_t> b(dir.size);
    dir.read(0, b.data(), b.size());
    auto out = std::make_unique<Extents>(all.fd, all.limit);
    bool more = false;
    for (size_t off = 0; off < b.size();) {
        auto *r = b.data() + off;
        auto len = r[0];
        if (!len) {
            off = (off / 2048 + 1) * 2048;
            continue;
        }
        if (len < 34 || len > b.size() - off || off % 2048 + len > 2048 || r[32] > len - 33)
            throw std::runtime_error("invalid ISO directory record");
        std::string name(reinterpret_cast<char *>(r + 33), r[32]);
        auto semi = name.find(';');
        if (semi != name.npos)
            name.resize(semi);
        bool match = lower(name) == wanted && bool(r[25] & 2) == directory;
        if (more && !match)
            throw std::runtime_error("broken ISO extent sequence");
        if (match) {
            if (r[26] || r[27])
                throw std::runtime_error("interleaved ISO not supported");
            out->add((uint64_t(le(r + 2)) + r[1]) * 2048, le(r + 10));
            more = r[25] & 0x80;
            if (!more)
                return out;
        }
        off += len;
    }
    if (more)
        throw std::runtime_error("incomplete ISO extent sequence");
    return {};
}
Source::Source(const std::string &path) {
    int f = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (f < 0)
        throw std::system_error(errno, std::generic_category(), "open input");
    try {
        struct stat st{};
        if (fstat(f, &st) || !S_ISREG(st.st_mode) || st.st_size < 8)
            throw std::runtime_error("input must be a seekable regular file");
        auto all = std::make_unique<Extents>(f, st.st_size);
        all->add(0, st.st_size);
        char magic[8];
        all->read(0, magic, 8);
        if (!memcmp(magic, "MSWIM\0\0\0", 8)) {
            kind = "wim";
            member = "";
            image = std::move(all);
        } else {
            UDF fs(udfread_init(), udfread_close);
            if (fs && !udfread_open(fs.get(), ("/proc/self/fd/" + std::to_string(f)).c_str())) {
                Dir root(udfread_opendir(fs.get(), "/"), udfread_closedir);
                auto name = lookup(root.get(), "sources");
                Dir dir(root && !name.empty() ? udfread_opendir_at(root.get(), name.c_str()) : nullptr,
                        udfread_closedir);
                for (auto wanted : {"install.wim", "install.esd"}) {
                    auto item = lookup(dir.get(), wanted);
                    if (item.empty())
                        continue;
                    auto *file = udfread_file_openat(dir.get(), item.c_str());
                    if (!file)
                        throw std::runtime_error("cannot open UDF install image");
                    member = name + "/" + item;
                    kind = "udf";
                    image = std::make_unique<UdfFile>(std::move(fs), file);
                    break;
                }
                if (!image)
                    throw std::runtime_error("UDF media has no sources/install.wim or install.esd");
            } else {
                std::array<uint8_t, 2048> b{};
                bool primary = false;
                for (unsigned i = 16; i < 256 && uint64_t(i + 1) * 2048 <= all->size; i++) {
                    all->read(i * 2048, b.data(), 2048);
                    if (memcmp(b.data() + 1, "CD001", 5) || b[0] == 255)
                        break;
                    if (b[0] == 1) {
                        primary = true;
                        break;
                    }
                }
                if (!primary || b[128] != 0 || b[129] != 8 || b[156] < 34)
                    throw std::runtime_error("unrecognized installation media");
                Extents root(f, st.st_size);
                root.add(uint64_t(le(b.data() + 158)) * 2048, le(b.data() + 166));
                auto dir = iso_lookup(*all, root, "sources", true);
                if (dir)
                    for (auto file : {"install.wim", "install.esd"})
                        if ((image = iso_lookup(*all, *dir, file, false))) {
                            kind = "iso9660";
                            member = std::string("sources/") + file;
                            break;
                        }
                if (!image)
                    throw std::runtime_error("ISO has no supported installation image");
            }
        }
        fd = f;
    } catch (...) {
        close(f);
        throw;
    }
}
Source::Source(int parent_fd, uint64_t offset, uint64_t length) {
    struct stat st{};
    if (fstat(parent_fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0)
        throw std::runtime_error("invalid MSU backing file");
    auto view = std::make_unique<Extents>(parent_fd, st.st_size);
    view->add(offset, length);
    fd = fcntl(parent_fd, F_DUPFD_CLOEXEC, 3);
    if (fd < 0)
        throw std::system_error(errno, std::generic_category(), "duplicate MSU fd");
    view->fd = fd;
    image = std::move(view);
}
Source::Source(std::unique_ptr<Reader> custom) : fd(-1), image(std::move(custom)) {}
Source::~Source() {
    image.reset();
    if (fd >= 0)
        close(fd);
}
