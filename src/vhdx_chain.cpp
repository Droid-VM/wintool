// SPDX-License-Identifier: GPL-3.0-or-later
#include "vhdx_chain.hpp"
#include "image_lock.hpp"
#include "vhdx.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <system_error>
#include <unistd.h>
#include <utility>
extern "C" {
#include "winvdisks/wvd_int.h"
void *wvd_alloc(size_t size) { return calloc(1, size); }
void wvd_free(void *p) { free(p); }
void wvd_random(void *buf, size_t len) {
    auto *p = static_cast<uint8_t *>(buf);
    while (len) {
        const auto n = getrandom(p, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            abort(); // a GUID that is not random would let a wrong parent pass
        p += n, len -= size_t(n);
    }
}
}

namespace wt_vhdx {
namespace {
using u64 = uint64_t;
constexpr u64 MiB = 1 << 20;
constexpr uint32_t child_block = 2 * MiB; // as Windows takes it for differencing disks

[[noreturn]] void sysfail(const std::string &what) {
    throw std::system_error(errno, std::generic_category(), what);
}
void check(int r, const std::string &what) {
    if (r)
        throw std::runtime_error(what + ": " + wvd_strerror(r));
}
struct Fd {
    int fd = -1;
    explicit Fd(int f = -1) : fd(f) {}
    Fd(Fd &&o) noexcept : fd(std::exchange(o.fd, -1)) {}
    Fd(const Fd &) = delete;
    ~Fd() {
        if (fd >= 0)
            close(fd);
    }
};
struct Place {
    std::string folder, name;
};
Place split(const std::string &path) {
    const auto slash = path.rfind('/');
    Place p{slash == std::string::npos ? "." : slash ? path.substr(0, slash) : "/",
            slash == std::string::npos ? path : path.substr(slash + 1)};
    if (p.name.empty() || p.name == "." || p.name == "..")
        throw std::invalid_argument("not a file name: " + path);
    return p;
}
Fd open_folder(const std::string &folder) {
    Fd dir(::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir.fd < 0)
        sysfail("open " + folder);
    return dir;
}
// `look`: only at what does not change while somebody else has the file.
Fd open_in(int dir, const std::string &name, int flags, bool look = false) {
    Fd file(openat(dir, name.c_str(), flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600));
    if (file.fd < 0)
        sysfail("open " + name);
    struct stat st{};
    if (fstat(file.fd, &st) || !S_ISREG(st.st_mode))
        throw std::runtime_error("not a regular file: " + name);
    if (!look)
        wt_lock::use(file.fd, (flags & O_ACCMODE) == O_RDONLY ? wt_lock::Use::read : wt_lock::Use::write);
    return file;
}
// The folder and name of an open file, from where it is now. Neither for one that has no name yet, as a disk has
// none until it is complete: no other file knows it, and it has no parents.
struct Home {
    Fd dir;
    std::string name;
};
Home home_of(int fd) {
    struct stat st{};
    if (fstat(fd, &st))
        sysfail("stat VHDX");
    if (!st.st_nlink)
        return Home{Fd(), {}};
    char link[4096];
    const ssize_t n = readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(), link, sizeof link);
    if (n <= 0 || size_t(n) >= sizeof link || link[0] != '/')
        throw std::runtime_error("cannot tell the folder of the VHDX");
    auto p = split(std::string(link, size_t(n)));
    Fd dir = open_folder(p.folder);
    struct stat a{}, b{};
    if (fstat(fd, &a) || fstatat(dir.fd, p.name.c_str(), &b, AT_SYMLINK_NOFOLLOW) || a.st_dev != b.st_dev || a.st_ino != b.st_ino)
        throw std::runtime_error("the VHDX was moved while it was opened");
    return {std::move(dir), std::move(p.name)};
}

// While a file is merged into its parent, the parent is neither the snapshot any more nor the disk yet, and its
// GUID does not tell. A file next to it does, from before the first change until it has its new name:
// ".PARENT.merging" holds the name of the file that goes into it.
std::string marker_of(const std::string &parent) { return "." + parent + ".merging"; }
std::optional<std::string> merged_into(int dir, const std::string &parent) {
    Fd file(openat(dir, marker_of(parent).c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    if (file.fd < 0) {
        if (errno == ENOENT)
            return {};
        sysfail("open " + marker_of(parent));
    }
    std::string name(NAME_MAX + 1, '\0');
    const ssize_t n = read(file.fd, name.data(), name.size());
    if (n < 0)
        sysfail("read " + marker_of(parent));
    name.resize(size_t(n)); // one that was cut off while it was made names nothing, and nothing was changed
    return name;
}
void unmark(int dir, const std::string &parent) {
    if (unlinkat(dir, marker_of(parent).c_str(), 0) && errno != ENOENT)
        sysfail("delete " + marker_of(parent));
    if (fsync(dir))
        sysfail("sync the folder");
}
void mark(int dir, const std::string &parent, const std::string &child) {
    Fd file(openat(dir, marker_of(parent).c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (file.fd < 0 || write(file.fd, child.data(), child.size()) != ssize_t(child.size()) || fsync(file.fd) || fsync(dir))
        sysfail("write " + marker_of(parent));
}
[[noreturn]] void unfinished(const std::string &parent, const std::string &child) {
    throw std::runtime_error("the merge of " + child + " into " + parent + " was cut off: merge them again first");
}

// A file for winvdisks/. Errors keep their errno, which its codes have no room for.
struct File {
    wvd_source source{};
    int fd;
    bool owned;
    int error = 0;

    File(int f, bool writable, bool owns) : fd(f), owned(owns) {
        struct stat st{};
        if (fstat(fd, &st))
            sysfail("stat VHDX");
        source.ctx = this;
        source.size = u64(st.st_size);
        source.read = [](wvd_source *s, uint64_t at, void *buf, size_t len) { return self(s)->transfer(at, buf, len, false); };
        if (!writable)
            return;
        source.write = [](wvd_source *s, uint64_t at, const void *buf, size_t len) {
            return self(s)->change([&](File &f) { return f.transfer(at, const_cast<void *>(buf), len, true); });
        };
        source.flush = [](wvd_source *s) {
            return self(s)->change([](File &f) { return fdatasync(f.fd) ? f.failed() : WVD_OK; });
        };
        source.resize = [](wvd_source *s, uint64_t size) {
            File &f = *self(s);
            if (!f.stopped)
                return f.extend(size); // one that fails leaves the file as it was
            f.error = f.stopped_by;
            return f.stopped;
        };
    }
    // What the file holds is not known after a write or a flush that failed, and the next flush may well succeed
    // without what the last one lost. So nothing goes into it any more, also not when it is closed: that would
    // empty the log, which puts the tables right when the file is opened again.
    int stopped = WVD_OK, stopped_by = 0;
    template <class F> int change(F &&f) {
        if (stopped) {
            error = stopped_by;
            return stopped;
        }
        if ((stopped = f(*this)))
            stopped_by = error;
        return stopped;
    }
    ~File() {
        if (owned)
            close(fd);
    }
    static File *self(wvd_source *s) { return static_cast<File *>(s->ctx); }
    int failed() {
        error = errno;
        return error == ENOSPC || error == EDQUOT ? WVD_ENOSPC : WVD_EIO;
    }
    int transfer(u64 at, void *buf, size_t len, bool write) {
        auto *p = static_cast<uint8_t *>(buf);
        while (len) {
            const ssize_t n = write ? pwrite(fd, p, len, off_t(at)) : pread(fd, p, len, off_t(at));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                if (!n)
                    errno = EIO;
                return failed();
            }
            p += n, at += u64(n), len -= size_t(n);
        }
        return WVD_OK;
    }
    // With real zeros: winvdisks.sys and AuxOS find the blocks of the file by themselves, and holes have none.
    int extend(u64 size) {
        static const std::vector<uint8_t> zeros(MiB);
        for (u64 at = source.size; at < size;) {
            const size_t n = size_t(std::min<u64>(MiB - at % MiB, size - at));
            if (const int r = transfer(at, const_cast<uint8_t *>(zeros.data()), n, true)) {
                if (ftruncate(fd, off_t(source.size)))
                    return failed();
                return r;
            }
            at += n;
        }
        source.size = size;
        return WVD_OK;
    }
};

// An open image with its parents.
class Image {
    Home home;
    std::unique_ptr<File> file;
    wvd_image *image = nullptr;

    static int open_parent(void *ctx, wvd_source *, const char *path, wvd_source **out) {
        auto *self = static_cast<Image *>(ctx);
        const std::string name = path;
        self->parent = name;
        if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos)
            return WVD_ENOPARENT;
        if (self->home.name.empty()) {
            self->reason = "the VHDX itself is in no folder";
            return WVD_ENOPARENT;
        }
        try {
            // Under the file that goes into it, a parent reads right: that file has all that was changed.
            const auto &above = self->parents.empty() ? self->home.name : self->parents.back();
            if (const auto child = merged_into(self->home.dir.fd, name); child && !child->empty() && *child != above)
                unfinished(name, *child);
            Fd fd = open_in(self->home.dir.fd, name, O_RDONLY);
            auto f = std::make_unique<File>(fd.fd, false, true);
            fd.fd = -1;
            f->source.close = [](wvd_source *s) { delete File::self(s); };
            *out = &f.release()->source;
            self->parents.push_back(name);
            return WVD_OK;
        } catch (const std::exception &e) {
            self->reason = e.what();
            return WVD_ENOPARENT;
        }
    }

  public:
    std::vector<std::string> parents;
    std::string parent, reason; // the last one asked for, and why it was not opened

    // `half`: also a parent that something is being merged into.
    Image(int fd, bool writable, bool owns, bool half = false)
        : home(home_of(fd)), file(std::make_unique<File>(fd, writable, false)) {
        if (!home.name.empty())
            if (const auto child = merged_into(home.dir.fd, home.name); child && !child->empty() && !half)
                unfinished(home.name, *child);
        wvd_options options{};
        options.format = "vhdx";
        options.writable = writable;
        options.open_parent = open_parent;
        options.ctx = this;
        const int r = wvd_open(&file->source, &options, &image);
        if (r == WVD_ENOPARENT && reason.empty())
            throw std::runtime_error("parent " + parent + " is not the disk that this one was made from, or was changed since");
        if (r == WVD_ENOPARENT)
            throw std::runtime_error("parent of the VHDX: " + reason);
        fail(r, "open VHDX");
        file->owned = owns;
    }
    ~Image() { wvd_close(image); }
    Image(const Image &) = delete;
    // For what would go on from the parent alone, or give this file another name.
    void require_whole() {
        for (const auto &name : parents)
            if (const auto child = merged_into(home.dir.fd, name); child && !child->empty())
                unfinished(name, *child);
    }
    wvd_image *operator->() { return image; }
    wvd_image *get() { return image; }
    void fail(int r, const char *what) {
        if (r && file->error)
            throw std::system_error(file->error, std::generic_category(), what);
        check(r, what);
    }
    void read(u64 at, void *buf, size_t len) { fail(wvd_read(image, at, buf, len), "read VHDX"); }
    void write(u64 at, const void *buf, size_t len) { fail(wvd_write(image, at, buf, len), "write VHDX"); }
    void flush() { fail(wvd_flush(image), "sync VHDX"); }
};

class Chain final : public Disk {
    Image image;
    bool writable;

  public:
    Chain(int fd, bool wr, bool owns, u64 bytes) : Disk(bytes), image(fd, wr, owns), writable(wr) {
        logical_sector = image->sector_size;
    }
    void read(u64 at, void *buf, size_t len) override {
        range(at, len, size);
        image.read(at, buf, len);
    }
    u64 next_stored(u64 at) override {
        wvd_extent part{};
        for (; at < size; at += part.length) {
            image.fail(wvd_map(image.get(), at, size - at, &part), "read VHDX");
            if (part.type != WVD_EXT_ZERO)
                return at;
        }
        return size;
    }
    void write(u64 at, const void *buf, size_t len) override {
        if (!writable)
            throw std::runtime_error("read-only verification");
        range(at, len, size);
        const u64 s = logical_sector, from = at / s * s, to = (at + len + s - 1) / s * s;
        if (from == at && to == at + len)
            return image.write(at, buf, len);
        std::vector<uint8_t> whole(size_t(to - from)); // the format has bits for whole sectors only
        image.read(from, whole.data(), whole.size());
        memcpy(&whole[size_t(at - from)], buf, len);
        image.write(from, whole.data(), whole.size());
    }
    void sync() override {
        if (writable && !deferred_durability)
            image.flush();
    }
};
u64 size_of(int fd) {
    Image image(fd, false, false);
    return image->size;
}

void put(uint8_t *p, u64 v, int n) {
    for (; n--; v >>= 8)
        *p++ = uint8_t(v);
}
using Guid = std::array<uint8_t, 16>;
constexpr Guid bat_region{0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08};
constexpr Guid metadata_region{0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e};
constexpr Guid file_parameters{0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b};
constexpr Guid disk_size{0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8};
constexpr Guid disk_id{0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46};
constexpr Guid logical_sector{0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f};
constexpr Guid physical_sector{0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56};
constexpr Guid parent_locator{0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c};
constexpr Guid locator_type{0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59, 0x13};

std::u16string utf16(const std::string &s) {
    std::u16string out;
    for (size_t i = 0; i < s.size();) {
        const auto b = uint8_t(s[i]);
        const int n = b < 0x80 ? 1 : b >= 0xc2 && b < 0xe0 ? 2 : b >= 0xe0 && b < 0xf0 ? 3 : b >= 0xf0 && b < 0xf5 ? 4 : 0;
        uint32_t c = n == 1 ? b : b & (0xff >> (n + 1));
        if (!n || i + size_t(n) > s.size())
            throw std::invalid_argument("the file name is not UTF-8");
        for (int k = 1; k < n; k++) {
            const auto next = uint8_t(s[i + size_t(k)]);
            if ((next & 0xc0) != 0x80)
                throw std::invalid_argument("the file name is not UTF-8");
            c = c << 6 | (next & 0x3f);
        }
        i += size_t(n);
        if (c == '\\')
            throw std::invalid_argument("Windows has no \\ in a file name");
        if (c < 0x10000)
            out += char16_t(c);
        else
            out += char16_t(0xd7c0 + (c >> 10)), out += char16_t(0xdc00 + (c & 0x3ff));
    }
    return out;
}
std::u16string text(const uint8_t *guid) {
    static const int order[] = {3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15};
    std::u16string out = u"{";
    for (const int i : order) {
        if (i < 0) {
            out += u'-';
            continue;
        }
        out += u"0123456789abcdef"[guid[i] >> 4];
        out += u"0123456789abcdef"[guid[i] & 15];
    }
    return out + u"}";
}
void seal(std::vector<uint8_t> &b) { put(&b[4], wvd_crc32c(0, b.data(), b.size()), 4); }

// Fills the empty file `fd`. `parent`: open, and nothing writes to it any more.
void make_child(int fd, Image &parent, const std::string &parent_name) {
    File file(fd, true, false);
    const u64 blocks = (parent->size - 1) / child_block + 1, chunk = (u64(parent->sector_size) << 23) / child_block;
    const u64 bat = ((blocks - 1) / chunk + 1) * (chunk + 1) * 8, bat_bytes = (bat + MiB - 1) / MiB * MiB;
    const auto store = [&](u64 at, const std::vector<uint8_t> &b) {
        if (file.transfer(at, const_cast<uint8_t *>(b.data()), b.size(), true))
            throw std::system_error(file.error, std::generic_category(), "write VHDX");
    };
    if (file.extend(3 * MiB + bat_bytes)) // an empty log, and no blocks in the table
        throw std::system_error(file.error, std::generic_category(), "write VHDX");

    std::vector<uint8_t> locator(20 + 2 * 12);
    memcpy(locator.data(), locator_type.data(), 16);
    put(&locator[18], 2, 2);
    const std::pair<std::u16string, std::u16string> pairs[] = {
        {u"parent_linkage", text(parent->id)}, {u"relative_path", u".\\" + utf16(parent_name)}};
    size_t n = 0;
    for (const auto &[key, value] : pairs) {
        const size_t at = 20 + n++ * 12;
        const auto add = [&](const std::u16string &s, size_t offset, size_t length) {
            put(&locator[at + offset], locator.size(), 4), put(&locator[at + length], s.size() * 2, 2);
            for (const char16_t c : s)
                locator.push_back(uint8_t(c)), locator.push_back(uint8_t(c >> 8));
        };
        add(key, 0, 8);
        add(value, 4, 10);
    }

    std::vector<uint8_t> meta(65536);
    memcpy(meta.data(), "metadata", 8);
    size_t count = 0;
    const auto item = [&](const Guid &id, const std::vector<uint8_t> &value, uint32_t flags) {
        uint8_t *e = &meta[32 + count++ * 32];
        memcpy(e, id.data(), 16);
        put(e + 16, meta.size(), 4), put(e + 20, value.size(), 4), put(e + 24, flags, 4);
        meta.insert(meta.end(), value.begin(), value.end());
        meta.resize((meta.size() + 7) / 8 * 8);
    };
    const auto number = [](u64 v, int bytes) {
        std::vector<uint8_t> b(size_t(bytes), 0);
        put(b.data(), v, bytes);
        return b;
    };
    item(file_parameters, number(u64(2) << 32 | child_block, 8), 4); // 2: has a parent
    item(disk_size, number(parent->size, 8), 6);
    std::vector<uint8_t> id(16);
    wvd_random(id.data(), id.size());
    item(disk_id, id, 6);
    item(logical_sector, number(parent->sector_size, 4), 6);
    item(physical_sector, number(parent->physical_sector_size, 4), 6);
    item(parent_locator, locator, 4);
    put(&meta[10], count, 2);
    store(2 * MiB, meta);

    std::vector<uint8_t> regions(65536);
    memcpy(regions.data(), "regi", 4);
    put(&regions[8], 2, 4);
    const auto region = [&](size_t i, const Guid &guid, u64 at, u64 bytes) {
        uint8_t *e = &regions[16 + i * 32];
        memcpy(e, guid.data(), 16);
        put(e + 16, at, 8), put(e + 24, bytes, 4), put(e + 28, 1, 4);
    };
    region(0, bat_region, 3 * MiB, bat_bytes);
    region(1, metadata_region, 2 * MiB, MiB);
    seal(regions);
    store(3 * 65536, regions);
    store(4 * 65536, regions);

    std::vector<uint8_t> header(4096);
    memcpy(header.data(), "head", 4);
    wvd_random(&header[16], 32);
    put(&header[66], 1, 2), put(&header[68], MiB, 4), put(&header[72], MiB, 8);
    for (u64 i = 1; i <= 2; i++) {
        put(&header[8], i, 8), put(&header[4], 0, 4);
        seal(header);
        store(i * 65536, header);
    }
    std::vector<uint8_t> signature(8 + 2 * 7);
    memcpy(signature.data(), "vhdxfile", 8);
    for (size_t i = 0; i < 7; i++)
        signature[8 + 2 * i] = uint8_t("wintool"[i]);
    store(0, signature);
    if (fsync(fd))
        sysfail("sync VHDX");
}

constexpr std::string_view draft_end = ".draft";
// Only names that a Draft gives itself, ".DISK.0123456789abcdef.draft": others may keep drafts here as well.
bool is_draft(std::string_view name) {
    if (name.empty() || name[0] != '.' || !name.ends_with(draft_end))
        return false;
    name.remove_suffix(draft_end.size());
    if (name.size() < 1 + 1 + 1 + 16 || name[name.size() - 17] != '.')
        return false;
    return name.substr(name.size() - 16).find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
// A new file by a name that nobody looks for; gone unless it was renamed.
class Draft {
    int dir;
    std::string name;

  public:
    Fd file;
    Draft(int d, const std::string &base) : dir(d) {
        uint8_t r[8];
        wvd_random(r, sizeof r);
        name = "." + base + ".";
        for (const uint8_t b : r)
            name += "0123456789abcdef"[b >> 4], name += "0123456789abcdef"[b & 15];
        name += draft_end;
        Fd made = open_in(dir, name, O_RDWR | O_CREAT | O_EXCL);
        std::swap(file.fd, made.fd);
    }
    ~Draft() {
        if (!name.empty())
            unlinkat(dir, name.c_str(), 0);
    }
    const std::string &called() const { return name; }
    void rename_to(const std::string &to, bool replace) {
        if (syscall(SYS_renameat2, dir, name.c_str(), dir, to.c_str(), replace ? 0u : unsigned(RENAME_NOREPLACE)))
            sysfail("name " + to);
        name.clear();
        if (fsync(dir))
            sysfail("sync the folder");
    }
};
// The data write GUID of the current header.
Guid id_of(int fd) {
    File file(fd, false, false);
    Guid id{};
    u64 newest = 0;
    bool found = false;
    for (const u64 at : {65536, 2 * 65536}) {
        std::vector<uint8_t> h(4096);
        if (file.transfer(at, h.data(), h.size(), false))
            throw std::system_error(file.error, std::generic_category(), "read VHDX");
        const uint32_t sum = rd_le32(&h[4]);
        put(&h[4], 0, 4);
        if (memcmp(h.data(), "head", 4) || wvd_crc32c(0, h.data(), h.size()) != sum || (found && rd_le64(&h[8]) <= newest))
            continue;
        found = true, newest = rd_le64(&h[8]);
        memcpy(id.data(), &h[32], 16);
    }
    if (!found)
        throw std::runtime_error("the VHDX has no valid header");
    return id;
}
// Replays a log, so that everybody can read the file once nothing writes to it any more.
void settle(int fd) {
    Image image(fd, true, false);
    image.require_whole();
    image.flush();
}
// The parent that the file asks for, whether it is there or not.
std::optional<std::string> parent_of(int fd) {
    File file(fd, false, false);
    std::optional<std::string> name;
    wvd_options options{};
    options.format = "vhdx";
    options.ctx = &name;
    options.open_parent = [](void *ctx, wvd_source *, const char *path, wvd_source **) -> int {
        *static_cast<std::optional<std::string> *>(ctx) = path;
        return WVD_ENOPARENT;
    };
    wvd_image *image = nullptr;
    const int r = wvd_open(&file.source, &options, &image);
    wvd_close(image);
    if (r && !(r == WVD_ENOPARENT && name))
        throw std::runtime_error(file.error ? std::strerror(file.error) : wvd_strerror(r));
    return name;
}
template <class F> void each_name(int dir, F &&f) {
    const int again = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    std::unique_ptr<DIR, int (*)(DIR *)> list(again < 0 ? nullptr : fdopendir(again), closedir);
    if (!list)
        sysfail("list the folder");
    for (;;) {
        errno = 0;
        const auto *e = readdir(list.get());
        if (!e && errno)
            sysfail("list the folder");
        if (!e)
            return;
        f(std::string(e->d_name));
    }
}
// The files in the folder whose parent is `parent`. All of them are there, since a parent is only looked for
// next to its child. A VHDX that cannot be read could be one.
std::vector<std::string> children_of(int dir, const std::string &parent) {
    std::vector<std::string> out;
    each_name(dir, [&](const std::string &name) {
        Fd file(openat(dir, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
        struct stat st{};
        if (file.fd < 0 ? errno == ELOOP || errno == ENXIO : !fstat(file.fd, &st) && !S_ISREG(st.st_mode))
            return;
        if (file.fd >= 0 && !is_vhdx(file.fd))
            return;
        try {
            if (file.fd < 0)
                sysfail("open");
            if (parent_of(file.fd) == parent)
                out.push_back(name);
        } catch (const std::exception &e) {
            throw std::runtime_error("cannot tell whether " + name + " needs " + parent + ": " + e.what());
        }
    });
    return out;
}
// The folder, for a command that changes files in it: only one at a time.
Fd claim(const std::string &folder) {
    Fd dir = open_folder(folder);
    if (flock(dir.fd, LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK)
        throw std::runtime_error("another change of disks or snapshots is going on in " + folder);
    return dir;
}
// The other names of a file, which only a snapshot that was cut off leaves. They keep nothing: it is the disk itself.
void drop_second_names(int dir, const std::string &name, int fd) {
    struct stat mine{};
    if (fstat(fd, &mine))
        sysfail("stat " + name);
    if (mine.st_nlink < 2)
        return;
    std::vector<std::string> others;
    each_name(dir, [&](const std::string &other) {
        struct stat st{};
        if (other != name && !fstatat(dir, other.c_str(), &st, AT_SYMLINK_NOFOLLOW) && st.st_dev == mine.st_dev && st.st_ino == mine.st_ino)
            others.push_back(other);
    });
    for (const auto &other : others)
        if (unlinkat(dir, other.c_str(), 0))
            sysfail("delete " + other);
}
// What a power cut left to do that is only a matter of names. The folder is claimed.
void finish(int dir) {
    std::vector<std::string> marked, drafts;
    each_name(dir, [&](const std::string &name) {
        if (is_draft(name))
            drafts.push_back(name);
        const std::string end = ".merging";
        if (name.size() > end.size() + 1 && name[0] == '.' && name.ends_with(end))
            marked.push_back(name.substr(1, name.size() - 1 - end.size()));
    });
    for (const auto &name : drafts)
        unlinkat(dir, name.c_str(), 0);
    for (const auto &parent : marked) {
        const auto child = merged_into(dir, parent);
        if (!child)
            continue;
        struct stat st{};
        const bool there = !fstatat(dir, parent.c_str(), &st, AT_SYMLINK_NOFOLLOW);
        if (there && !child->empty()) {
            // The parent has the GUID of the child: it has everything, and only needs the name.
            struct stat other{};
            if (fstatat(dir, child->c_str(), &other, AT_SYMLINK_NOFOLLOW))
                continue; // it was deleted, and with it what the parent lacks: that stays no snapshot
            Fd a = open_in(dir, parent, O_RDONLY), b = open_in(dir, *child, O_RDONLY);
            if (id_of(a.fd) != id_of(b.fd))
                continue;
            if (renameat(dir, parent.c_str(), dir, child->c_str()))
                sysfail("name " + *child);
            if (fsync(dir))
                sysfail("sync the folder");
        }
        unmark(dir, parent);
    }
}
} // namespace

std::unique_ptr<Disk> open_chain(int fd, bool writable, bool owns) {
    return std::make_unique<Chain>(fd, writable, owns, size_of(fd));
}

void create_dynamic(int fd, uint64_t bytes, uint32_t sector) {
    if ((sector != 512 && sector != 4096) || !bytes || bytes % sector)
        throw std::invalid_argument("a VHDX has whole sectors of 512 or 4096 bytes");
    File file(fd, true, false);
    if (file.source.size)
        throw std::runtime_error("expected new empty regular file");
    std::vector<uint8_t> work(64 << 10);
    const int r = wvd_vhdx_create(&file.source, bytes, sector, work.data());
    if (r && file.error)
        throw std::system_error(file.error, std::generic_category(), "create VHDX");
    check(r, "create VHDX");
}

std::vector<Layer> chain(const std::string &path) {
    const auto at = split(path);
    Fd dir = open_folder(at.folder);
    if (!flock(dir.fd, LOCK_EX | LOCK_NB)) // else somebody is at work, and this is as it should be
        finish(dir.fd);
    Fd file = open_in(dir.fd, at.name, O_RDONLY, true);
    Image image(file.fd, false, false, true); // only names and sizes, which are right at any time
    std::vector<std::string> names{at.name};
    names.insert(names.end(), image.parents.begin(), image.parents.end());
    std::vector<Layer> out;
    const wvd_image *layer = image.get();
    for (const auto &name : names) {
        struct stat st{};
        if (!layer || fstatat(dir.fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW))
            throw std::runtime_error("the chain changed while it was read");
        out.push_back({name, layer->size, u64(st.st_size), u64(st.st_blocks) * 512});
        layer = layer->parent;
    }
    return out;
}

void derive(const std::string &parent, const std::string &child, const std::function<void(const std::string &)> &prepare) {
    const auto from = split(parent), to = split(child);
    if (from.folder != to.folder)
        throw std::invalid_argument("a disk has to be in the folder of its parent");
    Fd dir = claim(from.folder);
    finish(dir.fd);
    Fd file = open_in(dir.fd, from.name, O_RDWR);
    settle(file.fd);
    Draft draft(dir.fd, to.name);
    {
        Image image(file.fd, false, false);
        if (image.parents.size() + 1 >= WVD_MAX_DEPTH)
            throw std::runtime_error("too many snapshots, merge some first");
        make_child(draft.file.fd, image, from.name);
    }
    if (prepare)
        prepare(to.folder + "/" + draft.called());
    draft.rename_to(to.name, false);
}

void snapshot(const std::string &disk, const std::string &frozen) {
    const auto at = split(disk), to = split(frozen);
    if (at.folder != to.folder || at.name == to.name)
        throw std::invalid_argument("a snapshot has to be in the folder of its disk");
    Fd dir = claim(at.folder);
    finish(dir.fd);
    Fd file = open_in(dir.fd, at.name, O_RDWR);
    struct stat mine{};
    if (fstat(file.fd, &mine))
        sysfail("stat " + at.name);
    drop_second_names(dir.fd, at.name, file.fd);
    settle(file.fd);
    Draft draft(dir.fd, at.name);
    {
        Image image(file.fd, false, false);
        if (image.parents.size() + 1 >= WVD_MAX_DEPTH)
            throw std::runtime_error("too many snapshots, merge some first");
        make_child(draft.file.fd, image, to.name);
    }
    // Both names for a moment, then the new file takes the old one.
    if (linkat(dir.fd, at.name.c_str(), dir.fd, to.name.c_str(), 0)) {
        if (errno == EPERM || errno == EOPNOTSUPP || errno == ENOSYS || errno == EXDEV)
            throw std::runtime_error("no snapshots here: this file system gives a file only one name");
        sysfail("name " + to.name);
    }
    try {
        if (fsync(dir.fd))
            sysfail("sync the folder");
        draft.rename_to(at.name, true);
    } catch (...) {
        // Unless the disk is the new file already.
        struct stat st{};
        if (!fstatat(dir.fd, at.name.c_str(), &st, AT_SYMLINK_NOFOLLOW) && st.st_ino == mine.st_ino)
            unlinkat(dir.fd, to.name.c_str(), 0);
        throw;
    }
}

void revert(const std::string &disk, const std::optional<std::string> &snapshot) {
    const auto at = split(disk), to = snapshot ? split(*snapshot) : at;
    if (at.folder != to.folder)
        throw std::invalid_argument("a snapshot is in the folder of its disk");
    if (snapshot && to.name == at.name)
        throw std::invalid_argument(at.name + " is the disk itself, not a snapshot of it");
    Fd dir = claim(at.folder);
    finish(dir.fd);
    Fd file = open_in(dir.fd, at.name, O_RDWR);
    Draft draft(dir.fd, at.name);
    {
        Image image(file.fd, false, false);
        image.require_whole();
        if (image.parents.empty())
            throw std::runtime_error("this disk has no snapshot");
        const auto name = snapshot ? to.name : image.parents.front();
        Fd parent = open_in(dir.fd, name, O_RDONLY);
        Image below(parent.fd, false, false);
        // Any snapshot of the family: what they have in common is the first one.
        const auto first = [](const std::string &self, const std::vector<std::string> &below) { return below.empty() ? self : below.back(); };
        if (first(name, below.parents) != image.parents.back() || below->size != image->size)
            throw std::runtime_error(name + " is no snapshot of " + at.name);
        if (std::find(below.parents.begin(), below.parents.end(), at.name) != below.parents.end())
            throw std::runtime_error(name + " needs " + at.name + " as it is");
        make_child(draft.file.fd, below, name);
    }
    draft.rename_to(at.name, true);
}

void merge(const std::string &disk, const std::string &parent_path, const std::function<void(u64, u64)> &progress) {
    const auto at = split(disk);
    const auto name = split(parent_path).name;
    Fd dir = claim(at.folder);
    // An earlier attempt may have had only names left to do, and then has them no more.
    const auto before = merged_into(dir.fd, name);
    finish(dir.fd);
    struct stat st{};
    if (before == at.name && fstatat(dir.fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT)
        return;
    if (const auto child = merged_into(dir.fd, name); child && !child->empty() && *child != at.name)
        unfinished(name, *child);
    Fd file = open_in(dir.fd, at.name, O_RDWR);
    Fd parent = open_in(dir.fd, name, O_RDWR);
    drop_second_names(dir.fd, at.name, file.fd);
    for (const auto &child : children_of(dir.fd, name))
        if (child != at.name)
            throw std::runtime_error(child + " needs " + name + " as it is");
    const bool needed = !children_of(dir.fd, at.name).empty();
    u64 size = 0;
    {
        Image image(file.fd, true, false);
        image.flush();
        if (image.parents.empty() || image.parents.front() != name)
            throw std::runtime_error(name + " is not the parent of " + at.name);
        for (size_t i = 1; i < image.parents.size(); i++)
            if (const auto child = merged_into(dir.fd, image.parents[i]); child && !child->empty())
                unfinished(image.parents[i], *child);
        mark(dir.fd, name, at.name);
        Image below(parent.fd, true, false, true);
        if (below->size != image->size)
            throw std::runtime_error("the snapshot has another size");
        below->keep_id = true; // so the disk goes with it, and has the same content all the time
        std::vector<uint8_t> buf(4 * MiB);
        size = image->size;
        for (u64 done = 0, told = 0; done < size;) {
            if (progress && (!done || done - told >= 256 * MiB))
                progress(told = done, size);
            wvd_map_result m{};
            m.length = std::min<u64>(size - done, u64(1) << 30);
            image.fail(image->fmt->map(image.get(), done, &m), "read VHDX");
            // What the file has, zeros included, but not what it leaves to the parent.
            for (u64 left = m.type == WVD_MAP_NONE ? 0 : m.length, from = done; left;) {
                const size_t n = size_t(std::min<u64>(left, buf.size()));
                image.read(from, buf.data(), n);
                below.write(from, buf.data(), n);
                from += n, left -= n;
            }
            done += m.length;
        }
        below.flush();
        // Who differs from the disk asks for its GUID. From here to the new name they need finish().
        if (needed)
            below.fail(wvd_vhdx_become(below.get(), image->id), "write VHDX");
    }
    if (renameat(dir.fd, name.c_str(), dir.fd, at.name.c_str()))
        sysfail("name " + at.name);
    if (fsync(dir.fd))
        sysfail("sync the folder");
    unmark(dir.fd, name);
    if (progress)
        progress(size, size);
}
} // namespace wt_vhdx
