#include "disk.hpp"
#include "crc32.hpp"
#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstring>
#include <endian.h>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

using u64 = uint64_t;
static void sysfail(const char *msg) {
    throw std::system_error(errno, std::generic_category(), msg);
}
void range(u64 off, u64 n, u64 size) {
    if (off > size || n > size - off)
        throw std::out_of_range("outside virtual device");
}
void Slice::read(u64 o, void *p, size_t n) const {
    range(start, size, disk.size);
    range(o, n, size);
    disk.read(start + o, p, n);
}
void Slice::write(u64 o, const void *p, size_t n) const {
    range(start, size, disk.size);
    range(o, n, size);
    disk.write(start + o, p, n);
}
static void io(int fd, u64 off, void *data, size_t n, bool wr) {
    auto *p = static_cast<uint8_t *>(data);
    while (n) {
        ssize_t z = wr ? pwrite(fd, p, n, off) : pread(fd, p, n, off);
        if (z < 0 && errno == EINTR)
            continue;
        if (z < 0)
            sysfail(wr ? "write image" : "read image");
        if (!z)
            throw std::runtime_error("short image I/O");
        n -= z;
        off += z;
        p += z;
    }
}
static void put(int fd, u64 off, const void *p, size_t n) {
    io(fd, off, const_cast<void *>(p), n, true);
}
static void resize(int fd, u64 s) {
    if (ftruncate(fd, s) < 0)
        sysfail("resize image");
}
class Raw final : public Disk {
    int fd;

  public:
    Raw(int f, u64 n) : Disk(n), fd(f) {
        resize(f, n);
    }
    void read(u64 o, void *p, size_t n) override {
        range(o, n, size);
        io(fd, o, p, n, false);
    }
    void write(u64 o, const void *p, size_t n) override {
        range(o, n, size);
        put(fd, o, p, n);
    }
    void sync() override {
        if (!deferred_durability && fsync(fd) < 0)
            sysfail("sync RAW");
    }
};
// A standalone, uncompressed QCOW2 header with 16-bit refcounts: v2, or v3
// without incompatible or autoclear features. Bytes 0..103 of the image.
// `writable`: also no compatible features (lazy refcounts leave the refcount
// blocks stale) and a zlib compression type.
static bool plain_qcow_header(const uint8_t *h, bool writable) {
    auto b32 = [&](size_t o) {
        uint32_t x;
        memcpy(&x, h + o, 4);
        return be32toh(x);
    };
    auto b64 = [&](size_t o) {
        uint64_t x;
        memcpy(&x, h + o, 8);
        return be64toh(x);
    };
    // No backing file (8, 16), no encryption (32), no snapshots (60).
    if (b32(0) != 0x514649fb || b64(8) || b32(16) || b32(20) != 16 || b32(32) || b32(60))
        return false;
    if (b32(4) == 2)
        return true;
    // v3: incompatible (72) and autoclear (88) features, refcount_order 4
    // (16-bit, 96), header_length (100); a longer header holds the
    // compression type at 104, which only compressed clusters use.
    return b32(4) == 3 && !b64(72) && !b64(88) && b32(96) == 4 && b32(100) >= 104 &&
           (!writable || (!b64(80) && (b32(100) < 105 || !h[104])));
}
// Creator for standalone QCOW2 v3 (crosvm, which DroidVM runs, opens no v2),
// 64 KiB clusters, 16-bit refcounts, no feature bits. Reopens v2 as well.
// No backing chains, snapshots, compressed writes or external images to parse.
class Qcow final : public Disk {
    static constexpr u64 C = 65536, N = C / 8, R = C / 2, COPIED = 1ULL << 63;
    int fd;
    u64 next = 0, l1off = 0, active = 0;
    std::vector<u64> l1, l2;
    std::vector<uint16_t> refs;
    std::vector<u64> rblocks; // host offset of each refcount block
    std::vector<bool> dirty_refs;
    bool dirty_l2 = false;
    static u64 ceil(u64 a, u64 b) {
        return (a + b - 1) / b;
    }
    void flush_l2() {
        if (dirty_l2) {
            put(fd, active, l2.data(), C);
            dirty_l2 = false;
        }
    }
    u64 alloc() {
        if (next >= refs.size())
            throw std::runtime_error("QCOW2 capacity exceeded");
        auto k = next++;
        resize(fd, next * C);
        refs[k] = htobe16(1);
        dirty_refs[k / R] = true;
        return k * C;
    }
    u64 addr(u64 index, bool create) {
        const u64 i = index / N, j = index % N;
        u64 table = be64toh(l1.at(i)) & ~COPIED;
        if (!table && !create)
            return 0;
        if (!table) {
            table = alloc();
            l1[i] = htobe64(COPIED | table);
        }
        if (table != active) {
            flush_l2();
            io(fd, table, l2.data(), C, false);
            active = table;
        }
        if (be64toh(l2[j]) & (1ULL << 62))
            throw std::runtime_error("compressed QCOW2 cluster");
        u64 data = be64toh(l2[j]) & ~COPIED;
        if (data & 1) {
            // v3 "reads as zeros" (qemu-img amend/convert may write it): a write
            // gets a fresh cluster; a preallocated one stays referenced.
            if (!create)
                return 0;
            data = 0;
        }
        if (!data && create) {
            data = alloc();
            l2[j] = htobe64(COPIED | data);
            dirty_l2 = true;
        }
        return data;
    }

  public:
    Qcow(int f, u64 length) : Disk(length), fd(f), l1(ceil(length, C * N)), l2(N) {
        const auto clusters = ceil(length, C), l1clusters = ceil(l1.size() * 8, C);
        const auto blocks = ceil(clusters + l1.size() + l1clusters + 4, R - 1);
        if (!blocks || blocks > N)
            throw std::runtime_error("unsupported QCOW2 geometry");
        refs.resize(blocks * R);
        dirty_refs.resize(blocks, true);
        l1off = (2 + blocks) * C;
        next = 2 + blocks + l1clusters;
        resize(fd, next * C);
        std::fill_n(refs.begin(), next, htobe16(1));
        uint8_t h[104] = {};
        auto b32 = [&](size_t o, uint32_t x) {
            x = htobe32(x);
            memcpy(h + o, &x, 4);
        };
        auto b64 = [&](size_t o, u64 x) {
            x = htobe64(x);
            memcpy(h + o, &x, 8);
        };
        b32(0, 0x514649fb);
        b32(4, 3);
        b32(20, 16);
        b64(24, length);
        b32(36, l1.size());
        b64(40, l1off);
        b64(48, C);
        b32(56, 1);
        b32(96, 4);   // refcount_order: 16-bit refcounts
        b32(100, 104); // header_length; the zeroed cluster ends the extensions
        put(fd, 0, h, sizeof h);
        std::vector<u64> rt(blocks);
        for (size_t i = 0; i < blocks; i++)
            rt[i] = htobe64((2 + i) * C);
        put(fd, C, rt.data(), rt.size() * 8);
        for (size_t i = 0; i < blocks; i++)
            rblocks.push_back((2 + i) * C);
        sync();
    }
    // Reopen a standalone QCOW2 v2/v3 written by this tool (or of the same shape)
    // for in-place servicing. New clusters are appended at the end of the file;
    // its refcount blocks must already cover them (this creator preallocates
    // them for the whole virtual size).
    struct Existing {};
    static u64 header_size(int f) {
        u64 v;
        io(f, 24, &v, 8, false);
        return be64toh(v);
    }
    Qcow(int f, Existing) : Disk(header_size(f)), fd(f), l2(N) {
        uint8_t h[112];
        io(fd, 0, h, sizeof h, false);
        auto b32 = [&](size_t o) {
            uint32_t x;
            memcpy(&x, h + o, 4);
            return be32toh(x);
        };
        auto b64 = [&](size_t o) {
            u64 x;
            memcpy(&x, h + o, 8);
            return be64toh(x);
        };
        struct stat st{};
        if (fstat(fd, &st) < 0)
            sysfail("stat image");
        const u64 host = u64(st.st_size);
        if (!plain_qcow_header(h, true))
            throw std::runtime_error("in-place servicing supports standalone uncompressed QCOW2 v2/v3");
        l1.resize(b32(36));
        l1off = b64(40);
        const u64 rt = b64(48), rt_clusters = b32(56);
        if (b64(24) != size || !size || size > (256ULL << 30) || host % C || l1.size() != ceil(size, C * N) || l1off % C ||
            l1off + l1.size() * 8 > host || rt % C || !rt_clusters || rt_clusters > 16 || rt + rt_clusters * C > host)
            throw std::runtime_error("invalid QCOW2 geometry");
        next = host / C;
        io(fd, l1off, l1.data(), l1.size() * 8, false);
        std::vector<u64> table(rt_clusters * N);
        io(fd, rt, table.data(), table.size() * 8, false);
        for (auto e : table) {
            e = be64toh(e);
            if (!e)
                break;
            if (e % C || e + C > host)
                throw std::runtime_error("invalid QCOW2 refcount table");
            rblocks.push_back(e);
        }
        refs.resize(rblocks.size() * R);
        dirty_refs.assign(rblocks.size(), false);
        for (size_t i = 0; i < rblocks.size(); i++)
            io(fd, rblocks[i], refs.data() + i * R, C, false);
        if (next > refs.size())
            throw std::runtime_error("QCOW2 refcount blocks do not cover the image");
        for (u64 k = next; k < refs.size(); k++)
            if (refs[k])
                throw std::runtime_error("QCOW2 refcount names a cluster past the end of the file");
    }
    void read(u64 o, void *buf, size_t n) override {
        range(o, n, size);
        auto *p = static_cast<uint8_t *>(buf);
        while (n) {
            size_t len = std::min<u64>(n, C - o % C);
            auto a = addr(o / C, false);
            if (a)
                io(fd, a + o % C, p, len, false);
            else
                memset(p, 0, len);
            o += len;
            p += len;
            n -= len;
        }
    }
    void write(u64 o, const void *buf, size_t n) override {
        range(o, n, size);
        auto *p = static_cast<const uint8_t *>(buf);
        while (n) {
            size_t len = std::min<u64>(n, C - o % C);
            auto a = addr(o / C, false);
            if (!a && std::any_of(p, p + len, [](uint8_t v) { return v != 0; }))
                a = addr(o / C, true);
            // In-place servicing never writes a shared (snapshot) cluster.
            if (a && be16toh(refs.at(a / C)) != 1)
                throw std::runtime_error("QCOW2 cluster is shared");
            if (a)
                put(fd, a + o % C, p, len);
            o += len;
            p += len;
            n -= len;
        }
    }
    void sync() override {
        flush_l2();
        put(fd, l1off, l1.data(), l1.size() * 8);
        for (size_t i = 0; i < dirty_refs.size(); i++)
            if (dirty_refs[i]) {
                put(fd, rblocks[i], refs.data() + i * R, C);
                dirty_refs[i] = false;
            }
        if (!deferred_durability && fsync(fd) < 0)
            sysfail("sync QCOW2");
    }
};
std::unique_ptr<Disk> create_disk(int fd, u64 bytes, const std::string &format) {
    struct stat st{};
    if (fstat(fd, &st) < 0)
        sysfail("stat output");
    if (!S_ISREG(st.st_mode) || st.st_size != 0)
        throw std::runtime_error("expected new empty regular file");
    if (bytes < (512ULL << 20) || bytes > (256ULL << 30) || bytes % 512)
        throw std::runtime_error("disk size must be sector aligned, 512 MiB to 256 GiB");
    if (format == "raw")
        return std::make_unique<Raw>(fd, bytes);
    if (format == "qcow2")
        return std::make_unique<Qcow>(fd, bytes);
    throw std::invalid_argument("format must be raw or qcow2");
}
using Guid = std::array<uint8_t, 16>;
static Guid guid() {
    Guid a{};
    size_t n = 0;
    while (n < a.size()) {
        auto r = getrandom(a.data() + n, a.size() - n, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            sysfail("random GUID");
        n += r;
    }
    a[7] = (a[7] & 15) | 64;
    a[8] = (a[8] & 63) | 128;
    return a;
}
static void le32(void *p, uint32_t v) {
    v = htole32(v);
    memcpy(p, &v, 4);
}
static void le64(void *p, u64 v) {
    v = htole64(v);
    memcpy(p, &v, 8);
}
static const Guid esp = {0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
                         0xba, 0x4b, 0,    0xa0, 0xc9, 0x3e, 0xc9, 0x3b};
static const Guid msr = {0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d,
                         0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae};
static const Guid data = {0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44,
                          0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7};
Layout partition_disk(Disk &d) {
    const u64 last = d.size / 512 - 1, win = 2048 + (260 + 16) * 2048,
              os_end = (last - 32) / 2048 * 2048;
    Layout l{
        {d, 1ULL << 20, 260ULL << 20}, {d, win * 512, (os_end - win) * 512}, guid(), guid(), guid()};
    uint8_t m[512] = {};
    m[447] = 0;
    m[448] = 2;
    m[450] = 0xee;
    memset(m + 451, 0xff, 3);
    le32(m + 454, 1);
    le32(m + 458, std::min<u64>(last, UINT32_MAX));
    m[510] = 0x55;
    m[511] = 0xaa;
    d.write(0, m, 512);
    std::array<uint8_t, 128 * 128> e{};
    auto entry = [&](unsigned i, Guid type, Guid id, u64 start, u64 end, const char *name) {
        auto *q = e.data() + i * 128;
        memcpy(q, type.data(), 16);
        memcpy(q + 16, id.data(), 16);
        le64(q + 32, start);
        le64(q + 40, end);
        for (int j = 0; name[j]; j++)
            q[56 + 2 * j] = name[j];
    };
    entry(0, esp, l.esp_id, 2048, 2048 + 260 * 2048 - 1, "EFI System");
    entry(1, msr, guid(), 2048 + 260 * 2048, win - 1, "Microsoft reserved");
    entry(2, data, l.os_id, win, os_end - 1, "Windows");
    auto header = [&](u64 cur, u64 other, u64 ent) {
        uint8_t h[512] = {};
        memcpy(h, "EFI PART", 8);
        le32(h + 8, 0x10000);
        le32(h + 12, 92);
        le64(h + 24, cur);
        le64(h + 32, other);
        le64(h + 40, 34);
        le64(h + 48, last - 33);
        memcpy(h + 56, l.disk_id.data(), 16);
        le64(h + 72, ent);
        le32(h + 80, 128);
        le32(h + 84, 128);
        le32(h + 88, ieee_crc32(e.data(), e.size()));
        le32(h + 16, ieee_crc32(h, 92));
        d.write(ent * 512, e.data(), e.size());
        d.write(cur * 512, h, 512);
    };
    header(1, last, 2);
    header(last, 1, last - 32);
    return l;
}

namespace {
uint32_t rd32(const void *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return le32toh(v);
}
u64 rd64(const void *p) {
    u64 v;
    memcpy(&v, p, 8);
    return le64toh(v);
}
class ReadDisk final : public Disk {
    int fd;
    u64 phys, cluster;
    std::vector<u64> l1;

  public:
    ReadDisk(int f, u64 host, u64 virtual_size, u64 c, u64 table, unsigned entries)
        : Disk(virtual_size), fd(f), phys(host), cluster(c), l1(entries) {
        if (c) {
            range(table, 8ULL * entries, phys);
            io(fd, table, l1.data(), 8ULL * entries, false);
        }
    }
    void read(u64 off, void *buf, size_t n) override {
        range(off, n, size);
        if (!cluster) {
            io(fd, off, buf, n, false);
            return;
        }
        auto *p = static_cast<uint8_t *>(buf);
        u64 slots = cluster / 8;
        auto offset = [&](u64 entry, bool data_entry) {
            u64 x = be64toh(entry) & ~(1ULL << 63);
            if (data_entry && (x & 1))
                return u64(0); // v3: the cluster reads as zeros
            if (x) {
                if (x % cluster)
                    throw std::runtime_error("unsupported QCOW2 cluster flags");
                range(x, cluster, phys);
            }
            return x;
        };
        while (n) {
            auto i = off / cluster;
            size_t len = std::min<uint64_t>(n, cluster - off % cluster);
            auto l2 = offset(l1.at(i / slots), false);
            u64 data = 0;
            if (l2) {
                u64 v;
                io(fd, l2 + 8 * (i % slots), &v, 8, false);
                data = offset(v, true);
            }
            if (data)
                io(fd, data + off % cluster, p, len, false);
            else
                memset(p, 0, len);
            off += len;
            p += len;
            n -= len;
        }
    }
    void write(u64, const void *, size_t) override {
        throw std::runtime_error("read-only verification");
    }
    void sync() override {}
};
} // namespace
std::unique_ptr<Disk> open_disk(int fd) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 512)
        throw std::runtime_error("invalid disk file");
    uint8_t b[104];
    io(fd, 0, b, sizeof b, false);
    if (memcmp(b, "QFI\xfb", 4))
        return std::make_unique<ReadDisk>(fd, st.st_size, st.st_size, 0, 0, 0);
    auto big32 = [&](int o) {
        uint32_t v;
        memcpy(&v, b + o, 4);
        return be32toh(v);
    };
    auto big64 = [&](int o) {
        u64 v;
        memcpy(&v, b + o, 8);
        return be64toh(v);
    };
    if (!plain_qcow_header(b, false))
        throw std::runtime_error("verify supports standalone uncompressed QCOW2 v2/v3");
    auto v = big64(24);
    auto count = big32(36);
    auto table = big64(40);
    if (!v || v > (256ULL << 30) || count != (v + (1ULL << 29) - 1) / (1ULL << 29) || table % 65536)
        throw std::runtime_error("invalid QCOW2 geometry");
    return std::make_unique<ReadDisk>(fd, st.st_size, v, 65536, table, count);
}
namespace {
class RawDisk final : public Disk {
    int fd;

  public:
    RawDisk(int f, u64 n) : Disk(n), fd(f) {}
    void read(u64 off, void *buf, size_t n) override {
        range(off, n, size);
        io(fd, off, buf, n, false);
    }
    void write(u64 off, const void *buf, size_t n) override {
        range(off, n, size);
        io(fd, off, const_cast<void *>(buf), n, true);
    }
    void sync() override {
        if (fsync(fd))
            throw std::system_error(errno, std::generic_category(), "sync disk");
    }
};
} // namespace
std::unique_ptr<Disk> open_writable_disk(int fd) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 512 || st.st_size % 512)
        throw std::runtime_error("invalid disk file");
    uint8_t magic[4];
    io(fd, 0, magic, sizeof magic, false);
    if (!memcmp(magic, "QFI\xfb", 4))
        return std::make_unique<Qcow>(fd, Qcow::Existing{});
    return std::make_unique<RawDisk>(fd, st.st_size);
}
Layout read_layout(Disk &d) {
    if (d.size < 512 * 68 || d.size % 512)
        throw std::runtime_error("invalid GPT disk size");
    uint8_t m[512];
    d.read(0, m, sizeof m);
    if (m[510] != 0x55 || m[511] != 0xaa || m[450] != 0xee)
        throw std::runtime_error("invalid protective MBR");
    u64 last = d.size / 512 - 1;
    struct Table {
        Guid id;
        std::array<uint8_t, 16384> entries;
    };
    auto read_table = [&](u64 cur, u64 alt, u64 table) {
        uint8_t h[512];
        d.read(cur * 512, h, sizeof h);
        auto sum = rd32(h + 16);
        le32(h + 16, 0);
        if (memcmp(h, "EFI PART", 8) || rd32(h + 8) != 65536 || rd32(h + 12) != 92 ||
            ieee_crc32(h, 92) != sum || rd64(h + 24) != cur || rd64(h + 32) != alt || rd64(h + 40) != 34 ||
            rd64(h + 48) != last - 33 || rd64(h + 72) != table || rd32(h + 80) != 128 ||
            rd32(h + 84) != 128)
            throw std::runtime_error("invalid primary or backup GPT header");
        Table t;
        memcpy(t.id.data(), h + 56, 16);
        d.read(table * 512, t.entries.data(), t.entries.size());
        if (ieee_crc32(t.entries.data(), t.entries.size()) != rd32(h + 88))
            throw std::runtime_error("GPT entry checksum mismatch");
        return t;
    };
    auto a = read_table(1, last, 2), b = read_table(last, 1, last - 32);
    if (a.id != b.id || a.entries != b.entries)
        throw std::runtime_error("GPT copies disagree");
    uint64_t previous = 33;
    auto slice = [&](unsigned i, const Guid &t, Guid &id) {
        const uint8_t *e = a.entries.data() + i * 128;
        auto s = rd64(e + 32), end = rd64(e + 40);
        if (memcmp(e, t.data(), 16) || s <= previous || end < s || end > last - 33)
            throw std::runtime_error("invalid GPT partition");
        previous = end;
        memcpy(id.data(), e + 16, 16);
        return Slice{d, s * 512, (end - s + 1) * 512};
    };
    Guid ei, mi, wi;
    auto e = slice(0, esp, ei);
    slice(1, msr, mi);
    auto w = slice(2, data, wi);
    if (ei == mi || mi == wi || wi == ei || ei == Guid{} || mi == Guid{} || wi == Guid{})
        throw std::runtime_error("invalid partition GUIDs");
    for (size_t i = 384; i < a.entries.size(); i++)
        if (a.entries[i])
            throw std::runtime_error("unexpected extra partition");
    return {e, w, a.id, ei, wi};
}
