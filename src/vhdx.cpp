// SPDX-License-Identifier: GPL-3.0-or-later
#include "vhdx.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdexcept>
#include <string>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <system_error>
#include <unistd.h>
#include <vector>

#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010
#endif
#define WT_F2FS_SET_PIN_FILE _IOW(0xf5, 13, uint32_t)

namespace wt_vhdx {
namespace {
using u64 = uint64_t;
using Guid = std::array<uint8_t, 16>;
constexpr u64 KiB = 1024, MiB = 1024 * KiB;
constexpr u64 region_bytes = 64 * KiB, header_bytes = 4 * KiB;
constexpr u64 headers[] = {64 * KiB, 128 * KiB}, regions[] = {192 * KiB, 256 * KiB};
constexpr u64 log_offset = MiB, metadata_offset = 2 * MiB, bat_offset = 3 * MiB;
constexpr u64 block_present = 6;
constexpr uint32_t new_block = uint32_t(32 * MiB);
constexpr Guid bat_region{0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08};
constexpr Guid metadata_region{0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e};
constexpr Guid file_parameters{0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b};
constexpr Guid disk_size{0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8};
constexpr Guid disk_id{0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46};
constexpr Guid logical_sector{0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f};
constexpr Guid physical_sector{0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56};

[[noreturn]] void bad(const std::string &what) {
    throw std::runtime_error("unsupported VHDX: " + what);
}
[[noreturn]] void sysfail(const char *what) {
    throw std::system_error(errno, std::generic_category(), what);
}
u64 get(const uint8_t *p, int bytes) {
    u64 v = 0;
    for (int i = bytes; i--;)
        v = v << 8 | p[i];
    return v;
}
void put(uint8_t *p, u64 v, int bytes) {
    for (int i = 0; i < bytes; i++)
        p[i] = uint8_t(v >> 8 * i);
}
uint32_t crc32c(const std::vector<uint8_t> &data) {
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int b = 0; b < 8; b++)
                c = c >> 1 ^ (c & 1 ? 0x82f63b78U : 0);
            t[i] = c;
        }
        return t;
    }();
    uint32_t c = ~0U;
    for (auto b : data)
        c = c >> 8 ^ table[uint8_t(c ^ b)];
    return ~c;
}
void seal(std::vector<uint8_t> &data) {
    put(&data[4], 0, 4);
    put(&data[4], crc32c(data), 4);
}
bool sealed(std::vector<uint8_t> data) {
    const auto sum = get(&data[4], 4);
    put(&data[4], 0, 4);
    return crc32c(data) == sum;
}
void transfer(int fd, u64 off, uint8_t *p, size_t n, bool write) {
    while (n) {
        const ssize_t z = write ? pwrite(fd, p, n, off_t(off)) : pread(fd, p, n, off_t(off));
        if (z < 0 && errno == EINTR)
            continue;
        if (z < 0)
            sysfail(write ? "write VHDX" : "read VHDX");
        if (!z)
            bad("the file is cut short");
        p += z, off += u64(z), n -= size_t(z);
    }
}
std::vector<uint8_t> load(int fd, u64 off, u64 n) {
    std::vector<uint8_t> data(n);
    transfer(fd, off, data.data(), n, false);
    return data;
}
Guid new_guid() {
    Guid g{};
    if (getrandom(g.data(), g.size(), 0) != ssize_t(g.size()))
        sysfail("random GUID");
    g[7] = uint8_t((g[7] & 0x0f) | 0x40);
    g[8] = uint8_t((g[8] & 0x3f) | 0x80);
    return g;
}
u64 round_up(u64 v, u64 unit) {
    return (v + unit - 1) / unit * unit;
}
// A bitmap entry follows every `chunk` blocks in the table; a disk without a parent leaves it empty.
u64 chunk_blocks(uint32_t sector, u64 block) {
    return (u64(1) << 23) * sector / block;
}
} // namespace

bool is_vhdx(int fd) {
    uint8_t id[8];
    return pread(fd, id, sizeof id, 0) == ssize_t(sizeof id) && !memcmp(id, "vhdxfile", 8);
}

namespace {
struct Places {
    u64 size_item = 0, block = 0, bat = 0, bat_len = 0, blocks = 0;
    bool before = false; // everything but the blocks comes before them
    bool dynamic = false; // blocks are missing or lie in another order; there is no base then
};
void zeros(int fd, u64 from, u64 to, const Progress &progress) {
    std::vector<uint8_t> zero(4 * MiB);
    for (u64 off = from; off < to; off += zero.size()) {
        if (progress && (off - from) % (64 * MiB) == 0)
            progress(off - from, to - from);
        transfer(fd, off, zero.data(), size_t(std::min<u64>(zero.size(), to - off)), true);
    }
}
void allocate(int fd, u64 from, u64 to, const Progress &progress) {
    // f2fs cleans up to get the free sections of a pinned file, and asks to try again when that was not enough.
    constexpr u64 step = 1024 * MiB;
    for (u64 off = from; off < to; off += step) {
        if (progress)
            progress(0, to - from);
        int tries = 0;
        while (fallocate(fd, 0, off_t(off), off_t(std::min(step, to - off)))) {
            if (errno == EOPNOTSUPP)
                break;
            if ((errno != EINTR && errno != EAGAIN) || ++tries == 100)
                sysfail("allocate VHDX");
        }
    }
    zeros(fd, from, to, progress);
}
Extent read_places(int fd, Places &places, bool any = false) { // `any`: a dynamic disk too
    struct stat st{};
    if (fstat(fd, &st))
        sysfail("stat VHDX");
    const u64 file = u64(st.st_size);
    if (!is_vhdx(fd) || file < 4 * MiB)
        bad("no file identifier");

    std::vector<uint8_t> head;
    for (const u64 at : headers) {
        auto h = load(fd, at, header_bytes);
        if (memcmp(h.data(), "head", 4) || !sealed(h) || get(&h[66], 2) != 1)
            continue;
        if (head.empty() || get(&h[8], 8) > get(&head[8], 8))
            head = std::move(h);
    }
    if (head.empty())
        bad("no valid header");
    if (std::any_of(&head[48], &head[64], [](uint8_t b) { return b != 0; }))
        bad("it was not closed properly and has a log to replay; attach it in Windows once");

    u64 bat = 0, bat_len = 0, meta = 0, meta_len = 0, others = 0; // `others`: where the last region ends that is not known here
    for (const u64 at : regions) {
        const auto r = load(fd, at, region_bytes);
        const auto count = get(&r[8], 4);
        if (memcmp(r.data(), "regi", 4) || !sealed(r) || !count || count > 2047)
            continue;
        for (u64 i = 0; i < count; i++) {
            const uint8_t *e = &r[16 + i * 32];
            const u64 off = get(e + 16, 8), len = get(e + 24, 4);
            if (off < MiB || off % MiB || !len || len % MiB || off > file || len > file - off)
                bad("a region outside the file");
            if (!memcmp(e, bat_region.data(), 16))
                bat = off, bat_len = len;
            else if (!memcmp(e, metadata_region.data(), 16))
                meta = off, meta_len = len;
            else if (get(e + 28, 4) & 1)
                bad("an unknown region");
            else
                others = std::max(others, off + len);
        }
        break;
    }
    if (!bat || !meta)
        bad("no valid region table");

    Extent x;
    u64 block = 0;
    const auto t = load(fd, meta, region_bytes);
    const auto items = get(&t[10], 2);
    if (memcmp(t.data(), "metadata", 8) || !items || items > 2047)
        bad("no metadata");
    x.sector = 0;
    for (u64 i = 0; i < items; i++) {
        const uint8_t *e = &t[32 + i * 32];
        const u64 off = get(e + 16, 4), len = get(e + 20, 4);
        const bool params = !memcmp(e, file_parameters.data(), 16), size = !memcmp(e, disk_size.data(), 16),
                   sector = !memcmp(e, logical_sector.data(), 16);
        if (!params && !size && !sector) {
            if (memcmp(e, disk_id.data(), 16) && memcmp(e, physical_sector.data(), 16) && get(e + 24, 4) & 4)
                bad("unknown metadata");
            continue;
        }
        const u64 want = sector ? 4 : 8;
        if (off < region_bytes || len < want || off > meta_len || len > meta_len - off)
            bad("metadata outside its region");
        const auto v = load(fd, meta + off, want);
        if (size) {
            x.size = get(v.data(), 8);
            places.size_item = meta + off;
        } else if (sector) {
            x.sector = uint32_t(get(v.data(), 4));
        } else {
            block = get(v.data(), 4);
            if (get(&v[4], 4) & 2)
                bad("a differencing disk");
            // Else its blocks only happen to lie in order: a fixed disk says that they stay allocated.
            places.dynamic = any && !(get(&v[4], 4) & 1);
        }
    }
    if ((x.sector != 512 && x.sector != 4096) || !x.size || x.size % x.sector || x.size > (u64(64) << 40) ||
        block < MiB || block > 256 * MiB || block & (block - 1))
        bad("invalid geometry");

    const u64 blocks = (x.size - 1) / block + 1, chunk = chunk_blocks(x.sector, block);
    const u64 entries = blocks + (blocks - 1) / chunk;
    if (entries > bat_len / 8)
        bad("the block table is too short");
    const auto table = load(fd, bat, entries * 8);
    places.block = block, places.bat = bat, places.bat_len = bat_len, places.blocks = blocks;
    if (any) {
        for (u64 i = 0, first = 0; i < blocks && !places.dynamic; i++) {
            const u64 e = get(&table[(i + i / chunk) * 8], 8), at = e >> 20 << 20;
            if (!i)
                first = at;
            places.dynamic = (e & 7) != block_present || at != first + i * block;
        }
        if (places.dynamic)
            return x;
    }
    for (u64 i = 0; i < blocks; i++) {
        const u64 e = get(&table[(i + i / chunk) * 8], 8);
        if ((e & 7) != block_present)
            bad("not all of its blocks are allocated; convert it to a fixed one first");
        const u64 at = e >> 20 << 20;
        if (!i)
            x.base = at;
        if (at != x.base + i * block)
            bad("its blocks are not in order; convert it to a fixed one first");
    }
    const auto apart = [&](u64 off, u64 len) { return off + len <= x.base || off >= x.base + blocks * block; };
    const u64 log = get(&head[72], 8);
    if (x.base < MiB || x.base > file || blocks * block > file - x.base || !apart(bat, bat_len) ||
        !apart(meta, meta_len) || !apart(log, get(&head[68], 4)))
        bad("blocks outside their place");
    places.before = bat < x.base && meta < x.base && log < x.base && others <= x.base;
    return x;
}
u64 entry_place(const Places &p, u64 chunk, u64 i) {
    return p.bat + (i + i / chunk) * 8;
}
// Where block `i` of a dynamic disk is in the file, 0 if it has none.
u64 block_place(int fd, const Places &p, u64 chunk, u64 i) {
    const u64 e = get(load(fd, entry_place(p, chunk, i), 8).data(), 8);
    if ((e & 7) != block_present)
        return 0;
    struct stat st{};
    if (fstat(fd, &st))
        sysfail("stat VHDX");
    const u64 at = e >> 20 << 20, file = u64(st.st_size);
    if (at < MiB || at > file || p.block > file - at)
        bad("a block outside the file");
    return at;
}
void write_size(int fd, const Places &p, u64 bytes) {
    uint8_t size[8];
    put(size, bytes, 8);
    transfer(fd, p.size_item, size, 8, true);
    if (fsync(fd))
        sysfail("sync VHDX");
}
} // namespace

Extent open(int fd) {
    Places places;
    return read_places(fd, places);
}

u64 virtual_size(int fd) {
    Places places;
    return read_places(fd, places, true).size;
}

bool resizable(int fd) {
    Places places;
    (void)read_places(fd, places, true);
    return places.dynamic || places.before;
}

Extent grow(int fd, u64 bytes, const Progress &progress) {
    Places p;
    Extent x = read_places(fd, p, true);
    if (bytes % MiB || bytes <= x.size)
        throw std::invalid_argument("a VHDX only grows, to a whole number of MiB");
    const u64 blocks = (bytes - 1) / p.block + 1, chunk = chunk_blocks(x.sector, p.block);
    if (blocks + (blocks - 1) / chunk > p.bat_len / 8)
        bad("its block table has no room for this size");
    if (p.dynamic) {
        // Nothing gets a place in the file yet. What an earlier, larger disk left has to read as zero.
        if (const u64 at = block_place(fd, p, chunk, p.blocks - 1); at && x.size % p.block)
            zeros(fd, at + x.size % p.block, at + p.block, {});
        for (u64 i = p.blocks; i < blocks; i++) {
            uint8_t entry[8]{};
            transfer(fd, entry_place(p, chunk, i), entry, 8, true);
        }
        if (fsync(fd))
            sysfail("sync VHDX");
        write_size(fd, p, bytes);
        x.size = bytes;
        return x;
    }
    const u64 end = x.base + p.blocks * p.block, to = x.base + blocks * p.block;
    if (!p.before)
        bad("its blocks are not at the end of the file");
    // What an attempt that was given up left behind the last block is written again.
    if (to > end)
        allocate(fd, end, to, progress);
    // The last block goes on behind the disk, with what it held when the disk was larger.
    zeros(fd, x.base + x.size, end, {});
    for (u64 i = p.blocks; i < blocks; i++) {
        uint8_t entry[8];
        put(entry, (x.base + i * p.block) | block_present, 8);
        transfer(fd, p.bat + (i + i / chunk) * 8, entry, 8, true);
    }
    if (fsync(fd))
        sysfail("sync VHDX");
    uint8_t size[8];
    put(size, bytes, 8);
    transfer(fd, p.size_item, size, 8, true); // from here on it is the larger disk
    if (fsync(fd))
        sysfail("sync VHDX");
    if (progress)
        progress(to - end, to - end);
    x.size = bytes;
    return x;
}

Extent shrink(int fd, u64 bytes) {
    Places p;
    Extent x = read_places(fd, p, true);
    if (!bytes || bytes % x.sector || bytes >= x.size)
        throw std::invalid_argument("a VHDX is made smaller to a whole number of sectors");
    const u64 blocks = (bytes - 1) / p.block + 1, chunk = chunk_blocks(x.sector, p.block);
    if (p.dynamic) {
        std::vector<u64> freed;
        for (u64 i = blocks; i < p.blocks; i++)
            if (const u64 at = block_place(fd, p, chunk, i))
                freed.push_back(at);
        write_size(fd, p, bytes);
        for (u64 i = blocks; i < p.blocks; i++) {
            uint8_t entry[8]{};
            transfer(fd, entry_place(p, chunk, i), entry, 8, true);
        }
        if (fsync(fd))
            sysfail("sync VHDX");
        // They stay in the file as holes: the blocks behind them keep their places. Without holes the room is only not given back.
        for (const u64 at : freed)
            (void)fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off_t(at), off_t(p.block));
        x.size = bytes;
        return x;
    }
    if (!p.before)
        bad("its blocks are not at the end of the file");
    uint8_t size[8];
    put(size, bytes, 8);
    transfer(fd, p.size_item, size, 8, true); // from here on it is the smaller disk, with something behind it
    if (fsync(fd))
        sysfail("sync VHDX");
    for (u64 i = blocks; i < p.blocks; i++) {
        uint8_t entry[8]{};
        transfer(fd, p.bat + (i + i / chunk) * 8, entry, 8, true);
    }
    if (fsync(fd) || ftruncate(fd, off_t(x.base + blocks * p.block)) || fsync(fd))
        sysfail("cut VHDX");
    x.size = bytes;
    return x;
}

Extent create(int fd, u64 bytes, uint32_t sector, const Progress &progress) {
    if ((sector != 512 && sector != 4096) || !bytes || bytes % MiB)
        throw std::invalid_argument("a VHDX is a whole number of MiB with 512- or 4096-byte sectors");
    const u64 blocks = (bytes - 1) / new_block + 1, chunk = chunk_blocks(sector, new_block);
    const u64 entries = blocks + (blocks - 1) / chunk, bat_len = round_up(entries * 8, MiB);
    const Extent x{bat_offset + bat_len, bytes, sector};
    const u64 total = x.base + blocks * new_block;

    struct statfs fs{};
    if (fstatfs(fd, &fs))
        sysfail("stat file system");
    if (uint32_t(fs.f_type) == uint32_t(F2FS_SUPER_MAGIC)) {
        uint32_t pin = 1;
        if (ioctl(fd, WT_F2FS_SET_PIN_FILE, &pin))
            sysfail("pin VHDX");
    }
    allocate(fd, 0, total, progress);

    std::vector<uint8_t> table(entries * 8);
    for (u64 i = 0; i < blocks; i++)
        put(&table[(i + i / chunk) * 8], (x.base + i * new_block) | block_present, 8);
    transfer(fd, bat_offset, table.data(), table.size(), true);

    std::vector<uint8_t> meta(region_bytes + 40);
    memcpy(meta.data(), "metadata", 8);
    u64 count = 0, at = region_bytes;
    const auto item = [&](const Guid &id, u64 len, u64 flags) {
        uint8_t *e = &meta[32 + count++ * 32];
        memcpy(e, id.data(), 16);
        put(e + 16, at, 4), put(e + 20, len, 4), put(e + 24, flags, 4);
        uint8_t *v = &meta[at];
        at += len;
        return v;
    };
    uint8_t *v = item(file_parameters, 8, 4); // 4: required, 2: of the virtual disk
    put(v, new_block, 4), put(v + 4, 1, 4);   // 1: the blocks stay allocated
    put(item(disk_size, 8, 6), bytes, 8);
    memcpy(item(disk_id, 16, 6), new_guid().data(), 16);
    put(item(logical_sector, 4, 6), sector, 4);
    put(item(physical_sector, 4, 6), 4096, 4);
    put(&meta[10], count, 2);
    transfer(fd, metadata_offset, meta.data(), meta.size(), true);

    std::vector<uint8_t> r(region_bytes);
    memcpy(r.data(), "regi", 4);
    put(&r[8], 2, 4);
    const auto region = [&](size_t i, const Guid &id, u64 off, u64 len) {
        uint8_t *e = &r[16 + i * 32];
        memcpy(e, id.data(), 16);
        put(e + 16, off, 8), put(e + 24, len, 4), put(e + 28, 1, 4);
    };
    region(0, bat_region, bat_offset, bat_len);
    region(1, metadata_region, metadata_offset, MiB);
    seal(r);
    for (const u64 off : regions)
        transfer(fd, off, r.data(), r.size(), true);

    const Guid file_id = new_guid(), data_id = new_guid();
    for (u64 i = 0; i < 2; i++) {
        std::vector<uint8_t> h(header_bytes);
        memcpy(h.data(), "head", 4);
        put(&h[8], i + 1, 8);
        memcpy(&h[16], file_id.data(), 16), memcpy(&h[32], data_id.data(), 16); // no log: its GUID stays zero
        put(&h[66], 1, 2);
        put(&h[68], MiB, 4), put(&h[72], log_offset, 8);
        seal(h);
        transfer(fd, headers[i], h.data(), h.size(), true);
    }
    // "vhdxfile" and the creator's name in UTF-16
    std::vector<uint8_t> id(8 + 2 * 7);
    memcpy(id.data(), "vhdxfile", 8);
    for (int i = 0; i < 7; i++)
        id[size_t(8 + 2 * i)] = uint8_t("wintool"[i]);
    transfer(fd, 0, id.data(), id.size(), true);
    if (fsync(fd))
        sysfail("sync VHDX");
    if (progress)
        progress(total, total);
    return x;
}
} // namespace wt_vhdx
