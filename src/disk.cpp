#include "disk.hpp"
#include "crc32.hpp"
#include "image_lock.hpp"
#include "partition_nodes.hpp"
#include "user_error.hpp"
#include "vhdx.hpp"
#include "vhdx_chain.hpp"
#include <algorithm>
#include <bit>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <endian.h>
#include <limits>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef WT_HAVE_ZSTD
#include <zstd.h>
#endif

using u64 = uint64_t;
// qemu's own limit (32 MiB). An image it shrank keeps its longer L1 table, so more entries than needed are valid.
static constexpr uint32_t max_l1_entries = (32U << 20) / 8;
static void sysfail(const char *msg) {
    throw std::system_error(errno, std::generic_category(), msg);
}
static std::string opened_path;
const std::string &opened_disk_path() {
    return opened_path;
}
void note_opened_disk(int fd) {
    char link[4096];
    const auto n = readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(), link, sizeof link);
    opened_path = n > 0 ? std::string(link, size_t(n)) : "disk";
}
void disk_damaged(const std::string &part, const std::string &reason, const std::string &explain) {
    throw UserError("disk_damaged", opened_path + ": " + explain, {{"path", opened_path}, {"part", part}, {"reason", reason}});
}
static void check_image_file(int fd, struct stat &st, bool writing) {
    note_opened_disk(fd);
    if (fstat(fd, &st))
        throw UserError("file_unreadable", opened_path + ": " + strerror(errno),
                        {{"path", opened_path}, {"reason", strerror(errno)}});
    if (S_ISBLK(st.st_mode))
        return;
    if (!S_ISREG(st.st_mode))
        throw UserError("disk_format_unsupported", opened_path + " is neither a file nor a block device",
                        {{"path", opened_path}, {"format", "not a file"}, {"supported", "qcow2, raw, vhdx"}});
    if (st.st_size < 512)
        disk_damaged("file", "range", "the file has only " + std::to_string(st.st_size) + " bytes, too few for a disk");
    wt_lock::use(fd, writing ? wt_lock::Use::write : wt_lock::Use::read);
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
void Stored::sync(int fd, const char *what, bool data_only) {
    if (!error && (data_only ? fdatasync(fd) : fsync(fd)))
        error = errno;
    if (error)
        throw std::system_error(error, std::generic_category(), what);
}
class Raw final : public Disk {
    int fd;
    Stored stored;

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
        if (!deferred_durability)
            stored.sync(fd, "sync RAW");
    }
};
// A QCOW2 v2/v3 header with optional backing file, no encryption, no snapshots,
// and zlib (type 0) compression. Bytes 0..104 of the image.
// `writable`: requires 64 KiB clusters, 16-bit refcounts, no compatible/autoclear
// features (lazy refcounts leave refcount blocks stale).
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
    // Magic, no encryption (32). Internal snapshots (60) are supported via CoW + refcount tracking.
    if (b32(0) != 0x514649fb || b32(32))
        return false;
    const uint32_t ver = b32(4);
    const uint32_t cbits = b32(20);
    if (writable ? (cbits != 16) : (cbits < 9 || cbits > 21))
        return false;
    const u64 boff = b64(8);
    const uint32_t bsz = b32(16);
    if (boff || bsz) {
        const u64 min_off = ver == 2 ? 72u : b32(100);
        if (!boff || !bsz || bsz > 1023 || boff < min_off || boff + bsz > (1ULL << cbits))
            return false;
    }
    if (ver == 2)
        return true;
    // v3: incompatible (72) and autoclear (88) features, refcount_order (96),
    // header_length (100); byte 104 is compression_type (0 = zlib, 1 = zstd).
    const u64 incf = b64(72);
    const uint32_t rorder = b32(96);
    const uint32_t hlen = b32(100);
    const uint8_t ctype = hlen >= 105 ? h[104] : 0;
    const bool zstd_ok = ctype == 1;
#ifdef WT_HAVE_ZSTD
    const u64 allowed_incf = zstd_ok ? (1ULL << 3) : 0ULL; // QCOW2_INCOMPAT_COMPRESSION_TYPE
#else
    const u64 allowed_incf = 0ULL;
    (void)zstd_ok;
#endif
    if (ver != 3 || (incf & ~allowed_incf) || b64(88) || hlen < 104)
        return false;
    if (ctype != 0) {
#ifdef WT_HAVE_ZSTD
        if (!zstd_ok) return false;
#else
        return false;
#endif
    }
    if (writable)
        return rorder == 4 && !b64(80);
    return rorder <= 6;
}
static std::string resolve_backing_path(int fd, const std::string &raw) {
    if (raw.empty() || raw.find('\0') != std::string::npos)
        throw std::runtime_error("invalid QCOW2 backing file path");
    char link[4096];
    const auto proc = "/proc/self/fd/" + std::to_string(fd);
    ssize_t n = readlink(proc.c_str(), link, sizeof(link) - 1);
    std::string fd_path;
    if (n > 0 && link[0] == '/') {
        link[n] = '\0';
        fd_path.assign(link, size_t(n));
    }
    if (raw.front() == '/') {
        // If the overlay itself was opened via Android's direct lower-fs path
        // (/data/media/ or /mnt/media_rw/), rewrite absolute /storage/emulated/,
        // /sdcard/, or /storage/<UUID>/ backing paths the same way so stale FUSE
        // metadata cannot truncate a backing file that crosvm grew directly.
        if (fd_path.rfind("/data/media/", 0) == 0 || fd_path.rfind("/mnt/media_rw/", 0) == 0) {
            constexpr const char emulated[] = "/storage/emulated/";
            constexpr const char sdcard[] = "/sdcard/";
            constexpr const char storage[] = "/storage/";
            if (raw.rfind(emulated, 0) == 0)
                return std::string("/data/media/") + raw.substr(sizeof(emulated) - 1);
            if (raw.rfind(sdcard, 0) == 0)
                return std::string("/data/media/0/") + raw.substr(sizeof(sdcard) - 1);
            if (raw.rfind(storage, 0) == 0) {
                const auto rest = raw.substr(sizeof(storage) - 1);
                const auto slash = rest.find('/');
                const auto seg = slash == std::string::npos ? rest : rest.substr(0, slash);
                if (!seg.empty() && seg != "emulated" && seg != "self" && seg != "enc_emulated") {
                    return std::string("/mnt/media_rw/") + rest;
                }
            }
        }
        return raw;
    }
    if (fd_path.empty())
        throw std::runtime_error("cannot resolve relative QCOW2 backing path: " + raw);
    auto slash = fd_path.rfind('/');
    if (slash == std::string::npos)
        throw std::runtime_error("cannot resolve relative QCOW2 backing path: " + raw);
    fd_path.resize(slash + 1);
    return fd_path + raw;
}
static std::unique_ptr<Disk> open_disk_impl(int fd, bool owns_fd, int depth);
static std::unique_ptr<Disk> open_backing_disk(int fd, u64 boff, uint32_t bsz, int depth) {
    if (depth >= 32)
        throw std::runtime_error("QCOW2 backing chain is too deep");
    std::string raw(bsz, '\0');
    io(fd, boff, raw.data(), bsz, false);
    const auto path = resolve_backing_path(fd, raw);
    int bfd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (bfd < 0)
        throw std::system_error(errno, std::generic_category(), "open QCOW2 backing file " + path);
    try {
        return open_disk_impl(bfd, true, depth);
    } catch (...) {
        close(bfd);
        throw;
    }
}
static void read_from_backing(Disk &backing, u64 off, uint8_t *dst, size_t len) {
    if (off >= backing.size) {
        memset(dst, 0, len);
        return;
    }
    const size_t take = std::min<u64>(len, backing.size - off);
    backing.read(off, dst, take);
    if (take < len)
        memset(dst + take, 0, len - take);
}
// Creator for standalone QCOW2 v3 (crosvm, which DroidVM runs, opens no v2),
// Where a compressed cluster lies: the L2 entry has its offset and 512-byte sectors.
struct Packed {
    u64 offset, bytes;
    Packed(u64 entry, uint32_t cluster_bits) {
        const unsigned shift = 62 - (cluster_bits - 8);
        const u64 x = entry & ((1ULL << 62) - 1);
        offset = x & ((1ULL << shift) - 1);
        bytes = ((x >> shift) + 1) * 512 - (offset & 511);
    }
};
// The data is followed by padding, or by the next compressed cluster. `end`: size of
// the file, which may stop inside the last sector.
static void unpack_cluster(int fd, const Packed &at, u64 end, uint8_t type, uint8_t *out, size_t cluster) {
    if (at.offset >= end)
        throw std::runtime_error("compressed QCOW2 cluster out of bounds");
    std::vector<uint8_t> comp(size_t(std::min<u64>(at.bytes, end - at.offset)));
    io(fd, at.offset, comp.data(), comp.size(), false);
    if (type == 1) {
#ifdef WT_HAVE_ZSTD
        size_t n = ZSTD_findFrameCompressedSize(comp.data(), comp.size());
        if (!ZSTD_isError(n))
            n = ZSTD_decompress(out, cluster, comp.data(), n);
        if (ZSTD_isError(n))
            throw std::runtime_error(std::string("failed to zstd-decompress QCOW2 cluster: ") + ZSTD_getErrorName(n));
        if (n != cluster)
            throw std::runtime_error("short zstd-compressed QCOW2 cluster");
#else
        throw std::runtime_error("zstd-compressed QCOW2 cluster not supported in this build");
#endif
        return;
    }
    z_stream zs{};
    zs.next_in = comp.data();
    zs.avail_in = uInt(comp.size());
    zs.next_out = out;
    zs.avail_out = uInt(cluster);
    if (inflateInit2(&zs, -15) != Z_OK)
        throw std::runtime_error("zlib inflateInit2 failed for QCOW2 cluster");
    const int rc = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    if ((rc != Z_STREAM_END && rc != Z_BUF_ERROR) || zs.avail_out)
        throw std::runtime_error("failed to decompress QCOW2 cluster");
}
// 64 KiB clusters, 16-bit refcounts, no feature bits. Reopens v2/v3 standalone
// and backing-file overlay images as well (COW writes allocate in the overlay).
// New clusters are never compressed; a write to a compressed one unpacks it first.
class Qcow final : public Disk {
    static constexpr u64 C = 65536, N = C / 8, R = C / 2, COPIED = 1ULL << 63;
    static constexpr size_t kMaxL2Slots = 128; // 128 * 64 KiB = 8 MiB max (covers 64 GiB)
    static constexpr size_t kDataSets = 128;   // 128 * 2 ways * 64 KiB = 16 MiB write-back cluster cache
    Stored stored;                             // when it fails, no table is written that names what is lost
    struct L2Slot {
        std::vector<u64> data;
        bool dirty = false;
        u64 tick = 0;
    };
    struct DataSlot {
        u64 host = UINT64_MAX;
        u64 tick = 0;
        bool dirty = false;
        std::unique_ptr<uint8_t[]> data;
    };
    int fd;
    u64 next = 0, file_clusters = 0, l1off = 0, rtoff = 0, rt_clusters = 0, l2_clock = 0, data_clock = 0;
    bool dirty_rt = false;
    u64 host_end = 0; // size of the file when opened: compressed clusters lie before it
    uint8_t compression_type = 0;
    u64 unpacked_entry = 0; // the compressed cluster in `unpacked`
    std::vector<uint8_t> unpacked;
    std::unique_ptr<Disk> backing;
    std::vector<u64> l1;
    std::unordered_map<u64, L2Slot> l2_cache;
    std::array<std::array<DataSlot, 2>, kDataSets> data_cache{};
    std::vector<uint16_t> refs;
    std::vector<u64> rblocks; // host offset of each refcount block
    std::vector<bool> dirty_refs;
    std::vector<u64> released; // to be counted down after the next sync
    std::vector<u64> l1_stored; // as on the disk
    bool releasing = false;
    static u64 ceil(u64 a, u64 b) {
        return (a + b - 1) / b;
    }
    DataSlot *find_data(u64 host) noexcept {
        auto &set = data_cache[(host / C) & (kDataSets - 1)];
        for (auto &s : set) {
            if (s.host == host) {
                s.tick = ++data_clock;
                return &s;
            }
        }
        return nullptr;
    }
    DataSlot &load_data(u64 host, bool zero_init) {
        auto &set = data_cache[(host / C) & (kDataSets - 1)];
        for (auto &s : set) {
            if (s.host == host) {
                s.tick = ++data_clock;
                return s;
            }
        }
        DataSlot &victim = (set[0].host == UINT64_MAX || (set[1].host != UINT64_MAX && set[0].tick < set[1].tick))
                               ? set[0]
                               : set[1];
        if (victim.host != UINT64_MAX && victim.dirty)
            put(fd, victim.host, victim.data.get(), C);
        if (!victim.data)
            victim.data = std::make_unique<uint8_t[]>(C);
        if (zero_init)
            memset(victim.data.get(), 0, C);
        else
            io(fd, host, victim.data.get(), C, false);
        victim.host = host;
        victim.dirty = zero_init;
        victim.tick = ++data_clock;
        return victim;
    }
    void flush_data() {
        std::vector<std::pair<u64, DataSlot *>> dirty;
        for (auto &set : data_cache)
            for (auto &s : set)
                if (s.host != UINT64_MAX && s.dirty)
                    dirty.emplace_back(s.host, &s);
        std::sort(dirty.begin(), dirty.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        for (auto &[host, s] : dirty) {
            put(fd, host, s->data.get(), C);
            s->dirty = false;
        }
    }
    L2Slot &load_l2(u64 table, bool fresh) {
        auto it = l2_cache.find(table);
        if (it != l2_cache.end()) {
            it->second.tick = ++l2_clock;
            return it->second;
        }
        if (l2_cache.size() >= kMaxL2Slots) {
            auto victim = l2_cache.begin();
            for (auto cur = std::next(victim); cur != l2_cache.end(); ++cur)
                if (cur->second.tick < victim->second.tick)
                    victim = cur;
            if (victim->second.dirty) {
                if (careful)
                    settle(); // what the table names comes first
                put(fd, victim->first, victim->second.data.data(), C);
            }
            l2_cache.erase(victim);
        }
        L2Slot slot;
        slot.data.resize(N, 0);
        if (!fresh)
            io(fd, table, slot.data.data(), C, false);
        slot.dirty = fresh;
        slot.tick = ++l2_clock;
        return l2_cache.emplace(table, std::move(slot)).first->second;
    }
    void flush_l2() {
        for (auto &[table, slot] : l2_cache) {
            if (slot.dirty) {
                put(fd, table, slot.data.data(), C);
                slot.dirty = false;
            }
        }
    }
    void flush_refs() {
        for (size_t i = 0; i < dirty_refs.size(); i++)
            if (dirty_refs[i]) {
                put(fd, rblocks[i], refs.data() + i * R, C);
                dirty_refs[i] = false;
            }
    }
    void flush_rt() {
        if (!dirty_rt)
            return;
        std::vector<u64> rt(rblocks.size());
        for (size_t i = 0; i < rblocks.size(); i++)
            rt[i] = htobe64(rblocks[i]);
        put(fd, rtoff, rt.data(), rt.size() * 8);
        dirty_rt = false;
    }
    // Contents and refcounts of new clusters are on the disk before a table names
    // them. Cut off after this, the image has clusters nobody uses, no worse.
    void settle() {
        flush_data();
        if (dirty_rt || std::find(dirty_refs.begin(), dirty_refs.end(), true) != dirty_refs.end()) {
            flush_refs();
            flush_rt();
        }
        stored.sync(fd, "sync QCOW2", true);
    }
    // Real space for the clusters before `upto`: afterwards a full file system
    // cannot fail a write into them. The new size of the file is on the disk before
    // any refcount of them is: with those alone the file would look cut short.
    void reserve(u64 upto) {
        if (upto <= file_clusters)
            return;
        enlarge(upto);
        stored.sync(fd, "sync QCOW2", true);
    }
    void enlarge(u64 upto) {
        const u64 more = std::max(upto, std::min<u64>(refs.size(), upto + 256));
        for (const u64 want : {more, upto}) {
            const off_t from = off_t(file_clusters * C), len = off_t((want - file_clusters) * C);
            if (!fallocate(fd, 0, from, len)) {
                file_clusters = want;
                return;
            }
            if (errno != ENOSPC && errno != EDQUOT) { // a file system without it
                const std::vector<uint8_t> zeros(C);
                try {
                    // The end of the last cluster there was may be missing, not more.
                    for (u64 k = std::max(file_clusters, ceil(host_end, C)); k < upto; ++k)
                        put(fd, k * C, zeros.data(), C);
                } catch (...) {
                    resize(fd, std::max(file_clusters * C, host_end));
                    throw;
                }
                file_clusters = upto;
                return;
            }
        }
        sysfail("enlarge QCOW2");
    }
    // The last cluster the refcounts cover becomes the block for the next ones, so
    // that the file never has a cluster without a refcount.
    u64 careful_alloc() {
        if (next + 1 >= refs.size()) {
            if (next >= refs.size() || rblocks.size() >= rt_clusters * N)
                throw std::runtime_error("QCOW2 capacity exceeded");
            reserve(next + 1);
            const u64 block = next++;
            const std::vector<uint8_t> zeros(C);
            put(fd, block * C, zeros.data(), C);
            refs[block] = htobe16(1);
            dirty_refs[block / R] = true;
            try {
                settle();
            } catch (...) { // and try again with the next write
                refs[block] = 0;
                next = block;
                throw;
            }
            rblocks.push_back(block * C);
            refs.resize(rblocks.size() * R, 0);
            dirty_refs.push_back(false);
            dirty_rt = true;
            settle();
        }
        reserve(next + 1);
        const u64 k = next++;
        refs[k] = htobe16(1);
        dirty_refs[k / R] = true;
        return k * C;
    }
    u64 alloc() {
        if (careful && next < refs.size())
            return careful_alloc();
        if (next >= refs.size()) {
            if (!rt_clusters || rblocks.size() >= rt_clusters * N)
                throw std::runtime_error("QCOW2 capacity exceeded");
            // Grow the refcount table on demand (e.g. qemu-img overlays start
            // with a single refcount block covering 2 GiB).
            const u64 rb_cluster = next++;
            if (next > file_clusters) {
                file_clusters = std::min<u64>(rt_clusters * N * R, next + 256);
                resize(fd, file_clusters * C);
            }
            rblocks.push_back(rb_cluster * C);
            refs.resize(rblocks.size() * R, 0);
            dirty_refs.push_back(true);
            refs[rb_cluster] = htobe16(1);
            dirty_refs[rb_cluster / R] = true;
            dirty_rt = true;
        }
        auto k = next++;
        if (next > file_clusters) {
            // Batch ftruncate in 16 MiB chunks to avoid 100k+ syscalls on large disks.
            file_clusters = std::min<u64>(refs.size(), next + 256);
            resize(fd, file_clusters * C);
        }
        refs[k] = htobe16(1);
        dirty_refs[k / R] = true;
        return k * C;
    }
    void adj_ref(u64 host_off, int delta) {
        if (!host_off || (host_off % C) != 0) return;
        const u64 idx = host_off / C;
        if (idx >= refs.size()) return;
        uint16_t cur = be16toh(refs[idx]);
        if (delta > 0) {
            if (cur == UINT16_MAX) throw std::runtime_error("QCOW2 refcount overflow");
            cur = static_cast<uint16_t>(cur + delta);
        } else if (delta < 0) {
            if (careful && !releasing) {
                // Not before the tables on the disk have stopped naming it.
                released.push_back(host_off);
                return;
            }
            const uint16_t dec = static_cast<uint16_t>(-delta);
            cur = cur > dec ? static_cast<uint16_t>(cur - dec) : 0;
        }
        refs[idx] = htobe16(cur);
        dirty_refs[idx / R] = true;
    }
    // Contents of a compressed cluster. Small reads come one after another.
    const uint8_t *unpack(u64 entry) {
        if (unpacked_entry != entry) {
            unpacked_entry = 0;
            unpacked.resize(C);
            unpack_cluster(fd, Packed(entry, 16), host_end, compression_type, unpacked.data(), C);
            unpacked_entry = entry;
        }
        return unpacked.data();
    }
    struct Mapped {
        u64 data;           // host offset, or 0
        bool explicit_zero; // reads as zeros, not from backing
        u64 packed;         // L2 entry of a compressed cluster, or 0
    };
    // All members 0: the cluster is unallocated (reads from backing). `create` always
    // returns a host offset, of a cluster with the old contents if it had any.
    Mapped addr_info(u64 index, bool create) {
        const u64 i = index / N, j = index % N;
        const u64 raw_l1 = be64toh(l1.at(i));
        u64 table = raw_l1 & ~COPIED;
        if (!table && !create)
            return {0, false, 0};
        bool fresh_l2 = false;
        if (!table) {
            table = alloc();
            l1[i] = htobe64(COPIED | table);
            fresh_l2 = true;
        } else if (create && !(raw_l1 & COPIED)) {
            // CoW shared L2 table (e.g. referenced by a QCOW2 internal snapshot).
            const u64 old_table = table;
            auto &old_slot = load_l2(old_table, false);
            std::vector<u64> copied = old_slot.data;
            for (u64 &e : copied) {
                const u64 v = be64toh(e);
                if (v & (1ULL << 62)) continue;
                const u64 d = v & ~COPIED;
                if (d && !(d & 1)) {
                    // Snapshot L2 and new active L2 still hold the exact same 2 references;
                    // just ensure COPIED is cleared so future writes CoW the data cluster.
                    e = htobe64(d);
                }
            }
            table = alloc();
            put(fd, table, copied.data(), C);
            adj_ref(old_table, -1);
            l1[i] = htobe64(COPIED | table);
            auto &new_slot = load_l2(table, true);
            new_slot.data = std::move(copied);
            new_slot.dirty = true;
        }
        auto &slot = load_l2(table, fresh_l2);
        const u64 raw = be64toh(slot.data[j]);
        if (raw & (1ULL << 62)) {
            if (!create)
                return {0, false, raw};
            const uint8_t *old = unpack(raw);
            const u64 host = alloc();
            memcpy(load_data(host, true).data.get(), old, C);
            slot.data[j] = htobe64(COPIED | host);
            slot.dirty = true;
            const Packed at(raw, 16);
            for (u64 k = at.offset / C; k <= (at.offset + at.bytes - 1) / C; k++)
                adj_ref(k * C, -1);
            return {host, false, 0};
        }
        u64 data = raw & ~COPIED;
        bool explicit_zero = false;
        if (data & 1) {
            // v3 "reads as zeros" (qemu-img amend/convert may write it): must not
            // fall through to backing; a write gets a fresh cluster.
            if (!create)
                return {0, true, 0};
            data = 0;
            explicit_zero = true;
        }
        if (!data && create) {
            data = alloc();
            slot.data[j] = htobe64(COPIED | data);
            slot.dirty = true;
        } else if (data && create && !(raw & COPIED)) {
            // CoW shared data cluster (referenced by a QCOW2 internal snapshot).
            const u64 old_data = data;
            std::vector<uint8_t> buf(C);
            io(fd, old_data, buf.data(), C, false);
            data = alloc();
            put(fd, data, buf.data(), C);
            adj_ref(old_data, -1);
            slot.data[j] = htobe64(COPIED | data);
            slot.dirty = true;
        }
        return {data, explicit_zero, 0};
    }

  public:
    Qcow(int f, u64 length) : Disk(length), fd(f), l1(ceil(length, C * N)) {
        const auto clusters = ceil(length, C), l1clusters = ceil(l1.size() * 8, C);
        const auto blocks = ceil(clusters + l1.size() + l1clusters + 4, R - 1);
        if (!blocks || blocks > N)
            throw std::runtime_error("unsupported QCOW2 geometry");
        refs.resize(blocks * R);
        dirty_refs.resize(blocks, true);
        rtoff = C;
        rt_clusters = 1;
        l1off = (2 + blocks) * C;
        next = 2 + blocks + l1clusters;
        file_clusters = next;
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
    // Reopen a standalone or backing-file QCOW2 v2/v3 for in-place servicing.
    // New clusters are appended at the end of the file; refcount blocks grow on
    // demand if the image was created with fewer blocks than virtual capacity.
    struct Existing {};
    static u64 header_size(int f) {
        u64 v;
        io(f, 24, &v, 8, false);
        return be64toh(v);
    }
    Qcow(int f, Existing) : Disk(header_size(f)), fd(f) {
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
            throw UserError("disk_format_unsupported",
                            opened_path + ": cannot write this kind of QCOW2 image; version 2 or 3 with 64 KiB clusters, "
                                          "no encryption and no external data file is supported",
                            {{"path", opened_path}, {"format", "qcow2 variant"}, {"supported", "qcow2 with 64 KiB clusters, raw, vhdx"}});
        host_end = host;
        compression_type = b32(4) == 3 && b32(100) >= 105 ? h[104] : 0;
        if (const u64 boff = b64(8); boff)
            backing = open_backing_disk(fd, boff, b32(16), 1);
        if (!size || size > (256ULL << 30))
            disk_damaged("qcow2_header", "range", "its QCOW2 header gives a virtual size of " + std::to_string(size) + " bytes; 1 byte to 256 GiB are supported");
        if (b32(36) > max_l1_entries)
            disk_damaged("qcow2_header", "range", "the cluster table (L1) in its QCOW2 header is too large; qemu-img check tells more");
        l1.resize(b32(36));
        l1off = b64(40);
        rtoff = b64(48);
        rt_clusters = b32(56);
        if (b64(24) != size || l1.size() < ceil(size, C * N) || l1off % C || l1off > host || l1off + l1.size() * 8 > host)
            disk_damaged("qcow2_header", "range", "the cluster table (L1) in its QCOW2 header does not fit the virtual size or the file; the file may be cut short");
        if (rtoff % C || !rt_clusters || rt_clusters > 16 || rtoff > host || rtoff + rt_clusters * C > host)
            disk_damaged("qcow2_refcount", "range", "its QCOW2 refcount table is outside the file; the file may be cut short");
        next = ceil(host, C);
        file_clusters = host / C;
        io(fd, l1off, l1.data(), l1.size() * 8, false);
        l1_stored = l1;
        std::vector<u64> table(rt_clusters * N);
        io(fd, rtoff, table.data(), table.size() * 8, false);
        for (auto e : table) {
            e = be64toh(e);
            if (!e)
                break;
            if (e % C || e + C > host)
                disk_damaged("qcow2_refcount", "range", "a QCOW2 refcount block is outside the file; the file may be cut short");
            rblocks.push_back(e);
        }
        refs.resize(rblocks.size() * R);
        dirty_refs.assign(rblocks.size(), false);
        for (size_t i = 0; i < rblocks.size(); i++)
            io(fd, rblocks[i], refs.data() + i * R, C, false);
        if (next > refs.size())
            disk_damaged("qcow2_refcount", "range", "the QCOW2 refcounts do not cover the whole file; qemu-img check -r all may repair it");
        for (u64 k = next; k < refs.size(); k++)
            if (refs[k])
                disk_damaged("qcow2_refcount", "range", "the QCOW2 refcounts name clusters past the end of the file; the file was cut short");
    }
    void read(u64 o, void *buf, size_t n) override {
        range(o, n, size);
        auto *p = static_cast<uint8_t *>(buf);
        while (n) {
            size_t off = size_t(o % C);
            size_t len = std::min<size_t>(n, size_t(C) - off);
            auto [a, explicit_zero, packed] = addr_info(o / C, false);
            if (packed) {
                memcpy(p, unpack(packed) + off, len);
            } else if (!a) {
                if (!explicit_zero && backing)
                    read_from_backing(*backing, o, p, len);
                else
                    memset(p, 0, len);
            } else if (auto *slot = find_data(a)) {
                memcpy(p, slot->data.get() + off, len);
            } else if (len == C) {
                io(fd, a, p, C, false);
            } else {
                auto &loaded = load_data(a, false);
                memcpy(p, loaded.data.get() + off, len);
            }
            o += len;
            p += len;
            n -= len;
        }
    }
    void write(u64 o, const void *buf, size_t n) override {
        range(o, n, size);
        auto *p = static_cast<const uint8_t *>(buf);
        while (n) {
            size_t off = size_t(o % C);
            size_t len = std::min<size_t>(n, size_t(C) - off);
            auto [a, explicit_zero, packed] = addr_info(o / C, false);
            bool fresh = false;
            bool cow_from_backing = false;
            if (packed) {
                a = addr_info(o / C, true).data;
            } else if (!a) {
                if (!backing || explicit_zero) {
                    const bool nonzero = std::any_of(p, p + len, [](uint8_t v) { return v != 0; });
                    if (nonzero) {
                        a = addr_info(o / C, true).data;
                        fresh = true;
                    }
                } else {
                    // Overlay write over a backing cluster: always allocate so
                    // even zero writes shadow the backing image.
                    a = addr_info(o / C, true).data;
                    fresh = true;
                    cow_from_backing = (len != C);
                }
            }
            // CoW any cluster shared with an internal snapshot (refcount > 1).
            if (a && be16toh(refs.at(a / C)) != 1) {
                a = addr_info(o / C, true).data;
            }
            if (a && be16toh(refs.at(a / C)) != 1)
                disk_damaged("qcow2_refcount", "mismatch", "a cluster has a wrong QCOW2 refcount; qemu-img check tells more");
            if (a) {
                if (cow_from_backing) {
                    auto &slot = load_data(a, true);
                    read_from_backing(*backing, (o / C) * C, slot.data.get(), C);
                    memcpy(slot.data.get() + off, p, len);
                    slot.dirty = true;
                } else if (auto *slot = find_data(a)) {
                    memcpy(slot->data.get() + off, p, len);
                    slot->dirty = true;
                } else if (len == C) {
                    put(fd, a, p, C);
                } else {
                    auto &slot = load_data(a, fresh);
                    memcpy(slot.data.get() + off, p, len);
                    slot.dirty = true;
                }
            }
            o += len;
            p += len;
            n -= len;
        }
    }
    // Each table reaches the disk after what it names.
    void careful_sync() {
        settle();
        if (std::any_of(l2_cache.begin(), l2_cache.end(), [](const auto &s) { return s.second.dirty; })) {
            flush_l2();
            stored.sync(fd, "sync QCOW2", true);
        }
        if (l1 != l1_stored) {
            put(fd, l1off, l1.data(), l1.size() * 8);
            stored.sync(fd, "sync QCOW2", true);
            l1_stored = l1;
        }
        // These reach it with the next sync; until then they are counted too high.
        releasing = true;
        for (const u64 host : std::exchange(released, {}))
            adj_ref(host, -1);
        releasing = false;
    }
    bool discards() const override { return true; }
    void discard(u64 o, u64 n) override { punch(o, n, false); }
    void zero(u64 o, u64 n) override { punch(o, n, true); }
    // Gives the space of whole clusters back to the file system. The clusters stay
    // where they are and read as zeros. `must`: also the parts of clusters, and
    // what comes from a backing file.
    void punch(u64 o, u64 n, bool must) {
        range(o, n, size);
        while (n) {
            const u64 off = o % C, len = std::min(n, C - off);
            const auto at = addr_info(o / C, false);
            const bool own = at.data && be16toh(refs.at(at.data / C)) == 1;
            if (len == C && own && !fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off_t(at.data), off_t(C))) {
                if (auto *slot = find_data(at.data)) {
                    memset(slot->data.get(), 0, C);
                    slot->dirty = false;
                }
            } else if (must && (at.data || at.packed || (backing && !at.explicit_zero))) {
                static const std::vector<uint8_t> zeros(C);
                write(o, zeros.data(), size_t(len));
            }
            o += len, n -= len;
        }
    }
    void sync() override {
        if (careful)
            return careful_sync();
        flush_data();
        flush_l2();
        put(fd, l1off, l1.data(), l1.size() * 8);
        flush_rt();
        flush_refs();
        if (file_clusters != next) {
            resize(fd, next * C);
            file_clusters = next;
        }
        if (!deferred_durability)
            stored.sync(fd, "sync QCOW2");
    }
    ~Qcow() override {
        try {
            if (careful) {
                careful_sync();
                settle(); // the clusters just released
                if (file_clusters > next)
                    resize(fd, next * C);
                return;
            }
            flush_data();
            flush_l2();
        } catch (...) {
        }
    }
};
namespace {
// What a VHDX with all its blocks in order holds; its own structures are never touched.
class Vhdx final : public Disk {
    int fd;
    u64 base;
    bool writable, owns_fd;
    Stored stored;

  public:
    Vhdx(int f, const wt_vhdx::Extent &x, bool wr, bool owns = false)
        : Disk(x.size), fd(f), base(x.base), writable(wr), owns_fd(owns) {
        logical_sector = x.sector;
    }
    ~Vhdx() override {
        if (owns_fd)
            close(fd);
    }
    void read(u64 o, void *p, size_t n) override {
        range(o, n, size);
        io(fd, base + o, p, n, false);
    }
    void write(u64 o, const void *p, size_t n) override {
        if (!writable)
            throw std::runtime_error("read-only verification");
        range(o, n, size);
        put(fd, base + o, p, n);
    }
    void sync() override {
        if (writable && !deferred_durability)
            stored.sync(fd, "sync VHDX");
    }
};
// One that can be used like a raw disk is, whatever else it could be.
std::unique_ptr<Disk> open_vhdx(int fd, bool writable, bool owns) {
    std::optional<wt_vhdx::Extent> extent;
    try {
        extent = wt_vhdx::open(fd);
    } catch (const std::runtime_error &) {
    }
    if (extent)
        return std::make_unique<Vhdx>(fd, *extent, writable, owns);
    return wt_vhdx::open_chain(fd, writable, owns);
}
} // namespace
std::unique_ptr<Disk> create_disk(int fd, u64 bytes, const std::string &format, uint32_t sector,
                                  const std::function<void(u64, u64)> &progress, bool dynamic) {
    struct stat st{};
    if (fstat(fd, &st) < 0)
        sysfail("stat output");
    if (!S_ISREG(st.st_mode) || st.st_size != 0)
        throw std::runtime_error("expected new empty regular file");
    if (dynamic && format != "vhdx")
        throw std::invalid_argument("only a VHDX can be dynamic");
    if (bytes < (512ULL << 20) || bytes > u64(max_disk_mib(dynamic)) << 20 || bytes % 512)
        throw std::runtime_error("disk size must be sector aligned, 512 MiB to " + std::to_string(max_disk_mib(dynamic) >> 10) + " GiB");
    if (format == "raw")
        return std::make_unique<Raw>(fd, bytes);
    if (format == "qcow2")
        return std::make_unique<Qcow>(fd, bytes);
    if (dynamic) {
        wt_vhdx::create_dynamic(fd, bytes, sector);
        return wt_vhdx::open_chain(fd, true, false);
    }
    if (format == "vhdx")
        return std::make_unique<Vhdx>(fd, wt_vhdx::create(fd, bytes, sector, progress), true);
    throw std::invalid_argument("format must be raw, qcow2 or vhdx");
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
static const Guid recovery = {0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d,
                              0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac};
// GPT for `sector`-byte logical sectors: 512, or 4096 for a disk that goes to a
// 4Kn device (UFS). Partitions start on MiB boundaries either way; the
// 128-entry table takes 32 or 4 sectors. With 512 the layout is unchanged.
Layout partition_disk(Disk &d, uint32_t sector) {
    if (sector != 512 && sector != 4096)
        throw std::invalid_argument("sector size must be 512 or 4096");
    if (d.size % sector || d.size / sector < 68)
        throw std::runtime_error("disk size is not a whole number of sectors");
    d.logical_sector = sector;
    const u64 ss = sector, mib = (1ULL << 20) / ss, last = d.size / ss - 1, table = 128 * 128 / ss,
              esp0 = mib, msr0 = esp0 + 260 * mib, win = msr0 + 16 * mib,
              os_end = (last - table) / mib * mib;
    Layout l{{d, esp0 * ss, 260ULL << 20},
             {d, win * ss, (os_end - win) * ss},
             guid(),
             guid(),
             guid(),
             sector};
    std::vector<uint8_t> m(ss);
    m[447] = 0;
    m[448] = 2;
    m[450] = 0xee;
    memset(&m[451], 0xff, 3);
    le32(&m[454], 1);
    le32(&m[458], std::min<u64>(last, UINT32_MAX));
    m[510] = 0x55;
    m[511] = 0xaa;
    d.write(0, m.data(), ss);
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
    entry(0, esp, l.esp_id, esp0, msr0 - 1, "EFI System");
    entry(1, msr, guid(), msr0, win - 1, "Microsoft reserved");
    entry(2, data, l.os_id, win, os_end - 1, "Windows");
    auto header = [&](u64 cur, u64 other, u64 ent) {
        std::vector<uint8_t> h(ss);
        memcpy(h.data(), "EFI PART", 8);
        le32(&h[8], 0x10000);
        le32(&h[12], 92);
        le64(&h[24], cur);
        le64(&h[32], other);
        le64(&h[40], 2 + table);
        le64(&h[48], last - table - 1);
        memcpy(&h[56], l.disk_id.data(), 16);
        le64(&h[72], ent);
        le32(&h[80], 128);
        le32(&h[84], 128);
        le32(&h[88], ieee_crc32(e.data(), e.size()));
        le32(&h[16], ieee_crc32(h.data(), 92));
        d.write(ent * ss, e.data(), e.size());
        d.write(cur * ss, h.data(), ss);
    };
    header(1, last, 2);
    header(last, 1, last - table);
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
    bool owns_fd;
    u64 phys, cluster;
    uint32_t cluster_bits;
    uint8_t compression_type = 0;
    std::vector<u64> l1;
    std::unique_ptr<Disk> backing;

  public:
    ReadDisk(int f, bool own, u64 host, u64 virtual_size, uint32_t cbits, u64 table, unsigned entries,
             std::unique_ptr<Disk> back = nullptr, uint8_t ctype = 0)
        : Disk(virtual_size), fd(f), owns_fd(own), phys(host), cluster(cbits ? (1ULL << cbits) : 0),
          cluster_bits(cbits), compression_type(ctype), l1(entries), backing(std::move(back)) {
        if (cluster) {
            range(table, 8ULL * entries, phys);
            io(fd, table, l1.data(), 8ULL * entries, false);
        }
    }
    ~ReadDisk() override {
        if (owns_fd && fd >= 0)
            close(fd);
    }
    void read(u64 off, void *buf, size_t n) override {
        range(off, n, size);
        if (!cluster) {
            io(fd, off, buf, n, false);
            return;
        }
        auto *p = static_cast<uint8_t *>(buf);
        const u64 slots = cluster / 8;
        while (n) {
            const auto i = off / cluster;
            const size_t in_cluster = size_t(off % cluster);
            const size_t len = std::min<u64>(n, cluster - in_cluster);
            const u64 l2 = be64toh(l1.at(i / slots)) & ~(1ULL << 63);
            if (l2) {
                if (l2 % cluster)
                    throw std::runtime_error("unsupported QCOW2 L2 table offset");
                range(l2, cluster, phys);
            }
            u64 raw = 0;
            if (l2) {
                io(fd, l2 + 8 * (i % slots), &raw, 8, false);
                raw = be64toh(raw);
            }
            if (raw & (1ULL << 62)) {
                std::vector<uint8_t> out(static_cast<size_t>(cluster));
                unpack_cluster(fd, Packed(raw, cluster_bits), phys, compression_type, out.data(), out.size());
                memcpy(p, out.data() + in_cluster, len);
            } else {
                const u64 x = raw & ~(1ULL << 63);
                if (x & 1) {
                    // v3 explicit zero cluster: must not fall through to backing.
                    memset(p, 0, len);
                } else if (x) {
                    if (x % cluster)
                        throw std::runtime_error("unsupported QCOW2 cluster flags");
                    range(x, cluster, phys);
                    io(fd, x + in_cluster, p, len, false);
                } else if (backing) {
                    read_from_backing(*backing, off, p, len);
                } else {
                    memset(p, 0, len);
                }
            }
            off += len;
            p += len;
            n -= len;
        }
    }
    void write(u64, const void *, size_t) override {
        throw std::runtime_error("read-only verification");
    }
    void sync() override {}
    u64 next_stored(u64 off) override {
        if (off >= size)
            return size;
        if (!cluster) {
            const off_t at = lseek(fd, off_t(off), SEEK_DATA);
            return at >= 0 ? std::min(u64(at), size) : errno == ENXIO ? size : off;
        }
        if (backing)
            return off;
        const u64 slots = cluster / 8;
        std::vector<u64> table(size_t(slots), 0);
        for (u64 i = off / cluster; i * cluster < size; i = (i / slots + 1) * slots) {
            const u64 l2 = be64toh(l1.at(i / slots)) & ~(1ULL << 63);
            if (!l2)
                continue;
            range(l2, cluster, phys);
            io(fd, l2, table.data(), size_t(cluster), false);
            for (u64 j = i % slots; j < slots; ++j) {
                const u64 raw = be64toh(table[size_t(j)]);
                // Bit 0 of a cluster that is not compressed: it reads as zeros.
                if ((raw & (1ULL << 62)) || ((raw & ~(1ULL << 63)) && !(raw & 1)))
                    return std::min(size, std::max(off, (i / slots * slots + j) * cluster));
            }
        }
        return size;
    }
};
} // namespace
// A block device is reopened exclusively (O_EXCL on the device node) in place of
// `fd`: the kernel refuses while a filesystem on it is mounted or another program
// holds it, so nothing changes the disk under this edit or behind a mounted view.
// Returns its size; `sector` gets its logical sector size, 512 or 4096 (a UFS
// LU exported over USB mass storage is 4096).
// The claim is kept until this process ends, or release_block_devices(): a
// command may open its disk several times, also at once (boot diagnosis reads
// files while it holds the image), and the kernel would refuse it its own claim.
static std::vector<std::pair<dev_t, int>> claims;
void release_block_devices() {
    for (const auto &[dev, held] : claims)
        close(held);
    claims.clear();
}
u64 claim_block_device(int fd, bool writable, uint32_t &sector) {
    struct stat st{};
    if (fstat(fd, &st) < 0)
        sysfail("stat block device");
    const bool ours = std::any_of(claims.begin(), claims.end(), [&](const auto &c) { return c.first == st.st_rdev; });
    const auto self = "/proc/self/fd/" + std::to_string(fd);
    int x = open(self.c_str(), (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC | (ours ? 0 : O_EXCL));
    if (x >= 0 && !ours) {
        const int held = fcntl(x, F_DUPFD_CLOEXEC, 3);
        if (held < 0) {
            const int e = errno;
            close(x);
            errno = e;
            sysfail("claim block device");
        }
        claims.emplace_back(st.st_rdev, held);
    }
    if (x < 0) {
        if (errno == EBUSY)
            throw UserError("disk_in_use", opened_path + " is in use: unmount it or stop the program holding it",
                            {{"path", opened_path}});
        sysfail("open block device exclusively");
    }
    if (dup3(x, fd, O_CLOEXEC) < 0) {
        int e = errno;
        close(x);
        errno = e;
        sysfail("claim block device");
    }
    close(x);
    u64 bytes = 0;
    int ss = 0;
    if (ioctl(fd, BLKGETSIZE64, &bytes) < 0 || ioctl(fd, BLKSSZGET, &ss) < 0)
        sysfail("query block device");
    if (ss != 512 && ss != 4096)
        throw std::runtime_error("unsupported logical sector size " + std::to_string(ss) +
                                 " (512 or 4096)");
    if (bytes < 68ULL * ss || bytes % ss)
        disk_damaged("device", "range", "the device has " + std::to_string(bytes) + " bytes, too few for a partitioned disk or no whole number of " + std::to_string(ss) + "-byte sectors");
    uint8_t magic[4];
    io(fd, 0, magic, sizeof magic, false);
    if (!memcmp(magic, "QFI\xfb", 4))
        throw UserError("disk_format_unsupported", opened_path + ": a QCOW2 container on a block device is not supported",
                        {{"path", opened_path}, {"format", "qcow2 on a block device"}, {"supported", "raw"}});
    sector = ss;
    return bytes;
}
// Only RAW, QCOW2 and a VHDX without gaps are understood. Any other container must not pass for RAW:
// an edit would land on its own header or footer and destroy the image.
static void refuse_foreign_container(int fd, u64 bytes) {
    uint8_t head[512], end[512];
    io(fd, 0, head, sizeof head, false);
    io(fd, bytes / 512 * 512 - 512, end, sizeof end, false);
    const char *kind = nullptr;
    if (!memcmp(head, "conectix", 8) || !memcmp(end, "conectix", 8))
        kind = "VHD"; // dynamic images start with a copy of the footer, fixed ones only end with it
    else if (!memcmp(head, "KDMV", 4) || !memcmp(head, "# Disk DescriptorFile", 21))
        kind = "VMDK";
    else if (!memcmp(head + 64, "\x7f\x10\xda\xbe", 4))
        kind = "VDI";
    if (kind)
        throw UserError("disk_format_unsupported",
                        opened_path + ": unsupported disk image format " + kind + ": convert it to QCOW2, RAW or VHDX first",
                        {{"path", opened_path}, {"format", kind}, {"supported", "qcow2, raw, vhdx"}});
}
static std::unique_ptr<Disk> open_disk_impl(int fd, bool owns_fd, int depth) {
    struct stat st{};
    check_image_file(fd, st, false);
    if (S_ISBLK(st.st_mode)) {
        if (wt_parts::is_named_windows(st))
            return wt_parts::open_pair(fd, false);
        uint32_t ss = 0;
        const auto bytes = claim_block_device(fd, false, ss);
        auto d = std::make_unique<ReadDisk>(fd, owns_fd, bytes, bytes, 0, 0, 0);
        d->logical_sector = ss;
        return d;
    }
    uint8_t b[112]{};
    io(fd, 0, b, std::min<size_t>(size_t(st.st_size), sizeof b), false);
    if (wt_vhdx::is_vhdx(fd))
        return open_vhdx(fd, false, owns_fd);
    if (memcmp(b, "QFI\xfb", 4)) {
        refuse_foreign_container(fd, u64(st.st_size));
        return std::make_unique<ReadDisk>(fd, owns_fd, st.st_size, st.st_size, 0, 0, 0);
    }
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
        throw UserError("disk_format_unsupported",
                        opened_path + ": this QCOW2 uses features wintool does not support (encryption, an external data "
                                      "file or an unknown extension); qemu-img convert makes a plain copy",
                        {{"path", opened_path}, {"format", "qcow2 with unsupported features"}, {"supported", "qcow2 v2/v3, raw, vhdx"}});
    const uint32_t cbits = big32(20);
    const u64 cluster = 1ULL << cbits;
    const u64 l2_span = cluster * (cluster / 8);
    const auto v = big64(24);
    const auto count = big32(36);
    const auto table = big64(40);
    if (!v || v > (256ULL << 30))
        disk_damaged("qcow2_header", "range", "its QCOW2 header gives a virtual size of " + std::to_string(v) + " bytes; 1 byte to 256 GiB are supported");
    if (count < (v + l2_span - 1) / l2_span || count > max_l1_entries || table % cluster)
        disk_damaged("qcow2_header", "range", "the cluster table (L1) in its QCOW2 header does not fit the virtual size; qemu-img check tells more");
    std::unique_ptr<Disk> backing;
    if (const u64 boff = big64(8); boff)
        backing = open_backing_disk(fd, boff, big32(16), depth + 1);
    note_opened_disk(fd); // not the backing file
    const uint8_t ctype = (big32(4) == 3 && big32(100) >= 105) ? b[104] : 0;
    return std::make_unique<ReadDisk>(fd, owns_fd, st.st_size, v, cbits, table, count, std::move(backing), ctype);
}
std::unique_ptr<Disk> open_disk(int fd) {
    return open_disk_impl(fd, false, 0);
}
namespace {
class RawDisk final : public Disk {
    int fd;
    Stored stored;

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
        if (!deferred_durability)
            stored.sync(fd, "sync disk");
    }
    bool discards() const override { return true; }
    void discard(u64 off, u64 n) override {
        range(off, n, size);
        (void)release_storage(fd, off, n, true);
    }
    void zero(u64 off, u64 n) override {
        range(off, n, size);
        if (!release_storage(fd, off, n, false))
            Disk::zero(off, n);
    }
};
} // namespace
bool release_storage(int fd, u64 off, u64 n, bool discard) {
    struct stat st{};
    if (fstat(fd, &st))
        return false;
    if (!S_ISBLK(st.st_mode))
        return !fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off_t(off), off_t(n));
    u64 what[] = {off, n};
    return !ioctl(fd, discard ? BLKDISCARD : BLKZEROOUT, what);
}
void Disk::zero(u64 off, u64 n) {
    // Nothing is stored where there are zeros already: a sparse image stays one.
    std::vector<uint8_t> have(size_t(std::min<u64>(n, 1 << 20)));
    static const std::vector<uint8_t> zeros(1 << 20);
    while (n) {
        const auto len = size_t(std::min<u64>(n, have.size()));
        read(off, have.data(), len);
        if (memcmp(have.data(), zeros.data(), len))
            write(off, zeros.data(), len);
        off += len, n -= len;
    }
}
std::unique_ptr<Disk> create_device_disk(int fd) {
    struct stat st{};
    if (fstat(fd, &st) < 0)
        sysfail("stat output");
    if (!S_ISBLK(st.st_mode))
        throw std::runtime_error("expected a block device");
    uint32_t ss = 0;
    const auto bytes = claim_block_device(fd, true, ss);
    if (bytes < (512ULL << 20) || bytes > (256ULL << 30))
        throw std::runtime_error("block device size must be 512 MiB to 256 GiB");
    auto d = std::make_unique<RawDisk>(fd, bytes);
    d->logical_sector = ss;
    return d;
}
std::unique_ptr<Disk> open_volume(int fd, bool writable) {
    struct stat st{};
    check_image_file(fd, st, writable);
    uint32_t ss = 0;
    u64 bytes = u64(st.st_size);
    if (S_ISBLK(st.st_mode)) {
        if (wt_parts::node_of(st).partitioned)
            throw UserError("disk_layout_unsupported", opened_path + " is a whole disk with partitions, not one of them",
                            {{"path", opened_path}, {"expected", "a partition"}, {"found", "a whole disk"}});
        bytes = claim_block_device(fd, writable, ss);
    } else
        refuse_foreign_container(fd, bytes);
    uint8_t head[4104]{};
    io(fd, 0, head, std::min<size_t>(sizeof head, size_t(bytes)), false);
    const bool disk = !memcmp(head + 512, "EFI PART", 8) || !memcmp(head + 4096, "EFI PART", 8);
    if (disk || !memcmp(head, "QFI\xfb", 4) || wt_vhdx::is_vhdx(fd))
        throw UserError("disk_layout_unsupported", opened_path + " is a disk or a disk image, not one file system",
                        {{"path", opened_path}, {"expected", "a partition"}, {"found", "a disk"}});
    auto d = std::make_unique<RawDisk>(fd, bytes);
    d->logical_sector = ss;
    return d;
}
static volatile sig_atomic_t *cancelled_flag;
static volatile sig_atomic_t stop_asked;
static std::thread::id writing; // the thread that may stop
void finish_writes(volatile sig_atomic_t *cancelled) {
    cancelled_flag = cancelled;
}
void begin_writing() {
    if (!cancelled_flag || writing != std::thread::id())
        return;
    writing = std::this_thread::get_id();
    sigset_t both;
    sigemptyset(&both);
    for (const int s : {SIGINT, SIGTERM}) {
        signal(s, [](int) { stop_asked = 1; }); // for the threads that are there already
        sigaddset(&both, s);
    }
    sigprocmask(SIG_BLOCK, &both, nullptr); // which a program started from here on inherits
}
void stop_if_asked() {
    if (writing == std::thread::id() || writing != std::this_thread::get_id())
        return;
    sigset_t waiting;
    if (!stop_asked && (sigpending(&waiting) || (!sigismember(&waiting, SIGINT) && !sigismember(&waiting, SIGTERM))))
        return;
    *cancelled_flag = 1;
    throw std::runtime_error("cancelled");
}
std::unique_ptr<Disk> open_writable_disk(int fd) {
    struct stat st{};
    check_image_file(fd, st, true);
    begin_writing();
    if (S_ISBLK(st.st_mode)) {
        if (wt_parts::is_named_windows(st))
            return wt_parts::open_pair(fd, true);
        uint32_t ss = 0;
        const auto bytes = claim_block_device(fd, true, ss);
        auto d = std::make_unique<RawDisk>(fd, bytes);
        d->logical_sector = ss;
        return d;
    }
    uint8_t magic[4];
    io(fd, 0, magic, sizeof magic, false);
    if (!memcmp(magic, "QFI\xfb", 4)) {
        auto d = std::make_unique<Qcow>(fd, Qcow::Existing{});
        note_opened_disk(fd); // not its backing file
        return d;
    }
    if (wt_vhdx::is_vhdx(fd))
        return open_vhdx(fd, true, false);
    refuse_foreign_container(fd, u64(st.st_size));
    if (st.st_size % 512)
        disk_damaged("file", "range", "a RAW disk image is a whole number of 512-byte sectors, this file has " + std::to_string(st.st_size) + " bytes");
    return std::make_unique<RawDisk>(fd, st.st_size);
}
// The device's sector size; for an image file, the one at which its primary GPT
// header sits (LBA 1: byte 512, or byte 4096 on a 4Kn disk).
static uint32_t gpt_sector(Disk &d) {
    if (d.logical_sector)
        return d.logical_sector;
    for (uint32_t ss : {512u, 4096u}) {
        uint8_t sig[8];
        if (d.size < 68ULL * ss)
            break;
        d.read(ss, sig, sizeof sig);
        if (!memcmp(sig, "EFI PART", 8))
            return ss;
    }
    disk_damaged("gpt_primary", "missing", "no GPT partition table at the start of the disk; it is not partitioned, or not as GPT");
}
Layout read_layout(Disk &d) {
    const uint32_t ss = gpt_sector(d);
    if (d.size < 68ULL * ss || d.size % ss)
        disk_damaged("gpt", "range", "the disk has " + std::to_string(d.size) + " bytes, too few for a GPT or no whole number of " + std::to_string(ss) + "-byte sectors");
    std::vector<uint8_t> m(ss);
    d.read(0, m.data(), ss);
    if (!d.windows_start && (m[510] != 0x55 || m[511] != 0xaa || m[450] != 0xee))
        disk_damaged("mbr", "signature", "the first sector is not the protective MBR a GPT disk has");
    const u64 last = d.size / ss - 1;
    const bool named = d.windows_start != 0;
    struct Table {
        Guid id;
        u64 first, usable_end;
        uint32_t count;
        std::vector<uint8_t> entries;
    };
    // 128-byte entries. The header's size, CRC, LBAs and table placement are
    // checked rather than one fixed geometry, so a disk partitioned by Windows
    // Setup or diskpart opens as well as one written here.
    auto read_table = [&](u64 cur, u64 alt) {
        const bool primary = cur == 1;
        const std::string part = primary ? "gpt_primary" : "gpt_backup",
                          copy = primary ? "the primary GPT" : "the backup GPT (last sector)";
        std::vector<uint8_t> h(ss);
        d.read(cur * ss, h.data(), ss);
        const auto size = rd32(&h[12]), sum = rd32(&h[16]);
        if (memcmp(h.data(), "EFI PART", 8))
            disk_damaged(part, "signature", copy + " is missing" + (primary ? "" : "; the image was cut short or enlarged without moving it"));
        if (rd32(&h[8]) != 0x10000 || size < 92 || size > ss)
            disk_damaged(part, "range", copy + " has an unknown revision or a header of " + std::to_string(size) + " bytes");
        le32(&h[16], 0);
        Table t;
        t.first = rd64(&h[40]);
        t.usable_end = rd64(&h[48]);
        t.count = rd32(&h[80]);
        const u64 table = rd64(&h[72]);
        if (ieee_crc32(h.data(), size) != sum)
            disk_damaged(part, "crc", "the header checksum of " + copy + " is wrong");
        if (rd64(&h[24]) != cur || (!named && rd64(&h[32]) != alt))
            disk_damaged(part, "range", copy + " places the two copies at sectors " + std::to_string(rd64(&h[24])) + " and " +
                                            std::to_string(rd64(&h[32])) + ", this disk needs " + std::to_string(cur) + " and " +
                                            std::to_string(alt) + "; the image was resized without moving the backup");
        if (rd32(&h[84]) != 128 || !t.count || t.count > 4096)
            disk_damaged(part, "range", copy + " has " + std::to_string(t.count) + " entries of " + std::to_string(rd32(&h[84])) +
                                            " bytes; 1 to 4096 entries of 128 bytes are supported");
        const u64 bytes = u64(t.count) * 128, sectors = (bytes + ss - 1) / ss;
        // The primary table follows its header and precedes the first usable LBA;
        // the backup table follows the last usable LBA and precedes its header.
        const bool placed = cur == 1 ? table >= 2 && table + sectors <= t.first
                                     : table > t.usable_end && table + sectors <= last;
        if (!placed || t.first < 2 + sectors || t.first > t.usable_end || (named ? t.usable_end > last : t.usable_end + sectors >= last))
            disk_damaged(part, "range", copy + " puts its partition entries or usable sectors outside the disk");
        memcpy(t.id.data(), &h[56], 16);
        t.entries.resize(bytes);
        d.read(table * ss, t.entries.data(), bytes);
        if (ieee_crc32(t.entries.data(), bytes) != rd32(&h[88]))
            disk_damaged(part, "crc", "the partition entries of " + copy + " do not match their checksum");
        return t;
    };
    const auto a = read_table(1, last);
    if (named) {
        // The table is only read here, for the ids a boot entry names, and was
        // written by others: its backup and other entries are not looked at.
        struct Found {
            Slice slice;
            Guid id;
        };
        auto find = [&](u64 start, const std::vector<Guid> &wanted, const char *what) -> Found {
            for (uint32_t i = 0; i < a.count; i++) {
                const uint8_t *p = a.entries.data() + u64(i) * 128;
                if (std::all_of(p, p + 16, [](uint8_t v) { return !v; }) || rd64(p + 32) * ss != start)
                    continue;
                if (std::none_of(wanted.begin(), wanted.end(), [&](const Guid &type) { return !memcmp(p, type.data(), 16); }))
                    throw UserError("disk_layout_unsupported",
                                    opened_path + ": partition " + std::to_string(i + 1) + " is not marked as " + what + " in the GPT",
                                    {{"path", opened_path}, {"expected", std::string("the partition type of ") + what}, {"found", "another partition type"}});
                Found f{{d, start, (rd64(p + 40) - rd64(p + 32) + 1) * ss}, {}};
                memcpy(f.id.data(), p + 16, 16);
                return f;
            }
            disk_damaged("gpt", "mismatch", "the GPT lists no partition where the kernel has one; read the partition table again");
        };
        // A phone's firmware may look for its modem as the only basic data partition of
        // the disk. Windows finds its own by the id and starts from other types as well,
        // but here only the caller can say that such a partition is meant for it.
        const auto *given = wt_parts::expected_type();
        const auto e = find(d.esp_start, {esp}, "an EFI system partition"),
                   w = given ? find(d.windows_start, {*given}, "what --windows-type says")
                             : find(d.windows_start, {data, recovery}, "a basic data (Windows) or recovery partition");
        return {e.slice, w.slice, a.id, e.id, w.id, ss};
    }
    const auto b = read_table(last, 1);
    if (a.id != b.id || a.entries != b.entries || a.first != b.first || a.usable_end != b.usable_end)
        disk_damaged("gpt", "mismatch", "the primary and the backup GPT list different partitions");
    struct Part {
        u64 start, end;
        Guid id;
    };
    std::vector<Part> all, esps, windows;
    for (uint32_t i = 0; i < a.count; i++) {
        const uint8_t *p = a.entries.data() + u64(i) * 128;
        Guid type;
        memcpy(type.data(), p, 16);
        if (type == Guid{})
            continue;
        Part x{rd64(p + 32), rd64(p + 40), {}};
        memcpy(x.id.data(), p + 16, 16);
        if (x.start < a.first || x.end < x.start || x.end > a.usable_end || x.id == Guid{})
            disk_damaged("gpt", "range", "partition " + std::to_string(i + 1) + " (sectors " + std::to_string(x.start) + " to " +
                                             std::to_string(x.end) + ") is outside the usable sectors " + std::to_string(a.first) + " to " +
                                             std::to_string(a.usable_end) + " or has no id");
        for (const auto &o : all)
            if ((x.start <= o.end && o.start <= x.end) || o.id == x.id)
                disk_damaged("gpt", "overlap", "partition " + std::to_string(i + 1) + " overlaps another one or has the same id");
        all.push_back(x);
        if (type == esp)
            esps.push_back(x);
        else if (type == data)
            windows.push_back(x);
    }
    auto one = [](const char *what, size_t found) {
        if (found != 1)
            throw UserError("disk_layout_unsupported",
                            opened_path + ": expected one " + what + ", found " + std::to_string(found),
                            {{"path", opened_path}, {"expected", std::string("1 ") + what}, {"found", found}});
    };
    one("EFI system partition", esps.size());
    one("basic data (Windows) partition", windows.size());
    auto slice = [&](const Part &p) { return Slice{d, p.start * ss, (p.end - p.start + 1) * ss}; };
    return {slice(esps[0]), slice(windows[0]), a.id, esps[0].id, windows[0].id, ss};
}
