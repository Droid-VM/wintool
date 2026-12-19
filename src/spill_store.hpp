#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>
#include <zlib.h>
#if defined(__GLIBC__) || defined(__ANDROID__)
#include <malloc.h>
#endif

namespace wt_spill {

// Pure in-memory chunked zlib-1 buffer store: zero temporary files, zero
// /proc/self/fd dependencies, and ~4-5x lower RAM usage for inactive hives,
// MumX metadata, and servicing baselines while supporting random pread/write_at.
class SpillFile {
    static constexpr size_t kChunkShift = 18; // 256 KiB chunks
    static constexpr size_t kChunkSize = size_t(1) << kChunkShift;
    static constexpr size_t kCacheSlots = 4;

    struct Chunk {
        std::vector<uint8_t> data;
        uint32_t raw_len = 0;
        bool compressed = false;
    };

    struct CacheSlot {
        uint64_t idx = UINT64_MAX;
        uint64_t tick = 0;
        std::vector<uint8_t> raw;
    };

    std::vector<Chunk> chunks_;
    uint64_t size_ = 0;
    // Active uncompressed chunk for fast sequential append / write_at.
    uint64_t dirty_idx_ = UINT64_MAX;
    std::vector<uint8_t> dirty_raw_;
    mutable std::mutex mu_;
    mutable std::array<CacheSlot, kCacheSlots> cache_{};
    mutable uint64_t clock_ = 0;

    static void store_chunk(Chunk &c, std::span<const uint8_t> raw) {
        c.raw_len = uint32_t(raw.size());
        if (raw.empty()) {
            c.data.clear();
            c.data.shrink_to_fit();
            c.compressed = false;
            return;
        }
        uLongf bound = compressBound(uLong(raw.size()));
        std::vector<uint8_t> zbuf(bound);
        uLongf out_len = bound;
        int rc = compress2(zbuf.data(), &out_len, raw.data(), uLong(raw.size()), Z_BEST_SPEED);
        if (rc == Z_OK && out_len + 64 < raw.size()) {
            zbuf.resize(out_len);
            zbuf.shrink_to_fit();
            c.data = std::move(zbuf);
            c.compressed = true;
        } else {
            c.data.assign(raw.begin(), raw.end());
            c.data.shrink_to_fit();
            c.compressed = false;
        }
    }

    static void load_chunk(const Chunk &c, std::vector<uint8_t> &out) {
        out.resize(c.raw_len);
        if (!c.raw_len)
            return;
        if (!c.compressed) {
            memcpy(out.data(), c.data.data(), c.raw_len);
            return;
        }
        uLongf dst_len = c.raw_len;
        int rc = uncompress(out.data(), &dst_len, c.data.data(), uLong(c.data.size()));
        if (rc != Z_OK || dst_len != c.raw_len)
            throw std::runtime_error("corrupt compressed memory chunk");
    }

    void flush_dirty_locked() {
        if (dirty_idx_ == UINT64_MAX)
            return;
        if (dirty_idx_ >= chunks_.size())
            chunks_.resize(size_t(dirty_idx_ + 1));
        store_chunk(chunks_[size_t(dirty_idx_)], dirty_raw_);
        for (auto &s : cache_)
            if (s.idx == dirty_idx_)
                s.idx = UINT64_MAX;
        dirty_idx_ = UINT64_MAX;
        dirty_raw_.clear();
    }

    void load_dirty_locked(uint64_t idx) {
        if (dirty_idx_ == idx)
            return;
        flush_dirty_locked();
        if (idx < chunks_.size() && chunks_[size_t(idx)].raw_len > 0) {
            load_chunk(chunks_[size_t(idx)], dirty_raw_);
        } else {
            dirty_raw_.clear();
        }
        dirty_idx_ = idx;
    }

    const std::vector<uint8_t> &read_chunk_locked(uint64_t idx) const {
        if (idx == dirty_idx_)
            return dirty_raw_;
        for (auto &s : cache_) {
            if (s.idx == idx) {
                s.tick = ++clock_;
                return s.raw;
            }
        }
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < kCacheSlots; ++i) {
            if (cache_[i].idx == UINT64_MAX) {
                victim = i;
                break;
            }
            if (cache_[i].tick < oldest) {
                oldest = cache_[i].tick;
                victim = i;
            }
        }
        CacheSlot &s = cache_[victim];
        if (idx < chunks_.size()) {
            load_chunk(chunks_[size_t(idx)], s.raw);
        } else {
            s.raw.clear();
        }
        s.idx = idx;
        s.tick = ++clock_;
        return s.raw;
    }

  public:
    SpillFile() = default;
    explicit SpillFile(const char *) {}
    SpillFile(const SpillFile &) = delete;
    SpillFile &operator=(const SpillFile &) = delete;
    SpillFile(SpillFile &&o) noexcept
        : chunks_(std::move(o.chunks_)), size_(o.size_), dirty_idx_(o.dirty_idx_),
          dirty_raw_(std::move(o.dirty_raw_)) {
        o.size_ = 0;
        o.dirty_idx_ = UINT64_MAX;
    }
    SpillFile &operator=(SpillFile &&o) noexcept {
        if (this != &o) {
            chunks_ = std::move(o.chunks_);
            size_ = o.size_;
            dirty_idx_ = o.dirty_idx_;
            dirty_raw_ = std::move(o.dirty_raw_);
            for (auto &s : cache_) {
                s.idx = UINT64_MAX;
                s.raw.clear();
            }
            o.size_ = 0;
            o.dirty_idx_ = UINT64_MAX;
        }
        return *this;
    }
    ~SpillFile() = default;

    void reset() noexcept {
        chunks_.clear();
        chunks_.shrink_to_fit();
        dirty_raw_.clear();
        dirty_raw_.shrink_to_fit();
        dirty_idx_ = UINT64_MAX;
        size_ = 0;
        for (auto &s : cache_) {
            s.idx = UINT64_MAX;
            s.raw.clear();
            s.raw.shrink_to_fit();
        }
    }
    bool open() const noexcept { return true; }
    uint64_t size() const noexcept { return size_; }
    void ensure(const char * = nullptr) {}

    void finalize_chunks() {
        std::lock_guard<std::mutex> g(mu_);
        flush_dirty_locked();
        dirty_raw_.shrink_to_fit();
        for (auto &s : cache_) {
            s.idx = UINT64_MAX;
            s.raw.clear();
            s.raw.shrink_to_fit();
        }
    }

    uint64_t append(std::span<const uint8_t> data) {
        const uint64_t off = size_;
        if (!data.empty())
            write_at(off, data);
        return off;
    }

    void write_at(uint64_t off, std::span<const uint8_t> data) {
        std::lock_guard<std::mutex> g(mu_);
        const uint8_t *p = data.data();
        size_t rem = data.size();
        uint64_t pos = off;
        while (rem) {
            uint64_t idx = pos >> kChunkShift;
            size_t in_chunk = size_t(pos & (kChunkSize - 1));
            size_t take = std::min(rem, kChunkSize - in_chunk);
            load_dirty_locked(idx);
            if (dirty_raw_.size() < in_chunk + take)
                dirty_raw_.resize(in_chunk + take, 0);
            memcpy(dirty_raw_.data() + in_chunk, p, take);
            p += take;
            pos += take;
            rem -= take;
            if (pos > size_)
                size_ = pos;
            if (dirty_raw_.size() == kChunkSize && rem > 0)
                flush_dirty_locked();
        }
    }

    void pread_exact(uint64_t off, void *dst, size_t n) const {
        if (off > size_ || n > size_ - off)
            throw std::runtime_error("memory store read past end");
        if (!n)
            return;
        auto *out = static_cast<uint8_t *>(dst);
        std::lock_guard<std::mutex> g(mu_);
        uint64_t pos = off;
        size_t rem = n;
        while (rem) {
            uint64_t idx = pos >> kChunkShift;
            size_t in_chunk = size_t(pos & (kChunkSize - 1));
            size_t take = std::min(rem, kChunkSize - in_chunk);
            const auto &raw = read_chunk_locked(idx);
            if (in_chunk < raw.size()) {
                size_t avail = std::min(take, raw.size() - in_chunk);
                memcpy(out, raw.data() + in_chunk, avail);
                if (avail < take)
                    memset(out + avail, 0, take - avail);
            } else {
                memset(out, 0, take);
            }
            out += take;
            pos += take;
            rem -= take;
        }
    }

    std::vector<uint8_t> read_vec(uint64_t off, size_t n) const {
        std::vector<uint8_t> out(n);
        if (n)
            pread_exact(off, out.data(), n);
        return out;
    }

    std::vector<uint8_t> read_all() const {
        std::vector<uint8_t> out(size_);
        if (size_)
            pread_exact(0, out.data(), size_);
        return out;
    }

    void *read_all_malloc() const {
        void *buf = malloc(size_ ? size_ : 1);
        if (!buf)
            throw std::bad_alloc();
        if (size_) {
            try {
                pread_exact(0, buf, size_);
            } catch (...) {
                free(buf);
                throw;
            }
        }
        return buf;
    }
};

class PagedSpillReader {
    static constexpr size_t kPageShift = 16; // 64 KiB
    static constexpr size_t kPageSize = size_t(1) << kPageShift;
    static constexpr size_t kSlots = 4;

    struct Slot {
        uint64_t page = UINT64_MAX;
        uint64_t tick = 0;
        size_t valid = 0;
        std::vector<uint8_t> data;
    };

    const SpillFile *file_ = nullptr;
    uint64_t base_ = 0;
    uint64_t len_ = 0;
    mutable std::mutex mu_;
    mutable uint64_t clock_ = 0;
    mutable std::array<Slot, kSlots> slots_{};

    const Slot &fetch_locked(uint64_t page) const {
        for (auto &s : slots_) {
            if (s.page == page) {
                s.tick = ++clock_;
                return s;
            }
        }
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < kSlots; ++i) {
            if (slots_[i].page == UINT64_MAX) {
                victim = i;
                break;
            }
            if (slots_[i].tick < oldest) {
                oldest = slots_[i].tick;
                victim = i;
            }
        }
        Slot &s = slots_[victim];
        if (s.data.size() != kPageSize)
            s.data.resize(kPageSize);
        uint64_t off = page << kPageShift;
        size_t want = size_t(std::min<uint64_t>(kPageSize, len_ - off));
        file_->pread_exact(base_ + off, s.data.data(), want);
        s.page = page;
        s.valid = want;
        s.tick = ++clock_;
        return s;
    }

  public:
    PagedSpillReader() = default;
    PagedSpillReader(const SpillFile *file, uint64_t base, uint64_t len) : file_(file), base_(base), len_(len) {}
    PagedSpillReader(const PagedSpillReader &) = delete;
    PagedSpillReader &operator=(const PagedSpillReader &) = delete;
    void reset(const SpillFile *file, uint64_t base, uint64_t len) {
        std::lock_guard<std::mutex> g(mu_);
        file_ = file;
        base_ = base;
        len_ = len;
        clock_ = 0;
        for (auto &s : slots_) {
            s.page = UINT64_MAX;
            s.tick = 0;
            s.valid = 0;
        }
    }
    uint64_t size() const noexcept { return len_; }

    uint8_t at(uint64_t off) const {
        if (off >= len_)
            throw std::runtime_error("paged memory offset out of range");
        std::lock_guard<std::mutex> g(mu_);
        const Slot &s = fetch_locked(off >> kPageShift);
        return s.data[size_t(off & (kPageSize - 1))];
    }

    void read(uint64_t off, void *dst, size_t n) const {
        if (off > len_ || n > len_ - off)
            throw std::runtime_error("paged memory read out of range");
        auto *out = static_cast<uint8_t *>(dst);
        std::lock_guard<std::mutex> g(mu_);
        while (n) {
            uint64_t page = off >> kPageShift;
            size_t in_page = size_t(off & (kPageSize - 1));
            const Slot &s = fetch_locked(page);
            size_t take = std::min(n, s.valid - in_page);
            memcpy(out, s.data.data() + in_page, take);
            out += take;
            off += take;
            n -= take;
        }
    }
};

inline void trim_heap() noexcept {
#if defined(__GLIBC__)
    (void)malloc_trim(0);
#elif defined(__ANDROID__) && defined(M_PURGE)
    (void)mallopt(M_PURGE, 0);
#endif
}

inline size_t current_rss_mib() noexcept {
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f)
        return 0;
    unsigned long total = 0, rss = 0;
    int got = fscanf(f, "%lu %lu", &total, &rss);
    fclose(f);
    if (got != 2)
        return 0;
    static const long pg = sysconf(_SC_PAGESIZE);
    return size_t((uint64_t(rss) * uint64_t(pg > 0 ? pg : 4096)) >> 20);
}

inline void log_rss(const char *tag) noexcept {
    static int enabled = -1;
    if (enabled < 0) {
        const char *e = std::getenv("WINTOOL_MEM_LOG");
        enabled = (e && *e && *e != '0') ? 1 : 0;
    }
    if (!enabled)
        return;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return;
    unsigned long hwm = 0, rss = 0, anon = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "VmHWM:", 6))
            sscanf(line + 6, "%lu", &hwm);
        else if (!strncmp(line, "VmRSS:", 6))
            sscanf(line + 6, "%lu", &rss);
        else if (!strncmp(line, "RssAnon:", 8))
            sscanf(line + 8, "%lu", &anon);
    }
    fclose(f);
    fprintf(stderr, "[mem] %-28s RSS=%5luMiB Anon=%5luMiB HWM=%5luMiB\n", tag, rss >> 10, anon >> 10, hwm >> 10);
}

inline void log_hwm_jump(const std::string &tag, unsigned long threshold_kib = 16384) noexcept {
    static int enabled = -1;
    if (enabled < 0) {
        const char *e = std::getenv("WINTOOL_MEM_LOG");
        enabled = (e && *e && *e != '0') ? 1 : 0;
    }
    if (!enabled)
        return;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return;
    unsigned long hwm = 0, rss = 0, anon = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "VmHWM:", 6))
            sscanf(line + 6, "%lu", &hwm);
        else if (!strncmp(line, "VmRSS:", 6))
            sscanf(line + 6, "%lu", &rss);
        else if (!strncmp(line, "RssAnon:", 8))
            sscanf(line + 8, "%lu", &anon);
    }
    fclose(f);
    static unsigned long last_hwm = 0;
    if (hwm >= last_hwm + threshold_kib) {
        last_hwm = hwm;
        fprintf(stderr, "[mem+] %s RSS=%5luMiB Anon=%5luMiB HWM=%5luMiB\n", tag.c_str(), rss >> 10, anon >> 10,
                hwm >> 10);
    }
}

// Immutable in-memory compressed blob (or zero-RAM slice over an already-open
// user input file descriptor). Never creates any temporary file on disk.
class SpillBlob {
    SpillFile file_;
    int slice_fd_ = -1; // dup'd read-only user input fd (closed in destructor)
    uint64_t slice_off_ = 0;
    uint64_t size_ = 0;
    uint64_t hash_ = 0;

    static uint64_t fnv1a_update(uint64_t h, const uint8_t *p, size_t n) noexcept {
        for (size_t i = 0; i < n; ++i) {
            h ^= p[i];
            h *= 1099511628211ULL;
        }
        return h;
    }
    static uint64_t fnv1a(std::span<const uint8_t> d) noexcept {
        return fnv1a_update(14695981039346656037ULL, d.data(), d.size());
    }

    SpillBlob() = default;

  public:
    SpillBlob(const SpillBlob &) = delete;
    SpillBlob &operator=(const SpillBlob &) = delete;
    ~SpillBlob() {
        if (slice_fd_ >= 0)
            close(slice_fd_);
    }
    explicit SpillBlob(std::span<const uint8_t> data, const char * = nullptr)
        : size_(data.size()), hash_(fnv1a(data)) {
        if (!data.empty()) {
            (void)file_.append(data);
            file_.finalize_chunks();
        }
    }

    static std::shared_ptr<const SpillBlob> from_file(SpillFile &&sf) {
        sf.finalize_chunks();
        auto blob = std::shared_ptr<SpillBlob>(new SpillBlob());
        blob->size_ = sf.size();
        blob->file_ = std::move(sf);
        uint64_t h = 14695981039346656037ULL;
        if (blob->size_) {
            std::vector<uint8_t> buf(std::min<size_t>(size_t(blob->size_), 262144));
            for (uint64_t off = 0; off < blob->size_;) {
                size_t take = std::min<size_t>(buf.size(), size_t(blob->size_ - off));
                blob->file_.pread_exact(off, buf.data(), take);
                h = fnv1a_update(h, buf.data(), take);
                off += take;
            }
        }
        blob->hash_ = h;
        return blob;
    }

    // Zero-RAM read-only view over an already-open input file (e.g. .msu/.psf).
    static std::shared_ptr<const SpillBlob> from_input_slice(int input_fd, uint64_t offset, uint64_t size,
                                                             bool compute_hash = true) {
        auto blob = std::shared_ptr<SpillBlob>(new SpillBlob());
        int dfd = fcntl(input_fd, F_DUPFD_CLOEXEC, 3);
        if (dfd < 0)
            throw std::system_error(errno, std::generic_category(), "dup input slice fd");
        blob->slice_fd_ = dfd;
        blob->slice_off_ = offset;
        blob->size_ = size;
        uint64_t h = 14695981039346656037ULL;
        if (compute_hash && size) {
            std::vector<uint8_t> buf(std::min<size_t>(size_t(size), 262144));
            for (uint64_t off = 0; off < size;) {
                size_t take = std::min<size_t>(buf.size(), size_t(size - off));
                blob->pread_exact(off, buf.data(), take);
                h = fnv1a_update(h, buf.data(), take);
                off += take;
            }
        }
        blob->hash_ = h;
        return blob;
    }

    uint64_t size() const noexcept { return size_; }
    uint64_t hash() const noexcept { return hash_; }

    void pread_exact(uint64_t off, void *dst, size_t n) const {
        if (off > size_ || n > size_ - off)
            throw std::runtime_error("blob read past end");
        if (!n)
            return;
        if (slice_fd_ >= 0) {
            auto *p = static_cast<uint8_t *>(dst);
            size_t rem = n;
            uint64_t pos = slice_off_ + off;
            while (rem) {
                ssize_t got = pread(slice_fd_, p, rem, off_t(pos));
                if (got < 0 && errno == EINTR)
                    continue;
                if (got <= 0)
                    throw std::system_error(got < 0 ? errno : EIO, std::generic_category(), "read input slice");
                p += size_t(got);
                pos += size_t(got);
                rem -= size_t(got);
            }
            return;
        }
        file_.pread_exact(off, dst, n);
    }

    static int read_cb(void *ctx, uint64_t off, void *dst, size_t n) noexcept {
        try {
            static_cast<const SpillBlob *>(ctx)->pread_exact(off, dst, n);
            return 0;
        } catch (...) {
            errno = EIO;
            return -1;
        }
    }

    std::shared_ptr<const SpillBlob> clone(const char * = nullptr) const {
        if (slice_fd_ >= 0)
            return from_input_slice(slice_fd_, slice_off_, size_);
        SpillFile copy;
        if (size_) {
            std::vector<uint8_t> buf(std::min<size_t>(size_t(size_), 262144));
            for (uint64_t off = 0; off < size_;) {
                size_t take = std::min<size_t>(buf.size(), size_t(size_ - off));
                pread_exact(off, buf.data(), take);
                (void)copy.append(std::span<const uint8_t>(buf.data(), take));
                off += take;
            }
        }
        return from_file(std::move(copy));
    }

    std::vector<uint8_t> read_vec(uint64_t off, size_t n) const {
        std::vector<uint8_t> out(n);
        if (n)
            pread_exact(off, out.data(), n);
        return out;
    }

    std::vector<uint8_t> read_all() const {
        std::vector<uint8_t> out(size_);
        if (size_)
            pread_exact(0, out.data(), size_);
        return out;
    }

    void *read_all_malloc() const {
        void *buf = malloc(size_ ? size_ : 1);
        if (!buf)
            throw std::bad_alloc();
        if (size_) {
            try {
                pread_exact(0, buf, size_);
            } catch (...) {
                free(buf);
                throw;
            }
        }
        return buf;
    }

    bool equals(std::span<const uint8_t> other) const {
        if (size_ != other.size())
            return false;
        if (!size_)
            return true;
        if (hash_ != fnv1a(other))
            return false;
        std::vector<uint8_t> buf(std::min<size_t>(size_t(size_), 262144));
        for (uint64_t off = 0; off < size_;) {
            size_t take = std::min<size_t>(buf.size(), size_t(size_ - off));
            pread_exact(off, buf.data(), take);
            if (memcmp(buf.data(), other.data() + off, take) != 0)
                return false;
            off += take;
        }
        return true;
    }

    bool equals(const SpillBlob &other) const {
        if (this == &other)
            return true;
        if (size_ != other.size_ || hash_ != other.hash_)
            return false;
        if (!size_)
            return true;
        size_t chunk = std::min<size_t>(size_t(size_), 262144);
        std::vector<uint8_t> a(chunk), b(chunk);
        for (uint64_t off = 0; off < size_;) {
            size_t take = std::min<size_t>(chunk, size_t(size_ - off));
            pread_exact(off, a.data(), take);
            other.pread_exact(off, b.data(), take);
            if (memcmp(a.data(), b.data(), take) != 0)
                return false;
            off += take;
        }
        return true;
    }
};

} // namespace wt_spill
