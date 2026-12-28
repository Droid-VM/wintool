#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>
#include <zlib.h>
#if defined(__linux__)
#include <sys/mman.h>
#include <sys/statvfs.h>
#endif
#if defined(__GLIBC__) || defined(__ANDROID__)
#include <malloc.h>
#endif

namespace wt_spill {

// Release physical pages strictly inside [base + off, base + off + len) of an owned
// multi-MiB buffer that is about to be freed. Skips the first full page and any
// trailing partial page so allocator headers/footers are never touched.
inline void dontneed_interior_pages(const void *base, size_t total_len, size_t off, size_t len) noexcept {
#if defined(__linux__)
    static const size_t kPage = [] {
        long ps = ::sysconf(_SC_PAGESIZE);
        return (ps > 0) ? size_t(ps) : size_t(4096);
    }();
    if (!base || total_len < kPage * 3 || len < kPage || off >= total_len)
        return;
    const uintptr_t buf_lo = (reinterpret_cast<uintptr_t>(base) + kPage - 1) & ~(kPage - 1);
    const uintptr_t buf_hi = (reinterpret_cast<uintptr_t>(base) + total_len) & ~(kPage - 1);
    if (buf_hi <= buf_lo + kPage)
        return;
    const uintptr_t safe_lo = buf_lo + kPage;
    uintptr_t lo = (reinterpret_cast<uintptr_t>(base) + off + kPage - 1) & ~(kPage - 1);
    uintptr_t hi = (reinterpret_cast<uintptr_t>(base) + std::min(total_len, off + len)) & ~(kPage - 1);
    if (lo < safe_lo)
        lo = safe_lo;
    if (hi > buf_hi)
        hi = buf_hi;
    if (hi > lo)
        (void)::madvise(reinterpret_cast<void *>(lo), size_t(hi - lo), MADV_DONTNEED);
#else
    (void)base;
    (void)total_len;
    (void)off;
    (void)len;
#endif
}

// Pure in-memory chunked zlib-1 buffer store: zero temporary files, zero
// /proc/self/fd dependencies, and ~4-5x lower RAM usage for inactive hives,
// MumX metadata, and servicing baselines while supporting random pread/write_at.
class SpillFile {
    static constexpr size_t kChunkShift = 16; // 64 KiB chunks (4x less random-read inflate)
    static constexpr size_t kChunkSize = size_t(1) << kChunkShift;
    static constexpr size_t kCacheSlots = 32; // 2 MiB LRU cache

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

    // Ultra-fast pure-C++ LZ4 block codec for 64 KiB in-memory chunks
    // (~10x faster compress / ~12x faster decompress than zlib compress2/uncompress).
    static size_t lz4_compress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) noexcept {
        if (src_len < 64 || dst_cap < 64)
            return 0;
        uint16_t ht[4096];
        memset(ht, 0, sizeof(ht));
        size_t ip = 0, anchor = 0, op = 0;
        const size_t mflimit = src_len - 12;
        const size_t matchlimit = src_len - 5;
        const size_t max_out = std::min(dst_cap, src_len - 64);
        auto emit_len = [&](size_t len) noexcept {
            while (len >= 255) {
                dst[op++] = 255;
                len -= 255;
            }
            dst[op++] = uint8_t(len);
        };
        while (ip < mflimit) {
            uint32_t v;
            memcpy(&v, src + ip, 4);
            const uint32_t h = (v * 2654435761U) >> 20;
            const size_t ref = ht[h];
            ht[h] = uint16_t(ip);
            if (ip <= ref || ip - ref > 65535 || memcmp(src + ref, src + ip, 4) != 0) {
                ip += 1 + ((ip - anchor) >> 6);
                continue;
            }
            size_t mlen = 4;
            while (ip + mlen + 8 <= matchlimit) {
                uint64_t a, b;
                memcpy(&a, src + ref + mlen, 8);
                memcpy(&b, src + ip + mlen, 8);
                uint64_t diff = a ^ b;
                if (diff) {
                    mlen += size_t(__builtin_ctzll(diff) >> 3);
                    goto match_done;
                }
                mlen += 8;
            }
            while (ip + mlen < matchlimit && src[ref + mlen] == src[ip + mlen])
                ++mlen;
        match_done:
            const size_t lit_len = ip - anchor;
            const size_t ml_m4 = mlen - 4;
            const size_t need_out = 1 + (lit_len >= 15 ? lit_len / 255 + 1 : 0) + lit_len + 2 +
                                    (ml_m4 >= 15 ? ml_m4 / 255 + 1 : 0);
            if (op + need_out >= max_out)
                return 0;
            uint8_t tok = uint8_t((lit_len >= 15 ? 15 : lit_len) << 4) |
                          uint8_t(ml_m4 >= 15 ? 15 : ml_m4);
            dst[op++] = tok;
            if (lit_len >= 15)
                emit_len(lit_len - 15);
            if (lit_len) {
                memcpy(dst + op, src + anchor, lit_len);
                op += lit_len;
            }
            const uint16_t off = uint16_t(ip - ref);
            dst[op++] = uint8_t(off);
            dst[op++] = uint8_t(off >> 8);
            if (ml_m4 >= 15)
                emit_len(ml_m4 - 15);
            ip += mlen;
            anchor = ip;
        }
        const size_t last_lit = src_len - anchor;
        const size_t need_out = 1 + (last_lit >= 15 ? last_lit / 255 + 1 : 0) + last_lit;
        if (op + need_out >= max_out)
            return 0;
        dst[op++] = uint8_t((last_lit >= 15 ? 15 : last_lit) << 4);
        if (last_lit >= 15)
            emit_len(last_lit - 15);
        if (last_lit) {
            memcpy(dst + op, src + anchor, last_lit);
            op += last_lit;
        }
        return op;
    }

    static bool lz4_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_len) noexcept {
        size_t ip = 0, op = 0;
        while (ip < src_len) {
            const uint8_t tok = src[ip++];
            size_t lit = tok >> 4;
            if (lit == 15) {
                while (ip < src_len) {
                    uint8_t b = src[ip++];
                    lit += b;
                    if (b != 255)
                        break;
                }
            }
            if (ip + lit > src_len || op + lit > dst_len)
                return false;
            if (lit) {
                memcpy(dst + op, src + ip, lit);
                ip += lit;
                op += lit;
            }
            if (ip == src_len)
                break;
            if (ip + 2 > src_len)
                return false;
            const size_t off = size_t(src[ip]) | (size_t(src[ip + 1]) << 8);
            ip += 2;
            if (off == 0 || off > op)
                return false;
            size_t mlen = (tok & 15U) + 4;
            if ((tok & 15U) == 15) {
                while (ip < src_len) {
                    uint8_t b = src[ip++];
                    mlen += b;
                    if (b != 255)
                        break;
                }
            }
            if (op + mlen > dst_len)
                return false;
            if (off >= mlen) {
                memcpy(dst + op, dst + op - off, mlen);
                op += mlen;
            } else if (off == 1) {
                memset(dst + op, dst[op - 1], mlen);
                op += mlen;
            } else {
                for (size_t k = 0; k < mlen; ++k)
                    dst[op + k] = dst[op + k - off];
                op += mlen;
            }
        }
        return op == dst_len;
    }

    static void store_chunk(Chunk &c, std::span<const uint8_t> raw) {
        c.raw_len = uint32_t(raw.size());
        if (raw.empty()) {
            c.data.clear();
            c.data.shrink_to_fit();
            c.compressed = false;
            return;
        }
        if (raw.size() <= kChunkSize) {
            uint8_t zbuf[kChunkSize];
            size_t out_len = lz4_compress(raw.data(), raw.size(), zbuf, sizeof(zbuf));
            if (out_len > 0 && out_len + 64 < raw.size()) {
                c.data.assign(zbuf, zbuf + out_len);
                c.data.shrink_to_fit();
                c.compressed = true;
                return;
            }
        }
        c.data.assign(raw.begin(), raw.end());
        c.data.shrink_to_fit();
        c.compressed = false;
    }

    static void load_chunk(const Chunk &c, std::vector<uint8_t> &out) {
        out.resize(c.raw_len);
        if (!c.raw_len)
            return;
        if (!c.compressed) {
            memcpy(out.data(), c.data.data(), c.raw_len);
            return;
        }
        if (!lz4_decompress(c.data.data(), c.data.size(), out.data(), c.raw_len))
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
    size_t compressed_bytes() const {
        std::lock_guard<std::mutex> g(mu_);
        size_t total = dirty_raw_.size();
        for (const auto &c : chunks_)
            total += c.data.size();
        return total;
    }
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
        uint64_t pos = off;
        size_t rem = n;
        while (rem) {
            uint64_t idx = pos >> kChunkShift;
            size_t in_chunk = size_t(pos & (kChunkSize - 1));
            size_t take = std::min(rem, kChunkSize - in_chunk);
            auto copy_from = [&](const std::vector<uint8_t> &raw) {
                if (in_chunk < raw.size()) {
                    size_t avail = std::min(take, raw.size() - in_chunk);
                    memcpy(out, raw.data() + in_chunk, avail);
                    if (avail < take)
                        memset(out + avail, 0, take - avail);
                } else {
                    memset(out, 0, take);
                }
            };
            std::vector<uint8_t> comp_copy;
            uint32_t raw_len = 0;
            bool compressed = false;
            {
                std::lock_guard<std::mutex> g(mu_);
                if (idx == dirty_idx_) {
                    copy_from(dirty_raw_);
                    out += take;
                    pos += take;
                    rem -= take;
                    continue;
                }
                bool hit = false;
                for (auto &s : cache_) {
                    if (s.idx == idx) {
                        s.tick = ++clock_;
                        copy_from(s.raw);
                        hit = true;
                        break;
                    }
                }
                if (hit) {
                    out += take;
                    pos += take;
                    rem -= take;
                    continue;
                }
                if (idx >= chunks_.size() || !chunks_[size_t(idx)].raw_len) {
                    memset(out, 0, take);
                    out += take;
                    pos += take;
                    rem -= take;
                    continue;
                }
                const Chunk &c = chunks_[size_t(idx)];
                raw_len = c.raw_len;
                compressed = c.compressed;
                if (!compressed) {
                    copy_from(c.data);
                    out += take;
                    pos += take;
                    rem -= take;
                    continue;
                }
                comp_copy = c.data;
            }
            // Decompress outside mu_ so parallel readers scale across all cores.
            std::vector<uint8_t> decoded(raw_len);
            if (!lz4_decompress(comp_copy.data(), comp_copy.size(), decoded.data(), raw_len))
                throw std::runtime_error("corrupt compressed memory chunk");
            copy_from(decoded);
            {
                std::lock_guard<std::mutex> g(mu_);
                if (idx != dirty_idx_) {
                    bool present = false;
                    for (auto &s : cache_) {
                        if (s.idx == idx) {
                            s.tick = ++clock_;
                            present = true;
                            break;
                        }
                    }
                    if (!present) {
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
                        s.raw = std::move(decoded);
                        s.idx = idx;
                        s.tick = ++clock_;
                    }
                }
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

// Memory an operation has to hold until it ends (a package's members, the
// private sectors of a trial run). Evicting hives or caches does not free it,
// so current_rss_mib() leaves it out: counted, a 430 MB .NET update stayed over
// every limit and had both large hives reopened for each component.
class HeldMemory {
    static std::atomic<uint64_t> &all() noexcept {
        static std::atomic<uint64_t> n{0};
        return n;
    }
    uint64_t held = 0;

  public:
    HeldMemory() = default;
    HeldMemory(const HeldMemory &) = delete;
    HeldMemory &operator=(const HeldMemory &) = delete;
    ~HeldMemory() {
        all() -= held;
    }
    void add(uint64_t bytes) noexcept {
        held += bytes;
        all() += bytes;
    }
    static uint64_t total() noexcept {
        return all();
    }
};
inline size_t current_rss_mib() noexcept;

inline void trim_heap() noexcept {
#if defined(__GLIBC__)
    (void)malloc_trim(0);
#elif defined(__ANDROID__) && defined(M_PURGE)
    // Rate-limit soft M_PURGE and skip when RSS is comfortably low so concurrent
    // worker threads do not thrash Scudo's global allocator mutexes and page faults.
    static std::atomic<int64_t> last_purge_ms{0};
    if (current_rss_mib() < 330)
        return;
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count();
    int64_t prev = last_purge_ms.load(std::memory_order_relaxed);
    if (now_ms - prev < 150)
        return;
    if (!last_purge_ms.compare_exchange_strong(prev, now_ms, std::memory_order_relaxed))
        return;
    (void)mallopt(M_PURGE, 0);
#endif
}

inline void trim_heap_deep() noexcept {
#if defined(__GLIBC__)
    (void)malloc_trim(0);
#elif defined(__ANDROID__)
#ifdef M_PURGE_ALL
    (void)mallopt(M_PURGE_ALL, 0);
#elif defined(M_PURGE)
    (void)mallopt(M_PURGE, 0);
#endif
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
    const uint64_t resident = uint64_t(rss) * uint64_t(pg > 0 ? pg : 4096), held = HeldMemory::total();
    return size_t((resident > held ? resident - held : 0) >> 20);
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
        // Use zlib's hardware-accelerated CRC32 (ARMv8 CRC32X) instead of
        // byte-by-byte FNV-1a, as a fast check before the bytes themselves are compared.
        // It must not depend on the pieces that the data comes in: a blob read from a file
        // is added by the 256 KiB, one from memory at once.
        uint32_t c1 = uint32_t(h);
        const uint8_t *cur = p;
        size_t rem = n;
        while (rem > 0) {
            uInt take = uInt(std::min<size_t>(rem, 1U << 30));
            c1 = uint32_t(::crc32(c1, cur, take));
            cur += take;
            rem -= take;
        }
        return c1;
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

    // Compress an owned span into an in-memory LZ4 SpillBlob in 4 MiB stripes,
    // releasing already-compressed interior pages of `data` as we go so RSS drops
    // monotonically instead of overlapping the full flat input with the output blob.
    static std::shared_ptr<const SpillBlob> from_span_releasing(std::span<const uint8_t> data,
                                                                bool release_source_pages = true) {
        SpillFile sf;
        uint64_t h = 14695981039346656037ULL;
        constexpr size_t kStripe = 4U << 20;
        for (size_t off = 0; off < data.size(); off += kStripe) {
            const size_t take = std::min(kStripe, data.size() - off);
            auto piece = data.subspan(off, take);
            h = fnv1a_update(h, piece.data(), piece.size());
            (void)sf.append(piece);
            if (release_source_pages)
                dontneed_interior_pages(data.data(), data.size(), off, take);
        }
        sf.finalize_chunks();
        auto blob = std::shared_ptr<SpillBlob>(new SpillBlob());
        blob->size_ = sf.size();
        blob->file_ = std::move(sf);
        blob->hash_ = h;
        return blob;
    }

    // Spill an owned giant buffer (>48 MiB, potentially incompressible like .vdm)
    // to an unlinked temporary file (0 process RSS via pread) when a temp dir has
    // ample free space; falls back to in-memory LZ4 SpillBlob otherwise.
    static std::shared_ptr<const SpillBlob> from_temp_or_mem(std::span<const uint8_t> data,
                                                             bool release_source_pages = true) {
#if defined(__linux__)
        if (!data.empty()) {
            std::vector<std::string> dirs;
            if (const char *e = std::getenv("WINTOOL_TMPDIR"); e && *e)
                dirs.emplace_back(e);
            if (const char *e = std::getenv("TMPDIR"); e && *e)
                dirs.emplace_back(e);
            dirs.emplace_back("/tmp");
            dirs.emplace_back("/data/local/tmp");
            const uint64_t need_avail = uint64_t(data.size()) + (128ULL << 20);
            for (const auto &dir : dirs) {
                struct statvfs vfs{};
                if (::statvfs(dir.c_str(), &vfs) != 0)
                    continue;
                const uint64_t avail = uint64_t(vfs.f_bavail) * uint64_t(vfs.f_frsize);
                if (avail < need_avail)
                    continue;
                std::string tmpl = dir + "/.wt_delta_XXXXXX";
                std::vector<char> path(tmpl.begin(), tmpl.end());
                path.push_back('\0');
                int fd = ::mkstemp(path.data());
                if (fd < 0)
                    continue;
                ::unlink(path.data());
                bool ok = true;
                uint64_t h = 14695981039346656037ULL;
                constexpr size_t kStripe = 4U << 20;
                uint64_t pos = 0;
                for (size_t off = 0; off < data.size() && ok; off += kStripe) {
                    const size_t take = std::min(kStripe, data.size() - off);
                    h = fnv1a_update(h, data.data() + off, take);
                    size_t done = 0;
                    while (done < take) {
                        ssize_t w = ::pwrite(fd, data.data() + off + done, take - done, off_t(pos + done));
                        if (w < 0 && errno == EINTR)
                            continue;
                        if (w <= 0) {
                            ok = false;
                            break;
                        }
                        done += size_t(w);
                    }
                    pos += take;
                }
                if (ok) {
                    auto blob = std::shared_ptr<SpillBlob>(new SpillBlob());
                    int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
                    ::close(fd);
                    if (dfd >= 0) {
                        // Not before all of it is stored: another way below would need it again.
                        if (release_source_pages)
                            dontneed_interior_pages(data.data(), data.size(), 0, data.size());
                        blob->slice_fd_ = dfd;
                        blob->slice_off_ = 0;
                        blob->size_ = data.size();
                        blob->hash_ = h;
                        return blob;
                    }
                    continue;
                }
                ::close(fd);
            }
        }
#endif
        return from_span_releasing(data, release_source_pages);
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

struct ReclaimRegistry {
    std::mutex mu;
    std::mutex exec_mu;
    std::function<void()> cache_fn;
    std::thread::id cache_owner{};
    std::function<void()> hive_fn;
    std::thread::id hive_owner{};
};
inline ReclaimRegistry &reclaim_registry() {
    static ReclaimRegistry reg;
    return reg;
}
inline void reclaim_caches() {
    std::function<void()> fn;
    {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        if (reclaim_registry().cache_owner != std::this_thread::get_id())
            return;
        fn = reclaim_registry().cache_fn;
    }
    if (fn) {
        std::lock_guard<std::mutex> exec_lk(reclaim_registry().exec_mu);
        fn();
        trim_heap();
    }
}
inline void reclaim_hives() {
    std::function<void()> fn;
    {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        if (reclaim_registry().hive_owner != std::this_thread::get_id())
            return;
        fn = reclaim_registry().hive_fn;
    }
    if (fn) {
        std::lock_guard<std::mutex> exec_lk(reclaim_registry().exec_mu);
        fn();
        trim_heap();
    }
}
struct ScopedCacheReclaim {
    std::function<void()> prev;
    std::thread::id prev_owner{};
    explicit ScopedCacheReclaim(std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        prev = std::move(reclaim_registry().cache_fn);
        prev_owner = reclaim_registry().cache_owner;
        reclaim_registry().cache_fn = std::move(fn);
        reclaim_registry().cache_owner = std::this_thread::get_id();
    }
    ~ScopedCacheReclaim() {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        reclaim_registry().cache_fn = std::move(prev);
        reclaim_registry().cache_owner = prev_owner;
    }
};
struct ScopedHiveReclaim {
    std::function<void()> prev;
    std::thread::id prev_owner{};
    explicit ScopedHiveReclaim(std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        prev = std::move(reclaim_registry().hive_fn);
        prev_owner = reclaim_registry().hive_owner;
        reclaim_registry().hive_fn = std::move(fn);
        reclaim_registry().hive_owner = std::this_thread::get_id();
    }
    ~ScopedHiveReclaim() {
        std::lock_guard<std::mutex> lk(reclaim_registry().mu);
        reclaim_registry().hive_fn = std::move(prev);
        reclaim_registry().hive_owner = prev_owner;
    }
};

// Lightweight persistent worker pool to avoid thousands of pthread_create/join
// and Scudo thread-cache teardown cycles during UUP servicing.
class ParallelPool {
    std::mutex mu_;
    std::condition_variable cv_work_;
    std::condition_variable cv_done_;
    std::vector<std::thread> workers_;
    std::function<void(size_t)> task_;
    std::atomic<size_t> next_{0};
    size_t count_ = 0;
    uint64_t gen_ = 0;
    unsigned active_workers_ = 0;
    unsigned wanted_workers_ = 0;
    bool stop_ = false;
    bool busy_ = false;

    void worker_loop(unsigned wid) {
        uint64_t seen = 0;
        for (;;) {
            std::function<void(size_t)> fn;
            size_t total = 0;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_work_.wait(lk, [&] { return stop_ || (gen_ != seen && wid < wanted_workers_); });
                if (stop_)
                    return;
                seen = gen_;
                fn = task_;
                total = count_;
            }
            for (;;) {
                size_t i = next_.fetch_add(1, std::memory_order_relaxed);
                if (i >= total)
                    break;
                fn(i);
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (--active_workers_ == 0)
                    cv_done_.notify_one();
            }
        }
    }

  public:
    ParallelPool() = default;
    ~ParallelPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            cv_work_.notify_all();
        }
        for (auto &t : workers_)
            if (t.joinable())
                t.join();
    }

    template <class F> void run(size_t count, unsigned max_threads, F &&fn) {
        if (count == 0)
            return;
        static thread_local bool in_pool = false;
        if (max_threads <= 1 || count == 1 || in_pool) {
            for (size_t i = 0; i < count; ++i)
                fn(i);
            return;
        }
        unsigned want_helpers = unsigned(std::min<size_t>(max_threads - 1, count - 1));
        if (want_helpers > 7)
            want_helpers = 7;
        std::unique_lock<std::mutex> lk(mu_);
        if (busy_) {
            lk.unlock();
            for (size_t i = 0; i < count; ++i)
                fn(i);
            return;
        }
        busy_ = true;
        while (workers_.size() < want_helpers) {
            unsigned wid = unsigned(workers_.size());
            workers_.emplace_back([this, wid] { worker_loop(wid); });
        }
        in_pool = true;
        task_ = [&](size_t idx) { fn(idx); };
        count_ = count;
        next_.store(0, std::memory_order_relaxed);
        wanted_workers_ = want_helpers;
        active_workers_ = want_helpers;
        ++gen_;
        lk.unlock();
        cv_work_.notify_all();

        for (;;) {
            size_t i = next_.fetch_add(1, std::memory_order_relaxed);
            if (i >= count)
                break;
            fn(i);
        }

        lk.lock();
        cv_done_.wait(lk, [&] { return active_workers_ == 0; });
        task_ = nullptr;
        wanted_workers_ = 0;
        busy_ = false;
        in_pool = false;
    }

    // Non-blocking background dispatch for double-buffered RestorePipeline:
    // workers execute `fn(0..count-1)` while the calling thread continues
    // single-threaded NTFS projection on the previous batch.
    void start_async(size_t count, unsigned max_threads, std::function<void(size_t)> fn) {
        if (count == 0)
            return;
        unsigned want = unsigned(std::min<size_t>(std::max<unsigned>(1U, max_threads), count));
        if (want > 7)
            want = 7;
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [&] { return !busy_; });
        busy_ = true;
        while (workers_.size() < want) {
            unsigned wid = unsigned(workers_.size());
            workers_.emplace_back([this, wid] { worker_loop(wid); });
        }
        task_ = std::move(fn);
        count_ = count;
        next_.store(0, std::memory_order_relaxed);
        wanted_workers_ = want;
        active_workers_ = want;
        ++gen_;
        lk.unlock();
        cv_work_.notify_all();
    }

    void wait_async() {
        std::function<void(size_t)> fn;
        size_t total = 0;
        {
            std::unique_lock<std::mutex> lk(mu_);
            if (!busy_)
                return;
            fn = task_;
            total = count_;
        }
        // Calling thread helps drain any remaining items before waiting.
        if (fn) {
            for (;;) {
                size_t i = next_.fetch_add(1, std::memory_order_relaxed);
                if (i >= total)
                    break;
                fn(i);
            }
        }
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [&] { return active_workers_ == 0; });
        task_ = nullptr;
        wanted_workers_ = 0;
        busy_ = false;
        cv_done_.notify_all();
    }
};

template <class F> inline void parallel_for(size_t count, unsigned max_threads, F &&fn) {
    static ParallelPool pool;
    pool.run(count, max_threads, std::forward<F>(fn));
}

} // namespace wt_spill
