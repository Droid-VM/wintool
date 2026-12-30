#include "delta_bits.hpp"
#include "delta_pe.hpp"
#include "reversal.hpp"
#include "crc32.hpp"
#include "spill_store.hpp"
#include "mem_budget.hpp"
#include <wimlib.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <unistd.h>

namespace psfx {
namespace {
thread_local unsigned t_outer_parallel_depth = 0;
std::atomic<unsigned> g_delta_max_threads_override{0};
unsigned choose_delta_workers(size_t items, size_t per_worker_mib) noexcept {
    if (items <= 1 || t_outer_parallel_depth > 0)
        return 1;
    const unsigned ov = g_delta_max_threads_override.load(std::memory_order_relaxed);
    if (ov == 1)
        return 1;
    const unsigned cap = (ov > 0 && ov < 3U) ? ov : 3U;
    return wt_mem::delta_worker_threads(items, per_worker_mib, wt_mem::mem_available_mib(),
                                        wt_spill::current_rss_mib(), std::thread::hardware_concurrency(), cap);
}
using namespace detail;
View take(View &v, size_t n) {
    need(n <= v.size(), "truncated delta");
    auto head = v.first(n);
    v = v.subspan(n);
    return head;
}
uint64_t le(View v) {
    uint64_t result = 0;
    for (size_t i = 0; i < v.size(); ++i)
        result |= uint64_t(v[i]) << (8 * i);
    return result;
}
void verify(View b, View digest, const char *message) {
    // SHA-1 (CALG_SHA1 0x8004) only in a bare PA30 (MumX fix-up deltas), MD5
    // (CALG_MD5 0x8003) only in a .NET Framework update's, whose files are
    // checked against their SHA-256 as well.
    const auto *kind = digest.size() == 16 ? EVP_md5() : digest.size() == 20 ? EVP_sha1() : EVP_sha256();
    std::array<uint8_t, 32> h;
    unsigned len = 0;
    need(EVP_Digest(b.data(), b.size(), h.data(), &len, kind, nullptr) == 1 &&
             len == digest.size() && std::ranges::equal(std::span(h).first(len), digest),
         message);
}
class LzmsCmdStream {
    View p_;
    uint64_t total_ = 0;
    uint64_t produced_ = 0;
    uint64_t chunk_ = 0;
    std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> dec_{
        nullptr, wimlib_free_decompressor};
    Bytes buf_;
    size_t pos_ = 0;
    size_t len_ = 0;

    void refill() {
        need(produced_ < total_, "truncated LZMS command stream");
        auto count = std::min<uint64_t>(chunk_, total_ - produced_);
        auto n = le(take(p_, 4));
        need(n && n <= count, "invalid LZMS chunk");
        auto src = take(p_, n);
        if (buf_.size() < count)
            buf_.resize(count);
        if (n == count)
            std::memcpy(buf_.data(), src.data(), n);
        else
            need(!wimlib_decompress(src.data(), n, buf_.data(), count, dec_.get()), "corrupt LZMS chunk");
        produced_ += count;
        pos_ = 0;
        len_ = size_t(count);
    }

  public:
    explicit LzmsCmdStream(View p) : p_(p) {
        auto h = take(p_, 24);
        need(le(h.first(4)) == 0xc0e5510a && le(h.subspan(4, 2)) == 24 && h[7] == 5 && le(h.last(4)) == 0,
             "unsupported LZMS framing");
        need(uint8_t(ieee_crc32(h.data() + 7, 17, ieee_crc32(h.data(), 6))) == h[6],
             "LZMS header CRC mismatch");
        total_ = le(h.subspan(8, 8));
        chunk_ = le(h.subspan(16, 4));
        need(total_ <= max_file && chunk_ && chunk_ <= (64U << 20), "invalid LZMS size");
        wimlib_decompressor *raw = nullptr;
        need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk_, &raw), "create LZMS decoder");
        dec_.reset(raw);
    }
    void read_exact(uint8_t *dst, size_t n) {
        while (n) {
            if (pos_ == len_)
                refill();
            size_t avail = len_ - pos_;
            size_t take_n = std::min(n, avail);
            std::memcpy(dst, buf_.data() + pos_, take_n);
            dst += take_n;
            pos_ += take_n;
            n -= take_n;
        }
    }
    void finish() {
        need(produced_ == total_ && pos_ == len_ && p_.empty(), "trailing LZMS data");
    }
};
Bytes unpack_lzms(View p) {
    auto h = take(p, 24);
    need(le(h.first(4)) == 0xc0e5510a && le(h.subspan(4, 2)) == 24 && h[7] == 5 && le(h.last(4)) == 0,
         "unsupported LZMS framing");
    need(uint8_t(ieee_crc32(h.data() + 7, 17, ieee_crc32(h.data(), 6))) == h[6],
         "LZMS header CRC mismatch");
    auto total = le(h.subspan(8, 8)), chunk = le(h.subspan(16, 4));
    need(total <= max_file && chunk && chunk <= (64U << 20), "invalid LZMS size");
    struct ChunkDesc {
        View src;
        size_t out_off;
        size_t count;
    };
    std::vector<ChunkDesc> chunks;
    for (size_t pos = 0; pos < total;) {
        auto count = size_t(std::min<uint64_t>(chunk, total - pos));
        auto n = le(take(p, 4));
        need(n && n <= count, "invalid LZMS chunk");
        auto src = take(p, size_t(n));
        chunks.push_back({src, pos, count});
        pos += count;
    }
    need(p.empty(), "trailing LZMS data");
    Bytes out(total);
    const size_t chunk_mib = size_t((chunk + (1U << 20) - 1) >> 20);
    const size_t per_worker_mib = std::max<size_t>(4, chunk_mib / 2 + 12);
    const unsigned workers =
        (chunks.size() >= 2 && total >= (2U << 20)) ? choose_delta_workers(chunks.size(), per_worker_mib) : 1;
    if (workers <= 1) {
        wimlib_decompressor *raw = nullptr;
        need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk, &raw), "create LZMS decoder");
        std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> dec(
            raw, wimlib_free_decompressor);
        for (const auto &c : chunks) {
            if (c.src.size() == c.count)
                std::memcpy(out.data() + c.out_off, c.src.data(), c.count);
            else
                need(!wimlib_decompress(c.src.data(), c.src.size(), out.data() + c.out_off, c.count, raw),
                     "corrupt LZMS chunk");
        }
        return out;
    }
    using DecPtr = std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)>;
    std::vector<DecPtr> decs;
    decs.reserve(workers);
    for (unsigned w = 0; w < workers; ++w) {
        wimlib_decompressor *raw = nullptr;
        need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk, &raw), "create LZMS decoder");
        decs.emplace_back(raw, wimlib_free_decompressor);
    }
    std::mutex err_mu;
    std::exception_ptr first_err;
    for (size_t base = 0; base < chunks.size(); base += workers) {
        const size_t wave_n = std::min<size_t>(workers, chunks.size() - base);
        wt_spill::parallel_for(wave_n, workers, [&](size_t wi) {
            try {
                const auto &c = chunks[base + wi];
                if (c.src.size() == c.count)
                    std::memcpy(out.data() + c.out_off, c.src.data(), c.count);
                else
                    need(!wimlib_decompress(c.src.data(), c.src.size(), out.data() + c.out_off, c.count,
                                            decs[wi].get()),
                         "corrupt LZMS chunk");
            } catch (...) {
                std::lock_guard<std::mutex> lk(err_mu);
                if (!first_err)
                    first_err = std::current_exception();
            }
        });
        if (first_err)
            std::rethrow_exception(first_err);
    }
    return out;
}
template <typename SrcByte>
Bytes bspatch_stream(SrcByte &&src_byte, size_t src_size, View patch, size_t size) {
    LzmsCmdStream cmds(patch);
    Bytes out(size);
    size_t dest = 0;
    int64_t origin = 0;
    uint8_t hdr[24];
    std::vector<uint8_t> diff_buf(65536);
    while (dest < size) {
        cmds.read_exact(hdr, 24);
        auto add = le(View(hdr, 8)), copy = le(View(hdr + 8, 8)), seek = le(View(hdr + 16, 8));
        need(add <= size - dest && copy <= size - dest - add, "bsdiff command exceeds target");
        for (uint64_t rem = add; rem;) {
            size_t step = size_t(std::min<uint64_t>(rem, diff_buf.size()));
            cmds.read_exact(diff_buf.data(), step);
            for (size_t i = 0; i < step; ++i) {
                uint8_t base = origin >= 0 && uint64_t(origin) < src_size ? src_byte(size_t(origin)) : 0;
                out[dest++] = uint8_t(diff_buf[i] + base);
                need(origin != INT64_MAX, "bsdiff source overflow");
                ++origin;
            }
            rem -= step;
        }
        if (copy) {
            cmds.read_exact(out.data() + dest, size_t(copy));
            dest += size_t(copy);
        }
        int64_t distance = int64_t(seek & INT64_MAX);
        need(!__builtin_add_overflow(origin, seek >> 63 ? -distance : distance, &origin),
             "bsdiff seek overflow");
    }
    cmds.finish();
    return out;
}
Bytes decode(View source, View delta, bool baseless, bool envelope,
             const BasisResolver *resolver = nullptr, Bytes *reversal = nullptr,
             Bytes *owned_delta = nullptr,
             std::array<uint8_t, 32> *verified_target_sha = nullptr,
             std::array<uint8_t, 32> *verified_basis_sha = nullptr) {
    need(source.size() <= max_file && delta.size() <= max_file, "delta exceeds resource limit");
    const View whole = delta; // for WINTOOL_PA31_INPUTS
    auto prefix = take(delta, 12);
    const bool pa31 = !std::memcmp(prefix.data(), "PA31", 4);
    const bool pa30 = !std::memcmp(prefix.data(), "PA30", 4);
    need(pa31 || pa30, "unsupported delta signature");
    Bits outer(delta);
    std::optional<Bits> extended;
    if (pa31)
        extended.emplace(outer.buffer());
    auto &header = pa31 ? *extended : outer;
    auto types = header.number(), type = header.number(), flags = header.number(),
         size = header.number();
    // FileType 1 uses the original bytes; PE deltas instead reference a
    // transformed image. Never apply a raw diff to an untransformed PE.
    constexpr uint64_t bsdiff_flag = 0x02000000, e8_flag = 1;
    auto raw_flags = flags & ~(bsdiff_flag | e8_flag);
    // A bare PA30 with no flags at all (the fix-up delta of a MumX .mum:
    // IsolatedUserMode-merged 10253) may also omit its target hash; its
    // caller checks the result against its own SHA-256.
    const bool bare = !pa31 && envelope && type == 1 && flags == 0;
    // The deltas between the files of a .NET Framework update's cabinet: plain
    // ones, and i386 (2) and AMD64 (8) images with the older CLR transforms.
    // They have the transforms of PA31's types 16 and 32 otherwise.
    const bool older_pe = !pa31 && envelope && !baseless &&
                          ((type == 2 && raw_flags == 0x6e1fe) || (type == 8 && raw_flags == 0x6e63e));
    // Pre-24H2 PA30 SSU and LCU PSF forward deltas (e.g. 22000/22621/22631 ARM64)
    // use the same CLI4 PE preprocessing profiles as PA31 types 16/32/64/128
    // without PA31's 0x18000000 bits.
    const bool pa30_cli4_pe =
        !pa31 && !baseless &&
        ((type == 16 && (raw_flags == 0x006621fe || raw_flags == 0x086621fe)) ||
         (type == 32 && (raw_flags == 0x0066263e || raw_flags == 0x0866263e)) ||
         (type == 64 && (raw_flags == 0x007e203e || raw_flags == 0x087e203e)) ||
         (type == 128 && (raw_flags == 0x01e6203e || raw_flags == 0x09e6203e)));
    const bool older_raw = !pa31 && type == 1 && raw_flags == 0x60000;
    const bool framework = older_pe || pa30_cli4_pe || older_raw;
    const bool raw =
        bare || older_raw || (type == 1 && raw_flags == (pa31 ? 0x18060000ULL : 0x08060000ULL));
    const bool resource_pe =
        older_pe || pa30_cli4_pe || (pa31 && !baseless &&
        ((type == 16 && raw_flags == 0x186621fe) || (type == 32 && raw_flags == 0x1866263e) ||
         (type == 64 && raw_flags == 0x187e203e) || (type == 128 && raw_flags == 0x19e6203e)));
    if ((types & 0x100) || !(raw || resource_pe)) {
        char detail[96];
        snprintf(detail, sizeof detail, " (types 0x%llx, file type %llu, flags 0x%llx)", (unsigned long long)types,
                 (unsigned long long)type, (unsigned long long)flags);
        throw std::runtime_error(std::string("unsupported delta codec or preprocessing profile") + detail);
    }
    const auto algorithm = header.number();
    if (size > max_file || !(algorithm == 0x800c || (framework && algorithm == 0x8003) ||
                             (bare && (algorithm == 0 || algorithm == 0x8004))))
        throw std::runtime_error("unsupported delta size or hash algorithm (size " + std::to_string(size) +
                                 ", algorithm 0x" + [&] {
                                     char t[24];
                                     snprintf(t, sizeof t, "%llx", (unsigned long long)algorithm);
                                     return std::string(t);
                                 }() + ")");
    auto target_hash = header.buffer();
    need(algorithm == 0x8004   ? target_hash.size() == 20
         : algorithm == 0x8003 ? target_hash.size() == 16
         : algorithm == 0   ? target_hash.empty()
                             : target_hash.size() == 32,
         "missing target hash");
    Bytes resolved;
    Bytes source_hash_copy;
    if (pa31) {
        need(header.number() == 0x88 && header.number() == 1 && header.number() <= 1,
             "unsupported PA31 header version");
        auto source_hash = header.buffer();
        header.finish();
        if (baseless)
            need(source_hash.empty() && source.empty(), "delta requires a basis");
        else {
            need(source_hash.size() == 32, "missing PA31 basis SHA-256");
            if (size > (32U << 20)) {
                wt_spill::reclaim_caches();
                if (wt_spill::current_rss_mib() + (size >> 20) + 64 >= 460)
                    wt_spill::reclaim_hives();
            }
            source_hash_copy.assign(source_hash.begin(), source_hash.end());
            if (resolver) {
                resolved = (*resolver)(source_hash);
                need(resolved.size() <= max_file, "basis exceeds resource limit");
                source = resolved;
            }
            verify(source, source_hash, "PA31 basis SHA-256 mismatch");
        }
    } else if (!baseless) {
        if (resolver) {
            if (size > (32U << 20)) {
                wt_spill::reclaim_caches();
                if (wt_spill::current_rss_mib() + (size >> 20) + 64 >= 460)
                    wt_spill::reclaim_hives();
            }
            resolved = (*resolver)({});
            need(resolved.size() <= max_file, "basis exceeds resource limit");
            source = resolved;
        }
        if (reversal || verified_basis_sha) {
            std::array<uint8_t, 32> bh{};
            unsigned len = 0;
            need(EVP_Digest(source.data(), source.size(), bh.data(), &len, EVP_sha256(), nullptr) == 1 &&
                     len == 32,
                 "cannot hash PA30 basis");
            source_hash_copy.assign(bh.begin(), bh.end());
        }
    }
    const View basis = source;
    auto instructions = outer.buffer();
    auto patch = outer.buffer();
    outer.finish();
    // Copy target_hash before potentially freeing owned_delta on the large-file path.
    const Bytes target_hash_copy(target_hash.begin(), target_hash.end());
    const bool large_file =
        !source.empty() && (source.size() > (16U << 20) || size > (16U << 20));
    // WINTOOL_PA31_INPUTS (below) for a large file: its basis and delta do not
    // outlive the patching, so they are written first and removed again when the
    // target is right.
    std::vector<std::string> large_inputs;
    if (const char *inputs = getenv("WINTOOL_PA31_INPUTS"); pa31 && large_file && inputs && *inputs) {
        char name[17];
        for (int i = 0; i < 8; ++i)
            snprintf(name + 2 * i, 3, "%02x", target_hash_copy[i]);
        for (auto [suffix, bytes] : {std::pair{".basis", basis}, std::pair{".delta", whole}}) {
            auto path = std::string(inputs) + "/" + name + suffix;
            if (FILE *out = fopen(path.c_str(), "wbx")) {
                fwrite(bytes.data(), 1, bytes.size(), out);
                fclose(out);
                large_inputs.push_back(path);
            }
        }
    }
    const bool reread_basis_for_reversal =
        pa31 && large_file && reversal && resolver && !source_hash_copy.empty() && size > (48U << 20);
    std::shared_ptr<const wt_spill::SpillBlob> basis_spill;
    // Only pre-spill basis before PE preprocessing (which mutates `resolved`
    // in place). For giant files (>48 MiB, e.g. Defender mpasbase.vdm 127 MiB)
    // re-read the unmodified basis after freeing `pe` & `delta` instead of holding
    // a duplicate 56+ MiB incompressible copy in RAM during patching.
    if (!raw && large_file && reversal && !reread_basis_for_reversal) {
        basis_spill = std::make_shared<wt_spill::SpillBlob>(basis, "wt-basis");
    }
    std::optional<PreparedPE> pe;
    if (raw)
        need(instructions.empty(), "unexpected preprocessing for raw delta");
    else {
        try {
            if (large_file && !resolved.empty())
                pe = prepare_pe_inplace(std::move(resolved), instructions, type, flags, size);
            else
                pe = prepare_pe(source, instructions, type, flags, size);
        } catch (const std::runtime_error &) {
            // WINTOOL_PA31_INPUTS (below) also keeps a target whose PE
            // preprocessing is rejected, for the native ApplyDeltaB reference.
            if (const char *inputs = getenv("WINTOOL_PA31_INPUTS"); pa31 && inputs && *inputs) {
                char name[17];
                for (int i = 0; i < 8; ++i)
                    snprintf(name + 2 * i, 3, "%02x", target_hash_copy[i]);
                Bytes basis_dump = basis_spill ? basis_spill->read_all() : Bytes(basis.begin(), basis.end());
                for (auto [suffix, bytes] : {std::pair{".basis", View(basis_dump)}, std::pair{".delta", whole}})
                    if (FILE *out = fopen((std::string(inputs) + "/" + name + suffix).c_str(), "wbx")) {
                        fwrite(bytes.data(), 1, bytes.size(), out);
                        fclose(out);
                    }
            }
            throw;
        }
        source = pe->bytes;
    }
    Bytes result;
    // Only spill source to compressed SpillFile/SpillBlob if keeping both source
    // and target resident would push RSS near the 512 MiB cap; first reclaim WIM
    // chunk caches and live hives so we stay on the fast flat-memory path.
    bool spill_src = false;
    if (large_file && (size > (32U << 20) || wt_spill::current_rss_mib() + (size >> 20) + 64 >= 475)) {
        wt_spill::reclaim_caches();
        if (wt_spill::current_rss_mib() + (size >> 20) + 48 >= 475)
            wt_spill::reclaim_hives();
        // Spill transformed/raw source to an unlinked temp file (0 process RSS, or LZ4 SpillBlob
        // fallback) whenever keeping source + delta + target in RAM would approach 512 MiB —
        // including >48 MiB files using reread_basis_for_reversal (e.g. Defender mpasbase.vdm).
        spill_src = size > (48U << 20) && (!raw || reread_basis_for_reversal || !reversal) &&
                    (wt_spill::current_rss_mib() + (size >> 20) + 32 >= 475);
    }
    if (spill_src) {
        if (const char *p = getenv("WINTOOL_PROFILE"); p && *p)
            fprintf(stderr, "[prof] delta_spill_src src=%zuMiB dst=%zuMiB rss=%zuMiB\n",
                    source.size() >> 20, size >> 20, wt_spill::current_rss_mib());
        // Spill source to an unlinked temp fd (0 RAM even for incompressible .vdm files)
        // while releasing consumed interior pages, then free flat buffers before allocating `result`.
        const size_t src_size = source.size();
        const bool owned_source = pe.has_value() || (!resolved.empty() && source.data() == resolved.data());
        auto src_blob = wt_spill::SpillBlob::from_temp_or_mem(source, owned_source);
        if (pe) {
            pe->bytes.clear();
            pe->bytes.shrink_to_fit();
        }
        resolved.clear();
        resolved.shrink_to_fit();
        wt_spill::trim_heap_deep();
        auto pread_src = [&](size_t base, uint8_t *dst, size_t want) {
            src_blob->pread_exact(base, dst, want);
        };
        if (!(flags & bsdiff_flag)) {
            result = pseudo_lzx_paged(*src_blob, src_size, patch, size, pe ? &pe->target_to_source : nullptr);
        } else {
            constexpr size_t kPageShift = 16; // 64 KiB pages (16 slots = 1 MiB)
            constexpr size_t kPageSize = size_t(1) << kPageShift;
            constexpr size_t kSlots = 16;
            std::array<std::vector<uint8_t>, kSlots> pages;
            std::array<uint64_t, kSlots> page_ids;
            std::array<uint64_t, kSlots> ticks{};
            page_ids.fill(UINT64_MAX);
            uint64_t clk = 0;
            auto src_byte = [&](size_t off) -> uint8_t {
                uint64_t pid = off >> kPageShift;
                size_t hit = kSlots;
                for (size_t s = 0; s < kSlots; ++s) {
                    if (page_ids[s] == pid) {
                        hit = s;
                        break;
                    }
                }
                if (hit == kSlots) {
                    size_t victim = 0;
                    for (size_t s = 1; s < kSlots; ++s)
                        if (ticks[s] < ticks[victim])
                            victim = s;
                    hit = victim;
                    if (pages[hit].size() != kPageSize)
                        pages[hit].resize(kPageSize);
                    size_t base = size_t(pid << kPageShift);
                    size_t want = std::min(kPageSize, src_size - base);
                    pread_src(base, pages[hit].data(), want);
                    page_ids[hit] = pid;
                }
                ticks[hit] = ++clk;
                return pages[hit][off & (kPageSize - 1)];
            };
            result = bspatch_stream(src_byte, src_size, patch, size);
        }
        pe.reset();
        src_blob.reset();
        if (owned_delta) {
            owned_delta->clear();
            owned_delta->shrink_to_fit();
        }
        wt_spill::trim_heap_deep();
    } else {
        if (!(flags & bsdiff_flag))
            result = pseudo_lzx(source, patch, size, pe ? &pe->target_to_source : nullptr);
        else if (source.empty())
            result = unpack_lzms(patch);
        else
            result = bspatch_stream([&](size_t off) { return source[off]; }, source.size(), patch, size);
        pe.reset();
        if (large_file) {
            if (!raw) {
                resolved.clear();
                resolved.shrink_to_fit();
            }
            if (owned_delta) {
                owned_delta->clear();
                owned_delta->shrink_to_fit();
            }
            wt_spill::trim_heap();
        }
    }
    need(result.size() == size, "PA31 target size mismatch");
    if (flags & e8_flag) {
        // Undo absolute E8 CALL targets after decompressing the entire file.
        for (size_t pos = 0; pos + 5 <= size;) {
            if (result[pos] != 0xe8) {
                ++pos;
                continue;
            }
            auto field = std::span(result).subspan(pos + 1, 4);
            int32_t v = std::bit_cast<int32_t>(uint32_t(le(field)));
            if (int64_t(v) >= -int64_t(pos) && int64_t(v) < int64_t(size)) {
                uint32_t rel = v < 0 ? uint32_t(v) + uint32_t(size) : uint32_t(v) - uint32_t(pos);
                for (unsigned j = 0; j < 4; ++j)
                    field[j] = uint8_t(rel >> (j * 8));
            }
            pos += 5;
        }
    }
    // Diagnostics: WINTOOL_PA31_INPUTS=DIR keeps the inputs of a failed target as
    // DIR/<target SHA-256 prefix>.basis and .delta, for a native ApplyDeltaB run on
    // Windows that serves as the reference output. Nothing else reads them.
    if (const char *inputs = getenv("WINTOOL_PA31_INPUTS"); pa31 && inputs && *inputs && !large_file) {
        try {
            verify(result, target_hash_copy, "PA31 target SHA-256 mismatch");
        } catch (const std::runtime_error &) {
            char name[17];
            for (int i = 0; i < 8; ++i)
                snprintf(name + 2 * i, 3, "%02x", target_hash_copy[i]);
            for (auto [suffix, bytes] : {std::pair{".basis", basis}, std::pair{".delta", whole}})
                if (FILE *out = fopen((std::string(inputs) + "/" + name + suffix).c_str(), "wbx")) {
                    fwrite(bytes.data(), 1, bytes.size(), out);
                    fclose(out);
                }
        }
    }
    // Diagnostics: WINTOOL_PA31_DUMP=PATH keeps the reconstructed bytes of a
    // failed target for comparison with the reference file. Nothing else reads it.
    if (const char *dump = getenv("WINTOOL_PA31_DUMP"); dump && *dump) {
        try {
            verify(result, target_hash_copy, "PA31 target SHA-256 mismatch");
        } catch (const std::runtime_error &) {
            if (FILE *out = fopen(dump, "wbx")) {
                fwrite(result.data(), 1, result.size(), out);
                fclose(out);
            }
            throw;
        }
    }
    if (!target_hash_copy.empty()) {
        verify(result, target_hash_copy, "PA31 target SHA-256 mismatch");
    }
    std::array<uint8_t, 32> computed_target_sha{};
    bool have_target_sha = false;
    if (target_hash_copy.size() == 32) {
        std::copy_n(target_hash_copy.begin(), 32, computed_target_sha.begin());
        have_target_sha = true;
    } else if (verified_target_sha || reversal) {
        unsigned len = 0;
        need(EVP_Digest(result.data(), result.size(), computed_target_sha.data(), &len, EVP_sha256(), nullptr) == 1 &&
                 len == 32,
             "cannot hash delta target");
        have_target_sha = true;
    }
    if (verified_target_sha && have_target_sha)
        *verified_target_sha = computed_target_sha;
    if (verified_basis_sha && source_hash_copy.size() == 32)
        std::copy_n(source_hash_copy.begin(), 32, verified_basis_sha->begin());
    for (const auto &path : large_inputs)
        remove(path.c_str());
    if (reversal) {
        const uint64_t rev_flags = pa31 ? flags : (flags | 0x18000000ULL);
        View known_inst = have_target_sha ? View(computed_target_sha) : View{};
        View known_base = source_hash_copy.size() == 32 ? View(source_hash_copy) : View{};
        if (reread_basis_for_reversal) {
            Bytes fresh_basis = (*resolver)(source_hash_copy);
            need(fresh_basis.size() <= max_file, "basis exceeds resource limit");
            if (wt_spill::current_rss_mib() + 64 >= 475) {
                auto fresh_blob = wt_spill::SpillBlob::from_temp_or_mem(fresh_basis, true);
                fresh_basis.clear();
                fresh_basis.shrink_to_fit();
                wt_spill::trim_heap_deep();
                *reversal = make_reverse_blob(result, *fresh_blob, types, type, rev_flags, known_inst, known_base);
            } else {
                *reversal = make_reverse(result, fresh_basis, types, type, rev_flags, known_inst, known_base);
            }
        } else if (basis_spill)
            *reversal = make_reverse_blob(result, *basis_spill, types, type, rev_flags, known_inst, known_base);
        else
            *reversal = make_reverse(result, basis, types, type, rev_flags, known_inst, known_base);
    }
    return result;
}
View checked_patch(View delta) {
    need(delta.size() <= max_file, "delta exceeds resource limit");
    auto crc = le(take(delta, 4));
    need(crc == ieee_crc32(delta.data(), delta.size()), "PSFX delta CRC mismatch");
    return delta;
}
} // namespace
std::vector<uint8_t> apply_delta(View source, View delta, bool baseless,
                                 std::array<uint8_t, 32> *verified_target_sha) {
    return decode(source, checked_patch(delta), baseless, false, nullptr, nullptr, nullptr, verified_target_sha);
}
std::optional<std::array<uint8_t, 32>> pa31_basis_hash(View delta) {
    try {
        if (delta.size() < 20 || delta.size() > max_file)
            return std::nullopt;
        View p = delta.subspan(4);
        if (p.size() < 13 || std::memcmp(p.data(), "PA31", 4) != 0)
            return std::nullopt;
        Bits outer(p.subspan(12));
        Bits header(outer.buffer());
        (void)header.number(); // types
        (void)header.number(); // type
        (void)header.number(); // flags
        (void)header.number(); // size
        (void)header.number(); // algorithm
        (void)header.buffer(); // target_hash
        if (header.number() != 0x88 || header.number() != 1 || header.number() > 1)
            return std::nullopt;
        auto src = header.buffer();
        if (src.size() != 32)
            return std::nullopt;
        std::array<uint8_t, 32> out{};
        std::copy_n(src.begin(), 32, out.begin());
        return out;
    } catch (...) {
        return std::nullopt;
    }
}
bool is_pa30_psfx(View delta) {
    return delta.size() >= 16 && delta.size() <= max_file && std::memcmp(delta.data() + 4, "PA30", 4) == 0;
}
std::shared_ptr<const wt_spill::SpillBlob> apply_baseless_delta_to_blob(const wt_spill::SpillBlob &delta_blob) {
    need(delta_blob.size() >= 16 && delta_blob.size() <= max_file, "delta exceeds resource limit");
    uint8_t crc_bytes[4];
    delta_blob.pread_exact(0, crc_bytes, 4);
    const uint32_t expected_crc = uint32_t(le(View(crc_bytes, 4)));
    uint32_t crc = 0;
    {
        std::vector<uint8_t> buf(262144);
        for (size_t off = 4; off < delta_blob.size();) {
            size_t step = std::min(buf.size(), delta_blob.size() - off);
            delta_blob.pread_exact(off, buf.data(), step);
            crc = ieee_crc32(buf.data(), step, crc);
            off += step;
        }
    }
    need(crc == expected_crc, "PSFX delta CRC mismatch");
    // Read header window (CRC already checked; PA30/PA31 prefix starts at offset 4).
    const size_t head_len = std::min<size_t>(delta_blob.size() - 4, 4096);
    Bytes head(head_len);
    delta_blob.pread_exact(4, head.data(), head_len);
    if (head.size() >= 13 && !std::memcmp(head.data(), "PA30", 4)) {
        auto full = apply_delta({}, delta_blob.read_all(), true);
        return std::make_shared<wt_spill::SpillBlob>(full, "wt-n-out");
    }
    need(head.size() >= 13 && !std::memcmp(head.data(), "PA31", 4), "unsupported delta signature");
    const size_t outer_total_bytes = delta_blob.size() - 16;
    const uint64_t outer_end = uint64_t(outer_total_bytes) * 8ULL - (head[12] & 7U);
    uint64_t pos = 3;
    auto read_bits = [&](unsigned n) -> uint64_t {
        need(n <= outer_end - pos && (pos + n + 7) / 8 <= head.size() - 12, "truncated PA31 header");
        uint64_t r = 0;
        for (unsigned i = 0; i < n; ++i, ++pos)
            r |= uint64_t((head[12 + pos / 8] >> (pos % 8)) & 1) << i;
        return r;
    };
    auto read_number = [&]() -> uint64_t {
        unsigned n = 1;
        while (!read_bits(1))
            need(++n <= 16, "oversized PA31 number");
        return read_bits(n * 4);
    };
    auto read_buf_span = [&]() -> std::pair<uint64_t, uint64_t> {
        auto n = read_number();
        auto skip = (8 - pos % 8) % 8;
        need(!read_bits(unsigned(skip)), "invalid PA31 alignment");
        need(n <= (outer_end - pos) / 8, "truncated PA31 buffer");
        uint64_t first = pos / 8;
        pos += 8 * n;
        return {first, n};
    };
    auto [ext_off, ext_len] = read_buf_span();
    need(ext_off + ext_len <= head.size() - 12, "truncated PA31 extended header");
    Bits header(View(head.data() + 12 + ext_off, size_t(ext_len)));
    auto types = header.number(), type = header.number(), flags = header.number(), size = header.number();
    constexpr uint64_t bsdiff_flag = 0x02000000, e8_flag = 1;
    auto raw_flags = flags & ~(bsdiff_flag | e8_flag);
    const bool raw = (type == 1 && raw_flags == 0x18060000ULL);
    need(!(types & 0x100) && raw, "unsupported baseless delta codec or preprocessing profile");
    const auto algorithm = header.number();
    need(size <= max_file && algorithm == 0x800c, "unsupported baseless delta size or hash algorithm");
    auto target_hash_v = header.buffer();
    need(target_hash_v.size() == 32, "missing target hash");
    const Bytes target_hash(target_hash_v.begin(), target_hash_v.end());
    need(header.number() == 0x88 && header.number() == 1 && header.number() <= 1,
         "unsupported PA31 header version");
    need(header.buffer().empty(), "delta requires a basis");
    header.finish();
    auto [inst_off, inst_len] = read_buf_span();
    need(inst_len == 0, "unexpected preprocessing for raw delta");
    (void)inst_off;
    auto [patch_rel_off, patch_len] = read_buf_span();
    need(pos == outer_end, "unexpected PA31 trailing data");
    const uint64_t patch_file_off = 16 + patch_rel_off;
    if (!(flags & bsdiff_flag)) {
        auto full = apply_delta({}, delta_blob.read_all(), true);
        return std::make_shared<wt_spill::SpillBlob>(full, "wt-n-out");
    }
    // Stream LZMS chunks directly from delta_blob into an in-memory chunked SpillFile.
    need(patch_len >= 24, "truncated LZMS header");
    uint8_t lh[24];
    delta_blob.pread_exact(patch_file_off, lh, 24);
    need(le(View(lh, 4)) == 0xc0e5510a && le(View(lh + 4, 2)) == 24 && lh[7] == 5 && le(View(lh + 20, 4)) == 0,
         "unsupported LZMS framing");
    need(uint8_t(ieee_crc32(lh + 7, 17, ieee_crc32(lh, 6))) == lh[6], "LZMS header CRC mismatch");
    const uint64_t total = le(View(lh + 8, 8));
    const uint64_t chunk = le(View(lh + 16, 4));
    need(total == size && chunk && chunk <= (64U << 20), "invalid LZMS size");
    wt_spill::SpillFile out;
    {
        struct ChunkDesc {
            uint64_t in_off;
            uint32_t comp_len;
            uint32_t out_count;
        };
        std::vector<ChunkDesc> chunks;
        uint64_t in_off = patch_file_off + 24;
        const uint64_t patch_end = patch_file_off + patch_len;
        uint64_t out_off = 0;
        while (out_off < total) {
            uint64_t count = std::min<uint64_t>(chunk, total - out_off);
            need(in_off + 4 <= patch_end, "truncated LZMS chunk length");
            uint8_t nb[4];
            delta_blob.pread_exact(in_off, nb, 4);
            in_off += 4;
            uint64_t n = le(View(nb, 4));
            need(n && n <= count && in_off + n <= patch_end, "invalid LZMS chunk");
            chunks.push_back({in_off, uint32_t(n), uint32_t(count)});
            in_off += n;
            out_off += count;
        }
        need(in_off == patch_end, "trailing LZMS data");

        const size_t chunk_mib = size_t((chunk + (1U << 20) - 1) >> 20);
        const size_t per_worker_mib = std::max<size_t>(6, chunk_mib + chunk_mib / 3 + 12);
        const unsigned workers =
            (chunks.size() >= 2 && total >= (2U << 20)) ? choose_delta_workers(chunks.size(), per_worker_mib) : 1;
        if (workers <= 1) {
            wimlib_decompressor *raw_dec = nullptr;
            need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk, &raw_dec),
                 "create LZMS decoder");
            std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> dec(
                raw_dec, wimlib_free_decompressor);
            Bytes chunk_out(size_t(std::min<uint64_t>(chunk, total)));
            Bytes chunk_in;
            for (const auto &c : chunks) {
                if (c.comp_len == c.out_count) {
                    delta_blob.pread_exact(c.in_off, chunk_out.data(), c.comp_len);
                } else {
                    if (chunk_in.size() < c.comp_len)
                        chunk_in.resize(c.comp_len);
                    delta_blob.pread_exact(c.in_off, chunk_in.data(), c.comp_len);
                    need(!wimlib_decompress(chunk_in.data(), c.comp_len, chunk_out.data(), c.out_count,
                                            dec.get()),
                         "corrupt LZMS chunk");
                }
                (void)out.append(std::span<const uint8_t>(chunk_out.data(), c.out_count));
            }
        } else {
            using DecPtr = std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)>;
            std::vector<DecPtr> decs;
            decs.reserve(workers);
            for (unsigned w = 0; w < workers; ++w) {
                wimlib_decompressor *raw_dec = nullptr;
                need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk, &raw_dec),
                     "create LZMS decoder");
                decs.emplace_back(raw_dec, wimlib_free_decompressor);
            }
            std::vector<Bytes> wave_in(workers);
            std::vector<Bytes> wave_out(workers);
            std::mutex err_mu;
            std::exception_ptr first_err;
            for (size_t base = 0; base < chunks.size(); base += workers) {
                const size_t wave_n = std::min<size_t>(workers, chunks.size() - base);
                wt_spill::parallel_for(wave_n, workers, [&](size_t wi) {
                    try {
                        const auto &c = chunks[base + wi];
                        auto &dst = wave_out[wi];
                        dst.resize(c.out_count);
                        if (c.comp_len == c.out_count) {
                            delta_blob.pread_exact(c.in_off, dst.data(), c.comp_len);
                        } else {
                            auto &src = wave_in[wi];
                            if (src.size() < c.comp_len)
                                src.resize(c.comp_len);
                            delta_blob.pread_exact(c.in_off, src.data(), c.comp_len);
                            need(!wimlib_decompress(src.data(), c.comp_len, dst.data(), c.out_count,
                                                    decs[wi].get()),
                                 "corrupt LZMS chunk");
                        }
                    } catch (...) {
                        std::lock_guard<std::mutex> lk(err_mu);
                        if (!first_err)
                            first_err = std::current_exception();
                    }
                });
                if (first_err)
                    std::rethrow_exception(first_err);
                for (size_t wi = 0; wi < wave_n; ++wi) {
                    (void)out.append(std::span<const uint8_t>(wave_out[wi].data(), chunks[base + wi].out_count));
                }
            }
        }
    }
    wt_spill::trim_heap();
    if (flags & e8_flag) {
        constexpr size_t kWin = 4U << 20;
        Bytes win(std::min<size_t>(size_t(total), kWin));
        uint64_t file_pos = 0;
        while (file_pos + 5 <= total) {
            size_t step = size_t(std::min<uint64_t>(win.size(), total - file_pos));
            out.pread_exact(file_pos, win.data(), step);
            size_t i = 0;
            bool dirty = false;
            while (i + 5 <= step) {
                if (win[i] != 0xe8) {
                    ++i;
                    continue;
                }
                const uint64_t abs_pos = file_pos + i;
                auto field = std::span(win).subspan(i + 1, 4);
                int32_t v = std::bit_cast<int32_t>(uint32_t(le(field)));
                if (int64_t(v) >= -int64_t(abs_pos) && int64_t(v) < int64_t(total)) {
                    uint32_t rel =
                        v < 0 ? uint32_t(v) + uint32_t(total) : uint32_t(v) - uint32_t(abs_pos);
                    for (unsigned j = 0; j < 4; ++j)
                        field[j] = uint8_t(rel >> (j * 8));
                    dirty = true;
                }
                i += 5;
            }
            if (dirty)
                out.write_at(file_pos, std::span<const uint8_t>(win.data(), i));
            if (i == 0)
                break;
            file_pos += i;
        }
    }
    // Stream SHA-256 verification over out.
    {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        need(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "cannot hash target");
        Bytes buf(std::min<size_t>(size_t(total), 262144));
        for (uint64_t off = 0; off < total;) {
            size_t step = size_t(std::min<uint64_t>(buf.size(), total - off));
            out.pread_exact(off, buf.data(), step);
            need(EVP_DigestUpdate(ctx.get(), buf.data(), step) == 1, "cannot hash target");
            off += step;
        }
        std::array<uint8_t, 32> h{};
        unsigned hlen = 0;
        need(EVP_DigestFinal_ex(ctx.get(), h.data(), &hlen) == 1 && hlen == 32 &&
                 std::ranges::equal(h, target_hash),
             "PA31 target SHA-256 mismatch");
    }
    return wt_spill::SpillBlob::from_file(std::move(out));
}
std::vector<uint8_t> apply_raw_delta(View source, View delta) {
    need(delta.size() <= max_file, "delta exceeds resource limit");
    return decode(source, delta, false, true); // PA30 as well
}
std::vector<uint8_t> apply_from_store(View delta, const BasisResolver &resolve, Bytes *reversal,
                                      std::array<uint8_t, 32> *verified_target_sha,
                                      std::array<uint8_t, 32> *verified_basis_sha) {
    return decode({}, checked_patch(delta), false, false, &resolve, reversal, nullptr, verified_target_sha,
                  verified_basis_sha);
}
std::vector<uint8_t> apply_from_store_move(std::vector<uint8_t> &&delta, const BasisResolver &resolve,
                                           Bytes *reversal,
                                           std::array<uint8_t, 32> *verified_target_sha,
                                           std::array<uint8_t, 32> *verified_basis_sha) {
    Bytes owned = std::move(delta);
    return decode({}, checked_patch(owned), false, false, &resolve, reversal, &owned, verified_target_sha,
                  verified_basis_sha);
}
bool is_dcs(View file) {
    return file.size() >= 12 && le(file.first(4)) == 0x01534344;
}
std::vector<uint8_t> unpack_dcs(View p) {
    auto h = take(p, 12);
    need(le(h.first(4)) == 0x01534344, "not a DCS store file");
    const auto blocks = le(h.subspan(4, 4)), total = le(h.subspan(8, 4));
    need(blocks && blocks <= 65536 && total <= max_file, "invalid DCS store file size");
    Bytes out;
    out.reserve(total);
    std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> dec(nullptr,
                                                                                    wimlib_free_decompressor);
    uint64_t made = 0;
    for (uint64_t i = 0; i < blocks; ++i) {
        auto n = le(take(p, 4));
        need(n > 4, "invalid DCS block");
        auto block = take(p, n);
        auto size = le(block.first(4));
        auto packed = block.subspan(4);
        need(size && size <= total - out.size(), "DCS block exceeds its file");
        if (size > made) {
            wimlib_decompressor *raw = nullptr;
            need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, size, &raw), "create LZMS decoder");
            dec.reset(raw);
            made = size;
        }
        auto pos = out.size();
        out.resize(pos + size);
        need(!wimlib_decompress(packed.data(), packed.size(), out.data() + pos, size, dec.get()),
             "corrupt DCS block");
    }
    need(p.empty() && out.size() == total, "DCS store file size mismatch");
    return out;
}
namespace {
struct DcsCodecPool {
    std::mutex mu;
    std::vector<wimlib_compressor *> encs;
    std::vector<wimlib_decompressor *> decs;
    ~DcsCodecPool() {
        for (auto *e : encs)
            wimlib_free_compressor(e);
        for (auto *d : decs)
            wimlib_free_decompressor(d);
    }
    wimlib_compressor *acquire_enc(size_t block) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (!encs.empty()) {
                auto *e = encs.back();
                encs.pop_back();
                return e;
            }
        }
        wimlib_compressor *e = nullptr;
        need(!wimlib_create_compressor(WIMLIB_COMPRESSION_TYPE_LZMS, block, 10, &e), "create LZMS encoder");
        return e;
    }
    void release_enc(wimlib_compressor *e) {
        if (!e)
            return;
        std::lock_guard<std::mutex> lk(mu);
        if (encs.size() < 6) {
            encs.push_back(e);
            return;
        }
        wimlib_free_compressor(e);
    }
    wimlib_decompressor *acquire_dec(size_t block) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (!decs.empty()) {
                auto *d = decs.back();
                decs.pop_back();
                return d;
            }
        }
        wimlib_decompressor *d = nullptr;
        need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, block, &d), "create LZMS decoder");
        return d;
    }
    void release_dec(wimlib_decompressor *d) {
        if (!d)
            return;
        std::lock_guard<std::mutex> lk(mu);
        if (decs.size() < 6) {
            decs.push_back(d);
            return;
        }
        wimlib_free_decompressor(d);
    }
};
DcsCodecPool &dcs_codec_cache() {
    static DcsCodecPool c;
    return c;
}
} // namespace
void clear_dcs_cache() {
    auto &c = dcs_codec_cache();
    std::vector<wimlib_compressor *> old_encs;
    std::vector<wimlib_decompressor *> old_decs;
    {
        std::lock_guard<std::mutex> lk(c.mu);
        old_encs.swap(c.encs);
        old_decs.swap(c.decs);
    }
    for (auto *e : old_encs)
        wimlib_free_compressor(e);
    for (auto *d : old_decs)
        wimlib_free_decompressor(d);
}
std::vector<uint8_t> pack_dcs(View file) {
    constexpr size_t block = 1U << 20;
    need(!file.empty() && file.size() <= max_file, "invalid DCS input size");
    const bool verify_rt = [] {
        const char *e = std::getenv("WINTOOL_VERIFY_DCS");
        return e && *e && *e != '0';
    }();
    const size_t nblocks = (file.size() + block - 1) / block;
    const unsigned workers = (nblocks >= 2) ? choose_delta_workers(nblocks, 8) : 1;
    auto &cc = dcs_codec_cache();
    Bytes out;
    out.reserve(file.size() / 2 + 64);
    auto put = [&](uint64_t v) {
        for (int i = 0; i < 4; ++i)
            out.push_back(uint8_t(v >> (8 * i)));
    };
    put(0x01534344);
    put(nblocks);
    put(file.size());
    if (workers <= 1) {
        struct Guard {
            DcsCodecPool &p;
            wimlib_compressor *e = nullptr;
            wimlib_decompressor *d = nullptr;
            ~Guard() {
                p.release_enc(e);
                p.release_dec(d);
            }
        } g{cc, cc.acquire_enc(block), verify_rt ? cc.acquire_dec(block) : nullptr};
        Bytes tmp(block);
        Bytes check;
        if (verify_rt)
            check.resize(block);
        for (size_t p = 0; p < file.size(); p += block) {
            auto n = std::min(block, file.size() - p);
            auto c = wimlib_compress(file.data() + p, n, tmp.data(), tmp.size(), g.e);
            // Every DCS block seen holds LZMS; a block that does not compress has no reference.
            need(c > 0, "DCS block does not compress (unverified layout)");
            if (verify_rt)
                need(!wimlib_decompress(tmp.data(), c, check.data(), n, g.d) &&
                         std::memcmp(check.data(), file.data() + p, n) == 0,
                     "DCS round trip mismatch");
            put(c + 4);
            put(n);
            out.insert(out.end(), tmp.begin(), tmp.begin() + c);
        }
        return out;
    }
    struct PoolGuard {
        DcsCodecPool &p;
        std::vector<wimlib_compressor *> encs;
        std::vector<wimlib_decompressor *> decs;
        ~PoolGuard() {
            for (auto *e : encs)
                p.release_enc(e);
            for (auto *d : decs)
                p.release_dec(d);
        }
    } pg{cc, {}, {}};
    pg.encs.reserve(workers);
    if (verify_rt)
        pg.decs.reserve(workers);
    for (unsigned w = 0; w < workers; ++w) {
        pg.encs.push_back(cc.acquire_enc(block));
        if (verify_rt)
            pg.decs.push_back(cc.acquire_dec(block));
    }
    std::vector<Bytes> tmps(workers, Bytes(block));
    std::vector<Bytes> checks(verify_rt ? workers : 0, Bytes(block));
    std::vector<size_t> comp_lens(workers, 0);
    std::vector<size_t> raw_lens(workers, 0);
    std::mutex err_mu;
    std::exception_ptr first_err;
    for (size_t base = 0; base < nblocks; base += workers) {
        const size_t wave_n = std::min<size_t>(workers, nblocks - base);
        wt_spill::parallel_for(wave_n, workers, [&](size_t wi) {
            try {
                const size_t p = (base + wi) * block;
                const size_t n = std::min(block, file.size() - p);
                const size_t c = wimlib_compress(file.data() + p, n, tmps[wi].data(), tmps[wi].size(), pg.encs[wi]);
                need(c > 0, "DCS block does not compress (unverified layout)");
                if (verify_rt)
                    need(!wimlib_decompress(tmps[wi].data(), c, checks[wi].data(), n, pg.decs[wi]) &&
                             std::memcmp(checks[wi].data(), file.data() + p, n) == 0,
                         "DCS round trip mismatch");
                comp_lens[wi] = c;
                raw_lens[wi] = n;
            } catch (...) {
                std::lock_guard<std::mutex> lk(err_mu);
                if (!first_err)
                    first_err = std::current_exception();
            }
        });
        if (first_err)
            std::rethrow_exception(first_err);
        for (size_t wi = 0; wi < wave_n; ++wi) {
            put(comp_lens[wi] + 4);
            put(raw_lens[wi]);
            out.insert(out.end(), tmps[wi].begin(), tmps[wi].begin() + comp_lens[wi]);
        }
    }
    return out;
}
std::shared_ptr<const wt_spill::SpillBlob> pack_dcs_blob(const wt_spill::SpillBlob &file) {
    constexpr size_t block = 1U << 20;
    need(file.size() && file.size() <= max_file, "invalid DCS input size");
    const bool verify_rt = [] {
        const char *e = std::getenv("WINTOOL_VERIFY_DCS");
        return e && *e && *e != '0';
    }();
    const size_t nblocks = (file.size() + block - 1) / block;
    const unsigned workers = (nblocks >= 2) ? choose_delta_workers(nblocks, 8) : 1;
    auto &cc = dcs_codec_cache();
    wt_spill::SpillFile out("wt-dcs");
    auto put32 = [&](uint32_t v) {
        uint8_t b[4] = {uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16), uint8_t(v >> 24)};
        (void)out.append(b);
    };
    put32(0x01534344);
    put32(uint32_t(nblocks));
    put32(uint32_t(file.size()));
    if (workers <= 1) {
        struct Guard {
            DcsCodecPool &p;
            wimlib_compressor *e = nullptr;
            wimlib_decompressor *d = nullptr;
            ~Guard() {
                p.release_enc(e);
                p.release_dec(d);
            }
        } g{cc, cc.acquire_enc(block), verify_rt ? cc.acquire_dec(block) : nullptr};
        Bytes in_buf(block), tmp(block);
        Bytes check;
        if (verify_rt)
            check.resize(block);
        for (size_t p = 0; p < file.size(); p += block) {
            auto n = std::min(block, file.size() - p);
            file.pread_exact(p, in_buf.data(), n);
            auto c = wimlib_compress(in_buf.data(), n, tmp.data(), tmp.size(), g.e);
            need(c > 0, "DCS block does not compress (unverified layout)");
            if (verify_rt)
                need(!wimlib_decompress(tmp.data(), c, check.data(), n, g.d) &&
                         std::memcmp(check.data(), in_buf.data(), n) == 0,
                     "DCS round trip mismatch");
            put32(uint32_t(c + 4));
            put32(uint32_t(n));
            (void)out.append(std::span<const uint8_t>(tmp.data(), c));
        }
        return wt_spill::SpillBlob::from_file(std::move(out));
    }
    struct PoolGuard {
        DcsCodecPool &p;
        std::vector<wimlib_compressor *> encs;
        std::vector<wimlib_decompressor *> decs;
        ~PoolGuard() {
            for (auto *e : encs)
                p.release_enc(e);
            for (auto *d : decs)
                p.release_dec(d);
        }
    } pg{cc, {}, {}};
    pg.encs.reserve(workers);
    if (verify_rt)
        pg.decs.reserve(workers);
    for (unsigned w = 0; w < workers; ++w) {
        pg.encs.push_back(cc.acquire_enc(block));
        if (verify_rt)
            pg.decs.push_back(cc.acquire_dec(block));
    }
    std::vector<Bytes> in_bufs(workers, Bytes(block));
    std::vector<Bytes> tmps(workers, Bytes(block));
    std::vector<Bytes> checks(verify_rt ? workers : 0, Bytes(block));
    std::vector<size_t> comp_lens(workers, 0);
    std::vector<size_t> raw_lens(workers, 0);
    std::mutex err_mu;
    std::exception_ptr first_err;
    for (size_t base = 0; base < nblocks; base += workers) {
        const size_t wave_n = std::min<size_t>(workers, nblocks - base);
        wt_spill::parallel_for(wave_n, workers, [&](size_t wi) {
            try {
                const size_t p = (base + wi) * block;
                const size_t n = std::min(block, file.size() - p);
                file.pread_exact(p, in_bufs[wi].data(), n);
                const size_t c =
                    wimlib_compress(in_bufs[wi].data(), n, tmps[wi].data(), tmps[wi].size(), pg.encs[wi]);
                need(c > 0, "DCS block does not compress (unverified layout)");
                if (verify_rt)
                    need(!wimlib_decompress(tmps[wi].data(), c, checks[wi].data(), n, pg.decs[wi]) &&
                             std::memcmp(checks[wi].data(), in_bufs[wi].data(), n) == 0,
                         "DCS round trip mismatch");
                comp_lens[wi] = c;
                raw_lens[wi] = n;
            } catch (...) {
                std::lock_guard<std::mutex> lk(err_mu);
                if (!first_err)
                    first_err = std::current_exception();
            }
        });
        if (first_err)
            std::rethrow_exception(first_err);
        for (size_t wi = 0; wi < wave_n; ++wi) {
            put32(uint32_t(comp_lens[wi] + 4));
            put32(uint32_t(raw_lens[wi]));
            (void)out.append(std::span<const uint8_t>(tmps[wi].data(), comp_lens[wi]));
        }
    }
    return wt_spill::SpillBlob::from_file(std::move(out));
}
ScopedOuterParallel::ScopedOuterParallel(bool enable) noexcept : active(enable) {
    if (active)
        ++t_outer_parallel_depth;
}
ScopedOuterParallel::~ScopedOuterParallel() noexcept {
    if (active && t_outer_parallel_depth > 0)
        --t_outer_parallel_depth;
}
void set_delta_max_threads_override(unsigned max_threads) noexcept {
    g_delta_max_threads_override.store(max_threads, std::memory_order_relaxed);
}
std::vector<uint8_t> unpack_cix(View delta) {
    return decode({}, delta, true, true);
}
std::vector<uint8_t> unpack_cix(View basis, View delta) {
    return decode(basis, delta, false, true);
}
} // namespace psfx
