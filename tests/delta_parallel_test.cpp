// SPDX-License-Identifier: GPL-3.0-or-later
#include "crc32.hpp"
#include "delta.hpp"
#include "mem_budget.hpp"
#include "spill_store.hpp"
#include <openssl/evp.h>
#include <wimlib.h>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);                                      \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

extern "C" int wt_media_dup_fd() { return -1; }
extern "C" uint64_t wt_media_size() { return 0; }
extern "C" int wt_media_pread(void *, size_t, off_t) { return -1; }
extern "C" void *wt_mount_target() { return nullptr; }

namespace {

using Bytes = std::vector<uint8_t>;

struct BitWriter {
    Bytes out{0}; // first 3 bits reserved for trailing padding count
    size_t pos = 3;

    void put_bits(uint64_t val, unsigned n) {
        for (unsigned i = 0; i < n; ++i, ++pos) {
            if (pos / 8 >= out.size())
                out.push_back(0);
            if ((val >> i) & 1U)
                out[pos / 8] |= uint8_t(1U << (pos & 7U));
        }
    }
    void put_number(uint64_t val) {
        unsigned nibbles = 1;
        while (nibbles < 16 && (val >> (nibbles * 4)) != 0)
            ++nibbles;
        for (unsigned i = 1; i < nibbles; ++i)
            put_bits(0, 1);
        put_bits(1, 1);
        put_bits(val, nibbles * 4);
    }
    void put_buffer(std::span<const uint8_t> buf) {
        put_number(buf.size());
        unsigned skip = unsigned((8 - (pos % 8)) % 8);
        put_bits(0, skip);
        out.insert(out.end(), buf.begin(), buf.end());
        pos += buf.size() * 8;
    }
    Bytes finish() {
        unsigned pad = unsigned((8 - (pos % 8)) % 8);
        out[0] |= uint8_t(pad & 7U);
        return out;
    }
};

void push_le(Bytes &b, uint64_t v, unsigned nbytes) {
    for (unsigned i = 0; i < nbytes; ++i)
        b.push_back(uint8_t(v >> (8 * i)));
}

std::array<uint8_t, 32> sha256_bytes(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> h{};
    unsigned len = 0;
    CHECK(EVP_Digest(data.data(), data.size(), h.data(), &len, EVP_sha256(), nullptr) == 1 && len == 32);
    return h;
}

std::array<uint8_t, 32> sha256_blob(const wt_spill::SpillBlob &blob) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
    Bytes buf(262144);
    for (size_t off = 0; off < blob.size();) {
        size_t take = std::min(buf.size(), blob.size() - off);
        blob.pread_exact(off, buf.data(), take);
        CHECK(EVP_DigestUpdate(ctx, buf.data(), take) == 1);
        off += take;
    }
    std::array<uint8_t, 32> h{};
    unsigned len = 0;
    CHECK(EVP_DigestFinal_ex(ctx, h.data(), &len) == 1 && len == 32);
    EVP_MD_CTX_free(ctx);
    return h;
}

std::string hex32(const std::array<uint8_t, 32> &h) {
    std::string s;
    s.reserve(64);
    for (uint8_t b : h) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", b);
        s += buf;
    }
    return s;
}

// Build a valid CRC32 + PA31 + multi-chunk LZMS baseless delta for `payload`.
// Forces chunk index `raw_chunk_idx` (if in range) to be stored uncompressed.
Bytes make_baseless_lzms_delta(std::span<const uint8_t> payload, uint32_t chunk_size, size_t raw_chunk_idx) {
    Bytes lzms;
    push_le(lzms, 0xc0e5510aU, 4);
    push_le(lzms, 24, 2);
    lzms.push_back(0); // CRC placeholder at [6]
    lzms.push_back(5); // version
    push_le(lzms, payload.size(), 8);
    push_le(lzms, chunk_size, 4);
    push_le(lzms, 0, 4);
    lzms[6] = uint8_t(ieee_crc32(lzms.data() + 7, 17, ieee_crc32(lzms.data(), 6)));

    wimlib_compressor *enc = nullptr;
    CHECK(wimlib_create_compressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk_size, 10, &enc) == 0);
    Bytes tmp(chunk_size);
    size_t idx = 0;
    for (size_t off = 0; off < payload.size(); off += chunk_size, ++idx) {
        size_t cnt = std::min<size_t>(chunk_size, payload.size() - off);
        size_t c = (idx == raw_chunk_idx) ? 0
                                          : wimlib_compress(payload.data() + off, cnt, tmp.data(), tmp.size(), enc);
        if (c > 0 && c < cnt) {
            push_le(lzms, c, 4);
            lzms.insert(lzms.end(), tmp.begin(), tmp.begin() + c);
        } else {
            push_le(lzms, cnt, 4);
            lzms.insert(lzms.end(), payload.data() + off, payload.data() + off + cnt);
        }
    }
    wimlib_free_compressor(enc);

    auto target_sha = sha256_bytes(payload);
    BitWriter ext;
    ext.put_number(0);                        // types
    ext.put_number(1);                        // type = raw
    ext.put_number(0x18060000ULL | 0x02000000ULL); // raw + bsdiff_flag (LZMS baseless)
    ext.put_number(payload.size());           // target size
    ext.put_number(0x800c);                   // SHA-256
    ext.put_buffer(target_sha);               // target hash
    ext.put_number(0x88);                     // version
    ext.put_number(1);
    ext.put_number(0);
    ext.put_buffer({});                       // no basis
    Bytes ext_bytes = ext.finish();

    BitWriter outer;
    outer.put_buffer(ext_bytes);
    outer.put_buffer({});   // no preprocessing instructions
    outer.put_buffer(lzms); // LZMS payload
    Bytes outer_bytes = outer.finish();

    Bytes body;
    body.insert(body.end(), {'P', 'A', '3', '1'});
    push_le(body, 0, 8); // timestamp
    body.insert(body.end(), outer_bytes.begin(), outer_bytes.end());

    const uint32_t crc = ieee_crc32(body.data(), body.size());
    Bytes full;
    full.reserve(4 + body.size());
    push_le(full, crc, 4);
    full.insert(full.end(), body.begin(), body.end());
    return full;
}

Bytes make_synthetic_payload(size_t sz) {
    Bytes data(sz);
    uint64_t s = 0xdeadbeefcafebabeULL;
    for (size_t i = 0; i < sz; ++i) {
        // Compressible structured pattern with local variation (PE-like)
        if ((i & 255U) < 192U) {
            data[i] = uint8_t(((i >> 8) * 31U + (i & 31U) * 7U) & 0xffU);
        } else {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            data[i] = uint8_t(s & 0xffU);
        }
    }
    return data;
}

size_t peak_rss_mib() {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return 0;
    unsigned long hwm = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "VmHWM:", 6)) {
            sscanf(line + 6, "%lu", &hwm);
            break;
        }
    }
    fclose(f);
    return size_t(hwm >> 10);
}

int run_bench(const char *path, unsigned threads) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    struct stat st{};
    CHECK(fstat(fd, &st) == 0 && st.st_size > 0);
    auto delta_blob = wt_spill::SpillBlob::from_input_slice(fd, 0, size_t(st.st_size));

    psfx::set_delta_max_threads_override(threads);
    const auto t0 = std::chrono::steady_clock::now();
    auto expanded = psfx::apply_baseless_delta_to_blob(*delta_blob);
    const auto t1 = std::chrono::steady_clock::now();
    const auto exp_sha = sha256_blob(*expanded);

    const auto t2 = std::chrono::steady_clock::now();
    auto packed = psfx::pack_dcs_blob(*expanded);
    const auto t3 = std::chrono::steady_clock::now();
    const auto dcs_sha = sha256_blob(*packed);

    const auto dec_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    const auto enc_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t3 - t2).count();
    printf("threads=%u in=%zuB out=%zuB dcs=%zuB decode_ms=%lld pack_dcs_ms=%lld peak_rss_mib=%zu exp_sha=%s dcs_sha=%s\n",
           threads, delta_blob->size(), expanded->size(), packed->size(), (long long)dec_ms, (long long)enc_ms,
           peak_rss_mib(), hex32(exp_sha).c_str(), hex32(dcs_sha).c_str());
    close(fd);
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 4 && std::string(argv[1]) == "--bench-file") {
        return run_bench(argv[2], unsigned(std::strtoul(argv[3], nullptr, 10)));
    }

    // 1. Dynamic thread count policy: default cap <= 3, low-RAM & RSS ceiling enforcement.
    CHECK(wt_mem::delta_worker_threads(10, 8, 4096, 120, 16) == 3);  // capped at 3 even on 16 cores
    CHECK(wt_mem::delta_worker_threads(10, 8, 4096, 120, 2) == 2);   // respects hw_cores
    CHECK(wt_mem::delta_worker_threads(2, 8, 4096, 120, 8) == 2);    // respects item_count
    CHECK(wt_mem::delta_worker_threads(1, 8, 4096, 120, 8) == 1);    // single item -> 1
    CHECK(wt_mem::delta_worker_threads(10, 8, 512, 120, 8) == 1);    // low phone MemAvailable -> 1
    CHECK(wt_mem::delta_worker_threads(11, 56, 3072, 180, 8) == 3);  // 180 + 3*56 = 348 <= 448 -> 3
    CHECK(wt_mem::delta_worker_threads(11, 56, 3072, 300, 8) == 2);  // 300 + 3*56 = 468 > 448 -> 2 (412)
    CHECK(wt_mem::delta_worker_threads(11, 56, 3072, 360, 8) == 1);  // 360 + 2*56 = 472 > 448 -> 1

    // 2. pack_dcs & pack_dcs_blob: 1-thread vs 3-thread byte-for-byte identity
    {
        const Bytes payload = make_synthetic_payload((7U << 20) + 12345U); // 8 x 1 MiB blocks
        wt_spill::SpillBlob payload_blob(payload, "wt-test-in");

        psfx::set_delta_max_threads_override(1);
        const Bytes dcs_1 = psfx::pack_dcs(payload);
        const auto dcs_blob_1 = psfx::pack_dcs_blob(payload_blob);

        psfx::set_delta_max_threads_override(3);
        const Bytes dcs_3 = psfx::pack_dcs(payload);
        const auto dcs_blob_3 = psfx::pack_dcs_blob(payload_blob);

        CHECK(dcs_1 == dcs_3);
        CHECK(dcs_blob_1->read_all() == dcs_1);
        CHECK(dcs_blob_3->read_all() == dcs_1);
        CHECK(psfx::unpack_dcs(dcs_3) == payload);
    }

    // 3. unpack_lzms (via apply_delta) & apply_baseless_delta_to_blob: 1-thread vs 3-thread identity
    {
        const Bytes payload = make_synthetic_payload((4U << 20) + 600000U); // 5 x 1 MiB chunks
        const Bytes delta = make_baseless_lzms_delta(payload, 1U << 20, 2); // chunk #2 stored raw
        wt_spill::SpillBlob delta_blob(delta, "wt-test-delta");

        psfx::set_delta_max_threads_override(1);
        const Bytes dec_1 = psfx::apply_delta({}, delta, true);
        const auto blob_1 = psfx::apply_baseless_delta_to_blob(delta_blob);

        psfx::set_delta_max_threads_override(3);
        const Bytes dec_3 = psfx::apply_delta({}, delta, true);
        const auto blob_3 = psfx::apply_baseless_delta_to_blob(delta_blob);

        CHECK(dec_1 == payload);
        CHECK(dec_3 == dec_1);
        CHECK(blob_1->read_all() == payload);
        CHECK(blob_3->read_all() == payload);
    }

    // 4. ScopedOuterParallel suppresses nested parallelism safely even across exceptions
    {
        const Bytes payload = make_synthetic_payload((3U << 20) + 4096U);
        psfx::set_delta_max_threads_override(3);
        bool caught = false;
        try {
            psfx::ScopedOuterParallel outer(true);
            const Bytes dcs_outer = psfx::pack_dcs(payload);
            CHECK(psfx::unpack_dcs(dcs_outer) == payload);
            throw std::runtime_error("test unwind");
        } catch (const std::runtime_error &) {
            caught = true;
        }
        CHECK(caught);
        const Bytes dcs_after = psfx::pack_dcs(payload);
        CHECK(psfx::unpack_dcs(dcs_after) == payload);
    }

    psfx::set_delta_max_threads_override(0);
    psfx::clear_dcs_cache();
    puts("delta_parallel_test: OK");
    return 0;
}
