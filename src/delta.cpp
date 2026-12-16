#include "delta_bits.hpp"
#include "delta_pe.hpp"
#include "reversal.hpp"
#include "crc32.hpp"
#include <wimlib.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>

namespace psfx {
namespace {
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
    // SHA-1 (CALG_SHA1 0x8004) only in a bare PA30 (MumX fix-up deltas).
    const bool sha1 = digest.size() == 20;
    std::array<uint8_t, 32> h;
    unsigned len = 0;
    need(EVP_Digest(b.data(), b.size(), h.data(), &len, sha1 ? EVP_sha1() : EVP_sha256(), nullptr) == 1 &&
             len == digest.size() && std::ranges::equal(std::span(h).first(len), digest),
         message);
}
Bytes unpack_lzms(View p) {
    auto h = take(p, 24);
    need(le(h.first(4)) == 0xc0e5510a && le(h.subspan(4, 2)) == 24 && h[7] == 5 && le(h.last(4)) == 0,
         "unsupported LZMS framing");
    need(uint8_t(ieee_crc32(h.data() + 7, 17, ieee_crc32(h.data(), 6))) == h[6],
         "LZMS header CRC mismatch");
    auto total = le(h.subspan(8, 8)), chunk = le(h.subspan(16, 4));
    need(total <= max_file && chunk && chunk <= (64U << 20), "invalid LZMS size");
    Bytes out(total);
    wimlib_decompressor *raw = nullptr;
    need(!wimlib_create_decompressor(WIMLIB_COMPRESSION_TYPE_LZMS, chunk, &raw), "create LZMS decoder");
    std::unique_ptr<wimlib_decompressor, decltype(&wimlib_free_decompressor)> dec(
        raw, wimlib_free_decompressor);
    for (size_t pos = 0; pos < total;) {
        auto count = std::min<uint64_t>(chunk, total - pos);
        auto n = le(take(p, 4));
        need(n && n <= count, "invalid LZMS chunk");
        auto src = take(p, n);
        if (n == count)
            std::memcpy(out.data() + pos, src.data(), n);
        else
            need(!wimlib_decompress(src.data(), n, out.data() + pos, count, raw), "corrupt LZMS chunk");
        pos += count;
    }
    need(p.empty(), "trailing LZMS data");
    return out;
}
Bytes bspatch(View source, View cmds, size_t size) {
    Bytes out(size);
    size_t dest = 0;
    int64_t origin = 0;
    while (dest < size) {
        auto add = le(take(cmds, 8)), copy = le(take(cmds, 8)), seek = le(take(cmds, 8));
        need(add <= size - dest && copy <= size - dest - add, "bsdiff command exceeds target");
        auto diff = take(cmds, add);
        for (uint8_t d : diff) {
            uint8_t base = origin >= 0 && uint64_t(origin) < source.size() ? source[origin] : 0;
            out[dest++] = uint8_t(d + base);
            need(origin != INT64_MAX, "bsdiff source overflow");
            ++origin;
        }
        auto literals = take(cmds, copy);
        std::copy(literals.begin(), literals.end(), out.begin() + dest);
        dest += copy;
        int64_t distance = int64_t(seek & INT64_MAX);
        need(!__builtin_add_overflow(origin, seek >> 63 ? -distance : distance, &origin),
             "bsdiff seek overflow");
    }
    need(cmds.empty(), "trailing bsdiff commands");
    return out;
}
Bytes decode(View source, View delta, bool baseless, bool envelope,
             const BasisResolver *resolver = nullptr, Bytes *reversal = nullptr) {
    need(source.size() <= max_file && delta.size() <= max_file, "delta exceeds resource limit");
    const View whole = delta; // for WINTOOL_PA31_INPUTS
    auto prefix = take(delta, 12);
    const bool pa31 = !std::memcmp(prefix.data(), "PA31", 4);
    need(pa31 || (envelope && !std::memcmp(prefix.data(), "PA30", 4)), "unsupported delta signature");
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
    const bool raw = bare || (type == 1 && raw_flags == (pa31 ? 0x18060000ULL : 0x08060000ULL));
    const bool resource_pe =
        pa31 && !baseless &&
        ((type == 16 && raw_flags == 0x186621fe) || (type == 32 && raw_flags == 0x1866263e) ||
         (type == 64 && raw_flags == 0x187e203e) || (type == 128 && raw_flags == 0x19e6203e));
    if ((types & 0x100) || !(raw || resource_pe)) {
        char detail[96];
        snprintf(detail, sizeof detail, " (types 0x%llx, file type %llu, flags 0x%llx)", (unsigned long long)types,
                 (unsigned long long)type, (unsigned long long)flags);
        throw std::runtime_error(std::string("unsupported delta codec or preprocessing profile") + detail);
    }
    const auto algorithm = header.number();
    if (size > max_file || !(algorithm == 0x800c || (bare && (algorithm == 0 || algorithm == 0x8004))))
        throw std::runtime_error("unsupported delta size or hash algorithm (size " + std::to_string(size) +
                                 ", algorithm 0x" + [&] {
                                     char t[24];
                                     snprintf(t, sizeof t, "%llx", (unsigned long long)algorithm);
                                     return std::string(t);
                                 }() + ")");
    auto target_hash = header.buffer();
    need(algorithm == 0x8004 ? target_hash.size() == 20
         : algorithm == 0    ? target_hash.empty()
                             : target_hash.size() == 32,
         "missing target hash");
    Bytes resolved;
    if (pa31) {
        need(header.number() == 0x88 && header.number() == 1 && header.number() <= 1,
             "unsupported PA31 header version");
        auto source_hash = header.buffer();
        header.finish();
        if (baseless)
            need(source_hash.empty() && source.empty(), "delta requires a basis");
        else {
            need(source_hash.size() == 32, "missing PA31 basis SHA-256");
            if (resolver) {
                resolved = (*resolver)(source_hash);
                need(resolved.size() <= max_file, "basis exceeds resource limit");
                source = resolved;
            }
            verify(source, source_hash, "PA31 basis SHA-256 mismatch");
        }
    }
    const View basis = source;
    auto instructions = outer.buffer();
    std::optional<PreparedPE> pe;
    if (raw)
        need(instructions.empty(), "unexpected preprocessing for raw delta");
    else {
        try {
            pe = prepare_pe(source, instructions, type, flags, size);
        } catch (const std::runtime_error &) {
            // WINTOOL_PA31_INPUTS (below) also keeps a target whose PE
            // preprocessing is rejected, for the native ApplyDeltaB reference.
            if (const char *inputs = getenv("WINTOOL_PA31_INPUTS"); pa31 && inputs && *inputs) {
                char name[17];
                for (int i = 0; i < 8; ++i)
                    snprintf(name + 2 * i, 3, "%02x", target_hash[i]);
                for (auto [suffix, bytes] : {std::pair{".basis", basis}, std::pair{".delta", whole}})
                    if (FILE *out = fopen((std::string(inputs) + "/" + name + suffix).c_str(), "wbx")) {
                        fwrite(bytes.data(), 1, bytes.size(), out);
                        fclose(out);
                    }
            }
            throw;
        }
        source = pe->bytes;
    }
    auto patch = outer.buffer();
    outer.finish();
    Bytes result;
    if (!(flags & bsdiff_flag))
        result = pseudo_lzx(source, patch, size, pe ? &pe->target_to_source : nullptr);
    else {
        auto commands = unpack_lzms(patch);
        result = source.empty() ? std::move(commands) : bspatch(source, commands, size);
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
    if (const char *inputs = getenv("WINTOOL_PA31_INPUTS"); pa31 && inputs && *inputs) {
        try {
            verify(result, target_hash, "PA31 target SHA-256 mismatch");
        } catch (const std::runtime_error &) {
            char name[17];
            for (int i = 0; i < 8; ++i)
                snprintf(name + 2 * i, 3, "%02x", target_hash[i]);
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
            verify(result, target_hash, "PA31 target SHA-256 mismatch");
        } catch (const std::runtime_error &) {
            if (FILE *out = fopen(dump, "wbx")) {
                fwrite(result.data(), 1, result.size(), out);
                fclose(out);
            }
            throw;
        }
    }
    if (!target_hash.empty())
        verify(result, target_hash, "PA31 target SHA-256 mismatch");
    if (reversal)
        *reversal = make_reverse(result, basis, types, type, flags);
    return result;
}
View checked_patch(View delta) {
    need(delta.size() <= max_file, "delta exceeds resource limit");
    auto crc = le(take(delta, 4));
    need(crc == ieee_crc32(delta.data(), delta.size()), "PSFX delta CRC mismatch");
    return delta;
}
} // namespace
std::vector<uint8_t> apply_delta(View source, View delta, bool baseless) {
    return decode(source, checked_patch(delta), baseless, false);
}
std::vector<uint8_t> apply_raw_delta(View source, View delta) {
    need(delta.size() <= max_file, "delta exceeds resource limit");
    return decode(source, delta, false, true); // PA30 as well
}
std::vector<uint8_t> apply_from_store(View delta, const BasisResolver &resolve, Bytes *reversal) {
    return decode({}, checked_patch(delta), false, false, &resolve, reversal);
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
std::vector<uint8_t> pack_dcs(View file) {
    constexpr size_t block = 1U << 20;
    need(!file.empty() && file.size() <= max_file, "invalid DCS input size");
    wimlib_compressor *raw = nullptr;
    need(!wimlib_create_compressor(WIMLIB_COMPRESSION_TYPE_LZMS, block, 0, &raw), "create LZMS encoder");
    std::unique_ptr<wimlib_compressor, decltype(&wimlib_free_compressor)> enc(raw, wimlib_free_compressor);
    Bytes out;
    auto put = [&](uint64_t v) {
        for (int i = 0; i < 4; ++i)
            out.push_back(uint8_t(v >> (8 * i)));
    };
    put(0x01534344);
    put((file.size() + block - 1) / block);
    put(file.size());
    Bytes tmp(block);
    for (size_t p = 0; p < file.size(); p += block) {
        auto n = std::min(block, file.size() - p);
        auto c = wimlib_compress(file.data() + p, n, tmp.data(), tmp.size(), enc.get());
        // Every DCS block seen holds LZMS; a block that does not compress has no reference.
        need(c > 0, "DCS block does not compress (unverified layout)");
        put(c + 4);
        put(n);
        out.insert(out.end(), tmp.begin(), tmp.begin() + c);
    }
    need(std::ranges::equal(unpack_dcs(out), file), "DCS round trip mismatch");
    return out;
}
std::vector<uint8_t> unpack_cix(View delta) {
    return decode({}, delta, true, true);
}
std::vector<uint8_t> unpack_cix(View basis, View delta) {
    return decode(basis, delta, false, true);
}
} // namespace psfx
