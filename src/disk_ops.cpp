// SPDX-License-Identifier: GPL-3.0-or-later
#include "disk_ops.hpp"
#include "crc32.hpp"
#include "disk.hpp"
#include "error_json.hpp"
#include "partition_nodes.hpp"
#include "uup.hpp"
#include "vhdx.hpp"
#include "vhdx_chain.hpp"
#include "volumes.h"
#include <chrono>
#include <exception>
#include <optional>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <json/json.h>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace wt_disk_ops {
namespace {

using u64 = uint64_t;

uint16_t rd16(const uint8_t *p) {
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}
uint32_t rd32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
u64 rd64(const uint8_t *p) {
    return u64(rd32(p)) | (u64(rd32(p + 4)) << 32);
}
void wr16(uint8_t *p, uint16_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
}
void wr32(uint8_t *p, uint32_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff;
    p[3] = (v >> 24) & 0xff;
}
void wr64(uint8_t *p, u64 v) {
    wr32(p, uint32_t(v));
    wr32(p + 4, uint32_t(v >> 32));
}

std::string to_lower(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string format_guid(const uint8_t g[16]) {
    char buf[40];
    std::snprintf(buf, sizeof(buf),
        "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        rd32(g), rd16(g + 4), rd16(g + 6), g[8], g[9],
        g[10], g[11], g[12], g[13], g[14], g[15]);
    return buf;
}

bool parse_guid(const std::string &s, std::array<uint8_t, 16> &out) {
    unsigned d1 = 0, d2 = 0, d3 = 0;
    unsigned b[8]{};
    if (std::sscanf(s.c_str(), "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
            &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11) {
        return false;
    }
    wr32(out.data(), d1);
    wr16(out.data() + 4, static_cast<uint16_t>(d2));
    wr16(out.data() + 6, static_cast<uint16_t>(d3));
    for (int i = 0; i < 8; ++i) out[8 + i] = static_cast<uint8_t>(b[i]);
    return true;
}

std::array<uint8_t, 16> resolve_gpt_type(const std::string &spec) {
    const std::string k = to_lower(spec);
    std::string guid;
    if (k.empty() || k == "basic" || k == "data" || k == "msftdata" || k == "ntfs" || k == "fat32" || k == "exfat")
        guid = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
    else if (k == "esp" || k == "efi")
        guid = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    else if (k == "linux" || k == "ext4" || k == "ext3" || k == "ext2" || k == "f2fs" || k == "btrfs")
        guid = "0fc63daf-8483-4772-8e79-3d69d8477de4";
    else if (k == "swap" || k == "linux-swap")
        guid = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f";
    else if (k == "recovery" || k == "winre")
        guid = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
    else if (k == "msr")
        guid = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
    else if (k == "lvm")
        guid = "e6d6d379-f507-44c2-a23c-238f2a3df928";
    else
        guid = spec;
    std::array<uint8_t, 16> out{};
    if (!parse_guid(guid, out))
        throw std::runtime_error("invalid GPT partition type: " + spec);
    return out;
}

uint8_t resolve_mbr_type(const std::string &spec, const std::string &fs_hint = "") {
    const std::string k = to_lower(spec.empty() ? fs_hint : spec);
    if (k.empty() || k == "basic" || k == "ntfs" || k == "exfat") return 0x07;
    if (k == "fat32") return 0x0c;
    if (k == "fat" || k == "fat16") return 0x0e;
    if (k == "esp" || k == "efi") return 0xef;
    if (k == "linux" || k == "ext4" || k == "ext3" || k == "ext2" || k == "f2fs" || k == "btrfs") return 0x83;
    if (k == "swap" || k == "linux-swap") return 0x82;
    if (k == "recovery" || k == "winre") return 0x27;
    if (k == "lvm") return 0x8e;
    char *end = nullptr;
    unsigned long v = std::strtoul(k.c_str(), &end, 0);
    if (end && *end == '\0' && v > 0 && v <= 0xff) return static_cast<uint8_t>(v);
    throw std::runtime_error("invalid MBR partition type: " + spec);
}

std::array<uint8_t, 16> random_guid() {
    std::array<uint8_t, 16> g{};
    if (getrandom(g.data(), g.size(), 0) != 16) {
        for (size_t i = 0; i < 16; ++i) g[i] = static_cast<uint8_t>(i * 37 + 11);
    }
    g[6] = (g[6] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    return g;
}

std::string utf16le_name(const uint8_t *p, size_t max_chars) {
    std::string out;
    for (size_t i = 0; i < max_chars; ++i) {
        uint32_t ch = rd16(p + i * 2);
        if (ch == 0) break;
        if (ch >= 0xd800 && ch < 0xe000) {
            const uint32_t low = i + 1 < max_chars ? rd16(p + (i + 1) * 2) : 0;
            if (ch < 0xdc00 && low >= 0xdc00 && low < 0xe000) {
                ch = 0x10000 + ((ch - 0xd800) << 10) + (low - 0xdc00);
                ++i;
            } else {
                ch = 0xfffd; // unpaired surrogate
            }
        }
        if (ch < 0x80) {
            out.push_back(static_cast<char>(ch));
            continue;
        }
        const int extra = ch < 0x800 ? 1 : ch < 0x10000 ? 2 : 3;
        static constexpr uint8_t lead[] = {0, 0xc0, 0xe0, 0xf0};
        out.push_back(static_cast<char>(lead[extra] | (ch >> (6 * extra))));
        for (int k = extra - 1; k >= 0; --k)
            out.push_back(static_cast<char>(0x80 | ((ch >> (6 * k)) & 0x3f)));
    }
    return out;
}

// UTF-8 to code points; throws on malformed input.
std::vector<uint32_t> decode_utf8(const std::string &s) {
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();) {
        const uint8_t c = static_cast<uint8_t>(s[i++]);
        const int extra = c < 0x80 ? 0 : (c & 0xe0) == 0xc0 ? 1 : (c & 0xf0) == 0xe0 ? 2 : (c & 0xf8) == 0xf0 ? 3 : -1;
        uint32_t ch = extra <= 0 ? c : c & (0x3fu >> extra);
        bool ok = extra >= 0;
        for (int k = 0; ok && k < extra; ++k) {
            ok = i < s.size() && (static_cast<uint8_t>(s[i]) & 0xc0) == 0x80;
            if (ok) ch = (ch << 6) | (static_cast<uint8_t>(s[i++]) & 0x3f);
        }
        static constexpr uint32_t least[] = {0, 0x80, 0x800, 0x10000};
        if (!ok || ch < least[extra] || ch > 0x10ffff || (ch >= 0xd800 && ch < 0xe000))
            throw std::runtime_error("label is not valid UTF-8");
        out.push_back(ch);
    }
    return out;
}

void write_utf16le_name(uint8_t *p, size_t max_chars, const std::string &name) {
    const auto chars = decode_utf8(name);
    std::memset(p, 0, max_chars * 2);
    size_t at = 0;
    for (const uint32_t ch : chars) {
        const size_t units = ch >= 0x10000 ? 2 : 1;
        if (at + units > max_chars) break;
        if (units == 2) {
            wr16(p + at * 2, uint16_t(0xd800 + ((ch - 0x10000) >> 10)));
            wr16(p + at * 2 + 2, uint16_t(0xdc00 + ((ch - 0x10000) & 0x3ff)));
        } else {
            wr16(p + at * 2, uint16_t(ch));
        }
        at += units;
    }
}

// Refuse a label the filesystem cannot store, before anything is written.
void check_volume_label(const std::string &fs_in, const std::string &label) {
    const std::string fs = to_lower(fs_in);
    const auto chars = decode_utf8(label);
    if (fs == "fat32") {
        if (chars.size() > 11) throw std::runtime_error("a FAT32 volume label has at most 11 characters");
        for (const uint32_t ch : chars) {
            if (ch < 0x20 || ch > 0x7e || std::strchr("\"*+,./:;<=>?[\\]|", static_cast<int>(ch)))
                throw std::runtime_error("a FAT32 volume label may only contain letters, digits, spaces and simple ASCII signs");
        }
        if (!label.empty() && label[0] == ' ')
            throw std::runtime_error("a FAT32 volume label cannot start with a space");
    } else if (fs == "ntfs") {
        size_t units = 0;
        for (const uint32_t ch : chars) units += ch >= 0x10000 ? 2 : 1;
        if (units > 32) throw std::runtime_error("an NTFS volume label has at most 32 characters");
    }
}

struct FsProbe {
    std::string fs = "unknown";
    bool bitlocker = false;
    bool ntfs_dirty = false;
    bool ntfs_hibernated = false;
    uint32_t sector_size = 512;
    int64_t used_bytes = -1;
    int64_t ntfs_min_bytes = -1;
};

// Without [measure] an NTFS volume is only recognized: looking into it reads the whole bitmap and MFT.
FsProbe probe_fs(Disk &d, u64 offset, u64 size, bool measure = true) {
    FsProbe p;
    if (size < 4096 || offset + 4096 > d.size) return p;
    uint8_t sec[4096]{};
    d.read(offset, sec, sizeof(sec));
    if (std::memcmp(sec + 3, "-FVE-FS-", 8) == 0) {
        p.fs = "bitlocker";
        p.bitlocker = true;
        return p;
    }
    if (std::memcmp(sec + 3, "NTFS    ", 8) == 0) {
        p.fs = "ntfs";
        const uint16_t bps = rd16(sec + 11);
        p.sector_size = (bps == 4096) ? 4096u : 512u;
        if (!measure) return p;
        const auto np = probe_slice_ntfs(d, offset, size, p.sector_size);
        p.ntfs_dirty = np.is_dirty;
        p.ntfs_hibernated = np.is_hibernated;
        if (np.ok) {
            p.used_bytes = np.used_bytes;
            p.ntfs_min_bytes = np.min_bytes;
        }
        return p;
    }
    if (std::memcmp(sec + 3, "EXFAT   ", 8) == 0) {
        p.fs = "exfat";
        return p;
    }
    if (std::memcmp(sec + 82, "FAT32   ", 8) == 0) {
        p.fs = "fat32";
        const uint16_t bps = rd16(sec + 11);
        const uint8_t spc = sec[13];
        const uint16_t rsvd = rd16(sec + 14);
        const uint8_t nfats = sec[16];
        const uint32_t fatsz = rd32(sec + 36);
        const uint32_t totsec = rd32(sec + 32);
        const uint16_t fsinfo_sec = rd16(sec + 48);
        if (bps >= 512 && spc > 0 && fsinfo_sec > 0 && u64(fsinfo_sec + 1) * bps <= size) {
            std::vector<uint8_t> fsi(bps);
            d.read(offset + u64(fsinfo_sec) * bps, fsi.data(), bps);
            if (rd32(fsi.data()) == 0x41615252u && rd32(fsi.data() + 484) == 0x61417272u) {
                const uint32_t free_cnt = rd32(fsi.data() + 488);
                const u64 data_secs = totsec > u64(rsvd) + u64(nfats) * fatsz
                    ? (totsec - u64(rsvd) - u64(nfats) * fatsz) : 0;
                const u64 total_clusters = data_secs / spc;
                if (free_cnt != 0xFFFFFFFFu && free_cnt <= total_clusters) {
                    p.used_bytes = static_cast<int64_t>((total_clusters - free_cnt) * u64(spc) * bps);
                }
            }
        }
        return p;
    }
    if (std::memcmp(sec + 54, "FAT16   ", 8) == 0 || std::memcmp(sec + 54, "FAT12   ", 8) == 0
        || std::memcmp(sec + 54, "FAT     ", 8) == 0) {
        p.fs = "fat";
        return p;
    }
    if (rd16(sec + 1080) == 0xEF53) {
        const uint32_t compat = rd32(sec + 1024 + 92);
        const uint32_t incompat = rd32(sec + 1024 + 96);
        if ((incompat & 0x40u) || (incompat & 0x80u)) p.fs = "ext4";
        else if (compat & 0x04u) p.fs = "ext3";
        else p.fs = "ext2";
        const uint32_t log_bs = rd32(sec + 1024 + 24);
        if (log_bs <= 6) {
            const u64 bs = 1024ULL << log_bs;
            const bool is64 = (incompat & 0x80u) != 0;
            u64 total_blk = rd32(sec + 1024 + 4);
            u64 free_blk = rd32(sec + 1024 + 12);
            if (is64) {
                total_blk |= u64(rd32(sec + 1024 + 336)) << 32;
                free_blk |= u64(rd32(sec + 1024 + 344)) << 32;
            }
            if (total_blk >= free_blk) {
                p.used_bytes = static_cast<int64_t>((total_blk - free_blk) * bs);
            }
        }
        return p;
    }
    if (rd32(sec + 1024) == 0xF2F52010u) {
        p.fs = "f2fs";
        return p;
    }
    if (std::memcmp(sec + 4086, "SWAPSPACE2", 10) == 0 || std::memcmp(sec + 4086, "SWAP-SPACE", 10) == 0) {
        p.fs = "swap";
        return p;
    }
    if (size >= 65608 && offset + 65608 <= d.size) {
        uint8_t bm[8]{};
        d.read(offset + 65600, bm, sizeof(bm));
        if (std::memcmp(bm, "_BHRfS_M", 8) == 0) {
            p.fs = "btrfs";
            return p;
        }
    }
    return p;
}

Json::Value compute_unallocated_regions(u64 first_usable, u64 last_usable, uint32_t ss,
                                        std::vector<std::pair<u64, u64>> spans) {
    Json::Value regions(Json::arrayValue);
    if (last_usable < first_usable) return regions;
    std::sort(spans.begin(), spans.end());
    u64 cursor = first_usable;
    const u64 min_gap_lbas = (1024ULL * 1024ULL) / ss;
    for (const auto &[s, e] : spans) {
        if (s > cursor && (s - cursor) >= min_gap_lbas) {
            Json::Value g(Json::objectValue);
            g["startLba"] = Json::UInt64(cursor);
            g["endLba"] = Json::UInt64(s - 1);
            g["startBytes"] = Json::UInt64(cursor * ss);
            g["sizeBytes"] = Json::UInt64((s - cursor) * ss);
            regions.append(std::move(g));
        }
        if (e + 1 > cursor) cursor = e + 1;
    }
    if (last_usable >= cursor && (last_usable - cursor + 1) >= min_gap_lbas) {
        Json::Value g(Json::objectValue);
        g["startLba"] = Json::UInt64(cursor);
        g["endLba"] = Json::UInt64(last_usable);
        g["startBytes"] = Json::UInt64(cursor * ss);
        g["sizeBytes"] = Json::UInt64((last_usable - cursor + 1) * ss);
        regions.append(std::move(g));
    }
    return regions;
}

Json::Value available_formatters();
u64 compute_min_shrink_bytes(const FsProbe &fs, u64 size_bytes);

Json::Value inspect_partitions(Disk &d, bool measure = true) {
    Json::Value root(Json::objectValue);
    root["virtualSize"] = Json::UInt64(d.size);
    Json::Value parts(Json::arrayValue);
    std::vector<std::pair<u64, u64>> spans;

    uint32_t ss = 512;
    bool is_gpt = false;
    u64 max_end_lba = 0;
    u64 first_usable = 2048;
    u64 last_usable = d.size / 512 > 34 ? (d.size / 512 - 34) : 0;

    for (uint32_t candidate : {512u, 4096u}) {
        if (d.size < u64(candidate) * 68) continue;
        std::vector<uint8_t> hdr(candidate);
        d.read(candidate, hdr.data(), candidate);
        if (std::memcmp(hdr.data(), "EFI PART", 8) == 0) {
            ss = candidate;
            is_gpt = true;
            const u64 part_lba = rd64(hdr.data() + 72);
            const uint32_t count = std::min<uint32_t>(rd32(hdr.data() + 80), 256);
            const uint32_t esz = rd32(hdr.data() + 84);
            first_usable = rd64(hdr.data() + 40);
            last_usable = rd64(hdr.data() + 48);
            const u64 disk_last = d.size / ss > 34 ? (d.size / ss - 34) : last_usable;
            if (disk_last > last_usable) last_usable = disk_last;
            root["sectorSize"] = ss;
            root["tableType"] = "gpt";
            root["firstUsableLba"] = Json::UInt64(first_usable);
            root["lastUsableLba"] = Json::UInt64(last_usable);
            if (esz >= 128 && esz <= 512 && part_lba * ss + u64(count) * esz <= d.size) {
                std::vector<uint8_t> table(u64(count) * esz);
                d.read(part_lba * ss, table.data(), table.size());
                for (uint32_t i = 0; i < count; ++i) {
                    const uint8_t *e = table.data() + u64(i) * esz;
                    bool zero = true;
                    for (int b = 0; b < 16; ++b) if (e[b] != 0) { zero = false; break; }
                    if (zero) continue;
                    const u64 first = rd64(e + 32);
                    const u64 last = rd64(e + 40);
                    if (last < first) continue;
                    const u64 attrs = rd64(e + 48);
                    max_end_lba = std::max(max_end_lba, last);
                    spans.emplace_back(first, last);
                    const std::string tguid = format_guid(e);
                    const u64 start_bytes = first * ss;
                    const u64 size_bytes = (last - first + 1) * ss;
                    const auto fs = probe_fs(d, start_bytes, size_bytes, measure);
                    Json::Value p(Json::objectValue);
                    p["index"] = static_cast<int>(i + 1);
                    p["startLba"] = Json::UInt64(first);
                    p["endLba"] = Json::UInt64(last);
                    p["startBytes"] = Json::UInt64(start_bytes);
                    p["sizeBytes"] = Json::UInt64(size_bytes);
                    p["aligned"] = (start_bytes % (1024ULL * 1024ULL) == 0);
                    p["typeGuid"] = tguid;
                    p["partGuid"] = format_guid(e + 16);
                    p["name"] = utf16le_name(e + 56, 36);
                    p["fsType"] = fs.fs;
                    p["usedBytes"] = Json::Int64(fs.used_bytes);
                    p["minShrinkBytes"] = Json::UInt64(compute_min_shrink_bytes(fs, size_bytes));
                    p["isBitLocker"] = fs.bitlocker;
                    p["isDirty"] = fs.ntfs_dirty;
                    p["isHibernated"] = fs.ntfs_hibernated;
                    p["isRecovery"] = (tguid == "de94bba4-06d1-4d40-a16a-bfd50179d6ac");
                    p["attributes"] = Json::UInt64(attrs);
                    Json::Value flags(Json::arrayValue);
                    if (tguid == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b") flags.append("esp");
                    if (tguid == "de94bba4-06d1-4d40-a16a-bfd50179d6ac") flags.append("recovery");
                    if (attrs & (1ULL << 2)) flags.append("boot");
                    if (attrs & (1ULL << 60)) flags.append("readonly");
                    if (attrs & (1ULL << 62)) flags.append("hidden");
                    p["flags"] = std::move(flags);
                    parts.append(std::move(p));
                }
            }
            const u64 tail_lbas = last_usable > max_end_lba ? (last_usable - max_end_lba) : 0;
            root["unallocatedTailBytes"] = Json::UInt64(tail_lbas * ss);
            root["unallocatedRegions"] = compute_unallocated_regions(
                std::max<u64>(first_usable, (1024ULL * 1024ULL) / ss), last_usable, ss, spans);
            break;
        }
    }

    if (!is_gpt) {
        root["sectorSize"] = 512;
        uint8_t mbr[512]{};
        d.read(0, mbr, 512);
        const u64 total_lbas = d.size / 512;
        const u64 mbr_last = total_lbas > 1 ? std::min<u64>(total_lbas - 1, UINT32_MAX) : 0;
        root["firstUsableLba"] = Json::UInt64(2048);
        root["lastUsableLba"] = Json::UInt64(mbr_last);
        if (mbr[510] == 0x55 && mbr[511] == 0xaa) {
            root["tableType"] = "mbr";
            for (int i = 0; i < 4; ++i) {
                const uint8_t *e = mbr + 446 + i * 16;
                if (e[4] == 0) continue;
                const u64 first = rd32(e + 8);
                const u64 secs = rd32(e + 12);
                if (!secs) continue;
                const u64 last = first + secs - 1;
                max_end_lba = std::max(max_end_lba, last);
                spans.emplace_back(first, last);
                const u64 start_bytes = first * 512;
                const u64 size_bytes = secs * 512;
                const auto fs = probe_fs(d, start_bytes, size_bytes, measure);
                Json::Value p(Json::objectValue);
                p["index"] = i + 1;
                p["startLba"] = Json::UInt64(first);
                p["endLba"] = Json::UInt64(last);
                p["startBytes"] = Json::UInt64(start_bytes);
                p["sizeBytes"] = Json::UInt64(size_bytes);
                p["aligned"] = (start_bytes % (1024ULL * 1024ULL) == 0);
                p["mbrType"] = static_cast<int>(e[4]);
                p["name"] = "";
                p["fsType"] = fs.fs;
                p["usedBytes"] = Json::Int64(fs.used_bytes);
                p["minShrinkBytes"] = Json::UInt64(compute_min_shrink_bytes(fs, size_bytes));
                p["isBitLocker"] = fs.bitlocker;
                    p["isDirty"] = fs.ntfs_dirty;
                    p["isHibernated"] = fs.ntfs_hibernated;
                p["isRecovery"] = (e[4] == 0x27);
                Json::Value flags(Json::arrayValue);
                if (e[0] == 0x80) flags.append("boot");
                if (e[4] == 0xef) flags.append("esp");
                p["flags"] = std::move(flags);
                parts.append(std::move(p));
            }
            root["unallocatedTailBytes"] = Json::UInt64(total_lbas > max_end_lba + 1 ? (total_lbas - max_end_lba - 1) * 512 : 0);
            root["unallocatedRegions"] = compute_unallocated_regions(2048, mbr_last, 512, spans);
        } else {
            root["tableType"] = "none";
            root["unallocatedTailBytes"] = Json::UInt64(d.size);
            root["unallocatedRegions"] = compute_unallocated_regions(2048, mbr_last, 512, {});
        }
    }
    root["partitions"] = std::move(parts);
    root["formatters"] = available_formatters();
    return root;
}

// One of the two copies of a GPT: its header is at sector `at`.
struct GptCopy {
    bool sound = false;
    u64 other = 0; // where it says that the other copy is
    u64 table = 0, first_usable = 0;
    uint32_t count = 0, each = 0;
    std::array<uint8_t, 16> id{};
    std::string disk_guid;
    std::vector<uint8_t> entries;
};
GptCopy read_gpt_copy(Disk &d, uint32_t ss, u64 at) {
    GptCopy out;
    if (at < 1 || at >= d.size / ss) return out;
    std::vector<uint8_t> h(ss);
    d.read(at * ss, h.data(), ss);
    if (std::memcmp(h.data(), "EFI PART", 8) != 0) return out;
    const uint32_t length = rd32(&h[12]);
    out.count = rd32(&h[80]), out.each = rd32(&h[84]);
    out.table = rd64(&h[72]), out.first_usable = rd64(&h[40]);
    out.other = rd64(&h[32]);
    if (length < 92 || length > ss || rd64(&h[24]) != at || out.each < 128 || out.each > 4096 || !out.count || out.count > 4096
        || out.table < 2 || out.table > d.size / ss || u64(out.count) * out.each > d.size - out.table * ss) return out;
    std::memcpy(out.id.data(), &h[56], 16);
    out.disk_guid = format_guid(&h[56]);
    out.entries.resize(size_t(out.count) * out.each);
    d.read(out.table * ss, out.entries.data(), out.entries.size());
    const uint32_t crc = rd32(&h[16]);
    std::memset(&h[16], 0, 4);
    out.sound = crc == ieee_crc32(h.data(), length) && rd32(&h[88]) == ieee_crc32(out.entries.data(), out.entries.size());
    return out;
}

struct TableState {
    bool is_gpt = false;
    bool is_mbr = false;
    uint32_t ss = 512;
    std::array<uint8_t, 16> disk_id{};
    uint32_t gpt_count = 128;
    u64 gpt_table = 2, first_usable = 0; // where they are on this disk: boards have their loader around them
    std::vector<uint8_t> gpt_entries;
    std::array<uint8_t, 512> mbr{};
};

// The sector before a GPT: the code in it, which a BIOS starts, stays, and so does an MBR that lists more than the GPT.
void write_protective_mbr(Disk &d, uint32_t ss, u64 last) {
    std::vector<uint8_t> mbr(ss);
    d.read(0, mbr.data(), ss);
    int used = 0, protective = -1;
    for (int i = 0; i < 4; ++i)
        if (const uint8_t type = mbr[450 + i * 16]) {
            ++used;
            if (type == 0xee) protective = i;
        }
    const bool there = mbr[510] == 0x55 && mbr[511] == 0xaa && protective >= 0;
    if (there && used > 1) return;
    uint8_t *e = &mbr[446 + (there ? protective : 0) * 16];
    if (!there) {
        std::memset(&mbr[446], 0, 64);
        e[2] = 2, e[4] = 0xee;
        std::memset(e + 5, 0xff, 3);
        wr32(e + 8, 1);
        mbr[510] = 0x55, mbr[511] = 0xaa;
    }
    wr32(e + 12, static_cast<uint32_t>(std::min<u64>(last, UINT32_MAX)));
    d.write(0, mbr.data(), ss);
}

// Both copies, the one at the end first: until it is on the disk, the first one is as it was.
void write_gpt(Disk &d, const TableState &st, u64 target_disk_bytes = 0) {
    const uint32_t ss = st.ss;
    const u64 eff_size = target_disk_bytes ? target_disk_bytes : d.size;
    if (eff_size > d.size || eff_size < u64(ss) * 68)
        disk_damaged("gpt", "range", "a disk of " + std::to_string(eff_size) + " bytes is too small for a GPT partition table");
    const u64 last = eff_size / ss - 1;
    const u64 table_secs = (u64(st.gpt_count) * 128 + ss - 1) / ss;
    auto emit = [&](u64 cur, u64 alt, u64 ent_lba) {
        std::vector<uint8_t> h(ss, 0);
        std::memcpy(h.data(), "EFI PART", 8);
        wr32(&h[8], 0x10000);
        wr32(&h[12], 92);
        wr64(&h[24], cur);
        wr64(&h[32], alt);
        wr64(&h[40], st.first_usable ? st.first_usable : 2 + table_secs);
        wr64(&h[48], last - table_secs - 1);
        std::memcpy(&h[56], st.disk_id.data(), 16);
        wr64(&h[72], ent_lba);
        wr32(&h[80], st.gpt_count);
        wr32(&h[84], 128);
        wr32(&h[88], ieee_crc32(st.gpt_entries.data(), st.gpt_entries.size()));
        wr32(&h[16], ieee_crc32(h.data(), 92));
        d.write(ent_lba * ss, st.gpt_entries.data(), st.gpt_entries.size());
        d.write(cur * ss, h.data(), ss);
    };
    emit(last, 1, last - table_secs);
    d.sync();
    write_protective_mbr(d, ss, last);
    emit(1, last, st.gpt_table);
    d.sync();
}

[[noreturn]] void no_table() {
    throw UserError("disk_layout_unsupported", opened_disk_path() + ": the disk has no GPT or MBR partition table; create one first",
                    {{"path", opened_disk_path()}, {"expected", "a GPT or MBR partition table"}, {"found", 0}});
}
[[noreturn]] void no_partition(const TableState &st, int number) {
    unsigned used = 0;
    for (uint32_t i = 0; st.is_gpt && i < st.gpt_count; ++i)
        used += rd64(st.gpt_entries.data() + u64(i) * 128 + 32) != 0;
    for (int i = 0; st.is_mbr && i < 4; ++i)
        used += st.mbr[446 + i * 16 + 4] != 0;
    throw UserError("partition_not_found",
                    opened_disk_path() + ": there is no partition " + std::to_string(number) + "; the disk has " +
                        std::to_string(used),
                    {{"path", opened_disk_path()}, {"partition", number > 0 ? number : 0}, {"count", used}});
}
// `what` cannot get `requested` bytes; [min, max] can be had, `current` is what it has.
[[noreturn]] void bad_size(const std::string &what, u64 requested, u64 min, u64 max, u64 current, const std::string &why = {}) {
    auto n = [](u64 v) { return std::to_string(v); };
    throw UserError("resize_out_of_range",
                    opened_disk_path() + ": cannot make " + what + " " + n(requested) + " bytes; " +
                        (min <= max ? n(min) + " to " + n(max) + " are possible" : std::string("no size is possible")) + ", it has " +
                        n(current) + (why.empty() ? "" : "; " + why),
                    {{"path", opened_disk_path()}, {"requested", requested}, {"min", min}, {"max", max}, {"current", current}});
}

void take_gpt(TableState &st, const GptCopy &from) {
    if (from.each != 128)
        throw UserError("disk_layout_unsupported", opened_disk_path() + ": its GPT has entries of " + std::to_string(from.each) + " bytes",
                        {{"path", opened_disk_path()}, {"expected", "entries of 128 bytes"}, {"found", from.each}});
    st.is_gpt = true;
    st.gpt_count = from.count;
    st.disk_id = from.id;
    st.gpt_entries = from.entries;
    st.first_usable = from.first_usable;
}
// The table that is to be changed. One that is damaged is not: what is written then would also go over the copy that is
// whole. [whole] false: only what is there, as far as it can be told.
TableState read_table_state(Disk &d, bool whole = true) {
    TableState st;
    st.ss = d.logical_sector ? d.logical_sector : 512;
    for (uint32_t cand : {st.ss, 512u, 4096u}) {
        if (d.size < u64(cand) * 68) continue;
        std::vector<uint8_t> hdr(cand);
        d.read(cand, hdr.data(), cand);
        if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) continue;
        st.ss = cand;
        const auto first = read_gpt_copy(d, cand, 1);
        if (first.sound) {
            take_gpt(st, first);
            st.gpt_table = first.table;
            return st;
        }
        if (whole)
            disk_damaged("gpt_primary", "checksum", "its GPT partition table is damaged; `disk repair-table` takes it from the copy at the end");
        st.is_gpt = true;
        st.gpt_entries.assign(u64(st.gpt_count) * 128, 0);
        return st;
    }
    d.read(0, st.mbr.data(), 512);
    if (st.mbr[510] == 0x55 && st.mbr[511] == 0xaa) {
        for (int i = 0; whole && i < 4; ++i)
            if (st.mbr[450 + i * 16] == 0xee)
                disk_damaged("gpt_primary", "missing", "its MBR belongs to a GPT that is not there; `disk repair-table` takes it from the copy at the end");
        st.is_mbr = true;
        st.ss = 512;
    }
    return st;
}

// disk repair-table DISK: a GPT with one copy damaged, or not at the end of the disk, from the one that is whole.
Json::Value op_repair_table(Disk &d) {
    // A copy at the end alone may be left from before the disk got an MBR, or a file system without any table.
    const auto st = read_table_state(d, false);
    if (!st.is_gpt && (!st.is_mbr || (st.mbr[450] != 0xee && st.mbr[466] != 0xee && st.mbr[482] != 0xee && st.mbr[498] != 0xee)))
        throw UserError("disk_layout_unsupported", opened_disk_path() + ": the disk has no GPT",
                        {{"path", opened_disk_path()}, {"expected", "a GPT"}, {"found", st.is_mbr ? "an MBR" : "no partition table"}});
    for (uint32_t ss : {d.logical_sector ? d.logical_sector : 512u, 512u, 4096u}) {
        if (d.size < u64(ss) * 68) continue;
        const u64 end = d.size / ss - 1;
        const auto first = read_gpt_copy(d, ss, 1);
        auto second = read_gpt_copy(d, ss, first.sound ? first.other : end);
        const bool at_end = !first.sound || first.other == end;
        if (!first.sound && !second.sound) continue;
        TableState st;
        st.ss = ss;
        take_gpt(st, first.sound ? first : second);
        if (first.sound) st.gpt_table = first.table;
        const u64 last_usable = end - (u64(st.gpt_count) * 128 + ss - 1) / ss - 1;
        for (uint32_t i = 0; i < st.gpt_count; ++i)
            if (const u64 last = rd64(st.gpt_entries.data() + u64(i) * 128 + 40); last > last_usable)
                disk_damaged("gpt", "range", "partition " + std::to_string(i + 1) + " ends after the end of the disk");
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["source"] = first.sound ? "primary" : "backup";
        const bool good = first.sound && second.sound && at_end && first.id == second.id && first.entries == second.entries;
        out["changed"] = !good;
        if (!good) write_gpt(d, st);
        return out;
    }
    disk_damaged("gpt", "checksum", "neither copy of its GPT partition table is whole");
}

std::string self_exe_dir() {
    char buf[4096]{};
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    std::string p(buf, static_cast<size_t>(n));
    const auto slash = p.find_last_of('/');
    if (slash == std::string::npos) return {};
    return p.substr(0, slash + 1);
}

// The programs Android comes with are not trusted, whichever way wintool was
// built: there /bin is /system/bin.
bool on_android() {
#ifdef __ANDROID__
    return true;
#else
    return access("/system/build.prop", F_OK) == 0 || access("/system/bin/app_process", F_OK) == 0 || std::getenv("ANDROID_ROOT");
#endif
}

// Where mke2fs and the like may come from: WINTOOL_TOOLS_DIR alone when it is
// set; otherwise wintool's own folder, and on a usual Linux the system's.
std::vector<std::string> tool_dirs() {
    if (const char *own = std::getenv("WINTOOL_TOOLS_DIR"); own && *own)
        return {std::string(own) + "/"};
    std::vector<std::string> dirs;
    const std::string exe_dir = self_exe_dir();
    if (!on_android()) {
        if (!exe_dir.empty()) dirs.push_back(exe_dir);
        for (const char *dir : {"/sbin/", "/usr/sbin/", "/usr/bin/", "/bin/"}) dirs.emplace_back(dir);
        return dirs;
    }
    // Only an app's private or installed files, never a part of the system.
    if (exe_dir.starts_with("/data/")) dirs.push_back(exe_dir);
    return dirs;
}

// An APK installs a program only under a name such as libmke2fs.so.
std::string find_mkfs_bin(std::initializer_list<const char *> names) {
    for (const auto &dir : tool_dirs())
        for (const char *name : names)
            for (const std::string &file : {std::string(name), "lib" + std::string(name) + ".so"}) {
                const std::string p = dir + file;
                struct stat st{};
                if (stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode) && access(p.c_str(), X_OK) == 0) return p;
            }
    return {};
}

Json::Value available_formatters() {
    Json::Value out(Json::arrayValue);
    out.append("ntfs");
    out.append("fat32");
    out.append("swap");
    if (!find_mkfs_bin({"mke2fs", "mkfs.ext4"}).empty()) {
        out.append("ext4");
        out.append("ext3");
        out.append("ext2");
    }
    if (!find_mkfs_bin({"mkfs.exfat", "mkexfatfs"}).empty()) out.append("exfat");
    if (!find_mkfs_bin({"mkfs.f2fs", "make_f2fs"}).empty()) out.append("f2fs");
    if (!find_mkfs_bin({"mkfs.btrfs"}).empty()) out.append("btrfs");
    return out;
}

// Refuse a file system that cannot be made here, before anything is written.
void check_formatter(const std::string &fs_in) {
    const std::string fs = to_lower(fs_in);
    if (fs.empty() || fs == "none" || fs == "unformatted" || fs == "linux-swap") return;
    std::string allowed;
    for (const auto &f : available_formatters()) {
        if (f.asString() == fs) return;
        allowed += f.asString() + ", ";
    }
    argument_invalid("--fs", fs, allowed + "none");
}

u64 compute_min_shrink_bytes(const FsProbe &fs, u64 size_bytes) {
    const std::string &kind = fs.fs;
    if (kind == "ext4" || kind == "ext3" || kind == "ext2") {
        if (find_mkfs_bin({"e2fsck", "fsck.ext4"}).empty() || find_mkfs_bin({"resize2fs"}).empty()) {
            return size_bytes;
        }
        return fs.used_bytes >= 0
            ? std::min(size_bytes, std::max<u64>(16ULL << 20, static_cast<u64>(fs.used_bytes) + (16ULL << 20)))
            : std::min(size_bytes, u64(16ULL << 20));
    }
    if (kind == "ntfs") {
        if (fs.bitlocker || fs.ntfs_dirty || fs.ntfs_hibernated || fs.ntfs_min_bytes < 0) {
            return size_bytes;
        }
        return std::min(size_bytes, std::max<u64>(16ULL << 20, static_cast<u64>(fs.ntfs_min_bytes) + (8ULL << 20)));
    }
    if (kind.empty() || kind == "unformatted" || kind == "raw" || kind == "unknown") {
        return std::min(size_bytes, u64(16ULL << 20));
    }
    // Non-shrinkable filesystems (FAT32, exFAT, f2fs, btrfs, swap).
    return size_bytes;
}

int run_tool(const std::vector<std::string> &argv) {
    pid_t pid = fork();
    if (pid < 0) throw std::runtime_error("fork failed");
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        // Some of them look at the name they are called by: libfsck.f2fs.so is fsck.f2fs.
        std::string name = argv[0].substr(argv[0].rfind('/') + 1);
        if (name.starts_with("lib") && name.ends_with(".so")) name = name.substr(3, name.size() - 6);
        std::vector<char *> cargs;
        for (const auto &a : argv) cargs.push_back(const_cast<char *>(a.c_str()));
        cargs[0] = name.data();
        cargs.push_back(nullptr);
        execv(argv[0].c_str(), cargs.data());
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

void format_slice_swap(Disk &d, u64 start_bytes, u64 size_bytes, const std::string &label) {
    if (size_bytes < 40960) throw std::runtime_error("swap partition must be at least 40 KiB");
    std::vector<uint8_t> page(4096, 0);
    const u64 pages = size_bytes / 4096;
    wr32(page.data() + 1024, 1); // version = 1
    wr32(page.data() + 1028, static_cast<uint32_t>(std::min<u64>(pages - 1, UINT32_MAX))); // last_page
    wr32(page.data() + 1032, 0); // nr_badpages
    const auto uuid = random_guid();
    std::memcpy(page.data() + 1036, uuid.data(), 16);
    const size_t n = std::min<size_t>(label.size(), 15);
    if (n > 0) std::memcpy(page.data() + 1052, label.data(), n);
    std::memcpy(page.data() + 4086, "SWAPSPACE2", 10);
    d.write(start_bytes, page.data(), page.size());
    d.sync();
}

struct TempSliceFile {
    int fd = -1;
    std::string path;
    ~TempSliceFile() {
        if (fd >= 0) close(fd);
        if (!path.empty()) unlink(path.c_str());
    }
    TempSliceFile() = default;
    TempSliceFile(const TempSliceFile &) = delete;
    TempSliceFile &operator=(const TempSliceFile &) = delete;
    TempSliceFile(TempSliceFile &&o) noexcept : fd(o.fd), path(std::move(o.path)) { o.fd = -1; }
};

std::string parent_dir_of(const std::string &p) {
    const auto slash = p.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return p.substr(0, slash);
}

TempSliceFile create_temp_slice_file(const std::string &preferred_dir, const char *prefix,
                                     u64 min_free_bytes, u64 sparse_size_bytes) {
    std::vector<std::string> dirs;
    if (const char *env_tmp = std::getenv("WINTOOL_TMPDIR"); env_tmp && *env_tmp)
        dirs.emplace_back(env_tmp);
    if (!preferred_dir.empty()) dirs.push_back(preferred_dir);
    dirs.emplace_back("/tmp");
    dirs.emplace_back("/data/local/tmp");

    bool saw_low_space = false;
    bool saw_non_sparse = false;
    for (const auto &dir : dirs) {
        struct statvfs vfs{};
        if (statvfs(dir.c_str(), &vfs) != 0) continue;
        const u64 avail = u64(vfs.f_bavail) * u64(vfs.f_frsize);
        if (avail < min_free_bytes) {
            saw_low_space = true;
            continue;
        }
        std::string tmpl = dir + "/." + prefix + "_XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        int fd = mkstemp(buf.data());
        if (fd < 0) continue;
        if (sparse_size_bytes > 0) {
            if (ftruncate(fd, static_cast<off_t>(sparse_size_bytes)) != 0) {
                close(fd);
                unlink(buf.data());
                saw_low_space = true;
                continue;
            }
            if (sparse_size_bytes >= (1ULL << 20)) {
                struct stat st{};
                if (fstat(fd, &st) == 0 && static_cast<u64>(st.st_blocks) * 512ULL >= sparse_size_bytes / 2) {
                    close(fd);
                    unlink(buf.data());
                    saw_non_sparse = true;
                    continue;
                }
            }
        }
        TempSliceFile out;
        out.fd = fd;
        out.path.assign(buf.data());
        return out;
    }
    if (saw_non_sparse)
        throw std::runtime_error("no sparse-capable temporary directory available for filesystem staging");
    if (saw_low_space)
        throw std::runtime_error("insufficient free space for temporary filesystem staging file");
    throw std::runtime_error("cannot create temporary staging file in disk directory or tmp");
}

void format_slice_via_sparse_mkfs(Disk &d, const std::string &work_dir, u64 start_bytes, u64 size_bytes,
                                  const std::string &fs, const std::string &label) {
    std::string bin;
    std::vector<std::string> argv;
    auto tmp = create_temp_slice_file(work_dir, "wintool_mkfs", 64ULL << 20, size_bytes);
    const int tfd = tmp.fd;
    const std::string &tpath = tmp.path;

    if (fs == "ext4" || fs == "ext3" || fs == "ext2") {
        bin = find_mkfs_bin({"mke2fs", "mkfs.ext4"});
        if (bin.empty()) throw std::runtime_error("mke2fs binary not found");
        argv = {bin, "-q", "-t", fs, "-F"};
        if (!label.empty()) { argv.push_back("-L"); argv.push_back(label); }
        argv.push_back(tpath);
    } else if (fs == "exfat") {
        bin = find_mkfs_bin({"mkfs.exfat", "mkexfatfs"});
        if (bin.empty()) throw std::runtime_error("mkfs.exfat binary not found");
        argv = {bin};
        if (!label.empty()) { argv.push_back("-L"); argv.push_back(label); }
        argv.push_back(tpath);
    } else if (fs == "f2fs") {
        bin = find_mkfs_bin({"mkfs.f2fs", "make_f2fs"});
        if (bin.empty()) throw std::runtime_error("mkfs.f2fs binary not found");
        argv = {bin, "-f"};
        if (!label.empty()) { argv.push_back("-l"); argv.push_back(label); }
        argv.push_back(tpath);
    } else if (fs == "btrfs") {
        bin = find_mkfs_bin({"mkfs.btrfs"});
        if (bin.empty()) throw std::runtime_error("mkfs.btrfs binary not found");
        argv = {bin, "-f"};
        if (!label.empty()) { argv.push_back("-L"); argv.push_back(label); }
        argv.push_back(tpath);
    } else {
        argument_invalid("--fs", fs, "fat32, ntfs, ext4, exfat, f2fs, btrfs, swap, none");
    }

    if (run_tool(argv) != 0)
        throw std::runtime_error("userspace formatter failed for " + fs);

    // Sync the entire formatted slice onto the disk using read-compare-write so:
    // - stale non-zero bytes in previously-used partitions are overwritten with zeros where the
    //   formatter left holes/zero blocks (e.g. ext4 inode tables and bitmaps), AND
    // - unallocated QCOW2 clusters that already read back as zeros are not needlessly allocated.
    std::vector<uint8_t> buf(65536);
    std::vector<uint8_t> disk_buf(65536);
    for (u64 off = 0; off < size_bytes; off += buf.size()) {
        const size_t chunk = static_cast<size_t>(std::min<u64>(buf.size(), size_bytes - off));
        const ssize_t r = pread(tfd, buf.data(), chunk, static_cast<off_t>(off));
        if (r != static_cast<ssize_t>(chunk))
            throw std::runtime_error("pread failed while writing formatted partition");
        d.read(start_bytes + off, disk_buf.data(), chunk);
        if (std::memcmp(buf.data(), disk_buf.data(), chunk) != 0) {
            d.write(start_bytes + off, buf.data(), chunk);
        }
    }
    d.sync();
}

void format_partition_slice(Disk &d, const std::string &work_dir, u64 start_bytes, u64 size_bytes, uint32_t ss,
                            const std::string &fs_in, const std::string &label) {
    const std::string fs = to_lower(fs_in);
    if (fs.empty() || fs == "none" || fs == "unformatted") return;
    if (fs == "fat32") {
        format_slice_fat32(d, start_bytes, size_bytes, ss, label);
    } else if (fs == "ntfs") {
        format_slice_ntfs(d, start_bytes, size_bytes, ss, label);
    } else if (fs == "swap" || fs == "linux-swap") {
        format_slice_swap(d, start_bytes, size_bytes, label);
    } else {
        format_slice_via_sparse_mkfs(d, work_dir, start_bytes, size_bytes, fs, label);
    }
}

void apply_flags_gpt(uint8_t *entry, const std::string &flags_csv) {
    u64 attrs = rd64(entry + 48);
    std::stringstream ss(flags_csv);
    std::string tok;
    attrs &= ~((1ULL << 2) | (1ULL << 60) | (1ULL << 62));
    while (std::getline(ss, tok, ',')) {
        const std::string k = to_lower(tok);
        if (k == "boot") attrs |= (1ULL << 2);
        else if (k == "readonly" || k == "ro") attrs |= (1ULL << 60);
        else if (k == "hidden") attrs |= (1ULL << 62);
        else if (k == "esp") {
            const auto g = resolve_gpt_type("esp");
            std::memcpy(entry, g.data(), 16);
        }
    }
    wr64(entry + 48, attrs);
}

void op_init_table(Disk &d, const std::string &scheme) {
    const uint32_t ss = d.logical_sector ? d.logical_sector : 512;
    if (scheme == "gpt") {
        TableState st;
        st.ss = ss;
        st.disk_id = random_guid();
        st.gpt_entries.assign(size_t(st.gpt_count) * 128, 0);
        std::vector<uint8_t> none(ss, 0); // no code of a system that was there before
        d.write(0, none.data(), ss);
        write_gpt(d, st);
    } else if (scheme == "mbr") {
        std::vector<uint8_t> mbr(ss, 0);
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        d.write(0, mbr.data(), ss);
        // Clear LBA 1 so stale GPT header is not left behind, and the one at the end.
        std::vector<uint8_t> zeros(ss, 0), end(ss);
        if (d.size >= u64(ss) * 2) d.write(ss, zeros.data(), ss);
        if (d.size >= u64(ss) * 68) {
            const u64 at = (d.size / ss - 1) * ss;
            d.read(at, end.data(), ss);
            if (std::memcmp(end.data(), "EFI PART", 8) == 0) d.write(at, zeros.data(), ss);
        }
        d.sync();
    } else {
        argument_invalid("partition table", scheme, "gpt, mbr");
    }
}

int op_part_create(Disk &d, const std::string &work_dir, u64 start_lba, u64 size_lba, const std::string &type_spec,
                   const std::string &label, const std::string &fs, const std::string &flags_csv) {
    if (size_lba == 0) argument_missing("--size-lba");
    check_formatter(fs);
    check_volume_label(fs, label);
    auto st = read_table_state(d);
    if (!st.is_gpt && !st.is_mbr) no_table();

    const u64 end_lba = start_lba + size_lba - 1;
    if (st.is_gpt) {
        const u64 table_secs = (u64(st.gpt_count) * 128 + st.ss - 1) / st.ss;
        const u64 first_usable = 2 + table_secs;
        const u64 last_usable = (d.size / st.ss - 1) - table_secs - 1;
        if (start_lba < first_usable || end_lba > last_usable || end_lba < start_lba)
            throw UserError("argument_invalid",
                            opened_disk_path() + ": a partition at sectors " + std::to_string(start_lba) + " to " + std::to_string(end_lba) +
                                " does not fit; sectors " + std::to_string(first_usable) + " to " + std::to_string(last_usable) + " can be used",
                            {{"name", "start"}, {"value", start_lba}, {"min", first_usable}, {"max", last_usable}});
        int free_slot = -1;
        for (uint32_t i = 0; i < st.gpt_count; ++i) {
            const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
            bool zero = true;
            for (int b = 0; b < 16; ++b) if (e[b] != 0) { zero = false; break; }
            if (zero) {
                if (free_slot < 0) free_slot = static_cast<int>(i);
                continue;
            }
            const u64 s = rd64(e + 32), l = rd64(e + 40);
            if (!(end_lba < s || start_lba > l))
                throw std::runtime_error("new partition overlaps existing partition #" + std::to_string(i + 1));
        }
        if (free_slot < 0) throw std::runtime_error("no free GPT partition slots available");
        uint8_t *dst = st.gpt_entries.data() + u64(free_slot) * 128;
        std::memset(dst, 0, 128);
        const auto tguid = resolve_gpt_type(type_spec.empty() ? fs : type_spec);
        const auto pguid = random_guid();
        std::memcpy(dst, tguid.data(), 16);
        std::memcpy(dst + 16, pguid.data(), 16);
        wr64(dst + 32, start_lba);
        wr64(dst + 40, end_lba);
        if (!label.empty()) write_utf16le_name(dst + 56, 36, label);
        if (!flags_csv.empty()) apply_flags_gpt(dst, flags_csv);
        write_gpt(d, st);
        format_partition_slice(d, work_dir, start_lba * st.ss, size_lba * st.ss, st.ss, fs, label);
        return free_slot + 1;
    } else {
        const u64 max_lba = std::min<u64>(d.size / 512 - 1, UINT32_MAX);
        if (start_lba < 1 || end_lba > max_lba || end_lba < start_lba || size_lba > UINT32_MAX)
            throw UserError("argument_invalid",
                            opened_disk_path() + ": a partition at sectors " + std::to_string(start_lba) + " to " + std::to_string(end_lba) +
                                " does not fit; sectors 1 to " + std::to_string(max_lba) + " can be used on an MBR disk",
                            {{"name", "start"}, {"value", start_lba}, {"min", 1}, {"max", max_lba}});
        int free_slot = -1;
        for (int i = 0; i < 4; ++i) {
            const uint8_t *e = st.mbr.data() + 446 + i * 16;
            if (e[4] == 0) {
                if (free_slot < 0) free_slot = i;
                continue;
            }
            const u64 s = rd32(e + 8), l = s + rd32(e + 12) - 1;
            if (!(end_lba < s || start_lba > l))
                throw std::runtime_error("new partition overlaps existing MBR partition #" + std::to_string(i + 1));
        }
        if (free_slot < 0) throw std::runtime_error("MBR supports at most 4 primary partitions");
        uint8_t *dst = st.mbr.data() + 446 + free_slot * 16;
        std::memset(dst, 0, 16);
        if (to_lower(flags_csv).find("boot") != std::string::npos) dst[0] = 0x80;
        dst[4] = resolve_mbr_type(type_spec, fs);
        wr32(dst + 8, static_cast<uint32_t>(start_lba));
        wr32(dst + 12, static_cast<uint32_t>(size_lba));
        d.write(0, st.mbr.data(), 512);
        d.sync();
        format_partition_slice(d, work_dir, start_lba * 512, size_lba * 512, 512, fs, label);
        return free_slot + 1;
    }
}

void op_part_delete(Disk &d, int part_num) {
    auto st = read_table_state(d);
    if (st.is_gpt) {
        if (part_num < 1 || part_num > static_cast<int>(st.gpt_count))
            no_partition(st, part_num);
        if (rd64(st.gpt_entries.data() + u64(part_num - 1) * 128 + 32) == 0) no_partition(st, part_num);
        std::memset(st.gpt_entries.data() + u64(part_num - 1) * 128, 0, 128);
        write_gpt(d, st);
    } else if (st.is_mbr) {
        if (part_num < 1 || part_num > 4)
            no_partition(st, part_num);
        if (st.mbr[446 + size_t(part_num - 1) * 16 + 4] == 0) no_partition(st, part_num);
        std::memset(st.mbr.data() + 446 + (part_num - 1) * 16, 0, 16);
        d.write(0, st.mbr.data(), 512);
        d.sync();
    } else {
        no_table();
    }
}

void op_part_format(Disk &d, const std::string &work_dir, int part_num, const std::string &fs, const std::string &label) {
    check_formatter(fs);
    check_volume_label(fs, label);
    auto st = read_table_state(d);
    u64 start_lba = 0, size_lba = 0;
    if (st.is_gpt) {
        if (part_num < 1 || part_num > static_cast<int>(st.gpt_count))
            no_partition(st, part_num);
        uint8_t *e = st.gpt_entries.data() + u64(part_num - 1) * 128;
        start_lba = rd64(e + 32);
        const u64 end_lba = rd64(e + 40);
        if (start_lba == 0 || end_lba < start_lba) no_partition(st, part_num);
        size_lba = end_lba - start_lba + 1;
        if (!label.empty()) {
            write_utf16le_name(e + 56, 36, label);
            write_gpt(d, st);
        }
    } else if (st.is_mbr) {
        if (part_num < 1 || part_num > 4) no_partition(st, part_num);
        uint8_t *e = st.mbr.data() + 446 + (part_num - 1) * 16;
        if (e[4] == 0) no_partition(st, part_num);
        start_lba = rd32(e + 8);
        size_lba = rd32(e + 12);
        e[4] = resolve_mbr_type("", fs);
        d.write(0, st.mbr.data(), 512);
        d.sync();
    } else {
        no_table();
    }
    format_partition_slice(d, work_dir, start_lba * st.ss, size_lba * st.ss, st.ss, fs, label);
}

void op_part_edit(Disk &d, int part_num, const std::string &label, bool set_label,
                  const std::string &type_spec, const std::string &flags_csv, bool set_flags) {
    auto st = read_table_state(d);
    if (st.is_gpt) {
        if (part_num < 1 || part_num > static_cast<int>(st.gpt_count))
            no_partition(st, part_num);
        uint8_t *e = st.gpt_entries.data() + u64(part_num - 1) * 128;
        if (rd64(e + 32) == 0) no_partition(st, part_num);
        if (set_label) write_utf16le_name(e + 56, 36, label);
        if (!type_spec.empty()) {
            const auto g = resolve_gpt_type(type_spec);
            std::memcpy(e, g.data(), 16);
        }
        if (set_flags) apply_flags_gpt(e, flags_csv);
        write_gpt(d, st);
    } else if (st.is_mbr) {
        if (part_num < 1 || part_num > 4) no_partition(st, part_num);
        uint8_t *e = st.mbr.data() + 446 + (part_num - 1) * 16;
        if (e[4] == 0) no_partition(st, part_num);
        if (!type_spec.empty()) e[4] = resolve_mbr_type(type_spec);
        if (set_flags) e[0] = (to_lower(flags_csv).find("boot") != std::string::npos) ? 0x80 : 0x00;
        d.write(0, st.mbr.data(), 512);
        d.sync();
    } else {
        no_table();
    }
}

bool slice_range_is_blank(Disk &d, u64 offset, u64 length) {
    std::vector<uint8_t> buf(65536);
    for (u64 done = 0; done < length; done += buf.size()) {
        const size_t chunk = static_cast<size_t>(std::min<u64>(buf.size(), length - done));
        d.read(offset + done, buf.data(), chunk);
        for (size_t i = 0; i < chunk; ++i) {
            if (buf[i] != 0) return false;
        }
    }
    return true;
}

void resize_ext_slice(Disk &d, const std::string &work_dir, u64 start_bytes, u64 old_size_bytes, u64 new_size_bytes) {
    const auto e2fsck = find_mkfs_bin({"e2fsck", "fsck.ext4"});
    const auto resize2fs = find_mkfs_bin({"resize2fs"});
    if (e2fsck.empty() || resize2fs.empty())
        throw std::runtime_error("resizing ext2/3/4 needs e2fsck and resize2fs, which are not in WINTOOL_TOOLS_DIR or, when that is not set, not installed");

    const auto fs = probe_fs(d, start_bytes, old_size_bytes);
    const u64 est_needed = (fs.used_bytes > 0 ? static_cast<u64>(fs.used_bytes) : std::min(old_size_bytes, new_size_bytes)) + (64ULL << 20);
    const u64 max_bytes = std::max(old_size_bytes, new_size_bytes);
    auto tmp = create_temp_slice_file(work_dir, "wintool_r2fs", est_needed, max_bytes);
    const int tfd = tmp.fd;
    const std::string &tpath = tmp.path;
    std::vector<uint8_t> buf(65536);
    for (u64 off = 0; off < old_size_bytes; off += buf.size()) {
        const size_t chunk = static_cast<size_t>(std::min<u64>(buf.size(), old_size_bytes - off));
        d.read(start_bytes + off, buf.data(), chunk);
        bool nz = false;
        for (size_t i = 0; i < chunk; ++i) if (buf[i]) { nz = true; break; }
        if (nz) {
            if (pwrite(tfd, buf.data(), chunk, static_cast<off_t>(off)) != static_cast<ssize_t>(chunk))
                throw std::runtime_error("pwrite failed while extracting ext partition");
        }
    }
    const int fsck_rc = run_tool({e2fsck, "-fy", tpath});
    if (fsck_rc != 0 && fsck_rc != 1)
        throw std::runtime_error("pre-resize e2fsck failed on ext partition");
    const u64 target_kib = new_size_bytes / 1024;
    if (run_tool({resize2fs, tpath, std::to_string(target_kib) + "K"}) != 0)
        throw std::runtime_error("resize2fs failed (target size may be invalid or below minimum filesystem size)");
    if (ftruncate(tfd, static_cast<off_t>(new_size_bytes)) != 0)
        throw std::runtime_error("ftruncate post-resize failed");
    if (run_tool({e2fsck, "-fn", tpath}) != 0)
        throw std::runtime_error("post-resize e2fsck verification failed");

    std::vector<uint8_t> disk_buf(65536);
    for (u64 off = 0; off < new_size_bytes; off += buf.size()) {
        const size_t chunk = static_cast<size_t>(std::min<u64>(buf.size(), new_size_bytes - off));
        const ssize_t r = pread(tfd, buf.data(), chunk, static_cast<off_t>(off));
        if (r != static_cast<ssize_t>(chunk))
            throw std::runtime_error("pread failed while writing back resized ext partition");
        d.read(start_bytes + off, disk_buf.data(), chunk);
        if (std::memcmp(buf.data(), disk_buf.data(), chunk) != 0) {
            d.write(start_bytes + off, buf.data(), chunk);
        }
    }
    d.sync();
}

struct ResizeOutcome {
    bool fs_resized = false;
    bool data_mutated = false;
    std::string note;
    std::string note_code;
    std::string fs_name;
};

bool try_expand_fat32_case_a(Disk &d, u64 start_bytes, u64 old_size_bytes, u64 new_size_bytes) {
    if (old_size_bytes < 4096 || new_size_bytes <= old_size_bytes || start_bytes + new_size_bytes > d.size)
        return false;
    uint8_t hdr[512]{};
    d.read(start_bytes, hdr, sizeof(hdr));
    if (std::memcmp(hdr + 82, "FAT32   ", 8) != 0) return false;
    const uint16_t bps = rd16(hdr + 11);
    const uint8_t spc = hdr[13];
    const uint16_t rsvd = rd16(hdr + 14);
    const uint8_t nfats = hdr[16];
    const uint32_t fatsz = rd32(hdr + 36);
    const uint16_t fsinfo_sec = rd16(hdr + 48);
    const uint16_t bk_boot_sec = rd16(hdr + 50);
    if ((bps != 512 && bps != 4096) || spc == 0 || (spc & (spc - 1)) != 0 || rsvd == 0 || nfats == 0 || fatsz == 0)
        return false;
    const u64 old_tot = rd32(hdr + 32) ? u64(rd32(hdr + 32)) : u64(rd16(hdr + 19));
    const u64 data_start = u64(rsvd) + u64(nfats) * fatsz;
    const u64 new_tot = new_size_bytes / bps;
    if (new_tot <= old_tot || new_tot > UINT32_MAX || new_tot <= data_start) return false;
    const u64 old_clusters = old_tot > data_start ? (old_tot - data_start) / spc : 0;
    const u64 new_clusters = (new_tot - data_start) / spc;
    const u64 max_fat_entries = (u64(fatsz) * bps) / 4;
    if (new_clusters < 65525 || max_fat_entries <= 2 || new_clusters > max_fat_entries - 2)
        return false;

    // Zero any newly addressable FAT entries across all FAT copies (read-compare-write).
    if (new_clusters > old_clusters) {
        const u64 zero_start_byte = (old_clusters + 2) * 4;
        const u64 zero_len = (new_clusters - old_clusters) * 4;
        std::vector<uint8_t> cur(std::min<u64>(zero_len, 65536));
        std::vector<uint8_t> zeros(cur.size(), 0);
        for (uint8_t f = 0; f < nfats; ++f) {
            const u64 fat_base = start_bytes + (u64(rsvd) + u64(f) * fatsz) * bps;
            for (u64 off = 0; off < zero_len; off += cur.size()) {
                const size_t chunk = static_cast<size_t>(std::min<u64>(cur.size(), zero_len - off));
                d.read(fat_base + zero_start_byte + off, cur.data(), chunk);
                bool nz = false;
                for (size_t i = 0; i < chunk; ++i) if (cur[i]) { nz = true; break; }
                if (nz) d.write(fat_base + zero_start_byte + off, zeros.data(), chunk);
            }
        }
    }

    std::vector<uint8_t> boot(bps, 0);
    d.read(start_bytes, boot.data(), bps);
    wr16(boot.data() + 19, 0);
    wr32(boot.data() + 32, static_cast<uint32_t>(new_tot));
    d.write(start_bytes, boot.data(), bps);
    if (bk_boot_sec > 0 && bk_boot_sec < rsvd) {
        d.write(start_bytes + u64(bk_boot_sec) * bps, boot.data(), bps);
    }

    if (fsinfo_sec > 0 && fsinfo_sec < rsvd) {
        std::vector<uint8_t> fsi(bps, 0);
        d.read(start_bytes + u64(fsinfo_sec) * bps, fsi.data(), bps);
        if (rd32(fsi.data()) == 0x41615252u && rd32(fsi.data() + 484) == 0x61417272u
            && fsi[510] == 0x55 && fsi[511] == 0xAA) {
            const uint32_t free_cnt = rd32(fsi.data() + 488);
            if (free_cnt != 0xFFFFFFFFu && new_clusters >= old_clusters) {
                const u64 updated = u64(free_cnt) + (new_clusters - old_clusters);
                wr32(fsi.data() + 488, updated <= 0xFFFFFFFEu ? static_cast<uint32_t>(updated) : 0xFFFFFFFFu);
            }
            d.write(start_bytes + u64(fsinfo_sec) * bps, fsi.data(), bps);
            if (bk_boot_sec > 0 && u64(bk_boot_sec) + fsinfo_sec < rsvd) {
                d.write(start_bytes + (u64(bk_boot_sec) + fsinfo_sec) * bps, fsi.data(), bps);
            }
        }
    }
    d.sync();
    return true;
}

std::string sha256_hex(const uint8_t digest[32]) {
    static const char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = kHex[digest[i] >> 4];
        out[i * 2 + 1] = kHex[digest[i] & 0x0f];
    }
    return out;
}

std::string sha256_disk_range(Disk &d, u64 off, u64 len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }
    std::vector<uint8_t> buf(1u << 20);
    for (u64 p = 0; p < len; p += buf.size()) {
        const size_t n = static_cast<size_t>(std::min<u64>(buf.size(), len - p));
        d.read(off + p, buf.data(), n);
        if (EVP_DigestUpdate(ctx, buf.data(), n) != 1) {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("EVP_DigestUpdate failed");
        }
    }
    uint8_t digest[32]{};
    unsigned dlen = 0;
    if (EVP_DigestFinal_ex(ctx, digest, &dlen) != 1 || dlen != 32) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }
    EVP_MD_CTX_free(ctx);
    return sha256_hex(digest);
}

void fsync_parent_dir(const std::string &path) {
    const auto slash = path.find_last_of('/');
    const std::string dir = (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
}

void relocate_winre_safely(Disk &d, const std::string &work_dir, u64 src_off, u64 dst_off, u64 len,
                           std::string &sha256_out, const std::string &backup_path_override) {
    if (len == 0 || src_off == dst_off) return;
    if (src_off + len > d.size || dst_off + len > d.size)
        throw std::runtime_error("WinRE relocation out of disk bounds");

    std::string bpath = backup_path_override;
    const bool owns_backup = bpath.empty();
    if (owns_backup) {
        const std::string base = work_dir.empty() ? "/tmp" : work_dir;
        bpath = base + "/.dvm-winre-reloc-" + std::to_string(getpid()) + ".bin";
    }

    int bfd = open(bpath.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (bfd < 0) throw std::runtime_error("cannot create WinRE backup file: " + bpath);

    const size_t kChunk = 1u << 20;
    std::vector<uint8_t> buf(kChunk);
    std::vector<uint8_t> dst_buf(kChunk);

    auto cleanup_owned = [&]() {
        if (bfd >= 0) { close(bfd); bfd = -1; }
        if (owns_backup) unlink(bpath.c_str());
    };

    try {
        // 1. Copy source WinRE to backup file while computing SHA-256.
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
            if (ctx) EVP_MD_CTX_free(ctx);
            throw std::runtime_error("EVP_sha256 init failed");
        }
        for (u64 off = 0; off < len; off += kChunk) {
            const size_t n = static_cast<size_t>(std::min<u64>(kChunk, len - off));
            d.read(src_off + off, buf.data(), n);
            EVP_DigestUpdate(ctx, buf.data(), n);
            size_t written = 0;
            while (written < n) {
                const ssize_t w = pwrite(bfd, buf.data() + written, n - written, static_cast<off_t>(off + written));
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) continue;
                    EVP_MD_CTX_free(ctx);
                    throw std::runtime_error("failed writing WinRE backup file");
                }
                written += static_cast<size_t>(w);
            }
        }
        uint8_t src_digest[32]{};
        unsigned dlen = 0;
        EVP_DigestFinal_ex(ctx, src_digest, &dlen);
        EVP_MD_CTX_free(ctx);
        const std::string src_hash = sha256_hex(src_digest);

        if (fsync(bfd) != 0) throw std::runtime_error("fsync failed on WinRE backup file");
        fsync_parent_dir(bpath);

        // 2. Verify backup file SHA-256 on disk before mutating destination LBA.
        ctx = EVP_MD_CTX_new();
        if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
            if (ctx) EVP_MD_CTX_free(ctx);
            throw std::runtime_error("EVP_sha256 verify init failed");
        }
        for (u64 off = 0; off < len; off += kChunk) {
            const size_t n = static_cast<size_t>(std::min<u64>(kChunk, len - off));
            size_t got = 0;
            while (got < n) {
                const ssize_t r = pread(bfd, buf.data() + got, n - got, static_cast<off_t>(off + got));
                if (r <= 0) {
                    if (r < 0 && errno == EINTR) continue;
                    EVP_MD_CTX_free(ctx);
                    throw std::runtime_error("failed reading back WinRE backup file");
                }
                got += static_cast<size_t>(r);
            }
            EVP_DigestUpdate(ctx, buf.data(), n);
        }
        uint8_t bak_digest[32]{};
        EVP_DigestFinal_ex(ctx, bak_digest, &dlen);
        EVP_MD_CTX_free(ctx);
        if (sha256_hex(bak_digest) != src_hash)
            throw std::runtime_error("WinRE backup SHA-256 verification failed");

        // 3. Write verified backup to destination LBA (read-compare-write to avoid QCOW2 bloat).
        for (u64 off = 0; off < len; off += kChunk) {
            const size_t n = static_cast<size_t>(std::min<u64>(kChunk, len - off));
            size_t got = 0;
            while (got < n) {
                const ssize_t r = pread(bfd, buf.data() + got, n - got, static_cast<off_t>(off + got));
                if (r <= 0) {
                    if (r < 0 && errno == EINTR) continue;
                    throw std::runtime_error("failed reading WinRE backup for destination write");
                }
                got += static_cast<size_t>(r);
            }
            d.read(dst_off + off, dst_buf.data(), n);
            if (std::memcmp(buf.data(), dst_buf.data(), n) != 0) {
                d.write(dst_off + off, buf.data(), n);
            }
        }
        d.sync();

        // 4. Verify destination SHA-256 matches source before updating GPT.
        const std::string dst_hash = sha256_disk_range(d, dst_off, len);
        if (dst_hash != src_hash)
            throw std::runtime_error("WinRE destination SHA-256 mismatch after relocation");

        sha256_out = src_hash;
        close(bfd);
        bfd = -1;
        if (owns_backup) unlink(bpath.c_str());
    } catch (...) {
        if (bfd >= 0) { close(bfd); bfd = -1; }
        // Keep owned backup file on error only? No, if destination was untouched or partially written
        // and caller owns backup_path_override, caller keeps it; if owned, clean up temp file.
        if (owns_backup) unlink(bpath.c_str());
        throw;
    }
}

bool is_recovery_gpt_entry(const uint8_t *e) {
    return format_guid(e) == "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
}

ResizeOutcome prepare_partition_resize(Disk &d, const std::string &work_dir, u64 start_bytes, u64 old_size_bytes, u64 new_size_bytes) {
    ResizeOutcome out;
    const auto fs = probe_fs(d, start_bytes, old_size_bytes);
    out.fs_name = fs.fs;
    if (fs.bitlocker) throw std::runtime_error("refusing to resize BitLocker-encrypted partition");
    if (new_size_bytes < old_size_bytes) {
        if (fs.fs == "ext4" || fs.fs == "ext3" || fs.fs == "ext2") {
            resize_ext_slice(d, work_dir, start_bytes, old_size_bytes, new_size_bytes);
            out.fs_resized = true;
            out.data_mutated = true;
        } else if (fs.fs == "ntfs") {
            resize_slice_ntfs(d, start_bytes, old_size_bytes, new_size_bytes, fs.sector_size);
            out.fs_resized = true;
            out.data_mutated = true;
            out.note_code = "ntfs_chkdsk_scheduled";
            out.note = "NTFS resized and marked dirty. Before resizing again, run 'chkdsk C: /f' in Windows and reboot (Windows may not run it automatically).";
        } else if (fs.fs == "swap") {
            format_slice_swap(d, start_bytes, new_size_bytes, "");
            out.fs_resized = true;
            out.data_mutated = true;
        } else if (fs.fs == "unknown"
                   && slice_range_is_blank(d, start_bytes, std::min<u64>(old_size_bytes, 65536))
                   && slice_range_is_blank(d, start_bytes + new_size_bytes, old_size_bytes - new_size_bytes)) {
            out.fs_resized = true;
        } else {
            throw std::runtime_error("shrinking " + (fs.fs == "unknown" ? std::string("unrecognized non-zero") : fs.fs) +
                " partition in-place is not supported safely; refusing to truncate");
        }
    } else if (new_size_bytes > old_size_bytes) {
        if (fs.fs == "ext4" || fs.fs == "ext3" || fs.fs == "ext2") {
            resize_ext_slice(d, work_dir, start_bytes, old_size_bytes, new_size_bytes);
            out.fs_resized = true;
            out.data_mutated = true;
        } else if (fs.fs == "ntfs") {
            resize_slice_ntfs(d, start_bytes, new_size_bytes, new_size_bytes, fs.sector_size);
            out.fs_resized = true;
            out.data_mutated = true;
            out.note_code = "ntfs_chkdsk_scheduled";
            out.note = "NTFS resized and marked dirty. Before resizing again, run 'chkdsk C: /f' in Windows and reboot (Windows may not run it automatically).";
        } else if (fs.fs == "fat32") {
            if (try_expand_fat32_case_a(d, start_bytes, old_size_bytes, new_size_bytes)) {
                out.fs_resized = true;
                out.data_mutated = true;
            } else {
                out.note_code = "extend_in_guest";
                out.note = "Partition boundary expanded; FAT32 FAT table growth requires in-guest extension";
            }
        } else if (fs.fs == "swap") {
            format_slice_swap(d, start_bytes, new_size_bytes, "");
            out.fs_resized = true;
            out.data_mutated = true;
        } else if (fs.fs != "unknown") {
            out.note_code = "extend_in_guest";
            out.note = "Partition boundary expanded; extend " + fs.fs + " filesystem inside guest OS";
        }
    }
    return out;
}

Json::Value op_part_resize(Disk &d, const std::string &work_dir, int part_num, u64 target_size_lba, bool expand_to_max,
                           bool relocate_trailing_recovery = false, const std::string &winre_backup_file = "") {
    auto st = read_table_state(d);
    u64 start_lba = 0, old_end_lba = 0, max_end_lba = 0;
    if (st.is_gpt) {
        if (part_num <= 0) {
            // Auto-pick last non-recovery GPT partition when caller omits --partition.
            u64 best_end = 0;
            for (uint32_t i = 0; i < st.gpt_count; ++i) {
                const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
                const u64 s = rd64(e + 32), en = rd64(e + 40);
                if (s == 0 || en < s || is_recovery_gpt_entry(e)) continue;
                if (en >= best_end) { best_end = en; part_num = static_cast<int>(i + 1); }
            }
        }
        if (part_num < 1 || part_num > static_cast<int>(st.gpt_count))
            no_partition(st, part_num);
        const u64 table_secs = (u64(st.gpt_count) * 128 + st.ss - 1) / st.ss;
        const u64 disk_last_usable = (d.size / st.ss - 1) - table_secs - 1;
        uint8_t *target = st.gpt_entries.data() + u64(part_num - 1) * 128;
        start_lba = rd64(target + 32);
        old_end_lba = rd64(target + 40);
        if (start_lba == 0 || old_end_lba < start_lba) no_partition(st, part_num);

        bool relocated_recovery = false;
        bool reagent_xml_updated = false;
        int recovery_part = 0;
        u64 rec_old_start = 0, rec_new_start = 0, rec_new_end = 0;
        std::string winre_sha256;
        if (expand_to_max && relocate_trailing_recovery) {
            int after_count = 0;
            int rec_idx = -1;
            for (uint32_t i = 0; i < st.gpt_count; ++i) {
                if (static_cast<int>(i + 1) == part_num) continue;
                const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
                const u64 s = rd64(e + 32), en = rd64(e + 40);
                if (s == 0 || en < s) continue;
                if (s > old_end_lba) {
                    ++after_count;
                    if (is_recovery_gpt_entry(e)) rec_idx = static_cast<int>(i);
                }
            }
            if (after_count == 1 && rec_idx >= 0) {
                uint8_t *re = st.gpt_entries.data() + u64(rec_idx) * 128;
                const u64 r_start = rd64(re + 32);
                const u64 r_end = rd64(re + 40);
                const u64 r_secs = r_end - r_start + 1;
                const u64 align_secs = (1ULL << 20) / st.ss;
                if (disk_last_usable > r_end && disk_last_usable + 1 > r_secs) {
                    u64 nr_start = disk_last_usable - r_secs + 1;
                    const u64 aligned = (nr_start / align_secs) * align_secs;
                    if (aligned > r_start) nr_start = aligned;
                    const u64 nr_end = nr_start + r_secs - 1;
                    if (nr_start > r_start && nr_end <= disk_last_usable) {
                        relocate_winre_safely(d, work_dir, r_start * st.ss, nr_start * st.ss, r_secs * st.ss,
                                              winre_sha256, winre_backup_file);
                        wr64(re + 32, nr_start);
                        wr64(re + 40, nr_end);
                        write_gpt(d, st);
                        relocated_recovery = true;
                        recovery_part = rec_idx + 1;
                        rec_old_start = r_start;
                        rec_new_start = nr_start;
                        rec_new_end = nr_end;
                        // Update ReAgent.xml on the clean NTFS partition BEFORE ntfsresize marks it dirty.
                        const u64 old_p_bytes = (old_end_lba - start_lba + 1) * st.ss;
                        reagent_xml_updated = update_reagent_xml_offset(
                            d, work_dir, start_lba * st.ss, old_p_bytes, st.ss,
                            r_start * st.ss, nr_start * st.ss);
                    }
                }
            }
        }

        max_end_lba = disk_last_usable;
        for (uint32_t i = 0; i < st.gpt_count; ++i) {
            if (static_cast<int>(i + 1) == part_num) continue;
            const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
            const u64 s = rd64(e + 32);
            if (s > old_end_lba && s - 1 < max_end_lba) max_end_lba = s - 1;
        }
        const u64 new_end_lba = expand_to_max ? max_end_lba : (start_lba + target_size_lba - 1);
        if (expand_to_max && new_end_lba <= old_end_lba)
            bad_size("partition " + std::to_string(part_num), (old_end_lba - start_lba + 2) * st.ss, st.ss,
                     (max_end_lba - start_lba + 1) * st.ss, (old_end_lba - start_lba + 1) * st.ss,
                     "there is no free space right after it; enlarge the disk first");
        if (new_end_lba > max_end_lba || new_end_lba < start_lba)
            bad_size("partition " + std::to_string(part_num), target_size_lba * st.ss, st.ss,
                     (max_end_lba - start_lba + 1) * st.ss, (old_end_lba - start_lba + 1) * st.ss);
        const u64 old_bytes = (old_end_lba - start_lba + 1) * st.ss;
        const u64 new_bytes = (new_end_lba - start_lba + 1) * st.ss;
        const auto ro = prepare_partition_resize(d, work_dir, start_lba * st.ss, old_bytes, new_bytes);
        wr64(target + 40, new_end_lba);
        write_gpt(d, st);
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part_num;
        out["oldEndLba"] = Json::UInt64(old_end_lba);
        out["newEndLba"] = Json::UInt64(new_end_lba);
        out["newSizeBytes"] = Json::UInt64(new_bytes);
        out["fsResized"] = ro.fs_resized;
        out["dataMutated"] = ro.data_mutated || relocated_recovery;
        out["relocatedRecovery"] = relocated_recovery;
        out["reagentXmlUpdated"] = reagent_xml_updated;
        if (relocated_recovery) {
            out["recoveryPartition"] = recovery_part;
            out["recoveryOldStartLba"] = Json::UInt64(rec_old_start);
            out["recoveryNewStartLba"] = Json::UInt64(rec_new_start);
            out["recoveryNewEndLba"] = Json::UInt64(rec_new_end);
            out["winreBackupSha256"] = winre_sha256;
        }
        if (!ro.fs_name.empty()) out["fs"] = ro.fs_name;
        if (!ro.note_code.empty()) out["noteCode"] = ro.note_code;
        if (!ro.note.empty()) out["note"] = ro.note;
        return out;
    } else if (st.is_mbr) {
        if (part_num <= 0) {
            u64 best_end = 0;
            for (int i = 0; i < 4; ++i) {
                const uint8_t *e = st.mbr.data() + 446 + i * 16;
                if (e[4] == 0 || e[4] == 0x27) continue;
                const u64 en = u64(rd32(e + 8)) + rd32(e + 12) - 1;
                if (en >= best_end) { best_end = en; part_num = i + 1; }
            }
        }
        if (part_num < 1 || part_num > 4) no_partition(st, part_num);
        max_end_lba = std::min<u64>(d.size / 512 - 1, UINT32_MAX);
        uint8_t *target = st.mbr.data() + 446 + (part_num - 1) * 16;
        if (target[4] == 0) no_partition(st, part_num);
        start_lba = rd32(target + 8);
        old_end_lba = start_lba + rd32(target + 12) - 1;
        for (int i = 0; i < 4; ++i) {
            if (i + 1 == part_num) continue;
            const uint8_t *e = st.mbr.data() + 446 + i * 16;
            if (e[4] == 0) continue;
            const u64 s = rd32(e + 8);
            if (s > old_end_lba && s - 1 < max_end_lba) max_end_lba = s - 1;
        }
        const u64 new_end_lba = expand_to_max ? max_end_lba : (start_lba + target_size_lba - 1);
        if (expand_to_max && new_end_lba <= old_end_lba)
            bad_size("partition " + std::to_string(part_num), (old_end_lba - start_lba + 2) * 512, 512,
                     (max_end_lba - start_lba + 1) * 512, (old_end_lba - start_lba + 1) * 512,
                     "there is no free space right after it; enlarge the disk first");
        if (new_end_lba > max_end_lba || new_end_lba < start_lba)
            bad_size("partition " + std::to_string(part_num), target_size_lba * 512, 512,
                     (max_end_lba - start_lba + 1) * 512, (old_end_lba - start_lba + 1) * 512);
        const u64 old_bytes = (old_end_lba - start_lba + 1) * 512;
        const u64 new_bytes = (new_end_lba - start_lba + 1) * 512;
        const auto ro = prepare_partition_resize(d, work_dir, start_lba * 512, old_bytes, new_bytes);
        wr32(target + 12, static_cast<uint32_t>(new_end_lba - start_lba + 1));
        d.write(0, st.mbr.data(), 512);
        d.sync();
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part_num;
        out["oldEndLba"] = Json::UInt64(old_end_lba);
        out["newEndLba"] = Json::UInt64(new_end_lba);
        out["newSizeBytes"] = Json::UInt64(new_bytes);
        out["fsResized"] = ro.fs_resized;
        out["dataMutated"] = ro.data_mutated;
        out["relocatedRecovery"] = false;
        if (!ro.fs_name.empty()) out["fs"] = ro.fs_name;
        if (!ro.note_code.empty()) out["noteCode"] = ro.note_code;
        if (!ro.note.empty()) out["note"] = ro.note;
        return out;
    } else {
        no_table();
    }
}

Json::Value op_shrink_partition(Disk &d, const std::string &work_dir, int part_num,
                                u64 target_disk_bytes, u64 target_part_bytes, bool relocate_trailing_recovery,
                                const std::string &winre_backup_file = "") {
    if (target_disk_bytes == 0 && target_part_bytes == 0)
        argument_missing("--target-disk-bytes");
    auto st = read_table_state(d);
    if (st.is_gpt) {
        if (part_num <= 0) {
            u64 best_end = 0;
            for (uint32_t i = 0; i < st.gpt_count; ++i) {
                const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
                const u64 s = rd64(e + 32), en = rd64(e + 40);
                if (s == 0 || en < s || is_recovery_gpt_entry(e)) continue;
                if (en >= best_end) { best_end = en; part_num = static_cast<int>(i + 1); }
            }
        }
        if (part_num < 1 || part_num > static_cast<int>(st.gpt_count))
            no_partition(st, part_num);
        uint8_t *target = st.gpt_entries.data() + u64(part_num - 1) * 128;
        const u64 p_start = rd64(target + 32);
        const u64 p_end = rd64(target + 40);
        if (p_start == 0 || p_end < p_start) no_partition(st, part_num);

        int after_count = 0;
        int rec_idx = -1;
        for (uint32_t i = 0; i < st.gpt_count; ++i) {
            if (static_cast<int>(i + 1) == part_num) continue;
            const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
            const u64 s = rd64(e + 32), en = rd64(e + 40);
            if (s == 0 || en < s) continue;
            if (s > p_end) {
                ++after_count;
                if (is_recovery_gpt_entry(e)) rec_idx = static_cast<int>(i);
            }
        }
        if (after_count > 1)
            throw std::runtime_error("cannot shrink disk: multiple partitions follow target partition");
        const bool has_rec = (after_count == 1 && rec_idx >= 0);
        if (after_count == 1 && (!has_rec || !relocate_trailing_recovery))
            throw std::runtime_error("cannot shrink disk: a partition follows target partition (pass --relocate-trailing-recovery for WinRE)");

        const u64 table_secs = (u64(st.gpt_count) * 128 + st.ss - 1) / st.ss;
        const u64 gpt_tail_secs = table_secs + 1;
        const u64 align_secs = (1ULL << 20) / st.ss;

        u64 r_start = 0, r_end = 0, r_secs = 0;
        if (has_rec) {
            const uint8_t *re = st.gpt_entries.data() + u64(rec_idx) * 128;
            r_start = rd64(re + 32);
            r_end = rd64(re + 40);
            r_secs = r_end - r_start + 1;
        }

        u64 new_disk_bytes = 0;
        u64 new_p_end = p_end;
        u64 new_r_start = r_start, new_r_end = r_end;

        if (target_disk_bytes > 0) {
            new_disk_bytes = (target_disk_bytes / st.ss) * st.ss;
            // One sector of the partition, the recovery partition behind it and
            // the backup GPT; its file system can need more.
            const u64 least = (p_start + 1 + r_secs + gpt_tail_secs) * st.ss;
            const std::string why = "partition " + std::to_string(part_num) + " starts at " + std::to_string(p_start * st.ss) +
                                    " and its files can need more";
            if (new_disk_bytes > d.size || new_disk_bytes < least)
                bad_size("the disk", target_disk_bytes, least, d.size, d.size, why);
            const u64 new_last_usable = (new_disk_bytes / st.ss - 1) - table_secs - 1;
            if (has_rec) {
                if (new_last_usable + 1 <= p_start + r_secs)
                    bad_size("the disk", target_disk_bytes, least, d.size, d.size, why);
                new_r_start = new_last_usable - r_secs + 1;
                const u64 aligned = (new_r_start / align_secs) * align_secs;
                if (aligned > p_start && aligned + r_secs - 1 <= new_last_usable) new_r_start = aligned;
                new_r_end = new_r_start + r_secs - 1;
                if (new_r_start <= p_start)
                    bad_size("the disk", target_disk_bytes, least, d.size, d.size, why);
                new_p_end = std::min<u64>(p_end, new_r_start - 1);
            } else {
                if (new_last_usable < p_start)
                    bad_size("the disk", target_disk_bytes, least, d.size, d.size, why);
                new_p_end = std::min<u64>(p_end, new_last_usable);
            }
        } else {
            const u64 new_p_secs = target_part_bytes / st.ss;
            new_p_end = p_start + new_p_secs - 1;
            if (new_p_secs == 0 || new_p_secs > p_end - p_start + 1)
                bad_size("partition " + std::to_string(part_num), target_part_bytes, st.ss, (p_end - p_start + 1) * st.ss,
                         (p_end - p_start + 1) * st.ss, "shrinking cannot enlarge it");
            if (has_rec) {
                new_r_start = ((new_p_end + 1 + align_secs - 1) / align_secs) * align_secs;
                new_r_end = new_r_start + r_secs - 1;
                new_disk_bytes = ((new_r_end + 1 + gpt_tail_secs + align_secs - 1) / align_secs) * align_secs * st.ss;
            } else {
                new_disk_bytes = ((new_p_end + 1 + gpt_tail_secs + align_secs - 1) / align_secs) * align_secs * st.ss;
            }
            if (new_disk_bytes > d.size) new_disk_bytes = (d.size / st.ss) * st.ss;
        }

        const u64 old_p_bytes = (p_end - p_start + 1) * st.ss;
        const u64 new_p_bytes = (new_p_end - p_start + 1) * st.ss;
        bool reagent_xml_updated = false;
        if (has_rec && new_r_start != r_start) {
            // Update ReAgent.xml on the clean NTFS volume BEFORE ntfsresize marks it dirty.
            reagent_xml_updated = update_reagent_xml_offset(
                d, work_dir, p_start * st.ss, old_p_bytes, st.ss,
                r_start * st.ss, new_r_start * st.ss);
        }

        ResizeOutcome ro;
        if (new_p_end < p_end) {
            ro = prepare_partition_resize(d, work_dir, p_start * st.ss, old_p_bytes, new_p_bytes);
            wr64(target + 40, new_p_end);
        } else {
            ro.fs_name = probe_fs(d, p_start * st.ss, old_p_bytes).fs;
        }

        bool relocated_recovery = false;
        std::string winre_sha256;
        if (has_rec && new_r_start != r_start) {
            relocate_winre_safely(d, work_dir, r_start * st.ss, new_r_start * st.ss, r_secs * st.ss,
                                  winre_sha256, winre_backup_file);
            uint8_t *re = st.gpt_entries.data() + u64(rec_idx) * 128;
            wr64(re + 32, new_r_start);
            wr64(re + 40, new_r_end);
            relocated_recovery = true;
        }

        write_gpt(d, st, new_disk_bytes);

        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part_num;
        out["oldSizeBytes"] = Json::UInt64(old_p_bytes);
        out["newSizeBytes"] = Json::UInt64(new_p_bytes);
        out["newDiskBytes"] = Json::UInt64(new_disk_bytes);
        out["fsResized"] = ro.fs_resized;
        out["relocatedRecovery"] = relocated_recovery;
        out["reagentXmlUpdated"] = reagent_xml_updated;
        if (relocated_recovery) {
            out["recoveryPartition"] = rec_idx + 1;
            out["recoveryOldStartLba"] = Json::UInt64(r_start);
            out["recoveryNewStartLba"] = Json::UInt64(new_r_start);
            out["recoveryNewEndLba"] = Json::UInt64(new_r_end);
            out["winreBackupSha256"] = winre_sha256;
        }
        if (!ro.fs_name.empty()) out["fs"] = ro.fs_name;
        if (!ro.note_code.empty()) out["noteCode"] = ro.note_code;
        if (!ro.note.empty()) out["note"] = ro.note;
        return out;
    } else if (st.is_mbr) {
        if (part_num <= 0) {
            u64 best_end = 0;
            for (int i = 0; i < 4; ++i) {
                const uint8_t *e = st.mbr.data() + 446 + i * 16;
                if (e[4] == 0 || e[4] == 0x27) continue;
                const u64 en = u64(rd32(e + 8)) + rd32(e + 12) - 1;
                if (en >= best_end) { best_end = en; part_num = i + 1; }
            }
        }
        if (part_num < 1 || part_num > 4) no_partition(st, part_num);
        uint8_t *target = st.mbr.data() + 446 + (part_num - 1) * 16;
        if (target[4] == 0) no_partition(st, part_num);
        const u64 p_start = rd32(target + 8);
        const u64 p_end = p_start + rd32(target + 12) - 1;
        for (int i = 0; i < 4; ++i) {
            if (i + 1 == part_num) continue;
            const uint8_t *e = st.mbr.data() + 446 + i * 16;
            if (e[4] != 0 && rd32(e + 8) > p_end)
                throw std::runtime_error("cannot shrink MBR disk: a partition follows target partition");
        }
        u64 new_disk_bytes = target_disk_bytes ? (target_disk_bytes / 512) * 512 : 0;
        u64 new_p_end = p_end;
        if (new_disk_bytes > 0) {
            if (new_disk_bytes > d.size || new_disk_bytes / 512 <= p_start)
                bad_size("the disk", target_disk_bytes, (p_start + 1) * 512, d.size, d.size,
                         "partition " + std::to_string(part_num) + " starts at " + std::to_string(p_start * 512) + " and its files can need more");
            new_p_end = std::min<u64>(p_end, new_disk_bytes / 512 - 1);
        } else {
            const u64 new_p_secs = target_part_bytes / 512;
            if (new_p_secs == 0 || p_start + new_p_secs - 1 > p_end)
                bad_size("partition " + std::to_string(part_num), target_part_bytes, 512, (p_end - p_start + 1) * 512,
                         (p_end - p_start + 1) * 512, "shrinking cannot enlarge it");
            new_p_end = p_start + new_p_secs - 1;
            new_disk_bytes = ((new_p_end + 1 + 2047) / 2048) * 2048 * 512;
            if (new_disk_bytes > d.size) new_disk_bytes = (d.size / 512) * 512;
        }
        const u64 old_p_bytes = (p_end - p_start + 1) * 512;
        const u64 new_p_bytes = (new_p_end - p_start + 1) * 512;
        ResizeOutcome ro;
        if (new_p_end < p_end) {
            ro = prepare_partition_resize(d, work_dir, p_start * 512, old_p_bytes, new_p_bytes);
            wr32(target + 12, static_cast<uint32_t>(new_p_end - p_start + 1));
            d.write(0, st.mbr.data(), 512);
            d.sync();
        } else {
            ro.fs_name = probe_fs(d, p_start * 512, old_p_bytes).fs;
        }
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part_num;
        out["oldSizeBytes"] = Json::UInt64(old_p_bytes);
        out["newSizeBytes"] = Json::UInt64(new_p_bytes);
        out["newDiskBytes"] = Json::UInt64(new_disk_bytes);
        out["fsResized"] = ro.fs_resized;
        out["relocatedRecovery"] = false;
        if (!ro.fs_name.empty()) out["fs"] = ro.fs_name;
        if (!ro.note_code.empty()) out["noteCode"] = ro.note_code;
        if (!ro.note.empty()) out["note"] = ro.note;
        return out;
    } else {
        no_table();
    }
}

struct TableSnapshot {
    uint32_t ss = 512;
    std::vector<uint8_t> head; // first 34 sectors (MBR + primary GPT header + entries)
    std::vector<uint8_t> tail; // last 33 sectors (backup GPT entries + header)
    u64 tail_offset = 0;
};

TableSnapshot capture_table_snapshot(Disk &d) {
    TableSnapshot snap;
    snap.ss = d.logical_sector ? d.logical_sector : 512;
    const u64 head_bytes = std::min<u64>(d.size, u64(snap.ss) * 34);
    snap.head.resize(static_cast<size_t>(head_bytes));
    d.read(0, snap.head.data(), snap.head.size());
    if (d.size >= u64(snap.ss) * 68) {
        const u64 tail_bytes = u64(snap.ss) * 33;
        snap.tail_offset = d.size - tail_bytes;
        snap.tail.resize(static_cast<size_t>(tail_bytes));
        d.read(snap.tail_offset, snap.tail.data(), snap.tail.size());
    }
    return snap;
}

void restore_table_snapshot(Disk &d, const TableSnapshot &snap) {
    if (!snap.head.empty()) d.write(0, snap.head.data(), snap.head.size());
    if (!snap.tail.empty()) d.write(snap.tail_offset, snap.tail.data(), snap.tail.size());
    d.sync();
}

std::string json_compact(const Json::Value &v) {
    Json::StreamWriterBuilder w;
    w["indentation"] = "";
    return Json::writeString(w, v);
}

class DataTrackingDisk : public Disk {
  public:
    explicit DataTrackingDisk(Disk &inner, int fail_on_data_write = -1)
        : Disk(inner.size), inner_(inner), fail_on_data_write_(fail_on_data_write) {
        logical_sector = inner.logical_sector;
        deferred_durability = inner.deferred_durability;
        refresh_table_bounds();
    }
    void refresh_table_bounds() {
        const auto st = read_table_state(inner_, false);
        if (st.is_gpt) {
            const u64 table_secs = (u64(st.gpt_count) * 128 + st.ss - 1) / st.ss;
            head_end_ = (2 + table_secs) * st.ss;
            tail_start_ = size > (1 + table_secs) * st.ss ? size - (1 + table_secs) * st.ss : size;
        } else {
            head_end_ = st.ss;
            tail_start_ = size;
        }
    }
    void begin_step() { step_wrote_data_ = false; }
    bool step_wrote_data() const { return step_wrote_data_; }
    void read(uint64_t off, void *buf, size_t len) override { inner_.read(off, buf, len); }
    void write(uint64_t off, const void *buf, size_t len) override {
        const bool touches_data = len > 0 && off < tail_start_ && (off + len) > head_end_;
        if (touches_data) {
            ++data_write_count_;
            if (fail_on_data_write_ > 0 && data_write_count_ == fail_on_data_write_) {
                step_wrote_data_ = true;
                throw std::runtime_error("injected fault during data write #" + std::to_string(data_write_count_));
            }
            step_wrote_data_ = true;
        }
        inner_.write(off, buf, len);
    }
    void sync() override { inner_.sync(); }

  private:
    Disk &inner_;
    int fail_on_data_write_ = -1;
    int data_write_count_ = 0;
    bool step_wrote_data_ = false;
    u64 head_end_ = 512;
    u64 tail_start_ = 0;
};

int cmd_part_apply(const std::string &path, const std::string &plan_path, int fail_at_step, int fail_on_data_write) {
    std::ifstream in(plan_path);
    if (!in) file_unreadable(plan_path);
    Json::CharReaderBuilder rb;
    Json::Value plan;
    std::string errs;
    if (!Json::parseFromStream(rb, in, &plan, &errs) || !plan.isArray())
        throw std::runtime_error("invalid plan JSON (expected array): " + errs);

    // Pre-flight validation of all steps before mutating any bytes on disk.
    for (Json::ArrayIndex idx = 0; idx < plan.size(); ++idx) {
        const auto &step = plan[idx];
        if (!step.isObject() || !step["op"].isString())
            throw std::runtime_error("step " + std::to_string(idx) + " missing string 'op'");
        const std::string op = step["op"].asString();
        if (op == "init-table") {
            const std::string sc = step.get("scheme", "gpt").asString();
            if (sc != "gpt" && sc != "mbr")
                throw std::runtime_error("step " + std::to_string(idx) + ": unsupported scheme " + sc);
        } else if (op == "part-create") {
            if (!step["sizeLba"].isUInt64() || step["sizeLba"].asUInt64() == 0)
                throw std::runtime_error("step " + std::to_string(idx) + ": sizeLba must be > 0");
            check_formatter(step.get("fs", "none").asString());
            check_volume_label(step.get("fs", "none").asString(), step.get("label", "").asString());
        } else if (op == "part-delete" || op == "part-format" || op == "part-edit"
                   || op == "part-resize" || op == "expand-partition" || op == "part-expand") {
            const int part = step["partition"].asInt();
            if (part < 1 || part > 128)
                throw std::runtime_error("step " + std::to_string(idx) + ": invalid partition index");
            if (op == "part-resize" && (!step["sizeLba"].isUInt64() || step["sizeLba"].asUInt64() == 0))
                throw std::runtime_error("step " + std::to_string(idx) + ": sizeLba must be > 0");
            if (op == "part-format")
                check_formatter(step["fs"].asString()), check_volume_label(step["fs"].asString(), step.get("label", "").asString());
        } else {
            throw std::runtime_error("unsupported plan op: " + op);
        }
    }

    int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    check_open(fd, path, true);
    const std::string work_dir = parent_dir_of(path);
    auto raw_disk = open_writable_disk(fd);
    const auto backup = capture_table_snapshot(*raw_disk);
    DataTrackingDisk tracked(*raw_disk, fail_on_data_write);

    Json::Value results(Json::arrayValue);
    Json::Value data_changed(Json::arrayValue);
    auto mark_data_changed = [&](Json::ArrayIndex step_idx) {
        for (const auto &v : data_changed) {
            if (v.asUInt() == step_idx) return;
        }
        data_changed.append(step_idx);
    };
    Json::ArrayIndex current_idx = 0;
    try {
        for (Json::ArrayIndex idx = 0; idx < plan.size(); ++idx) {
            current_idx = idx;
            tracked.begin_step();
            if (fail_at_step >= 0 && static_cast<int>(idx) == fail_at_step)
                throw std::runtime_error("injected fault at step " + std::to_string(idx));
            const auto &step = plan[idx];
            const std::string op = step["op"].asString();
            Json::Value step_out(Json::objectValue);
            step_out["step"] = idx;
            step_out["op"] = op;
            if (op == "init-table") {
                const std::string scheme = step.get("scheme", "gpt").asString();
                op_init_table(tracked, scheme);
                tracked.refresh_table_bounds();
                step_out["scheme"] = scheme;
            } else if (op == "part-create") {
                const u64 start = step["startLba"].asUInt64();
                const u64 size = step["sizeLba"].asUInt64();
                const std::string fs = step.get("fs", "none").asString();
                const int created = op_part_create(tracked, work_dir, start, size,
                    step.get("type", "").asString(),
                    step.get("label", "").asString(),
                    fs,
                    step.get("flags", "").asString());
                step_out["partition"] = created;
                if (tracked.step_wrote_data()) mark_data_changed(idx);
            } else if (op == "part-delete") {
                const int part = step["partition"].asInt();
                op_part_delete(tracked, part);
                step_out["partition"] = part;
            } else if (op == "part-format") {
                const int part = step["partition"].asInt();
                op_part_format(tracked, work_dir, part, step["fs"].asString(), step.get("label", "").asString());
                step_out["partition"] = part;
                mark_data_changed(idx);
            } else if (op == "part-edit") {
                const int part = step["partition"].asInt();
                op_part_edit(tracked, part,
                    step.get("label", "").asString(), step.isMember("label"),
                    step.get("type", "").asString(),
                    step.get("flags", "").asString(), step.isMember("flags"));
                step_out["partition"] = part;
            } else if (op == "part-resize") {
                const int part = step["partition"].asInt();
                const u64 size = step["sizeLba"].asUInt64();
                const auto r = op_part_resize(tracked, work_dir, part, size, false);
                if (r["dataMutated"].asBool() || tracked.step_wrote_data()) mark_data_changed(idx);
                step_out["result"] = r;
            } else if (op == "expand-partition" || op == "part-expand") {
                const int part = step["partition"].asInt();
                const auto r = op_part_resize(tracked, work_dir, part, 0, true);
                if (r["dataMutated"].asBool() || tracked.step_wrote_data()) mark_data_changed(idx);
                step_out["result"] = r;
            }
            results.append(std::move(step_out));
        }
    } catch (const std::exception &e) {
        if (tracked.step_wrote_data()) mark_data_changed(current_idx);
        bool table_rolled_back = false;
        try {
            restore_table_snapshot(*raw_disk, backup);
            table_rolled_back = true;
        } catch (...) {}
        raw_disk.reset();
        close(fd);
        const bool full_rollback = table_rolled_back && data_changed.empty();
        Json::Value err(Json::objectValue);
        err["ok"] = false;
        err["tableRolledBack"] = table_rolled_back;
        err["rolledBack"] = full_rollback;
        err["dataChanged"] = data_changed;
        err["errorCode"] = !table_rolled_back
            ? "part_apply_rollback_failed"
            : (data_changed.empty() ? "part_apply_rolled_back" : "part_apply_partial_data_changed");
        std::string msg = e.what();
        err["error"] = msg;
        err["completedSteps"] = results;
        // errorCode says what became of the disk; the cause is what stopped the step.
        Json::Value cause = error_json(e);
        cause["failed_phase"] = "part_apply";
        err["failedStep"] = current_idx;
        err["cause"]["error_code"] = cause["error_code"];
        err["cause"]["details"] = cause["details"];
        std::cerr << "wintool: " << msg << '\n';
        if (json_errors_wanted())
            std::cerr << json_compact(cause) << '\n';
        std::cout << json_compact(err) << '\n';
        return 1;
    }

    raw_disk->sync();
    raw_disk.reset();
    close(fd);
    Json::Value out(Json::objectValue);
    out["ok"] = true;
    out["appliedSteps"] = results;
    std::cout << json_compact(out) << '\n';
    return 0;
}

Json::Value op_verify_winre_backup(Disk &d, const std::string &backup_path) {
    Json::Value out(Json::objectValue);
    TableState st = read_table_state(d);
    if (!st.is_gpt) {
        out["status"] = "no_recovery";
        return out;
    }
    int rec_idx = -1;
    u64 rec_start = 0, rec_end = 0;
    for (uint32_t i = 0; i < st.gpt_count; ++i) {
        const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
        const u64 s = rd64(e + 32), en = rd64(e + 40);
        if (s == 0 || en < s) continue;
        if (is_recovery_gpt_entry(e) && s >= rec_start) {
            rec_idx = static_cast<int>(i);
            rec_start = s;
            rec_end = en;
        }
    }
    if (rec_idx < 0) {
        out["status"] = "no_recovery";
        return out;
    }
    const u64 r_off = rec_start * st.ss;
    const u64 r_bytes = (rec_end - rec_start + 1) * st.ss;
    if (r_off + r_bytes > d.size) {
        out["status"] = "mismatch";
        out["error"] = "recovery partition out of disk bounds";
        return out;
    }
    uint8_t bs[512]{};
    bool boot_valid = false;
    if (r_bytes >= 512) {
        d.read(r_off, bs, 512);
        const bool sig = (bs[510] == 0x55 && bs[511] == 0xAA);
        const bool is_ntfs = std::memcmp(bs + 3, "NTFS    ", 8) == 0;
        const bool is_fat = std::memcmp(bs + 54, "FAT", 3) == 0 || std::memcmp(bs + 82, "FAT32", 5) == 0;
        const bool is_exfat = std::memcmp(bs + 3, "EXFAT   ", 8) == 0;
        boot_valid = sig && (is_ntfs || is_fat || is_exfat);
    }

    int bfd = open(backup_path.c_str(), O_RDONLY | O_CLOEXEC);
    check_open(bfd, backup_path);
    struct stat bst{};
    if (fstat(bfd, &bst) != 0 || !S_ISREG(bst.st_mode)) {
        close(bfd);
        throw std::runtime_error("WinRE backup is not a regular file: " + backup_path);
    }
    const u64 bak_bytes = static_cast<u64>(bst.st_size);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        close(bfd);
        throw std::runtime_error("EVP_sha256 init failed");
    }
    std::vector<uint8_t> buf(1u << 20);
    u64 off = 0;
    while (off < bak_bytes) {
        const size_t n = static_cast<size_t>(std::min<u64>(buf.size(), bak_bytes - off));
        const ssize_t r = pread(bfd, buf.data(), n, static_cast<off_t>(off));
        if (r < 0) {
            if (errno == EINTR) continue;
            EVP_MD_CTX_free(ctx);
            close(bfd);
            throw std::runtime_error("failed reading WinRE backup file");
        }
        if (r == 0) break;
        EVP_DigestUpdate(ctx, buf.data(), static_cast<size_t>(r));
        off += static_cast<u64>(r);
    }
    close(bfd);
    uint8_t bak_digest[32]{};
    unsigned dlen = 0;
    EVP_DigestFinal_ex(ctx, bak_digest, &dlen);
    EVP_MD_CTX_free(ctx);
    const std::string bak_hash = sha256_hex(bak_digest);
    const std::string part_hash = sha256_disk_range(d, r_off, r_bytes);

    std::string status = "mismatch";
    if (bak_bytes == r_bytes && bak_hash == part_hash) {
        status = "match";
    } else if (bak_bytes < r_bytes && boot_valid) {
        status = "truncated_backup";
    }
    out["status"] = status;
    out["partition"] = rec_idx + 1;
    out["partitionBytes"] = Json::UInt64(r_bytes);
    out["backupBytes"] = Json::UInt64(bak_bytes);
    out["partitionSha256"] = part_hash;
    out["backupSha256"] = bak_hash;
    out["bootSectorValid"] = boot_valid;
    return out;
}

Json::Value op_restore_winre_backup(Disk &d, const std::string &backup_path) {
    TableState st = read_table_state(d);
    if (!st.is_gpt) throw std::runtime_error("disk does not have a GPT partition table");
    int rec_idx = -1;
    u64 rec_start = 0, rec_end = 0;
    for (uint32_t i = 0; i < st.gpt_count; ++i) {
        const uint8_t *e = st.gpt_entries.data() + u64(i) * 128;
        const u64 s = rd64(e + 32), en = rd64(e + 40);
        if (s == 0 || en < s) continue;
        if (is_recovery_gpt_entry(e) && s >= rec_start) {
            rec_idx = static_cast<int>(i);
            rec_start = s;
            rec_end = en;
        }
    }
    if (rec_idx < 0) throw std::runtime_error("no trailing recovery partition found in GPT");
    const u64 r_off = rec_start * st.ss;
    const u64 r_bytes = (rec_end - rec_start + 1) * st.ss;
    if (r_off + r_bytes > d.size) throw std::runtime_error("recovery partition out of disk bounds");

    int bfd = open(backup_path.c_str(), O_RDONLY | O_CLOEXEC);
    check_open(bfd, backup_path);
    struct stat bst{};
    if (fstat(bfd, &bst) != 0 || !S_ISREG(bst.st_mode)) {
        close(bfd);
        throw std::runtime_error("WinRE backup is not a regular file: " + backup_path);
    }
    const u64 bak_bytes = static_cast<u64>(bst.st_size);
    if (bak_bytes != r_bytes) {
        close(bfd);
        throw std::runtime_error("WinRE backup size does not match recovery partition size");
    }

    const size_t kChunk = 1u << 20;
    std::vector<uint8_t> buf(kChunk);
    std::vector<uint8_t> dst_buf(kChunk);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        close(bfd);
        throw std::runtime_error("EVP_sha256 init failed");
    }
    try {
        for (u64 off = 0; off < r_bytes; off += kChunk) {
            const size_t n = static_cast<size_t>(std::min<u64>(kChunk, r_bytes - off));
            size_t got = 0;
            while (got < n) {
                const ssize_t r = pread(bfd, buf.data() + got, n - got, static_cast<off_t>(off + got));
                if (r <= 0) {
                    if (r < 0 && errno == EINTR) continue;
                    throw std::runtime_error("failed reading WinRE backup file");
                }
                got += static_cast<size_t>(r);
            }
            EVP_DigestUpdate(ctx, buf.data(), n);
            d.read(r_off + off, dst_buf.data(), n);
            if (std::memcmp(buf.data(), dst_buf.data(), n) != 0) {
                d.write(r_off + off, buf.data(), n);
            }
        }
        d.sync();
    } catch (...) {
        EVP_MD_CTX_free(ctx);
        close(bfd);
        throw;
    }
    close(bfd);
    uint8_t bak_digest[32]{};
    unsigned dlen = 0;
    EVP_DigestFinal_ex(ctx, bak_digest, &dlen);
    EVP_MD_CTX_free(ctx);
    const std::string bak_hash = sha256_hex(bak_digest);
    const std::string part_hash = sha256_disk_range(d, r_off, r_bytes);
    if (part_hash != bak_hash) {
        throw std::runtime_error("WinRE restore verification SHA-256 mismatch");
    }
    Json::Value out(Json::objectValue);
    out["status"] = "restored";
    out["partition"] = rec_idx + 1;
    out["partitionBytes"] = Json::UInt64(r_bytes);
    out["sha256"] = part_hash;
    return out;
}

// --progress: a line of JSON for every step, on the standard output as it was at the start: while ntfsresize runs, that
// goes to the errors.
int progress_fd = -1;
void tell_progress(const std::string &phase, u64 done, u64 total) {
    if (progress_fd < 0) return;
    static std::string last;
    static std::chrono::steady_clock::time_point told;
    const auto now = std::chrono::steady_clock::now();
    if (phase == last && done != total && now - told < std::chrono::milliseconds(200)) return;
    last = phase, told = now;
    Json::Value e(Json::objectValue);
    e["phase"] = phase;
    e["done"] = Json::UInt64(done);
    e["total"] = Json::UInt64(total);
    const std::string line = json_compact(e) + "\n";
    (void)!write(progress_fd, line.data(), line.size());
}
void print_result(const Json::Value &out) {
    if (progress_fd < 0) {
        std::cout << json_compact(out) << '\n';
        return;
    }
    Json::Value last(Json::objectValue);
    last["phase"] = "complete";
    last["result"] = out;
    std::cout << json_compact(last) << '\n';
}

// Whether everything from `from` on is zeros. False also where that would take long to find out.
bool only_zeros(Disk &d, u64 from) {
    std::vector<uint8_t> have(1 << 20);
    for (u64 at = d.next_stored(from), looked = 0; at < d.size; at = d.next_stored(at)) {
        const size_t n = size_t(std::min<u64>(have.size(), d.size - at));
        if ((looked += n) > (256ULL << 20)) return false;
        d.read(at, have.data(), n);
        if (std::any_of(have.begin(), have.begin() + long(n), [](uint8_t b) { return b != 0; })) return false;
        at += n;
    }
    return true;
}

// `cut` of `disk resize-plan`: what a disk `loses` with its end, without a change to its last partition.
//   none       nothing that is known is there from `min` on; a GPT needs `disk repair-table` afterwards
//   table      its GPT is damaged: the copy at the end may be the only one
//   filesystem the whole disk is one file system, `fs`
//   unknown    there is something that is not known
Json::Value cut_plan(Disk &d, const Json::Value &plan, const std::string &whole_fs) {
    Json::Value out(Json::objectValue);
    const u64 ss = plan["sectorSize"].asUInt64();
    const auto &parts = plan["partitions"];
    u64 least = 1;
    if (plan["tableType"] == "gpt") {
        const auto table = read_gpt_copy(d, uint32_t(ss), 1);
        if (!table.sound) {
            out["loses"] = "table";
            return out;
        }
        u64 end = table.first_usable;
        for (size_t at = 0; at < table.entries.size(); at += table.each)
            if (const uint8_t *e = &table.entries[at]; std::any_of(e, e + 16, [](uint8_t b) { return b != 0; }))
                end = std::max(end, rd64(e + 40) + 1);
        const u64 copy = (u64(table.count) * table.each + ss - 1) / ss + 1;
        least = end > d.size / ss ? d.size : (end + copy) * ss;
    } else {
        for (const auto &p : parts) {
            if (p["mbrType"].asInt() == 0xee) {
                out["loses"] = "table";
                return out;
            }
            least = std::max(least, (p["endLba"].asUInt64() + 1) * ss);
        }
        // Partitions and a file system from the first sector on: one of the two is left from before.
        if (!whole_fs.empty() || (parts.empty() && !plan["isBlank"].asBool())) {
            out["loses"] = !whole_fs.empty() && parts.empty() ? "filesystem" : "unknown";
            if (parts.empty() && !whole_fs.empty()) out["fs"] = whole_fs;
            return out;
        }
    }
    constexpr u64 mib = 1 << 20;
    out["loses"] = "none";
    out["min"] = Json::UInt64(std::min(d.size, (least + mib - 1) / mib * mib));
    return out;
}

// What `disk resize-plan` says: which partition grows and shrinks with the disk, and how small it can get.
Json::Value resize_plan(Disk &d) {
    Json::Value out = inspect_partitions(d);
    bool any_bitlocker = false;
    bool trailing_recovery = false;
    bool is_dirty = false;
    bool is_hibernated = false;
    int target_part = 0;
    std::string target_fs;
    u64 target_start = 0;
    u64 target_min_shrink = 0;
    u64 trailing_rec_bytes = 0;
    int non_rec_after_target = 0;
    // One file system from the first sector on has no partition, whatever its boot sector looks like: it stays as it is.
    bool blank = out["tableType"] == "gpt";
    std::string whole_fs;
    if (!blank) {
        const auto whole = probe_fs(d, 0, d.size, false);
        if (whole.fs == "ntfs" || whole.bitlocker) out["partitions"] = Json::Value(Json::arrayValue);
        any_bitlocker = whole.bitlocker;
        whole_fs = whole.bitlocker ? "bitlocker" : whole.fs == "unknown" ? "" : whole.fs;
        // What is not known here may start anywhere, and a GPT can have its copy at the end left.
        blank = whole_fs.empty() && out["partitions"].empty() && only_zeros(d, out["tableType"] == "mbr" ? 512 : 0);
    }
    out["isBlank"] = blank && out["partitions"].empty(); // nothing on it
    out["cut"] = cut_plan(d, out, whole_fs);
    const auto &parts = out["partitions"];
    if (parts.isArray() && !parts.empty()) {
        for (const auto &p : parts) {
            if (p["isBitLocker"].asBool()) any_bitlocker = true;
        }
        const auto &last_p = parts[parts.size() - 1];
        trailing_recovery = last_p["isRecovery"].asBool();
        if (trailing_recovery) trailing_rec_bytes = last_p["sizeBytes"].asUInt64();
        // Pick the last non-recovery partition as the resize target.
        int best_i = -1;
        u64 best_end = 0;
        for (Json::ArrayIndex i = 0; i < parts.size(); ++i) {
            if (parts[i]["isRecovery"].asBool()) continue;
            const u64 en = parts[i]["endLba"].asUInt64();
            if (best_i < 0 || en >= best_end) { best_end = en; best_i = static_cast<int>(i); }
        }
        if (best_i >= 0) {
            const auto &tp = parts[static_cast<Json::ArrayIndex>(best_i)];
            target_part = tp["index"].asInt();
            target_fs = tp["fsType"].asString();
            target_start = tp["startBytes"].asUInt64();
            target_min_shrink = tp["minShrinkBytes"].asUInt64();
            is_dirty = tp["isDirty"].asBool();
            is_hibernated = tp["isHibernated"].asBool();
            for (Json::ArrayIndex i = 0; i < parts.size(); ++i) {
                if (static_cast<int>(i) == best_i) continue;
                if (parts[i]["startLba"].asUInt64() > best_end && !parts[i]["isRecovery"].asBool())
                    ++non_rec_after_target;
            }
        }
    }
    const bool shrinkable_fs = (target_fs == "ntfs" || target_fs == "ext4" || target_fs == "ext3"
                                || target_fs == "ext2" || target_fs == "swap");
    const bool can_safe_shrink = !any_bitlocker && !is_dirty && !is_hibernated
                                 && target_part > 0 && shrinkable_fs && non_rec_after_target == 0;
    u64 min_disk_bytes = 0;
    if (target_part > 0 && target_min_shrink > 0) {
        const u64 raw_min = target_start + target_min_shrink + trailing_rec_bytes + (16ULL << 20);
        min_disk_bytes = ((raw_min + (1ULL << 20) - 1) / (1ULL << 20)) * (1ULL << 20);
        const u64 vs = out["virtualSize"].asUInt64();
        if (vs > 0 && min_disk_bytes > vs) min_disk_bytes = vs;
    }
    out["canExpand"] = !any_bitlocker;
    out["canShrink"] = !any_bitlocker;
    out["canSafeShrink"] = can_safe_shrink;
    out["hasTrailingRecovery"] = trailing_recovery;
    out["targetPartition"] = target_part;
    out["targetFs"] = target_fs;
    out["isDirty"] = is_dirty;
    out["isHibernated"] = is_hibernated;
    out["minDiskBytes"] = Json::UInt64(min_disk_bytes);
    return out;
}

// Whether a file can get another size here at all, whatever is on it.
void check_resizable(int fd, const std::string &path) {
    struct stat st{};
    uint8_t magic[4]{};
    if (fstat(fd, &st) || pread(fd, magic, sizeof magic, 0) < 0)
        throw std::system_error(errno, std::generic_category(), "read " + path);
    const bool vhdx = wt_vhdx::is_vhdx(fd);
    if (!S_ISREG(st.st_mode) || std::memcmp(magic, "QFI\xfb", 4) == 0 || (vhdx && wt_vhdx::chain(path).size() != 1))
        throw UserError("disk_format_unsupported", path + ": only a raw image and a VHDX without snapshots get another size",
                        {{"path", path}});
    if (vhdx && !wt_vhdx::resizable(fd))
        throw UserError("disk_format_unsupported", path + ": this VHDX cannot get another size: its blocks are not at the end of the file",
                        {{"path", path}});
}

// disk resize DISK --bytes N: the file, its last partition and the file system in that. Of a VHDX without snapshots, or a
// raw image. What has to be so is looked at before anything changes.
Json::Value op_disk_resize(const std::string &path, u64 bytes) {
    const int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    check_open(fd, path, true);
    struct Closer { int fd; ~Closer() { close(fd); } } closer{fd};
    check_resizable(fd, path);
    const bool vhdx = wt_vhdx::is_vhdx(fd);
    tell_progress("check_file_system", 0, 0);
    Json::Value plan;
    {
        const auto d = open_disk(fd);
        plan = resize_plan(*d);
    }
    const u64 now = plan["virtualSize"].asUInt64(), least = plan["minDiskBytes"].asUInt64();
    const bool larger = bytes > now, empty = plan["partitions"].empty();
    const int part = plan["targetPartition"].asInt();
    if (plan["isHibernated"].asBool() || plan["isDirty"].asBool())
        throw UserError(plan["isHibernated"].asBool() ? "ntfs_hibernated" : "ntfs_journal_open",
                        path + ": Windows has to check its file system first: start it and shut it down fully", {{"path", path}});
    constexpr u64 max = 64ULL << 40;
    if (bytes % (1ULL << 20) || bytes == now || bytes > max || (!larger && !plan["isBlank"].asBool() && (!plan["canSafeShrink"].asBool() || !least || bytes < least)))
        bad_size("the disk", bytes, plan["canSafeShrink"].asBool() && least ? least : now, max, now, "whole MiB only");

    begin_writing();
    // A raw image has its size from the file; a VHDX says it.
    const auto set_file = [&](u64 to, bool tell) {
        if (!vhdx) {
            if (ftruncate(fd, off_t(to)) || fsync(fd)) throw std::system_error(errno, std::generic_category(), "resize " + path);
        } else if (to > wt_vhdx::virtual_size(fd))
            (void)wt_vhdx::grow(fd, to, [&](u64 done, u64 total) { if (tell) tell_progress("grow_disk", done, total); });
        else if (to < wt_vhdx::virtual_size(fd))
            (void)wt_vhdx::shrink(fd, to);
    };
    Json::Value out(Json::objectValue);
    if (larger) {
        // Until the partition table or the file system knows of it, more room is nothing but a tail to cut off again.
        const auto known = [&] {
            std::vector<uint8_t> bytes(std::min<u64>(now, 64 << 10) + 4096);
            const auto d = open_disk(fd);
            d->read(0, bytes.data(), bytes.size() - 4096);
            for (const auto &p : plan["partitions"])
                if (p["index"].asInt() == part && p["sizeBytes"].asUInt64() >= 4096)
                    d->read(p["startBytes"].asUInt64(), bytes.data() + bytes.size() - 4096, 4096);
            return bytes;
        };
        const auto before = known();
        try {
            set_file(bytes, true);
            if (!empty) {
                const auto d = open_writable_disk(fd);
                out = op_part_resize(*d, parent_dir_of(path), part, 0, true, plan["hasTrailingRecovery"].asBool());
            }
        } catch (...) {
            const auto failed = std::current_exception();
            try {
                if (known() == before) set_file(now, false);
            } catch (const std::exception &) {
                // The larger disk is as good as the one before.
            }
            std::rethrow_exception(failed);
        }
    } else {
        if (!empty) {
            const auto d = open_writable_disk(fd);
            out = op_shrink_partition(*d, parent_dir_of(path), part, bytes, 0, plan["hasTrailingRecovery"].asBool());
        }
        tell_progress("shrink_disk", 0, 0);
        set_file(bytes, true);
    }
    out["ok"] = true;
    out["oldDiskBytes"] = Json::UInt64(now);
    out["newDiskBytes"] = Json::UInt64(bytes);
    return out;
}

// What a VHDX was left with when nobody closed it. Both headers count; the later one that is whole says it.
bool vhdx_log_pending(int fd) {
    u64 newest = 0;
    bool pending = false;
    for (const u64 at : {u64(64) << 10, u64(128) << 10}) {
        uint8_t h[64];
        if (pread(fd, h, sizeof h, off_t(at)) != ssize_t(sizeof h) || std::memcmp(h, "head", 4) != 0) continue;
        if (const u64 number = rd64(h + 8); number >= newest) {
            newest = number;
            pending = std::any_of(h + 48, h + 64, [](uint8_t b) { return b != 0; });
        }
    }
    return pending;
}

// disk inspect DISK: all that a page about a disk shows, with one look at it. Nothing is written, and what cannot be read
// is said of that part ("error_code") instead of failing. [resize]: also how small `disk resize` can make it, which takes
// longer.
Json::Value op_inspect(Disk &d, int fd, const std::string &path, bool resize) {
    Json::Value out(Json::objectValue), issues(Json::arrayValue);
    const auto issue = [&](const std::string &code, int partition = 0) {
        Json::Value i(Json::objectValue);
        i["code"] = code;
        if (partition) i["partition"] = partition;
        issues.append(std::move(i));
    };
    struct stat st{};
    uint8_t magic[8]{};
    if (fstat(fd, &st) || pread(fd, magic, sizeof magic, 0) < 0)
        throw std::system_error(errno, std::generic_category(), "read " + path);
    const bool vhdx = std::memcmp(magic, "vhdxfile", 8) == 0;
    out["format"] = vhdx ? "vhdx" : std::memcmp(magic, "QFI\xfb", 4) == 0 ? "qcow2" : "raw";
    out["virtual_size"] = Json::UInt64(d.size);
    if (S_ISREG(st.st_mode)) {
        out["file_size"] = Json::UInt64(st.st_size);
        out["allocated"] = Json::UInt64(u64(st.st_blocks) * 512);
    }
    if (vhdx) {
        out["log_pending"] = vhdx_log_pending(fd);
        if (out["log_pending"].asBool()) issue("vhdx_log_pending");
    }
    bool resizable = true;
    try {
        check_resizable(fd, path);
    } catch (const std::exception &) {
        resizable = false;
    }
    out["resizable"] = resizable;
    if (resize && resizable) {
        Json::Value &to = out["resize"] = Json::Value(Json::objectValue);
        try {
            const auto plan = resize_plan(d);
            const bool closed = !plan["isHibernated"].asBool() && !plan["isDirty"].asBool();
            const bool smaller = plan["isBlank"].asBool() || (plan["canSafeShrink"].asBool() && plan["minDiskBytes"].asUInt64());
            to["can_expand"] = closed && plan["canExpand"].asBool();
            to["can_shrink"] = closed && smaller;
            if (closed && smaller && !plan["isBlank"].asBool()) to["min_size"] = plan["minDiskBytes"];
            if (plan["targetPartition"].asInt()) to["partition"] = plan["targetPartition"];
        } catch (const std::exception &e) {
            to["error_code"] = error_json(e)["error_code"];
            to["error"] = e.what();
        }
    }

    const auto table = inspect_partitions(d, false);
    const auto ss = table["sectorSize"].asUInt();
    out["sector_size"] = ss;
    out["table"] = table["tableType"];
    if (table["tableType"] == "gpt") {
        const auto first = read_gpt_copy(d, ss, 1);
        const u64 end = d.size / ss - 1, at = first.sound ? first.other : end;
        const auto second = read_gpt_copy(d, ss, at);
        out["disk_guid"] = first.disk_guid;
        if (!first.sound) issue("gpt_damaged");
        if (!second.sound) issue("gpt_backup_damaged");
        else if (first.sound && (first.disk_guid != second.disk_guid || first.entries != second.entries)) issue("gpt_backup_differs");
        if (first.sound && second.sound && at != end) issue("gpt_backup_not_at_end");
    } else if (std::any_of(table["partitions"].begin(), table["partitions"].end(), [](const Json::Value &p) { return p["mbrType"].asInt() == 0xee; })) {
        // The MBR of a GPT, whose header is gone.
        issue("gpt_damaged");
        if (!read_gpt_copy(d, 512, d.size / 512 - 1).sound && !read_gpt_copy(d, 4096, d.size / 4096 - 1).sound) issue("gpt_backup_damaged");
    }

    // The volume that a Windows starts from, when the disk has one that this can service.
    u64 windows_at = 0;
    Json::Value windows(Json::objectValue);
    try {
        windows = run_image({"info", path});
        windows_at = read_layout(d).windows.start;
    } catch (const std::exception &e) {
        windows = Json::Value();
        windows["error_code"] = error_json(e)["error_code"];
        windows["error"] = e.what();
    }

    // A Windows that cannot be read is one all the same: what repairs it is offered for a disk with Windows.
    bool has_linux = false, has_windows = windows_at != 0, closed = true;
    const auto look = [&](const Json::Value &p) {
        Json::Value q(Json::objectValue);
        const int index = p["index"].asInt();
        const u64 start = p["startBytes"].asUInt64(), size = p["sizeBytes"].asUInt64();
        q["index"] = index;
        q["name"] = p["name"];
        q["start"] = Json::UInt64(start);
        q["size"] = Json::UInt64(size);
        for (const auto &[to, from] : {std::pair{"type_guid", "typeGuid"}, std::pair{"guid", "partGuid"},
                                       std::pair{"mbr_type", "mbrType"}, std::pair{"attributes", "attributes"}})
            if (p.isMember(from)) q[to] = p[from];
        q["flags"] = p["flags"];
        std::string fs = p["fsType"].asString();
        const std::string type = p["typeGuid"].asString();
        const bool ext = fs == "ext2" || fs == "ext3" || fs == "ext4";
        bool system = windows_at && start == windows_at; // a Windows is on this one
        const auto has = [&](bool fat, const char *file) {
            try {
                return slice_has(d, start, size, probe_fs(d, start, size, false).sector_size, fat, file);
            } catch (const std::exception &) {
                return !fat;
            }
        };
        if (fs == "ntfs" && !system) {
            system = has(false, "/Windows/System32/ntoskrnl.exe");
            has_windows = has_windows || system;
        } else if (fs == "fat32" || fs == "fat")
            has_windows = has_windows || has(true, "/EFI/Microsoft/Boot/BCD");
        else if (fs == "bitlocker")
            has_windows = true;
        if (fs == "ntfs") {
            try {
                const auto v = describe_slice_ntfs(d, start, size, probe_fs(d, start, size, false).sector_size);
                q["label"] = v.label;
                q["used"] = Json::UInt64(v.used_bytes);
                q["hibernated"] = v.hibernated;
                q["journal_open"] = v.journal_open;
                q["needs_check"] = v.needs_check;
                if (v.probe_failed) issue("filesystem_damaged", index);
                if (v.hibernated) issue("ntfs_hibernated", index);
                if (v.journal_open) issue("ntfs_journal_open", index);
                if (v.needs_check) issue("filesystem_needs_check", index);
                closed = closed && v.refused.empty();
            } catch (const std::exception &e) {
                q["error_code"] = error_json(e)["error_code"];
                q["error"] = e.what();
                issue("filesystem_damaged", index);
                closed = false;
            }
        } else if (p["usedBytes"].asInt64() >= 0)
            q["used"] = p["usedBytes"];
        if (ext) {
            uint8_t sb[256];
            d.read(start + 1024, sb, sizeof sb);
            q["label"] = std::string(reinterpret_cast<const char *>(sb + 120), strnlen(reinterpret_cast<const char *>(sb + 120), 16));
            q["journal_open"] = (rd32(sb + 96) & 0x4u) != 0; // it was mounted when the machine stopped
            q["needs_check"] = !(rd16(sb + 58) & 1u) || (rd16(sb + 58) & 2u);
            if (rd16(sb + 58) & 2u) issue("filesystem_needs_check", index);
        }
        if (fs == "bitlocker") issue("bitlocker", index), closed = false;
        // Linux on a file system that is not known here: the partition says it.
        const bool of_linux = ext || fs == "btrfs" || fs == "f2fs" || fs == "swap" ||
                              (fs == "unknown" && (type == "0fc63daf-8483-4772-8e79-3d69d8477de4" || p["mbrType"].asInt() == 0x83));
        has_linux = has_linux || of_linux;
        q["fs"] = std::move(fs);
        q["role"] = system && !p["isRecovery"].asBool()                                              ? "windows"
                    : type == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" || p["mbrType"].asInt() == 0xef ? "esp"
                    : type == "e3c9e316-0b5c-4db8-817d-f92df00215ae"                                 ? "msr"
                    : p["isRecovery"].asBool()                                                       ? "recovery"
                    : q["fs"] == "ntfs" || q["fs"] == "exfat"                                        ? "data"
                    : of_linux                                                                       ? "linux"
                                                                                                     : "other";
        if (windows_at && start == windows_at) windows["partition"] = index;
        return q;
    };
    // One file system from the first sector on, and no table. Its boot sector ends as that of an MBR does.
    Json::Value parts(Json::arrayValue);
    const std::string whole = table["tableType"] == "gpt" ? "unknown" : probe_fs(d, 0, d.size, false).fs;
    if (whole != "unknown" && (table["partitions"].empty() || whole == "ntfs" || whole == "bitlocker")) {
        Json::Value p(Json::objectValue);
        p["startBytes"] = 0;
        p["sizeBytes"] = Json::UInt64(d.size);
        p["fsType"] = whole;
        p["flags"] = Json::Value(Json::arrayValue);
        p["usedBytes"] = -1;
        auto volume = look(p);
        for (auto k : {"index", "name", "start", "flags"}) volume.removeMember(k);
        out["table"] = "none";
        out["volume"] = std::move(volume);
    } else {
        for (const auto &p : table["partitions"]) parts.append(look(p));
        // An MBR has a signature in the place of the GUID.
        uint8_t id[4]{};
        if (table["tableType"] == "mbr") d.read(440, id, sizeof id);
        if (rd32(id)) {
            char text[11];
            std::snprintf(text, sizeof text, "0x%08X", rd32(id));
            out["disk_guid"] = text;
        }
    }
    out["partitions"] = std::move(parts);
    out["guest_os"] = has_windows ? (has_linux ? "dual" : "windows") : has_linux ? "linux" : "unknown";
    out["windows"] = std::move(windows);
    out["writable"] = closed; // offline: nothing that Windows still has open or keeps encrypted
    out["issues"] = std::move(issues);
    return out;
}

} // namespace

int disk_command(int argc, char **argv) {
    if (argc < 3) {
        std::cerr << "usage: wintool disk <inspect|list-partitions|resize-plan|resize|repair-table|init-table|part-create|part-delete|part-format|part-resize|part-edit|expand-partition|shrink-partition|part-apply|verify-winre-backup|restore-winre-backup> DISK ...\n";
        return 2;
    }
    const std::string sub = argv[1];
    const std::string disk_path = argv[2];

    const bool resizes = sub == "resize" || sub == "part-resize" || sub == "expand-partition" || sub == "shrink-partition";
    std::vector<char *> rest(argv, argv + argc);
    if (const auto wanted = std::find_if(rest.begin() + 3, rest.end(), [](const char *a) { return !std::strcmp(a, "--progress"); });
        resizes && wanted != rest.end()) {
        rest.erase(wanted);
        progress_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
        if (progress_fd < 0) throw std::system_error(errno, std::generic_category(), "standard output");
        wt_ntfs_resize_progress = [](const char *phase, unsigned done) { tell_progress(phase, done, 10000); };
    }
    argc = int(rest.size());
    rest.push_back(nullptr);
    argv = rest.data();
    if (sub == "resize") {
        if (argc < 5 || std::string_view(argv[3]) != "--bytes") argument_missing("--bytes");
        if (argc > 5) argument_unknown(argv[5]);
        print_result(op_disk_resize(disk_path, argument_number("--bytes", argv[4], 1)));
        return 0;
    }

    if (sub == "verify-winre-backup") {
        if (argc < 4) argument_missing("BACKUP_FILE");
        int fd = open(disk_path.c_str(), O_RDONLY | O_CLOEXEC);
        check_open(fd, disk_path);
        auto d = open_disk(fd);
        Json::Value out = op_verify_winre_backup(*d, argv[3]);
        d.reset();
        close(fd);
        std::cout << json_compact(out) << '\n';
        return 0;
    }
    if (sub == "restore-winre-backup") {
        if (argc < 4) argument_missing("BACKUP_FILE");
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        Json::Value out = op_restore_winre_backup(*d, argv[3]);
        d.reset();
        close(fd);
        std::cout << json_compact(out) << '\n';
        return 0;
    }

    if (sub == "inspect") {
        const bool resize = argc > 3 && std::string_view(argv[3]) == "--resize";
        if (argc > (resize ? 4 : 3)) argument_unknown(argv[resize ? 4 : 3]);
        const int fd = open(disk_path.c_str(), O_RDONLY | O_CLOEXEC);
        check_open(fd, disk_path);
        auto d = open_disk(fd);
        std::cout << json_compact(op_inspect(*d, fd, disk_path, resize)) << '\n';
        d.reset();
        close(fd);
        return 0;
    }
    if (sub == "list-partitions" || sub == "resize-plan") {
        int fd = open(disk_path.c_str(), O_RDONLY | O_CLOEXEC);
        check_open(fd, disk_path);
        auto d = open_disk(fd);
        const Json::Value out = sub == "resize-plan" ? resize_plan(*d) : inspect_partitions(*d);
        d.reset();
        close(fd);
        std::cout << json_compact(out) << '\n';
        return 0;
    }
    if (sub == "repair-table") {
        if (argc > 3) argument_unknown(argv[3]);
        const int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        print_result(op_repair_table(*d));
        d.reset();
        close(fd);
        return 0;
    }
    if (sub == "init-table") {
        if (argc < 4) argument_missing("gpt|mbr");
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        op_init_table(*d, argv[3]);
        d.reset();
        close(fd);
        std::cout << "{\"ok\":true,\"tableType\":\"" << argv[3] << "\"}\n";
        return 0;
    }
    if (sub == "part-create") {
        u64 start_lba = 0, size_lba = 0;
        std::string type_spec, label, fs = "none", flags_csv;
        for (int i = 3; i + 1 < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--start-lba") start_lba = argument_number("--start-lba", argv[++i]);
            else if (k == "--size-lba") size_lba = argument_number("--size-lba", argv[++i]);
            else if (k == "--type") type_spec = argv[++i];
            else if (k == "--label") label = argv[++i];
            else if (k == "--fs") fs = argv[++i];
            else if (k == "--flags") flags_csv = argv[++i];
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        const int idx = op_part_create(*d, parent_dir_of(disk_path), start_lba, size_lba, type_spec, label, fs, flags_csv);
        d.reset();
        close(fd);
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = idx;
        std::cout << json_compact(out) << '\n';
        return 0;
    }
    if (sub == "part-delete") {
        int part = 0;
        for (int i = 3; i + 1 < argc; ++i) {
            if (std::string_view(argv[i]) == "--partition") part = int(argument_number("--partition", argv[++i], 0, 128));
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        op_part_delete(*d, part);
        d.reset();
        close(fd);
        std::cout << "{\"ok\":true,\"deletedPartition\":" << part << "}\n";
        return 0;
    }
    if (sub == "part-format") {
        int part = 0;
        std::string fs, label;
        for (int i = 3; i + 1 < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--partition") part = int(argument_number("--partition", argv[++i], 0, 128));
            else if (k == "--fs") fs = argv[++i];
            else if (k == "--label") label = argv[++i];
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        op_part_format(*d, parent_dir_of(disk_path), part, fs, label);
        d.reset();
        close(fd);
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part;
        out["fs"] = fs;
        std::cout << json_compact(out) << '\n';
        return 0;
    }
    if (sub == "part-edit") {
        int part = 0;
        std::string label, type_spec, flags_csv;
        bool set_label = false, set_flags = false;
        for (int i = 3; i + 1 < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--partition") part = int(argument_number("--partition", argv[++i], 0, 128));
            else if (k == "--label") { label = argv[++i]; set_label = true; }
            else if (k == "--type") type_spec = argv[++i];
            else if (k == "--flags") { flags_csv = argv[++i]; set_flags = true; }
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        op_part_edit(*d, part, label, set_label, type_spec, flags_csv, set_flags);
        d.reset();
        close(fd);
        Json::Value out(Json::objectValue);
        out["ok"] = true;
        out["partition"] = part;
        std::cout << json_compact(out) << '\n';
        return 0;
    }
    if (sub == "part-resize" || sub == "expand-partition") {
        int part = 0;
        u64 size_lba = 0;
        bool relocate_recovery = false;
        std::string winre_backup_file;
        for (int i = 3; i < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--partition" && i + 1 < argc) part = int(argument_number("--partition", argv[++i], 0, 128));
            else if (k == "--size-lba" && i + 1 < argc) size_lba = argument_number("--size-lba", argv[++i]);
            else if (k == "--relocate-trailing-recovery") relocate_recovery = true;
            else if (k == "--winre-backup-file" && i + 1 < argc) winre_backup_file = argv[++i];
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        Json::Value out = op_part_resize(*d, parent_dir_of(disk_path), part, size_lba,
                                         sub == "expand-partition", relocate_recovery, winre_backup_file);
        d.reset();
        close(fd);
        print_result(out);
        return 0;
    }
    if (sub == "shrink-partition") {
        int part = 0;
        u64 target_disk_bytes = 0, target_part_bytes = 0;
        bool relocate_recovery = false;
        std::string winre_backup_file;
        for (int i = 3; i < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--partition" && i + 1 < argc) part = int(argument_number("--partition", argv[++i], 0, 128));
            else if (k == "--target-disk-bytes" && i + 1 < argc) target_disk_bytes = argument_number("--target-disk-bytes", argv[++i]);
            else if (k == "--target-bytes" && i + 1 < argc) target_part_bytes = argument_number("--target-bytes", argv[++i]);
            else if (k == "--relocate-trailing-recovery") relocate_recovery = true;
            else if (k == "--winre-backup-file" && i + 1 < argc) winre_backup_file = argv[++i];
        }
        int fd = open(disk_path.c_str(), O_RDWR | O_CLOEXEC);
        check_open(fd, disk_path, true);
        auto d = open_writable_disk(fd);
        Json::Value out = op_shrink_partition(*d, parent_dir_of(disk_path), part,
                                              target_disk_bytes, target_part_bytes, relocate_recovery, winre_backup_file);
        d.reset();
        close(fd);
        print_result(out);
        return 0;
    }
    if (sub == "part-apply") {
        std::string plan_path;
        int fail_at_step = -1;
        int fail_on_data_write = -1;
        for (int i = 3; i + 1 < argc; ++i) {
            const std::string_view k(argv[i]);
            if (k == "--plan-json") plan_path = argv[++i];
            else if (k == "--fail-at-step") fail_at_step = std::stoi(argv[++i]);
            else if (k == "--fail-on-data-write") fail_on_data_write = std::stoi(argv[++i]);
        }
        if (plan_path.empty()) argument_missing("--plan-json");
        return cmd_part_apply(disk_path, plan_path, fail_at_step, fail_on_data_write);
    }
    argument_unknown("disk " + sub);
}

namespace {
// The size an NTFS volume takes, with the copy of its boot sector at the end.
u64 ntfs_extent(Disk &d) {
    uint8_t boot[512];
    d.read(0, boot, sizeof boot);
    return (rd64(boot + 0x28) + 1) * rd16(boot + 11);
}
// The same in whole clusters: ntfsresize puts that copy into the first sector of
// the last cluster, so a partition cut to this size still holds all of it.
u64 ntfs_space(Disk &d, uint32_t cluster) {
    return std::min(d.size, (ntfs_extent(d) + cluster - 1) / cluster * cluster);
}
// Only NTFS that Windows closed can be changed.
void need_closed_ntfs(const std::string &fs, const NtfsDescription &v) {
    const auto &path = opened_disk_path();
    if (fs != "ntfs")
        throw UserError("disk_layout_unsupported", path + ": expected an NTFS file system, found " + fs,
                        {{"path", path}, {"expected", "ntfs"}, {"found", fs}});
    if (!v.refused.empty()) {
        const char *code = v.probe_failed ? "ntfs_probe_failed"
                         : v.journal_open ? "ntfs_journal_open"
                         : v.hibernated   ? "ntfs_hibernated"
                                          : "ntfs_journal_open";
        throw UserError(code, std::string(code) + ": " + v.refused, {{"path", path}});
    }
}
Json::Value volume_info(Disk &d) {
    const auto probe = probe_fs(d, 0, d.size, false);
    Json::Value out;
    out["path"] = opened_disk_path();
    out["fs"] = probe.fs;
    out["size"] = Json::UInt64(d.size);
    if (probe.fs != "ntfs") {
        const auto measured = probe_fs(d, 0, d.size);
        if (measured.used_bytes >= 0) out["used"] = Json::UInt64(measured.used_bytes);
        return out;
    }
    const auto v = describe_slice_ntfs(d, 0, d.size, probe.sector_size);
    out["label"] = v.label;
    const u64 space = ntfs_space(d, v.cluster_size);
    out["fs_size"] = Json::UInt64(space);
    out["used"] = Json::UInt64(v.used_bytes);
    out["sector_size"] = v.sector_size;
    out["cluster_size"] = v.cluster_size;
    out["hibernated"] = v.hibernated;
    out["journal_open"] = v.journal_open;
    out["needs_check"] = v.needs_check;
    // Without a closed journal and a clean volume the smallest size is not known.
    if (v.refused.empty() && !v.needs_check)
        if (const auto r = probe_slice_ntfs(d, 0, d.size, probe.sector_size); r.ok && r.min_bytes > 0) {
            out["min_size"] = Json::UInt64(std::min<u64>(r.min_bytes, space));
            out["windows_free_bytes"] = Json::UInt64(r.windows_free_bytes);
        }
    return out;
}
} // namespace

// volume info|resize|format|label DEV: the file system of one partition, through
// its own device node. The partition table is never read or written.
int volume_command(int argc, char **argv) {
    const std::string sub = argc > 1 ? argv[1] : "";
    if (sub != "info" && sub != "resize" && sub != "format" && sub != "label")
        argument_unknown("volume" + (sub.empty() ? "" : " " + sub));
    if (argc < 3) argument_missing("DEV");
    const std::string path = argv[2];
    std::string label, fs;
    std::optional<u64> bytes;
    int at = 3;
    if (sub == "label") {
        if (argc < 4) argument_missing("LABEL");
        label = argv[at++];
        fs = "ntfs";
    }
    for (; at < argc; ++at) {
        const std::string k = argv[at];
        const bool known = (sub == "resize" && k == "--bytes") || (sub == "format" && (k == "--fs" || k == "--label"));
        if (!known) argument_unknown(k);
        if (at + 1 >= argc) argument_missing(k);
        const std::string v = argv[++at];
        if (k == "--bytes") bytes = argument_number(k, v, 1);
        else if (k == "--fs") fs = to_lower(v);
        else label = v;
    }
    if (sub == "resize" && !bytes) argument_missing("--bytes");
    if (sub == "format") {
        if (fs.empty()) argument_missing("--fs");
        if (fs != "ntfs" && fs != "fat32") argument_invalid("--fs", fs, "ntfs, fat32");
    }
    try {
        check_volume_label(fs, label);
    } catch (const std::exception &e) {
        argument_invalid(sub == "label" ? "LABEL" : "--label", label, e.what());
    }

    const bool writing = sub != "info";
    struct Fd {
        int n;
        ~Fd() { if (n >= 0) close(n); }
    } fd{open(path.c_str(), (writing ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NONBLOCK)};
    check_open(fd.n, path, writing);
    struct stat st{};
    if (fstat(fd.n, &st)) file_unreadable(path);
    const auto node = wt_parts::node_of(st);
    auto d = open_volume(fd.n, writing);

    if (sub == "format") {
        const uint32_t ss = d->logical_sector ? d->logical_sector : 512;
        // FAT32 has at least 65525 clusters, and none smaller than a sector; a
        // smaller volume would become FAT16. Two FATs and 64 other sectors.
        const u64 least = (65525 + 64 + 2 * (65527 * 4 / ss + 1)) * u64(ss);
        if (fs == "fat32" && d->size < least)
            throw UserError("disk_layout_unsupported",
                            path + " is too small for FAT32: it has " + std::to_string(d->size) + " bytes, and with " +
                                std::to_string(ss) + "-byte sectors " + std::to_string(least) + " are needed",
                            {{"path", path}, {"expected", least}, {"found", d->size}});
        // What the old file system leaves at either end could be taken for it later.
        const std::vector<uint8_t> zeros(1 << 20, 0);
        for (const u64 from : {u64(0), d->size > zeros.size() ? d->size - zeros.size() : u64(0)})
            d->write(from, zeros.data(), size_t(std::min<u64>(zeros.size(), d->size - from)));
        if (fs == "ntfs") {
            format_slice_ntfs(*d, 0, d->size, ss, label);
            // The boot sector and its copy name the sectors before the partition.
            if (node.partition && node.start / ss <= UINT32_MAX)
                for (const u64 sector : {u64(0), ntfs_extent(*d) - ss}) {
                    std::vector<uint8_t> boot(ss);
                    d->read(sector, boot.data(), ss);
                    wr32(boot.data() + 0x1c, uint32_t(node.start / ss));
                    d->write(sector, boot.data(), ss);
                }
        } else
            format_slice_fat32(*d, 0, d->size, ss, label);
    } else if (writing) {
        const auto probe = probe_fs(*d, 0, d->size, false);
        const auto v = probe.fs == "ntfs" ? describe_slice_ntfs(*d, 0, d->size, probe.sector_size) : NtfsDescription{};
        need_closed_ntfs(probe.fs, v);
        if (sub == "label")
            label_slice_ntfs(*d, 0, d->size, probe.sector_size, label);
        else {
            const u64 now = ntfs_space(*d, v.cluster_size);
            if (v.needs_check)
                throw UserError("ntfs_needs_check", path + ": Windows has to check this volume first; run chkdsk /f on it and restart Windows",
                                {{"path", path}});
            const auto r = probe_slice_ntfs(*d, 0, d->size, probe.sector_size);
            if (!r.ok || r.min_bytes <= 0)
                throw std::runtime_error(path + ": cannot measure the NTFS file system" + (r.error.empty() ? "" : ": " + r.error));
            const u64 least = std::min<u64>(u64(r.min_bytes), now);
            const u64 wanted = *bytes / v.cluster_size * v.cluster_size;
            if (wanted < least || wanted > d->size)
                bad_size("the NTFS file system", *bytes, least, d->size, now,
                         wanted > d->size ? "make the partition larger first"
                         : r.windows_free_bytes > 0 ? "Windows needs free space for its updates" : "");
            if (wanted != now)
                resize_slice_ntfs(*d, 0, d->size, wanted, probe.sector_size);
        }
    }
    if (writing) d->sync();
    std::cout << json_compact(volume_info(*d)) << '\n';
    return 0;
}

bool resolve_partition_slice(Disk &disk, int index, PartitionSlice &out, std::string &err) {
    if (index == 0) {
        const auto fs = probe_fs(disk, 0, disk.size, false);
        out.offset = 0;
        out.size = disk.size;
        out.sector_size = disk.logical_sector ? disk.logical_sector : 512u;
        out.fs = fs.fs;
        if (out.fs.empty() || out.fs == "unknown") {
            err = "no recognized filesystem at offset 0 of unpartitioned disk";
            return false;
        }
        return true;
    }
    const Json::Value info = inspect_partitions(disk, false);
    const uint32_t ss = info["sectorSize"].asUInt() ? info["sectorSize"].asUInt() : 512u;
    const auto &parts = info["partitions"];
    if (!parts.isArray()) {
        err = "disk has no partition table";
        return false;
    }
    for (const auto &p : parts) {
        if (p["index"].asInt() == index) {
            out.offset = p["startBytes"].asUInt64();
            out.size = p["sizeBytes"].asUInt64();
            out.sector_size = ss;
            out.fs = p["fsType"].asString();
            return true;
        }
    }
    err = "partition " + std::to_string(index) + " not found";
    return false;
}

} // namespace wt_disk_ops
