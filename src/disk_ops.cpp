// SPDX-License-Identifier: GPL-3.0-or-later
#include "disk_ops.hpp"
#include "crc32.hpp"
#include "disk.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <json/json.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/random.h>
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

std::string format_guid(const uint8_t g[16]) {
    char buf[40];
    std::snprintf(buf, sizeof(buf),
        "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        rd32(g), rd16(g + 4), rd16(g + 6), g[8], g[9],
        g[10], g[11], g[12], g[13], g[14], g[15]);
    return buf;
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
        uint16_t ch = rd16(p + i * 2);
        if (ch == 0) break;
        if (ch < 0x80) out.push_back(static_cast<char>(ch));
        else out.push_back('?');
    }
    return out;
}

struct FsProbe {
    std::string fs = "unknown";
    bool bitlocker = false;
};

FsProbe probe_fs(Disk &d, u64 offset, u64 size) {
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
        return p;
    }
    if (std::memcmp(sec + 3, "EXFAT   ", 8) == 0) {
        p.fs = "exfat";
        return p;
    }
    if (std::memcmp(sec + 82, "FAT32   ", 8) == 0) {
        p.fs = "fat32";
        return p;
    }
    if (std::memcmp(sec + 54, "FAT16   ", 8) == 0 || std::memcmp(sec + 54, "FAT12   ", 8) == 0) {
        p.fs = "fat";
        return p;
    }
    // ext2/3/4 superblock magic 0xEF53 at offset 1024 + 56
    if (rd16(sec + 1080) == 0xEF53) {
        p.fs = "ext4";
        return p;
    }
    // f2fs superblock magic 0xF2F52010 at offset 1024
    if (rd32(sec + 1024) == 0xF2F52010u) {
        p.fs = "f2fs";
        return p;
    }
    return p;
}

Json::Value inspect_partitions(Disk &d) {
    Json::Value root(Json::objectValue);
    root["virtualSize"] = Json::UInt64(d.size);
    Json::Value parts(Json::arrayValue);

    uint32_t ss = 512;
    bool is_gpt = false;
    u64 max_end_lba = 0;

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
            const u64 last_usable = rd64(hdr.data() + 48);
            root["sectorSize"] = ss;
            root["tableType"] = "gpt";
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
                    max_end_lba = std::max(max_end_lba, last);
                    const std::string tguid = format_guid(e);
                    const auto fs = probe_fs(d, first * ss, (last - first + 1) * ss);
                    Json::Value p(Json::objectValue);
                    p["index"] = static_cast<int>(i + 1);
                    p["startLba"] = Json::UInt64(first);
                    p["endLba"] = Json::UInt64(last);
                    p["startBytes"] = Json::UInt64(first * ss);
                    p["sizeBytes"] = Json::UInt64((last - first + 1) * ss);
                    p["typeGuid"] = tguid;
                    p["partGuid"] = format_guid(e + 16);
                    p["name"] = utf16le_name(e + 56, 36);
                    p["fsType"] = fs.fs;
                    p["isBitLocker"] = fs.bitlocker;
                    p["isRecovery"] = (tguid == "de94bba4-06d1-4d40-a16a-bfd50179d6ac");
                    parts.append(std::move(p));
                }
            }
            const u64 total_last = d.size / ss > 34 ? (d.size / ss - 34) : 0;
            const u64 tail_lbas = total_last > max_end_lba ? (total_last - max_end_lba) : 0;
            root["unallocatedTailBytes"] = Json::UInt64(tail_lbas * ss);
            break;
        }
    }

    if (!is_gpt) {
        root["sectorSize"] = 512;
        uint8_t mbr[512]{};
        d.read(0, mbr, 512);
        if (mbr[510] == 0x55 && mbr[511] == 0xaa) {
            root["tableType"] = "mbr";
            for (int i = 0; i < 4; ++i) {
                const uint8_t *e = mbr + 446 + i * 16;
                if (e[4] == 0) continue;
                const u64 first = rd32(e + 8);
                const u64 secs = rd32(e + 12);
                if (!secs) continue;
                max_end_lba = std::max(max_end_lba, first + secs - 1);
                const auto fs = probe_fs(d, first * 512, secs * 512);
                Json::Value p(Json::objectValue);
                p["index"] = i + 1;
                p["startLba"] = Json::UInt64(first);
                p["endLba"] = Json::UInt64(first + secs - 1);
                p["startBytes"] = Json::UInt64(first * 512);
                p["sizeBytes"] = Json::UInt64(secs * 512);
                p["mbrType"] = static_cast<int>(e[4]);
                p["fsType"] = fs.fs;
                p["isBitLocker"] = fs.bitlocker;
                p["isRecovery"] = false;
                parts.append(std::move(p));
            }
            const u64 total_lbas = d.size / 512;
            root["unallocatedTailBytes"] = Json::UInt64(total_lbas > max_end_lba + 1 ? (total_lbas - max_end_lba - 1) * 512 : 0);
        } else {
            root["tableType"] = "none";
            root["unallocatedTailBytes"] = Json::UInt64(d.size);
        }
    }
    root["partitions"] = std::move(parts);
    return root;
}

void write_gpt_headers(Disk &d, uint32_t ss, const std::array<uint8_t, 16> &disk_id,
                       const std::vector<uint8_t> &entries, uint32_t count) {
    const u64 last = d.size / ss - 1;
    const u64 table_secs = (u64(count) * 128 + ss - 1) / ss;
    const u64 first_usable = 2 + table_secs;
    const u64 last_usable = last - table_secs - 1;

    // Protective MBR
    std::vector<uint8_t> mbr(ss, 0);
    mbr[447] = 0; mbr[448] = 2; mbr[450] = 0xee;
    std::memset(&mbr[451], 0xff, 3);
    wr32(&mbr[454], 1);
    wr32(&mbr[458], static_cast<uint32_t>(std::min<u64>(last, UINT32_MAX)));
    mbr[510] = 0x55; mbr[511] = 0xaa;
    d.write(0, mbr.data(), ss);

    auto emit = [&](u64 cur, u64 alt, u64 ent_lba) {
        std::vector<uint8_t> h(ss, 0);
        std::memcpy(h.data(), "EFI PART", 8);
        wr32(&h[8], 0x10000);
        wr32(&h[12], 92);
        wr64(&h[24], cur);
        wr64(&h[32], alt);
        wr64(&h[40], first_usable);
        wr64(&h[48], last_usable);
        std::memcpy(&h[56], disk_id.data(), 16);
        wr64(&h[72], ent_lba);
        wr32(&h[80], count);
        wr32(&h[84], 128);
        wr32(&h[88], ieee_crc32(entries.data(), entries.size()));
        wr32(&h[16], ieee_crc32(h.data(), 92));
        d.write(ent_lba * ss, entries.data(), entries.size());
        d.write(cur * ss, h.data(), ss);
    };
    emit(1, last, 2);
    emit(last, 1, last - table_secs);
    d.sync();
}

int cmd_init_table(const std::string &path, const std::string &scheme) {
    int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error("cannot open disk for write: " + path);
    auto d = open_writable_disk(fd);
    const uint32_t ss = d->logical_sector ? d->logical_sector : 512;
    if (scheme == "gpt") {
        std::vector<uint8_t> entries(128 * 128, 0);
        write_gpt_headers(*d, ss, random_guid(), entries, 128);
    } else if (scheme == "mbr") {
        std::vector<uint8_t> mbr(ss, 0);
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        d->write(0, mbr.data(), ss);
        d->sync();
    } else {
        close(fd);
        throw std::runtime_error("unsupported partition table scheme: " + scheme);
    }
    close(fd);
    std::cout << "{\"ok\":true,\"tableType\":\"" << scheme << "\"}\n";
    return 0;
}

int cmd_part_delete(const std::string &path, int part_num) {
    if (part_num < 1 || part_num > 128) throw std::runtime_error("invalid partition index");
    int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error("cannot open disk for write: " + path);
    auto d = open_writable_disk(fd);
    const uint32_t ss = d->logical_sector ? d->logical_sector : 512;
    std::vector<uint8_t> hdr(ss);
    d->read(ss, hdr.data(), ss);
    if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) {
        close(fd);
        throw std::runtime_error("part-delete currently requires a GPT disk");
    }
    const u64 part_lba = rd64(hdr.data() + 72);
    const uint32_t count = rd32(hdr.data() + 80);
    std::array<uint8_t, 16> disk_id{};
    std::memcpy(disk_id.data(), hdr.data() + 56, 16);
    std::vector<uint8_t> entries(u64(count) * 128);
    d->read(part_lba * ss, entries.data(), entries.size());
    std::memset(entries.data() + u64(part_num - 1) * 128, 0, 128);
    write_gpt_headers(*d, ss, disk_id, entries, count);
    close(fd);
    std::cout << "{\"ok\":true,\"deletedPartition\":" << part_num << "}\n";
    return 0;
}

int cmd_expand_partition(const std::string &path, int part_num) {
    if (part_num < 1 || part_num > 128) throw std::runtime_error("invalid partition index");
    int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error("cannot open disk for write: " + path);
    auto d = open_writable_disk(fd);
    const uint32_t ss = d->logical_sector ? d->logical_sector : 512;
    std::vector<uint8_t> hdr(ss);
    d->read(ss, hdr.data(), ss);
    if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) {
        close(fd);
        throw std::runtime_error("expand-partition requires a GPT disk");
    }
    const u64 part_lba = rd64(hdr.data() + 72);
    const uint32_t count = rd32(hdr.data() + 80);
    std::array<uint8_t, 16> disk_id{};
    std::memcpy(disk_id.data(), hdr.data() + 56, 16);
    std::vector<uint8_t> entries(u64(count) * 128);
    d->read(part_lba * ss, entries.data(), entries.size());

    const u64 table_secs = (u64(count) * 128 + ss - 1) / ss;
    const u64 last_usable = (d->size / ss - 1) - table_secs - 1;
    uint8_t *target = entries.data() + u64(part_num - 1) * 128;
    const u64 start_lba = rd64(target + 32);
    const u64 old_end_lba = rd64(target + 40);
    if (start_lba == 0 || old_end_lba < start_lba) {
        close(fd);
        throw std::runtime_error("target partition slot is empty");
    }
    // Check that no other partition sits between old_end_lba and last_usable.
    u64 new_end_lba = last_usable;
    for (uint32_t i = 0; i < count; ++i) {
        if (static_cast<int>(i + 1) == part_num) continue;
        const uint8_t *e = entries.data() + u64(i) * 128;
        const u64 s = rd64(e + 32);
        if (s > old_end_lba && s - 1 < new_end_lba) {
            new_end_lba = s - 1;
        }
    }
    if (new_end_lba <= old_end_lba) {
        close(fd);
        throw std::runtime_error("no unallocated space immediately after partition");
    }
    wr64(target + 40, new_end_lba);
    write_gpt_headers(*d, ss, disk_id, entries, count);
    close(fd);

    Json::Value out(Json::objectValue);
    out["ok"] = true;
    out["partition"] = part_num;
    out["oldEndLba"] = Json::UInt64(old_end_lba);
    out["newEndLba"] = Json::UInt64(new_end_lba);
    out["newSizeBytes"] = Json::UInt64((new_end_lba - start_lba + 1) * ss);
    Json::StreamWriterBuilder w;
    w["indentation"] = "";
    std::cout << Json::writeString(w, out) << '\n';
    return 0;
}

} // namespace

int disk_command(int argc, char **argv) {
    if (argc < 3) {
        std::cerr << "usage: wintool disk <list-partitions|resize-plan|init-table|part-delete|expand-partition> DISK ...\n";
        return 2;
    }
    const std::string sub = argv[1];
    const std::string disk_path = argv[2];

    if (sub == "list-partitions" || sub == "resize-plan") {
        int fd = open(disk_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) throw std::runtime_error("cannot open disk: " + disk_path);
        auto d = open_disk(fd);
        Json::Value out = inspect_partitions(*d);
        close(fd);
        if (sub == "resize-plan") {
            bool any_bitlocker = false;
            bool trailing_recovery = false;
            const auto &parts = out["partitions"];
            if (parts.isArray() && !parts.empty()) {
                for (const auto &p : parts) {
                    if (p["isBitLocker"].asBool()) any_bitlocker = true;
                }
                trailing_recovery = parts[parts.size() - 1]["isRecovery"].asBool();
            }
            out["canExpand"] = !any_bitlocker;
            out["canShrink"] = !any_bitlocker;
            out["hasTrailingRecovery"] = trailing_recovery;
        }
        Json::StreamWriterBuilder w;
        w["indentation"] = "";
        std::cout << Json::writeString(w, out) << '\n';
        return 0;
    }
    if (sub == "init-table") {
        if (argc < 4) throw std::runtime_error("usage: wintool disk init-table DISK gpt|mbr");
        return cmd_init_table(disk_path, argv[3]);
    }
    if (sub == "part-delete") {
        int part = 0;
        for (int i = 3; i + 1 < argc; ++i) {
            if (std::string_view(argv[i]) == "--partition") part = std::stoi(argv[++i]);
        }
        return cmd_part_delete(disk_path, part);
    }
    if (sub == "expand-partition") {
        int part = 0;
        for (int i = 3; i + 1 < argc; ++i) {
            if (std::string_view(argv[i]) == "--partition") part = std::stoi(argv[++i]);
        }
        return cmd_expand_partition(disk_path, part);
    }
    throw std::runtime_error("unknown disk subcommand: " + sub);
}

} // namespace wt_disk_ops
