// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <json/json.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct BootDiagNtfsEntry {
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
    uint64_t mtime = 0;
};

// Bitmask matching src/volumes.h (WT_NTFS_*).
constexpr int kBootDiagNtfsClosed = 0;
constexpr int kBootDiagNtfsJournalOpen = 1 << 0;
constexpr int kBootDiagNtfsHibernated = 1 << 1;
constexpr int kBootDiagNtfsUnknown = 1 << 2;
constexpr int kBootDiagNtfsCachedLfs2 = 1 << 3;

struct BootDiagNtfsState {
    int in_use_state = kBootDiagNtfsClosed; // bitmask of kBootDiagNtfs*
    bool hiberfil_present = false;
    uint64_t hiberfil_bytes = 0;
};

struct BootDiagClearDirtyResult {
    int previous_state = 0;
    bool hiberfil_removed = false;
    bool journal_reset = false;
};

struct BootDiagDiskIds {
    bool valid = false;
    bool has_esp = false;
    std::array<uint8_t, 16> disk_id{};
    std::array<uint8_t, 16> esp_id{};
    std::array<uint8_t, 16> os_id{};
    // All non-zero GPT partition GUIDs present on this disk.
    std::vector<std::array<uint8_t, 16>> all_part_ids;

    bool has_partition(const std::array<uint8_t, 16> &part_id) const {
        if (!all_part_ids.empty()) {
            return std::any_of(all_part_ids.begin(), all_part_ids.end(),
                               [&](const auto &g) { return g == part_id; });
        }
        return (has_esp && part_id == esp_id) || (part_id == os_id);
    }
};

struct RepairBootOptions {
    bool apply = false;
    bool discard_hibernation = false;
    bool allow_testsigning = false;
    bool discard_journal = false;
};

struct BootDiagPeInfo {
    bool valid = false;
    uint16_t machine = 0;
    std::string arch; // "arm64", "x64", or "unknown"
};

struct BootDiagCrashDumpInfo {
    bool header_valid = false;
    std::string format; // "PAGEDU64", "PAGEDUMP", "MDMP", "unknown"
    std::string arch;   // "arm64", "x64", "x86", "unknown"
    uint32_t major_version = 0;
    uint32_t minor_version = 0;
    uint32_t processors = 0;
    uint32_t bugcheck_code = 0;
    std::string bugcheck_code_hex;
    std::string bugcheck_name;
    std::array<uint64_t, 4> params{};
    std::optional<uint32_t> dump_type;
    std::string system_time; // ISO-8601 UTC when available
};

// Pure parsing helpers (unit-tested directly).
BootDiagPeInfo boot_diag_inspect_pe(std::span<const uint8_t> bytes);
BootDiagCrashDumpInfo boot_diag_parse_crash_dump(std::span<const uint8_t> header);
std::string boot_diag_bugcheck_name(uint32_t code);
std::vector<uint8_t> boot_diag_bcd_partition_device(const std::array<uint8_t, 16> &disk_id,
                                                    const std::array<uint8_t, 16> &part_id);

// Abstract image access used by diagnose_boot_image() and repair_boot_image() so
// real disk images and in-memory test fixtures exercise the exact same logic.
struct BootImageAccess {
    virtual ~BootImageAccess() = default;

    virtual BootDiagDiskIds disk_ids() const = 0;

    // ESP file access (paths like "EFI/Microsoft/Boot/bootmgfw.efi").
    virtual std::optional<std::vector<uint8_t>> read_esp_file(const std::string &path) const = 0;
    virtual void write_esp_file(const std::string &path, std::span<const uint8_t> data) = 0;

    // NTFS status & file access (paths like "/Windows/System32/winload.efi").
    virtual BootDiagNtfsState ntfs_state() const = 0;
    virtual BootDiagClearDirtyResult clear_ntfs_dirty(bool discard_hibernation, bool discard_journal) = 0;
    virtual bool has_ntfs_file(const std::string &path) const = 0;
    virtual std::optional<std::vector<uint8_t>> read_ntfs_file(const std::string &path,
                                                               size_t max_bytes) const = 0;
    virtual std::optional<std::vector<uint8_t>> read_ntfs_prefix(const std::string &path,
                                                                 size_t max_bytes) const = 0;
    virtual void write_ntfs_file(const std::string &path, std::span<const uint8_t> data) = 0;
    virtual std::vector<BootDiagNtfsEntry> list_ntfs_dir(const std::string &path) const = 0;

    // Registry hives ("SYSTEM", optional "DRIVERS").
    // read_raw_system_hive returns primary hive bytes on disk (before log replay) for dirty checks.
    virtual std::optional<std::vector<uint8_t>> read_raw_system_hive() const = 0;
    // read_hive returns clean/log-replayed hive bytes for "SYSTEM" or "DRIVERS" (nullopt if absent).
    virtual std::optional<std::vector<uint8_t>> read_hive(const std::string &name) const = 0;
    virtual void replace_hive(const std::string &name, std::span<const uint8_t> before,
                              std::span<const uint8_t> after) = 0;

    // Optional BCD rebuild hook when BCD is missing/corrupt and BCD-Template exists.
    virtual bool can_rebuild_bcd() const { return false; }
    virtual Json::Value rebuild_bcd() { return Json::Value(Json::nullValue); }
};

Json::Value diagnose_boot_image(const BootImageAccess &image);
Json::Value repair_boot_image(BootImageAccess &image, const RepairBootOptions &opts);
inline Json::Value repair_boot_image(BootImageAccess &image, bool apply) {
    return repair_boot_image(image, RepairBootOptions{apply, false, false});
}

#ifndef WINTOOL_BOOT_DIAG_CORE_ONLY
// Disk helpers implemented in main.cpp (using TargetScope).
BootDiagDiskIds boot_diag_disk_ids(const std::string &disk);
BootDiagNtfsState boot_diag_probe_ntfs_state(const std::string &disk);
BootDiagClearDirtyResult boot_diag_clear_ntfs_dirty(const std::string &disk, bool discard_hibernation,
                                                    bool discard_journal);
std::vector<BootDiagNtfsEntry> boot_diag_list_ntfs_dir(const std::string &disk,
                                                       const std::string &path);
std::optional<std::vector<uint8_t>> boot_diag_read_ntfs_prefix(const std::string &disk,
                                                               const std::string &path,
                                                               size_t max_bytes);

// `wintool image diagnose-boot DISK`
Json::Value image_diagnose_boot(const std::vector<std::string> &args);
// `wintool image repair-boot DISK [--dry-run] [--apply] [--discard-hibernation] [--discard-journal] [--allow-testsigning]`
Json::Value image_repair_boot(const std::vector<std::string> &args);
#endif
