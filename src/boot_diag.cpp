// SPDX-License-Identifier: GPL-3.0-or-later
// Offline Windows boot failure / BSOD diagnostics and safe deterministic repair
// (`wintool image diagnose-boot` and `wintool image repair-boot`).

#include "boot_diag.hpp"
#include "hive_edit.hpp"
#include "hive_log.hpp"
#include "registry_action.hpp"
#include "user_error.hpp"

#ifndef WINTOOL_BOOT_DIAG_CORE_ONLY
#include "bcd.hpp"
#include "disk.hpp"
#include "psf.hpp"
#include "servicing_disk.hpp"
#include "sipolicy.hpp"
#include <fcntl.h>
#include <system_error>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using S = std::string;
using J = Json::Value;
using Bytes = std::vector<uint8_t>;

constexpr const char *kBootMgrGuid = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
constexpr const char *kEspBootMgfwPath = "EFI/Microsoft/Boot/bootmgfw.efi";
constexpr const char *kEspBcdPath = "EFI/Microsoft/Boot/BCD";
constexpr const char *kEspBcdBackupPath = "EFI/Microsoft/Boot/BCD.droidvm.bak";
constexpr const char *kEspSiPolicyPath = "EFI/Microsoft/Boot/SiPolicy.p7b";
constexpr const char *kWinBootMgfwPath = "/Windows/Boot/EFI/bootmgfw.efi";
constexpr const char *kWinLoadPath = "/Windows/System32/winload.efi";
constexpr const char *kWinSystemHivePath = "/Windows/System32/config/SYSTEM";
constexpr const char *kWinSystemBackupPath = "/Windows/System32/config/SYSTEM.droidvm.bak";
constexpr const char *kWinBcdTemplatePath = "/Windows/System32/config/BCD-Template";

// SignerScore constants from setupapi / driver_store.cpp
constexpr uint32_t kSignerScoreInbox = 0x0d000003u;
constexpr uint32_t kSignerScoreUnclassified = 0x0d000004u;
constexpr uint32_t kSignerScoreWhql = 0x0d000005u;
constexpr uint32_t kSignerScoreAuthenticode = 0x0f000000u;

void require(bool ok, const S &msg) {
    if (!ok)
        throw std::runtime_error(msg);
}

S lower_ascii(std::string_view sv) {
    S out;
    out.reserve(sv.size());
    for (unsigned char c : sv)
        out.push_back(char(std::tolower(c)));
    return out;
}

uint16_t rd16_le(std::span<const uint8_t> b, size_t at) {
    return uint16_t(b[at]) | (uint16_t(b[at + 1]) << 8);
}

uint32_t rd32_le(std::span<const uint8_t> b, size_t at) {
    return uint32_t(b[at]) | (uint32_t(b[at + 1]) << 8) | (uint32_t(b[at + 2]) << 16) |
           (uint32_t(b[at + 3]) << 24);
}

uint64_t rd64_le(std::span<const uint8_t> b, size_t at) {
    return uint64_t(rd32_le(b, at)) | (uint64_t(rd32_le(b, at + 4)) << 32);
}

S hex_u32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

S hex_u64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(v));
    return buf;
}

S filetime_to_iso8601(uint64_t ft) {
    constexpr uint64_t kEpochDiffTicks = 116444736000000000ULL;
    constexpr uint64_t kTicksPerSec = 10000000ULL;
    constexpr uint64_t kMaxUnixSec = 4102444800ULL; // 2100-01-01T00:00:00Z
    if (ft < kEpochDiffTicks)
        return {};
    const uint64_t unix_sec = (ft - kEpochDiffTicks) / kTicksPerSec;
    if (unix_sec > kMaxUnixSec)
        return {};
    const time_t t = static_cast<time_t>(unix_sec);
    struct tm utc{};
    if (!gmtime_r(&t, &utc))
        return {};
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.tm_year + 1900,
                  utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buf;
}

std::optional<uint32_t> read_dword(const std::optional<HiveValue> &v) {
    if (!v || v->type != 4 || v->bytes.size() != 4)
        return std::nullopt;
    return rd32_le(v->bytes, 0);
}

std::optional<S> read_str_value(const HiveEdit &h, const S &key, const S &name) {
    if (!h.has_key(key))
        return std::nullopt;
    auto v = h.read(key, name);
    if (!v || (v->type != 1 && v->type != 2))
        return std::nullopt;
    return reg_text(*v);
}

std::optional<S> control_set_name_opt(const HiveEdit &sys) {
    if (!sys.has_key("Select"))
        return std::nullopt;
    auto cur = read_dword(sys.read("Select", "Current"));
    if (!cur || *cur < 1 || *cur > 999)
        return std::nullopt;
    char buf[24];
    std::snprintf(buf, sizeof(buf), "ControlSet%03u", unsigned(*cur));
    if (!sys.has_key(buf))
        return std::nullopt;
    return S(buf);
}

bool read_bcd_bool(const HiveEdit &bcd, const S &obj, const char *elem_hex) {
    const S key = "Objects\\" + obj + "\\Elements\\" + elem_hex;
    if (!bcd.has_key(key))
        return false;
    auto v = bcd.read(key, "Element");
    if (!v || v->bytes.empty())
        return false;
    return std::any_of(v->bytes.begin(), v->bytes.end(), [](uint8_t x) { return x != 0; });
}

void set_bcd_bool(HiveEdit &bcd, const S &obj, const char *elem_hex, bool val) {
    const S key = "Objects\\" + obj + "\\Elements\\" + elem_hex;
    bcd.ensure(key);
    bcd.set(key, "Element", HiveValue{3, {uint8_t(val ? 1 : 0)}});
}

std::optional<Bytes> read_bcd_binary(const HiveEdit &bcd, const S &obj, const char *elem_hex) {
    const S key = "Objects\\" + obj + "\\Elements\\" + elem_hex;
    if (!bcd.has_key(key))
        return std::nullopt;
    auto v = bcd.read(key, "Element");
    if (!v || v->type != 3)
        return std::nullopt;
    return v->bytes;
}

std::optional<S> read_bcd_string(const HiveEdit &bcd, const S &obj, const char *elem_hex) {
    const S key = "Objects\\" + obj + "\\Elements\\" + elem_hex;
    return read_str_value(bcd, key, "Element");
}

// Classification of a BCD device element (`11000001` or `21000001`) relative to
// the target GPT disk. Only `StalePartitionOnThisDisk` may ever be rewritten
// automatically; VHD, ramdisk, cross-disk, existing alternate partitions, and
// unrecognized device descriptors are NEVER modified automatically.
enum class BcdDeviceStatus {
    Match,
    StalePartitionOnThisDisk,
    OtherPartitionOnThisDisk,
    CrossDisk,
    Vhd,
    Ramdisk,
    Missing,
    Unknown,
};

struct BcdDeviceAssessment {
    BcdDeviceStatus status = BcdDeviceStatus::Unknown;
    const char *kind = "unknown";
    bool matches = false;
    bool safe_to_rewrite = false;
};

BcdDeviceAssessment assess_bcd_device(const std::optional<Bytes> &dev_opt,
                                      const BootDiagDiskIds &ids,
                                      const std::array<uint8_t, 16> &expected_part,
                                      bool allow_boot_dev, bool allow_locate_dev) {
    if (!dev_opt || dev_opt->empty())
        return {BcdDeviceStatus::Missing, "missing", false, false};

    const std::span<const uint8_t> b(*dev_opt);
    if (b.size() < 32)
        return {BcdDeviceStatus::Unknown, "unknown", false, false};

    const uint32_t dev_type = rd32_le(b, 0x10);
    const uint32_t desc_size = rd32_le(b, 0x18);
    if (desc_size < 16 || size_t(16) + desc_size > b.size())
        return {BcdDeviceStatus::Unknown, "unknown", false, false};

    if (dev_type == 5u) { // boot device
        return {allow_boot_dev ? BcdDeviceStatus::Match : BcdDeviceStatus::Unknown, "boot",
                allow_boot_dev, false};
    }

    if (dev_type == 8u) { // locate (or VHD locate when parent offset != 0)
        if (b.size() >= 0x2C) {
            const uint32_t locate_kind = rd32_le(b, 0x20);
            const uint32_t parent_off = rd32_le(b, 0x28);
            if (locate_kind == 0u && parent_off != 0u)
                return {BcdDeviceStatus::Vhd, "vhd", true, false};
        }
        return {allow_locate_dev ? BcdDeviceStatus::Match : BcdDeviceStatus::Unknown, "locate",
                allow_locate_dev, false};
    }

    if (dev_type == 0u) { // disk / ramdisk / file / vdisk
        if (b.size() >= 0x24) {
            const uint32_t local_kind = rd32_le(b, 0x20);
            if (local_kind == 3u)
                return {BcdDeviceStatus::Ramdisk, "ramdisk", true, false};
            if (local_kind == 6u)
                return {BcdDeviceStatus::Vhd, "vhd", true, false};
            if (local_kind == 5u)
                return {BcdDeviceStatus::Unknown, "file", false, false};
        }
        return {BcdDeviceStatus::Unknown, "disk", false, false};
    }

    if (dev_type == 6u) { // partition device
        if (b.size() < 0x48)
            return {BcdDeviceStatus::Unknown, "unknown", false, false};
        const uint32_t local_kind = rd32_le(b, 0x30);
        const uint32_t style = rd32_le(b, 0x34);
        if (local_kind == 6u) {
            // Partition inside a virtual disk (VHD/VHDX)
            return {BcdDeviceStatus::Vhd, "vhd", true, false};
        }
        if (local_kind != 0u || style != 0u) {
            // MBR partition or non-hard-disk local device: never rewrite automatically.
            return {BcdDeviceStatus::Unknown, (local_kind == 0u && style == 1u) ? "mbr_partition" : "unknown",
                    false, false};
        }

        // Explicit GPT hard-disk partition descriptor:
        // [0x20..0x30] = partition GUID, [0x38..0x48] = disk GUID
        std::array<uint8_t, 16> part_guid{};
        std::array<uint8_t, 16> disk_guid{};
        std::copy(b.begin() + 0x20, b.begin() + 0x30, part_guid.begin());
        std::copy(b.begin() + 0x38, b.begin() + 0x48, disk_guid.begin());

        if (!ids.valid)
            return {BcdDeviceStatus::Match, "gpt_partition", true, false};

        if (disk_guid != ids.disk_id)
            return {BcdDeviceStatus::CrossDisk, "cross_disk", false, false};

        if (part_guid == expected_part)
            return {BcdDeviceStatus::Match, "gpt_partition", true, false};

        if (ids.has_partition(part_guid))
            return {BcdDeviceStatus::OtherPartitionOnThisDisk, "gpt_partition", false, false};

        // Partition GUID belongs to THIS disk's GPT GUID, and no such partition exists on this disk.
        return {BcdDeviceStatus::StalePartitionOnThisDisk, "gpt_partition", false, true};
    }

    return {BcdDeviceStatus::Unknown, "unknown", false, false};
}

bool is_virtio_package_name(std::string_view pkg_lower, std::string_view inf_lower,
                            std::string_view provider_lower) {
    static constexpr std::string_view kPrefixes[] = {
        "viostor", "vioscsi", "netkvm",   "balloon",  "vioser",  "vioserial",
        "viorng",  "vioinput", "viogpudo", "viogpu",  "viosock", "viofs",
        "pvpanic", "qxldod",  "fwcfg",    "virtio",   "vio9p",   "viocrypt",
        "viomem",  "viosnd",  "viosound", "viohidkmdf"};
    for (auto p : kPrefixes) {
        if (pkg_lower.starts_with(p) || inf_lower.starts_with(p))
            return true;
    }
    if (provider_lower.find("virtio") != std::string_view::npos ||
        provider_lower.find("red hat") != std::string_view::npos) {
        return true;
    }
    return false;
}

bool is_storage_driver_package(std::string_view drv_lower, std::string_view pkg_lower,
                               std::string_view inf_lower) {
    return pkg_lower.starts_with(drv_lower) || inf_lower.starts_with(drv_lower);
}

S ntfs_state_name(int state) {
    if (state & kBootDiagNtfsUnknown)
        return "unknown";
    const bool hib = (state & kBootDiagNtfsHibernated) != 0;
    const bool jrn = (state & kBootDiagNtfsJournalOpen) != 0;
    const bool lfs2 = (state & kBootDiagNtfsCachedLfs2) != 0;
    if (hib && jrn)
        return "hibernated_journal_open";
    if (jrn)
        return "journal_open";
    if (hib)
        return "hibernated";
    if (lfs2)
        return "journal_open";
    return "clean";
}

S fallback_loader_path_for_arch(const S &arch) {
    return (arch == "x64") ? "EFI/Boot/bootx64.efi" : "EFI/Boot/bootaa64.efi";
}

S windows_path_to_ntfs(const S &win_path) {
    S p = win_path;
    std::replace(p.begin(), p.end(), '\\', '/');
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':')
        p.erase(0, 2);
    if (p.empty() || p[0] != '/')
        p.insert(p.begin(), '/');
    return p;
}

struct StorageDriverDiag {
    bool service_present = false;
    std::optional<uint32_t> start;
    std::optional<uint32_t> type;
    S image_path;
    bool binary_present = false;
    bool in_driver_database = false;
    bool in_critical_device_database = false;
    std::vector<S> driver_packages;
    bool unsigned_or_testsigned = false;
    bool truly_unsigned = false;
};

struct VirtioPackageDiag {
    S package;
    S hive;
    S inf_name;
    S provider;
    S signer_name;
    std::optional<uint32_t> signer_score;
    std::optional<uint32_t> catalog_attributes;
    bool unsigned_or_testsigned = false;
    bool truly_unsigned = false;
};

struct InternalDiagState {
    S arch = "arm64";
    S fallback_path = "EFI/Boot/bootaa64.efi";
    S control_set;
    bool windows = false;
    bool ntfs_dirty = false;
    int ntfs_in_use_state = 0;
    bool esp_bootmgfw_valid = false;
    bool ntfs_bootmgfw_valid = false;
    bool esp_fallback_valid = false;
    bool esp_fallback_matches = false;
    bool winload_valid = false;
    bool bcd_present = false;
    bool bcd_valid = false;
    bool bcd_system_store = false;
    S bcd_default_loader;
    BcdDeviceAssessment bcd_bootmgr_dev{};
    BcdDeviceAssessment bcd_device{};
    BcdDeviceAssessment bcd_osdevice{};
    bool bcd_path_ok = true;
    bool bcd_testsigning = false;
    bool sipolicy_active = false;
    bool any_unsigned_or_testsigned_virtio = false;
    bool any_truly_unsigned_virtio = false;
    std::map<S, StorageDriverDiag> storage_drivers;
    std::vector<VirtioPackageDiag> virtio_packages;
};

// Without these at boot the system disk is not found: of a virtual machine, and of a disk that winvdisks
// opens on the storage of a phone.
constexpr const char *kBootStorageDrivers[] = {"viostor", "vioscsi", "winvdisks", "wvdufs"};

void scan_driver_database(const HiveEdit &hive, const S &hive_name, InternalDiagState &st) {
    const S pkgs_root = "DriverDatabase\\DriverPackages";
    if (hive.has_key(pkgs_root)) {
        for (const auto &pkg : hive.children(pkgs_root)) {
            const S pkg_key = pkgs_root + "\\" + pkg;
            const S pkg_l = lower_ascii(pkg);
            const S inf_name = read_str_value(hive, pkg_key, "InfName").value_or("");
            const S inf_l = lower_ascii(inf_name);
            const S provider = read_str_value(hive, pkg_key, "Provider").value_or("");
            const S prov_l = lower_ascii(provider);
            if (!is_virtio_package_name(pkg_l, inf_l, prov_l))
                continue;

            VirtioPackageDiag vp;
            vp.package = pkg;
            vp.hive = hive_name;
            vp.inf_name = inf_name;
            vp.provider = provider;
            vp.signer_name = read_str_value(hive, pkg_key, "SignerName").value_or("");
            vp.signer_score = read_dword(hive.read(pkg_key, "SignerScore"));
            vp.catalog_attributes = read_dword(hive.read(pkg_key, "CatalogAttributes"));

            const S signer_l = lower_ascii(vp.signer_name);
            const bool preprod = vp.catalog_attributes.has_value() && ((*vp.catalog_attributes & 4u) != 0);
            const bool score_whql_or_inbox =
                vp.signer_score.has_value() &&
                (*vp.signer_score == kSignerScoreWhql || *vp.signer_score == kSignerScoreInbox);
            const bool score_unsigned =
                !vp.signer_score.has_value() || *vp.signer_score == kSignerScoreUnclassified;
            const bool score_authenticode =
                vp.signer_score.has_value() && *vp.signer_score == kSignerScoreAuthenticode;
            const bool signer_empty_or_test =
                vp.signer_name.empty() || signer_l.find("test") != S::npos;

            vp.truly_unsigned = score_unsigned && vp.signer_name.empty();
            vp.unsigned_or_testsigned =
                !score_whql_or_inbox || preprod || score_unsigned || score_authenticode || signer_empty_or_test;

            if (vp.unsigned_or_testsigned)
                st.any_unsigned_or_testsigned_virtio = true;
            if (vp.truly_unsigned)
                st.any_truly_unsigned_virtio = true;

            for (const char *drv : {"viostor", "vioscsi"}) {
                if (is_storage_driver_package(drv, pkg_l, inf_l)) {
                    auto &sd = st.storage_drivers[drv];
                    sd.in_driver_database = true;
                    sd.driver_packages.push_back(pkg);
                    if (vp.unsigned_or_testsigned)
                        sd.unsigned_or_testsigned = true;
                    if (vp.truly_unsigned)
                        sd.truly_unsigned = true;
                }
            }
            st.virtio_packages.push_back(std::move(vp));
        }
    }

    const S pci_root = "DriverDatabase\\DeviceIds\\PCI";
    if (hive.has_key(pci_root)) {
        for (const auto &dev_id : hive.children(pci_root)) {
            const S dl = lower_ascii(dev_id);
            if (dl.find("ven_1af4&dev_1001") != S::npos || dl.find("ven_1af4&dev_1042") != S::npos)
                st.storage_drivers["viostor"].in_driver_database = true;
            if (dl.find("ven_1af4&dev_1004") != S::npos || dl.find("ven_1af4&dev_1048") != S::npos)
                st.storage_drivers["vioscsi"].in_driver_database = true;
        }
    }
    if (hive.has_key("DriverDatabase\\DeviceIds\\ROOT\\winvdisks"))
        st.storage_drivers["winvdisks"].in_driver_database = true;
    if (hive.has_key("DriverDatabase\\DeviceIds\\ACPI\\CLFN0011"))
        st.storage_drivers["wvdufs"].in_driver_database = true;
}

void scan_critical_device_database(const HiveEdit &sys, const S &cs, InternalDiagState &st) {
    const S cddb = cs + "\\Control\\CriticalDeviceDatabase";
    if (!sys.has_key(cddb))
        return;
    for (const auto &entry : sys.children(cddb)) {
        const S ek = cddb + "\\" + entry;
        const S el = lower_ascii(entry);
        const S svc_l = lower_ascii(read_str_value(sys, ek, "Service").value_or(""));
        if (svc_l == "viostor" || el.find("ven_1af4&dev_1001") != S::npos ||
            el.find("ven_1af4&dev_1042") != S::npos) {
            st.storage_drivers["viostor"].in_critical_device_database = true;
        }
        if (svc_l == "vioscsi" || el.find("ven_1af4&dev_1004") != S::npos ||
            el.find("ven_1af4&dev_1048") != S::npos) {
            st.storage_drivers["vioscsi"].in_critical_device_database = true;
        }
    }
}

J dump_info_to_json(const S &path, uint64_t size, const BootDiagCrashDumpInfo &info) {
    J item(Json::objectValue);
    item["path"] = path;
    item["size"] = Json::UInt64(size);
    item["header_valid"] = info.header_valid;
    item["format"] = info.format;
    if (info.header_valid) {
        item["arch"] = info.arch;
        item["major_version"] = Json::UInt64(info.major_version);
        item["minor_version"] = Json::UInt64(info.minor_version);
        item["processors"] = Json::UInt64(info.processors);
        item["bugcheck_code"] = Json::UInt64(info.bugcheck_code);
        item["bugcheck_code_hex"] = info.bugcheck_code_hex;
        item["bugcheck_name"] = info.bugcheck_name;
        J params(Json::arrayValue);
        for (uint64_t p : info.params)
            params.append(hex_u64(p));
        item["bugcheck_params"] = std::move(params);
        if (info.dump_type.has_value())
            item["dump_type"] = Json::UInt64(*info.dump_type);
        if (!info.system_time.empty())
            item["system_time"] = info.system_time;
    }
    return item;
}

J run_diagnosis_internal(const BootImageAccess &image, InternalDiagState &st) {
    st = InternalDiagState{};
    st.storage_drivers["viostor"] = StorageDriverDiag{};
    st.storage_drivers["vioscsi"] = StorageDriverDiag{};

    J out(Json::objectValue);
    J issues(Json::arrayValue);
    bool has_critical_or_error = false;

    auto add_issue = [&](const char *code, const char *severity, const char *category,
                         const char *bsod_code, bool repairable, const S &detail,
                         const char *requires_opt_in = nullptr, bool data_loss = false,
                         bool lowers_security = false) {
        if (std::strcmp(severity, "critical") == 0 || std::strcmp(severity, "error") == 0)
            has_critical_or_error = true;
        J item(Json::objectValue);
        item["code"] = code;
        item["severity"] = severity;
        item["category"] = category;
        if (bsod_code && *bsod_code)
            item["bsod_code"] = bsod_code;
        item["repairable"] = repairable;
        if (requires_opt_in && *requires_opt_in)
            item["requires_opt_in"] = requires_opt_in;
        if (data_loss)
            item["data_loss"] = true;
        if (lowers_security)
            item["lowers_security"] = true;
        item["detail"] = detail;
        issues.append(std::move(item));
    };

    std::map<S, bool> file_exists_cache;
    auto cached_has_ntfs = [&](const S &path) -> bool {
        const S key = lower_ascii(path);
        auto it = file_exists_cache.find(key);
        if (it != file_exists_cache.end())
            return it->second;
        const bool ok = image.has_ntfs_file(path);
        file_exists_cache.emplace(key, ok);
        return ok;
    };

    // (d) NTFS journal / hibernation state & raw SYSTEM hive dirty check.
    const auto ntfs = image.ntfs_state();
    st.ntfs_in_use_state = ntfs.in_use_state;
    const bool ntfs_unknown = (ntfs.in_use_state & kBootDiagNtfsUnknown) != 0;
    const bool ntfs_hibernated = (ntfs.in_use_state & kBootDiagNtfsHibernated) != 0;
    const bool ntfs_journal_open =
        (ntfs.in_use_state & kBootDiagNtfsJournalOpen) != 0 ||
        ((ntfs.in_use_state & kBootDiagNtfsCachedLfs2) != 0 && !ntfs_hibernated);
    st.ntfs_dirty = (ntfs.in_use_state != kBootDiagNtfsClosed);

    J ntfs_json(Json::objectValue);
    ntfs_json["state"] = ntfs_state_name(ntfs.in_use_state);
    ntfs_json["dirty"] = st.ntfs_dirty;
    ntfs_json["hibernated"] = ntfs_hibernated;
    ntfs_json["journal_open"] = ntfs_journal_open;
    ntfs_json["probe_failed"] = ntfs_unknown;
    ntfs_json["hiberfil_present"] = ntfs.hiberfil_present;
    ntfs_json["hiberfil_bytes"] = Json::UInt64(ntfs.hiberfil_bytes);
    ntfs_json["blocks_offline_repair"] = st.ntfs_dirty;

    if (ntfs_unknown) {
        add_issue("ntfs_probe_failed", "error", "ntfs", "", false,
                  "Could not safely inspect NTFS $LogFile / hibernation state; offline NTFS writes are blocked");
    }
    if (ntfs_journal_open) {
        add_issue("ntfs_journal_dirty", "error", "ntfs", "", !ntfs_unknown,
                  "Unclean NTFS $LogFile journal blocks offline write/repair; "
                  "discarding it without replay may corrupt filesystem metadata (requires --discard-journal)",
                  "discard_journal", /*data_loss=*/true, /*lowers_security=*/false);
    }
    if (ntfs_hibernated) {
        add_issue("ntfs_hibernated", "error", "ntfs", "", !ntfs_unknown,
                  "Active Windows hibernation (hiberfil.sys) blocks offline write/repair; "
                  "discarding hibernation loses unsaved session state (requires --discard-hibernation)",
                  "discard_hibernation", /*data_loss=*/true, /*lowers_security=*/false);
    }

    bool system_hive_dirty = false;
    const auto raw_sys = image.read_raw_system_hive();
    if (raw_sys.has_value()) {
        system_hive_dirty = hive_log::dirty(*raw_sys);
        if (system_hive_dirty) {
            add_issue("system_hive_dirty", "warning", "ntfs", "", false,
                      "SYSTEM registry hive primary base block is dirty (replayed from transaction logs)");
        }
    }
    ntfs_json["system_hive_dirty"] = system_hive_dirty;
    out["ntfs"] = std::move(ntfs_json);

    // Load SYSTEM hive (replayed if dirty) and optional DRIVERS hive.
    std::unique_ptr<HiveEdit> sys;
    std::unique_ptr<HiveEdit> drivers_hive;
    S system_hive_error;
    if (auto sys_bytes = image.read_hive("SYSTEM")) {
        st.windows = true;
        try {
            sys = std::make_unique<HiveEdit>(*sys_bytes);
            if (auto cs = control_set_name_opt(*sys)) {
                st.control_set = *cs;
            } else {
                add_issue("system_hive_no_control_set", "critical", "services", "", false,
                          "SYSTEM hive has no valid Select\\Current ControlSet");
            }
        } catch (const std::exception &e) {
            system_hive_error = e.what();
            add_issue("system_hive_corrupt", "critical", "services", "", false,
                      "SYSTEM registry hive is corrupt or unreadable: " + system_hive_error);
        }
    } else {
        st.windows = false;
        add_issue("system_hive_missing", "critical", "services", "", false,
                  "Missing /Windows/System32/config/SYSTEM registry hive");
    }
    if (auto drv_bytes = image.read_hive("DRIVERS")) {
        try {
            drivers_hive = std::make_unique<HiveEdit>(*drv_bytes);
        } catch (...) {
        }
    }

    // Inspect bootmgr, winload, and registry architecture.
    const auto esp_bootmgfw = image.read_esp_file(kEspBootMgfwPath);
    const BootDiagPeInfo bootmgfw_pe =
        esp_bootmgfw ? boot_diag_inspect_pe(*esp_bootmgfw) : BootDiagPeInfo{};
    st.esp_bootmgfw_valid = esp_bootmgfw.has_value() && bootmgfw_pe.valid;

    const auto ntfs_bootmgfw = image.read_ntfs_file(kWinBootMgfwPath, 64U << 20);
    const BootDiagPeInfo ntfs_bootmgfw_pe =
        ntfs_bootmgfw ? boot_diag_inspect_pe(*ntfs_bootmgfw) : BootDiagPeInfo{};
    st.ntfs_bootmgfw_valid = ntfs_bootmgfw.has_value() && ntfs_bootmgfw_pe.valid;

    const auto winload = image.read_ntfs_file(kWinLoadPath, 64U << 20);
    const BootDiagPeInfo winload_pe = winload ? boot_diag_inspect_pe(*winload) : BootDiagPeInfo{};
    st.winload_valid = winload.has_value() && winload_pe.valid;

    S reg_arch;
    if (sys && !st.control_set.empty()) {
        const S env_key = st.control_set + "\\Control\\Session Manager\\Environment";
        if (auto pa = read_str_value(*sys, env_key, "PROCESSOR_ARCHITECTURE")) {
            const S pl = lower_ascii(*pa);
            if (pl == "arm64")
                reg_arch = "arm64";
            else if (pl == "amd64")
                reg_arch = "x64";
        }
    }

    if (winload_pe.valid && winload_pe.arch != "unknown")
        st.arch = winload_pe.arch;
    else if (bootmgfw_pe.valid && bootmgfw_pe.arch != "unknown")
        st.arch = bootmgfw_pe.arch;
    else if (ntfs_bootmgfw_pe.valid && ntfs_bootmgfw_pe.arch != "unknown")
        st.arch = ntfs_bootmgfw_pe.arch;
    else if (!reg_arch.empty())
        st.arch = reg_arch;
    else
        st.arch = "arm64";

    st.fallback_path = fallback_loader_path_for_arch(st.arch);

    // (a) ESP boot files & BCD checks.
    J esp_json(Json::objectValue);
    {
        J bm(Json::objectValue);
        bm["path"] = kEspBootMgfwPath;
        bm["present"] = esp_bootmgfw.has_value();
        if (esp_bootmgfw) {
            bm["size"] = Json::UInt64(esp_bootmgfw->size());
            bm["valid_pe"] = bootmgfw_pe.valid;
            bm["arch"] = bootmgfw_pe.arch;
        }
        bm["ntfs_backup_present"] = st.ntfs_bootmgfw_valid;
        esp_json["bootmgfw"] = std::move(bm);

        if (!esp_bootmgfw) {
            add_issue("esp_bootmgfw_missing", "critical", "esp", "", st.ntfs_bootmgfw_valid,
                      "Missing \\EFI\\Microsoft\\Boot\\bootmgfw.efi on ESP");
        } else if (!bootmgfw_pe.valid) {
            add_issue("esp_bootmgfw_corrupt", "critical", "esp", "", st.ntfs_bootmgfw_valid,
                      "Corrupt PE/EFI header in \\EFI\\Microsoft\\Boot\\bootmgfw.efi");
        }
    }

    {
        const auto fallback = image.read_esp_file(st.fallback_path);
        const BootDiagPeInfo fb_pe = fallback ? boot_diag_inspect_pe(*fallback) : BootDiagPeInfo{};
        st.esp_fallback_valid = fallback.has_value() && fb_pe.valid;
        st.esp_fallback_matches =
            fallback.has_value() && esp_bootmgfw.has_value() && (*fallback == *esp_bootmgfw);

        J fb(Json::objectValue);
        fb["path"] = st.fallback_path;
        fb["present"] = fallback.has_value();
        if (fallback) {
            fb["size"] = Json::UInt64(fallback->size());
            fb["valid_pe"] = fb_pe.valid;
            fb["arch"] = fb_pe.arch;
            fb["matches_bootmgfw"] = st.esp_fallback_matches;
        }
        esp_json["fallback_loader"] = std::move(fb);

        const bool can_restore_fb = st.esp_bootmgfw_valid || st.ntfs_bootmgfw_valid;
        if (!fallback) {
            add_issue("esp_fallback_loader_missing", "error", "esp", "", can_restore_fb,
                      "Missing fallback EFI bootloader " + st.fallback_path);
        } else if (!fb_pe.valid) {
            add_issue("esp_fallback_loader_corrupt", "error", "esp", "", can_restore_fb,
                      "Corrupt PE/EFI header in fallback bootloader " + st.fallback_path);
        } else if (st.esp_bootmgfw_valid && fb_pe.arch != bootmgfw_pe.arch) {
            add_issue("esp_fallback_loader_arch_mismatch", "error", "esp", "", can_restore_fb,
                      "Fallback bootloader " + st.fallback_path + " architecture (" + fb_pe.arch +
                          ") does not match bootmgfw.efi (" + bootmgfw_pe.arch + ")");
        } else if (st.esp_bootmgfw_valid && !st.esp_fallback_matches) {
            // Dual-boot safety: valid matching-architecture PE (e.g., GRUB/shim) is NEVER overwritten.
            add_issue("esp_fallback_loader_custom", "info", "esp", "", false,
                      "Fallback bootloader " + st.fallback_path +
                          " is a valid matching-architecture EFI binary that differs from bootmgfw.efi "
                          "(preserved for dual-boot safety)");
        }
    }

    {
        J wl(Json::objectValue);
        wl["path"] = kWinLoadPath;
        wl["present"] = winload.has_value();
        if (winload) {
            wl["size"] = Json::UInt64(winload->size());
            wl["valid_pe"] = winload_pe.valid;
            wl["arch"] = winload_pe.arch;
        }
        esp_json["winload"] = std::move(wl);

        if (!winload) {
            add_issue("winload_missing", "critical", "esp", "", false,
                      "Missing \\Windows\\System32\\winload.efi");
        } else if (!winload_pe.valid) {
            add_issue("winload_corrupt", "critical", "esp", "", false,
                      "Corrupt PE/EFI header in \\Windows\\System32\\winload.efi");
        } else if (st.esp_bootmgfw_valid && winload_pe.arch != bootmgfw_pe.arch) {
            add_issue("efi_winload_arch_mismatch", "critical", "esp", "", false,
                      "winload.efi architecture (" + winload_pe.arch +
                          ") does not match bootmgfw.efi (" + bootmgfw_pe.arch + ")");
        }
    }

    // BCD inspection
    const auto ids = image.disk_ids();
    {
        J bcd_json(Json::objectValue);
        bcd_json["path"] = kEspBcdPath;
        const auto bcd_bytes = image.read_esp_file(kEspBcdPath);
        st.bcd_present = bcd_bytes.has_value();
        bcd_json["present"] = st.bcd_present;

        if (!bcd_bytes) {
            bcd_json["valid_hive"] = false;
            add_issue("bcd_missing", "critical", "bcd", "", image.can_rebuild_bcd(),
                      "Missing \\EFI\\Microsoft\\Boot\\BCD store on ESP");
        } else {
            bcd_json["size"] = Json::UInt64(bcd_bytes->size());
            try {
                HiveEdit bcd(*bcd_bytes);
                st.bcd_valid = true;
                bcd_json["valid_hive"] = true;

                bool sys_flag = false;
                bool treat_flag = false;
                if (bcd.has_key("Description")) {
                    auto sv = read_dword(bcd.read("Description", "System"));
                    auto tv = read_dword(bcd.read("Description", "TreatAsSystem"));
                    sys_flag = (sv && *sv == 1u);
                    treat_flag = (tv && *tv == 1u);
                }
                st.bcd_system_store = sys_flag && treat_flag;
                bcd_json["system_store"] = st.bcd_system_store;
                if (!st.bcd_system_store) {
                    add_issue("bcd_not_system_store", "warning", "bcd", "", true,
                              "BCD Description\\System or TreatAsSystem is not 1");
                }

                const S bm_key = S("Objects\\") + kBootMgrGuid;
                if (!bcd.has_key(bm_key)) {
                    add_issue("bcd_bootmgr_missing", "critical", "bcd", "", image.can_rebuild_bcd(),
                              "BCD store is missing {bootmgr} object");
                } else {
                    if (ids.valid && ids.has_esp) {
                        const auto bm_dev = read_bcd_binary(bcd, kBootMgrGuid, "11000001");
                        st.bcd_bootmgr_dev =
                            assess_bcd_device(bm_dev, ids, ids.esp_id, /*allow_boot=*/true,
                                              /*allow_locate=*/true);
                        bcd_json["bootmgr_device_kind"] = st.bcd_bootmgr_dev.kind;
                        bcd_json["bootmgr_device_matches"] = st.bcd_bootmgr_dev.matches;
                        if (st.bcd_bootmgr_dev.status == BcdDeviceStatus::StalePartitionOnThisDisk) {
                            add_issue("bcd_bootmgr_device_mismatch", "error", "bcd", "", true,
                                      "BCD {bootmgr} device (11000001) points to a missing partition on this disk");
                        } else if (!st.bcd_bootmgr_dev.matches) {
                            add_issue("bcd_bootmgr_device_manual", "warning", "bcd", "", false,
                                      S("BCD {bootmgr} device (11000001) uses non-matching ") +
                                          st.bcd_bootmgr_dev.kind +
                                          " descriptor; manual inspection required (left untouched)");
                        }
                    }

                    auto def_guid = read_bcd_string(bcd, kBootMgrGuid, "23000003");
                    if (!def_guid || def_guid->empty() || !bcd.has_key("Objects\\" + *def_guid)) {
                        add_issue("bcd_default_missing", "critical", "bcd", "",
                                  image.can_rebuild_bcd(),
                                  "BCD {bootmgr} has no valid {default} OS loader entry");
                    } else {
                        st.bcd_default_loader = *def_guid;
                        bcd_json["default_loader"] = *def_guid;
                        const S desc_key = "Objects\\" + *def_guid + "\\Description";
                        const auto obj_type = bcd.has_key(desc_key)
                                                  ? read_dword(bcd.read(desc_key, "Type"))
                                                  : std::nullopt;
                        if (!obj_type || *obj_type != 0x10200003u) {
                            add_issue("bcd_default_wrong_type", "critical", "bcd", "",
                                      image.can_rebuild_bcd(),
                                      "BCD {default} object is not a Windows OS loader (0x10200003)");
                        }
                        if (auto label = read_bcd_string(bcd, *def_guid, "12000004"))
                            bcd_json["loader_description"] = *label;

                        auto dev = read_bcd_binary(bcd, *def_guid, "11000001");
                        auto osdev = read_bcd_binary(bcd, *def_guid, "21000001");
                        st.bcd_device =
                            assess_bcd_device(dev, ids, ids.os_id, /*allow_boot=*/false,
                                              /*allow_locate=*/true);
                        st.bcd_osdevice =
                            assess_bcd_device(osdev, ids, ids.os_id, /*allow_boot=*/false,
                                              /*allow_locate=*/true);

                        bcd_json["device_kind"] = st.bcd_device.kind;
                        bcd_json["osdevice_kind"] = st.bcd_osdevice.kind;
                        bcd_json["device_matches"] = st.bcd_device.matches;
                        bcd_json["osdevice_matches"] = st.bcd_osdevice.matches;

                        auto report_loader_dev = [&](const BcdDeviceAssessment &a, const char *label,
                                                     const char *mismatch_code,
                                                     const char *manual_code) {
                            if (a.status == BcdDeviceStatus::StalePartitionOnThisDisk) {
                                add_issue(mismatch_code, "critical", "bcd", "", true,
                                          S("BCD {default} ") + label +
                                              " references a partition GUID that does not exist on this disk");
                            } else if (a.status == BcdDeviceStatus::Vhd ||
                                       a.status == BcdDeviceStatus::Ramdisk) {
                                add_issue(manual_code, "info", "bcd", "", false,
                                          S("BCD {default} ") + label + " uses " + a.kind +
                                              " boot (preserved untouched; manual edit required if broken)");
                            } else if (!a.matches) {
                                add_issue(manual_code, "warning", "bcd", "", false,
                                          S("BCD {default} ") + label + " uses " + a.kind +
                                              " reference that does not match this disk's OS partition "
                                              "(manual action required; left untouched)");
                            }
                        };
                        report_loader_dev(st.bcd_device, "device (11000001)", "bcd_device_mismatch",
                                          "bcd_device_manual");
                        report_loader_dev(st.bcd_osdevice, "osdevice (21000001)",
                                          "bcd_osdevice_mismatch", "bcd_osdevice_manual");

                        // path (12000002)
                        auto lpath = read_bcd_string(bcd, *def_guid, "12000002");
                        if (lpath)
                            bcd_json["loader_path"] = *lpath;
                        const bool non_local_os =
                            st.bcd_device.status == BcdDeviceStatus::Vhd ||
                            st.bcd_device.status == BcdDeviceStatus::Ramdisk ||
                            st.bcd_device.status == BcdDeviceStatus::CrossDisk ||
                            st.bcd_osdevice.status == BcdDeviceStatus::Vhd ||
                            st.bcd_osdevice.status == BcdDeviceStatus::Ramdisk ||
                            st.bcd_osdevice.status == BcdDeviceStatus::CrossDisk;
                        const bool path_is_efi =
                            lpath.has_value() && !lpath->empty() &&
                            lower_ascii(*lpath).ends_with(".efi") &&
                            (non_local_os || cached_has_ntfs(windows_path_to_ntfs(*lpath)));
                        st.bcd_path_ok = path_is_efi;
                        bcd_json["path_valid"] = st.bcd_path_ok;
                        if (!st.bcd_path_ok) {
                            add_issue("bcd_loader_path_invalid", "critical", "bcd", "",
                                      st.winload_valid && !non_local_os,
                                      "BCD {default} path (12000002) is missing or does not name an existing .efi loader");
                        }

                        // systemroot (22000002)
                        auto sysroot = read_bcd_string(bcd, *def_guid, "22000002");
                        if (sysroot)
                            bcd_json["systemroot"] = *sysroot;
                        if (!sysroot || lower_ascii(*sysroot) != "\\windows") {
                            add_issue("bcd_systemroot_unexpected", "warning", "bcd", "",
                                      !non_local_os,
                                      "BCD {default} systemroot (22000002) is missing or not \\Windows");
                        }

                        // testsigning (16000049) & nointegritychecks (16000048)
                        st.bcd_testsigning = read_bcd_bool(bcd, *def_guid, "16000049");
                        const bool nointegrity = read_bcd_bool(bcd, *def_guid, "16000048");
                        bcd_json["testsigning"] = st.bcd_testsigning;
                        bcd_json["nointegritychecks"] = nointegrity;
                    }
                }
            } catch (const std::exception &e) {
                st.bcd_valid = false;
                bcd_json["valid_hive"] = false;
                bcd_json["error"] = e.what();
                add_issue("bcd_corrupt", "critical", "bcd", "", image.can_rebuild_bcd(),
                          S("Corrupt BCD registry hive: ") + e.what());
            }
        }
        esp_json["bcd"] = std::move(bcd_json);
    }
    out["esp"] = std::move(esp_json);

    // (b) INACCESSIBLE_BOOT_DEVICE (0x7B): storage drivers & VirtIO signing.
    if (sys && !st.control_set.empty()) {
        scan_driver_database(*sys, "SYSTEM", st);
        if (drivers_hive)
            scan_driver_database(*drivers_hive, "DRIVERS", st);
        scan_critical_device_database(*sys, st.control_set, st);

        const auto esp_pol = image.read_esp_file(kEspSiPolicyPath);
        const S ssde_key = st.control_set + "\\Services\\ssde";
        bool ssde_boot = false;
        if (sys->has_key(ssde_key)) {
            auto ssde_start = read_dword(sys->read(ssde_key, "Start"));
            ssde_boot = (ssde_start && *ssde_start == 0u);
        }
        st.sipolicy_active = esp_pol.has_value() && !esp_pol->empty() && ssde_boot;

        for (const char *drv : kBootStorageDrivers) {
            auto &sd = st.storage_drivers[drv];
            const S svc_key = st.control_set + "\\Services\\" + drv;
            sd.service_present = sys->has_key(svc_key);
            if (sd.service_present) {
                sd.start = read_dword(sys->read(svc_key, "Start"));
                sd.type = read_dword(sys->read(svc_key, "Type"));
                const auto ip_val = sys->read(svc_key, "ImagePath");
                if (ip_val && (ip_val->type == 1 || ip_val->type == 2))
                    sd.image_path = reg_text(*ip_val);
                const auto files = service_image_files(ip_val, sd.type.value_or(1u), drv);
                sd.binary_present = std::any_of(files.begin(), files.end(),
                                                [&](const S &f) { return cached_has_ntfs(f); });

                if (!sd.start.has_value() || *sd.start != 0u) {
                    const S start_desc =
                        sd.start.has_value() ? std::to_string(*sd.start) : S("missing");
                    add_issue("boot_driver_not_boot_start", "critical", "storage", "0x7B", true,
                              S("Critical storage driver ") + drv + " has Start=" + start_desc +
                                  " (must be 0 for boot-start to avoid INACCESSIBLE_BOOT_DEVICE)");
                }
                if (!sd.binary_present) {
                    add_issue("boot_driver_binary_missing", "critical", "storage", "0x7B", false,
                              S("Storage driver ") + drv + " binary is missing on NTFS");
                }
                if (!sd.in_driver_database && !sd.in_critical_device_database) {
                    add_issue("boot_driver_missing_pnp_database", "warning", "storage", "0x7B",
                              false,
                              S("Storage driver ") + drv +
                                  " is in Services but absent from DriverDatabase and CriticalDeviceDatabase");
                }
            } else if (sd.in_driver_database) {
                add_issue("boot_driver_not_configured", "error", "storage", "0x7B", false,
                          S("Storage driver ") + drv +
                              " is in DriverDatabase but has no ControlSet\\Services\\" + drv +
                              " configuration");
            }
        }

        const bool any_virtio_storage =
            st.storage_drivers["viostor"].service_present ||
            st.storage_drivers["vioscsi"].service_present;
        if (!any_virtio_storage && !st.storage_drivers["winvdisks"].service_present) {
            add_issue("no_virtio_storage_driver", "warning", "storage", "0x7B", false,
                      "Neither viostor nor vioscsi is registered in Services (VirtIO disk VMs will BSOD 0x7B)");
        }

        const bool needs_testsigning =
            st.any_unsigned_or_testsigned_virtio &&
            (!st.sipolicy_active || st.any_truly_unsigned_virtio);
        if (needs_testsigning && st.bcd_valid && !st.bcd_default_loader.empty() &&
            !st.bcd_testsigning) {
            add_issue("bcd_testsigning_required", "error", "bcd", "0xC0000428", true,
                      "Unsigned or test-signed VirtIO driver(s) installed while BCD testsigning is disabled "
                      "(enabling testsigning lowers boot security; requires --allow-testsigning)",
                      "allow_testsigning", /*data_loss=*/false, /*lowers_security=*/true);
        }
    }

    {
        J sd_out(Json::objectValue);
        const bool virtio_installed =
            !st.virtio_packages.empty() || st.storage_drivers["viostor"].service_present ||
            st.storage_drivers["vioscsi"].service_present;
        sd_out["virtio_installed"] = virtio_installed;
        sd_out["unsigned_or_testsigned_virtio"] = st.any_unsigned_or_testsigned_virtio;
        sd_out["sipolicy_active"] = st.sipolicy_active;

        J drvs(Json::objectValue);
        for (const auto &[name, sd] : st.storage_drivers) {
            J d(Json::objectValue);
            d["service_present"] = sd.service_present;
            if (sd.start.has_value())
                d["start"] = Json::UInt64(*sd.start);
            d["boot_start"] = sd.service_present && sd.start.has_value() && (*sd.start == 0u);
            if (!sd.image_path.empty())
                d["image_path"] = sd.image_path;
            d["binary_present"] = sd.binary_present;
            d["in_driver_database"] = sd.in_driver_database;
            d["in_critical_device_database"] = sd.in_critical_device_database;
            d["unsigned_or_testsigned"] = sd.unsigned_or_testsigned;
            J pkgs(Json::arrayValue);
            for (const auto &p : sd.driver_packages)
                pkgs.append(p);
            d["driver_packages"] = std::move(pkgs);
            drvs[name] = std::move(d);
        }
        sd_out["drivers"] = std::move(drvs);

        J vpkgs(Json::arrayValue);
        for (const auto &vp : st.virtio_packages) {
            J p(Json::objectValue);
            p["package"] = vp.package;
            p["hive"] = vp.hive;
            p["inf_name"] = vp.inf_name;
            if (!vp.provider.empty())
                p["provider"] = vp.provider;
            p["signer_name"] = vp.signer_name;
            if (vp.signer_score.has_value())
                p["signer_score"] = Json::UInt64(*vp.signer_score);
            if (vp.catalog_attributes.has_value())
                p["catalog_attributes"] = Json::UInt64(*vp.catalog_attributes);
            p["unsigned_or_testsigned"] = vp.unsigned_or_testsigned;
            vpkgs.append(std::move(p));
        }
        sd_out["virtio_packages"] = std::move(vpkgs);
        out["storage_drivers"] = std::move(sd_out);
    }

    // (c) CRITICAL_PROCESS_DIED / broken services (Start <= 2 with missing ImagePath or target file).
    {
        J svc_out(Json::objectValue);
        J broken(Json::arrayValue);
        uint64_t checked = 0;

        if (sys && !st.control_set.empty()) {
            const S services_root = st.control_set + "\\Services";
            if (sys->has_key(services_root)) {
                auto names = sys->children(services_root);
                std::sort(names.begin(), names.end(), [](const S &a, const S &b) {
                    return lower_ascii(a) < lower_ascii(b);
                });
                for (const auto &name : names) {
                    const S sk = services_root + "\\" + name;
                    const auto start = read_dword(sys->read(sk, "Start"));
                    const auto type = read_dword(sys->read(sk, "Type"));
                    if (!start.has_value() || *start > 2u || !type.has_value() || *type == 0u)
                        continue;

                    const bool is_driver = (*type & 3u) != 0;
                    const bool is_win32 = (*type & 0x30u) != 0;
                    if (!is_driver && !is_win32)
                        continue;

                    ++checked;
                    const auto ip_val = sys->read(sk, "ImagePath");
                    const S ip_text =
                        (ip_val && (ip_val->type == 1 || ip_val->type == 2)) ? reg_text(*ip_val) : S{};

                    S reason;
                    if (is_win32 && ip_text.empty()) {
                        reason = "image_path_missing";
                    } else {
                        const auto files = service_image_files(ip_val, *type, name);
                        const bool found =
                            files.empty() ||
                            std::any_of(files.begin(), files.end(),
                                        [&](const S &f) { return cached_has_ntfs(f); });
                        if (!found) {
                            reason = ip_text.empty() ? "image_path_missing" : "file_missing";
                        }
                    }

                    if (!reason.empty()) {
                        J item(Json::objectValue);
                        item["service"] = name;
                        item["start"] = Json::UInt64(*start);
                        item["type"] = Json::UInt64(*type);
                        item["image_path"] = ip_text;
                        item["reason"] = reason;
                        broken.append(std::move(item));

                        const char *sev = (*start == 0u) ? "critical" : "error";
                        const char *bsod = (*start == 0u && is_driver) ? "0x7B" : "0xEF";
                        add_issue("broken_service", sev, "services", bsod, false,
                                  "Service " + name + " (Start=" + std::to_string(*start) +
                                      ") has " +
                                      (reason == "image_path_missing"
                                           ? "missing ImagePath"
                                           : ("missing target file for ImagePath=" + ip_text)));
                    }
                }
            }
        }

        svc_out["checked_count"] = Json::UInt64(checked);
        svc_out["broken_count"] = Json::UInt64(broken.size());
        svc_out["broken"] = std::move(broken);
        out["services"] = std::move(svc_out);
    }

    // (e) Crash dumps (\Windows\Minidump\*.dmp and \Windows\MEMORY.DMP).
    {
        J dumps(Json::arrayValue);
        constexpr size_t kDumpHeaderBytes = 8192;

        auto minidump_entries = image.list_ntfs_dir("/Windows/Minidump");
        std::sort(minidump_entries.begin(), minidump_entries.end(),
                  [](const BootDiagNtfsEntry &a, const BootDiagNtfsEntry &b) {
                      return lower_ascii(a.name) < lower_ascii(b.name);
                  });

        for (const auto &e : minidump_entries) {
            if (e.is_dir || !lower_ascii(e.name).ends_with(".dmp"))
                continue;
            const S path = "/Windows/Minidump/" + e.name;
            BootDiagCrashDumpInfo info;
            if (auto hdr = image.read_ntfs_prefix(path, kDumpHeaderBytes))
                info = boot_diag_parse_crash_dump(*hdr);
            else
                info.format = "unreadable";
            dumps.append(dump_info_to_json(path, e.size, info));
        }

        uint64_t mem_dmp_size = 0;
        bool mem_dmp_found = false;
        for (const auto &e : image.list_ntfs_dir("/Windows")) {
            if (!e.is_dir && lower_ascii(e.name) == "memory.dmp") {
                mem_dmp_found = true;
                mem_dmp_size = e.size;
                break;
            }
        }
        if (!mem_dmp_found && cached_has_ntfs("/Windows/MEMORY.DMP")) {
            mem_dmp_found = true;
        }
        if (mem_dmp_found) {
            BootDiagCrashDumpInfo info;
            if (auto hdr = image.read_ntfs_prefix("/Windows/MEMORY.DMP", kDumpHeaderBytes)) {
                if (mem_dmp_size == 0)
                    mem_dmp_size = hdr->size();
                info = boot_diag_parse_crash_dump(*hdr);
            } else {
                info.format = "unreadable";
            }
            dumps.append(dump_info_to_json("/Windows/MEMORY.DMP", mem_dmp_size, info));
        }

        if (!dumps.empty()) {
            S summary = "Found " + std::to_string(dumps.size()) + " Windows crash dump(s)";
            S last_bsod;
            for (Json::ArrayIndex i = dumps.size(); i > 0; --i) {
                const auto &d = dumps[i - 1];
                if (d["header_valid"].asBool()) {
                    last_bsod = d["bugcheck_code_hex"].asString();
                    summary += "; latest bugcheck " + last_bsod;
                    if (!d["bugcheck_name"].asString().empty())
                        summary += " (" + d["bugcheck_name"].asString() + ")";
                    break;
                }
            }
            add_issue("crash_dumps_present", "info", "crash_dump",
                      last_bsod.empty() ? nullptr : last_bsod.c_str(), false, summary);
        }

        out["crash_dumps"] = std::move(dumps);
    }

    out["windows"] = st.windows;
    out["arch"] = st.arch;
    if (!st.control_set.empty())
        out["control_set"] = st.control_set;
    out["healthy"] = st.windows && !has_critical_or_error;
    out["issues"] = std::move(issues);
    return out;
}

#ifndef WINTOOL_BOOT_DIAG_CORE_ONLY
struct FdGuard {
    int fd = -1;
    FdGuard(const S &path, int flags) : fd(open(path.c_str(), flags | O_CLOEXEC | O_NONBLOCK)) {
        if (fd < 0)
            throw std::system_error(errno, std::generic_category(), "open " + path);
    }
    ~FdGuard() {
        if (fd >= 0)
            close(fd);
    }
    FdGuard(const FdGuard &) = delete;
};

class DiskBootImageAccess final : public BootImageAccess {
    S disk_path;
    bool writable;
    mutable std::optional<BootDiagDiskIds> cached_ids;
    mutable std::unique_ptr<FdGuard> ro_fd;
    mutable std::unique_ptr<ServicingDisk> ro_img;

    void reset_ro_cache() {
        ro_img.reset();
        ro_fd.reset();
    }

    ServicingDisk &ro_servicing() const {
        if (!ro_img) {
            ro_fd = std::make_unique<FdGuard>(disk_path, O_RDONLY);
            ro_img = std::make_unique<ServicingDisk>(ro_fd->fd);
        }
        return *ro_img;
    }

    void require_writable(const char *op) const {
        if (!writable)
            throw std::logic_error(S("read-only boot image access refused write: ") + op);
    }

  public:
    DiskBootImageAccess(S path, bool allow_write)
        : disk_path(std::move(path)), writable(allow_write) {}

    BootDiagDiskIds disk_ids() const override {
        if (!cached_ids)
            cached_ids = boot_diag_disk_ids(disk_path);
        return *cached_ids;
    }

    std::optional<Bytes> read_esp_file(const S &path) const override {
        if (!disk_ids().has_esp)
            return std::nullopt;
        return read_esp_file_opt(disk_path, path);
    }

    void write_esp_file(const S &path, std::span<const uint8_t> data) override {
        require_writable("write_esp_file");
        reset_ro_cache();
        ::write_esp_file(disk_path, path, Bytes(data.begin(), data.end()));
    }

    BootDiagNtfsState ntfs_state() const override {
        return boot_diag_probe_ntfs_state(disk_path);
    }

    BootDiagClearDirtyResult clear_ntfs_dirty(bool discard_hibernation, bool discard_journal) override {
        require_writable("clear_ntfs_dirty");
        reset_ro_cache();
        return boot_diag_clear_ntfs_dirty(disk_path, discard_hibernation, discard_journal);
    }

    bool has_ntfs_file(const S &path) const override {
        const auto slash = path.rfind('/');
        if (slash == S::npos || slash + 1 >= path.size())
            return false;
        const S dir = slash == 0 ? "/" : path.substr(0, slash);
        const S leaf = path.substr(slash + 1);
        return ro_servicing().has_file(dir, leaf).value_or(false);
    }

    std::optional<Bytes> read_ntfs_file(const S &path, size_t max_bytes) const override {
        auto data = read_ntfs_file_opt(disk_path, path);
        if (data && data->size() > max_bytes)
            data->resize(max_bytes);
        return data;
    }

    std::optional<Bytes> read_ntfs_prefix(const S &path, size_t max_bytes) const override {
        return boot_diag_read_ntfs_prefix(disk_path, path, max_bytes);
    }

    void write_ntfs_file(const S &path, std::span<const uint8_t> data) override {
        require_writable("write_ntfs_file");
        reset_ro_cache();
        ::write_ntfs_file(disk_path, path, Bytes(data.begin(), data.end()));
    }

    std::vector<BootDiagNtfsEntry> list_ntfs_dir(const S &path) const override {
        return boot_diag_list_ntfs_dir(disk_path, path);
    }

    std::optional<Bytes> read_raw_system_hive() const override {
        return read_ntfs_file_opt(disk_path, kWinSystemHivePath);
    }

    std::optional<Bytes> read_hive(const S &name) const override {
        const S path = "/Windows/System32/config/" + name;
        if (!has_ntfs_file(path))
            return std::nullopt;
        FdGuard fg(disk_path, O_RDONLY);
        return read_disk_basis(fg.fd, path);
    }

    void replace_hive(const S &name, std::span<const uint8_t> before,
                      std::span<const uint8_t> after) override {
        require_writable("replace_hive");
        reset_ro_cache();
        FdGuard fg(disk_path, O_RDWR);
        auto raw = open_writable_disk(fg.fd);
        const auto layout = read_layout(*raw);
        ServicingDisk img(layout);
        img.replace_hive(name, before, after);
        raw->sync();
    }

    bool can_rebuild_bcd() const override {
        return disk_ids().has_esp && has_ntfs_file(kWinBcdTemplatePath);
    }

    J rebuild_bcd() override {
        require_writable("rebuild_bcd");
        reset_ro_cache();
        return rebuild_esp_bcd(disk_path, "Windows");
    }
};

bool validate_windows_disk_or_non_windows(const S &disk, J &non_windows_report) {
    FdGuard fg(disk, O_RDONLY);
    auto raw = open_disk(fg.fd);
    std::optional<Layout> layout;
    try {
        layout.emplace(read_layout(*raw));
    } catch (const std::system_error &) {
        throw;
    } catch (const std::runtime_error &e) {
        non_windows_report = J(Json::objectValue);
        non_windows_report["windows"] = false;
        non_windows_report["healthy"] = false;
        J issues(Json::arrayValue);
        J item(Json::objectValue);
        item["code"] = "not_windows_layout";
        item["severity"] = "critical";
        item["category"] = "ntfs";
        item["repairable"] = false;
        item["detail"] = e.what();
        issues.append(std::move(item));
        non_windows_report["issues"] = std::move(issues);
        return false;
    }
    if (layout->windows.size < 512) {
        non_windows_report = J(Json::objectValue);
        non_windows_report["windows"] = false;
        non_windows_report["healthy"] = false;
        return false;
    }
    std::array<uint8_t, 512> boot_sector{};
    layout->windows.read(0, boot_sector.data(), boot_sector.size());
    if (std::memcmp(boot_sector.data() + 3, "-FVE-FS-", 8) == 0)
        throw std::runtime_error("Windows volume is BitLocker encrypted (-FVE-FS-)");
    if (std::memcmp(boot_sector.data() + 3, "NTFS    ", 8) != 0) {
        non_windows_report = J(Json::objectValue);
        non_windows_report["windows"] = false;
        non_windows_report["healthy"] = false;
        return false;
    }
    return true;
}
#endif // !WINTOOL_BOOT_DIAG_CORE_ONLY

} // namespace

BootDiagPeInfo boot_diag_inspect_pe(std::span<const uint8_t> bytes) {
    BootDiagPeInfo info;
    if (bytes.size() < 64 || bytes[0] != 'M' || bytes[1] != 'Z')
        return info;
    const uint32_t pe_off = rd32_le(bytes, 0x3c);
    if (pe_off > bytes.size() - 6)
        return info;
    if (std::memcmp(bytes.data() + pe_off, "PE\0\0", 4) != 0)
        return info;
    info.valid = true;
    info.machine = rd16_le(bytes, size_t(pe_off) + 4);
    if (info.machine == 0xaa64u)
        info.arch = "arm64";
    else if (info.machine == 0x8664u)
        info.arch = "x64";
    else
        info.arch = "unknown";
    return info;
}

std::string boot_diag_bugcheck_name(uint32_t code) {
    switch (code) {
    case 0x0000000Au:
        return "IRQL_NOT_LESS_OR_EQUAL";
    case 0x0000001Au:
        return "MEMORY_MANAGEMENT";
    case 0x0000001Eu:
        return "KMODE_EXCEPTION_NOT_HANDLED";
    case 0x00000024u:
        return "NTFS_FILE_SYSTEM";
    case 0x0000003Bu:
        return "SYSTEM_SERVICE_EXCEPTION";
    case 0x00000050u:
        return "PAGE_FAULT_IN_NONPAGED_AREA";
    case 0x0000005Cu:
        return "HAL_INITIALIZATION_FAILED";
    case 0x0000007Au:
        return "KERNEL_DATA_INPAGE_ERROR";
    case 0x0000007Bu:
        return "INACCESSIBLE_BOOT_DEVICE";
    case 0x0000007Eu:
        return "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED";
    case 0x0000009Fu:
        return "DRIVER_POWER_STATE_FAILURE";
    case 0x000000D1u:
        return "DRIVER_IRQL_NOT_LESS_OR_EQUAL";
    case 0x000000EFu:
        return "CRITICAL_PROCESS_DIED";
    case 0x000000F4u:
        return "CRITICAL_OBJECT_TERMINATION";
    case 0x00000101u:
        return "CLOCK_WATCHDOG_TIMEOUT";
    case 0x00000116u:
        return "VIDEO_TDR_FAILURE";
    case 0x00000124u:
        return "WHEA_UNCORRECTABLE_ERROR";
    case 0x00000133u:
        return "DPC_WATCHDOG_VIOLATION";
    case 0x00000139u:
        return "KERNEL_SECURITY_CHECK_FAILURE";
    case 0xC000021Au:
        return "WINLOGON_FATAL_ERROR";
    case 0xC0000428u:
        return "STATUS_INVALID_IMAGE_HASH";
    default:
        return {};
    }
}

BootDiagCrashDumpInfo boot_diag_parse_crash_dump(std::span<const uint8_t> header) {
    BootDiagCrashDumpInfo info;
    info.format = "unknown";
    if (header.size() < 8)
        return info;

    if (std::memcmp(header.data(), "PAGEDU64", 8) == 0) {
        info.format = "PAGEDU64";
        if (header.size() < 0x60)
            return info;
        info.header_valid = true;
        info.major_version = rd32_le(header, 0x08);
        info.minor_version = rd32_le(header, 0x0C);
        const uint32_t machine = rd32_le(header, 0x30);
        if (machine == 0xAA64u)
            info.arch = "arm64";
        else if (machine == 0x8664u)
            info.arch = "x64";
        else
            info.arch = "unknown";
        info.processors = rd32_le(header, 0x34);
        info.bugcheck_code = rd32_le(header, 0x38);
        info.bugcheck_code_hex = hex_u32(info.bugcheck_code);
        info.bugcheck_name = boot_diag_bugcheck_name(info.bugcheck_code);
        info.params[0] = rd64_le(header, 0x40);
        info.params[1] = rd64_le(header, 0x48);
        info.params[2] = rd64_le(header, 0x50);
        info.params[3] = rd64_le(header, 0x58);
        if (header.size() >= 0x0FB0) {
            info.dump_type = rd32_le(header, 0x0F98);
            const uint64_t sys_time = rd64_le(header, 0x0FA8);
            info.system_time = filetime_to_iso8601(sys_time);
        }
        return info;
    }

    if (std::memcmp(header.data(), "PAGEDUMP", 8) == 0) {
        info.format = "PAGEDUMP";
        if (header.size() < 0x34)
            return info;
        info.header_valid = true;
        info.arch = "x86";
        info.major_version = rd32_le(header, 0x08);
        info.minor_version = rd32_le(header, 0x0C);
        info.processors = rd32_le(header, 0x1C);
        info.bugcheck_code = rd32_le(header, 0x20);
        info.bugcheck_code_hex = hex_u32(info.bugcheck_code);
        info.bugcheck_name = boot_diag_bugcheck_name(info.bugcheck_code);
        info.params[0] = rd32_le(header, 0x24);
        info.params[1] = rd32_le(header, 0x28);
        info.params[2] = rd32_le(header, 0x2C);
        info.params[3] = rd32_le(header, 0x30);
        return info;
    }

    if (std::memcmp(header.data(), "MDMP", 4) == 0) {
        info.format = "MDMP";
        return info;
    }

    return info;
}

std::vector<uint8_t> boot_diag_bcd_partition_device(const std::array<uint8_t, 16> &disk_id,
                                                    const std::array<uint8_t, 16> &part_id) {
    Bytes b(0x58, 0);
    b[0x10] = 6;
    b[0x18] = 0x48;
    std::copy(part_id.begin(), part_id.end(), b.begin() + 0x20);
    std::copy(disk_id.begin(), disk_id.end(), b.begin() + 0x38);
    return b;
}

Json::Value diagnose_boot_image(const BootImageAccess &image) {
    InternalDiagState st;
    return run_diagnosis_internal(image, st);
}

Json::Value repair_boot_image(BootImageAccess &image, const RepairBootOptions &opts) {
    const bool apply = opts.apply;
    InternalDiagState st;
    J before = run_diagnosis_internal(image, st);

    J actions(Json::arrayValue);
    J backups(Json::arrayValue);
    bool mutated = false;
    const bool ntfs_unknown = (st.ntfs_in_use_state & kBootDiagNtfsUnknown) != 0;
    const bool init_hibernated = (st.ntfs_in_use_state & kBootDiagNtfsHibernated) != 0;
    const bool init_journal_open =
        (st.ntfs_in_use_state & kBootDiagNtfsJournalOpen) != 0 ||
        ((st.ntfs_in_use_state & kBootDiagNtfsCachedLfs2) != 0 && !init_hibernated);
    bool ntfs_still_journal_open = init_journal_open;
    bool ntfs_still_hibernated = init_hibernated;
    const char *mode_status = apply ? "applied" : "planned";

    auto record_backup = [&](const char *target, const char *backup_path, size_t size) {
        J b(Json::objectValue);
        b["target"] = target;
        b["backup_path"] = backup_path;
        b["bytes"] = Json::UInt64(size);
        backups.append(std::move(b));
    };

    // 1. Explicit NTFS journal discard (--discard-journal) and hibernation discard (--discard-hibernation).
    //    Both can coexist and MUST be opted into independently; a probe failure fails closed.
    if (ntfs_unknown) {
        J act(Json::objectValue);
        act["action"] = "clear_ntfs_dirty";
        act["previous_state"] = "unknown";
        act["status"] = "blocked_by_ntfs_probe_error";
        act["detail"] =
            "Could not safely inspect NTFS $LogFile / hibernation state; refusing to clear dirty state or modify NTFS";
        actions.append(std::move(act));
    } else if (init_journal_open || init_hibernated) {
        // Discarding hibernation while an un-replayed $LogFile is present cannot safely unlock NTFS
        // without also discarding the journal, so --discard-hibernation alone MUST fail with ntfs_journal_open.
        if (apply && init_hibernated && init_journal_open && opts.discard_hibernation && !opts.discard_journal) {
            throw UserError(
                "ntfs_journal_open",
                "NTFS volume is hibernated and also has an un-replayed $LogFile journal; "
                "refusing --discard-hibernation without --discard-journal so un-replayed journal metadata "
                "is not silently discarded. Boot Windows cleanly to replay the journal, or pass both "
                "--discard-hibernation and --discard-journal",
                {{"previous_state", "hibernated_journal_open"},
                 {"hibernated", true},
                 {"reason", "journal_not_replayed"}});
        }

        const bool do_journal = init_journal_open && opts.discard_journal;
        const bool do_hiber =
            init_hibernated && opts.discard_hibernation && (!init_journal_open || opts.discard_journal);
        BootDiagClearDirtyResult clear_res{};
        if (apply && (do_journal || do_hiber)) {
            clear_res = image.clear_ntfs_dirty(do_hiber, do_journal);
            mutated = true;
            if (do_journal)
                ntfs_still_journal_open = false;
            if (do_hiber)
                ntfs_still_hibernated = false;
        }

        if (init_journal_open) {
            J act(Json::objectValue);
            act["action"] = "clear_ntfs_dirty";
            act["previous_state"] = ntfs_state_name(st.ntfs_in_use_state);
            act["data_loss"] = true;
            act["requires_opt_in"] = "discard_journal";
            if (opts.discard_journal) {
                if (apply) {
                    act["status"] = "applied";
                    act["journal_reset"] = clear_res.journal_reset;
                    act["journal_replayed"] = false;
                    act["hiberfil_removed"] = clear_res.hiberfil_removed;
                    act["warning"] =
                        "NTFS $LogFile journal was discarded without replay; unflushed filesystem metadata may be lost or corrupted";
                    act["detail"] =
                        "Discarded un-replayed NTFS $LogFile journal without replay (filesystem metadata may be corrupted)";
                } else {
                    act["status"] = "planned";
                    act["detail"] =
                        "Would discard un-replayed NTFS $LogFile journal without replay "
                        "(DATA LOSS: unflushed filesystem metadata may be lost or corrupted)";
                }
            } else {
                act["status"] = "skipped_requires_opt_in";
                act["suggestion"] = true;
                act["detail"] =
                    "Unclean NTFS $LogFile journal has not been replayed and was left untouched "
                    "(discarding it without replay may corrupt filesystem metadata); boot Windows cleanly or "
                    "re-run with --apply --discard-journal to discard it";
            }
            actions.append(std::move(act));
        }

        if (init_hibernated) {
            J act(Json::objectValue);
            act["action"] = "discard_hibernation";
            act["previous_state"] = ntfs_state_name(st.ntfs_in_use_state);
            act["data_loss"] = true;
            act["requires_opt_in"] = "discard_hibernation";
            if (opts.discard_hibernation) {
                if (do_hiber) {
                    if (apply) {
                        act["status"] = "applied";
                        act["journal_reset"] = clear_res.journal_reset;
                        if (clear_res.journal_reset)
                            act["journal_replayed"] = false;
                        act["hiberfil_removed"] = clear_res.hiberfil_removed;
                        act["detail"] = clear_res.journal_reset
                            ? "Discarded active Windows hibernation (hiberfil.sys) and reset NTFS restart header"
                            : "Discarded active Windows hibernation (hiberfil.sys)";
                    } else {
                        act["status"] = "planned";
                        act["detail"] =
                            "Would discard active Windows hibernation (hiberfil.sys) "
                            "(DATA LOSS: unsaved Windows session will be lost)";
                    }
                } else {
                    act["status"] = "blocked_by_unclean_journal";
                    act["requires_opt_in"] = "discard_journal";
                    act["detail"] =
                        "Cannot discard hibernation while NTFS $LogFile has un-replayed changes; "
                        "pass --discard-journal as well to discard both";
                }
            } else {
                act["status"] = "skipped_requires_opt_in";
                act["suggestion"] = true;
                act["detail"] =
                    "Active Windows hibernation (hiberfil.sys) left untouched; re-run with "
                    "--apply --discard-hibernation to discard unsaved session and unlock NTFS writes";
            }
            actions.append(std::move(act));
        }
    }

    // 2. Restore ESP bootmgfw.efi (from NTFS backup if missing/corrupt) and fallback loader
    //    (ONLY if missing, invalid PE, or wrong architecture — NEVER overwrite valid dual-boot PE!).
    std::optional<Bytes> bootmgfw_bytes = image.read_esp_file(kEspBootMgfwPath);
    BootDiagPeInfo bootmgfw_pe =
        bootmgfw_bytes ? boot_diag_inspect_pe(*bootmgfw_bytes) : BootDiagPeInfo{};

    if (!bootmgfw_bytes || !bootmgfw_pe.valid) {
        if (auto ntfs_bm = image.read_ntfs_file(kWinBootMgfwPath, 64U << 20)) {
            const auto npe = boot_diag_inspect_pe(*ntfs_bm);
            if (npe.valid) {
                J act(Json::objectValue);
                act["action"] = "restore_bootmgfw";
                act["status"] = mode_status;
                act["source"] = kWinBootMgfwPath;
                act["target"] = kEspBootMgfwPath;
                act["bytes"] = Json::UInt64(ntfs_bm->size());
                act["detail"] = S(apply ? "Restored " : "Would restore ") + kEspBootMgfwPath +
                                " from " + kWinBootMgfwPath;
                if (apply) {
                    image.write_esp_file(kEspBootMgfwPath, *ntfs_bm);
                    mutated = true;
                }
                bootmgfw_bytes = std::move(ntfs_bm);
                bootmgfw_pe = npe;
                actions.append(std::move(act));
            }
        }
    }

    if (bootmgfw_bytes && bootmgfw_pe.valid) {
        const S fb_path = fallback_loader_path_for_arch(
            bootmgfw_pe.arch != "unknown" ? bootmgfw_pe.arch : st.arch);
        const auto fb_bytes = image.read_esp_file(fb_path);
        const BootDiagPeInfo fb_pe = fb_bytes ? boot_diag_inspect_pe(*fb_bytes) : BootDiagPeInfo{};
        // Dual-boot safety: ONLY restore when missing, corrupt PE, or wrong architecture.
        const bool need_fb_restore =
            !fb_bytes || !fb_pe.valid || fb_pe.arch != bootmgfw_pe.arch;
        if (need_fb_restore) {
            J act(Json::objectValue);
            act["action"] = "restore_fallback_loader";
            act["status"] = mode_status;
            act["source"] = kEspBootMgfwPath;
            act["target"] = fb_path;
            act["bytes"] = Json::UInt64(bootmgfw_bytes->size());
            act["detail"] = S(apply ? "Restored " : "Would restore ") + fb_path + " from " +
                            kEspBootMgfwPath;
            if (apply) {
                image.write_esp_file(fb_path, *bootmgfw_bytes);
                mutated = true;
            }
            actions.append(std::move(act));
        }
    }

    // 3. Repair disabled/non-boot-start storage drivers (Start -> 0) in SYSTEM hive,
    //    creating fixed-name backup SYSTEM.droidvm.bak before overwriting SYSTEM.
    if (st.windows && !st.control_set.empty()) {
        if (auto sys_before = image.read_hive("SYSTEM")) {
            HiveEdit sys(*sys_before);
            std::vector<J> pending_driver_actions;
            for (const char *drv : kBootStorageDrivers) {
                const S svc_key = st.control_set + "\\Services\\" + drv;
                if (!sys.has_key(svc_key))
                    continue;
                const auto cur_start = read_dword(sys.read(svc_key, "Start"));
                if (cur_start.has_value() && *cur_start == 0u)
                    continue;
                J act(Json::objectValue);
                act["action"] = "repair_storage_driver_start";
                act["service"] = drv;
                if (cur_start.has_value())
                    act["previous_start"] = Json::UInt64(*cur_start);
                else
                    act["previous_start"] = Json::Value(Json::nullValue);
                act["new_start"] = Json::UInt64(0);
                if (apply && ntfs_unknown) {
                    act["status"] = "blocked_by_ntfs_probe_error";
                    act["detail"] = "Skipped " + svc_key +
                                    " Start=0 because NTFS state could not be verified safely";
                } else if (apply && ntfs_still_journal_open) {
                    act["status"] = "blocked_by_unclean_journal";
                    act["detail"] = "Skipped " + svc_key +
                                    " Start=0 because NTFS journal ($LogFile) has not been replayed "
                                    "(boot Windows cleanly or pass --discard-journal to discard without replay)";
                } else if (apply && ntfs_still_hibernated) {
                    act["status"] = "blocked_by_hibernation";
                    act["detail"] = "Skipped " + svc_key +
                                    " Start=0 because NTFS volume is still hibernated "
                                    "(pass --discard-hibernation to unlock)";
                } else {
                    act["status"] = mode_status;
                    act["detail"] =
                        S(apply ? "Set " : "Would set ") + svc_key + " Start=0 (boot-start)";
                    if (apply)
                        sys.set(svc_key, "Start", reg_dword(0));
                }
                pending_driver_actions.push_back(std::move(act));
            }
            if (apply && !ntfs_unknown && !ntfs_still_hibernated && !ntfs_still_journal_open && sys.changed()) {
                // Fixed-name in-directory backup before overwriting SYSTEM hive.
                const auto raw_before = image.read_raw_system_hive();
                const Bytes &backup_bytes = raw_before.has_value() ? *raw_before : *sys_before;
                image.write_ntfs_file(kWinSystemBackupPath, backup_bytes);
                record_backup(kWinSystemHivePath, kWinSystemBackupPath, backup_bytes.size());

                const Bytes sys_after = sys.finish();
                image.replace_hive("SYSTEM", *sys_before, sys_after);
                mutated = true;
            }
            for (auto &act : pending_driver_actions)
                actions.append(std::move(act));
        }
    }

    // 4. Repair BCD (creating fixed-name backup BCD.droidvm.bak before overwriting BCD).
    std::optional<Bytes> bcd_bytes = image.read_esp_file(kEspBcdPath);
    bool bcd_parseable = false;
    bool bcd_backed_up = false;
    if (bcd_bytes) {
        try {
            HiveEdit probe(*bcd_bytes);
            bcd_parseable = true;
        } catch (...) {
            bcd_parseable = false;
        }
    }

    auto backup_bcd_once = [&](const Bytes &orig) {
        if (bcd_backed_up)
            return;
        image.write_esp_file(kEspBcdBackupPath, orig);
        record_backup(kEspBcdPath, kEspBcdBackupPath, orig.size());
        bcd_backed_up = true;
    };

    if ((!bcd_bytes || !bcd_parseable) && image.can_rebuild_bcd()) {
        J act(Json::objectValue);
        act["action"] = "rebuild_bcd";
        act["status"] = mode_status;
        act["detail"] =
            S(apply ? "Rebuilt " : "Would rebuild ") + kEspBcdPath + " from BCD-Template";
        if (apply) {
            if (bcd_bytes && !bcd_bytes->empty())
                backup_bcd_once(*bcd_bytes);
            act["result"] = image.rebuild_bcd();
            mutated = true;
            bcd_bytes = image.read_esp_file(kEspBcdPath);
            bcd_parseable = bcd_bytes.has_value();
        }
        actions.append(std::move(act));
    }

    if (bcd_bytes && bcd_parseable) {
        HiveEdit bcd(*bcd_bytes);
        const auto ids = image.disk_ids();
        std::vector<J> bcd_actions;

        // Description\System and TreatAsSystem
        {
            const bool sys_ok =
                bcd.has_key("Description") &&
                read_dword(bcd.read("Description", "System")) == std::optional<uint32_t>(1u);
            const bool treat_ok =
                bcd.has_key("Description") &&
                read_dword(bcd.read("Description", "TreatAsSystem")) == std::optional<uint32_t>(1u);
            if (!sys_ok || !treat_ok) {
                J act(Json::objectValue);
                act["action"] = "repair_bcd_system_store_flags";
                act["status"] = mode_status;
                act["detail"] = S(apply ? "Set " : "Would set ") +
                                "BCD Description\\System=1 and TreatAsSystem=1";
                if (apply) {
                    bcd.ensure("Description");
                    bcd.set("Description", "System", reg_dword(1));
                    bcd.set("Description", "TreatAsSystem", reg_dword(1));
                }
                bcd_actions.push_back(std::move(act));
            }
        }

        // {bootmgr} device: ONLY rewrite stale GPT partition on this disk.
        const S bm_key = S("Objects\\") + kBootMgrGuid;
        if (bcd.has_key(bm_key) && ids.valid && ids.has_esp) {
            const auto bm_dev = read_bcd_binary(bcd, kBootMgrGuid, "11000001");
            const auto bm_assess =
                assess_bcd_device(bm_dev, ids, ids.esp_id, /*allow_boot=*/true,
                                  /*allow_locate=*/true);
            if (bm_assess.safe_to_rewrite) {
                J act(Json::objectValue);
                act["action"] = "repair_bcd_bootmgr_device";
                act["status"] = mode_status;
                act["detail"] = S(apply ? "Updated " : "Would update ") +
                                "BCD {bootmgr} device (11000001) from stale partition to ESP GUID";
                if (apply) {
                    const S ek = bm_key + "\\Elements\\11000001";
                    bcd.ensure(ek);
                    bcd.set(ek, "Element",
                            HiveValue{3, boot_diag_bcd_partition_device(ids.disk_id, ids.esp_id)});
                }
                bcd_actions.push_back(std::move(act));
            }
        }

        // {default} loader repairs
        const auto def_guid = bcd.has_key(bm_key) ? read_bcd_string(bcd, kBootMgrGuid, "23000003")
                                                  : std::nullopt;
        if (def_guid && !def_guid->empty() && bcd.has_key("Objects\\" + *def_guid)) {
            const S loader = *def_guid;
            const auto dev_cur = read_bcd_binary(bcd, loader, "11000001");
            const auto osdev_cur = read_bcd_binary(bcd, loader, "21000001");
            const auto dev_assess =
                assess_bcd_device(dev_cur, ids, ids.os_id, /*allow_boot=*/false,
                                  /*allow_locate=*/true);
            const auto osdev_assess =
                assess_bcd_device(osdev_cur, ids, ids.os_id, /*allow_boot=*/false,
                                  /*allow_locate=*/true);

            // ONLY rewrite device/osdevice when it is explicitly a stale GPT partition on THIS disk.
            if (ids.valid) {
                const std::array<std::tuple<const char *, const char *, BcdDeviceAssessment>, 2>
                    targets{{{"11000001", "device", dev_assess},
                             {"21000001", "osdevice", osdev_assess}}};
                for (const auto &[elem_hex, label, assess] : targets) {
                    if (!assess.safe_to_rewrite)
                        continue;
                    J act(Json::objectValue);
                    act["action"] = S("repair_bcd_") + label;
                    act["status"] = mode_status;
                    act["loader"] = loader;
                    act["detail"] = S(apply ? "Updated " : "Would update ") + "BCD {default} " +
                                    label + " (" + elem_hex +
                                    ") from stale partition to Windows partition GUID";
                    if (apply) {
                        const S ek = "Objects\\" + loader + "\\Elements\\" + elem_hex;
                        bcd.ensure(ek);
                        bcd.set(ek, "Element",
                                HiveValue{3, boot_diag_bcd_partition_device(ids.disk_id, ids.os_id)});
                    }
                    bcd_actions.push_back(std::move(act));
                }
            }

            const bool non_local_os =
                dev_assess.status == BcdDeviceStatus::Vhd ||
                dev_assess.status == BcdDeviceStatus::Ramdisk ||
                dev_assess.status == BcdDeviceStatus::CrossDisk ||
                osdev_assess.status == BcdDeviceStatus::Vhd ||
                osdev_assess.status == BcdDeviceStatus::Ramdisk ||
                osdev_assess.status == BcdDeviceStatus::CrossDisk;

            // Loader path (12000002) — skip for non-local OS entries (VHD/ramdisk/cross-disk)
            if (!non_local_os) {
                auto lpath = read_bcd_string(bcd, loader, "12000002");
                const bool path_ok = lpath.has_value() && !lpath->empty() &&
                                     lower_ascii(*lpath).ends_with(".efi") &&
                                     image.has_ntfs_file(windows_path_to_ntfs(*lpath));
                if (!path_ok && st.winload_valid) {
                    J act(Json::objectValue);
                    act["action"] = "repair_bcd_loader_path";
                    act["status"] = mode_status;
                    act["loader"] = loader;
                    act["detail"] = S(apply ? "Set " : "Would set ") +
                                    "BCD {default} path (12000002) to \\Windows\\System32\\winload.efi";
                    if (apply) {
                        const S ek = "Objects\\" + loader + "\\Elements\\12000002";
                        bcd.ensure(ek);
                        bcd.set(ek, "Element", reg_string("\\Windows\\System32\\winload.efi"));
                    }
                    bcd_actions.push_back(std::move(act));
                }

                // systemroot (22000002)
                auto sysroot = read_bcd_string(bcd, loader, "22000002");
                if (!sysroot || lower_ascii(*sysroot) != "\\windows") {
                    J act(Json::objectValue);
                    act["action"] = "repair_bcd_systemroot";
                    act["status"] = mode_status;
                    act["loader"] = loader;
                    act["detail"] = S(apply ? "Set " : "Would set ") +
                                    "BCD {default} systemroot (22000002) to \\Windows";
                    if (apply) {
                        const S ek = "Objects\\" + loader + "\\Elements\\22000002";
                        bcd.ensure(ek);
                        bcd.set(ek, "Element", reg_string("\\Windows"));
                    }
                    bcd_actions.push_back(std::move(act));
                }
            }

            // testsigning (16000049): ONLY enabled when --allow-testsigning is explicitly passed!
            const bool needs_testsigning =
                st.any_unsigned_or_testsigned_virtio &&
                (!st.sipolicy_active || st.any_truly_unsigned_virtio);
            if (needs_testsigning && !read_bcd_bool(bcd, loader, "16000049")) {
                J act(Json::objectValue);
                act["action"] = "enable_bcd_testsigning";
                act["loader"] = loader;
                act["lowers_security"] = true;
                act["requires_opt_in"] = "allow_testsigning";
                if (opts.allow_testsigning) {
                    act["status"] = mode_status;
                    act["detail"] = S(apply ? "Enabled " : "Would enable ") +
                                    "BCD {default} testsigning (16000049=1) for unsigned/test-signed VirtIO driver(s)";
                    if (apply)
                        set_bcd_bool(bcd, loader, "16000049", true);
                } else {
                    act["status"] = "skipped_requires_opt_in";
                    act["suggestion"] = true;
                    act["detail"] =
                        "Unsigned/test-signed VirtIO driver(s) detected; BCD testsigning left untouched "
                        "(re-run with --apply --allow-testsigning to enable; lowers boot security)";
                }
                bcd_actions.push_back(std::move(act));
            }
        }

        if (apply && bcd.changed()) {
            // Fixed-name in-directory backup before overwriting BCD.
            backup_bcd_once(*bcd_bytes);
            image.write_esp_file(kEspBcdPath, bcd.finish());
            mutated = true;
        }
        for (auto &act : bcd_actions)
            actions.append(std::move(act));
    }

    J after = (apply && mutated) ? diagnose_boot_image(image) : before;

    J opt_json(Json::objectValue);
    opt_json["discard_hibernation"] = opts.discard_hibernation;
    opt_json["discard_journal"] = opts.discard_journal;
    opt_json["allow_testsigning"] = opts.allow_testsigning;

    J out(Json::objectValue);
    out["mode"] = apply ? "apply" : "dry-run";
    out["dry_run"] = !apply;
    out["applied"] = apply && mutated;
    out["mutated"] = mutated;
    out["options"] = std::move(opt_json);
    out["backups"] = std::move(backups);
    out["healthy_before"] = before["healthy"].asBool();
    out["healthy_after"] = after["healthy"].asBool();
    out["actions"] = std::move(actions);
    out["diagnosis_before"] = std::move(before);
    out["diagnosis"] = std::move(after);
    return out;
}

#ifndef WINTOOL_BOOT_DIAG_CORE_ONLY
Json::Value image_diagnose_boot(const std::vector<std::string> &args) {
    require(args.size() == 2, "usage: wintool image diagnose-boot DISK");
    const S &disk = args[1];
    J non_win;
    if (!validate_windows_disk_or_non_windows(disk, non_win))
        return non_win;
    DiskBootImageAccess access(disk, false);
    return diagnose_boot_image(access);
}

Json::Value image_repair_boot(const std::vector<std::string> &args) {
    const S usage =
        "usage: wintool image repair-boot DISK [--dry-run] [--apply] "
        "[--discard-hibernation] [--discard-journal] [--allow-testsigning]";
    require(args.size() >= 2, usage);
    const S &disk = args[1];
    bool dry_run = false;
    RepairBootOptions opts{};
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--dry-run")
            dry_run = true;
        else if (args[i] == "--apply")
            opts.apply = true;
        else if (args[i] == "--discard-hibernation")
            opts.discard_hibernation = true;
        else if (args[i] == "--discard-journal")
            opts.discard_journal = true;
        else if (args[i] == "--allow-testsigning")
            opts.allow_testsigning = true;
        else
            throw std::runtime_error("unknown option: " + args[i] + "\n" + usage);
    }
    require(!(dry_run && opts.apply), "cannot pass both --dry-run and --apply\n" + usage);

    J non_win;
    if (!validate_windows_disk_or_non_windows(disk, non_win)) {
        J opt_json(Json::objectValue);
        opt_json["discard_hibernation"] = opts.discard_hibernation;
        opt_json["discard_journal"] = opts.discard_journal;
        opt_json["allow_testsigning"] = opts.allow_testsigning;
        J out(Json::objectValue);
        out["mode"] = opts.apply ? "apply" : "dry-run";
        out["dry_run"] = !opts.apply;
        out["applied"] = false;
        out["mutated"] = false;
        out["options"] = std::move(opt_json);
        out["backups"] = J(Json::arrayValue);
        out["healthy_before"] = false;
        out["healthy_after"] = false;
        out["actions"] = J(Json::arrayValue);
        out["diagnosis_before"] = non_win;
        out["diagnosis"] = std::move(non_win);
        return out;
    }

    DiskBootImageAccess access(disk, opts.apply);
    return repair_boot_image(access, opts);
}
#endif // !WINTOOL_BOOT_DIAG_CORE_ONLY
