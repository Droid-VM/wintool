// SPDX-License-Identifier: GPL-3.0-or-later
// Unit tests for offline Windows boot diagnostics & one-click repair (src/boot_diag.cpp).
#include "boot_diag.hpp"
#include "hive_edit.hpp"
#include "user_error.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

void check(bool ok, const char *expr, int line) {
    if (!ok) {
        std::cerr << "boot_diag_test FAILED at line " << line << ": " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr, __LINE__)

std::string lower_s(std::string s) {
    for (char &c : s)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

void put_u16_le(Bytes &b, size_t at, uint16_t v) {
    b[at] = uint8_t(v);
    b[at + 1] = uint8_t(v >> 8);
}

void put_u32_le(Bytes &b, size_t at, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}

void put_u64_le(Bytes &b, size_t at, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}

// Build a minimal valid regf hive (4096-byte base block + 4096-byte hbin with root key + sk cell).
Bytes make_empty_hive() {
    Bytes hbin(4096, 0);
    std::memcpy(hbin.data(), "hbin", 4);
    put_u32_le(hbin, 4, 0);
    put_u32_le(hbin, 8, 4096);

    const size_t nk_off = 0x20;
    const int32_t nk_size = 0x58;
    put_u32_le(hbin, nk_off, static_cast<uint32_t>(-nk_size));
    hbin[nk_off + 4] = 'n';
    hbin[nk_off + 5] = 'k';
    put_u16_le(hbin, nk_off + 6, 0x002c);
    put_u32_le(hbin, nk_off + 20, 0xFFFFFFFFu);
    put_u32_le(hbin, nk_off + 24, 0);
    put_u32_le(hbin, nk_off + 32, 0xFFFFFFFFu);
    put_u32_le(hbin, nk_off + 36, 0xFFFFFFFFu);
    put_u32_le(hbin, nk_off + 40, 0);
    put_u32_le(hbin, nk_off + 44, 0xFFFFFFFFu);
    put_u32_le(hbin, nk_off + 48, 0x78u);
    put_u32_le(hbin, nk_off + 52, 0xFFFFFFFFu);
    put_u16_le(hbin, nk_off + 76, 4);
    std::memcpy(hbin.data() + nk_off + 80, "ROOT", 4);

    const size_t sk_off = 0x78;
    const int32_t sk_size = 0x30;
    put_u32_le(hbin, sk_off, static_cast<uint32_t>(-sk_size));
    hbin[sk_off + 4] = 's';
    hbin[sk_off + 5] = 'k';
    put_u32_le(hbin, sk_off + 8, 0x78u);
    put_u32_le(hbin, sk_off + 12, 0x78u);
    put_u32_le(hbin, sk_off + 16, 1u);
    put_u32_le(hbin, sk_off + 20, 20u);

    const size_t rem_off = sk_off + size_t(sk_size);
    put_u32_le(hbin, rem_off, uint32_t(4096 - rem_off));

    Bytes base(4096, 0);
    std::memcpy(base.data(), "regf", 4);
    put_u32_le(base, 4, 1);
    put_u32_le(base, 8, 1);
    put_u32_le(base, 20, 1);
    put_u32_le(base, 24, 5);
    put_u32_le(base, 28, 0);
    put_u32_le(base, 32, 1);
    put_u32_le(base, 36, uint32_t(nk_off));
    put_u32_le(base, 40, 4096);
    put_u32_le(base, 44, 1);

    uint32_t csum = 0;
    for (size_t i = 0; i < 508; i += 4) {
        const uint32_t w = uint32_t(base[i]) | (uint32_t(base[i + 1]) << 8) |
                           (uint32_t(base[i + 2]) << 16) | (uint32_t(base[i + 3]) << 24);
        csum ^= w;
    }
    if (csum == 0)
        csum = 1;
    else if (csum == 0xFFFFFFFFu)
        csum = 0xFFFFFFFEu;
    put_u32_le(base, 508, csum);

    Bytes out = std::move(base);
    out.insert(out.end(), hbin.begin(), hbin.end());
    return out;
}

Bytes make_pe_stub(uint16_t machine, uint8_t tag = 0x42) {
    Bytes pe(256, tag);
    pe[0] = 'M';
    pe[1] = 'Z';
    put_u32_le(pe, 0x3c, 0x80);
    std::memcpy(pe.data() + 0x80, "PE\0\0", 4);
    put_u16_le(pe, 0x84, machine);
    return pe;
}

Bytes make_pagedu64_dump(uint32_t machine, uint32_t minor_ver, uint32_t procs, uint32_t bugcheck,
                         std::array<uint64_t, 4> params, uint32_t dump_type, uint64_t filetime) {
    Bytes d(8192, 0);
    std::memcpy(d.data(), "PAGEDU64", 8);
    put_u32_le(d, 0x08, 15u);
    put_u32_le(d, 0x0C, minor_ver);
    put_u32_le(d, 0x30, machine);
    put_u32_le(d, 0x34, procs);
    put_u32_le(d, 0x38, bugcheck);
    put_u64_le(d, 0x40, params[0]);
    put_u64_le(d, 0x48, params[1]);
    put_u64_le(d, 0x50, params[2]);
    put_u64_le(d, 0x58, params[3]);
    put_u32_le(d, 0x0F98, dump_type);
    put_u64_le(d, 0x0FA8, filetime);
    return d;
}

// Synthetic BCD VHD locate descriptor (type=8, locate_kind=0, parent_off=0x1e).
Bytes make_vhd_locate_device() {
    Bytes b(0x40, 0);
    put_u32_le(b, 0x10, 8u);    // locate
    put_u32_le(b, 0x18, 0x30u); // size
    put_u32_le(b, 0x20, 0u);    // kind=0 (by element)
    put_u32_le(b, 0x24, 0x12000002u);
    put_u32_le(b, 0x28, 0x1eu); // parent offset -> VHD
    return b;
}

// Synthetic BCD VHD partition descriptor (type=6, local_kind=6 virtual disk).
Bytes make_vhd_partition_device() {
    Bytes b(0x60, 0);
    put_u32_le(b, 0x10, 6u);    // partition
    put_u32_le(b, 0x18, 0x50u); // size
    put_u32_le(b, 0x30, 6u);    // local_kind=6 (virtual disk)
    put_u32_le(b, 0x34, 0u);    // GPT
    return b;
}

// Synthetic BCD ramdisk descriptor (type=0, local_kind=3).
Bytes make_ramdisk_device() {
    Bytes b(0x40, 0);
    put_u32_le(b, 0x10, 0u);    // disk/local
    put_u32_le(b, 0x18, 0x30u); // size
    put_u32_le(b, 0x20, 3u);    // local_kind=3 (ramdisk)
    return b;
}

constexpr const char *kBootMgr = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
constexpr const char *kLoader = "{11111111-2222-3333-4444-555555555555}";

struct InMemoryBootImage final : public BootImageAccess {
    BootDiagDiskIds ids{};
    BootDiagNtfsState ntfs{};
    std::map<std::string, Bytes> esp_files;
    std::map<std::string, Bytes> ntfs_files;
    std::map<std::string, std::string> ntfs_display_names;
    std::map<std::string, Bytes> hives;
    std::optional<Bytes> raw_system_hive;
    size_t mutation_count = 0;

    static std::string norm_esp(std::string p) {
        std::replace(p.begin(), p.end(), '\\', '/');
        if (!p.empty() && p[0] == '/')
            p.erase(0, 1);
        return lower_s(p);
    }

    static std::string norm_ntfs(std::string p) {
        std::replace(p.begin(), p.end(), '\\', '/');
        if (p.empty() || p[0] != '/')
            p.insert(p.begin(), '/');
        while (p.size() > 1 && p.back() == '/')
            p.pop_back();
        return lower_s(p);
    }

    void put_esp(const std::string &path, Bytes data) {
        esp_files[norm_esp(path)] = std::move(data);
    }

    void del_esp(const std::string &path) {
        esp_files.erase(norm_esp(path));
    }

    void put_ntfs(const std::string &path, Bytes data) {
        const std::string k = norm_ntfs(path);
        const auto slash = path.rfind('/');
        ntfs_display_names[k] = (slash == std::string::npos) ? path : path.substr(slash + 1);
        ntfs_files[k] = std::move(data);
    }

    BootDiagDiskIds disk_ids() const override { return ids; }

    std::optional<Bytes> read_esp_file(const std::string &path) const override {
        auto it = esp_files.find(norm_esp(path));
        if (it == esp_files.end())
            return std::nullopt;
        return it->second;
    }

    void write_esp_file(const std::string &path, std::span<const uint8_t> data) override {
        ++mutation_count;
        esp_files[norm_esp(path)] = Bytes(data.begin(), data.end());
    }

    BootDiagNtfsState ntfs_state() const override { return ntfs; }

    BootDiagClearDirtyResult clear_ntfs_dirty(bool discard_hibernation, bool discard_journal) override {
        BootDiagClearDirtyResult res;
        res.previous_state = ntfs.in_use_state;
        if (ntfs.in_use_state & kBootDiagNtfsUnknown)
            throw UserError("ntfs_probe_failed", "cannot verify NTFS state");
        const bool has_jrn = (ntfs.in_use_state & kBootDiagNtfsJournalOpen) != 0;
        const bool has_hib = (ntfs.in_use_state & kBootDiagNtfsHibernated) != 0;
        const bool has_lfs2 = (ntfs.in_use_state & kBootDiagNtfsCachedLfs2) != 0;
        if (has_jrn && !discard_journal)
            throw UserError("ntfs_journal_open", "journal has not been replayed");
        if (has_lfs2 && !has_hib && !discard_journal)
            throw UserError("ntfs_journal_open", "cached LFS 2.0 journal requires --discard-journal");
        const bool do_hib = has_hib && discard_hibernation;
        const bool do_reset = (has_jrn && discard_journal) || (has_lfs2 && (do_hib || discard_journal));
        if (do_reset || do_hib)
            ++mutation_count;
        if (do_reset) {
            res.journal_reset = true;
            ntfs.in_use_state &= ~(kBootDiagNtfsJournalOpen | kBootDiagNtfsCachedLfs2);
        }
        if (do_hib) {
            res.hiberfil_removed = true;
            ntfs.hiberfil_present = false;
            ntfs.hiberfil_bytes = 0;
            ntfs_files.erase(norm_ntfs("/hiberfil.sys"));
            ntfs.in_use_state &= ~kBootDiagNtfsHibernated;
        }
        return res;
    }

    bool has_ntfs_file(const std::string &path) const override {
        return ntfs_files.contains(norm_ntfs(path));
    }

    std::optional<Bytes> read_ntfs_file(const std::string &path, size_t max_bytes) const override {
        auto it = ntfs_files.find(norm_ntfs(path));
        if (it == ntfs_files.end())
            return std::nullopt;
        Bytes out = it->second;
        if (out.size() > max_bytes)
            out.resize(max_bytes);
        return out;
    }

    std::optional<Bytes> read_ntfs_prefix(const std::string &path,
                                          size_t max_bytes) const override {
        return read_ntfs_file(path, max_bytes);
    }

    void write_ntfs_file(const std::string &path, std::span<const uint8_t> data) override {
        ++mutation_count;
        put_ntfs(path, Bytes(data.begin(), data.end()));
    }

    std::vector<BootDiagNtfsEntry> list_ntfs_dir(const std::string &path) const override {
        const std::string dir = norm_ntfs(path);
        const std::string prefix = (dir == "/") ? "/" : (dir + "/");
        std::vector<BootDiagNtfsEntry> out;
        for (const auto &[k, data] : ntfs_files) {
            if (!k.starts_with(prefix))
                continue;
            const std::string rest = k.substr(prefix.size());
            if (rest.empty() || rest.find('/') != std::string::npos)
                continue;
            const auto dit = ntfs_display_names.find(k);
            const std::string name = (dit != ntfs_display_names.end()) ? dit->second : rest;
            out.push_back({name, false, data.size(), 0});
        }
        return out;
    }

    std::optional<Bytes> read_raw_system_hive() const override {
        if (raw_system_hive)
            return raw_system_hive;
        return read_hive("SYSTEM");
    }

    std::optional<Bytes> read_hive(const std::string &name) const override {
        auto it = hives.find(name);
        if (it == hives.end())
            return std::nullopt;
        return it->second;
    }

    void replace_hive(const std::string &name, std::span<const uint8_t> before,
                      std::span<const uint8_t> after) override {
        ++mutation_count;
        auto it = hives.find(name);
        if (it == hives.end() || it->second.size() != before.size() ||
            !std::equal(before.begin(), before.end(), it->second.begin())) {
            throw std::runtime_error("replace_hive basis mismatch for " + name);
        }
        it->second.assign(after.begin(), after.end());
        if (name == "SYSTEM")
            raw_system_hive = it->second;
    }
};

Bytes build_bcd_hive(const BootDiagDiskIds &ids, bool testsigning,
                     std::optional<Bytes> override_loader_dev = std::nullopt,
                     std::optional<Bytes> override_loader_osdev = std::nullopt) {
    HiveEdit bcd(make_empty_hive());
    bcd.ensure("Description");
    bcd.set("Description", "KeyName", reg_string("BCD00000000"));
    bcd.set("Description", "System", reg_dword(1));
    bcd.set("Description", "TreatAsSystem", reg_dword(1));

    const std::string bm = std::string("Objects\\") + kBootMgr;
    bcd.ensure(bm + "\\Description");
    bcd.set(bm + "\\Description", "Type", reg_dword(0x10100002u));
    bcd.ensure(bm + "\\Elements\\11000001");
    bcd.set(bm + "\\Elements\\11000001", "Element",
            HiveValue{3, boot_diag_bcd_partition_device(ids.disk_id, ids.esp_id)});
    bcd.ensure(bm + "\\Elements\\23000003");
    bcd.set(bm + "\\Elements\\23000003", "Element", reg_string(kLoader));

    const std::string ld = std::string("Objects\\") + kLoader;
    bcd.ensure(ld + "\\Description");
    bcd.set(ld + "\\Description", "Type", reg_dword(0x10200003u));
    const Bytes default_dev = boot_diag_bcd_partition_device(ids.disk_id, ids.os_id);
    bcd.ensure(ld + "\\Elements\\11000001");
    bcd.set(ld + "\\Elements\\11000001", "Element",
            HiveValue{3, override_loader_dev.value_or(default_dev)});
    bcd.ensure(ld + "\\Elements\\21000001");
    bcd.set(ld + "\\Elements\\21000001", "Element",
            HiveValue{3, override_loader_osdev.value_or(default_dev)});
    bcd.ensure(ld + "\\Elements\\12000002");
    bcd.set(ld + "\\Elements\\12000002", "Element", reg_string("\\Windows\\System32\\winload.efi"));
    bcd.ensure(ld + "\\Elements\\12000004");
    bcd.set(ld + "\\Elements\\12000004", "Element", reg_string("Windows 11"));
    bcd.ensure(ld + "\\Elements\\22000002");
    bcd.set(ld + "\\Elements\\22000002", "Element", reg_string("\\Windows"));
    if (testsigning) {
        bcd.ensure(ld + "\\Elements\\16000049");
        bcd.set(ld + "\\Elements\\16000049", "Element", HiveValue{3, {1}});
    }
    return bcd.finish();
}

Bytes build_system_hive(uint32_t viostor_start, uint32_t viostor_signer_score,
                        const std::string &viostor_signer_name) {
    HiveEdit sys(make_empty_hive());
    sys.ensure("Select");
    sys.set("Select", "Current", reg_dword(1));

    const std::string env = "ControlSet001\\Control\\Session Manager\\Environment";
    sys.ensure(env);
    sys.set(env, "PROCESSOR_ARCHITECTURE", reg_string("ARM64"));

    const std::string viostor = "ControlSet001\\Services\\viostor";
    sys.ensure(viostor);
    sys.set(viostor, "Type", reg_dword(1));
    sys.set(viostor, "Start", reg_dword(viostor_start));
    sys.set(viostor, "ImagePath", HiveValue{2, reg_string("System32\\drivers\\viostor.sys").bytes});

    const std::string evlog = "ControlSet001\\Services\\EventLog";
    sys.ensure(evlog);
    sys.set(evlog, "Type", reg_dword(0x20));
    sys.set(evlog, "Start", reg_dword(2));
    sys.set(evlog, "ImagePath",
            HiveValue{2, reg_string("%SystemRoot%\\System32\\svchost.exe -k LocalService").bytes});

    const std::string pkg = "DriverDatabase\\DriverPackages\\viostor.inf_arm64_0123456789abcdef";
    sys.ensure(pkg);
    sys.set(pkg, "InfName", reg_string("viostor.inf"));
    sys.set(pkg, "Provider", reg_string("Red Hat, Inc."));
    sys.set(pkg, "SignerName", reg_string(viostor_signer_name));
    sys.set(pkg, "SignerScore", reg_dword(viostor_signer_score));
    sys.ensure("DriverDatabase\\DeviceIds\\PCI\\VEN_1AF4&DEV_1042");

    return sys.finish();
}

InMemoryBootImage make_clean_arm64_image() {
    InMemoryBootImage img;
    img.ids.valid = true;
    img.ids.has_esp = true;
    img.ids.disk_id = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    img.ids.esp_id = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                      0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};
    img.ids.os_id = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                     0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};
    img.ids.all_part_ids = {img.ids.esp_id, img.ids.os_id};

    const Bytes bootmgfw = make_pe_stub(0xaa64, 0x55);
    const Bytes winload = make_pe_stub(0xaa64, 0x66);
    img.put_esp("EFI/Microsoft/Boot/bootmgfw.efi", bootmgfw);
    img.put_esp("EFI/Boot/bootaa64.efi", bootmgfw);
    img.put_esp("EFI/Microsoft/Boot/BCD", build_bcd_hive(img.ids, false));

    img.put_ntfs("/Windows/Boot/EFI/bootmgfw.efi", bootmgfw);
    img.put_ntfs("/Windows/System32/winload.efi", winload);
    img.put_ntfs("/Windows/System32/drivers/viostor.sys", Bytes{0x4d, 0x5a, 0x90, 0x00});
    img.put_ntfs("/Windows/System32/svchost.exe", Bytes{0x4d, 0x5a, 0x90, 0x00});

    img.hives["SYSTEM"] =
        build_system_hive(0u, 0x0d000005u, "Microsoft Windows Hardware Compatibility Publisher");
    return img;
}

bool has_issue_code(const Json::Value &report, const std::string &code) {
    for (const auto &it : report["issues"]) {
        if (it["code"].asString() == code)
            return true;
    }
    return false;
}

bool has_action(const Json::Value &repair, const std::string &action,
                const std::string &status = "") {
    for (const auto &a : repair["actions"]) {
        if (a["action"].asString() == action &&
            (status.empty() || a["status"].asString() == status)) {
            return true;
        }
    }
    return false;
}

bool has_backup(const Json::Value &repair, const std::string &backup_path) {
    for (const auto &b : repair["backups"]) {
        if (b["backup_path"].asString() == backup_path)
            return true;
    }
    return false;
}

void test_clean_image() {
    auto img = make_clean_arm64_image();
    const auto diag = diagnose_boot_image(img);
    CHECK(diag["windows"].asBool());
    CHECK(diag["healthy"].asBool());
    CHECK(diag["arch"].asString() == "arm64");
    CHECK(diag["control_set"].asString() == "ControlSet001");
    CHECK(diag["esp"]["bootmgfw"]["valid_pe"].asBool());
    CHECK(diag["esp"]["fallback_loader"]["present"].asBool());
    CHECK(diag["esp"]["fallback_loader"]["matches_bootmgfw"].asBool());
    CHECK(diag["esp"]["bcd"]["valid_hive"].asBool());
    CHECK(diag["esp"]["bcd"]["device_matches"].asBool());
    CHECK(diag["esp"]["bcd"]["osdevice_matches"].asBool());
    CHECK(diag["esp"]["bcd"]["path_valid"].asBool());
    CHECK(diag["storage_drivers"]["drivers"]["viostor"]["boot_start"].asBool());
    CHECK(diag["storage_drivers"]["drivers"]["viostor"]["in_driver_database"].asBool());
    CHECK(diag["services"]["broken_count"].asUInt64() == 0);
    CHECK(diag["ntfs"]["state"].asString() == "clean");
    CHECK(diag["crash_dumps"].empty());
    CHECK(diag["issues"].empty());

    const auto rep = repair_boot_image(img, true);
    CHECK(!rep["applied"].asBool());
    CHECK(!rep["mutated"].asBool());
    CHECK(rep["healthy_before"].asBool());
    CHECK(rep["healthy_after"].asBool());
    CHECK(rep["actions"].empty());
    CHECK(rep["backups"].empty());
    CHECK(img.mutation_count == 0);
}

void test_disabled_viostor_repair_and_system_backup() {
    auto img = make_clean_arm64_image();
    const Bytes orig_sys =
        build_system_hive(3u, 0x0d000005u, "Microsoft Windows Hardware Compatibility Publisher");
    img.hives["SYSTEM"] = orig_sys;

    const auto diag = diagnose_boot_image(img);
    CHECK(!diag["healthy"].asBool());
    CHECK(diag["storage_drivers"]["drivers"]["viostor"]["start"].asUInt64() == 3);
    CHECK(!diag["storage_drivers"]["drivers"]["viostor"]["boot_start"].asBool());
    CHECK(has_issue_code(diag, "boot_driver_not_boot_start"));

    const auto rep = repair_boot_image(img, true);
    CHECK(rep["mode"].asString() == "apply");
    CHECK(rep["applied"].asBool());
    CHECK(rep["mutated"].asBool());
    CHECK(!rep["healthy_before"].asBool());
    CHECK(rep["healthy_after"].asBool());
    CHECK(has_action(rep, "repair_storage_driver_start", "applied"));
    CHECK(has_backup(rep, "/Windows/System32/config/SYSTEM.droidvm.bak"));

    // Verify backup contains exact original SYSTEM hive bytes.
    const auto bak = img.read_ntfs_file("/Windows/System32/config/SYSTEM.droidvm.bak", 64U << 20);
    CHECK(bak.has_value() && *bak == orig_sys);

    // Verify hive was actually updated to Start=0.
    HiveEdit sys(img.hives.at("SYSTEM"));
    auto start_val = sys.read("ControlSet001\\Services\\viostor", "Start");
    CHECK(start_val.has_value() && start_val->type == 4 && start_val->bytes.size() == 4);
    CHECK(start_val->bytes[0] == 0 && start_val->bytes[1] == 0 && start_val->bytes[2] == 0 &&
          start_val->bytes[3] == 0);
}

void test_dual_boot_esp_preserved_and_missing_corrupt_repaired() {
    // 1. Dual-boot ESP: bootaa64.efi is a different valid ARM64 PE (e.g. GRUB/shim) -> MUST stay byte-for-byte identical!
    {
        auto img = make_clean_arm64_image();
        const Bytes grub_arm64 = make_pe_stub(0xaa64, 0x99); // different payload, valid ARM64 PE
        img.put_esp("EFI/Boot/bootaa64.efi", grub_arm64);

        const auto diag = diagnose_boot_image(img);
        CHECK(diag["healthy"].asBool());
        CHECK(diag["esp"]["fallback_loader"]["valid_pe"].asBool());
        CHECK(!diag["esp"]["fallback_loader"]["matches_bootmgfw"].asBool());
        CHECK(has_issue_code(diag, "esp_fallback_loader_custom"));
        for (const auto &it : diag["issues"]) {
            if (it["code"].asString() == "esp_fallback_loader_custom") {
                CHECK(it["severity"].asString() == "info");
                CHECK(!it["repairable"].asBool());
            }
        }

        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(!rep["mutated"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Boot/bootaa64.efi") == grub_arm64);
    }

    // 2. Missing bootaa64.efi -> restored
    {
        auto img = make_clean_arm64_image();
        img.del_esp("EFI/Boot/bootaa64.efi");
        const auto rep = repair_boot_image(img, true);
        CHECK(rep["applied"].asBool());
        CHECK(rep["healthy_after"].asBool());
        CHECK(has_action(rep, "restore_fallback_loader", "applied"));
        CHECK(*img.read_esp_file("EFI/Boot/bootaa64.efi") ==
              *img.read_esp_file("EFI/Microsoft/Boot/bootmgfw.efi"));
    }

    // 3. Corrupt bootaa64.efi (invalid PE bytes) -> restored
    {
        auto img = make_clean_arm64_image();
        img.put_esp("EFI/Boot/bootaa64.efi", Bytes{0xde, 0xad, 0xbe, 0xef});
        const auto rep = repair_boot_image(img, true);
        CHECK(rep["applied"].asBool());
        CHECK(rep["healthy_after"].asBool());
        CHECK(*img.read_esp_file("EFI/Boot/bootaa64.efi") ==
              *img.read_esp_file("EFI/Microsoft/Boot/bootmgfw.efi"));
    }

    // 4. Wrong architecture bootaa64.efi (x64 PE on ARM64 disk) -> restored
    {
        auto img = make_clean_arm64_image();
        img.put_esp("EFI/Boot/bootaa64.efi", make_pe_stub(0x8664, 0x77));
        const auto diag = diagnose_boot_image(img);
        CHECK(!diag["healthy"].asBool());
        CHECK(has_issue_code(diag, "esp_fallback_loader_arch_mismatch"));
        const auto rep = repair_boot_image(img, true);
        CHECK(rep["applied"].asBool());
        CHECK(rep["healthy_after"].asBool());
        CHECK(*img.read_esp_file("EFI/Boot/bootaa64.efi") ==
              *img.read_esp_file("EFI/Microsoft/Boot/bootmgfw.efi"));
    }
}

void test_bcd_vhd_ramdisk_crossdisk_untouched() {
    // 1. VHD locate {default} entry -> MUST stay byte-for-byte untouched after repair-boot --apply!
    {
        auto img = make_clean_arm64_image();
        const Bytes vhd = make_vhd_locate_device();
        const Bytes orig_bcd = build_bcd_hive(img.ids, false, vhd, vhd);
        img.put_esp("EFI/Microsoft/Boot/BCD", orig_bcd);

        const auto diag = diagnose_boot_image(img);
        CHECK(diag["esp"]["bcd"]["device_kind"].asString() == "vhd");
        CHECK(diag["esp"]["bcd"]["osdevice_kind"].asString() == "vhd");
        CHECK(has_issue_code(diag, "bcd_device_manual"));

        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(!rep["mutated"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    }

    // 2. VHD partition (local_kind=6) {default} entry -> untouched!
    {
        auto img = make_clean_arm64_image();
        const Bytes vhd_part = make_vhd_partition_device();
        const Bytes orig_bcd = build_bcd_hive(img.ids, false, vhd_part, vhd_part);
        img.put_esp("EFI/Microsoft/Boot/BCD", orig_bcd);
        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    }

    // 3. Ramdisk {default} entry -> untouched!
    {
        auto img = make_clean_arm64_image();
        const Bytes ram = make_ramdisk_device();
        const Bytes orig_bcd = build_bcd_hive(img.ids, false, ram, ram);
        img.put_esp("EFI/Microsoft/Boot/BCD", orig_bcd);
        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    }

    // 4. Cross-disk GPT partition (different disk_id) -> untouched, manual action required!
    {
        auto img = make_clean_arm64_image();
        std::array<uint8_t, 16> other_disk{};
        other_disk.fill(0xCC);
        std::array<uint8_t, 16> other_part{};
        other_part.fill(0xDD);
        const Bytes cross = boot_diag_bcd_partition_device(other_disk, other_part);
        const Bytes orig_bcd = build_bcd_hive(img.ids, false, cross, cross);
        img.put_esp("EFI/Microsoft/Boot/BCD", orig_bcd);

        const auto diag = diagnose_boot_image(img);
        CHECK(diag["esp"]["bcd"]["device_kind"].asString() == "cross_disk");
        CHECK(has_issue_code(diag, "bcd_device_manual"));

        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    }

    // 5. Existing alternate partition on THIS disk -> untouched!
    {
        auto img = make_clean_arm64_image();
        std::array<uint8_t, 16> second_os{};
        second_os.fill(0xEE);
        img.ids.all_part_ids.push_back(second_os);
        const Bytes alt_dev = boot_diag_bcd_partition_device(img.ids.disk_id, second_os);
        const Bytes orig_bcd = build_bcd_hive(img.ids, false, alt_dev, alt_dev);
        img.put_esp("EFI/Microsoft/Boot/BCD", orig_bcd);

        const auto rep = repair_boot_image(img, true);
        CHECK(!rep["applied"].asBool());
        CHECK(img.mutation_count == 0);
        CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    }
}

void test_opt_in_hibernation_and_testsigning_and_backups() {
    auto img = make_clean_arm64_image();
    // Active hibernation + unsigned VirtIO driver (testsigning=false) + disabled viostor (Start=3)
    img.ntfs.in_use_state = 2;
    img.ntfs.hiberfil_present = true;
    img.ntfs.hiberfil_bytes = 4096;
    img.put_ntfs("/hiberfil.sys", Bytes(4096, 0x5A));
    const Bytes orig_sys = build_system_hive(3u, 0x0d000004u, "");
    img.hives["SYSTEM"] = orig_sys;
    const Bytes orig_bcd = *img.read_esp_file("EFI/Microsoft/Boot/BCD");

    // 1. `--apply` WITHOUT opt-in flags MUST leave hiberfil.sys, SYSTEM, and testsigning untouched!
    const auto rep_default = repair_boot_image(img, RepairBootOptions{/*apply=*/true, false, false});
    CHECK(!rep_default["applied"].asBool());
    CHECK(!rep_default["mutated"].asBool());
    CHECK(img.mutation_count == 0);
    CHECK(img.ntfs.in_use_state == 2);
    CHECK(img.has_ntfs_file("/hiberfil.sys"));
    CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD") == orig_bcd);
    CHECK(has_action(rep_default, "discard_hibernation", "skipped_requires_opt_in"));
    CHECK(has_action(rep_default, "enable_bcd_testsigning", "skipped_requires_opt_in"));
    CHECK(has_action(rep_default, "repair_storage_driver_start", "blocked_by_hibernation"));
    for (const auto &a : rep_default["actions"]) {
        if (a["action"].asString() == "discard_hibernation")
            CHECK(a["data_loss"].asBool());
        if (a["action"].asString() == "enable_bcd_testsigning")
            CHECK(a["lowers_security"].asBool());
    }

    // 2. `--apply --discard-hibernation --allow-testsigning` executes all repairs & creates fixed-name backups!
    const auto rep_optin = repair_boot_image(img, RepairBootOptions{true, true, true});
    CHECK(rep_optin["applied"].asBool());
    CHECK(rep_optin["mutated"].asBool());
    CHECK(!rep_optin["healthy_before"].asBool());
    CHECK(rep_optin["healthy_after"].asBool());
    CHECK(img.ntfs.in_use_state == 0);
    CHECK(!img.has_ntfs_file("/hiberfil.sys"));
    CHECK(has_action(rep_optin, "discard_hibernation", "applied"));
    CHECK(has_action(rep_optin, "repair_storage_driver_start", "applied"));
    CHECK(has_action(rep_optin, "enable_bcd_testsigning", "applied"));
    CHECK(has_backup(rep_optin, "/Windows/System32/config/SYSTEM.droidvm.bak"));
    CHECK(has_backup(rep_optin, "EFI/Microsoft/Boot/BCD.droidvm.bak"));
    CHECK(*img.read_ntfs_file("/Windows/System32/config/SYSTEM.droidvm.bak", 64U << 20) == orig_sys);
    CHECK(*img.read_esp_file("EFI/Microsoft/Boot/BCD.droidvm.bak") == orig_bcd);
    CHECK(rep_optin["diagnosis"]["esp"]["bcd"]["testsigning"].asBool());
}

void test_pagedu64_minidump_parsing() {
    constexpr uint64_t kTestFiletime = (1798275600ULL + 11644473600ULL) * 10000000ULL;
    const std::array<uint64_t, 4> params = {
        0xFFFFF80012345678ULL, 0x00000000C0000034ULL, 0x0ULL, 0x1ULL};
    const Bytes dmp7b =
        make_pagedu64_dump(0xAA64u, 26100u, 8u, 0x0000007Bu, params, 4u, kTestFiletime);

    const auto parsed = boot_diag_parse_crash_dump(dmp7b);
    CHECK(parsed.header_valid);
    CHECK(parsed.format == "PAGEDU64");
    CHECK(parsed.arch == "arm64");
    CHECK(parsed.major_version == 15u);
    CHECK(parsed.minor_version == 26100u);
    CHECK(parsed.processors == 8u);
    CHECK(parsed.bugcheck_code == 0x0000007Bu);
    CHECK(parsed.bugcheck_code_hex == "0x0000007B");
    CHECK(parsed.bugcheck_name == "INACCESSIBLE_BOOT_DEVICE");
    CHECK(parsed.params == params);
    CHECK(parsed.dump_type.has_value() && *parsed.dump_type == 4u);
    CHECK(parsed.system_time == "2026-12-26T09:00:00Z");

    const Bytes dmpef = make_pagedu64_dump(0x8664u, 26200u, 4u, 0x000000EFu, {1, 2, 3, 4}, 2u, 0);
    const auto parsed_ef = boot_diag_parse_crash_dump(dmpef);
    CHECK(parsed_ef.header_valid);
    CHECK(parsed_ef.arch == "x64");
    CHECK(parsed_ef.bugcheck_code == 0xEFu);
    CHECK(parsed_ef.bugcheck_name == "CRITICAL_PROCESS_DIED");

    const auto trunc = boot_diag_parse_crash_dump(std::span<const uint8_t>(dmp7b.data(), 32));
    CHECK(!trunc.header_valid);
    CHECK(trunc.format == "PAGEDU64");

    auto img = make_clean_arm64_image();
    img.put_ntfs("/Windows/Minidump/122626-1234-01.dmp", dmp7b);
    img.put_ntfs("/Windows/MEMORY.DMP", dmpef);

    const auto diag = diagnose_boot_image(img);
    CHECK(diag["healthy"].asBool());
    CHECK(diag["crash_dumps"].size() == 2);
    CHECK(diag["crash_dumps"][0]["bugcheck_code_hex"].asString() == "0x0000007B");
    CHECK(diag["crash_dumps"][1]["bugcheck_code_hex"].asString() == "0x000000EF");
    CHECK(has_issue_code(diag, "crash_dumps_present"));
}

void test_dry_run_no_mutation_and_full_apply() {
    auto img = make_clean_arm64_image();
    img.ntfs.in_use_state = 1; // unclean journal (non-hibernated)
    img.del_esp("EFI/Boot/bootaa64.efi");
    {
        HiveEdit sys(build_system_hive(3u, 0x0d000004u, ""));
        const std::string vioscsi = "ControlSet001\\Services\\vioscsi";
        sys.ensure(vioscsi);
        sys.set(vioscsi, "Type", reg_dword(1));
        sys.set(vioscsi, "Start", reg_dword(4));
        sys.set(vioscsi, "ImagePath",
                HiveValue{2, reg_string("System32\\drivers\\vioscsi.sys").bytes});
        sys.ensure("ControlSet001\\Control\\CriticalDeviceDatabase\\pci#ven_1af4&dev_1004");
        sys.set("ControlSet001\\Control\\CriticalDeviceDatabase\\pci#ven_1af4&dev_1004", "Service",
                reg_string("vioscsi"));
        img.hives["SYSTEM"] = sys.finish();
        img.put_ntfs("/Windows/System32/drivers/vioscsi.sys", Bytes{0x4d, 0x5a, 0x90, 0x00});
    }
    // Stale partition GUID on THIS disk (disk_id matches, part_id does NOT exist on disk)
    std::array<uint8_t, 16> stale_part{};
    stale_part.fill(0xAA);
    const Bytes stale_dev = boot_diag_bcd_partition_device(img.ids.disk_id, stale_part);
    img.put_esp("EFI/Microsoft/Boot/BCD", build_bcd_hive(img.ids, false, stale_dev, stale_dev));

    const auto snap_esp = img.esp_files;
    const auto snap_ntfs = img.ntfs_files;
    const auto snap_hives = img.hives;
    const int snap_ntfs_state = img.ntfs.in_use_state;

    // --dry-run WITHOUT --discard-journal skips journal discard (requires opt-in) and mutates nothing
    const auto dry = repair_boot_image(img, RepairBootOptions{false, false, true, false});
    CHECK(dry["mode"].asString() == "dry-run");
    CHECK(dry["dry_run"].asBool());
    CHECK(!dry["applied"].asBool());
    CHECK(!dry["mutated"].asBool());
    CHECK(dry["backups"].empty());
    CHECK(has_action(dry, "clear_ntfs_dirty", "skipped_requires_opt_in"));
    CHECK(has_action(dry, "restore_fallback_loader", "planned"));
    CHECK(has_action(dry, "repair_storage_driver_start", "planned"));
    CHECK(has_action(dry, "repair_bcd_device", "planned"));
    CHECK(has_action(dry, "repair_bcd_osdevice", "planned"));
    CHECK(has_action(dry, "enable_bcd_testsigning", "planned"));
    CHECK(img.mutation_count == 0);
    CHECK(img.esp_files == snap_esp);
    CHECK(img.ntfs_files == snap_ntfs);
    CHECK(img.hives == snap_hives);
    CHECK(img.ntfs.in_use_state == snap_ntfs_state);

    // --apply WITHOUT --discard-journal MUST NOT silently discard journal_open or mutate NTFS
    {
        auto no_discard_img = img;
        const auto no_discard = repair_boot_image(no_discard_img, RepairBootOptions{true, false, true, false});
        CHECK(has_action(no_discard, "clear_ntfs_dirty", "skipped_requires_opt_in"));
        CHECK(has_action(no_discard, "repair_storage_driver_start", "blocked_by_unclean_journal"));
        CHECK(no_discard_img.ntfs.in_use_state == 1);
        CHECK(no_discard_img.hives == snap_hives);
        for (const auto &a : no_discard["actions"]) {
            if (a["action"].asString() == "clear_ntfs_dirty") {
                CHECK(a["data_loss"].asBool());
                CHECK(a["requires_opt_in"].asString() == "discard_journal");
            }
        }
    }

    // --apply --discard-journal --allow-testsigning heals all 5 faults and writes fixed-name backups
    const auto applied = repair_boot_image(img, RepairBootOptions{true, false, true, true});
    CHECK(applied["applied"].asBool());
    CHECK(applied["mutated"].asBool());
    CHECK(!applied["healthy_before"].asBool());
    CHECK(applied["healthy_after"].asBool());
    for (const auto &a : applied["actions"]) {
        if (a["action"].asString() == "clear_ntfs_dirty") {
            CHECK(a["status"].asString() == "applied");
            CHECK(a["journal_reset"].asBool());
            CHECK(!a["journal_replayed"].asBool());
            CHECK(!a["warning"].asString().empty());
        }
    }
    CHECK(has_backup(applied, "EFI/Microsoft/Boot/BCD.droidvm.bak"));
    CHECK(has_backup(applied, "/Windows/System32/config/SYSTEM.droidvm.bak"));
    CHECK(applied["diagnosis"]["esp"]["bcd"]["testsigning"].asBool());
    CHECK(applied["diagnosis"]["esp"]["bcd"]["device_matches"].asBool());
    CHECK(applied["diagnosis"]["esp"]["bcd"]["osdevice_matches"].asBool());
    CHECK(applied["diagnosis"]["storage_drivers"]["drivers"]["viostor"]["boot_start"].asBool());
    CHECK(applied["diagnosis"]["storage_drivers"]["drivers"]["vioscsi"]["boot_start"].asBool());

    // Idempotent second run
    const size_t before_second = img.mutation_count;
    const auto second = repair_boot_image(img, RepairBootOptions{true, false, true, true});
    CHECK(!second["applied"].asBool());
    CHECK(second["actions"].empty());
    CHECK(img.mutation_count == before_second);
}

void test_broken_services_detection() {
    auto img = make_clean_arm64_image();
    {
        HiveEdit sys(img.hives.at("SYSTEM"));
        const std::string s1 = "ControlSet001\\Services\\MissingPathSvc";
        sys.ensure(s1);
        sys.set(s1, "Type", reg_dword(0x10));
        sys.set(s1, "Start", reg_dword(2));

        const std::string s2 = "ControlSet001\\Services\\GhostDrv";
        sys.ensure(s2);
        sys.set(s2, "Type", reg_dword(1));
        sys.set(s2, "Start", reg_dword(1));
        sys.set(s2, "ImagePath", HiveValue{2, reg_string("System32\\drivers\\ghost.sys").bytes});

        const std::string s3 = "ControlSet001\\Services\\OptionalManualSvc";
        sys.ensure(s3);
        sys.set(s3, "Type", reg_dword(0x10));
        sys.set(s3, "Start", reg_dword(3));
        sys.set(s3, "ImagePath", reg_string("C:\\Windows\\System32\\optional_not_installed.exe"));

        img.hives["SYSTEM"] = sys.finish();
    }

    const auto diag = diagnose_boot_image(img);
    CHECK(!diag["healthy"].asBool());
    CHECK(diag["services"]["broken_count"].asUInt64() == 2);
    CHECK(has_issue_code(diag, "broken_service"));
}

void test_hibernated_and_unclean_journal_combined() {
    auto img = make_clean_arm64_image();
    img.ntfs.in_use_state = kBootDiagNtfsJournalOpen | kBootDiagNtfsHibernated;
    img.ntfs.hiberfil_present = true;
    img.ntfs.hiberfil_bytes = 4096;
    img.put_ntfs("/hiberfil.sys", Bytes(4096, 0x5A));
    const Bytes orig_sys =
        build_system_hive(3u, 0x0d000005u, "Microsoft Windows Hardware Compatibility Publisher");
    img.hives["SYSTEM"] = orig_sys;

    const auto diag = diagnose_boot_image(img);
    CHECK(!diag["healthy"].asBool());
    CHECK(diag["ntfs"]["state"].asString() == "hibernated_journal_open");
    CHECK(diag["ntfs"]["hibernated"].asBool());
    CHECK(diag["ntfs"]["journal_open"].asBool());
    CHECK(has_issue_code(diag, "ntfs_hibernated"));
    CHECK(has_issue_code(diag, "ntfs_journal_dirty"));

    // 1. --apply --discard-hibernation WITHOUT --discard-journal MUST reject with ntfs_journal_open and zero writes!
    {
        auto copy = img;
        bool threw_journal_open = false;
        try {
            (void)repair_boot_image(copy, RepairBootOptions{/*apply=*/true, /*discard_hibernation=*/true,
                                                            /*allow_testsigning=*/false, /*discard_journal=*/false});
        } catch (const UserError &e) {
            threw_journal_open = (e.code == "ntfs_journal_open");
        }
        CHECK(threw_journal_open);
        CHECK(copy.mutation_count == 0);
        CHECK(copy.has_ntfs_file("/hiberfil.sys"));
        CHECK(copy.ntfs.in_use_state == (kBootDiagNtfsJournalOpen | kBootDiagNtfsHibernated));
        CHECK(copy.hives.at("SYSTEM") == orig_sys);
    }

    // 2. --apply --discard-journal WITHOUT --discard-hibernation resets journal ONLY and preserves hiberfil.sys!
    {
        auto copy = img;
        const auto rep = repair_boot_image(copy, RepairBootOptions{true, false, false, true});
        CHECK(rep["applied"].asBool());
        CHECK(copy.ntfs.in_use_state == kBootDiagNtfsHibernated);
        CHECK(copy.has_ntfs_file("/hiberfil.sys"));
        CHECK(copy.hives.at("SYSTEM") == orig_sys);
        CHECK(has_action(rep, "clear_ntfs_dirty", "applied"));
        CHECK(has_action(rep, "discard_hibernation", "skipped_requires_opt_in"));
        CHECK(has_action(rep, "repair_storage_driver_start", "blocked_by_hibernation"));
    }

    // 3. --apply --discard-hibernation --discard-journal clears both and repairs SYSTEM hive!
    {
        auto copy = img;
        const auto rep = repair_boot_image(copy, RepairBootOptions{true, true, false, true});
        CHECK(rep["applied"].asBool());
        CHECK(rep["healthy_after"].asBool());
        CHECK(copy.ntfs.in_use_state == kBootDiagNtfsClosed);
        CHECK(!copy.has_ntfs_file("/hiberfil.sys"));
        CHECK(has_action(rep, "clear_ntfs_dirty", "applied"));
        CHECK(has_action(rep, "discard_hibernation", "applied"));
        CHECK(has_action(rep, "repair_storage_driver_start", "applied"));
    }
}

void test_fast_startup_clean_lfs2_hibernation() {
    auto img = make_clean_arm64_image();
    img.ntfs.in_use_state = kBootDiagNtfsHibernated | kBootDiagNtfsCachedLfs2;
    img.ntfs.hiberfil_present = true;
    img.ntfs.hiberfil_bytes = 4096;
    img.put_ntfs("/hiberfil.sys", Bytes(4096, 0x5A));
    const Bytes orig_sys =
        build_system_hive(3u, 0x0d000005u, "Microsoft Windows Hardware Compatibility Publisher");
    img.hives["SYSTEM"] = orig_sys;

    const auto diag = diagnose_boot_image(img);
    CHECK(!diag["healthy"].asBool());
    CHECK(diag["ntfs"]["state"].asString() == "hibernated");
    CHECK(diag["ntfs"]["hibernated"].asBool());
    CHECK(!diag["ntfs"]["journal_open"].asBool());
    CHECK(has_issue_code(diag, "ntfs_hibernated"));
    CHECK(!has_issue_code(diag, "ntfs_journal_dirty"));

    // Fast startup (clean LFS 2.0 + hiberfil.sys) MUST clear with --discard-hibernation alone!
    const auto rep = repair_boot_image(img, RepairBootOptions{true, true, false, false});
    CHECK(rep["applied"].asBool());
    CHECK(rep["healthy_after"].asBool());
    CHECK(img.ntfs.in_use_state == kBootDiagNtfsClosed);
    CHECK(!img.has_ntfs_file("/hiberfil.sys"));
    CHECK(has_action(rep, "discard_hibernation", "applied"));
    CHECK(has_action(rep, "repair_storage_driver_start", "applied"));
}

void test_ntfs_probe_unknown_fails_closed() {
    auto img = make_clean_arm64_image();
    img.ntfs.in_use_state = 4; // WT_NTFS_UNKNOWN
    const Bytes orig_sys =
        build_system_hive(3u, 0x0d000005u, "Microsoft Windows Hardware Compatibility Publisher");
    img.hives["SYSTEM"] = orig_sys;

    const auto diag = diagnose_boot_image(img);
    CHECK(!diag["healthy"].asBool());
    CHECK(diag["ntfs"]["state"].asString() == "unknown");
    CHECK(diag["ntfs"]["probe_failed"].asBool());
    CHECK(diag["ntfs"]["blocks_offline_repair"].asBool());
    CHECK(has_issue_code(diag, "ntfs_probe_failed"));

    const auto rep = repair_boot_image(img, RepairBootOptions{true, true, true, true});
    CHECK(!rep["applied"].asBool());
    CHECK(!rep["mutated"].asBool());
    CHECK(img.mutation_count == 0);
    CHECK(img.hives.at("SYSTEM") == orig_sys);
    CHECK(has_action(rep, "repair_storage_driver_start", "blocked_by_ntfs_probe_error"));
}

} // namespace

int main() {
    test_clean_image();
    test_disabled_viostor_repair_and_system_backup();
    test_dual_boot_esp_preserved_and_missing_corrupt_repaired();
    test_bcd_vhd_ramdisk_crossdisk_untouched();
    test_opt_in_hibernation_and_testsigning_and_backups();
    test_pagedu64_minidump_parsing();
    test_dry_run_no_mutation_and_full_apply();
    test_broken_services_detection();
    test_hibernated_and_unclean_journal_combined();
    test_fast_startup_clean_lfs2_hibernation();
    test_ntfs_probe_unknown_fails_closed();
    std::cout << "boot_diag_test: OK\n";
    return 0;
}
