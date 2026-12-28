// SPDX-License-Identifier: GPL-3.0-or-later
// Offline deployment, inspection, and safe removal of Windows Code Integrity
// SiPolicy.p7b (PKCS#7 v1) + valinet/ssde (Custom Kernel Signers) for UEFI
// Secure Boot without BCD testsigning (#4).
#include "sipolicy.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#ifndef WINTOOL_SIPOLICY_CORE_ONLY
#include "bcd.hpp"
#include "disk.hpp"
#include "hive_edit.hpp"
#include "psf.hpp"
#include "servicing_disk.hpp"
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <openssl/evp.h>
#include <sstream>
#include <system_error>
#include <unistd.h>

namespace fs = std::filesystem;
#endif

namespace {
using S = std::string;
using J = Json::Value;
using Bytes = std::vector<uint8_t>;

constexpr const char *kEspSiPolicyPath = "EFI\\Microsoft\\Boot\\SiPolicy.p7b";
constexpr const char *kWinSiPolicyPath = "/Windows/System32/CodeIntegrity/SiPolicy.p7b";
constexpr const char *kSsdeDriverPath = "/Windows/System32/drivers/ssde.sys";
constexpr const char *kSsdeEnablePath = "/Windows/System32/ssde_enable.exe";
constexpr const char *kSsdeQueryPath = "/Windows/System32/ssde_query.exe";
constexpr const char *kBcdPath = "EFI\\Microsoft\\Boot\\BCD";
constexpr const char *kCksPolicyName = "CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners";
constexpr const char *kBootMgrGuid = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
constexpr uint16_t kProductPolicyDwordType = 4;

void require(bool ok, const S &why) {
    if (!ok)
        throw std::runtime_error(why);
}

#ifndef WINTOOL_SIPOLICY_CORE_ONLY
S sha256_hex(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> digest{};
    unsigned int len = 0;
    require(EVP_Digest(data.data(), data.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1 && len == 32,
            "EVP_Digest(SHA256) failed");
    static constexpr char kHex[] = "0123456789abcdef";
    S out;
    out.reserve(64);
    for (uint8_t b : digest) {
        out += kHex[b >> 4];
        out += kHex[b & 0x0f];
    }
    return out;
}

Bytes read_host_file(const S &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    require(in.good(), "cannot open host file: " + path);
    const auto sz = in.tellg();
    require(sz >= 0 && sz <= (64LL << 20), "host file size out of range: " + path);
    Bytes out(static_cast<size_t>(sz));
    in.seekg(0);
    if (sz > 0)
        require(bool(in.read(reinterpret_cast<char *>(out.data()), sz)), "cannot read host file: " + path);
    return out;
}
#endif

// Parse ASN.1 DER TLV header; returns {tag, content_span, total_tlv_bytes} or nullopt.
struct DerTlv {
    uint8_t tag = 0;
    std::span<const uint8_t> content;
    size_t consumed = 0;
};

std::optional<DerTlv> parse_der_tlv(std::span<const uint8_t> buf) {
    if (buf.size() < 2)
        return std::nullopt;
    const uint8_t tag = buf[0];
    size_t pos = 1;
    size_t len = 0;
    if ((buf[pos] & 0x80) == 0) {
        len = buf[pos++];
    } else {
        const size_t nbytes = buf[pos++] & 0x7f;
        if (nbytes == 0 || nbytes > 4 || pos + nbytes > buf.size())
            return std::nullopt;
        for (size_t i = 0; i < nbytes; ++i)
            len = (len << 8) | buf[pos++];
    }
    if (pos + len > buf.size())
        return std::nullopt;
    return DerTlv{tag, buf.subspan(pos, len), pos + len};
}

// Returns SignedData.version (1 for PKCS#7 v1, 3 for RFC 5652 v3) or -1 if not DER SignedData.
int pkcs7_signed_data_version(std::span<const uint8_t> der) {
    static constexpr uint8_t kOidSignedData[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
    auto ci = parse_der_tlv(der);
    if (!ci || ci->tag != 0x30)
        return -1;
    auto oid = parse_der_tlv(ci->content);
    if (!oid || oid->tag != 0x06 || oid->content.size() != sizeof(kOidSignedData) ||
        std::memcmp(oid->content.data(), kOidSignedData, sizeof(kOidSignedData)) != 0)
        return -1;
    auto rest = ci->content.subspan(oid->consumed);
    auto ctx0 = parse_der_tlv(rest);
    if (!ctx0 || ctx0->tag != 0xa0)
        return -1;
    auto sd = parse_der_tlv(ctx0->content);
    if (!sd || sd->tag != 0x30)
        return -1;
    auto ver = parse_der_tlv(sd->content);
    if (!ver || ver->tag != 0x02 || ver->content.size() != 1)
        return -1;
    return int(ver->content[0]);
}

uint16_t get_u16(std::span<const uint8_t> b, size_t at) {
    return uint16_t(b[at] | (uint16_t(b[at + 1]) << 8));
}
uint32_t get_u32(std::span<const uint8_t> b, size_t at) {
    return uint32_t(get_u16(b, at)) | (uint32_t(get_u16(b, at + 2)) << 16);
}
void put_u16(std::vector<uint8_t> &b, size_t at, uint16_t v) {
    b[at] = uint8_t(v);
    b[at + 1] = uint8_t(v >> 8);
}
void put_u32(std::vector<uint8_t> &b, size_t at, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        b[at + i] = uint8_t(v >> (8 * i));
}

struct PolicyEntry {
    S name;
    uint16_t type = 0;
    uint32_t flags = 0;
    uint32_t reserved = 0;
    Bytes data;
};

struct ParsedProductPolicy {
    std::vector<PolicyEntry> entries;
    Bytes trailer;
};

ParsedProductPolicy parse_product_policy(std::span<const uint8_t> blob) {
    require(blob.size() >= 20 && get_u32(blob, 0) == blob.size() && get_u32(blob, 16) == 1 &&
                uint64_t(20) + get_u32(blob, 4) + get_u32(blob, 8) == blob.size(),
            "unsupported ProductPolicy layout");
    const size_t end = 20 + get_u32(blob, 4);
    ParsedProductPolicy parsed;
    for (size_t p = 20; p < end;) {
        require(p + 16 <= end, "truncated ProductPolicy entry");
        const size_t size = get_u16(blob, p);
        const size_t nsize = get_u16(blob, p + 2);
        const uint16_t type = get_u16(blob, p + 4);
        const size_t dsize = get_u16(blob, p + 6);
        require(size >= 16 + nsize + dsize && p + size <= end && (nsize % 2) == 0, "invalid ProductPolicy entry");
        S name;
        name.reserve(nsize / 2);
        for (size_t i = 0; i < nsize; i += 2) {
            require(blob[p + 17 + i] == 0 && blob[p + 16 + i] >= 0x20 && blob[p + 16 + i] < 0x7f,
                    "non-ASCII ProductPolicy name");
            name += char(blob[p + 16 + i]);
        }
        PolicyEntry e;
        e.name = std::move(name);
        e.type = type;
        e.flags = get_u32(blob, p + 8);
        e.reserved = get_u32(blob, p + 12);
        e.data.assign(blob.begin() + p + 16 + nsize, blob.begin() + p + 16 + nsize + dsize);
        parsed.entries.push_back(std::move(e));
        p += size;
    }
    parsed.trailer.assign(blob.begin() + end, blob.end());
    return parsed;
}

Bytes serialize_product_policy(const ParsedProductPolicy &parsed) {
    Bytes values;
    for (const auto &e : parsed.entries) {
        const size_t nsize = e.name.size() * 2;
        const size_t dsize = e.data.size();
        require(nsize <= 0xffff && dsize <= 0xffff, "oversized ProductPolicy entry: " + e.name);
        const size_t entry_size = (16 + nsize + dsize + 4) & ~size_t(3);
        Bytes row(entry_size, 0);
        put_u16(row, 0, uint16_t(entry_size));
        put_u16(row, 2, uint16_t(nsize));
        put_u16(row, 4, e.type);
        put_u16(row, 6, uint16_t(dsize));
        put_u32(row, 8, e.flags);
        put_u32(row, 12, e.reserved);
        for (size_t i = 0; i < e.name.size(); ++i)
            row[16 + i * 2] = uint8_t(e.name[i]);
        std::copy(e.data.begin(), e.data.end(), row.begin() + 16 + nsize);
        values.insert(values.end(), row.begin(), row.end());
    }
    Bytes out(20, 0);
    out.insert(out.end(), values.begin(), values.end());
    out.insert(out.end(), parsed.trailer.begin(), parsed.trailer.end());
    put_u32(out, 0, uint32_t(out.size()));
    put_u32(out, 4, uint32_t(values.size()));
    put_u32(out, 8, uint32_t(parsed.trailer.size()));
    put_u32(out, 12, 0);
    put_u32(out, 16, 1);
    return out;
}

std::optional<uint32_t> read_product_policy_u32(std::span<const uint8_t> blob, std::string_view key) {
    auto parsed = parse_product_policy(blob);
    for (const auto &e : parsed.entries) {
        if (e.name == key) {
            if (e.data.size() >= 4)
                return get_u32(e.data, 0);
            return std::nullopt;
        }
    }
    return std::nullopt;
}

S read_product_policy_text(std::span<const uint8_t> blob, std::string_view key) {
    S out;
    for (const auto &e : parse_product_policy(blob).entries)
        if (e.name == key && e.type == 1)
            for (size_t i = 0; i + 1 < e.data.size() && get_u16(e.data, i); i += 2)
                out += get_u16(e.data, i) < 127 ? char(e.data[i]) : '?';
    return out;
}

Bytes set_product_policy_u32(std::span<const uint8_t> blob, std::string_view key, uint32_t val) {
    auto parsed = parse_product_policy(blob);
    Bytes le4 = {uint8_t(val), uint8_t(val >> 8), uint8_t(val >> 16), uint8_t(val >> 24)};
    auto it = std::find_if(parsed.entries.begin(), parsed.entries.end(), [&](const PolicyEntry &e) { return e.name == key; });
    if (it != parsed.entries.end()) {
        it->type = kProductPolicyDwordType;
        it->data = std::move(le4);
    } else {
        PolicyEntry ne;
        ne.name = S(key);
        ne.type = kProductPolicyDwordType;
        ne.flags = 0;
        ne.reserved = 0;
        ne.data = std::move(le4);
        // Windows does not keep them in order everywhere: in its place where there is one, else last.
        const auto less = [](const PolicyEntry &a, const PolicyEntry &b) { return a.name < b.name; };
        if (std::is_sorted(parsed.entries.begin(), parsed.entries.end(), less))
            it = std::lower_bound(parsed.entries.begin(), parsed.entries.end(), ne, less);
        parsed.entries.insert(it, std::move(ne));
    }
    return serialize_product_policy(parsed);
}

#ifndef WINTOOL_SIPOLICY_CORE_ONLY
std::optional<uint32_t> read_dword(const std::optional<HiveValue> &v) {
    if (!v || v->type != 4 || v->bytes.size() != 4)
        return std::nullopt;
    return get_u32(v->bytes, 0);
}

S control_set_name(const HiveEdit &sys) {
    const auto cur = read_dword(sys.has_key("Select") ? sys.read("Select", "Current") : std::nullopt);
    require(cur && *cur >= 1 && *cur <= 999, "SYSTEM hive has no Select\\Current");
    char buf[24];
    std::snprintf(buf, sizeof(buf), "ControlSet%03u", unsigned(*cur));
    return buf;
}

S find_default_bcd_loader(const HiveEdit &bcd) {
    const S bm_def = S("Objects\\") + kBootMgrGuid + "\\Elements\\23000003";
    if (bcd.has_key(bm_def)) {
        if (auto v = bcd.read(bm_def, "Element"); v && (v->type == 1 || v->type == 2)) {
            S g = reg_text(*v);
            if (!g.empty() && bcd.has_key("Objects\\" + g))
                return g;
        }
    }
    if (bcd.has_key("Objects")) {
        for (const auto &g : bcd.children("Objects")) {
            const S desc = "Objects\\" + g + "\\Description";
            auto t = read_dword(bcd.has_key(desc) ? bcd.read(desc, "Type") : std::nullopt);
            if (t && *t == 0x10200003u) // Windows OS Loader
                return g;
        }
    }
    return {};
}

bool read_bcd_bool(const HiveEdit &bcd, const S &loader, const char *elem_hex) {
    const S key = "Objects\\" + loader + "\\Elements\\" + elem_hex;
    if (!bcd.has_key(key))
        return false;
    auto v = bcd.read(key, "Element");
    return v && !v->bytes.empty() && v->bytes[0] != 0;
}

void set_bcd_bool(HiveEdit &bcd, const S &loader, const char *elem_hex, std::optional<bool> val) {
    const S key = "Objects\\" + loader + "\\Elements\\" + elem_hex;
    if (!val.has_value()) {
        if (bcd.has_key(key))
            bcd.delete_tree(key);
        return;
    }
    bcd.ensure(key);
    bcd.set(key, "Element", HiveValue{3, {uint8_t(*val ? 1 : 0)}});
}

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

J file_status_json(const std::optional<Bytes> &data, bool check_pkcs7) {
    J out;
    out["present"] = data.has_value();
    if (data.has_value()) {
        out["size"] = Json::UInt64(data->size());
        out["sha256"] = sha256_hex(*data);
        if (check_pkcs7) {
            const int ver = pkcs7_signed_data_version(*data);
            out["pkcs7_version"] = ver;
            out["pkcs7_v1"] = (ver == 1);
        }
    }
    return out;
}
#endif // !WINTOOL_SIPOLICY_CORE_ONLY

} // namespace

int sipolicy_pkcs7_version(std::span<const uint8_t> der) {
    return pkcs7_signed_data_version(der);
}

std::optional<uint32_t> sipolicy_read_product_policy_u32(std::span<const uint8_t> blob, std::string_view key) {
    return read_product_policy_u32(blob, key);
}

std::string sipolicy_read_product_policy_text(std::span<const uint8_t> blob, std::string_view key) {
    return read_product_policy_text(blob, key);
}

std::vector<uint8_t> sipolicy_set_product_policy_u32(std::span<const uint8_t> blob, std::string_view key, uint32_t val) {
    return set_product_policy_u32(blob, key, val);
}

#ifndef WINTOOL_SIPOLICY_CORE_ONLY
J image_sipolicy_status(const std::vector<S> &args) {
    require(args.size() == 2, "usage: wintool image sipolicy-status DISK");
    const S &disk = args[1];

    auto not_windows = []() {
        J out;
        out["windows"] = false;
        out["ready"] = false;
        return out;
    };

    // 1. Validate file access & container format first: real I/O errors,
    //    encrypted/corrupt QCOW2, or unsupported container formats must fail.
    //    Then distinguish non-Windows layouts (windows=false) from BitLocker
    //    (-FVE-FS-), corrupt NTFS, or corrupt SYSTEM hive (which must fail).
    Bytes sys_bytes;
    {
        FdGuard fg(disk, O_RDONLY);
        auto raw = open_disk(fg.fd);
        std::optional<Layout> layout;
        try {
            layout.emplace(read_layout(*raw));
        } catch (const std::system_error &) {
            throw;
        } catch (const std::runtime_error &) {
            return not_windows();
        }
        // Inspect the Windows partition boot sector OEM ID (bytes 3..11).
        if (layout->windows.size < 512)
            return not_windows();
        std::array<uint8_t, 512> boot_sector{};
        layout->windows.read(0, boot_sector.data(), boot_sector.size());
        if (std::memcmp(boot_sector.data() + 3, "-FVE-FS-", 8) == 0)
            throw std::runtime_error("Windows volume is BitLocker encrypted (-FVE-FS-)");
        if (std::memcmp(boot_sector.data() + 3, "NTFS    ", 8) != 0)
            return not_windows();
    }

    // Volume is NTFS: corrupt NTFS or I/O errors propagate; missing SYSTEM hive means data-only NTFS.
    const S system_hive = "/Windows/System32/config/SYSTEM";
    if (!read_ntfs_file_opt(disk, system_hive))
        return not_windows();
    {
        // A Windows that needs rescuing was rarely shut down: take in the hive's logs.
        FdGuard fg(disk, O_RDONLY);
        sys_bytes = read_disk_basis(fg.fd, system_hive);
    }

    const auto esp_pol = read_esp_file_opt(disk, kEspSiPolicyPath);
    const auto win_pol = read_ntfs_file_opt(disk, kWinSiPolicyPath);
    const auto ssde_drv = read_ntfs_file_opt(disk, kSsdeDriverPath);

    J out;
    out["windows"] = true;
    out["esp_sipolicy"] = file_status_json(esp_pol, true);
    out["windows_sipolicy"] = file_status_json(win_pol, true);
    const bool match = esp_pol.has_value() && win_pol.has_value() && *esp_pol == *win_pol;
    out["policies_match"] = match;
    out["ssde_driver"] = file_status_json(ssde_drv, false);

    // Inspect SYSTEM hive (Services\ssde + ProductPolicy)
    bool ssde_svc_boot = false;
    bool cks_enabled = false;
    {
        HiveEdit sys(sys_bytes);
        const S cs = control_set_name(sys);

        J svc;
        const S svc_key = cs + "\\Services\\ssde";
        const bool has_svc = sys.has_key(svc_key);
        svc["present"] = has_svc;
        if (has_svc) {
            if (auto st = read_dword(sys.read(svc_key, "Start"))) {
                svc["start"] = Json::UInt64(*st);
                ssde_svc_boot = (*st == 0);
            }
            if (auto tp = read_dword(sys.read(svc_key, "Type")))
                svc["type"] = Json::UInt64(*tp);
            if (auto ip = sys.read(svc_key, "ImagePath"))
                svc["image_path"] = reg_text(*ip);
        }
        out["ssde_service"] = std::move(svc);

        J cks;
        cks["present"] = false;
        cks["enabled"] = false;
        const S pp_key = cs + "\\Control\\ProductOptions";
        if (sys.has_key(pp_key)) {
            if (auto pp = sys.read(pp_key, "ProductPolicy"); pp && pp->type == 3 && !pp->bytes.empty()) {
                try {
                    if (auto v = read_product_policy_u32(pp->bytes, kCksPolicyName)) {
                        cks["present"] = true;
                        cks["value"] = Json::UInt64(*v);
                        cks["enabled"] = (*v != 0);
                        cks_enabled = (*v != 0);
                    }
                } catch (const std::exception &e) {
                    cks["error"] = e.what();
                }
            }
        }
        out["custom_kernel_signers"] = std::move(cks);
    }

    // Inspect ESP BCD
    J bcd_json;
    bool testsigning = false;
    bool nointegrity = false;
    if (auto bcd_bytes = read_esp_file_opt(disk, kBcdPath)) {
        try {
            HiveEdit bcd(*bcd_bytes);
            const S loader = find_default_bcd_loader(bcd);
            bcd_json["present"] = true;
            bcd_json["loader"] = loader;
            if (!loader.empty()) {
                testsigning = read_bcd_bool(bcd, loader, "16000049");
                nointegrity = read_bcd_bool(bcd, loader, "16000048");
            }
            bcd_json["testsigning"] = testsigning;
            bcd_json["nointegritychecks"] = nointegrity;
        } catch (const std::exception &e) {
            bcd_json["present"] = true;
            bcd_json["error"] = e.what();
        }
    } else {
        bcd_json["present"] = false;
    }
    out["bcd"] = std::move(bcd_json);

    const bool esp_v1 = esp_pol && pkcs7_signed_data_version(*esp_pol) == 1;
    out["ready"] = esp_v1 && match && ssde_drv.has_value() && ssde_svc_boot && cks_enabled && !testsigning && !nointegrity;
    return out;
}

J image_deploy_sipolicy(const std::vector<S> &args) {
    const S usage = "usage: wintool image deploy-sipolicy DISK --policy FILE --ssde-dir DIR [--keep-testsigning] [--no-product-policy]";
    require(args.size() >= 6, usage);
    const S &disk = args[1];
    S policy_path;
    S ssde_dir;
    bool keep_testsigning = false;
    bool patch_product_policy = true;

    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--policy" && i + 1 < args.size()) {
            policy_path = args[++i];
        } else if (args[i] == "--ssde-dir" && i + 1 < args.size()) {
            ssde_dir = args[++i];
        } else if (args[i] == "--keep-testsigning") {
            keep_testsigning = true;
        } else if (args[i] == "--no-product-policy") {
            patch_product_policy = false;
        } else {
            throw std::runtime_error("unknown option: " + args[i] + "\n" + usage);
        }
    }
    require(!policy_path.empty() && !ssde_dir.empty(), usage);

    const Bytes policy_bytes = read_host_file(policy_path);
    const int ver = pkcs7_signed_data_version(policy_bytes);
    require(ver == 1,
            "SiPolicy.p7b must be PKCS#7 v1 (SignedData.version=1), got version=" + std::to_string(ver) +
                " (sign with scripts/sign_sipolicy_v1.py)");

    const fs::path ssde_root(ssde_dir);
    const Bytes ssde_sys = read_host_file((ssde_root / "ssde.sys").string());
    std::optional<Bytes> ssde_enable;
    std::optional<Bytes> ssde_query;
    if (fs::is_regular_file(ssde_root / "ssde_enable.exe"))
        ssde_enable = read_host_file((ssde_root / "ssde_enable.exe").string());
    if (fs::is_regular_file(ssde_root / "ssde_query.exe"))
        ssde_query = read_host_file((ssde_root / "ssde_query.exe").string());

    // Register Services\ssde (Boot Start) + patch ProductPolicy in SYSTEM hive
    const auto edit_system = [&](bool write) {
        FdGuard fg(disk, O_RDWR);
        auto raw = open_writable_disk(fg.fd);
        const auto layout = read_layout(*raw);
        ServicingDisk img(layout);
        const Bytes sys_before = img.hive("SYSTEM");
        HiveEdit sys(sys_before);
        const S cs = control_set_name(sys);

        const S svc_key = cs + "\\Services\\ssde";
        sys.ensure(svc_key);
        sys.set(svc_key, "Type", reg_dword(1));
        sys.set(svc_key, "Start", reg_dword(0));
        sys.set(svc_key, "ErrorControl", reg_dword(1));
        sys.set(svc_key, "ImagePath", HiveValue{2, reg_string("System32\\drivers\\ssde.sys").bytes});
        sys.set(svc_key, "Group", reg_string("Boot Bus Extender"));
        sys.set(svc_key, "DisplayName", reg_string("ssde"));

        if (patch_product_policy) {
            const S pp_key = cs + "\\Control\\ProductOptions";
            if (sys.has_key(pp_key)) {
                if (auto pp = sys.read(pp_key, "ProductPolicy"); pp && pp->type == 3 && !pp->bytes.empty()) {
                    Bytes patched = set_product_policy_u32(pp->bytes, kCksPolicyName, 1u);
                    sys.set(pp_key, "ProductPolicy", HiveValue{3, std::move(patched)});
                }
            }
        }

        const Bytes sys_after = sys.finish();
        if (write) {
            img.replace_hive("SYSTEM", sys_before, sys_after);
            raw->sync();
        }
    };

    // What cannot be edited has to show before the first write.
    edit_system(false);
    std::optional<Bytes> bcd_after;
    if (!keep_testsigning) {
        if (auto bcd_bytes = read_esp_file_opt(disk, kBcdPath)) {
            HiveEdit bcd(*bcd_bytes);
            const S loader = find_default_bcd_loader(bcd);
            if (!loader.empty()) {
                set_bcd_bool(bcd, loader, "16000049", std::nullopt);
                set_bcd_bool(bcd, loader, "16000048", std::nullopt);
                if (bcd.changed())
                    bcd_after = bcd.finish();
            }
        }
    }

    // Without Secure Boot Windows still starts with the driver there, but not once the policy is:
    // the policy and testsigning come last.
    write_ntfs_file(disk, kSsdeDriverPath, ssde_sys);
    if (ssde_enable)
        write_ntfs_file(disk, kSsdeEnablePath, *ssde_enable);
    if (ssde_query)
        write_ntfs_file(disk, kSsdeQueryPath, *ssde_query);
    edit_system(true);
    write_ntfs_file(disk, kWinSiPolicyPath, policy_bytes);
    write_esp_file(disk, kEspSiPolicyPath, policy_bytes);
    if (bcd_after)
        write_esp_file(disk, kBcdPath, *bcd_after);

    return image_sipolicy_status({"sipolicy-status", disk});
}

J image_remove_sipolicy(const std::vector<S> &args) {
    const S usage = "usage: wintool image remove-sipolicy DISK [--no-testsigning]";
    require(args.size() >= 2 && args.size() <= 3, usage);
    const S &disk = args[1];
    bool restore_testsigning = true;
    if (args.size() == 3) {
        require(args[2] == "--no-testsigning", usage);
        restore_testsigning = false;
    }

    // Every step can be repeated, so a removal that was cut off is finished by running it again.
    // 1. Remove both SiPolicy.p7b copies: Windows does not start with one of them without Secure Boot
    (void)remove_esp_file(disk, kEspSiPolicyPath);
    (void)remove_ntfs_file(disk, kWinSiPolicyPath);

    // 2. Re-enable BCD testsigning so self-signed VirtIO drivers keep booting
    if (restore_testsigning) {
        if (auto bcd_bytes = read_esp_file_opt(disk, kBcdPath)) {
            HiveEdit bcd(*bcd_bytes);
            const S loader = find_default_bcd_loader(bcd);
            if (!loader.empty()) {
                set_bcd_bool(bcd, loader, "16000049", true);
                if (bcd.changed())
                    write_esp_file(disk, kBcdPath, bcd.finish());
            }
        }
    }

    // 3. Remove Services\ssde and reset CustomKernelSigners BEFORE deleting ssde.sys (#19 order)
    {
        FdGuard fg(disk, O_RDWR);
        auto raw = open_writable_disk(fg.fd);
        const auto layout = read_layout(*raw);
        ServicingDisk img(layout);
        const Bytes sys_before = img.hive("SYSTEM");
        HiveEdit sys(sys_before);
        const S cs = control_set_name(sys);

        const S svc_key = cs + "\\Services\\ssde";
        if (sys.has_key(svc_key))
            sys.delete_tree(svc_key);

        const S pp_key = cs + "\\Control\\ProductOptions";
        if (sys.has_key(pp_key)) {
            if (auto pp = sys.read(pp_key, "ProductPolicy"); pp && pp->type == 3 && !pp->bytes.empty()) {
                try {
                    if (auto cur = read_product_policy_u32(pp->bytes, kCksPolicyName); cur && *cur != 0) {
                        Bytes patched = set_product_policy_u32(pp->bytes, kCksPolicyName, 0u);
                        sys.set(pp_key, "ProductPolicy", HiveValue{3, std::move(patched)});
                    }
                } catch (...) {
                    // Leave non-standard ProductPolicy untouched during rescue removal.
                }
            }
        }

        if (sys.changed()) {
            const Bytes sys_after = sys.finish();
            img.replace_hive("SYSTEM", sys_before, sys_after);
            raw->sync();
        }
    }

    // 4. Remove the files of the driver
    for (const char *path : {kSsdeDriverPath, kSsdeEnablePath, kSsdeQueryPath})
        (void)remove_ntfs_file(disk, path);

    return image_sipolicy_status({"sipolicy-status", disk});
}
#endif // !WINTOOL_SIPOLICY_CORE_ONLY
