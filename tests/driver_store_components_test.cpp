// SPDX-License-Identifier: GPL-3.0-or-later
// Ground-truth unit tests for INF [DDInstall.Components] / AddComponent offline
// DriverDatabase expansion (verified against live Windows 11 26200.9550 Intel
// ipf_cpu.inf, dtt_ext.inf, heci.inf) and DroidVM viosock.inf + droidvm_agent.inf (#99).
#include "driver_inf.hpp"
#include "driver_store.hpp"
#include "hive_edit.hpp"
#include "user_error.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {
using S = std::string;
using Bytes = std::vector<uint8_t>;
constexpr uint32_t kNone = 0xffffffffU;

void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "driver_store_components FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

void put32(Bytes &b, size_t p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        b.at(p + i) = uint8_t(v >> (8 * i));
}
uint32_t get32(const Bytes &b, size_t p) {
    return uint32_t(b.at(p)) | uint32_t(b.at(p + 1)) << 8 | uint32_t(b.at(p + 2)) << 16 | uint32_t(b.at(p + 3)) << 24;
}

// Minimal valid empty Windows registry hive accepted by hivex.
Bytes make_empty_hive() {
    const uint32_t size = 4096;
    Bytes h(4096 + size, 0);
    std::memcpy(h.data(), "regf", 4);
    put32(h, 0x14, 1);
    put32(h, 0x18, 5);
    put32(h, 0x24, 0x20);
    put32(h, 0x28, size);
    const size_t bin = 4096;
    std::memcpy(&h[bin], "hbin", 4);
    put32(h, bin + 8, size);
    const size_t key = bin + 0x20 + 4;
    put32(h, key - 4, uint32_t(-0x58));
    std::memcpy(&h[key], "nk\x2c", 3);
    put32(h, key + 16, kNone);
    put32(h, key + 28, kNone);
    put32(h, key + 32, kNone);
    put32(h, key + 36, 0);
    put32(h, key + 40, kNone);
    put32(h, key + 44, 0x78);
    put32(h, key + 48, kNone);
    h[key + 72] = 4;
    std::memcpy(&h[key + 76], "ROOT", 4);
    const size_t sk = bin + 0x78 + 4;
    put32(h, sk - 4, uint32_t(-0x30));
    std::memcpy(&h[sk], "sk", 2);
    put32(h, sk + 4, 0x78);
    put32(h, sk + 8, 0x78);
    put32(h, sk + 12, 1);
    put32(h, sk + 16, 20);
    put32(h, bin + 0xa8, size - 0xa8);
    uint32_t sum = 0;
    for (size_t i = 0; i < 508; i += 4)
        sum ^= get32(h, i);
    put32(h, 508, sum);
    return h;
}

// Minimal valid self-relative security descriptor (Revision=1, SE_SELF_RELATIVE=0x8000, empty DACL).
Bytes make_minimal_sd() {
    Bytes sd(20 + 8, 0);
    sd[0] = 1;         // Revision
    sd[2] = 0x04;      // SE_DACL_PRESENT
    sd[3] = 0x80;      // SE_SELF_RELATIVE
    put32(sd, 16, 20); // OffsetDacl
    sd[20] = 2;        // ACL_REVISION
    sd[22] = 8;        // AclSize = 8
    return sd;
}

struct FakeDriverStoreVolume final : DriverStoreVolume {
    std::set<S> dirs;
    std::map<S, Bytes> files;

    bool has_directory(const S &dir) const override { return dirs.contains(dir); }
    std::vector<S> list_files(const S &dir) const override {
        std::vector<S> out;
        const S prefix = dir + "/";
        for (const auto &[path, _] : files) {
            if (path.starts_with(prefix) && path.find('/', prefix.size()) == S::npos)
                out.push_back(path.substr(prefix.size()));
        }
        return out;
    }
    std::vector<S> list_subdirs(const S &dir) const override {
        std::vector<S> out;
        const S prefix = dir + "/";
        for (const auto &d : dirs) {
            if (d.starts_with(prefix) && d.find('/', prefix.size()) == S::npos)
                out.push_back(d.substr(prefix.size()));
        }
        return out;
    }
    Bytes directory_security(const S &) const override { return make_minimal_sd(); }
    void directory(const S &dir, std::span<const uint8_t>) override { dirs.insert(dir); }
    void store_file(const S &dir, const S &file, std::span<const uint8_t> data, std::span<const uint8_t>) override {
        files[dir + "/" + file] = Bytes(data.begin(), data.end());
    }
    void replace_file(const S &dir, const S &file, std::span<const uint8_t> data, std::span<const uint8_t> sd) override {
        store_file(dir, file, data, sd);
    }
    Bytes read_file(const S &dir, const S &file) const override { return files.at(dir + "/" + file); }
};

std::vector<S> decode_multi_sz(const std::optional<HiveValue> &v) {
    CHECK(v.has_value() && v->type == 7);
    std::vector<S> out;
    S cur;
    for (size_t i = 0; i + 1 < v->bytes.size(); i += 2) {
        const uint16_t ch = uint16_t(v->bytes[i] | (v->bytes[i + 1] << 8));
        if (ch == 0) {
            if (!cur.empty())
                out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(char(ch));
        }
    }
    return out;
}

uint32_t decode_dword(const std::optional<HiveValue> &v) {
    CHECK(v.has_value() && v->type == 4 && v->bytes.size() == 4);
    return get32(v->bytes, 0);
}

void init_system_hive(HiveEdit &system, const S &arch = "ARM64", bool mark_system_class_critical = true) {
    system.ensure("Select");
    system.set("Select", "Current", reg_dword(1));
    system.ensure("ControlSet001\\Control\\Session Manager\\Environment");
    system.set("ControlSet001\\Control\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE", reg_string(arch));
    system.ensure("DriverDatabase\\DriverPackages");
    if (mark_system_class_critical) {
        const S flag = "ControlSet001\\Control\\Class\\{4d36e97d-e325-11ce-bfc1-08002be10318}"
                       "\\Properties\\{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}\\0009";
        system.ensure(flag);
        system.set(flag, "", {0xffff0011, Bytes{0xff}});
    }
}

void init_drivers_hive(HiveEdit &drivers) {
    drivers.ensure("DriverDatabase\\DriverPackages");
}

void write_file(const fs::path &p, const S &content) {
    std::ofstream ofs(p, std::ios::binary);
    CHECK(bool(ofs));
    ofs.write(content.data(), std::streamsize(content.size()));
}

void assert_no_invented_component_values(const HiveEdit &hive, const S &dev_key) {
    CHECK(!hive.read(dev_key, "ComponentIds").has_value());
    CHECK(!hive.read(dev_key, "HardwareId").has_value());
    CHECK(!hive.read(dev_key, "Flags").has_value());
}

// Ground truth #1: Intel ipf_cpu.inf (Windows 11 26200.9550)
// Configurations\IpfInstall_EF.NTamd64\Devices\IpfEfExtComponent:
//   CompatibleIds = SWC\Generic
//   HardwareIds   = SWC\VID8086_IPFEF_1.0
//   Description   = "Intel(R) Innovation Platform Framework Extensible Framework Component" (literal REG_SZ)
void test_live_ipf_cpu_inf(const fs::path &root) {
    const fs::path pkg_dir = root / "ipf_cpu_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "ipf_cpu.cat", "test-cat");
    write_file(pkg_dir / "ipf_cpu.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %Intel%
CatalogFile = ipf_cpu.cat
DriverVer   = 06/10/2025,2.3.20306.4

[Manufacturer]
%Intel% = Intel,NTamd64

[Intel.NTamd64]
%IpfCpu.DeviceDesc% = IpfInstall_EF.NTamd64, PCI\VEN_8086&DEV_7D03

[IpfInstall_EF.NTamd64]
FeatureScore = F8
AddReg = IpfNumbers

[IpfNumbers]
HKLM,SYSTEM\CurrentControlSet\Control\IpfTest,Plain,0x00010001,7
HKLM,SYSTEM\CurrentControlSet\Control\IpfTest,Kept,0x00010003,0x12345678

[IpfInstall_EF.NTamd64.Services]
AddService = , 0x00000002

[IpfInstall_EF.NTamd64.Components]
AddComponent = IpfEfExtComponent,,IpfEfExtComponent_Install

[IpfEfExtComponent_Install]
ComponentIDs = VID8086_IPFEF_1.0
Description  = "Intel(R) Innovation Platform Framework Extensible Framework Component"

[Strings]
Intel = "Intel Corporation"
IpfCpu.DeviceDesc = "Intel(R) Innovation Platform Framework Processor Participant"
)");

    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty), drivers(empty);
    init_system_hive(system, "AMD64", true);
    init_drivers_hive(drivers);
    FakeDriverStoreVolume vol;

    const auto res = add_driver_package_into(vol, system, software, &drivers, (pkg_dir / "ipf_cpu.inf").string());
    const S pkg = res["driver_store_name"].asString();
    const S cfg = "DriverDatabase\\DriverPackages\\" + pkg + "\\Configurations\\IpfInstall_EF.NTamd64";
    CHECK(!system.has_key(cfg + "\\Components"));

    const auto match = system.read("DriverDatabase\\DeviceIds\\PCI\\VEN_8086&DEV_7D03", res["published_name"].asString());
    CHECK(match && match->type == 3 && match->bytes == (Bytes{1, 0xf8, 0, 0}));
    // A number stays a number when the INF also asks not to overwrite one that is there.
    CHECK(decode_dword(system.read("ControlSet001\\Control\\IpfTest", "Plain")) == 7);
    CHECK(decode_dword(system.read("ControlSet001\\Control\\IpfTest", "Kept")) == 0x12345678);

    const S dev = cfg + "\\Devices\\IpfEfExtComponent";
    CHECK(system.has_key(dev));
    const auto hw = decode_multi_sz(system.read(dev, "HardwareIds"));
    CHECK(hw.size() == 1 && hw[0] == "SWC\\VID8086_IPFEF_1.0");
    const auto compat = decode_multi_sz(system.read(dev, "CompatibleIds"));
    CHECK(compat.size() == 1 && compat[0] == "SWC\\Generic");
    const auto desc = system.read(dev, "Description");
    CHECK(desc && desc->type == 1 &&
          reg_text(*desc) == "Intel(R) Innovation Platform Framework Extensible Framework Component");
    assert_no_invented_component_values(system, dev);
    CHECK(!system.finish().empty());
    std::cout << "PASS: test_live_ipf_cpu_inf\n";
}

// Ground truth #2: Intel dtt_ext.inf (Class=Extension, Windows 11 26200.9550)
// Configurations\DttExtInstall.NTamd64\Devices\{bc7814a1-a80e-44b3-87c6-652eac676387}#DttExtComponent
void test_live_dtt_ext_inf(const fs::path &root) {
    const fs::path pkg_dir = root / "dtt_ext_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "dtt_ext.cat", "test-cat");
    write_file(pkg_dir / "dtt_ext.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = Extension
ClassGuid   = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
Provider    = %Intel%
ExtensionId = {BC7814A1-A80E-44B3-87C6-652EAC676387}
CatalogFile = dtt_ext.cat
DriverVer   = 06/10/2025,9.0.11900.1

[Manufacturer]
%Intel% = Intel,NTamd64

[Intel.NTamd64]
%DttExt.DeviceDesc% = DttExtInstall.NTamd64, ACPI\INTC1040

[DttExtInstall.NTamd64]

[DttExtInstall.NTamd64.Components]
AddComponent = DttExtComponent,0,DttExtComponent_Install

[DttExtComponent_Install]
ComponentIDs = VID8086_DTT_EXT_1.0
Description  = %DttExtCompDesc%

[Strings]
Intel = "Intel Corporation"
DttExt.DeviceDesc = "Intel(R) Dynamic Tuning Technology Extension"
DttExtCompDesc = "Intel(R) Dynamic Tuning Technology Component"
)");

    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty);
    init_system_hive(system, "AMD64", true);
    FakeDriverStoreVolume vol;

    const auto res = add_driver_package_into(vol, system, software, nullptr, (pkg_dir / "dtt_ext.inf").string());
    const S pkg = res["driver_store_name"].asString();
    const S pub = res["published_name"].asString();
    const S cfg = "DriverDatabase\\DriverPackages\\" + pkg + "\\Configurations\\DttExtInstall.NTamd64";
    CHECK(!system.has_key(cfg + "\\Components"));
    CHECK(!system.has_key(cfg + "\\Devices\\DttExtComponent"));

    const S dev = cfg + "\\Devices\\{bc7814a1-a80e-44b3-87c6-652eac676387}#DttExtComponent";
    CHECK(system.has_key(dev));
    const auto hw = decode_multi_sz(system.read(dev, "HardwareIds"));
    CHECK(hw.size() == 1 && hw[0] == "SWC\\VID8086_DTT_EXT_1.0");
    const auto compat = decode_multi_sz(system.read(dev, "CompatibleIds"));
    CHECK(compat.size() == 1 && compat[0] == "SWC\\Generic");
    const auto desc = system.read(dev, "Description");
    CHECK(desc && desc->type == 1 &&
          reg_text(*desc) == "@" + pub + ",%DttExtCompDesc%;Intel(R) Dynamic Tuning Technology Component");
    assert_no_invented_component_values(system, dev);
    CHECK(!system.finish().empty());
    std::cout << "PASS: test_live_dtt_ext_inf\n";
}

// Ground truth #3: Intel heci.inf (Windows 11 26200.9550)
// Configurations\TEE_DDI_LKF_x64\Devices\{OEM_DAL_component, OEM_ICLS_component}
// with NO Description written when omitted in INF.
void test_live_heci_inf(const fs::path &root) {
    const fs::path pkg_dir = root / "heci_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "heci.cat", "test-cat");
    write_file(pkg_dir / "heci.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %Intel%
CatalogFile = heci.cat
DriverVer   = 06/10/2025,2448.7.0.0

[Manufacturer]
%Intel% = Intel,NTamd64

[Intel.NTamd64]
%Heci.DeviceDesc% = TEE_DDI_LKF_x64, PCI\VEN_8086&DEV_98E0

[TEE_DDI_LKF_x64]

[TEE_DDI_LKF_x64.Services]
AddService = , 0x00000002

[TEE_DDI_LKF_x64.Components]
AddComponent = OEM_DAL_component,,OEM_DAL_component_Install
AddComponent = OEM_ICLS_component,,OEM_ICLS_component_Install

[OEM_DAL_component_Install]
ComponentIDs = 3C4852D6-D47B-4F46-B05E-B5EDC1AA440E

[OEM_ICLS_component_Install]
ComponentIDs = PROVIDER_INTEL_COMPONENT_ICLSCLIENT

[Strings]
Intel = "Intel"
Heci.DeviceDesc = "Intel(R) Management Engine Interface"
)");

    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty), drivers(empty);
    init_system_hive(system, "AMD64", true);
    init_drivers_hive(drivers);
    FakeDriverStoreVolume vol;

    const auto res = add_driver_package_into(vol, system, software, &drivers, (pkg_dir / "heci.inf").string());
    const S pkg = res["driver_store_name"].asString();
    const S cfg = "DriverDatabase\\DriverPackages\\" + pkg + "\\Configurations\\TEE_DDI_LKF_x64";
    CHECK(!system.has_key(cfg + "\\Components"));

    const S dal = cfg + "\\Devices\\OEM_DAL_component";
    CHECK(system.has_key(dal));
    CHECK(decode_multi_sz(system.read(dal, "HardwareIds")) == std::vector<S>{"SWC\\3C4852D6-D47B-4F46-B05E-B5EDC1AA440E"});
    CHECK(decode_multi_sz(system.read(dal, "CompatibleIds")) == std::vector<S>{"SWC\\Generic"});
    CHECK(!system.read(dal, "Description").has_value());
    assert_no_invented_component_values(system, dal);

    const S icls = cfg + "\\Devices\\OEM_ICLS_component";
    CHECK(system.has_key(icls));
    CHECK(decode_multi_sz(system.read(icls, "HardwareIds")) == std::vector<S>{"SWC\\PROVIDER_INTEL_COMPONENT_ICLSCLIENT"});
    CHECK(decode_multi_sz(system.read(icls, "CompatibleIds")) == std::vector<S>{"SWC\\Generic"});
    CHECK(!system.read(icls, "Description").has_value());
    assert_no_invented_component_values(system, icls);

    CHECK(!system.finish().empty());
    std::cout << "PASS: test_live_heci_inf\n";
}

// DroidVM viosock.inf: DroidVMAgent (%token% indirect Description) + multi-ID dedup + Needs.
void test_viosock_add_component_expansion(const fs::path &root) {
    const fs::path pkg_dir = root / "viosock_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "viosock.cat", "unsigned-test-cat");
    write_file(pkg_dir / "viosock.sys", "fake-sys-image");
    write_file(pkg_dir / "viosock.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %ProviderName%
CatalogFile = viosock.cat
DriverVer   = 12/26/2026,1.0.0.0

[DestinationDirs]
DefaultDestDir = 12

[SourceDisksNames]
1 = %DiskName%,,,""

[SourceDisksFiles]
viosock.sys = 1,,

[Manufacturer]
%ManufacturerName% = Standard,NTARM64

[Standard.NTARM64]
%DeviceDesc% = VirtioSocket_Device.NT, PCI\VEN_1AF4&DEV_1053

[VirtioSocket_Device.NT]
CopyFiles = viosock_CopyFiles

[viosock_CopyFiles]
viosock.sys

[VirtioSocket_Device.NT.Services]
AddService = viosock, 0x00000002, viosock_Service_Inst

[VirtioSocket_Device.NT.Components]
AddComponent = DroidVMAgent,,DroidVMAgent_Component_Install
AddComponent = ExtraHelper, 0, ExtraHelper_Component_Install
Needs = Extra_Local_Components

[Extra_Local_Components]
AddComponent = LocalChild, 0, LocalChild_Component_Install

[DroidVMAgent_Component_Install]
ComponentIDs = VEN_1AF4&DEV_DROIDVM_AGENT
Description  = %DroidVMAgent.Desc%

[ExtraHelper_Component_Install]
ComponentIDs = VEN_1AF4&DEV_EXTRA_A, VEN_1AF4&DEV_EXTRA_B
ComponentIDs = SWC\VEN_1AF4&DEV_EXTRA_C VEN_1AF4&DEV_EXTRA_B
Description  = "Extra Helper Literal Description"

[LocalChild_Component_Install]
ComponentIDs = VEN_1AF4&DEV_LOCAL

[viosock_Service_Inst]
DisplayName    = %ServiceDesc%
ServiceType    = 1
StartType      = 3
ErrorControl   = 1
ServiceBinary  = %12%\viosock.sys

[Strings]
ProviderName      = "Red Hat"
ManufacturerName  = "Red Hat"
DiskName          = "VirtIO Disk"
DeviceDesc        = "VirtIO Socket"
ServiceDesc       = "VirtIO Socket Driver"
DroidVMAgent.Desc = "DroidVM Guest Agent Component"
)");

    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty), drivers(empty);
    init_system_hive(system, "ARM64", true);
    init_drivers_hive(drivers);
    FakeDriverStoreVolume vol;

    const auto res = add_driver_package_into(vol, system, software, &drivers, (pkg_dir / "viosock.inf").string());
    CHECK(res["database"].asString() == "SYSTEM");
    const S pkg = res["driver_store_name"].asString();
    const S pub = res["published_name"].asString();
    const S cfg = "DriverDatabase\\DriverPackages\\" + pkg + "\\Configurations\\VirtioSocket_Device.NT";
    CHECK(!system.has_key(cfg + "\\Components"));

    // 1. DroidVMAgent component with %token% indirect Description
    const S dev1 = cfg + "\\Devices\\DroidVMAgent";
    CHECK(system.has_key(dev1));
    CHECK(decode_multi_sz(system.read(dev1, "HardwareIds")) == std::vector<S>{"SWC\\VEN_1AF4&DEV_DROIDVM_AGENT"});
    CHECK(decode_multi_sz(system.read(dev1, "CompatibleIds")) == std::vector<S>{"SWC\\Generic"});
    const auto desc1 = system.read(dev1, "Description");
    CHECK(desc1 && desc1->type == 1 &&
          reg_text(*desc1) == "@" + pub + ",%DroidVMAgent.Desc%;DroidVM Guest Agent Component");
    assert_no_invented_component_values(system, dev1);

    // 2. ExtraHelper component: multi-line / comma / whitespace / already-SWC-prefixed dedup + literal Description
    const S dev2 = cfg + "\\Devices\\ExtraHelper";
    CHECK(system.has_key(dev2));
    const auto ids2 = decode_multi_sz(system.read(dev2, "HardwareIds"));
    CHECK(ids2 == (std::vector<S>{"SWC\\VEN_1AF4&DEV_EXTRA_A", "SWC\\VEN_1AF4&DEV_EXTRA_B", "SWC\\VEN_1AF4&DEV_EXTRA_C"}));
    CHECK(decode_multi_sz(system.read(dev2, "CompatibleIds")) == std::vector<S>{"SWC\\Generic"});
    const auto desc2 = system.read(dev2, "Description");
    CHECK(desc2 && desc2->type == 1 && reg_text(*desc2) == "Extra Helper Literal Description");
    assert_no_invented_component_values(system, dev2);

    // 3. Same-INF Needs section expanded cleanly without Description
    const S dev3 = cfg + "\\Devices\\LocalChild";
    CHECK(system.has_key(dev3));
    CHECK(decode_multi_sz(system.read(dev3, "HardwareIds")) == std::vector<S>{"SWC\\VEN_1AF4&DEV_LOCAL"});
    CHECK(decode_multi_sz(system.read(dev3, "CompatibleIds")) == std::vector<S>{"SWC\\Generic"});
    CHECK(!system.read(dev3, "Description").has_value());
    assert_no_invented_component_values(system, dev3);

    CHECK(!system.finish().empty());
    std::cout << "PASS: test_viosock_add_component_expansion\n";
}

void test_software_component_inf_split_and_nonsplit(const fs::path &root) {
    const fs::path pkg_dir = root / "agent_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "droidvm_agent.cat", "unsigned-agent-cat");
    write_file(pkg_dir / "droidvm-agent.exe", "MZ-fake-arm64-agent-binary");
    write_file(pkg_dir / "droidvm_agent.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = SoftwareComponent
ClassGuid   = {5c4c3332-344d-483c-8739-259e934c9cc8}
Provider    = %ProviderName%
CatalogFile = droidvm_agent.cat
DriverVer   = 12/26/2026,1.0.0.0
PnpLockdown = 1

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = %DiskName%,,,""

[SourceDisksFiles]
droidvm-agent.exe = 1,,

[Manufacturer]
%ManufacturerName% = Standard,NTARM64.10.0...16299,NTamd64.10.0...16299

[Standard.NTARM64.10.0...16299]
%DeviceDesc% = DroidVMAgent_Install, SWC\VEN_1AF4&DEV_DROIDVM_AGENT

[Standard.NTamd64.10.0...16299]
%DeviceDesc% = DroidVMAgent_Install, SWC\VEN_1AF4&DEV_DROIDVM_AGENT

[DroidVMAgent_Install]
CopyFiles = DroidVMAgent_CopyFiles

[DroidVMAgent_CopyFiles]
droidvm-agent.exe,,,0x00000002

[DroidVMAgent_Install.Services]
AddService = , 0x00000002
AddService = DroidVMAgent, 0x00000800, DroidVMAgent_Service_Inst

[DroidVMAgent_Service_Inst]
DisplayName    = %ServiceDisplayName%
Description    = %ServiceDescription%
ServiceType    = 0x00000010
StartType      = 2
ErrorControl   = 1
ServiceBinary  = %13%\droidvm-agent.exe

[Strings]
ProviderName       = "DroidVM"
ManufacturerName   = "DroidVM"
DiskName           = "DroidVM Guest Agent Media"
DeviceDesc         = "DroidVM Guest Agent Component"
ServiceDisplayName = "DroidVM Guest Agent"
ServiceDescription = "Unified DroidVM Guest Agent"
)");

    const Bytes empty = make_empty_hive();

    // 1. Split store (Win11 26100/26200): SoftwareComponent stages cleanly in DRIVERS
    {
        HiveEdit system(empty), software(empty), drivers(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);
        FakeDriverStoreVolume vol;

        const auto res = add_driver_package_into(vol, system, software, &drivers, (pkg_dir / "droidvm_agent.inf").string());
        CHECK(res["database"].asString() == "DRIVERS");
        const S pkg = res["driver_store_name"].asString();
        const S pub = res["published_name"].asString();
        const S repo = "/Windows/System32/DriverStore/FileRepository/" + pkg;
        CHECK(vol.files.contains(repo + "/droidvm-agent.exe"));
        CHECK(vol.files.contains("/Windows/INF/" + pub));
        CHECK(drivers.has_key("DriverDatabase\\DeviceIds\\SWC\\VEN_1AF4&DEV_DROIDVM_AGENT"));
        CHECK(drivers.has_key("DriverDatabase\\DeviceIds\\{5c4c3332-344d-483c-8739-259e934c9cc8}"));
        const uint32_t sf = decode_dword(drivers.read("DriverDatabase\\DriverPackages\\" + pkg, "StatusFlags"));
        CHECK((sf & 0x30u) == 0x30u); // 0x10 CopyFiles | 0x20 DIRID 13
        CHECK(!system.has_key("ControlSet001\\Services\\DroidVMAgent"));
        CHECK(!drivers.finish().empty());
        CHECK(!system.finish().empty());
    }

    // 2. Non-split store (drivers == nullptr): configures directly in SYSTEM
    {
        HiveEdit system(empty), software(empty);
        init_system_hive(system, "ARM64", true);
        FakeDriverStoreVolume vol;

        const auto res = add_driver_package_into(vol, system, software, nullptr, (pkg_dir / "droidvm_agent.inf").string());
        CHECK(res["database"].asString() == "SYSTEM");
        const S pkg = res["driver_store_name"].asString();
        const S pub = res["published_name"].asString();
        const S cfg = "DriverDatabase\\DriverPackages\\" + pkg + "\\Configurations\\DroidVMAgent_Install";
        CHECK(system.has_key(cfg));
        CHECK(!system.read(cfg, "Service").has_value());

        const S svc = "ControlSet001\\Services\\DroidVMAgent";
        CHECK(system.has_key(svc));
        CHECK(decode_dword(system.read(svc, "Type")) == 0x10u);
        CHECK(decode_dword(system.read(svc, "Start")) == 2u);
        CHECK(decode_dword(system.read(svc, "ErrorControl")) == 1u);
        auto img = system.read(svc, "ImagePath");
        CHECK(img && img->type == 2 &&
              reg_text(*img) == "%SystemRoot%\\System32\\DriverStore\\FileRepository\\" + pkg + "\\droidvm-agent.exe");
        auto obj = system.read(svc, "ObjectName");
        CHECK(obj && reg_text(*obj) == "LocalSystem");
        auto disp = system.read(svc, "DisplayName");
        CHECK(disp && reg_text(*disp) == "@" + pub + ",%ServiceDisplayName%;DroidVM Guest Agent");
        const auto owners = decode_multi_sz(system.read(svc, "Owners"));
        CHECK(owners.size() == 1 && owners[0] == pub);
        CHECK(!system.finish().empty());
    }
    std::cout << "PASS: test_software_component_inf_split_and_nonsplit\n";
}

void test_negative_and_edge_cases(const fs::path &root) {
    auto expect_throw = [&](const S &tag, const S &inf_body, const S &needle) {
        const fs::path d = root / tag;
        fs::create_directories(d);
        write_file(d / "bad.cat", "cat");
        write_file(d / "bad.inf", inf_body);
        const Bytes empty = make_empty_hive();
        HiveEdit system(empty), software(empty);
        init_system_hive(system, "ARM64", true);
        FakeDriverStoreVolume vol;
        bool threw = false;
        try {
            (void)add_driver_package_into(vol, system, software, nullptr, (d / "bad.inf").string());
        } catch (const std::runtime_error &e) {
            threw = S(e.what()).find(needle) != S::npos;
            if (!threw)
                std::cerr << "unexpected error for " << tag << ": " << e.what() << '\n';
        }
        CHECK(threw);
    };

    const S header = R"(
[Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider = "Test"
CatalogFile = bad.cat
DriverVer = 12/26/2026,1.0.0.0
[Manufacturer]
"Test" = M,NTARM64
[M.NTARM64]
"Dev" = DevInst, PCI\VEN_1AF4&DEV_9999
[DevInst]
)";

    // A driver Windows cannot use, by its code and details
    auto expect_code = [&](const S &tag, S inf_body, const S &from, const S &to, const S &code, const S &detail, const S &value) {
        if (!from.empty())
            for (size_t at; (at = inf_body.find(from)) != S::npos;)
                inf_body.replace(at, from.size(), to);
        const fs::path d = root / ("code_" + tag);
        fs::create_directories(d);
        write_file(d / "bad.cat", "cat");
        write_file(d / "bad.inf", inf_body);
        const Bytes empty = make_empty_hive();
        HiveEdit system(empty), software(empty);
        init_system_hive(system, "ARM64", true);
        FakeDriverStoreVolume vol;
        try {
            (void)add_driver_package_into(vol, system, software, nullptr, (d / "bad.inf").string());
        } catch (const UserError &e) {
            S found;
            for (const auto &[k, v] : e.details)
                if (k == detail)
                    found = v.text;
            if (e.code != code || found.find(value) == S::npos)
                std::cerr << tag << ": " << e.code << ' ' << detail << '=' << found << ": " << e.what() << '\n';
            CHECK(e.code == code && found.find(value) != S::npos);
            return;
        }
        CHECK(!"no UserError");
    };
    expect_code("arch", header, "NTARM64", "NTamd64", "driver_arch_mismatch", "found", "amd64");
    expect_code("arch2", header, "NTARM64", "NTamd64.10.0", "driver_arch_mismatch", "expected", "arm64");
    expect_code("newer", header, "NTARM64", "NTarm64.10.0...99999", "driver_invalid", "reason", "build 99999");
    expect_code("catalog", header, "CatalogFile = bad.cat", "", "driver_invalid", "reason", "not signed");
    expect_code("file", header, "bad.cat", "gone.cat", "driver_invalid", "reason", "gone.cat is missing");
    expect_code("version", header, "DriverVer = 12/26/2026,1.0.0.0", "", "driver_invalid", "name", "bad.inf");

    // 1. Missing component install section
    expect_throw("missing_sec",
                 header + "[DevInst.Components]\nAddComponent = Foo,,NoSuchSection\n",
                 "missing component install section [NoSuchSection]");

    // 2. Missing ComponentIDs
    expect_throw("missing_ids",
                 header + "[DevInst.Components]\nAddComponent = Foo,,EmptySec\n[EmptySec]\nDescription = \"No IDs\"\n",
                 "without ComponentIDs");

    // 3. Missing component name
    expect_throw("missing_name",
                 header + "[DevInst.Components]\nAddComponent = ,0,Sec\n[Sec]\nComponentIDs = ID1\n",
                 "without a component name");

    // 4. Non-zero Flags rejected cleanly (never guessed)
    expect_throw("nonzero_flags",
                 header + "[DevInst.Components]\nAddComponent = Foo, 0x00000001, Sec\n[Sec]\nComponentIDs = ID1\n",
                 "unsupported non-zero AddComponent flags 1");

    // 5. Extension INF missing ExtensionId rejected cleanly
    expect_throw("ext_missing_id",
                 R"(
[Version]
Signature = "$WINDOWS NT$"
Class = Extension
ClassGuid = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
Provider = "Test"
CatalogFile = bad.cat
DriverVer = 12/26/2026,1.0.0.0
[Manufacturer]
"Test" = M,NTARM64
[M.NTARM64]
"Dev" = DevInst, ACPI\TEST0001
[DevInst]
[DevInst.Components]
AddComponent = Foo,0,Sec
[Sec]
ComponentIDs = ID1
)",
                 "Extension INF AddComponent without ExtensionId");

    std::cout << "PASS: test_negative_and_edge_cases\n";
}

S inf_lower(S s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return s;
}
HiveValue make_multi_sz(const std::vector<S> &items) {
    Bytes b;
    for (const auto &s : items) {
        for (char c : s) {
            b.push_back(uint8_t(c));
            b.push_back(0);
        }
        b.push_back(0);
        b.push_back(0);
    }
    b.push_back(0);
    b.push_back(0);
    return {7, std::move(b)};
}

void test_component_reinstall_marking_on_existing_enum(const fs::path &root) {
    const fs::path viosock_dir = root / "reinst_viosock";
    fs::create_directories(viosock_dir);
    write_file(viosock_dir / "viosock.cat", "cat");
    write_file(viosock_dir / "viosock.sys", "sys");
    write_file(viosock_dir / "viosock.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = "Red Hat"
CatalogFile = viosock.cat
DriverVer   = 12/26/2026,1.0.0.0

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
viosock.sys = 1,,

[Manufacturer]
"Red Hat" = VirtioSocket,NTARM64.10.0...16299

[VirtioSocket.NTARM64.10.0...16299]
"VirtIO Socket" = VirtioSocket_Device, PCI\VEN_1AF4&DEV_1053&SUBSYS_11001AF4&REV_01, PCI\VEN_1AF4&DEV_1053

[VirtioSocket_Device.NT]
CopyFiles = Drivers_Dir

[Drivers_Dir]
viosock.sys

[VirtioSocket_Device.NT.Services]
AddService = VirtioSocket, 0x00000002, VirtioSocket_Service_Inst

[VirtioSocket_Device.NT.Components]
AddComponent = DroidVMAgent,,DroidVMAgent_Component_Install

[DroidVMAgent_Component_Install]
ComponentIDs = VEN_1AF4&DEV_DROIDVM_AGENT
Description  = "DroidVM Guest Agent Component"

[VirtioSocket_Service_Inst]
ServiceType   = 1
StartType     = 3
ErrorControl  = 1
ServiceBinary = %13%\viosock.sys
)");

    const fs::path plain_dir = root / "reinst_plain";
    fs::create_directories(plain_dir);
    write_file(plain_dir / "plain.cat", "cat");
    write_file(plain_dir / "plain.sys", "sys");
    write_file(plain_dir / "plain.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = "Red Hat"
CatalogFile = plain.cat
DriverVer   = 12/26/2026,1.0.0.0

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
plain.sys = 1,,

[Manufacturer]
"Red Hat" = Plain,NTARM64.10.0...16299

[Plain.NTARM64.10.0...16299]
"Plain VirtIO" = Plain_Device, PCI\VEN_1AF4&DEV_1053

[Plain_Device.NT]
CopyFiles = Drivers_Dir

[Drivers_Dir]
plain.sys

[Plain_Device.NT.Services]
AddService = PlainVirt, 0x00000002, Plain_Service_Inst

[Plain_Service_Inst]
ServiceType   = 1
StartType     = 3
ErrorControl  = 1
ServiceBinary = %13%\plain.sys
)");

    const Bytes empty = make_empty_hive();

    // 1. Already-booted hive with matching viosock instance (ConfigFlags=0), matching CompatibleIDs instance
    //    (ConfigFlags=0x40), already-marked instance (ConfigFlags=0x20), and unrelated PCI device (ConfigFlags=0).
    {
        HiveEdit system(empty), software(empty), drivers(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);

        const S viosock_inst = "ControlSet001\\Enum\\PCI\\VEN_1AF4&DEV_1053&SUBSYS_10531AF4&REV_01\\3&11583659&0&58";
        system.ensure(viosock_inst);
        system.set(viosock_inst, "HardwareID",
                   make_multi_sz({"PCI\\VEN_1AF4&DEV_1053&SUBSYS_10531AF4&REV_01", "pci\\ven_1af4&dev_1053"}));
        system.set(viosock_inst, "ConfigFlags", reg_dword(0));

        const S compat_inst = "ControlSet001\\Enum\\PCI\\VEN_1AF4&DEV_1053&SUBSYS_99991AF4&REV_01\\3&11583659&0&59";
        system.ensure(compat_inst);
        system.set(compat_inst, "HardwareID", make_multi_sz({"PCI\\VEN_1AF4&DEV_1053&SUBSYS_99991AF4&REV_01"}));
        system.set(compat_inst, "CompatibleIDs", make_multi_sz({"PCI\\VEN_1AF4&DEV_1053"}));
        system.set(compat_inst, "ConfigFlags", reg_dword(0x40));

        const S already_inst = "ControlSet001\\Enum\\PCI\\VEN_1AF4&DEV_1053&SUBSYS_11001AF4&REV_01\\3&11583659&0&5a";
        system.ensure(already_inst);
        system.set(already_inst, "HardwareID", make_multi_sz({"PCI\\VEN_1AF4&DEV_1053&SUBSYS_11001AF4&REV_01"}));
        system.set(already_inst, "ConfigFlags", reg_dword(0x20));

        const S unrelated_inst = "ControlSet001\\Enum\\PCI\\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\\3&11583659&0&10";
        system.ensure(unrelated_inst);
        system.set(unrelated_inst, "HardwareID", make_multi_sz({"PCI\\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01", "PCI\\VEN_1AF4&DEV_1041"}));
        system.set(unrelated_inst, "ConfigFlags", reg_dword(0));

        FakeDriverStoreVolume vol;
        const auto res = add_driver_package_into(vol, system, software, &drivers, (viosock_dir / "viosock.inf").string());
        CHECK(res.isMember("reinstall_marked") && res["reinstall_marked"].isArray());
        CHECK(res["reinstall_marked"].size() == 2);
        CHECK(res["reinstall_marked"][0].asString() == "PCI\\VEN_1AF4&DEV_1053&SUBSYS_10531AF4&REV_01\\3&11583659&0&58");
        CHECK(res["reinstall_marked"][1].asString() == "PCI\\VEN_1AF4&DEV_1053&SUBSYS_99991AF4&REV_01\\3&11583659&0&59");

        CHECK(decode_dword(system.read(viosock_inst, "ConfigFlags")) == 0x20u);
        CHECK(decode_dword(system.read(compat_inst, "ConfigFlags")) == 0x60u);
        CHECK(decode_dword(system.read(already_inst, "ConfigFlags")) == 0x20u);
        CHECK(decode_dword(system.read(unrelated_inst, "ConfigFlags")) == 0u);
        CHECK(!system.finish().empty());
    }

    // 2. Fresh unbooted WIM image without Enum key -> succeeds cleanly with empty reinstall_marked
    {
        HiveEdit system(empty), software(empty), drivers(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);
        CHECK(!system.has_key("ControlSet001\\Enum"));
        FakeDriverStoreVolume vol;
        const auto res = add_driver_package_into(vol, system, software, &drivers, (viosock_dir / "viosock.inf").string());
        CHECK(res.isMember("reinstall_marked") && res["reinstall_marked"].isArray() && res["reinstall_marked"].empty());
        CHECK(!system.has_key("ControlSet001\\Enum"));
        CHECK(!system.finish().empty());
    }

    // 3. A driver without .Components (12/26/2026, 1.0.0.0, for PCI\VEN_1AF4&DEV_1053): only the devices that it suits
    //    better than what drives them now
    {
        HiveEdit system(empty), software(empty), drivers(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);
        const S exact = "PCI\\VEN_1AF4&DEV_1053&SUBSYS_00011AF4", plain = "PCI\\VEN_1AF4&DEV_1053", generic = "PCI\\CC_0780";
        struct Case {
            const char *name, *installed_for; // the ID its driver matched; none without a driver
            uint16_t year;
            const char *version;
            uint32_t start;    // of its service
            uint8_t feature;   // of its driver
            char expected;     // m: marked, b: bound here as Windows starts from it, -: neither
        };
        const std::vector<Case> cases = {
            {"none", nullptr, 0, "", 3, 0xff, 'm'},
            {"same", plain.c_str(), 2026, "1.0.0.0", 3, 0xff, '-'},
            {"older_version", plain.c_str(), 2026, "0.9.65535.1", 3, 0xff, 'm'},
            {"newer_version", plain.c_str(), 2026, "1.0.0.1", 3, 0xff, '-'},
            {"older_date", plain.c_str(), 2025, "9.0.0.0", 3, 0xff, 'm'},
            {"newer_date", plain.c_str(), 2027, "0.1.0.0", 3, 0xff, '-'},
            {"worse_id", generic.c_str(), 2027, "9.0.0.0", 3, 0xff, 'm'},
            {"better_id", exact.c_str(), 2020, "0.1.0.0", 3, 0xff, '-'},
            {"better_feature", plain.c_str(), 2020, "0.1.0.0", 3, 0x10, '-'},
            {"starts_windows", plain.c_str(), 2025, "0.9.0.0", 0, 0xff, 'b'},
            {"starts_windows_same", plain.c_str(), 2026, "1.0.0.0", 0, 0xff, '-'},
            {"unsigned", exact.c_str(), 2027, "9.0.0.0", 3, 0xff, 'm'},
        };
        const S bus = "ControlSet001\\Enum\\PCI\\VEN_1AF4&DEV_1053&SUBSYS_00011AF4\\";
        unsigned n = 0;
        for (const auto &c : cases) {
            const S number = (n < 10 ? "000" : "00") + std::to_string(n), inst = bus + c.name, inf = "oem1" + number + ".inf";
            ++n;
            system.ensure(inst);
            system.set(inst, "HardwareID", make_multi_sz({exact, plain}));
            system.set(inst, "CompatibleIDs", make_multi_sz({generic}));
            system.set(inst, "ConfigFlags", reg_dword(0));
            if (!c.installed_for)
                continue;
            const S cls = "{4d36e97d-e325-11ce-bfc1-08002be10318}\\" + number, key = "ControlSet001\\Control\\Class\\" + cls;
            const auto packed = driver_package_version({"{4d36e97d-e325-11ce-bfc1-08002be10318}", 12, 26, c.year, {}}, 0);
            system.ensure(key);
            system.set(inst, "Driver", reg_string(cls));
            system.set(inst, "Service", reg_string(S("svc") + c.name));
            system.set(key, "InfPath", reg_string(inf));
            system.set(key, "MatchingDeviceId", reg_string(inf_lower(c.installed_for)));
            system.set(key, "DriverVersion", reg_string(c.version));
            system.set(key, "DriverDateData", {3, Bytes(packed.begin() + 24, packed.begin() + 32)});
            system.ensure(S("ControlSet001\\Services\\svc") + c.name);
            system.set(S("ControlSet001\\Services\\svc") + c.name, "Start", reg_dword(c.start));
            const S ids = S("DriverDatabase\\DeviceIds\\") + c.installed_for;
            drivers.ensure(ids);
            drivers.set(ids, inf, {3, Bytes{1, c.feature, 0, 0}});
            const S package = "DriverDatabase\\DriverPackages\\" + inf + "_arm64_1", file = "DriverDatabase\\DriverInfFiles\\" + inf;
            drivers.ensure(package);
            drivers.set(package, "SignerScore", reg_dword(S(c.name) == "unsigned" ? 0x80000000u : 0x0d000004u));
            drivers.ensure(file);
            drivers.set(file, "Active", reg_string(inf + "_arm64_1"));
        }

        FakeDriverStoreVolume vol;
        const auto res = add_driver_package_into(vol, system, software, &drivers, (plain_dir / "plain.inf").string());
        std::set<S> marked, bound;
        for (const auto &id : res["reinstall_marked"])
            marked.insert(id.asString());
        for (const auto &id : res["bound"])
            bound.insert(id.asString());
        CHECK(res["update_in_windows"].isArray() && res["update_in_windows"].empty());
        for (const auto &c : cases) {
            const S id = "PCI\\VEN_1AF4&DEV_1053&SUBSYS_00011AF4\\" + S(c.name);
            const char got = marked.contains(id) ? 'm' : bound.contains(id) ? 'b' : '-';
            if (got != c.expected)
                std::cerr << c.name << ": " << got << "\n";
            CHECK(got == c.expected);
            CHECK(decode_dword(system.read(bus + c.name, "ConfigFlags")) == (c.expected == 'm' ? 0x20u : 0u));
        }
        CHECK(!system.finish().empty());
    }

    std::cout << "PASS: test_component_reinstall_marking_on_existing_enum\n";
}

} // namespace

// A device that Windows starts from gets the new driver at once. What Windows itself writes there was compared with a
// real update (qctree 5485.930.0.1 -> .2 on a 26200); this has the cases that one had not.
void test_boot_device_bound(const fs::path &root) {
    const fs::path dir = root / "boot_pkg";
    fs::create_directories(dir);
    write_file(dir / "boot.cat", "test-cat");
    write_file(dir / "boot.sys", "MZ new");
    const auto inf = [&](const S &class_guid, const S &associate) {
        return R"([Version]
Signature   = "$WINDOWS NT$"
Class       = Test
ClassGuid   = )" + class_guid + R"(
Provider    = %Maker%
CatalogFile = boot.cat
DriverVer   = 02/03/2026,2.0.0.5

[Manufacturer]
%Maker% = Models,NTarm64

[Models.NTarm64]
%Boot.On% = On, ACPI\BOOT0001&ON
%Boot.Any% = Any, ACPI\BOOT0001

[DestinationDirs]
Files_Windows = 12

[SourceDisksNames]
1 = "Disk",,,

[SourceDisksFiles]
boot.sys = 1

[On.NT]
CopyFiles = Files_Windows
AddReg = On_Class
DelReg = On_Class_Old

[On.NT.HW]
AddReg = On_Device

[On.NT.Services]
AddService = BootSvc, )" + associate + R"(, Service_On

[Any.NT]
CopyFiles = Files_Windows

[Any.NT.Services]
AddService = BootSvc, 2, Service_Any

[Files_Windows]
boot.sys

[On_Class]
HKR,,NewOption,0x10001,7
HKR,,Kept,0x10003,1

[On_Class_Old]
HKR,,OldOption

[On_Device]
HKR,,LowerFilters,0x10000,filter1
HKR,Settings,File,,%13%\data.bin

[Service_On]
ServiceType   = 1
StartType     = 0
ErrorControl  = 1
ServiceBinary = %12%\boot.sys
LoadOrderGroup = Base
AddReg = Params, Params_On

[Service_Any]
ServiceType   = 1
StartType     = 0
ErrorControl  = 1
ServiceBinary = %12%\boot.sys
LoadOrderGroup = Base
AddReg = Params, Params_Any

[Params]
HKR,Parameters,List,0x10008,two,three
HKR,Parameters,UserChoice,0x10003,1

[Params_On]
HKR,Parameters,Mode,0x10001,1

[Params_Any]
HKR,Parameters,Mode,0x10001,0

[Strings]
Maker = "Test Maker"
Boot.On = "Boot Device On"
Boot.Any = "Boot Device"
)";
    };
    const S guid = "{4d36e97d-e325-11ce-bfc1-08002be10318}", other = "{12345678-0000-0000-0000-000000000001}";
    const Bytes empty = make_empty_hive();
    const S dev = "ControlSet001\\Enum\\ACPI\\BOOT0001\\0", svc = "ControlSet001\\Services\\BootSvc";
    // How it is before: driven by version 1 of the package, with something the user chose.
    const auto prepare = [&](Bytes &saved, HiveEdit &software, HiveEdit &drivers, const S &class_guid) {
        HiveEdit system(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);
        const S now = "Microsoft\\Windows NT\\CurrentVersion", cls = "ControlSet001\\Control\\Class\\" + class_guid + "\\0004";
        software.ensure(now);
        software.set(now, "SystemRoot", reg_string("C:\\WINDOWS"));
        system.ensure(dev);
        system.set(dev, "HardwareID", make_multi_sz({"ACPI\\BOOT0001&ON", "ACPI\\BOOT0001"}));
        system.set(dev, "ConfigFlags", reg_dword(0x20));
        system.set(dev, "ClassGUID", reg_string(class_guid));
        system.set(dev, "Driver", reg_string(class_guid + "\\0004"));
        system.set(dev, "Service", reg_string("BootSvc"));
        system.ensure(cls);
        system.set(cls, "InfPath", reg_string("oem90.inf"));
        system.set(cls, "MatchingDeviceId", reg_string("ACPI\\BOOT0001&ON"));
        system.set(cls, "DriverVersion", reg_string("1.0.0.0"));
        const auto packed = driver_package_version({class_guid, 1, 1, 2025, {}}, 0);
        system.set(cls, "DriverDateData", {3, Bytes(packed.begin() + 24, packed.begin() + 32)});
        system.set(cls, "OldOption", reg_dword(1));
        system.set(cls, "Kept", reg_dword(9));
        system.set(cls, "Extension", reg_string("from another INF"));
        system.ensure(svc + "\\Parameters");
        system.set(svc, "Start", reg_dword(0));
        system.set(svc, "Group", reg_string("Base"));
        system.set(svc, "Tag", reg_dword(5));
        system.set(svc, "Owners", make_multi_sz({"oem90.inf"}));
        system.set(svc + "\\Parameters", "List", make_multi_sz({"one", "TWO"}));
        system.set(svc + "\\Parameters", "UserChoice", reg_dword(3));
        const S files = "DriverDatabase\\DriverInfFiles\\oem90.inf", old = "DriverDatabase\\DriverPackages\\boot.inf_arm64_1";
        system.ensure(files);
        system.set(files, "Active", reg_string("boot.inf_arm64_1"));
        system.ensure(old);
        system.set(old, "SignerScore", reg_dword(0x0d000004));
        saved = system.finish();
        return cls;
    };
    const auto text = [](const HiveEdit &h, const S &key, const S &name) { return reg_text(h.read(key, name).value()); };

    // A class whose drivers go to the DRIVERS hive otherwise: PnP looks for this one in SYSTEM.
    for (const S &class_guid : {guid, other}) {
        write_file(dir / "boot.inf", inf(class_guid, "2"));
        Bytes before;
        HiveEdit software(empty), drivers(empty);
        const S cls = prepare(before, software, drivers, class_guid);
        HiveEdit system(before);
        FakeDriverStoreVolume vol;
        vol.files["/Windows/System32/drivers/boot.sys"] = {'o', 'l', 'd'};
        const auto res = add_driver_package_into(vol, system, software, &drivers, (dir / "boot.inf").string());
        CHECK(res["bound"].size() == 1 && res["bound"][0].asString() == "ACPI\\BOOT0001\\0");
        CHECK(res["reinstall_marked"].empty() && res["update_in_windows"].empty() && res["database"].asString() == "SYSTEM");
        const S published = res["published_name"].asString(), package = res["driver_store_name"].asString();
        CHECK(vol.files["/Windows/System32/drivers/boot.sys"] == Bytes({'M', 'Z', ' ', 'n', 'e', 'w'}));

        CHECK(text(system, cls, "InfPath") == published && text(system, cls, "InfSection") == "On.NT");
        CHECK(text(system, cls, "DriverVersion") == "2.0.0.5" && text(system, cls, "DriverDate") == "2-3-2026");
        CHECK(text(system, cls, "DriverDesc") == "Boot Device On" && text(system, cls, "ProviderName") == "Test Maker");
        CHECK(decode_dword(system.read(cls, "NewOption")) == 7 && !system.read(cls, "OldOption"));
        CHECK(decode_dword(system.read(cls, "Kept")) == 9);              // NOCLOBBER
        CHECK(text(system, cls, "Extension") == "from another INF"); // not this INF's to take away

        CHECK(text(system, dev, "DeviceDesc") == "@" + published + ",%boot.on%;Boot Device On");
        CHECK(text(system, dev, "Mfg") == "@" + published + ",%maker%;Test Maker");
        CHECK(decode_dword(system.read(dev, "ConfigFlags")) == 0); // it would be installed again
        CHECK(decode_multi_sz(system.read(dev, "LowerFilters")) == std::vector<S>{"filter1"});
        CHECK(text(system, dev + "\\Device Parameters\\Settings", "File") ==
              "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\" + package + "\\data.bin");

        CHECK(decode_dword(system.read(svc + "\\Parameters", "Mode")) == 1); // the device's section, not the last one
        CHECK(decode_multi_sz(system.read(svc + "\\Parameters", "List")) == (std::vector<S>{"one", "TWO", "three"}));
        CHECK(decode_dword(system.read(svc + "\\Parameters", "UserChoice")) == 3);
        CHECK(decode_dword(system.read(svc, "Tag")) == 5);
        CHECK(decode_multi_sz(system.read(svc, "Owners")) == (std::vector<S>{published, "oem90.inf"}));
        CHECK(decode_dword(system.read("DriverDatabase\\DriverPackages\\boot.inf_arm64_1", "NeedsReconfig")) == 1);

        // The package keeps how a value is to be written.
        const S kept = "DriverDatabase\\DriverPackages\\" + package + "\\Configurations\\On.NT\\Services\\BootSvc\\Parameters";
        CHECK(system.read(kept, "UserChoice")->type == 0x20004 && system.read(kept, "List")->type == 0x40007);
        CHECK(system.read(kept, "Mode")->type == 4);
        CHECK(!system.finish().empty());
    }

    // What cannot be done is an error, not something left out.
    const auto refused = [&](const S &class_guid, const S &associate) {
        write_file(dir / "boot.inf", inf(class_guid, associate));
        Bytes before;
        HiveEdit software(empty), drivers(empty);
        prepare(before, software, drivers, guid);
        HiveEdit system(before);
        FakeDriverStoreVolume vol;
        try {
            (void)add_driver_package_into(vol, system, software, &drivers, (dir / "boot.inf").string());
        } catch (const UserError &e) {
            return e.code;
        }
        return S("nothing");
    };
    CHECK(refused(other, "2") == "driver_boot_device"); // another class than the device's
    CHECK(refused(guid, "0") == "driver_boot_device");  // the device would lose its service
    std::cout << "PASS: test_boot_device_bound\n";
}

// A driver that takes its service from one of Windows' own INFs (Include, Needs) and adds a filter (AddFilter), for a
// disk that Windows starts from: as wvdhide.inf of winvdisks does.
void test_boot_device_with_needs_and_filter(const fs::path &root) {
    const fs::path dir = root / "filter_pkg";
    fs::create_directories(dir);
    write_file(dir / "hide.cat", "test-cat");
    write_file(dir / "hide.sys", "MZ");
    const S guid = "{4d36e967-e325-11ce-bfc1-08002be10318}";
    const auto inf = [&](const S &needs, const S &position) {
        return R"([Version]
Signature   = "$WINDOWS NT$"
Class       = DiskDrive
ClassGuid   = )" + guid + R"(
Provider    = "Test"
CatalogFile = hide.cat
DriverVer   = 12/28/2026,1.0.0.0
[DestinationDirs]
Files = 13
[SourceDisksNames]
1 = "Disk"
[SourceDisksFiles]
hide.sys = 1
[Manufacturer]
"Test" = Models,NTarm64
[Models.NTarm64]
"Hidden Disk" = Install, SCSI\DiskTest____userdata
[Install.NT]
Include   = disk.inf
Needs     = disk_install.NT
CopyFiles = Files
[Files]
hide.sys
[Install.NT.Services]
Include    = disk.inf
Needs      = )" + needs + R"(
AddService = hide, , Service
[Install.NT.Filters]
AddFilter = hide, , Filter
[Filter]
)" + position + R"(
[Service]
ServiceType    = 1
StartType      = 0
ErrorControl   = 1
LoadOrderGroup = PnP Filter
ServiceBinary  = %13%\hide.sys
)";
    };
    const S disk_inf = R"([Version]
Signature = "$WINDOWS NT$"
Class     = DiskDrive
ClassGuid = )" + guid + R"(
Provider  = "Microsoft"
DriverVer = 06/21/2006,10.0.0.1
[Manufacturer]
%Text% = GenDisk,NTarm64
[GenDisk.NTarm64]
"Disk drive" = disk_install, GenDisk
[disk_install.NT]
AddReg = disk_reg
ExcludeID = GenSFloppy, SCSI\DiskOLD
[disk_reg]
HKR,,FromDisk,,%Text%
HKLM,SYSTEM\CurrentControlSet\Control\Everywhere,FromDisk,,"not again"
[disk_install.NT.Services]
AddService = disk, 0x00000002, disk_service
[disk_service]
DisplayName   = %Text%
ServiceType   = 1
StartType     = 0
ErrorControl  = 1
ServiceBinary = %12%\disk.sys
AddReg        = disk_service_reg
[disk_service_reg]
HKR,Parameters,StorageSupportedFeatures,0x10001,1
[Strings]
Text = "text of disk.inf"
)";
    const S dev = "ControlSet001\\Enum\\SCSI\\Disk&Ven_Test&Prod_userdata\\1", cls = "ControlSet001\\Control\\Class\\" + guid + "\\0002";
    const auto run = [&](const S &text, bool with_disk_inf, const std::function<void(HiveEdit &, const Json::Value &)> &look, bool with_disk = true) {
        write_file(dir / "hide.inf", text);
        const Bytes empty = make_empty_hive();
        HiveEdit system(empty), software(empty), drivers(empty);
        init_system_hive(system, "ARM64", true);
        init_drivers_hive(drivers);
        const S flag = "ControlSet001\\Control\\Class\\" + guid + "\\Properties\\{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}\\0009";
        system.ensure(flag); // the kernel needs the drivers of this class, as of the other
        system.set(flag, "", {0xffff0011, Bytes{0xff}});
        system.ensure(dev);
        system.set(dev, "HardwareID", make_multi_sz(with_disk ? std::vector<S>{"SCSI\\DiskTest____userdata________1", "SCSI\\DiskTest____userdata", "GenDisk"}
                                                              : std::vector<S>{"SCSI\\DiskOther___disk", "GenDisk"}));
        system.set(dev, "ConfigFlags", reg_dword(0));
        system.set(dev, "ClassGUID", reg_string(guid));
        system.set(dev, "Driver", reg_string(guid + "\\0002"));
        system.set(dev, "Service", reg_string("disk"));
        system.set(dev, "UpperFilters", make_multi_sz({"other"}));
        // disk.inf in the store, as Windows has it.
        const S db = "DriverDatabase\\", package = db + "DriverPackages\\disk.inf_arm64_1";
        system.ensure(db + "DeviceIds\\GenDisk");
        system.set(db + "DeviceIds\\GenDisk", "disk.inf", {3, Bytes{1, 0xff, 0, 0}});
        system.ensure(db + "DriverInfFiles\\disk.inf");
        system.set(db + "DriverInfFiles\\disk.inf", "Active", reg_string("disk.inf_arm64_1"));
        system.ensure(package + "\\Configurations\\disk_install.NT");
        system.set(package, "SignerScore", reg_dword(0x0d000003));
        system.set(package, "Version", {3, driver_package_version({guid, 6, 21, 2006, {10, 0, 0, 1}}, 12)});
        system.set(package + "\\Configurations\\disk_install.NT", "Service", reg_string("disk"));
        system.ensure(cls);
        system.set(cls, "InfPath", reg_string("disk.inf"));
        system.set(cls, "MatchingDeviceId", reg_string("GenDisk"));
        system.ensure("ControlSet001\\Services\\disk");
        system.set("ControlSet001\\Services\\disk", "Start", reg_dword(0));
        system.set("ControlSet001\\Services\\disk", "ImagePath", reg_string("System32\\drivers\\disk.sys"));
        system.set("ControlSet001\\Services\\disk", "DisplayName", reg_string("as it was"));
        FakeDriverStoreVolume vol;
        if (with_disk_inf)
            vol.files["/Windows/INF/disk.inf"] = Bytes(disk_inf.begin(), disk_inf.end());
        try {
            const auto res = add_driver_package_into(vol, system, software, &drivers, (dir / "hide.inf").string());
            look(system, res);
        } catch (const UserError &e) {
            return e.code;
        }
        return S("done");
    };
    const S needs = "disk_install.NT.Services", upper = "FilterPosition = Upper";
    CHECK(run(inf(needs, upper), true, [&](HiveEdit &system, const Json::Value &res) {
              CHECK(res["bound"].size() == 1);
              CHECK(reg_text(*system.read(dev, "Service")) == "disk");
              CHECK(decode_multi_sz(system.read(dev, "UpperFilters")) == (std::vector<S>{"other", "hide"}));
              // Windows' service is not written again, and the filter's is there to be loaded.
              CHECK(reg_text(*system.read("ControlSet001\\Services\\disk", "DisplayName")) == "as it was");
              CHECK(decode_dword(system.read("ControlSet001\\Services\\hide", "Start")) == 0);
              CHECK(reg_text(*system.read("ControlSet001\\Services\\hide", "ImagePath")).find(res["driver_store_name"].asString()) != S::npos);
              CHECK(reg_text(*system.read(cls, "FromDisk")) == "text of disk.inf"); // with the strings of that INF
              CHECK(reg_text(*system.read(cls, "InfPath")) == res["published_name"].asString());

              // Taken away and given back: the same again, in between nothing names the filter.
              const S hide = "ControlSet001\\Services\\hide";
              const auto tag = system.read(hide, "Tag"), path = system.read(hide, "ImagePath");
              HiveEdit with(system.finish()), software(make_empty_hive()), drivers(make_empty_hive());
              Json::Value gone;
              const auto removed = remove_driver_registration(with, software, nullptr, res["published_name"].asString(),
                                                              [](const S &, const S &) { return false; }, gone);
              CHECK(removed.package == res["driver_store_name"].asString() && gone["services_removed"].size() == 1);
              CHECK(decode_multi_sz(with.read(dev, "UpperFilters")) == std::vector<S>{"other"});
              CHECK(!with.has_key(hide) && with.has_key("ControlSet001\\Services\\disk") && !with.read(dev, "Service"));
              init_drivers_hive(drivers);
              FakeDriverStoreVolume vol;
              vol.files["/Windows/INF/disk.inf"] = Bytes(disk_inf.begin(), disk_inf.end());
              // Windows may be on that disk: it gets disk.inf again, and not only at the next start.
              give_stored_drivers(vol, with, software, &drivers, gone);
              CHECK(gone["bound"].size() == 1 && gone["reinstall_marked"].empty());
              CHECK(reg_text(*with.read(dev, "Service")) == "disk" && decode_dword(with.read(dev, "ConfigFlags")) == 0);
              CHECK(reg_text(*with.read(cls, "InfPath")) == "disk.inf" && reg_text(*with.read(cls, "MatchingDeviceId")) == "GenDisk");
              CHECK(reg_text(*with.read(cls, "DriverVersion")) == "10.0.0.1" && reg_text(*with.read(cls, "ProviderName")) == "Microsoft");
              CHECK(decode_multi_sz(with.read(dev, "UpperFilters")) == std::vector<S>{"other"});
              CHECK(reg_text(*with.read("ControlSet001\\Services\\disk", "DisplayName")) == "as it was");
              CHECK(!with.read("ControlSet001\\Services\\disk", "Owners"));
              const Bytes without = with.finish();
              HiveEdit back(without);
              const auto again = add_driver_package_into(vol, back, software, &drivers, (dir / "hide.inf").string());
              CHECK(again["bound"].size() == 1 && again["published_name"] == res["published_name"]);
              CHECK(reg_text(*back.read(dev, "Service")) == "disk" && decode_dword(back.read(dev, "ConfigFlags")) == 0);
              CHECK(decode_multi_sz(back.read(dev, "UpperFilters")) == (std::vector<S>{"other", "hide"}));
              CHECK(tag && back.read(hide, "ImagePath") == path);
              CHECK(!back.finish().empty());
              // Where Windows 11 has the filter already, it is not listed a second time.
              FakeDriverStoreVolume fresh;
              fresh.files["/Windows/INF/disk.inf"] = Bytes(disk_inf.begin(), disk_inf.end());
              HiveEdit has(without);
              has.ensure(dev + "\\Filters\\*Upper");
              has.set(dev + "\\Filters\\*Upper", "HIDE", {0, {}});
              CHECK(add_driver_package_into(fresh, has, software, &drivers, (dir / "hide.inf").string())["bound"].size() == 1);
              CHECK(decode_multi_sz(has.read(dev, "UpperFilters")) == std::vector<S>{"other"});
          }) == "done");
    // A Windows that has not seen such a disk yet: the kernel installs it from what the package keeps, before there is any
    // PnP that reads an INF. Without the service of disk.inf there the disk would have none, and Windows no disk.
    CHECK(run(inf(needs, upper), true, [&](HiveEdit &system, const Json::Value &res) {
              CHECK(res["bound"].empty() && res["reinstall_marked"].empty() && res["database"] == "SYSTEM");
              CHECK(reg_text(*system.read(dev, "Service")) == "disk" && decode_multi_sz(system.read(dev, "UpperFilters")) == std::vector<S>{"other"});
              const S kept = "DriverDatabase\\DriverPackages\\" + res["driver_store_name"].asString() + "\\Configurations\\Install.NT";
              CHECK(reg_text(*system.read(kept, "Service")) == "disk" && decode_dword(system.read(kept, "ConfigScope")) == 0xf7f);
              const auto filter = system.read(kept + "\\Filters\\*Upper", "hide");
              CHECK(filter && filter->type == 0 && filter->bytes.empty());
              CHECK(decode_multi_sz(system.read(kept, "IncludedInfs")) == std::vector<S>{"disk.inf"});
              CHECK(decode_multi_sz(system.read(kept, "IncludeScope")) == std::vector<S>{"Services"});
              CHECK(decode_multi_sz(system.read(kept, "ExcludeIds")) == (std::vector<S>{"GenSFloppy", "SCSI\\DiskOLD"}));
              CHECK(decode_dword(system.read(kept + "\\Services\\disk\\Parameters", "StorageSupportedFeatures")) == 1);
              CHECK(reg_text(*system.read(kept + "\\Driver", "FromDisk")) == "text of disk.inf");
              // What Windows has of its own INF already stays as it is.
              CHECK(reg_text(*system.read("ControlSet001\\Services\\disk", "DisplayName")) == "as it was");
              CHECK(!system.has_key("ControlSet001\\Services\\disk\\Parameters") && !system.has_key("ControlSet001\\Control\\Everywhere"));
              CHECK(!system.read("ControlSet001\\Services\\disk", "Owners"));
              CHECK(decode_dword(system.read("ControlSet001\\Services\\hide", "Start")) == 0);

              HiveEdit with(system.finish()), software(make_empty_hive());
              Json::Value gone;
              (void)remove_driver_registration(with, software, nullptr, res["published_name"].asString(), [](const S &, const S &) { return false; }, gone);
              CHECK(gone["services_removed"].size() == 1 && gone["services_removed"][0] == "hide" && gone["reinstall_marked"].empty());
              CHECK(with.has_key("ControlSet001\\Services\\disk") && !with.has_key(kept) && !with.finish().empty());
          }, false) == "done");
    const auto none = [](HiveEdit &, const Json::Value &) {};
    for (const bool with_disk : {true, false}) { // said at once, and not by a Windows that does not start
        CHECK(run(inf(needs, upper), false, none, with_disk) == "driver_invalid"); // no disk.inf
        CHECK(run(inf("no_such_section", upper), true, none, with_disk) == "driver_invalid");
    }
    CHECK(run(inf(needs, "FilterLevel = x"), true, none) == "driver_boot_device"); // where it goes is not known
    std::cout << "PASS: test_boot_device_with_needs_and_filter\n";
}

// Before a package goes: its devices have no driver then, and no filter list names what is gone.
void test_release_devices() {
    const Bytes empty = make_empty_hive();
    HiveEdit first(empty);
    init_system_hive(first, "ARM64", true);
    const S cs = "ControlSet001", guid = "{4d36e97d-e325-11ce-bfc1-08002be10318}", cls = cs + "\\Control\\Class\\" + guid;
    const auto device = [&](const S &name, const S &number, const S &inf, const S &service, uint32_t start) {
        const S key = cs + "\\Enum\\ACPI\\" + name + "\\0", driver = cls + "\\" + number, svc = cs + "\\Services\\" + service;
        first.ensure(key);
        first.set(key, "Driver", reg_string(guid + "\\" + number));
        first.set(key, "Service", reg_string(service));
        first.set(key, "ConfigFlags", reg_dword(0x40));
        first.ensure(driver);
        first.set(driver, "InfPath", reg_string(inf));
        first.ensure(svc);
        first.set(svc, "Start", reg_dword(start));
        return key;
    };
    const S boot = device("BOOT", "0001", "OEM5.inf", "bootsvc", 0), later = device("LATER", "0002", "oem6.inf", "latersvc", 3);
    const S other = device("OTHER", "0003", "oem7.inf", "othersvc", 3);
    first.set(boot, "UpperFilters", make_multi_sz({"a", "Gone", "b"}));
    first.set(boot, "LowerFilters", make_multi_sz({"gone"}));
    first.set(cls, "UpperFilters", make_multi_sz({"gone", "partmgr"}));
    first.set(cls + "\\0003", "LowerFilters", make_multi_sz({"gone2"}));
    // As Windows 11 has them (HA2AR058, 26300).
    for (const S &key : {later, other}) {
        first.ensure(key + "\\Filters\\*Upper");
        first.set(key + "\\Filters\\*Upper", "Gone", {0, {}});
    }
    first.set(other + "\\Filters\\*Upper", "stays", {0, {}});
    HiveEdit system(first.finish());

    // Also one that Windows starts from: it is the user who takes its driver away, and gives it one again.
    // What was set for its service beside the INF is kept for the driver that comes back: without it winvdisks did not
    // know from where to start Windows.
    const S files = "DriverDatabase\\DriverInfFiles\\oem5.inf", svc = cs + "\\Services\\bootsvc";
    const S configured = "DriverDatabase\\DriverPackages\\boot.inf_1\\Configurations\\Install.NT\\Services\\bootsvc\\Parameters";
    system.ensure(files);
    system.set(files, "Active", reg_string("boot.inf_1"));
    system.ensure(configured);
    system.set(configured, "FromInf", reg_dword(1));
    system.ensure(svc + "\\Parameters\\Boot");
    system.set(svc + "\\Parameters", "FromInf", reg_dword(1));
    system.set(svc + "\\Parameters\\Boot", "Path", reg_string("/disks/a.vhdx"));
    CHECK(release_devices(system, cs, "oem5.inf") == std::vector<S>{"ACPI\\BOOT\\0"});
    const S saved = cls + "\\0001\\Settings of removed service bootsvc\\Parameters";
    CHECK(reg_text(*system.read(saved + "\\Boot", "Path")) == "/disks/a.vhdx" && !(system.has_key(saved) && system.read(saved, "FromInf")));
    CHECK(decode_dword(system.read(boot, "ConfigFlags")) == 0x60 && !system.read(boot, "Service"));
    CHECK(system.read(boot, "Driver") && !system.read(cls + "\\0001", "InfPath"));
    CHECK(release_devices(system, cs, "oem6.inf") == std::vector<S>{"ACPI\\LATER\\0"});
    CHECK(decode_dword(system.read(later, "ConfigFlags")) == 0x60 && decode_dword(system.read(other, "ConfigFlags")) == 0x40);
    CHECK(release_devices(system, cs, "oem99.inf").empty());

    drop_filter(system, cs, "gone");
    CHECK(decode_multi_sz(system.read(boot, "UpperFilters")) == (std::vector<S>{"a", "b"}));
    CHECK(!system.read(boot, "LowerFilters")); // an empty list goes
    CHECK(decode_multi_sz(system.read(cls, "UpperFilters")) == std::vector<S>{"partmgr"});
    CHECK(decode_multi_sz(system.read(cls + "\\0003", "LowerFilters")) == std::vector<S>{"gone2"});
    CHECK(system.has_key(later) && !system.has_key(later + "\\Filters"));
    CHECK(system.values(other + "\\Filters\\*Upper") == std::vector<S>{"stays"});
    CHECK(!system.finish().empty());

    // A service that two packages have, and the removal of the one whose file it runs: with the file of the other, or
    // gone when that one has none.
    for (const bool other_has : {true, false}) {
        HiveEdit both(empty), software(empty);
        init_system_hive(both, "ARM64", true);
        const S shared = cs + "\\Services\\shared", root = "System32\\DriverStore\\FileRepository\\";
        for (const S &n : {S("1"), S("2")}) {
            const S package = "DriverDatabase\\DriverPackages\\shared.inf_" + n, inf = "DriverDatabase\\DriverInfFiles\\oem" + n + ".inf";
            both.ensure(package);
            both.set(package, "", reg_string("oem" + n + ".inf"));
            both.ensure(inf);
            both.set(inf, "", make_multi_sz({"shared.inf_" + n}));
            both.set(inf, "Active", reg_string("shared.inf_" + n));
        }
        both.ensure(shared);
        both.set(shared, "Owners", make_multi_sz({"oem2.inf", "oem1.inf"}));
        both.set(shared, "ImagePath", {2, reg_utf16(root + "shared.inf_2\\shared.sys")});
        HiveEdit hive(both.finish());
        Json::Value out;
        (void)remove_driver_registration(hive, software, nullptr, "oem2.inf",
                                         [&](const S &package, const S &file) {
                                             CHECK(package == "shared.inf_1" && file == "shared.sys");
                                             return other_has;
                                         }, out);
        HiveEdit after(hive.finish());
        CHECK(after.has_key(shared) == other_has && out["services_removed"].size() == (other_has ? 0u : 1u));
        if (other_has) {
            CHECK(reg_text(*after.read(shared, "ImagePath")) == root + "shared.inf_1\\shared.sys");
            CHECK(decode_multi_sz(after.read(shared, "Owners")) == std::vector<S>{"oem1.inf"});
        }
    }
    std::cout << "PASS: test_release_devices\n";
}

// AddReg can delete a value (flag 4): gone from a key in use, and kept in the package as DelReg is.
void test_addreg_delete(const fs::path &root) {
    const fs::path pkg_dir = root / "addreg_delete_pkg";
    fs::create_directories(pkg_dir);
    write_file(pkg_dir / "del.cat", "test-cat");
    write_file(pkg_dir / "del.sys", "MZ");
    write_file(pkg_dir / "del.inf", R"(
[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = "Test"
CatalogFile = del.cat
DriverVer   = 12/27/2026,1.0.0.0

[Manufacturer]
"Test" = Models,NTamd64

[Models.NTamd64]
"Device" = Del, ACPI\DELETE01

[DestinationDirs]
Copy = 13

[SourceDisksNames]
1 = "Disk",,,

[SourceDisksFiles]
del.sys = 1

[Del.NT]
CopyFiles = Copy

[Copy]
del.sys

[Del.NT.HW]
AddReg = Hardware

[Hardware]
HKR,,Old,0x00000004
HKR,,New,0x00010001,1

[Del.NT.Services]
AddService = deltest,2,Service

[Service]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %13%\del.sys
AddReg = ServiceReg

[ServiceReg]
HKR,Parameters,Old,0x00000004
HKR,Parameters,New,0x00010001,1
)");
    const S live = "ControlSet001\\Services\\deltest\\Parameters";
    HiveEdit before(make_empty_hive()), software(make_empty_hive());
    init_system_hive(before, "AMD64", true);
    before.ensure(live);
    before.replace(live, "Old", {1, {}});
    HiveEdit system(before.finish());
    FakeDriverStoreVolume vol;
    const auto res = add_driver_package_into(vol, system, software, nullptr, (pkg_dir / "del.inf").string());
    const S cfg = "DriverDatabase\\DriverPackages\\" + res["driver_store_name"].asString() + "\\Configurations\\Del.NT";
    CHECK(!system.read(live, "Old") && system.read(live, "New"));
    for (const S &key : {cfg + "\\Device", cfg + "\\Services\\deltest\\Parameters"}) {
        const auto old = system.read(key, "Old");
        CHECK(old && old->type == 0x00200000 && old->bytes.empty() && system.read(key, "New"));
    }
    std::cout << "PASS: test_addreg_delete\n";
}

// ExtensionId of the package, as Windows' own extensions carry it (26200.10251:
// hidgamepad.inf, vocaeffectpack-extension.inf): REG_BINARY, the GUID in memory order.
void test_extension_id(const fs::path &root) {
    const fs::path d = root / "extension_id";
    fs::create_directories(d);
    write_file(d / "ext.cat", "cat");
    const S inf = (d / "ext.inf").string();
    auto body = [](const S &id, const S &cls = "Extension", const S &guid = "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}") {
        return "[Version]\nSignature = \"$WINDOWS NT$\"\nClass = " + cls + "\nClassGuid = " + guid +
               "\nProvider = \"Test\"\n" + (id.empty() ? S() : "ExtensionId = " + id + "\n") +
               "CatalogFile = ext.cat\nDriverVer = 12/26/2026,1.0.0.0\n[Manufacturer]\n\"Test\" = M,NTARM64\n"
               "[M.NTARM64]\n\"Dev\" = DevInst, ACPI\\TEST0001\n[DevInst]\n";
    };
    const Bytes want{0x21, 0xc3, 0x58, 0x81, 0x68, 0x8a, 0xed, 0x49, 0xad, 0x72, 0x03, 0x8c, 0x6a, 0x16, 0x32, 0x7c};
    const Bytes empty = make_empty_hive();

    // Without a DRIVERS hive the package is in SYSTEM, with one in DRIVERS
    for (const bool split : {false, true})
        for (const S &text : {S("{8158C321-8a68-49ed-ad72-038c6a16327c}"), S("\"{8158c321-8a68-49ed-ad72-038c6a16327c}\"")}) {
            HiveEdit system(empty), software(empty), drivers(empty);
            init_system_hive(system);
            init_drivers_hive(drivers);
            FakeDriverStoreVolume vol;
            write_file(d / "ext.inf", body(text));
            const auto out = add_driver_package_into(vol, system, software, split ? &drivers : nullptr, inf);
            CHECK(!out.isMember("repaired"));
            const auto v = (split ? drivers : system)
                               .read("DriverDatabase\\DriverPackages\\" + out["driver_store_name"].asString(), "ExtensionId");
            CHECK(v && v->type == 3 && v->bytes == want);
            // An extension by its device IDs too, or it would compete with the device's driver
            const auto id = (split ? drivers : system)
                                .read("DriverDatabase\\DeviceIds\\ACPI\\TEST0001", out["published_name"].asString());
            CHECK(id && id->type == 3 && (id->bytes == Bytes{3, 0xff, 0, 0}));
        }

    // None for the class's own INF, nor for one of another class
    for (const S &text : {body(""), body("{8158c321-8a68-49ed-ad72-038c6a16327c}", "System", "{4d36e97d-e325-11ce-bfc1-08002be10318}")}) {
        HiveEdit system(empty), software(empty);
        init_system_hive(system);
        FakeDriverStoreVolume vol;
        write_file(d / "ext.inf", text);
        const auto out = add_driver_package_into(vol, system, software, nullptr, inf);
        CHECK(!system.read("DriverDatabase\\DriverPackages\\" + out["driver_store_name"].asString(), "ExtensionId"));
    }

    // A package imported before the value was written gets it, once, and its device installs again
    HiveEdit system(empty), software(empty), drivers(empty);
    init_system_hive(system);
    init_drivers_hive(drivers);
    const S dev = "ControlSet001\\Enum\\ACPI\\TEST0001\\0";
    system.ensure(dev);
    system.set(dev, "HardwareID", make_multi_sz({"ACPI\\TEST0001"}));
    system.set(dev, "ConfigFlags", reg_dword(0));
    FakeDriverStoreVolume vol;
    write_file(d / "ext.inf", body("{8158c321-8a68-49ed-ad72-038c6a16327c}"));
    const auto first = add_driver_package_into(vol, system, software, &drivers, inf);
    // PnP adds an extension to a device only when it installs the device.
    CHECK(first["reinstall_marked"].size() == 1 && decode_dword(system.read(dev, "ConfigFlags")) == 0x20);
    system.replace(dev, "ConfigFlags", reg_dword(0));
    const S key = "DriverDatabase\\DriverPackages\\" + first["driver_store_name"].asString();
    const auto files = vol.files;
    drivers.begin_transaction();
    CHECK(drivers.retire_value(key, "ExtensionId", true) && !drivers.read(key, "ExtensionId"));
    const auto again = add_driver_package_into(vol, system, software, &drivers, inf);
    CHECK(again["repaired"].size() == 1 && again["published_name"] == first["published_name"]);
    CHECK(again["reinstall_marked"].size() == 1 && decode_dword(system.read(dev, "ConfigFlags")) == 0x20);
    const auto v = drivers.read(key, "ExtensionId");
    CHECK(v && v->bytes == want && vol.files == files);
    auto refused = [&](const S &needle) {
        try {
            (void)add_driver_package_into(vol, system, software, &drivers, inf);
        } catch (const std::runtime_error &e) {
            return S(e.what()).find(needle) != S::npos;
        }
        return false;
    };
    CHECK(refused("already in the driver store"));
    write_file(d / "ext.inf", body("{8158c321-8a68-49ed-ad72}"));
    CHECK(refused("malformed ExtensionId"));
    std::cout << "PASS: test_extension_id\n";
}

// Names under HKR of DDInstall.HW that are properties of the device, where Windows' own packages have them
// (26200.10251: hidlamparray, hidi2c, chargearbitration, devmap, disk, cdrom, pci), not among its values.
void test_device_properties(const fs::path &root) {
    const fs::path d = root / "device_properties";
    fs::create_directories(d);
    write_file(d / "touch.cat", "cat");
    write_file(d / "touch.inf", R"([Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider = "Test"
CatalogFile = touch.cat
DriverVer = 12/26/2026,1.0.0.0
[Manufacturer]
"Test" = M,NTARM64
[M.NTARM64]
"Touch" = Install, ACPI\CLFN0009
[Install.NT]
[Install.NT.HW]
AddReg = Touch_HW, Touch_More
[Touch_HW]
HKR,,"LowerFilters",0x00010000,"vhf"
HKR,,upperfilters,0x00010008,"one"
HKR,,UpperFilters,0x00010008,"two"
HKR,,DeviceType,0x00010001,0x22
HKR,,DeviceCharacteristics,0x00010001,0x0100
HKR,,Exclusive,0x00010001,1
HKR,,RemovalPolicy,0x00010001,3
[Touch_More]
HKR,,FriendlyName,,%Name%
HKR,,UINumberDescFormat,,"Slot 1"
HKR,,VhfMode,0x00010001,1
HKR,Sub,LowerFilters,0x00010000,"kept"
[Strings]
Name = "Test Touch"
)");
    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty);
    init_system_hive(system);
    FakeDriverStoreVolume vol;
    const auto out = add_driver_package_into(vol, system, software, nullptr, (d / "touch.inf").string());
    const S cfg = "DriverDatabase\\DriverPackages\\" + out["driver_store_name"].asString() + "\\Configurations\\Install.NT";
    CHECK(decode_multi_sz(system.read(cfg, "LowerFilters")) == std::vector<S>{"vhf"});
    CHECK((decode_multi_sz(system.read(cfg, "UpperFilters")) == std::vector<S>{"one", "two"}));
    const auto prop = [&](const S &pid) {
        return system.read(cfg + "\\Properties\\{a45c254e-df1c-4efd-8020-67d146a850e0}\\" + pid, "");
    };
    const auto is = [&](const S &pid, uint32_t type, const Bytes &data) {
        const auto v = prop(pid);
        return v && v->type == type && v->bytes == data;
    };
    CHECK(is("001B", 0xffff0007, {0x22, 0, 0, 0}));
    CHECK(is("001D", 0xffff0007, {0, 1, 0, 0}));
    CHECK(is("0023", 0xffff0007, {3, 0, 0, 0}));
    CHECK(is("001C", 0xffff0011, {0xff}));
    CHECK(is("000E", 0xffff0019, reg_string("@" + out["published_name"].asString() + ",%Name%;Test Touch").bytes));
    CHECK(is("001F", 0xffff0012, reg_string("Slot 1").bytes));
    const auto id = system.read("DriverDatabase\\DeviceIds\\ACPI\\CLFN0009", out["published_name"].asString());
    CHECK(id && (id->bytes == Bytes{1, 0xff, 0, 0})); // a driver of its own
    CHECK(system.values(cfg + "\\Device") == std::vector<S>{"VhfMode"});
    CHECK(decode_multi_sz(system.read(cfg + "\\Device\\Sub", "LowerFilters")) == std::vector<S>{"kept"});
    std::cout << "PASS: test_device_properties\n";
}

void test_device_display_names(const fs::path &root) {
    const fs::path d = root / "device_names";
    fs::create_directories(d);
    write_file(d / "dev.cat", "cat");
    write_file(d / "dev.sys", "sys");
    write_file(d / "dev.inf", R"(
[Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider = "Test"
CatalogFile = dev.cat
DriverVer = 12/28/2026,2.0.0.0

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
dev.sys = 1,,

[Manufacturer]
"Test" = Models,NTARM64

[Models.NTARM64]
%BootDesc% = BootInst, ACPI\DEVBOOT
%PnpDesc% = PnpInst, ACPI\DEVP001
%NamelessDesc% = PnpInst, ACPI\DEVNONE

[BootInst.NT]
CopyFiles = CopySys

[PnpInst.NT]
CopyFiles = CopySys

[CopySys]
dev.sys

[BootInst.NT.Services]
AddService = devboot, 0x00000002, BootSvc

[PnpInst.NT.Services]
AddService = devpnp, 0x00000002, PnpSvc

[BootSvc]
ServiceType = 1
StartType = 0
ErrorControl = 1
ServiceBinary = %13%\dev.sys

[PnpSvc]
ServiceType = 1
StartType = 3
ErrorControl = 1
ServiceBinary = %13%\dev.sys

[Strings]
BootDesc = "Qualcomm GPI Boot Controller"
PnpDesc = "PNP Peripheral"
NamelessDesc = "Nameless Peripheral"
)");

    const Bytes empty = make_empty_hive();
    HiveEdit system(empty), software(empty);
    init_system_hive(system, "ARM64", true);

    const S cs = "ControlSet001";
    const S kBoot = cs + "\\Enum\\ACPI\\DEVBOOT\\0";
    system.ensure(kBoot);
    system.set(kBoot, "HardwareID", make_multi_sz({"ACPI\\DEVBOOT"}));
    system.set(kBoot, "ConfigFlags", reg_dword(0));
    system.set(kBoot, "DeviceDesc", reg_string("@old.inf,%old%;Old Boot"));

    // FriendlyName wins over DeviceDesc, and "@inf,%key%;" is stripped.
    const S kPnp = cs + "\\Enum\\ACPI\\DEVP001\\0";
    system.ensure(kPnp);
    system.set(kPnp, "HardwareID", make_multi_sz({"ACPI\\DEVP001"}));
    system.set(kPnp, "ConfigFlags", reg_dword(0));
    system.set(kPnp, "FriendlyName", reg_string("@oem1.inf,%friendly%;  Friendly Peripheral  "));
    system.set(kPnp, "DeviceDesc", reg_string("@oem1.inf,%desc%;Fallback Desc"));

    // Unresolved "@" FriendlyName without ';' falls back to DeviceDesc; empty DeviceDesc omits key.
    const S kFallback = cs + "\\Enum\\ACPI\\DEVP001\\1";
    system.ensure(kFallback);
    system.set(kFallback, "HardwareID", make_multi_sz({"ACPI\\DEVP001"}));
    system.set(kFallback, "ConfigFlags", reg_dword(0));
    system.set(kFallback, "FriendlyName", reg_string("@oem1.inf,%unresolved%"));
    system.set(kFallback, "DeviceDesc", reg_string("@oem2.inf,%tok%;Qualcomm GPI; Rev 2"));

    const S kNameless = cs + "\\Enum\\ACPI\\DEVNONE\\0";
    system.ensure(kNameless);
    system.set(kNameless, "HardwareID", make_multi_sz({"ACPI\\DEVNONE"}));
    system.set(kNameless, "ConfigFlags", reg_dword(0));
    system.set(kNameless, "FriendlyName", reg_string("@oem3.inf,%empty%;   "));

    // Unrelated device must NOT appear in driver_device_names output.
    const S kOther = cs + "\\Enum\\ACPI\\OTHER\\0";
    system.ensure(kOther);
    system.set(kOther, "HardwareID", make_multi_sz({"ACPI\\OTHER"}));
    system.set(kOther, "FriendlyName", reg_string("Unrelated Device"));

    FakeDriverStoreVolume vol;
    const auto added = add_driver_package_into(vol, system, software, nullptr, (d / "dev.inf").string());
    CHECK(added["bound"].size() == 1 && added["bound"][0].asString() == "ACPI\\DEVBOOT\\0");
    CHECK(added["reinstall_marked"].size() == 3);

    Json::Value add_rows(Json::arrayValue);
    add_rows.append(added);
    const auto add_names = driver_device_names(read_device_display_names(system), add_rows);
    CHECK(add_names.isObject());
    CHECK(add_names["ACPI\\DEVBOOT\\0"].asString() == "Qualcomm GPI Boot Controller");
    CHECK(add_names["ACPI\\DEVP001\\0"].asString() == "Friendly Peripheral");
    CHECK(add_names["ACPI\\DEVP001\\1"].asString() == "Qualcomm GPI; Rev 2");
    CHECK(!add_names.isMember("ACPI\\DEVNONE\\0"));
    CHECK(!add_names.isMember("ACPI\\OTHER\\0"));
    CHECK(add_names.size() == 3);

    // Removal: snapshot before remove_driver_registration preserves names even if device keys change.
    HiveEdit remove_hive(system.finish());
    const auto names_before = read_device_display_names(remove_hive);
    Json::Value removed;
    (void)remove_driver_registration(remove_hive, software, nullptr, added["published_name"].asString(),
                                     [](const S &, const S &) { return false; }, removed);
    CHECK(removed["reinstall_marked"].size() == 1 && removed["reinstall_marked"][0].asString() == "ACPI\\DEVBOOT\\0");
    Json::Value rem_rows(Json::arrayValue);
    rem_rows.append(removed);
    const auto rem_names = driver_device_names(names_before, rem_rows);
    CHECK(rem_names.isObject() && rem_names.size() == 1);
    CHECK(rem_names["ACPI\\DEVBOOT\\0"].asString() == "Qualcomm GPI Boot Controller");
    CHECK(!rem_names.isMember("ACPI\\OTHER\\0"));
    std::cout << "PASS: test_device_display_names\n";
}

void test_set_boot_disk(const fs::path &root) {
    const fs::path d = root / "boot_disk";
    fs::create_directories(d);
    write_file(d / "winvdisks.cat", "cat");
    write_file(d / "winvdisks.sys", "MZ");
    write_file(d / "winvdisks.inf", R"([Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider = "Test"
CatalogFile = winvdisks.cat
DriverVer = 12/28/2026,1.0.16.0

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
winvdisks.sys = 1,,

[Manufacturer]
"Test" = Models,NTARM64

[Models.NTARM64]
"Virtual Disk Bus" = Inst, ROOT\winvdisks

[Inst.NT]
CopyFiles = CopySys

[CopySys]
winvdisks.sys

[Inst.NT.Services]
AddService = winvdisks, 0x00000002, Svc

[Svc]
ServiceType = 1
StartType = 0
ErrorControl = 1
LoadOrderGroup = "Boot Bus Extender"
ServiceBinary = %13%\winvdisks.sys
)");
    const Bytes empty = make_empty_hive();
    const S cs = "ControlSet001\\", dev = cs + "Enum\\ROOT\\winvdisks\\0000", svc = cs + "Services\\winvdisks",
            boot = svc + "\\Parameters\\Boot", storufs = cs + "Services\\storufs";
    const BootDisk disk{"12345678-9abc-def0-1234-56789abcdef0", "/auxos/disks/a.vhdx", "vhdx", true};
    // by_hand: a device and a service as an installer without a driver package writes them.
    for (const bool by_hand : {false, true}) {
        HiveEdit system(empty), software(empty);
        init_system_hive(system, "ARM64", true);
        system.ensure(cs + "Enum\\ROOT");
        system.set(storufs, "Start", reg_dword(0));
        if (by_hand) {
            system.set(dev, "Service", reg_string("winvdisks"));
            system.set(dev, "ConfigFlags", reg_dword(0));
            system.set(svc, "ImagePath", reg_string("System32\\drivers\\winvdisks.sys"));
            system.set(svc, "Group", reg_string("Extended Base"));
            system.set(svc, "Start", reg_dword(0));
        }
        FakeDriverStoreVolume vol;
        S code = "none";
        try {
            (void)set_boot_disk(vol, system, software, nullptr, disk);
        } catch (const UserError &e) {
            code = e.code;
        }
        CHECK(code == "driver_not_found" && !system.has_key(boot));
        const auto added = add_driver_package_into(vol, system, software, nullptr, (d / "winvdisks.inf").string());

        const auto out = set_boot_disk(vol, system, software, nullptr, disk);
        CHECK(out["device"] == "ROOT\\winvdisks\\0000" && out["driver"] == added["published_name"]);
        CHECK(out["version"] == "1.0.16.0" && out["changed"].asBool());
        HiveEdit again(system.finish()), software2(software.finish());
        CHECK(reg_text(*again.read(dev, "Service")) == "winvdisks" && decode_dword(again.read(dev, "ConfigFlags")) == 0);
        CHECK(decode_multi_sz(again.read(dev, "HardwareID")) == std::vector<S>{"ROOT\\winvdisks"});
        CHECK(decode_dword(again.read(dev, "Capabilities")) == 0 && again.read(dev, "Driver"));
        CHECK(reg_text(*again.read(svc, "Group")) == "Boot Bus Extender" && decode_dword(again.read(svc, "Start")) == 0);
        CHECK(reg_text(*again.read(svc, "ImagePath")).find(added["driver_store_name"].asString()) != S::npos);
        CHECK(reg_text(*again.read(boot, "Partition")) == disk.partition && reg_text(*again.read(boot, "Path")) == disk.path);
        CHECK(reg_text(*again.read(boot, "Format")) == "vhdx" && decode_dword(again.read(boot, "Writable")) == 1);
        CHECK(decode_dword(again.read(storufs, "Start")) == 0); // no wvdufs: Windows needs its own driver

        const auto same = set_boot_disk(vol, again, software2, nullptr, disk);
        CHECK(!same["changed"].asBool() && same["driver"] == out["driver"]);

        // Another file, over what wvdctl wrote in Windows, and with wvdufs in the store.
        again.set(boot, "Disk", reg_string("other"));
        again.set(boot, "FileSystem", reg_string("f2fs"));
        again.ensure("DriverDatabase\\DriverPackages\\wvdufs.inf_arm64_1");
        HiveEdit third(again.finish()), software3(software2.finish());
        const auto moved = set_boot_disk(vol, third, software3, nullptr, {disk.partition, "/auxos/disks/b.vhdx", "vhdx", false});
        CHECK(moved["changed"].asBool() && !moved["writable"].asBool());
        const Bytes bytes = third.finish();
        const HiveEdit last(bytes);
        CHECK(reg_text(*last.read(boot, "Path")) == "/auxos/disks/b.vhdx" && decode_dword(last.read(boot, "Writable")) == 0);
        CHECK(!last.read(boot, "Disk") && !last.read(boot, "FileSystem"));
        CHECK(decode_dword(last.read(storufs, "Start")) == 4 && last.read(dev, "Driver") == again.read(dev, "Driver"));
    }
    std::cout << "PASS: test_set_boot_disk\n";
}

void test_current_control_set_validation() {
    const Bytes empty = make_empty_hive();
    // Missing Select key
    {
        HiveEdit sys(empty);
        CHECK(!try_current_control_set(sys).has_value());
        bool threw = false;
        try { (void)current_control_set(sys); } catch (const std::runtime_error &) { threw = true; }
        CHECK(threw);
    }
    // Missing Current value
    {
        HiveEdit sys(empty);
        sys.ensure("Select");
        CHECK(!try_current_control_set(sys).has_value());
        bool threw = false;
        try { (void)current_control_set(sys); } catch (const std::runtime_error &) { threw = true; }
        CHECK(threw);
    }
    // Valid 1, 2, 256, 999
    for (const auto &[n, expected] : std::vector<std::pair<uint32_t, S>>{
             {1u, "ControlSet001"}, {2u, "ControlSet002"}, {256u, "ControlSet256"}, {999u, "ControlSet999"}}) {
        HiveEdit sys(empty);
        sys.set("Select", "Current", reg_dword(n));
        CHECK(try_current_control_set(sys) == expected);
        CHECK(current_control_set(sys) == expected);
    }
    // Invalid: 0, 1000, upper-16-bit non-zero 0x00010001, 0xffffffff
    for (const uint32_t bad : {0u, 1000u, 0x00010001u, 0x00ff0001u, 0xffffffffu}) {
        HiveEdit sys(empty);
        sys.set("Select", "Current", reg_dword(bad));
        CHECK(!try_current_control_set(sys).has_value());
        bool threw = false;
        try { (void)current_control_set(sys); } catch (const std::runtime_error &) { threw = true; }
        CHECK(threw);
    }
    // Wrong type / wrong size
    {
        HiveEdit sys(empty);
        sys.set("Select", "Current", reg_string("1"));
        CHECK(!try_current_control_set(sys).has_value());
    }
    {
        HiveEdit sys(empty);
        sys.set("Select", "Current", HiveValue{4, {1, 0}});
        CHECK(!try_current_control_set(sys).has_value());
    }
    std::cout << "PASS: test_current_control_set_validation\n";
}

void test_update_boot_disk_narrow(const fs::path &root) {
    const fs::path d = root / "boot_disk_narrow";
    fs::create_directories(d);
    write_file(d / "winvdisks.cat", "cat");
    write_file(d / "winvdisks.sys", "MZ");
    write_file(d / "winvdisks.inf", R"([Version]
Signature = "$WINDOWS NT$"
Class = System
ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider = "Test"
CatalogFile = winvdisks.cat
DriverVer = 12/28/2026,1.0.16.0

[DestinationDirs]
DefaultDestDir = 13

[SourceDisksNames]
1 = "Disk",,,""

[SourceDisksFiles]
winvdisks.sys = 1,,

[Manufacturer]
"Test" = Models,NTARM64

[Models.NTARM64]
"Virtual Disk Bus" = Inst, ROOT\winvdisks

[Inst.NT]
CopyFiles = CopySys

[CopySys]
winvdisks.sys

[Inst.NT.Services]
AddService = winvdisks, 0x00000002, Svc

[Svc]
ServiceType = 1
StartType = 0
ErrorControl = 1
LoadOrderGroup = "Boot Bus Extender"
ServiceBinary = %13%\winvdisks.sys
)");
    const Bytes empty = make_empty_hive();
    const S cs = "ControlSet001\\", dev = cs + "Enum\\ROOT\\winvdisks\\0000", svc = cs + "Services\\winvdisks",
            boot = svc + "\\Parameters\\Boot", storufs = cs + "Services\\storufs";
    const BootDisk initial{"{12345678-9abc-def0-1234-56789abcdef0}", "/auxos/disks/a.vhdx", "vhdx", true, false};

    HiveEdit base_sys(empty), base_sw(empty);
    init_system_hive(base_sys, "ARM64", true);
    base_sys.ensure(cs + "Enum\\ROOT");
    base_sys.set(storufs, "Start", reg_dword(0));
    FakeDriverStoreVolume vol;
    const auto added = add_driver_package_into(vol, base_sys, base_sw, nullptr, (d / "winvdisks.inf").string());
    const auto bound_out = set_boot_disk(vol, base_sys, base_sw, nullptr, initial);
    CHECK(bound_out["changed"].asBool());

    // Add wvdufs marker + stale Disk/FileSystem values so we can verify narrow mode
    // retires Disk/FileSystem while NOT touching storufs, Enum, SOFTWARE, or Boot SD.
    base_sys.set(boot, "Disk", reg_string("stale-disk"));
    base_sys.set(boot, "FileSystem", reg_string("f2fs"));
    base_sys.ensure("DriverDatabase\\DriverPackages\\wvdufs.inf_arm64_1");
    const Bytes base_sys_bytes = base_sys.finish();
    const Bytes base_sw_bytes = base_sw.finish();
    const Bytes orig_boot_sd = HiveEdit(base_sys_bytes).security(boot);
    CHECK(!orig_boot_sd.empty());

    // 1. Positive narrow update via set_boot_disk(..., update_only=true)
    {
        HiveEdit sys(base_sys_bytes), sw(base_sw_bytes);
        const BootDisk renamed{"{abcdef01-2345-6789-abcd-ef0123456789}", "/auxos/disks/copy-1.vhdx", "vhdx", false, true};
        const auto out = set_boot_disk(vol, sys, sw, nullptr, renamed);
        CHECK(out["changed"].asBool() && out["update_only"].asBool());
        CHECK(out["device"] == "ROOT\\winvdisks\\0000" && out["driver"] == added["published_name"]);
        CHECK(out["version"] == "1.0.16.0" && !out["writable"].asBool());
        CHECK(sw.changed() == 0);
        const Bytes after_bytes = sys.finish();
        const HiveEdit after(after_bytes);
        CHECK(reg_text(*after.read(boot, "Partition")) == renamed.partition);
        CHECK(reg_text(*after.read(boot, "Path")) == renamed.path);
        CHECK(reg_text(*after.read(boot, "Format")) == "vhdx");
        CHECK(decode_dword(after.read(boot, "Writable")) == 0);
        CHECK(!after.read(boot, "Disk") && !after.read(boot, "FileSystem"));
        // Security descriptor of Parameters\Boot preserved byte-for-byte
        CHECK(after.security(boot) == orig_boot_sd);
        // storufs NOT modified even though wvdufs.inf_* is in DriverPackages
        CHECK(decode_dword(after.read(storufs, "Start")) == 0);
        // Re-running with identical values is a no-op
        HiveEdit idemp(after_bytes);
        const auto same = update_boot_disk(idemp, renamed);
        CHECK(!same["changed"].asBool() && idemp.changed() == 0);

        // 1b. Partition/Path-only narrow update (update_format=false, update_writable=false)
        // preserves existing Format ("raw") and Writable (0) untouched!
        HiveEdit custom_fmt(after_bytes);
        custom_fmt.replace(boot, "Format", reg_string("raw"));
        custom_fmt.replace(boot, "Writable", reg_dword(0));
        const Bytes custom_bytes = custom_fmt.finish();
        HiveEdit narrow_pp(custom_bytes);
        const BootDisk path_only{"{11111111-2222-3333-4444-555555555555}", "/auxos/disks/copy-2.img", "vhdx", true,
                                 /*update_only=*/true, /*update_format=*/false, /*update_writable=*/false};
        const auto pp_out = update_boot_disk(narrow_pp, path_only);
        CHECK(pp_out["changed"].asBool() && pp_out["format"] == "raw" && !pp_out["writable"].asBool());
        const HiveEdit pp_after(narrow_pp.finish());
        CHECK(reg_text(*pp_after.read(boot, "Partition")) == path_only.partition);
        CHECK(reg_text(*pp_after.read(boot, "Path")) == path_only.path);
        CHECK(reg_text(*pp_after.read(boot, "Format")) == "raw");
        CHECK(decode_dword(pp_after.read(boot, "Writable")) == 0);
        CHECK(pp_after.security(boot) == orig_boot_sd);
    }

    auto expect_narrow_error = [&](const Bytes &hive_bytes, const S &expected_reason) {
        HiveEdit sys(hive_bytes), sw(base_sw_bytes);
        const BootDisk upd{"{abcdef01-2345-6789-abcd-ef0123456789}", "/auxos/disks/b.vhdx", "vhdx", true, true};
        S code, reason;
        try {
            (void)set_boot_disk(vol, sys, sw, nullptr, upd);
        } catch (const UserError &e) {
            code = e.code;
            for (const auto &[k, v] : e.details)
                if (k == "reason")
                    reason = v.text;
        }
        CHECK(code == "boot_disk_not_bound" && reason == expected_reason);
        CHECK(sys.changed() == 0 && sw.changed() == 0);
    };

    // 2. Missing ROOT\winvdisks device
    {
        HiveEdit sys(base_sys_bytes);
        sys.delete_tree(cs + "Enum\\ROOT\\winvdisks");
        expect_narrow_error(sys.finish(), "device_missing");
    }
    // 3. Unbound Driver / missing Control\Class key
    {
        HiveEdit sys(base_sys_bytes);
        const S drv = reg_text(*sys.read(dev, "Driver"));
        sys.delete_tree(cs + "Control\\Class\\" + drv);
        expect_narrow_error(sys.finish(), "driver_unbound");
    }
    // 4. Missing Service value on device
    {
        HiveEdit sys(base_sys_bytes);
        (void)sys.retire_value(dev, "Service", true);
        expect_narrow_error(sys.finish(), "service_missing");
    }
    // 5. Mismatched Service name (even when that other service has Parameters\Boot)
    {
        HiveEdit sys(base_sys_bytes);
        sys.replace(dev, "Service", reg_string("otherdrv"));
        sys.ensure(cs + "Services\\otherdrv\\Parameters\\Boot");
        expect_narrow_error(sys.finish(), "service_mismatch");
    }
    // 6. Missing Services\winvdisks key
    {
        HiveEdit sys(base_sys_bytes);
        sys.delete_tree(svc);
        expect_narrow_error(sys.finish(), "service_key_missing");
    }
    // 7. Missing Services\winvdisks\Parameters\Boot key
    {
        HiveEdit sys(base_sys_bytes);
        sys.delete_tree(boot);
        expect_narrow_error(sys.finish(), "boot_key_missing");
    }
    // 8. Corrupted Select\Current upper 16 bits (0x00010001) rejected without mutation
    {
        HiveEdit sys(base_sys_bytes);
        sys.replace("Select", "Current", reg_dword(0x00010001u));
        HiveEdit check_sys(sys.finish());
        bool threw = false;
        try {
            (void)update_boot_disk(check_sys, {"{abcdef01-2345-6789-abcd-ef0123456789}", "/auxos/disks/b.vhdx", "vhdx", true, true});
        } catch (const std::runtime_error &) {
            threw = true;
        }
        CHECK(threw && check_sys.changed() == 0);
    }
    std::cout << "PASS: test_update_boot_disk_narrow\n";
}

void test_existing_package_read_io_error_not_conflict(const fs::path &tmp) {
    struct IoFailingVolume final : DriverStoreVolume {
        FakeDriverStoreVolume inner;
        bool fail_read = false;
        bool has_directory(const S &dir) const override { return inner.has_directory(dir); }
        std::vector<S> list_files(const S &dir) const override { return inner.list_files(dir); }
        Bytes directory_security(const S &dir) const override { return inner.directory_security(dir); }
        void directory(const S &dir, std::span<const uint8_t> sd) override { inner.directory(dir, sd); }
        void store_file(const S &dir, const S &file, std::span<const uint8_t> data,
                        std::span<const uint8_t> sd) override {
            inner.store_file(dir, file, data, sd);
        }
        void replace_file(const S &dir, const S &file, std::span<const uint8_t> data,
                          std::span<const uint8_t> sd) override {
            inner.replace_file(dir, file, data, sd);
        }
        Bytes read_file(const S &dir, const S &file) const override {
            if (fail_read)
                throw std::system_error(EIO, std::generic_category(), "simulated I/O read failure");
            return inner.read_file(dir, file);
        }
    };

    const fs::path d = tmp / "io_err_pkg";
    fs::create_directories(d);
    write_file(d / "sample.inf",
               "[Version]\r\n"
               "Signature = \"$WINDOWS NT$\"\r\n"
               "Class = System\r\n"
               "ClassGuid = {4d36e97d-e325-11ce-bfc1-08002be10318}\r\n"
               "Provider = %P%\r\n"
               "CatalogFile = sample.cat\r\n"
               "DriverVer = 01/01/2026,1.0.0.0\r\n"
               "[Manufacturer]\r\n"
               "%P% = M,NTARM64\r\n"
               "[M.NTARM64]\r\n"
               "%D% = Inst, ROOT\\sample\r\n"
               "[SourceDisksNames]\r\n1 = %P%\r\n"
               "[SourceDisksFiles]\r\nsample.sys = 1\r\n"
               "[DestinationDirs]\r\nDefaultDestDir = 13\r\n"
               "[Inst.NT]\r\nCopyFiles = F\r\n"
               "[F]\r\nsample.sys\r\n"
               "[Inst.NT.Services]\r\nAddService = , 2\r\n"
               "[Strings]\r\nP = \"Test\"\r\nD = \"Sample\"\r\n");
    write_file(d / "sample.cat", "cat-bytes");
    write_file(d / "sample.sys", "sys-bytes");

    HiveEdit system(make_empty_hive());
    init_system_hive(system, "ARM64", true);
    HiveEdit software(make_empty_hive());
    IoFailingVolume vol;
    const auto added = add_driver_package_into(vol, system, software, nullptr, (d / "sample.inf").string());
    const S pkg = added["driver_store_name"].asString();

    // 1. I/O read error on an existing package file MUST NOT be misclassified as driver_conflict.
    vol.fail_read = true;
    bool caught_io = false, caught_user = false;
    try {
        (void)add_driver_package_into(vol, system, software, nullptr, (d / "sample.inf").string());
    } catch (const UserError &) {
        caught_user = true;
    } catch (const std::system_error &e) {
        caught_io = (e.code().value() == EIO);
    }
    CHECK(caught_io && !caught_user);

    // 2. Genuinely missing file in FileRepository/<pkg> reports driver_conflict.
    vol.fail_read = false;
    vol.inner.files.erase("/Windows/System32/DriverStore/FileRepository/" + pkg + "/sample.sys");
    S conflict_code;
    try {
        (void)add_driver_package_into(vol, system, software, nullptr, (d / "sample.inf").string());
    } catch (const UserError &e) {
        conflict_code = e.code;
    }
    CHECK(conflict_code == "driver_conflict");

    // 3. Directory check I/O error MUST propagate EIO instead of reporting driver_conflict.
    struct DirIoFailingVolume final : DriverStoreVolume {
        FakeDriverStoreVolume inner;
        bool fail_dir = false;
        bool has_directory(const S &dir) const override {
            if (fail_dir)
                throw std::system_error(EIO, std::generic_category(), "simulated directory EIO");
            return inner.has_directory(dir);
        }
        std::vector<S> list_files(const S &dir) const override { return inner.list_files(dir); }
        std::vector<S> list_subdirs(const S &dir) const override { return inner.list_subdirs(dir); }
        Bytes directory_security(const S &dir) const override { return inner.directory_security(dir); }
        void directory(const S &dir, std::span<const uint8_t> sd) override { inner.directory(dir, sd); }
        void store_file(const S &dir, const S &file, std::span<const uint8_t> data,
                        std::span<const uint8_t> sd) override {
            inner.store_file(dir, file, data, sd);
        }
        void replace_file(const S &dir, const S &file, std::span<const uint8_t> data,
                          std::span<const uint8_t> sd) override {
            inner.replace_file(dir, file, data, sd);
        }
        Bytes read_file(const S &dir, const S &file) const override { return inner.read_file(dir, file); }
    };
    DirIoFailingVolume dvol;
    dvol.inner = vol.inner;
    dvol.fail_dir = true;
    caught_io = false;
    caught_user = false;
    try {
        (void)add_driver_package_into(dvol, system, software, nullptr, (d / "sample.inf").string());
    } catch (const UserError &) {
        caught_user = true;
    } catch (const std::system_error &e) {
        caught_io = (e.code().value() == EIO);
    }
    CHECK(caught_io && !caught_user);
    std::cout << "PASS: test_existing_package_read_io_error_not_conflict\n";
}

void test_shared_service_subdir_and_io_error() {
    struct SharedVol final : DriverStoreVolume {
        FakeDriverStoreVolume inner;
        bool fail_dir = false;
        bool has_directory(const S &dir) const override {
            if (fail_dir)
                throw std::system_error(EIO, std::generic_category(), "simulated dir EIO");
            return inner.has_directory(dir);
        }
        std::vector<S> list_files(const S &dir) const override { return inner.list_files(dir); }
        std::vector<S> list_subdirs(const S &dir) const override { return inner.list_subdirs(dir); }
        Bytes directory_security(const S &dir) const override { return inner.directory_security(dir); }
        void directory(const S &dir, std::span<const uint8_t> sd) override { inner.directory(dir, sd); }
        void store_file(const S &dir, const S &file, std::span<const uint8_t> data,
                        std::span<const uint8_t> sd) override {
            inner.store_file(dir, file, data, sd);
        }
        void replace_file(const S &dir, const S &file, std::span<const uint8_t> data,
                          std::span<const uint8_t> sd) override {
            inner.replace_file(dir, file, data, sd);
        }
        Bytes read_file(const S &dir, const S &file) const override { return inner.read_file(dir, file); }
    };

    auto make_hives = []() {
        HiveEdit sys(make_empty_hive());
        init_system_hive(sys, "ARM64", false);
        const S cs = "ControlSet001";
        const S db = "DriverDatabase";
        auto make_multi = [](std::initializer_list<S> items) {
            Bytes b;
            for (const S &o : items) {
                for (char c : o) {
                    b.push_back(uint8_t(c));
                    b.push_back(0);
                }
                b.push_back(0);
                b.push_back(0);
            }
            b.push_back(0);
            b.push_back(0);
            return HiveValue{7, b};
        };
        sys.set(db, "OemInfMap", {3, Bytes{0xC0}}); // oem0.inf + oem1.inf
        sys.set(db + "\\DriverInfFiles\\oem0.inf", "", make_multi({"pkg_a.inf_arm64_1111111111111111"}));
        sys.set(db + "\\DriverInfFiles\\oem0.inf", "Active", reg_string("pkg_a.inf_arm64_1111111111111111"));
        sys.set(db + "\\DriverPackages\\pkg_a.inf_arm64_1111111111111111", "", reg_string("oem0.inf"));
        sys.set(db + "\\DriverInfFiles\\oem1.inf", "", make_multi({"pkg_b.inf_arm64_2222222222222222"}));
        sys.set(db + "\\DriverInfFiles\\oem1.inf", "Active", reg_string("pkg_b.inf_arm64_2222222222222222"));
        sys.set(db + "\\DriverPackages\\pkg_b.inf_arm64_2222222222222222", "", reg_string("oem1.inf"));
        const S svc = cs + "\\Services\\SharedSvc";
        sys.set(svc, "ImagePath",
                {2, reg_string("\\SystemRoot\\System32\\DriverStore\\FileRepository\\pkg_a.inf_arm64_1111111111111111\\Sub\\Nested\\shared.sys").bytes});
        sys.set(svc, "Owners", make_multi({"oem0.inf", "oem1.inf"}));
        return sys.finish();
    };

    // 1. Subdirectory ImagePath in another owner's FileRepository preserves the shared service and rewrites ImagePath.
    SharedVol vol;
    vol.inner.dirs.insert("/Windows/System32/DriverStore/FileRepository/pkg_b.inf_arm64_2222222222222222");
    vol.inner.dirs.insert("/Windows/System32/DriverStore/FileRepository/pkg_b.inf_arm64_2222222222222222/sub");
    vol.inner.dirs.insert("/Windows/System32/DriverStore/FileRepository/pkg_b.inf_arm64_2222222222222222/sub/nested");
    vol.inner.files["/Windows/System32/DriverStore/FileRepository/pkg_b.inf_arm64_2222222222222222/sub/nested/SHARED.SYS"] =
        Bytes{1, 2, 3};
    CHECK(driver_store_package_has_file(vol, "pkg_b.inf_arm64_2222222222222222", "Sub\\Nested\\shared.sys"));
    CHECK(!driver_store_package_has_file(vol, "pkg_b.inf_arm64_2222222222222222", "Sub\\Nested\\missing.sys"));

    HiveEdit sys(make_hives());
    HiveEdit sw(make_empty_hive());
    Json::Value out;
    const auto in_store = [&](const S &p, const S &f) { return driver_store_package_has_file(vol, p, f); };
    (void)remove_driver_registration(sys, sw, nullptr, "oem0.inf", in_store, out);
    CHECK(out["services_removed"].empty());
    CHECK(sys.has_key("ControlSet001\\Services\\SharedSvc"));
    const auto new_ip = sys.read("ControlSet001\\Services\\SharedSvc", "ImagePath");
    CHECK(new_ip.has_value());
    CHECK(reg_text(*new_ip) ==
          "\\SystemRoot\\System32\\DriverStore\\FileRepository\\pkg_b.inf_arm64_2222222222222222\\Sub\\Nested\\shared.sys");
    CHECK(decode_multi_sz(sys.read("ControlSet001\\Services\\SharedSvc", "Owners")) == std::vector<S>{"oem1.inf"});

    // 2. I/O error probing the other owner's FileRepository MUST throw EIO and NOT delete the shared service!
    HiveEdit sys2(make_hives());
    HiveEdit sw2(make_empty_hive());
    vol.fail_dir = true;
    bool caught_io = false;
    try {
        Json::Value out2;
        (void)remove_driver_registration(sys2, sw2, nullptr, "oem0.inf", in_store, out2);
    } catch (const std::system_error &e) {
        caught_io = (e.code().value() == EIO);
    }
    CHECK(caught_io);
    CHECK(sys2.has_key("ControlSet001\\Services\\SharedSvc"));
    std::cout << "PASS: test_shared_service_subdir_and_io_error\n";
}

void test_remove_driver_preserves_shared_system_driver_binary() {
    auto make_multi = [](std::initializer_list<S> items) {
        Bytes b;
        for (const S &o : items) {
            for (char c : o) {
                b.push_back(uint8_t(c));
                b.push_back(0);
            }
            b.push_back(0);
            b.push_back(0);
        }
        b.push_back(0);
        b.push_back(0);
        return HiveValue{7, b};
    };
    auto dword = [](uint32_t v) {
        return HiveValue{4, Bytes{uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16), uint8_t(v >> 24)}};
    };

    // Exercise every ImagePath spelling on a second distinct service key sharing shared.sys,
    // plus an implicit kernel-driver service (Type=1, no ImagePath) named "shared".
    const std::vector<std::pair<S, std::optional<HiveValue>>> other_spellings = {
        {"OtherSvcPlain", HiveValue{2, reg_string("system32\\drivers\\shared.sys").bytes}},
        {"OtherSvcSysRoot", HiveValue{2, reg_string("\\SystemRoot\\System32\\drivers\\SHARED.SYS").bytes}},
        {"OtherSvcEnv", HiveValue{2, reg_string("%SystemRoot%\\System32\\drivers\\Shared.sys").bytes}},
        {"OtherSvcQuotedArgs", HiveValue{2, reg_string("\"%SystemRoot%\\System32\\drivers\\Shared.sys\" /arg 1").bytes}},
        {"OtherSvcDriveArgs", HiveValue{1, reg_string("C:\\Windows\\System32\\drivers\\shared.sys -k").bytes}},
        {"OtherSvcNtPrefix", HiveValue{2, reg_string("\\??\\C:\\Windows\\System32\\drivers\\shared.sys").bytes}},
        {"OtherSvcWinDir", HiveValue{2, reg_string("%windir%/System32/drivers/shared.sys").bytes}},
        {"shared", std::nullopt}, // Type=1 without ImagePath -> implicit System32\drivers\shared.sys
    };

    const auto no_files = [](const S &, const S &) { return false; };
    for (const auto &[other_svc, other_ip] : other_spellings) {
        HiveEdit sys(make_empty_hive());
        init_system_hive(sys, "ARM64", false);
        const S cs = "ControlSet001";
        const S db = "DriverDatabase";
        sys.set(db, "OemInfMap", {3, Bytes{0xC0}});
        sys.set(db + "\\DriverInfFiles\\oem0.inf", "", make_multi({"pkg_a.inf_arm64_1111111111111111"}));
        sys.set(db + "\\DriverInfFiles\\oem0.inf", "Active", reg_string("pkg_a.inf_arm64_1111111111111111"));
        sys.set(db + "\\DriverPackages\\pkg_a.inf_arm64_1111111111111111", "", reg_string("oem0.inf"));
        sys.set(db + "\\DriverInfFiles\\oem1.inf", "", make_multi({"pkg_b.inf_arm64_2222222222222222"}));
        sys.set(db + "\\DriverInfFiles\\oem1.inf", "Active", reg_string("pkg_b.inf_arm64_2222222222222222"));
        sys.set(db + "\\DriverPackages\\pkg_b.inf_arm64_2222222222222222", "", reg_string("oem1.inf"));

        // Service A (owned only by oem0.inf) points to shared.sys
        const S svc_a = cs + "\\Services\\SvcA";
        sys.set(svc_a, "Type", dword(1));
        sys.set(svc_a, "ImagePath", {2, reg_string("System32\\drivers\\shared.sys").bytes});
        sys.set(svc_a, "Owners", make_multi({"oem0.inf"}));

        // Service Sole (owned only by oem0.inf) points to sole.sys (not shared)
        const S svc_sole = cs + "\\Services\\SvcSole";
        sys.set(svc_sole, "Type", dword(1));
        sys.set(svc_sole, "ImagePath", {2, reg_string("\\SystemRoot\\System32\\drivers\\sole.sys").bytes});
        sys.set(svc_sole, "Owners", make_multi({"oem0.inf"}));

        // Distinct second service pointing to shared.sys (either owned by oem1.inf or inbox with no Owners)
        const S svc_b = cs + "\\Services\\" + other_svc;
        sys.set(svc_b, "Type", dword(1));
        if (other_ip.has_value())
            sys.set(svc_b, "ImagePath", *other_ip);
        if (other_svc == "OtherSvcPlain")
            sys.set(svc_b, "Owners", make_multi({"oem1.inf"}));

        HiveEdit sw(make_empty_hive());
        Json::Value out;
        const auto removed = remove_driver_registration(sys, sw, nullptr, "oem0.inf", no_files, out);
        CHECK(!sys.has_key(svc_a));
        CHECK(!sys.has_key(svc_sole));
        CHECK(sys.has_key(svc_b));
        // shared.sys MUST NOT be in service_images; sole.sys MUST be!
        bool has_shared = false, has_sole = false;
        for (const auto &leaf : removed.service_images) {
            if (leaf == "shared.sys") has_shared = true;
            if (leaf == "sole.sys") has_sole = true;
        }
        CHECK(!has_shared);
        CHECK(has_sole);
    }
    std::cout << "PASS: test_remove_driver_preserves_shared_system_driver_binary\n";
}

int main() {
    const fs::path tmp = fs::temp_directory_path() / ("wintool-comp-test-" + std::to_string(::getpid()));
    fs::remove_all(tmp);
    fs::create_directories(tmp);
    test_live_ipf_cpu_inf(tmp);
    test_live_dtt_ext_inf(tmp);
    test_live_heci_inf(tmp);
    test_addreg_delete(tmp);
    test_viosock_add_component_expansion(tmp);
    test_software_component_inf_split_and_nonsplit(tmp);
    test_negative_and_edge_cases(tmp);
    test_component_reinstall_marking_on_existing_enum(tmp);
    test_boot_device_bound(tmp);
    test_boot_device_with_needs_and_filter(tmp);
    test_release_devices();
    test_extension_id(tmp);
    test_device_properties(tmp);
    test_device_display_names(tmp);
    test_set_boot_disk(tmp);
    test_current_control_set_validation();
    test_update_boot_disk_narrow(tmp);
    test_existing_package_read_io_error_not_conflict(tmp);
    test_shared_service_subdir_and_io_error();
    test_remove_driver_preserves_shared_system_driver_binary();
    fs::remove_all(tmp);
    std::cout << "ALL DRIVER STORE COMPONENTS TESTS PASSED\n";
    return 0;
}
