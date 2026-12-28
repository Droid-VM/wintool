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
    Bytes directory_security(const S &) const override { return make_minimal_sd(); }
    void directory(const S &dir, std::span<const uint8_t>) override { dirs.insert(dir); }
    void store_file(const S &dir, const S &file, std::span<const uint8_t> data, std::span<const uint8_t>) override {
        files[dir + "/" + file] = Bytes(data.begin(), data.end());
    }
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
            char expected;     // m: marked, l: left to Windows, -: neither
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
            {"starts_windows", plain.c_str(), 2025, "0.9.0.0", 0, 0xff, 'l'},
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
        std::set<S> marked, later;
        for (const auto &id : res["reinstall_marked"])
            marked.insert(id.asString());
        for (const auto &id : res["update_in_windows"])
            later.insert(id.asString());
        for (const auto &c : cases) {
            const S id = "PCI\\VEN_1AF4&DEV_1053&SUBSYS_00011AF4\\" + S(c.name);
            const char got = marked.contains(id) ? 'm' : later.contains(id) ? 'l' : '-';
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
    test_extension_id(tmp);
    test_device_properties(tmp);
    fs::remove_all(tmp);
    std::cout << "ALL DRIVER STORE COMPONENTS TESTS PASSED\n";
    return 0;
}
