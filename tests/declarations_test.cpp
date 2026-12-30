// SPDX-License-Identifier: GPL-3.0-or-later
// What declarations_hash() may ignore between two builds of a component, and what
// it must not: an equal hash lets an update keep registrations it cannot redo.
// Also the values of startAfterInstall a service may have.
#include "component.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
#include <sys/types.h>

// The patched wimlib, here for its decompressors, asks the program for these.
extern "C" int wt_media_dup_fd() { return -1; }
extern "C" uint64_t wt_media_size() { return 0; }
extern "C" int wt_media_pread(void *, size_t, off_t) { return -1; }
extern "C" void *wt_mount_target() { return nullptr; }

namespace {
using S = std::string;
void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "declarations FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

const CsiIdentity owner{"Example", "neutral", "4.0.1.0", "31bf3856ad364e35", "amd64", "nonSxS", "", ""};
S manifest(const S &body) {
    return "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
           "<assemblyIdentity name=\"Example\" version=\"4.0.1.0\" processorArchitecture=\"amd64\" "
           "language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>" +
           body + "</assembly>";
}
bool same(const S &a, const S &b) {
    auto hash = [](const S &body) {
        const auto text = manifest(body);
        return declarations_hash({reinterpret_cast<const uint8_t *>(text.data()), text.size()}, owner);
    };
    return hash(a) == hash(b);
}
S file(const S &attributes) { return "<file name=\"a.dll\" destinationPath=\"$(runtime.system32)\\\" " + attributes + "/>"; }
S events(const S &body) {
    return "<instrumentation><events xmlns=\"http://schemas.microsoft.com/win/2004/08/events\">" + body +
           "</events></instrumentation>";
}
S provider(const S &body, const S &module = "a.dll") {
    return "<provider name=\"P\" guid=\"{e13c0d23-ccbc-4e12-931b-d9cc2eee27e4}\" resourceFileName=\"" + module +
           "\">" + body + "</provider>";
}
struct Metadata final : PackageMetadata {
    S text;
    explicit Metadata(S t) : text(std::move(t)) {}
    S exact_manifest(const S &) const override { return {}; }
    std::vector<S> names(const S &) const override { return {}; }
    bool contains(const S &) const override { return true; }
    std::vector<uint8_t> read(const S &, size_t) const override { return {text.begin(), text.end()}; }
};
// Whether a service declared with this startAfterInstall is understood.
bool service(const S &type, const S &after) {
    const Metadata meta(manifest(
        "<memberships><categoryMembership><id name=\"Microsoft.Windows.Categories.Services\" version=\"4.0.1.0\" "
        "publicKeyToken=\"31bf3856ad364e35\" typeName=\"Service\"/><categoryInstance><serviceData name=\"example\" "
        "displayName=\"Example\" errorControl=\"normal\" start=\"boot\" type=\"" + type +
        "\" imagePath=\"system32\\drivers\\example.sys\" startAfterInstall=\"" + after +
        "\"/></categoryInstance></categoryMembership></memberships>"));
    const auto c = read_component(meta, {}, owner.store_name());
    return c.other_actions.empty() && c.services.size() == 1;
}
// The svchost group a service joins, as "GROUP", "first GROUP" or "" if not understood.
S group(const S &position) {
    const Metadata meta(manifest(
        "<memberships><categoryMembership><id name=\"Microsoft.Windows.Categories\" version=\"1.0.0.0\" "
        "publicKeyToken=\"365143bb27e7ac8b\" typeName=\"SvcHost\"/><categoryInstance subcategory=\"Example\">"
        "<serviceGroup position=\"" + position + "\" serviceName=\"example\"/></categoryInstance>"
        "</categoryMembership></memberships>"));
    const auto c = read_component(meta, {}, owner.store_name());
    if (!c.other_actions.empty() || c.service_groups.size() != 1 || c.service_groups[0].service != "example")
        return {};
    return (c.service_groups[0].first ? "first " : "") + c.service_groups[0].group;
}
} // namespace

int main() {
    const S sddl = "<trustInfo><security/></trustInfo>", key = "<registryKeys><registryKey keyName=\"K\"/></registryKeys>";
    // A build's own paths, a .NET file's SHA-1 and the order of the sections.
    CHECK(same(file("sourcePath=\".\\\" importPath=\"x\\\""),
               file("sourcePath=\"Win\\\" importPath=\"y\\\" hash=\"00\" hashalg=\"SHA1\"")));
    CHECK(same(file("") + sddl + key, key + file("") + sddl));
    // Where a file goes, how it is written, and which sections there are.
    CHECK(!same(file(""), file("destinationName=\"b.dll\"")));
    CHECK(!same(file(""), file("writeableType=\"systemData\"")));
    CHECK(!same(file(""), "<file name=\"a.dll\" destinationPath=\"$(runtime.drivers)\\\"/>"));
    CHECK(!same(file(""), file("") + file("")));
    CHECK(!same(file("") + key, file("")));
    CHECK(!same(file("") + key, file("") + "<registryKeys><registryKey keyName=\"L\"/></registryKeys>"));
    // The events of a publisher are in its compiled module...
    const S channel = "<channels><channel name=\"P/Operational\" type=\"Operational\"/></channels>";
    CHECK(same(events("<cmi/>" + provider("")), events(provider("<events><event value=\"1\"/></events><keywords/>"))));
    CHECK(same(events(provider(channel)), events(provider(channel + "<tasks/>"))));
    // ...the publisher itself and its channels are registered.
    CHECK(!same(events(provider(channel)), events(provider(""))));
    CHECK(!same(events(provider(channel)),
                events(provider("<channels><channel name=\"P/Operational\" type=\"Admin\"/></channels>"))));
    CHECK(!same(events(provider("")), events(provider("", "b.dll"))));
    CHECK(!same(events(provider("")), events("<cmi/>")));

    CHECK(service("fileSystemDriver", "asynchronous"));
    CHECK(!service("fileSystemDriver", "synchronous"));
    CHECK(!service("fileSystemDriver", "now"));

    CHECK(group("last") == "Example" && group("any") == "Example");
    CHECK(group("first") == "first Example"); // PrintScanBrokerService 26100.9278
    CHECK(group("second").empty());

    // A service that runs from its INF's driver store package, by either root.
    const auto image = [](const S &path) { return HiveValue{2, reg_utf16(path)}; };
    const S store = "\\System32\\DriverStore\\FileRepository\\";
    CHECK(in_driver_package(image("\\SystemRoot" + store + "UioMap.inf_arm64_bb0f\\uiomap.sys"), "uiomap.inf"));
    CHECK(in_driver_package(image("%SystemRoot%" + store + "mptfcore.inf_arm64_30a8\\MptfGenericService.exe"),
                            "mptfcore.inf"));
    CHECK(!in_driver_package(image("\\SystemRoot" + store + "uiomap.inf_arm64_bb0f\\uiomap.sys"), "map.inf"));
    CHECK(!in_driver_package(image("system32\\drivers\\tsusbflt.sys"), "tsusbhub.inf"));
    CHECK(!in_driver_package(std::nullopt, "uiomap.inf"));

    using Files = std::vector<S>;
    CHECK(service_image_files(std::nullopt, 1, "disk") == Files{"/Windows/System32/drivers/disk.sys"});
    CHECK(service_image_files(std::nullopt, 0x20, "x").empty());
    CHECK(service_image_files(image("system32\\drivers\\dam.sys"), 1, "dam") == Files{"/Windows/System32/drivers/dam.sys"});
    CHECK(service_image_files(image("\\??\\C:\\Windows\\x.sys"), 1, "x") == Files{"/Windows/x.sys"});
    CHECK(service_image_files(image("%SystemRoot%\\System32\\svchost.exe -k netsvcs"), 0x20, "x") ==
          (Files{"/Windows/System32/svchost.exe", "/Windows/System32/svchost.exe -k",
                 "/Windows/System32/svchost.exe -k netsvcs"}));
    CHECK(service_image_files(image("C:\\Program Files\\a -svc"), 0x10, "x") ==
          (Files{"/Program.exe", "/Program Files/a.exe", "/Program Files/a -svc.exe"}));
    CHECK(service_image_files(image("\"C:\\Program Files\\A B\\c.exe\" /svc"), 0x10, "x") ==
          Files{"/Program Files/A B/c.exe"});
    CHECK(service_image_files(image("D:\\x.exe"), 0x10, "x").empty());
    CHECK(service_image_files(image("%Unknown%\\x.exe"), 0x10, "x").empty());

    // Empty <feature/> marker on a deployment manifest (e.g. Camera-CCX-Deployment
    // 9549 in KB5127648) vs non-empty or non-deployment <feature>.
    auto read_arm64 = [](const S &body) {
        const CsiIdentity id{"Microsoft-Windows-Camera-CCX-Deployment", "neutral", "10.0.26100.9549",
                             "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
        const S xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
                      "<assemblyIdentity name=\"Microsoft-Windows-Camera-CCX-Deployment\" version=\"10.0.26100.9549\" "
                      "processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
                      "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>" +
                      body + "</assembly>";
        const Metadata meta(xml);
        return read_component(meta, {}, id.store_name());
    };
    {
        const auto c = read_arm64("<deployment xmlns=\"urn:schemas-microsoft-com:asm.v3\"/><feature/>");
        CHECK(c.other_actions.empty());
        CHECK(c.empty_feature);
        CHECK(c.inherited_xml.size() == 1 && c.inherited_xml.contains("feature"));
    }
    {
        const auto c = read_arm64("<deployment/><feature><!-- comment -->  \n\t</feature>");
        CHECK(c.other_actions.empty());
        CHECK(c.empty_feature);
    }
    {
        const auto c = read_arm64("<deployment/><feature name=\"x\"/>");
        CHECK(c.other_actions.empty());
        CHECK(!c.empty_feature);
        CHECK(c.inherited_xml.contains("feature"));
    }
    {
        const auto c = read_arm64("<deployment/><feature><child/></feature>");
        CHECK(c.other_actions.empty());
        CHECK(!c.empty_feature);
        CHECK(c.inherited_xml.contains("feature"));
    }
    {
        const auto c = read_arm64("<deployment/><feature>text</feature>");
        CHECK(c.other_actions.empty());
        CHECK(!c.empty_feature);
        CHECK(c.inherited_xml.contains("feature"));
    }
    {
        const auto c = read_arm64("<feature/>");
        CHECK(c.other_actions.empty());
        CHECK(!c.empty_feature);
        CHECK(c.inherited_xml.contains("feature"));
    }

    // manifest_has_configuration(): detect whether a manifest carries <configuration>.
    {
        const S no_cfg = manifest("<registryKeys><registryKey keyName=\"HKEY_LOCAL_MACHINE\\SOFTWARE\\X\"/></registryKeys>");
        const S with_cfg = manifest("<configuration xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\"/>");
        CHECK(!manifest_has_configuration({reinterpret_cast<const uint8_t *>(no_cfg.data()), no_cfg.size()}));
        CHECK(manifest_has_configuration({reinterpret_cast<const uint8_t *>(with_cfg.data()), with_cfg.size()}));
    }

    // user_template_key(): allow wildcard '*' (e.g. Shell32 Classes\*\ShellEx) while rejecting '?'.
    {
        const auto star = user_template_key("HKEY_USERS\\.DEFAULT\\Software\\Classes\\*\\ShellEx\\ContextMenuHandlers");
        CHECK(star && star->hive == "DEFAULT" && star->key == "Software\\Classes\\*\\ShellEx\\ContextMenuHandlers");
        CHECK(!user_template_key("HKEY_USERS\\.DEFAULT\\Software\\Classes\\?\\ShellEx"));
    }

    // machine_key_view(): arm64.arm redirects to WowAA32Node, leaves explicit WowAA32Node & Wow6432Node unnested;
    // arm64.x86 still rejects explicit WowAA32Node.
    {
        const auto r1 = machine_key_view("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Example", 1, "arm64.arm");
        CHECK(r1.hive == "SOFTWARE" && r1.key == "WowAA32Node\\Microsoft\\Example");
        const auto r2 = machine_key_view("HKEY_CLASSES_ROOT\\CLSID\\{11111111-2222-3333-4444-555555555555}", 1, "arm64.arm");
        CHECK(r2.hive == "SOFTWARE" && r2.key == "Classes\\WowAA32Node\\CLSID\\{11111111-2222-3333-4444-555555555555}");
        const auto r3 = machine_key_view("HKEY_CLASSES_ROOT\\Wow6432Node\\CLSID\\{ceff45ee-c862-41de-aee2-a982c8158921}", 1, "arm64.arm");
        CHECK(r3.hive == "SOFTWARE" && r3.key == "Classes\\Wow6432Node\\CLSID\\{ceff45ee-c862-41de-aee2-a982c8158921}");
        const auto r4 = machine_key_view("HKEY_CLASSES_ROOT\\WowAA32Node\\CLSID\\{ceff45ee-c862-41de-aee2-a982c8158921}", 1, "arm64.arm");
        CHECK(r4.hive == "SOFTWARE" && r4.key == "Classes\\WowAA32Node\\CLSID\\{ceff45ee-c862-41de-aee2-a982c8158921}");
        bool threw = false;
        try {
            (void)machine_key_view("HKEY_CLASSES_ROOT\\WowAA32Node\\CLSID\\{11111111-2222-3333-4444-555555555555}", 1, "arm64.x86");
        } catch (const std::runtime_error &) {
            threw = true;
        }
        CHECK(threw);
    }

    // registry_declaration_update(): normalize a single trailing '\' on keyName (e.g. 21H2 SimAuth).
    {
        const CsiIdentity old_id{"Example", "neutral", "10.0.22000.1", "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
        const CsiIdentity new_id{"Example", "neutral", "10.0.22000.2600", "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
        auto mk = [](const S &ver, const S &val) {
            return "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
                   "<assemblyIdentity name=\"Example\" version=\"" + ver +
                   "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
                   "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
                   "<registryKeys><registryKey keyName=\"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Eaphost\\Methods\\311\\18\\\">"
                   "<registryValue name=\"Properties\" valueType=\"REG_DWORD\" value=\"" + val + "\"/>"
                   "</registryKey></registryKeys></assembly>";
        };
        const S prev_xml = mk("10.0.22000.1", "0x00000001");
        const S next_xml = mk("10.0.22000.2600", "0x00000002");
        const Metadata meta(next_xml);
        auto comp = read_component(meta, {}, new_id.store_name());
        comp.inherited_xml["registryKeys"] = {};
        std::set<S> new_defaults;
        const auto upd = registry_declaration_update(
            {reinterpret_cast<const uint8_t *>(prev_xml.data()), prev_xml.size()},
            {reinterpret_cast<const uint8_t *>(next_xml.data()), next_xml.size()},
            old_id, comp, &new_defaults);
        CHECK(upd.previous_values.contains("hkey_local_machine\\system\\currentcontrolset\\services\\eaphost\\methods\\311\\18\\properties"));
    }

    // arm64.arm Sysprep registry-action provider + migration (e.g. 23H2 IntegratedServicesPolicy-DeviceRegion)
    // and win32UserShareProcess per-user service template (e.g. 23H2 CloudBackupRestoreSvc).
    {
        const CsiIdentity dr_id{"Microsoft-Windows-IntegratedServicesPolicy-DeviceRegion", "neutral",
                                "10.0.22621.5983", "31bf3856ad364e35", "arm64.arm", "nonSxS", "", ""};
        const S dr_xml =
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
            "<assemblyIdentity name=\"Microsoft-Windows-IntegratedServicesPolicy-DeviceRegion\" version=\"10.0.22621.5983\" "
            "processorArchitecture=\"arm64.arm\" language=\"neutral\" buildType=\"release\" "
            "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
            "<migration scope=\"Upgrade,Data\" settingsVersion=\"0\"><migXml xmlns=\"\"/></migration>"
            "<imaging><sysprepInformation><sysprepProvider stage=\"generalize\"><sysprepOrder order=\"0x3f00\"/>"
            "<registryActions><deleteValue name=\"DeviceRegion\" path=\"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\DeviceRegion\"/>"
            "</registryActions></sysprepProvider></sysprepInformation></imaging></assembly>";
        const Metadata meta(dr_xml);
        const auto c = read_component(meta, {}, dr_id.store_name());
        CHECK(c.other_actions.empty());
        CHECK(c.inherited_migration.has_value());
        CHECK(c.sysprep_registry && c.sysprep_registry->stage == "Generalize" && c.sysprep_registry->rows.size() == 1);
        CHECK(c.inherited_xml.size() == 1 && c.inherited_xml.contains("imaging"));
    }
    {
        const auto c = read_arm64(
            "<memberships><categoryMembership><id name=\"Microsoft.Windows.Categories.Services\" version=\"10.0.26100.9549\" "
            "publicKeyToken=\"31bf3856ad364e35\" typeName=\"Service\"/><categoryInstance subcategory=\"UnistackSvcGroup\">"
            "<serviceData name=\"CloudBackupRestoreSvc\" displayName=\"Backup\" errorControl=\"normal\" start=\"demand\" "
            "type=\"win32UserShareProcess\" imagePath=\"%SystemRoot%\\system32\\svchost.exe -k UnistackSvcGroup\" "
            "objectName=\"LocalSystem\" sidType=\"unrestricted\"/></categoryInstance></categoryMembership></memberships>");
        CHECK(c.other_actions.empty());
        CHECK(c.services.size() == 1 && c.services[0].type == 0x60U && c.services[0].name == "CloudBackupRestoreSvc");
    }

    // Empty UpgradeAINi alongside UpgradeAI (23H2/22H2 UpgradeAINi-Invoker),
    // UUS\%PROCESSOR_ARCHITECTURE% and bare .exe event provider paths (WU/WER),
    // and 16-bit truncated RC string ID in Perflib (21H2 LSA nameID=571120 -> 46832).
    {
        const auto c = read_arm64("<UpgradeAINi/>");
        CHECK(c.other_actions.empty());
        CHECK(c.inherited_xml.contains("UpgradeAINi"));
    }
    {
        const S h = "<asmv2:hash xmlns:asmv2=\"urn:schemas-microsoft-com:asm.v2\" xmlns:dsig=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<dsig:Transforms><dsig:Transform Algorithm=\"urn:schemas-microsoft-com:HashTransforms.Identity\"/></dsig:Transforms>"
                    "<dsig:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha256\"/>"
                    "<dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></asmv2:hash>";
        const auto wu = read_arm64(
            "<file name=\"wuauengcore.dll\" destinationPath=\"$(runtime.windows)\\UUS\\arm64\\\">" + h + "</file>"
            "<instrumentation xmlns:win=\"http://manifests.microsoft.com/win/2004/08/windows/events\">"
            "<events xmlns=\"http://schemas.microsoft.com/win/2004/08/events\">"
            "<provider guid=\"{945a8954-c147-4acd-923f-40c45405a658}\" "
            "messageFileName=\"%systemroot%\\UUS\\%PROCESSOR_ARCHITECTURE%\\wuauengcore.dll\" "
            "name=\"Microsoft-Windows-WindowsUpdateClient\" "
            "parameterFileName=\"%systemroot%\\UUS\\%PROCESSOR_ARCHITECTURE%\\wuauengcore.dll\" "
            "resourceFileName=\"%systemroot%\\UUS\\%PROCESSOR_ARCHITECTURE%\\wuauengcore.dll\"/>"
            "<cmi/></events></instrumentation>");
        CHECK(wu.other_actions.empty());
        CHECK(wu.event_providers.size() == 1);
    }
    {
        const S h = "<asmv2:hash xmlns:asmv2=\"urn:schemas-microsoft-com:asm.v2\" xmlns:dsig=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<dsig:Transforms><dsig:Transform Algorithm=\"urn:schemas-microsoft-com:HashTransforms.Identity\"/></dsig:Transforms>"
                    "<dsig:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha256\"/>"
                    "<dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></asmv2:hash>";
        const auto wer = read_arm64(
            "<file name=\"werfault.exe\" destinationPath=\"$(runtime.system32)\\\">" + h + "</file>"
            "<instrumentation><events xmlns=\"http://schemas.microsoft.com/win/2004/08/events\">"
            "<provider guid=\"{abce23e7-de45-4366-8631-84fa6c525952}\" "
            "messageFileName=\"werfault.exe\" name=\"Microsoft-Windows-WER-SystemErrorReporting\" "
            "resourceFileName=\"werfault.exe\"/>"
            "<cmi/></events></instrumentation>");
        CHECK(wer.other_actions.empty());
        CHECK(wer.event_providers.size() == 1);
    }
    {
        const auto lsa = read_arm64(
            "<instrumentation><counters xmlns=\"http://schemas.microsoft.com/win/2005/12/counters\" schemaVersion=\"2.0\">"
            "<provider applicationIdentity=\"%systemroot%\\system32\\lsasrv.dll\" "
            "providerGuid=\"{d1d20539-be21-4f85-a431-b1d6623a71d4}\" providerType=\"userMode\">"
            "<counterSet description=\"LSA Lookups\" descriptionID=\"57002\" "
            "guid=\"{4b390836-3626-443d-a6b5-285970bba55b}\" instances=\"single\" "
            "name=\"LSA Lookups\" nameID=\"57000\" uri=\"Microsoft.Windows.System.PerfCounters.LsaLookup\">"
            "<counter description=\"Base\" descriptionID=\"57122\" detailLevel=\"standard\" id=\"30\" "
            "name=\"SIDs Remote Request Base\" nameID=\"571120\" type=\"perf_average_base\" "
            "uri=\"Microsoft.Windows.System.PerfCounters.LsaLookup.Base\"/>"
            "</counterSet></provider></counters></instrumentation>");
        CHECK(lsa.other_actions.empty());
        CHECK(lsa.performance.size() == 1 && lsa.performance[0].exact_texts);
        CHECK(lsa.performance[0].resource_texts.at(571120u & 0xFFFFu) == "SIDs Remote Request Base");
    }
    {
        const CsiIdentity old_id{"Microsoft-Windows-Store-Install-Service", "neutral", "10.0.22621.1",
                                 "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
        const CsiIdentity new_id{"Microsoft-Windows-Store-Install-Service", "neutral", "10.0.22621.6199",
                                 "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
        const S prev_xml =
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
            "<assemblyIdentity name=\"Microsoft-Windows-Store-Install-Service\" version=\"10.0.22621.1\" "
            "processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
            "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
            "<registryKeys><registryKey keyName=\"HKEY_LOCAL_MACHINE\\SOFTWARE\\Test\\Store\">"
            "<registryValue name=\"A\" valueType=\"REG_SZ\" value=\"old\"/>"
            "</registryKey></registryKeys></assembly>";
        const S next_xml =
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
            "<assemblyIdentity name=\"Microsoft-Windows-Store-Install-Service\" version=\"10.0.22621.6199\" "
            "processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
            "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
            "<registryKeys><registryKey keyName=\"HKEY_LOCAL_MACHINE\\SOFTWARE\\Test\\Store\">"
            "<registryValue name=\"A\" valueType=\"REG_SZ\" value=\"$(runtime.system32)\\InstallService.dll\"/>"
            "</registryKey></registryKeys></assembly>";
        const Metadata meta(next_xml);
        auto comp = read_component(meta, {}, new_id.store_name());
        comp.inherited_xml["registryKeys"] = {};
        std::set<S> new_defaults;
        const auto upd = registry_declaration_update(
            {reinterpret_cast<const uint8_t *>(prev_xml.data()), prev_xml.size()},
            {reinterpret_cast<const uint8_t *>(next_xml.data()), next_xml.size()},
            old_id, comp, &new_defaults);
        CHECK(upd.previous_values.contains("hkey_local_machine\\software\\test\\store\\a"));
    }

    std::cout << "declarations: passed\n";
}
