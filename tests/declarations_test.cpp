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
    std::cout << "declarations: passed\n";
}
