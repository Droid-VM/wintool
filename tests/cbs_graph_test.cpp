// SPDX-License-Identifier: GPL-3.0-or-later
// Verify CBS rollup optional_feature_state resolution when a language pack
// detects an unconditional <component> update of its neutral parent package
// (e.g. KB5143578 NetFx4-US-OC-Package zh-CN detecting NetFx4 / NetFx4Extended).
#include "cbs.hpp"
#include "csi_identity.hpp"
#include "csi_mark.hpp"
#include "hive_edit.hpp"
#include "update_metadata.hpp"
#include <openssl/evp.h>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using S = std::string;
using Bytes = std::vector<uint8_t>;

Bytes der_tlv(uint8_t tag, const Bytes &body) {
    Bytes out{tag};
    const size_t n = body.size();
    if (n < 128) {
        out.push_back(uint8_t(n));
    } else if (n < 256) {
        out.push_back(0x81);
        out.push_back(uint8_t(n));
    } else {
        out.push_back(0x82);
        out.push_back(uint8_t(n >> 8));
        out.push_back(uint8_t(n & 0xff));
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto &p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

Bytes make_test_catalog(const Bytes &mum) {
    Bytes hash(32);
    unsigned hlen = 0;
    if (EVP_Digest(mum.data(), mum.size(), hash.data(), &hlen, EVP_sha256(), nullptr) != 1 || hlen != 32)
        throw std::runtime_error("sha256 failed");
    const Bytes entry = der_tlv(0x30, concat({der_tlv(0x04, hash), der_tlv(0x31, {})}));
    const Bytes utc_str{'2', '6', '1', '2', '3', '0', '0', '0', '0', '0', '0', '0', 'Z'};
    const Bytes ctl = der_tlv(0x30, concat({
                                        der_tlv(0x30, {}),
                                        der_tlv(0x04, {0x00}),
                                        der_tlv(0x17, utc_str),
                                        der_tlv(0x30, {}),
                                        der_tlv(0x30, entry),
                                    }));
    // OID 1.3.6.1.4.1.311.10.1 (szOID_CTL)
    const Bytes oid_ctl = der_tlv(0x06, {0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x01});
    const Bytes content_info = der_tlv(0x30, concat({oid_ctl, der_tlv(0xa0, ctl)}));
    const Bytes signed_data = der_tlv(0x30, concat({
                                                der_tlv(0x02, {0x01}), // version 1
                                                der_tlv(0x31, {}),     // digestAlgorithms
                                                content_info,
                                                der_tlv(0x31, {}),     // signerInfos
                                            }));
    // OID 1.2.840.113549.1.7.2 (signedData)
    const Bytes oid_sd = der_tlv(0x06, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02});
    return der_tlv(0x30, concat({oid_sd, der_tlv(0xa0, signed_data)}));
}

void check(bool ok, const char *expr) {
    if (!ok) {
        std::cerr << "cbs_graph FAILED: " << expr << '\n';
        std::exit(1);
    }
}
#define CHECK(expr) check((expr), #expr)

S lower(S s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}

Bytes make_empty_hive() {
    Bytes b(8192, 0);
    std::memcpy(b.data(), "regf", 4);
    auto u32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            b[o + i] = uint8_t(v >> (8 * i));
    };
    auto u16 = [&](size_t o, uint16_t v) {
        b[o] = uint8_t(v);
        b[o + 1] = uint8_t(v >> 8);
    };
    u32(4, 1);
    u32(8, 1);
    u32(20, 1);
    u32(24, 5);
    u32(36, 0x20);
    u32(40, 4096);
    u32(44, 1);
    uint32_t sum = 0;
    for (size_t i = 0; i < 508; i += 4)
        sum ^= uint32_t(b[i] | b[i + 1] << 8 | b[i + 2] << 16 | uint32_t(b[i + 3]) << 24);
    u32(508, sum);
    std::memcpy(b.data() + 4096, "hbin", 4);
    u32(4096 + 4, 0);
    u32(4096 + 8, 4096);
    u32(4096 + 0x20, uint32_t(-0x60));
    std::memcpy(b.data() + 4096 + 0x24, "nk", 2);
    u16(4096 + 0x26, 0x2c);
    u32(4096 + 0x34, ~0u);
    u32(4096 + 0x40, ~0u);
    u32(4096 + 0x44, ~0u);
    u32(4096 + 0x4c, ~0u);
    u32(4096 + 0x50, 0x80);
    u32(4096 + 0x54, ~0u);
    u16(4096 + 0x6c, 4);
    std::memcpy(b.data() + 4096 + 0x70, "ROOT", 4);
    u32(4096 + 0x80, uint32_t(-0x40));
    std::memcpy(b.data() + 4096 + 0x84, "sk", 2);
    u32(4096 + 0x88, 0x80);
    u32(4096 + 0x8c, 0x80);
    u32(4096 + 0x90, 1);
    u32(4096 + 0x94, 0x14);
    b[4096 + 0x98] = 1;
    u32(4096 + 0xc0, 4096 - 0xc0);
    return b;
}

struct MemMetadata final : PackageMetadata {
    std::map<S, Bytes> files;
    void add(const S &name, const S &content) {
        files[lower(name)] = Bytes(content.begin(), content.end());
    }
    S exact_manifest(const S &prefix) const override {
        const S key = lower(prefix);
        for (const auto &[k, _] : files)
            if (k.starts_with(key) && k.ends_with(".manifest"))
                return k.substr(0, k.size() - 9);
        return {};
    }
    std::vector<S> names(const S &suffix) const override {
        const S suf = lower(suffix);
        std::vector<S> out;
        for (const auto &[k, _] : files)
            if (k.ends_with(suf))
                out.push_back(k);
        return out;
    }
    bool contains(const S &name) const override { return files.contains(lower(name)); }
    Bytes read(const S &name, size_t) const override {
        auto it = files.find(lower(name));
        if (it == files.end())
            throw std::runtime_error("missing member: " + name);
        return it->second;
    }
};

S neutral_mum(const S &ver, const S &netfx4_dep_ver, const S &ext_dep_ver, const S &server_comp_id = "418") {
    return "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>"
           "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" version=\"" + ver +
           "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\"/>"
           "<package identifier=\"Microsoft .NET Framework 4 US\" releaseType=\"Feature Pack\">"
           "<parent integrate=\"delegate\">"
           "<assemblyIdentity name=\"Microsoft-Windows-Foundation-Package\" version=\"" + ver +
           "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\"/>"
           "</parent>"
           "<update name=\"NetFx4\">"
           "<mum2:customInformation xmlns:mum2=\"urn:schemas-microsoft-com:asm.v3\">"
           "<ServerComponent DisplayName=\".NET Framework 4.8\" Id=\"" + server_comp_id +
           "\" Type=\"Feature\" UniqueName=\"NET-Framework-45-Core\"/>"
           "</mum2:customInformation>"
           "<component>"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-Deployment\" version=\"" + netfx4_dep_ver +
           "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
           "</component>"
           "</update>"
           "<update name=\"NetFx4Extended\">"
           "<mum2:customInformation xmlns:mum2=\"urn:schemas-microsoft-com:asm.v3\">"
           "<ServerComponent DisplayName=\".NET Framework 4.8 Extended\" Id=\"419\" Type=\"Feature\" "
           "UniqueName=\"NET-Framework-45-Extended\"/>"
           "</mum2:customInformation>"
           "<component>"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4Extended-Deployment\" version=\"" + ext_dep_ver +
           "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
           "</component>"
           "</update>"
           "</package></assembly>";
}

S zhcn_mum(const S &ver, const S &parent_ver, const S &lp_dep_ver) {
    return "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>"
           "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" version=\"" + ver +
           "\" processorArchitecture=\"arm64\" language=\"zh-CN\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\"/>"
           "<package identifier=\"Microsoft .NET Framework 4.0 US_zh-CN\" releaseType=\"Language Pack\">"
           "<parent disposition=\"detect\" integrate=\"separate\">"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" version=\"" + parent_ver +
           "\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\"/>"
           "</parent>"
           "<update name=\"NetFx4\">"
           "<mum2:customInformation xmlns:mum2=\"urn:schemas-microsoft-com:asm.v3\">"
           "<ServerComponent DisplayName=\".NET Framework 4.8\" Id=\"418\" Type=\"Feature\" "
           "UniqueName=\"NET-Framework-45-Core\"/>"
           "</mum2:customInformation>"
           "<applicable disposition=\"detect\"><detectUpdate><parent name=\"NetFx4\"/></detectUpdate></applicable>"
           "<component>"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-Deployment-LanguagePack\" version=\"" + lp_dep_ver +
           "\" processorArchitecture=\"arm64\" language=\"zh-CN\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
           "</component>"
           "</update>"
           "<update name=\"NetFx4Extended\">"
           "<mum2:customInformation xmlns:mum2=\"urn:schemas-microsoft-com:asm.v3\">"
           "<ServerComponent DisplayName=\".NET Framework 4.8 Extended\" Id=\"419\" Type=\"Feature\" "
           "UniqueName=\"NET-Framework-45-Extended\"/>"
           "</mum2:customInformation>"
           "<applicable disposition=\"detect\"><detectUpdate><parent name=\"NetFx4Extended\"/></detectUpdate></applicable>"
           "<component>"
           "<assemblyIdentity name=\"Microsoft-Windows-NetFx4Extended-Deployment-LanguagePack\" version=\"10.0.28000.1\" "
           "processorArchitecture=\"arm64\" language=\"zh-CN\" buildType=\"release\" "
           "publicKeyToken=\"31bf3856ad364e35\" versionScope=\"nonSxS\"/>"
           "</component>"
           "</update>"
           "</package></assembly>";
}

struct ScenarioOpts {
    bool parent_netfx4_installed = true;
    bool include_ext_manifest = true;
    S new_ext_dep_ver = "10.0.28000.3365";
    S new_server_comp_id = "418";
};

Json::Value run_scenario(const ScenarioOpts &opts) {
    const S kb = "KB5143578";
    const S base_edition = "Microsoft-Windows-ProfessionalEdition~31bf3856ad364e35~arm64~~10.0.28000.1";
    const S base_found = "Microsoft-Windows-Foundation-Package~31bf3856ad364e35~arm64~~10.0.28000.3365";
    const S base_neutral = "Microsoft-Windows-NetFx4-US-OC-Package~31bf3856ad364e35~arm64~~10.0.28000.1";
    const S base_zhcn = "Microsoft-Windows-NetFx4-US-OC-Package~31bf3856ad364e35~arm64~zh-CN~10.0.28000.1";
    const S new_neutral = "Microsoft-Windows-NetFx4-US-OC-Package~31bf3856ad364e35~arm64~~10.0.28000.3365";
    const S new_zhcn = "Microsoft-Windows-NetFx4-US-OC-Package~31bf3856ad364e35~arm64~zh-CN~10.0.28000.1896";

    CbsPackages installed{
        {base_edition, 112},
        {base_found, 112},
        {base_neutral, 112},
        {base_zhcn, 112},
    };

    HiveEdit comp(make_empty_hive());
    auto add_dep_mark = [&](const CsiIdentity &asm_id, const S &pkg, const S &upd, bool live) {
        const S path = "CanonicalData\\Deployments\\" + asm_id.deployment_name();
        comp.ensure(path);
        const auto app = asm_id.app_id();
        comp.set(path, "appid", HiveValue{3, Bytes(app.begin(), app.end())});
        CbsSourceMark mark{pkg, upd, ".", ""};
        const S sk = mark.key();
        const HiveValue val = mark.data();
        comp.set(path, sk, val);
        if (live) {
            S ik = sk;
            ik[0] = 'i';
            comp.set(path, ik, val);
        }
    };

    const CsiIdentity dep_n4{"Microsoft-Windows-NetFx4-Deployment", "neutral", "10.0.28000.1",
                             "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
    const CsiIdentity dep_ext{"Microsoft-Windows-NetFx4Extended-Deployment", "neutral", "10.0.28000.1",
                              "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
    const CsiIdentity dep_ext_new{"Microsoft-Windows-NetFx4Extended-Deployment", "neutral", opts.new_ext_dep_ver,
                                  "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
    const CsiIdentity dep_n4_zh{"Microsoft-Windows-NetFx4-Deployment-LanguagePack", "zh-CN", "10.0.28000.1",
                                "31bf3856ad364e35", "arm64", "nonSxS", "", ""};
    const CsiIdentity dep_ext_zh{"Microsoft-Windows-NetFx4Extended-Deployment-LanguagePack", "zh-CN", "10.0.28000.1",
                                 "31bf3856ad364e35", "arm64", "nonSxS", "", ""};

    add_dep_mark(dep_n4, base_neutral, "NetFx4", opts.parent_netfx4_installed);
    add_dep_mark(dep_ext, base_neutral, "NetFx4Extended", true);
    add_dep_mark(dep_n4_zh, base_zhcn, "NetFx4", true);
    add_dep_mark(dep_ext_zh, base_zhcn, "NetFx4Extended", true);
    const Bytes comp_bytes = comp.finish();

    std::map<S, Bytes> base_files;
    auto put_base_pkg = [&](const S &pkg, const S &mum_xml) {
        Bytes b(mum_xml.begin(), mum_xml.end());
        base_files[lower("/Windows/servicing/Packages/" + pkg + ".mum")] = b;
        base_files[lower("/Windows/servicing/Packages/" + pkg + ".cat")] = make_test_catalog(b);
    };
    put_base_pkg(base_neutral, neutral_mum("10.0.28000.1", "10.0.28000.1", "10.0.28000.1"));
    put_base_pkg(base_zhcn, zhcn_mum("10.0.28000.1", "10.0.28000.1", "10.0.28000.1"));
    base_files[lower("/Windows/System32/config/COMPONENTS")] = comp_bytes;

    CbsReader base_reader = [&](const S &p) -> Bytes {
        auto it = base_files.find(lower(p));
        if (it == base_files.end())
            throw std::runtime_error("missing base file: " + p);
        return it->second;
    };

    MemMetadata meta;
    meta.add("update.mum",
             "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
             "<assemblyIdentity name=\"Package_for_RollupFix\" version=\"28000.3782.1.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\"/>"
             "<package identifier=\"" + kb + "\" releaseType=\"Security Update\">"
             "<mum2:customInformation xmlns:mum2=\"urn:schemas-microsoft-com:asm.v3\" "
             "Version=\"10.0.28000.3782\" PackageFormat=\"PSFX\"/>"
             "<parent revisionCompare=\"GE\" integrate=\"standalone\" disposition=\"detect\">"
             "<assemblyIdentity name=\"Microsoft-Windows-ProfessionalEdition\" version=\"10.0.28000.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
             "publicKeyToken=\"31bf3856ad364e35\"/>"
             "</parent>"
             "<update name=\"w1\"><package integrate=\"hidden\">"
             "<assemblyIdentity name=\"Package_1_for_KB5143578\" version=\"28000.3782.1.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\"/>"
             "</package></update>"
             "<update name=\"w2\"><package integrate=\"hidden\">"
             "<assemblyIdentity name=\"Package_2_for_KB5143578\" version=\"28000.3782.1.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\"/>"
             "</package></update>"
             "</package></assembly>");
    meta.add("Package_1_for_KB5143578~31bf3856ad364e35~arm64~~28000.3782.1.1.mum",
             "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
             "<assemblyIdentity name=\"Package_1_for_KB5143578\" version=\"28000.3782.1.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\"/>"
             "<package identifier=\"" + kb + "\" releaseType=\"Security Update\">"
             "<parent revisionCompare=\"GE\" integrate=\"standalone\" disposition=\"detect\">"
             "<assemblyIdentity name=\"Microsoft-Windows-Foundation-Package\" "
             "version=\"10.0.28000.1\" processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
             "publicKeyToken=\"31bf3856ad364e35\"/></parent>"
             "<update name=\"u1\"><package integrate=\"liberate\">"
             "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" version=\"10.0.28000.3365\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" buildType=\"release\" "
             "publicKeyToken=\"31bf3856ad364e35\"/>"
             "</package></update></package></assembly>");
    meta.add("Package_2_for_KB5143578~31bf3856ad364e35~arm64~~28000.3782.1.1.mum",
             "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
             "<assemblyIdentity name=\"Package_2_for_KB5143578\" version=\"28000.3782.1.1\" "
             "processorArchitecture=\"arm64\" language=\"neutral\" publicKeyToken=\"31bf3856ad364e35\"/>"
             "<package identifier=\"" + kb + "\" releaseType=\"Security Update\">"
             "<parent revisionCompare=\"GE\" integrate=\"standalone\" disposition=\"detect\">"
             "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" "
             "version=\"10.0.28000.1\" processorArchitecture=\"arm64\" language=\"zh-CN\" buildType=\"release\" "
             "publicKeyToken=\"31bf3856ad364e35\"/></parent>"
             "<update name=\"u2\"><package integrate=\"liberate\">"
             "<assemblyIdentity name=\"Microsoft-Windows-NetFx4-US-OC-Package\" version=\"10.0.28000.1896\" "
             "processorArchitecture=\"arm64\" language=\"zh-CN\" buildType=\"release\" "
             "publicKeyToken=\"31bf3856ad364e35\"/>"
             "</package></update></package></assembly>");
    meta.add(new_neutral + ".mum",
             neutral_mum("10.0.28000.3365", "10.0.28000.1", opts.new_ext_dep_ver, opts.new_server_comp_id));
    meta.add(new_zhcn + ".mum", zhcn_mum("10.0.28000.1896", "10.0.28000.1896", "10.0.28000.1896"));
    if (opts.include_ext_manifest)
        meta.add(dep_ext_new.store_name() + ".manifest", "<assembly/>");

    return select_cbs_roots(meta, installed, kb, "10.0.28000.3782", "arm64", {}, {}, base_reader, "Professional");
}
} // namespace

int main() {
    // 1. Positive case: NetFx4 (unchanged .1) and NetFx4Extended (bumped .3365 with manifest)
    //    both resolve cleanly with zero unresolved_rules.
    {
        const auto res = run_scenario({});
        const auto &graph = res["payload_graph"];
        if (!graph["unresolved_rules"].empty())
            std::cerr << graph.toStyledString() << "\n";
        CHECK(graph["unresolved_rules"].empty());
        CHECK(graph["resolved_feature_conditions"].asUInt64() == 2);
        CHECK(graph["inactive_features"].asUInt64() == 0);
    }
    // 2. Negative: parent component only staged (no i!CBS_ mark) -> fail closed.
    {
        ScenarioOpts o;
        o.parent_netfx4_installed = false;
        const auto res = run_scenario(o);
        const auto &rules = res["payload_graph"]["unresolved_rules"];
        CHECK(rules.isMember("optional_feature_state"));
        CHECK(rules["optional_feature_state"]["count"].asUInt64() == 1);
    }
    // 3. Negative: bumped parent component manifest missing from archive -> fail closed.
    {
        ScenarioOpts o;
        o.include_ext_manifest = false;
        const auto res = run_scenario(o);
        const auto &rules = res["payload_graph"]["unresolved_rules"];
        CHECK(rules.isMember("optional_feature_state"));
        CHECK(rules["optional_feature_state"]["count"].asUInt64() == 1);
    }
    // 4. Negative: parent component version downgraded -> fail closed.
    {
        ScenarioOpts o;
        o.new_ext_dep_ver = "10.0.28000.0";
        const auto res = run_scenario(o);
        const auto &rules = res["payload_graph"]["unresolved_rules"];
        CHECK(rules.isMember("optional_feature_state"));
        CHECK(rules["optional_feature_state"]["count"].asUInt64() == 1);
    }
    // 5. Negative: parent update customInformation changed -> fail closed.
    {
        ScenarioOpts o;
        o.new_server_comp_id = "999";
        const auto res = run_scenario(o);
        const auto &rules = res["payload_graph"]["unresolved_rules"];
        CHECK(rules.isMember("optional_feature_state"));
        CHECK(rules["optional_feature_state"]["count"].asUInt64() == 1);
    }
    std::cout << "cbs_graph: passed\n";
    return 0;
}
