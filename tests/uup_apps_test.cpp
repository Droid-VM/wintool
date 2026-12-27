// SPDX-License-Identifier: GPL-3.0-or-later
// Choosing the packages of UUP's preinstalled apps. The expected choices are
// those of Microsoft's zh-CN media and of DISM (Calculator, 11.2502.2.0).
#include "uup_apps.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <stdexcept>
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                                    \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)
using S = std::string;
static S packages, features;
static void app(const S &family, const S &type, const S &extra, const std::vector<std::pair<S, S>> &list) {
    features += "<Feature Type=\"" + type + "\" FeatureID=\"" + family + "\" FMID=\"MSDN\" Group=\"PreinstalledApps\">" + extra +
                "<Packages>";
    for (const auto &[id, kind] : list) {
        features += "<Package ID=\"" + id + "\" PackageType=\"" + kind + "\"/>";
        packages += "<Package ID=\"" + id + "\"><Payload><PayloadItem PayloadHash=\"" + S(43, 'A') +
                    "=\" PayloadSize=\"10\" Path=\"UUP\\Desktop\\Apps\\" + id + ".msix\" PayloadType=\"Canonical\"/></Payload></Package>";
    }
    features += "</Packages></Feature>";
}
static UupApps make(const S &arch) {
    const S xml = "<CompDB xmlns=\"x\" Product=\"Desktop\" BuildArch=\"" + arch + "\"><Features>" + features +
                  "</Features><Packages>" + packages + "</Packages></CompDB>";
    return UupApps({reinterpret_cast<const uint8_t *>(xml.data()), xml.size()}, arch);
}
static std::vector<S> names(const UupAppChoice &c) {
    std::vector<S> out;
    for (auto *p : c.packages)
        out.push_back(p->id);
    return out;
}
template <class F> static bool throws(F f) {
    try {
        f();
    } catch (const std::runtime_error &) {
        return true;
    }
    return false;
}
int main(int argc, char **argv) {
    using U = std::set<unsigned>;
    CHECK((uup_scales({100, 125, 150, 400}) == U{100, 125}));
    CHECK((uup_scales({125, 150, 200, 400}) == U{125, 200}));
    CHECK((uup_scales({100, 125, 140, 150, 180, 300, 400}) == U{100, 140, 180}));
    CHECK(uup_scales({}).empty());
    CHECK(uup_language_applies("zh-hans", "zh-CN") && !uup_language_applies("zh-hant", "zh-cn"));
    CHECK(uup_language_applies("zh-hant", "zh-tw") && uup_language_applies("de", "de-de"));
    CHECK(uup_language_applies("fr", "fr-ca") && uup_language_applies("fr-ca", "fr-ca") && !uup_language_applies("fr-ca", "fr-fr"));
    CHECK(!uup_language_applies("fi", "fil-ph") && uup_language_applies("fil-latn", "fil-ph") && !uup_language_applies("", "de-de"));

    const S p = "_8wekyb3d8bbwe", need = "<Dependencies><Feature FeatureID=\"Fx" + p + "\" Type=\"Required\"/></Dependencies>";
    app("Fx" + p, "MSIXFramework", "",
        {{"Fx_1.0.0.0_arm64_" + p, "MSIXFrameworkPackage"}, {"Fx_1.0.0.0_arm_" + p, "MSIXFrameworkPackage"}});
    app("Calc" + p, "MSIXBundle",
        need + "<InitialIntents><InitialIntent Value=\"MSIX\"/></InitialIntents><CustomInformation><CustomInfo "
               "Key=\"licensedata\"><![CDATA[<License/>]]></CustomInfo></CustomInformation>",
        {{"Calc_2025.1.1.0_neutral_~" + p, "MSIXBundlePackage"},
         {"Calc_11.0.0.0_neutral_split.language-de" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_neutral_split.language-zh-hans" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_neutral_split.scale-100" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_neutral_split.scale-125" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_neutral_split.scale-150" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_neutral_split.scale-400" + p, "MSIXResourcePackage"},
         {"Calc_11.0.0.0_arm64_" + p, "MSIXMainPackage"}});
    const std::vector<std::pair<S, S>> both{{"Phone_2025.1.1.0_neutral_~" + p, "MSIXBundlePackage"},
                                            {"Phone_0.1.0.0_arm64_" + p, "StubMSIXMainPackage"},
                                            {"Phone_0.1.0.0_neutral_split.scale-100" + p, "StubMSIXResourcePackage"},
                                            {"Phone_1.1.0.0_arm64_" + p, "MSIXMainPackage"},
                                            {"Phone_1.1.0.0_neutral_split.scale-100" + p, "MSIXResourcePackage"}};
    app("Phone" + p, "MSIXBundle",
        "<InitialIntents><InitialIntent Value=\"MSIX\"/><InitialIntent Value=\"PREFERSTUB\"/></InitialIntents>", both);
    auto cards = both;
    for (auto &c : cards)
        c.first.replace(0, 5, "Cards");
    app("Cards" + p, "MSIXBundle", "<InitialIntents><InitialIntent Value=\"MSIX\"/></InitialIntents>", cards);
    app("Clip" + p, "MSIXBundle", "", {{"Clip_4.0.0.0_neutral_~" + p, "MSIXBundlePackage"}});
    app("Mail" + p, "MSIX", "", {{"Mail_1.0.0.0_neutral_" + p, "MSIXMainPackage"}});

    const auto apps = make("arm64");
    CHECK(apps.all().size() == 6 && !apps.find("None" + p));
    const auto &calc = *apps.find("calc" + p);
    CHECK(calc.license == "<License/>" && calc.dependencies == std::vector<S>{"Fx" + p});
    const auto c = apps.choose(calc, "zh-CN");
    CHECK((names(c) == std::vector<S>{"Calc_2025.1.1.0_neutral_~" + p, "Calc_11.0.0.0_arm64_" + p,
                                      "Calc_11.0.0.0_neutral_split.language-zh-hans" + p,
                                      "Calc_11.0.0.0_neutral_split.scale-100" + p,
                                      "Calc_11.0.0.0_neutral_split.scale-125" + p}));
    CHECK(c.bytes == 50 && !c.stub && c.packages[0]->files[0].sha256 == S(64, '0'));
    CHECK(names(apps.choose(calc, "en-us")).size() == 4); // English is in the main package
    const auto phone = apps.choose(*apps.find("Phone" + p), "zh-cn"), full = apps.choose(*apps.find("Cards" + p), "zh-cn");
    CHECK(phone.stub && names(phone)[1] == "Phone_0.1.0.0_arm64_" + p && phone.packages.size() == 3);
    CHECK(!full.stub && names(full)[1] == "Cards_1.1.0.0_arm64_" + p && full.packages.size() == 3);
    CHECK((names(apps.choose(*apps.find("Fx" + p), "zh-cn")) == std::vector<S>{"Fx_1.0.0.0_arm64_" + p}));
    CHECK(names(apps.choose(*apps.find("Clip" + p), "zh-cn")).size() == 1);
    CHECK(names(apps.choose(*apps.find("Mail" + p), "zh-cn")).size() == 1);
    CHECK((uup_edition_apps("<CompDB><Features><Feature><Dependencies><Feature FeatureID=\"Calc_X\" Group=\"PreinstalledApps\"/>"
                            "<Feature FeatureID=\"b\" Group=\"Other\"/></Dependencies></Feature></Features></CompDB>") ==
           std::set<S>{"calc_x"}));

    CHECK(throws([] { make("amd64").choose(*make("amd64").find("Calc_8wekyb3d8bbwe"), "zh-cn"); }));
    app("Bad" + p, "MSIXBundle", "<Dependencies><Feature FeatureID=\"Gone" + p + "\"/></Dependencies>",
        {{"Bad_1.0.0.0_arm64_" + p, "MSIXMainPackage"}});
    CHECK(throws([] { make("arm64"); }));
    // A real app CompDB: uup_apps_test FILE ARCH LANGUAGE lists what would be installed.
    if (argc == 4) {
        std::ifstream in(argv[1], std::ios::binary);
        const std::vector<uint8_t> xml((std::istreambuf_iterator<char>(in)), {});
        const UupApps real(xml, argv[2]);
        for (const auto &[_, a] : real.all())
            for (auto *q : real.choose(a, argv[3]).packages)
                puts(q->id.c_str());
    }
}
