#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// The preinstalled apps of a UUP feature update, as its app CompDB
// (DesktopTargetCompDB_App_Neutral.xml) lists them. Monthly updates have none.

struct UupAppFile {
    std::string sha256, name; // lowercase hex; the file name in the update
    uint64_t size = 0;
};
struct UupAppPackage {
    enum Kind { bundle, main, resource, framework };
    std::string id; // Name_Version_Architecture_ResourceId_PublisherId
    Kind kind = main;
    bool stub = false; // belongs to the small package that fetches the app on first use
    std::vector<UupAppFile> files;
};
struct UupApp {
    std::string family;
    bool framework = false, prefer_stub = false;
    std::string license;                   // the license document, empty when there is none
    std::vector<std::string> dependencies; // framework families
    std::vector<UupAppPackage> packages;
};
// What one app needs on an image, in the order DISM provisions it: bundle,
// main package, resource packages.
struct UupAppChoice {
    std::vector<const UupAppPackage *> packages;
    bool stub = false;
    uint64_t bytes = 0;
};
class UupApps {
    std::map<std::string, UupApp> apps; // by lowercase family
    std::string arch;

  public:
    // `architecture` is that of the image: amd64 or arm64.
    UupApps(std::span<const uint8_t> compdb, const std::string &architecture);
    const std::map<std::string, UupApp> &all() const {
        return apps;
    }
    const UupApp *find(const std::string &family) const;
    // The packages of `app` for an image with this display language. Throws
    // when the app has none for the image architecture.
    UupAppChoice choose(const UupApp &app, const std::string &language) const;
};
// Families in the PreinstalledApps group of an edition CompDB, lowercase.
std::set<std::string> uup_edition_apps(std::string_view compdb);
// Whether a resource package tag ("zh-hans", "pt", "fr-ca") serves a display
// language ("zh-cn", "pt-br", "fr-fr").
bool uup_language_applies(const std::string &tag, const std::string &language);
// The scale packages DISM takes of those on offer: 100, 140 (else 125) and 180
// (else 200). The main package carries the one that is missing.
std::set<unsigned> uup_scales(const std::set<unsigned> &offered);
