#pragma once
#include "servicing_disk.hpp"
#include <functional>
#include <json/json.h>
#include <memory>
#include <span>
#include <string>
#include <vector>

// One app to provision, all of it in memory (or mapped) until add() returns.
struct AppxSource {
    // A .msixbundle/.appxbundle or a single .msix/.appx.
    std::span<const uint8_t> package;
    // A package the bundle names but does not hold (Microsoft's update packages
    // are flat: the .msix files lie beside a bundle of a few KiB), by its file
    // name in the bundle manifest and its full name. Empty when there is none.
    std::function<std::span<const uint8_t>(const std::string &file, const std::string &full)> beside;
    std::vector<std::span<const uint8_t>> frameworks;
    std::vector<uint8_t> license; // empty: none
    bool prefer_stub = false;     // the small package that fetches the app on first use
};
// DISM /Add-ProvisionedAppxPackage for an offline image, as DISM 10.0.26200
// does (.38 rb\ax2, rb\ax3; rules at the definition). Files are written by
// add(), the registry and AppxProvisioning.xml once by finish().
class AppxProvisioner {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    explicit AppxProvisioner(ServicingDisk &image);
    ~AppxProvisioner();
    Json::Value add(const AppxSource &app);
    void finish();
};
