// SPDX-License-Identifier: GPL-3.0-or-later
// The descriptors wintool gives provisioned apps against those DISM 10.0.26200
// left on a 26200.8037 image. Each line of appx_security.txt: what, the DACL's
// protected (4096) or auto-inherited (1024) control bit, the owner and the DACL.
#include "appx_package.hpp"
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

int main(int argc, char **argv) {
    const std::string app = "Microsoft.WindowsCalculator_8wekyb3d8bbwe", framework = "Microsoft.UI.Xaml.2.8_8wekyb3d8bbwe";
    using L = AppxLevel;
    const std::map<std::string, std::vector<uint8_t>> made{
        {"app package", appx_security(app, false, L::package)},
        {"app directory", appx_security(app, false, L::directory)},
        {"app file", appx_security(app, false, L::file)},
        {"fw package", appx_security(framework, true, L::package)},
        {"fw directory", appx_security(framework, true, L::directory)},
        {"fw file", appx_security(framework, true, L::file)},
        {"license", appx_license_security()},
        {"provisioning", appx_provisioning_security()},
    };
    std::ifstream in(argc > 1 ? argv[1] : "");
    size_t same = 0;
    for (std::string line; std::getline(in, line);)
        for (const auto &[what, sd] : made) {
            if (!line.starts_with(what + " "))
                continue;
            std::istringstream fields(line.substr(what.size()));
            int control = 0;
            std::string owner, dism, ours;
            fields >> control >> owner >> dism;
            for (size_t i = sd[16] | sd[17] << 8; i < sd.size(); ++i) {
                char hex[3];
                snprintf(hex, sizeof hex, "%02x", sd[i]);
                ours += hex;
            }
            if (ours == dism && ((sd[2] | sd[3] << 8) & 0x1400) == control)
                ++same;
            else
                fprintf(stderr, "%s differs\n DISM %s\n ours %s\n", what.c_str(), dism.c_str(), ours.c_str());
        }
    return same == made.size() ? 0 : 1;
}
