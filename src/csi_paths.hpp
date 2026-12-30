#pragma once
#include <map>
#include <string>

class HiveEdit;
class CsiPaths {
    std::map<std::string, std::string> native, wow, arm_wow;
    std::string drive;

  public:
    static CsiPaths installed(const HiveEdit &software);
    static CsiPaths canonical();
    std::string destination(const std::string &path, const std::string &arch) const;
    std::map<std::string, std::string> registry_macros(const std::string &arch) const;
    bool permits(const std::string &path) const;
};
