#pragma once
#include <cstdint>
#include <string>
#include <string_view>

struct CsiIdentity {
    std::string name, language, version, token, arch, scope, type, type_name;
    uint64_t hash() const;
    std::string store_name() const;
    std::string family_name() const;
    std::string deployment_name() const;
    std::string app_id() const;
    // Reads app_id() back (the "identity" value of a stored component).
    static CsiIdentity from_app_id(const std::string &text);
};
uint64_t csi_string_hash(std::string_view text);
std::string csi_file_reference(std::string_view name);
