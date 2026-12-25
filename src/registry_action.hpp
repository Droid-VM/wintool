#pragma once
#include "hive_edit.hpp"
#include <map>
#include <set>
#include <optional>
#include <string>
#include <vector>

struct RegistryEntry {
    std::string name, type, value, hint;
    bool mutable_default = false;
};
struct RegistryKeyAction {
    std::string name;
    std::vector<RegistryEntry> entries;
    std::string security;
    bool disable_recurse = false;
    bool disable_virtualization = false;
    bool require_existing_owner = false;
    bool shared_provider_order = false;
    bool retain_local_admin_acl = false;
    bool retain_offline_dacl = false;
};
struct RegistryTarget {
    std::string hive, key;
};
std::optional<uint32_t> registry_override_type(const std::string &type);
RegistryTarget machine_key(const std::string &path, unsigned current_control_set);
std::optional<RegistryTarget> user_template_key(const std::string &path);
void verify_inactive_mofs(const HiveValue &autorecover, const std::set<std::string> &names);
void verify_registered_mof_path(const HiveValue &autorecover,const std::string &file);
std::vector<std::vector<uint8_t>> registry_multi_items(const HiveValue &value);
HiveValue pnp_resource_owner_list(const std::optional<HiveValue> &existing,
                                  const std::vector<std::string> &claims);
RegistryTarget machine_key_view(const std::string &path, unsigned control, const std::string &arch);
HiveValue registry_data(const RegistryEntry &entry, const std::map<std::string, std::string> &runtime);
// A declared value name, which may hold macros like its data does.
std::string registry_value_name(const std::string &name, const std::map<std::string, std::string> &runtime);
HiveValue driver_registry_data(const RegistryEntry &entry,
                               const std::map<std::string, std::string> &runtime);
// Whether a service's ImagePath is a file of a driver store package of this INF (lowercase name).
bool in_driver_package(const std::optional<HiveValue> &image_path, const std::string &inf);
// The files a service (its Type and name) may run from, as paths on the Windows
// volume, in the order the system tries them; none if they are not there.
std::vector<std::string> service_image_files(const std::optional<HiveValue> &image_path, uint32_t type,
                                             const std::string &service);
