#pragma once
#include <set>
#include <map>
#include <string>
#include <span>
#include <vector>
#include <cstdint>
#include "csi_identity.hpp"
class ServicingDisk;
struct SysprepModule {
    std::string module, method, mode;
    bool validate = false; // a sysprepValidate entry (AppxSysprep generalize)
};
struct SysprepHook {
    std::string order;
    std::vector<SysprepModule> modules;
};
std::vector<uint8_t> rebind_sysprep_action(std::span<const uint8_t> before, const CsiIdentity &old,
                                           const CsiIdentity &updated, const SysprepHook &expected);
struct SysprepRegistryActions {
    std::string stage, order;
    std::vector<std::pair<std::string, std::string>>
        entries; // In Setup order; an empty name denotes deleteKey.
    // fileActions: entries are (deleteFile path, "") of any component.
    bool files = false;
    // Any component's registryActions, copied verbatim into the action file:
    // each row's element name and attributes.
    std::vector<std::pair<std::string, std::map<std::string, std::string>>> rows;
    // Several action groups (DeliveryOptimization: serviceActions, then
    // fileActions), each copied verbatim in order: (group tag, its rows).
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::map<std::string, std::string>>>>>
        groups;
};
std::vector<uint8_t> rebind_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &old,
                                             const CsiIdentity &updated,
                                             const SysprepRegistryActions &declaration);
// Rebind a registry-action provider whose rows changed: the entry must hold the
// predecessor's declaration and takes the new one.
std::vector<uint8_t> update_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &old,
                                             const CsiIdentity &updated, const SysprepRegistryActions &prior,
                                             const SysprepRegistryActions &declaration);
// Append the registration of a provider its predecessor did not declare.
std::vector<uint8_t> add_sysprep_registry(std::span<const uint8_t> before, const CsiIdentity &id,
                                          const SysprepRegistryActions &declaration);
void add_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &id,
                       const std::map<std::string, SysprepHook> &hooks);
void rebind_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &old, const CsiIdentity &updated,
                          const std::map<std::string, SysprepHook> &hooks);
void update_sysprep_hooks(ServicingDisk &disk, const CsiIdentity &old, const CsiIdentity &updated,
                          const std::map<std::string, SysprepHook> &prior,
                          const std::map<std::string, SysprepHook> &hooks);
void verify_staged_sysprep(ServicingDisk &disk, const std::string &assembly,
                           const std::map<std::string, std::set<std::string>> &stages);
void rebind_stack_specialize(ServicingDisk &disk, const std::set<std::string> &architectures,
                             const std::string &previous, const std::string &version);
