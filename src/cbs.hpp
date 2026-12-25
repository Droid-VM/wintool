#pragma once
#include <json/json.h>
#include "cbs_plan.hpp"
#include <string>
#include <map>
#include <functional>
#include <vector>
#include <set>
#include <span>
#include <cstdint>
class PackageMetadata;
using CbsPackages = std::map<std::string, uint32_t>;
using CbsFeatures = std::map<std::string, CbsPackages>;
using CbsOwners = std::map<std::string, CbsPackages>; // child identity -> owner identity and flags
using CbsReader = std::function<std::vector<uint8_t>(const std::string &)>;
Json::Value read_cbs_identity(const CbsReader &read, const std::string &language,
                              CbsPackages *packages = nullptr, CbsFeatures *features = nullptr,
                              CbsOwners *owners = nullptr);
// Inspect the installed Windows and its servicing state without booting it.
Json::Value read_cbs_identity(int disk_fd, const std::string &language, CbsPackages *packages = nullptr,
                              CbsFeatures *features = nullptr, CbsOwners *owners = nullptr);
Json::Value select_cbs_roots(PackageMetadata &, const CbsPackages &, const std::string &kb,
                             const std::string &target, const std::string &architecture,
                             const CbsFeatures &features = {}, const CbsOwners &owners = {},
                             const CbsReader &base_metadata = {}, const std::string &edition = {},
                             CbsPackages *required = nullptr, CbsExecution *execution = nullptr);
// A language pack (Microsoft-Windows-Client-LanguagePack-Package~...~ja-JP~):
// its root's hidden children, by whether the neutral package each localizes
// is installed, staged or absent, and the payload graph of the applicable ones.
Json::Value select_language_pack(PackageMetadata &, const CbsPackages &, const std::string &root,
                                 const CbsFeatures &features, const CbsOwners &owners,
                                 const CbsReader &base_metadata, const std::string &edition,
                                 CbsPackages *required, CbsExecution *execution);
// A .NET Framework cumulative update (Package_for_DotNetRollup_481): the state
// of each package it names and of each of their updates. installed_component
// tells whether the image has any version of a component's family installed.
struct CsiIdentity;
Json::Value select_dotnet_rollup(PackageMetadata &metadata, const CbsPackages &packages, const std::string &root,
                                 const std::string &arch,
                                 const std::function<bool(const CsiIdentity &)> &installed_component,
                                 CbsExecution &execution);
Json::Value select_package_content(PackageMetadata &metadata, const CbsPackages &inventory,
                                   const std::string &root, bool install, const CbsOwners &owners);
// The discovery indexes a package's MUM declares: PackageDetect per parent
// family, and the capabilities it provides or depends on. on_demand reports
// releaseType "OnDemand Pack" (a Feature on Demand).
// identity receives the package's name as its MUM spells it.
CbsPackageAction package_indexes(const std::vector<uint8_t> &mum, bool *on_demand = nullptr,
                                 std::string *identity = nullptr);
bool verify_cbs_package_metadata(const std::string &identity, const std::vector<uint8_t> &mum,
                                 const std::vector<uint8_t> &catalog);
class HiveEdit;
std::map<std::string, std::string> verify_registered_components(const HiveEdit &components, const CbsReader &read,
                                                                const std::set<std::string> &identities,
                                                                std::span<const uint8_t> dictionary);
std::map<std::string, std::string> verify_registered_components(const CbsReader &read,
                                                                const std::set<std::string> &identities,
                                                                std::span<const uint8_t> dictionary);
// Validate the self-update root, installed edition and reachable wrapper/leaf
// package MUMs against their catalog subjects before consuming any SSU files.
void verify_rollup_container(PackageMetadata &metadata, const std::string &id, bool root,
                             const std::string &arch);
struct StackPlan {
    std::string root, version;
    std::vector<std::string> wrappers, payloads;
    std::map<std::string, std::vector<std::string>> contents;
};
StackPlan select_stack_packages(PackageMetadata &stack, const CbsPackages &installed,
                                const std::string &arch, const std::string &expected_version);
