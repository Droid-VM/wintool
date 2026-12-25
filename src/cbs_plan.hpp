#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

// A child has two independent states: what this owner requests, and what
// the shared child actually needs on disk after all owners are considered.
struct CbsOwnership {
    uint32_t relation, request, required = 0;
};
struct CbsPackageAction {
    uint32_t state = 112;
    std::string mum_sha256;
    std::map<std::string, uint32_t> component_updates; // exact MUM update name -> 64 or 112
    std::map<std::string, CbsOwnership> children;
    std::set<std::string> selectable, detect_updates;
    std::map<std::string, uint32_t> detect_packages;
    std::map<std::string, std::string> capabilities, capability_dependencies;
    // Component families an <updateComponent> names (ComponentDetect key) ->
    // MUM update name -> "version@elevation".
    std::map<std::string, std::map<std::string, std::string>> detect_components;
};
struct CbsExecution {
    std::map<std::string, CbsPackageAction> packages;
    std::vector<std::string> order; // prerequisites before owners
};
