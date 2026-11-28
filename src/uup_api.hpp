#pragma once
#include "uup.hpp"
#include <ctime>
#include <map>
#include <span>

namespace uup_api {
// The service endpoint is configured locally, never taken from a downloaded catalog.
std::string endpoint();
// Resolve the most recently catalogued revision for this build selector.
Json::Value select_build(const std::string &architecture, const std::string &catalog_build);
Json::Value browse(const std::vector<std::string> &args);
// Return one immutable revision, ready to fingerprint and publish.
Json::Value plan(const std::vector<std::string> &args, UupProgress progress);
struct DeliveryLink {
    std::string url;
    std::time_t expires = 0;
};
using Locations = std::map<std::string, DeliveryLink>;
Locations resolve(const Json::Value &revision, std::span<const std::string> ids);
} // namespace uup_api
